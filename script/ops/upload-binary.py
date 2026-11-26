#!/usr/bin/env python3
"""Resume a BinaryScan upload and create an analysis task from a file."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


class APIError(Exception):
    def __init__(self, status, code):
        super().__init__(f"HTTP {status}: {code}")
        self.status = status
        self.code = code


class NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, request, file, code, message, headers, new_url):
        return None


class Client:
    def __init__(self, url, token):
        parsed = urlsplit(url)
        if (
            parsed.scheme not in {"http", "https"}
            or not parsed.hostname
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError("provide the BinaryScan server base URL")
        self.base = url.rstrip("/") + "/api/v1/automation"
        self.token = token
        self.opener = build_opener(NoRedirects())

    def request(self, method, path, body=None, headers=None):
        request_headers = {
            "Accept": "application/json",
            "Authorization": f"Bearer {self.token}",
            **(headers or {}),
        }
        if isinstance(body, dict):
            body = json.dumps(body).encode("utf-8")
            request_headers["Content-Type"] = "application/json"
        for attempt in range(4):
            request = Request(self.base + path, data=body, headers=request_headers, method=method)
            try:
                with self.opener.open(request, timeout=360 if path.endswith("/complete") else 150) as response:
                    if response.status == 204:
                        return None
                    return json.loads(response.read(2 << 20))
            except HTTPError as error:
                with error:
                    try:
                        code = json.loads(error.read(16384)).get("error", error.reason)
                    except (ValueError, AttributeError):
                        code = error.reason
                if attempt == 3 or error.code not in {429, 500, 502, 503, 504}:
                    raise APIError(error.code, code) from None
            except (TimeoutError, URLError):
                if attempt == 3:
                    raise
            time.sleep(2**attempt)


def complete(client, path):
    for _ in range(120):
        try:
            return client.request("POST", path + "/complete")
        except APIError as error:
            if error.status != 409:
                raise
            session = client.request("GET", path)
            if session["status"] == "completed":
                return session
            if session["status"] != "assembling":
                raise
            time.sleep(2)
    raise ValueError("assembly is still running; rerun to resume")


def upload(client, filename, mode, allow_raw, intent):
    with filename.open("rb") as file:
        size = os.fstat(file.fileno()).st_size
        if size <= 0:
            raise ValueError("the input file is empty")
        hasher = hashlib.sha256()
        for page in iter(lambda: file.read(1 << 20), b""):
            hasher.update(page)
        checksum = hasher.hexdigest()
        key_material = [filename.name, size, checksum, allow_raw, intent]
        session_key = "cli:" + hashlib.sha256(json.dumps(key_material).encode()).hexdigest()
        session = client.request(
            "POST",
            "/uploads",
            {"filename": filename.name, "size": size, "content_type": "application/octet-stream", "allow_raw": allow_raw},
            {"Idempotency-Key": session_key},
        )
        path = f"/uploads/{session['id']}"
        if session["status"] in {"expired", "failed", "cancelled"}:
            raise ValueError(f"session is {session['status']}; use --intent with a new value to restart")
        if session["status"] in {"created", "uploading"}:
            uploaded = set(session["uploaded_parts"])
            part_size = session["part_size"]
            for index, offset in enumerate(range(0, size, part_size), 1):
                if index in uploaded:
                    continue
                length = min(part_size, size - offset)
                file.seek(offset)
                part = file.read(length)
                if len(part) != length:
                    raise ValueError("input file changed during upload")
                client.request(
                    "PUT",
                    f"{path}/parts/{index}",
                    part,
                    {
                        "Content-Type": "application/octet-stream",
                        "Content-Range": f"bytes {offset}-{offset + length - 1}/{size}",
                        "X-Chunk-SHA256": hashlib.sha256(part).hexdigest(),
                    },
                )
        if session["status"] != "completed":
            session = complete(client, path)
        if checksum != session.get("sha256") or size != session.get("size_bytes"):
            raise ValueError("server checksum or size differs from the original input")
        selection = next((item for item in session.get("analysis_options", []) if item["mode"] == mode), None)
        if selection is not None and not selection["supported"]:
            raise ValueError(selection.get("reason") or f"{mode} analysis is unavailable for this file")
        result = client.request("POST", path + "/tasks", {"analysis_mode": mode}, {"Idempotency-Key": f"{session_key}:{mode}"})
        return {**result, "upload_id": session["id"], "sha256": checksum}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path)
    parser.add_argument("--url", default=os.getenv("BINARYSCAN_BASE_URL"))
    parser.add_argument("--mode", choices=["binary", "archive", "container"], default="binary")
    parser.add_argument("--allow-raw", action="store_true")
    parser.add_argument("--intent", default="", help="use a new value to start a separate upload session")
    parser.add_argument("--wait", type=int, metavar="SECONDS", default=0)
    args = parser.parse_args()
    token = os.getenv("BINARYSCAN_UPLOAD_TOKEN")
    if not args.url or not token:
        parser.error("set BINARYSCAN_BASE_URL and BINARYSCAN_UPLOAD_TOKEN, or provide --url")
    if args.wait < 0:
        parser.error("--wait must be nonnegative")
    try:
        client = Client(args.url, token)
        result = upload(client, args.file, args.mode, args.allow_raw, args.intent)
        if args.wait:
            deadline = time.monotonic() + args.wait
            while True:
                status = client.request("GET", f"/tasks/{result['task_id']}")
                if status["status"] in {"ready", "partial", "failed"}:
                    result["task_status"] = status
                    print(json.dumps(result, ensure_ascii=False))
                    return 0 if status["status"] == "ready" else 1
                if time.monotonic() >= deadline:
                    raise ValueError(f"task {result['task_id']} is still processing")
                time.sleep(1)
        print(json.dumps(result, ensure_ascii=False))
        return 0
    except (APIError, OSError, ValueError, KeyError) as error:
        print(f"BinaryScan upload: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
