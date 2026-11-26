#!/usr/bin/env python3
"""Exercise a deployed app's 2 GiB upload limit using a disposable operator account.

Set BINARY_SMOKE_BASE_URL, BINARY_SMOKE_USERNAME, and BINARY_SMOKE_PASSWORD,
then run python3 script/tests/upload-2gib-acceptance.py. The server needs at
least 4 GiB of free storage while it assembles the upload.
"""

import hashlib
import http.client
import json
import os
import struct
import sys
import time
import uuid
from http.cookies import SimpleCookie
from urllib.parse import urlsplit


TOTAL_BYTES = 2 << 30
API_ROOT = "/api/v1"


class AcceptanceError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise AcceptanceError(message)


class Client:
    def __init__(self, base_url):
        url = urlsplit(base_url)
        require(
            url.scheme in ("http", "https") and url.hostname and not url.username
            and not url.password and url.path in ("", "/") and not url.query and not url.fragment,
            "BINARY_SMOKE_BASE_URL must be an HTTP or HTTPS origin",
        )
        connection = http.client.HTTPSConnection if url.scheme == "https" else http.client.HTTPConnection
        self.connection = connection(url.hostname, url.port, timeout=120)
        self.auth_headers = {}

    def request(self, method, path, payload=None, headers=None):
        request_headers = self.auth_headers | (headers or {})
        if isinstance(payload, dict):
            request_headers["Content-Type"] = "application/json"
            payload = json.dumps(payload).encode("utf-8")
        self.connection.request(method, API_ROOT + path, payload, request_headers)
        with self.connection.getresponse() as response:
            raw = response.read()
            data = json.loads(raw) if raw and response.headers.get_content_type() == "application/json" else {}
            return response.status, data, response.headers

    def expect(self, method, path, status, payload=None, headers=None, error=None):
        actual, data, response_headers = self.request(method, path, payload, headers)
        require(actual == status, f"{method} {path}: expected HTTP {status}, got {actual} ({data.get('error')})")
        if error is not None:
            require(data.get("error") == error, f"{method} {path}: expected error {error}, got {data.get('error')}")
        return data, response_headers

    def login(self, username, password):
        data, headers = self.expect("POST", "/auth/login", 200, {"username": username, "password": password})
        user = data["user"]
        require(user["role"] in ("operator", "administrator") and not user["mustChangePassword"],
                "smoke account must be ready for use and have operator access")
        cookies = SimpleCookie()
        for value in headers.get_all("Set-Cookie", []):
            cookies.load(value)
        require(cookies and user["csrfToken"], "login response omitted the session cookie or CSRF token")
        self.auth_headers = {
            "Cookie": "; ".join(cookie.OutputString(attrs=[]) for cookie in cookies.values()),
            "X-CSRF-Token": user["csrfToken"],
        }

    def interrupt_part(self, path, body, headers):
        self.connection.putrequest("PUT", API_ROOT + path)
        request_headers = self.auth_headers | headers | {"Content-Length": str(len(body))}
        for name, value in request_headers.items():
            self.connection.putheader(name, value)
        self.connection.endheaders(body[:len(body) // 2])
        self.connection.close()

    def close(self):
        try:
            if self.auth_headers:
                self.expect("POST", "/auth/logout", 204)
        finally:
            self.connection.close()


def fixture_part(seed, number, length):
    prefix = b""
    if number == 1:
        # A minimal x86-64 ELF with a single load segment and an exit stub. Remaining bytes are padding.
        identity = b"\x7fELF\x02\x01\x01".ljust(16, b"\0")
        exit_stub = bytes.fromhex("31ffb83c0000000f05")
        header = struct.pack("<16sHHIQQQIHHHHHH", identity, 2, 62, 1, 0x400078, 64, 0, 0, 64, 56, 1, 64, 0, 0)
        segment_size = 120 + len(exit_stub)
        segment = struct.pack("<II6Q", 1, 5, 0, 0x400000, 0x400000, segment_size, segment_size, 0x1000)
        prefix = header + segment + exit_stub
    padding = hashlib.shake_256(seed + struct.pack("<I", number)).digest(length - len(prefix))
    return prefix + padding


def upload_file(base_url, username, password):
    client = Client(base_url)
    upload_path = None
    task_path = None
    overflow_path = None
    seed = uuid.uuid4()
    metadata = {"filename": f"upload-2gib-{seed.hex}.elf", "size": TOTAL_BYTES,
                "content_type": "application/octet-stream"}
    key = {"Idempotency-Key": f"upload-2gib-{seed.hex}"}
    started_at = time.monotonic()
    try:
        client.login(username, password)
        code, overflow, _ = client.request("POST", "/uploads", metadata | {"size": TOTAL_BYTES + 1},
                                           {"Idempotency-Key": f"upload-overflow-{seed.hex}"})
        if overflow.get("id"):
            overflow_path = f"/uploads/{overflow['id']}"
        require(code == 413 and overflow.get("error") == "upload_too_large",
                f"expected 2 GiB + 1 byte to return HTTP 413 upload_too_large, got {code} ({overflow.get('error')})")

        session, _ = client.expect("POST", "/uploads", 201, metadata, key)
        upload_path = f"/uploads/{session['id']}"
        replay, _ = client.expect("POST", "/uploads", 200, metadata, key)
        require(replay["id"] == session["id"], "replaying session creation returned a different ID")
        part_size = session["part_size"]
        part_count = (TOTAL_BYTES + part_size - 1) // part_size
        require(part_size >= 129 and part_count >= 3, "server returned a part size unsuitable for this fixture")
        print(f"Uploading {TOTAL_BYTES:,} bytes in {part_count} parts", flush=True)

        sha256 = hashlib.sha256()
        for number in range(1, part_count + 1):
            start = (number - 1) * part_size
            end = min(start + part_size, TOTAL_BYTES)
            body = fixture_part(seed.bytes, number, end - start)
            sha256.update(body)
            part_path = f"{upload_path}/parts/{number}"
            part_headers = {
                "Content-Range": f"bytes {start}-{end - 1}/{TOTAL_BYTES}",
                "Content-Type": "application/octet-stream",
                "X-Chunk-SHA256": hashlib.sha256(body).hexdigest(),
            }
            if number == 1:
                client.expect("PUT", part_path, 422, body, part_headers | {"X-Chunk-SHA256": "0" * 64},
                              error="chunk_sha256_mismatch")
            if number == 2:
                client.interrupt_part(part_path, body, part_headers)
                client.close()
                client = Client(base_url)
                client.login(username, password)
                pending, _ = client.expect("GET", upload_path, 200)
                require(pending["uploaded_parts"] == [1], "server did not preserve the resumable part list")
                client.expect("POST", f"{upload_path}/complete", 409, error="upload_incomplete")
                print("Interrupted part discarded. Fresh session resumed from part 2", flush=True)
            client.expect("PUT", part_path, 204, body, part_headers)
            if number == 1:
                client.expect("PUT", part_path, 204, body, part_headers)

        assemble_started_at = time.monotonic()
        completed, _ = client.expect("POST", f"{upload_path}/complete", 200)
        elapsed = time.monotonic() - assemble_started_at
        digest = sha256.hexdigest()
        require(completed.get("status") == "completed" and completed.get("validation_status") == "valid"
                and completed.get("detected_format") == "elf64" and completed.get("size_bytes") == TOTAL_BYTES
                and completed.get("sha256") == digest, "completed upload reported incorrect format, size or SHA-256")
        repeat, _ = client.expect("POST", f"{upload_path}/complete", 200)
        require(repeat.get("sha256") == digest, "completion replay returned a different digest")

        task, _ = client.expect("POST", f"{upload_path}/tasks", 201, {"analysis_mode": "binary"},
                                {"Idempotency-Key": f"upload-2gib-task-{seed.hex}"})
        task_path = f"/tasks/{task['task_id']}"
        require(task.get("supported") and task.get("status") == "ready", "2 GiB binary analysis task did not become ready")
        detail, _ = client.expect("GET", task_path, 200)
        require(detail["task"]["inputSha256"] == digest, "analysis task did not preserve the uploaded SHA-256")
        print(f"PASS 2 GiB stored, SHA-256 {digest}, completion {elapsed:.2f}s, "
              f"total {time.monotonic() - started_at:.2f}s, 2 GiB + 1 rejected", flush=True)
    finally:
        for path in (task_path or upload_path, overflow_path):
            if path is None:
                continue
            try:
                status, _, _ = client.request("DELETE", path)
                require(status in (204, 404), f"DELETE {path} returned HTTP {status}")
            except (AcceptanceError, OSError, http.client.HTTPException) as error:
                print(f"Cleanup needs attention for {path}: {error}", file=sys.stderr)
        try:
            client.close()
        except (AcceptanceError, OSError, http.client.HTTPException) as error:
            print(f"Logout needs attention: {error}", file=sys.stderr)


def main():
    try:
        names = ("BINARY_SMOKE_BASE_URL", "BINARY_SMOKE_USERNAME", "BINARY_SMOKE_PASSWORD")
        values = [os.environ.get(name) for name in names]
        require(all(values), f"set {', '.join(names)}")
        upload_file(*values)
    except (AcceptanceError, OSError, http.client.HTTPException, KeyError, ValueError) as error:
        print(f"FAIL {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
