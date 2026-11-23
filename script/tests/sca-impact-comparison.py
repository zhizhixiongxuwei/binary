"""Run the dual-engine acceptance against the isolated SCA fixture services."""
import importlib.util
import json
import math
from pathlib import Path
import time
import uuid

spec = importlib.util.spec_from_file_location("sca", Path(__file__).with_name("sca-integration.py"))
sca = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sca)
ARTIFACTS = (
    ("fileupload", "war", "CVE-2023-24998"),
    ("compress", "jar", "CVE-2024-25710"),
    ("poi", "jar", "CVE-2025-31672"),
)


def create_environment(release):
    return sca.req("/environment-profiles", "POST", {
        "config": {"name": f"Impact comparison Java {release} {uuid.uuid4().hex[:8]}", "javaRelease": release,
                   "applicationType": "java", "entryPoints": [], "externalDependencies": [], "facts": {}},
        "expectedRevision": 0,
    })["item"]["id"]


def compare(task, scan, inventory, environment):
    url = f"/tasks/{task}/impact-analyses"
    body = {"scaRunId": scan, "inventoryId": inventory, "environmentVersionId": environment, "comparison": True}
    key = {"Idempotency-Key": str(uuid.uuid4())}
    queued = sca.req(url, "POST", body, extra=key)["run"]
    retry = sca.req(url, "POST", body, extra=key)["run"]
    assert (retry["id"], retry["created"]) == (queued["id"], False)
    for _ in range(400):
        result = sca.req(f"{url}/{queued['id']}")
        if result["status"] in {"failed", "cancelled"}:
            raise AssertionError((result, sca.req(f"/tasks/{task}/inventories")))
        if result["status"] in {"complete", "partial"}:
            break
        time.sleep(1)
    else:
        raise AssertionError(f"Comparison timed out for {task}")
    summary = result["summary"]
    assert [summary[key] for key in ("scaRunId", "inventoryId", "environmentVersionId")] == [scan, inventory, environment]
    assert [engine["version"] for engine in summary["engines"]] == ["asm-cha-v1", "sootup-cha-v3.0.1"]
    for engine in summary["engines"]:
        assert sum(engine["counts"].values()) == summary["total"]
    while result["nextCursor"]:
        page = sca.req(f"{url}/{queued['id']}?cursor={result['nextCursor']}")
        assert page["summary"] == summary
        result["items"].extend(page["items"])
        result["nextCursor"] = page["nextCursor"]
    assert len(result["items"]) == summary["total"]
    return {"run": queued["id"], "summary": summary, "items": result["items"]}


def find_occurrence(task, cve):
    return next((item for item in sca.req(f"/tasks/{task}/vulnerability-occurrences")["items"]
                 if item["vulnerability"]["id"] == cve), None)


def statistics(cases):
    data = {}
    for name in ("asm-cha-v1", "sootup-cha-v3.0.1"):
        engines = [e for case in cases for run in case.get("comparisons", [])
                   for e in run["summary"]["engines"] if e["version"] == name and e["status"] != "not_run"]
        durations = sorted(e["durationMs"] for e in engines)
        memory = [e["peakRssBytes"] for e in engines if "peakRssBytes" in e]
        data[name] = {"runs": len(engines), "p50Ms": durations[math.ceil(len(durations) * .5) - 1],
                      "p95Ms": durations[math.ceil(len(durations) * .95) - 1],
                      "maxSampledRssBytes": max(memory, default=None),
                      "failedRuns": sum(e["status"] == "failed" for e in engines),
                      "timedOutRuns": sum("CHILD_ANALYSIS_TIMEOUT" in e["diagnostics"] for e in engines)}
    return data


def main():
    sca.OPENER = sca.client()
    login = sca.req("/auth/login", "POST", {"username": "sca-review", "password": "SCA-review-2026!"})
    sca.CSRF = login["user"]["csrfToken"]
    env8, env11 = create_environment(8), create_environment(11)
    cases = []
    for name, extension, cve in ARTIFACTS:
        for variant in ("positive", "unused", "fixed"):
            filename = f"{name}-{variant}.{extension}"
            task = sca.upload(f"impact-comparison/{filename}", "java_sca")
            _, scan, inventory = sca.wait_scan(task)
            occurrence = find_occurrence(task, cve)
            if variant == "fixed":
                assert occurrence is None, (filename, occurrence)
                cases.append({"name": filename, "task": task, "matched": False})
                print(f"PASS repaired component {filename}", flush=True)
                continue
            assert occurrence is not None, (filename, "expected CVE not detected")
            _, regular = sca.analyze(task, scan, inventory, env11)
            expected = "reachable" if variant == "positive" else "unknown"
            prior = find_occurrence(task, cve)
            assessment = next(a for a in regular["items"] if a["occurrenceId"] == prior["id"])
            assert assessment["reachability"] == expected and not assessment["excluded"], (filename, assessment)
            comparisons = []
            for _ in range(3 if variant == "positive" else 1):
                result = compare(task, scan, inventory, env11)
                item = next(row for row in result["items"] if row["occurrenceId"] == prior["id"])
                assert len(item["methods"]) >= 1
                for key in ("asm", "sootUp"):
                    code = item[key]
                    assert code["state"] == expected, (filename, key, code, result["summary"]["engines"])
                    if expected == "reachable":
                        assert code["path"][-1] == code["matchedTarget"]
                comparisons.append(result)
            assert find_occurrence(task, cve) == prior, "Comparison changed an assessment or disposition"
            cases.append({"name": filename, "task": task, "expected": expected, "comparisons": comparisons})
            print(f"PASS two engines {filename} · {expected}", flush=True)

    for variant in ("reachable", "unreachable", "reflective"):
        for layout in ("plain", "boot", "war"):
            name = f"{variant}-{layout}.{'war' if layout == 'war' else 'jar'}"
            task = sca.upload(name, "java_sca")
            _, scan, inventory = sca.wait_scan(task)
            result = compare(task, scan, inventory, env8)
            item = next(row for row in result["items"] if row["vulnerabilityId"] == "CVE-2022-42889")
            expected = {"reachable": "reachable", "unreachable": "not_reachable", "reflective": "unknown"}[variant]
            assert item["asm"]["state"] == expected, (name, item)
            assert item["sootUp"]["state"] == expected, (name, item, result["summary"]["engines"])
            assert not find_occurrence(task, "CVE-2022-42889")["dispositions"]
            cases.append({"name": name, "task": task, "expected": expected, "comparisons": [result]})
            print(f"PASS old rule {name} · {expected}", flush=True)

    network = json.loads(sca.docker(["network", "inspect", sca.NETWORK]).stdout)[0]
    assert network["Internal"] is True
    data = {"status": "passed", "analysisNetworkInternal": True, "cases": cases, "statistics": statistics(cases)}
    sca.EVIDENCE.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(data["statistics"]), flush=True)
    print(f"Evidence: {sca.EVIDENCE}", flush=True)


if __name__ == "__main__":
    main()
