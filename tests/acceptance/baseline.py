#!/usr/bin/env python3
"""在独立依赖上执行 Go、真实通信链路和原生引擎测试，记录实际执行结果。"""
import hashlib
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import time
import urllib.parse

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "scripts"))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from check_go_coverage import MINIMUM_GO_COVERAGE, check_sources, merge_profiles, summarize
import integration_execution

REPORTS = pathlib.Path("/reports")
ROOT = pathlib.Path("/source")

def execute(arguments, environment, name, timeout=600, cwd="."):
    started = time.monotonic()
    with (REPORTS / (name + ".jsonl")).open("w") as log:
        try:
            result = subprocess.run(arguments, env=environment, cwd=ROOT / cwd, stdout=log, stderr=subprocess.STDOUT, timeout=timeout)
        except subprocess.TimeoutExpired:
            # 未取得子进程实际退出回执时不推定 137；失败阶段仍进入最终报告。
            return {"name": name, "status": "failed", "exit_code": None, "timed_out": True, "deadline_seconds": timeout, "duration_seconds": round(time.monotonic() - started, 3)}
    return {"name": name, "status": "passed" if result.returncode == 0 else "failed", "exit_code": result.returncode, "duration_seconds": round(time.monotonic() - started, 3)}

def lane_environment(counters, lane=1):
    """通道 1 使用常驻依赖，其余通道各有一套编号相同的专用依赖。"""
    environment = dict(os.environ, SB_MODE="development", SB_TEST_SURICATA_BINARY="/usr/bin/suricata", SB_TEST_SURICATA_CONFIG="/etc/suricata/suricata.yaml")
    suffix = "" if lane == 1 else f"-{lane}"
    quote = urllib.parse.quote
    owner = quote(environment.pop("POSTGRES_PASSWORD"), safe="")
    runtime = quote(environment["SB_RUNTIME_DB_PASSWORD"], safe="")
    environment["SB_MIGRATION_DATABASE_URL"] = f"postgres://starbeacon_owner:{owner}@postgres{suffix}:5432/starbeacon?sslmode=disable"
    environment["SB_DATABASE_URL"] = f"postgres://starbeacon_app:{runtime}@postgres{suffix}:5432/starbeacon?sslmode=disable"
    environment["SB_REDIS_URL"] = "redis://:" + quote(environment.pop("REDIS_PASSWORD"), safe="") + f"@redis{suffix}:6379/0"
    environment["SB_NATS_URL"] = "nats://" + quote(environment.pop("NATS_TOKEN"), safe="") + f"@nats{suffix}:4222"
    environment["SB_ES_URL"] = f"http://elasticsearch{suffix}:9200"
    environment["SB_TEST_MANAGEMENT_BINARY"] = "/usr/local/bin/starbeaconctl"
    environment["SB_TEST_BINARY_COVERDIR"] = str(counters)
    return environment

def initialize(environment, counters, prefix=""):
    counters.mkdir(mode=0o700, exist_ok=True)
    results = []
    for name in ("migrate", "runtime-role"):
        # 管理凭据仅用于初始化和作用域测试，不交给采集器或重放子进程。
        results.append(dict(execute(["starbeaconctl", name], dict(environment, GOCOVERDIR=str(counters)), prefix + name), name=name))
        if results[-1]["status"] != "passed":
            break
    return results

def assist(lane):
    """辅助通道只执行领取到的集成用例，结果由主通道核对和汇总。"""
    counters = REPORTS / "go-cli-counters"
    environment = lane_environment(counters, lane)
    name = f"lanes/lane-{lane:02d}"
    results = initialize(environment, counters, name + "-")
    ready = all(row["status"] == "passed" for row in results)
    output = "" if ready else (REPORTS / f"{name}-{results[-1]['name']}.jsonl").read_text()[-2000:]
    integration_execution.publish(REPORTS / (name + ".json"), {"lane": lane, "status": "passed" if ready else "failed", "output": output})
    if ready:
        integration_execution.assist(REPORTS, environment, execute, lane)
    return 0 if ready else 1

def main():
    REPORTS.mkdir(parents=True, exist_ok=True)
    # 每轮只保留本次产物，不能让旧合并报告或旧成功日志混入当前证据。
    for name in ("migrate.jsonl", "runtime-role.jsonl", "go-unit.jsonl", "go-integration.jsonl", "go-cli-format.jsonl", "pcap-inspection-benchmark.jsonl", "go-cli.cover", "go-unit.cover", "go-integration.cover", "go-merged.cover", "go-coverage.json", "baseline.json"):
        (REPORTS / name).unlink(missing_ok=True)
    integration_execution.reset(REPORTS)
    counters = REPORTS / "go-cli-counters"
    environment = lane_environment(counters)
    results = initialize(environment, counters)
    if all(item["status"] == "passed" for item in results):
        with tempfile.TemporaryDirectory(prefix="go-unit-coverage-") as unit:
            row = execute(["go", "test", "-race", "-json", "-count=1", "-timeout=240s", "-cover", "-coverpkg=./cmd/...,./internal/...", "./cmd/...", "./internal/...", "./tests/acceptance/model_eval", "-args", "-test.gocoverdir=" + unit], environment, "go-unit")
            if row["status"] == "passed":
                formatted = integration_execution.format_coverage([unit], REPORTS / "go-unit.cover", environment, execute, "go-unit-format")
                row.update(status=formatted["status"], exit_code=formatted["exit_code"])
            results.append(row)
        if results[-1]["status"] == "passed":
            results.append(integration_execution.run(REPORTS, environment, execute))
    integration_execution.close(REPORTS)
    coverage = None
    if all(item["status"] == "passed" for item in results) and len(results) == 4:
        results.append(execute(["go", "tool", "covdata", "textfmt", "-i=" + str(counters), "-o=/reports/go-cli.cover"], environment, "go-cli-format"))
        if results[-1]["status"] == "passed":
            merged = merge_profiles([(REPORTS / name).read_text() for name in ("go-unit.cover", "go-integration.cover", "go-cli.cover")])
            coverage = summarize(merged)
            check_sources(coverage, ROOT)
            (REPORTS / "go-merged.cover").write_text(merged)
            (REPORTS / "go-coverage.json").write_text(json.dumps(coverage, ensure_ascii=False, indent=2) + "\n")
            # 无竞态检测器及覆盖插桩的离线解析基准单独记录，不混入功能覆盖率。
            results.append(execute(["go", "test", "-json", "-run=^$", "-bench=^BenchmarkInspectHTTP100K$", "-benchtime=1x", "-count=3", "-benchmem", "-timeout=60s", "./internal/replay"], environment, "pcap-inspection-benchmark"))
    source = json.loads((REPORTS / "source.json").read_text())
    evidence = []
    for path in sorted(p for p in REPORTS.iterdir() if p.suffix in (".jsonl", ".cover") or p.name in ("go-coverage.json", "go-integration-manifest.json")):
        evidence.append({"path": path.name, "sha256": hashlib.sha256(path.read_bytes()).hexdigest()})
    report = {"schema_version": 1, "commit": source["commit"], "workspace_sha256": source["workspace_sha256"], "clean_commit": source["clean_commit"], "environment": "remote_docker", "mode": "development", "project": os.environ["SB_ACCEPTANCE_PROJECT"], "results": results, "evidence": evidence, "status": "passed" if all(item["status"] == "passed" for item in results) else "failed", "scope": "go_unit_native_suricata_and_dependency_integration"}
    if coverage is not None:
        report["coverage"] = {"covered": coverage["covered"], "total": coverage["total"], "percentage": coverage["percentage"], "minimum": MINIMUM_GO_COVERAGE, "qualified": coverage["percentage"] >= MINIMUM_GO_COVERAGE}
    (REPORTS / "baseline.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
    print(json.dumps({"status": report["status"], "results": results, "clean_commit": report["clean_commit"], "scope": report["scope"]}, ensure_ascii=False))
    return 0 if report["status"] == "passed" else 1

if __name__ == "__main__":
    try:
        raise SystemExit(assist(int(sys.argv[1])) if len(sys.argv) > 1 else main())
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        reason = str(error).splitlines()[0][:256] if isinstance(error, ValueError) and str(error) else type(error).__name__
        print("独立依赖验收运行失败：" + reason + "；请检查报告目录中的执行日志。", file=sys.stderr)
        raise SystemExit(1)
