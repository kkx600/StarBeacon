#!/usr/bin/env python3
"""执行双端前端工程检查，冻结可复核源码和实际执行证据。"""
import argparse
import concurrent.futures
import datetime
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import time

from source_snapshot import snapshot, verify

ROOT = pathlib.Path(__file__).resolve().parents[1]
MAX_WORKERS = 16


# 前端覆盖率只统计本工程三个前端源码目录；源码缺失、覆盖块跳过或路径越界都不能计入。
def web_coverage(actual: dict, source_root: str, root: pathlib.Path) -> dict:
    origin = pathlib.PurePosixPath(source_root)
    if not origin.is_absolute() or ".." in origin.parts:
        raise ValueError("前端覆盖率必须记录执行环境的绝对源码根目录")
    included = {}
    for path, row in actual.items():
        if path == "total":
            continue
        source = pathlib.PurePosixPath(path)
        if not source.is_absolute() or ".." in source.parts or not source.is_relative_to(origin):
            raise ValueError("前端覆盖率包含源码根目录之外的路径")
        name = source.relative_to(origin).as_posix()
        if name in included or not name.startswith(("web/platform/src/", "web/collector/src/", "web/packages/shared/src/")):
            raise ValueError("前端覆盖率源码重复或不属于自有工程")
        included[name] = row
    for directory in ("web/platform/src", "web/collector/src", "web/packages/shared/src"):
        for source in (root / directory).rglob("*"):
            if source.suffix in (".vue", ".ts", ".mjs") and not source.name.endswith(".d.ts") and source.relative_to(root).as_posix() not in included:
                raise ValueError(f"前端覆盖率缺少源码：{source.relative_to(root)}")
    percentages = {}
    for metric in ("statements", "branches", "functions", "lines"):
        for row in [actual["total"], *included.values()]:
            values = row[metric]
            if any(type(values[name]) is not int for name in ("total", "covered", "skipped")) or not 0 <= values["covered"] <= values["total"] or values["skipped"] != 0:
                raise ValueError("前端覆盖率计数无效或存在跳过的覆盖块")
        total = actual["total"][metric]
        if total["total"] <= 0 or any(total[name] != sum(row[metric][name] for row in included.values()) for name in ("total", "covered")):
            raise ValueError("前端总覆盖率与各源码统计不一致")
        percentages[metric] = total["covered"] * 100 / total["total"]
    return percentages


def save(path: pathlib.Path, value: dict) -> None:
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n")


def qualify(output: pathlib.Path, root: pathlib.Path = ROOT, max_workers: int = 1) -> dict:
    if type(max_workers) is not int or not 1 <= max_workers <= MAX_WORKERS:
        raise ValueError(f"前端测试并行数须为 1–{MAX_WORKERS}")
    root, output = root.resolve(), output.absolute()
    if ".." in output.parts or not output.is_relative_to(root / ".local/acceptance") or output.is_symlink() or any(p.is_symlink() for p in output.parents):
        raise ValueError("证据目录必须位于本工程 .local/acceptance 内")
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    manifest = snapshot(root)
    save(output / "source.json", manifest)
    report = {"schema_version": 1, "scope": "frontend_engineering_not_full_product_acceptance", "status": "running",
              "source_root": str(root), "source_sha256": manifest["source_sha256"],
              "commit": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip(),
              "clean_commit": not subprocess.check_output(["git", "status", "--porcelain"], cwd=root, text=True).strip(),
              "started_at": datetime.datetime.now(datetime.timezone.utc).isoformat(), "max_workers": max_workers, "steps": []}
    evidence = output / "frontend.json"
    save(evidence, report)
    tool_tests = [str(p.relative_to(root)) for p in sorted((root / "web/scripts").glob("*.test.mjs"))]
    phases = [
        # 类型检查和构建先行。它们与用例同时执行会争用处理器，使单个用例误报超时。
        [("tool-tests", ["node", "--test", "--test-reporter=tap", *tool_tests], 120),
         ("typecheck", ["pnpm", "--dir", "web", "-r", "--filter", "./platform", "--filter", "./collector", "run", "typecheck"], 300),
         ("typecheck-tests", ["pnpm", "--dir", "web", "exec", "vue-tsc", "--noEmit", "-p", "tsconfig.tests.json"], 300),
         ("build", ["pnpm", "--dir", "web", "build"], 300)],
        [("coverage", ["pnpm", "--dir", "web", "exec", "vitest", "run", "--coverage", f"--maxWorkers={max_workers}", "--reporter=default", "--reporter=json", "--outputFile=" + str(output / "tests.json"), "--coverage.reportsDirectory=" + str(output / "coverage")], 600)],
    ]

    def execute(step):
        name, command, deadline = step
        started = time.monotonic()
        with (output / (name + ".log")).open("xb") as log:
            result = subprocess.run(command, cwd=root, stdout=log, stderr=subprocess.STDOUT, timeout=deadline)
        return {"name": name, "exit_code": result.returncode, "duration_seconds": round(time.monotonic() - started, 3)}

    try:
        if not tool_tests:
            raise ValueError("前端工具测试目录为空")
        for steps in phases:
            with concurrent.futures.ThreadPoolExecutor(len(steps)) as pool:
                rows = list(pool.map(execute, steps))
            report["steps"].extend(rows)
            save(evidence, report)
            print(json.dumps(rows), flush=True)
            failed = [row["name"] for row in rows if row["exit_code"] != 0]
            if failed:
                raise ValueError("前端检查未通过：" + "、".join(failed))
            verify(root, manifest)
        tool_counts = {key: int(value) for key, value in re.findall(r"^# (tests|pass|fail|cancelled|skipped|todo) (\d+)$", (output / "tool-tests.log").read_text(), re.MULTILINE)}
        if (tool_counts.get("tests", 0) <= 0 or tool_counts.get("tests") != tool_counts.get("pass")
                or any(tool_counts.get(key) != 0 for key in ("fail", "cancelled", "skipped", "todo"))):
            raise ValueError("存在未通过或未执行的前端工具用例")
        tests = json.loads((output / "tests.json").read_text())
        if (not tests.get("success") or type(tests.get("numPassedTests")) is not int or tests["numPassedTests"] <= 0
                or tests.get("numFailedTests") != 0 or tests.get("numPendingTests") != 0 or tests.get("numTodoTests", 0) != 0
                or tests.get("numTotalTests") != tests["numPassedTests"]):
            raise ValueError("存在未通过或未执行的前端用例")
        coverage = json.loads((output / "coverage/coverage-summary.json").read_text())
        percentages = web_coverage(coverage, str(root), root)
        report.update(status="passed", tests=tests["numPassedTests"], tool_tests=tool_counts["tests"], test_files=len(tests["testResults"]), coverage=percentages)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        report.update(status="failed", reason=str(error) if isinstance(error, ValueError) else type(error).__name__)
    finally:
        report["finished_at"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
        report["evidence"] = [{"path": p.relative_to(output).as_posix(), "sha256": hashlib.sha256(p.read_bytes()).hexdigest()}
                              for p in sorted(output.rglob("*")) if p.is_file() and p != evidence]
        save(evidence, report)
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=pathlib.Path, required=True)
    parser.add_argument("--max-workers", type=int, choices=range(1, MAX_WORKERS + 1), default=1, help=f"按执行主机资源配置 1–{MAX_WORKERS} 个测试进程，不改变超时、覆盖率或用例范围")
    args = parser.parse_args()
    result = qualify(args.output, max_workers=args.max_workers)
    # 当前轮次已结束才清理旧材料；清理状态独立报告，不能改变测试通过或失败的事实。
    from cleanup_acceptance import cleanup_local
    try:
        cleanup_report, _ = cleanup_local(ROOT, apply=True, keep=[args.output])
        print("验收清理记录：" + str(cleanup_report), file=sys.stderr)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print("验收清理待完成：" + type(error).__name__, file=sys.stderr)
    print(json.dumps({key: result[key] for key in ("status", "source_sha256", "scope")}, ensure_ascii=False))
    return 0 if result["status"] == "passed" else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print("前端验收启动失败：" + (str(error) if isinstance(error, ValueError) else type(error).__name__), file=sys.stderr)
        raise SystemExit(1)
