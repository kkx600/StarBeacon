"""把集成用例分给互相隔离的通道并行执行，拒绝遗漏、重复和跳过。"""
import collections
import hashlib
import json
import os
import pathlib
import re
import shutil
import time

INSTRUMENTATION_WARNING = "warning: no packages being tested depend on matches for pattern ./cmd/..."
STRATEGY = "isolated_lanes_v1"
PACKAGE = "github.com/kkx600/StarBeacon/tests/integration"
TESTS_PER_GROUP = 6
GROUP_TIMEOUT = 1200
# 单项超过 30 秒的用例各自成组并最先领取，避免收尾时只剩一条通道在运行。名称失效只影响快慢。
SLOW = (
    "TestProbePKIRealStepCAEnrollmentAutomaticRenewalAndLiveRevocation",
    "TestRuleRolloutTwoNativeProbesMTLSAndRealObservation",
    "TestGatewayObservationFollowUpDeviceAndNotification",
    "TestNativePlatformManagementIsolationCASAuditSampleRecoveryAndLogout",
    "TestLargeRulePackageReachesNativeEngine",
    "TestPluginStarlarkReservedCapabilityTrials",
    "TestQualifiedRuleReleaseNativeMTLSPersistenceAndAtomicFailure",
    "TestReportPlansDurableCalendarRecoveryOwnershipAndModelBudget",
    "TestPasswordManagementHTTPChangeResetAndSessionRevocation",
    "TestIncidentRiskScopedEvidenceCutoffAndReceipt",
    "TestResponseHTTPProtocolNativeTTLActuallyExpires",
)


def split_tests(names):
    slow = [name for name in SLOW if name in names]
    rest = [name for name in names if name not in slow]
    count = -(-len(rest) // TESTS_PER_GROUP)
    return [[name] for name in slow] + [rest[i::count] for i in range(count)]


def events(path):
    rows = []
    for line in path.read_text().splitlines():
        # main 包由独立 CLI 流程采集覆盖；Go 的未导入提示不是跳过测试。
        if line == INSTRUMENTATION_WARNING:
            continue
        if line.strip() and not line.startswith("{"):
            raise ValueError("Go 执行记录包含非 JSON 内容")
        if line.startswith("{"):
            row = json.loads(line)
            if not isinstance(row, dict):
                raise ValueError("Go 执行记录格式无效")
            rows.append(row)
    return rows


def inventory(path):
    names = []
    for row in events(path):
        if row.get("Action") in ("fail", "skip"):
            raise ValueError("Go 用例清单生成失败")
        output = row.get("Output", "")
        if not isinstance(output, str):
            raise ValueError("Go 用例清单输出格式无效")
        value = output.strip()
        if value.startswith(("Test", "Example", "Fuzz")) and value.isidentifier():
            names.append(value)
    if not names or len(names) != len(set(names)):
        raise ValueError("Go 用例清单为空或重复")
    return sorted(names)


def verify_group(path, names):
    started, passed = collections.Counter(), collections.Counter()
    for row in events(path):
        if row.get("Action") in ("fail", "skip"):
            raise ValueError("集成执行含失败或跳过")
        name = row.get("Test")
        if isinstance(name, str) and "/" not in name:
            if row.get("Action") == "run":
                started[name] += 1
            if row.get("Action") == "pass":
                passed[name] += 1
    expected = collections.Counter(names)
    if started != expected or passed != expected:
        raise ValueError("集成执行存在遗漏、重复或未完成的用例")


def publish(path, value):
    """通道之间只读取写完的文件。"""
    pending = path.with_name(path.name + ".tmp")
    pending.write_text(json.dumps(value, ensure_ascii=False))
    pending.replace(path)


def binary_command(directory, *arguments, binary="integration.test"):
    return [str(directory / "bin/test2json"), "-t", "-p", PACKAGE, str(directory / "bin" / binary),
            "-test.paniconexit0=true", "-test.v=test2json", *arguments]


def compile_binaries(directory, environment, execute):
    """只编译一次，各通道和网卡验收直接运行生成的用例程序。"""
    target = directory / "bin"
    compiler = ["go", "test", "-c", "-race", "-coverpkg=./cmd/...,./internal/..."]
    commands = (
        ("go-integration-tool", ["go", "build", "-o", str(target / "test2json"), "cmd/test2json"]),
        ("go-integration-build", [*compiler, "-tags=integration", "-o", str(target / "integration.test"), "./tests/integration"]),
        ("go-capture-build", [*compiler, "-tags=integration,captureintegration", "-o", str(target / "capture.test"), "./tests/integration"]),
    )
    for name, arguments in commands:
        row = execute(arguments, environment, name)
        if row["status"] != "passed":
            break
    return row


def work(directory, environment, execute, lane):
    """逐组领取并执行。某组失败不影响其余各组，一轮即可看到全部问题。"""
    lanes = directory / "lanes"
    groups = json.loads((lanes / "groups.json").read_text())
    for i, names in enumerate(groups, 1):
        try:
            os.close(os.open(lanes / f"{i:02d}.claim", os.O_CREAT | os.O_EXCL | os.O_WRONLY))
        except FileExistsError:
            continue
        name = f"go-integration-{i:02d}"
        counters = lanes / f"coverage-{i:02d}"
        counters.mkdir()
        pattern = "^(" + "|".join(re.escape(value) for value in names) + ")$"
        row = execute(binary_command(directory, f"-test.timeout={GROUP_TIMEOUT}s", "-test.run=" + pattern, "-test.gocoverdir=" + str(counters)),
                      environment, name, timeout=GROUP_TIMEOUT + 60, cwd="tests/integration")
        publish(lanes / f"{i:02d}.json", {**row, "lane": lane, "tests": names, "log": name + ".jsonl"})


def assist(directory, environment, execute, lane, *, interval=1):
    """辅助通道等待主通道发布分组。协作目录被移除表示本轮已经结束。"""
    lanes = directory / "lanes"
    while lanes.is_dir() and not (lanes / "groups.json").exists():
        time.sleep(interval)
    if lanes.is_dir():
        work(directory, environment, execute, lane)


def collect(lanes, count, *, interval=1):
    """等待全部分组交回结果。领取后超过期限仍无结果，按通道中断记为失败。"""
    while True:
        waiting = [i for i in range(1, count + 1) if not (lanes / f"{i:02d}.json").exists()]
        if not waiting:
            return [json.loads((lanes / f"{i:02d}.json").read_text()) for i in range(1, count + 1)]
        for i in waiting:
            if time.time() - (lanes / f"{i:02d}.claim").stat().st_mtime > GROUP_TIMEOUT + 120:
                raise ValueError(f"第 {i} 组没有交回结果，执行通道可能已中断")
        time.sleep(interval)


def format_coverage(directories, output, environment, execute, name):
    """由 Go 合并各进程的二进制计数，避免逐包展开成重复的大文本。"""
    return execute(["go", "tool", "covdata", "textfmt", "-i=" + ",".join(str(path) for path in directories), "-o=" + str(output)], environment, name)


def reset(directory):
    """上一轮的日志和覆盖率不能留在本轮报告中。"""
    for path in directory.glob("go-integration*"):
        path.unlink()


def run(directory, environment, execute):
    started = time.monotonic()
    result = {"name": "go-integration", "status": "failed", "exit_code": 1, "strategy": STRATEGY}
    manifest = {"schema_version": 1, "strategy": STRATEGY, "status": "failed", "tests": [], "groups": []}
    lanes = directory / "lanes"
    try:
        lanes.mkdir(exist_ok=True)
        for path in (lanes / "groups.json", *lanes.glob("[0-9]*")):
            path.unlink(missing_ok=True)
        for path in lanes.glob("coverage-*"):
            shutil.rmtree(path)
        build = compile_binaries(directory, environment, execute)
        listing = build if build["status"] != "passed" else execute(binary_command(directory, "-test.list=^(Test|Example|Fuzz)"), environment, "go-integration-inventory", cwd="tests/integration")
        result["inventory"] = listing
        if listing["status"] != "passed":
            result.update(exit_code=listing["exit_code"], timed_out=listing.get("timed_out", False))
            return result
        names = inventory(directory / "go-integration-inventory.jsonl")
        manifest["tests"] = names
        manifest["inventory_sha256"] = hashlib.sha256("\n".join(names).encode()).hexdigest()
        groups = split_tests(names)
        publish(lanes / "groups.json", groups)
        work(directory, environment, execute, 1)
        manifest["groups"] = collect(lanes, len(groups))
        manifest["lanes"] = [json.loads(path.read_text()) for path in sorted(lanes.glob("lane-*.json"))]
        failed = [group for group in manifest["groups"] if group["status"] != "passed"]
        if failed:
            result.update(exit_code=failed[0]["exit_code"], timed_out=any(group.get("timed_out", False) for group in failed), failed_groups=[group["log"] for group in failed])
            return result
        for group in manifest["groups"]:
            verify_group(directory / group["log"], group["tests"])
        (directory / "go-integration.jsonl").write_bytes(b"".join((directory / g["log"]).read_bytes() for g in manifest["groups"]))
        formatted = format_coverage([lanes / f"coverage-{i:02d}" for i in range(1, len(groups) + 1)], directory / "go-integration.cover", environment, execute, "go-integration-format")
        if formatted["status"] != "passed":
            result.update(exit_code=formatted["exit_code"], reason="集成覆盖率合并失败")
            return result
        manifest["status"] = "passed"
        result.update(status="passed", exit_code=0, test_count=len(names), group_count=len(groups), lane_count=len({g["lane"] for g in manifest["groups"]}), inventory_sha256=manifest["inventory_sha256"])
    except (OSError, ValueError, KeyError, TypeError) as error:
        result["reason"] = str(error) if isinstance(error, ValueError) else type(error).__name__
    finally:
        result["duration_seconds"] = round(time.monotonic() - started, 3)
        (directory / "go-integration-manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n")
    return result


def close(directory):
    shutil.rmtree(directory / "lanes", ignore_errors=True)


def verify(directory: pathlib.Path, result: dict):
    manifest = json.loads((directory / "go-integration-manifest.json").read_text())
    names = inventory(directory / "go-integration-inventory.jsonl")
    expected = hashlib.sha256("\n".join(names).encode()).hexdigest()
    if (manifest.get("schema_version") != 1 or manifest.get("strategy") != STRATEGY or result.get("strategy") != STRATEGY or manifest.get("status") != "passed"
            or manifest.get("tests") != names or manifest.get("inventory_sha256") != expected
            or result.get("inventory_sha256") != expected or result.get("test_count") != len(names)):
        raise ValueError("集成清单与执行结果不一致")
    groups = manifest.get("groups", [])
    expected_groups = split_tests(names)
    if len(groups) != len(expected_groups) or type(result.get("group_count")) is not int or result["group_count"] != len(groups):
        raise ValueError("集成分组存在遗漏")
    for i, (group, subset) in enumerate(zip(groups, expected_groups), 1):
        stem = f"go-integration-{i:02d}"
        if group.get("tests") != subset or group.get("status") != "passed" or type(group.get("exit_code")) is not int or group["exit_code"] != 0 or group.get("log") != stem + ".jsonl":
            raise ValueError("集成分组身份或实际结果不完整")
        verify_group(directory / group["log"], subset)
    if (directory / "go-integration.jsonl").read_bytes() != b"".join((directory / g["log"]).read_bytes() for g in groups):
        raise ValueError("集成原始日志合并不一致")
