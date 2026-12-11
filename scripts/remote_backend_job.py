"""在项目专用主机上持久运行后端验收，并把同一作业的回执交还给客户端。"""
import fcntl
import hashlib
import json
import os
import pathlib
import re
import secrets
import subprocess
import sys
import tempfile
import time

IDENTITY = ("job_id", "project", "commit", "workspace_sha256", "image_id", "context")
ARTIFACTS = {"baseline": "baseline.json", "capture": "capture/capture.json", "combine": "backend.json"}
TERMINAL = ("passed", "failed")


def atomic_json(path, value):
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False, mode="w") as out:
            tmp = pathlib.Path(out.name)
            json.dump(value, out, ensure_ascii=False, indent=2)
            out.write("\n")
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp, path)
    finally:
        if tmp is not None:
            tmp.unlink(missing_ok=True)


def read(path):
    return json.loads(path.read_bytes())


def ticket_path(statefile):
    return statefile.with_suffix(".backend-job.json")


def make_ticket(state, context, image):
    return {"job_id": secrets.token_hex(16), "host": state["host"], "directory": state["directory"], "project": state["project"],
            "commit": state["commit"], "workspace_sha256": state["workspace_sha256"],
            "image_id": image, "context": context}


def check_identity(ticket, other):
    if any(ticket.get(k) != other.get(k) for k in IDENTITY):
        raise ValueError("回执与本次作业的编号、源码或镜像不一致")


def check_state(ticket, state):
    if any(ticket.get(k) != state.get(k) for k in ("host", "directory", "project", "commit", "workspace_sha256")):
        raise ValueError("待取回的后端作业与状态文件不一致")
    if not re.fullmatch(r"[a-f0-9]{32}", ticket["job_id"]) or not re.fullmatch(r"sha256:[a-f0-9]{64}", ticket["image_id"]):
        raise ValueError("后端作业身份无效")
    if ticket["context"] not in (".", "./source-" + state["workspace_sha256"]):
        raise ValueError("后端作业源码目录不一致")


def request(ssh, state, ticket, action):
    check_state(ticket, state)
    script = pathlib.PurePosixPath(state["directory"], ticket["context"], "scripts", "remote_backend_job.py")
    result = ssh(state["host"], ["python3", "-B", str(script), action, state["directory"], json.dumps(ticket)], stdout=subprocess.PIPE, timeout=30)
    record = json.loads(result.stdout)
    check_identity(ticket, record)
    return record


def follow(ssh, state, statefile, ticket):
    path = ticket_path(statefile)
    old_phase = None
    failures = 0
    while True:
        try:
            # 启动和重读使用同一编号。启动响应在传输中丢失也能接回原作业。
            current = request(ssh, state, ticket, "follow")
        except (OSError, subprocess.TimeoutExpired, subprocess.CalledProcessError) as error:
            if isinstance(error, subprocess.CalledProcessError) and error.returncode != 255:
                raise
            failures += 1
            if failures >= 4:
                raise ValueError(f"连接中断，作业 {ticket['job_id']} 保留在验收机。恢复连接后可重跑原命令。") from error
            time.sleep(5)
            continue
        failures = 0
        phase = (current["status"], current["phase"])
        if phase != old_phase:
            print(f"远程后端作业 {ticket['job_id']}  {phase[1]}  {phase[0]}", flush=True)
            old_phase = phase
        if current["status"] in TERMINAL:
            atomic_json(path, {**ticket, "status": current["status"]})
            if current["status"] == "failed":
                raise ValueError("远程后端作业失败：" + current.get("error", current["phase"]))
            return
        time.sleep(8)


def verify_bundle(reports, ticket):
    receipt = read(reports / "backend-job.json")
    check_identity(ticket, receipt)
    if receipt["status"] not in TERMINAL or receipt["status"] != ticket.get("status"):
        raise ValueError("回传结果缺少本次作业的终态")
    hashes = receipt["artifacts"]
    if not isinstance(hashes, dict) or set(hashes) - ARTIFACTS.keys():
        raise ValueError("回传的阶段清单无效")
    if receipt["status"] == "passed" and set(hashes) != ARTIFACTS.keys():
        raise ValueError("通过回执缺少基线、网卡或覆盖结果")
    for phase, expected in hashes.items():
        data = (reports / ARTIFACTS[phase]).read_bytes()
        validate_artifact(data, ticket)
        if hashlib.sha256(data).hexdigest() != expected:
            raise ValueError("回传的阶段结果与远程作业不一致：" + phase)
    if receipt["status"] == "failed":
        # 只在本地回传暂存区剔除未归属到这次作业的成功结论，原始失败日志仍可核查。
        for phase in ARTIFACTS.keys() - hashes.keys():
            summary = reports / ARTIFACTS[phase]
            if summary.is_file() and read(summary).get("status") == "passed":
                summary.unlink()


def validate_artifact(data, ticket):
    record = json.loads(data)
    if record.get("status") != "passed" or any(record.get(k) != ticket[k] for k in ("commit", "workspace_sha256", "project")):
        raise ValueError("阶段回执的状态、提交或源码不一致")


def verify_candidate(root, ticket):
    source = read(root / "reports/source.json")
    if any(source.get(k) != ticket[k] for k in ("commit", "workspace_sha256", "project")):
        raise ValueError("验收机上的源码与作业不一致")
    image = json.loads(subprocess.check_output(["docker", "image", "inspect", "starbeacon/acceptance:" + ticket["project"]], timeout=30))[0]
    labels = image["Config"]["Labels"]
    if (image["Id"], labels.get("io.starbeacon.acceptance.source"), labels.get("org.opencontainers.image.revision")) != (
        ticket["image_id"], ticket["workspace_sha256"], ticket["commit"]
    ):
        raise ValueError("当前执行镜像与作业不一致")


def baseline_run(args, timeout, reports):
    # 50 分钟是一次观察区间。容器中的单元、集成、基准测试仍各自执行原时限。
    def progress():
        return max((p.stat().st_mtime_ns for p in reports.glob("*.jsonl")), default=0)

    before = progress()
    with subprocess.Popen(args) as process:
        while True:
            try:
                rc = process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                after = progress()
                if after <= before:
                    process.kill()
                    raise
                before = after
                continue
            if rc:
                raise subprocess.CalledProcessError(rc, args)
            return subprocess.CompletedProcess(args, rc)


def finish(root, journal, status, error=""):
    journal.update(status=status, finished_at=time.time())
    if error:
        journal["error"] = error
    atomic_json(root / "reports/backend-job.json", journal)
    atomic_json(root / "backend-job.json", journal)


def execute(root, ticket):
    import remote_acceptance

    journal = read(root / "backend-job.json")
    check_identity(ticket, journal)
    reports = root / "reports"
    cmd = ["docker", "compose", "--env-file", str(root / "dependencies.env"), "-p", ticket["project"], "-f", str(root / "compose.json")]
    state = {"project": ticket["project"], "directory": str(root), "host": ticket["host"]}
    def invoke(phase, arguments, **options):
        journal["phase"] = phase
        atomic_json(root / "backend-job.json", journal)
        if phase in ARTIFACTS:
            verify_candidate(root, ticket)
        if phase == "baseline":
            result = baseline_run(cmd + arguments, options["timeout"], reports)
        else:
            result = subprocess.run(cmd + arguments, check=True, **options)
        if phase in ARTIFACTS:
            raw = (reports / ARTIFACTS[phase]).read_bytes()
            validate_artifact(raw, ticket)
            journal["artifacts"][phase] = hashlib.sha256(raw).hexdigest()
        journal["completed"].append(phase)
        atomic_json(root / "backend-job.json", journal)
        return result

    def compose(phase, arguments, **options):
        try:
            return invoke(phase, arguments, **options)
        except Exception:
            journal.setdefault("failed_phase", phase)
            raise

    try:
        verify_candidate(root, ticket)
        remote_acceptance.run_backend(state, compose_phase=compose, host_call=lambda args, **kwargs: subprocess.run(args, check=True, **kwargs))
        verify_candidate(root, ticket)
        for phase, expected in journal["artifacts"].items():
            if hashlib.sha256((reports / ARTIFACTS[phase]).read_bytes()).hexdigest() != expected:
                raise ValueError("验收期间阶段回执发生变化：" + phase)
        if set(journal["artifacts"]) != ARTIFACTS.keys():
            raise ValueError("缺少后端验收阶段")
    except Exception as error:
        journal["phase"] = journal.get("failed_phase", journal["phase"])
        finish(root, journal, "failed", f"{journal['phase']} {type(error).__name__} {getattr(error, 'returncode', '')}".strip())
        raise
    finish(root, journal, "passed")


def control(root, ticket, action):
    file = root / "backend-job.json"
    with (root / "backend-admission.lock").open("a") as admission:
        fcntl.flock(admission, fcntl.LOCK_EX)
        current = read(file) if file.exists() else None
        if action == "ack":
            check_identity(ticket, current or {})
            if current["status"] not in TERMINAL:
                raise ValueError("运行中的作业不能确认取回")
            atomic_json(file, {**current, "acknowledged": True})
            return current
        if current and current["job_id"] == ticket["job_id"]:
            check_identity(ticket, current)
            if current["status"] in TERMINAL:
                return current
        elif current and not current.get("acknowledged"):
            raise ValueError("本项目已有待执行或待取回的后端作业")
        with (root / "backend-execution.lock").open("a") as guard:
            try:
                fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                if current and current["job_id"] == ticket["job_id"]:
                    return current
                raise ValueError("验收项目正在运行其他作业") from None
            # 后台可能恰在第一次读取和取得执行锁之间写出终态。
            current = read(file) if file.exists() else None
            if current and current["job_id"] == ticket["job_id"] and current["status"] in TERMINAL:
                return current
            if current and current["job_id"] == ticket["job_id"] and current["phase"] != "starting":
                finish(root, current, "failed", "后台进程在取得终态前退出")
                return current
            verify_candidate(root, ticket)
            current = {**{k: ticket[k] for k in IDENTITY}, "status": "running", "phase": "starting",
                       "started_at": time.time(), "artifacts": {}, "completed": []}
            atomic_json(file, current)
            try:
                with (root / "backend-job.log").open("wb") as log:
                    subprocess.Popen([sys.executable, "-B", str(pathlib.Path(__file__).resolve()), "worker", str(root), json.dumps(ticket)],
                                     start_new_session=True, stdin=subprocess.DEVNULL, stdout=log, stderr=log, pass_fds=(guard.fileno(),))
            except OSError as error:
                finish(root, current, "failed", type(error).__name__)
                raise
            return current


def main():
    action, directory, payload = sys.argv[1:]
    root = pathlib.Path(directory)
    ticket = json.loads(payload)
    project = ticket["project"]
    if not re.fullmatch(r"sbacc_[a-f0-9]{16}", project) or str(root) not in (
        "/var/lib/starbeacon-acceptance/" + project, "/tmp/starbeacon-acceptance-" + project
    ) or root.resolve() != root:
        raise ValueError("验收项目目录无效")
    os.umask(0o077)
    if action == "worker":
        execute(root, ticket)
    elif action in ("follow", "ack"):
        print(json.dumps(control(root, ticket, action)))
    else:
        raise ValueError("作业操作无效")


if __name__ == "__main__":
    main()
