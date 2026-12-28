#!/usr/bin/env python3
"""构建并核验 Linux 发行包：平台与采集器各一个全量包，提供旧版本时同时生成增量包。"""
import argparse
import hashlib
import json
import os
import pathlib
import platform
import re
import shutil
import struct
import subprocess
import tempfile
import zipfile

from package_go_dependencies import collect as collect_go_dependencies

ROOT = pathlib.Path(__file__).resolve().parents[1]
ROLES = {"platform": ("starbeacon", "starbeaconctl"), "collector": ("starbeacon-agent",)}
ROLE_LABELS = {"starbeacon": "platform", "starbeacon-agent": "agent", "starbeaconctl": "starbeaconctl"}
GO_VERSION = "1.27.4"
BUILTIN_RULES = "share/rules/builtin.sbrules"
DEPLOYMENT_FILE_LIMIT = 16 * 1024 * 1024
# 发行包内的路径与仓库文件的对应关系。两种产品共用部署脚本和容器沙箱策略。
SHARED_FILES = {
    "install.sh": "deploy/production/install.sh",
    "docs/部署手册.md": "docs/部署手册.md",
    "docs/产品白皮书.md": "docs/产品白皮书.md",
    "docker/bubblewrap-seccomp.json": "deploy/security/bubblewrap-seccomp.json",
    "docker/runner.apparmor": "deploy/security/runner.apparmor",
}
DEPLOYMENT_FILES = {
    "platform": {
        **SHARED_FILES,
        "config/nginx.conf": "deploy/production/platform/nginx.conf",
        "config/nginx-locations.conf": "deploy/production/platform/nginx-locations.conf",
        "config/platform.env": "deploy/production/platform/platform.env",
        "config/ingest.env": "deploy/production/platform/ingest.env",
        "config/worker.env": "deploy/production/platform/worker.env",
        "config/external.env": "deploy/production/platform/external.env",
        "docker/compose.yaml": "deploy/production/platform/docker/compose.yaml",
        "docker/Dockerfile": "deploy/production/platform/docker/Dockerfile",
        "deploy/compose.pki.yaml": "deploy/compose.pki.yaml",
        "deploy/step-ca/probe.tpl": "deploy/step-ca/probe.tpl",
        "scripts/init_step_ca.py": "scripts/init_step_ca.py",
        "share/geoip/ip2region_v4.xdb": "deploy/production/geoip/ip2region_v4.xdb",
        "share/geoip/LICENSE.md": "deploy/production/geoip/LICENSE.md",
        "share/geoip/README.md": "deploy/production/geoip/README.md",
        **{f"systemd/{name}": f"deploy/production/platform/{name}" for name in (
            "starbeacon-platform.service", "starbeacon-ingest.service", "starbeacon-worker.service",
            "starbeacon-platform-upgrade.service", "starbeacon-platform-upgrade.path",
            "starbeacon-platform-certs.service", "starbeacon-platform-certs.timer")},
    },
    "collector": {
        **SHARED_FILES,
        "config/nginx.conf": "deploy/production/collector/nginx.conf",
        "config/nginx-locations.conf": "deploy/production/collector/nginx-locations.conf",
        "config/collector.env": "deploy/production/collector/collector.env",
        "config/bwrap": "deploy/production/collector/bwrap",
        "config/nftables.conf": "deploy/gateway/nftables.conf",
        "docker/compose.yaml": "deploy/production/collector/docker/compose.yaml",
        "docker/Dockerfile": "deploy/production/collector/docker/Dockerfile",
        "docker/oisf.asc": "deploy/production/collector/docker/oisf.asc",
        **{f"systemd/{name}": f"deploy/production/collector/{name}" for name in (
            "starbeacon-collector.service", "starbeacon-mirror@.service", "starbeacon-nic.service", "starbeacon-nic.path",
            "starbeacon-collector-upgrade.service", "starbeacon-collector-upgrade.path",
            "starbeacon-collector-certs.service", "starbeacon-collector-certs.timer")},
    },
}


def executable(name):
    """与 internal/upgrade 的判定一致：bin 下没有后缀的程序、脚本和沙箱包装。"""
    path = pathlib.PurePosixPath(name)
    return path.parent.as_posix() == "bin" and path.suffix == "" or path.suffix == ".sh" or name == "config/bwrap"


def package_name(bundle, version, arch, base=None):
    return f"starbeacon-{bundle}-{version}-linux-{arch}.zip" if base is None else f"starbeacon-{bundle}-{version}-from-{base}-linux-{arch}.update.zip"

def run(arguments, **kwargs):
    return subprocess.check_output(arguments, text=True, cwd=ROOT, **kwargs).strip()

def stream_digest(stream):
    # Linux 构建环境可使用 Python 3.9；固定读取预算也适用于大体积 ZIP。
    checksum = hashlib.sha256()
    for block in iter(lambda: stream.read(1024 * 1024), b""):
        checksum.update(block)
    return checksum.hexdigest()

def digest(path):
    with pathlib.Path(path).open("rb") as file:
        return stream_digest(file)

def frontend_licenses(content):
    if not 0 < len(content) <= 4 * 1024 * 1024:
        raise ValueError("前端许可目录体积无效")
    records = json.loads(content.decode("utf-8"))
    if not isinstance(records, list) or not 1 <= len(records) <= 1000:
        raise ValueError("前端许可目录必须包含有界的依赖版本")
    seen = set()
    for record in records:
        if (not isinstance(record, dict) or any(not isinstance(record.get(key), str) or not record[key].strip() for key in ("name", "version", "identifier", "text"))
            or record["identifier"].upper() in ("UNKNOWN", "UNLICENSED") or len(record["text"].encode("utf-8")) > 1024 * 1024
            or record.get("sha256") != hashlib.sha256(record["text"].encode("utf-8")).hexdigest()):
            raise ValueError("前端依赖许可身份、原文或摘要无效")
        key = (record["name"], record["version"])
        if key in seen:
            raise ValueError("前端许可目录包含重复依赖版本")
        seen.add(key)
    return len(records)

def elf_arch(path):
    with pathlib.Path(path).open("rb") as file:
        header = file.read(20)
    if len(header) < 20 or header[:4] != b"\x7fELF" or header[4:6] != b"\x02\x01":
        raise ValueError("发布文件必须为 64 位小端 Linux ELF")
    return {62: "amd64", 183: "arm64"}.get(struct.unpack("<H", header[18:20])[0])

def package(version, commit, arch, web_root, output, epoch, commit_file, licenses_tool="go-licenses", sbom_tool="cyclonedx-gomod", sign_key=None, previous=None, builtin_rules=None):
    if platform.system() != "Linux" or {"x86_64": "amd64", "aarch64": "arm64"}.get(platform.machine()) != arch:
        raise ValueError("程序必须在相同架构的 Linux 环境中完成启动核验")
    if not re.fullmatch(r"v\d+\.\d+\.\d+(?:-[A-Za-z0-9]+(?:[.-][A-Za-z0-9]+)*)?", version) or not re.fullmatch(r"[a-f0-9]{40}", commit):
        raise ValueError("版本必须为 v 开头的语义版本，提交必须为完整 SHA")
    environment = dict(os.environ, GOTOOLCHAIN="local", GOOS="linux", GOARCH=arch, CGO_ENABLED="0", GOWORK="off", GOFLAGS="", GOPROXY="off")
    if run(["go", "version"], env=environment).split()[2] != "go" + GO_VERSION:
        raise ValueError("Go 工具链与版本锁定不一致")
    project_license = ROOT / "LICENSE"
    if project_license.is_symlink() or not project_license.is_file() or not 0 < project_license.stat().st_size <= 1024 * 1024:
        raise ValueError("项目许可文本不存在、类型无效或体积超限")
    if not project_license.read_text(encoding="utf-8").strip():
        raise ValueError("项目许可文本不能为空")
    run(["go", "mod", "verify"], env=environment)
    output.mkdir(parents=True, exist_ok=True)
    if any(output.glob("starbeacon-*.zip")):
        raise ValueError("输出目录已有发行包，禁止隐式覆盖")
    if builtin_rules and not sign_key:
        raise ValueError("附带内置规则时必须提供发布私钥，平台用同一发布者的公钥核对来源")
    rules_key = run(["go", "run", "./cmd/starbeaconctl", "rules", "content-key", "--key", str(sign_key)], env=environment) if sign_key else ""
    if rules_key and not re.fullmatch(r"[a-f0-9]{64}", rules_key):
        raise ValueError("内置规则的正文密钥无效")
    produced = []
    with tempfile.TemporaryDirectory(prefix="starbeacon-package-") as scratch:
        work = pathlib.Path(scratch)
        sealer, schema = work / "sealer", "0"
        for bundle, roles in ROLES.items():
            source = work / ("starbeacon-" + bundle)
            binaries = source / "bin"
            binaries.mkdir(parents=True)
            metadata = {"schema_version": 1, "version": version, "commit": commit, "os": "linux", "arch": arch, "go": GO_VERSION, "binaries": {}}
            shutil.copyfile(project_license, source / "LICENSE")
            metadata["project_license"] = {"path": "LICENSE", "sha256": digest(source / "LICENSE")}
            for role in roles:
                binary = binaries / role
                flags = f"-s -w -buildid= -X github.com/kkx600/StarBeacon/internal/buildinfo.Version={version} -X github.com/kkx600/StarBeacon/internal/buildinfo.Commit={commit}"
                if rules_key and role == "starbeacon":
                    # 内置规则文件只有同一发布者构建的平台能读取。使用 -trimpath 时构建信息不记录链接参数。
                    flags += f" -X github.com/kkx600/StarBeacon/internal/buildinfo.RulesKey={rules_key}"
                run(["go", "build", "-trimpath", "-ldflags", flags, "-o", str(binary), "./cmd/" + role], env=environment)
                if elf_arch(binary) != arch:
                    raise ValueError("构建架构不一致")
                build_info = run(["go", "version", "-m", str(binary)], env=environment)
                build_info = role + ": " + build_info.splitlines()[0].rsplit(": ", 1)[-1] + "\n" + "\n".join(build_info.splitlines()[1:])
                (binaries / (role + ".buildinfo.txt")).write_text(build_info + "\n")
                if run([str(binary), "--version"], timeout=10) != f"StarBeacon {ROLE_LABELS[role]} {version} ({commit})":
                    raise ValueError("程序版本回读不一致")
                metadata["binaries"][role] = {"sha256": digest(binary), "size": binary.stat().st_size, "version_check": "passed"}
            if bundle == "platform":
                # 封装和差分使用刚构建出的管理程序，与主机上核对升级包的是同一份代码。
                shutil.copyfile(binaries / "starbeaconctl", sealer)
                sealer.chmod(0o755)
                schema = run([str(sealer), "schema"], timeout=10)
            resolved_tools = [shutil.which(tool) for tool in (licenses_tool, sbom_tool)]
            if not all(resolved_tools):
                raise ValueError("缺少锁定版本的 Go 许可或 SBOM 工具")
            metadata["go_dependencies"] = collect_go_dependencies(ROOT, source, roles, metadata, environment, *resolved_tools, output / "dependency-diagnostics" / bundle, commit_file)
            web = web_root / ("platform" if bundle == "platform" else "collector") / "dist"
            if not (web / "index.html").is_file():
                raise ValueError("缺少前端生产构建")
            if any(path.is_symlink() for path in web.rglob("*")):
                raise ValueError("前端构建不能包含符号链接")
            shutil.copytree(web, source / "www")
            license_path = source / "www/third-party-licenses.json"
            license_count = frontend_licenses(license_path.read_bytes())
            metadata["frontend_licenses"] = {"path": "www/third-party-licenses.json", "sha256": digest(license_path), "count": license_count}
            deployment = {}
            for name, relative in DEPLOYMENT_FILES[bundle].items():
                origin = ROOT / relative
                if origin.is_symlink() or not origin.is_file() or not 0 < origin.stat().st_size <= DEPLOYMENT_FILE_LIMIT:
                    raise ValueError(f"生产部署文件缺失或无效：{relative}")
                target = source / name
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(origin, target)
                deployment[name] = digest(target)
            if bundle == "platform" and builtin_rules:
                run([str(sealer), "rules", "inspect", "--file", str(builtin_rules), "--key", str(sign_key)], timeout=30)
                target = source / BUILTIN_RULES
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(builtin_rules, target)
                metadata["builtin_rules"] = {"path": BUILTIN_RULES, "sha256": digest(target)}
            metadata["deployment"] = deployment
            (source / "manifest.json").write_text(json.dumps(metadata, ensure_ascii=False, indent=2) + "\n")
            (source / "README.md").write_text(f"# 星烽 StarBeacon {'主控平台' if bundle == 'platform' else '采集器'}\n\n版本 {version}，Linux {arch}。\n\n以 root 运行 `./install.sh`，按菜单安装、升级、回退、备份和诊断，支持 Docker 与裸机两种方式。安装前先看[部署手册](docs/部署手册.md)，功能说明见[产品白皮书](docs/产品白皮书.md)。\n\n`release.json` 是全部文件的清单，`release.sig` 是清单的签名，升级时逐个核对。`manifest.json` 记录来源与构建信息。`LICENSE`、`dependencies/` 与 `www/third-party-licenses.json` 提供许可原文，`*.cdx.json` 是 CycloneDX 软件物料清单。\n")
            name = package_name(bundle, version, arch)
            target = output / name
            run([str(sealer), "upgrade", "seal", "--dir", str(source), "--product", bundle, "--version", version, "--commit", commit, "--arch", arch,
                 "--built", str(epoch), "--schema", schema if bundle == "platform" else "0", "--output", str(target)] + (["--key", str(sign_key)] if sign_key else []), timeout=300)
            produced.append({"name": name, "kind": "full", "sha256": digest(target), "size": target.stat().st_size})
            for old in sorted(previous.glob(f"starbeacon-{bundle}-v*-linux-{arch}.zip")) if previous else ():
                base = old.name[len(f"starbeacon-{bundle}-"):-len(f"-linux-{arch}.zip")]
                if not has_release_manifest(old):
                    print(f"跳过 {old.name}：旧格式的发行包不支持增量升级", flush=True)
                    continue
                update = output / package_name(bundle, version, arch, base)
                run([str(sealer), "upgrade", "delta", "--from", str(old), "--to", str(target), "--output", str(update)] + (["--key", str(sign_key)] if sign_key else []), timeout=900)
                produced.append({"name": update.name, "kind": "update", "base": base, "sha256": digest(update), "size": update.stat().st_size})
    (output / "checksums.json").write_text(json.dumps({"commit": commit, "version": version, "archives": produced}, indent=2) + "\n")
    return produced

def has_release_manifest(path):
    with zipfile.ZipFile(path) as archive:
        return any(name.count("/") == 1 and name.endswith("/release.json") for name in archive.namelist())

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--arch", choices=("amd64", "arm64"), default="amd64")
    parser.add_argument("--web-root", type=pathlib.Path, required=True)
    parser.add_argument("--output", type=pathlib.Path, required=True)
    parser.add_argument("--epoch", type=int, required=True)
    parser.add_argument("--sign-key", type=pathlib.Path, help="发布私钥，由 starbeaconctl upgrade keys 生成；不提供时发行包没有签名")
    parser.add_argument("--previous", type=pathlib.Path, help="存放旧版本全量包的目录，为其中每个版本生成增量包")
    parser.add_argument("--builtin-rules", type=pathlib.Path, help="随平台提供的内置规则文件，由 starbeaconctl rules pack 生成")
    parser.add_argument("--source-commit-file", type=pathlib.Path, required=True, help="git cat-file commit 输出的真实提交对象")
    parser.add_argument("--go-licenses", default="go-licenses")
    parser.add_argument("--cyclonedx-gomod", default="cyclonedx-gomod")
    args = parser.parse_args()
    try:
        result = package(args.version, args.commit, args.arch, args.web_root.resolve(), args.output.resolve(), args.epoch, args.source_commit_file.resolve(), args.go_licenses, args.cyclonedx_gomod, args.sign_key, args.previous, args.builtin_rules)
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Linux 发布包构建失败：{error}\n")
    print(json.dumps(result, ensure_ascii=False, indent=2))

if __name__ == "__main__":
    main()
