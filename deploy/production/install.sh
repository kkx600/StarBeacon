#!/usr/bin/env bash
# 星烽 StarBeacon 部署工具。平台和采集器的发行包使用同一份脚本，不带参数时显示菜单，带参数时直接执行。
set -Eeuo pipefail
umask 022

HERE=$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)
if [ -x "$HERE/bin/starbeaconctl" ]; then
  PRODUCT=platform TITLE=平台 PROGRAM=starbeaconctl
else
  PRODUCT=collector TITLE=采集器 PROGRAM=starbeacon-agent
fi
CONFIG=/etc/starbeacon
ROOT=/opt/starbeacon/$PRODUCT
UPGRADE_CONFIG=$CONFIG/$PRODUCT-upgrade.json
COMPOSE_ENV=$CONFIG/docker/$PRODUCT.env
MANAGER=/usr/local/sbin/starbeacon-$PRODUCT
UNITS=/etc/systemd/system
BACKUPS=/var/backups/starbeacon

MODE='' ADDRESS='' WEB_PORT=443 CONTROL_PORT=29091 INGEST_PORT=29090 DATA='' NETWORKS='' LINKS='' LOCAL='' KIT='' TOKEN=''
REGISTRY='' APT_MIRROR='' GO_PROXY='' ASSUME_YES='' PURGE='' SKIP_BACKUP='' ALLOW_UNSIGNED='' INTERACTIVE='' REFRESH=''

if [ -t 1 ]; then BOLD=$'\e[1m' BLUE=$'\e[34m' GREEN=$'\e[32m' YELLOW=$'\e[33m' RED=$'\e[31m' PLAIN=$'\e[0m'; else BOLD='' BLUE='' GREEN='' YELLOW='' RED='' PLAIN=''; fi
step() { printf '%s==>%s %s\n' "$BLUE" "$PLAIN" "$*"; }
ok() { printf '%s 完成%s %s\n' "$GREEN" "$PLAIN" "$*"; }
warn() { printf '%s 注意%s %s\n' "$YELLOW" "$PLAIN" "$*" >&2; }
die() { printf '%s 失败%s %s\n' "$RED" "$PLAIN" "$*" >&2; exit 1; }
# 输出被 head 等命令提前关闭时不算失败。
report_errors() { trap 'code=$?; [ "$code" = 141 ] || printf "%s 失败%s 第 %s 行的命令没有成功：%s\n" "$RED" "$PLAIN" "$LINENO" "$BASH_COMMAND" >&2' ERR; }
report_errors

usage() {
  cat <<EOF
用法：$0 [命令] [选项]      不带命令时显示菜单

命令
  install                安装
  upgrade 升级包          升级，支持全量包和增量包，失败时自动还原
  rollback               回到上一个版本
  status                 查看版本和服务状态
  start | stop | restart 启动、停止、重启服务
  backup                 备份数据库和配置
  logs [服务]            查看日志
  diagnose               收集诊断信息
  certs                  更换即将到期的服务端证书
  images save|load 文件   导出或导入容器镜像，用于离线安装
EOF
  if [ "$PRODUCT" = platform ]; then cat <<'EOF'
  kit 文件                导出采集器接入文件
  parser 文件             安装数据包解析组件
EOF
  else cat <<'EOF'
  engine                 升级检测引擎，没有正常检测时自动还原
  engine rollback        回到升级前的检测引擎
  engine refresh         自行用 apt 更新 Suricata 之后，刷新配置模板并重启
EOF
  fi
  cat <<'EOF'
  uninstall [--purge]    卸载，加 --purge 时同时删除配置和数据

安装选项
  --mode docker|systemd  部署方式：容器或裸机
  --address 地址         访问地址，多个用逗号分隔，第一个用于页面和探针连接
  --web-port 端口        页面端口，默认 443
  --data 目录            数据目录
  --registry 地址        访问不到 Docker Hub 时使用的镜像站，例如 registry.example.com
  --apt-mirror 地址      构建镜像时使用的 Ubuntu 软件源
  --yes                  不再逐项确认
EOF
  if [ "$PRODUCT" = platform ]; then cat <<'EOF'
  --control-port 端口    探针控制端口，默认 29091
  --ingest-port 端口     事件接入端口，默认 29090
  --links 文件           使用已有的数据库、检索等服务时的连接信息，格式见 config/external.env，没有填写的服务使用随附的容器
  --networks 网段        允许平台访问的内网网段，用于内网模型、通知和情报服务
  --goproxy 地址         构建镜像时使用的 Go 模块代理
EOF
  else cat <<'EOF'
  --kit 文件             平台导出的接入文件
  --token 文件           平台页面“注册与证书”中创建的一次性令牌
EOF
  fi
}

ask() { # 提示 默认值 → REPLY
  local prompt=$1 default=${2:-}
  if [ -z "$INTERACTIVE" ]; then REPLY=$default; return; fi
  read -r -p "$prompt${default:+ [$default]}：" REPLY || true
  REPLY=${REPLY:-$default}
}
confirm() {
  [ -n "$ASSUME_YES" ] && return 0
  [ -t 0 ] || die "需要确认：$1 非交互执行时请加 --yes"
  local answer
  read -r -p "$1 [y/N] " answer
  [[ $answer =~ ^[Yy]$ ]]
}
need_root() { [ "$(id -u)" = 0 ] || die "请使用 root 运行"; }
# 首次安装没有走完时 current 链接可能已经存在，以升级状态中的当前版本为准。
installed() { [ -f "$UPGRADE_CONFIG" ] && [ -L "$ROOT/current" ] && grep -q '^ "current": {' "$ROOT/state.json" 2>/dev/null; }
need_installed() { installed || die "本机还没有安装$TITLE"; }
# 安装中途失败时程序已经撤下，但日志和诊断信息仍然需要能看到。
prepared() { [ -f "$CONFIG/$PRODUCT-deploy.json" ]; }
need_prepared() { prepared || die "本机还没有安装$TITLE"; }
mode_of() { sed -n 's/^ *"mode": *"\([a-z]*\)".*/\1/p' "$CONFIG/$PRODUCT-deploy.json"; }
dependencies() { [ "$PRODUCT" = platform ] && tool deploy containers; } # 在本机运行的依赖容器
bundled() { [ -n "$(dependencies)" ]; }
tree_of() { sed -n 's/^ "tree": "\([a-f0-9]*\)".*/\1/p' "$1/release.json"; } # 全部文件的摘要，与升级方式无关
release_dir() { if [ -L "$ROOT/current" ]; then readlink -f "$ROOT/current"; else echo "$HERE"; fi; }
tool() { "$(release_dir)/bin/$PROGRAM" "$@"; }
set_env() { # 文件 键 值，只在提供了值时写入
  [ -n "$3" ] || return 0
  install -d -m 0755 "$(dirname "$1")"
  touch "$1"; chmod 0600 "$1"
  sed -i "/^$2=/d" "$1"
  printf '%s=%s\n' "$2" "$3" >> "$1"
}
get_env() { sed -n "s/^$1=//p" "$COMPOSE_ENV" 2>/dev/null | tail -1; }

compose() {
  local release arguments
  release=$(release_dir)
  arguments=(--project-name "starbeacon-$PRODUCT" --env-file "$COMPOSE_ENV" --file "$release/docker/compose.yaml")
  [ -f "$CONFIG/docker/compose.override.yaml" ] && arguments+=(--file "$CONFIG/docker/compose.override.yaml")
  SB_RELEASE=$release docker compose "${arguments[@]}" "$@"
}
start_dependencies() { # 可选的 PDF 组件没有镜像时跳过
  local names
  read -r -a names < <(dependencies)
  docker image inspect "$(compose config --images report-pdf | grep gotenberg)" >/dev/null 2>&1 || names=("${names[@]/report-pdf/}")
  # shellcheck disable=SC2046
  compose up --detach "$@" $(printf '%s ' "${names[@]}")
}

services() {
  if [ "$PRODUCT" = collector ]; then echo starbeacon-collector; else echo starbeacon-ingest starbeacon-worker starbeacon-platform; fi
}
containers() { if [ "$PRODUCT" = collector ]; then echo collector web; else echo ingest worker platform web; fi; }

# ---------- 系统软件 ----------
packages() {
  local missing=() name
  for name in "$@"; do dpkg-query -W -f='${Status}' "$name" 2>/dev/null | grep -q 'install ok installed' || missing+=("$name"); done
  [ ${#missing[@]} = 0 ] && return 0
  step "安装系统软件：${missing[*]}"
  DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${missing[@]}" >/dev/null 2>&1 || {
    apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${missing[@]}" >/dev/null
  } || die "没有装上 ${missing[*]}，请检查软件源，离线环境请先自行安装"
}
need_docker() {
  if ! command -v docker >/dev/null || ! docker compose version >/dev/null 2>&1; then
    confirm "本机没有可用的 Docker 和 Compose，从系统软件源安装吗？" || die "请先安装 Docker 24 以上版本和 Compose 插件"
    packages docker.io docker-compose-v2 docker-buildx
  fi
  # 旧的构建方式会把用不到的部分也构建一遍，系统自带的 Docker 需要另装构建插件。
  if ! docker buildx version >/dev/null 2>&1 && dpkg-query -W docker.io >/dev/null 2>&1; then packages docker-buildx; fi
  docker info >/dev/null 2>&1 || die "Docker 没有运行"
}
preflight() {
  [ "$(uname -s)" = Linux ] && [ -d /run/systemd/system ] || die "需要使用 systemd 的 Linux 主机"
  command -v apt-get >/dev/null || warn "已验证的系统是 Ubuntu 24.04，其他系统请先自行安装依赖软件"
  "$HERE/bin/$PROGRAM" --version >/dev/null 2>&1 || die "发行包与本机架构（$(uname -m)）不匹配"
  local memory
  memory=$(awk '/MemTotal/ {print int($2/1024/1024+0.5)}' /proc/meminfo)
  if [ "$PRODUCT" = platform ] && [[ " $LOCAL " = *" elasticsearch "* ]] && [ "$memory" -lt 15 ]; then
    warn "内存 ${memory} GB。平台与依赖服务同机部署建议 16 GB 以上，流量较大时按容量规划配置"
  fi
}
port_free() {
  local port=$1 name=$2
  if ss -H -ltn "sport = :$port" | grep -q .; then die "端口 $port（$name）已被占用：$(ss -H -ltnp "sport = :$port" | head -1 | sed 's/.*users:/users:/')"; fi
}
account() {
  local name=$1
  id "$name" >/dev/null 2>&1 || useradd --system --user-group --no-create-home --shell /usr/sbin/nologin "$name"
}
# 规则检查、重放和数据包解析依赖 bubblewrap。Ubuntu 默认限制非特权命名空间，需要单独放行这一个程序。
allow_sandbox() {
  command -v apparmor_parser >/dev/null && [ -d /sys/kernel/security/apparmor ] || return 0
  if [ "$MODE" = docker ]; then
    install -m 0644 "$HERE/docker/runner.apparmor" /etc/apparmor.d/starbeacon_runner
    apparmor_parser -r /etc/apparmor.d/starbeacon_runner
    set_env "$COMPOSE_ENV" SB_APPARMOR starbeacon_runner
    return 0
  fi
  if ! grep -rqs '/usr/bin/bwrap' /etc/apparmor.d --include='*bwrap*'; then
    cat > /etc/apparmor.d/bwrap <<'EOF'
abi <abi/4.0>,
include <tunables/global>
profile bwrap /usr/bin/bwrap flags=(unconfined) {
  userns,
  include if exists <local/bwrap>
}
EOF
    apparmor_parser -r /etc/apparmor.d/bwrap
  fi
  if [ "$PRODUCT" = collector ] && [ -f /etc/apparmor.d/usr.bin.tcpdump ]; then
    local rule='owner /var/lib/starbeacon-collector/capture-filter-*/input/filter.bpf r,'
    touch /etc/apparmor.d/local/usr.bin.tcpdump
    grep -qF "$rule" /etc/apparmor.d/local/usr.bin.tcpdump || echo "$rule" >> /etc/apparmor.d/local/usr.bin.tcpdump
    apparmor_parser -r /etc/apparmor.d/usr.bin.tcpdump
  fi
}

# ---------- 镜像 ----------
image_names() { compose config --images 2>/dev/null | sort -u; }
build_image() { # 镜像名 构建目标
  local arguments=(--tag "$1") registry mirror
  [ -n "${2:-}" ] && arguments+=(--target "$2")
  [ -n "$REFRESH" ] && arguments+=(--no-cache --pull)
  registry=$(get_env SB_REGISTRY)
  [ -n "$registry" ] && arguments+=(--build-arg "SB_REGISTRY=$registry")
  mirror=${APT_MIRROR:-$(get_env SB_APT_MIRROR)}
  [ -n "$mirror" ] && arguments+=(--build-arg "SB_APT_MIRROR=$mirror")
  [ -n "$GO_PROXY" ] && [ "${2:-}" = step-ca ] && arguments+=(--build-arg "SB_GOPROXY=$GO_PROXY")
  step "构建镜像 $1"
  local log; log=$(mktemp)
  DOCKER_BUILDKIT=1 docker build --progress plain "${arguments[@]}" "$(release_dir)/docker" >"$log" 2>&1 || { tail -15 "$log" >&2; rm -f "$log"; die "镜像 $1 构建失败，请检查网络，或在能联网的主机上用 images save 导出后导入"; }
  rm -f "$log"
}
pull_rustfs() { # 镜像名。指定的镜像站没有时依次尝试发布方的其他仓库，下载后改回原来的名称
  local name=$1 registry
  for registry in quay.io ghcr.io; do
    timeout 1800 docker pull --quiet "$registry/rustfs/${name##*/}" >/dev/null 2>&1 && docker tag "$registry/rustfs/${name##*/}" "$name" && return 0
  done
  return 1
}
prepare_images() { # 需要的服务
  local name wanted
  wanted=$(compose config --images "$@" | sort -u)
  for name in $wanted; do
    docker image inspect "$name" >/dev/null 2>&1 && continue
    case $name in
      starbeacon/runtime:*) build_image "$name" runtime ;;
      starbeacon/collector-runtime:*) build_image "$name" ;;
      *) step "下载镜像 $name"
         docker pull --quiet "$name" >/dev/null && continue
         case $name in
           *smallstep/step-ca*) step "没有下载到官方镜像，改为从源码构建"; build_image "$name" step-ca ;;
           *rustfs/rustfs*) step "改从 Quay 和 GitHub 的镜像仓库下载对象存储，约 290 MB"; pull_rustfs "$name" || die "对象存储镜像下载失败，请导入离线镜像" ;;
           *gotenberg*) warn "PDF 组件没有下载成功，暂时不能导出 PDF 报告，之后可以重新执行 start 补装" ;;
           *) die "镜像 $name 下载失败。访问不到 Docker Hub 时用 --registry 指定镜像站，或导入离线镜像" ;;
         esac ;;
    esac
  done
}
images() {
  local action=${1:-} file=${2:-}
  need_root; need_docker
  [ -n "$file" ] || die "请指定镜像文件"
  case $action in
    save)
      [ -f "$COMPOSE_ENV" ] || { set_env "$COMPOSE_ENV" SB_UID 1; set_env "$COMPOSE_ENV" SB_GID 1; set_env "$COMPOSE_ENV" SB_DATA /nonexistent; }
      set_env "$COMPOSE_ENV" SB_REGISTRY "$REGISTRY"
      set_env "$COMPOSE_ENV" SB_APT_MIRROR "$APT_MIRROR"
      local all; mapfile -t all < <(compose config --services)
      prepare_images "${all[@]}"
      step "导出镜像到 $file"
      # shellcheck disable=SC2046
      docker save $(image_names) | gzip -1 > "$file.partial"
      mv "$file.partial" "$file"
      ok "已导出，在目标主机执行 $0 images load 文件；目标主机安装时使用相同的 --registry" ;;
    load) step "导入镜像"; docker load --quiet --input "$file"; ok "镜像已导入" ;;
    *) die "用法：images save|load 文件" ;;
  esac
}

# ---------- 安装 ----------
choose_mode() {
  if [ -z "$MODE" ]; then
    [ -n "$INTERACTIVE" ] && printf '部署方式\n  1) Docker 容器（推荐）\n  2) 裸机，由 systemd 管理\n'
    ask 请选择 1
    case $REPLY in 1 | docker) MODE=docker ;; 2 | systemd) MODE=systemd ;; *) die "请选择 1 或 2" ;; esac
  fi
  [[ $MODE = docker || $MODE = systemd ]] || die "部署方式只能是 docker 或 systemd"
}
choose_address() {
  local guess
  guess=$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' || true)
  if [ -z "$ADDRESS" ]; then
    [ -n "$INTERACTIVE" ] || [ -n "$guess" ] || die "请用 --address 指定访问地址"
    ask "访问地址，IP 或域名，多个用逗号分隔" "$guess"; ADDRESS=$REPLY
  fi
  [ -n "$ADDRESS" ] || die "没有填写访问地址"
}
install_key() {
  # 首次安装时保存发布公钥，以后的升级包都用它核对。没有签名的包只能用本脚本升级。
  if [ -s "$HERE/release.pub" ]; then
    if [ -s "$CONFIG/release.pub" ] && ! cmp -s "$HERE/release.pub" "$CONFIG/release.pub"; then die "发行包的公钥与本机保存的不同，请核对来源"; fi
    install -D -m 0644 "$HERE/release.pub" "$CONFIG/release.pub"
  else
    warn "发行包没有签名，页面升级不可用，以后请用本脚本升级"
    install -D -m 0644 /dev/null "$CONFIG/release.pub"
  fi
}
install_units() {
  local unit names=("$HERE/systemd/starbeacon-$PRODUCT-upgrade.service" "$HERE/systemd/starbeacon-$PRODUCT-upgrade.path" "$HERE/systemd/starbeacon-$PRODUCT-certs.service" "$HERE/systemd/starbeacon-$PRODUCT-certs.timer")
  [ "$PRODUCT" = collector ] && names+=("$HERE/systemd/starbeacon-nic.service" "$HERE/systemd/starbeacon-nic.path")
  if [ "$MODE" = systemd ]; then for unit in $(services); do names+=("$HERE/systemd/$unit.service"); done; fi
  install -m 0644 "${names[@]}" "$UNITS/"
  systemctl daemon-reload
  # 系统自动更新后会重启用到旧库的服务，每次重启都会中断检测。改为由管理员选择时间重启。
  if [ -d /etc/needrestart/conf.d ]; then echo "\$nrconf{override_rc}{qr(^starbeacon-)} = 0;" > /etc/needrestart/conf.d/starbeacon.conf; fi
}
activate() { # 用升级程序完成首次安装，与以后的升级走同一条路径
  systemctl enable --quiet --now "starbeacon-$PRODUCT-upgrade.path" "starbeacon-$PRODUCT-certs.timer"
  systemctl enable --quiet "starbeacon-$PRODUCT-upgrade.service"
  # shellcheck disable=SC2046
  if [ "$MODE" = systemd ]; then systemctl enable --quiet $(services) nginx; fi
  ln -sfn "$ROOT/current/install.sh" "$MANAGER"
  if installed; then
    step "按新的配置重启服务"
    control restart >/dev/null
    return 0
  fi
  local arguments=(upgrade apply --config "$UPGRADE_CONFIG" --package "$HERE" --skip-backup)
  [ -s "$CONFIG/release.pub" ] || arguments+=(--allow-unsigned)
  step "安装程序并启动服务"
  # 上一次安装如果被强行中断，先清理它留下的状态。
  [ ! -f "$ROOT/state.json" ] || "$HERE/bin/$PROGRAM" upgrade recover --config "$UPGRADE_CONFIG" >/dev/null || die "上一次安装留下的状态没有清理成功"
  "$HERE/bin/$PROGRAM" "${arguments[@]}" >/dev/null || die "服务没有正常启动，用 $HERE/install.sh logs 查看原因，处理后重新执行 install"
  # 站点配置引用程序目录中的路径规则，程序就位之后才能启动。
  if [ "$MODE" = systemd ]; then nginx -t -q && systemctl restart nginx; fi
}

# ---------- 已有的依赖服务 ----------
SERVICE_NAMES=(postgres elasticsearch redis nats storage)
service_label() { case $1 in postgres) echo '数据库 PostgreSQL' ;; elasticsearch) echo '检索 Elasticsearch' ;; redis) echo '缓存 Redis' ;; nats) echo '消息队列 NATS' ;; storage) echo '对象存储（S3 兼容）' ;; esac; }
service_keys() { case $1 in postgres) echo 'POSTGRES_|MIGRATION_URL' ;; elasticsearch) echo ES_ ;; redis) echo REDIS_ ;; nats) echo NATS_ ;; storage) echo S3_ ;; esac; }
ask_required() { # 提示 默认值。没有填写时重新询问
  [ -t 0 ] || die "请在终端中填写，或用 --links 提供连接信息"
  while ask "$1" "${2:-}"; [ -z "$REPLY" ]; do warn "这一项必须填写"; done
}
ask_secret() { # 提示 → REPLY，输入内容不显示
  read -r -s -p "$1：" REPLY || true
  printf '\n'
}
link() { [ -z "$2" ] || printf '%s=%s\n' "$1" "$2" >> "$LINKS"; } # 键 值
ask_tls() { # 键。不使用 TLS 时需要明确确认
  ask '连接使用 TLS 吗（y/n）' y
  if [[ ! $REPLY =~ ^[Nn] ]]; then ask_ca; elif accept_plaintext; then link "$1" no; else ask_tls "$1"; fi
}
accept_plaintext() {
  grep -q '^ALLOW_PLAINTEXT=yes' "$LINKS" && return 0
  warn "不使用 TLS 时，账号、密码和业务数据以明文经过网络"
  confirm "确认平台与这项服务之间的网络可信吗？" || { warn "请先为服务启用 TLS，或改用随附的容器"; return 1; }
  link ALLOW_PLAINTEXT yes
}
ask_ca() {
  local file
  ask '签发服务证书的 CA 文件，使用公共证书时留空' ''; file=$REPLY
  [ -n "$file" ] || return 0
  [ -f "$file" ] || { warn "没有找到 $file"; ask_ca; return; }
  local known; known=$(sed -n 's/^DEPENDENCY_CA=//p' "$LINKS")
  [[ ",$known," = *",$file,"* ]] && return 0
  sed -i '/^DEPENDENCY_CA=/d' "$LINKS"; link DEPENDENCY_CA "${known:+$known,}$file"
}
ask_service() { # 服务。填写后立即核对，不通过时可以重新填写
  local name=$1 result
  while true; do
    sed -i -E "/^($(service_keys "$name"))/d" "$LINKS"
    case $name in
      postgres)
        ask_required '地址（主机:端口）'; link POSTGRES_ADDRESS "$REPLY"
        ask '管理账号，用来建立平台的账号和数据库' postgres; link POSTGRES_USER "$REPLY"
        ask_secret 密码; link POSTGRES_PASSWORD "$REPLY"
        ask 数据库名称 starbeacon; link POSTGRES_DATABASE "$REPLY"
        ask_tls POSTGRES_TLS ;;
      elasticsearch)
        while ask_required '地址，多个节点用逗号分隔，例如 https://es-1:9200,https://es-2:9200'; [[ $REPLY = *http://* ]] && ! accept_plaintext; do :; done
        link ES_URL "$REPLY"
        [[ $REPLY = *http://* ]] || ask_ca
        ask '管理账号，用来签发平台的访问凭据' elastic; link ES_USER "$REPLY"
        ask_secret 密码; link ES_PASSWORD "$REPLY" ;;
      redis)
        ask_required '地址（主机:端口）'; link REDIS_ADDRESS "$REPLY"
        ask '账号，使用默认账号时留空' ''; link REDIS_USER "$REPLY"
        ask_secret 密码; link REDIS_PASSWORD "$REPLY"
        ask_tls REDIS_TLS ;;
      nats)
        ask_required '地址，多个节点用逗号分隔，例如 nats-1:4222,nats-2:4222,nats-3:4222'; link NATS_ADDRESS "$REPLY"
        ask 账号 ''; link NATS_USER "$REPLY"
        ask_secret 密码; link NATS_PASSWORD "$REPLY"
        ask_tls NATS_TLS ;;
      storage)
        ask_required '地址（主机:端口）'; link S3_ENDPOINT "$REPLY"
        ask_required 访问密钥; link S3_ACCESS_KEY "$REPLY"
        ask_secret 私有密钥; link S3_SECRET_KEY "$REPLY"
        ask '原包和取证文件的存储桶，没有时自动建立' starbeacon-evidence; link S3_BUCKET "$REPLY"
        ask '审计归档的存储桶，没有时自动建立' starbeacon-audit; link S3_AUDIT_BUCKET "$REPLY"
        ask_tls S3_TLS ;;
    esac
    if result=$("$HERE/bin/$PROGRAM" deploy check --links "$LINKS" --service "$name" 2>&1); then ok "$result"; return 0; fi
    warn "${result#*: }"
    ask '重新填写吗（y/n），选 n 时使用随附的容器' y
    if [[ $REPLY =~ ^[Nn] ]]; then sed -i -E "/^($(service_keys "$name"))/d" "$LINKS"; return 0; fi
  done
}
choose_services() {
  local name
  printf '数据库、检索、缓存、消息队列和对象存储\n  1) 使用随附的容器，全部安装在本机（推荐）\n  2) 使用已有的服务，逐项填写\n'
  ask 请选择 1
  case $REPLY in 1) return 0 ;; 2) ;; *) die "请选择 1 或 2" ;; esac
  # 填写的内容含有管理密码，放在内存文件系统中，安装结束后删除。
  LINKS=$(mktemp -p /run starbeacon-links.XXXXXX); trap 'rm -f "$LINKS"' EXIT
  for name in "${SERVICE_NAMES[@]}"; do
    printf '\n%s%s%s\n  1) 使用随附的容器\n  2) 使用已有的服务\n' "$BOLD" "$(service_label "$name")" "$PLAIN"
    ask 请选择 1
    if [ "$REPLY" = 2 ]; then ask_service "$name"; fi
  done
}
check_services() { # 使用命令行提供的连接信息时，安装前逐项核对
  local name result
  for name in "${SERVICE_NAMES[@]}"; do
    grep -qE "^($(service_keys "$name"))[A-Z_]*=." "$LINKS" || continue
    result=$("$HERE/bin/$PROGRAM" deploy check --links "$LINKS" --service "$name" 2>&1) || die "$(service_label "$name")：${result#*: }"
    ok "$result"
  done
}

install_platform() {
  local own=()
  if [ -n "$LINKS" ]; then
    [ -f "$LINKS" ] || die "没有找到 $LINKS，请复制 $HERE/config/external.env 填写后重试"
    step "核对已有的服务"; check_services
  elif [ -n "$INTERACTIVE" ]; then
    if prepared; then warn "本机已经安装过，已有服务的连接信息需要重新填写"; fi
    choose_services
  fi
  [ -n "$LINKS" ] && own=(--links "$LINKS")
  LOCAL=$("$HERE/bin/$PROGRAM" deploy containers --links "${LINKS:-/dev/null}")
  [ -n "$INTERACTIVE" ] && { ask 页面端口 "$WEB_PORT"; WEB_PORT=$REPLY; }
  if [ -z "$DATA" ]; then ask 数据目录 /var/lib/starbeacon-data; DATA=${REPLY:-/var/lib/starbeacon-data}; fi
  if [ -z "$NETWORKS" ]; then ask "允许平台访问的内网网段，用于内网模型和通知，没有可留空" ''; NETWORKS=$REPLY; fi
  preflight
  # 重新执行时端口可能由上一次安装的服务占用。
  if ! prepared; then port_free "$WEB_PORT" 页面; port_free "$CONTROL_PORT" 探针控制; port_free "$INGEST_PORT" 事件接入; fi
  confirm "将以 $MODE 方式安装$TITLE，访问地址 $ADDRESS，端口 $WEB_PORT，数据目录 $DATA。继续吗？" || exit 0

  local use_docker='' uid gid
  if [ "$MODE" = docker ] || [ -n "$LOCAL" ]; then use_docker=1; need_docker; fi
  packages python3 iproute2
  [ "$MODE" = systemd ] && packages nginx bubblewrap ca-certificates
  account starbeacon-platform
  if [ "$MODE" = systemd ]; then account starbeacon-ingest; account starbeacon-worker; fi
  uid=$(id -u starbeacon-platform); gid=$(id -g starbeacon-platform)
  install -d -m 0755 "$CONFIG" "$DATA"
  install_key
  if [ -n "$use_docker" ]; then
    set_env "$COMPOSE_ENV" SB_REGISTRY "$REGISTRY"
    set_env "$COMPOSE_ENV" SB_APT_MIRROR "$APT_MIRROR"
    set_env "$COMPOSE_ENV" SB_UID "$uid"; set_env "$COMPOSE_ENV" SB_GID "$gid"; set_env "$COMPOSE_ENV" SB_DATA "$DATA"
  fi
  if [ -n "$LOCAL" ]; then
    # 变量文件在这一步之后才会生成，先放空文件供镜像检查使用。
    local name
    for name in elasticsearch/elasticsearch.env rustfs/rustfs.env; do [ -e "$CONFIG/dependencies/$name" ] || install -D -m 0400 /dev/null "$CONFIG/dependencies/$name"; done
    for name in platform ingest worker; do [ -e "$CONFIG/$name.env" ] || install -m 0640 "$HERE/config/$name.env" "$CONFIG/$name.env"; done
    # 数据库不在本机时，备份使用同一镜像中的客户端。
    # shellcheck disable=SC2086
    prepare_images $LOCAL postgres
    if [[ " $LOCAL " = *" step-ca "* ]] && [ ! -d "$CONFIG/probe-pki" ]; then
      step "建立探针证书 CA"
      local log; log=$(mktemp)
      python3 -I "$HERE/scripts/init_step_ca.py" --directory "$CONFIG/probe-pki" --dns localhost,127.0.0.1 --uid 1000 --gid 1000 \
        --platform-uid "$uid" --platform-gid "$gid" --image "$(compose config --images step-ca | grep step-ca | head -1)" >"$log" 2>&1 || { tail -5 "$log" >&2; rm -rf "$log" "$CONFIG/probe-pki"; die "探针证书 CA 没有建立成功"; }
      rm -f "$log"
      # 运行目录要允许 CA 账号进入，根私钥仍只有 root 可读。
      chmod 0711 "$CONFIG/probe-pki"
    fi
    if [[ " $LOCAL " = *" elasticsearch "* ]] && [ "$(sysctl -n vm.max_map_count)" -lt 1048576 ]; then
      echo 'vm.max_map_count = 1048576' > /etc/sysctl.d/60-starbeacon.conf
      sysctl -q -p /etc/sysctl.d/60-starbeacon.conf
    fi
  fi
  [ "$MODE" = docker ] && prepare_images platform web
  step "生成证书、凭据和配置"
  local arguments=(deploy init --product platform --mode "$MODE" --address "$ADDRESS" --web-port "$WEB_PORT" --control-port "$CONTROL_PORT" --ingest-port "$INGEST_PORT"
    --release "$HERE" --data "$DATA" --networks "$NETWORKS" --uid "$uid" --gid "$gid" "${own[@]}")
  "$HERE/bin/starbeaconctl" "${arguments[@]}"
  allow_sandbox
  # 从裸机改为容器方式时，后台处理的数据目录归原来的账号所有。
  [ "$MODE" = docker ] && chown -R "$uid:$gid" /var/lib/starbeacon-worker /var/lib/starbeacon-platform
  if [ -n "$LOCAL" ]; then
    step "启动依赖服务，首次启动需要一两分钟"
    if [[ " $LOCAL " = *" postgres "* ]]; then compose up --detach --wait --wait-timeout 300 postgres >/dev/null 2>&1 || die "数据库没有启动，用 docker logs starbeacon-platform-postgres-1 查看原因"; fi
    start_dependencies >/dev/null 2>&1 || die "依赖服务没有启动，用 docker ps -a 查看状态"
  fi
  step "初始化数据库、检索凭据和存储桶"
  "$HERE/bin/starbeaconctl" deploy connect "${own[@]}"
  install_units
  activate
  SB_MIGRATION_DATABASE_URL=$(cat "$CONFIG/credentials/migration-url") SB_BOOTSTRAP_PASSWORD=$(cat "$CONFIG/credentials/bootstrap-password") \
    tool bootstrap --if-missing --tenant tenant_local --name 安全中心 --username admin
  if [ ! -d /opt/starbeacon/packet-analysis/rootfs ] && [ -n "$use_docker" ] && docker image inspect starbeacon/packet-analysis:4.6.9 >/dev/null 2>&1; then parser starbeacon/packet-analysis:4.6.9; fi
  tool deploy kit --output "$CONFIG/starbeacon-probe.json"
  local url="https://${ADDRESS%%,*}"; [ "$WEB_PORT" = 443 ] || url="$url:$WEB_PORT"
  printf '\n%s平台已安装%s\n  访问地址    %s\n  管理员      admin\n  初始密码    %s\n  接入文件    %s（安装采集器时使用）\n  以后管理    %s\n\n首次登录后请修改密码。页面使用自签名证书，可把 %s 导入浏览器，或换成组织签发的证书。\n' \
    "$BOLD" "$PLAIN" "$url" "$(cat "$CONFIG/credentials/bootstrap-password")" "$CONFIG/starbeacon-probe.json" "$MANAGER" "$CONFIG/tls/deploy-ca.crt"
  [ -d /opt/starbeacon/packet-analysis/rootfs ] || warn "还没有安装数据包解析组件，页面不能在线解析数据包。安装方法见部署手册"
}

install_suricata() {
  if ! command -v suricata >/dev/null; then
    step "添加 OISF 软件源并安装 Suricata"
    install -D -m 0644 "$HERE/docker/oisf.asc" /etc/apt/keyrings/oisf.asc
    # shellcheck disable=SC1091
    echo "deb [signed-by=/etc/apt/keyrings/oisf.asc] https://ppa.launchpadcontent.net/oisf/suricata-8.0/ubuntu $(. /etc/os-release && echo "$VERSION_CODENAME") main" > /etc/apt/sources.list.d/starbeacon-oisf.list
    apt-get update -qq
  fi
  packages suricata tcpdump bubblewrap ethtool iproute2 util-linux nginx ca-certificates
  # 软件包会启动自己的检测进程，采集器管理独立的进程，两者不能同时占用网卡。
  systemctl disable --quiet --now suricata 2>/dev/null || true
}
# 复制检测引擎的配置模板。软件包的配置目录只允许 suricata 组进入，模板中的路径也要指向副本。
copy_engine_template() {
  local file image=''
  install -d -m 0755 "$CONFIG/suricata"
  [ "$MODE" = docker ] && image=$(compose config --images collector | grep collector-runtime | head -1)
  for file in suricata.yaml classification.config reference.config threshold.config; do
    if [ -n "$image" ]; then docker run --rm --network none --entrypoint cat "$image" "/etc/suricata/$file" > "$CONFIG/suricata/$file.new"; else cat "/etc/suricata/$file" > "$CONFIG/suricata/$file.new"; fi
    mv "$CONFIG/suricata/$file.new" "$CONFIG/suricata/$file"
  done
  sed -i "s#^\(classification-file\|reference-config-file\|threshold-file\): .*/#\1: $CONFIG/suricata/#" "$CONFIG/suricata/suricata.yaml"
}
do_engine() {
  need_root; need_installed
  [ "$PRODUCT" = collector ] || die "只有采集器使用检测引擎"
  MODE=$(mode_of)
  case ${1:-} in
    '')
      local before after; before=$(engine_step version)
      step "升级检测引擎，当前为 $before"; tool upgrade engine --config "$UPGRADE_CONFIG" >/dev/null
      after=$(engine_step version)
      if [ "$before" = "$after" ]; then ok "已经是软件源中的最新版本"; else ok "检测引擎已升级到 $after"; fi ;;
    rollback) step "回到升级前的检测引擎"; tool upgrade engine-rollback --config "$UPGRADE_CONFIG" >/dev/null; ok "检测引擎已回到 $(engine_step version)" ;;
    refresh) step "刷新检测引擎的配置模板"; copy_engine_template; control restart ;;
    *) die "engine 只支持 rollback 和 refresh" ;;
  esac
}
# 以下由升级程序逐步调用，服务的停止、启动和还原由升级程序负责。最后一行输出是版本号。
ENGINE_KEEP=$ROOT/engine
engine_version() { sed -n 's/.*ersion \([0-9][0-9.]*[0-9]\).*/\1/p' | head -1; }
image_engine() { docker run --rm --network none --entrypoint suricata "$1" -V | engine_version; }
engine_save() { # 目录。把已安装的软件包重新打包，软件源不再提供旧版本时也能恢复
  rm -rf "$1"; install -d -m 0700 "$1"
  (cd "$1" && dpkg-repack suricata >/dev/null 2>&1) && ls "$1"/suricata_*.deb >/dev/null 2>&1 || die "无法保存当前版本的软件包"
}
engine_unit_off() { systemctl disable --quiet --now suricata 2>/dev/null || true; }
engine_step() {
  need_root; need_installed
  [ "$PRODUCT" = collector ] || die "只有采集器使用检测引擎"
  MODE=$(mode_of)
  local image=''
  [ "$MODE" = docker ] && image=$(compose config --images collector | grep collector-runtime | head -1)
  # 升级服务不能访问管理员的主目录，构建镜像的缓存改放在程序目录。
  [ -w "${HOME:-/root}" ] || { export DOCKER_CONFIG=$ENGINE_KEEP/docker; install -d -m 0700 "$DOCKER_CONFIG"; }
  case "$MODE:$1" in
    docker:version) image_engine "$image" ;;
    docker:prepare)
      REFRESH=1 # 不使用缓存，否则仍是原来的引擎版本
      build_image "$image-next"
      image_engine "$image-next" ;;
    docker:switch)
      docker tag "$image" "$image-previous"
      docker tag "$image-next" "$image"
      docker rmi "$image-next" >/dev/null
      copy_engine_template ;;
    docker:swap)
      docker image inspect "$image-previous" >/dev/null 2>&1 || die "没有保存上一版本的运行镜像"
      docker tag "$image" "$image-swap"
      docker tag "$image-previous" "$image"
      docker tag "$image-swap" "$image-previous"
      docker rmi "$image-swap" >/dev/null
      copy_engine_template ;;
    systemd:version) suricata -V | engine_version ;;
    systemd:prepare)
      packages dpkg-repack
      apt-get update -qq || die "无法读取软件源，请检查网络"
      apt-get install -y -qq --only-upgrade --download-only suricata >/dev/null
      apt-cache policy suricata | sed -n 's/^ *Candidate: \([0-9]*:\)\{0,1\}\([0-9][0-9.]*[0-9]\).*/\2/p' ;;
    systemd:switch)
      dpkg --configure -a >/dev/null
      engine_save "$ENGINE_KEEP"
      apt-get install -y -qq --only-upgrade -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold suricata >/dev/null
      engine_unit_off
      copy_engine_template ;;
    systemd:swap)
      dpkg --configure -a >/dev/null 2>&1 || true
      ls "$ENGINE_KEEP"/suricata_*.deb >/dev/null 2>&1 || die "没有保存上一版本的软件包"
      # 当前版本已经损坏时保存不了，仍然恢复上一版本。
      (engine_save "$ENGINE_KEEP.swap") || rm -rf "$ENGINE_KEEP.swap"
      dpkg --install --force-confdef --force-confold "$ENGINE_KEEP"/suricata_*.deb >/dev/null 2>&1 || die "上一版本的软件包无法安装"
      rm -rf "$ENGINE_KEEP"; [ ! -d "$ENGINE_KEEP.swap" ] || mv "$ENGINE_KEEP.swap" "$ENGINE_KEEP"
      engine_unit_off
      copy_engine_template ;;
    *) die "未知的步骤 $1" ;;
  esac
}
install_collector() {
  if [ -z "$KIT" ]; then ask "平台导出的接入文件" ./starbeacon-probe.json; KIT=$REPLY; fi
  [ -f "$KIT" ] || die "没有找到接入文件 $KIT。在平台主机执行 starbeacon-platform kit 文件 导出"
  if [ -z "$TOKEN" ] && [ -n "$INTERACTIVE" ]; then
    printf '在平台的“探针管理 > 探针 > 注册与证书”创建一次性令牌\n'
    read -r -s -p "粘贴令牌：" REPLY; echo
    [ -n "$REPLY" ] || die "没有填写令牌"
    install -d -m 0700 /run/starbeacon-enroll
    (umask 077; printf '%s\n' "$REPLY" > /run/starbeacon-enroll/token); TOKEN=/run/starbeacon-enroll/token
  fi
  [ -f "$TOKEN" ] || die "请用 --token 指定注册令牌文件"
  [ -n "$INTERACTIVE" ] && { ask 本机管理页面端口 "$WEB_PORT"; WEB_PORT=$REPLY; }
  DATA=${DATA:-/var/lib/starbeacon-collector}
  preflight
  prepared || port_free "$WEB_PORT" 管理页面
  confirm "将以 $MODE 方式安装$TITLE，管理地址 $ADDRESS，端口 $WEB_PORT。继续吗？" || exit 0

  account starbeacon-collector
  local uid gid state=/var/lib/starbeacon-collector
  uid=$(id -u starbeacon-collector); gid=$(id -g starbeacon-collector)
  install -d -m 0755 "$CONFIG" "$CONFIG/suricata"
  # 数据放在其他磁盘时，用挂载绑定到固定路径，程序和升级不需要关心实际位置。
  if [ "$DATA" != "$state" ]; then
    install -d -m 0700 -o "$uid" -g "$gid" "$DATA" "$state"
    grep -q " $state none bind" /etc/fstab || echo "$DATA $state none bind 0 0" >> /etc/fstab
    mountpoint -q "$state" || mount "$state"
  fi
  install_key
  if [ "$MODE" = systemd ]; then
    install_suricata
  else
    need_docker
    packages ethtool iproute2
    set_env "$COMPOSE_ENV" SB_REGISTRY "$REGISTRY"
    set_env "$COMPOSE_ENV" SB_APT_MIRROR "$APT_MIRROR"
    set_env "$COMPOSE_ENV" SB_UID "$uid"; set_env "$COMPOSE_ENV" SB_GID "$gid"; set_env "$COMPOSE_ENV" SB_DATA "$state"
    [ -e "$CONFIG/collector.env" ] || install -m 0640 "$HERE/config/collector.env" "$CONFIG/collector.env"
    prepare_images collector web
  fi
  copy_engine_template
  step "生成证书、凭据和配置"
  "$HERE/bin/starbeacon-agent" deploy init --product collector --mode "$MODE" --address "$ADDRESS" --web-port "$WEB_PORT" --release "$HERE" --data "$state" \
    --uid "$uid" --gid "$gid" --kit "$KIT" --token-file "$TOKEN"
  allow_sandbox
  if [ ! -s "$state/identity/identity.pem" ]; then
    step "向平台注册"
    install -d -m 0700 -o "$uid" -g "$gid" /run/starbeacon-enroll
    [ "$TOKEN" -ef /run/starbeacon-enroll/token ] || install -m 0600 "$TOKEN" /run/starbeacon-enroll/token
    chown "$uid:$gid" /run/starbeacon-enroll/token
    # 私钥由采集器账号生成并持有，不经过 root。
    local status=0
    setpriv --reuid "$uid" --regid "$gid" --clear-groups "$(executable_copy)" deploy enroll --token-file /run/starbeacon-enroll/token || status=$?
    rm -rf /run/starbeacon-enroll "$ROOT/.enroll"
    [ "$status" = 0 ] || die "注册没有成功。请确认平台地址可以访问、令牌没有过期，创建新的令牌后重试"
  fi
  install_units
  systemctl enable --quiet --now starbeacon-nic.path starbeacon-nic.service
  activate
  local url="https://${ADDRESS%%,*}"; [ "$WEB_PORT" = 443 ] || url="$url:$WEB_PORT"
  printf '\n%s采集器已安装%s\n  管理页面    %s，也可以在平台的探针页面直接打开\n  管理密码    %s\n  以后管理    %s\n\n下一步：在管理页面的“网卡列表”设置镜像网卡，再选择要采集的网卡。\n' \
    "$BOLD" "$PLAIN" "$url" "$(cat "$CONFIG/credentials/local-password")" "$MANAGER"
}
executable_copy() {
  # 安装包可能解压在 /root 等其他账号不能进入的目录。
  install -d -m 0755 "$ROOT" "$ROOT/.enroll"
  install -m 0755 "$HERE/bin/starbeacon-agent" "$ROOT/.enroll/agent"
  echo "$ROOT/.enroll/agent"
}

do_install() {
  need_root
  [ -f "$HERE/release.json" ] || die "请在解压后的发行包目录中运行"
  # 同一版本可以重复执行，用来修改访问地址、端口等安装时的选择。
  if installed && [ "$(tree_of "$HERE")" != "$(tree_of "$ROOT/current")" ]; then die "$TITLE已经安装其他版本。升级请执行 $MANAGER upgrade 升级包"; fi
  # 卸载时程序目录已经删除，保留下来的配置可以改用另一种方式。
  if prepared && [ -d "$ROOT" ]; then
    if [ -n "$MODE" ] && [ "$MODE" != "$(mode_of)" ]; then die "已经以 $(mode_of) 方式部署，改换方式前请先卸载，配置和数据会保留"; fi
    MODE=$(mode_of)
  fi
  choose_mode; choose_address
  "install_$PRODUCT"
}

# ---------- 维护 ----------
do_upgrade() {
  need_root; need_installed
  local file=${1:-}
  if [ -z "$file" ]; then ask "升级包路径" ''; file=$REPLY; fi
  [ -f "$file" ] || die "没有找到升级包 $file"
  local key=()
  [ -s "$CONFIG/release.pub" ] && [ -z "$ALLOW_UNSIGNED" ] && key=(--key "$CONFIG/release.pub")
  local summary; summary=$(tool upgrade inspect --package "$file" "${key[@]}") || die "升级包不能使用"
  printf '%s\n' "$summary" | sed -n 's/^ *"\(kind\|version\|base_version\|arch\|built_at\|changed\)": *"\{0,1\}\([^",]*\)"\{0,1\},\{0,1\}$/  \1  \2/p' \
    | sed 's/kind  full/类型      全量包/; s/kind  update/类型      增量包/; s/base_version/适用版本/; s/version/目标版本/; s/arch/架构    /; s/built_at/构建时间/; s/changed/变化文件/' | grep -v '变化文件  0'
  confirm "服务会中断一到几分钟，失败时自动还原。开始升级吗？" || exit 0
  local arguments=(upgrade apply --config "$UPGRADE_CONFIG" --package "$(readlink -f "$file")")
  [ -n "$SKIP_BACKUP" ] && arguments+=(--skip-backup)
  [ ${#key[@]} = 0 ] && arguments+=(--allow-unsigned)
  step "升级中，请不要关闭主机"
  # 程序已经说明原因和是否还原，这里不再重复。
  tool "${arguments[@]}" >/dev/null || die "升级没有完成，用 $0 status 查看当前状态"
  ok "升级完成"; status
}
do_rollback() {
  need_root; need_installed
  confirm "回到上一个版本，服务会中断一到几分钟。继续吗？" || exit 0
  local arguments=(upgrade rollback --config "$UPGRADE_CONFIG"); [ -n "$SKIP_BACKUP" ] && arguments+=(--skip-backup)
  tool "${arguments[@]}" >/dev/null || die "回退没有完成，用 $0 status 查看当前状态"
  ok "已回退"; status
}
status() {
  need_installed
  local failed=0
  tool upgrade health --config "$UPGRADE_CONFIG" || failed=1
  if [ "$(id -u)" = 0 ] && { [ "$(mode_of)" = docker ] || bundled; }; then
    echo; compose ps --all --format 'table {{.Service}}\t{{.Status}}' || true
  fi
  return "$failed"
}
control() {
  need_root; need_installed
  local action=$1
  if [ "$(mode_of)" = docker ]; then
    # shellcheck disable=SC2046
    case $action in
      start) if bundled; then prepare_images $(dependencies); start_dependencies; fi; compose up --detach --no-deps $(containers) ;;
      stop) compose stop $(containers) ;;
      restart) compose up --detach --no-deps --force-recreate $(containers) ;;
    esac
  else
    if [ "$action" != stop ] && bundled; then start_dependencies; fi
    # shellcheck disable=SC2046
    systemctl "$action" $(services)
    [ "$action" = stop ] || systemctl reload-or-restart nginx
  fi
  ok "$TITLE服务已$([ "$action" = stop ] && echo 停止 || echo 启动)"
}
do_backup() {
  need_root; need_installed
  install -d -m 0700 "$BACKUPS"
  step "备份配置和凭据"
  local target
  target=$BACKUPS/config-$PRODUCT-$(date +%Y%m%d-%H%M%S).tar.gz
  (umask 077; tar -C / -czf "$target" etc/starbeacon)
  ok "$target（含有密钥，请妥善保存）"
  if [ "$PRODUCT" = platform ]; then step "备份数据库"; tool upgrade backup --config "$UPGRADE_CONFIG"; fi
  [ "$PRODUCT" = platform ] && echo "检索索引和对象存储体量较大，不在此备份中，方法见部署手册" || true
}
do_logs() {
  need_root; need_prepared
  if [ "$(mode_of)" = docker ]; then
    # shellcheck disable=SC2046
    compose logs --tail 200 --follow ${1:-$(containers)}
  else
    local arguments=() unit
    for unit in ${1:-$(services)}; do arguments+=(--unit "$unit"); done
    journalctl "${arguments[@]}" --lines 200 --follow
  fi
}
diagnose() {
  need_root; need_prepared
  local scratch target unit
  scratch=$(mktemp -d); target=/var/tmp/starbeacon-$PRODUCT-diagnose-$(date +%Y%m%d-%H%M%S).tar.gz
  step "收集诊断信息"
  { uname -a; cat /etc/os-release; uptime; free -m; df -h; ip -brief address; ss -ltn; } > "$scratch/system.txt" 2>&1 || true
  tool upgrade health --config "$UPGRADE_CONFIG" > "$scratch/health.txt" 2>&1 || true
  tool upgrade status --config "$UPGRADE_CONFIG" > "$scratch/upgrade.json" 2>&1 || true
  journalctl --unit "starbeacon-*" --since "-2 days" --lines 5000 --no-pager > "$scratch/journal.txt" 2>&1 || true
  if [ "$(mode_of)" = docker ] || bundled; then
    compose ps --all > "$scratch/containers.txt" 2>&1 || true
    for unit in $(compose config --services 2>/dev/null); do compose logs --no-color --tail 2000 "$unit" > "$scratch/log-$unit.txt" 2>&1 || true; done
    docker stats --no-stream > "$scratch/stats.txt" 2>&1 || true
  fi
  (umask 077; tar -C "$scratch" -czf "$target" .)
  rm -rf "$scratch"
  ok "$target（不含密钥，日志中可能有内网地址，外发前请检查）"
}
do_certs() {
  need_root; need_installed
  local changed
  changed=$(tool deploy renew --product "$PRODUCT")
  if [ -z "$changed" ]; then ok "证书都在有效期内，不需要更换"; return 0; fi
  step "已更换：$changed，重启相关服务"
  if bundled; then start_dependencies --force-recreate >/dev/null 2>&1; tool deploy connect; fi
  control restart
}
parser() { # 解析组件镜像，或由 docker save 导出的文件
  need_root; need_docker
  local image=${1:-} container scratch=/opt/starbeacon/packet-analysis
  [ -n "$image" ] || die "请指定解析组件文件"
  if [ -f "$image" ]; then image=$(docker load --input "$image" | sed -n 's/^Loaded image: //p' | head -1); fi
  step "安装数据包解析组件"
  install -d -m 0755 "$scratch"
  rm -rf "$scratch/.next"; mkdir -m 0755 "$scratch/.next"
  container=$(docker create "$image")
  docker export "$container" | tar -x -C "$scratch/.next" --no-same-owner
  docker rm "$container" >/dev/null
  chmod -R a+rX,go-w "$scratch/.next"
  [ -x "$scratch/.next/opt/tshark/bin/tshark" ] || die "这不是数据包解析组件"
  rm -rf "$scratch/rootfs"; mv "$scratch/.next" "$scratch/rootfs"
  sed -i '/^SB_PACKET_ANALYSIS_ROOTFS=/d' "$CONFIG/platform.env"
  echo "SB_PACKET_ANALYSIS_ROOTFS=$scratch/rootfs" >> "$CONFIG/platform.env"
  installed && control restart
  ok "解析组件已安装"
}
uninstall() {
  need_root; need_installed
  local mode data unit; mode=$(mode_of)
  data=$(sed -n 's/^ *"data": *"\(.*\)".*/\1/p' "$CONFIG/$PRODUCT-deploy.json")
  [ "$data" = "/var/lib/starbeacon-$PRODUCT" ] || data="$data /var/lib/starbeacon-$PRODUCT"
  if [ -n "$PURGE" ]; then
    warn "将删除$TITLE的程序、配置、密钥和全部数据：$data"
    [ -n "$ASSUME_YES" ] || { read -r -p "输入主机名 $(hostname) 确认：" REPLY; [ "$REPLY" = "$(hostname)" ] || die "没有确认，未做改动"; }
  else
    confirm "停止并卸载$TITLE，保留配置和数据。继续吗？" || exit 0
  fi
  systemctl disable --quiet --now "starbeacon-$PRODUCT-upgrade.path" "starbeacon-$PRODUCT-upgrade.service" "starbeacon-$PRODUCT-certs.timer" 2>/dev/null || true
  [ "$PRODUCT" = collector ] && systemctl disable --quiet --now starbeacon-nic.path starbeacon-nic.service 2>/dev/null
  # shellcheck disable=SC2046
  [ "$mode" = systemd ] && systemctl disable --quiet --now $(services)
  if [ "$mode" = docker ] || bundled; then compose down --timeout 45 || true; fi
  for unit in "$UNITS/starbeacon-$PRODUCT"*; do rm -f "$unit"; done
  if [ "$PRODUCT" = platform ]; then rm -f "$UNITS"/starbeacon-{ingest,worker}.service; else rm -f "$UNITS"/starbeacon-nic.{service,path}; fi
  systemctl daemon-reload
  if [ -f "/etc/nginx/conf.d/starbeacon-$PRODUCT.conf" ]; then rm -f "/etc/nginx/conf.d/starbeacon-$PRODUCT.conf"; systemctl try-reload-or-restart nginx || true; fi
  rm -rf "$ROOT" "$MANAGER"
  if [ ! -d /opt/starbeacon/platform ] && [ ! -d /opt/starbeacon/collector ]; then rm -f /etc/needrestart/conf.d/starbeacon.conf; fi
  if [ -n "$PURGE" ]; then
    local other=collector; [ "$PRODUCT" = collector ] && other=platform
    if [ "$PRODUCT" = platform ]; then
      data=${data%% *}
      for unit in postgres redis nats-1 nats-2 nats-3 elasticsearch rustfs; do rm -rf "${data:?}/$unit"; done
      rmdir "$data" 2>/dev/null || true
      rm -rf /var/lib/starbeacon-platform /var/lib/starbeacon-worker /opt/starbeacon/packet-analysis
    else
      mountpoint -q /var/lib/starbeacon-collector && { umount /var/lib/starbeacon-collector; sed -i '\# /var/lib/starbeacon-collector none bind#d' /etc/fstab; }
      rm -rf /var/lib/starbeacon-collector
    fi
    # 同一主机上还装有另一个产品时，公共配置目录保留。
    if [ -f "$CONFIG/$other-deploy.json" ]; then rm -f "$CONFIG/$PRODUCT"-*.json "$COMPOSE_ENV"; else rm -rf "$CONFIG"; fi
  fi
  rmdir /opt/starbeacon 2>/dev/null || true
  ok "$TITLE已卸载$([ -n "$PURGE" ] || echo "，配置在 $CONFIG，数据在 $data")"
}

# 菜单中的一项在子进程中执行，出错后回到菜单。写成 (…) || true 会使 set -e 失效，出错的步骤之后仍会继续执行。
item() {
  trap - ERR; set +e
  (report_errors; set -e; "$@")
  set -e; report_errors
}
export_kit() { ask 保存到 ./starbeacon-probe.json; tool deploy kit --output "$REPLY"; ok "$REPLY"; }
load_images() { ask 镜像文件 ''; images load "$REPLY"; }
save_images() { ask 保存到 "./starbeacon-$PRODUCT-images.tar.gz"; images save "$REPLY"; }
load_parser() { ask 解析组件文件 ''; parser "$REPLY"; }
menu() {
  INTERACTIVE=1
  while true; do
    printf '\n%s星烽 StarBeacon %s部署工具%s  %s\n' "$BOLD" "$TITLE" "$PLAIN" "$("$HERE/bin/$PROGRAM" --version 2>/dev/null | awk '{print $3}')"
    if installed; then
      printf '  1) 查看状态      2) 升级          3) 回退到上一版本\n  4) 启动          5) 停止          6) 重启\n  7) 备份          8) 查看日志      9) 收集诊断信息\n 10) 更换证书     11) 卸载'
      if [ "$PRODUCT" = platform ]; then printf '         12) 导出采集器接入文件\n 13) 安装数据包解析组件'; else printf '         12) 升级检测引擎\n 13) 回到升级前的检测引擎'; fi
      printf '\n  0) 退出\n'
      read -r -p "请选择：" REPLY || exit 0
      case $REPLY in
        1) item status ;; 2) item do_upgrade ;; 3) item do_rollback ;; 4) item control start ;; 5) item control stop ;; 6) item control restart ;; 7) item do_backup ;; 8) item do_logs ;; 9) item diagnose ;;
        10) item do_certs ;; 11) item uninstall ;;
        12) if [ "$PRODUCT" = collector ]; then item do_engine; else item export_kit; fi ;;
        13) if [ "$PRODUCT" = collector ]; then item do_engine rollback; else item load_parser; fi ;;
        0) exit 0 ;; *) warn "没有这个选项" ;;
      esac
    else
      printf '  1) 安装\n  2) 导入离线镜像\n  3) 导出离线镜像\n  0) 退出\n'
      read -r -p "请选择：" REPLY || exit 0
      case $REPLY in
        1) item do_install ;; 2) item load_images ;; 3) item save_images ;;
        0) exit 0 ;; *) warn "没有这个选项" ;;
      esac
    fi
  done
}

main() {
  local command='' operands=()
  while [ $# -gt 0 ]; do
    case $1 in
      --mode) MODE=$2; shift ;; --address) ADDRESS=$2; shift ;; --web-port) WEB_PORT=$2; shift ;; --control-port) CONTROL_PORT=$2; shift ;; --ingest-port) INGEST_PORT=$2; shift ;;
      --data) DATA=$2; shift ;; --networks) NETWORKS=$2; shift ;; --links) LINKS=$2; shift ;; --kit) KIT=$2; shift ;; --token) TOKEN=$2; shift ;;
      --registry) REGISTRY=${2%/}; shift ;; --apt-mirror) APT_MIRROR=$2; shift ;; --goproxy) GO_PROXY=$2; shift ;;
      --yes | -y) ASSUME_YES=1 ;; --purge) PURGE=1 ;; --skip-backup) SKIP_BACKUP=1 ;; --allow-unsigned) ALLOW_UNSIGNED=1 ;;
      -h | --help | help) usage; exit 0 ;;
      -*) die "不认识的选项 $1，用 --help 查看用法" ;;
      *) if [ -z "$command" ]; then command=$1; else operands+=("$1"); fi ;;
    esac
    shift
  done
  case $command in
    '') need_root; [ -t 0 ] || die "没有指定命令，用 --help 查看用法"; menu ;;
    install) do_install ;;
    upgrade) do_upgrade "${operands[@]:-}" ;;
    rollback) do_rollback ;;
    status) status ;;
    start | stop | restart) control "$command" ;;
    backup) do_backup ;;
    logs) do_logs "${operands[@]:-}" ;;
    diagnose) diagnose ;;
    certs) do_certs ;;
    images) images "${operands[@]:-}" ;;
    kit) need_root; need_installed; tool deploy kit --output "${operands[0]:?请指定保存位置}"; ok "${operands[0]}" ;;
    parser) parser "${operands[@]:-}" ;;
    engine) do_engine "${operands[@]:-}" ;;
    engine-step) engine_step "${operands[@]:-}" ;;
    uninstall) uninstall ;;
    *) die "不认识的命令 $command，用 --help 查看用法" ;;
  esac
}
main "$@"
