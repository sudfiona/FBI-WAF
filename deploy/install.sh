#!/usr/bin/env bash
# FBI-WAF 企业安装脚本（幂等）。
#
# 只做五件事：建目录、建服务账号、装二进制与规则、生成配置、装 systemd unit 与健康检查。
# 每一步打印 [OK] / [SKIP] / [FAIL]；任何一步 [FAIL] 都立即以 1 退出。
# --check 只体检、不落盘：不建目录、不写文件、不建用户、不 reload systemd。
#
# 依赖：bash、coreutils、ss 或 netstat、systemctl（没有 systemd 的机器加 --no-systemd）。
set -u

PROG=$(basename "$0")
SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)

CHECK=0
PREFIX=${FBIWAF_PREFIX:-/opt/fbiwaf}
PORT=${FBIWAF_PORT:-8080}
ADMIN_PORT=${FBIWAF_ADMIN_PORT:-9447}
SVC=fbiwaf
SVC_USER=fbiwaf
UNIT_DIR=/etc/systemd/system
NO_SYSTEMD=0
SKIP_USER=0
BIN_SRC=""
RULES_SRC=""
ADMIN_USER=admin
ADMIN_PW_FILE=""
SITE_ID=default
SITE_DOMAINS="waf.example.com"
UPSTREAM="http://127.0.0.1:18080"

FAILED=0

usage() {
  cat <<USAGE_EOF
用法：deploy/install.sh [选项]

  --check                 只体检，不落盘（连跑两次输出应逐行相同）
  --prefix <目录>         安装根目录，默认 /opt/fbiwaf
  --port <端口>           数据面 HTTP 监听端口，默认 8080
  --admin-port <端口>     管理面监听端口（只绑 127.0.0.1），默认 9447
  --bin <文件>            要安装的 fbiwaf 二进制，默认 <脚本目录>/../dist/fbiwaf-bin
  --rules-src <目录>      规则源目录（*.conf），默认 <脚本目录>/../dist/rules
  --admin-user <名字>     控制台登录名，默认 admin
  --admin-pw-file <文件>  管理员口令来源文件（首行）；缺省则随机生成并单独落盘
  --site-id <名字>        默认站点 id，默认 default
  --site-domains <域名>   默认站点域名，逗号分隔，默认 waf.example.com
  --upstream <URL>        默认站点后端，默认 http://127.0.0.1:18080（占位，装完必须改）
  --unit-dir <目录>       systemd unit 目录，默认 /etc/systemd/system
  --service-name <名字>   unit 名，默认 fbiwaf
  --skip-user             不创建服务账号（自动化测试用）
  --no-systemd            只写 unit 文件，不执行 daemon-reload/enable
  --help                  显示本帮助
USAGE_EOF
}

ok()   { printf '[OK]   %s\n' "$*"; }
skip() { printf '[SKIP] %s\n' "$*"; }
warn() { printf '[WARN] %s\n' "$*"; }
bad()  { printf '[FAIL] %s\n' "$*"; FAILED=1; }

die() {
  printf '[FAIL] %s\n' "$*"
  exit 1
}

while [ $# -gt 0 ]; do
  case "$1" in
    --check)         CHECK=1 ;;
    --prefix)        shift; PREFIX=${1:?--prefix 需要一个目录} ;;
    --port)          shift; PORT=${1:?--port 需要一个端口} ;;
    --admin-port)    shift; ADMIN_PORT=${1:?--admin-port 需要一个端口} ;;
    --bin)           shift; BIN_SRC=${1:?--bin 需要一个文件} ;;
    --rules-src)     shift; RULES_SRC=${1:?--rules-src 需要一个目录} ;;
    --admin-user)    shift; ADMIN_USER=${1:?--admin-user 需要一个名字} ;;
    --admin-pw-file) shift; ADMIN_PW_FILE=${1:?--admin-pw-file 需要一个文件} ;;
    --site-id)       shift; SITE_ID=${1:?--site-id 需要一个名字} ;;
    --site-domains)  shift; SITE_DOMAINS=${1:?--site-domains 需要域名} ;;
    --upstream)      shift; UPSTREAM=${1:?--upstream 需要一个 URL} ;;
    --unit-dir)      shift; UNIT_DIR=${1:?--unit-dir 需要一个目录} ;;
    --service-name)  shift; SVC=${1:?--service-name 需要一个名字} ;;
    --skip-user)     SKIP_USER=1 ;;
    --no-systemd)    NO_SYSTEMD=1 ;;
    --help|-h)       usage; exit 0 ;;
    *)               usage; die "未知参数：$1" ;;
  esac
  shift
done

case "$PORT$ADMIN_PORT" in
  ''|*[!0-9]*) die "端口必须是数字：--port=$PORT --admin-port=$ADMIN_PORT" ;;
esac
[ "$PORT" = "$ADMIN_PORT" ] && die "数据面端口与管理面端口必须不同：$PORT"

[ -z "$BIN_SRC" ] && BIN_SRC="$SCRIPT_DIR/../dist/fbiwaf-bin"
if [ -z "$RULES_SRC" ]; then
  if [ -d "$SCRIPT_DIR/../dist/rules" ]; then
    RULES_SRC="$SCRIPT_DIR/../dist/rules"
  else
    RULES_SRC="$SCRIPT_DIR/../src/fbiwaf/internal/ruleset/rules"
  fi
fi

BIN_DIR="$PREFIX/bin"
ETC_DIR="$PREFIX/etc"
LOG_DIR="$PREFIX/logs"
DATA_DIR="$PREFIX/data/subscribe"
RULES_DIR="$PREFIX/rules"
CONF="$ETC_DIR/config.json"
BIN_DST="$BIN_DIR/fbiwaf"
HC_DST="$BIN_DIR/fbiwaf-healthcheck"
if [ -z "$ADMIN_PW_FILE" ]; then
  ADMIN_PW_FILE="$ETC_DIR/admin.password"
fi

printf '== FBI-WAF 安装器 %s ==\n' "$([ "$CHECK" -eq 1 ] && echo '(check 模式，不落盘)' || echo '(安装模式)')"
printf 'PREFIX=%s PORT=%s ADMIN_PORT=%s SERVICE=%s\n' "$PREFIX" "$PORT" "$ADMIN_PORT" "$SVC"

os=$(uname -s 2>/dev/null || echo unknown)
if [ "$os" = "Linux" ]; then
  ok "平台 Linux（$(uname -r)）"
else
  bad "仅支持 Linux，当前 $os"
fi

if [ "$(id -u 2>/dev/null || echo 1)" -eq 0 ]; then
  RUN=""
  ok "运行身份 root"
elif command -v sudo >/dev/null 2>&1; then
  # 非交互：只用 sudo -n，要求已配 NOPASSWD；否则宁可不装也不挂死
  RUN="sudo -n"
  if ! $RUN true 2>/dev/null; then
    RUN=""
    bad "sudo 需要口令（sudo -n 失败）：请用 root 运行，或为部署账号配置 NOPASSWD；本次不执行任何写操作"
  else
    warn "非 root，写操作用 sudo -n（已确认免密）"
  fi
else
  RUN=""
  bad "非 root 且没有 sudo"
fi

if [ "$NO_SYSTEMD" -eq 1 ]; then
  skip "systemctl 操作（--no-systemd：只写 unit 文件，不 reload/enable）"
elif command -v systemctl >/dev/null 2>&1; then
  ok "systemd 可用（$(systemctl --version 2>/dev/null | head -1)）"
else
  bad "未找到 systemctl；没有 systemd 的机器请加 --no-systemd 并自行托管进程"
fi

if [ -f "$BIN_SRC" ]; then
  ok "二进制源 $BIN_SRC（$(wc -c <"$BIN_SRC") 字节）"
elif [ "$CHECK" -eq 1 ]; then
  bad "找不到二进制源 $BIN_SRC，请用 --bin 指定"
else
  die "找不到二进制源 $BIN_SRC，请用 --bin 指定"
fi

if [ -d "$RULES_SRC" ]; then
  n=$(find "$RULES_SRC" -maxdepth 1 -name '*.conf' -type f 2>/dev/null | wc -l)
  if [ "$n" -gt 0 ]; then
    ok "规则源 $RULES_SRC（$n 个 *.conf）"
  else
    bad "规则源 $RULES_SRC 里没有 *.conf"
  fi
else
  bad "找不到规则源目录 $RULES_SRC，请用 --rules-src 指定"
fi

for d in "$BIN_DIR" "$ETC_DIR" "$LOG_DIR" "$DATA_DIR" "$RULES_DIR"; do
  if [ -d "$d" ]; then
    skip "目录已存在 $d"
  elif [ "$CHECK" -eq 1 ]; then
    skip "将创建目录 $d（check 模式不落盘）"
  else
    $RUN mkdir -p "$d" || die "创建目录失败 $d"
    ok "创建目录 $d"
  fi
done

# 服务账号要写日志与订阅落地目录；配置/二进制/规则仍归 root
if [ "$CHECK" -eq 1 ]; then
  skip "将把 $LOG_DIR 与 $DATA_DIR 交给服务账号 $SVC_USER（check 模式不落盘）"
elif id -u "$SVC_USER" >/dev/null 2>&1; then
  $RUN chown -R "$SVC_USER:$SVC_USER" "$LOG_DIR" "$DATA_DIR" || die "目录归属设置失败"
  $RUN chmod 0750 "$LOG_DIR" "$DATA_DIR" || die "目录权限设置失败"
  ok "日志/数据目录归属 $SVC_USER（0750）"
else
  warn "服务账号 $SVC_USER 不存在（--skip-user），日志目录保持 root 归属，请自行授权"
fi

if [ -n "$RUN" ] || [ -w "$PREFIX" ] || [ -w "$(dirname "$PREFIX")" ]; then
  ok "前缀可写 $PREFIX"
elif [ "$CHECK" -eq 1 ]; then
  bad "前缀不可写 $PREFIX"
else
  die "前缀不可写 $PREFIX"
fi

if [ "$SKIP_USER" -eq 1 ]; then
  skip "服务账号（--skip-user）"
elif id -u "$SVC_USER" >/dev/null 2>&1; then
  skip "服务账号已存在 $SVC_USER"
elif [ "$CHECK" -eq 1 ]; then
  skip "将创建服务账号 $SVC_USER（check 模式不落盘）"
else
  $RUN useradd --system --no-create-home --shell /usr/sbin/nologin "$SVC_USER" >/dev/null 2>&1 \
    || die "创建服务账号失败 $SVC_USER"
  ok "创建服务账号 $SVC_USER（系统账号、无家目录、不可登录）"
fi

port_in_use() {
  if command -v ss >/dev/null 2>&1; then
    ss -ltn 2>/dev/null | awk -v p=":$1$" '$4 ~ p {found=1} END{exit !found}'
  elif command -v netstat >/dev/null 2>&1; then
    netstat -ltn 2>/dev/null | awk -v p=":$1$" '$4 ~ p {found=1} END{exit !found}'
  else
    return 2
  fi
}

for pair in "数据面:$PORT" "管理面:$ADMIN_PORT"; do
  name=${pair%%:*}
  num=${pair##*:}
  port_in_use "$num"
  rc=$?
  if [ "$rc" -eq 2 ]; then
    warn "$name 端口 $num 无法探测（缺 ss/netstat）"
  elif [ "$rc" -eq 0 ]; then
    warn "$name 端口 $num 已被占用（换 --port / --admin-port，或先释放）"
  else
    ok "$name 端口 $num 空闲"
  fi
done

if [ -f "$BIN_DST" ] && cmp -s "$BIN_SRC" "$BIN_DST"; then
  skip "二进制已是最新 $BIN_DST"
elif [ "$CHECK" -eq 1 ]; then
  skip "将安装二进制到 $BIN_DST（check 模式不落盘）"
else
  $RUN install -m 0755 "$BIN_SRC" "$BIN_DST" || die "安装二进制失败 $BIN_DST"
  ok "安装二进制 $BIN_DST（0755）"
fi

if [ -d "$RULES_SRC" ]; then
  for f in "$RULES_SRC"/*.conf; do
    [ -f "$f" ] || continue
    t="$RULES_DIR/$(basename "$f")"
    if [ -f "$t" ] && cmp -s "$f" "$t"; then
      skip "规则未变 $(basename "$f")"
    elif [ "$CHECK" -eq 1 ]; then
      skip "将安装规则 $(basename "$f")（check 模式不落盘）"
    else
      $RUN install -m 0644 "$f" "$t" || die "安装规则失败 $t"
      ok "安装规则 $(basename "$f")"
    fi
  done
fi

if [ -f "$CONF" ]; then
  skip "配置已存在，不覆盖 $CONF"
elif [ "$CHECK" -eq 1 ]; then
  skip "将生成默认配置 $CONF（check 模式不落盘）"
else
  SYSTEMD_VER=0
  USE_LOAD_CREDENTIAL=0
  if [ "$NO_SYSTEMD" -eq 0 ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    SYSTEMD_VER="$(systemctl --version 2>/dev/null | awk 'NR==1{print $2}' | sed -E 's/[^0-9].*$//' || echo 0)"
    [ -n "$SYSTEMD_VER" ] || SYSTEMD_VER=0
    [ "$SYSTEMD_VER" -ge 247 ] && USE_LOAD_CREDENTIAL=1
  fi
  if [ "$USE_LOAD_CREDENTIAL" -eq 1 ]; then
    VAULT_DIR="$ETC_DIR/vault"
  else
    VAULT_DIR="$PREFIX/data/vault"
  fi
  VAULT_KEY_FILE="$VAULT_DIR/master.key"
  $RUN mkdir -p "$VAULT_DIR" || die "创建主密钥目录失败 $VAULT_DIR"
  if [ ! -f "$VAULT_KEY_FILE" ]; then
    TMPK=$(mktemp) || die "mktemp 失败"
    if [ -n "${FBIWAF_MASTER_KEY:-}" ]; then
      printf '%s\n' "${FBIWAF_MASTER_KEY}" >"$TMPK"
    else
      head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' >"$TMPK"
      printf '\n' >>"$TMPK"
    fi
    $RUN install -m 0600 "$TMPK" "$VAULT_KEY_FILE" || die "写入军工级主密钥失败 $VAULT_KEY_FILE"
    rm -f "$TMPK"
    ok "生成 256-bit 军工级密码保险箱主密钥 $VAULT_KEY_FILE"
  else
    skip "复用已有军工级主密钥 $VAULT_KEY_FILE"
  fi
  if [ "$USE_LOAD_CREDENTIAL" -eq 1 ]; then
    $RUN chown root:root "$VAULT_DIR" "$VAULT_KEY_FILE" || die "主密钥属主设置失败"
    $RUN chmod 0700 "$VAULT_DIR" && $RUN chmod 0400 "$VAULT_KEY_FILE" || die "主密钥权限设置失败"
  elif id -u "$SVC_USER" >/dev/null 2>&1; then
    $RUN chown "$SVC_USER:$SVC_USER" "$VAULT_DIR" "$VAULT_KEY_FILE" || die "主密钥属主设置失败"
    $RUN chmod 0700 "$VAULT_DIR" && $RUN chmod 0600 "$VAULT_KEY_FILE" || die "主密钥权限设置失败"
  fi

  if [ -f "$ADMIN_PW_FILE" ]; then
    PW=$(head -1 "$ADMIN_PW_FILE")
    skip "复用已有管理员口令 $ADMIN_PW_FILE"
  else
    PW=$(head -c 18 /dev/urandom | base64 | tr -d '/+=\n' | cut -c1-24)
    printf '%s\n' "$PW" >"$ADMIN_PW_FILE" || die "写入口令文件失败 $ADMIN_PW_FILE"
    chmod 0600 "$ADMIN_PW_FILE" 2>/dev/null || true
    ok "生成管理员口令 $ADMIN_PW_FILE（0600，配置里只留军工级加密信封）"
  fi

  HASH=$(FBIWAF_DATA_DIR="$PREFIX/data" FBIWAF_MASTER_KEY_FILE="$VAULT_KEY_FILE" "$BIN_SRC" -hashpass "$PW" -cost 12 2>/dev/null) || die "生成军工级密码信封失败"
  SECRET=$("$BIN_SRC" -gensecret 2>/dev/null) || die "生成 admin.secret 失败"

  RULES_JSON=""
  if [ -d "$RULES_SRC" ]; then
    for f in "$RULES_SRC"/*.conf; do
      [ -f "$f" ] || continue
      RULES_JSON="${RULES_JSON}${RULES_JSON:+, }\"$RULES_DIR/$(basename "$f")\""
    done
  fi

  TMPC=$(mktemp) || die "mktemp 失败"
  {
    printf '{\n'
    printf '  "version": "1.0.0",\n'
    printf '  "server": {\n'
    printf '    "http_listen": "0.0.0.0:%s",\n' "$PORT"
    printf '    "https_listen": "",\n'
    printf '    "admin_listen": "127.0.0.1:%s",\n' "$ADMIN_PORT"
    printf '    "proxy_ip_header": "X-Forwarded-For",\n'
    printf '    "trusted_proxies": [],\n'
    printf '    "read_timeout": 30,\n'
    printf '    "idle_timeout": 90,\n'
    printf '    "max_header_bytes": 32768,\n'
    printf '    "access_log": "",\n'
    printf '    "block_page": ""\n'
    printf '  },\n'
    printf '  "sites": [\n'
    printf '    {\n'
    printf '      "id": "%s",\n' "$SITE_ID"
    printf '      "name": "%s",\n' "$(printf '%s' "$SITE_DOMAINS" | cut -d, -f1)"
    printf '      "domains": [%s],\n' "$(printf '%s' "$SITE_DOMAINS" | sed 's/,/","/g; s/^\(.*\)$/"\1"/')"
    printf '      "upstream": "%s",\n' "$UPSTREAM"
    printf '      "mode": "block",\n'
    printf '      "whitelist": [],\n'
    printf '      "ssl": {"cert_file": "", "key_file": "", "backend_tls_insecure": false},\n'
    printf '      "dynamic": false,\n'
    printf '      "link_crypt": false,\n'
    printf '      "tamper": false,\n'
    printf '      "tamper_glob": [],\n'
    printf '      "cc": {"enabled": false, "rps": 100, "burst": 200, "window_sec": 10, "challenge": false, "challenge_ttl": 1800, "bot_verify": false, "auto_ban_sec": 600},\n'
    printf '      "tags": ["bootstrap"]\n'
    printf '    }\n'
    printf '  ],\n'
    printf '  "mode": "block",\n'
    printf '  "rules": {\n'
    printf '    "files": [%s],\n' "$RULES_JSON"
    printf '    "paranoia": 2,\n'
    printf '    "inbound_threshold": 5,\n'
    printf '    "outbound_threshold": 4,\n'
    printf '    "body_limit": 1048576,\n'
    printf '    "max_body_scan": 524288,\n'
    printf '    "semantic": true,\n'
    printf '    "audit_only": false,\n'
    printf '    "outbound_semantic_min_score": 8,\n'
    printf '    "disabled": []\n'
    printf '  },\n'
    printf '  "cc": {"enabled": true, "rps": 100, "burst": 200, "window_sec": 10, "challenge": true, "challenge_ttl": 1800, "bot_verify": true, "auto_ban_sec": 600},\n'
    printf '  "acl": {"ip_blacklist": [], "ip_whitelist": [], "country_block": [], "country_allow": [], "ua_blacklist": [], "method_deny": ["TRACE", "TRACK"], "path_blacklist": [], "honeypots": ["/.env", "/wp-config.php", "/phpmyadmin", "/.git/config"]},\n'
    printf '  "audit": {"dir": "%s", "retain_days": 30, "max_events": 20000, "store_body": false, "max_mb": 0, "compress": false, "max_events_per_sec": 0, "max_total_mb": 0},\n' "$LOG_DIR"
    printf '  "admin": {"listen": "127.0.0.1:%s", "user": "%s", "password": "%s", "secret": "%s", "allow_plain": false, "management_allowed_cidr": []},\n' "$ADMIN_PORT" "$ADMIN_USER" "$HASH" "$SECRET"
    printf '  "geo": {"mmdb": "", "enable": false},\n'
    printf '  "subscribe": {"enabled": false, "sources": [], "channel": "stable", "auto_apply": false, "dir": "%s"},\n' "$DATA_DIR"
    printf '  "sync": {"enabled": false, "peer": "", "token": ""}\n'
    printf '}\n'
  } >"$TMPC" || die "生成配置失败"
  $RUN install -m 0600 "$TMPC" "$CONF" || die "写入配置失败 $CONF"
  rm -f "$TMPC"
  if id -u "$SVC_USER" >/dev/null 2>&1; then
    if ! $RUN chown "root:$SVC_USER" "$CONF" 2>/dev/null; then
      bad "配置归属设置失败：$CONF 仍是 root:root，服务账号 $SVC_USER 读不到（改用 root 运行，或 --skip-user 后自行授权）"
    else
      $RUN chmod 0640 "$CONF" || die "配置权限设置失败"
      ok "生成默认配置 $CONF（0640 root:$SVC_USER，服务账号可读、其他不可读）"
    fi
  else
    bad "服务账号 $SVC_USER 不存在，unit 里 User=$SVC_USER 将无法启动；请先建号或加 --skip-user（该情形下 unit 的 User= 需自行改为 root）"
    ok "生成默认配置 $CONF（0600 root:root）"
  fi
fi

if [ ! -f "$SCRIPT_DIR/healthcheck.sh" ]; then
  bad "缺少 $SCRIPT_DIR/healthcheck.sh"
elif [ -f "$HC_DST" ] && cmp -s "$SCRIPT_DIR/healthcheck.sh" "$HC_DST"; then
  skip "健康检查已是最新 $HC_DST"
elif [ "$CHECK" -eq 1 ]; then
  skip "将安装健康检查 $HC_DST（check 模式不落盘）"
else
  $RUN install -m 0755 "$SCRIPT_DIR/healthcheck.sh" "$HC_DST" || die "安装健康检查失败 $HC_DST"
  ok "安装健康检查 $HC_DST（0755）"
fi

write_unit() {
  src=$1
  dst=$2
  if [ -f "$dst" ] && cmp -s "$src" "$dst"; then
    skip "unit 未变 $(basename "$dst")"
  elif [ "$CHECK" -eq 1 ]; then
    skip "将写 unit $(basename "$dst")（check 模式不落盘）"
  else
    $RUN install -m 0644 "$src" "$dst" || die "写 unit 失败 $dst"
    ok "写 unit $dst"
  fi
}

if command -v systemctl >/dev/null 2>&1 || [ -d "$UNIT_DIR" ]; then
  if [ -d "$UNIT_DIR" ]; then
    skip "unit 目录已存在 $UNIT_DIR"
  elif [ "$CHECK" -eq 1 ]; then
    skip "将创建 unit 目录 $UNIT_DIR（check 模式不落盘）"
  else
    $RUN mkdir -p "$UNIT_DIR" || die "创建 unit 目录失败 $UNIT_DIR"
    ok "创建 unit 目录 $UNIT_DIR"
  fi

  SYSTEMD_VER_U=0
  USE_LC_U=0
  if [ "$NO_SYSTEMD" -eq 0 ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    SYSTEMD_VER_U="$(systemctl --version 2>/dev/null | awk 'NR==1{print $2}' | sed -E 's/[^0-9].*$//' || echo 0)"
    [ -n "$SYSTEMD_VER_U" ] || SYSTEMD_VER_U=0
    [ "$SYSTEMD_VER_U" -ge 247 ] && USE_LC_U=1
  fi
  if [ "$USE_LC_U" -eq 1 ] && [ -f "$ETC_DIR/vault/master.key" ]; then
    VAULT_UNIT_BLOCK="$(printf 'LoadCredential=master.key:%s/vault/master.key\nEnvironment=FBIWAF_MASTER_KEY_FILE=%%d/master.key\nInaccessiblePaths=%s/vault' "$ETC_DIR" "$ETC_DIR")"
  else
    VAULT_UNIT_BLOCK="Environment=FBIWAF_MASTER_KEY_FILE=$PREFIX/data/vault/master.key"
  fi

  TU=$(mktemp) || die "mktemp 失败"
  cat >"$TU" <<UNIT_MAIN
[Unit]
Description=FBI-WAF 数据面与管理面（$SVC）
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=$SVC_USER
Group=$SVC_USER
Environment=FBIWAF_DATA_DIR=$PREFIX/data
$VAULT_UNIT_BLOCK
ExecStart=$BIN_DST -config $CONF
WorkingDirectory=$PREFIX
Restart=on-failure
RestartSec=3
LimitNOFILE=65535
UMask=0027
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true
ProtectSystem=full
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
LockPersonality=true

[Install]
WantedBy=multi-user.target
UNIT_MAIN
  write_unit "$TU" "$UNIT_DIR/$SVC.service"
  rm -f "$TU"

  TH=$(mktemp) || die "mktemp 失败"
  cat >"$TH" <<UNIT_HEALTH
[Unit]
Description=FBI-WAF 健康检查（$SVC）

[Service]
Type=oneshot
User=$SVC_USER
Group=$SVC_USER
ExecStart=$HC_DST --port $PORT --admin-port $ADMIN_PORT
UNIT_HEALTH
  write_unit "$TH" "$UNIT_DIR/$SVC-health.service"
  rm -f "$TH"

  TT=$(mktemp) || die "mktemp 失败"
  cat >"$TT" <<UNIT_TIMER
[Unit]
Description=周期性跑 FBI-WAF 健康检查（$SVC）

[Timer]
OnBootSec=30s
OnUnitActiveSec=30s
AccuracySec=5s
Unit=$SVC-health.service

[Install]
WantedBy=timers.target
UNIT_TIMER
  write_unit "$TT" "$UNIT_DIR/$SVC-health.timer"
  rm -f "$TT"

  if [ "$CHECK" -eq 1 ]; then
    skip "systemctl daemon-reload / enable（check 模式不落盘）"
  elif [ "$NO_SYSTEMD" -eq 1 ]; then
    skip "systemctl daemon-reload / enable（--no-systemd）"
  else
    $RUN systemctl daemon-reload || die "systemctl daemon-reload 失败"
    ok "systemctl daemon-reload"
    $RUN systemctl enable "$SVC.service" >/dev/null 2>&1 || die "enable $SVC.service 失败"
    ok "systemctl enable $SVC.service"
    $RUN systemctl enable --now "$SVC-health.timer" >/dev/null 2>&1 \
      || warn "timer 未能立即启动，稍后手动 systemctl start $SVC-health.timer"
    ok "systemctl enable --now $SVC-health.timer"
  fi
else
  skip "systemd unit 写入（本机无 systemctl）"
fi

if [ "$FAILED" -ne 0 ]; then
  printf '\nCHECK=FAIL\n'
  exit 1
fi

if [ "$CHECK" -eq 1 ]; then
  printf '\nCHECK=OK（未落盘）\n'
  exit 0
fi

printf '\nINSTALL=OK\n'
printf '下一步：systemctl start %s && %s --port %s --admin-port %s\n' "$SVC" "$HC_DST" "$PORT" "$ADMIN_PORT"
printf '管理员口令：%s\n' "$ADMIN_PW_FILE"
printf '[WARN] 默认站点 %s → %s 是占位值，启动前必须改成真实域名与后端：\n' "$SITE_DOMAINS" "$UPSTREAM"
printf '       sed -i "s#%s#http://<真实后端>#" %s 再 systemctl restart %s\n' "$UPSTREAM" "$CONF" "$SVC"
exit 0