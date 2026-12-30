#!/usr/bin/env bash
# ============================================================================
# FBI-WAF Linux 一键安装器
# 功能：
#   1) 自动检测 Linux 发行版、CPU 架构、内存、磁盘与端口占用
#   2) 自动安装运行所需系统依赖（openssl / ca-certificates / curl / iproute2 等）
#   3) 自动生成带 SAN（IP + 主机名 + localhost）的自签 HTTPS 控制台证书
#   4) 自动初始化军工级安全配置（Argon2id 64MiB + HMAC-SHA512 Pepper + AES-256-GCM 认证信封）
#   5) 自动部署 systemd LoadCredential RAM 零落盘隔离密钥（root 0400 + 沙箱加固）与证书工具
#   6) 安装完成后输出 HTTPS 控制台地址、管理员账号密码与生产安全指引
# ============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

PREFIX="${FBIWAF_PREFIX:-/opt/fbi-waf}"
ETC_DIR="/etc/fbi-waf"
VAR_DIR="/var/lib/fbi-waf"
LOG_DIR="/var/log/fbi-waf"
CERT_DIR="$ETC_DIR/certs"
RULES_DIR="$ETC_DIR/rules"
SVC_NAME="fbi-waf"
SVC_USER="fbiwaf"

HTTP_PORT="${FBIWAF_HTTP_PORT:-8080}"
HTTPS_PORT="${FBIWAF_HTTPS_PORT:-8443}"
HTTP_PORT_CUSTOM=0
HTTPS_PORT_CUSTOM=0
ADMIN_LISTEN="${FBIWAF_ADMIN_LISTEN:-0.0.0.0:9443}"
ADMIN_USER="${FBIWAF_ADMIN_USER:-admin}"
ADMIN_PASS="${FBIWAF_ADMIN_PASS:-}"
CONSOLE_HOST="${FBIWAF_CONSOLE_HOST:-}"
CUSTOM_MASTER_KEY_FILE="${FBIWAF_MASTER_KEY_FILE:-}"
OFFLINE=0
NO_SYSTEMD=0
SKIP_DEPS=0

ok()   { printf '\033[32m[OK]\033[0m   %s\n' "$*"; }
info() { printf '\033[36m[INFO]\033[0m %s\n' "$*"; }
warn() { printf '\033[33m[WARN]\033[0m %s\n' "$*"; }
die()  { printf '\033[31m[FAIL]\033[0m %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
FBI-WAF Linux 安装器

用法: sudo ./install.sh [选项]

选项:
  --prefix <目录>          程序安装目录（默认 /opt/fbi-waf）
  --http-port <端口>       数据面 HTTP 端口（默认 8080）
  --https-port <端口>      数据面 HTTPS 端口（默认 8443）
  --admin-listen <地址>    控制台 HTTPS 监听地址（默认 0.0.0.0:9443）
  --admin-user <用户名>    管理员用户名（默认 admin）
  --admin-pass <密码>      管理员密码（缺省则自动生成 16 位强随机密码）
  --console-host <IP/域名> 控制台对外访问地址（写入自签证书 SAN，缺省自动检测）
  --master-key-file <路径> 指定军工级密码保险箱 256-bit 主密钥文件路径（支持 KMS/外部挂载）
  --offline                离线模式：不调用包管理器联网装依赖
  --skip-deps              跳过依赖安装
  --no-systemd             不配置/启动 systemd（容器或无 systemd 环境）
  -h, --help               显示帮助
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --prefix)       shift; PREFIX="${1:?需要目录}" ;;
    --http-port)    shift; HTTP_PORT="${1:?需要端口}"; HTTP_PORT_CUSTOM=1 ;;
    --https-port)   shift; HTTPS_PORT="${1:?需要端口}"; HTTPS_PORT_CUSTOM=1 ;;
    --admin-listen) shift; ADMIN_LISTEN="${1:?需要监听地址}" ;;
    --admin-user)   shift; ADMIN_USER="${1:?需要用户名}" ;;
    --admin-pass)   shift; ADMIN_PASS="${1:?需要密码}" ;;
    --console-host) shift; CONSOLE_HOST="${1:?需要 IP 或域名}" ;;
    --master-key-file) shift; CUSTOM_MASTER_KEY_FILE="${1:?需要主密钥文件路径}" ;;
    --offline)      OFFLINE=1 ;;
    --skip-deps)    SKIP_DEPS=1 ;;
    --no-systemd)   NO_SYSTEMD=1 ;;
    -h|--help)      usage; exit 0 ;;
    *)              usage; die "未知参数: $1" ;;
  esac
  shift
done

ADMIN_PORT="${ADMIN_LISTEN##*:}"
case "$HTTP_PORT$HTTPS_PORT$ADMIN_PORT" in
  ''|*[!0-9]*) die "端口必须为数字: http=$HTTP_PORT https=$HTTPS_PORT admin=$ADMIN_PORT" ;;
esac
echo "$ADMIN_USER" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9_.@-]{0,63}$' || die "管理员用户名非法（仅允许字母/数字/._@-，长度 1-64）: $ADMIN_USER"
if [ -n "$ADMIN_PASS" ] && [ "${#ADMIN_PASS}" -lt 8 ]; then
  die "管理员密码长度不能少于 8 位"
fi

echo "=================================================================="
echo "  FBI-WAF 一体化纵深 Web 应用防火墙 · Linux 环境检测与安装"
echo "=================================================================="

# ----------------------------------------------------------------------------
# 1. 系统环境检测
# ----------------------------------------------------------------------------
[ "$(uname -s)" = "Linux" ] || die "仅支持 Linux 系统，当前系统: $(uname -s)"
[ "$(id -u)" -eq 0 ] || die "请使用 root 权限运行（例如: sudo ./install.sh）"

HOST_ARCH_RAW="$(uname -m)"
case "$HOST_ARCH_RAW" in
  x86_64|amd64)  HOST_ARCH="amd64" ;;
  aarch64|arm64) HOST_ARCH="arm64" ;;
  *)             die "不支持的 CPU 架构: $HOST_ARCH_RAW（仅支持 x86_64/amd64 与 aarch64/arm64）" ;;
esac

OS_ID="unknown"
OS_PRETTY="Linux"
if [ -f /etc/os-release ]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  OS_ID="${ID:-unknown}"
  OS_PRETTY="${PRETTY_NAME:-$OS_ID}"
fi
ok "操作系统: $OS_PRETTY ($(uname -r)) | 架构: $HOST_ARCH"

CPU_CORES="$(nproc 2>/dev/null || echo 1)"
MEM_MB="$(awk '/MemTotal/ {printf "%d", $2/1024}' /proc/meminfo 2>/dev/null || echo 0)"
DISK_MB="$(df -Pm /opt 2>/dev/null | awk 'NR==2 {print $4}' || echo 0)"
info "硬件资源: CPU ${CPU_CORES} 核 | 内存 ${MEM_MB} MB | /opt 可用磁盘 ${DISK_MB} MB"
[ "$MEM_MB" -gt 0 ] && [ "$MEM_MB" -lt 1024 ] && warn "当前内存低于 1024 MB，建议仅启用基础规则与观察模式"
[ "$DISK_MB" -gt 0 ] && [ "$DISK_MB" -lt 512 ] && die "可用磁盘空间不足 512 MB（当前 ${DISK_MB} MB），终止安装"

# 查找与当前架构匹配的二进制文件
BIN_SRC=""
for cand in \
  "$SCRIPT_DIR/bin/fbiwaf-linux-$HOST_ARCH" \
  "$SCRIPT_DIR/bin/fbiwaf" \
  "$SCRIPT_DIR/fbiwaf-linux-$HOST_ARCH" \
  "$SCRIPT_DIR/fbiwaf"; do
  if [ -f "$cand" ]; then
    BIN_SRC="$cand"
    break
  fi
done
[ -n "$BIN_SRC" ] || die "安装包中未找到适配 $HOST_ARCH 的 fbiwaf 二进制文件"
ok "已定位二进制: $BIN_SRC"

# ----------------------------------------------------------------------------
# 2. 自动检测并安装运行所需系统依赖
# ----------------------------------------------------------------------------
install_deps() {
  local missing=()
  command -v openssl >/dev/null 2>&1 || missing+=(openssl)
  command -v curl    >/dev/null 2>&1 || missing+=(curl)
  command -v ss      >/dev/null 2>&1 || command -v netstat >/dev/null 2>&1 || missing+=(iproute2)
  [ -f /etc/ssl/certs/ca-certificates.crt ] || [ -f /etc/pki/tls/certs/ca-bundle.crt ] || missing+=(ca-certificates)

  if [ "${#missing[@]}" -eq 0 ]; then
    ok "基础运行依赖已完备（openssl / curl / ca-certificates / ss）"
    return 0
  fi

  if [ "$OFFLINE" -eq 1 ] || [ "$SKIP_DEPS" -eq 1 ]; then
    warn "缺失依赖: ${missing[*]}（离线/跳过模式未自动安装）"
    command -v openssl >/dev/null 2>&1 || die "openssl 未安装，无法生成自签 HTTPS 证书；请先安装 openssl 后重试"
    return 0
  fi

  info "检测到缺失依赖: ${missing[*]}，正在自动安装..."
  if command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq openssl ca-certificates curl iproute2 tzdata >/dev/null
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q openssl ca-certificates curl iproute tzdata >/dev/null
  elif command -v yum >/dev/null 2>&1; then
    yum install -y -q openssl ca-certificates curl iproute tzdata >/dev/null
  elif command -v apk >/dev/null 2>&1; then
    apk add --no-cache openssl ca-certificates curl iproute2 tzdata >/dev/null
  elif command -v zypper >/dev/null 2>&1; then
    zypper --non-interactive install -y openssl ca-certificates curl iproute2 timezone >/dev/null
  else
    die "无法识别系统包管理器，请手动安装: ${missing[*]}"
  fi
  ok "系统依赖安装完成"
}
install_deps

# 端口占用检测（未显式指定数据面端口时，若默认端口被占用则自动切换空闲端口）
port_in_use() {
  local p="$1"
  if command -v ss >/dev/null 2>&1; then
    ss -lntH 2>/dev/null | awk '{print $4}' | grep -Eq "(:|\\])${p}$"
    return $?
  fi
  return 1
}

ensure_port() {
  local var_name="$1" p="$2" label="$3" custom="$4"
  if port_in_use "$p"; then
    if [ "$custom" -eq 0 ] && [ "$var_name" != "ADMIN_PORT" ]; then
      local cand=$((p + 1))
      while [ "$cand" -lt $((p + 50)) ]; do
        if ! port_in_use "$cand" && [ "$cand" != "$ADMIN_PORT" ] && [ "$cand" != "$HTTP_PORT" ] && [ "$cand" != "$HTTPS_PORT" ]; then
          warn "默认端口 $p ($label) 已被占用，已自动切换为空闲端口 $cand"
          printf -v "$var_name" '%s' "$cand"
          return 0
        fi
        cand=$((cand + 1))
      done
    fi
    warn "端口 $p ($label) 当前已被占用，启动服务前请确认是否冲突"
    return 0
  fi
  ok "端口 $p ($label) 可用"
}
ensure_port HTTP_PORT "$HTTP_PORT" "数据面 HTTP" "$HTTP_PORT_CUSTOM"
ensure_port HTTPS_PORT "$HTTPS_PORT" "数据面 HTTPS" "$HTTPS_PORT_CUSTOM"
ensure_port ADMIN_PORT "$ADMIN_PORT" "控制台 HTTPS" 1

# ----------------------------------------------------------------------------
# 3. 创建最小权限运行账号与目录结构
# ----------------------------------------------------------------------------
if ! id "$SVC_USER" >/dev/null 2>&1; then
  NOLOGIN="$(command -v nologin || echo /sbin/nologin)"
  if command -v useradd >/dev/null 2>&1; then
    useradd --system --no-create-home --shell "$NOLOGIN" "$SVC_USER"
  elif command -v adduser >/dev/null 2>&1; then
    adduser -S -H -s "$NOLOGIN" "$SVC_USER"
  fi
  ok "已创建专用系统账号: $SVC_USER"
else
  ok "专用系统账号已存在: $SVC_USER"
fi

mkdir -p "$PREFIX/bin" "$ETC_DIR" "$CERT_DIR" "$RULES_DIR" "$VAR_DIR/audit" "$VAR_DIR/evidence" "$VAR_DIR/subscribe" "$VAR_DIR/policy" "$LOG_DIR"
chmod 750 "$ETC_DIR" "$CERT_DIR" "$VAR_DIR" "$LOG_DIR"

# 安装二进制与工具
install -m 755 "$BIN_SRC" "$PREFIX/bin/fbiwaf"
ln -sf "$PREFIX/bin/fbiwaf" /usr/local/bin/fbiwaf

if [ -f "$SCRIPT_DIR/bin/fbiwaf-cert" ]; then
  install -m 755 "$SCRIPT_DIR/bin/fbiwaf-cert" "$PREFIX/bin/fbiwaf-cert"
  ln -sf "$PREFIX/bin/fbiwaf-cert" /usr/local/bin/fbiwaf-cert
fi
if [ -f "$SCRIPT_DIR/bin/fbiwaf-reset-password" ]; then
  install -m 755 "$SCRIPT_DIR/bin/fbiwaf-reset-password" "$PREFIX/bin/fbiwaf-reset-password"
  ln -sf "$PREFIX/bin/fbiwaf-reset-password" /usr/local/bin/fbiwaf-reset-password
fi
if [ -f "$SCRIPT_DIR/bin/fbiwaf-update" ]; then
  install -m 755 "$SCRIPT_DIR/bin/fbiwaf-update" "$PREFIX/bin/fbiwaf-update"
  ln -sf "$PREFIX/bin/fbiwaf-update" /usr/local/bin/fbiwaf-update
fi
if [ -f "$SCRIPT_DIR/uninstall.sh" ]; then
  install -m 755 "$SCRIPT_DIR/uninstall.sh" "$PREFIX/bin/fbiwaf-uninstall"
  ln -sf "$PREFIX/bin/fbiwaf-uninstall" /usr/local/bin/fbiwaf-uninstall
fi

# 安装规则集
if [ -d "$SCRIPT_DIR/rules" ]; then
  cp -f "$SCRIPT_DIR/rules/"*.conf "$RULES_DIR/" 2>/dev/null || true
  RULE_CNT="$(find "$RULES_DIR" -maxdepth 1 -name '*.conf' | wc -l)"
  ok "已安装规则文件 $RULE_CNT 个 -> $RULES_DIR"
fi

# ----------------------------------------------------------------------------
# 4. 检测主机访问 IP 并生成控制台自签 HTTPS 证书（可随时更换）
# ----------------------------------------------------------------------------
detect_primary_ip() {
  local ip=""
  if command -v ip >/dev/null 2>&1; then
    ip="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}' || true)"
  fi
  if [ -z "$ip" ]; then
    ip="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
  fi
  [ -n "$ip" ] || ip="127.0.0.1"
  echo "$ip"
}

PRIMARY_IP="$(detect_primary_ip)"
ACCESS_HOST="${CONSOLE_HOST:-$PRIMARY_IP}"

CERT_FILE="$CERT_DIR/console.crt"
KEY_FILE="$CERT_DIR/console.key"

if [ ! -f "$CERT_FILE" ] || [ ! -f "$KEY_FILE" ]; then
  info "正在生成控制台自签 HTTPS 证书（RSA-3072 + SAN: $ACCESS_HOST, 127.0.0.1, localhost）..."
  SAN_LIST="DNS:localhost,IP:127.0.0.1,IP:::1"
  HOST_FQDN="$(hostname -f 2>/dev/null || hostname 2>/dev/null || true)"
  [ -n "$HOST_FQDN" ] && [ "$HOST_FQDN" != "localhost" ] && SAN_LIST="${SAN_LIST},DNS:${HOST_FQDN}"
  if echo "$ACCESS_HOST" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$'; then
    [ "$ACCESS_HOST" != "127.0.0.1" ] && SAN_LIST="${SAN_LIST},IP:${ACCESS_HOST}"
  elif echo "$ACCESS_HOST" | grep -q ':'; then
    SAN_LIST="${SAN_LIST},IP:${ACCESS_HOST}"
  else
    SAN_LIST="${SAN_LIST},DNS:${ACCESS_HOST}"
  fi

  TMP_EXT="$(mktemp)"
  cat > "$TMP_EXT" <<EOF
[req]
default_bits = 3072
prompt = no
default_md = sha256
distinguished_name = dn
x509_extensions = v3_ext

[dn]
CN = ${ACCESS_HOST}
O = FBI-WAF Self-Signed Console

[v3_ext]
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = ${SAN_LIST}
EOF
  openssl req -x509 -nodes -days 3650 -newkey rsa:3072 \
    -keyout "$KEY_FILE" -out "$CERT_FILE" -config "$TMP_EXT" >/dev/null 2>&1
  rm -f "$TMP_EXT"
  chmod 640 "$CERT_FILE"
  chmod 600 "$KEY_FILE"
  ok "自签 HTTPS 证书已生成: $CERT_FILE"
else
  ok "检测到已有控制台证书，保留现有证书: $CERT_FILE"
fi

# ----------------------------------------------------------------------------
# 5. 部署军工级密码保险箱隔离主密钥（systemd LoadCredential RAM 注入）与 config.json
# ----------------------------------------------------------------------------
CONF_FILE="$ETC_DIR/config.json"
CRED_FILE="$ETC_DIR/credentials.txt"
GENERATED_NEW_CREDS=0

SYSTEMD_VER=0
USE_LOAD_CREDENTIAL=0
if [ "$NO_SYSTEMD" -eq 0 ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  SYSTEMD_VER="$(systemctl --version 2>/dev/null | awk 'NR==1{print $2}' | sed -E 's/[^0-9].*$//' || echo 0)"
  [ -n "$SYSTEMD_VER" ] || SYSTEMD_VER=0
  if [ "$SYSTEMD_VER" -ge 247 ]; then
    USE_LOAD_CREDENTIAL=1
  fi
fi

# 确定主密钥存放位置：
# - systemd >= 247: 存放于 /etc/fbi-waf/vault/master.key（root:root 0400，fbiwaf 进程磁盘不可读，
#   仅由 systemd PID 1 通过 LoadCredential 挂载至服务私密 tmpfs 内存 %d/master.key）
# - 旧版 systemd / 无 systemd: 存放于 /var/lib/fbi-waf/vault/master.key（0600，与 config.json 物理分离）
if [ -n "$CUSTOM_MASTER_KEY_FILE" ]; then
  VAULT_KEY_FILE="$CUSTOM_MASTER_KEY_FILE"
  VAULT_DIR="$(dirname "$VAULT_KEY_FILE")"
elif [ "$USE_LOAD_CREDENTIAL" -eq 1 ]; then
  VAULT_DIR="$ETC_DIR/vault"
  VAULT_KEY_FILE="$VAULT_DIR/master.key"
else
  VAULT_DIR="$VAR_DIR/vault"
  VAULT_KEY_FILE="$VAULT_DIR/master.key"
fi

mkdir -p "$VAULT_DIR"
if [ ! -f "$VAULT_KEY_FILE" ]; then
  if [ -n "${FBIWAF_MASTER_KEY:-}" ]; then
    printf '%s\n' "${FBIWAF_MASTER_KEY}" > "$VAULT_KEY_FILE"
    ok "已导入环境变量 FBIWAF_MASTER_KEY 至隔离密钥库: $VAULT_KEY_FILE"
  elif [ "$USE_LOAD_CREDENTIAL" -eq 1 ] && [ -f "$VAR_DIR/vault/master.key" ]; then
    cp -p "$VAR_DIR/vault/master.key" "$VAULT_KEY_FILE"
    ok "已迁移既有保险箱主密钥至 systemd LoadCredential 隔离区: $VAULT_KEY_FILE"
  else
    openssl rand -hex 32 > "$VAULT_KEY_FILE"
    ok "已生成 256-bit 军工级密码保险箱主密钥: $VAULT_KEY_FILE"
  fi
else
  ok "检测到已有军工级密码保险箱主密钥，保留现有密钥: $VAULT_KEY_FILE"
fi
chmod 700 "$VAULT_DIR"
chmod 600 "$VAULT_KEY_FILE"

# 构造具体规则文件路径 JSON 数组（fbiwaf 不接受 *.conf 通配符）
RULES_FILES_JSON=""
while IFS= read -r rf; do
  [ -n "$rf" ] || continue
  [ -n "$RULES_FILES_JSON" ] && RULES_FILES_JSON="${RULES_FILES_JSON}, "
  RULES_FILES_JSON="${RULES_FILES_JSON}\"${rf}\""
done < <(find "$RULES_DIR" -maxdepth 1 -name '*.conf' -type f 2>/dev/null | sort)

if [ ! -f "$CONF_FILE" ]; then
  if [ -z "$ADMIN_PASS" ]; then
    ADMIN_PASS="$(openssl rand -base64 24 | tr -dc 'A-Za-z0-9@#%+=_' | head -c 16)"
  fi
  ADMIN_HASH="$(FBIWAF_DATA_DIR="$VAR_DIR" FBIWAF_MASTER_KEY_FILE="$VAULT_KEY_FILE" "$PREFIX/bin/fbiwaf" -hashpass "$ADMIN_PASS" -cost 12)"
  ADMIN_SECRET="$("$PREFIX/bin/fbiwaf" -gensecret)"
  API_TOKEN="fbi_$(openssl rand -hex 24)"

  cat > "$CONF_FILE" <<EOF
{
  "version": "2.2.0",
  "mode": "monitor",
  "server": {
    "http_listen": ":${HTTP_PORT}",
    "https_listen": ":${HTTPS_PORT}",
    "admin_listen": "${ADMIN_LISTEN}",
    "proxy_ip_header": "X-Forwarded-For",
    "trusted_proxies": ["127.0.0.1/32", "::1/128"],
    "read_timeout": 30,
    "idle_timeout": 90,
    "max_header_bytes": 32768
  },
  "sites": [
    {
      "id": "default",
      "name": "默认示例站点",
      "domains": ["*"],
      "upstream": "http://127.0.0.1:18080",
      "mode": "monitor",
      "cc": {
        "enabled": true,
        "rps": 60,
        "burst": 120,
        "window_sec": 10,
        "challenge": true,
        "challenge_ttl": 3600,
        "auto_ban_sec": 300
      }
    }
  ],
  "rules": {
    "files": [${RULES_FILES_JSON}],
    "paranoia": 1,
    "inbound_threshold": 5,
    "outbound_threshold": 4,
    "body_limit": 8388608,
    "semantic": true,
    "audit_only": false
  },
  "audit": {
    "dir": "${VAR_DIR}/audit",
    "retain_days": 180,
    "max_events": 10000,
    "max_mb": 256,
    "compress": true,
    "max_events_per_sec": 5000,
    "max_total_mb": 10240
  },
  "admin": {
    "listen": "${ADMIN_LISTEN}",
    "user": "${ADMIN_USER}",
    "password": "${ADMIN_HASH}",
    "secret": "${ADMIN_SECRET}",
    "api_token": "${API_TOKEN}",
    "tls_cert_file": "${CERT_FILE}",
    "tls_key_file": "${KEY_FILE}",
    "allow_plain": false
  },
  "data_retention": {
    "access_log_days": 180,
    "alert_days": 180,
    "evidence_raw_days": 90,
    "audit_log_days": 1095,
    "disk_warn_pct": 80,
    "disk_emergency_pct": 90
  }
}
EOF
  chmod 640 "$CONF_FILE"

  cat > "$CRED_FILE" <<EOF
FBI-WAF 控制台初始凭据（生成时间: $(date -u +%Y-%m-%dT%H:%M:%SZ)）
控制台地址: https://${ACCESS_HOST}:${ADMIN_PORT}/
本机地址:   https://127.0.0.1:${ADMIN_PORT}/
管理员账号: ${ADMIN_USER}
管理员密码: ${ADMIN_PASS}
密码加密:   Argon2id (64MiB, t=3, p=4) + HMAC-SHA512 Pepper + AES-256-GCM AEAD
主密钥路径: ${VAULT_KEY_FILE}（独立隔离存储，严禁与 config.json 共同外泄）
API Token:  ${API_TOKEN}
控制台证书: ${CERT_FILE}
控制台私钥: ${KEY_FILE}
更换证书:   sudo fbiwaf-cert replace --cert /path/to/fullchain.pem --key /path/to/privkey.pem
EOF
  chmod 600 "$CRED_FILE"
  GENERATED_NEW_CREDS=1
  ok "已生成军工级安全配置 $CONF_FILE（Argon2id+Pepper+AES-256-GCM 信封 + 自签 HTTPS）"
else
  if grep -q 'rules/\*\.conf' "$CONF_FILE" 2>/dev/null; then
    sed -i "s|\"${RULES_DIR}/\*\.conf\"|${RULES_FILES_JSON}|g" "$CONF_FILE"
    ok "已自动修复既有配置中的 rules/*.conf 路径为具体规则文件列表"
  else
    warn "检测到已有配置 $CONF_FILE，已保留原配置与凭据"
  fi
fi

chown -R "$SVC_USER:$SVC_USER" "$ETC_DIR" "$VAR_DIR" "$LOG_DIR"
[ -f "$CRED_FILE" ] && chown root:root "$CRED_FILE" && chmod 600 "$CRED_FILE"
# 最高安全隔离：使用 systemd LoadCredential 时主密钥仅归 root:root 0400，WAF 进程磁盘不可读
if [ "$USE_LOAD_CREDENTIAL" -eq 1 ]; then
  chown root:root "$VAULT_DIR" "$VAULT_KEY_FILE"
  chmod 700 "$VAULT_DIR"
  chmod 400 "$VAULT_KEY_FILE"
  ok "主密钥已锁定为 root:root 0400（将通过 systemd LoadCredential 注入 RAM 隔离区）"
else
  chown "$SVC_USER:$SVC_USER" "$VAULT_DIR" "$VAULT_KEY_FILE"
  chmod 700 "$VAULT_DIR"
  chmod 600 "$VAULT_KEY_FILE"
  ok "主密钥已锁定为 $SVC_USER 0600 独立文件（与 config.json 物理分离）"
fi

# 启动前配置与规则预检门禁
info "执行启动前配置与规则预检..."
FBIWAF_DATA_DIR="$VAR_DIR" FBIWAF_MASTER_KEY_FILE="$VAULT_KEY_FILE" "$PREFIX/bin/fbiwaf" -config "$CONF_FILE" -check
ok "配置与规则预检通过"

# ----------------------------------------------------------------------------
# 6. 安装并启动 systemd 服务
# ----------------------------------------------------------------------------
if [ "$NO_SYSTEMD" -eq 0 ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  MEM_LIMIT_MIB=512
  if [ "$MEM_MB" -ge 4096 ]; then
    MEM_LIMIT_MIB=$((MEM_MB * 85 / 100))
  elif [ "$MEM_MB" -ge 2048 ]; then
    MEM_LIMIT_MIB=$((MEM_MB * 80 / 100))
  elif [ "$MEM_MB" -ge 1024 ]; then
    MEM_LIMIT_MIB=$((MEM_MB * 75 / 100))
  elif [ "$MEM_MB" -gt 256 ]; then
    MEM_LIMIT_MIB=$((MEM_MB * 65 / 100))
  fi

  # 内核网络高并发参数优化（容器环境下自动忽略不可写键）
  if [ -d /etc/sysctl.d ] && command -v sysctl >/dev/null 2>&1; then
    cat > /etc/sysctl.d/99-fbi-waf.conf <<'SYSCTL_EOF'
net.core.somaxconn = 65535
net.ipv4.tcp_max_syn_backlog = 65535
net.core.netdev_max_backlog = 16384
net.ipv4.tcp_tw_reuse = 1
net.ipv4.ip_local_port_range = 1024 65535
SYSCTL_EOF
    sysctl --system >/dev/null 2>&1 || sysctl -p /etc/sysctl.d/99-fbi-waf.conf >/dev/null 2>&1 || true
  fi

  UNIT_FILE="/etc/systemd/system/${SVC_NAME}.service"
  if [ "$USE_LOAD_CREDENTIAL" -eq 1 ]; then
    VAULT_UNIT_LINES="$(cat <<VEOF
LoadCredential=master.key:${VAULT_KEY_FILE}
Environment=FBIWAF_MASTER_KEY_FILE=%d/master.key
InaccessiblePaths=${VAULT_DIR}
VEOF
)"
  else
    VAULT_UNIT_LINES="Environment=FBIWAF_MASTER_KEY_FILE=${VAULT_KEY_FILE}"
  fi

  cat > "$UNIT_FILE" <<EOF
[Unit]
Description=FBI-WAF Integrated Web Application Firewall
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${SVC_USER}
Group=${SVC_USER}
Environment=FBIWAF_DATA_DIR=${VAR_DIR}
${VAULT_UNIT_LINES}
Environment=GOMEMLIMIT=${MEM_LIMIT_MIB}MiB
Environment=GOMAXPROCS=0
WorkingDirectory=${VAR_DIR}
ExecStart=${PREFIX}/bin/fbiwaf -config ${CONF_FILE}
ExecReload=/bin/kill -HUP \$MAINPID
Restart=on-failure
RestartSec=3
LimitNOFILE=1048576
TasksMax=infinity
UMask=0027
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
LockPersonality=true
ReadWritePaths=${ETC_DIR} ${VAR_DIR} ${LOG_DIR}
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable "$SVC_NAME" >/dev/null 2>&1 || true
  systemctl restart "$SVC_NAME"
  sleep 2
  if systemctl is-active --quiet "$SVC_NAME"; then
    ok "systemd 服务 ${SVC_NAME} 已启动并设为开机自启"
  else
    journalctl -u "$SVC_NAME" -n 20 --no-pager >&2 || true
    die "systemd 服务启动失败，请检查上方日志"
  fi

  # 控制台 HTTPS 存活验证
  if curl -sk --max-time 5 "https://127.0.0.1:${ADMIN_PORT}/" >/dev/null 2>&1; then
    ok "控制台 HTTPS 监听自检通过（https://127.0.0.1:${ADMIN_PORT}/）"
  else
    warn "控制台 HTTPS 端口暂未响应，请执行 systemctl status ${SVC_NAME} 确认"
  fi
else
  warn "跳过 systemd 启动（--no-systemd 或非 systemd 环境），可手动运行："
  echo "  FBIWAF_DATA_DIR=${VAR_DIR} FBIWAF_MASTER_KEY_FILE=${VAULT_KEY_FILE} ${PREFIX}/bin/fbiwaf -config ${CONF_FILE}"
fi

# 防火墙提示
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"; then
  info "检测到 UFW 防火墙已启用，如需远程访问控制台请放行端口: sudo ufw allow ${ADMIN_PORT}/tcp"
elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
  info "检测到 firewalld 已启用，如需远程访问控制台请放行端口: sudo firewall-cmd --permanent --add-port=${ADMIN_PORT}/tcp && sudo firewall-cmd --reload"
fi

# ----------------------------------------------------------------------------
# 7. 输出控制台地址、账号密码与证书更换说明
# ----------------------------------------------------------------------------
echo ""
echo "=================================================================="
echo "  FBI-WAF 安装完成！"
echo "=================================================================="
echo "  控制台 HTTPS 地址 : https://${ACCESS_HOST}:${ADMIN_PORT}/"
echo "  本机 HTTPS 地址   : https://127.0.0.1:${ADMIN_PORT}/"
if [ "$GENERATED_NEW_CREDS" -eq 1 ]; then
  echo "  管理员账号        : ${ADMIN_USER}"
  echo "  管理员密码        : ${ADMIN_PASS}"
  echo "  API Token         : ${API_TOKEN}"
  echo "  凭据备份文件      : ${CRED_FILE}（仅 root 可读，请妥善保存后删除）"
else
  echo "  管理员凭据        : 沿用已有配置（参见 ${CRED_FILE}）"
fi
echo "------------------------------------------------------------------"
echo "  军工级密码保险箱（Argon2id 64MiB + HMAC-SHA512 Pepper + AES-256-GCM）："
if [ "$USE_LOAD_CREDENTIAL" -eq 1 ]; then
  echo "    隔离模式 : systemd LoadCredential RAM 零落盘注入（systemd ${SYSTEMD_VER} · 最高生产级）"
  echo "    主密钥   : ${VAULT_KEY_FILE}（root:root 0400，WAF 进程磁盘不可见）"
else
  echo "    隔离模式 : 独立 0600 密钥文件（与 config.json 物理分离）"
  echo "    主密钥   : ${VAULT_KEY_FILE}"
fi
echo "    进阶加固 : 生产环境如需接 KMS/Vault，可改用环境变量 FBIWAF_MASTER_KEY 或 --master-key-file"
echo "    重要提示 : 请单独异地备份主密钥文件（切勿与 config.json 存在同一备份中）"
echo "------------------------------------------------------------------"
echo "  HTTPS 证书说明（当前为自签证书，浏览器首次访问请信任/继续）："
echo "    证书路径 : ${CERT_FILE}"
echo "    私钥路径 : ${KEY_FILE}"
echo "    更换证书 : sudo fbiwaf-cert replace --cert <证书.pem> --key <私钥.key>"
echo "    重签证书 : sudo fbiwaf-cert selfsign --domain <域名> --ip <IP>"
echo "    查看证书 : sudo fbiwaf-cert info"
echo "    一键更新 : sudo fbiwaf-update（或 curl -fsSL https://waf.plus/update.sh | sudo bash）"
echo "    重置密码 : sudo fbiwaf-reset-password（或 curl -fsSL https://waf.plus/reset-password.sh | sudo bash）"
echo "    一键卸载 : sudo fbiwaf-uninstall（或 curl -fsSL https://waf.plus/uninstall.sh | sudo bash）"
echo "    版本回滚 : sudo fbiwaf-update --rollback"
echo "    （控制台支持证书热加载，替换后 2 秒内自动生效，无需中断业务）"
echo "=================================================================="
