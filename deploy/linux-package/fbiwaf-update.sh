#!/usr/bin/env bash
# ============================================================================
# FBI-WAF Pro 官方一键无损更新与自动回滚脚本 (https://waf.plus/update.sh)
# 用法:
#   curl -fsSL https://waf.plus/update.sh | sudo bash
#   sudo fbiwaf-update
#   sudo fbiwaf-update --version 2.2.0
#   sudo fbiwaf-update --offline ./fbi-waf-2.2.0-linux-amd64.tar.gz
#   sudo fbiwaf-update --rollback
# 特性:
#   1) 自动检测当前已安装版本与远端最新版本（latest.json）
#   2) 默认强制 SHA-256 供应链完整性校验
#   3) 升级前全量备份现有二进制、配置与规则至 /var/backups/fbi-waf/
#   4) 替换前使用新二进制执行 -check 配置预检，校验不过零中断中止
#   5) 原子替换二进制、重启 systemd 并进行 HTTPS 存活探活；探活失败自动回滚
#   6) 完整保留站点策略、ACME/自定义证书、管理员凭据、AI 0600 密钥与自学习数据
# ============================================================================
set -euo pipefail

FBIWAF_BASE_URL="${FBIWAF_BASE_URL:-https://waf.plus/releases}"
PREFIX="${FBIWAF_PREFIX:-/opt/fbi-waf}"
ETC_DIR="${FBIWAF_ETC_DIR:-/etc/fbi-waf}"
VAR_DIR="${FBIWAF_VAR_DIR:-/var/lib/fbi-waf}"
BACKUP_ROOT="${FBIWAF_BACKUP_DIR:-/var/backups/fbi-waf}"
SVC_NAME="${FBIWAF_SVC_NAME:-fbi-waf}"
SVC_USER="${FBIWAF_SVC_USER:-fbiwaf}"
DEFAULT_VERSION="2.2.0"

TARGET_VERSION=""
OFFLINE_PKG=""
DO_ROLLBACK=0
FORCE_UPDATE=0
ALLOW_UNVERIFIED=0
NO_RESTART=0
ADDED_VAULT_DROPIN=0
VAULT_DROPIN_FILE="/etc/systemd/system/${SVC_NAME}.service.d/10-vault.conf"

if [ -t 1 ]; then
  C_INFO='\033[0;36m'; C_OK='\033[0;32m'; C_WARN='\033[0;33m'; C_ERR='\033[0;31m'; C_RST='\033[0m'
else
  C_INFO=''; C_OK=''; C_WARN=''; C_ERR=''; C_RST=''
fi

info() { printf "${C_INFO}[INFO]${C_RST} %s\n" "$*"; }
ok()   { printf "${C_OK}[OK]${C_RST}   %s\n" "$*"; }
warn() { printf "${C_WARN}[WARN]${C_RST} %s\n" "$*"; }
err()  { printf "${C_ERR}[ERR]${C_RST}  %s\n" "$*" >&2; }
die()  { err "$*"; exit 1; }

usage() {
  cat <<'EOF'
FBI-WAF Pro 一键无损更新工具 (fbiwaf-update / update.sh)

用法:
  curl -fsSL https://waf.plus/update.sh | sudo bash
  sudo fbiwaf-update [选项]

选项:
  --version <版本号>     指定更新目标版本（缺省自动读取 latest.json，默认 2.2.0）
  --offline <tar.gz>     使用本地离线安装包执行无损更新（不访问公网）
  --rollback             一键回滚至最近一次升级前的备份版本
  --force                即使当前版本号相同仍强制重新安装二进制
  --base-url <URL>       自定义发布源地址（默认 https://waf.plus/releases）
  --no-restart           仅替换二进制与预检，不自动重启 systemd 服务
  --allow-unverified     允许在缺少校验文件时继续（不推荐）
  -h, --help             显示帮助信息
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --version)          shift; TARGET_VERSION="${1:?需要指定版本号}" ;;
    --offline)          shift; OFFLINE_PKG="${1:?需要指定离线包路径}" ;;
    --rollback)         DO_ROLLBACK=1 ;;
    --force)            FORCE_UPDATE=1 ;;
    --base-url)         shift; FBIWAF_BASE_URL="${1:?需要指定下载源 URL}" ;;
    --no-restart)       NO_RESTART=1 ;;
    --allow-unverified) ALLOW_UNVERIFIED=1 ;;
    -h|--help)          usage; exit 0 ;;
    *)                  usage; die "未知参数: $1" ;;
  esac
  shift
done

[ "$(uname -s)" = "Linux" ] || die "仅支持 Linux 系统，当前系统: $(uname -s)"
if [ "$(id -u)" -ne 0 ]; then
  if [ -f "$0" ] && command -v sudo >/dev/null 2>&1; then
    exec sudo -E bash "$0" "$@"
  fi
  die "请使用 root 权限运行（例如: curl -fsSL https://waf.plus/update.sh | sudo bash）"
fi

RAW_ARCH="$(uname -m)"
case "$RAW_ARCH" in
  x86_64|amd64)  ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *)             die "暂不支持的 CPU 架构: $RAW_ARCH（支持 amd64 / arm64）" ;;
esac

BIN_PATH="${PREFIX}/bin/fbiwaf"
CONF_FILE="${ETC_DIR}/config.json"
RULES_DIR="${ETC_DIR}/rules"

download_file() {
  local url="$1" dst="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --retry 3 --connect-timeout 15 --max-time 300 -o "$dst" "$url"
  elif command -v wget >/dev/null 2>&1; then
    wget -q --timeout=30 -O "$dst" "$url"
  else
    die "未检测到 curl 或 wget，无法在线下载更新包"
  fi
}

calc_sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    die "未找到 sha256sum 或 shasum，无法校验完整性"
  fi
}

detect_current_version() {
  if [ -x "$BIN_PATH" ]; then
    "$BIN_PATH" -version 2>/dev/null | sed -n 's/.*version=\([^ ]*\).*/\1/p' | head -n1 || echo "unknown"
  else
    echo "not_installed"
  fi
}

detect_admin_port() {
  if [ -f "$CONF_FILE" ]; then
    local port
    port="$(grep -E '"admin_listen"|"listen"' "$CONF_FILE" | head -n1 | sed -E 's/.*:([0-9]+)".*/\1/' || true)"
    case "$port" in
      ''|*[!0-9]*) echo "9443" ;;
      *) echo "$port" ;;
    esac
  else
    echo "9443"
  fi
}

wait_service_healthy() {
  if [ "$NO_RESTART" -eq 1 ] || ! command -v systemctl >/dev/null 2>&1 || [ ! -d /run/systemd/system ]; then
    return 0
  fi
  local admin_port
  admin_port="$(detect_admin_port)"
  local attempt=0
  while [ "$attempt" -lt 15 ]; do
    if systemctl is-active --quiet "$SVC_NAME"; then
      if command -v curl >/dev/null 2>&1; then
        if curl -sk --max-time 2 "https://127.0.0.1:${admin_port}/" >/dev/null 2>&1 || \
           curl -s --max-time 2 "http://127.0.0.1:${admin_port}/" >/dev/null 2>&1; then
          return 0
        fi
      else
        return 0
      fi
    fi
    attempt=$((attempt + 1))
    sleep 1
  done
  return 1
}

restore_backup() {
  local bdir="$1"
  [ -d "$bdir" ] || die "未找到有效备份目录: $bdir"
  [ -f "${bdir}/fbiwaf" ] || die "备份目录缺少 fbiwaf 二进制: $bdir"

  warn "正在从备份回滚: ${bdir}"
  install -m 755 "${bdir}/fbiwaf" "${BIN_PATH}.rollback"
  mv -f "${BIN_PATH}.rollback" "$BIN_PATH"
  [ -f "${bdir}/config.json" ] && cp -a "${bdir}/config.json" "$CONF_FILE"
  if [ -d "${bdir}/rules" ]; then
    mkdir -p "$RULES_DIR"
    cp -a "${bdir}/rules/." "$RULES_DIR/"
  fi
  if id "$SVC_USER" >/dev/null 2>&1; then
    chown -R "${SVC_USER}:${SVC_USER}" "$ETC_DIR" 2>/dev/null || true
    [ -f "${ETC_DIR}/credentials.txt" ] && chown root:root "${ETC_DIR}/credentials.txt" && chmod 600 "${ETC_DIR}/credentials.txt"
    if [ -d "${ETC_DIR}/vault" ]; then
      chown -R root:root "${ETC_DIR}/vault" && chmod 700 "${ETC_DIR}/vault"
      [ -f "${ETC_DIR}/vault/master.key" ] && chmod 400 "${ETC_DIR}/vault/master.key"
    fi
  fi
  if [ "$ADDED_VAULT_DROPIN" -eq 1 ] && [ -f "$VAULT_DROPIN_FILE" ]; then
    rm -f "$VAULT_DROPIN_FILE"
    rmdir "$(dirname "$VAULT_DROPIN_FILE")" 2>/dev/null || true
  fi
  if [ "$NO_RESTART" -eq 0 ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl daemon-reload 2>/dev/null || true
    systemctl restart "$SVC_NAME"
    if wait_service_healthy; then
      ok "已成功回滚并恢复服务运行（当前版本: $(detect_current_version)）"
    else
      die "回滚后服务仍未就绪，请执行 journalctl -u ${SVC_NAME} -n 30 排查"
    fi
  else
    ok "回滚文件已恢复（当前版本: $(detect_current_version)）"
  fi
}

# ----------------------------------------------------------------------------
# 回滚模式
# ----------------------------------------------------------------------------
if [ "$DO_ROLLBACK" -eq 1 ]; then
  LATEST_BK="${BACKUP_ROOT}/latest"
  [ -L "$LATEST_BK" ] || [ -d "$LATEST_BK" ] || die "未找到可回滚的历史备份（${LATEST_BK} 不存在）"
  restore_backup "$(readlink -f "$LATEST_BK")"
  exit 0
fi

# ----------------------------------------------------------------------------
# 检查当前安装状态
# ----------------------------------------------------------------------------
if [ ! -x "$BIN_PATH" ]; then
  die "未检测到已安装的 FBI-WAF（${BIN_PATH} 不存在）。全新安装请运行: curl -fsSL https://waf.plus/install.sh | sudo bash"
fi

CURRENT_VER="$(detect_current_version)"

TMP_DIR="$(mktemp -d /tmp/fbi-waf-update.XXXXXX)"
cleanup() { rm -rf "$TMP_DIR"; }
trap cleanup EXIT

echo "=================================================================="
echo "  FBI-WAF Pro 一键无损更新程序 (https://waf.plus)"
echo "=================================================================="
info "当前已安装版本: v${CURRENT_VER} | 架构: Linux / ${ARCH}"

# ----------------------------------------------------------------------------
# 确定目标版本与下载/定位更新包
# ----------------------------------------------------------------------------
PKG_FILE=""
if [ -n "$OFFLINE_PKG" ]; then
  [ -f "$OFFLINE_PKG" ] || die "离线安装包不存在: $OFFLINE_PKG"
  PKG_FILE="$OFFLINE_PKG"
  info "使用离线包更新: $PKG_FILE"
else
  if [ -z "$TARGET_VERSION" ]; then
    if download_file "${FBIWAF_BASE_URL%/}/latest.json" "${TMP_DIR}/latest.json" 2>/dev/null; then
      TARGET_VERSION="$(sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "${TMP_DIR}/latest.json" | head -n1 || true)"
    fi
    [ -n "$TARGET_VERSION" ] || TARGET_VERSION="$DEFAULT_VERSION"
  fi

  info "目标更新版本  : v${TARGET_VERSION}"
  if [ "$CURRENT_VER" = "$TARGET_VERSION" ] && [ "$FORCE_UPDATE" -eq 0 ]; then
    ok "当前已是最新版本 v${CURRENT_VER}，无需重复更新（强制覆盖请加 --force）"
    exit 0
  fi

  PKG_NAME="fbi-waf-${TARGET_VERSION}-linux-${ARCH}.tar.gz"
  SUM_NAME="fbi-waf-${TARGET_VERSION}-linux-SHA256SUMS.txt"
  PKG_URL="${FBIWAF_BASE_URL%/}/${PKG_NAME}"
  SUM_URL="${FBIWAF_BASE_URL%/}/${SUM_NAME}"
  PKG_FILE="${TMP_DIR}/${PKG_NAME}"

  info "正在下载更新包: ${PKG_URL}"
  download_file "$PKG_URL" "$PKG_FILE"
  ok "更新包下载完成: ${PKG_NAME}"

  if download_file "$SUM_URL" "${TMP_DIR}/${SUM_NAME}" 2>/dev/null; then
    info "正在强制校验 SHA-256 完整性..."
    EXPECTED="$(awk -v f="${PKG_NAME}" '$2 == f || $2 == "*"f {print $1; exit}' "${TMP_DIR}/${SUM_NAME}")"
    if [ -z "$EXPECTED" ]; then
      [ "$ALLOW_UNVERIFIED" -eq 1 ] || die "校验清单中未找到 ${PKG_NAME} 的摘要记录，拒绝更新"
      warn "校验清单中未找到 ${PKG_NAME}，已按 --allow-unverified 继续"
    else
      ACTUAL="$(calc_sha256 "$PKG_FILE")"
      [ "$EXPECTED" = "$ACTUAL" ] || die "SHA-256 校验失败！期望: ${EXPECTED}，实际: ${ACTUAL}"
      ok "SHA-256 校验通过 (${ACTUAL:0:16}...)"
    fi
  else
    [ "$ALLOW_UNVERIFIED" -eq 1 ] || die "无法下载 SHA-256 校验清单 (${SUM_URL})，已中止更新"
    warn "未能下载校验文件，已按 --allow-unverified 跳过校验"
  fi
fi

# ----------------------------------------------------------------------------
# 解压并定位新二进制
# ----------------------------------------------------------------------------
info "正在解压更新包..."
tar -xzf "$PKG_FILE" -C "$TMP_DIR"

NEW_BIN="$(find "$TMP_DIR" -maxdepth 3 -type f -path '*/bin/fbiwaf' | head -n1 || true)"
[ -n "$NEW_BIN" ] || die "更新包内未找到 bin/fbiwaf 二进制文件"
chmod +x "$NEW_BIN"
NEW_DIR="$(cd "$(dirname "$NEW_BIN")/.." && pwd)"
NEW_VER="$("$NEW_BIN" -version 2>/dev/null | sed -n 's/.*version=\([^ ]*\).*/\1/p' | head -n1 || echo "${TARGET_VERSION:-unknown}")"
ok "已校验新二进制版本: v${NEW_VER}"

if [ "$CURRENT_VER" = "$NEW_VER" ] && [ "$FORCE_UPDATE" -eq 0 ]; then
  ok "当前版本已是 v${NEW_VER}，无需更新（强制覆盖请加 --force）"
  exit 0
fi

# ----------------------------------------------------------------------------
# 预检门禁（在改动任何生产文件之前）
# ----------------------------------------------------------------------------
VAULT_CHECK_ENV=("FBIWAF_DATA_DIR=${VAR_DIR}")
if [ -n "${FBIWAF_MASTER_KEY:-}" ]; then
  VAULT_CHECK_ENV+=("FBIWAF_MASTER_KEY=${FBIWAF_MASTER_KEY}")
elif [ -n "${FBIWAF_MASTER_KEY_FILE:-}" ]; then
  VAULT_CHECK_ENV+=("FBIWAF_MASTER_KEY_FILE=${FBIWAF_MASTER_KEY_FILE}")
elif [ -f "${ETC_DIR}/vault/master.key" ]; then
  VAULT_CHECK_ENV+=("FBIWAF_MASTER_KEY_FILE=${ETC_DIR}/vault/master.key")
elif [ -f "${VAR_DIR}/vault/master.key" ]; then
  VAULT_CHECK_ENV+=("FBIWAF_MASTER_KEY_FILE=${VAR_DIR}/vault/master.key")
fi

if [ -f "$CONF_FILE" ]; then
  info "正在使用新版本二进制执行配置与规则预检（-check）..."
  env "${VAULT_CHECK_ENV[@]}" "$NEW_BIN" -config "$CONF_FILE" -check || die "新版本配置预检未通过，已中止升级，当前服务未受任何影响"
  ok "配置与规则预检通过"
fi

# ----------------------------------------------------------------------------
# 全量备份当前版本
# ----------------------------------------------------------------------------
TS="$(date +%Y%m%d-%H%M%S)"
BK_DIR="${BACKUP_ROOT}/backup-${TS}-v${CURRENT_VER}"
mkdir -p "$BK_DIR"
chmod 700 "$BACKUP_ROOT" "$BK_DIR"

cp -a "$BIN_PATH" "${BK_DIR}/fbiwaf"
[ -f "$CONF_FILE" ] && cp -a "$CONF_FILE" "${BK_DIR}/config.json"
[ -d "$RULES_DIR" ] && cp -a "$RULES_DIR" "${BK_DIR}/rules"
ln -sfn "$BK_DIR" "${BACKUP_ROOT}/latest"
ok "已完整备份旧版本至: ${BK_DIR}"

# ----------------------------------------------------------------------------
# 原子替换二进制与辅助工具（不覆盖证书、凭据、AI 密钥与用户站点配置）
# ----------------------------------------------------------------------------
info "正在原子替换程序与运维工具..."
install -m 755 "$NEW_BIN" "${BIN_PATH}.new"
mv -f "${BIN_PATH}.new" "$BIN_PATH"
ln -sf "$BIN_PATH" /usr/local/bin/fbiwaf

for tool in fbiwaf-cert fbiwaf-reset-password fbiwaf-update; do
  if [ -f "${NEW_DIR}/bin/${tool}" ]; then
    install -m 755 "${NEW_DIR}/bin/${tool}" "${PREFIX}/bin/${tool}.new"
    mv -f "${PREFIX}/bin/${tool}.new" "${PREFIX}/bin/${tool}"
    ln -sf "${PREFIX}/bin/${tool}" "/usr/local/bin/${tool}"
  fi
done
if [ -f "${NEW_DIR}/uninstall.sh" ]; then
  install -m 755 "${NEW_DIR}/uninstall.sh" "${PREFIX}/bin/fbiwaf-uninstall.new"
  mv -f "${PREFIX}/bin/fbiwaf-uninstall.new" "${PREFIX}/bin/fbiwaf-uninstall"
  ln -sf "${PREFIX}/bin/fbiwaf-uninstall" /usr/local/bin/fbiwaf-uninstall
fi

if [ -d "${NEW_DIR}/rules" ]; then
  mkdir -p "$RULES_DIR"
  cp -f "${NEW_DIR}/rules/"*.conf "$RULES_DIR/" 2>/dev/null || true
fi

if id "$SVC_USER" >/dev/null 2>&1; then
  chown -R "${SVC_USER}:${SVC_USER}" "$RULES_DIR" 2>/dev/null || true
  # 修复可能由旧版 root -check 遗留的 /var/lib/fbi-waf/vault 属主权限，避免 fbiwaf 账号启动无权读取
  if [ -d "${VAR_DIR}/vault" ]; then
    chown -R "${SVC_USER}:${SVC_USER}" "${VAR_DIR}/vault" 2>/dev/null || true
    chmod 700 "${VAR_DIR}/vault" 2>/dev/null || true
    [ -f "${VAR_DIR}/vault/master.key" ] && chmod 600 "${VAR_DIR}/vault/master.key" 2>/dev/null || true
  fi
fi

# 自动为存量节点升级军工级密码保险箱隔离（systemd >= 247 自动挂载 LoadCredential RAM 隔离）
UNIT_FILE="/etc/systemd/system/${SVC_NAME}.service"
if [ "$NO_RESTART" -eq 0 ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ] && [ -f "$UNIT_FILE" ]; then
  SYSTEMD_VER="$(systemctl --version 2>/dev/null | awk 'NR==1{print $2}' | sed -E 's/[^0-9].*$//' || echo 0)"
  [ -n "$SYSTEMD_VER" ] || SYSTEMD_VER=0
  if [ "$SYSTEMD_VER" -ge 247 ] && ! grep -q 'LoadCredential=master\.key:' "$UNIT_FILE" 2>/dev/null && [ ! -f "$VAULT_DROPIN_FILE" ]; then
    VAULT_DIR="${ETC_DIR}/vault"
    VAULT_KEY="${VAULT_DIR}/master.key"
    mkdir -p "$VAULT_DIR"
    if [ ! -f "$VAULT_KEY" ]; then
      if [ -f "${VAR_DIR}/vault/master.key" ]; then
        cp -p "${VAR_DIR}/vault/master.key" "$VAULT_KEY"
      elif command -v openssl >/dev/null 2>&1; then
        openssl rand -hex 32 > "$VAULT_KEY"
      else
        head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$VAULT_KEY"
        printf '\n' >> "$VAULT_KEY"
      fi
    fi
    chown root:root "$VAULT_DIR" "$VAULT_KEY"
    chmod 700 "$VAULT_DIR"
    chmod 400 "$VAULT_KEY"
    mkdir -p "$(dirname "$VAULT_DROPIN_FILE")"
    cat > "$VAULT_DROPIN_FILE" <<VEOF
[Service]
LoadCredential=master.key:${VAULT_KEY}
Environment=FBIWAF_MASTER_KEY_FILE=%d/master.key
InaccessiblePaths=${VAULT_DIR}
VEOF
    chmod 644 "$VAULT_DROPIN_FILE"
    ADDED_VAULT_DROPIN=1
    systemctl daemon-reload
    ok "已为存量服务自动启用 systemd LoadCredential RAM 零落盘隔离主密钥 (${VAULT_KEY} root:root 0400)"
  fi
fi
ok "二进制与规则集原子更新完成"

# ----------------------------------------------------------------------------
# 平滑重启与存活探活（失败自动回滚）
# ----------------------------------------------------------------------------
if [ "$NO_RESTART" -eq 0 ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  info "正在重启 ${SVC_NAME} 服务并执行健康探活..."
  systemctl restart "$SVC_NAME" || true
  if wait_service_healthy; then
    ok "服务健康探活通过！"
  else
    err "新版本启动后健康探活失败，正在触发自动回滚..."
    journalctl -u "$SVC_NAME" -n 20 --no-pager >&2 || true
    restore_backup "$BK_DIR"
    exit 1
  fi
else
  warn "已跳过 systemd 重启（--no-restart 或非 systemd 环境），请手动重启 fbiwaf 生效"
fi

echo ""
echo "=================================================================="
echo "  FBI-WAF Pro 无损更新完成！"
echo "  升级路径 : v${CURRENT_VER}  --->  v${NEW_VER}"
echo "  历史备份 : ${BK_DIR}"
echo "  应急回滚 : sudo fbiwaf-update --rollback"
echo "=================================================================="
