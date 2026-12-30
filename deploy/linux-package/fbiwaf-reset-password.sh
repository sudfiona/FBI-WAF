#!/usr/bin/env bash
# ============================================================================
# FBI-WAF Pro v2.2.0 一键重置控制台管理员账号密码工具 (https://waf.plus/reset-password.sh)
# 用法:
#   sudo fbiwaf-reset-password
#   curl -fsSL https://waf.plus/reset-password.sh | sudo bash
#   curl -fsSL https://waf.plus/reset-password.sh | sudo bash -s -- --interactive
#   sudo fbiwaf-reset-password --user admin --password 'YourNewStrongPass!2026'
# 特性:
#   1) 自动匹配当前 systemd LoadCredential / 0600 隔离主密钥，生成军工级
#      $fbi-mil$v1$（Argon2id 64MiB + HMAC-SHA512 Pepper + AES-256-GCM AEAD）凭据
#   2) 交互模式强制绑定 /dev/tty，完美兼容 curl | sudo bash 管道执行
#   3) 原子安全更新 credentials.txt（无 sed 特殊字符注入 BUG），严守 0400/0600/0640 权限
# ============================================================================
set -euo pipefail

CONF_FILE="${FBIWAF_CONFIG:-/etc/fbi-waf/config.json}"
CRED_FILE="/etc/fbi-waf/credentials.txt"
BIN_PATH="${FBIWAF_BIN:-/opt/fbi-waf/bin/fbiwaf}"
SVC_NAME="${FBIWAF_SVC_NAME:-fbi-waf}"
SVC_USER="${FBIWAF_SVC_USER:-fbiwaf}"

NEW_USER=""
NEW_PASS=""
INTERACTIVE=0
NO_RESTART=0

usage() {
  cat <<'EOF'
FBI-WAF Pro v2.2.0 控制台管理员账号密码一键重置工具

用法:
  sudo fbiwaf-reset-password [选项]
  curl -fsSL https://waf.plus/reset-password.sh | sudo bash
  curl -fsSL https://waf.plus/reset-password.sh | sudo bash -s -- --interactive

选项:
  -i, --interactive         交互式输入新用户名与密码（不回显、不留命令历史，支持 curl 管道）
  -u, --user <用户名>        同时修改管理员用户名（留空保持原用户名）
  -p, --password <新密码>    直接指定新密码（至少 8 位，支持最长 1024 字节；留空自动生成 16 位强随机密码）
  -c, --config <路径>        指定配置文件路径（默认 /etc/fbi-waf/config.json）
      --no-restart          仅写入军工级加密凭据，不自动重启 fbi-waf 服务
  -h, --help                显示本帮助信息
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    -i|--interactive) INTERACTIVE=1; shift ;;
    -u|--user) NEW_USER="${2:?--user 需要指定用户名}"; shift 2 ;;
    -p|--password) NEW_PASS="${2:?--password 需要指定密码}"; shift 2 ;;
    -c|--config) CONF_FILE="${2:?--config 需要指定配置文件路径}"; shift 2 ;;
    --no-restart) NO_RESTART=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "[ERR] 未知参数: $1" >&2; usage >&2; exit 1 ;;
  esac
done

[ "$(uname -s)" = "Linux" ] || { echo "[ERR] 仅支持 Linux 系统" >&2; exit 1; }
if [ "$(id -u)" -ne 0 ]; then
  echo "[ERR] 请使用 root 或 sudo 权限运行: sudo fbiwaf-reset-password" >&2
  exit 1
fi

if [ ! -x "$BIN_PATH" ]; then
  BIN_PATH="$(command -v fbiwaf || true)"
fi
if [ -z "$BIN_PATH" ] || [ ! -x "$BIN_PATH" ]; then
  echo "[ERR] 未找到 fbiwaf 可执行文件，请检查安装目录 /opt/fbi-waf/bin/fbiwaf" >&2
  exit 1
fi

if [ ! -f "$CONF_FILE" ]; then
  echo "[ERR] 配置文件不存在: $CONF_FILE" >&2
  exit 1
fi

if [ "$INTERACTIVE" -eq 1 ]; then
  [ -r /dev/tty ] || { echo "[ERR] 当前环境无可用终端 /dev/tty，无法使用 --interactive，请改用 --user / --password" >&2; exit 1; }
  printf "新管理员用户名（直接回车保持不变）: " >/dev/tty
  IFS= read -r INPUT_USER </dev/tty || INPUT_USER=""
  [ -n "$INPUT_USER" ] && NEW_USER="$INPUT_USER"
  printf "请输入新密码（至少 8 位，直接回车自动生成 16 位强随机密码）: " >/dev/tty
  IFS= read -r -s INPUT_PASS </dev/tty || INPUT_PASS=""
  printf "\n" >/dev/tty
  if [ -n "$INPUT_PASS" ]; then
    printf "请再次确认新密码: " >/dev/tty
    IFS= read -r -s INPUT_PASS2 </dev/tty || INPUT_PASS2=""
    printf "\n" >/dev/tty
    if [ "$INPUT_PASS" != "$INPUT_PASS2" ]; then
      echo "[ERR] 两次输入的密码不一致，已取消操作" >&2
      exit 1
    fi
    NEW_PASS="$INPUT_PASS"
  fi
fi

if [ -n "$NEW_USER" ]; then
  echo "$NEW_USER" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9_.@-]{0,63}$' || {
    echo "[ERR] 新用户名非法（仅允许字母/数字/._@-，长度 1-64）" >&2
    exit 1
  }
fi
if [ -n "$NEW_PASS" ] && [ "${#NEW_PASS}" -lt 8 ]; then
  echo "[ERR] 新密码长度不能少于 8 位" >&2
  exit 1
fi

ARGS=("-config" "$CONF_FILE" "-reset-password" "-cost" "12")
[ -n "$NEW_USER" ] && ARGS+=("-new-user" "$NEW_USER")
[ -n "$NEW_PASS" ] && ARGS+=("-new-password" "$NEW_PASS")

# 自动定位军工级密码保险箱主密钥，确保重置后的 $fbi-mil$v1$ 信封与 systemd 服务一致
VAULT_ENV=("FBIWAF_DATA_DIR=${FBIWAF_DATA_DIR:-/var/lib/fbi-waf}")
VAULT_MODE="自动探测"
if [ -n "${FBIWAF_MASTER_KEY:-}" ]; then
  VAULT_ENV+=("FBIWAF_MASTER_KEY=${FBIWAF_MASTER_KEY}")
  VAULT_MODE="环境变量 FBIWAF_MASTER_KEY（内存零落盘）"
elif [ -n "${FBIWAF_MASTER_KEY_FILE:-}" ]; then
  VAULT_ENV+=("FBIWAF_MASTER_KEY_FILE=${FBIWAF_MASTER_KEY_FILE}")
  VAULT_MODE="自定义密钥文件 (${FBIWAF_MASTER_KEY_FILE})"
elif [ -f "/etc/fbi-waf/vault/master.key" ]; then
  VAULT_ENV+=("FBIWAF_MASTER_KEY_FILE=/etc/fbi-waf/vault/master.key")
  VAULT_MODE="systemd LoadCredential 隔离主密钥 (/etc/fbi-waf/vault/master.key)"
elif [ -f "/var/lib/fbi-waf/vault/master.key" ]; then
  VAULT_ENV+=("FBIWAF_MASTER_KEY_FILE=/var/lib/fbi-waf/vault/master.key")
  VAULT_MODE="独立 0600 隔离主密钥 (/var/lib/fbi-waf/vault/master.key)"
fi

OUT="$(env "${VAULT_ENV[@]}" "$BIN_PATH" "${ARGS[@]}")"

# 恢复配置文件属主与最小权限，并严守主密钥隔离权限
case "$CONF_FILE" in
  /etc/fbi-waf/*)
    if id "$SVC_USER" >/dev/null 2>&1; then
      chown "$SVC_USER:$SVC_USER" "$CONF_FILE"
    fi
    ;;
esac
chmod 640 "$CONF_FILE"
if [ -d "/etc/fbi-waf/vault" ]; then
  chown -R root:root /etc/fbi-waf/vault
  chmod 700 /etc/fbi-waf/vault
  [ -f "/etc/fbi-waf/vault/master.key" ] && chmod 400 /etc/fbi-waf/vault/master.key
fi
if [ -d "/var/lib/fbi-waf/vault" ] && id "$SVC_USER" >/dev/null 2>&1; then
  chown -R "$SVC_USER:$SVC_USER" /var/lib/fbi-waf/vault
  chmod 700 /var/lib/fbi-waf/vault
  [ -f "/var/lib/fbi-waf/vault/master.key" ] && chmod 600 /var/lib/fbi-waf/vault/master.key
fi

FINAL_USER="$(printf '%s\n' "$OUT" | awk -F': ' '/^管理员账号:/{sub(/^管理员账号: /,""); print; exit}')"
FINAL_PASS="$(printf '%s\n' "$OUT" | awk -F': ' '/^新登录密码:/{sub(/^新登录密码: /,""); print; exit}')"

# 安全原子更新 /etc/fbi-waf/credentials.txt（使用 awk 字面量替换，杜绝 & / \ / | 字符损坏密码）
if [ "$CONF_FILE" = "/etc/fbi-waf/config.json" ] && [ -f "$CRED_FILE" ] && [ -n "$FINAL_USER" ] && [ -n "$FINAL_PASS" ]; then
  TMP_CRED="$(mktemp /etc/fbi-waf/.credentials.tmp.XXXXXX)"
  chmod 600 "$TMP_CRED"
  awk -v u="$FINAL_USER" -v p="$FINAL_PASS" '
    /^管理员账号:/ { print "管理员账号: " u; next }
    /^管理员密码:/ { print "管理员密码: " p; next }
    { print }
  ' "$CRED_FILE" > "$TMP_CRED"
  chown root:root "$TMP_CRED"
  mv -f "$TMP_CRED" "$CRED_FILE"
  chmod 600 "$CRED_FILE"
fi

if [ "$NO_RESTART" -eq 0 ] && command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files 2>/dev/null | awk '{print $1}' | grep -Fxq "${SVC_NAME}.service"; then
  systemctl restart "$SVC_NAME"
  sleep 1
  if systemctl is-active --quiet "$SVC_NAME"; then
    SVC_STATUS="active（已自动重启生效）"
  else
    SVC_STATUS="重启异常，请执行 systemctl status ${SVC_NAME} 检查"
  fi
else
  SVC_STATUS="未自动重启（请手动重启 fbi-waf 使新凭据生效）"
fi

echo "=================================================================="
echo "  FBI-WAF Pro 控制台管理员账号密码重置完成（军工级加密）"
echo "=================================================================="
echo "配置文件:   ${CONF_FILE}"
echo "加密等级:   Argon2id (64MiB, t=3, p=4) + HMAC-SHA512 Pepper + AES-256-GCM"
echo "主密钥源:   ${VAULT_MODE}"
echo "管理员账号: ${FINAL_USER}"
echo "新登录密码: ${FINAL_PASS}"
echo "服务状态:   ${SVC_STATUS}"
echo "=================================================================="
