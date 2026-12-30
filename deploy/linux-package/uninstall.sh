#!/usr/bin/env bash
# ============================================================================
# FBI-WAF Pro v2.2.0 官方一键安全卸载脚本 (https://waf.plus/uninstall.sh)
# 用法:
#   sudo fbiwaf-uninstall
#   curl -fsSL https://waf.plus/uninstall.sh | sudo bash
#   curl -fsSL https://waf.plus/uninstall.sh | sudo bash -s -- --purge --yes
#   sudo fbiwaf-uninstall --purge --remove-user --yes
# 特性:
#   1) 默认安全模式：停止服务、移除 systemd 单元、二进制、软链与 sysctl 优化，
#      完整保留 /etc/fbi-waf（含隔离主密钥与证书）、/var/lib/fbi-waf 与备份目录
#   2) --purge 彻底清除模式：使用 shred/覆写安全销毁主密钥、私钥与凭据后再移除数据目录
#   3) 严格路径防误删校验，杜绝空变量误操作
# ============================================================================
set -euo pipefail

PREFIX="${FBIWAF_PREFIX:-/opt/fbi-waf}"
ETC_DIR="${FBIWAF_ETC_DIR:-/etc/fbi-waf}"
VAR_DIR="${FBIWAF_VAR_DIR:-/var/lib/fbi-waf}"
LOG_DIR="${FBIWAF_LOG_DIR:-/var/log/fbi-waf}"
BACKUP_DIR="${FBIWAF_BACKUP_DIR:-/var/backups/fbi-waf}"
SVC_NAME="${FBIWAF_SVC_NAME:-fbi-waf}"
SVC_USER="${FBIWAF_SVC_USER:-fbiwaf}"

PURGE=0
REMOVE_USER=0
ASSUME_YES=0

if [ -t 1 ]; then
  C_INFO='\033[0;36m'; C_OK='\033[0;32m'; C_WARN='\033[0;33m'; C_ERR='\033[0;31m'; C_RST='\033[0m'
else
  C_INFO=''; C_OK=''; C_WARN=''; C_ERR=''; C_RST=''
fi

info() { printf "${C_INFO}[INFO]${C_RST} %s\n" "$*"; }
ok()   { printf "${C_OK}[OK]${C_RST}   %s\n" "$*"; }
warn() { printf "${C_WARN}[WARN]${C_RST} %s\n" "$*"; }
die()  { printf "${C_ERR}[FAIL]${C_RST} %s\n" "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
FBI-WAF Pro v2.2.0 一键卸载工具 (fbiwaf-uninstall / uninstall.sh)

用法:
  sudo fbiwaf-uninstall [选项]
  curl -fsSL https://waf.plus/uninstall.sh | sudo bash
  curl -fsSL https://waf.plus/uninstall.sh | sudo bash -s -- --purge --yes

选项:
  --purge          彻底清除配置、证书、日志、备份，并安全覆写销毁军工级主密钥与私钥
  --remove-user    卸载后一并删除专用系统账号 fbiwaf
  -y, --yes        免交互确认（自动化脚本配合 --purge 使用）
  -h, --help       显示帮助信息
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --purge)       PURGE=1 ;;
    --remove-user) REMOVE_USER=1 ;;
    -y|--yes)      ASSUME_YES=1 ;;
    -h|--help)     usage; exit 0 ;;
    *)             usage >&2; die "未知参数: $1" ;;
  esac
  shift
done

[ "$(uname -s)" = "Linux" ] || die "仅支持 Linux 系统，当前系统: $(uname -s)"
[ "$(id -u)" -eq 0 ] || die "请使用 root 权限运行（例如: curl -fsSL https://waf.plus/uninstall.sh | sudo bash）"

# 严格路径保护：杜绝空字符串或根目录误删
safe_dir_guard() {
  local p="$1"
  case "$p" in
    ""|"/"|"/etc"|"/var"|"/opt"|"/usr"|"/root"|"/home"|"/tmp"|"/var/lib"|"/var/log"|"/var/backups")
      die "拒绝操作高危系统路径: '${p}'"
      ;;
  esac
}
for d in "$PREFIX" "$ETC_DIR" "$VAR_DIR" "$LOG_DIR" "$BACKUP_DIR"; do
  safe_dir_guard "$d"
done

secure_wipe_file() {
  local f="$1"
  [ -f "$f" ] || return 0
  chmod u+w "$f" 2>/dev/null || true
  if command -v shred >/dev/null 2>&1; then
    shred -uzf -n 3 "$f" 2>/dev/null || rm -f "$f"
  else
    local sz
    sz="$(wc -c < "$f" 2>/dev/null || echo 64)"
    [ "$sz" -gt 0 ] || sz=64
    dd if=/dev/zero of="$f" bs=1 count="$sz" conv=notrunc >/dev/null 2>&1 || true
    rm -f "$f"
  fi
}

echo "=================================================================="
echo "  FBI-WAF Pro v2.2.0 一键安全卸载程序"
echo "=================================================================="

if [ "$PURGE" -eq 1 ] && [ "$ASSUME_YES" -eq 0 ]; then
  warn "已指定 --purge：将永久销毁所有站点配置、HTTPS 私钥、军工级主密钥与审计日志！"
  if [ -r /dev/tty ]; then
    printf "请输入 UNINSTALL 确认彻底卸载（其他任意输入取消）: " >/dev/tty
    IFS= read -r CONFIRM </dev/tty || CONFIRM=""
    [ "$CONFIRM" = "UNINSTALL" ] || die "用户已取消彻底卸载操作"
  else
    die "非交互终端执行 --purge 必须显式附加 --yes 参数（防止误删数据）"
  fi
fi

# 1. 停止并移除 systemd 服务与健康定时器
if command -v systemctl >/dev/null 2>&1; then
  for unit in "${SVC_NAME}.service" "fbiwaf.service" "fbiwaf-health.timer" "fbiwaf-health.service"; do
    if systemctl list-unit-files 2>/dev/null | awk '{print $1}' | grep -Fxq "$unit"; then
      systemctl stop "$unit" 2>/dev/null || true
      systemctl disable "$unit" 2>/dev/null || true
    fi
    rm -f "/etc/systemd/system/${unit}"
  done
  rm -rf "/etc/systemd/system/${SVC_NAME}.service.d" "/etc/systemd/system/fbiwaf.service.d"
  systemctl daemon-reload 2>/dev/null || true
  systemctl reset-failed 2>/dev/null || true
  ok "已停止并移除 systemd 服务与定时器"
fi

# 2. 清理命令行软链、内核参数与程序安装目录
rm -f /usr/local/bin/fbiwaf \
      /usr/local/bin/fbiwaf-cert \
      /usr/local/bin/fbiwaf-reset-password \
      /usr/local/bin/fbiwaf-update \
      /usr/local/bin/fbiwaf-uninstall
ok "已清理 /usr/local/bin/fbiwaf* 命令软链"

if [ -f /etc/sysctl.d/99-fbi-waf.conf ]; then
  rm -f /etc/sysctl.d/99-fbi-waf.conf
  sysctl --system >/dev/null 2>&1 || true
  ok "已移除 /etc/sysctl.d/99-fbi-waf.conf"
fi

if [ -d "$PREFIX" ]; then
  rm -rf "$PREFIX"
  ok "已移除程序目录: $PREFIX"
fi

# 3. 按需彻底清除数据与安全覆写密钥
if [ "$PURGE" -eq 1 ]; then
  info "正在安全覆写销毁军工级主密钥、私钥与初始凭据..."
  secure_wipe_file "${ETC_DIR}/vault/master.key"
  secure_wipe_file "${ETC_DIR}/vault/master.key.prev"
  secure_wipe_file "${VAR_DIR}/vault/master.key"
  secure_wipe_file "${VAR_DIR}/vault/master.key.prev"
  secure_wipe_file "${ETC_DIR}/credentials.txt"
  secure_wipe_file "${ETC_DIR}/certs/console.key"
  rm -rf "$ETC_DIR" "$VAR_DIR" "$LOG_DIR" "$BACKUP_DIR"
  ok "已彻底清除配置、证书、日志、备份并安全销毁全部密钥"
else
  warn "保留配置与数据目录（重装可直接恢复）："
  echo "    配置与隔离主密钥 : ${ETC_DIR}"
  echo "    运行数据与日志   : ${VAR_DIR} / ${LOG_DIR}"
  echo "    升级备份目录     : ${BACKUP_DIR}"
  echo "    如需彻底清除请加 : --purge --yes"
fi

# 4. 可选删除专用系统账号
if [ "$REMOVE_USER" -eq 1 ] && id "$SVC_USER" >/dev/null 2>&1; then
  if command -v userdel >/dev/null 2>&1; then
    userdel "$SVC_USER" 2>/dev/null || warn "无法删除系统账号 ${SVC_USER}（可能仍有进程占用）"
    ok "已移除专用系统账号: $SVC_USER"
  fi
fi

echo "=================================================================="
if [ "$PURGE" -eq 1 ]; then
  ok "FBI-WAF Pro 已彻底卸载完成。"
else
  ok "FBI-WAF Pro 程序与服务已卸载完成（配置与密钥已安全保留）。"
fi
echo "=================================================================="
