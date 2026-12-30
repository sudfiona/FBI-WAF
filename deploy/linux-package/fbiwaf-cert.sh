#!/usr/bin/env bash
# ============================================================================
# fbiwaf-cert — FBI-WAF 控制台 HTTPS 证书管理工具
# 支持：
#   fbiwaf-cert info
#   fbiwaf-cert replace --cert <fullchain.pem> --key <privkey.key>
#   fbiwaf-cert selfsign [--domain <域名>] [--ip <IP>] [--days 3650]
# ============================================================================
set -euo pipefail

CERT_DIR="/etc/fbi-waf/certs"
CERT_FILE="$CERT_DIR/console.crt"
KEY_FILE="$CERT_DIR/console.key"
SVC_USER="fbiwaf"
SVC_NAME="fbi-waf"

ok()   { printf '\033[32m[OK]\033[0m   %s\n' "$*"; }
warn() { printf '\033[33m[WARN]\033[0m %s\n' "$*"; }
die()  { printf '\033[31m[FAIL]\033[0m %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
FBI-WAF 控制台 HTTPS 证书管理工具

用法:
  sudo fbiwaf-cert info
      查看当前控制台证书主题、SAN 与有效期

  sudo fbiwaf-cert replace --cert <证书文件.pem> --key <私钥文件.key>
      校验证书与私钥匹配性后原子替换控制台证书（支持热加载，自动备份旧证书）

  sudo fbiwaf-cert selfsign [--domain <域名>] [--ip <IP>] [--days <天数>]
      重新生成自签 HTTPS 证书（默认有效期 3650 天）
EOF
}

CMD="${1:-}"
[ -n "$CMD" ] || { usage; exit 1; }
shift

case "$CMD" in
  info)
    [ -f "$CERT_FILE" ] || die "未找到控制台证书: $CERT_FILE"
    openssl x509 -in "$CERT_FILE" -noout -subject -issuer -dates -ext subjectAltName
    ;;

  replace)
    [ "$(id -u)" -eq 0 ] || die "请使用 root 权限运行"
    SRC_CERT=""
    SRC_KEY=""
    while [ $# -gt 0 ]; do
      case "$1" in
        --cert) shift; SRC_CERT="${1:?需要证书文件}" ;;
        --key)  shift; SRC_KEY="${1:?需要私钥文件}" ;;
        *)      usage; die "未知参数: $1" ;;
      esac
      shift
    done
    [ -f "$SRC_CERT" ] || die "证书文件不存在: $SRC_CERT"
    [ -f "$SRC_KEY" ]  || die "私钥文件不存在: $SRC_KEY"

    # 校验 PEM 合法性与公私钥匹配性
    openssl x509 -in "$SRC_CERT" -noout >/dev/null 2>&1 || die "证书文件不是合法的 X.509 PEM 格式"
    openssl pkey -in "$SRC_KEY"  -noout >/dev/null 2>&1 || die "私钥文件不是合法的 PEM 格式（或存在未解密口令）"
    CERT_PUB="$(openssl x509 -in "$SRC_CERT" -pubkey -noout | openssl sha256)"
    KEY_PUB="$(openssl pkey -in "$SRC_KEY" -pubout | openssl sha256)"
    [ "$CERT_PUB" = "$KEY_PUB" ] || die "证书与私钥不匹配，已拒绝替换"

    mkdir -p "$CERT_DIR"
    TS="$(date +%Y%m%d%H%M%S)"
    [ -f "$CERT_FILE" ] && cp -p "$CERT_FILE" "${CERT_FILE}.bak.${TS}"
    [ -f "$KEY_FILE" ]  && cp -p "$KEY_FILE"  "${KEY_FILE}.bak.${TS}"

    install -m 640 "$SRC_CERT" "${CERT_FILE}.new"
    install -m 600 "$SRC_KEY"  "${KEY_FILE}.new"
    if id "$SVC_USER" >/dev/null 2>&1; then
      chown "$SVC_USER:$SVC_USER" "${CERT_FILE}.new" "${KEY_FILE}.new"
    fi
    mv -f "${CERT_FILE}.new" "$CERT_FILE"
    mv -f "${KEY_FILE}.new"  "$KEY_FILE"

    ok "控制台 HTTPS 证书已更换并完成权限加固（旧证书已备份为 *.bak.${TS}）"
    ok "FBI-WAF 将在 2 秒内自动热加载新证书（无需重启）"
    ;;

  selfsign)
    [ "$(id -u)" -eq 0 ] || die "请使用 root 权限运行"
    DOMAIN=""
    IPADDR=""
    DAYS=3650
    while [ $# -gt 0 ]; do
      case "$1" in
        --domain) shift; DOMAIN="${1:?需要域名}" ;;
        --ip)     shift; IPADDR="${1:?需要 IP}" ;;
        --days)   shift; DAYS="${1:?需要天数}" ;;
        *)        usage; die "未知参数: $1" ;;
      esac
      shift
    done
    CN="${DOMAIN:-${IPADDR:-$(hostname -f 2>/dev/null || echo localhost)}}"
    SAN="DNS:localhost,IP:127.0.0.1,IP:::1"
    [ -n "$DOMAIN" ] && SAN="${SAN},DNS:${DOMAIN}"
    [ -n "$IPADDR" ] && SAN="${SAN},IP:${IPADDR}"

    TMP_EXT="$(mktemp)"
    cat > "$TMP_EXT" <<EOF
[req]
default_bits = 3072
prompt = no
default_md = sha256
distinguished_name = dn
x509_extensions = v3_ext

[dn]
CN = ${CN}
O = FBI-WAF Self-Signed Console

[v3_ext]
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = ${SAN}
EOF
    mkdir -p "$CERT_DIR"
    openssl req -x509 -nodes -days "$DAYS" -newkey rsa:3072 \
      -keyout "${KEY_FILE}.new" -out "${CERT_FILE}.new" -config "$TMP_EXT" >/dev/null 2>&1
    rm -f "$TMP_EXT"
    chmod 640 "${CERT_FILE}.new"
    chmod 600 "${KEY_FILE}.new"
    if id "$SVC_USER" >/dev/null 2>&1; then
      chown "$SVC_USER:$SVC_USER" "${CERT_FILE}.new" "${KEY_FILE}.new"
    fi
    mv -f "${CERT_FILE}.new" "$CERT_FILE"
    mv -f "${KEY_FILE}.new"  "$KEY_FILE"
    ok "已重新生成自签证书（CN=${CN}, SAN=${SAN}, 有效期=${DAYS}天）"
    ok "FBI-WAF 将在 2 秒内自动热加载新证书"
    ;;

  -h|--help|help)
    usage
    ;;

  *)
    usage
    die "未知子命令: $CMD"
    ;;
esac
