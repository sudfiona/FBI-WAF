#!/usr/bin/env bash
# FBI-WAF 健康检查：判活（/healthz）+ 判鉴权是否生效（/api/system 无凭证必拒）。
#
# 输出恒定一行，供监控抓取：
#   HEALTH api_health=OK|FAIL|SKIP api_auth=OK|FAIL|SKIP [data_plane=<HTTP码>]
# 失败时下一行是机器可读的 REASON（分类在前，说明在后），便于告警分流：
#   REASON conn_refused port=<端口>           管理面连不上（进程没起/端口错）
#   REASON timeout <秒>                       超时（防火墙丢包、进程卡死）
#   REASON health_status=<码>                 /healthz 非 200
#   REASON health_body_unexpected <首行>      /healthz 200 但内容不含 "status":"ok"（被前置代理拦截页劫持）
#   REASON auth_missing_200                   鉴权探针未带凭证却 200 —— 安全缺陷，必须报红
#   REASON auth_5xx <码>                      鉴权探针 5xx
#   REASON auth_status=<码>                   鉴权探针其它非预期码
#   REASON datas_plane_unreachable <curl码>    数据面端口连不上
#   REASON missing_admin_port                  缺 --admin-port
#   REASON missing_curl                        机器上没有 curl
#
# 退出码：0 健康；1 不健康/不达预期；2 用法或环境错误。
set -u

HOST=127.0.0.1
PORT=""
ADMIN_PORT=${FBIWAF_ADMIN_PORT:-}
HEALTH_PATH=/healthz
AUTH_PATH=/api/system
DATA_HOST=""
TIMEOUT=3

usage() {
  cat <<'USAGE_EOF'
用法：deploy/healthcheck.sh --admin-port <端口> [选项]

  --admin-port <端口>  管理面端口（必填，也可用环境变量 FBIWAF_ADMIN_PORT）
  --port <端口>        数据面端口（可选；只探连通性，不判 2xx）
  --data-host <域名>   探测数据面时带的 Host 头（站点按 Host 匹配）
  --host <地址>        探测地址，默认 127.0.0.1
  --health-path <路径> 存活探针路径，默认 /healthz
  --auth-path <路径>   需要鉴权的接口，默认 /api/system（未带凭证应为 401/403）
  --timeout <秒>       单次请求超时，默认 3
  --help               显示本帮助

退出码：0 健康 / 1 不健康 / 2 用法或环境错误
USAGE_EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --admin-port)  shift; ADMIN_PORT=${1:?--admin-port 需要一个端口} ;;
    --port)        shift; PORT=${1:?--port 需要一个端口} ;;
    --data-host)   shift; DATA_HOST=${1:?--data-host 需要一个域名} ;;
    --host)        shift; HOST=${1:?--host 需要一个地址} ;;
    --health-path) shift; HEALTH_PATH=${1:?--health-path 需要一个路径} ;;
    --auth-path)   shift; AUTH_PATH=${1:?--auth-path 需要一个路径} ;;
    --timeout)     shift; TIMEOUT=${1:?--timeout 需要秒数} ;;
    --help|-h)     usage; exit 0 ;;
    *)             usage; exit 2 ;;
  esac
  shift
done

if ! command -v curl >/dev/null 2>&1; then
  printf 'HEALTH api_health=SKIP api_auth=SKIP\n'
  printf 'REASON missing_curl\n'
  exit 2
fi

if [ -z "$ADMIN_PORT" ]; then
  printf 'HEALTH api_health=SKIP api_auth=SKIP\n'
  printf 'REASON missing_admin_port\n'
  exit 2
fi

BASE="http://$HOST:$ADMIN_PORT"

# curl 退出码 → REASON 分类
curl_reason() { # curl_reason <rc> <port>
  case "$1" in
    7)  printf 'conn_refused port=%s' "$2" ;;
    28) printf 'timeout %s' "$TIMEOUT" ;;
    6)  printf 'dns_fail host=%s' "$HOST" ;;
    *)  printf 'curl_error rc=%s' "$1" ;;
  esac
}

# ---- 1. 存活探针 ----
LIVE_OUT=$(curl -sS --max-time "$TIMEOUT" -w '\n%{http_code}' "$BASE$HEALTH_PATH" 2>/dev/null)
LIVE_RC=$?
LIVE_CODE=$(printf '%s' "$LIVE_OUT" | tail -n1)

if [ "$LIVE_RC" -ne 0 ]; then
  printf 'HEALTH api_health=FAIL api_auth=SKIP\n'
  printf 'REASON %s\n' "$(curl_reason "$LIVE_RC" "$ADMIN_PORT")"
  printf '说明：管理面 %s%s 连不上，进程没起或端口不对\n' "$BASE" "$HEALTH_PATH"
  exit 1
fi

if [ "$LIVE_CODE" != "200" ]; then
  printf 'HEALTH api_health=FAIL api_auth=SKIP\n'
  printf 'REASON health_status=%s\n' "$LIVE_CODE"
  printf '说明：存活探针 %s 返回 %s（期望 200）\n' "$HEALTH_PATH" "$LIVE_CODE"
  exit 1
fi

case "$LIVE_OUT" in
  *'"status"'*ok*)
    ;;
  *)
    printf 'HEALTH api_health=FAIL api_auth=SKIP\n'
    printf 'REASON health_body_unexpected %s\n' "$(printf '%s' "$LIVE_OUT" | head -n1)"
    printf '说明：存活探针 200 但响应体不像 %s 的输出（可能被前置代理拦截页改写）\n' '/healthz'
    exit 1
    ;;
esac

# ---- 2. 鉴权探针（故意不带凭证）----
AUTH_CODE=$(curl -sS -o /dev/null -w '%{http_code}' --max-time "$TIMEOUT" "$BASE$AUTH_PATH" 2>/dev/null)
AUTH_RC=$?

if [ "$AUTH_RC" -ne 0 ]; then
  printf 'HEALTH api_health=OK api_auth=FAIL\n'
  printf 'REASON %s\n' "$(curl_reason "$AUTH_RC" "$ADMIN_PORT")"
  printf '说明：鉴权探针 %s 请求失败，连接被重置或超时\n' "$AUTH_PATH"
  exit 1
fi

case "$AUTH_CODE" in
  401|403)
    AUTH_STATE=OK
    ;;
  200)
    printf 'HEALTH api_health=OK api_auth=FAIL\n'
    printf 'REASON auth_missing_200\n'
    printf '说明：%s 未带凭证却返回 200 —— 管理面鉴权没生效，按安全事故处理\n' "$AUTH_PATH"
    exit 1
    ;;
  5*)
    printf 'HEALTH api_health=OK api_auth=FAIL\n'
    printf 'REASON auth_5xx %s\n' "$AUTH_CODE"
    printf '说明：鉴权探针 %s 返回 %s，后端故障\n' "$AUTH_PATH" "$AUTH_CODE"
    exit 1
    ;;
  *)
    printf 'HEALTH api_health=OK api_auth=FAIL\n'
    printf 'REASON auth_status=%s\n' "$AUTH_CODE"
    printf '说明：鉴权探针 %s 返回 %s（期望 401 或 403）\n' "$AUTH_PATH" "$AUTH_CODE"
    exit 1
    ;;
esac

# ---- 3. 可选：数据面连通性（只判端口能连，不判 2xx）----
if [ -n "$PORT" ]; then
  HEADER_ARGS=""
  if [ -n "$DATA_HOST" ]; then
    HEADER_ARGS="-H Host:$DATA_HOST"
  fi
  # shellcheck disable=SC2086
  DATA_CODE=$(curl -sS -o /dev/null -w '%{http_code}' --max-time "$TIMEOUT" $HEADER_ARGS "http://$HOST:$PORT/" 2>/dev/null)
  DATA_RC=$?
  if [ "$DATA_RC" -ne 0 ]; then
    printf 'HEALTH api_health=OK api_auth=%s data_plane=FAIL\n' "$AUTH_STATE"
    printf 'REASON data_plane_unreachable rc=%s port=%s\n' "$DATA_RC" "$PORT"
    printf '说明：数据面 http://%s:%s/ 连不上，数据面没起或端口不对\n' "$HOST" "$PORT"
    exit 1
  fi
  printf 'HEALTH api_health=OK api_auth=%s data_plane=%s\n' "$AUTH_STATE" "$DATA_CODE"
  exit 0
fi

printf 'HEALTH api_health=OK api_auth=%s\n' "$AUTH_STATE"
exit 0