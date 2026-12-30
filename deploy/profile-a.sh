#!/usr/bin/env bash
# Build a reviewable Profile A plan. No host mutation without --apply and confirmation.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
PROFILE=${PROFILE_FILE:-$ROOT/tools/acceptance/profile-a.json}
ACTION=${1:-dry-run}
CERT=${CERT_FILE:-}
KEY=${KEY_FILE:-}
TARGET=${TARGET_ROOT:-/}
BACKUP_DIR=${BACKUP_DIR:-}
APPLY_ROOT=${PROFILE_A_ROOT:-$TARGET/opt/fbiwaf-profile-a}

fail() { echo "[FAIL] $*" >&2; exit 2; }
[[ -r "$PROFILE" ]] || fail "profile unreadable: $PROFILE"
[[ "$ACTION" == dry-run || "$ACTION" == apply || "$ACTION" == rollback ]] || fail "usage: $0 [dry-run|apply|rollback]"
if [[ "$ACTION" == apply ]]; then
  [[ -n "$CERT" && -n "$KEY" ]] || fail "CERT_FILE and KEY_FILE are required"
  [[ -f "$CERT" && -r "$CERT" && ! -L "$CERT" ]] || fail "certificate must be readable regular non-symlink file"
  [[ -f "$KEY" && -r "$KEY" && ! -L "$KEY" ]] || fail "private key must be readable regular non-symlink file"
  [[ "$TARGET" != / ]] || fail "TARGET_ROOT must be an explicit isolated lab root"
  [[ -d "$TARGET" && -w "$TARGET" ]] || fail "TARGET_ROOT must already exist and be writable"
  [[ ! -e "$APPLY_ROOT" ]] || fail "apply root already exists: $APPLY_ROOT (refusing overwrite)"
  [[ "${CONFIRM_PROFILE_A:-}" == YES ]] || fail "set CONFIRM_PROFILE_A=YES after reviewing dry-run"
  command -v python3 >/dev/null || fail "python3 is required for safe profile validation"
  python3 - "$PROFILE" "$CERT" "$KEY" <<'PY'
import json, pathlib, sys
p = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
for item in (sys.argv[2], sys.argv[3]):
    q = pathlib.Path(item)
    if not q.is_file() or q.is_symlink() or not q.stat().st_size:
        raise SystemExit(f"invalid certificate/key file: {q}")
if p["listeners"] != ["0.0.0.0:80", "0.0.0.0:443"] or p["bt_origin"] != "127.0.0.1:8080":
    raise SystemExit("profile A contract mismatch")
PY
  mkdir -m 0750 "$APPLY_ROOT"
  mkdir -m 0750 "$APPLY_ROOT/config" "$APPLY_ROOT/backups"
  stamp=$(date -u +%Y%m%dT%H%M%SZ)
  cat >"$APPLY_ROOT/config/profile-a.json" <<EOF
{
  "profile": "A",
  "listeners": ["0.0.0.0:80", "0.0.0.0:443"],
  "bt_origin": "127.0.0.1:8080",
  "semantic_mode": "low",
  "log_retention_days": 3,
  "log_rotation_bytes": 104857600,
  "certificate": {"cert_file": "$CERT", "key_file": "$KEY"},
  "backup_dir": "$APPLY_ROOT/backups/$stamp"
}
EOF
  mkdir -m 0750 "$APPLY_ROOT/backups/$stamp"
  cp -p "$PROFILE" "$APPLY_ROOT/backups/$stamp/profile-a.source.json"
  chmod 0640 "$APPLY_ROOT/config/profile-a.json"
  printf 'APPLY_ROOT=%s\nBACKUP=%s\nCONFIG=%s\n' "$APPLY_ROOT" "$APPLY_ROOT/backups/$stamp" "$APPLY_ROOT/config/profile-a.json"
  echo "STAGED_ONLY=runtime listeners and BT integration still require explicit operator integration"
fi

case "$ACTION" in
  dry-run)
    printf 'ACTION=dry-run PROFILE=%s TARGET_ROOT=%s\n' "$PROFILE" "$TARGET"
    printf 'PLAN=list current listeners; back up BT config; stage 80/443 proxy to 127.0.0.1:8080; validate cert paths; run health/rollback checks\n'
    printf 'CONFIG='; cat "$PROFILE"
    ;;
  rollback)
    [[ "$TARGET" != / ]] || fail "TARGET_ROOT must be an explicit isolated lab root"
    [[ -n "$BACKUP_DIR" && -d "$BACKUP_DIR" && "$BACKUP_DIR" == "$APPLY_ROOT"/backups/* ]] || fail "BACKUP_DIR must name an existing backup inside $APPLY_ROOT/backups"
    [[ "${CONFIRM_PROFILE_A_ROLLBACK:-}" == YES ]] || fail "set CONFIRM_PROFILE_A_ROLLBACK=YES after reviewing backup"
    [[ -f "$BACKUP_DIR/profile-a.source.json" ]] || fail "backup manifest missing"
    rm -rf -- "$APPLY_ROOT/config"
    mkdir -m 0750 "$APPLY_ROOT/config"
    cp -p "$BACKUP_DIR/profile-a.source.json" "$APPLY_ROOT/config/profile-a.json"
    echo "ROLLBACK=restored source profile manifest from $BACKUP_DIR; staged runtime artifacts must be handled by operator"
    ;;
esac
