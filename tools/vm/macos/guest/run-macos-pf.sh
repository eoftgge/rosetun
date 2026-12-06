#!/bin/bash
# Guest verification script for Rosetun macOS pf Kill Switch, Lockdown and DNS.
# Intended to run as root (via sudo) inside a disposable macOS Sonoma QEMU overlay.
set -euo pipefail

PKG_PATH=""
while [ $# -gt 0 ]; do
    case $1 in
    --pkg)
        PKG_PATH=$2
        shift 2
        ;;
    *)
        printf 'run-macos-pf.sh: unknown argument %s\n' "$1" >&2
        exit 2
        ;;
    esac
done

HELPER='/usr/local/libexec/rosetun/rosetun-helper-privileged'
CLI='/usr/local/bin/rosetun'
HELPER_PLIST='/Library/LaunchDaemons/io.github.eoftgge.rosetun.helper.plist'
LOCKDOWN_PLIST='/Library/LaunchDaemons/io.github.eoftgge.rosetun.lockdown.plist'
LOCKDOWN_RECORD='/Library/Application Support/Rosetun/lockdown'
ANCHOR='io.github.eoftgge.rosetun'

pass() { printf '[PASS] %s\n' "$1"; }
fail() { printf '[FAIL] %s\n' "$1" >&2; exit 1; }

LOCKDOWN_ARMED=false
cleanup_on_exit() {
    if [ "$LOCKDOWN_ARMED" = "true" ] && [ -x "$HELPER" ]; then
        "$HELPER" --reset-firewall >/dev/null
LOCKDOWN_ARMED=false 2>&1 || true
    fi
}
trap cleanup_on_exit EXIT

if [ -n "$PKG_PATH" ]; then
    /usr/sbin/installer -pkg "$PKG_PATH" -target /
    pass "installed package $PKG_PATH"
fi

[ -x "$HELPER" ] || fail "missing helper binary: $HELPER"
[ -x "$CLI" ] || fail "missing CLI binary: $CLI"
[ -f "$HELPER_PLIST" ] || fail "missing helper LaunchDaemon plist"
[ -f "$LOCKDOWN_PLIST" ] || fail "missing lockdown LaunchDaemon plist"
pass "installed files and LaunchDaemons present"

# 1. Helper daemon answers IPC status (wait up to 30s after fresh pkg install).
/bin/launchctl print system/io.github.eoftgge.rosetun.helper >/dev/null 2>&1 ||
    fail "helper LaunchDaemon is not loaded"
status_ok=false
for _ in $(seq 1 30); do
    if "$CLI" status >/dev/null 2>&1; then
        status_ok=true
        break
    fi
    /bin/sleep 1
done
$status_ok || fail "rosetun status failed after waiting 30s"
pass "helper LaunchDaemon and IPC socket healthy"

# 2. pf is reachable and clean before Lockdown.
/sbin/pfctl -s info >/dev/null 2>&1 || fail "pfctl -s info failed"
"$HELPER" --reset-firewall >/dev/null
LOCKDOWN_ARMED=false
[ ! -f "$LOCKDOWN_RECORD" ] || fail "lockdown record remained after reset"
pass "pfctl reachable and clean baseline established"

# 3. Boot-time restore when Lockdown is off is a clean no-op.
"$HELPER" --restore-lockdown | grep -q "Lockdown is off" ||
    fail "--restore-lockdown did not report off"
pass "--restore-lockdown reports off when no record exists"

# 4. Write a valid Lockdown record and verify --restore-lockdown arms pf.
/usr/bin/install -d -o root -g wheel -m 0700 '/Library/Application Support/Rosetun'
cat >"$LOCKDOWN_RECORD" <<'EOF'
rosetun lockdown 1
allow_lan=no
private_networks=no
EOF
/bin/chmod 0600 "$LOCKDOWN_RECORD"
/usr/sbin/chown root:wheel "$LOCKDOWN_RECORD"

LOCKDOWN_ARMED=true
"$HELPER" --restore-lockdown | grep -q "Lockdown is on" ||
    fail "--restore-lockdown failed to arm pf"
ANCHOR_RULES=$(/sbin/pfctl -a "$ANCHOR" -sr 2>/dev/null || true)
printf '%s\n' "$ANCHOR_RULES" | grep -q "block drop out quick all" ||
    fail "pf anchor missing outbound drop rule: $ANCHOR_RULES"
printf '%s\n' "$ANCHOR_RULES" | grep -q "block drop in quick all" ||
    fail "pf anchor missing inbound drop rule: $ANCHOR_RULES"
pass "--restore-lockdown armed pf anchor with outbound+inbound drop"

# 5. Re-running --restore-lockdown sees the anchor already in place.
"$HELPER" --restore-lockdown | grep -q "already in place" ||
    fail "--restore-lockdown was not idempotent"
pass "--restore-lockdown is idempotent"

# 6. --reset-firewall removes pf anchor and record and keeps helper running.
"$HELPER" --reset-firewall >/dev/null
LOCKDOWN_ARMED=false
[ ! -f "$LOCKDOWN_RECORD" ] || fail "lockdown record survived --reset-firewall"
AFTER_RESET=$(/sbin/pfctl -a "$ANCHOR" -sr 2>/dev/null || true)
[ -z "$AFTER_RESET" ] || fail "pf anchor still has rules after reset: $AFTER_RESET"
/bin/launchctl print system/io.github.eoftgge.rosetun.helper >/dev/null 2>&1 ||
    fail "helper LaunchDaemon did not restart after --reset-firewall"
pass "--reset-firewall cleared pf anchor, removed record, and restarted helper"

# 7. Verify SCDynamicStore has no leftover Rosetun DNS key.
if /usr/sbin/scutil --dns | grep -q "io.github.eoftgge.rosetun"; then
    fail "stale Rosetun DNS key found in scutil --dns"
fi
pass "scutil --dns is clean"

printf 'ALL MACOS PF STAND CHECKS PASSED\n'
