#!/bin/bash
# Guest verification script for Rosetun macOS pf Kill Switch, Lockdown and DNS.
# Intended to run as root (via sudo) inside a disposable macOS Sonoma QEMU overlay.
set -euo pipefail

PKG_PATH=""
PHASE="all"
while [ $# -gt 0 ]; do
    case $1 in
    --pkg)
        PKG_PATH=$2
        shift 2
        ;;
    --phase)
        PHASE=$2
        shift 2
        ;;
    *)
        printf 'run-macos-pf.sh: unknown argument %s\n' "$1" >&2
        exit 2
        ;;
    esac
done

case "$PHASE" in
all | pre-reboot | post-reboot) ;;
*)
    printf 'run-macos-pf.sh: invalid --phase %s (expected all, pre-reboot, or post-reboot)\n' "$PHASE" >&2
    exit 2
    ;;
esac

HELPER='/usr/local/libexec/rosetun/rosetun-helper-privileged'
CLI='/usr/local/bin/rosetun'
HELPER_PLIST='/Library/LaunchDaemons/io.github.eoftgge.rosetun.helper.plist'
LOCKDOWN_PLIST='/Library/LaunchDaemons/io.github.eoftgge.rosetun.lockdown.plist'
LOCKDOWN_RECORD='/Library/Application Support/Rosetun/lockdown'
PRE_REBOOT_MARKER='/var/tmp/rosetun-pre-reboot-ok'
ANCHOR='io.github.eoftgge.rosetun'

pass() { printf '[PASS] %s\n' "$1"; }
fail() { printf '[FAIL] %s\n' "$1" >&2; exit 1; }

LOCKDOWN_ARMED=false
cleanup_on_exit() {
    if [ "$LOCKDOWN_ARMED" = "true" ] && [ -x "$HELPER" ]; then
        "$HELPER" --reset-firewall >/dev/null 2>&1 || true
    fi
}
trap cleanup_on_exit EXIT

wait_for_helper_status() {
    local status_ok=false
    for _ in $(seq 1 30); do
        if "$CLI" status >/dev/null 2>&1; then
            status_ok=true
            break
        fi
        /bin/sleep 1
    done
    $status_ok || fail "rosetun status failed after waiting 30s"
}

assert_pf_enabled_and_hooked() {
    /sbin/pfctl -s info 2>/dev/null | grep -q "Status: Enabled" ||
        fail "pf is not Enabled in kernel"
    /sbin/pfctl -sr 2>/dev/null | grep -q "anchor \"$ANCHOR\"" ||
        fail "main pf ruleset is missing anchor $ANCHOR"
}

assert_outbound_blocked_loopback_open() {
    if /usr/bin/curl -sS --max-time 3 --connect-timeout 2 http://1.1.1.1/ >/dev/null 2>&1; then
        fail "outbound HTTP to 1.1.1.1 succeeded while Lockdown is armed"
    fi
    /sbin/ping -c 1 -t 2 127.0.0.1 >/dev/null 2>&1 ||
        fail "loopback 127.0.0.1 failed while Lockdown is armed"
}

if [ "$PHASE" = "post-reboot" ]; then
    [ -f "$PRE_REBOOT_MARKER" ] || fail "post-reboot: missing pre-reboot marker ($PRE_REBOOT_MARKER)"
    /bin/rm -f "$PRE_REBOOT_MARKER"
    wait_for_helper_status
    pass "post-reboot: pre-reboot marker verified and helper IPC socket healthy"

    assert_pf_enabled_and_hooked
    ANCHOR_RULES=$(/sbin/pfctl -a "$ANCHOR" -sr 2>/dev/null || true)
    printf '%s\n' "$ANCHOR_RULES" | grep -q "block drop out quick all" ||
        fail "post-reboot: pf anchor missing outbound drop rule: $ANCHOR_RULES"
    printf '%s\n' "$ANCHOR_RULES" | grep -q "block drop in quick all" ||
        fail "post-reboot: pf anchor missing inbound drop rule: $ANCHOR_RULES"
    assert_outbound_blocked_loopback_open
    pass "post-reboot: boot LaunchDaemon armed pf Lockdown and blocked public outbound traffic"

    LOCKDOWN_ARMED=true
    if ! LOCKDOWN_OFF_OUT=$("$CLI" lockdown off 2>&1); then
        printf '--- rosetun-helper.log (tail) ---\n' >&2
        /usr/bin/tail -n 30 /private/var/log/rosetun-helper.log >&2 || true
        fail "post-reboot: rosetun lockdown off failed: $LOCKDOWN_OFF_OUT"
    fi
    LOCKDOWN_ARMED=false
    [ ! -f "$LOCKDOWN_RECORD" ] || fail "post-reboot: lockdown record survived lockdown off"
    AFTER_OFF=$(/sbin/pfctl -a "$ANCHOR" -sr 2>/dev/null || true)
    [ -z "$AFTER_OFF" ] || fail "post-reboot: pf anchor still has rules after lockdown off: $AFTER_OFF"
    if /usr/sbin/scutil --dns | grep -q "io.github.eoftgge.rosetun"; then
        fail "post-reboot: stale Rosetun DNS key found in scutil --dns"
    fi
    pass "post-reboot: rosetun lockdown off disarmed pf and left DNS clean"

    printf 'ALL MACOS PF POST-REBOOT CHECKS PASSED\n'
    exit 0
fi

if [ -n "$PKG_PATH" ]; then
    /usr/sbin/installer -pkg "$PKG_PATH" -target /
    pass "installed package $PKG_PATH"
fi

[ -x "$HELPER" ] || fail "missing helper binary: $HELPER"
[ -x "$CLI" ] || fail "missing CLI binary: $CLI"
[ -f "$HELPER_PLIST" ] || fail "missing helper LaunchDaemon plist"
[ -f "$LOCKDOWN_PLIST" ] || fail "missing lockdown LaunchDaemon plist"
pass "installed files and LaunchDaemons present"

# 1. Helper daemon answers IPC status (wait up to 30s after fresh boot or pkg install).
wait_for_helper_status
/bin/launchctl print system/io.github.eoftgge.rosetun.helper >/dev/null 2>&1 ||
    fail "helper LaunchDaemon is not loaded"
pass "helper LaunchDaemon and IPC socket healthy"

# 2. pf is reachable and clean before Lockdown.
/sbin/pfctl -s info >/dev/null 2>&1 || fail "pfctl -s info failed"
"$HELPER" --reset-firewall >/dev/null
[ ! -f "$LOCKDOWN_RECORD" ] || fail "lockdown record remained after reset"
pass "pfctl reachable and clean baseline established"

# 3. Boot-time restore when Lockdown is off is a clean no-op.
"$HELPER" --restore-lockdown | grep -q "Lockdown is off" ||
    fail "--restore-lockdown did not report off"
pass "--restore-lockdown reports off when no record exists"

# 4. Strict Lockdown record: --restore-lockdown arms pf and blocks public outbound traffic.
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
assert_pf_enabled_and_hooked
ANCHOR_RULES=$(/sbin/pfctl -a "$ANCHOR" -sr 2>/dev/null || true)
printf '%s\n' "$ANCHOR_RULES" | grep -q "block drop out quick all" ||
    fail "pf anchor missing outbound drop rule: $ANCHOR_RULES"
printf '%s\n' "$ANCHOR_RULES" | grep -q "block drop in quick all" ||
    fail "pf anchor missing inbound drop rule: $ANCHOR_RULES"
assert_outbound_blocked_loopback_open
pass "--restore-lockdown armed pf anchor and blocked public outbound traffic"

# 5. Re-running --restore-lockdown sees the anchor already in place.
"$HELPER" --restore-lockdown | grep -q "already in place" ||
    fail "--restore-lockdown was not idempotent"
pass "--restore-lockdown is idempotent"

# 6. Corrupt Lockdown record fails closed (exit 4, strict outbound+inbound drop, no LAN permits).
"$HELPER" --reset-firewall >/dev/null
LOCKDOWN_ARMED=false
printf 'corrupt-lockdown-record\n' >"$LOCKDOWN_RECORD"
/bin/chmod 0600 "$LOCKDOWN_RECORD"
/usr/sbin/chown root:wheel "$LOCKDOWN_RECORD"
LOCKDOWN_ARMED=true
set +e
"$HELPER" --restore-lockdown >/dev/null 2>&1
CORRUPT_RC=$?
set -e
[ "$CORRUPT_RC" -eq 4 ] || fail "corrupt lockdown record exited with $CORRUPT_RC (expected 4)"
CORRUPT_RULES=$(/sbin/pfctl -a "$ANCHOR" -sr 2>/dev/null || true)
printf '%s\n' "$CORRUPT_RULES" | grep -q "block drop out quick all" ||
    fail "corrupt lockdown missing outbound drop: $CORRUPT_RULES"
printf '%s\n' "$CORRUPT_RULES" | grep -q "block drop in quick all" ||
    fail "corrupt lockdown missing inbound drop: $CORRUPT_RULES"
if printf '%s\n' "$CORRUPT_RULES" | grep -q "10.0.0.0/8"; then
    fail "corrupt lockdown unexpectedly allowed private LAN: $CORRUPT_RULES"
fi
pass "corrupt Lockdown record failed closed (exit 4, no LAN permits)"

# 7. --reset-firewall removes pf anchor and record and keeps helper running.
"$HELPER" --reset-firewall >/dev/null
LOCKDOWN_ARMED=false
[ ! -f "$LOCKDOWN_RECORD" ] || fail "lockdown record survived --reset-firewall"
AFTER_RESET=$(/sbin/pfctl -a "$ANCHOR" -sr 2>/dev/null || true)
[ -z "$AFTER_RESET" ] || fail "pf anchor still has rules after reset: $AFTER_RESET"
/bin/launchctl print system/io.github.eoftgge.rosetun.helper >/dev/null 2>&1 ||
    fail "helper LaunchDaemon did not restart after --reset-firewall"
wait_for_helper_status
pass "--reset-firewall cleared pf anchor, removed record, and restarted helper"

# 8. Real IPC Lockdown toggle via CLI (with LAN + private networks) and real traffic check.
LOCKDOWN_ARMED=true
if ! LOCKDOWN_ON_OUT=$("$CLI" lockdown on --lan private 2>&1); then
    fail "rosetun lockdown on --lan private failed: $LOCKDOWN_ON_OUT"
fi
assert_pf_enabled_and_hooked
LAN_RULES=$(/sbin/pfctl -a "$ANCHOR" -sr 2>/dev/null || true)
printf '%s\n' "$LAN_RULES" | grep -q "port = 53" ||
    fail "LAN Lockdown missing DNS port 53 drop rule: $LAN_RULES"
printf '%s\n' "$LAN_RULES" | grep -q "10.0.0.0/8" ||
    fail "LAN Lockdown missing private 10.0.0.0/8 permit: $LAN_RULES"
printf '%s\n' "$LAN_RULES" | grep -q "block drop out quick all" ||
    fail "LAN Lockdown missing outbound drop: $LAN_RULES"
printf '%s\n' "$LAN_RULES" | grep -q "block drop in quick all" ||
    fail "LAN Lockdown missing inbound drop: $LAN_RULES"
assert_outbound_blocked_loopback_open
pass "IPC rosetun lockdown on --lan private armed pf with DNS drop, LAN permits, and internet block"

if ! LOCKDOWN_OFF_OUT=$("$CLI" lockdown off 2>&1); then
    fail "rosetun lockdown off failed: $LOCKDOWN_OFF_OUT"
fi
LOCKDOWN_ARMED=false
[ ! -f "$LOCKDOWN_RECORD" ] || fail "lockdown record survived rosetun lockdown off"
AFTER_IPC_OFF=$(/sbin/pfctl -a "$ANCHOR" -sr 2>/dev/null || true)
[ -z "$AFTER_IPC_OFF" ] || fail "pf anchor still has rules after lockdown off: $AFTER_IPC_OFF"
pass "IPC rosetun lockdown off cleanly disarmed pf and removed record"

# 9. Verify SCDynamicStore has no leftover Rosetun DNS key.
if /usr/sbin/scutil --dns | grep -q "io.github.eoftgge.rosetun"; then
    fail "stale Rosetun DNS key found in scutil --dns"
fi
pass "scutil --dns is clean"

# 10. If running pre-reboot phase, arm Lockdown (--lan private keeps new QEMU SLIRP SSH
#     connections reachable after reboot, though enabling pf drops the existing pre-pf SSH
#     TCP state), record the marker, and trigger the reboot immediately.
if [ "$PHASE" = "pre-reboot" ]; then
    /bin/rm -f "$PRE_REBOOT_MARKER"
    printf '[PASS] pre-reboot: arming Lockdown (--lan private) and rebooting Sonoma\n'
    "$CLI" lockdown on --lan private >/dev/null || fail "pre-reboot: rosetun lockdown on --lan private failed"
    [ -f "$LOCKDOWN_RECORD" ] || fail "pre-reboot: lockdown record was not written"
    /usr/bin/touch "$PRE_REBOOT_MARKER"
    /sbin/shutdown -r now >/dev/null 2>&1 &
    exit 0
fi

printf 'ALL MACOS PF STAND CHECKS PASSED\n'
