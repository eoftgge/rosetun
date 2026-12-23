#!/bin/bash
# Guest verification script for Rosetun macOS real tunnel (utun + Kill Switch),
# per-process routing (ProcessMatch), engine crash hold, SystemProxy, and uninstall.sh.
# Intended to run as root (via sudo) inside a disposable macOS Sonoma QEMU overlay.
set -euo pipefail
umask 077
WORK_DIR=$(dirname "$0")
[ "$(stat -f '%u:%Lp' "$WORK_DIR")" = '0:700' ] || exit 2
. "$WORK_DIR/probe.sh"

PKG_PATH=""
PROXY_HOST="10.0.2.2"
PROXY_PORT=""
SKIP_UNINSTALL=false

while [ $# -gt 0 ]; do
    case $1 in
    --pkg)
        PKG_PATH=$2
        shift 2
        ;;
    --proxy-host)
        PROXY_HOST=$2
        shift 2
        ;;
    --proxy-port)
        PROXY_PORT=$2
        shift 2
        ;;
    --skip-uninstall)
        SKIP_UNINSTALL=true
        shift
        ;;
    *)
        printf 'run-macos-tunnel.sh: unknown argument %s\n' "$1" >&2
        exit 2
        ;;
    esac
done

if [ -z "$PROXY_PORT" ]; then
    printf 'run-macos-tunnel.sh: --proxy-port is required\n' >&2
    exit 2
fi

HELPER='/usr/local/libexec/rosetun/rosetun-helper'
CLI='/usr/local/bin/rosetun'
UNINSTALL='/usr/local/libexec/rosetun/uninstall.sh'
ANCHOR='io.github.eoftgge.rosetun'
SENTINEL_URL='http://198.51.100.10:18080/'

pass() { printf '[PASS] %s\n' "$1"; }
fail() {
    printf '[FAIL] %s\n' "$1" >&2
    if [ -f /private/var/log/rosetun-helper.log ]; then
        printf -- '--- rosetun-helper.log (tail) ---\n' >&2
        /usr/bin/tail -n 40 /private/var/log/rosetun-helper.log >&2 || true
    fi
    exit 1
}

cleanup_on_exit() {
    if [ -x "$CLI" ]; then
        "$CLI" disconnect >/dev/null 2>&1 || true
    fi
    if [ -x "$HELPER" ]; then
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

if [ -n "$PKG_PATH" ]; then
    /usr/sbin/installer -pkg "$PKG_PATH" -target /
    pass "installed package $PKG_PATH"
fi

[ -x "$HELPER" ] || fail "missing helper binary: $HELPER"
[ -x "$CLI" ] || fail "missing CLI binary: $CLI"
wait_for_helper_status
pass "helper LaunchDaemon and IPC socket healthy"

# 1. Clean baseline and verify sentinel is unreachable without tunnel.
"$CLI" disconnect >/dev/null 2>&1 || true
"$HELPER" --reset-firewall >/dev/null
wait_for_helper_status
PHYSICAL=$(/sbin/route -n get default | awk '$1 == "interface:" {print $2}')
[[ "$PHYSICAL" =~ ^[a-z]+[0-9]+$ ]] || fail "cannot read the physical interface"
require_control baseline
require_direct baseline
if /usr/bin/curl -sS --max-time 3 --connect-timeout 2 "$SENTINEL_URL" >/dev/null 2>&1; then
    fail "sentinel $SENTINEL_URL unexpectedly reachable without tunnel"
fi
pass "clean baseline established and sentinel unreachable without tunnel"

# 2. Native TUN (utun) + Kill Switch (pf) + real traffic through SOCKS5 lab proxy.
cat >"$WORK_DIR/req-tun.json" <<EOF
{
  "selection": { "subscription": "lab", "node": "macos-lab-socks" },
  "node": {
    "id": "macos-lab-socks",
    "name": "macos-lab-socks",
    "server": "$PROXY_HOST",
    "port": $PROXY_PORT,
    "outbound": { "socks5": { "username": "", "password": "" } },
    "stream": { "transport": "tcp", "tls": "plain" }
  },
  "rule_set": {
    "id": "macos-tun-base",
    "name": "macOS TUN test",
    "rules": [],
    "default_target": "proxy"
  },
  "settings": {
    "engine": "sing_box",
    "connection_mode": "tun",
    "kill_switch": true,
    "allow_lan": true,
    "private_networks": true,
    "verbose_log": true,
    "log_level": "debug",
    "tun": {
      "name": "utun",
      "mtu": 1500,
      "ipv4": "198.18.0.1/30",
      "auto_route": true
    }
  }
}
EOF

if ! CONNECT_OUT=$("$CLI" connect "$WORK_DIR/req-tun.json" 2>&1); then
    fail "rosetun connect (TUN) failed: $CONNECT_OUT"
fi
STATUS_OUT=$("$CLI" status 2>&1 || true)
printf '%s\n' "$STATUS_OUT" | grep -qi '^state: connected$' ||
    fail "rosetun status did not report Connected: $STATUS_OUT"
/sbin/ifconfig | grep -q "198.18.0.1" ||
    fail "TUN address 198.18.0.1 not found in ifconfig"
/sbin/pfctl -s info 2>/dev/null | grep -q "Status: Enabled" ||
    fail "pf not Enabled under TUN Kill Switch"
PF_RULES=$(/sbin/pfctl -a "$ANCHOR" -sr 2>/dev/null || true)
printf '%s\n' "$PF_RULES" | grep -q "pass quick on utun" ||
    fail "pf anchor missing utun permit: $PF_RULES"
printf '%s\n' "$PF_RULES" | grep -q "block drop out quick all" ||
    fail "pf anchor missing outbound drop under Kill Switch: $PF_RULES"

BODY=$(/usr/bin/curl -sS --max-time 8 --connect-timeout 5 "$SENTINEL_URL" || true)
if [ "$BODY" != "ROSETUN-TUNNEL-OK" ]; then
    printf -- '--- route -n get 198.51.100.10 ---\n' >&2
    /sbin/route -n get 198.51.100.10 >&2 || true
    printf -- '--- netstat -rn -f inet (top 25) ---\n' >&2
    /usr/sbin/netstat -rn -f inet | /usr/bin/head -n 25 >&2 || true
    fail "TUN traffic check failed (got '$BODY', expected 'ROSETUN-TUNNEL-OK')"
fi
pass "Native TUN (utun) + pf Kill Switch connected and carried real HTTP traffic"

# 3. Live Apply + ProcessMatch on macOS (block curl, allow python3 through proxy).
cat >"$WORK_DIR/req-process.json" <<EOF
{
  "selection": { "subscription": "lab", "node": "macos-lab-socks" },
  "node": {
    "id": "macos-lab-socks",
    "name": "macos-lab-socks",
    "server": "$PROXY_HOST",
    "port": $PROXY_PORT,
    "outbound": { "socks5": { "username": "", "password": "" } },
    "stream": { "transport": "tcp", "tls": "plain" }
  },
  "rule_set": {
    "id": "macos-process-rule",
    "name": "macOS ProcessMatch test",
    "rules": [
      {
        "id": "block-curl",
        "enabled": true,
        "matcher": { "process": { "name": "curl" } },
        "target": "block"
      }
    ],
    "default_target": "proxy"
  },
  "settings": {
    "engine": "sing_box",
    "connection_mode": "tun",
    "kill_switch": true,
    "allow_lan": true,
    "private_networks": true,
    "verbose_log": true,
    "log_level": "debug",
    "tun": {
      "name": "utun",
      "mtu": 1500,
      "ipv4": "198.18.0.1/30",
      "auto_route": true
    }
  }
}
EOF

if ! APPLY_OUT=$("$CLI" apply "$WORK_DIR/req-process.json" 2>&1); then
    fail "rosetun apply (ProcessMatch) failed: $APPLY_OUT"
fi
if /usr/bin/curl -sS --max-time 3 --connect-timeout 2 "$SENTINEL_URL" >/dev/null 2>&1; then
    fail "curl unexpectedly succeeded despite ProcessMatch block rule"
fi
PY_BODY=$(/usr/bin/python3 -c "import urllib.request; print(urllib.request.urlopen('$SENTINEL_URL', timeout=8).read().decode())" 2>/dev/null || true)
[ "$PY_BODY" = "ROSETUN-TUNNEL-OK" ] ||
    fail "python3 failed through proxy after ProcessMatch Live Apply (got '$PY_BODY')"
pass "Live Apply + macOS ProcessMatch blocked curl while proxying python3"

# 4. Kill sing-box under Kill Switch -> pf holds block; disconnect restores clean state.
helper_pid=$(/bin/launchctl print system/io.github.eoftgge.rosetun.helper |
    awk '$1 == "pid" && $2 == "=" {print $3}') || fail "cannot inspect helper"
[[ "$helper_pid" =~ ^[1-9][0-9]*$ ]] || fail "missing helper PID"
worker_pid=$(/usr/bin/pgrep -P "$helper_pid" -x sing-box) || fail "missing helper worker"
[[ "$worker_pid" =~ ^[1-9][0-9]*$ ]] || fail "ambiguous worker PID"
[ "$(/bin/ps -p "$worker_pid" -o ppid= | tr -d ' ')" = "$helper_pid" ] ||
    fail "worker parent changed"
# Runs from before the crash until well after the automatic reconnect.
direct_probe 8 >"$WORK_DIR/direct-probe" &
probe_pid=$!
/bin/sleep 1
kill -KILL "$worker_pid" || fail "worker termination failed"
/bin/sleep 2
if kill -0 "$worker_pid" 2>/dev/null; then
    fail "worker still present after crash request"
fi
PF_AFTER_CRASH=$(/sbin/pfctl -a "$ANCHOR" -sr 2>/dev/null || true)
printf '%s\n' "$PF_AFTER_CRASH" | grep -q "block drop out quick all" ||
    fail "pf Kill Switch dropped after sing-box crash: $PF_AFTER_CRASH"
probe_rc=0
wait "$probe_pid" || probe_rc=$?
case "$probe_rc" in
10) ;;
0) fail "an ordinary account got out around the tunnel ($(cat "$WORK_DIR/direct-probe"))" ;;
*)
    printf '[UNVERIFIED] the direct probe failed (%s)\n' "$probe_rc" >&2
    exit 2
    ;;
esac
pass "pf Kill Switch held block after sing-box crash"

if ! DISC_OUT=$("$CLI" disconnect 2>&1); then
    fail "rosetun disconnect failed: $DISC_OUT"
fi
disc_ok=false
for _ in $(seq 1 15); do
    if "$CLI" status 2>/dev/null | grep -qi "disconnected"; then
        disc_ok=true
        break
    fi
    /bin/sleep 1
done
$disc_ok || fail "rosetun status did not reach Disconnected after disconnect"
AFTER_DISC_PF=$(/sbin/pfctl -a "$ANCHOR" -sr 2>/dev/null || true)
[ -z "$AFTER_DISC_PF" ] || fail "pf anchor not empty after disconnect: $AFTER_DISC_PF"
if /sbin/ifconfig | grep -q "198.18.0.1"; then
    fail "TUN address 198.18.0.1 remained after disconnect"
fi
if /usr/sbin/scutil --dns | grep -q "io.github.eoftgge.rosetun"; then
    fail "stale Rosetun DNS key remained in scutil --dns after disconnect"
fi
require_control after-disconnect
require_direct after-disconnect
pass "rosetun disconnect cleanly rolled back utun, pf anchor, and SCDynamicStore DNS"

# 5. SystemProxy mode: local HTTP + SOCKS5 mixed proxy on 127.0.0.1:10808 (no utun).
cat >"$WORK_DIR/req-sysproxy.json" <<EOF
{
  "selection": { "subscription": "lab", "node": "macos-lab-socks" },
  "node": {
    "id": "macos-lab-socks",
    "name": "macos-lab-socks",
    "server": "$PROXY_HOST",
    "port": $PROXY_PORT,
    "outbound": { "socks5": { "username": "", "password": "" } },
    "stream": { "transport": "tcp", "tls": "plain" }
  },
  "rule_set": {
    "id": "macos-sysproxy",
    "name": "macOS SystemProxy test",
    "rules": [],
    "default_target": "proxy"
  },
  "settings": {
    "engine": "sing_box",
    "connection_mode": "system_proxy",
    "local_proxy": { "port": 10808, "share_with_lan": false },
    "kill_switch": false,
    "allow_lan": true,
    "private_networks": true,
    "log_level": "info"
  }
}
EOF

if ! SP_OUT=$("$CLI" connect "$WORK_DIR/req-sysproxy.json" 2>&1); then
    fail "rosetun connect (SystemProxy) failed: $SP_OUT"
fi
if /sbin/ifconfig | grep -q "198.18.0.1"; then
    fail "TUN address 198.18.0.1 unexpectedly created in SystemProxy mode"
fi
SP_HTTP_BODY=$(/usr/bin/curl -sS --max-time 8 --proxy http://127.0.0.1:10808 "$SENTINEL_URL" || true)
[ "$SP_HTTP_BODY" = "ROSETUN-TUNNEL-OK" ] ||
    fail "SystemProxy HTTP check failed (got '$SP_HTTP_BODY')"
SP_SOCKS_BODY=$(/usr/bin/curl -sS --max-time 8 --socks5 127.0.0.1:10808 "$SENTINEL_URL" || true)
[ "$SP_SOCKS_BODY" = "ROSETUN-TUNNEL-OK" ] ||
    fail "SystemProxy SOCKS5 check failed (got '$SP_SOCKS_BODY')"

"$CLI" disconnect >/dev/null || fail "rosetun disconnect (SystemProxy) failed"
if /usr/bin/curl -sS --max-time 3 --proxy http://127.0.0.1:10808 "$SENTINEL_URL" >/dev/null 2>&1; then
    fail "local proxy 127.0.0.1:10808 still accepted traffic after disconnect"
fi
pass "SystemProxy served HTTP + SOCKS5 on 127.0.0.1:10808 and closed cleanly on disconnect"

# 6. uninstall.sh --purge verification (disposable CoW overlay only).
if ! $SKIP_UNINSTALL; then
    [ -x "$UNINSTALL" ] || fail "missing uninstall.sh: $UNINSTALL"
    "$UNINSTALL" --purge >/dev/null || fail "uninstall.sh --purge failed"
    [ ! -e /Library/LaunchDaemons/io.github.eoftgge.rosetun.helper.plist ] || fail "helper plist survived uninstall"
    [ ! -e /Library/LaunchDaemons/io.github.eoftgge.rosetun.lockdown.plist ] || fail "lockdown plist survived uninstall"
    [ ! -e /usr/local/bin/rosetun ] || fail "CLI survived uninstall"
    [ ! -e /usr/local/libexec/rosetun ] || fail "libexec survived uninstall"
    [ ! -e '/Library/Application Support/Rosetun' ] || fail "state dir survived --purge"
    if /usr/bin/grep -q 'io.github.eoftgge.rosetun' /etc/pf.conf; then
        fail "/etc/pf.conf still contains Rosetun anchor hook after uninstall"
    fi
    /sbin/pfctl -nf /etc/pf.conf >/dev/null 2>&1 ||
        fail "/etc/pf.conf is not valid after uninstall"
    pass "uninstall.sh --purge removed all files, LaunchDaemons, and /etc/pf.conf hook cleanly"
fi

printf 'ALL MACOS TUNNEL STAND CHECKS PASSED\n'
