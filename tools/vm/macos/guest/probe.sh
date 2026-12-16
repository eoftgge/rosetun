#!/bin/bash
CONTROL_URL=$(cat "$WORK_DIR/control")
# Capture the TCP peer even if the HTTP exchange fails after connecting.
probe_http() {
    /usr/bin/curl -q --noproxy '*' --max-time 5 --connect-timeout 3 \
        -s -o /dev/null -w '%{remote_ip}' "$CONTROL_URL"
}

require_control() {
    local peer
    if ! peer=$(probe_http) || [ -z "$peer" ]; then
        printf '[UNVERIFIED] HTTP control unavailable (%s)\n' "$1" >&2
        exit 2
    fi
}

assert_blocked() {
    local peer rc=0
    peer=$(probe_http) || rc=$?
    if [ -n "$peer" ] || [ "$rc" -eq 0 ]; then
        fail "outbound TCP connected while protection was active"
    fi
    case "$rc" in
    7 | 28) ;;
    *)
        printf '[UNVERIFIED] unexpected curl failure (%s)\n' "$rc" >&2
        exit 2
        ;;
    esac
}
