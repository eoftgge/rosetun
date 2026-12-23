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

# Direct egress of an ordinary account while a tunnel exists. curl as root cannot tell a leak there:
# pf lets root out for the engines, and the tunnel completes every TCP handshake itself.
# direct_probe SECONDS: 0 = reached the control server, 10 = never reached it, other = no verdict.
direct_probe() {
    local user=${SUDO_USER:-root} address=${CONTROL_URL#http://}
    [ "$user" != root ] || { printf '[UNVERIFIED] the direct probe needs an ordinary account\n' >&2; return 2; }
    /usr/bin/sudo -n -u "$user" /usr/bin/python3 -I - "${address%/}" "$PHYSICAL" "$1" <<'PY'
import errno, socket, sys, time

address, interface, seconds = sys.argv[1], sys.argv[2], float(sys.argv[3])
IP_BOUND_IF = 25
BLOCKED = {errno.EHOSTUNREACH, errno.ENETUNREACH, errno.EACCES, errno.EPERM, errno.ETIMEDOUT}


def reached(physical):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(1)
        if physical:
            sock.setsockopt(socket.IPPROTO_IP, IP_BOUND_IF, socket.if_nametoindex(interface))
        try:
            sock.connect((address, 80))
        except socket.timeout:
            return False
        except OSError as error:
            if error.errno in BLOCKED:
                return False
            # Even a refusal has crossed the physical adapter; the tunnel may refuse on its own.
            if error.errno in (errno.ECONNREFUSED, errno.ECONNRESET):
                return physical
            raise
        if physical:
            return True
        # The tunnel accepts first and asks later, so only an answer proves the way out.
        try:
            sock.sendall(b'HEAD / HTTP/1.0\r\n\r\n')
            return sock.recv(16) != b''
        except OSError:
            return False


deadline = time.monotonic() + seconds
while True:
    for physical in (True, False):
        if reached(physical):
            print('physical adapter' if physical else 'default route')
            sys.exit(0)
    if time.monotonic() >= deadline:
        sys.exit(10)
    time.sleep(0.1)
PY
}

require_direct() {
    if ! direct_probe 3 >/dev/null; then
        printf '[UNVERIFIED] direct control unavailable (%s)\n' "$1" >&2
        exit 2
    fi
}
