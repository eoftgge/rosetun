#!/bin/bash
# Removes the Rosetun macOS app, CLI, LaunchDaemon, bundled engines and runtime files.
# User settings in ~/.config/rosetun are never deleted.
#
# Usage:
#   sudo /usr/local/libexec/rosetun/uninstall.sh [--purge]
set -euo pipefail

LABEL='io.github.eoftgge.rosetun.helper'
PLIST="/Library/LaunchDaemons/$LABEL.plist"
LOCKDOWN_LABEL='io.github.eoftgge.rosetun.lockdown'
LOCKDOWN_PLIST="/Library/LaunchDaemons/$LOCKDOWN_LABEL.plist"
PKG_ID='io.github.eoftgge.rosetun'
HELPER='/usr/local/libexec/rosetun/rosetun-helper'
# Also matches rosetun-helper-privileged, the helper's name up to 0.10.
HELPER_PROCESS="^$HELPER"

purge=false
while [ $# -gt 0 ]; do
    case $1 in
    --purge) purge=true ;;
    -h|--help)
        cat <<'USAGE'
Usage: sudo /usr/local/libexec/rosetun/uninstall.sh [--purge]

Stops the Rosetun LaunchDaemon and removes Rosetun.app, the CLI, bundled
engines, runtime socket and helper log. User settings in ~/.config/rosetun
are preserved.

  --purge   also remove helper state and downloaded lists in
            /Library/Application Support/Rosetun
USAGE
        exit 0
        ;;
    *)
        printf 'uninstall.sh: unknown argument %s\n' "$1" >&2
        exit 1
        ;;
    esac
    shift
done

if [ "$(id -u)" -ne 0 ]; then
    printf 'uninstall.sh: run with sudo: sudo %s\n' "$0" >&2
    exit 1
fi

stop_daemon() {
    local label=$1 plist=$2
    if /bin/launchctl print "system/$label" >/dev/null 2>&1; then
        /bin/launchctl bootout "system/$label" ||
            /bin/launchctl bootout system "$plist" || return 1
        for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
            /bin/launchctl print "system/$label" >/dev/null 2>&1 || return 0
            /bin/sleep 0.5
        done
        return 1
    fi
}

if [ ! -x "$HELPER" ]; then
    printf 'Rosetun: reinstall the package to restore the helper before uninstalling.\n' >&2
    exit 1
fi

if ! stop_daemon "$LABEL" "$PLIST"; then
    printf 'Rosetun: could not stop the service; no files were removed.\n' >&2
    exit 1
fi

if /usr/bin/pgrep -f "$HELPER_PROCESS" >/dev/null 2>&1; then
    for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
        if ! /usr/bin/pgrep -f "$HELPER_PROCESS" >/dev/null 2>&1; then
            break
        fi
        /bin/sleep 0.5
    done
fi
if /usr/bin/pgrep -f "$HELPER_PROCESS" >/dev/null 2>&1; then
    printf 'Rosetun: the helper is still running; no files were removed.\n' >&2
    exit 1
fi

if ! "$HELPER" --reset-firewall; then
    printf 'Rosetun: firewall reset failed; the helper and boot daemon were kept.\n' >&2
    exit 1
fi

# Remove Rosetun's anchor hook from /etc/pf.conf so pf.conf remains valid even
# after --purge removes /Library/Application Support/Rosetun/pf-anchor.conf.
if [ -f /etc/pf.conf ] && /usr/bin/grep -q 'io.github.eoftgge.rosetun' /etc/pf.conf; then
    PF_TMP=$(/usr/bin/mktemp /etc/pf.conf.rosetun-uninstall.XXXXXX)
    trap '/bin/rm -f -- "$PF_TMP"' EXIT
    /usr/bin/sed -E '/^[[:space:]]*(load[[:space:]]+)?anchor[[:space:]]+"io\.github\.eoftgge\.rosetun"([[:space:]]|$)/d' /etc/pf.conf >"$PF_TMP"
    /bin/chmod 0644 "$PF_TMP"
    /usr/sbin/chown root:wheel "$PF_TMP"
    if ! /sbin/pfctl -f "$PF_TMP"; then
        printf 'Rosetun: could not reload pf; the helper and pf.conf were kept.\n' >&2
        exit 1
    fi
    /bin/mv "$PF_TMP" /etc/pf.conf
fi

if ! stop_daemon "$LOCKDOWN_LABEL" "$LOCKDOWN_PLIST"; then
    printf 'Rosetun: could not unregister the Lockdown boot daemon; no app files were removed.\n' >&2
    exit 1
fi
/bin/rm -f -- "$PLIST" "$LOCKDOWN_PLIST"
/bin/rm -rf -- /Applications/Rosetun.app
/bin/rm -f -- /usr/local/bin/rosetun
/bin/rm -f -- /Library/PrivilegedHelperTools/io.github.eoftgge.rosetun.cli
/bin/rm -rf -- /usr/local/libexec/rosetun
/bin/rm -rf -- /private/var/run/rosetun
/bin/rm -f -- /private/var/log/rosetun-helper.log /private/var/log/rosetun-lockdown.log

if $purge; then
    /bin/rm -rf -- '/Library/Application Support/Rosetun'
fi

/usr/sbin/pkgutil --forget "$PKG_ID" >/dev/null 2>&1 || true

printf 'Rosetun has been removed.\n'
if ! $purge; then
    printf 'Helper state in /Library/Application Support/Rosetun was kept (use --purge to remove it).\n'
fi
printf 'User settings in ~/.config/rosetun were preserved.\n'
