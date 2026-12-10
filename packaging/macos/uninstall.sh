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

if /bin/launchctl print "system/$LABEL" >/dev/null 2>&1; then
    /bin/launchctl bootout "system/$LABEL" >/dev/null 2>&1 ||
        /bin/launchctl bootout system "$PLIST" >/dev/null 2>&1 || true

    for _ in $(seq 1 20); do
        if ! /usr/bin/pgrep -x rosetun-helper-privileged >/dev/null 2>&1; then
            break
        fi
        /bin/sleep 0.5
    done
fi

if /bin/launchctl print "system/$LOCKDOWN_LABEL" >/dev/null 2>&1; then
    /bin/launchctl bootout "system/$LOCKDOWN_LABEL" >/dev/null 2>&1 ||
        /bin/launchctl bootout system "$LOCKDOWN_PLIST" >/dev/null 2>&1 || true
fi

if [ -x /usr/local/libexec/rosetun/rosetun-helper-privileged ]; then
    /usr/local/libexec/rosetun/rosetun-helper-privileged --reset-firewall >/dev/null 2>&1 || true
fi

# Remove Rosetun's anchor hook from /etc/pf.conf so pf.conf remains valid even
# after --purge removes /Library/Application Support/Rosetun/pf-anchor.conf.
if [ -f /etc/pf.conf ] && /usr/bin/grep -q 'io.github.eoftgge.rosetun' /etc/pf.conf; then
    PF_TMP=$(/usr/bin/mktemp /etc/pf.conf.rosetun-uninstall.XXXXXX)
    /usr/bin/grep -v 'io.github.eoftgge.rosetun' /etc/pf.conf >"$PF_TMP" || true
    /bin/chmod 0644 "$PF_TMP"
    /usr/sbin/chown root:wheel "$PF_TMP"
    /bin/mv "$PF_TMP" /etc/pf.conf
    /sbin/pfctl -f /etc/pf.conf >/dev/null 2>&1 || true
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
