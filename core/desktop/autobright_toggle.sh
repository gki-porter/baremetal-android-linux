#!/bin/sh
# One-click toggle for an opt-in auto-brightness helper.
#
# Reads the configured sensor-ctl status (auto_brightness.enabled), invokes
# autobright-off when running or autobright-on when stopped, then shows a
# best-effort desktop notification.  It never changes the default-OFF boot
# policy and never touches display/DPMS or device power settings.
#
# Environment overrides:
#   BML_SENSORS_CTL              explicit path to the sensor control CLI
#   BML_SENSORS_CTL_CANDIDATES   colon-separated fallback candidate paths
set -u

CTL="${BML_SENSORS_CTL:-}"
if [ -z "$CTL" ]; then
    candidates="${BML_SENSORS_CTL_CANDIDATES:-/usr/local/bin/baremetal-sensors-ctl:/usr/bin/baremetal-sensors-ctl}"
    old_ifs=$IFS
    IFS=:
    for candidate in $candidates; do
        if [ -n "$candidate" ] && [ -x "$candidate" ]; then
            CTL=$candidate
            break
        fi
    done
    IFS=$old_ifs
fi
if [ -z "$CTL" ]; then
    CTL=$(command -v baremetal-sensors-ctl 2>/dev/null || true)
fi
if [ -z "$CTL" ]; then
    echo "autobright_toggle: sensor control helper not found" >&2
    exit 1
fi

status_json=$("$CTL" status 2>/dev/null) || {
    echo "autobright_toggle: status query failed" >&2
    exit 1
}

enabled=0
case "$status_json" in
    *'"auto_brightness"'*)
        printf '%s' "$status_json" | grep -Eq '"enabled"[[:space:]]*:[[:space:]]*true' && enabled=1
        ;;
    *)
        printf '%s' "$status_json" | grep -Eq '"enabled"[[:space:]]*:[[:space:]]*true' && enabled=1
        ;;
esac

if [ "$enabled" = "1" ]; then
    action="autobright-off"
    message="Auto-brightness disabled"
else
    action="autobright-on"
    message="Auto-brightness enabled"
fi

if "$CTL" "$action" >/dev/null 2>&1; then
    message="$message (toggle accepted)"
else
    message="$message (toggle request failed)"
fi
printf '%s\n' "$message"

if command -v notify-send >/dev/null 2>&1; then
    notify-send "Auto-brightness" "$message" >/dev/null 2>&1 || true
elif command -v kdialog >/dev/null 2>&1; then
    kdialog --passivepopup "$message" 3 >/dev/null 2>&1 || true
fi
exit 0
