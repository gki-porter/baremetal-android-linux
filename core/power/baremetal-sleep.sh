#!/bin/sh
# baremetal-sleep: bounded suspend-to-idle helper for reference system KDE live session.
# Modes (explicit only): --dry-run | --wake-fix | --sleep.  Bare invocation never sleeps.
# Safety invariants:
#  - no automatic screen-off; no --dpms off; no brightness 0
#  - no writes to /sys/power/state outside explicit --sleep, only after charger/BT/Wi-Fi preflight
#  - no global firmware_class.path change; strict memory-only firmware reload or fail closed
#  - never touches pmic_glink/remoteproc; never restarts/kills touch_bridge or kwin_wayland
#  - never writes status/force_normal; never persists firmware
#  - host paths (/tmp and host /lib/firmware) are resolved even when launched from KDE chroot
#  - test-only root prefix requires marker file and is rejected on real root layouts

MODE=""
ERRORS=0
ECHO_STDOUT=1
TEST_MODE=0
STATE_LOADED=0
ROLLBACK_NEEDED=0
ROLLBACK_DONE=0
FREEZE_ATTEMPTED=0
FREEZE_SUCCESS=0
BT_EXISTED=0
BT_RUNID=""
BT_HOLD_SECONDS=0
WLAN_EXISTED=0
WLAN_OPERSTATE=""
WLAN_WAS_UP=0
WLAN_NM_CONNECTED=0
TARGET_BRIGHTNESS=""
KWIN_PID=""
TOUCH_FD=""
BRIDGE_PID=""
IRQ_BASE=""
SUSPEND_SUCCESS_BEFORE=0
SUSPEND_FAIL_BEFORE=0
LOCK_HELD=0
LOCK_TOKEN=""
ACTIVE_CHILD=""
FW_EXPECTED_SHA256="${BML_SLEEP_FW_SHA256:-}"
RESULT_PHASE="init"
RESULT_REASON=""
RESULT_FREEZE_ATTEMPTED=0
RESULT_FREEZE_CONFIRMED=0
RESULT_DISPLAY_RESTORED=0
RESULT_TOUCH_RESTORED=0
RESULT_NETWORK_RESTORED=0
RESULT_BT_RESTORED=0
RESULT_WRITTEN=0
WAKE_DPMS_OK=0
WAKE_BACKLIGHT_OK=0
WAKE_TOUCH_OK=0
WAKE_NETWORK_OK=0
WAKE_BT_OK=0
if [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
    echo "usage: $0 --dry-run | --wake-fix | --sleep"
    echo "  --dry-run   check dependencies/permissions/state; no device writes"
    echo "  --wake-fix  bounded independent wake recovery using saved state; no freeze"
    echo "  --sleep     EXPLICIT manual sleep only: charger/BT/Wi-Fi preflight, lock, stop BT/Wi-Fi, freeze, recover"
    echo "  bare invocation does nothing (explicit --sleep is required)"
    exit 0
fi

# ---------- path/context resolution ----------
if [ -n "${BML_SLEEP_TEST_ROOT:-}" ]; then
    case "$BML_SLEEP_TEST_ROOT" in
        /*|?:/*) ;;
        *) echo "baremetal-sleep: invalid test root" >&2; exit 78 ;;
    esac
    [ "$BML_SLEEP_TEST_ROOT" != "/" ] || { echo "baremetal-sleep: test root cannot be /" >&2; exit 78; }
    [ -f "$BML_SLEEP_TEST_ROOT/.baremetal-sleep-test-root" ] || { echo "baremetal-sleep: test root marker missing" >&2; exit 78; }
    TEST_MODE=1
    TEST_ROOT=$BML_SLEEP_TEST_ROOT
    SYS=$TEST_ROOT/sys
    PROC=$TEST_ROOT/proc
    DEV=$TEST_ROOT/dev
    HOST_FS=$TEST_ROOT
    KDE_ROOT=$TEST_ROOT/mnt/kde_root
    TMP_DIR=$TEST_ROOT/tmp
    KDE_CTX="${BML_SLEEP_TEST_CONTEXT:-host}"
    case "$KDE_CTX" in host|chroot) ;; *) echo "baremetal-sleep: invalid test context" >&2; exit 78 ;; esac
    KDE_USR_ARG=$KDE_ROOT/usr/bin
    KDE_BIN_ARG=$KDE_ROOT/bin
    KDE_HOST_USR=$KDE_ROOT/usr/bin
    KDE_HOST_BIN=$KDE_ROOT/bin
    TOOL_PATH="${BML_SLEEP_TEST_PATH:-}"
    [ -n "$TOOL_PATH" ] || { echo "baremetal-sleep: test PATH missing" >&2; exit 78; }
    PATH=$TOOL_PATH
else
    SYS=/sys
    PROC=/proc
    DEV=/dev
    if [ -d /mnt/kde_root/usr ] && [ -d /mnt/kde_root/etc ]; then
        KDE_CTX=host
        KDE_ROOT=/mnt/kde_root
        HOST_FS=""
        TMP_DIR=/tmp
    else
        HROOT=""
        case "${BML_SLEEP_HOST_ROOT:-}" in
            /*) if [ -d "${BML_SLEEP_HOST_ROOT}/mnt/alpine/mnt/kde_root/usr" ] && [ -d "${BML_SLEEP_HOST_ROOT}/mnt/alpine/mnt/kde_root/etc" ]; then HROOT=$BML_SLEEP_HOST_ROOT; fi ;;
        esac
        if [ -z "$HROOT" ] && [ -d /proc/1/root/mnt/alpine/mnt/kde_root/usr ] && [ -d /proc/1/root/mnt/alpine/mnt/kde_root/etc ]; then
            HROOT=/proc/1/root
        fi
        if [ -z "$HROOT" ]; then
            echo "baremetal-sleep: fail closed: cannot locate host root/KDE root from chroot" >&2
            exit 78
        fi
        KDE_CTX=chroot
        KDE_ROOT=/
        HOST_FS=$HROOT
        TMP_DIR=$HOST_FS/mnt/alpine/tmp
    fi
    KDE_USR_ARG=/usr/bin
    KDE_BIN_ARG=/bin
    KDE_HOST_USR=$KDE_ROOT/usr/bin
    KDE_HOST_BIN=$KDE_ROOT/bin
    PATH=/usr/sbin:/usr/bin:/sbin:/bin
    TOOL_PATH=$PATH
fi

LOG=$TMP_DIR/baremetal-sleep.log
STATE=$TMP_DIR/baremetal-sleep.state
LOCK_DIR=$TMP_DIR/baremetal-sleep.lock
BL=${BML_SLEEP_BACKLIGHT:-$SYS/class/backlight/panel0-backlight}
DSI_DPMS=${BML_SLEEP_DPMS:-$SYS/class/drm/card0-DSI-1/dpms}
HUNG_TASK_ENABLE_PATH="${HUNG_TASK_ENABLE_PATH:-/sys/kernel/hung_ctl/hung_task_enable}"
POWER_STATE=$SYS/power/state
POWER_SUPPLY=$SYS/class/power_supply
TOUCH_CLASS_NAME=${BML_SLEEP_TOUCH_CLASS:-touch}
TOUCH_DRIVER=${BML_SLEEP_TOUCH_DRIVER:-touch}
TOUCH_FW_NAME=${BML_SLEEP_FW_NAME:-touch_fw.bin}
TOUCH_IRQ_PATTERN=${BML_SLEEP_TOUCH_IRQ:-touch}
TOUCH_EVENT=${BML_SLEEP_TOUCH_EVENT:-event5}
TOUCH_BRIDGE_NAME=${BML_SLEEP_TOUCH_BRIDGE:-touch_bridge}
VTS_CLASS=$SYS/class/vts/$TOUCH_CLASS_NAME
FW_NODE=$VTS_CLASS/firmware
NO_FLASH=$VTS_CLASS/properties/no_flash
FW_PATH_PARAM=$SYS/module/firmware_class/parameters/path
HOST_FW_DIR=${HOST_FS:-/proc/1/root}/lib/firmware
RUN_DIR=$KDE_ROOT/run/baremetal-linux
SAVED_BRIGHTNESS=$RUN_DIR/saved_brightness
SCREEN_OFF_MARKER=$RUN_DIR/screen_off
HELPERS_STATUS=$RUN_DIR/helpers-status.json
BT_ROOT=${BML_SLEEP_BT_ROOT:-/opt/baremetal-linux/bt8m}
BT_RUNTIME=${BML_SLEEP_BT_RUNTIME:-/opt/baremetal-linux/bt-h4/runtime}
BT_SCRIPT_REL=${BML_SLEEP_BT_SCRIPT:-/run/baremetal-linux/bt_8m_linux_attach.py}
BT_SCRIPT_HOST=$KDE_ROOT$BT_SCRIPT_REL
BT_LOG=$RUN_DIR/bt-8m-attach.log
BT_RECEIPT_HOST=$KDE_ROOT/run/baremetal-linux/bt-8m-attach-receipt.json
TTYHS0=$DEV/ttyHS0
BT_CLOCK_VOTE_OVERRIDE="${BML_SLEEP_BT_CLOCK_VOTE:-}"

log() {
    ts=$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date)
    line="[$ts] $*"
    printf '%s\n' "$line" >> "$LOG" 2>/dev/null || true
    if [ "$ECHO_STDOUT" = 1 ]; then printf '%s\n' "$line"; fi
}
check() {
    name=$1; shift
    if "$@" >/dev/null 2>&1; then log "CHECK ok=$name"; return 0; fi
    ERRORS=$((ERRORS + 1)); log "CHECK FAIL=$name"; return 1
}
check_file() {
    name=$1; path=$2
    if [ -e "$path" ]; then log "CHECK ok=$name path=$path"; return 0; fi
    ERRORS=$((ERRORS + 1)); log "CHECK FAIL=$name path=$path"; return 1
}
check_writable() {
    name=$1; path=$2
    if [ -e "$path" ] && [ -w "$path" ]; then log "CHECK ok=$name writable=1 path=$path"; return 0; fi
    ERRORS=$((ERRORS + 1)); log "CHECK FAIL=$name writable=0 path=$path"; return 1
}
check_cmd() {
    name=$1; cmd=$2
    if command -v "$cmd" >/dev/null 2>&1; then log "CHECK ok=$name cmd=$cmd"; return 0; fi
    ERRORS=$((ERRORS + 1)); log "CHECK FAIL=$name cmd=$cmd"; return 1
}
num_or_0() {
    case "$1" in ''|*[!0-9]*) printf '0';; *) printf '%s' "$1";; esac
}
read_trim() {
    v=$(cat "$1" 2>/dev/null) || v=""
    printf '%s' "$v" | tr -d '\r\n'
}
trim_ws() {
    printf '%s' "$1" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//'
}
state_get() {
    k=$1; f=${2:-$STATE}
    [ -f "$f" ] || return 0
    sed -n "s/^$k=//p" "$f" 2>/dev/null | head -n1
}

# rev: bind explicit transaction results to this sleep invocation.
jbool() {
    if [ "$1" = "1" ]; then printf 'true'; else printf 'false'; fi
}
write_result() {
    phase=$1; reason=${2:-${RESULT_REASON:-unknown}}
    case "$phase" in *[!A-Za-z0-9_.-]*|'') phase=unknown;; esac
    case "$reason" in *[!A-Za-z0-9_.:-]*|'') reason=unknown;; esac
    up_now=$(cut -d' ' -f1 "$PROC/uptime" 2>/dev/null || echo 0)
    case "$up_now" in ''|*[!0-9.]*) up_now=0;; esac
    payload=$(printf '{"schema":1,"phase":"%s","reason":"%s","freeze_attempted":%s,"freeze_confirmed":%s,"display_restored":%s,"touch_restored":%s,"network_restored":%s,"bt_restored":%s,"up":%s}' \
        "$phase" "$reason" \
        "$(jbool "$RESULT_FREEZE_ATTEMPTED")" \
        "$(jbool "$RESULT_FREEZE_CONFIRMED")" \
        "$(jbool "$RESULT_DISPLAY_RESTORED")" \
        "$(jbool "$RESULT_TOUCH_RESTORED")" \
        "$(jbool "$RESULT_NETWORK_RESTORED")" \
        "$(jbool "$RESULT_BT_RESTORED")" \
        "$up_now")
    for _dir in "$TMP_DIR" "$RUN_DIR"; do
        [ -d "$_dir" ] || continue
        _tmp="$_dir/.s2idle-result.$$.tmp"
        _dst="$_dir/s2idle-result.json"
        if printf '%s\n' "$payload" > "$_tmp" 2>/dev/null; then
            mv -f "$_tmp" "$_dst" 2>/dev/null || rm -f "$_tmp" 2>/dev/null || true
        fi
    done
    RESULT_PHASE=$phase; RESULT_REASON=$reason; RESULT_WRITTEN=1
}

# ---------- process/output probes ----------
kwin_pid() {
    p=$(pidof kwin_wayland 2>/dev/null | awk '{print $1}')
    if [ -z "$p" ]; then
        for d in "$PROC"/[0-9]*; do
            [ -r "$d/comm" ] || continue
            if [ "$(cat "$d/comm" 2>/dev/null)" = "kwin_wayland" ]; then p=${d##*/}; break; fi
        done
    fi
    printf '%s' "$p"
}
bridge_pid() {
    p=$(pidof "$TOUCH_BRIDGE_NAME" 2>/dev/null | awk '{print $1}')
    if [ -z "$p" ]; then
        for d in "$PROC"/[0-9]*; do
            [ -r "$d/comm" ] || continue
            if [ "$(cat "$d/comm" 2>/dev/null)" = "$TOUCH_BRIDGE_NAME" ]; then p=${d##*/}; break; fi
        done
    fi
    printf '%s' "$p"
}
kwin_touch_fd() {
    pid=$1
    [ -n "$pid" ] && [ -d "$PROC/$pid/fd" ] || return 1
    for f in "$PROC/$pid/fd"/*; do
        [ -e "$f" ] || continue
        t=$(readlink "$f" 2>/dev/null) || continue
        case "$t" in */dev/input/$TOUCH_EVENT) printf '%s' "${f##*/}"; return 0;; esac
    done
    return 1
}
bridge_fd_for() {
    bp=$1; pat=$2
    [ -n "$bp" ] && [ -d "$PROC/$bp/fd" ] || return 1
    for f in "$PROC/$bp/fd"/*; do
        [ -e "$f" ] || continue
        t=$(readlink "$f" 2>/dev/null) || continue
        case "$t" in $pat) printf '%s' "${f##*/}"; return 0;; esac
    done
    return 1
}
vts_irq() {
    awk -v pat="$TOUCH_IRQ_PATTERN" '$0 ~ pat { s=0; for (i=2; i<=NF; i++) { if ($i ~ /^[0-9]+$/) s += $i; else break } print s; exit }' "$PROC/interrupts" 2>/dev/null
}
vts_info() {
    cat "$VTS_CLASS/ts_data_info" 2>/dev/null | tr '\r\n' ' '
}
vts_version() {
    read_trim "$VTS_CLASS/version"
}
bt_status_file() {
    if [ "$KDE_CTX" = chroot ]; then
        for p in "$HOST_FS/mnt/alpine/run/baremetal-linux/bt-8m-attach-status.json" \
                 "$HOST_FS/run/baremetal-linux/bt-8m-attach-status.json" \
                 "$KDE_ROOT/run/baremetal-linux/bt-8m-attach-status.json" \
                 "$RUN_DIR/bt-8m-attach-status.json"; do
            if [ -f "$p" ]; then printf '%s' "$p"; return 0; fi
        done
    else
        for p in "$HOST_FS/run/baremetal-linux/bt-8m-attach-status.json" \
                 "$KDE_ROOT/run/baremetal-linux/bt-8m-attach-status.json" \
                 "$RUN_DIR/bt-8m-attach-status.json"; do
            if [ -f "$p" ]; then printf '%s' "$p"; return 0; fi
        done
    fi
    return 1
}
bt_status_field() {
    f=$1; key=$2
    [ -n "$f" ] && [ -f "$f" ] || { printf ''; return 1; }
    sed -n 's/.*"'"$key"'"[ ]*:[ ]*"\{0,1\}\([^",}]*\)"\{0,1\}.*/\1/p' "$f" | head -n1
}
holder_pid() {
    for d in "$PROC"/[0-9]*; do
        [ -r "$d/cmdline" ] || continue
        pid=${d##*/}
        [ "$pid" = "$$" ] && continue
        first=$(tr '\0' '\n' < "$d/cmdline" 2>/dev/null | head -n1)
        case "$first" in *python*) ;; *) continue;; esac
        c=$(tr '\0' ' ' < "$d/cmdline" 2>/dev/null) || continue
        case "$c" in *bt_8m_linux_attach.py*) printf '%s' "$pid"; return 0;; esac
    done
    return 1
}
ttyhs0_scan_raw() {
    _bt_py='
import os, sys
proc = sys.argv[1]
target = sys.argv[2] if len(sys.argv) > 2 else ""
n = 0
h = 0
try:
    entries = os.listdir(proc)
except OSError:
    sys.exit(3)
for e in entries:
    if not e.isdigit():
        continue
    d = os.path.join(proc, e, "fd")
    try:
        fds = os.listdir(d)
    except OSError:
        continue
    for f in fds:
        try:
            t = os.readlink(os.path.join(d, f))
        except OSError:
            continue
        if t == "/dev/ttyHS0" or t.endswith("/dev/ttyHS0"):
            n += 1
            if target and e == target:
                h += 1
print("%d %d" % (n, h))
'
    if [ "$KDE_CTX" = host ]; then
        chroot "$KDE_ROOT" "$KDE_USR_ARG/python3" -B -c "$_bt_py" /proc "${1:-}" 2>/dev/null
    else
        "$KDE_USR_ARG/python3" -B -c "$_bt_py" /proc "${1:-}" 2>/dev/null
    fi
}
ttyhs0_holder_count() {
    out=$(ttyhs0_scan_raw) || { printf 'unknown'; return 2; }
    set -- $out
    [ "$#" -eq 2 ] || { printf 'unknown'; return 2; }
    case "$1" in ''|*[!0-9]*) printf 'unknown'; return 2;; esac
    case "$2" in ''|*[!0-9]*) printf 'unknown'; return 2;; esac
    printf '%s' "$1"
}
ttyhs0_holder_check() {
    out=$(ttyhs0_scan_raw "${1:-}") || { printf 'error 0'; return 2; }
    set -- $out
    [ "$#" -eq 2 ] || { printf 'error 0'; return 2; }
    case "$1" in ''|*[!0-9]*) printf 'error 0'; return 2;; esac
    case "$2" in ''|*[!0-9]*) printf 'error 0'; return 2;; esac
    printf '%s %s' "$1" "$2"
}
pid_proc_gone() {
    # A stopped holder can remain visible under /proc as a zombie when its
    # reaper (e.g. a subreaper supervisor) never calls waitpid().  Zombies
    # have closed all fds and released ttyHS0, so treat Z/X as gone.
    _bg_p=$1
    [ -d "$PROC/$_bg_p" ] || return 0
    _bg_st=$(awk '/^State:/ {print substr($2,1,1); exit}' "$PROC/$_bg_p/status" 2>/dev/null)
    case "$_bg_st" in
        Z|X|x) return 0;;
        '')
            _bg_cl=$(tr '\0' ' ' < "$PROC/$_bg_p/cmdline" 2>/dev/null)
            [ -n "$_bg_cl" ] || return 0;;
    esac
    return 1
}
signal_pid() {
    sig=$1; pid=$2
    if [ "$TEST_MODE" = 1 ]; then
        test_signal "$sig" "$pid"
    else
        case "$sig" in
            TERM) kill -TERM "$pid" 2>/dev/null ;;
            KILL) kill -KILL "$pid" 2>/dev/null ;;
            *) return 1 ;;
        esac
    fi
}
kill_child() {
    cpid=$1
    [ -n "$cpid" ] || return 0
    kill -TERM "$cpid" 2>/dev/null || true
    sleep 0.2
    kill -KILL "$cpid" 2>/dev/null || true
    wait "$cpid" 2>/dev/null || true
}
fw_success_count() {
    c=$(timeout 2 dmesg 2>/dev/null | grep -c 'update firmware suceess' 2>/dev/null) || c=0
    case "$c" in ''|*[!0-9]*) c=0;; esac
    printf '%s' "$c"
}
oops_tail() {
    timeout 2 dmesg 2>/dev/null | tail -n 400 | grep -iE 'Oops|Kernel panic|Unable to handle kernel|Call trace:' | tail -n 5
}
helper_field() {
    key=$1
    [ -f "$HELPERS_STATUS" ] || return 1
    sed -n 's/.*"'"$key"'"[ ]*:[ ]*"\{0,1\}\([^",}]*\)"\{0,1\}.*/\1/p' "$HELPERS_STATUS" 2>/dev/null | tail -n1
}
helper_grabbed_count() {
    [ -f "$HELPERS_STATUS" ] || return 1
    line=$(grep -o '"grabbed_count"[[:space:]]*:[[:space:]]*[0-9][0-9]*' "$HELPERS_STATUS" 2>/dev/null | tail -n1)
    [ -n "$line" ] || return 2
    printf '%s' "${line##*:}" | tr -d ' '
}
check_touch_grab() {
    if [ ! -f "$HELPERS_STATUS" ]; then
        log "TOUCH_GRAB unknown=status_missing"
        return 0
    fi
    g=$(helper_grabbed_count)
    grc=$?
    if [ "$grc" -ne 0 ]; then
        log "TOUCH_GRAB fail=parse_error"
        return 1
    fi
    log "TOUCH_GRAB grabbed_count=$g"
    [ "$g" = "0" ]
}
kde_run() {
    t=$1; shift
    if [ "$KDE_CTX" = host ]; then
        env -i PATH="$TOOL_PATH" HOME=/root LC_ALL=C LANG=C \
            XDG_RUNTIME_DIR=/tmp/xdg WAYLAND_DISPLAY=wayland-0 \
            DBUS_SESSION_BUS_ADDRESS=unix:path=/tmp/xdg/bus \
            timeout "$t" chroot "$KDE_ROOT" "$@"
    else
        env -i PATH="$TOOL_PATH" HOME=/root LC_ALL=C LANG=C \
            XDG_RUNTIME_DIR=/tmp/xdg WAYLAND_DISPLAY=wayland-0 \
            DBUS_SESSION_BUS_ADDRESS=unix:path=/tmp/xdg/bus \
            timeout "$t" "$@"
    fi
}
nm_state() {
    kde_run 6 "$KDE_USR_ARG/nmcli" -t -f DEVICE,STATE device 2>/dev/null \
        | grep '^wlan0:' | head -n1 | cut -d: -f2
}
charger_state() {
    udc_state=""
    online=""
    online_present=0
    udc_path=${BML_SLEEP_UDC:-$SYS/class/udc/udc/state}
    online_path=$SYS/class/power_supply/usb/online
    if [ -r "$udc_path" ]; then udc_state=$(read_trim "$udc_path"); fi
    if [ -e "$online_path" ]; then online_present=1; fi
    if [ -r "$online_path" ]; then online=$(read_trim "$online_path"); fi
    case "$udc_state" in
        configured)
            printf 'plugged'; return 1 ;;
        "not attached"|not-attached)
            if [ "$online" = "1" ]; then printf 'unknown'; return 2; fi
            if [ "$online" = "0" ] || [ "$online_present" -eq 0 ]; then
                printf 'unplugged'; return 0
            fi
            printf 'unknown'; return 2 ;;
    esac
    if [ "$online" = "1" ]; then printf 'plugged'; return 1; fi
    printf 'unknown'; return 2
}
bt_clock_vote_path() {
    if [ -n "$BT_CLOCK_VOTE_OVERRIDE" ]; then
        if [ -e "$BT_CLOCK_VOTE_OVERRIDE" ]; then printf '%s' "$BT_CLOCK_VOTE_OVERRIDE"; return 0; fi
        return 1
    fi
    for p in "$SYS/class/bluetooth/hci0/clock_vote" "$SYS/class/bluetooth/hci0/bt_clock_vote" \
             "$SYS/class/bluetooth/hci0/device/clock_vote" "$SYS/class/bluetooth/hci0/device/bt_clock_vote" \
             "$SYS/kernel/debug/bluetooth/clock_vote" "$SYS/kernel/debug/bluetooth/bt_clock_vote"; do
        if [ -e "$p" ]; then printf '%s' "$p"; return 0; fi
    done
    for p in "$SYS"/class/bluetooth/hci*/device/*clock*vote* "$SYS"/class/bluetooth/hci*/*clock*vote* \
             "$SYS"/kernel/debug/bluetooth/*clock*vote* "$SYS"/kernel/debug/bluetooth/*/*clock*vote*; do
        if [ -e "$p" ]; then printf '%s' "$p"; return 0; fi
    done
    return 1
}
bt_clock_vote_read() {
    p=$(bt_clock_vote_path) || { printf 'unobservable'; return 2; }
    [ -r "$p" ] || { printf 'unobservable'; return 2; }
    v=$(read_trim "$p") || { printf 'unobservable'; return 2; }
    [ -n "$v" ] || { printf 'invalid'; return 1; }
    case "$v" in 0|1) printf '%s' "$v"; return 0;; *) printf 'invalid'; return 1;; esac
}

# ---------- locking / state ----------
acquire_lock() {
    if mkdir "$LOCK_DIR" 2>/dev/null; then
        LOCK_TOKEN="$$-$(date +%s 2>/dev/null || echo 0)"
        printf '%s\n' "$LOCK_TOKEN" > "$LOCK_DIR/owner" 2>/dev/null || true
        LOCK_HELD=1
        log "LOCK acquired path=$LOCK_DIR"
        return 0
    fi
    log "LOCK_BUSY path=$LOCK_DIR (refusing concurrent operation)"
    return 1
}
release_lock() {
    [ "$LOCK_HELD" = 1 ] || return 0
    owner=""
    [ -f "$LOCK_DIR/owner" ] && owner=$(read_trim "$LOCK_DIR/owner")
    if [ "$owner" = "$LOCK_TOKEN" ]; then
        rm -f "$LOCK_DIR/owner" 2>/dev/null || true
        rmdir "$LOCK_DIR" 2>/dev/null || true
    fi
    LOCK_HELD=0
}
write_state() {
    tmp="$STATE.tmp.$$"
    {
        printf 'MODE=sleep\n'
        printf 'TARGET_BRIGHTNESS=%s\n' "$TARGET_BRIGHTNESS"
        printf 'KWIN_PID=%s\nTOUCH_FD=%s\nBRIDGE_PID=%s\nIRQ_BASE=%s\n' "$KWIN_PID" "$TOUCH_FD" "$BRIDGE_PID" "$IRQ_BASE"
        printf 'BT_EXISTED=%s\nBT_RUNID=%s\nBT_HOLD_SECONDS=%s\n' "$BT_EXISTED" "$BT_RUNID" "$BT_HOLD_SECONDS"
        printf 'WLAN_EXISTED=%s\nWLAN_OPERSTATE=%s\nWLAN_WAS_UP=%s\nWLAN_NM_CONNECTED=%s\n' "$WLAN_EXISTED" "$WLAN_OPERSTATE" "$WLAN_WAS_UP" "$WLAN_NM_CONNECTED"
        printf 'SUSPEND_SUCCESS_BEFORE=%s\nSUSPEND_FAIL_BEFORE=%s\n' "$SUSPEND_SUCCESS_BEFORE" "$SUSPEND_FAIL_BEFORE"
    } > "$tmp" 2>/dev/null || { rm -f "$tmp" 2>/dev/null; return 1; }
    mv -f "$tmp" "$STATE" 2>/dev/null || { rm -f "$tmp" 2>/dev/null; return 1; }
    return 0
}
load_state() {
    [ -f "$STATE" ] || return 1
    [ "$(state_get MODE)" = "sleep" ] || return 1
    TARGET_BRIGHTNESS=$(state_get TARGET_BRIGHTNESS)
    KWIN_PID=$(state_get KWIN_PID)
    TOUCH_FD=$(state_get TOUCH_FD)
    BRIDGE_PID=$(state_get BRIDGE_PID)
    IRQ_BASE=$(state_get IRQ_BASE)
    BT_EXISTED=$(state_get BT_EXISTED)
    BT_RUNID=$(state_get BT_RUNID)
    BT_HOLD_SECONDS=$(state_get BT_HOLD_SECONDS)
    WLAN_EXISTED=$(state_get WLAN_EXISTED)
    WLAN_OPERSTATE=$(state_get WLAN_OPERSTATE)
    WLAN_WAS_UP=$(state_get WLAN_WAS_UP)
    WLAN_NM_CONNECTED=$(state_get WLAN_NM_CONNECTED)
    SUSPEND_SUCCESS_BEFORE=$(state_get SUSPEND_SUCCESS_BEFORE)
    SUSPEND_FAIL_BEFORE=$(state_get SUSPEND_FAIL_BEFORE)
    case "$BT_EXISTED" in 0|1) ;; *) return 1;; esac
    case "$WLAN_EXISTED" in 0|1) ;; *) return 1;; esac
    case "$WLAN_WAS_UP" in 0|1) ;; *) return 1;; esac
    case "$WLAN_NM_CONNECTED" in 0|1) ;; *) return 1;; esac
    case "$BT_HOLD_SECONDS" in ''|*[!0-9.]*) BT_HOLD_SECONDS=0;; esac
    STATE_LOADED=1
    return 0
}

# ---------- bounded step runner ----------
run_bounded() {
    name=$1; limit=$2; shift 2
    resfile="$TMP_DIR/.step.$name.$$"
    rm -f "$resfile" 2>/dev/null || true
    (
        "$@"
        src=$?
        printf '%s\n' "$src" > "$resfile"
        exit "$src"
    ) &
    cpid=$!
    ACTIVE_CHILD=$cpid
    max_iter=$((limit * 10 + 10))
    i=0
    while [ "$i" -lt "$max_iter" ]; do
        [ -f "$resfile" ] && break
        if ! kill -0 "$cpid" 2>/dev/null; then break; fi
        sleep 0.1
        i=$((i + 1))
    done
    if [ -f "$resfile" ]; then
        wait "$cpid" 2>/dev/null
        brc=$?
        rc=$(cat "$resfile" 2>/dev/null)
        case "$rc" in ''|*[!0-9]*) rc=$brc;; esac
        rm -f "$resfile" 2>/dev/null || true
        ACTIVE_CHILD=""
        log "STEP_DONE name=$name rc=$rc"
        return "$rc"
    fi
    log "STEP_TIMEOUT name=$name limit=${limit}s"
    kill_child "$cpid"
    rm -f "$resfile" 2>/dev/null || true
    ACTIVE_CHILD=""
    return 124
}

# ---------- wake chain actions ----------
do_dpms_on() {
    out=$(kde_run 4 "$KDE_USR_ARG/kscreen-doctor" --dpms on 2>&1)
    rc=$?
    now=$(read_trim "$DSI_DPMS")
    log "KSCREEN_DPMS_ON rc=$rc out=$(printf '%s' "$out" | tr '\r\n' ' ' | cut -c1-120) sysfs_now=$now"
    [ "$rc" -eq 0 ] && [ "$now" = "On" ]
}

pick_restore_brightness() {
    max=$(num_or_0 "$(read_trim "$BL/max_brightness")")
    [ "$max" -gt 0 ] || max=2320
    t=""
    if [ -f "$STATE" ]; then
        t=$(sed -n 's/^TARGET_BRIGHTNESS=//p' "$STATE" | head -n1)
    fi
    case "$t" in ''|*[!0-9]*|0) t="";; esac
    if [ -z "$t" ]; then
        t=$(num_or_0 "$(read_trim "$SAVED_BRIGHTNESS")")
        [ "$t" -gt 0 ] || t=""
    fi
    if [ -z "$t" ]; then t=$(num_or_0 "$(read_trim "$BL/brightness")"); fi
    if [ "${t:-0}" -le 0 ]; then t=1800; fi
    if [ "$t" -gt "$max" ]; then t=$max; fi
    printf '%s' "$t"
}

do_backlight_and_powerkey_sync() {
    target=$(pick_restore_brightness)
    max=$(num_or_0 "$(read_trim "$BL/max_brightness")")
    sync_rc=0
    if [ -d "$RUN_DIR" ]; then
        printf '%s\n' "$target" > "$SAVED_BRIGHTNESS" 2>/dev/null || sync_rc=1
        rm -f "$SCREEN_OFF_MARKER" 2>/dev/null || sync_rc=1
    else
        sync_rc=1
    fi
    printf '%s\n' "$target" > "$BL/brightness" 2>/dev/null
    rc=$?
    now=$(read_trim "$BL/brightness")
    actual=$(read_trim "$BL/actual_brightness")
    marker_exists=0
    [ -e "$SCREEN_OFF_MARKER" ] && marker_exists=1
    grabbed=$(helper_grabbed_count 2>/dev/null) || grabbed="unknown"
    screen_enabled=$(helper_field screen_enabled 2>/dev/null) || screen_enabled="unknown"
    log "BACKLIGHT_RESTORE target=$target rc=$rc readback=$now actual=$actual max=$max sync_rc=$sync_rc"
    log "POWERKEY_SYNC marker_exists=$marker_exists saved_brightness=$(read_trim "$SAVED_BRIGHTNESS") touch_grabbed=$grabbed screen_enabled=$screen_enabled"
    ok=1
    [ "$rc" -eq 0 ] && [ "$now" = "$target" ] || ok=0
    [ "$sync_rc" -eq 0 ] || ok=0
    [ "$marker_exists" = "0" ] || ok=0
    case "$actual" in
        ''|*[!0-9]*|0) log "BACKLIGHT_ACTUAL_SIGNAL actual=${actual:-empty} informational_only=1";;
    esac
    case "$grabbed" in 0|unknown) ;; *) ok=0;; esac
    [ "$ok" -eq 1 ]
}

do_fw_precheck() {
    PRE_FAIL_REASON=""
    PRE_DRIVER=""
    PRE_NAME=""
    if [ ! -d "$VTS_CLASS" ]; then PRE_FAIL_REASON="missing_vts_class_node"; return 1; fi
    if [ ! -e "$FW_NODE" ] || [ ! -w "$FW_NODE" ]; then PRE_FAIL_REASON="missing_or_unwritable_firmware_node"; return 1; fi
    if [ ! -r "$NO_FLASH" ]; then PRE_FAIL_REASON="missing_no_flash_property"; return 1; fi
    nf=$(read_trim "$NO_FLASH")
    if [ "$nf" != "1" ]; then PRE_FAIL_REASON="no_flash_not_1:$nf"; return 1; fi
    name=$(read_trim "$FW_NODE")
    case "$name" in "$TOUCH_FW_NAME") ;; *) PRE_FAIL_REASON="bad_firmware_name"; return 1;; esac
    PRE_NAME=$name
    if [ ! -r "$FW_PATH_PARAM" ]; then PRE_FAIL_REASON="missing_firmware_path_param"; return 1; fi
    curpath=$(read_trim "$FW_PATH_PARAM")
    if [ "$curpath" != "/lib/firmware" ]; then PRE_FAIL_REASON="firmware_path_not_default"; return 1; fi
    dlink=$SYS/bus/spi/devices/spi19.0/driver
    if [ ! -e "$dlink" ]; then PRE_FAIL_REASON="missing_driver_link"; return 1; fi
    dtarget=$(readlink "$dlink" 2>/dev/null)
    dname=${dtarget##*/}
    case "$dname" in "$TOUCH_DRIVER") ;; *) PRE_FAIL_REASON="unexpected_driver:$dname"; return 1;; esac
    PRE_DRIVER=$dname
    fwfile=$HOST_FW_DIR/$name
    if [ ! -f "$fwfile" ] || [ -L "$fwfile" ]; then PRE_FAIL_REASON="missing_host_default_firmware_file"; return 1; fi
    command -v sha256sum >/dev/null 2>&1 || { PRE_FAIL_REASON="missing_sha256sum"; return 1; }
    hash=$(timeout 4 sha256sum "$fwfile" 2>/dev/null | awk '{print $1}')
    if [ "$hash" != "$FW_EXPECTED_SHA256" ]; then PRE_FAIL_REASON="firmware_sha256_mismatch"; return 1; fi
    return 0
}

do_touch_fw_reload() {
    if ! do_fw_precheck; then
        log "FW_RELOAD_REFUSED reason=$PRE_FAIL_REASON (fail_closed, no path change, no trigger)"
        return 1
    fi
    name=$PRE_NAME
    before_kwin=$(kwin_pid); before_fd=$(kwin_touch_fd "$before_kwin" 2>/dev/null)
    before_bridge=$(bridge_pid); before_irq=$(vts_irq)
    before_succ=$(fw_success_count)
    log "FW_RELOAD precheck ok driver=$PRE_DRIVER no_flash=1 default_path=/lib/firmware file=$name"
    printf '%s,1' "$name" > "$FW_NODE" 2>/dev/null
    wrc=$?
    log "FW_TRIGGER name=$name rc=$wrc"
    i=0; ok=0
    while [ "$i" -lt 24 ]; do
        sleep 0.25
        now_succ=$(fw_success_count)
        if [ "${now_succ:-0}" -gt "${before_succ:-0}" ]; then ok=1; break; fi
        i=$((i + 1))
    done
    after_kwin=$(kwin_pid); after_fd=$(kwin_touch_fd "$after_kwin" 2>/dev/null)
    after_bridge=$(bridge_pid); after_irq=$(vts_irq)
    newd=$(timeout 2 dmesg 2>/dev/null | grep -E 'vts_firmware_update|__vts_firmware_update|update firmware suceess' | tail -n 4 | tr '\r\n' '|' | cut -c1-500)
    stable=0
    if [ -n "$before_kwin" ] && [ -n "$after_kwin" ] && [ "$before_kwin" = "$after_kwin" ] && \
       [ -n "$before_fd" ] && [ -n "$after_fd" ] && [ "$before_fd" = "$after_fd" ] && \
       [ -n "$before_bridge" ] && [ -n "$after_bridge" ] && [ "$before_bridge" = "$after_bridge" ]; then
        stable=1
    fi
    log "FW_REINIT ok=$ok rc=$wrc stable=$stable kwin_pid=$after_kwin event5_fd=$before_fd->$after_fd bridge_pid=$after_bridge irq=${before_irq:-none}->${after_irq:-none} ver=$(vts_version) info=$(vts_info)"
    log "FW_DMESG tail=$newd"
    oo=$(oops_tail)
    if [ -n "$oo" ]; then
        log "FW_OOPS_DETECTED=$(printf '%s' "$oo" | tr '\r\n' '|' | cut -c1-200)"
        return 1
    fi
    [ "$wrc" -eq 0 ] && [ "$ok" -eq 1 ] && [ "$stable" -eq 1 ]
}

verify_touch_path() {
    kp=$(kwin_pid); fd=$(kwin_touch_fd "$kp" 2>/dev/null); bp=$(bridge_pid); irq=$(vts_irq)
    bfds=""
    if [ -n "$bp" ] && [ -d "$PROC/$bp/fd" ]; then
        for f in "$PROC/$bp/fd"/*; do
            [ -e "$f" ] || continue
            t=$(readlink "$f" 2>/dev/null) || continue
            bfds="$bfds${f##*/}=$t,"
        done
    fi
    log "VERIFY kwin_pid=${kp:-none} event5_fd=${fd:-none} bridge_pid=${bp:-none} irq=${irq:-none} ver=$(vts_version) info=$(vts_info)"
    log "VERIFY bridge_fds=${bfds:-none}"
    bf_uinput=$(bridge_fd_for "$bp" '*/dev/uinput') || bf_uinput=""
    bf_thp0=$(bridge_fd_for "$bp" '*/dev/vts_thp0') || bf_thp0=""
    ok=1
    [ -n "$kp" ] && [ -n "$fd" ] && [ -n "$bp" ] || ok=0
    [ -n "$bf_uinput" ] && [ -n "$bf_thp0" ] || ok=0
    if [ "$STATE_LOADED" = 1 ]; then
        log "VERIFY_VS_BASE kwin_pid=${KWIN_PID:-none}->${kp:-none} event5_fd=${TOUCH_FD:-none}->${fd:-none} bridge_pid=${BRIDGE_PID:-none}->${bp:-none} irq=${IRQ_BASE:-none}->${irq:-none}"
        [ -n "$KWIN_PID" ] && [ "$kp" = "$KWIN_PID" ] || ok=0
        [ -n "$TOUCH_FD" ] && [ "$fd" = "$TOUCH_FD" ] || ok=0
        [ -n "$BRIDGE_PID" ] && [ "$bp" = "$BRIDGE_PID" ] || ok=0
    fi
    [ "$ok" -eq 1 ]
}

do_touch_restore() {
    rc=0
    if ! check_touch_grab; then
        log "TOUCH_RESTORE abort=grab_detected (no fw trigger, no bridge restart)"
        return 1
    fi
    do_touch_fw_reload || rc=1
    verify_touch_path || rc=1
    return "$rc"
}

snapshot_wifi() {
    if [ -d "$SYS/class/net/wlan0" ]; then
        WLAN_EXISTED=1
        if [ ! -r "$SYS/class/net/wlan0/operstate" ]; then
            WLAN_OPERSTATE="unreadable"; return 1
        fi
        WLAN_OPERSTATE=$(read_trim "$SYS/class/net/wlan0/operstate")
        case "$WLAN_OPERSTATE" in
            up|unknown|dormant) WLAN_WAS_UP=1 ;;
            down) WLAN_WAS_UP=0 ;;
            *) return 1 ;;
        esac
        nmst=$(nm_state 2>/dev/null) || nmst=""
        if [ "$nmst" = "connected" ]; then WLAN_NM_CONNECTED=1; else WLAN_NM_CONNECTED=0; fi
    else
        WLAN_EXISTED=0; WLAN_OPERSTATE="absent"; WLAN_WAS_UP=0; WLAN_NM_CONNECTED=0
    fi
    return 0
}

do_wifi_down() {
    if [ "$WLAN_EXISTED" != 1 ]; then log "WIFI_DOWN skip=initially_absent"; return 0; fi
    if [ "$WLAN_WAS_UP" != 1 ]; then log "WIFI_DOWN skip=initially_down operstate=$WLAN_OPERSTATE"; return 0; fi
    before=$(read_trim "$SYS/class/net/wlan0/operstate")
    timeout 3 ip link set wlan0 down 2>/dev/null
    rc=$?
    sleep 0.5
    after=$(read_trim "$SYS/class/net/wlan0/operstate")
    log "WIFI_DOWN rc=$rc operstate=$before->$after"
    [ "$rc" -eq 0 ] && [ "$after" = "down" ]
}

do_wifi_restore() {
    if [ "$STATE_LOADED" != 1 ]; then
        log "WIFI_RESTORE fail=state_missing (no change)"
        return 1
    fi
    if [ "$WLAN_EXISTED" != 1 ]; then
        log "WIFI_RESTORE skip=initially_absent"
        return 0
    fi
    if [ "$WLAN_WAS_UP" != 1 ]; then
        op=$(read_trim "$SYS/class/net/wlan0/operstate")
        if [ "$op" != "down" ]; then
            timeout 3 ip link set wlan0 down 2>/dev/null || true
            sleep 0.5
        fi
        op=$(read_trim "$SYS/class/net/wlan0/operstate")
        log "WIFI_RESTORE skip=initially_down operstate=$op"
        [ "$op" = "down" ]
    fi
    before=$(read_trim "$SYS/class/net/wlan0/operstate")
    timeout 3 ip link set wlan0 up 2>/dev/null
    uprc=$?
    log "WIFI_UP link_rc=$uprc operstate=$before->$(read_trim "$SYS/class/net/wlan0/operstate")"
    conn=""; ok=1
    [ "$uprc" -eq 0 ] || ok=0
    if [ "$WLAN_NM_CONNECTED" = 1 ] && [ -f "$KDE_HOST_USR/nmcli" ]; then
        kde_run 8 "$KDE_USR_ARG/nmcli" device connect wlan0 >/dev/null 2>&1
        crc=$?
        log "WIFI_NM_CONNECT rc=$crc"
        i=0
        while [ "$i" -lt 10 ]; do
            conn=$(nm_state)
            [ "$conn" = "connected" ] && break
            sleep 0.5
            i=$((i + 1))
        done
        if [ "$conn" != "connected" ]; then
            kde_run 6 "$KDE_USR_ARG/nmcli" device reconnect wlan0 >/dev/null 2>&1
            i=0
            while [ "$i" -lt 10 ]; do
                conn=$(nm_state)
                [ "$conn" = "connected" ] && break
                sleep 0.5
                i=$((i + 1))
            done
        fi
        if [ "$conn" != "connected" ]; then
            kde_run 4 "$KDE_USR_ARG/nmcli" networking on >/dev/null 2>&1
            i=0
            while [ "$i" -lt 6 ]; do
                conn=$(nm_state)
                [ "$conn" = "connected" ] && break
                sleep 0.5
                i=$((i + 1))
            done
        fi
        [ "$conn" = "connected" ] || ok=0
    else
        op=$(read_trim "$SYS/class/net/wlan0/operstate")
        case "$op" in up|unknown|dormant) ;; *) ok=0;; esac
    fi
    op=$(read_trim "$SYS/class/net/wlan0/operstate")
    log "WIFI_UP_RESULT nm_state=${conn:-unknown} operstate=$op ok=$ok"
    [ "$ok" -eq 1 ]
}

do_bt_down() {
    pid=$(holder_pid 2>/dev/null)
    holders_before=$(ttyhs0_holder_count)
    if [ -z "$pid" ]; then
        if [ "$holders_before" = "0" ]; then
            log "BT_STOP skip=no_holder ttyHS0_holders=0"
            return 0
        fi
        log "BT_STOP fail=no_holder_but_ttyHS0_busy ttyHS0_holders=$holders_before"
        return 1
    fi
    cmd=$(tr '\0' ' ' < "$PROC/$pid/cmdline" 2>/dev/null)
    case "$cmd" in *bt_8m_linux_attach.py*) ;; *) log "BT_STOP fail=unexpected_pid=$pid"; return 1;; esac
    if [ ! -e "$TTYHS0" ]; then log "BT_STOP fail=missing_ttyHS0"; return 1; fi
    if [ ! -e "$SYS/class/bluetooth/hci0" ]; then log "BT_STOP fail=missing_hci0"; return 1; fi
    vote=$(bt_clock_vote_read); vrc=$?
    if [ "$vrc" -eq 1 ]; then log "BT_STOP fail=clock_vote_invalid value=$vote"; return 1; fi
    if [ "$vrc" -ne 0 ] && [ "$vrc" -ne 2 ]; then log "BT_STOP fail=clock_vote_unreadable value=$vote"; return 1; fi
    if [ "$vrc" -eq 0 ] && [ "$vote" != "1" ]; then log "BT_STOP fail=clock_vote_not_active value=$vote"; return 1; fi
    chk=$(ttyhs0_holder_check "$pid") || chk="error 0"
    set -- $chk
    holders_before=${1:-error}
    target_holds=${2:-0}
    if [ "$holders_before" != "1" ] || [ "$target_holds" != "1" ]; then
        log "BT_STOP fail=holder_fd_mismatch pid=$pid ttyHS0_holders=$holders_before holder_fd=$target_holds clock_vote=$vote"
        return 1
    fi
    log "BT_STOP signal=TERM pid=$pid ttyHS0_holders=$holders_before holder_fd=$target_holds clock_vote=$vote"
    signal_pid TERM "$pid"
    i=0; gone=0; holders=$holders_before; vote="$vote"; released=0
    while [ "$i" -lt 50 ]; do
        if [ "$gone" -ne 1 ] && pid_proc_gone "$pid"; then gone=1; fi
        if [ "$gone" -eq 1 ]; then
            holders=$(ttyhs0_holder_count)
            vote=$(bt_clock_vote_read); vrc=$?
            if [ "$holders" = "0" ]; then
                if [ "$vrc" -eq 0 ] && [ "$vote" = "0" ]; then released=1; break; fi
                if [ "$vrc" -eq 2 ] && [ "$vote" = "unobservable" ]; then released=1; break; fi
            fi
        fi
        sleep 0.1
        i=$((i + 1))
    done
    if [ "$gone" -ne 1 ]; then
        log "BT_STOP fail=timeout pid=$pid (no freeze)"
        return 1
    fi
    sf=$(bt_status_file)
    phase=""; code=""
    if [ -n "$sf" ]; then
        phase=$(bt_status_field "$sf" phase)
        code=$(bt_status_field "$sf" exit_code)
    fi
    log "BT_STOP_DONE pid=$pid exited=$gone ttyHS0_holders=$holders clock_vote=$vote phase=${phase:-unknown} exit_code=${code:-unknown}"
    [ "$holders" = "0" ] && [ "$released" = 1 ]
}

do_bt_up() {
    existing=$(holder_pid 2>/dev/null)
    if [ -n "$existing" ]; then
        ok=1
        cmd=$(tr '\0' ' ' < "$PROC/$existing/cmdline" 2>/dev/null)
        case "$cmd" in *bt_8m_linux_attach.py*) ;; *) ok=0;; esac
        [ -e "$TTYHS0" ] || ok=0
        [ -e "$SYS/class/bluetooth/hci0" ] || ok=0
        chk=$(ttyhs0_holder_check "$existing") || chk="error 0"
        set -- $chk
        holders=${1:-error}; target_holds=${2:-0}
        [ "$holders" = "1" ] && [ "$target_holds" = "1" ] || ok=0
        sf=$(bt_status_file); phase=""
        [ -n "$sf" ] && phase=$(bt_status_field "$sf" phase)
        [ "$phase" = "holding" ] || ok=0
        vote=$(bt_clock_vote_read); vrc=$?
        case "$vrc" in
            0) [ "$vote" = "1" ] || ok=0;;
            2) ;;
            *) ok=0;;
        esac
        log "BT_START skip=already_running pid=$existing phase=${phase:-unknown} ttyHS0_holders=$holders holder_fd=$target_holds clock_vote=$vote ok=$ok"
        [ "$ok" -eq 1 ]
        return $?
    fi
    if [ ! -e "$TTYHS0" ]; then log "BT_START fail=missing_ttyHS0"; return 1; fi
    if [ ! -f "$BT_SCRIPT_HOST" ]; then log "BT_START fail=missing_script"; return 1; fi
    runid=$BT_RUNID; hold=$BT_HOLD_SECONDS
    if [ -z "$runid" ]; then
        sf=$(bt_status_file)
        [ -n "$sf" ] && runid=$(bt_status_field "$sf" run_id)
    fi
    case "$runid" in ''|*[!A-Za-z0-9_.-]*) runid="s2idle";; esac
    case "$hold" in ''|*[!0-9.]*) hold="0";; esac
    mkdir -p "$RUN_DIR" 2>/dev/null || true
    SETSID_ARG=""
    if [ -f "$KDE_HOST_USR/setsid" ]; then SETSID_ARG=$KDE_USR_ARG/setsid
    elif [ -f "$KDE_HOST_BIN/setsid" ]; then SETSID_ARG=$KDE_BIN_ARG/setsid; fi
    if [ "$KDE_CTX" = host ]; then
        LAUNCH_PREFIX="chroot $KDE_ROOT"
    else
        LAUNCH_PREFIX=""
    fi
    if [ -n "$SETSID_ARG" ]; then
        if [ "$KDE_CTX" = host ]; then
            env -i PATH="$TOOL_PATH" HOME=/root LC_ALL=C LANG=C \
                DBUS_SYSTEM_BUS_ADDRESS=unix:path=/run/dbus/system_bus_socket XDG_RUNTIME_DIR=/tmp/xdg \
                chroot "$KDE_ROOT" "$SETSID_ARG" "$KDE_USR_ARG/python3" -B "$BT_SCRIPT_REL" \
                --execute --owner-confirmed --lane native --skip-bluetoothd \
                --attach h4 --ibs off --fallback none --hold-seconds "$hold" \
                --run-id "$runid" --runtime /opt/baremetal-linux/bt-h4/runtime \
                --firmware-dir $BT_ROOT/peri \
                --manifest $BT_ROOT/PERI-FIRMWARE-MANIFEST.json \
                --main-firmware-dir $BT_ROOT/main \
                --main-manifest $BT_ROOT/MAIN-FIRMWARE-MANIFEST.json \
                --json-out /run/baremetal-linux/bt-8m-attach-receipt.json \
                </dev/null >>"$BT_LOG" 2>&1 &
        else
            env -i PATH="$TOOL_PATH" HOME=/root LC_ALL=C LANG=C \
                DBUS_SYSTEM_BUS_ADDRESS=unix:path=/run/dbus/system_bus_socket XDG_RUNTIME_DIR=/tmp/xdg \
                "$SETSID_ARG" "$KDE_USR_ARG/python3" -B "$BT_SCRIPT_REL" \
                --execute --owner-confirmed --lane native --skip-bluetoothd \
                --attach h4 --ibs off --fallback none --hold-seconds "$hold" \
                --run-id "$runid" --runtime /opt/baremetal-linux/bt-h4/runtime \
                --firmware-dir $BT_ROOT/peri \
                --manifest $BT_ROOT/PERI-FIRMWARE-MANIFEST.json \
                --main-firmware-dir $BT_ROOT/main \
                --main-manifest $BT_ROOT/MAIN-FIRMWARE-MANIFEST.json \
                --json-out /run/baremetal-linux/bt-8m-attach-receipt.json \
                </dev/null >>"$BT_LOG" 2>&1 &
        fi
    else
        if [ "$KDE_CTX" = host ]; then
            env -i PATH="$TOOL_PATH" HOME=/root LC_ALL=C LANG=C \
                DBUS_SYSTEM_BUS_ADDRESS=unix:path=/run/dbus/system_bus_socket XDG_RUNTIME_DIR=/tmp/xdg \
                chroot "$KDE_ROOT" "$KDE_USR_ARG/python3" -B "$BT_SCRIPT_REL" \
                --execute --owner-confirmed --lane native --skip-bluetoothd \
                --attach h4 --ibs off --fallback none --hold-seconds "$hold" \
                --run-id "$runid" --runtime /opt/baremetal-linux/bt-h4/runtime \
                --firmware-dir $BT_ROOT/peri \
                --manifest $BT_ROOT/PERI-FIRMWARE-MANIFEST.json \
                --main-firmware-dir $BT_ROOT/main \
                --main-manifest $BT_ROOT/MAIN-FIRMWARE-MANIFEST.json \
                --json-out /run/baremetal-linux/bt-8m-attach-receipt.json \
                </dev/null >>"$BT_LOG" 2>&1 &
        else
            env -i PATH="$TOOL_PATH" HOME=/root LC_ALL=C LANG=C \
                DBUS_SYSTEM_BUS_ADDRESS=unix:path=/run/dbus/system_bus_socket XDG_RUNTIME_DIR=/tmp/xdg \
                "$KDE_USR_ARG/python3" -B "$BT_SCRIPT_REL" \
                --execute --owner-confirmed --lane native --skip-bluetoothd \
                --attach h4 --ibs off --fallback none --hold-seconds "$hold" \
                --run-id "$runid" --runtime /opt/baremetal-linux/bt-h4/runtime \
                --firmware-dir $BT_ROOT/peri \
                --manifest $BT_ROOT/PERI-FIRMWARE-MANIFEST.json \
                --main-firmware-dir $BT_ROOT/main \
                --main-manifest $BT_ROOT/MAIN-FIRMWARE-MANIFEST.json \
                --json-out /run/baremetal-linux/bt-8m-attach-receipt.json \
                </dev/null >>"$BT_LOG" 2>&1 &
        fi
    fi
    lrc=$?
    log "BT_START launched rc=$lrc runid_present=$([ -n "$runid" ] && echo 1 || echo 0) hold_seconds=$hold"
    i=0; newpid=""; phase=""; holders="unknown"; target_holds=0; vote="unobservable"; vrc=2; ok=0
    while [ "$i" -lt 150 ]; do
        newpid=$(holder_pid 2>/dev/null)
        if [ -n "$newpid" ]; then
            sf=$(bt_status_file)
            phase=""
            [ -n "$sf" ] && phase=$(bt_status_field "$sf" phase)
            if [ "$phase" = "holding" ] && [ -e "$TTYHS0" ] && [ -e "$SYS/class/bluetooth/hci0" ]; then
                cmd=$(tr '\0' ' ' < "$PROC/$newpid/cmdline" 2>/dev/null)
                case "$cmd" in *bt_8m_linux_attach.py*) ;; *) cmd="";; esac
                if [ -n "$cmd" ]; then
                    chk=$(ttyhs0_holder_check "$newpid") || chk="error 0"
                    set -- $chk
                    holders=${1:-error}; target_holds=${2:-0}
                    if [ "$holders" = "1" ] && [ "$target_holds" = "1" ]; then
                        vote=$(bt_clock_vote_read); vrc=$?
                        case "$vrc" in
                            0) [ "$vote" = "1" ] && { ok=1; break; };;
                            2) ok=1; break;;
                        esac
                    fi
                fi
            fi
        fi
        sleep 0.1
        i=$((i + 1))
    done
    if [ "$ok" -ne 1 ]; then
        holders=$(ttyhs0_holder_count)
        vote=$(bt_clock_vote_read); vrc=$?
        sf=$(bt_status_file); phase=""
        [ -n "$sf" ] && phase=$(bt_status_field "$sf" phase)
    fi
    if [ "$ok" -eq 1 ]; then
        [ "$lrc" -eq 0 ] && [ -n "$newpid" ] || ok=0
        [ -e "$TTYHS0" ] || ok=0
        [ -e "$SYS/class/bluetooth/hci0" ] || ok=0
        cmd=$(tr '\0' ' ' < "$PROC/$newpid/cmdline" 2>/dev/null)
        case "$cmd" in *bt_8m_linux_attach.py*) ;; *) ok=0;; esac
        sf=$(bt_status_file); phase=""
        [ -n "$sf" ] && phase=$(bt_status_field "$sf" phase)
        [ "$phase" = "holding" ] || ok=0
        chk=$(ttyhs0_holder_check "$newpid") || chk="error 0"
        set -- $chk
        holders=${1:-error}; target_holds=${2:-0}
        [ "$holders" = "1" ] && [ "$target_holds" = "1" ] || ok=0
        case "$vrc" in
            0) [ "$vote" = "1" ] || ok=0;;
            2) ;;
            *) ok=0;;
        esac
    fi
    log "BT_START_RESULT pid=${newpid:-none} phase=${phase:-unknown} ttyHS0_holders=$holders holder_fd=$target_holds clock_vote=$vote ok=$ok"
    [ "$ok" -eq 1 ]
}
do_bt_restore() {
    if [ "$STATE_LOADED" != 1 ]; then
        log "BT_RESTORE fail=state_missing (no change)"
        return 1
    fi
    if [ "$BT_EXISTED" = 1 ]; then
        do_bt_up
        return $?
    fi
    existing=$(holder_pid 2>/dev/null)
    vote=$(bt_clock_vote_read); vrc=$?
    holders=$(ttyhs0_holder_count); hrc=$?
    log "BT_RESTORE skip=initially_absent ttyHS0_holders=$holders clock_vote=$vote holder_pid=${existing:-none}"
    ok=1
    [ "$hrc" -eq 0 ] && [ "$holders" = "0" ] || ok=0
    [ -z "$existing" ] || ok=0
    case "$vrc" in
        0) [ "$vote" = "0" ] || ok=0;;
        2) ;;
        *) ok=0;;
    esac
    [ "$ok" -eq 1 ]
}

disable_hung_task_guard() {
    if [ ! -e "$HUNG_TASK_ENABLE_PATH" ]; then
        log "HUNG_TASK status=absent path=$HUNG_TASK_ENABLE_PATH"
        return 0
    fi
    ht_before=$(trim_ws "$(read_trim "$HUNG_TASK_ENABLE_PATH")")
    if [ "$ht_before" = "off" ]; then
        log "HUNG_TASK status=already_off before=off after=off rc=0"
        return 0
    fi
    ht_rc=0
    printf 'off' > "$HUNG_TASK_ENABLE_PATH" 2>/dev/null || ht_rc=$?
    ht_after=$(trim_ws "$(read_trim "$HUNG_TASK_ENABLE_PATH")")
    if [ "$ht_rc" -eq 0 ] && [ "$ht_after" = "off" ]; then
        ht_status="disabled"
    else
        ht_status="mismatch"
    fi
    log "HUNG_TASK status=$ht_status before=$ht_before after=$ht_after rc=$ht_rc"
    return 0
}

do_second_blank_guard() {
    dpms=$(read_trim "$DSI_DPMS")
    br=$(num_or_0 "$(read_trim "$BL/brightness")")
    act=$(num_or_0 "$(read_trim "$BL/actual_brightness")")
    marker=0
    [ -e "$SCREEN_OFF_MARKER" ] && marker=1
    grabbed=$(helper_grabbed_count 2>/dev/null) || grabbed="unknown"
    screen_enabled=$(helper_field screen_enabled 2>/dev/null) || screen_enabled="unknown"
    log "SCREEN_GUARD dpms=$dpms brightness=$br actual=$act marker=$marker touch_grabbed=$grabbed screen_enabled=$screen_enabled"
    ok=1
    [ "$dpms" = "On" ] || ok=0
    [ "$br" -gt 0 ] || ok=0
    [ "$act" -gt 0 ] || log "SCREEN_GUARD_ACTUAL_SIGNAL actual=$act informational_only=1"
    [ "$marker" = "0" ] || ok=0
    case "$grabbed" in 0|unknown) ;; *) ok=0;; esac
    if [ "$ok" -ne 1 ]; then log "SCREEN_SECOND_BLANK_OR_GRAB_DETECTED"; fi
    [ "$ok" -eq 1 ]
}

run_wake_chain() {
    log "=== WAKE_CHAIN START mode=$MODE up=$(cut -d' ' -f1 "$PROC/uptime" 2>/dev/null) ==="
    fail=0
    WAKE_DPMS_OK=0; WAKE_BACKLIGHT_OK=0; WAKE_TOUCH_OK=0
    WAKE_NETWORK_OK=0; WAKE_BT_OK=0
    if run_bounded "dpms" 8 do_dpms_on; then WAKE_DPMS_OK=1; else fail=$((fail + 1)); fi
    if run_bounded "backlight" 8 do_backlight_and_powerkey_sync; then WAKE_BACKLIGHT_OK=1; else fail=$((fail + 1)); fi
    if run_bounded "touch" 20 do_touch_restore; then WAKE_TOUCH_OK=1; else fail=$((fail + 1)); fi
    if run_bounded "network" 30 do_wifi_restore; then WAKE_NETWORK_OK=1; else fail=$((fail + 1)); fi
    if run_bounded "bt" 25 do_bt_restore; then WAKE_BT_OK=1; else fail=$((fail + 1)); fi
    do_second_blank_guard || fail=$((fail + 1))
    log "=== WAKE_CHAIN DONE fail=$fail dpms=$WAKE_DPMS_OK backlight=$WAKE_BACKLIGHT_OK touch=$WAKE_TOUCH_OK network=$WAKE_NETWORK_OK bt=$WAKE_BT_OK up=$(cut -d' ' -f1 "$PROC/uptime" 2>/dev/null) ==="
    return "$fail"
}

do_rollback() {
    reason=$1
    [ "$ROLLBACK_DONE" = 1 ] && return 0
    ROLLBACK_DONE=1
    ROLLBACK_NEEDED=0
    log "ROLLBACK_START reason=$reason"
    rb_fail=0
    if [ -n "$ACTIVE_CHILD" ]; then
        kill_child "$ACTIVE_CHILD"
        ACTIVE_CHILD=""
    fi
    # rev: the user requested a dark screen.  A failed freeze must not
    # restore brightness behind the user's back; only service state rolls
    # back so the next real short-press wake path is clean.
    if [ "$FREEZE_SUCCESS" = 1 ]; then
        do_dpms_on || rb_fail=$((rb_fail + 1))
        do_backlight_and_powerkey_sync || rb_fail=$((rb_fail + 1))
    elif [ "${KEY_BACKLIGHT_ZEROED:-0}" = 1 ]; then
        log "ROLLBACK_BACKLIGHT keep_dark=1 restore_skipped=1 saved=$(read_trim "$SAVED_BRIGHTNESS")"
    fi
    if [ "$BT_EXISTED" = 1 ]; then
        if [ -z "$(holder_pid 2>/dev/null)" ]; then
            if do_bt_up; then RESULT_BT_RESTORED=1; else rb_fail=$((rb_fail + 1)); fi
        else
            RESULT_BT_RESTORED=1
            log "ROLLBACK_BT skip=already_running"
        fi
    else
        RESULT_BT_RESTORED=1
    fi
    if [ "$WLAN_EXISTED" = 1 ] && [ "$WLAN_WAS_UP" = 1 ]; then
        if do_wifi_restore; then RESULT_NETWORK_RESTORED=1; else rb_fail=$((rb_fail + 1)); fi
    else
        RESULT_NETWORK_RESTORED=1
    fi
    if [ "$MODE" = "sleep" ]; then
        if [ "$RESULT_FREEZE_ATTEMPTED" = 1 ]; then RESULT_PHASE="freeze_failed"; else RESULT_PHASE="precheck_failed"; fi
        RESULT_REASON=$reason
        write_result "$RESULT_PHASE" "$reason"
    fi
    log "ROLLBACK_DONE reason=$reason fail=$rb_fail"
    [ "$rb_fail" -eq 0 ]
}

on_exit() {
    rc=$1
    trap - EXIT INT TERM HUP
    trap '' INT TERM HUP
    if [ -n "$ACTIVE_CHILD" ]; then
        kill_child "$ACTIVE_CHILD"
        ACTIVE_CHILD=""
    fi
    if [ "$ROLLBACK_NEEDED" = 1 ] && [ "$ROLLBACK_DONE" = 0 ]; then
        if ! do_rollback "exception_exit_rc=$rc"; then rc=1; fi
    fi
    if [ "$MODE" = "sleep" ] && [ "$RESULT_WRITTEN" != 1 ]; then
        write_result "${RESULT_PHASE:-aborted}" "${RESULT_REASON:-exit_rc_$rc}"
    fi
    release_lock
    exit "$rc"
}

# ---------- dry-run ----------
run_dry_run() {
    log "=== START mode=dry-run context=$KDE_CTX host_fs=${HOST_FS:-/} kde_root=$KDE_ROOT tmp=$TMP_DIR up=$(cut -d' ' -f1 "$PROC/uptime" 2>/dev/null) ==="
    if [ "$(id -u 2>/dev/null)" = "0" ]; then log "CHECK ok=uid0"; else ERRORS=$((ERRORS + 1)); log "CHECK FAIL=uid0"; fi
    check_file power_state "$POWER_STATE"
    if [ -r "$POWER_STATE" ] && grep -qw freeze "$POWER_STATE"; then log "CHECK ok=power_state_freeze"; else ERRORS=$((ERRORS + 1)); log "CHECK FAIL=power_state_freeze"; fi
    log "INFO suspend_stats success=$(read_trim "$SYS/power/suspend_stats/success") fail=$(read_trim "$SYS/power/suspend_stats/fail") mem_sleep=$(read_trim "$SYS/power/mem_sleep")"
    cstate=$(charger_state); crc=$?
    if [ "$crc" -eq 0 ]; then
        log "CHECK ok=charger_unplugged state=$cstate"
    elif [ "$crc" -eq 1 ]; then
        log "CHECK ok=charger_state state=$cstate note=plugged_only_blocks_sleep"
    else
        ERRORS=$((ERRORS + 1)); log "CHECK FAIL=charger_state_unknown state=$cstate"
    fi
    check_file backlight_brightness "$BL/brightness"
    check_writable backlight_brightness "$BL/brightness"
    check_file backlight_max "$BL/max_brightness"
    check_file backlight_actual "$BL/actual_brightness"
    check_file dsi_dpms "$DSI_DPMS"
    log "INFO backlight brightness=$(read_trim "$BL/brightness") actual=$(read_trim "$BL/actual_brightness") max=$(read_trim "$BL/max_brightness") bl_power=$(read_trim "$BL/bl_power") dpms=$(read_trim "$DSI_DPMS")"
    check_file kscreen_doctor "$KDE_HOST_USR/kscreen-doctor"
    out=$(kde_run 4 "$KDE_USR_ARG/kscreen-doctor" --dpms show 2>&1); rc=$?
    if [ "$rc" -eq 0 ]; then log "CHECK ok=kscreen_doctor_dpms_show out=$(printf '%s' "$out" | tr '\r\n' ' ' | cut -c1-120)"; else ERRORS=$((ERRORS + 1)); log "CHECK FAIL=kscreen_doctor_dpms_show rc=$rc out=$(printf '%s' "$out" | tr '\r\n' ' ' | cut -c1-120)"; fi
    kp=$(kwin_pid); fd=$(kwin_touch_fd "$kp" 2>/dev/null); bp=$(bridge_pid)
    if [ -n "$kp" ]; then log "CHECK ok=kwin_pid pid=$kp"; else ERRORS=$((ERRORS + 1)); log "CHECK FAIL=kwin_pid"; fi
    if [ -n "$fd" ]; then log "CHECK ok=kwin_touch_fd fd=$fd"; else ERRORS=$((ERRORS + 1)); log "CHECK FAIL=kwin_touch_fd"; fi
    if [ -n "$bp" ]; then
        log "CHECK ok=touch_bridge pid=$bp"
        b3=$(bridge_fd_for "$bp" '*/dev/uinput') || b3=""
        b4=$(bridge_fd_for "$bp" '*/dev/vts_thp0') || b4=""
        if [ -n "$b3" ]; then log "CHECK ok=bridge_uinput fd=$b3"; else ERRORS=$((ERRORS + 1)); log "CHECK FAIL=bridge_uinput"; fi
        if [ -n "$b4" ]; then log "CHECK ok=bridge_vts_thp0 fd=$b4"; else ERRORS=$((ERRORS + 1)); log "CHECK FAIL=bridge_vts_thp0"; fi
    else
        ERRORS=$((ERRORS + 1)); log "CHECK FAIL=touch_bridge"
    fi
    log "INFO touch irq=$(vts_irq) ver=$(vts_version) info=$(vts_info) lcd_on=$(read_trim "$VTS_CLASS/status/lcd_on") touch_ic_mode=$(read_trim "$VTS_CLASS/touch_ic_mode")"
    check_file touch_firmware_node "$FW_NODE"
    check_writable touch_firmware_node "$FW_NODE"
    check_file touch_no_flash_property "$NO_FLASH"
    check_file touch_touch_ic_mode "$VTS_CLASS/touch_ic_mode"
    check_file touch_lcd_on "$VTS_CLASS/status/lcd_on"
    check_file firmware_class_path "$FW_PATH_PARAM"
    log "INFO firmware_class_path=$(read_trim "$FW_PATH_PARAM") host_default_fw_dir=$HOST_FW_DIR"
    if do_fw_precheck; then
        log "CHECK ok=fw_reload_strict driver=$PRE_DRIVER default_path=/lib/firmware sha256=expected"
    else
        ERRORS=$((ERRORS + 1)); log "CHECK FAIL=fw_reload_strict reason=$PRE_FAIL_REASON"
    fi
    check_touch_grab || { ERRORS=$((ERRORS + 1)); log "CHECK FAIL=touch_grab"; }
check_file run_runtime_dir "$RUN_DIR"
    if [ -f "$SAVED_BRIGHTNESS" ]; then log "CHECK ok=saved_brightness path=$SAVED_BRIGHTNESS"; else log "INFO saved_brightness absent path=$SAVED_BRIGHTNESS"; fi
    log "INFO powerkey marker_exists=$([ -e "$SCREEN_OFF_MARKER" ] && echo 1 || echo 0) saved_brightness=$(read_trim "$SAVED_BRIGHTNESS") screen_enabled=$(helper_field screen_enabled 2>/dev/null || echo unknown)"
    btpid=$(holder_pid 2>/dev/null)
    sf=$(bt_status_file)
    vote=$(bt_clock_vote_read); vrc=$?
    holders=$(ttyhs0_holder_count)
    if [ "$vrc" -eq 0 ]; then log "CHECK ok=bt_clock_vote value=$vote path=$(bt_clock_vote_path)"; elif [ "$vrc" -eq 2 ]; then log "CHECK ok=bt_clock_vote value=unobservable path=absent"; else ERRORS=$((ERRORS + 1)); log "CHECK FAIL=bt_clock_vote value=$vote"; fi
    if [ -n "$btpid" ]; then
        log "CHECK ok=bt8m_holder pid=$btpid"
        rid=""; [ -n "$sf" ] && rid=$(bt_status_field "$sf" run_id)
        log "INFO bt8m status_file=${sf:-none} phase=$(bt_status_field "$sf" phase) run_id_present=$([ -n "$rid" ] && echo 1 || echo 0) ttyHS0_holders=$holders"
        if { [ "$vrc" -eq 0 ] && [ "$vote" != "1" ]; } || { [ "$vrc" -ne 0 ] && [ "$vrc" -ne 2 ]; } || [ "$holders" = "0" ] || [ "$holders" = "unknown" ]; then ERRORS=$((ERRORS + 1)); log "CHECK FAIL=bt_holder_clock_or_tty value=$vote holders=$holders"; fi
    else
        log "INFO bt8m no_holder status_file=${sf:-none} phase=$(bt_status_field "$sf" phase) ttyHS0_holders=$holders"
        if [ "$vrc" -eq 0 ] && [ "$vote" != "0" ]; then ERRORS=$((ERRORS + 1)); log "CHECK FAIL=bt_stale_clock_vote value=$vote"; fi
        if [ "$holders" != "0" ]; then ERRORS=$((ERRORS + 1)); log "CHECK FAIL=bt_unknown_ttyHS0_holder holders=$holders"; fi
    fi
    check_file ttyHS0 "$TTYHS0"
    check_file bt8m_script "$BT_SCRIPT_HOST"
    if [ -f "$KDE_HOST_USR/setsid" ] || [ -f "$KDE_HOST_BIN/setsid" ]; then log "CHECK ok=setsid"; else log "INFO setsid missing_in_chroot_fallback=background"; fi
    check_file wlan0 "$SYS/class/net/wlan0"
    check_file nmcli "$KDE_HOST_USR/nmcli"
    check_cmd ip ip
    log "INFO wifi operstate=$(read_trim "$SYS/class/net/wlan0/operstate") nm_process=$(pidof NetworkManager 2>/dev/null | awk '{print $1}') wpa_process=$(pidof wpa_supplicant 2>/dev/null | awk '{print $1}') nm_state=$(nm_state)"
    check_cmd timeout timeout
    check_cmd dmesg dmesg
    check_cmd readlink readlink
    check_cmd sha256sum sha256sum
    oo=$(oops_tail)
    if [ -n "$oo" ]; then ERRORS=$((ERRORS + 1)); log "CHECK FAIL=recent_oops"; else log "CHECK ok=recent_oops_none"; fi
    log "=== DRY_RUN SUMMARY errors=$ERRORS context=$KDE_CTX up=$(cut -d' ' -f1 "$PROC/uptime" 2>/dev/null) ==="
    [ "$ERRORS" -eq 0 ]
}

# ---------- sleep ----------
run_sleep() {
    log "=== START mode=sleep context=$KDE_CTX up=$(cut -d' ' -f1 "$PROC/uptime" 2>/dev/null) ==="
    RESULT_PHASE="precheck_failed"; RESULT_REASON="precheck"
    if [ "$(id -u 2>/dev/null)" != "0" ]; then RESULT_REASON="not_root"; log "SLEEP_ABORT reason=not_root"; return 1; fi
    if ! grep -qw freeze "$POWER_STATE" 2>/dev/null; then RESULT_REASON="no_freeze_in_power_state"; log "SLEEP_ABORT reason=no_freeze_in_power_state"; return 2; fi
    cstate=$(charger_state); crc=$?
    log "CHARGER state=$cstate"
    if [ "$crc" -ne 0 ]; then
        RESULT_REASON="charger_${cstate}"
        log "SLEEP_ABORT reason=charger_${cstate} (refuse plugged or indeterminate)"
        return 3
    fi
    kp=$(kwin_pid); fd=$(kwin_touch_fd "$kp" 2>/dev/null); bp=$(bridge_pid); irq=$(vts_irq)
    if [ -z "$kp" ] || [ -z "$fd" ] || [ -z "$bp" ]; then
        RESULT_REASON="missing_kwin_or_bridge"
        log "SLEEP_ABORT reason=missing_kwin_or_bridge (no freeze)"; return 2
    fi
    if ! check_touch_grab; then RESULT_REASON="touch_grabbed_or_malformed"; log "SLEEP_ABORT reason=touch_grabbed_or_malformed (no freeze)"; return 4; fi
    if ! do_fw_precheck; then
        RESULT_REASON="fw_reload_not_ready"
        log "SLEEP_ABORT reason=fw_reload_not_ready:$PRE_FAIL_REASON (fail closed, no freeze)"
        return 4
    fi
    # BT initial state
    btpid=$(holder_pid 2>/dev/null)
    BF_RUNID=""; BF_HOLD="0"
    if [ -n "$btpid" ]; then
        BT_EXISTED=1
        BF_RUNID=$(tr '\0' '\n' < "$PROC/$btpid/cmdline" 2>/dev/null | awk 'prev=="--run-id"{print; exit} {prev=$0}')
        BF_HOLD=$(tr '\0' '\n' < "$PROC/$btpid/cmdline" 2>/dev/null | awk 'prev=="--hold-seconds"{print; exit} {prev=$0}')
    else
        BT_EXISTED=0
    fi
    if [ -z "$BF_RUNID" ]; then
        sf=$(bt_status_file); [ -n "$sf" ] && BF_RUNID=$(bt_status_field "$sf" run_id)
    fi
    case "$BF_RUNID" in ''|*[!A-Za-z0-9_.-]*) BF_RUNID="s2idle";; esac
    case "$BF_HOLD" in ''|*[!0-9.]*) BF_HOLD="0";; esac
    BT_RUNID=$BF_RUNID; BT_HOLD_SECONDS=$BF_HOLD
    vote=$(bt_clock_vote_read); vrc=$?
    holders=$(ttyhs0_holder_count)
    if [ "$vrc" -eq 1 ] || { [ "$vrc" -ne 0 ] && [ "$vrc" -ne 2 ]; }; then
        log "SLEEP_ABORT reason=bt_clock_vote_invalid_or_unreadable value=$vote (no freeze)"; return 5
    fi
    bad_bt=0
    if [ "$BT_EXISTED" = 1 ]; then
        [ -e "$TTYHS0" ] || bad_bt=1
        [ -e "$SYS/class/bluetooth/hci0" ] || bad_bt=1
        chk=$(ttyhs0_holder_check "$btpid") || chk="error 0"
        set -- $chk
        holders=${1:-error}; target_holds=${2:-0}
        [ "$holders" = "1" ] && [ "$target_holds" = "1" ] || bad_bt=1
        case "$vrc" in
            0) [ "$vote" = "1" ] || bad_bt=1;;
            2) ;;
        esac
        if [ "$bad_bt" -ne 0 ]; then
            log "SLEEP_ABORT reason=bt_state_inconsistent holders=$holders holder_fd=$target_holds clock_vote=$vote (no freeze)"; return 5
        fi
    else
        if [ "$holders" != "0" ] || [ -n "$btpid" ]; then bad_bt=1; fi
        case "$vrc" in
            0) [ "$vote" = "0" ] || bad_bt=1;;
            2) ;;
        esac
        if [ "$bad_bt" -ne 0 ]; then
            log "SLEEP_ABORT reason=bt_idle_state_inconsistent holders=$holders clock_vote=$vote (no freeze)"; return 5
        fi
    fi
    log "BASELINE kwin_pid=$kp event5_fd=$fd bridge_pid=$bp irq=${irq:-none} bt_pid=${btpid:-none} bt_existed=$BT_EXISTED ttyHS0_holders=$holders clock_vote=$vote"
    if ! snapshot_wifi; then log "SLEEP_ABORT reason=wifi_state_unreadable (no freeze)"; return 6; fi
    if [ "$WLAN_WAS_UP" = 1 ]; then
        if ! command -v ip >/dev/null 2>&1; then log "SLEEP_ABORT reason=missing_ip_command (no freeze)"; return 6; fi
        if [ "$WLAN_NM_CONNECTED" = 1 ] && [ ! -f "$KDE_HOST_USR/nmcli" ]; then
            log "SLEEP_ABORT reason=missing_nmcli_for_initial_connected_wifi (no freeze)"; return 6
        fi
    fi
    log "WIFI_BASELINE existed=$WLAN_EXISTED operstate=$WLAN_OPERSTATE was_up=$WLAN_WAS_UP nm_connected=$WLAN_NM_CONNECTED"
    bright=$(num_or_0 "$(read_trim "$BL/brightness")")
    saved=$(num_or_0 "$(read_trim "$SAVED_BRIGHTNESS")")
    target=$bright
    [ "$target" -gt 0 ] || target=$saved
    [ "$target" -gt 0 ] || target=1800
    max=$(num_or_0 "$(read_trim "$BL/max_brightness")")
    if [ "$max" -gt 0 ] && [ "$target" -gt "$max" ]; then target=$max; fi
    TARGET_BRIGHTNESS=$target; KWIN_PID=$kp; TOUCH_FD=$fd; BRIDGE_PID=$bp; IRQ_BASE=$irq
    SUSPEND_SUCCESS_BEFORE=$(num_or_0 "$(read_trim "$SYS/power/suspend_stats/success")")
    SUSPEND_FAIL_BEFORE=$(num_or_0 "$(read_trim "$SYS/power/suspend_stats/fail")")
    STATE_LOADED=1
    if ! write_state; then log "SLEEP_ABORT reason=state_write_failed (no freeze)"; return 7; fi
    log "STATE_WRITTEN target_brightness=$target"
    ROLLBACK_NEEDED=1; ROLLBACK_DONE=0; FREEZE_ATTEMPTED=0; FREEZE_SUCCESS=0
    if [ "$BT_EXISTED" = 1 ]; then
        if ! do_bt_down; then
            log "SLEEP_ABORT reason=bt_stop_failed (rollback)"
            do_rollback "bt_stop_failed" || log "ROLLBACK_FAILED"
            return 5
        fi
    else
        log "BT_STOP skip=initially_absent"
    fi
    if [ "$WLAN_WAS_UP" = 1 ]; then
        if ! do_wifi_down; then
            log "SLEEP_ABORT reason=wifi_down_failed (rollback)"
            do_rollback "wifi_down_failed" || log "ROLLBACK_FAILED"
            return 6
        fi
    else
        log "WIFI_DOWN skip=initial_state_was_down_or_absent"
    fi
    disable_hung_task_guard
    sync 2>/dev/null || true
    succ0=$(num_or_0 "$(read_trim "$SYS/power/suspend_stats/success")")
    fail0=$(num_or_0 "$(read_trim "$SYS/power/suspend_stats/fail")")
    up_before=$(cut -d' ' -f1 "$PROC/uptime" 2>/dev/null)
    log "FREEZE_WRITE begin up=$up_before suspend_success=$succ0 fail=$fail0"
    key_cs=$(charger_state); key_crc=$?
    log "CHARGER_RECHECK state=$key_cs rc=$key_crc"
    if [ "$key_crc" -ne 0 ]; then
        log "SLEEP_ABORT reason=charger_recheck_${key_cs} (rollback)"
        do_rollback "charger_recheck_failed" || log "ROLLBACK_FAILED"
        return 3
    fi
    KEY_RESTORE_BRIGHTNESS=$bright
    if [ "$KEY_RESTORE_BRIGHTNESS" -le 0 ] 2>/dev/null; then KEY_RESTORE_BRIGHTNESS=$target; fi
    KEY_BACKLIGHT_ZEROED=0
    if [ -z "$KEY_RESTORE_BRIGHTNESS" ] || [ "$KEY_RESTORE_BRIGHTNESS" -le 0 ] 2>/dev/null; then
        log "SLEEP_ABORT reason=restore_brightness_unavailable (rollback)"
        do_rollback "restore_brightness_unavailable" || log "ROLLBACK_FAILED"
        return 7
    fi
    if ! printf '%s\n' "$KEY_RESTORE_BRIGHTNESS" > "$SAVED_BRIGHTNESS" 2>/dev/null; then
        log "SLEEP_ABORT reason=saved_brightness_write_failed (rollback)"
        do_rollback "saved_brightness_write_failed" || log "ROLLBACK_FAILED"
        return 7
    fi
    log "BACKLIGHT_PRESAVE current=$bright restore=$KEY_RESTORE_BRIGHTNESS target=$target saved_to=$SAVED_BRIGHTNESS"
    KEY_BACKLIGHT_ZEROED=1
    printf '0\n' > "$BL/brightness" 2>/dev/null
    key_zrc=$?
    key_zraw=$(read_trim "$BL/brightness")
    key_zread=$(num_or_0 "$key_zraw")
    log "BACKLIGHT_ZERO rc=$key_zrc readback=${key_zraw:-unreadable} dpms=unchanged"
    if [ "$key_zrc" -ne 0 ] || [ -z "$key_zraw" ] || [ "$key_zread" != "0" ]; then
        log "SLEEP_ABORT reason=backlight_zero_failed (rollback)"
        do_rollback "backlight_zero_failed" || log "ROLLBACK_FAILED"
        return 7
    fi
    # rev: the on-demand microphone producer must be stopped before
    # entering freeze (the bridge sees the sleep lock and exits capture).
    mic_status=$KDE_ROOT/run/pw-agm-mic-bridge/bridge-status.json
    if [ -f "$mic_status" ] && grep -Eq '"capturing"[[:space:]]*:[[:space:]]*true' "$mic_status" 2>/dev/null; then
        mi=0
        while [ "$mi" -lt 20 ]; do
            sleep 0.1 2>/dev/null || true
            grep -Eq '"capturing"[[:space:]]*:[[:space:]]*true' "$mic_status" 2>/dev/null || break
            mi=$((mi + 1))
        done
        if grep -Eq '"capturing"[[:space:]]*:[[:space:]]*true' "$mic_status" 2>/dev/null; then
            RESULT_PHASE="mic_active"; RESULT_REASON="mic_capture_active"
            log "SLEEP_ABORT reason=mic_capture_active (rollback)"
            do_rollback "mic_capture_active" || log "ROLLBACK_FAILED"
            return 2
        fi
    fi
    RESULT_FREEZE_ATTEMPTED=1; FREEZE_ATTEMPTED=1
    printf 'freeze\n' > "$POWER_STATE" 2>/dev/null
    zrc=$?
    up_after=$(cut -d' ' -f1 "$PROC/uptime" 2>/dev/null)
    succ1=$(num_or_0 "$(read_trim "$SYS/power/suspend_stats/success")")
    fail1=$(num_or_0 "$(read_trim "$SYS/power/suspend_stats/fail")")
    log "FREEZE_WRITE rc=$zrc up_after=$up_after suspend_success=$succ0->$succ1 fail=$fail0->$fail1"
    if [ "$zrc" -ne 0 ]; then
        log "FREEZE_FAIL rc=$zrc (rollback)"
        do_rollback "freeze_write_failed" || log "ROLLBACK_FAILED"
        return 7
    fi
    sleep 0.5 2>/dev/null || true
    log "WAKE_KEY_BUFFER seconds=0.5 up=$(cut -d' ' -f1 "$PROC/uptime" 2>/dev/null)"
    KEY_SUSPEND_VERDICT="UNPROVEN"
    key_s_raw=$(read_trim "$SYS/power/suspend_stats/success")
    key_f_raw=$(read_trim "$SYS/power/suspend_stats/fail")
    case "$key_s_raw" in ''|*[!0-9]*) key_s="";; *) key_s=$key_s_raw;; esac
    case "$key_f_raw" in ''|*[!0-9]*) key_f="";; *) key_f=$key_f_raw;; esac
    if [ -n "$key_s" ] && [ -n "$key_f" ]; then
        key_sd=$((key_s - succ0))
        key_fd=$((key_f - fail0))
        if [ "$key_sd" -gt 0 ]; then
            KEY_SUSPEND_VERDICT="CONFIRMED_SUCCESS"
        elif [ "$key_fd" -gt 0 ]; then
            KEY_SUSPEND_VERDICT="CONFIRMED_FAIL"
        else
            KEY_SUSPEND_VERDICT="CONFIRMED_NO_DELTA"
        fi
        log "SUSPEND_STATS success=$succ0->$key_s fail=$fail0->$key_f delta_success=$key_sd delta_fail=$key_fd verdict=$KEY_SUSPEND_VERDICT"
    else
        log "SUSPEND_STATS_UNPROVEN success_raw=${key_s_raw:-unreadable} fail_raw=${key_f_raw:-unreadable}"
    fi
    # rev: only a confirmed real suspend may execute the wake chain.
    # CONFIRMED_FAIL / CONFIRMED_NO_DELTA / UNPROVEN keep the panel dark
    # and roll back only services; the next short press performs a real wake.
    if [ "$KEY_SUSPEND_VERDICT" != "CONFIRMED_SUCCESS" ]; then
        RESULT_PHASE="freeze_not_confirmed"; RESULT_REASON="suspend_${KEY_SUSPEND_VERDICT}"
        log "WAKE_CHAIN_SKIPPED verdict=$KEY_SUSPEND_VERDICT keep_dark=1"
        do_rollback "suspend_${KEY_SUSPEND_VERDICT}" || log "ROLLBACK_FAILED"
        ROLLBACK_NEEDED=0
        log "=== DONE mode=sleep freeze_rc=$zrc wake_fail=skipped suspend_stats=$KEY_SUSPEND_VERDICT up=$(cut -d' ' -f1 "$PROC/uptime" 2>/dev/null) ==="
        return 1
    fi
    FREEZE_SUCCESS=1
    RESULT_FREEZE_CONFIRMED=1
    run_wake_chain
    wfail=$?
    RESULT_DISPLAY_RESTORED=$WAKE_BACKLIGHT_OK
    RESULT_TOUCH_RESTORED=$WAKE_TOUCH_OK
    RESULT_NETWORK_RESTORED=$WAKE_NETWORK_OK
    RESULT_BT_RESTORED=$WAKE_BT_OK
    ROLLBACK_NEEDED=0
    if [ "$RESULT_DISPLAY_RESTORED" = 1 ] && [ "$wfail" -eq 0 ]; then
        RESULT_PHASE="resume_complete"; RESULT_REASON="ok"
    elif [ "$RESULT_DISPLAY_RESTORED" = 1 ]; then
        RESULT_PHASE="resume_degraded"; RESULT_REASON="wake_partial_fail_$wfail"
    else
        RESULT_PHASE="resume_failed"; RESULT_REASON="display_not_restored"
    fi
    write_result "$RESULT_PHASE" "$RESULT_REASON"
    log "=== DONE mode=sleep freeze_rc=$zrc wake_fail=$wfail suspend_stats=$KEY_SUSPEND_VERDICT display=$RESULT_DISPLAY_RESTORED touch=$RESULT_TOUCH_RESTORED network=$RESULT_NETWORK_RESTORED bt=$RESULT_BT_RESTORED up=$(cut -d' ' -f1 "$PROC/uptime" 2>/dev/null) ==="
    [ "$wfail" -eq 0 ] || return 1
    return 0
}

run_wake_fix() {
    log "=== START mode=wake-fix context=$KDE_CTX up=$(cut -d' ' -f1 "$PROC/uptime" 2>/dev/null) ==="
    if [ "$(id -u 2>/dev/null)" != "0" ]; then log "WAKE_FIX_ABORT reason=not_root"; return 1; fi
    if load_state; then
        log "STATE_LOADED=1 bt_existed=$BT_EXISTED wifi_up=$WLAN_WAS_UP"
    else
        STATE_LOADED=0
        log "STATE_LOADED=0 network_bt_will_fail_closed"
    fi
    ROLLBACK_NEEDED=1; ROLLBACK_DONE=0; FREEZE_SUCCESS=1
    run_wake_chain
    wfail=$?
    ROLLBACK_NEEDED=0
    log "=== DONE mode=wake-fix wake_fail=$wfail up=$(cut -d' ' -f1 "$PROC/uptime" 2>/dev/null) ==="
    return "$wfail"
}

usage() {
    echo "usage: $0 --dry-run | --wake-fix | --sleep"
    echo "  --dry-run   check dependencies/permissions/state; no device writes"
    echo "  --wake-fix  bounded independent wake recovery using saved state; no freeze"
    echo "  --sleep     EXPLICIT manual sleep only: charger/BT/Wi-Fi preflight, lock, stop BT/Wi-Fi, freeze, recover"
    echo "  bare invocation does nothing (explicit --sleep is required)"
}

# ---------- argument parsing (explicit mode only) ----------
case "$#" in
    1)
        case "$1" in
            --dry-run) MODE=dry-run ;;
            --wake-fix) MODE=wake-fix ;;
            --sleep) MODE=sleep ;;
            -h|--help) usage; exit 0 ;;
            *) usage; exit 2 ;;
        esac
        ;;
    0) usage; exit 2 ;;
    *) usage; exit 2 ;;
esac

mkdir -p "$TMP_DIR" 2>/dev/null || true
log "=== baremetal-sleep invoked mode=$MODE context=$KDE_CTX ==="
trap 'on_exit $?' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

if [ "$MODE" != "dry-run" ]; then
    if ! acquire_lock; then
        log "=== ABORT lock_busy mode=$MODE ==="
        exit 3
    fi
fi

case "$MODE" in
    dry-run) run_dry_run; rc=$? ;;
    wake-fix) run_wake_fix; rc=$? ;;
    sleep) run_sleep; rc=$? ;;
esac
log "=== EXIT mode=$MODE rc=$rc ==="
exit "$rc"
