#!/bin/sh
# No-PC Stage 1 local bootstrap script.
# Reads the approved 64 MiB carrier read-only from its physical extents,
# verifies prefix/payload/suffix SHA-256, extracts the approved package into
# RAM, acquires the once-only launch lock and starts the packaged bootstrap.
set -u
export PATH=/sbin:/bin:/usr/sbin:/usr/bin
NOPC_DIR=/nopc
CARRIER_JSON=/nopc/carrier.json
SEED_JSON=/nopc/launch-seed.json
READY_FILE=/nopc/READY
PKG_DIR=/bml-package
ONCE_DIR=/tmp/.native-launch-once
ONCE_MARK=/tmp/.native-launch-once/started
BOOT_LOG=/tmp/nopc-bootstrap.log
CARRIER_TMP=/tmp/nopc-carrier.bin
PKG_TMP=/tmp/nopc-pkg.tar
EXTENTS_RAW=/tmp/nopc-extents.raw
EXTENTS_NORM=/tmp/nopc-extents.norm
run_marker=unknown

nopc_up() {
    read _nu _ni < /proc/uptime 2>/dev/null || _nu=0
    printf '%s' "${_nu:-0}"
}

nopc_mark() {
    _tag=$1
    _extra=${2:-}
    _up=$(nopc_up)
    printf '%s run_marker=%s up=%s%s\n' "$_tag" "$run_marker" "$_up" "${_extra:+ $_extra}" > /dev/pmsg0 2>/dev/null || true
    printf '%s %s\n' "$_tag" "$_extra" >> /probe.log 2>/dev/null || true
}

nopc_fail() {
    nopc_mark NOPC_FAILURE "reason=$1"
    echo "NOPC_FAILURE reason=$1" >&2
    exit 1
}

compact_file() {
    tr -d '\n\r\t ' < "$1" 2>/dev/null
}

json_str_from() {
    compact_file "$1" | sed -n "s/.*\"$2\":\"\([^\"]*\)\".*/\1/p" | head -n 1
}

json_num_from() {
    compact_file "$1" | sed -n "s/.*\"$2\":\([0-9][0-9]*\).*/\1/p" | head -n 1
}

json_bool_from() {
    compact_file "$1" | sed -n "s/.*\"$2\":\([a-z][a-z]*\).*/\1/p" | head -n 1
}

[ -f "$CARRIER_JSON" ] || nopc_fail carrier_missing
[ -f "$READY_FILE" ] || nopc_fail ready_missing
[ -f "$SEED_JSON" ] || nopc_fail seed_missing

schema=$(json_num_from "$CARRIER_JSON" schema)
kind=$(json_str_from "$CARRIER_JSON" kind)
run_marker=$(json_str_from "$CARRIER_JSON" run_marker)
carrier_bytes=$(json_num_from "$CARRIER_JSON" carrier_bytes)
payload_offset=$(json_num_from "$CARRIER_JSON" payload_offset)
payload_bytes=$(json_num_from "$CARRIER_JSON" payload_bytes)
payload_sha=$(json_str_from "$CARRIER_JSON" payload_sha256)
pins_sha=$(json_str_from "$CARRIER_JSON" package_pins_sha256)
prefix_sha=$(json_str_from "$CARRIER_JSON" prefix_sha256)
suffix_sha=$(json_str_from "$CARRIER_JSON" suffix_sha256)
geom_sha=$(json_str_from "$CARRIER_JSON" partition_geometry_sha256)
manifest_sha=$(json_str_from "$CARRIER_JSON" extent_manifest_sha256)
manual_return=$(json_bool_from "$CARRIER_JSON" manual_return)
debug_ncm=$(json_bool_from "$CARRIER_JSON" debug_ncm)

[ "$schema" = "1" ] || nopc_fail descriptor_schema
[ "$kind" = "vivo-nopc-live" ] || nopc_fail descriptor_kind
printf '%s' "$run_marker" | grep -Eq '^[A-Za-z0-9_-]{1,40}$' || nopc_fail descriptor_run_marker
[ "${carrier_bytes:-x}" = "67108864" ] || nopc_fail descriptor_carrier_bytes
[ "${payload_offset:-x}" = "1048576" ] || nopc_fail descriptor_payload_offset
[ -n "${payload_bytes:-}" ] || nopc_fail descriptor_payload_bytes
[ "$payload_bytes" -gt 0 ] 2>/dev/null || nopc_fail descriptor_payload_bytes
[ "$payload_bytes" -le 65011712 ] || nopc_fail descriptor_payload_bytes
[ "$manual_return" = "true" ] || nopc_fail descriptor_manual_return
[ "$debug_ncm" = "true" ] || [ "$debug_ncm" = "false" ] || nopc_fail descriptor_debug_ncm
for _sha in "$payload_sha" "$pins_sha" "$prefix_sha" "$suffix_sha" "$geom_sha" "$manifest_sha"; do
    printf '%s' "$_sha" | grep -Eq '^[0-9a-f]{64}$' || nopc_fail descriptor_sha
done

carrier_file_sha=$(sha256sum "$CARRIER_JSON" 2>/dev/null | awk '{print $1}')
seed_descriptor_sha=$(json_str_from "$SEED_JSON" descriptor_sha256)
seed_payload_sha=$(json_str_from "$SEED_JSON" payload_sha256)
seed_pins_sha=$(json_str_from "$SEED_JSON" package_pins_sha256)
seed_run_marker=$(json_str_from "$SEED_JSON" run_marker)
[ "$seed_descriptor_sha" = "$carrier_file_sha" ] || nopc_fail seed_descriptor_mismatch
[ "$seed_payload_sha" = "$payload_sha" ] || nopc_fail seed_payload_mismatch
[ "$seed_pins_sha" = "$pins_sha" ] || nopc_fail seed_pins_mismatch
[ "$seed_run_marker" = "$run_marker" ] || nopc_fail seed_run_marker_mismatch

_extents=$(compact_file "$CARRIER_JSON" | sed -n 's/.*"extents":\[\([^]]*\)\].*/\1/p')
[ -n "$_extents" ] || nopc_fail descriptor_extents_empty
printf '%s' "$_extents" | awk '{ gsub(/\},\{/, "}\n{"); print }' > "$EXTENTS_RAW" 2>/dev/null || nopc_fail descriptor_extents_parse
[ -s "$EXTENTS_RAW" ] || nopc_fail descriptor_extents_empty
: > "$EXTENTS_NORM" || nopc_fail extent_temp
expected_off=0
max_phys_end=0
first_device=
while IFS= read -r _obj; do
    [ -n "$_obj" ] || continue
    _dev=$(printf '%s' "$_obj" | sed -n 's/.*"device":"\([^"]*\)".*/\1/p')
    _coff=$(printf '%s' "$_obj" | sed -n 's/.*"carrier_offset":\([0-9][0-9]*\).*/\1/p')
    _len=$(printf '%s' "$_obj" | sed -n 's/.*"length":\([0-9][0-9]*\).*/\1/p')
    _poff=$(printf '%s' "$_obj" | sed -n 's/.*"physical_offset":\([0-9][0-9]*\).*/\1/p')
    [ -n "$_dev" ] && [ -n "$_coff" ] && [ -n "$_len" ] && [ -n "$_poff" ] || nopc_fail extent_fields
    case "$_dev" in
        /dev/block/*|/dev/dm-*|/dev/mapper/*) ;;
        *) nopc_fail extent_device ;;
    esac
    case "$_dev" in *..*|*' '*) nopc_fail extent_device ;; esac
    if [ -z "$first_device" ]; then first_device=$_dev; fi
    [ "$_dev" = "$first_device" ] || nopc_fail extent_device_mixed
    [ "$_coff" -eq "$expected_off" ] || nopc_fail extent_order_or_overlap
    [ "$_len" -gt 0 ] || nopc_fail extent_length
    [ $((_coff % 4096)) -eq 0 ] || nopc_fail extent_alignment
    [ $((_len % 4096)) -eq 0 ] || nopc_fail extent_alignment
    [ $((_poff % 4096)) -eq 0 ] || nopc_fail extent_alignment
    expected_off=$((_coff + _len))
    [ "$expected_off" -le "$carrier_bytes" ] || nopc_fail extent_bounds
    _pend=$((_poff + _len))
    [ "$_pend" -gt "$max_phys_end" ] && max_phys_end=$_pend
    printf '%s %s %s\n' "$_coff" "$_poff" "$_len" >> "$EXTENTS_NORM"
done < "$EXTENTS_RAW"
[ -n "$first_device" ] || nopc_fail extent_device
[ "$expected_off" -eq "$carrier_bytes" ] || nopc_fail extent_coverage

dev=$first_device
blk_name=
node_for_block() {
    _blk=$1
    if [ ! -b /tmp/nopc-carrier-dev ]; then
        _majmin=$(cat "/sys/class/block/$_blk/dev" 2>/dev/null)
        _maj=${_majmin%%:*}
        _min=${_majmin##*:}
        case "$_maj:$_min" in *[!0-9:]*) return 1 ;; esac
        mknod -m 400 /tmp/nopc-carrier-dev b "$_maj" "$_min" 2>/dev/null || return 1
    fi
    [ -b /tmp/nopc-carrier-dev ] || return 1
    dev=/tmp/nopc-carrier-dev
    blk_name=$_blk
    return 0
}
resolve_device() {
    if [ -b "$dev" ]; then blk_name=${dev##*/}; return 0; fi
    case "$dev" in
        /dev/block/*)
            _b=${dev##*/}
            if [ -r "/sys/class/block/$_b/dev" ]; then node_for_block "$_b"; return $?; fi
            case "$dev" in
                */by-name/*)
                    for _u in /sys/class/block/*/uevent; do
                        [ -r "$_u" ] || continue
                        if grep -q "^PARTNAME=$_b$" "$_u" 2>/dev/null; then
                            _blk=${_u%/uevent}
                            node_for_block "${_blk##*/}"
                            return $?
                        fi
                    done
                    ;;
            esac
            ;;
    esac
    return 1
}
ready=0
_wait=0
while [ "$_wait" -lt 60 ]; do
    if resolve_device; then ready=1; break; fi
    sleep 0.5 2>/dev/null || usleep 500000 2>/dev/null || sleep 1
    _wait=$((_wait + 1))
done
[ "$ready" = "1" ] || nopc_fail storage_not_ready
dev_bytes=0
if [ -n "$blk_name" ] && [ -r "/sys/class/block/$blk_name/size" ]; then
    _sectors=$(cat "/sys/class/block/$blk_name/size" 2>/dev/null || echo 0)
    dev_bytes=$((_sectors * 512))
else
    dev_bytes=$(stat -c %s "$dev" 2>/dev/null || echo 0)
fi
if [ "$dev_bytes" -gt 0 ] 2>/dev/null; then
    [ "$max_phys_end" -le "$dev_bytes" ] || nopc_fail storage_bounds
fi
nopc_mark NOPC_STORAGE_READY

rm -f "$CARRIER_TMP" 2>/dev/null || true
truncate -s "$carrier_bytes" "$CARRIER_TMP" 2>/dev/null || dd if=/dev/zero of="$CARRIER_TMP" bs=4096 count=16384 2>/dev/null || nopc_fail carrier_temp_alloc
while read -r _coff _poff _len; do
    [ -n "$_coff" ] || continue
    dd if="$dev" of="$CARRIER_TMP" bs=4096 skip=$((_poff / 4096)) seek=$((_coff / 4096)) count=$((_len / 4096)) conv=notrunc 2>/dev/null || nopc_fail extent_read_failed
done < "$EXTENTS_NORM"

hash_prefix=$(dd if="$CARRIER_TMP" bs=4096 skip=0 count=256 2>/dev/null | sha256sum | awk '{print $1}')
[ "$hash_prefix" = "$prefix_sha" ] || nopc_fail prefix_sha_mismatch
suffix_skip=$(((carrier_bytes - 1048576) / 4096))
hash_suffix=$(dd if="$CARRIER_TMP" bs=4096 skip="$suffix_skip" count=256 2>/dev/null | sha256sum | awk '{print $1}')
[ "$hash_suffix" = "$suffix_sha" ] || nopc_fail suffix_sha_mismatch
payload_skip=$((payload_offset / 4096))
payload_blocks=$(((payload_bytes + 4095) / 4096))
hash_payload=$(dd if="$CARRIER_TMP" bs=4096 skip="$payload_skip" count="$payload_blocks" 2>/dev/null | head -c "$payload_bytes" | sha256sum | awk '{print $1}')
[ "$hash_payload" = "$payload_sha" ] || nopc_fail payload_sha_mismatch
nopc_mark NOPC_CARRIER_VERIFIED

[ ! -e "$PKG_DIR" ] || nopc_fail package_dir_exists
dd if="$CARRIER_TMP" of="$PKG_TMP" bs=4096 skip="$payload_skip" count="$payload_blocks" 2>/dev/null || nopc_fail payload_copy_failed
copy_sha=$(head -c "$payload_bytes" "$PKG_TMP" 2>/dev/null | sha256sum | awk '{print $1}')
[ "$copy_sha" = "$payload_sha" ] || nopc_fail payload_copy_mismatch
tar -xf "$PKG_TMP" -C / 2>/dev/null || nopc_fail package_extract_failed
actual_pins_sha=$(sha256sum "$PKG_DIR/PACKAGE-PINS.json" 2>/dev/null | awk '{print $1}')
[ "$actual_pins_sha" = "$pins_sha" ] || nopc_fail package_pins_mismatch
[ -x "$PKG_DIR/python" ] || nopc_fail package_python_missing
[ -f "$PKG_DIR/bml_bootstrap.py" ] || nopc_fail package_bootstrap_missing
rm -f "$CARRIER_TMP" "$PKG_TMP" "$EXTENTS_RAW" "$EXTENTS_NORM" 2>/dev/null || true
nopc_mark NOPC_PACKAGE_VERIFIED

[ -r /proc/sys/kernel/random/boot_id ] || nopc_fail boot_id_missing
_boot_id=$(tr -d '\n\r\t ' < /proc/sys/kernel/random/boot_id 2>/dev/null)
[ -n "$_boot_id" ] || nopc_fail boot_id_empty
printf '%s' "$_boot_id" | grep -Eq '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' || nopc_fail boot_id_malformed
_boot_hex=$(printf '%s' "$_boot_id" | tr -d '-')
case "$_boot_hex" in
    *[!0]*) ;;
    *) nopc_fail boot_id_all_zero ;;
esac
unset _boot_id _boot_hex
nopc_mark NOPC_BOOT_BOUND

[ ! -e "$BOOT_LOG" ] || nopc_fail bootstrap_log_exists
mkdir -p "$ONCE_DIR" 2>/dev/null || nopc_fail once_dir_failed
mkdir "$ONCE_MARK" 2>/dev/null || nopc_fail bootstrap_once_lock_exists
nopc_mark NOPC_BOOTSTRAP_STARTED
if command -v setsid >/dev/null 2>&1; then
    setsid "$PKG_DIR/python" -B "$PKG_DIR/bml_bootstrap.py" --local-seed "$SEED_JSON" >"$BOOT_LOG" 2>&1 </dev/null
else
    "$PKG_DIR/python" -B "$PKG_DIR/bml_bootstrap.py" --local-seed "$SEED_JSON" >"$BOOT_LOG" 2>&1 </dev/null
fi
_rc=$?
if [ "$_rc" -ne 0 ]; then
    nopc_fail "bootstrap_rc_$_rc"
fi
exit 0
