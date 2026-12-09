#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# gray_toggle_modem_gpl2.sh - Reversible gray-release toggle & health observer for
# standalone GPL-2.0-only MTK T800 modem daemons (openmipcd, openthinmdd,
# openspeechcccid, xring-wfc-xcap-ctl, and optional openmipc-hril-bridge).
#
# Strict license boundary:
#   - Standalone executables ONLY, communicating with Apache-2.0/OHOS bridges strictly via
#     AF_UNIX SOCK_SEQPACKET sockets with SO_PEERCRED.
#   - Pure POSIX / Toybox / mksh compatible (ZERO dirname, basename, usleep, grep \|,
#     tr, awk, sed, <<EOF, [[, local, recursive-remove).
#   - Single-pass /proc scan with zero-subprocess builtin matching in status/rollback.

set -u
umask 0022

_self="$0"
case "$_self" in
    */*)
        _self_dir="${_self%/*}"
        while [ -n "$_self_dir" ] && [ "$_self_dir" != "/" ] && [ "$_self_dir" != "${_self_dir%/}" ]; do
            _self_dir="${_self_dir%/}"
        done
        [ -n "$_self_dir" ] || _self_dir="/"
        ;;
    *)
        _self_dir="."
        ;;
esac
SCRIPT_DIR="$(CDPATH='' cd -- "$_self_dir" 2>/dev/null && pwd)"
[ -n "$SCRIPT_DIR" ] || SCRIPT_DIR="$_self_dir"
DEFAULT_BUNDLE_DIR="$(CDPATH='' cd -- "$SCRIPT_DIR/.." 2>/dev/null && pwd)"
[ -n "$DEFAULT_BUNDLE_DIR" ] || DEFAULT_BUNDLE_DIR="$SCRIPT_DIR/.."

ACTION="status"
MODE="selftest"
SYSROOT=""
BUNDLE_DIR="$DEFAULT_BUNDLE_DIR"
STOP_STOCK_MODEM=0
ALLOW_SIDECAR_ACTIVE=0
DRY_RUN=0
FORCE_DRY_ENV=0
WAIT_START_MS=150
SOCK_DIR_OVERRIDE=""
RFS_ROOT_OVERRIDE=""
DEV_NONE=0
ENABLE_HRIL_BRIDGE=0
HRIL_SOCK_OVERRIDE=""
HRIL_FLAG_OVERRIDE=""
CTL_BIN_OVERRIDE=""
MIPC_BIN_OVERRIDE=""
THINMD_BIN_OVERRIDE=""
SPEECH_BIN_OVERRIDE=""
BRIDGE_BIN_OVERRIDE=""

if [ "${FORCE_DRY_RUN:-0}" = "1" ]; then
    DRY_RUN=1
    FORCE_DRY_ENV=1
fi

usage() {
    printf '%s\n' \
        "Usage: gray_toggle_modem_gpl2.sh <enable|status|rollback|dry-run> [options]" \
        "Options:" \
        "  --mode selftest|live    selftest (default, non-invasive) or live (exclusive /dev/wwan*)" \
        "  --stop-stock-modem      Required in --mode live if stock mtkfusionrild/mtk_thinmd run" \
        "  --allow-sidecar-active  Override fail-closed guard if dijun_sidecar_init is running" \
        "  --enable-hril-bridge    Also launch standalone openmipc-hril-bridge in --mode live" \
        "  --sysroot DIR           Optional sysroot prefix for offline mock testing" \
        "  --bundle-dir DIR        Path to modem-gpl2 bundle root" \
        "  --sock-dir DIR          Override AF_UNIX socket directory" \
        "  --hril-sock PATH        Override openmipc-hril-bridge northbound socket path" \
        "  --hril-flag PATH        Override openmipc-hril-bridge isolation flag file" \
        "  --rfs-root DIR          Override openthinmdd RFS sandbox directory" \
        "  --dev-none              Pass none device endpoints (for isolated IPC-only bringup/test)" \
        "  --ctl-bin PATH          Override xring-wfc-xcap-ctl executable" \
        "  --mipc-bin PATH         Override openmipcd executable" \
        "  --thinmd-bin PATH       Override openthinmdd executable" \
        "  --speech-bin PATH       Override openspeechcccid executable" \
        "  --bridge-bin PATH       Override openmipc-hril-bridge executable" \
        "  --wait-start-ms N       Daemon startup liveness check window (default: 150)" \
        "  --dry-run               Preview planned actions only (or set FORCE_DRY_RUN=1)" \
        "  --help | -h             Show this usage"
}

has_dotdot() {
    case "/$1/" in
        */../*) return 0 ;;
        *) return 1 ;;
    esac
}

is_uint() {
    case "$1" in
        ''|*[!0-9]*) return 1 ;;
        *) return 0 ;;
    esac
}

sleep_ms() {
    _ms="$1"
    case "$_ms" in
        ''|*[!0-9]*) _ms=0 ;;
    esac
    # Strip leading zeros to avoid POSIX octal arithmetic errors (e.g. 080).
    while [ "${#_ms}" -gt 1 ]; do
        case "$_ms" in
            0*) _ms="${_ms#0}" ;;
            *) break ;;
        esac
    done
    [ "$_ms" -gt 0 ] || return 0
    _sec=$((_ms / 1000))
    _rem=$((_ms % 1000))
    if [ "$_rem" -lt 10 ]; then
        _frac="00${_rem}"
    elif [ "$_rem" -lt 100 ]; then
        _frac="0${_rem}"
    else
        _frac="${_rem}"
    fi
    if sleep "${_sec}.${_frac}" 2>/dev/null; then
        return 0
    fi
    if [ "$_sec" -gt 0 ]; then
        sleep "$_sec" 2>/dev/null || true
    else
        sleep 1 2>/dev/null || true
    fi
    return 0
}

read_one_line() {
    _p="$1"
    if [ -f "$_p" ] && [ -r "$_p" ] && [ ! -L "$_p" ]; then
        _v=""
        if IFS= read -r _v < "$_p" 2>/dev/null || [ -n "$_v" ]; then
            printf '%s' "$_v"
            return 0
        fi
    fi
    printf '%s' "missing"
    return 1
}

atomic_write_text() {
    _dst="$1"
    _val="$2"
    if [ -L "$_dst" ]; then
        return 1
    fi
    _tmp="${_dst}.tmp.$$"
    if [ -L "$_tmp" ]; then
        return 1
    fi
    if ! printf '%s\n' "$_val" > "$_tmp"; then
        rm -f "$_tmp" 2>/dev/null || true
        return 1
    fi
    if ! mv "$_tmp" "$_dst"; then
        rm -f "$_tmp" 2>/dev/null || true
        return 1
    fi
    return 0
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        enable|--enable) ACTION="enable"; shift ;;
        status|--status) ACTION="status"; shift ;;
        rollback|--rollback) ACTION="rollback"; shift ;;
        dry-run|--dry-run)
            if [ "$1" = "dry-run" ]; then
                ACTION="enable"
            fi
            DRY_RUN=1
            shift
            ;;
        --mode)
            [ "$#" -ge 2 ] || { printf 'GRAY_RESULT=FAIL reason=missing_mode_arg\n'; exit 2; }
            MODE="$2"; shift 2
            ;;
        --mode=*) MODE="${1#--mode=}"; shift ;;
        --stop-stock-modem) STOP_STOCK_MODEM=1; shift ;;
        --allow-sidecar-active) ALLOW_SIDECAR_ACTIVE=1; shift ;;
        --enable-hril-bridge) ENABLE_HRIL_BRIDGE=1; shift ;;
        --sysroot)
            [ "$#" -ge 2 ] || { printf 'GRAY_RESULT=FAIL reason=missing_sysroot_arg\n'; exit 2; }
            SYSROOT="$2"; shift 2
            ;;
        --sysroot=*) SYSROOT="${1#--sysroot=}"; shift ;;
        --bundle-dir)
            [ "$#" -ge 2 ] || { printf 'GRAY_RESULT=FAIL reason=missing_bundle_dir_arg\n'; exit 2; }
            BUNDLE_DIR="$2"; shift 2
            ;;
        --bundle-dir=*) BUNDLE_DIR="${1#--bundle-dir=}"; shift ;;
        --sock-dir)
            [ "$#" -ge 2 ] || { printf 'GRAY_RESULT=FAIL reason=missing_sock_dir_arg\n'; exit 2; }
            SOCK_DIR_OVERRIDE="$2"; shift 2
            ;;
        --sock-dir=*) SOCK_DIR_OVERRIDE="${1#--sock-dir=}"; shift ;;
        --hril-sock)
            [ "$#" -ge 2 ] || { printf 'GRAY_RESULT=FAIL reason=missing_hril_sock_arg\n'; exit 2; }
            HRIL_SOCK_OVERRIDE="$2"; shift 2
            ;;
        --hril-sock=*) HRIL_SOCK_OVERRIDE="${1#--hril-sock=}"; shift ;;
        --hril-flag)
            [ "$#" -ge 2 ] || { printf 'GRAY_RESULT=FAIL reason=missing_hril_flag_arg\n'; exit 2; }
            HRIL_FLAG_OVERRIDE="$2"; shift 2
            ;;
        --hril-flag=*) HRIL_FLAG_OVERRIDE="${1#--hril-flag=}"; shift ;;
        --rfs-root)
            [ "$#" -ge 2 ] || { printf 'GRAY_RESULT=FAIL reason=missing_rfs_root_arg\n'; exit 2; }
            RFS_ROOT_OVERRIDE="$2"; shift 2
            ;;
        --rfs-root=*) RFS_ROOT_OVERRIDE="${1#--rfs-root=}"; shift ;;
        --dev-none) DEV_NONE=1; shift ;;
        --ctl-bin)
            [ "$#" -ge 2 ] || { printf 'GRAY_RESULT=FAIL reason=missing_ctl_bin_arg\n'; exit 2; }
            CTL_BIN_OVERRIDE="$2"; shift 2
            ;;
        --ctl-bin=*) CTL_BIN_OVERRIDE="${1#--ctl-bin=}"; shift ;;
        --mipc-bin)
            [ "$#" -ge 2 ] || { printf 'GRAY_RESULT=FAIL reason=missing_mipc_bin_arg\n'; exit 2; }
            MIPC_BIN_OVERRIDE="$2"; shift 2
            ;;
        --mipc-bin=*) MIPC_BIN_OVERRIDE="${1#--mipc-bin=}"; shift ;;
        --thinmd-bin)
            [ "$#" -ge 2 ] || { printf 'GRAY_RESULT=FAIL reason=missing_thinmd_bin_arg\n'; exit 2; }
            THINMD_BIN_OVERRIDE="$2"; shift 2
            ;;
        --thinmd-bin=*) THINMD_BIN_OVERRIDE="${1#--thinmd-bin=}"; shift ;;
        --speech-bin)
            [ "$#" -ge 2 ] || { printf 'GRAY_RESULT=FAIL reason=missing_speech_bin_arg\n'; exit 2; }
            SPEECH_BIN_OVERRIDE="$2"; shift 2
            ;;
        --speech-bin=*) SPEECH_BIN_OVERRIDE="${1#--speech-bin=}"; shift ;;
        --bridge-bin)
            [ "$#" -ge 2 ] || { printf 'GRAY_RESULT=FAIL reason=missing_bridge_bin_arg\n'; exit 2; }
            BRIDGE_BIN_OVERRIDE="$2"; shift 2
            ;;
        --bridge-bin=*) BRIDGE_BIN_OVERRIDE="${1#--bridge-bin=}"; shift ;;
        --wait-start-ms)
            [ "$#" -ge 2 ] || { printf 'GRAY_RESULT=FAIL reason=missing_wait_start_ms\n'; exit 2; }
            WAIT_START_MS="$2"; shift 2
            ;;
        --wait-start-ms=*) WAIT_START_MS="${1#--wait-start-ms=}"; shift ;;
        --help|-h) usage; exit 0 ;;
        *)
            printf 'ERR: unknown option: %s\n' "$1" >&2
            printf 'GRAY_RESULT=FAIL reason=unknown_option opt=%s\n' "$1"
            exit 2
            ;;
    esac
done

case "$MODE" in
    selftest|live) ;;
    *)
        printf 'GRAY_RESULT=FAIL reason=invalid_mode mode=%s\n' "$MODE"
        exit 2
        ;;
esac

for _chk in "$SYSROOT" "$BUNDLE_DIR" "$SOCK_DIR_OVERRIDE" "$HRIL_SOCK_OVERRIDE" \
            "$HRIL_FLAG_OVERRIDE" "$RFS_ROOT_OVERRIDE" "$CTL_BIN_OVERRIDE" \
            "$MIPC_BIN_OVERRIDE" "$THINMD_BIN_OVERRIDE" "$SPEECH_BIN_OVERRIDE" \
            "$BRIDGE_BIN_OVERRIDE"; do
    if [ -n "$_chk" ] && has_dotdot "$_chk"; then
        printf 'GRAY_RESULT=FAIL reason=dotdot_path_rejected\n'
        exit 2
    fi
done

if ! is_uint "$WAIT_START_MS" || [ "$WAIT_START_MS" -gt 3000 ]; then
    printf 'GRAY_RESULT=FAIL reason=invalid_wait_start_ms\n'
    exit 2
fi

while [ -n "$SYSROOT" ] && [ "$SYSROOT" != "/" ] && [ "$SYSROOT" != "${SYSROOT%/}" ]; do
    SYSROOT="${SYSROOT%/}"
done
[ "$SYSROOT" = "/" ] && SYSROOT=""
while [ -n "$BUNDLE_DIR" ] && [ "$BUNDLE_DIR" != "/" ] && [ "$BUNDLE_DIR" != "${BUNDLE_DIR%/}" ]; do
    BUNDLE_DIR="${BUNDLE_DIR%/}"
done
while [ -n "$SOCK_DIR_OVERRIDE" ] && [ "$SOCK_DIR_OVERRIDE" != "/" ] && [ "$SOCK_DIR_OVERRIDE" != "${SOCK_DIR_OVERRIDE%/}" ]; do
    SOCK_DIR_OVERRIDE="${SOCK_DIR_OVERRIDE%/}"
done
while [ -n "$RFS_ROOT_OVERRIDE" ] && [ "$RFS_ROOT_OVERRIDE" != "/" ] && [ "$RFS_ROOT_OVERRIDE" != "${RFS_ROOT_OVERRIDE%/}" ]; do
    RFS_ROOT_OVERRIDE="${RFS_ROOT_OVERRIDE%/}"
done

MIPC_BIN="${MIPC_BIN_OVERRIDE:-${BUNDLE_DIR}/bin/openmipcd}"
THINMD_BIN="${THINMD_BIN_OVERRIDE:-${BUNDLE_DIR}/bin/openthinmdd}"
SPEECH_BIN="${SPEECH_BIN_OVERRIDE:-${BUNDLE_DIR}/bin/openspeechcccid}"
CTL_BIN="${CTL_BIN_OVERRIDE:-${BUNDLE_DIR}/bin/xring-wfc-xcap-ctl}"
BRIDGE_BIN="${BRIDGE_BIN_OVERRIDE:-${BUNDLE_DIR}/bin/openmipc-hril-bridge}"

STATE_DIR="${SYSROOT}/data/vendor/dijun/uf_gray/modem_gpl2"
SOCK_DIR="${SOCK_DIR_OVERRIDE:-${SYSROOT}/dev/unix/socket/dijun}"
HRIL_SOCK="${HRIL_SOCK_OVERRIDE:-${SOCK_DIR}/openmipc_hril.v1}"
HRIL_FLAG="${HRIL_FLAG_OVERRIDE:-${SYSROOT}/data/vendor/dijun/modem_gpl2_enable}"
PROC_ROOT="${SYSROOT}/proc"
DEV_ROOT="${SYSROOT}/dev"
ACTIVE_FILE="${STATE_DIR}/active.state"

_is_wrapper_comm() {
    case "$1" in
        ''|sh|mksh|bash|dash|zsh|ash|toybox|busybox|ld-musl*|linker64|python*|env) return 0 ;;
        *) return 1 ;;
    esac
}

_cmdline_file_matches_token() {
    _cf_path="$1"
    _cf_tok="$2"
    _cf_excl="${3:-}"
    [ -f "$_cf_path" ] && [ -r "$_cf_path" ] || return 1
    _cf_buf=""
    IFS= read -r _cf_buf < "$_cf_path" 2>/dev/null || true
    if [ -n "$_cf_buf" ]; then
        if [ -n "$_cf_excl" ]; then
            case "$_cf_buf" in
                *"${_cf_excl}"*) return 1 ;;
            esac
        fi
        case "$_cf_buf" in
            *"${_cf_tok}"*) return 0 ;;
        esac
    fi
    # In NUL-truncating shells (mksh/dash), bash/zsh already read past NUL above.
    if [ -z "${BASH_VERSION:-}" ] && [ -z "${ZSH_VERSION:-}" ] && command -v grep >/dev/null 2>&1; then
        if grep -qaF "$_cf_tok" "$_cf_path" 2>/dev/null; then
            if [ -n "$_cf_excl" ] && grep -qaF "$_cf_excl" "$_cf_path" 2>/dev/null; then
                return 1
            fi
            return 0
        fi
    fi
    return 1
}

_flush_wrapper_cmdline_batch() {
    [ "$#" -gt 0 ] || return 0
    command -v grep >/dev/null 2>&1 || return 0
    _ghits="$(grep -laE 'dijun_sidecar_init|openthinmdd|openmipcd|openspeechcccid|openmipc-hril-bridge' "$@" 2>/dev/null || true)"
    [ -n "$_ghits" ] || return 0
    _fw_had_f=0
    case "$-" in
        *f*) _fw_had_f=1 ;;
    esac
    _fw_ifs_set=0
    _fw_old_ifs=""
    if [ "${IFS+x}" = "x" ]; then
        _fw_ifs_set=1
        _fw_old_ifs="$IFS"
    fi
    set -f
    IFS='
'
    for _hf in $_ghits; do
        [ -n "$_hf" ] || continue
        _hp="${_hf%/cmdline}"
        _hp="${_hp##*/}"
        is_uint "$_hp" || continue
        if grep -qaF 'gray_toggle_modem_gpl2' "$_hf" 2>/dev/null; then
            continue
        fi
        if grep -qaF 'dijun_sidecar_init' "$_hf" 2>/dev/null; then
            case " ${PROC_SIDECAR_INIT} " in
                *" ${_hp} "*) ;;
                *) PROC_SIDECAR_INIT="${PROC_SIDECAR_INIT:+${PROC_SIDECAR_INIT} }${_hp}" ;;
            esac
        fi
        if [ "$_hp" != "$$" ]; then
            if grep -qaF 'openthinmdd' "$_hf" 2>/dev/null; then
                case " ${PROC_STRAY_OPENTHINMDD} " in
                    *" ${_hp} "*) ;;
                    *) PROC_STRAY_OPENTHINMDD="${PROC_STRAY_OPENTHINMDD:+${PROC_STRAY_OPENTHINMDD} }${_hp}" ;;
                esac
            fi
            if grep -qaF 'openmipcd' "$_hf" 2>/dev/null; then
                case " ${PROC_STRAY_OPENMIPCD} " in
                    *" ${_hp} "*) ;;
                    *) PROC_STRAY_OPENMIPCD="${PROC_STRAY_OPENMIPCD:+${PROC_STRAY_OPENMIPCD} }${_hp}" ;;
                esac
            fi
            if grep -qaF 'openspeechcccid' "$_hf" 2>/dev/null; then
                case " ${PROC_STRAY_OPENSPEECH} " in
                    *" ${_hp} "*) ;;
                    *) PROC_STRAY_OPENSPEECH="${PROC_STRAY_OPENSPEECH:+${PROC_STRAY_OPENSPEECH} }${_hp}" ;;
                esac
            fi
            if grep -qaF 'openmipc-hril-bridge' "$_hf" 2>/dev/null; then
                case " ${PROC_STRAY_BRIDGE} " in
                    *" ${_hp} "*) ;;
                    *) PROC_STRAY_BRIDGE="${PROC_STRAY_BRIDGE:+${PROC_STRAY_BRIDGE} }${_hp}" ;;
                esac
            fi
        fi
    done
    if [ "$_fw_ifs_set" = "1" ]; then
        IFS="$_fw_old_ifs"
    else
        unset IFS
    fi
    [ "$_fw_had_f" = "1" ] || set +f
    return 0
}

# Single-pass /proc scanner populating global variables with ZERO per-PID forks:
#   PROC_STOCK_MODEM, PROC_SIDECAR_INIT, PROC_STRAY_OPENTHINMDD,
#   PROC_STRAY_OPENMIPCD, PROC_STRAY_OPENSPEECH, PROC_STRAY_BRIDGE
scan_proc_once() {
    PROC_STOCK_MODEM=""
    PROC_SIDECAR_INIT=""
    PROC_STRAY_OPENTHINMDD=""
    PROC_STRAY_OPENMIPCD=""
    PROC_STRAY_OPENSPEECH=""
    PROC_STRAY_BRIDGE=""
    if [ ! -d "$PROC_ROOT" ]; then
        return 0
    fi
    _need_nul_fallback=0
    if [ -z "${BASH_VERSION:-}" ] && [ -z "${ZSH_VERSION:-}" ]; then
        _need_nul_fallback=1
    fi
    set --
    for _pd in "$PROC_ROOT"/[0-9]*; do
        [ -d "$_pd" ] || continue
        _p="${_pd##*/}"
        is_uint "$_p" || continue
        _nm=""
        if [ -f "${_pd}/comm" ] && [ -r "${_pd}/comm" ]; then
            IFS= read -r _nm < "${_pd}/comm" 2>/dev/null || true
        fi
        case "$_nm" in
            mtkfusionrild|mtk_thinmd|md_rfs|mtk_remotefsd)
                PROC_STOCK_MODEM="${PROC_STOCK_MODEM:+${PROC_STOCK_MODEM} }${_nm}:${_p}"
                continue
                ;;
            dijun_sidecar_i*|dijun_sidecar_init)
                PROC_SIDECAR_INIT="${PROC_SIDECAR_INIT:+${PROC_SIDECAR_INIT} }${_p}"
                continue
                ;;
        esac
        if [ "$_p" != "$$" ]; then
            case "$_nm" in
                openthinmdd*)
                    PROC_STRAY_OPENTHINMDD="${PROC_STRAY_OPENTHINMDD:+${PROC_STRAY_OPENTHINMDD} }${_p}"
                    continue
                    ;;
                openmipcd*)
                    PROC_STRAY_OPENMIPCD="${PROC_STRAY_OPENMIPCD:+${PROC_STRAY_OPENMIPCD} }${_p}"
                    continue
                    ;;
                openspeechccci*)
                    PROC_STRAY_OPENSPEECH="${PROC_STRAY_OPENSPEECH:+${PROC_STRAY_OPENSPEECH} }${_p}"
                    continue
                    ;;
                openmipc-hril-b*)
                    PROC_STRAY_BRIDGE="${PROC_STRAY_BRIDGE:+${PROC_STRAY_BRIDGE} }${_p}"
                    continue
                    ;;
            esac
        fi
        _cf="${_pd}/cmdline"
        if [ -f "$_cf" ] && [ -r "$_cf" ]; then
            _cl=""
            IFS= read -r _cl < "$_cf" 2>/dev/null || true
            if [ -n "$_cl" ]; then
                case "$_cl" in
                    *gray_toggle_modem_gpl2*) continue ;;
                esac
                _matched_cl=0
                case "$_cl" in
                    *dijun_sidecar_init*)
                        PROC_SIDECAR_INIT="${PROC_SIDECAR_INIT:+${PROC_SIDECAR_INIT} }${_p}"
                        _matched_cl=1
                        ;;
                esac
                if [ "$_p" != "$$" ]; then
                    case "$_cl" in
                        *openthinmdd*)
                            PROC_STRAY_OPENTHINMDD="${PROC_STRAY_OPENTHINMDD:+${PROC_STRAY_OPENTHINMDD} }${_p}"
                            _matched_cl=1
                            ;;
                    esac
                    case "$_cl" in
                        *openmipcd*)
                            PROC_STRAY_OPENMIPCD="${PROC_STRAY_OPENMIPCD:+${PROC_STRAY_OPENMIPCD} }${_p}"
                            _matched_cl=1
                            ;;
                    esac
                    case "$_cl" in
                        *openspeechcccid*)
                            PROC_STRAY_OPENSPEECH="${PROC_STRAY_OPENSPEECH:+${PROC_STRAY_OPENSPEECH} }${_p}"
                            _matched_cl=1
                            ;;
                    esac
                    case "$_cl" in
                        *openmipc-hril-bridge*)
                            PROC_STRAY_BRIDGE="${PROC_STRAY_BRIDGE:+${PROC_STRAY_BRIDGE} }${_p}"
                            _matched_cl=1
                            ;;
                    esac
                fi
                if [ "$_matched_cl" = "0" ] && [ "$_need_nul_fallback" = "1" ] && _is_wrapper_comm "$_nm"; then
                    set -- "$@" "$_cf"
                    if [ "$#" -ge 64 ]; then
                        _flush_wrapper_cmdline_batch "$@"
                        set --
                    fi
                fi
            fi
        fi
    done
    if [ "$#" -gt 0 ]; then
        _flush_wrapper_cmdline_batch "$@"
    fi
    return 0
}

find_sidecar_init_pids() {
    scan_proc_once
    printf '%s' "$PROC_SIDECAR_INIT"
    return 0
}

pid_is_stock_modem() {
    _sp="$1"
    is_uint "$_sp" || return 1
    if [ -f "${PROC_ROOT}/${_sp}/comm" ] && [ -r "${PROC_ROOT}/${_sp}/comm" ]; then
        _nm=""
        IFS= read -r _nm < "${PROC_ROOT}/${_sp}/comm" 2>/dev/null || true
        case "$_nm" in
            mtkfusionrild|mtk_thinmd|md_rfs|mtk_remotefsd) return 0 ;;
        esac
    fi
    return 1
}

find_stock_modem_procs() {
    scan_proc_once
    printf '%s' "$PROC_STOCK_MODEM"
    return 0
}

stop_stock_modem_procs() {
    _list="$1"
    [ -n "$_list" ] || return 0
    for _item in $_list; do
        _sp="${_item##*:}"
        if [ -n "$SYSROOT" ] && [ -d "${PROC_ROOT}/${_sp}" ] && [ ! -r "${PROC_ROOT}/${_sp}/stat" ]; then
            if [ -f "${PROC_ROOT}/${_sp}/mock_unkillable" ]; then
                continue
            fi
            printf 'stopped\n' > "${PROC_ROOT}/${_sp}/mock_stopped" 2>/dev/null || true
            rm -f "${PROC_ROOT}/${_sp}/comm" 2>/dev/null || true
            continue
        fi
        if pid_is_stock_modem "$_sp"; then
            kill -TERM "$_sp" 2>/dev/null || true
        fi
    done
    if [ -z "$SYSROOT" ]; then
        _sw=0
        while [ "$_sw" -lt 1000 ]; do
            _rem="$(find_stock_modem_procs)"
            [ -z "$_rem" ] && break
            sleep_ms 50
            _sw=$((_sw + 50))
        done
        for _item in $_list; do
            _sp="${_item##*:}"
            if pid_is_stock_modem "$_sp" && kill -0 "$_sp" 2>/dev/null; then
                kill -KILL "$_sp" 2>/dev/null || true
            fi
        done
        sleep_ms 50
    fi
    _still="$(find_stock_modem_procs)"
    if [ -n "$_still" ]; then
        return 1
    fi
    return 0
}

pid_matches_daemon() {
    _dname="$1"
    _dpid="$2"
    if ! is_uint "$_dpid"; then
        return 1
    fi
    _short="$_dname"
    case "$_dname" in
        openspeechcccid) _short="openspeechccci" ;;
        openmipc-hril-bridge) _short="openmipc-hril-b" ;;
    esac
    if [ -f "${PROC_ROOT}/${_dpid}/comm" ] && [ -r "${PROC_ROOT}/${_dpid}/comm" ]; then
        _cm=""
        IFS= read -r _cm < "${PROC_ROOT}/${_dpid}/comm" 2>/dev/null || true
        case "$_cm" in
            "${_short}"*|"${_dname}") return 0 ;;
        esac
    fi
    if _cmdline_file_matches_token "${PROC_ROOT}/${_dpid}/cmdline" "$_dname" "gray_toggle_modem_gpl2" || \
       _cmdline_file_matches_token "${PROC_ROOT}/${_dpid}/cmdline" "mock_modem_daemon" "gray_toggle_modem_gpl2"; then
        return 0
    fi
    if ! kill -0 "$_dpid" 2>/dev/null; then
        return 1
    fi
    if [ -f "/proc/${_dpid}/comm" ] && [ -r "/proc/${_dpid}/comm" ]; then
        _cm=""
        IFS= read -r _cm < "/proc/${_dpid}/comm" 2>/dev/null || true
        case "$_cm" in
            "${_short}"*|"${_dname}") return 0 ;;
        esac
    fi
    if _cmdline_file_matches_token "/proc/${_dpid}/cmdline" "$_dname" "gray_toggle_modem_gpl2" || \
       _cmdline_file_matches_token "/proc/${_dpid}/cmdline" "mock_modem_daemon" "gray_toggle_modem_gpl2"; then
        return 0
    fi
    return 1
}

get_cached_stray_pids() {
    case "$1" in
        openthinmdd) printf '%s' "${PROC_STRAY_OPENTHINMDD:-}" ;;
        openmipcd) printf '%s' "${PROC_STRAY_OPENMIPCD:-}" ;;
        openspeechcccid) printf '%s' "${PROC_STRAY_OPENSPEECH:-}" ;;
        openmipc-hril-bridge) printf '%s' "${PROC_STRAY_BRIDGE:-}" ;;
        *) printf '%s' "" ;;
    esac
}

find_stray_daemon_pids() {
    scan_proc_once
    get_cached_stray_pids "$1"
    return 0
}

stop_one_daemon() {
    _name="$1"
    _cached_stray="${2:-__RESCAN__}"
    _pf="${STATE_DIR}/${_name}.pid"
    _pid="$(read_one_line "$_pf" || true)"
    _targets=""
    if [ "$_pid" != "missing" ] && is_uint "$_pid"; then
        if pid_matches_daemon "$_name" "$_pid"; then
            _targets="$_pid"
        fi
    fi
    if [ "$_cached_stray" = "__RESCAN__" ]; then
        _stray="$(find_stray_daemon_pids "$_name")"
    else
        _stray="$_cached_stray"
    fi
    for _sp in $_stray; do
        if [ -n "$SYSROOT" ] && [ -d "${PROC_ROOT}/${_sp}" ] && [ ! -r "${PROC_ROOT}/${_sp}/stat" ]; then
            printf 'stopped\n' > "${PROC_ROOT}/${_sp}/mock_stopped" 2>/dev/null || true
            rm -f "${PROC_ROOT}/${_sp}/comm" "${PROC_ROOT}/${_sp}/cmdline" 2>/dev/null || true
            continue
        fi
        case " ${_targets} " in
            *" ${_sp} "*) ;;
            *) _targets="${_targets} ${_sp}" ;;
        esac
    done
    for _tp in $_targets; do
        if kill -0 "$_tp" 2>/dev/null; then
            kill -TERM "$_tp" 2>/dev/null || true
            _w=0
            while [ "$_w" -lt 800 ]; do
                if ! kill -0 "$_tp" 2>/dev/null; then
                    break
                fi
                sleep_ms 50
                _w=$((_w + 50))
            done
            if kill -0 "$_tp" 2>/dev/null && pid_matches_daemon "$_name" "$_tp"; then
                kill -KILL "$_tp" 2>/dev/null || true
            fi
        fi
    done
    rm -f "$_pf" "${STATE_DIR}/${_name}.lock" "${STATE_DIR}/${_name}.stats" 2>/dev/null || true
    return 0
}

stop_all_gpl_daemons() {
    if [ "${1:-}" != "--use-cached-scan" ]; then
        scan_proc_once
    fi
    stop_one_daemon "openmipc-hril-bridge" "$PROC_STRAY_BRIDGE"
    stop_one_daemon "openspeechcccid" "$PROC_STRAY_OPENSPEECH"
    stop_one_daemon "openmipcd" "$PROC_STRAY_OPENMIPCD"
    stop_one_daemon "openthinmdd" "$PROC_STRAY_OPENTHINMDD"
    rm -f "$HRIL_SOCK" "${SOCK_DIR}/openspeech.sock" "${SOCK_DIR}/openmipc.sock" "${SOCK_DIR}/openthinmd.sock" 2>/dev/null || true
    return 0
}

count_wwan_nodes() {
    _cnt=0
    for _n in wwan_pwrctl wwanD0MIPC4 wwanD0MIPC2 wwanD0MIPC6 wwanD0MDRFS wwanD0SAPRFS wwanD0AUD wwanD0Speech; do
        if [ -e "${DEV_ROOT}/${_n}" ]; then
            _cnt=$((_cnt + 1))
        fi
    done
    printf '%d' "$_cnt"
}

do_status() {
    scan_proc_once
    _stock="${PROC_STOCK_MODEM:-none}"
    _sc_init="${PROC_SIDECAR_INIT:-none}"
    _wwan_cnt=0
    for _n in wwan_pwrctl wwanD0MIPC4 wwanD0MIPC2 wwanD0MIPC6 wwanD0MDRFS wwanD0SAPRFS wwanD0AUD wwanD0Speech; do
        if [ -e "${DEV_ROOT}/${_n}" ]; then
            _wwan_cnt=$((_wwan_cnt + 1))
        fi
    done
    _active=0
    _active_mode="none"
    if [ -f "$ACTIVE_FILE" ] && [ -r "$ACTIVE_FILE" ] && [ ! -L "$ACTIVE_FILE" ]; then
        _active=1
        _af_line=""
        IFS= read -r _af_line < "$ACTIVE_FILE" 2>/dev/null || true
        case "$_af_line" in
            *mode=live*) _active_mode="live" ;;
            *mode=selftest*) _active_mode="selftest" ;;
            *) _active_mode="unknown" ;;
        esac
    fi
    _bins_ok=1
    for _b in "$MIPC_BIN" "$THINMD_BIN" "$SPEECH_BIN" "$CTL_BIN"; do
        if [ ! -x "$_b" ]; then
            _bins_ok=0
        fi
    done
    _bridge_bin_ok=0
    if [ -x "$BRIDGE_BIN" ]; then
        _bridge_bin_ok=1
    fi
    _alive_cnt=0
    for _d in openthinmdd openmipcd openspeechcccid; do
        _p="missing"
        _dpf="${STATE_DIR}/${_d}.pid"
        if [ -f "$_dpf" ] && [ -r "$_dpf" ] && [ ! -L "$_dpf" ]; then
            _pv=""
            if IFS= read -r _pv < "$_dpf" 2>/dev/null || [ -n "$_pv" ]; then
                _p="$_pv"
            fi
        fi
        _st_pids=""
        case "$_d" in
            openthinmdd) _st_pids="$PROC_STRAY_OPENTHINMDD" ;;
            openmipcd) _st_pids="$PROC_STRAY_OPENMIPCD" ;;
            openspeechcccid) _st_pids="$PROC_STRAY_OPENSPEECH" ;;
        esac
        if [ "$_p" != "missing" ] && pid_matches_daemon "$_d" "$_p"; then
            _alive_cnt=$((_alive_cnt + 1))
        elif [ -n "$_st_pids" ]; then
            _alive_cnt=$((_alive_cnt + 1))
        fi
    done
    _bridge_alive=0
    _bp="missing"
    _bpf="${STATE_DIR}/openmipc-hril-bridge.pid"
    if [ -f "$_bpf" ] && [ -r "$_bpf" ] && [ ! -L "$_bpf" ]; then
        _bpv=""
        if IFS= read -r _bpv < "$_bpf" 2>/dev/null || [ -n "$_bpv" ]; then
            _bp="$_bpv"
        fi
    fi
    if [ "$_bp" != "missing" ] && pid_matches_daemon "openmipc-hril-bridge" "$_bp"; then
        _bridge_alive=1
    elif [ -n "$PROC_STRAY_BRIDGE" ]; then
        _bridge_alive=1
    fi
    printf 'bins_ok=%s bridge_bin_ok=%s wwan_nodes=%s/8 gray_active=%s active_mode=%s daemons_alive=%s/3 bridge_alive=%s stock_modem=%s sidecar_init=%s\n' \
        "$_bins_ok" "$_bridge_bin_ok" "$_wwan_cnt" "$_active" "$_active_mode" "$_alive_cnt" "$_bridge_alive" "$_stock" "$_sc_init"
    printf 'GRAY_RESULT=OK action=status bins_ok=%s bridge_bin_ok=%s gray_active=%s active_mode=%s daemons_alive=%s bridge_alive=%s wwan_nodes=%s\n' \
        "$_bins_ok" "$_bridge_bin_ok" "$_active" "$_active_mode" "$_alive_cnt" "$_bridge_alive" "$_wwan_cnt"
    return 0
}

do_enable() {
    _bins_ok=1
    for _b in "$MIPC_BIN" "$THINMD_BIN" "$SPEECH_BIN" "$CTL_BIN"; do
        if [ ! -f "$_b" ] || [ ! -x "$_b" ]; then
            _bins_ok=0
            if [ "$FORCE_DRY_ENV" != "1" ]; then
                printf 'ERR: missing executable: %s\n' "$_b" >&2
                printf 'GRAY_RESULT=FAIL action=enable reason=missing_binary bin=%s\n' "$_b"
                return 1
            fi
        fi
    done
    if [ "$ENABLE_HRIL_BRIDGE" = "1" ]; then
        if [ ! -f "$BRIDGE_BIN" ] || [ ! -x "$BRIDGE_BIN" ]; then
            _bins_ok=0
            if [ "$FORCE_DRY_ENV" != "1" ]; then
                printf 'ERR: missing executable: %s\n' "$BRIDGE_BIN" >&2
                printf 'GRAY_RESULT=FAIL action=enable reason=missing_binary bin=%s\n' "$BRIDGE_BIN"
                return 1
            fi
        fi
    fi

    if [ "$DRY_RUN" = "1" ]; then
        scan_proc_once
        _stock="${PROC_STOCK_MODEM:-none}"
        _sc_init="${PROC_SIDECAR_INIT:-none}"
        printf 'DRY_RUN: mode=%s stop_stock=%s enable_bridge=%s bins_ok=%s stock_modem=%s sidecar_init=%s sock_dir=%s\n' \
            "$MODE" "$STOP_STOCK_MODEM" "$ENABLE_HRIL_BRIDGE" "$_bins_ok" "$_stock" "$_sc_init" "$SOCK_DIR"
        printf 'GRAY_RESULT=OK action=enable dry_run=1 mode=%s bins_ok=%s\n' "$MODE" "$_bins_ok"
        return 0
    fi

    if [ -L "${SYSROOT}/data/vendor/dijun/uf_gray" ] || [ -L "$STATE_DIR" ]; then
        printf 'GRAY_RESULT=FAIL action=enable reason=symlink_state_dir\n'
        return 1
    fi
    mkdir -p "$STATE_DIR" 2>/dev/null || {
        printf 'GRAY_RESULT=FAIL action=enable reason=mkdir_state_failed\n'
        return 1
    }

    if [ "$MODE" = "selftest" ]; then
        if [ -f "$ACTIVE_FILE" ]; then
            _cur_af="$(read_one_line "$ACTIVE_FILE" || true)"
            case "$_cur_af" in
                *mode=live*)
                    printf 'ERR: refusing --mode selftest while --mode live is active; rollback first\n' >&2
                    printf 'GRAY_RESULT=FAIL action=enable mode=selftest reason=live_mode_already_active\n'
                    return 1
                    ;;
            esac
        fi
        if ! "$CTL_BIN" selftest --json > "${STATE_DIR}/wfc_xcap_selftest.json" 2>"${STATE_DIR}/wfc_xcap_selftest.err"; then
            printf 'ERR: xring-wfc-xcap-ctl selftest failed\n' >&2
            printf 'GRAY_RESULT=FAIL action=enable mode=selftest reason=ctl_selftest_failed\n'
            return 1
        fi
        if ! grep -qaE '"ok"[ ]*:[ ]*true' "${STATE_DIR}/wfc_xcap_selftest.json" 2>/dev/null || \
           ! grep -qaE '"passed"[ ]*:[ ]*true' "${STATE_DIR}/wfc_xcap_selftest.json" 2>/dev/null; then
            printf 'ERR: xring-wfc-xcap-ctl selftest missing ok=true/passed=true JSON sentinel\n' >&2
            printf 'GRAY_RESULT=FAIL action=enable mode=selftest reason=ctl_selftest_untrusted\n'
            return 1
        fi
        _br_st="skipped"
        if [ -x "$BRIDGE_BIN" ]; then
            if ! "$BRIDGE_BIN" selftest --json > "${STATE_DIR}/hril_bridge_selftest.json" 2>"${STATE_DIR}/hril_bridge_selftest.err"; then
                printf 'ERR: openmipc-hril-bridge selftest failed\n' >&2
                printf 'GRAY_RESULT=FAIL action=enable mode=selftest reason=bridge_selftest_failed\n'
                return 1
            fi
            if ! grep -qaE '"ok"[ ]*:[ ]*true' "${STATE_DIR}/hril_bridge_selftest.json" 2>/dev/null || \
               ! grep -qaE '"passed"[ ]*:[ ]*true' "${STATE_DIR}/hril_bridge_selftest.json" 2>/dev/null; then
                printf 'ERR: openmipc-hril-bridge selftest missing ok=true/passed=true JSON sentinel\n' >&2
                printf 'GRAY_RESULT=FAIL action=enable mode=selftest reason=bridge_selftest_untrusted\n'
                return 1
            fi
            _br_st="pass"
        fi
        atomic_write_text "$ACTIVE_FILE" "mode=selftest ctl_selftest=pass bridge_selftest=${_br_st}" || return 1
        printf 'GRAY_RESULT=OK action=enable mode=selftest ctl_selftest=pass bridge_selftest=%s\n' "$_br_st"
        return 0
    fi

    # Live mode: check idempotency first
    _all_running=1
    for _d in openthinmdd openmipcd openspeechcccid; do
        _p="$(read_one_line "${STATE_DIR}/${_d}.pid" || true)"
        if [ "$_p" = "missing" ] || ! pid_matches_daemon "$_d" "$_p"; then
            _all_running=0
        fi
    done
    if [ "$ENABLE_HRIL_BRIDGE" = "1" ]; then
        _bp="$(read_one_line "${STATE_DIR}/openmipc-hril-bridge.pid" || true)"
        if [ "$_bp" = "missing" ] || ! pid_matches_daemon "openmipc-hril-bridge" "$_bp"; then
            _all_running=0
        fi
    fi
    if [ "$_all_running" = "1" ] && [ -f "$ACTIVE_FILE" ]; then
        printf 'GRAY_RESULT=OK action=enable mode=live state=already_active\n'
        return 0
    fi

    _max_sock="${SOCK_DIR}/openspeech.sock"
    if [ "${#_max_sock}" -gt 104 ] || [ "${#HRIL_SOCK}" -gt 104 ]; then
        printf 'ERR: AF_UNIX socket path exceeds 104B sun_path limit\n' >&2
        printf 'GRAY_RESULT=FAIL action=enable mode=live reason=unix_sock_path_too_long\n'
        return 1
    fi

    # Fail-closed mutex check against stock Sidecar modem stack & dijun_sidecar_init 3s auto-respawn
    _stock="$(find_stock_modem_procs)"
    _sc_init="$(find_sidecar_init_pids)"
    if [ -n "$_stock" ]; then
        if [ "$STOP_STOCK_MODEM" != "1" ]; then
            printf 'ERR: stock modem processes active (%s); pass --stop-stock-modem for exclusive takeover\n' "$_stock" >&2
            printf 'GRAY_RESULT=FAIL action=enable mode=live reason=stock_modem_conflict procs=%s\n' "$_stock"
            return 1
        fi
        if [ -n "$_sc_init" ] && [ "$ALLOW_SIDECAR_ACTIVE" != "1" ]; then
            printf 'ERR: dijun_sidecar_init (pids=%s) auto-respawns mtkfusionrild every 3s; stop dijun_sidecar_init first (or pass --allow-sidecar-active for debug)\n' "$_sc_init" >&2
            printf 'GRAY_RESULT=FAIL action=enable mode=live reason=sidecar_init_would_respawn_rild sidecar_pids=%s\n' "$_sc_init"
            return 1
        fi
        if [ ! -f "${STATE_DIR}/orig_stock_modem.snap" ]; then
            atomic_write_text "${STATE_DIR}/orig_stock_modem.snap" "$_stock" || return 1
        fi
        if ! stop_stock_modem_procs "$_stock"; then
            rm -f "${STATE_DIR}/orig_stock_modem.snap" 2>/dev/null || true
            printf 'ERR: failed to stop stock modem processes (%s); refusing dual /dev/wwan* open\n' "$_stock" >&2
            printf 'GRAY_RESULT=FAIL action=enable mode=live rolled_back=1 reason=stock_modem_stop_failed\n'
            return 1
        fi
    else
        if [ -n "$_sc_init" ] && [ "$DEV_NONE" != "1" ] && [ "$ALLOW_SIDECAR_ACTIVE" != "1" ]; then
            printf 'ERR: dijun_sidecar_init (pids=%s) is active and may lazily spawn mtkfusionrild on wwanD0MIPC2; stop dijun_sidecar_init first (or pass --allow-sidecar-active)\n' "$_sc_init" >&2
            printf 'GRAY_RESULT=FAIL action=enable mode=live reason=sidecar_init_would_respawn_rild sidecar_pids=%s\n' "$_sc_init"
            return 1
        fi
        if [ ! -f "${STATE_DIR}/orig_stock_modem.snap" ]; then
            atomic_write_text "${STATE_DIR}/orig_stock_modem.snap" "none" || return 1
        fi
    fi

    if [ -L "$SOCK_DIR" ]; then
        rm -f "${STATE_DIR}/orig_stock_modem.snap" 2>/dev/null || true
        printf 'GRAY_RESULT=FAIL action=enable mode=live rolled_back=1 reason=symlink_sock_dir\n'
        return 1
    fi
    mkdir -p "$SOCK_DIR" 2>/dev/null || {
        rm -f "${STATE_DIR}/orig_stock_modem.snap" 2>/dev/null || true
        printf 'GRAY_RESULT=FAIL action=enable mode=live rolled_back=1 reason=mkdir_sock_dir_failed\n'
        return 1
    }
    if [ "$ENABLE_HRIL_BRIDGE" = "1" ]; then
        case "$HRIL_SOCK" in
            */*)
                _hril_sock_dir="${HRIL_SOCK%/*}"
                while [ -n "$_hril_sock_dir" ] && [ "$_hril_sock_dir" != "/" ] && [ "$_hril_sock_dir" != "${_hril_sock_dir%/}" ]; do
                    _hril_sock_dir="${_hril_sock_dir%/}"
                done
                [ -n "$_hril_sock_dir" ] || _hril_sock_dir="/"
                if [ -L "$_hril_sock_dir" ]; then
                    rm -f "${STATE_DIR}/orig_stock_modem.snap" 2>/dev/null || true
                    printf 'GRAY_RESULT=FAIL action=enable mode=live rolled_back=1 reason=symlink_hril_sock_dir\n'
                    return 1
                fi
                mkdir -p "$_hril_sock_dir" 2>/dev/null || {
                    rm -f "${STATE_DIR}/orig_stock_modem.snap" 2>/dev/null || true
                    printf 'GRAY_RESULT=FAIL action=enable mode=live rolled_back=1 reason=mkdir_hril_sock_dir_failed\n'
                    return 1
                }
                ;;
        esac
    fi

    # Launch standalone GPL-2.0-only daemons in topological order
    stop_all_gpl_daemons

    _rfs_dir="${RFS_ROOT_OVERRIDE:-${STATE_DIR}/rfs_sandbox}"
    mkdir -p "$_rfs_dir" 2>/dev/null || {
        rm -f "${STATE_DIR}/orig_stock_modem.snap" 2>/dev/null || true
        printf 'GRAY_RESULT=FAIL action=enable mode=live rolled_back=1 reason=mkdir_rfs_root_failed\n'
        return 1
    }

    if [ "$DEV_NONE" = "1" ]; then
        "$THINMD_BIN" \
            --mdrfs-dev none --saprfs-dev none \
            --rfs-root "$_rfs_dir" \
            --ipc-sock "${SOCK_DIR}/openthinmd.sock" \
            --lock-file "${STATE_DIR}/openthinmdd.lock" \
            --stats-file "${STATE_DIR}/openthinmdd.stats" \
            >>"${STATE_DIR}/openthinmdd.log" 2>&1 &
        _p_thin="$!"
        atomic_write_text "${STATE_DIR}/openthinmdd.pid" "$_p_thin" || true

        "$MIPC_BIN" \
            --dev "${STATE_DIR}/missing_mipc_dev" --reconnect-ms 5000 \
            --ipc-sock "${SOCK_DIR}/openmipc.sock" \
            --lock-file "${STATE_DIR}/openmipcd.lock" \
            --stats-file "${STATE_DIR}/openmipcd.stats" \
            >>"${STATE_DIR}/openmipcd.log" 2>&1 &
        _p_mipc="$!"
        atomic_write_text "${STATE_DIR}/openmipcd.pid" "$_p_mipc" || true

        "$SPEECH_BIN" \
            --aud-dev "${STATE_DIR}/missing_aud_dev" \
            --speech-dev "${STATE_DIR}/missing_sap_dev" \
            --mipc6-dev "${STATE_DIR}/missing_m6_dev" --reconnect-ms 5000 \
            --ipc-sock "${SOCK_DIR}/openspeech.sock" \
            --lock-file "${STATE_DIR}/openspeechcccid.lock" \
            --stats-file "${STATE_DIR}/openspeechcccid.stats" \
            >>"${STATE_DIR}/openspeechcccid.log" 2>&1 &
        _p_spch="$!"
        atomic_write_text "${STATE_DIR}/openspeechcccid.pid" "$_p_spch" || true
    else
        "$THINMD_BIN" \
            --rfs-root "$_rfs_dir" \
            --ipc-sock "${SOCK_DIR}/openthinmd.sock" \
            --lock-file "${STATE_DIR}/openthinmdd.lock" \
            --stats-file "${STATE_DIR}/openthinmdd.stats" \
            >>"${STATE_DIR}/openthinmdd.log" 2>&1 &
        _p_thin="$!"
        atomic_write_text "${STATE_DIR}/openthinmdd.pid" "$_p_thin" || true

        "$MIPC_BIN" \
            --ipc-sock "${SOCK_DIR}/openmipc.sock" \
            --lock-file "${STATE_DIR}/openmipcd.lock" \
            --stats-file "${STATE_DIR}/openmipcd.stats" \
            >>"${STATE_DIR}/openmipcd.log" 2>&1 &
        _p_mipc="$!"
        atomic_write_text "${STATE_DIR}/openmipcd.pid" "$_p_mipc" || true

        "$SPEECH_BIN" \
            --ipc-sock "${SOCK_DIR}/openspeech.sock" \
            --lock-file "${STATE_DIR}/openspeechcccid.lock" \
            --stats-file "${STATE_DIR}/openspeechcccid.stats" \
            >>"${STATE_DIR}/openspeechcccid.log" 2>&1 &
        _p_spch="$!"
        atomic_write_text "${STATE_DIR}/openspeechcccid.pid" "$_p_spch" || true
    fi

    _p_br="0"
    if [ "$ENABLE_HRIL_BRIDGE" = "1" ]; then
        "$BRIDGE_BIN" serve \
            --mipc-sock "${SOCK_DIR}/openmipc.sock" \
            --hril-sock "$HRIL_SOCK" \
            --enable-flag "$HRIL_FLAG" \
            --lock-file "${STATE_DIR}/openmipc-hril-bridge.lock" \
            --stats-file "${STATE_DIR}/openmipc-hril-bridge.stats" \
            >>"${STATE_DIR}/openmipc-hril-bridge.log" 2>&1 &
        _p_br="$!"
        atomic_write_text "${STATE_DIR}/openmipc-hril-bridge.pid" "$_p_br" || true
    fi

    sleep_ms "$WAIT_START_MS"
    if ! kill -0 "$_p_thin" 2>/dev/null || ! kill -0 "$_p_mipc" 2>/dev/null || ! kill -0 "$_p_spch" 2>/dev/null || \
       { [ "$ENABLE_HRIL_BRIDGE" = "1" ] && ! kill -0 "$_p_br" 2>/dev/null; }; then
        stop_all_gpl_daemons
        rm -f "$ACTIVE_FILE" "${STATE_DIR}/orig_stock_modem.snap" 2>/dev/null || true
        printf 'ERR: one or more GPL-2.0 modem daemons exited early; rolled back all\n' >&2
        printf 'GRAY_RESULT=FAIL action=enable mode=live rolled_back=1 reason=daemon_start_failed\n'
        return 1
    fi

    atomic_write_text "$ACTIVE_FILE" "mode=live thinmd=${_p_thin} mipc=${_p_mipc} speech=${_p_spch} bridge=${_p_br}" || {
        stop_all_gpl_daemons
        printf 'GRAY_RESULT=FAIL action=enable mode=live rolled_back=1 reason=active_write_failed\n'
        return 1
    }
    printf 'GRAY_RESULT=OK action=enable mode=live state=active thinmd=%s mipc=%s speech=%s bridge=%s\n' \
        "$_p_thin" "$_p_mipc" "$_p_spch" "$_p_br"
    return 0
}

do_rollback() {
    if [ "$DRY_RUN" = "1" ]; then
        printf 'DRY_RUN: stop GPL-2.0 modem daemons and clean gray sockets/state\n'
        printf 'GRAY_RESULT=OK action=rollback dry_run=1\n'
        return 0
    fi

    scan_proc_once
    _stray_any="${PROC_STRAY_BRIDGE}${PROC_STRAY_OPENTHINMDD}${PROC_STRAY_OPENMIPCD}${PROC_STRAY_OPENSPEECH}"
    if [ ! -d "$STATE_DIR" ] && [ -z "$_stray_any" ]; then
        printf 'GRAY_RESULT=OK action=rollback state=already_inactive\n'
        return 0
    fi

    _had=0
    if [ -f "$ACTIVE_FILE" ] || [ -f "${STATE_DIR}/openmipcd.pid" ] || [ -f "${STATE_DIR}/openthinmdd.pid" ] || \
       [ -f "${STATE_DIR}/openspeechcccid.pid" ] || [ -f "${STATE_DIR}/openmipc-hril-bridge.pid" ] || [ -n "$_stray_any" ]; then
        _had=1
    fi

    stop_all_gpl_daemons --use-cached-scan
    _orig_stock="$(read_one_line "${STATE_DIR}/orig_stock_modem.snap" || true)"
    rm -f "$ACTIVE_FILE" "${STATE_DIR}/orig_stock_modem.snap" \
        "${STATE_DIR}/wfc_xcap_selftest.json" "${STATE_DIR}/wfc_xcap_selftest.err" \
        "${STATE_DIR}/hril_bridge_selftest.json" "${STATE_DIR}/hril_bridge_selftest.err" 2>/dev/null || true

    if [ "$_had" = "0" ]; then
        printf 'GRAY_RESULT=OK action=rollback state=already_inactive\n'
        return 0
    fi

    _hint="none"
    if [ "$_orig_stock" != "missing" ] && [ "$_orig_stock" != "none" ]; then
        _hint="restart_dijun_sidecar_init_to_restore_stock_modem"
    fi
    printf 'GRAY_RESULT=OK action=rollback state=restored stock_restore_hint=%s\n' "$_hint"
    return 0
}

case "$ACTION" in
    status) do_status ;;
    enable) do_enable ;;
    rollback) do_rollback ;;
    *)
        printf 'GRAY_RESULT=FAIL reason=invalid_action action=%s\n' "$ACTION"
        exit 2
        ;;
esac
