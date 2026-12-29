#!/usr/bin/env bash
# ColorOS 17 Unified Porting CLI Wrapper for Sony Xperia
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PATH="${SCRIPT_DIR}/bin:${PATH}"

DEVICE=""
STATUS_ONLY=0
ARGS=()

show_help() {
    echo "Usage: ./neva.sh --device <codename> [OPTIONS]"
    echo "  --device, -d <CODENAME>  Target device (poplar | apollo)"
    echo "  --list-devices           List supported device targets"
    echo "  --clean                  Wipe work/<device>/ and output/<device>/ and restart"
    echo "  --resume                 Resume from last checkpoint (default)"
    echo "  --status                 Show checkpoint status for --device"
    echo "  --img                    Build standalone boot.img, system.img, vendor.img (default)"
    echo "  --zip                    Build TWRP/Recovery flashable ZIP"
    echo "  --format <FMT>           img | zip"
    echo "  --step <STAGE>           extract_target | extract_donor | unpack_fs | patch | repack | patch_boot | package"
    echo "  --raw                    Keep unsparse system.img & vendor.img"
    echo "  --boot <PATH>            Override source boot.img (e.g. KernelSU boot image)"
    echo "  --help, -h               Show help"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --device|-d) DEVICE="$2"; ARGS+=("--device" "$2"); shift 2 ;;
        --list-devices) python3 "${SCRIPT_DIR}/port_engine.py" --list-devices; exit 0 ;;
        --clean) ARGS+=("--clean"); shift ;;
        --resume) shift ;;
        --status) STATUS_ONLY=1; shift ;;
        --img) ARGS+=("--format" "img"); shift ;;
        --zip) ARGS+=("--format" "zip"); shift ;;
        --format) ARGS+=("--format" "$2"); shift 2 ;;
        --step) ARGS+=("--step" "$2"); shift 2 ;;
        --raw) ARGS+=("--raw"); shift ;;
        --boot) ARGS+=("--boot" "$2"); shift 2 ;;
        --help|-h) show_help; exit 0 ;;
        *) echo "[-] Unknown option: $1"; show_help; exit 1 ;;
    esac
done

if [ -z "$DEVICE" ]; then
    echo "[-] Missing --device <codename>. Available:"
    python3 "${SCRIPT_DIR}/port_engine.py" --list-devices | sed 's/^/  - /'
    exit 1
fi

DEV_CFG="${SCRIPT_DIR}/devices/${DEVICE}/config.json"
DEV_INFO="${SCRIPT_DIR}/devices/${DEVICE}/neva_info.json"
CKPT="${SCRIPT_DIR}/work/${DEVICE}/.neva_checkpoint.json"

python3 -c "
import json, pathlib
cfg = json.loads(pathlib.Path('${DEV_CFG}').read_text()) if pathlib.Path('${DEV_CFG}').exists() else {}
td = cfg.get('target_device', {})
print('=' * 58)
print(f\" ColorOS 17 Porting Engine -> {td.get('name', '${DEVICE}')} ({td.get('codename', '${DEVICE}')})\")
print(f\" Donor: OnePlus Ace 3 (PJE110) | FS: {td.get('system_fs_type', 'ext4').upper()} | ISA: {td.get('isa_level', 'armv8.0')}\")
print('=' * 58)
" 2>/dev/null || true

if [ "$STATUS_ONLY" -eq 1 ]; then
    if [ -f "$DEV_INFO" ]; then
        python3 -c "
import json
d = json.load(open('${DEV_INFO}'))
print(f'\n[*] ROM: {d.get(\"rom_name\")} v{d.get(\"rom_version\")} ({d.get(\"build_type\")}) | Date: {d.get(\"build_date\")}')
" 2>/dev/null || true
    fi
    echo "[*] Checkpoint Status (${DEVICE}):"
    if [ -f "$CKPT" ]; then
        python3 -c "
import json
d = json.load(open('${CKPT}'))
for k, v in d.items():
    print(f'  - {k:<28}: {\"DONE\" if v.get(\"completed\") else \"PENDING\"}')
"
    else
        echo "  No previous run found."
    fi
    echo ""
    exit 0
fi

exec python3 "${SCRIPT_DIR}/port_engine.py" "${ARGS[@]}"
