#!/usr/bin/env python3
"""
Sony Xperia XZ1 (poplar / msm8998) Compatibility Module (order=30)
Handles XZ1-specific hardware, Linux 4.19 BPF, ARMv8.0-A ISA audit, 32-bit runtime,
SELinux CIL validation, SemcCameraUI, poplar NFC, and display/SystemUI overlays.
Shared ColorOS 17 patches are applied beforehand by coloros_common (order=25).
"""

import os
import shutil
from pathlib import Path

from devices.poplar.modules.poplar_compat.linux419 import _port_poplar_bpf_stack
from devices.poplar.modules.poplar_compat.overlays import (
    _disable_unsupported_gestures,
    _install_poplar_boot_compat,
    _install_poplar_display_overlay,
    _install_poplar_systemui_overlay,
)
from engine.compat_utils import (
    audit_core_elfs,
    cleanup_apex_dup_libs_and_services,
    install_prebuilt_wallpapers,
    port_lineage_webview_and_ime,
    port_sony_camera,
    preserve_32bit_runtime,
    relink_virtual_audio_policy,
    resolve_and_validate_selinux_cil,
)
from engine.patch_utils import resolve_sar_root, resolve_target_sys_inner


def _ensure_sensor_features(sys_inner: Path, target_vendor: Path, logger):
    """Declare gyroscope and barometer features present in XZ1 hardware but omitted by LineageOS vendor."""
    perm_dir = sys_inner / "etc" / "permissions"
    perm_dir.mkdir(parents=True, exist_ok=True)
    vendor_perm_dir = target_vendor / "etc" / "permissions"
    for filename, feature in (
        ("android.hardware.sensor.gyroscope.xml", "android.hardware.sensor.gyroscope"),
        ("android.hardware.sensor.barometer.xml", "android.hardware.sensor.barometer"),
    ):
        dst = perm_dir / filename
        if (vendor_perm_dir / filename).exists() or dst.exists():
            continue
        dst.write_text(
            f'<?xml version="1.0" encoding="utf-8"?>\n'
            f'<permissions>\n'
            f'    <feature name="{feature}" />\n'
            f'</permissions>\n',
            encoding="utf-8",
        )
        dst.chmod(0o644)
        logger.info(f"  [+] Added missing sensor feature declaration: {filename}")


def _fix_nfc_compat(sys_inner: Path, target_sys_inner: Path, logger):
    """Remove OPLUS NxpGenExtn (causes Sony CXD224x hardware panic) and port poplar's libnfc-nci.conf."""
    removed = 0
    for rel in ("lib64/libnfc_vendor_extn.so", "lib/libnfc_vendor_extn.so"):
        so = sys_inner / rel
        if so.exists() or so.is_symlink():
            so.unlink(missing_ok=True)
            removed += 1
    if removed:
        logger.info(f"  [-] Removed {removed} incompatible libnfc_vendor_extn.so (NxpGenExtn)")

    src_conf = target_sys_inner / "product" / "etc" / "libnfc-nci.conf"
    if src_conf.exists():
        for dst_rel in ("product/etc/libnfc-nci.conf", "etc/libnfc-nci.conf"):
            dst = sys_inner / dst_rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_conf, dst)
            dst.chmod(0o644)
        logger.info("  [+] Ported poplar stock libnfc-nci.conf")


def apply(context):
    fs_dir = Path(context["fs_dir"])
    target_fs_dir = Path(context["target_fs_dir"])
    base_dir = Path(context["base_dir"])
    bin_dir = Path(context["bin_dir"])
    config = context.get("config", {})
    logger = context["logger"]

    sar_root = resolve_sar_root(fs_dir)
    sys_inner = sar_root / "system"
    target_sys_inner = resolve_target_sys_inner(target_fs_dir)
    target_vendor = target_fs_dir / "vendor"
    isa_level = config.get("target_device", {}).get("isa_level", "armv8.0")

    logger.info("Applying Sony Xperia XZ1 (poplar / msm8998) compatibility layer...")

    # 1. ARMv8.0-A ISA audit
    audit_core_elfs(sys_inner, target_sys_inner, isa_level, "msm8998", logger)

    # 2. 32-bit Vendor HAL Bridge
    preserve_32bit_runtime(sys_inner, target_sys_inner, "poplar", logger)

    # 3. Root mountpoints (/cache, /persist) & symlinks (/bt_firmware, /firmware)
    for dir_name in ("persist", "bt_firmware", "firmware", "cache"):
        p = sar_root / dir_name
        if p.is_symlink():
            p.unlink()
        elif p.is_dir() and dir_name in ("bt_firmware", "firmware"):
            shutil.rmtree(p, ignore_errors=True)
    for mnt_dir in ("cache", "persist"):
        (sar_root / mnt_dir).mkdir(parents=True, exist_ok=True)
    for link_name, target in (("bt_firmware", "/vendor/bt_firmware"), ("firmware", "/vendor/firmware")):
        lp = sar_root / link_name
        if not lp.exists() and not lp.is_symlink():
            os.symlink(target, lp)

    # 3b. Linux 4.19 uprobestats APEX, netbpfload + mainline BPF, bpfloader, & /system/etc/bpf
    if not _port_poplar_bpf_stack(sys_inner, target_sys_inner, bin_dir, logger):
        return False

    # 3c. Deduplicate APEX-provided libs and mark graphics services updatable
    cleanup_apex_dup_libs_and_services(sys_inner, logger)

    _disable_unsupported_gestures(sar_root, logger)

    # Virtual audio policy XML from donor odm
    relink_virtual_audio_policy(fs_dir, sar_root, sys_inner, logger)

    # 4. SELinux context cleanup & secilc check
    if not resolve_and_validate_selinux_cil(
        sys_inner, target_vendor, bin_dir, logger, default_vers="202604", strip_nlmsg_policycaps=False
    ):
        return False

    # 5. Boot compat, Sony Camera, WebView, LatinIME, NFC, and Overlays
    _install_poplar_boot_compat(sys_inner, logger)
    port_sony_camera(sys_inner, target_sys_inner, logger, port_32bit_egl=False, fallback_aperture=False)
    port_lineage_webview_and_ime(sys_inner, target_sys_inner, logger)
    install_prebuilt_wallpapers(
        sar_root,
        sys_inner,
        Path(context.get("device_dir") or (base_dir / "devices" / "poplar")),
        logger,
        lwp_apk_name="XperiaLoopsLWP.apk",
        default_lwp_component="com.sonymobile.xperiaxlivewallpaper2/com.sonymobile.xperiaxlivewallpaper2.XperiaXLiveWallpaperService",
        default_static_hero="01_XperiaLoops/xperia_loops_00_hero.jpg",
    )

    _fix_nfc_compat(sys_inner, target_sys_inner, logger)
    _ensure_sensor_features(sys_inner, target_vendor, logger)
    _install_poplar_display_overlay(sys_inner, base_dir, logger)
    _install_poplar_systemui_overlay(sys_inner, base_dir, logger)

    logger.success("XZ1 (poplar) compatibility layer applied.")
    return True
