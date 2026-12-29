#!/usr/bin/env python3
"""
Sony Xperia XZ2 Compact (apollo / sdm845) Compatibility Module (order=30)
Handles XZ2c-specific hardware, Linux 4.9 compat (Bionic MADV_WIPEONFORK, EROFS->EXT4 APEXes,
/system/xinit first-stage init, BPF/netbpfload, ashmem/memfd, Gralloc2, gpuservice, /metadata tmpfs),
SDM845 HWC 2.3 brightness normalization, raise-to-wake bridge, camera, and overlays.
Shared ColorOS 17 patches are applied beforehand by coloros_common (order=25).
"""

import os
import shutil
import struct
import zipfile
from pathlib import Path

from devices.apollo.modules.apollo_compat.apex_ext4 import _convert_erofs_apexes_to_ext4
from devices.apollo.modules.apollo_compat.linux49 import (
    _install_apollo_first_stage_init,
    _patch_bionic_madv_wipeonfork,
    _patch_gpuservice_ebpf,
    _patch_libcutils_ashmem,
    _patch_libhwui_memfd_seal,
    _patch_libhwui_statx,
    _patch_libprocessgroup_setup,
    _patch_libui_gralloc2,
    _patch_metadata_tmpfs,
    _port_apollo_bpf_stack,
)
from devices.apollo.modules.apollo_compat.overlays import (
    _install_apollo_boot_compat,
    _install_apollo_display_overlay,
    _install_apollo_systemui_overlay,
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
from engine.patch_utils import (
    dex_resolve,
    patch_jar_methods,
    resolve_sar_root,
    resolve_target_sys_inner,
)


def _patch_apollo_jars(sys_inner: Path, logger):
    """Apply XZ2c-specific JAR/DEX patches (HWC 2.3 brightness, ONE_SHOT sensor, SoundTriggerModule)."""
    # Normalize ColorOS 0..8191 perceptual OLED brightness to [0.016f, 1.0f] with gamma 2.0
    patch_jar_methods(
        sys_inner / "framework" / "oplus-services.jar",
        {
            ("Lcom/android/server/display/LocalDisplayDeviceExtImpl;", "getBacklightFromBrightness"): bytes.fromhex(
                "14000000803f"
                "2d010400"
                "3d011400"
                "140100f8ff45"
                "c914"
                "2d010400"
                "3d010300"
                "0104"
                "c844"
                "14006f12833c"
                "2e010400"
                "3b010300"
                "0104"
                "0f04"
            ),
        },
        logger,
    )

    patch_jar_methods(
        sys_inner / "framework" / "framework.jar",
        {
            ("Landroid/hardware/SystemSensorManager;", "registerListenerImpl"): (
                "replace",
                bytes.fromhex("0a06122733760a001a06"),
                bytes.fromhex("0a06127733760a001a06"),
            ),
            ("Landroid/hardware/SystemSensorManager;", "unregisterListenerImpl"): (
                "replace",
                bytes.fromhex("0a001221331003000e00"),
                bytes.fromhex("0a001271331003000e00"),
            ),
            ("Lcom/android/internal/security/VerityUtils;", "isFsVeritySupported"): bytes.fromhex("12000f00"),
            ("Lcom/android/internal/security/VerityUtils;", "setUpFsverity"): bytes.fromhex("0e00"),
        },
        logger,
    )

    patch_jar_methods(
        sys_inner / "framework" / "services.jar",
        {
            ("Lcom/android/server/soundtrigger_middleware/SoundTriggerModule;", "attachToHal"): (
                "replace",
                bytes.fromhex("0d001a028e5171308418210028de"),
                bytes.fromhex("0d002700000000000000000028de"),
            ),
        },
        logger,
    )


def _patch_raise_to_wake(sys_inner: Path, logger):
    """Port Raise to Wake to XZ2c by bridging Oplus pickup/tilt (0x1004b, 22) -> SOMC pickup_gesture (25)."""
    fw_jar = sys_inner / "framework" / "framework.jar"
    if fw_jar.exists():
        with zipfile.ZipFile(fw_jar, "r") as zf:
            if "classes2.dex" in zf.namelist():
                dex2 = zf.read("classes2.dex")
                t_map, m_map, _ = dex_resolve(
                    dex2,
                    types=("Ljava/util/ArrayList;", "Landroid/hardware/Sensor;"),
                    methods=(
                        ("Landroid/hardware/SensorManager;", "getFullSensorList", "()Ljava/util/List;"),
                        ("Ljava/util/ArrayList;", "<init>", "()V"),
                        ("Ljava/util/List;", "iterator", "()Ljava/util/Iterator;"),
                        ("Ljava/util/Iterator;", "hasNext", "()Z"),
                        ("Ljava/util/Iterator;", "next", "()Ljava/lang/Object;"),
                        ("Landroid/hardware/Sensor;", "getType", "()I"),
                        ("Ljava/util/List;", "add", "(Ljava/lang/Object;)Z"),
                        ("Ljava/util/Collections;", "unmodifiableList", "(Ljava/util/List;)Ljava/util/List;"),
                    ),
                )
                if all(v is not None for v in (*t_map.values(), *m_map.values())):
                    units = [
                        0x0014, 0x004b, 0x0001,
                        0x7032, 0x0004,
                        0x0013, 22,
                        0x7033, 0x0004,
                        0x0713, 25,
                        0x106e, m_map[("Landroid/hardware/SensorManager;", "getFullSensorList", "()Ljava/util/List;")], 0x0006,
                        0x000c,
                        0xf112,
                        0x1733, 0x0003,
                        0x0011,
                        0x0122, t_map["Ljava/util/ArrayList;"],
                        0x1070, m_map[("Ljava/util/ArrayList;", "<init>", "()V")], 0x0001,
                        0x1072, m_map[("Ljava/util/List;", "iterator", "()Ljava/util/Iterator;")], 0x0000,
                        0x020c,
                        0x1072, m_map[("Ljava/util/Iterator;", "hasNext", "()Z")], 0x0002,
                        0x030a,
                        0x0338, 0x0012,
                        0x1072, m_map[("Ljava/util/Iterator;", "next", "()Ljava/lang/Object;")], 0x0002,
                        0x030c,
                        0x031f, t_map["Landroid/hardware/Sensor;"],
                        0x106e, m_map[("Landroid/hardware/Sensor;", "getType", "()I")], 0x0003,
                        0x040a,
                        0x7433, 0x0005,
                        0x2072, m_map[("Ljava/util/List;", "add", "(Ljava/lang/Object;)Z")], 0x0031,
                        0xeb28,
                        0x1071, m_map[("Ljava/util/Collections;", "unmodifiableList", "(Ljava/util/List;)Ljava/util/List;")], 0x0001,
                        0x010c,
                        0x0111,
                    ]
                    units.extend([0x0000] * (66 - len(units)))
                    units.extend([0x000d, 0x0027, 0x0000])
                    code_fw = struct.pack(f"<{len(units)}H", *units)
                    patch_jar_methods(fw_jar, {("Landroid/hardware/SensorManager;", "getSensorList"): code_fw}, logger)
                else:
                    logger.warn("  [!] Missing DEX symbols in framework.jar for SensorManager.getSensorList; skipping raise-to-wake remap.")

    oplus_fw_jar = sys_inner / "framework" / "oplus-framework.jar"
    if oplus_fw_jar.exists():
        with zipfile.ZipFile(oplus_fw_jar, "r") as zf:
            if "classes.dex" in zf.namelist():
                dex1 = zf.read("classes.dex")
                _, m_map, f_map = dex_resolve(
                    dex1,
                    methods=(("Landroid/hardware/Sensor;", "getType", "()I"),),
                    fields=(("Landroid/hardware/SensorEvent;", "values", "[F"),),
                )
                if all(v is not None for v in (*m_map.values(), *f_map.values())):
                    units = [
                        0x0938, 0x0016,
                        0x0a38, 0x0014,
                        0x106e, m_map[("Landroid/hardware/Sensor;", "getType", "()I")], 0x0009,
                        0x000a,
                        0x0113, 25,
                        0x1033, 0x000c,
                        0xa054, f_map[("Landroid/hardware/SensorEvent;", "values", "[F")],
                        0x0038, 0x0008,
                        0x0121,
                        0x013d, 0x0005,
                        0x0112,
                        0x014b, 0x0100,
                        0x000e,
                    ]
                    units.extend([0x0000] * (0x8a - len(units)))
                    units.extend([0x000d, 0x000e])
                    code_ofw = struct.pack(f"<{len(units)}H", *units)
                    patch_jar_methods(
                        oplus_fw_jar,
                        {("Landroid/hardware/SystemSensorManagerExtImpl$StaticExtImpl;", "injectForSmartOrientation"): code_ofw},
                        logger,
                    )
                else:
                    logger.warn("  [!] Missing DEX symbols in oplus-framework.jar for injectForSmartOrientation; skipping.")




def apply(context):
    fs_dir = Path(context["fs_dir"])
    target_fs_dir = Path(context["target_fs_dir"])
    base_dir = Path(context["base_dir"])
    bin_dir = Path(context["bin_dir"])
    config = context.get("config", {})
    logger = context["logger"]

    target_dev = config.get("target_device", {})
    fs_type = target_dev.get("system_fs_type", "ext4").lower()
    isa_level = target_dev.get("isa_level", "armv8.2")

    sar_root = resolve_sar_root(fs_dir)
    sys_inner = sar_root / "system"
    target_sys_inner = resolve_target_sys_inner(target_fs_dir)
    target_vendor = target_fs_dir / "vendor"

    logger.info("Applying Sony Xperia XZ2 Compact (apollo / sdm845) compatibility layer...")

    # 1. ARMv8.2-A ISA audit
    audit_core_elfs(sys_inner, target_sys_inner, isa_level, "sdm845", logger)

    # 2. 32-bit Vendor HAL Bridge
    preserve_32bit_runtime(sys_inner, target_sys_inner, "apollo", logger)

    # 3. Root mountpoints (/persist, /cache -> /data/cache) & symlinks (/bt_firmware, /firmware)
    for dir_name in ("persist", "bt_firmware", "firmware"):
        p = sar_root / dir_name
        if p.is_symlink():
            p.unlink()
        elif p.is_dir() and dir_name in ("bt_firmware", "firmware"):
            shutil.rmtree(p, ignore_errors=True)
    (sar_root / "persist").mkdir(parents=True, exist_ok=True)
    cache_p = sar_root / "cache"
    if not cache_p.exists() and not cache_p.is_symlink():
        os.symlink("/data/cache", cache_p)
    for link_name, target in (("bt_firmware", "/vendor/bt_firmware"), ("firmware", "/vendor/firmware_mnt")):
        lp = sar_root / link_name
        if not lp.exists() and not lp.is_symlink():
            os.symlink(target, lp)

    # 3b. Linux 4.9 uprobestats APEX, netbpfload + BPF objects, bpfloader, & /system/etc/bpf
    if not _port_apollo_bpf_stack(sys_inner, target_sys_inner, bin_dir, logger):
        return False

    # 3c. Deduplicate APEX-provided libs and mark graphics services updatable
    cleanup_apex_dup_libs_and_services(sys_inner, logger)

    _patch_metadata_tmpfs(sys_inner, logger)
    _patch_libcutils_ashmem(sys_inner, logger)
    _patch_libhwui_memfd_seal(sys_inner, logger)
    _patch_libhwui_statx(sys_inner, logger)
    _patch_libprocessgroup_setup(sys_inner, logger)
    _patch_libui_gralloc2(sys_inner, logger)
    _patch_gpuservice_ebpf(sys_inner, logger)
    _patch_apollo_jars(sys_inner, logger)
    _patch_raise_to_wake(sys_inner, logger)

    # Virtual audio policy XML from donor odm
    relink_virtual_audio_policy(fs_dir, sar_root, sys_inner, logger)

    # 4. SELinux context cleanup & secilc check
    if not resolve_and_validate_selinux_cil(
        sys_inner, target_vendor, bin_dir, logger, default_vers="202404", strip_nlmsg_policycaps=True
    ):
        return False

    # 5. Boot compat, Camera, WebView, LatinIME, and Overlays
    _install_apollo_boot_compat(sys_inner, logger)
    port_sony_camera(sys_inner, target_sys_inner, logger, port_32bit_egl=True, fallback_aperture=True)
    port_lineage_webview_and_ime(sys_inner, target_sys_inner, logger)
    install_prebuilt_wallpapers(
        sar_root,
        sys_inner,
        Path(context.get("device_dir") or (base_dir / "devices" / "apollo")),
        logger,
        lwp_apk_name="XperiaLiquidXZ2.apk",
        default_lwp_component="com.codex.xz2wallpapers/com.codex.xz2wallpapers.VideoWallpaper$Black",
        default_static_hero="01_XperiaLiquid/xperia_liquid_black.jpg",
    )

    _install_apollo_display_overlay(sys_inner, base_dir, logger)
    _install_apollo_systemui_overlay(sys_inner, base_dir, logger)

    # 6. Linux 4.9 Bionic MADV_WIPEONFORK, EROFS -> EXT4 APEX conversion, & apollo first-stage init
    _patch_bionic_madv_wipeonfork(sys_inner, logger)
    if fs_type == "ext4":
        _convert_erofs_apexes_to_ext4(sys_inner, base_dir, bin_dir, logger)
    _install_apollo_first_stage_init(sar_root, sys_inner, target_sys_inner, logger)

    logger.success("XZ2 Compact (apollo) compatibility layer applied.")
    return True
