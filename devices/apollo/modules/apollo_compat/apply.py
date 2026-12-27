#!/usr/bin/env python3
"""
Sony Xperia XZ2 Compact (apollo / sdm845) Compatibility Module (order=30)
Handles XZ2c-specific hardware, Linux 4.9 compat (Bionic MADV_WIPEONFORK, EROFS->EXT4 APEXes,
/system/xinit first-stage init, BPF/netbpfload, ashmem/memfd, Gralloc2, gpuservice, /metadata tmpfs),
SDM845 HWC 2.3 brightness normalization, raise-to-wake bridge, camera, and overlays.
Shared ColorOS 17 patches are applied beforehand by coloros_common (order=25).
"""

import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

_MOD_DIR = str(Path(__file__).resolve().parent)
if _MOD_DIR not in sys.path:
    sys.path.insert(0, _MOD_DIR)

from apex_ext4 import _convert_erofs_apexes_to_ext4
from camera import _port_camera
from engine.fs_utils import patch_file_content
from engine.isa_check import audit_and_substitute
from engine.patch_utils import (
    dex_resolve,
    drop_lines_containing,
    mark_service_updatable,
    patch_jar_methods,
    resolve_sar_root,
    resolve_target_sys_inner,
)
from linux49 import (
    _install_apollo_first_stage_init,
    _patch_bionic_madv_wipeonfork,
    _patch_gpuservice_ebpf,
    _patch_libcutils_ashmem,
    _patch_libhwui_memfd_seal,
    _patch_libprocessgroup_setup,
    _patch_libui_gralloc2,
    _patch_metadata_tmpfs,
    _patch_service_connectivity_jar,
)
from overlays import (
    _install_apollo_boot_compat,
    _install_apollo_display_overlay,
    _install_apollo_systemui_overlay,
)

CORE_ELF_PATHS = [
    "bin/linker64",
    "bin/bootstrap/linker64",
    "lib64/libc.so",
    "lib64/libm.so",
    "lib64/libdl.so",
    "lib64/bootstrap/libc.so",
    "lib64/bootstrap/libm.so",
    "lib64/bootstrap/libdl.so",
    "bin/init",
    "bin/hw/servicemanager",
    "bin/surfaceflinger",
    "bin/app_process64",
    "bin/audioserver",
    "bin/mediaserver",
    "bin/cameraserver",
    "bin/vold",
    "bin/keystore2",
    "bin/netd",
    "lib64/libbinder.so",
    "lib64/libgui.so",
    "lib64/libui.so",
    "lib64/libhwui.so",
    "lib64/libEGL.so",
    "lib64/libGLESv2.so",
    "lib64/libvulkan.so",
    "lib64/libmedia.so",
    "lib64/libstagefright.so",
    "lib64/libart.so",
]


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
            ("Lcom/android/server/hans/OplusTrafficStats;", "handleUpdateTrafficStats"): bytes.fromhex("0e00"),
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
    if target_sys_inner.exists():
        logger.info(f"  [*] Auditing core ELFs for {isa_level} (sdm845) ISA compatibility...")
        sub, unres = audit_and_substitute(sys_inner, target_sys_inner, CORE_ELF_PATHS, logger, isa_level=isa_level)
        logger.info(f"  [*] ISA audit complete: {len(sub)} substituted, {len(unres)} unresolved")
    else:
        logger.warn(f"Target system dir not found at {target_sys_inner}; skipping ISA audit.")

    # 2. 32-bit Vendor HAL Bridge
    is_64bit_only_donor = not (sys_inner / "bin" / "app_process32").exists()
    has_target_32bit = (
        (target_sys_inner / "lib" / "bootstrap" / "libc.so").exists()
        or (target_sys_inner / "lib" / "libc.so").is_symlink()
    )
    if is_64bit_only_donor and has_target_32bit:
        logger.info("  [*] Donor is 64-bit-only; preserving apollo 32-bit Bionic runtime for vendor HALs...")
        target_runtime_apex = target_sys_inner / "apex" / "com.android.runtime.apex"
        if target_runtime_apex.exists():
            shutil.copy2(target_runtime_apex, sys_inner / "apex" / "com.android.runtime.apex")
            logger.info("  [+] Ported apollo dual-arch (64+32-bit) com.android.runtime.apex")

        (sys_inner / "lib").mkdir(parents=True, exist_ok=True)
        (sys_inner / "lib" / "bootstrap").mkdir(parents=True, exist_ok=True)
        (sys_inner / "bin" / "bootstrap").mkdir(parents=True, exist_ok=True)
        for fn in ("linker", "linker_asan"):
            for sub_dir in (Path("bin"), Path("bin") / "bootstrap"):
                src_bin = target_sys_inner / sub_dir / fn
                dst_bin = sys_inner / sub_dir / fn
                if os.path.lexists(src_bin):
                    if os.path.lexists(dst_bin):
                        dst_bin.unlink()
                    shutil.copy2(src_bin, dst_bin, follow_symlinks=False)
                    if not dst_bin.is_symlink():
                        dst_bin.chmod(0o755)
        copied_32 = copy_tree_merge(target_sys_inner / "lib", sys_inner / "lib", overwrite=False)
        if (target_sys_inner / "system_ext" / "lib").exists():
            copied_32 += copy_tree_merge(
                target_sys_inner / "system_ext" / "lib",
                sys_inner / "system_ext" / "lib",
                overwrite=False,
            )
        logger.info(f"  [+] Preserved {copied_32} 32-bit runtime libraries from apollo base")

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
    apex_dir = sys_inner / "apex"
    target_uprobestats = target_sys_inner / "apex" / "com.android.uprobestats.capex"
    if target_uprobestats.exists():
        for old_ap in apex_dir.glob("com.*uprobestats*"):
            old_ap.unlink(missing_ok=True)
        with zipfile.ZipFile(target_uprobestats, "r") as z:
            if "original_apex" in z.namelist():
                dst_ap = apex_dir / "com.android.uprobestats.apex"
                dst_ap.write_bytes(z.read("original_apex"))
                dst_ap.chmod(0o644)
                logger.info("  [+] Ported apollo 4.9-compatible com.android.uprobestats.apex")
            else:
                shutil.copy2(target_uprobestats, apex_dir / "com.android.uprobestats.capex")
                logger.info("  [+] Ported apollo 4.9-compatible com.android.uprobestats.capex")
    else:
        logger.info("  [+] Keeping donor com.android.uprobestats.apex (uprobestatsbpfload/bpf will be stripped during EXT4 conversion)")

    target_tethering = target_sys_inner / "apex" / "com.android.tethering.capex"
    if target_tethering.exists():
        has_mainline_bpf = False
        with tempfile.TemporaryDirectory(prefix="apollo_teth_") as td:
            td_p = Path(td)
            with zipfile.ZipFile(target_tethering) as z:
                if "original_apex" in z.namelist():
                    orig = td_p / "orig.apex"
                    orig.write_bytes(z.read("original_apex"))
                    with zipfile.ZipFile(orig) as z2:
                        payload_bytes = z2.read("apex_payload.img")
                else:
                    payload_bytes = z.read("apex_payload.img")
            pay = td_p / "payload.img"
            pay.write_bytes(payload_bytes)
            unpacked = td_p / "unpacked"
            unpack_image(pay, unpacked, bin_dir)

            src_nbpf = unpacked / "bin" / "netbpfload"
            if src_nbpf.exists():
                dst_nbpf = sys_inner / "bin" / "netbpfload"
                shutil.copy2(src_nbpf, dst_nbpf)
                dst_nbpf.chmod(0o755)
                logger.info("  [+] Ported apollo 4.9-compatible /system/bin/netbpfload")

            src_bpf_mainline = unpacked / "etc" / "bpf" / "mainline"
            src_bpf_dir = unpacked / "etc" / "bpf"
            if src_bpf_mainline.exists():
                has_mainline_bpf = True
                dst_bpf_teth = sys_inner / "etc" / "bpf_tethering"
                shutil.rmtree(dst_bpf_teth, ignore_errors=True)
                copy_tree_merge(src_bpf_mainline, dst_bpf_teth, overwrite=True)
                for obj in dst_bpf_teth.glob("*.o"):
                    obj.chmod(0o644)
                logger.info("  [+] Ported apollo 4.9-compatible /system/etc/bpf_tethering/*.o (mainline)")
            elif src_bpf_dir.exists():
                dst_bpf_teth = sys_inner / "etc" / "bpf_tethering"
                shutil.rmtree(dst_bpf_teth, ignore_errors=True)
                copy_tree_merge(src_bpf_dir, dst_bpf_teth, overwrite=True)
                for obj in dst_bpf_teth.rglob("*.o"):
                    obj.chmod(0o644)
                logger.info("  [+] Ported apollo 4.9-compatible /system/etc/bpf_tethering/ (full etc/bpf)")

            src_netd_upd = unpacked / "lib64" / "libnetd_updatable.so"
            if src_netd_upd.exists():
                dst_netd_dir = sys_inner / "lib64" / "apollo_tethering"
                dst_netd_dir.mkdir(parents=True, exist_ok=True)
                dst_netd_upd = dst_netd_dir / "libnetd_updatable.so"
                upd_bytes = src_netd_upd.read_bytes()
                old_fmt = b"_ZN3fmt3v117vformatENS0_17basic_string_viewIcEENS0_17basic_format_argsINS0_7contextEEE\x00"
                new_fmt = b"_ZN3fmt3v127vformatENS0_17basic_string_viewIcEENS0_17basic_format_argsINS0_7contextEEE\x00"
                assert len(old_fmt) == len(new_fmt)
                if old_fmt in upd_bytes:
                    upd_bytes = upd_bytes.replace(old_fmt, new_fmt)
                    dst_netd_upd.write_bytes(upd_bytes)
                    dst_netd_upd.chmod(0o644)
                    logger.info("  [+] Ported apollo 4.9-compatible /system/lib64/apollo_tethering/libnetd_updatable.so (fmt::v11 -> v12)")
                elif new_fmt in upd_bytes:
                    dst_netd_upd.write_bytes(upd_bytes)
                    dst_netd_upd.chmod(0o644)
                    logger.info("  [+] Ported apollo 4.9-compatible /system/lib64/apollo_tethering/libnetd_updatable.so")
                else:
                    raise RuntimeError("Expected fmt::v11::vformat symbol in apollo libnetd_updatable.so")

        nbpf_rc = sys_inner / "etc" / "init" / "netbpfload.rc"
        if nbpf_rc.exists():
            rc_txt = nbpf_rc.read_text(encoding="utf-8", errors="ignore")
            if "netbpfload_apollo" not in rc_txt:
                if "    exec_start bpfloader" not in rc_txt:
                    logger.error("  [-] Expected '    exec_start bpfloader' in netbpfload.rc")
                    return False
                bpf_mount_target = "/apex/com.android.tethering/etc/bpf/mainline" if has_mainline_bpf else "/apex/com.android.tethering/etc/bpf"
                rc_txt = rc_txt.replace(
                    "    exec_start bpfloader",
                    "    mount none /system/bin/netbpfload /apex/com.android.tethering/bin/netbpfload bind\n"
                    f"    mount none /system/etc/bpf_tethering {bpf_mount_target} bind\n"
                    "    mount none /system/lib64/apollo_tethering/libnetd_updatable.so /apex/com.android.tethering/lib64/libnetd_updatable.so bind\n"
                    "    exec_start netbpfload_apollo",
                    1,
                )
                if not rc_txt.endswith("\n"):
                    rc_txt += "\n"
                rc_txt += (
                    "\nservice netbpfload_apollo /system/bin/netbpfload\n"
                    "    disabled\n"
                    "    capabilities CHOWN SYS_ADMIN NET_ADMIN SYSLOG\n"
                    "    group root graphics network_stack net_admin net_bw_acct net_bw_stats net_raw system\n"
                    "    user root\n"
                    "    seclabel u:r:bpfloader:s0\n"
                    "    file /dev/kmsg w\n"
                    "    rlimit memlock 1073741824 1073741824\n"
                    "    oneshot\n"
                    "    updatable\n"
                    "    reboot_on_failure reboot,bpfloader-failed\n"
                )
                nbpf_rc.write_text(rc_txt, encoding="utf-8")
                logger.info(f"  [+] Patched /system/etc/init/netbpfload.rc for netbpfload_apollo ({bpf_mount_target})")

    target_bpfloader = target_sys_inner / "bin" / "bpfloader"
    if target_bpfloader.exists():
        shutil.copy2(target_bpfloader, sys_inner / "bin" / "bpfloader")
        (sys_inner / "bin" / "bpfloader").chmod(0o755)
        logger.info("  [+] Ported apollo 4.9-compatible /system/bin/bpfloader")

    target_bpf = target_sys_inner / "etc" / "bpf"
    if target_bpf.exists():
        dst_bpf = sys_inner / "etc" / "bpf"
        shutil.rmtree(dst_bpf, ignore_errors=True)
        copy_tree_merge(target_bpf, dst_bpf, overwrite=True)
        logger.info("  [+] Ported apollo 4.9-compatible /system/etc/bpf")

    # 3c. Deduplicate APEX-provided libs and mark graphics services updatable
    for dup_lib in (
        "libstatssocket.so",
        "libstatspull.so",
        "libcom.android.tethering.connectivity_native.so",
    ):
        (sys_inner / "lib64" / dup_lib).unlink(missing_ok=True)

    mark_service_updatable(sys_inner / "etc" / "init" / "surfaceflinger.rc", {"surfaceflinger"}, logger)
    mark_service_updatable(sys_inner / "etc" / "init" / "bootanim.rc", {"bootanim", "rbootanim"}, logger)

    for dp in (sys_inner / "lib64" / "libdolphin.so", sys_inner / "system_ext" / "lib64" / "libdolphin.so"):
        if dp.exists():
            dp.unlink()

    _patch_metadata_tmpfs(sys_inner, logger)
    _patch_libcutils_ashmem(sys_inner, logger)
    _patch_libhwui_memfd_seal(sys_inner, logger)
    _patch_libprocessgroup_setup(sys_inner, logger)
    _patch_libui_gralloc2(sys_inner, logger)
    _patch_gpuservice_ebpf(sys_inner, logger)
    _patch_apollo_jars(sys_inner, logger)
    _patch_raise_to_wake(sys_inner, logger)

    # Virtual audio policy XML from donor odm
    odm_dir = fs_dir / "odm" / "odm" if (fs_dir / "odm" / "odm").is_dir() else fs_dir / "odm"
    odm_audio = odm_dir / "etc" / "virtual_audio_policy_configuration.xml"
    my_prod_audio = sar_root / "my_product" / "etc" / "audio_policy_configuration.xml"
    if odm_audio.exists() and my_prod_audio.exists():
        mystic_dir = sys_inner / "mystic"
        mystic_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(odm_audio, mystic_dir / "virtual_audio_policy_configuration.xml")
        patch_file_content(
            my_prod_audio,
            r"/odm/etc/virtual_audio_policy_configuration\.xml",
            "/system/mystic/virtual_audio_policy_configuration.xml",
        )
        logger.info("  [+] Copied & relinked virtual_audio_policy_configuration.xml")

    # 4. SELinux context cleanup & secilc check
    selinux_clean = [
        "ro.opengles.version",
        "sys.usb.configfs",
        "sys.usb.controller",
        "sys.usb.config",
        "ro.build.fingerprint",
        "opengles.version",
        "actionable_compatible_property.enabled",
        "ab_ota_partitions",
        "postinstall.fstab",
    ]
    for ctx_file in (
        sys_inner / "etc" / "selinux" / "plat_property_contexts",
        sys_inner / "etc" / "selinux" / "plat_file_contexts",
        sys_inner / "system_ext" / "etc" / "selinux" / "system_ext_property_contexts",
        sys_inner / "product" / "etc" / "selinux" / "product_property_contexts",
    ):
        drop_lines_containing(ctx_file, selinux_clean)

    plat_fc = sys_inner / "etc" / "selinux" / "plat_file_contexts"
    patch_file_content(plat_fc, r"u:object_r:logcat_exec:s0", "u:object_r:logd_exec:s0")
    patch_file_content(plat_fc, r"bpfloader_platform_exec", "bpfloader_exec")

    sysext_cil = sys_inner / "system_ext" / "etc" / "selinux" / "system_ext_sepolicy.cil"
    sysext_debug_cil = sys_inner / "system_ext" / "etc" / "selinux" / "system_ext_sepolicy_debug.cil"
    drop_lines_containing(sysext_cil, ["genfscon"])
    drop_lines_containing(sysext_debug_cil, ["genfscon"])

    plat_cil = sys_inner / "etc" / "selinux" / "plat_sepolicy.cil"
    plat_debug_cil = sys_inner / "system_ext" / "etc" / "selinux" / "plat_sepolicy_debug.cil"
    prod_cil = sys_inner / "product" / "etc" / "selinux" / "product_sepolicy.cil"

    cil_unsupported = ["(nlmsg ", "(policycap netlink_xperm)", "(policycap functionfs_seclabel)"]
    for sc in (plat_cil, plat_debug_cil, sysext_cil, sysext_debug_cil, prod_cil):
        drop_lines_containing(sc, cil_unsupported)
    logger.info("  [+] Stripped Linux 6.13+ nlmsg xperms & unsupported policycaps from CIL files")

    secilc = bin_dir / "secilc"
    vendor_cil = target_vendor / "etc" / "selinux" / "vendor_sepolicy.cil"
    plat_pub_cil = target_vendor / "etc" / "selinux" / "plat_pub_versioned.cil"
    vers_file = target_vendor / "etc" / "selinux" / "plat_sepolicy_vers.txt"
    vers = vers_file.read_text(encoding="utf-8", errors="ignore").strip() if vers_file.exists() else "202404"

    sys_map = sys_inner / "etc" / "selinux" / "mapping" / f"{vers}.cil"
    se_map = sys_inner / "system_ext" / "etc" / "selinux" / "mapping" / f"{vers}.cil"
    prod_map = sys_inner / "product" / "etc" / "selinux" / "mapping" / f"{vers}.cil"

    if vendor_cil.exists():
        vendor_types = set()
        vendor_attrs = set()
        for vc in (vendor_cil, plat_pub_cil):
            if not vc.exists():
                continue
            for ln in vc.read_text(encoding="utf-8", errors="ignore").splitlines():
                mt = re.match(r"^\s*\(type\s+([^\s\)]+)\)", ln)
                if mt:
                    vendor_types.add(mt.group(1))
                ma = re.match(r"^\s*\(typeattribute\s+([^\s\)]+)\)", ln)
                if ma:
                    vendor_attrs.add(ma.group(1))

        sys_cils = [plat_cil, plat_debug_cil, sysext_cil, sysext_debug_cil, prod_cil]
        conflicts = set()
        for sc in sys_cils:
            if not sc.exists():
                continue
            for ln in sc.read_text(encoding="utf-8", errors="ignore").splitlines():
                mt = re.match(r"^\s*\(type\s+([^\s\)]+)\)", ln)
                if mt and mt.group(1) in vendor_attrs:
                    conflicts.add(mt.group(1))
                ma = re.match(r"^\s*\(typeattribute\s+([^\s\)]+)\)", ln)
                if ma and ma.group(1) in vendor_types:
                    conflicts.add(ma.group(1))

        if conflicts:
            logger.info(f"  [*] Resolving {len(conflicts)} split SELinux CIL conflict(s): {', '.join(sorted(conflicts))}")
            for target_cil in sys_cils + [sys_map, se_map, prod_map]:
                drop_lines_containing(target_cil, list(conflicts))

    if secilc.exists() and plat_cil.exists() and vendor_cil.exists():
        def _run_secilc(label, plat_f, se_f):
            inputs = [p for p in (plat_f, sys_map, se_f, se_map, prod_cil, prod_map, plat_pub_cil, vendor_cil) if p.exists()]
            res = subprocess.run(
                [str(secilc), "-m", "-M", "true", "-G", "-N", "-c", "30", "-o", "/dev/null", "-f", "/dev/null"] + [str(p) for p in inputs],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            if res.returncode != 0:
                err_lines = (res.stderr or res.stdout or "").splitlines()[:8]
                logger.error(f"  [-] SELinux CIL ({label}) compilation FAILED:\n      " + "\n      ".join(err_lines))
                return False
            logger.success(f"  [+] SELinux CIL ({label}) compiled cleanly!")
            return True

        if not _run_secilc("release", plat_cil, sysext_cil):
            return False
        if plat_debug_cil.exists() and sysext_debug_cil.exists():
            if not _run_secilc("debug", plat_debug_cil, sysext_debug_cil):
                return False

    # 5. Boot compat, Camera, WebView, LatinIME, and Overlays
    _install_apollo_boot_compat(sys_inner, logger)
    _port_camera(sys_inner, target_sys_inner, logger)

    src_webview = target_sys_inner / "product" / "app" / "webview" / "webview.apk"
    if src_webview.exists():
        dst_webview_dir = sys_inner / "product" / "app" / "webview"
        dst_webview_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src_webview, dst_webview_dir / "webview.apk")
        (dst_webview_dir / "webview.apk").chmod(0o644)
        logger.info("  [+] Ported LineageOS com.android.webview -> /system/product/app/webview/webview.apk")

    src_latinime = target_sys_inner / "product" / "app" / "LatinIME"
    if src_latinime.is_dir():
        dst_latinime = sys_inner / "product" / "app" / "LatinIME"
        shutil.rmtree(dst_latinime, ignore_errors=True)
        shutil.copytree(src_latinime, dst_latinime, symlinks=True, ignore=shutil.ignore_patterns("oat"))
        src_jni = target_sys_inner / "product" / "lib64" / "libjni_latinime.so"
        if src_jni.exists():
            dst_jni = sys_inner / "product" / "lib64" / "libjni_latinime.so"
            dst_jni.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_jni, dst_jni)
            dst_jni.chmod(0o644)
        for src_rro in (target_sys_inner / "product" / "overlay").glob("LatinIME__*__auto_generated_rro_product.apk"):
            dst_rro = sys_inner / "product" / "overlay" / src_rro.name
            dst_rro.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_rro, dst_rro)
            dst_rro.chmod(0o644)
        logger.info("  [+] Ported LineageOS AOSP Keyboard (LatinIME) -> /system/product/app/LatinIME")

    _install_apollo_display_overlay(sys_inner, base_dir, logger)
    _install_apollo_systemui_overlay(sys_inner, base_dir, logger)

    # 6. Linux 4.9 Bionic MADV_WIPEONFORK, EROFS -> EXT4 APEX conversion, & apollo first-stage init
    _patch_bionic_madv_wipeonfork(sys_inner, logger)
    if fs_type == "ext4":
        _convert_erofs_apexes_to_ext4(sys_inner, base_dir, bin_dir, logger)
    _install_apollo_first_stage_init(sar_root, sys_inner, target_sys_inner, logger)

    logger.success("XZ2 Compact (apollo) compatibility layer applied.")
    return True
