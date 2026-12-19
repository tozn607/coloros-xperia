#!/usr/bin/env python3
"""
Sony Xperia XZ1 (poplar / msm8998) Compatibility Module (order=30)
Handles XZ1-specific hardware, Linux 4.19 BPF, ARMv8.0-A ISA audit, 32-bit runtime,
SELinux CIL validation, SemcCameraUI, poplar NFC, and display/SystemUI overlays.
Shared ColorOS 17 patches are applied beforehand by coloros_common (order=25).
"""

import os
import re
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path

from engine.extractors import unpack_image
from engine.fs_utils import copy_tree_merge, patch_file_content
from engine.isa_check import audit_and_substitute
from engine.patch_utils import (
    drop_lines_containing,
    dt_needed_elf64,
    find_build_tool,
    mark_service_updatable,
    resolve_sar_root,
    resolve_target_sys_inner,
    strip_xml_features,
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


def _disable_unsupported_gestures(sar_root: Path, logger):
    """Disable unsupported raise-to-wake and somatosensory gestures on XZ1."""
    for xml_rel, needles in (
        ("my_product/etc/permissions/oplus.feature.android.xml", ["oplus.software.wake_up_arouse_support"]),
    ):
        xml_path = sar_root / xml_rel
        if xml_path.exists() and strip_xml_features(xml_path, needles):
            logger.info(f"  [+] Stripped unsupported wake_up_arouse_support from {xml_rel}")

    feat_android_xml = sar_root / "my_product" / "etc" / "permissions" / "oplus.feature.android.xml"
    if feat_android_xml.exists():
        txt = feat_android_xml.read_text(encoding="utf-8", errors="ignore")
        feat = "oplus.software.wake_up_arouse_unsupport"
        if feat not in txt and "</oplus-config>" in txt:
            txt = txt.replace("</oplus-config>", f'    <oplus-feature name="{feat}" />\n</oplus-config>', 1)
            feat_android_xml.write_text(txt, encoding="utf-8")
            logger.info("  [+] Disabled raise-to-wake in oplus.feature.android.xml")

    app_feat_xml = sar_root / "my_product" / "etc" / "extension" / "com.oplus.app-features.xml"
    if app_feat_xml.exists():
        txt = app_feat_xml.read_text(encoding="utf-8", errors="ignore")
        if "com.oplus.gesture.hide_somatosensory_function" not in txt and "</extend_features>" in txt:
            txt = txt.replace(
                "</extend_features>",
                '\t<app_feature name="com.oplus.gesture.hide_somatosensory_function" />\n</extend_features>',
                1,
            )
            app_feat_xml.write_text(txt, encoding="utf-8")
            logger.info("  [+] Added com.oplus.gesture.hide_somatosensory_function to com.oplus.app-features.xml")


def _install_poplar_boot_compat(sys_inner: Path, logger):
    """Install XZ1 post-boot script (delegates to neva_coloros_boot.sh + density guard) and init rc."""
    bin_dir = sys_inner / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    boot_sh = bin_dir / "neva_poplar_boot.sh"
    boot_sh.write_text(
        """#!/system/bin/sh
/system/bin/sh /system/bin/neva_coloros_boot.sh

dens="$(/system/bin/settings get secure display_density_forced 2>/dev/null || echo "")"
if [ "$dens" = "408" ] || [ "$dens" = "395" ]; then
    /system/bin/settings delete secure display_density_forced 2>/dev/null || true
fi
""",
        encoding="utf-8",
    )
    boot_sh.chmod(0o755)

    init_dir = sys_inner / "etc" / "init"
    init_dir.mkdir(parents=True, exist_ok=True)
    rc_path = init_dir / "neva_poplar_compat.rc"
    rc_content = """# ColorOS-XZ1 post-boot compatibility helper
on post-fs
    setprop vendor.audio.hw.aac.encoder false
    setprop qcom.hw.aac.encoder false

on boot
    setprop vendor.audio.hw.aac.encoder false
    setprop qcom.hw.aac.encoder false

on property:sys.boot_completed=1
    start neva_poplar_compat

service neva_poplar_compat /system/bin/sh /system/bin/neva_poplar_boot.sh
    user root
    group root
    seclabel u:r:shell:s0
    disabled
    oneshot
"""
    rc_path.write_text(rc_content, encoding="utf-8")
    logger.info("  [+] Installed /system/etc/init/neva_poplar_compat.rc + /system/bin/neva_poplar_boot.sh")


def _patch_sony_surface_alloc(so_path: Path, logger):
    """Patch android::Surface operator new size from 0x488 (LineageOS) to 0x590 (ColorOS libgui.so)."""
    if not so_path.exists() or so_path.is_symlink():
        return
    old_insn = bytes.fromhex("00918052")  # mov w0, #0x488
    new_insn = bytes.fromhex("00b28052")  # mov w0, #0x590
    data = so_path.read_bytes()
    if new_insn in data and old_insn not in data:
        return
    hits = data.count(old_insn)
    assert hits == 1, f"Expected 1 occurrence of 0x488 Surface alloc in {so_path.name}, found {hits}"
    so_path.write_bytes(data.replace(old_insn, new_insn, 1))
    logger.info(f"  [+] Patched Surface allocation size (0x488 -> 0x590) in {so_path.name}")


def _port_sony_camera(sys_inner: Path, target_sys_inner: Path, logger):
    """Port Sony Camera (SemcCameraUI), CameraPanorama, permission APKs, Sony JARs, XMLs, and 64-bit libs."""
    semc_dir = target_sys_inner / "priv-app" / "SemcCameraUI-xxhdpi-release"
    if not semc_dir.exists():
        logger.warn("  [!] SemcCameraUI-xxhdpi-release not found in target base; skipping Sony Camera port.")
        return

    app_dirs = [
        "priv-app/SemcCameraUI-xxhdpi-release",
        "priv-app/CameraPanorama-release",
        "app/CameraAddonPermission-release",
        "app/CameraCommonPermission-release",
        "app/CameraExtensionPermission-release",
    ]
    copied_apps = 0
    for rel in app_dirs:
        src = target_sys_inner / rel
        if not src.exists():
            continue
        dst = sys_inner / rel
        shutil.rmtree(dst, ignore_errors=True)
        shutil.copytree(src, dst, symlinks=True, ignore=shutil.ignore_patterns("oat"))
        copied_apps += 1

    jars = [
        "framework/com.sony.device.jar",
        "framework/com.sonyericsson.idd_impl.jar",
        "framework/com.sonymobile.camera.addon.api.jar",
        "framework/com.sonymobile.getmore.api.jar",
        "framework/com.sonymobile.imageprocessor.bypasscamera.api.jar",
        "framework/com.sonymobile.securedatamanager_impl.jar",
        "framework/com.sonymobile.vibrationeffect_impl.jar",
    ]
    xmls = [
        "etc/permissions/com.sony.device.xml",
        "etc/permissions/com.sonyericsson.idd.xml",
        "etc/permissions/com.sonymobile.camera.addon.api.xml",
        "etc/permissions/com.sonymobile.getmore.api.xml",
        "etc/permissions/com.sonymobile.imageprocessor.bypasscamera.api.xml",
        "etc/permissions/com.sonymobile.securedatamanager.xml",
        "etc/permissions/com.sonymobile.vibrationeffect.xml",
        "etc/permissions/platform-com.sonyericsson.android.camera.xml",
        "etc/permissions/privapp-permissions-com.sonyericsson.android.camera.xml",
        "etc/permissions/privapp-permissions-com.sonyericsson.android.addoncamera.artfilter.xml",
        "etc/permissions/privapp-permissions-sony.xml",
        "etc/default-permissions/com.sonyericsson.android.camera.xml",
        "etc/default-permissions/com.sonyericsson.android.camera3d.xml",
    ]
    for rel in jars + xmls:
        src = target_sys_inner / rel
        if src.exists():
            dst = sys_inner / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
            dst.chmod(0o644)

    tgt_lib_dirs = [target_sys_inner / "lib64", target_sys_inner / "system_ext" / "lib64"]
    dst_lib64 = sys_inner / "lib64"
    dst_lib64.mkdir(parents=True, exist_ok=True)
    lib_dir = semc_dir / "lib" / "arm64"
    queue = [p.name for p in lib_dir.iterdir()] if lib_dir.exists() else []
    seen = set(queue)
    ported_libs = 0

    def _find_tgt_lib(lib_name: str):
        for d in tgt_lib_dirs:
            cand = d / lib_name
            if cand.exists():
                return cand
        return None

    while queue:
        name = queue.pop(0)
        src_so = _find_tgt_lib(name)
        if not src_so:
            continue
        dst_so = dst_lib64 / name
        if not dst_so.exists():
            shutil.copy2(src_so, dst_so)
            dst_so.chmod(0o644)
            ported_libs += 1
        for dep in dt_needed_elf64(src_so):
            if dep not in seen and _find_tgt_lib(dep):
                seen.add(dep)
                queue.append(dep)

    _patch_sony_surface_alloc(dst_lib64 / "libimageprocessorjni.so", logger)
    _patch_sony_surface_alloc(sys_inner / "priv-app" / "SemcCameraUI-xxhdpi-release" / "lib" / "arm64" / "libimageprocessorjni.so", logger)
    _patch_sony_surface_alloc(dst_lib64 / "libcacao_client.so", logger)

    logger.info(f"  [+] Ported Sony Camera ({copied_apps} app(s), {ported_libs} native lib64 deps, Sony JARs & permissions)")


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


def _install_poplar_display_overlay(sys_inner: Path, base_dir: Path, logger):
    """Build and install static RRO PoplarDisplayOverlay.apk (16dp rounded corners + auto-brightness debounce)."""
    aapt2 = find_build_tool("aapt2")
    apksigner = find_build_tool("apksigner")
    zipalign = find_build_tool("zipalign")
    fw_res = sys_inner / "framework" / "framework-res.apk"
    key_pk8 = base_dir / "security" / "aosp_platform.pk8"
    cert_pem = base_dir / "security" / "aosp_platform.x509.pem"
    if not (aapt2 and apksigner and fw_res.exists() and key_pk8.exists() and cert_pem.exists()):
        logger.warn("  [!] Missing build-tools/framework-res/keys for PoplarDisplayOverlay; skipping.")
        return

    with tempfile.TemporaryDirectory(prefix="poplar_rro_") as td:
        td_p = Path(td)
        res_dir = td_p / "res" / "values"
        res_dir.mkdir(parents=True, exist_ok=True)
        (td_p / "AndroidManifest.xml").write_text(
            '<?xml version="1.0" encoding="utf-8"?>\n'
            '<manifest xmlns:android="http://schemas.android.com/apk/res/android"\n'
            '    package="com.neva.poplar.display.overlay">\n'
            '    <application android:hasCode="false" />\n'
            '    <overlay android:targetPackage="android" android:isStatic="true" android:priority="100" />\n'
            '</manifest>\n',
            encoding="utf-8",
        )
        (res_dir / "dimens.xml").write_text(
            '<?xml version="1.0" encoding="utf-8"?>\n'
            '<resources>\n'
            '    <dimen name="rounded_corner_radius">16dp</dimen>\n'
            '    <dimen name="rounded_corner_radius_top">16dp</dimen>\n'
            '    <dimen name="rounded_corner_radius_bottom">16dp</dimen>\n'
            '</resources>\n',
            encoding="utf-8",
        )
        (res_dir / "integers.xml").write_text(
            '<?xml version="1.0" encoding="utf-8"?>\n'
            '<resources>\n'
            '    <integer name="config_autoBrightnessBrighteningLightDebounce">2000</integer>\n'
            '    <integer name="config_autoBrightnessDarkeningLightDebounce">4000</integer>\n'
            '</resources>\n',
            encoding="utf-8",
        )
        compiled_zip = td_p / "res.zip"
        unaligned_apk = td_p / "unaligned.apk"
        aligned_apk = td_p / "aligned.apk"
        subprocess.run(
            [str(aapt2), "compile", "--dir", str(td_p / "res"), "-o", str(compiled_zip)],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        subprocess.run(
            [
                str(aapt2), "link", "-I", str(fw_res),
                "--manifest", str(td_p / "AndroidManifest.xml"),
                "--min-sdk-version", "34", "--target-sdk-version", "37",
                "-o", str(unaligned_apk), str(compiled_zip),
            ],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        if zipalign:
            subprocess.run([str(zipalign), "-f", "4", str(unaligned_apk), str(aligned_apk)], check=True)
        else:
            shutil.copy2(unaligned_apk, aligned_apk)
        subprocess.run(
            [
                str(apksigner), "sign",
                "--key", str(key_pk8), "--cert", str(cert_pem),
                "--v1-signing-enabled", "true", "--v2-signing-enabled", "true",
                str(aligned_apk),
            ],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        dst_apk = sys_inner / "product" / "overlay" / "PoplarDisplayOverlay.apk"
        dst_apk.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(aligned_apk, dst_apk)
        dst_apk.chmod(0o644)
        logger.info("  [+] Built & installed /system/product/overlay/PoplarDisplayOverlay.apk (16dp corners + debounce)")


def _install_poplar_systemui_overlay(sys_inner: Path, base_dir: Path, logger):
    """Build and install static RRO PoplarSystemUIOverlay.apk to trim right-side status bar padding."""
    aapt2 = find_build_tool("aapt2")
    apksigner = find_build_tool("apksigner")
    zipalign = find_build_tool("zipalign")
    fw_res = sys_inner / "framework" / "framework-res.apk"
    sysui_apk = sys_inner / "system_ext" / "priv-app" / "SystemUI" / "SystemUI.apk"
    key_pk8 = base_dir / "security" / "aosp_platform.pk8"
    cert_pem = base_dir / "security" / "aosp_platform.x509.pem"
    if not (aapt2 and apksigner and fw_res.exists() and sysui_apk.exists() and key_pk8.exists() and cert_pem.exists()):
        logger.warn("  [!] Missing build-tools/SystemUI.apk/keys for PoplarSystemUIOverlay; skipping.")
        return

    with tempfile.TemporaryDirectory(prefix="poplar_sysui_rro_") as td:
        td_p = Path(td)
        res_dir = td_p / "res" / "values"
        res_dir.mkdir(parents=True, exist_ok=True)
        (td_p / "AndroidManifest.xml").write_text(
            '<?xml version="1.0" encoding="utf-8"?>\n'
            '<manifest xmlns:android="http://schemas.android.com/apk/res/android"\n'
            '    package="com.neva.poplar.systemui.overlay">\n'
            '    <application android:hasCode="false" />\n'
            '    <overlay android:targetPackage="com.android.systemui" android:isStatic="true" android:priority="100" />\n'
            '</manifest>\n',
            encoding="utf-8",
        )
        (res_dir / "dimens.xml").write_text(
            '<?xml version="1.0" encoding="utf-8"?>\n'
            '<resources>\n'
            '    <dimen name="oplus_status_bar_padding_end">8dp</dimen>\n'
            '    <dimen name="oplus_status_bar_rounded_corner_distance_normal">8dp</dimen>\n'
            '</resources>\n',
            encoding="utf-8",
        )
        compiled_zip = td_p / "res.zip"
        unaligned_apk = td_p / "unaligned.apk"
        aligned_apk = td_p / "aligned.apk"
        subprocess.run(
            [str(aapt2), "compile", "--dir", str(td_p / "res"), "-o", str(compiled_zip)],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        subprocess.run(
            [
                str(aapt2), "link", "-I", str(fw_res), "-I", str(sysui_apk),
                "--manifest", str(td_p / "AndroidManifest.xml"),
                "--min-sdk-version", "34", "--target-sdk-version", "37",
                "-o", str(unaligned_apk), str(compiled_zip),
            ],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        if zipalign:
            subprocess.run([str(zipalign), "-f", "4", str(unaligned_apk), str(aligned_apk)], check=True)
        else:
            shutil.copy2(unaligned_apk, aligned_apk)
        subprocess.run(
            [
                str(apksigner), "sign",
                "--key", str(key_pk8), "--cert", str(cert_pem),
                "--v1-signing-enabled", "true", "--v2-signing-enabled", "true",
                str(aligned_apk),
            ],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        dst_apk = sys_inner / "product" / "overlay" / "PoplarSystemUIOverlay.apk"
        dst_apk.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(aligned_apk, dst_apk)
        dst_apk.chmod(0o644)
        logger.info("  [+] Built & installed /system/product/overlay/PoplarSystemUIOverlay.apk (8dp right status bar padding)")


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
    if target_sys_inner.exists():
        logger.info(f"  [*] Auditing core ELFs for {isa_level} (msm8998) ISA compatibility...")
        sub, unres = audit_and_substitute(sys_inner, target_sys_inner, CORE_ELF_PATHS, logger, isa_level=isa_level)
        logger.info(f"  [*] ISA audit complete: {len(sub)} substituted, {len(unres)} unresolved")
    else:
        logger.warn(f"Target system dir not found at {target_sys_inner}; skipping ISA audit.")

    # 2. 32-bit Vendor HAL Bridge
    is_64bit_only_donor = not (sys_inner / "bin" / "app_process32").exists()
    has_poplar_32bit = (
        (target_sys_inner / "lib" / "bootstrap" / "libc.so").exists()
        or (target_sys_inner / "lib" / "libc.so").is_symlink()
    )
    if is_64bit_only_donor and has_poplar_32bit:
        logger.info("  [*] Donor is 64-bit-only; preserving poplar 32-bit Bionic runtime for vendor HALs...")
        poplar_runtime_apex = target_sys_inner / "apex" / "com.android.runtime.apex"
        if poplar_runtime_apex.exists():
            shutil.copy2(poplar_runtime_apex, sys_inner / "apex" / "com.android.runtime.apex")
            logger.info("  [+] Ported poplar dual-arch (64+32-bit) com.android.runtime.apex")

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
        logger.info(f"  [+] Preserved {copied_32} 32-bit runtime libraries from poplar base")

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
    apex_dir = sys_inner / "apex"
    poplar_uprobestats = target_sys_inner / "apex" / "com.android.uprobestats.capex"
    if poplar_uprobestats.exists():
        for old_ap in apex_dir.glob("com.*uprobestats*"):
            old_ap.unlink(missing_ok=True)
        with zipfile.ZipFile(poplar_uprobestats, "r") as z:
            if "original_apex" in z.namelist():
                dst_ap = apex_dir / "com.android.uprobestats.apex"
                dst_ap.write_bytes(z.read("original_apex"))
                dst_ap.chmod(0o644)
                logger.info("  [+] Ported poplar 4.19-compatible com.android.uprobestats.apex (uncompressed)")
            else:
                shutil.copy2(poplar_uprobestats, apex_dir / "com.android.uprobestats.capex")
                logger.info("  [+] Ported poplar 4.19-compatible com.android.uprobestats.capex")

    poplar_tethering = target_sys_inner / "apex" / "com.android.tethering.capex"
    if poplar_tethering.exists():
        with tempfile.TemporaryDirectory(prefix="poplar_teth_") as td:
            td_p = Path(td)
            with zipfile.ZipFile(poplar_tethering) as z:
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
                logger.info("  [+] Ported poplar 4.19-compatible /system/bin/netbpfload")

            src_bpf_mainline = unpacked / "etc" / "bpf" / "mainline"
            if src_bpf_mainline.exists():
                dst_bpf_teth = sys_inner / "etc" / "bpf_tethering"
                shutil.rmtree(dst_bpf_teth, ignore_errors=True)
                copy_tree_merge(src_bpf_mainline, dst_bpf_teth, overwrite=True)
                for obj in dst_bpf_teth.glob("*.o"):
                    obj.chmod(0o644)
                logger.info("  [+] Ported poplar 4.19-compatible /system/etc/bpf_tethering/*.o")

            src_netd_upd = unpacked / "lib64" / "libnetd_updatable.so"
            if src_netd_upd.exists():
                dst_netd_dir = sys_inner / "lib64" / "poplar_tethering"
                dst_netd_dir.mkdir(parents=True, exist_ok=True)
                dst_netd_upd = dst_netd_dir / "libnetd_updatable.so"
                shutil.copy2(src_netd_upd, dst_netd_upd)
                dst_netd_upd.chmod(0o644)
                logger.info("  [+] Ported poplar 4.19-compatible /system/lib64/poplar_tethering/libnetd_updatable.so")

        nbpf_rc = sys_inner / "etc" / "init" / "netbpfload.rc"
        if nbpf_rc.exists():
            rc_txt = nbpf_rc.read_text(encoding="utf-8", errors="ignore")
            if "netbpfload_poplar" not in rc_txt:
                if "    exec_start bpfloader" not in rc_txt:
                    logger.error("  [-] Expected '    exec_start bpfloader' in netbpfload.rc")
                    return False
                rc_txt = rc_txt.replace(
                    "    exec_start bpfloader",
                    "    mount none /system/etc/bpf_tethering /apex/com.android.tethering/etc/bpf/mainline bind\n"
                    "    mount none /system/lib64/poplar_tethering/libnetd_updatable.so /apex/com.android.tethering/lib64/libnetd_updatable.so bind\n"
                    "    exec_start netbpfload_poplar",
                    1,
                )
                if not rc_txt.endswith("\n"):
                    rc_txt += "\n"
                rc_txt += (
                    "\nservice netbpfload_poplar /system/bin/netbpfload\n"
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
                logger.info("  [+] Patched /system/etc/init/netbpfload.rc for netbpfload_poplar")

    poplar_bpfloader = target_sys_inner / "bin" / "bpfloader"
    if poplar_bpfloader.exists():
        shutil.copy2(poplar_bpfloader, sys_inner / "bin" / "bpfloader")
        (sys_inner / "bin" / "bpfloader").chmod(0o755)
        logger.info("  [+] Ported poplar 4.19-compatible /system/bin/bpfloader")

    poplar_bpf = target_sys_inner / "etc" / "bpf"
    if poplar_bpf.exists():
        dst_bpf = sys_inner / "etc" / "bpf"
        shutil.rmtree(dst_bpf, ignore_errors=True)
        copy_tree_merge(poplar_bpf, dst_bpf, overwrite=True)
        logger.info("  [+] Ported poplar 4.19-compatible /system/etc/bpf")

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

    _disable_unsupported_gestures(sar_root, logger)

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

    secilc = bin_dir / "secilc"
    plat_cil = sys_inner / "etc" / "selinux" / "plat_sepolicy.cil"
    plat_debug_cil = sys_inner / "system_ext" / "etc" / "selinux" / "plat_sepolicy_debug.cil"
    prod_cil = sys_inner / "product" / "etc" / "selinux" / "product_sepolicy.cil"
    vendor_cil = target_vendor / "etc" / "selinux" / "vendor_sepolicy.cil"
    plat_pub_cil = target_vendor / "etc" / "selinux" / "plat_pub_versioned.cil"
    vers_file = target_vendor / "etc" / "selinux" / "plat_sepolicy_vers.txt"
    vers = vers_file.read_text(encoding="utf-8", errors="ignore").strip() if vers_file.exists() else "202604"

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

    # 5. Boot compat, Sony Camera, WebView, LatinIME, NFC, and Overlays
    _install_poplar_boot_compat(sys_inner, logger)
    _port_sony_camera(sys_inner, target_sys_inner, logger)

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
        src_rro = target_sys_inner / "product" / "overlay" / "LatinIME__lineage_poplar__auto_generated_rro_product.apk"
        if src_rro.exists():
            dst_rro = sys_inner / "product" / "overlay" / src_rro.name
            dst_rro.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_rro, dst_rro)
            dst_rro.chmod(0o644)
        logger.info("  [+] Ported LineageOS AOSP Keyboard (LatinIME) -> /system/product/app/LatinIME")

    _fix_nfc_compat(sys_inner, target_sys_inner, logger)
    _install_poplar_display_overlay(sys_inner, base_dir, logger)
    _install_poplar_systemui_overlay(sys_inner, base_dir, logger)

    logger.success("XZ1 (poplar) compatibility layer applied.")
    return True
