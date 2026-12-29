#!/usr/bin/env python3
"""
Shared Xperia / ColorOS 17 compatibility helpers used by both poplar_compat and apollo_compat:
- Core ELF ISA auditing (CORE_ELF_PATHS)
- 32-bit Bionic runtime preservation for vendor HALs
- APEX-provided duplicate library cleanup & graphics service updatable marking
- Virtual audio policy XML relocation from donor odm
- Split SELinux CIL conflict resolution & secilc validation
- LineageOS WebView + LatinIME porting
- Sony Camera (SemcCameraUI) / Aperture porting + libgui Surface allocation patch
"""

import json
import os
import re
import shutil
import subprocess
import zipfile
from pathlib import Path

from engine.fs_utils import copy_tree_merge, patch_file_content
from engine.isa_check import audit_and_substitute
from engine.patch_utils import (
    drop_lines_containing,
    dt_needed_elf64,
    mark_service_updatable,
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


def audit_core_elfs(sys_inner: Path, target_sys_inner: Path, isa_level: str, soc_label: str, logger):
    """Audit core system ELFs against target ISA level and substitute incompatible ones."""
    if target_sys_inner.exists():
        logger.info(f"  [*] Auditing core ELFs for {isa_level} ({soc_label}) ISA compatibility...")
        sub, unres = audit_and_substitute(sys_inner, target_sys_inner, CORE_ELF_PATHS, logger, isa_level=isa_level)
        logger.info(f"  [*] ISA audit complete: {len(sub)} substituted, {len(unres)} unresolved")
    else:
        logger.warn(f"Target system dir not found at {target_sys_inner}; skipping ISA audit.")


def preserve_32bit_runtime(sys_inner: Path, target_sys_inner: Path, device_label: str, logger):
    """Preserve target 32-bit Bionic runtime when donor is 64-bit-only."""
    is_64bit_only_donor = not (sys_inner / "bin" / "app_process32").exists()
    has_target_32bit = (
        (target_sys_inner / "lib" / "bootstrap" / "libc.so").exists()
        or (target_sys_inner / "lib" / "libc.so").is_symlink()
    )
    if not (is_64bit_only_donor and has_target_32bit):
        return

    logger.info(f"  [*] Donor is 64-bit-only; preserving {device_label} 32-bit Bionic runtime for vendor HALs...")
    target_runtime_apex = target_sys_inner / "apex" / "com.android.runtime.apex"
    if target_runtime_apex.exists():
        shutil.copy2(target_runtime_apex, sys_inner / "apex" / "com.android.runtime.apex")
        logger.info(f"  [+] Ported {device_label} dual-arch (64+32-bit) com.android.runtime.apex")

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
    logger.info(f"  [+] Preserved {copied_32} 32-bit runtime libraries from {device_label} base")


def cleanup_apex_dup_libs_and_services(sys_inner: Path, logger):
    """Deduplicate APEX-provided libs, mark graphics services updatable, and drop libdolphin."""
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


def relink_virtual_audio_policy(fs_dir: Path, sar_root: Path, sys_inner: Path, logger):
    """Copy virtual_audio_policy_configuration.xml from donor odm into /system/mystic and relink."""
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


def resolve_and_validate_selinux_cil(
    sys_inner: Path,
    target_vendor: Path,
    bin_dir: Path,
    logger,
    default_vers: str = "202404",
    strip_nlmsg_policycaps: bool = False,
) -> bool:
    """Clean conflicting SELinux contexts, resolve split CIL conflicts, and validate with secilc."""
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

    if strip_nlmsg_policycaps:
        cil_unsupported = ["(nlmsg ", "(policycap netlink_xperm)", "(policycap functionfs_seclabel)"]
        for sc in (plat_cil, plat_debug_cil, sysext_cil, sysext_debug_cil, prod_cil):
            drop_lines_containing(sc, cil_unsupported)
        logger.info("  [+] Stripped Linux 6.13+ nlmsg xperms & unsupported policycaps from CIL files")

    secilc = bin_dir / "secilc"
    vendor_cil = target_vendor / "etc" / "selinux" / "vendor_sepolicy.cil"
    plat_pub_cil = target_vendor / "etc" / "selinux" / "plat_pub_versioned.cil"
    vers_file = target_vendor / "etc" / "selinux" / "plat_sepolicy_vers.txt"
    vers = vers_file.read_text(encoding="utf-8", errors="ignore").strip() if vers_file.exists() else default_vers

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

    return True


def port_lineage_webview_and_ime(sys_inner: Path, target_sys_inner: Path, logger):
    """Port LineageOS WebView and AOSP Keyboard (LatinIME) + JNI lib + RRO overlays."""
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


def patch_sony_surface_alloc(so_path: Path, logger):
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


def port_sony_camera(
    sys_inner: Path,
    target_sys_inner: Path,
    logger,
    port_32bit_egl: bool = False,
    fallback_aperture: bool = False,
):
    """Port Sony Camera (SemcCameraUI), Sony JARs/XMLs, and lib64 deps (optional 32-bit EGL & Aperture fallback)."""
    if port_32bit_egl:
        egl32_ported = 0
        for lib_name in (
            "libEGL.so",
            "android.hardware.configstore@1.0.so",
            "android.hardware.configstore@1.1.so",
            "android.hardware.configstore-utils.so",
        ):
            src_32 = target_sys_inner / "lib" / lib_name
            dst_32 = sys_inner / "lib" / lib_name
            if src_32.exists():
                dst_32.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src_32, dst_32)
                dst_32.chmod(0o644)
                egl32_ported += 1
        if egl32_ported:
            logger.info(f"  [+] Ported {egl32_ported} 32-bit EGL/configstore lib(s) for Sony camera HAL")

    semc_dir = target_sys_inner / "priv-app" / "SemcCameraUI-xxhdpi-release"
    if not semc_dir.exists():
        if fallback_aperture:
            ported_aperture = 0
            for rel in ("product/app/Aperture", "product/app/ApertureLensLauncher"):
                src = target_sys_inner / rel
                if src.exists():
                    dst = sys_inner / rel
                    shutil.rmtree(dst, ignore_errors=True)
                    shutil.copytree(src, dst, symlinks=True, ignore=shutil.ignore_patterns("oat"))
                    ported_aperture += 1
            if ported_aperture:
                logger.info(f"  [+] Ported LineageOS Aperture camera ({ported_aperture} app(s)) from target base")
            else:
                logger.warn("  [!] Neither SemcCameraUI nor Aperture found in target base; skipping camera port.")
        else:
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

    patch_sony_surface_alloc(dst_lib64 / "libimageprocessorjni.so", logger)
    patch_sony_surface_alloc(sys_inner / "priv-app" / "SemcCameraUI-xxhdpi-release" / "lib" / "arm64" / "libimageprocessorjni.so", logger)
    patch_sony_surface_alloc(dst_lib64 / "libcacao_client.so", logger)

    logger.info(f"  [+] Ported Sony Camera ({copied_apps} app(s), {ported_libs} native lib64 deps, Sony JARs & permissions)")


def integrate_xperia_wallpapers(
    sar_root: Path,
    sys_inner: Path,
    base_dir: Path,
    device_dir: Path,
    apk_filename: str,
    mode: str,
    logger,
) -> bool:
    """Extract Xperia Loops / Liquid wallpaper assets from stock APK into ColorOS decouping_wallpaper."""
    candidates = [
        base_dir / "input" / apk_filename,
        base_dir.parent / "input" / apk_filename,
        device_dir / "prebuilt" / apk_filename,
    ]
    src = next((c for c in candidates if c.exists()), None)
    if not src:
        logger.warn(f"  [!] Stock Xperia wallpaper APK not found ({apk_filename}); skipping {mode} wallpapers")
        return False

    # Remove legacy raw APK directories from /system/product/app/ (commit 90ac6a1)
    for legacy_name in ("XperiaLoopsLWP", "XperiaLiquidXZ2"):
        legacy_dir = sys_inner / "product" / "app" / legacy_name
        if legacy_dir.exists():
            shutil.rmtree(legacy_dir, ignore_errors=True)
            logger.info(f"  [-] Removed legacy raw wallpaper APK dir /system/product/app/{legacy_name}")

    decouping_dir = sar_root / "my_product" / "decouping_wallpaper"
    if not decouping_dir.exists():
        alt = sys_inner / "my_product" / "decouping_wallpaper"
        if alt.exists():
            decouping_dir = alt
    decouping_dir.mkdir(parents=True, exist_ok=True)
    group_root = decouping_dir / "common" / "wallpaper_group"
    group_root.mkdir(parents=True, exist_ok=True)

    wallpapers_cfg = []
    if mode == "loops":
        group_dir = group_root / "01_XperiaLoops"
        shutil.rmtree(group_dir, ignore_errors=True)
        group_dir.mkdir(parents=True, exist_ok=True)
        group_dir.chmod(0o755)
        asset_map = [
            ("res/drawable/somc_theme_banner.jpg", "xperia_loops_00_hero.jpg"),
            ("assets/13_Silver_Background.jpg", "xperia_loops_01_silver.jpg"),
            ("assets/26_Blue_Background.jpg", "xperia_loops_02_blue.jpg"),
            ("assets/27_Blue_Background.jpg", "xperia_loops_03_sky_blue.jpg"),
            ("assets/30_Black_Background.jpg", "xperia_loops_04_black.jpg"),
            ("assets/32_Gold_Background.jpg", "xperia_loops_05_gold.jpg"),
            ("assets/33_Pink_Background.jpg", "xperia_loops_06_pink.jpg"),
        ]
        with zipfile.ZipFile(src, "r") as zf:
            names = set(zf.namelist())
            for zip_entry, dst_name in asset_map:
                if zip_entry not in names:
                    logger.warn(f"  [!] Missing {zip_entry} in {src.name}")
                    continue
                dst = group_dir / dst_name
                dst.write_bytes(zf.read(zip_entry))
                dst.chmod(0o644)
                wallpapers_cfg.append({"thumbPath": f"./{dst_name}", "originPath": f"./{dst_name}"})

        cfg = {
            "group": "XperiaLoops",
            "title": "Xperia Loops",
            "version": 3,
            "wallpapers": wallpapers_cfg,
        }
        cfg_path = group_dir / "wallpaper_config.json"
        cfg_path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
        cfg_path.chmod(0o644)
        logger.info(
            f"  [+] Integrated {len(wallpapers_cfg)} Xperia Loops wallpapers -> "
            f"/my_product/decouping_wallpaper/common/wallpaper_group/01_XperiaLoops"
        )
    elif mode == "liquid":
        group_dir = group_root / "01_XperiaLiquid"
        shutil.rmtree(group_dir, ignore_errors=True)
        group_dir.mkdir(parents=True, exist_ok=True)
        group_dir.chmod(0o755)
        variants = ["black", "dark_green", "gold", "pink", "coral", "light_green", "white"]
        ffmpeg = shutil.which("ffmpeg")
        if not ffmpeg:
            logger.warn("  [!] ffmpeg not found; using preview thumbnails as fallback static frames")

        with zipfile.ZipFile(src, "r") as zf:
            names = set(zf.namelist())
            for v in variants:
                mp4_entry = f"assets/{v}.mp4"
                thumb_entry = f"res/drawable-nodpi-v4/preview_{v}.jpg"
                if mp4_entry not in names or thumb_entry not in names:
                    logger.warn(f"  [!] Missing {mp4_entry} or {thumb_entry} in {src.name}")
                    continue
                mp4_name = f"xperia_liquid_{v}.mp4"
                thumb_name = f"xperia_liquid_{v}_thumb.jpg"
                origin_name = f"xperia_liquid_{v}.jpg"

                mp4_dst = group_dir / mp4_name
                mp4_dst.write_bytes(zf.read(mp4_entry))
                mp4_dst.chmod(0o644)

                thumb_dst = group_dir / thumb_name
                thumb_dst.write_bytes(zf.read(thumb_entry))
                thumb_dst.chmod(0o644)

                origin_dst = group_dir / origin_name
                extracted = False
                if ffmpeg:
                    for seek in ("00:00:01.2", "0"):
                        res = subprocess.run(
                            [ffmpeg, "-y", "-loglevel", "error", "-ss", seek, "-i", str(mp4_dst), "-frames:v", "1", "-q:v", "2", str(origin_dst)],
                            stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE,
                        )
                        if res.returncode == 0 and origin_dst.exists() and origin_dst.stat().st_size > 0:
                            extracted = True
                            break
                if not extracted:
                    shutil.copy2(thumb_dst, origin_dst)
                origin_dst.chmod(0o644)

                wallpapers_cfg.append(
                    {
                        "thumbPath": f"./{thumb_name}",
                        "originPath": f"./{origin_name}",
                        "videoPath": f"./{mp4_name}",
                    }
                )

        cfg = {
            "group": "XperiaLiquid",
            "title": "Xperia Liquid",
            "version": 3,
            "wallpapers": wallpapers_cfg,
        }
        cfg_path = group_dir / "wallpaper_config.json"
        cfg_path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
        cfg_path.chmod(0o644)
        logger.info(
            f"  [+] Integrated {len(wallpapers_cfg)} Xperia Liquid live+static wallpapers -> "
            f"/my_product/decouping_wallpaper/common/wallpaper_group/01_XperiaLiquid"
        )
    else:
        logger.error(f"  [-] Unknown Xperia wallpaper mode: {mode}")
        return False

    # Bump <versionCode> in wallpaper_info.xml so CacheBuiltInStaticWallpaperDaoImpl refreshes
    info_xml = decouping_dir / "wallpaper_info.xml"
    if info_xml.exists():
        txt = info_xml.read_text(encoding="utf-8", errors="ignore")
        m = re.search(r"<versionCode>(\d+)</versionCode>", txt)
        if m and int(m.group(1)) <= 1300003:
            new_txt = re.sub(r"<versionCode>\d+</versionCode>", "<versionCode>1300004</versionCode>", txt, count=1)
            info_xml.write_text(new_txt, encoding="utf-8")
            info_xml.chmod(0o644)
            logger.info("  [+] Bumped wallpaper_info.xml versionCode -> 1300004")

    return bool(wallpapers_cfg)
