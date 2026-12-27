#!/usr/bin/env python3
"""Sony Xperia XZ2 Compact (apollo) camera & 32-bit EGL/configstore porting."""

import re
import shutil
import struct
from pathlib import Path

from engine.fs_utils import copy_tree_merge


def _patch_sony_surface_alloc(so_path: Path, logger):
    """Patch android::Surface operator new size from 0x488 (LineageOS) to 0x590 (ColorOS libgui.so)."""
    if not so_path.exists() or so_path.is_symlink():
        return
    old_insn = bytes.fromhex("00918052")
    new_insn = bytes.fromhex("00b28052")
    data = so_path.read_bytes()
    if new_insn in data and old_insn not in data:
        return
    hits = data.count(old_insn)
    assert hits == 1, f"Expected 1 occurrence of 0x488 Surface alloc in {so_path.name}, found {hits}"
    so_path.write_bytes(data.replace(old_insn, new_insn, 1))
    logger.info(f"  [+] Patched Surface allocation size (0x488 -> 0x590) in {so_path.name}")


def _port_camera(sys_inner: Path, target_sys_inner: Path, logger):
    """Port Sony Camera (SemcCameraUI) if available, otherwise LineageOS Aperture camera, plus 32-bit EGL."""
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


