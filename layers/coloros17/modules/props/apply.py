#!/usr/bin/env python3
"""
ColorOS-Xperia Props Module (order=40)
Injects device neva_info.json metadata, merged config.json build_prop_tweaks, ADB debug flags,
and 64-bit Zygote props (when donor is 64-bit-only) into system-side build.prop files.
"""

import json
import re
import time
from pathlib import Path
from engine.fs_utils import patch_file_content


def _upsert_props(pf: Path, pairs, label: str):
    with open(pf, "r", encoding="utf-8", errors="ignore") as f:
        content = f.read()

    to_append = []
    for key, val in pairs:
        pattern = rf"^{re.escape(key)}=.*$"
        if re.search(pattern, content, flags=re.MULTILINE):
            content = re.sub(pattern, f"{key}={val}", content, flags=re.MULTILINE)
        else:
            to_append.append(f"{key}={val}")

    if to_append:
        if content and not content.endswith("\n"):
            content += "\n"
        content += f"\n# {label} Properties\n" + "\n".join(to_append) + "\n"

    with open(pf, "w", encoding="utf-8") as f:
        f.write(content)


def apply(context):
    fs_dir = Path(context["fs_dir"])
    base_dir = Path(context["base_dir"])
    device_dir = Path(context.get("device_dir") or base_dir)
    config = context.get("config", {})
    logger = context["logger"]

    rom_name = config.get("rom_name", "ColorOS-Xperia")
    target_dev = config.get("target_device", {})
    logger.info(f"Applying {rom_name} build properties & ADB debug tweaks...")

    layer_dir = Path(context.get("layer_dir") or (base_dir / "layers" / "coloros17"))
    info_path = layer_dir / "neva_info.json"
    if not info_path.exists():
        info_path = device_dir / "neva_info.json"
    if not info_path.exists():
        info_path = base_dir / "neva_info.json"
    info = json.loads(info_path.read_text(encoding="utf-8")) if info_path.exists() else {}

    rom_version = info.get("rom_version", "17.0.1")
    build_date = info.get("build_date") or time.strftime("%Y%m%d")
    build_type = info.get("build_type", "Alpha")
    maintainer = info.get("maintainer", "tozn")
    device_codename = target_dev.get("codename") or info.get("device_codename") or "xperia"
    device_name = config.get("device_name") or target_dev.get("name") or info.get("device_name") or "Sony Xperia"
    timestamp = str(int(time.time()))

    neva_props = [
        ("ro.neva.version", rom_version),
        ("ro.neva.build_date", build_date),
        ("ro.neva.device", device_codename),
        ("ro.neva.device_name", device_name),
        ("ro.neva.maintainer", maintainer),
        ("ro.neva.build_type", build_type),
        ("ro.neva.timestamp", timestamp),
    ]

    tweak_pairs = []
    for line in config.get("build_prop_tweaks", []):
        s = line.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        k, v = s.split("=", 1)
        tweak_pairs.append((k.strip(), v.strip()))

    sys_inner = fs_dir / "system" / "system" / "system"
    if not sys_inner.exists():
        sys_inner = fs_dir / "system" / "system"
    if not (sys_inner / "bin" / "app_process32").exists():
        tweak_pairs.extend([
            ("ro.zygote", "zygote64"),
            ("ro.mediaserver.64b.enable", "true"),
            ("dalvik.vm.dex2oat64.enabled", "true"),
            ("ro.product.cpu.abilist", "arm64-v8a"),
            ("ro.product.cpu.abilist64", "arm64-v8a"),
            ("ro.product.cpu.abilist32", ""),
        ])

    in_place_rules = [
        (r"^persist\.sys\.usb\.config=.*$", "persist.sys.usb.config=adb,mtp"),
        (r"^ro\.adb\.secure=.*$", "ro.adb.secure=0"),
        (r"^ro\.secure=.*$", "ro.secure=0"),
        (r"^ro\.debuggable=.*$", "ro.debuggable=1"),
        (r"^traced\.relay_producer_port=.*\n?", ""),
    ]

    prop_files = sorted(set(
        list(fs_dir.glob("**/build.prop"))
        + list(fs_dir.glob("**/default.prop"))
        + list(fs_dir.glob("**/prop.default"))
    ))
    for pf in prop_files:
        if not pf.is_file() or any(p in pf.parts for p in ("vendor", "odm")):
            continue
        for pat, rep in in_place_rules:
            patch_file_content(pf, pat, rep)
        _upsert_props(pf, neva_props + tweak_pairs, rom_name)
        logger.info(f"  [-] Patched {pf.relative_to(fs_dir)}")

    plat_prop_ctx = sys_inner / "etc" / "selinux" / "plat_property_contexts"
    if plat_prop_ctx.exists():
        txt = plat_prop_ctx.read_text(encoding="utf-8", errors="ignore")
        if "ro.neva." not in txt:
            with open(plat_prop_ctx, "a", encoding="utf-8") as f:
                f.write(f"\n# {rom_name} properties\nro.neva.                 u:object_r:build_prop:s0 exact string\n")

    logger.success("Build properties patched.")
    return True
