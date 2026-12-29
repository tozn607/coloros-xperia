#!/usr/bin/env python3
"""Poplar (XZ1) gesture disables, post-boot compatibility scripts, and static RRO overlays."""

from pathlib import Path

from engine.patch_utils import build_rro_overlay, strip_xml_features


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

# Tune MSM8998 schedutil for responsive UI bursts
for c in 0 4; do
    gov_dir="/sys/devices/system/cpu/cpu${c}/cpufreq/schedutil"
    [ -d "$gov_dir" ] || continue
    if [ "$c" = "0" ]; then
        echo 1171200 > "$gov_dir/hispeed_freq" 2>/dev/null || true
    else
        echo 1420800 > "$gov_dir/hispeed_freq" 2>/dev/null || true
    fi
    echo 80 > "$gov_dir/hispeed_load" 2>/dev/null || true
    [ -w "$gov_dir/iowait_boost_enable" ] && echo 1 > "$gov_dir/iowait_boost_enable" 2>/dev/null || true
    echo 40000 > "$gov_dir/down_rate_limit_us" 2>/dev/null || true
done

# Enable prefer_idle for UI/SurfaceFlinger groups on Linux 4.19 vendor_sched (matches apollo schedtune.prefer_idle=1)
echo 1 > /proc/vendor_sched/ta_prefer_idle 2>/dev/null || true
echo 1 > /proc/vendor_sched/fg_prefer_idle 2>/dev/null || true
echo 1 > /proc/vendor_sched/sf_prefer_idle 2>/dev/null || true

# Late clean-flash fixup for Quick Share QS tile and GMS no_frozen
/system/bin/sh /system/bin/neva_coloros_late.sh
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


def _install_poplar_display_overlay(sys_inner: Path, base_dir: Path, logger):
    """Build and install static RRO PoplarDisplayOverlay.apk (16dp rounded corners + auto-brightness debounce)."""
    dst_apk = sys_inner / "product" / "overlay" / "PoplarDisplayOverlay.apk"
    ok = build_rro_overlay(
        dst_apk,
        package_name="com.neva.poplar.display.overlay",
        target_package="android",
        resource_files={
            "dimens.xml": (
                '<?xml version="1.0" encoding="utf-8"?>\n'
                '<resources>\n'
                '    <dimen name="rounded_corner_radius">16dp</dimen>\n'
                '    <dimen name="rounded_corner_radius_top">16dp</dimen>\n'
                '    <dimen name="rounded_corner_radius_bottom">16dp</dimen>\n'
                '</resources>\n'
            ),
            "integers.xml": (
                '<?xml version="1.0" encoding="utf-8"?>\n'
                '<resources>\n'
                '    <integer name="config_autoBrightnessBrighteningLightDebounce">2000</integer>\n'
                '    <integer name="config_autoBrightnessDarkeningLightDebounce">4000</integer>\n'
                '</resources>\n'
            ),
            "strings.xml": (
                '<?xml version="1.0" encoding="utf-8"?>\n'
                '<resources>\n'
                '    <string name="default_wallpaper_component" translatable="false">'
                'com.sonymobile.xperiaxlivewallpaper2/com.sonymobile.xperiaxlivewallpaper2.XperiaXLiveWallpaperService'
                '</string>\n'
                '</resources>\n'
            ),
        },
        sys_inner=sys_inner,
        base_dir=base_dir,
        logger=logger,
    )
    if ok:
        logger.info("  [+] Built & installed /system/product/overlay/PoplarDisplayOverlay.apk (16dp corners + debounce)")


def _install_poplar_systemui_overlay(sys_inner: Path, base_dir: Path, logger):
    """Build and install static RRO PoplarSystemUIOverlay.apk to trim right-side status bar padding."""
    dst_apk = sys_inner / "product" / "overlay" / "PoplarSystemUIOverlay.apk"
    ok = build_rro_overlay(
        dst_apk,
        package_name="com.neva.poplar.systemui.overlay",
        target_package="com.android.systemui",
        resource_files={
            "dimens.xml": (
                '<?xml version="1.0" encoding="utf-8"?>\n'
                '<resources>\n'
                '    <dimen name="oplus_status_bar_padding_end">8dp</dimen>\n'
                '    <dimen name="oplus_status_bar_rounded_corner_distance_normal">8dp</dimen>\n'
                '</resources>\n'
            ),
        },
        sys_inner=sys_inner,
        base_dir=base_dir,
        logger=logger,
        extra_includes=[sys_inner / "system_ext" / "priv-app" / "SystemUI" / "SystemUI.apk"],
    )
    if ok:
        logger.info("  [+] Built & installed /system/product/overlay/PoplarSystemUIOverlay.apk (8dp right status bar padding)")
