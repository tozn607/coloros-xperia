#!/usr/bin/env python3
"""Apollo (XZ2c) post-boot compatibility scripts, /dev/stune rc, and static RRO overlays."""

from pathlib import Path

from engine.patch_utils import build_rro_overlay


def _install_apollo_boot_compat(sys_inner: Path, logger):
    """Install XZ2c post-boot script (delegates to neva_coloros_boot.sh + schedutil + NFC guard) and init rc."""
    bin_dir = sys_inner / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    boot_sh = bin_dir / "neva_apollo_boot.sh"
    boot_sh.write_text(
        """#!/system/bin/sh
/system/bin/sh /system/bin/neva_coloros_boot.sh

# Disable cgroup v2 cached_apps_freezer on Linux 4.9 (avoids cgroup.freeze ENOENT errors)
/system/bin/settings put global cached_apps_freezer disabled 2>/dev/null || true

dens="$(/system/bin/settings get secure display_density_forced 2>/dev/null || echo "")"
if [ "$dens" = "408" ] || [ "$dens" = "395" ]; then
    /system/bin/settings delete secure display_density_forced 2>/dev/null || true
fi

# Tune SDM845 schedutil for responsive UI bursts
for c in 0 4; do
    gov_dir="/sys/devices/system/cpu/cpu${c}/cpufreq/schedutil"
    [ -d "$gov_dir" ] || continue
    if [ "$c" = "0" ]; then
        echo 1132800 > "$gov_dir/hispeed_freq" 2>/dev/null || true
    else
        echo 1536000 > "$gov_dir/hispeed_freq" 2>/dev/null || true
    fi
    echo 80 > "$gov_dir/hispeed_load" 2>/dev/null || true
    echo 1 > "$gov_dir/iowait_boost_enable" 2>/dev/null || true
    echo 40000 > "$gov_dir/down_rate_limit_us" 2>/dev/null || true
done

# Guard against incompatible Docomo (SO-05K) NXP NFC HAL crash & 1Hz INfc/default storm (no-op on working global NFC)
if [ -x /vendor/bin/hw/android.hardware.nfc-service.nxp ]; then
    nfc_svc="$(getprop init.svc.vendor.nfc_hal_service 2>/dev/null || echo "")"
    if [ "$nfc_svc" != "running" ] || grep -ql "android.hardware.nfc-service.nxp" /data/tombstones/tombstone_* 2>/dev/null; then
        stop vendor.nfc_hal_service 2>/dev/null || true
        pm disable com.android.nfc 2>/dev/null || pm disable-user --user 0 com.android.nfc 2>/dev/null || true
        am force-stop com.android.nfc 2>/dev/null || true
        nfc_pid="$(pidof com.android.nfc 2>/dev/null || echo "")"
        [ -n "$nfc_pid" ] && kill -9 $nfc_pid 2>/dev/null || true
    fi
fi
""",
        encoding="utf-8",
    )
    boot_sh.chmod(0o755)

    empty_dir = sys_inner / "etc" / "apollo_empty"
    empty_dir.mkdir(parents=True, exist_ok=True)
    empty_dir.chmod(0o755)

    init_dir = sys_inner / "etc" / "init"
    init_dir.mkdir(parents=True, exist_ok=True)
    rc_path = init_dir / "neva_apollo_compat.rc"
    rc_content = """# ColorOS-XZ2C post-boot compatibility helper
on init
    # Restore /dev/stune cgroup hierarchy for LineageOS Power HAL (libperfmgr) on Linux 4.9
    # Note: Linux 4.9 schedtune allows 8 cgroups total (root + audio-app + 6 below)
    mkdir /dev/stune/foreground
    mkdir /dev/stune/background
    mkdir /dev/stune/top-app
    mkdir /dev/stune/rt
    mkdir /dev/stune/system-background
    mkdir /dev/stune/camera-daemon
    chown system system /dev/stune
    chown system system /dev/stune/foreground /dev/stune/background /dev/stune/top-app /dev/stune/rt /dev/stune/system-background /dev/stune/camera-daemon
    chown system system /dev/stune/tasks /dev/stune/cgroup.procs
    chown system system /dev/stune/foreground/tasks /dev/stune/background/tasks /dev/stune/top-app/tasks /dev/stune/rt/tasks /dev/stune/system-background/tasks /dev/stune/camera-daemon/tasks
    chown system system /dev/stune/foreground/cgroup.procs /dev/stune/background/cgroup.procs /dev/stune/top-app/cgroup.procs /dev/stune/rt/cgroup.procs /dev/stune/system-background/cgroup.procs /dev/stune/camera-daemon/cgroup.procs
    chmod 0664 /dev/stune/tasks /dev/stune/cgroup.procs
    chmod 0664 /dev/stune/foreground/tasks /dev/stune/background/tasks /dev/stune/top-app/tasks /dev/stune/rt/tasks /dev/stune/system-background/tasks /dev/stune/camera-daemon/tasks
    chmod 0664 /dev/stune/foreground/cgroup.procs /dev/stune/background/cgroup.procs /dev/stune/top-app/cgroup.procs /dev/stune/rt/cgroup.procs /dev/stune/system-background/cgroup.procs /dev/stune/camera-daemon/cgroup.procs
    chmod 0664 /dev/stune/foreground/schedtune.boost /dev/stune/background/schedtune.boost /dev/stune/top-app/schedtune.boost /dev/stune/rt/schedtune.boost /dev/stune/system-background/schedtune.boost /dev/stune/camera-daemon/schedtune.boost
    chmod 0664 /dev/stune/foreground/schedtune.prefer_idle /dev/stune/background/schedtune.prefer_idle /dev/stune/top-app/schedtune.prefer_idle /dev/stune/rt/schedtune.prefer_idle /dev/stune/system-background/schedtune.prefer_idle /dev/stune/camera-daemon/schedtune.prefer_idle
    chmod 0664 /dev/stune/foreground/schedtune.colocate /dev/stune/background/schedtune.colocate /dev/stune/top-app/schedtune.colocate /dev/stune/rt/schedtune.colocate /dev/stune/system-background/schedtune.colocate
    chmod 0664 /dev/stune/foreground/schedtune.sched_boost_no_override /dev/stune/top-app/schedtune.sched_boost_no_override
    write /dev/stune/foreground/schedtune.sched_boost_no_override 1
    write /dev/stune/top-app/schedtune.sched_boost_no_override 1
    write /dev/stune/schedtune.colocate 0
    write /dev/stune/background/schedtune.colocate 0
    write /dev/stune/system-background/schedtune.colocate 0
    write /dev/stune/foreground/schedtune.colocate 0
    write /dev/stune/top-app/schedtune.colocate 1
    write /dev/stune/foreground/schedtune.prefer_idle 1
    write /dev/stune/top-app/schedtune.boost 10
    write /dev/stune/top-app/schedtune.prefer_idle 1

on post-fs
    setprop vendor.audio.hw.aac.encoder false
    setprop qcom.hw.aac.encoder false
    # Mask LineageOS vendor phone-UID APKs whose platform cert collides with ColorOS TeleService/TelephonyProvider
    mount none /system/etc/apollo_empty /vendor/app/CneApp bind
    mount none /system/etc/apollo_empty /vendor/app/IWlanService bind

on boot
    setprop vendor.audio.hw.aac.encoder false
    setprop qcom.hw.aac.encoder false

on property:sys.boot_completed=1
    start neva_apollo_compat

service neva_apollo_compat /system/bin/sh /system/bin/neva_apollo_boot.sh
    user root
    group root
    seclabel u:r:shell:s0
    disabled
    oneshot
"""
    rc_path.write_text(rc_content, encoding="utf-8")
    logger.info("  [+] Installed /system/etc/init/neva_apollo_compat.rc + /system/bin/neva_apollo_boot.sh")




def _install_apollo_display_overlay(sys_inner: Path, base_dir: Path, logger):
    """Build and install static RRO ApolloDisplayOverlay.apk (16dp corners, debounce, XZ2c lux table)."""
    dst_apk = sys_inner / "product" / "overlay" / "ApolloDisplayOverlay.apk"
    ok = build_rro_overlay(
        dst_apk,
        package_name="com.neva.apollo.display.overlay",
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
            "arrays.xml": (
                '<?xml version="1.0" encoding="utf-8"?>\n'
                '<resources>\n'
                '    <integer-array name="config_autoBrightnessLevels">\n'
                '        <item>64</item>\n'
                '        <item>128</item>\n'
                '        <item>170</item>\n'
                '        <item>220</item>\n'
                '        <item>256</item>\n'
                '        <item>384</item>\n'
                '        <item>512</item>\n'
                '        <item>768</item>\n'
                '        <item>1024</item>\n'
                '        <item>1536</item>\n'
                '        <item>2048</item>\n'
                '        <item>4096</item>\n'
                '    </integer-array>\n'
                '    <integer-array name="config_autoBrightnessLcdBacklightValues">\n'
                '        <item>10</item>\n'
                '        <item>32</item>\n'
                '        <item>64</item>\n'
                '        <item>80</item>\n'
                '        <item>96</item>\n'
                '        <item>112</item>\n'
                '        <item>128</item>\n'
                '        <item>144</item>\n'
                '        <item>176</item>\n'
                '        <item>196</item>\n'
                '        <item>208</item>\n'
                '        <item>224</item>\n'
                '        <item>255</item>\n'
                '    </integer-array>\n'
                '</resources>\n'
            ),
        },
        sys_inner=sys_inner,
        base_dir=base_dir,
        logger=logger,
    )
    if ok:
        logger.info("  [+] Built & installed /system/product/overlay/ApolloDisplayOverlay.apk")


def _install_apollo_systemui_overlay(sys_inner: Path, base_dir: Path, logger):
    """Build and install static RRO ApolloSystemUIOverlay.apk to trim right-side status bar padding."""
    dst_apk = sys_inner / "product" / "overlay" / "ApolloSystemUIOverlay.apk"
    ok = build_rro_overlay(
        dst_apk,
        package_name="com.neva.apollo.systemui.overlay",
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
        logger.info("  [+] Built & installed /system/product/overlay/ApolloSystemUIOverlay.apk")


