#!/usr/bin/env python3
"""
Automated ADB live verification suite for ColorOS 17 Sony Xperia ports (poplar, apollo).

Suites covered:
  1. Boot & Stability: build date, provisioning, FindMyPhone, init services, crash buffer,
     tombstones, kernel panics/oops, IThermal/default VINTF poll spam.
  2. CPU / Thermal / Scheduler: 8/8 online & unisolated CPUs, taskset pinning, apollo
     core_ctl & thermal-engine early hotplug, WALT/schedtune, poplar vendor_sched.
  3. Graphics / Blur / Clock / AOT: Core UI dexopt status, SurfaceFlinger 60Hz tuning,
     flagship blur enabled, Red '1' clock default OFF.
  4. Connectivity & Radios: Wi-Fi STA, Bluetooth toggle/MAC/0-crash, SoftAP/netd BPF,
     Cellular RIL/baseband, GNSS/GPS, NFC.
  5. Hardware HALs & Peripherals: Camera HAL, Sensors, Fingerprint HIDL, Audio/OMX,
     Vibrator, Backlight/Night Display, DRM daemons, WebView, Screencap, KernelSU.
  6. Apps, Wallpapers & Settings: Native ColorOS Xperia wallpaper group & legacy APK
     removal, stock app launches, Camera launch, Settings intents, post-test crash check.

Usage:
  ./test_device.py                       # Test all connected devices (full suite)
  ./test_device.py --quick               # Read-only fast checks (no toggles/launches)
  ./test_device.py --device apollo       # Filter by codename (poplar | apollo)
  ./test_device.py --serial BH906T4HD1   # Target a specific ADB serial
  ./test_device.py --json report.json    # Save structured JSON report
"""

import argparse
import json
import re
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import List, Optional, Tuple


DEVICE_META = {
    "poplar": {
        "wp_group_dir": "/my_product/decouping_wallpaper/common/wallpaper_group/01_XperiaLoops",
        "wp_expected_count": 7,
        "wp_has_video": False,
        "lwp_pkg": "com.sonymobile.xperiaxlivewallpaper2",
        "lwp_component": "com.sonymobile.xperiaxlivewallpaper2/com.sonymobile.xperiaxlivewallpaper2.XperiaXLiveWallpaperService",
        "camera_pkg": "com.sonyericsson.android.camera",
        "nfc_expected": "on",
    },
    "apollo": {
        "wp_group_dir": "/my_product/decouping_wallpaper/common/wallpaper_group/01_XperiaLiquid",
        "wp_expected_count": 7,
        "wp_has_video": True,
        "lwp_pkg": "com.codex.xz2wallpapers",
        "lwp_component": "com.codex.xz2wallpapers/com.codex.xz2wallpapers.VideoWallpaper$Black",
        "camera_pkg": "org.lineageos.aperture",
        "nfc_expected": "disabled",
    },
}

CORE_SPEED_PKGS = [
    "com.android.systemui",
    "com.android.launcher",
    "com.android.settings",
    "com.android.inputmethod.latin",
    "com.oplus.gesture",
    "com.oplus.exsystemservice",
]

CORE_PROFILE_PKGS = [
    "com.android.vending",
    "com.google.android.gms",
]

STOCK_APPS = [
    "com.coloros.gallery3d",
    "com.coloros.filemanager",
    "com.coloros.soundrecorder",
    "com.coloros.alarmclock",
    "com.coloros.calculator",
    "com.coloros.note",
    "com.coloros.weather2",
    "com.coloros.compass2",
    "com.android.contacts",
    "com.android.mms",
    "com.coloros.calendar",
    "com.heytap.themestore",
    "com.android.vending",
    "com.android.settings",
]

SETTINGS_INTENTS = [
    "android.settings.DEVICE_INFO_SETTINGS",
    "android.settings.DISPLAY_SETTINGS",
    "android.settings.SOUND_SETTINGS",
    "android.settings.BATTERY_SAVER_SETTINGS",
    "android.settings.SECURITY_SETTINGS",
    "android.settings.WIFI_SETTINGS",
    "android.settings.BLUETOOTH_SETTINGS",
    "android.settings.LOCATION_SOURCE_SETTINGS",
    "android.settings.BIOMETRIC_ENROLL",
    "android.settings.APPLICATION_SETTINGS",
    "android.settings.PRIVACY_SETTINGS",
    "android.settings.ACCESSIBILITY_SETTINGS",
]

GREEN = "\033[92m"
YELLOW = "\033[93m"
RED = "\033[91m"
CYAN = "\033[96m"
BOLD = "\033[1m"
RESET = "\033[0m"


@dataclass
class CheckResult:
    suite: str
    name: str
    status: str  # PASS | WARN | FAIL
    detail: str


class DeviceRunner:
    def __init__(self, serial: str, codename: str, quick: bool = False):
        self.serial = serial
        self.codename = codename
        self.quick = quick
        self.results: List[CheckResult] = []
        self.meta = DEVICE_META.get(codename, {})

    def adb(self, *args: str, timeout: int = 30) -> Tuple[int, str]:
        cmd = ["adb", "-s", self.serial, *args]
        try:
            proc = subprocess.run(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                errors="replace",
                timeout=timeout,
            )
            return proc.returncode, (proc.stdout or "").strip()
        except subprocess.TimeoutExpired:
            return 124, f"TIMEOUT after {timeout}s"

    def sh(self, script: str, timeout: int = 30) -> Tuple[int, str]:
        return self.adb("shell", script, timeout=timeout)

    def record(self, suite: str, name: str, status: str, detail: str = ""):
        self.results.append(CheckResult(suite=suite, name=name, status=status, detail=detail))
        color = GREEN if status == "PASS" else (YELLOW if status == "WARN" else RED)
        suffix = f" - {detail}" if detail else ""
        print(f"  [{color}{status:4s}{RESET}] {name}{suffix}")

    def section(self, title: str):
        print(f"\n{BOLD}{CYAN}--- {title} ---{RESET}")

    def run_all(self) -> List[CheckResult]:
        print(f"\n{BOLD}============================================================{RESET}")
        print(f"{BOLD} Testing {self.codename} ({self.serial}) [{'QUICK' if self.quick else 'FULL'}]{RESET}")
        print(f"{BOLD}============================================================{RESET}")

        self.test_boot_and_stability()
        self.test_cpu_thermal_scheduler()
        self.test_graphics_blur_clock_aot()
        self.test_connectivity()
        self.test_hals_and_peripherals()
        if not self.quick:
            self.test_apps_lwp_and_settings()
        else:
            self.test_lwp_installed_only()
        return self.results

    # 1. Boot & Stability
    def test_boot_and_stability(self):
        suite = "Boot & Stability"
        self.section(suite)

        _, info = self.sh(
            'echo "build=$(getprop ro.neva.build_date)"; '
            'echo "setup=$(settings get secure user_setup_complete)"; '
            'echo "prov=$(settings get global device_provisioned)"; '
            'echo "findmy=$(pm path com.oplus.findmyphone 2>/dev/null; ls /my_stock/priv-app/FindMyPhone* 2>/dev/null | head -n 1)"'
        )
        kv = dict(line.split("=", 1) for line in info.splitlines() if "=" in line)
        bdate = kv.get("build", "")
        setup_ok = kv.get("setup") == "1" and kv.get("prov") == "1"
        self.record(suite, "Build & provisioning", "PASS" if (bdate and setup_ok) else "FAIL", f"build_date={bdate}, setup={kv.get('setup')}, provisioned={kv.get('prov')}")

        findmy = kv.get("findmy", "")
        self.record(suite, "FindMyPhone present (OplusBootReg)", "PASS" if findmy else "FAIL", findmy or "missing")

        _, rest = self.sh('getprop | grep "init.svc\\." | grep -vE ": \\[(running|stopped)\\]$"')
        self.record(suite, "No restarting init services", "PASS" if not rest else "FAIL", rest.replace("\n", "; ") if rest else "all running/stopped")

        _, crash = self.sh("logcat -d -b crash")
        crash_lines = [l for l in crash.splitlines() if l.strip() and not l.startswith("--------- beginning")]
        self.record(suite, "Empty crash buffer", "PASS" if not crash_lines else "FAIL", f"{len(crash_lines)} line(s)" if crash_lines else "0 crashes")

        _, tomb = self.sh("ls -la /data/tombstones/ 2>/dev/null | grep -E 'tombstone_[0-9]+$' | grep -v '2025-'")
        self.record(suite, "No new tombstones", "PASS" if not tomb else "WARN", tomb.replace("\n", "; ") if tomb else "clean (legacy 2025 ignored)")

        _, panics = self.sh('dmesg | grep -vE "avc:  denied" | grep -iE "kernel panic|(^|[^a-zA-Z])(BUG|Oops):|Unable to handle kernel"')
        self.record(suite, "No kernel panics/oops", "PASS" if not panics else "FAIL", panics.splitlines()[0][:100] if panics else "clean")

        _, itherm = self.sh('dmesg | grep -c "android.hardware.thermal.IThermal/default"')
        cnt = int(itherm) if itherm.isdigit() else 0
        self.record(
            suite,
            "IThermal/default VINTF poll spam",
            "PASS" if cnt == 0 else "WARN",
            "0 hits" if cnt == 0 else f"{cnt} dmesg hits (expected 0 after rebuilding with libandroid_servers.so patch)",
        )

    # 2. CPU, Hotplug, Thermal & Scheduler
    def test_cpu_thermal_scheduler(self):
        suite = "CPU / Thermal / Scheduler"
        self.section(suite)

        _, out = self.sh(
            'echo "nproc=$(nproc)"; '
            'echo "online=$(cat /sys/devices/system/cpu/online)"; '
            'echo "isolated=$(cat /sys/devices/system/cpu/isolated 2>/dev/null)"; '
            'iso_bad=""; pin_bad=""; '
            'for c in 0 1 2 3 4 5 6 7; do '
            '  iso=$(cat /sys/devices/system/cpu/cpu$c/isolate 2>/dev/null || echo 0); '
            '  [ "$iso" != "0" ] && iso_bad="$iso_bad cpu$c=$iso"; '
            '  mask=$(printf "%x" $((1 << c))); '
            '  taskset "$mask" true 2>/dev/null || pin_bad="$pin_bad cpu$c"; '
            'done; '
            'echo "iso_bad=$iso_bad"; echo "pin_bad=$pin_bad"'
        )
        kv = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
        cpu_ok = kv.get("nproc") == "8" and kv.get("online") == "0-7" and not kv.get("iso_bad") and not kv.get("pin_bad")
        self.record(
            suite,
            "8/8 CPUs online, unisolated & pinnable",
            "PASS" if cpu_ok else "FAIL",
            f"nproc={kv.get('nproc')} online={kv.get('online')} iso_bad={kv.get('iso_bad') or 'none'} pin_bad={kv.get('pin_bad') or 'none'}",
        )

        if self.codename == "apollo":
            _, cc = self.sh(
                '[ -d /sys/devices/system/cpu/cpu4/core_ctl ] && '
                'echo "en=$(cat /sys/devices/system/cpu/cpu4/core_ctl/enable) min=$(cat /sys/devices/system/cpu/cpu4/core_ctl/min_cpus) act=$(cat /sys/devices/system/cpu/cpu4/core_ctl/active_cpus)"'
            )
            cc_ok = "en=0" in cc and "min=4" in cc
            self.record(suite, "apollo core_ctl disabled", "PASS" if cc_ok else "FAIL", cc or "missing")

            _, th = self.sh('grep -A 8 "\\[msm-therm-adc_0\\.DEFAULT\\]" /vendor/etc/thermal-engine.conf 2>/dev/null | grep "action_info" | head -n 1')
            # Check all 8 threshold tuples have +0+0+0+0+ for hotplug_4..7
            hotplug_on = re.findall(r"\+[01]\+[01]\+[01]\+[01]\+710000000", th)
            all_zero = len(hotplug_on) == 8 and all(x == "+0+0+0+0+710000000" for x in hotplug_on)
            self.record(suite, "apollo thermal-engine early hotplug=0", "PASS" if all_zero else "FAIL", f"{len(hotplug_on)} tuples checked" if th else "missing config")

            _, walt = self.sh(
                'echo "up=$(cat /proc/sys/kernel/sched_upmigrate 2>/dev/null) down=$(cat /proc/sys/kernel/sched_downmigrate 2>/dev/null) '
                'ta=$(cat /dev/stune/top-app/schedtune.boost 2>/dev/null) fg=$(cat /dev/stune/foreground/schedtune.boost 2>/dev/null)"'
            )
            self.record(suite, "apollo WALT & schedtune", "PASS" if "up=65" in walt and "down=45" in walt else "WARN", walt)
        elif self.codename == "poplar":
            _, vs = self.sh(
                'echo "ta=$(cat /proc/vendor_sched/ta_prefer_idle 2>/dev/null) '
                'fg=$(cat /proc/vendor_sched/fg_prefer_idle 2>/dev/null) '
                'sf=$(cat /proc/vendor_sched/sf_prefer_idle 2>/dev/null)"'
            )
            ok = all(tok in vs for tok in ("ta=true", "fg=true", "sf=true")) or all(tok in vs for tok in ("ta=1", "fg=1", "sf=1"))
            self.record(suite, "poplar vendor_sched prefer_idle", "PASS" if ok else "WARN", vs)

    # 3. Graphics, Blur, Clock & AOT
    def test_graphics_blur_clock_aot(self):
        suite = "Graphics / Blur / Clock / AOT"
        self.section(suite)

        _, marker = self.sh("([ -f /data/neva/.core_dexopt_stamp ] || [ -f /data/neva/.core_dexopt_v1 ]) && echo yes || echo no")
        bad_speed = []
        for pkg in CORE_SPEED_PKGS:
            _, st = self.sh(f'pm dump "{pkg}" 2>/dev/null | grep -m1 "status="')
            if "status=speed" not in st:
                bad_speed.append(f"{pkg}({st.strip()})")
        for pkg in CORE_PROFILE_PKGS:
            _, st = self.sh(f'pm dump "{pkg}" 2>/dev/null | grep -m1 "status="')
            if "status=speed" not in st:
                bad_speed.append(f"{pkg}({st.strip()})")
        self.record(
            suite,
            "Core UI AOT (neva_core_dexopt)",
            "PASS" if (marker == "yes" and not bad_speed) else "WARN",
            f"marker={marker}" + (f", pending={', '.join(bad_speed)}" if bad_speed else ", all speed/speed-profile"),
        )

        _, props = self.sh(
            'echo "adpf=$(getprop debug.sf.enable_adpf_cpu_hint)"; '
            'echo "trace=$(getprop debug.sf.oplus_display_trace.enable)"; '
            'echo "late_sf=$(getprop debug.sf.late.sf.duration)"; '
            'echo "late_app=$(getprop debug.sf.late.app.duration)"; '
            'echo "gauss=$(getprop debug.systemui.gaussblur_level)"; '
            'echo "mat_sys=$(settings get system system_material_blur_enable)"; '
            'echo "red_one=$(settings get system oneplus_red_one_enable)"'
        )
        kv = dict(line.split("=", 1) for line in props.splitlines() if "=" in line)
        sf_ok = kv.get("adpf") == "0" and kv.get("trace") == "0" and kv.get("late_sf") == "5000000" and kv.get("late_app") == "10500000"
        self.record(suite, "SurfaceFlinger 60Hz tuning", "PASS" if sf_ok else "WARN", f"adpf={kv.get('adpf')} trace={kv.get('trace')} late_sf={kv.get('late_sf')} late_app={kv.get('late_app')}")

        blur_ok = kv.get("mat_sys") == "1" and kv.get("gauss") in ("", "-1")
        self.record(suite, "Flagship blur enabled", "PASS" if blur_ok else "WARN", f"gauss={kv.get('gauss') or 'unset'} system_material_blur_enable={kv.get('mat_sys')}")

        red_val = kv.get("red_one")
        self.record(suite, "Red '1' clock default OFF", "PASS" if red_val == "0" else "WARN", f"oneplus_red_one_enable={red_val}")

    # 4. Connectivity & Radios
    def test_connectivity(self):
        suite = "Connectivity & Radios"
        self.section(suite)

        _, wifi = self.sh('dumpsys wifi | grep -E "Wi-Fi is|mWifiInfo" | head -n 2')
        wifi_on = "Wi-Fi is enabled" in wifi
        self.record(suite, "Wi-Fi STA", "PASS" if wifi_on else "WARN", "enabled" if wifi_on else "disabled")

        if not self.quick:
            _, orig_bt = self.sh("settings get global bluetooth_on")
            self.sh("logcat -c && cmd bluetooth_manager enable && sleep 3.5")
            _, bt_out = self.sh('dumpsys bluetooth_manager | grep -E "State:|Address:|crashed" | head -n 5')
            bt_ok = "State:         ON" in bt_out and "Bluetooth crashed 0 times" in bt_out
            mac_line = next((l.strip() for l in bt_out.splitlines() if "Address:" in l), "")
            self.record(suite, "Bluetooth enable/MAC/0-crash", "PASS" if bt_ok else "FAIL", mac_line or bt_out.replace("\n", "; "))
            if orig_bt.strip() == "0":
                self.sh("cmd bluetooth_manager disable && sleep 1.5")

            # Test SoftAP (temporarily disable Wi-Fi STA on apollo to test standalone AP cleanly)
            orig_wifi_on = wifi_on
            if self.codename == "apollo" and orig_wifi_on:
                self.sh("cmd wifi set-wifi-enabled disabled && sleep 2")
            self.sh('logcat -c && cmd wifi start-softap "NevaTestAP" wpa2 "12345678" -b 2')
            time.sleep(3.5)
            _, ap_ifaces = self.sh('ip -o addr show | grep -E "wlan[12]|ap|softap" | awk "{print \\$2,\\$4}"')
            _, ap_errs = self.sh('logcat -d | grep -v "adbd" | grep -E "tetherpost_counters|prog_tethering_stats|iptablesRestoreFunction add v[46].*return -1"')
            self.sh("cmd wifi stop-softap")
            if self.codename == "apollo" and orig_wifi_on:
                self.sh("cmd wifi set-wifi-enabled enabled && sleep 2")

            if ap_errs:
                self.record(suite, "Wi-Fi Hotspot / SoftAP + netd BPF", "WARN", "netd tetherpost_counters iptables error (rebuild with netd patch)")
            elif ap_ifaces:
                self.record(suite, "Wi-Fi Hotspot / SoftAP", "PASS", ap_ifaces.replace("\n", ", "))
            else:
                self.record(suite, "Wi-Fi Hotspot / SoftAP", "FAIL", "no AP interface brought up")

        _, ril = self.sh('echo "ril=$(getprop gsm.version.ril-impl) bb=$(getprop gsm.version.baseband) sim=$(getprop gsm.sim.state)"')
        self.record(suite, "Cellular RIL / Baseband", "PASS" if "bb=" in ril and "bb= " not in ril else "FAIL", ril)

        _, gnss = self.sh('dumpsys location | grep -m1 "gps provider:"')
        self.record(suite, "GNSS / GPS provider", "PASS" if gnss else "FAIL", "active" if gnss else "missing")

        _, nfc = self.sh('dumpsys nfc 2>&1 | grep -m1 -E "mState=|Can\'t find"')
        exp = self.meta.get("nfc_expected")
        if exp == "on":
            self.record(suite, "NFC", "PASS" if "mState=on" in nfc else "WARN", nfc or "unknown")
        elif exp == "disabled":
            self.record(suite, "NFC (Docomo disabled)", "PASS" if "Can't find" in nfc else "WARN", nfc or "unexpectedly active")

    # 5. Hardware HALs & Peripherals
    def test_hals_and_peripherals(self):
        suite = "Hardware HALs & Peripherals"
        self.section(suite)

        _, cam = self.sh('dumpsys media.camera | grep -E "Number of camera devices|Has a flash unit: true" | head -n 4')
        self.record(suite, "Camera HAL", "PASS" if "Number of camera devices: 2" in cam else "FAIL", cam.replace("\n", "; "))

        _, sens = self.sh('dumpsys sensorservice 2>/dev/null | grep -m1 "Total " | grep -v "Broken pipe"')
        m = re.search(r"Total\s+(\d+)", sens)
        scnt = int(m.group(1)) if m else 0
        self.record(suite, "Sensors HAL", "PASS" if scnt >= 30 else "FAIL", sens or "missing")

        _, fp = self.sh('dumpsys fingerprint | grep -E "Fps state|HAL deaths" | head -n 2')
        fp_ok = "HAL deaths since last reboot: 0" in fp
        self.record(suite, "Fingerprint HIDL", "PASS" if fp_ok else "FAIL", fp.replace("\n", "; "))

        _, audio = self.sh('dumpsys media.audio_flinger 2>/dev/null | grep -m1 "Hardware status:" | grep -v "Broken pipe"')
        _, omx = self.sh('dumpsys media.player | grep -c "OMX\\.qcom"')
        omx_cnt = int(omx) if omx.isdigit() else 0
        self.record(suite, "Audio HAL & HW OMX codecs", "PASS" if "Hardware status: 0" in audio and omx_cnt >= 4 else "WARN", f"{audio}, OMX.qcom={omx_cnt}")

        _, vib = self.sh('dumpsys vibrator_manager 2>/dev/null | grep -m1 "vibratorIds" | grep -v "Broken pipe"')
        self.record(suite, "Vibrator HAL", "PASS" if "0" in vib else "WARN", vib or "unknown")

        _, bl = self.sh("cat /sys/class/leds/lcd-backlight/brightness /sys/class/backlight/*/brightness 2>/dev/null | head -n 1")
        if not self.quick:
            self.sh("settings put secure night_display_activated 1 && sleep 0.4")
            _, nd = self.sh('dumpsys color_display | grep -A 2 "Night display:"')
            self.sh("settings put secure night_display_activated 0")
            self.record(suite, "Backlight & Night Display", "PASS" if (bl and "Activated: true" in nd) else "WARN", f"brightness={bl}, nd_ok={'Activated: true' in nd}")
        else:
            self.record(suite, "Backlight sysfs", "PASS" if bl else "WARN", f"brightness={bl}")

        _, drm = self.sh('ps -ef | grep -iE "widevine|clearkey|drmserver" | grep -v grep | wc -l')
        drm_cnt = int(drm) if drm.isdigit() else 0
        self.record(suite, "DRM daemons (Widevine/Clearkey)", "PASS" if drm_cnt >= 3 else "FAIL", f"{drm_cnt} running")

        _, wv = self.sh('dumpsys webviewupdate | grep -m1 "Current WebView package"')
        self.record(suite, "WebView provider", "PASS" if "com.android.webview" in wv else "FAIL", wv)

        _, sc = self.sh("screencap -p /data/local/tmp/neva_test_sc.png && ls -l /data/local/tmp/neva_test_sc.png && rm -f /data/local/tmp/neva_test_sc.png")
        self.record(suite, "Screencap", "PASS" if "neva_test_sc.png" in sc else "FAIL", sc.split()[-4] + " bytes" if len(sc.split()) >= 5 else sc)

        _, ksu = self.sh('zcat /proc/config.gz 2>/dev/null | grep -m1 "^CONFIG_KSU=y" || dmesg | grep -m1 -i "welcome to KernelSU"')
        self.record(suite, "KernelSU kernel", "PASS" if ksu else "WARN", ksu or "not present (stock Lineage kernel)")

    def check_xperia_wallpapers(self, suite: str):
        wp_dir = self.meta.get("wp_group_dir")
        if not wp_dir:
            return
        expected = int(self.meta.get("wp_expected_count", 0))
        has_video = bool(self.meta.get("wp_has_video", False))
        lwp_pkg = self.meta.get("lwp_pkg", "")
        lwp_comp = self.meta.get("lwp_component", "")

        _, out = self.sh(
            f'echo "cfg=$([ -f {wp_dir}/wallpaper_config.json ] && echo yes || echo no)"; '
            f'echo "jpg=$(ls {wp_dir}/*.jpg 2>/dev/null | wc -l)"; '
            f'echo "mp4=$(ls {wp_dir}/*.mp4 2>/dev/null | wc -l)"'
        )
        kv = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
        cfg_ok = kv.get("cfg") == "yes"
        jpg_cnt = int(kv.get("jpg", "0") or 0) if kv.get("jpg", "0").isdigit() else 0
        mp4_cnt = int(kv.get("mp4", "0") or 0) if kv.get("mp4", "0").isdigit() else 0

        assets_ok = cfg_ok and jpg_cnt >= expected and (not has_video or mp4_cnt >= expected)
        detail = f"cfg={kv.get('cfg')} jpg={jpg_cnt}" + (f" mp4={mp4_cnt}" if has_video else "")
        self.record(
            suite,
            f"Native Xperia wallpapers ({Path(wp_dir).name})",
            "PASS" if assets_ok else "WARN",
            detail if assets_ok else f"{detail} - not integrated yet (rebuild required)",
        )
        if lwp_pkg:
            _, pkg_path = self.sh(f"pm path {lwp_pkg}")
            self.record(
                suite,
                f"Interactive Xperia LWP ({lwp_pkg})",
                "PASS" if pkg_path else "WARN",
                pkg_path or "not installed yet (rebuild required)",
            )
        if lwp_comp:
            _, maps_xml = self.sh(
                "grep -m1 'DefaultWallpaperComponent' /my_product/decouping_wallpaper/default/phone_color_default_theme_maps.xml 2>/dev/null"
            )
            comp_ok = lwp_comp in maps_xml
            self.record(
                suite,
                "Default Xperia live wallpaper configured",
                "PASS" if comp_ok else "WARN",
                lwp_comp if comp_ok else (maps_xml.strip() or "missing <DefaultWallpaperComponent> (rebuild required)"),
            )

    def test_lwp_installed_only(self):
        suite = "Wallpapers"
        self.section(suite)
        self.check_xperia_wallpapers(suite)

    # 6. Stock Apps, Native Wallpapers & Settings
    def test_apps_lwp_and_settings(self):
        suite = "Apps, Wallpapers & Settings"
        self.section(suite)

        self.check_xperia_wallpapers(suite)

        self.sh("input keyevent KEYCODE_WAKEUP && wm dismiss-keyguard && logcat -b crash -c")

        dead = []
        for pkg in STOCK_APPS:
            _, p = self.sh(f"pm path {pkg} 2>/dev/null")
            if not p:
                continue
            self.sh(f"monkey -p {pkg} -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1")
            time.sleep(1.4 if pkg == "com.android.settings" else 0.9)
            _, pid = self.sh(f"pidof {pkg}")
            if not pid:
                dead.append(pkg)
        self.record(suite, f"Stock apps launch ({len(STOCK_APPS)} tested)", "PASS" if not dead else "FAIL", "all alive" if not dead else f"dead={','.join(dead)}")

        cam_pkg = self.meta.get("camera_pkg")
        if cam_pkg:
            _, cp = self.sh(f"pm path {cam_pkg}")
            if cp:
                self.sh(f"monkey -p {cam_pkg} -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1")
                time.sleep(2.5)
                _, top = self.sh('dumpsys activity activities 2>/dev/null | grep -m1 topResumedActivity | grep -v "Broken pipe"')
                _, dev = self.sh('dumpsys media.camera | grep -m1 "Device 0 is open"')
                self.sh(f"am force-stop {cam_pkg}")
                if dev:
                    self.record(suite, f"Camera launch ({cam_pkg})", "PASS", "Device 0 opened")
                elif cam_pkg in top:
                    self.record(suite, f"Camera launch ({cam_pkg})", "WARN", f"foreground ({top.split()[-2] if len(top.split()) >= 2 else top})")
                else:
                    self.record(suite, f"Camera launch ({cam_pkg})", "FAIL", top)

        bad_intents = []
        for act in SETTINGS_INTENTS:
            self.sh(f"am start -a {act} >/dev/null 2>&1")
            time.sleep(0.6)
            _, top = self.sh('dumpsys activity activities 2>/dev/null | grep -m1 topResumedActivity | grep -v "Broken pipe"')
            if "com.android.launcher" in top:
                bad_intents.append(act.rsplit(".", 1)[-1])
        self.sh("input keyevent KEYCODE_HOME")
        self.record(
            suite,
            f"Settings intents ({len(SETTINGS_INTENTS)} tested)",
            "PASS" if not bad_intents else "FAIL",
            "all resolved" if not bad_intents else f"failed={','.join(bad_intents)}",
        )

        _, crash = self.sh("logcat -d -b crash")
        crash_lines = [l for l in crash.splitlines() if l.strip() and not l.startswith("--------- beginning")]
        self.record(suite, "Post-test crash buffer empty", "PASS" if not crash_lines else "FAIL", "0 crashes" if not crash_lines else f"{len(crash_lines)} line(s)")


def detect_devices(filter_device: Optional[str], filter_serial: Optional[str]) -> List[Tuple[str, str]]:
    res = subprocess.run(["adb", "devices", "-l"], stdout=subprocess.PIPE, text=True, check=True)
    found = []
    for line in res.stdout.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 2 or parts[1] != "device":
            continue
        ser = parts[0]
        if filter_serial and ser != filter_serial:
            continue
        # Detect codename from ro.neva.device
        p = subprocess.run(["adb", "-s", ser, "shell", "getprop ro.neva.device"], stdout=subprocess.PIPE, text=True)
        code = (p.stdout or "").strip()
        if not code:
            for tok in parts[2:]:
                if tok.startswith("product:"):
                    prod = tok.split(":", 1)[1].replace("lineage_", "")
                    code = "apollo" if prod == "xz2c" else prod
                    break
        if filter_device and code != filter_device:
            continue
        found.append((ser, code or "unknown"))
    return found


def main():
    parser = argparse.ArgumentParser(description="Automated ColorOS 17 Xperia ADB Test Suite")
    parser.add_argument("--device", "-d", choices=["poplar", "apollo"], help="Filter by device codename")
    parser.add_argument("--serial", "-s", help="Target specific ADB serial")
    parser.add_argument("--quick", "-q", action="store_true", help="Read-only quick checks (skip toggles/launches)")
    parser.add_argument("--json", help="Write JSON report to path")
    args = parser.parse_args()

    devices = detect_devices(args.device, args.serial)
    if not devices:
        print(f"{RED}No matching ADB devices connected.{RESET}")
        sys.exit(2)

    all_reports = {}
    total_fails = 0
    for ser, code in devices:
        runner = DeviceRunner(serial=ser, codename=code, quick=args.quick)
        results = runner.run_all()
        counts = {
            "PASS": sum(1 for r in results if r.status == "PASS"),
            "WARN": sum(1 for r in results if r.status == "WARN"),
            "FAIL": sum(1 for r in results if r.status == "FAIL"),
        }
        total_fails += counts["FAIL"]
        all_reports[f"{code}:{ser}"] = {"counts": counts, "checks": [asdict(r) for r in results]}

    print(f"\n{BOLD}============================================================{RESET}")
    print(f"{BOLD} SUMMARY{RESET}")
    print(f"{BOLD}============================================================{RESET}")
    for key, rep in all_reports.items():
        c = rep["counts"]
        print(f"  {key:<22} -> {GREEN}{c['PASS']} PASS{RESET}, {YELLOW}{c['WARN']} WARN{RESET}, {RED}{c['FAIL']} FAIL{RESET}")

    if args.json:
        Path(args.json).write_text(json.dumps(all_reports, indent=2), encoding="utf-8")
        print(f"\nSaved JSON report to {args.json}")

    sys.exit(1 if total_fails > 0 else 0)


if __name__ == "__main__":
    main()
