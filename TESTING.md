# ColorOS 17 Xperia Testing Checklist & Device Matrix

Reference checklist for live verification of ColorOS 17 (`PJE110_17.0.1.200` donor) builds on Sony Xperia targets.

## Quick Automated Run (`./test_device.py`)

```sh
./test_device.py                       # Run full suite on all connected devices
./test_device.py --quick               # Read-only fast checks (no toggles or app launches)
./test_device.py --device apollo       # Run only on apollo
./test_device.py --serial BH9069MN9A   # Target a specific ADB serial
./test_device.py --json report.json    # Save structured JSON report
```

## Target Devices

| Codename | Device | Chipset | Kernel | Partition Layout | System FS | Default ADB Serial |
|---|---|---|---|---|---|---|
| `poplar` | Sony Xperia XZ1 | MSM8998 | Linux 4.19 | A-only | EROFS | `BH9069MN9A` |
| `apollo` | Sony Xperia XZ2 Compact | SDM845 | Linux 4.9 | A/B | EXT4 | `BH906T4HD1` |

---

## 1. Boot, Clean-Flash & Stability

Check that the device boots past setup wizard with zero crash loops, panics, or restarting services.

```sh
adb -s <SERIAL> shell '
  echo "build_date=$(getprop ro.neva.build_date) uptime=$(cat /proc/uptime)"
  echo "setup=$(settings get secure user_setup_complete) provisioned=$(settings get global device_provisioned)"
  echo "--- FindMyPhone (required by OplusBootReg) ---"
  pm path com.oplus.findmyphone 2>/dev/null || ls /my_stock/priv-app/FindMyPhone*
  echo "--- Restarting services ---"
  getprop | grep "init.svc\." | grep -vE ": \[(running|stopped)\]$"
  echo "--- Crash buffer ---"
  logcat -d -b crash | tail -n 60
  echo "--- Tombstones & ANRs ---"
  ls -la /data/tombstones/ 2>/dev/null
  ls -la /data/anr/ 2>/dev/null
  echo "--- Recent dropbox ---"
  ls -lt /data/system/dropbox/ 2>/dev/null | head -n 15
  echo "--- Kernel panics / errors ---"
  dmesg | grep -vE "avc:  denied" | grep -iE "panic|bug:|oops|segfault|killed|probe.*fail|init:.*(fail|critical|crash)" | tail -n 40
  echo "--- Top logcat error tags ---"
  logcat -d *:E | awk "{print \$6}" | sort | uniq -c | sort -nr | head -n 25
'
```

**Pass criteria:**
- `user_setup_complete=1`, `device_provisioned=1`, `FindMyPhone.apk` present.
- No services stuck in `restarting`.
- Empty `logcat -d -b crash`, no new tombstones/ANRs, no kernel panics/oops.
- No recurring 10s `IThermal/default` VINTF spam after `libandroid_servers.so` patch.

---

## 2. CPU, Hotplug, Thermal & Scheduler

Verify all 8 cores stay online and unisolated, and that platform scheduler tuning is active.

```sh
adb -s <SERIAL> shell '
  echo "nproc=$(nproc) online=$(cat /sys/devices/system/cpu/online) isolated=$(cat /sys/devices/system/cpu/isolated 2>/dev/null)"
  for c in 0 1 2 3 4 5 6 7; do
    iso=$(cat /sys/devices/system/cpu/cpu$c/isolate 2>/dev/null || echo na)
    printf "cpu%d:iso=%s " $c "$iso"
  done; echo ""
  # apollo: verify core_ctl disabled, thermal-engine hotplug_4..7=0, WALT & stune
  [ -d /sys/devices/system/cpu/cpu4/core_ctl ] && \
    echo "core_ctl cpu4: en=$(cat /sys/devices/system/cpu/cpu4/core_ctl/enable) min=$(cat /sys/devices/system/cpu/cpu4/core_ctl/min_cpus) act=$(cat /sys/devices/system/cpu/cpu4/core_ctl/active_cpus)"
  [ -f /vendor/etc/thermal-engine.conf ] && \
    grep -A 8 "\[msm-therm-adc_0\.DEFAULT\]" /vendor/etc/thermal-engine.conf | grep "action_info" | head -n 1
  [ -f /proc/sys/kernel/sched_upmigrate ] && \
    echo "WALT: up=$(cat /proc/sys/kernel/sched_upmigrate) down=$(cat /proc/sys/kernel/sched_downmigrate) g_up=$(cat /proc/sys/kernel/sched_group_upmigrate) g_down=$(cat /proc/sys/kernel/sched_group_downmigrate)"
  [ -f /dev/stune/top-app/schedtune.boost ] && \
    echo "stune: ta=$(cat /dev/stune/top-app/schedtune.boost) fg=$(cat /dev/stune/foreground/schedtune.boost)"
  # poplar: verify vendor_sched prefer_idle
  [ -f /proc/vendor_sched/ta_prefer_idle ] && \
    echo "vendor_sched: ta=$(cat /proc/vendor_sched/ta_prefer_idle) fg=$(cat /proc/vendor_sched/fg_prefer_idle) sf=$(cat /proc/vendor_sched/sf_prefer_idle)"
'
```

**Pass criteria:**
- `nproc=8`, `online=0-7`, all 8 CPUs `iso=0`.
- `apollo`: `core_ctl cpu4: en=0 min=4 act=4`, `msm-therm-adc_0.DEFAULT` `action_info` has all `hotplug_4..7` flags set to `0`, `WALT: up=65 down=45 g_up=80 g_down=65`, `stune: ta=10 fg=5`.
- `poplar`: `vendor_sched` `ta/fg/sf_prefer_idle` enabled.

---

## 3. Graphics, SurfaceFlinger & Core UI AOT

Verify SurfaceFlinger tuning, flagship blur/animations, and AOT compilation of core UI apps.

```sh
adb -s <SERIAL> shell '
  echo "dexopt_marker=$(ls -la /data/neva/.core_dexopt_v1 2>&1)"
  for pkg in com.android.systemui com.android.launcher com.android.settings com.android.inputmethod.latin com.oplus.gesture com.oplus.exsystemservice com.android.vending com.google.android.gms; do
    st=$(pm dump "$pkg" 2>/dev/null | grep -m1 "status=" | tr -d " ")
    echo "  $pkg: $st"
  done
  getprop | grep -E "debug\.sf\.(late|early|enable_adpf|oplus_display_trace|disable_client_composition_cache)|debug\.renderengine\.backend|debug\.hwui\.use_buffer_age|gaussblur|material_blur" | sort
  echo "system_material_blur_enable=$(settings get system system_material_blur_enable)"
  # Optional QS swipe frame benchmark
  dumpsys gfxinfo com.android.systemui reset >/dev/null
  input swipe 850 30 850 1400 250; sleep 0.6
  input swipe 540 1500 540 200 250; sleep 0.6
  dumpsys gfxinfo com.android.systemui | grep -E "Total frames|Janky frames|50th|90th|95th|99th|Slow bitmap" | head -n 12
'
```

**Pass criteria:**
- 6 core UI apps at `status=speed`; `com.android.vending` and `com.google.android.gms` at `status=speed-profile`.
- `debug.sf.enable_adpf_cpu_hint=0`, `debug.sf.oplus_display_trace.enable=0`, `late.sf=5000000`, `late.app=10500000`.
- Flagship blur active (`system_material_blur_enable=1`, `debug.systemui.gaussblur_level` unset or `-1`).

---

## 4. Connectivity & Radios

Test Wi-Fi STA, Bluetooth toggle, Wi-Fi Hotspot / SoftAP + tethering iptables, Cellular RIL, GNSS, and NFC.

```sh
adb -s <SERIAL> shell '
  echo "--- Wi-Fi ---"
  dumpsys wifi | grep -E "Wi-Fi is|mWifiInfo" | head -n 3
  echo "--- Bluetooth toggle ---"
  orig=$(settings get global bluetooth_on)
  cmd bluetooth_manager enable && sleep 4
  dumpsys bluetooth_manager | grep -E "State:|Address:|crashed|mEnable:" | head -n 6
  [ "$orig" = "0" ] && cmd bluetooth_manager disable && sleep 2
  echo "--- SoftAP / Tethering ---"
  logcat -c
  cmd wifi start-softap "NevaTestAP" wpa2 "12345678" -b 2
  sleep 4
  ip -o addr show | grep -E "wlan|ap" | awk "{print \$2,\$4}"
  logcat -d | grep -iE "TetherController|IptablesRestore|prog_tethering|hostapd" | tail -n 15
  cmd wifi stop-softap
  echo "--- RIL / GNSS / NFC ---"
  echo "ril=$(getprop gsm.version.ril-impl) baseband=$(getprop gsm.version.baseband) sim=$(getprop gsm.sim.state)"
  dumpsys location | grep -E "gps provider:" -A 2 | head -n 4
  dumpsys nfc 2>&1 | grep -E "mState=|mScreenState=|Can'\''t find" | head -n 3
'
```

**Pass criteria:**
- Wi-Fi connects and obtains IPv4/IPv6.
- Bluetooth enables cleanly with valid MAC and 0 crashes, then disables.
- SoftAP starts without `IptablesRestoreController` failure on `tetherpost_counters` / `prog_tethering_stats_skfilter_forward_stats_{tx,rx}`.
- Note: on `apollo`, test SoftAP with Wi-Fi STA disabled if 2.4 GHz concurrent STA+AP channel setup fails.
- NFC: `mState=on` on `poplar`; intentionally stopped/disabled on Docomo SO-05K `apollo`.

---

## 5. Hardware HALs & Peripherals

Verify Camera, Flashlight/Torch metadata, Sensors, Fingerprint, Audio, Vibrator, Lights/Night Display, Battery, Widevine/Clearkey DRM, and Screenshot/ScreenRecorder.

```sh
adb -s <SERIAL> shell '
  echo "--- Camera ---"
  dumpsys media.camera | grep -E "Number of camera devices|Facing|Has a flash unit" | head -n 10
  echo "--- Sensors ---"
  dumpsys sensorservice | grep -E "Total|active-count" | head -n 10
  echo "--- Fingerprint ---"
  dumpsys fingerprint | grep -E "Fps state|HAL deaths" | head -n 4
  echo "--- Audio & Codecs ---"
  dumpsys media.audio_flinger | grep -E "Hardware status|Output thread|HAL format" | head -n 6
  dumpsys media.audio_policy | grep -E "Available (output|input) devices" -A 2 | head -n 10
  dumpsys media.player | grep -iE "OMX\.qcom|c2\.qti" | head -n 12
  echo "--- Vibrator ---"
  dumpsys vibrator_manager | grep -E "vibratorIds|capabilities|vibrateOn" | head -n 6
  cmd vibrator_manager synced -d "test" oneshot 50 2>&1 || true
  echo "--- Lights / Brightness / Night Display ---"
  cat /sys/class/leds/lcd-backlight/brightness /sys/class/backlight/*/brightness 2>/dev/null | head -n 2
  settings put secure night_display_activated 1 && sleep 0.5
  dumpsys color_display | grep -A 2 "Night display:"
  settings put secure night_display_activated 0
  echo "--- Battery ---"
  dumpsys battery | grep -E "level:|status:|health:|voltage:|temperature:|AC powered:|USB powered:"
  echo "--- DRM daemons ---"
  ps -ef | grep -iE "drm|widevine|clearkey" | grep -v grep
  echo "--- Screencap ---"
  screencap -p /data/local/tmp/test_sc.png && ls -lh /data/local/tmp/test_sc.png && rm -f /data/local/tmp/test_sc.png
'
```

---

## 6. Stock Apps, Settings & GMS

Launch each stock app and Settings intent, confirming zero crashes or missing activities.

```sh
adb -s <SERIAL> shell '
  logcat -b crash -c
  for pkg in com.coloros.gallery3d com.coloros.filemanager com.coloros.soundrecorder com.coloros.alarmclock com.coloros.calculator com.coloros.note com.coloros.weather2 com.coloros.compass2 com.android.settings; do
    pm path "$pkg" >/dev/null 2>&1 || continue
    monkey -p "$pkg" -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1
    sleep 1.2
    echo "  $pkg -> pid=$(pidof $pkg || echo DEAD)"
  done
  for act in DEVICE_INFO_SETTINGS DISPLAY_SETTINGS SOUND_SETTINGS BATTERY_SAVER_SETTINGS SECURITY_SETTINGS WIFI_SETTINGS BLUETOOTH_SETTINGS LOCATION_SOURCE_SETTINGS BIOMETRIC_ENROLL; do
    am start -a "android.settings.$act" >/dev/null 2>&1
    sleep 1.0
    echo "  $act -> $(dumpsys activity activities | grep -m1 topResumedActivity)"
  done
  # Launch camera (poplar: Sony Camera, apollo: Aperture)
  for cam in com.sonyericsson.android.camera org.lineageos.aperture; do
    pm path "$cam" >/dev/null 2>&1 || continue
    monkey -p "$cam" -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1
    sleep 2.5
    echo "  camera $cam -> $(dumpsys media.camera | grep -E "Device [0-9] is" | head -n 2)"
    am force-stop "$cam"
  done
  input keyevent KEYCODE_HOME
  echo "--- Crashes ---"
  logcat -d -b crash | tail -n 30
'
```

---

## 2026-12-29 Live Test Matrix

Results from live verification of `build_date=20261229` on both devices before the next rebuild.

| Category | Test Item | `poplar` (XZ1) | `apollo` (XZ2C) | Notes / Fixes |
|---|---|---|---|---|
| Boot / Stability | Clean boot & `OplusBootReg` | PASS | PASS | `FindMyPhone.apk` preserved (`52085f1`). |
| Boot / Stability | `logcat -b crash` / new tombstones / panics | PASS | PASS | `apollo` has old `2025-12-31` NXP NFC tombstones only; none new. |
| Boot / Stability | 10s `IThermal/default` VINTF poll spam | FIXED (rebuild pending) | FIXED (rebuild pending) | Patched `HardwarePropertiesManagerService::getThermalHalLocked` in `libandroid_servers.so` (`7c5c189`) to return immediately on Xperia (no AIDL/HIDL `IThermal` HAL). |
| CPU / Thermal | 8/8 cores online & unisolated | PASS | PASS | `apollo` `core_ctl` disabled (`19d7733`, `3d7c716`) and `thermal-engine.conf` early `44.4°C–50.5°C` `hotplug_4..7` patched (`03c2ae2`). |
| CPU / Thermal | Scheduler tuning | PASS | PASS | `poplar` `vendor_sched` `prefer_idle=1`; `apollo` WALT `up=65/down=45` + `stune` `10/5`. |
| Graphics / AOT | Core UI AOT (`neva_core_dexopt`) | PASS | PASS | 6 core UI apps `speed`, Play Store & GMS `speed-profile`. |
| Graphics / AOT | Flagship blur & QS deform animations | RESTORED | RESTORED | Reverted `cf4002f` blur downgrade (`baa44e4`) and restored live on both devices. |
| Connectivity | Wi-Fi STA | PASS | PASS | Connected with IPv4/IPv6. |
| Connectivity | Bluetooth enable / disable | PASS | PASS | Valid MAC, 0 crashes on both devices. |
| Connectivity | Wi-Fi Hotspot / SoftAP + Tethering | FIXED (rebuild pending) | CAVEAT + FIXED | `netd` `TetherController` failed `iptables-restore` on missing OPLUS `tetherpost_counters` BPF forward_stats rules on both devices (`5b76f72`). On `apollo`, SoftAP succeeds cleanly with Wi-Fi STA off; concurrent 2.4 GHz STA+AP hits `Could not set channel for kernel driver`. |
| Connectivity | Cellular RIL / Baseband | PASS | PASS | Baseband up (`sim=ABSENT` during test). |
| Connectivity | GNSS / GPS | PASS | PASS | Provider active on both. |
| Connectivity | NFC | PASS (`mState=on`) | CAVEAT (disabled) | Docomo SO-05K `apollo` NFC service intentionally disabled (`3d7c716`). |
| HALs | Camera HAL & app launch | CAVEAT (SetupWizard) | PASS (Aperture) | Both expose 2 cameras (Back/Front) + flash. `poplar` Sony Camera opens to first-run `SetupWizardActivity`; `apollo` `org.lineageos.aperture` opens Device 0 cleanly. |
| HALs | Sensors | PASS (48 h/w) | PASS (41 h/w) | All sensors registered and running. |
| HALs | Fingerprint / Biometrics | PASS | PASS | HIDL provider active, 0 HAL deaths. |
| HALs | Audio HAL & HW OMX codecs | PASS | PASS | Speaker/mic outputs and `OMX.qcom` HW decoders/encoders present. |
| HALs | Vibrator / Haptics | PASS | CAVEAT | Legacy vibrator HAL works; `apollo` logs `ignored_unsupported` for Oplus custom haptic `constant=307`. |
| HALs | Backlight & Night Display | PASS | PASS | Auto-brightness sysfs active; Night Display activates cleanly. |
| HALs | Widevine & Clearkey DRM | PASS | PASS | Daemons running (`widevine@1.1`, `clearkey`, `drmserver`). |
| HALs | Battery / Charging | PASS | PASS | Reported normally. |
| HALs | Screenshot & ScreenRecorder | PASS | PASS | `screencap` succeeds; Oplus Screenshot/ScreenRecorder packages installed & enabled. |
| Apps / Settings | Stock ColorOS apps (8 apps) | PASS | PASS | Gallery, FileManager, SoundRecorder, Clock, Calculator, Notes, Weather, Compass all alive, 0 crashes. |
| Apps / Settings | Key Settings intents (9 screens) | PASS | PASS | All resolved and rendered without crashes. |

---

## Round 2 Additions (Pending Next Rebuild)

- **Stock Live Wallpapers (`90ac6a1`)**:
  - `poplar`: `com.sonymobile.xperiaxlivewallpaper2` (`Xperia+Loops+LWP+by+n0WhiteWallpapers.apk` -> `/system/product/app/XperiaLoopsLWP/`).
  - `apollo`: `com.codex.xz2wallpapers` (`Xperia-Liquid-XZ2.apk` -> `/system/product/app/XperiaLiquidXZ2/`).
- **OnePlus Red "1" Clock Style Default (`58cd375`)**: `oneplus_red_one_enable` defaulted to `0` once via `/data/neva/.red_one_clock_default_v1` (applied live on both devices).
- **`IOplusLocation` AIDL Stub & UMS/MCS Log Suppression (`8bc39a7`)**: Stubbed `OplusLocationAidlClient.bindOplusLocationService()` in `oplus-lbs-services.jar` to stop missing `vendor.oplus.hardware.location.IOplusLocation/default` VINTF errors; silenced debloated `UMS.*` and `mcssdk---` tags.
- **KernelSU Boot Override & `apollo` Workflow (`8086f91`)**: Added `--boot <PATH>` CLI flag and auto-detection for `input/boot_ksu_<device>.img` in `port_engine.py` / `neva.sh`, plus `.github/workflows/build-apollo-ksu-kernel.yml` to compile Linux 4.9 KernelSU-Next for `apollo` (note: `poplar` already ships with `KernelSU 33327`, while `apollo` stock Lineage 22.2 & Infinity-X kernels do not).
