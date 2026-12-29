#!/usr/bin/env python3
"""
Automated ADB live verification suite for ColorOS 17 Sony Xperia ports (poplar, apollo).

Core suites covered:
  1. Boot & Stability: boot/provisioning, core daemons, init services, crash buffer,
     tombstones, kernel panics/oops.
  2. CPU & Hotplug: 8/8 online, unisolated & pinnable CPUs; apollo core_ctl & thermal-engine.
  3. Connectivity & Radios: Wi-Fi STA, Bluetooth toggle/MAC/0-crash, SoftAP/netd BPF,
     Cellular RIL/baseband, GNSS/GPS, NFC.
  4. Media, Codecs & Hardware HALs: Audio HAL, registered OMX/C2 codecs, live HW+SW
     MediaCodec decode probe (H.264, HEVC, VP9, AV1, AAC, Opus), Camera HAL, Sensors,
     Fingerprint HIDL, Vibrator, Backlight/Night Display, DRM, WebView, Screencap.
  5. Core Apps & Settings Stability: core stock apps launch, Camera Device 0 open,
     core Settings intents, post-test crash buffer check.

Usage:
  ./test_device.py                       # Test all connected devices (full suite)
  ./test_device.py --quick               # Read-only fast checks (skip toggles/launches)
  ./test_device.py --device apollo       # Filter by codename (poplar | apollo)
  ./test_device.py --serial BH906T4HD1   # Target a specific ADB serial
  ./test_device.py --json report.json    # Save structured JSON report
"""

import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple


DEVICE_META = {
    "poplar": {
        "camera_pkg": "com.sonyericsson.android.camera",
        "nfc_expected": "on",
    },
    "apollo": {
        "camera_pkg": "org.lineageos.aperture",
        "nfc_expected": "disabled",
    },
}

CORE_DAEMONS = [
    "system_server",
    "surfaceflinger",
    "audioserver",
    "mediaserver",
    "cameraserver",
    "media.codec",
    "media.swcodec",
]

CORE_APPS = [
    "com.android.settings",
    "com.coloros.gallery3d",
    "com.coloros.filemanager",
    "com.coloros.alarmclock",
    "com.coloros.calculator",
    "com.android.contacts",
    "com.android.mms",
    "com.coloros.calendar",
    "com.android.vending",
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
]

CODEC_PROBE_STUBS = {
    "android/view/Surface.java": "package android.view;\npublic class Surface { public void release() {} }\n",
    "android/graphics/ImageFormat.java": "package android.graphics;\npublic class ImageFormat { public static final int PRIVATE = 0x22; public static final int YUV_420_888 = 0x23; }\n",
    "android/media/Image.java": "package android.media;\npublic abstract class Image implements AutoCloseable { public abstract void close(); }\n",
    "android/media/ImageReader.java": (
        "package android.media;\nimport android.view.Surface;\n"
        "public class ImageReader {\n"
        "  public static ImageReader newInstance(int w, int h, int fmt, int max) { return null; }\n"
        "  public Surface getSurface() { return null; }\n"
        "  public Image acquireLatestImage() { return null; }\n"
        "  public void close() {}\n}\n"
    ),
    "android/media/MediaFormat.java": (
        "package android.media;\n"
        "public final class MediaFormat {\n"
        "  public static final String KEY_MIME = \"mime\";\n"
        "  public static final String KEY_WIDTH = \"width\";\n"
        "  public static final String KEY_HEIGHT = \"height\";\n"
        "  public String getString(String k) { return null; }\n"
        "  public int getInteger(String k) { return 0; }\n}\n"
    ),
    "android/media/MediaExtractor.java": (
        "package android.media;\nimport java.io.IOException;\nimport java.nio.ByteBuffer;\n"
        "public final class MediaExtractor {\n"
        "  public MediaExtractor() {}\n"
        "  public void setDataSource(String path) throws IOException {}\n"
        "  public int getTrackCount() { return 0; }\n"
        "  public MediaFormat getTrackFormat(int i) { return null; }\n"
        "  public void selectTrack(int i) {}\n"
        "  public int readSampleData(ByteBuffer b, int off) { return -1; }\n"
        "  public long getSampleTime() { return 0; }\n"
        "  public boolean advance() { return false; }\n"
        "  public void release() {}\n}\n"
    ),
    "android/media/MediaCrypto.java": "package android.media;\npublic final class MediaCrypto {}\n",
    "android/media/MediaCodec.java": (
        "package android.media;\nimport android.view.Surface;\nimport java.io.IOException;\nimport java.nio.ByteBuffer;\n"
        "public final class MediaCodec {\n"
        "  public static final int BUFFER_FLAG_END_OF_STREAM = 4;\n"
        "  public static class BufferInfo { public int offset, size, flags; public long presentationTimeUs; }\n"
        "  public static MediaCodec createDecoderByType(String type) throws IOException { return null; }\n"
        "  public static MediaCodec createByCodecName(String name) throws IOException { return null; }\n"
        "  public String getName() { return null; }\n"
        "  public void configure(MediaFormat f, Surface s, MediaCrypto c, int flags) {}\n"
        "  public void start() {}\n"
        "  public int dequeueInputBuffer(long t) { return -1; }\n"
        "  public ByteBuffer getInputBuffer(int i) { return null; }\n"
        "  public void queueInputBuffer(int i, int off, int sz, long pts, int flags) {}\n"
        "  public int dequeueOutputBuffer(BufferInfo info, long t) { return -1; }\n"
        "  public void releaseOutputBuffer(int i, boolean render) {}\n"
        "  public void stop() {}\n"
        "  public void release() {}\n}\n"
    ),
    "CodecProbe.java": r"""
import android.graphics.ImageFormat;
import android.media.*;
import android.view.Surface;
import java.nio.ByteBuffer;

public class CodecProbe {
    static void testDecode(String group, String path, String mimePrefix, String forcedCodec, boolean useSurface) {
        String name = forcedCodec != null ? forcedCodec : ("default:" + mimePrefix);
        MediaExtractor ex = new MediaExtractor();
        MediaCodec mc = null;
        ImageReader ir = null;
        try {
            ex.setDataSource(path);
            int track = -1;
            MediaFormat fmt = null;
            for (int i = 0; i < ex.getTrackCount(); i++) {
                MediaFormat f = ex.getTrackFormat(i);
                String m = f.getString(MediaFormat.KEY_MIME);
                if (m != null && m.startsWith(mimePrefix)) { track = i; fmt = f; break; }
            }
            if (track < 0) { System.out.println("SKIP|" + group + "|" + name + "|no track"); return; }
            ex.selectTrack(track);
            String mime = fmt.getString(MediaFormat.KEY_MIME);
            mc = forcedCodec != null ? MediaCodec.createByCodecName(forcedCodec) : MediaCodec.createDecoderByType(mime);
            String actual = mc.getName();
            Surface surf = null;
            if (useSurface && mime.startsWith("video/")) {
                ir = ImageReader.newInstance(fmt.getInteger(MediaFormat.KEY_WIDTH), fmt.getInteger(MediaFormat.KEY_HEIGHT), ImageFormat.PRIVATE, 4);
                surf = ir.getSurface();
            }
            mc.configure(fmt, surf, null, 0);
            mc.start();
            MediaCodec.BufferInfo info = new MediaCodec.BufferInfo();
            boolean inDone = false, outDone = false;
            int outFrames = 0;
            long deadline = System.currentTimeMillis() + 6000;
            while (!outDone && System.currentTimeMillis() < deadline) {
                if (!inDone) {
                    int idx = mc.dequeueInputBuffer(10000);
                    if (idx >= 0) {
                        ByteBuffer buf = mc.getInputBuffer(idx);
                        int sz = ex.readSampleData(buf, 0);
                        if (sz < 0) {
                            mc.queueInputBuffer(idx, 0, 0, 0, MediaCodec.BUFFER_FLAG_END_OF_STREAM);
                            inDone = true;
                        } else {
                            mc.queueInputBuffer(idx, 0, sz, ex.getSampleTime(), 0);
                            ex.advance();
                        }
                    }
                }
                int oidx = mc.dequeueOutputBuffer(info, 10000);
                if (oidx >= 0) {
                    outFrames++;
                    mc.releaseOutputBuffer(oidx, surf != null);
                    if (ir != null) {
                        Image img = ir.acquireLatestImage();
                        if (img != null) img.close();
                    }
                    if ((info.flags & MediaCodec.BUFFER_FLAG_END_OF_STREAM) != 0) outDone = true;
                }
            }
            if (outFrames > 0) {
                System.out.println("PASS|" + group + "|" + actual + "|frames=" + outFrames);
            } else {
                System.out.println("FAIL|" + group + "|" + actual + "|0 frames");
            }
        } catch (Throwable t) {
            String msg = t.getMessage() == null ? "" : t.getMessage().replace('\n', ' ').trim();
            System.out.println("FAIL|" + group + "|" + name + "|" + t.getClass().getSimpleName() + (msg.isEmpty() ? "" : ": " + msg));
        } finally {
            try { if (mc != null) { mc.stop(); mc.release(); } } catch (Throwable ignored) {}
            try { if (ir != null) ir.close(); } catch (Throwable ignored) {}
            try { ex.release(); } catch (Throwable ignored) {}
        }
    }

    public static void main(String[] args) {
        String dir = args.length > 0 ? args[0] : "/data/local/tmp/neva_codec_test";
        testDecode("HW", dir + "/test_h264_aac.mp4", "video/", "OMX.qcom.video.decoder.avc", true);
        testDecode("HW", dir + "/test_hevc_aac.mp4", "video/", "OMX.qcom.video.decoder.hevc", true);
        testDecode("HW", dir + "/test_vp9_opus.webm", "video/", "OMX.qcom.video.decoder.vp9", true);
        testDecode("SW", dir + "/test_h264_aac.mp4", "video/", "c2.android.avc.decoder", true);
        testDecode("SW", dir + "/test_hevc_aac.mp4", "video/", "c2.android.hevc.decoder", true);
        testDecode("SW", dir + "/test_vp9_opus.webm", "video/", "c2.android.vp9.decoder", true);
        testDecode("SW", dir + "/test_av1.mp4", "video/", "c2.android.av1-dav1d.decoder", true);
        testDecode("AUDIO", dir + "/test_h264_aac.mp4", "audio/", "c2.android.aac.decoder", false);
        testDecode("AUDIO", dir + "/test_vp9_opus.webm", "audio/", "c2.android.opus.decoder", false);
    }
}
""",
}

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


def prepare_codec_bundle(work_dir: Path) -> Tuple[bool, Optional[List[Path]], str]:
    """Compile CodecProbe.dex and generate tiny 0.5s test media clips on the host."""
    javac = shutil.which("javac")
    d8 = shutil.which("d8")
    ffmpeg = shutil.which("ffmpeg")
    missing = [name for name, path in (("javac", javac), ("d8", d8), ("ffmpeg", ffmpeg)) if not path]
    if missing:
        return False, None, f"missing host tool(s): {', '.join(missing)}"

    src_dir = work_dir / "src"
    cls_dir = work_dir / "classes"
    cls_dir.mkdir(parents=True, exist_ok=True)
    java_files = []
    for rel, content in CODEC_PROBE_STUBS.items():
        p = src_dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        java_files.append(str(p))

    r_jc = subprocess.run([javac, "-source", "11", "-target", "11", "-d", str(cls_dir)] + java_files, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if r_jc.returncode != 0:
        return False, None, f"javac failed: {r_jc.stderr.strip()[:120]}"

    r_d8 = subprocess.run([d8, "--output", str(work_dir), str(cls_dir / "CodecProbe.class")], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if r_d8.returncode != 0:
        return False, None, f"d8 failed: {r_d8.stderr.strip()[:120]}"

    files = [work_dir / "classes.dex"]
    cmds = [
        ("test_h264_aac.mp4", [ffmpeg, "-y", "-hide_banner", "-loglevel", "error", "-f", "lavfi", "-i", "testsrc=duration=0.5:size=640x360:rate=30", "-f", "lavfi", "-i", "sine=frequency=440:duration=0.5", "-c:v", "libx264", "-pix_fmt", "yuv420p", "-c:a", "aac"]),
        ("test_hevc_aac.mp4", [ffmpeg, "-y", "-hide_banner", "-loglevel", "error", "-f", "lavfi", "-i", "testsrc=duration=0.5:size=640x360:rate=30", "-f", "lavfi", "-i", "sine=frequency=440:duration=0.5", "-c:v", "libx265", "-tag:v", "hvc1", "-pix_fmt", "yuv420p", "-c:a", "aac"]),
        ("test_vp9_opus.webm", [ffmpeg, "-y", "-hide_banner", "-loglevel", "error", "-f", "lavfi", "-i", "testsrc=duration=0.5:size=640x360:rate=30", "-f", "lavfi", "-i", "sine=frequency=440:duration=0.5", "-c:v", "libvpx-vp9", "-pix_fmt", "yuv420p", "-c:a", "libopus"]),
    ]
    for fname, cmd in cmds:
        out_p = work_dir / fname
        r = subprocess.run(cmd + [str(out_p)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        if r.returncode != 0:
            return False, None, f"ffmpeg {fname} failed: {r.stderr.strip()[:120]}"
        files.append(out_p)

    av1_p = work_dir / "test_av1.mp4"
    for enc in (["-c:v", "libsvtav1"], ["-c:v", "libaom-av1", "-cpu-used", "8"]):
        r = subprocess.run(
            [ffmpeg, "-y", "-hide_banner", "-loglevel", "error", "-f", "lavfi", "-i", "testsrc=duration=0.5:size=640x360:rate=30", *enc, "-pix_fmt", "yuv420p", str(av1_p)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        if r.returncode == 0 and av1_p.exists() and av1_p.stat().st_size > 0:
            files.append(av1_p)
            break

    return True, files, ""


def summarize_crash_buffer(crash_text: str) -> str:
    lines = [l.strip() for l in crash_text.splitlines() if l.strip() and not l.startswith("--------- beginning")]
    if not lines:
        return "0 crashes"
    procs = []
    aborts = []
    for l in lines:
        mc = re.search(r"Cmdline:\s*(\S+)", l)
        if mc and mc.group(1) not in procs:
            procs.append(mc.group(1))
        ma = re.search(r"Abort message:\s*(.+)", l)
        if ma and ma.group(1) not in aborts:
            aborts.append(ma.group(1))
    parts = [f"{len(lines)} line(s)"]
    if procs:
        parts.append("procs=" + ",".join(procs[:3]))
    if aborts:
        parts.append("abort=" + aborts[0][:80])
    return "; ".join(parts)


class DeviceRunner:
    def __init__(self, serial: str, codename: str, quick: bool = False, codec_bundle: Optional[List[Path]] = None, codec_skip_reason: str = ""):
        self.serial = serial
        self.codename = codename
        self.quick = quick
        self.codec_bundle = codec_bundle
        self.codec_skip_reason = codec_skip_reason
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
        self.test_cpu_and_hotplug()
        self.test_connectivity()
        self.test_media_codecs_and_hals()
        if not self.quick:
            self.test_core_apps_and_settings()
        return self.results

    # 1. Boot & Stability
    def test_boot_and_stability(self):
        suite = "Boot & Stability"
        self.section(suite)

        _, info = self.sh(
            'echo "boot=$(getprop sys.boot_completed)"; '
            'echo "setup=$(settings get secure user_setup_complete)"; '
            'echo "prov=$(settings get global device_provisioned)"'
        )
        kv = dict(line.split("=", 1) for line in info.splitlines() if "=" in line)
        ok = kv.get("boot") == "1" and kv.get("setup") == "1" and kv.get("prov") == "1"
        self.record(
            suite,
            "Boot completed & provisioned",
            "PASS" if ok else "FAIL",
            f"boot={kv.get('boot')}, setup={kv.get('setup')}, provisioned={kv.get('prov')}",
        )

        missing_daemons = []
        for d in CORE_DAEMONS:
            _, pid = self.sh(f"pidof {d}")
            if not pid:
                missing_daemons.append(d)
        self.record(
            suite,
            f"Core daemons running ({len(CORE_DAEMONS)} checked)",
            "PASS" if not missing_daemons else "FAIL",
            "all running" if not missing_daemons else f"missing={','.join(missing_daemons)}",
        )

        _, rest = self.sh('getprop | grep "init.svc\\." | grep -vE ": \\[(running|stopped)\\]$"')
        self.record(suite, "No restarting init services", "PASS" if not rest else "FAIL", rest.replace("\n", "; ") if rest else "all running/stopped")

        _, crash = self.sh("logcat -d -b crash")
        summary = summarize_crash_buffer(crash)
        self.record(suite, "Empty crash buffer", "PASS" if summary == "0 crashes" else "FAIL", summary)

        _, tomb = self.sh("ls -la /data/tombstones/ 2>/dev/null | grep -E 'tombstone_[0-9]+$' | grep -v '2025-'")
        self.record(suite, "No new tombstones", "PASS" if not tomb else "WARN", tomb.replace("\n", "; ") if tomb else "clean")

        _, panics = self.sh('dmesg | grep -vE "avc:  denied" | grep -iE "kernel panic|(^|[^a-zA-Z])(BUG|Oops):|Unable to handle kernel"')
        self.record(suite, "No kernel panics/oops", "PASS" if not panics else "FAIL", panics.splitlines()[0][:100] if panics else "clean")

    # 2. CPU & Hotplug
    def test_cpu_and_hotplug(self):
        suite = "CPU & Hotplug"
        self.section(suite)

        _, out = self.sh(
            'echo "nproc=$(nproc)"; '
            'echo "online=$(cat /sys/devices/system/cpu/online)"; '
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
            hotplug_on = re.findall(r"\+[01]\+[01]\+[01]\+[01]\+710000000", th)
            all_zero = len(hotplug_on) == 8 and all(x == "+0+0+0+0+710000000" for x in hotplug_on)
            self.record(suite, "apollo thermal-engine early hotplug=0", "PASS" if all_zero else "FAIL", f"{len(hotplug_on)} tuples checked" if th else "missing config")

    # 3. Connectivity & Radios
    def test_connectivity(self):
        suite = "Connectivity & Radios"
        self.section(suite)

        _, wifi = self.sh('dumpsys wifi | grep -E "Wi-Fi is|mWifiInfo" | head -n 2')
        wifi_on = "Wi-Fi is enabled" in wifi
        self.record(suite, "Wi-Fi STA", "PASS" if wifi_on else "WARN", "enabled" if wifi_on else "disabled")

        if not self.quick:
            _, orig_bt = self.sh("settings get global bluetooth_on")
            self.sh("cmd bluetooth_manager enable && sleep 3.5")
            _, bt_out = self.sh('dumpsys bluetooth_manager | grep -E "State:|Address:|crashed" | head -n 5')
            bt_ok = "State:         ON" in bt_out and "Bluetooth crashed 0 times" in bt_out
            mac_line = next((l.strip() for l in bt_out.splitlines() if "Address:" in l), "")
            self.record(suite, "Bluetooth enable/MAC/0-crash", "PASS" if bt_ok else "FAIL", mac_line or bt_out.replace("\n", "; "))
            if orig_bt.strip() == "0":
                self.sh("cmd bluetooth_manager disable && sleep 1.5")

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
                self.record(suite, "Wi-Fi Hotspot / SoftAP + netd BPF", "WARN", "netd tetherpost_counters iptables error")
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

    # 4. Media, Codecs & Hardware HALs
    def test_media_codecs_and_hals(self):
        suite = "Media, Codecs & Hardware HALs"
        self.section(suite)

        _, audio = self.sh('dumpsys media.audio_flinger 2>/dev/null | grep -m1 "Hardware status:" | grep -v "Broken pipe"')
        _, omx = self.sh('dumpsys media.player | grep -c "OMX\\.qcom"')
        _, c2 = self.sh('dumpsys media.player | grep -c "c2\\.android"')
        omx_cnt = int(omx) if omx.isdigit() else 0
        c2_cnt = int(c2) if c2.isdigit() else 0
        self.record(
            suite,
            "Audio HAL & registered codecs",
            "PASS" if "Hardware status: 0" in audio and omx_cnt >= 4 and c2_cnt >= 4 else "WARN",
            f"{audio}, OMX.qcom={omx_cnt}, c2.android={c2_cnt}",
        )

        self.run_live_codec_probe(suite)

        _, cam = self.sh('dumpsys media.camera | grep -E "Number of camera devices|Has a flash unit: true" | head -n 4')
        self.record(suite, "Camera HAL", "PASS" if "Number of camera devices: 2" in cam else "FAIL", cam.replace("\n", "; "))

        _, sens = self.sh('dumpsys sensorservice 2>/dev/null | grep -m1 "Total " | grep -v "Broken pipe"')
        m = re.search(r"Total\s+(\d+)", sens)
        scnt = int(m.group(1)) if m else 0
        self.record(suite, "Sensors HAL", "PASS" if scnt >= 30 else "FAIL", sens or "missing")

        _, fp = self.sh('dumpsys fingerprint | grep -E "Fps state|HAL deaths" | head -n 2')
        fp_ok = "HAL deaths since last reboot: 0" in fp
        self.record(suite, "Fingerprint HIDL", "PASS" if fp_ok else "FAIL", fp.replace("\n", "; "))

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

    def run_live_codec_probe(self, suite: str):
        if not self.codec_bundle:
            self.record(suite, "Live MediaCodec decode probe", "WARN", self.codec_skip_reason or "skipped")
            return

        remote_dir = "/data/local/tmp/neva_codec_test"
        _, sw_pid_before = self.sh("pidof media.swcodec")
        self.sh(f"rm -rf {remote_dir} && mkdir -p {remote_dir}")
        rc_push, out_push = self.adb("push", *[str(p) for p in self.codec_bundle], f"{remote_dir}/", timeout=60)
        if rc_push != 0:
            self.sh(f"rm -rf {remote_dir}")
            self.record(suite, "Live MediaCodec decode probe", "FAIL", f"adb push failed: {out_push[:120]}")
            return

        rc_probe, probe_out = self.sh(
            f"CLASSPATH={remote_dir}/classes.dex app_process64 /system/bin CodecProbe {remote_dir}",
            timeout=90,
        )
        _, sw_pid_after = self.sh("pidof media.swcodec")
        self.sh(f"rm -rf {remote_dir}")

        if rc_probe == 124:
            self.record(suite, "Live MediaCodec decode probe", "FAIL", probe_out)
            return

        grouped: Dict[str, List[Tuple[str, str, str]]] = {"HW": [], "SW": [], "AUDIO": []}
        for line in probe_out.splitlines():
            parts = line.strip().split("|", 3)
            if len(parts) == 4 and parts[1] in grouped:
                grouped[parts[1]].append((parts[0], parts[2], parts[3]))

        if not any(grouped.values()):
            self.record(suite, "Live MediaCodec decode probe", "FAIL", f"rc={rc_probe}: {probe_out[:120]}")
            return

        labels = {
            "HW": "HW Video Decoders (OMX.qcom)",
            "SW": "SW Video Decoders (c2.android)",
            "AUDIO": "Audio Decoders (c2.android)",
        }
        for grp in ("HW", "SW", "AUDIO"):
            items = [x for x in grouped[grp] if x[0] != "SKIP"]
            if not items:
                self.record(suite, labels[grp], "WARN", "no tests ran")
                continue
            fails = [f"{name}({detail})" for st, name, detail in items if st != "PASS"]
            sw_died = grp == "SW" and sw_pid_before and (sw_pid_before != sw_pid_after)
            if sw_died:
                fails.append(f"mediaswcodec restarted ({sw_pid_before}->{sw_pid_after or 'dead'})")
            if not fails:
                self.record(suite, labels[grp], "PASS", f"{len(items)}/{len(items)} decoded")
            else:
                self.record(suite, labels[grp], "FAIL", f"{len(items) - len([x for x in items if x[0] != 'PASS'])}/{len(items)} passed; " + "; ".join(fails[:2]))

    # 5. Core Apps & Settings Stability
    def test_core_apps_and_settings(self):
        suite = "Core Apps & Settings Stability"
        self.section(suite)

        self.sh("input keyevent KEYCODE_WAKEUP && wm dismiss-keyguard && logcat -b crash -c")

        dead = []
        tested = 0
        for pkg in CORE_APPS:
            _, p = self.sh(f"pm path {pkg} 2>/dev/null")
            if not p:
                continue
            tested += 1
            self.sh(f"monkey -p {pkg} -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1")
            time.sleep(1.3 if pkg == "com.android.settings" else 0.9)
            _, pid = self.sh(f"pidof {pkg}")
            if not pid:
                dead.append(pkg)
        self.record(suite, f"Core apps launch ({tested} tested)", "PASS" if not dead else "FAIL", "all alive" if not dead else f"dead={','.join(dead)}")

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
        summary = summarize_crash_buffer(crash)
        self.record(suite, "Post-test crash buffer empty", "PASS" if summary == "0 crashes" else "FAIL", summary)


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
    with tempfile.TemporaryDirectory(prefix="neva_codec_probe_") as td:
        ok_bundle, codec_files, skip_reason = prepare_codec_bundle(Path(td))
        if not ok_bundle:
            codec_files = None

        for ser, code in devices:
            runner = DeviceRunner(
                serial=ser,
                codename=code,
                quick=args.quick,
                codec_bundle=codec_files,
                codec_skip_reason=skip_reason,
            )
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
