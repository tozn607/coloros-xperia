#!/usr/bin/env python3
"""
Automated ADB live verification suite for ColorOS 17 Sony Xperia ports (poplar, apollo).

Suites covered:
  1. Boot & Stability: boot/provisioning, core daemons, init services, crash buffer,
     tombstones (all, with Docomo SO-05K pre-guard NFC exception), ANRs, kernel panics/oops,
     SELinux AVC seqno storm, idle logd runaway CPU.
  2. CPU & Hotplug: 8/8 online, unisolated & pinnable CPUs; apollo core_ctl & thermal-engine.
  3. Connectivity & Radios: Wi-Fi STA, Bluetooth toggle/MAC/0-crash, SoftAP/netd BPF,
     Cellular RIL/baseband, GNSS/GPS, NFC.
  4. Media, Codecs & Hardware HALs: Audio HAL, registered OMX/C2 codecs, live HW+SW
     MediaCodec decode (landscape, portrait can-swap-width-height, 1080p60 throughput),
     HW+SW video encode, audio encode, live AudioTrack PCM output, live EGL 1.5 / GLES 3.2
     render probe, Camera HAL, Sensors, Fingerprint HIDL, Vibrator, Backlight/Night Display,
     DRM daemons, WebView, Screencap.
  5. Core Apps & Settings Stability: core stock apps launch, Camera Device 0 open,
     core Settings intents, post-test crash buffer check.
  6. Graphics, Renderer & Performance: Vulkan HAL, SurfaceFlinger/RenderEngine/phase
     durations, live UI frame pacing (Launcher & SystemUI gfxinfo), CPU frequency boost &
     scheduler tuning (vendor_sched / WALT + stune), zRAM/VM/UFS I/O, core UI AOT status.
  7. Port Fixes & Regressions: default interactive Xperia LWP, static RRO overlays,
     Keystore2/Keymaster/Gatekeeper, sensor hardware features, OnePlus red '1' clock toggle,
     GMS whitelist/no_frozen/Quick Share QS tile, disabled OPLUS daemons & zero HAL spam.

Usage:
  ./test_device.py                       # Test all connected devices (full suite)
  ./test_device.py --quick               # Read-only fast checks (skip toggles/launches/UI swipes)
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
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple


DEVICE_META = {
    "poplar": {
        "camera_pkg": "com.sonyericsson.android.camera",
        "nfc_expected": "on",
        "gpu_name": "Adreno (TM) 540",
        "lwp_component": "XperiaXLiveWallpaperService",
        "display_overlay": "com.neva.poplar.display.overlay",
        "systemui_overlay": "com.neva.poplar.systemui.overlay",
    },
    "apollo": {
        "camera_pkg": "org.lineageos.aperture",
        "nfc_expected": "disabled",
        "gpu_name": "Adreno (TM) 630",
        "lwp_component": "VideoWallpaper$Black",
        "display_overlay": "com.neva.apollo.display.overlay",
        "systemui_overlay": "com.neva.apollo.systemui.overlay",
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

AOT_SPEED_PKGS = [
    "com.android.systemui",
    "com.android.launcher",
    "com.android.settings",
    "com.android.inputmethod.latin",
]

REQUIRED_SENSOR_FEATURES = [
    "android.hardware.sensor.accelerometer",
    "android.hardware.sensor.compass",
    "android.hardware.sensor.gyroscope",
    "android.hardware.sensor.light",
    "android.hardware.sensor.proximity",
]

DISABLED_OPLUS_DAEMONS = [
    "horae",
    "midasd",
    "oplus_kmsg_wb_helper",
    "oplus_theias",
]

FIXED_HAL_SPAM_REGEX = (
    "IThermal|bindOplusLocationService|IOplusProject|UAH_CLIENT|setUpFsverity|MinikinFontSkiaFactory"
)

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
        "  public static final String KEY_BIT_RATE = \"bitrate\";\n"
        "  public static final String KEY_FRAME_RATE = \"frame-rate\";\n"
        "  public static final String KEY_I_FRAME_INTERVAL = \"i-frame-interval\";\n"
        "  public static final String KEY_COLOR_FORMAT = \"color-format\";\n"
        "  public static final String KEY_AAC_PROFILE = \"aac-profile\";\n"
        "  public static MediaFormat createVideoFormat(String m, int w, int h) { return null; }\n"
        "  public static MediaFormat createAudioFormat(String m, int sr, int ch) { return null; }\n"
        "  public void setInteger(String k, int v) {}\n"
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
        "  public static final int CONFIGURE_FLAG_ENCODE = 1;\n"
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
    "android/media/AudioAttributes.java": (
        "package android.media;\npublic final class AudioAttributes {\n"
        "  public static final int USAGE_MEDIA = 1, CONTENT_TYPE_MUSIC = 2;\n"
        "  public static class Builder {\n"
        "    public Builder setUsage(int u) { return this; }\n"
        "    public Builder setContentType(int c) { return this; }\n"
        "    public AudioAttributes build() { return null; }\n  }\n}\n"
    ),
    "android/media/AudioFormat.java": (
        "package android.media;\npublic final class AudioFormat {\n"
        "  public static final int CHANNEL_OUT_STEREO = 12, ENCODING_PCM_16BIT = 2;\n"
        "  public static class Builder {\n"
        "    public Builder setEncoding(int e) { return this; }\n"
        "    public Builder setSampleRate(int s) { return this; }\n"
        "    public Builder setChannelMask(int c) { return this; }\n"
        "    public AudioFormat build() { return null; }\n  }\n}\n"
    ),
    "android/media/AudioTrack.java": (
        "package android.media;\npublic class AudioTrack {\n"
        "  public static final int MODE_STREAM = 1, STATE_INITIALIZED = 1;\n"
        "  public static int getMinBufferSize(int sr, int ch, int enc) { return 0; }\n"
        "  public static class Builder {\n"
        "    public Builder setAudioAttributes(AudioAttributes a) { return this; }\n"
        "    public Builder setAudioFormat(AudioFormat f) { return this; }\n"
        "    public Builder setBufferSizeInBytes(int b) { return this; }\n"
        "    public Builder setTransferMode(int m) { return this; }\n"
        "    public AudioTrack build() { return null; }\n  }\n"
        "  public int getState() { return 0; }\n"
        "  public int setVolume(float g) { return 0; }\n"
        "  public void play() {}\n"
        "  public int write(short[] d, int o, int s) { return 0; }\n"
        "  public void stop() {}\n"
        "  public void release() {}\n}\n"
    ),
    "android/opengl/EGLObjectHandle.java": "package android.opengl;\npublic abstract class EGLObjectHandle {}\n",
    "android/opengl/EGLDisplay.java": "package android.opengl;\npublic class EGLDisplay extends EGLObjectHandle {}\n",
    "android/opengl/EGLConfig.java": "package android.opengl;\npublic class EGLConfig extends EGLObjectHandle {}\n",
    "android/opengl/EGLContext.java": "package android.opengl;\npublic class EGLContext extends EGLObjectHandle {}\n",
    "android/opengl/EGLSurface.java": "package android.opengl;\npublic class EGLSurface extends EGLObjectHandle {}\n",
    "android/opengl/EGL14.java": (
        "package android.opengl;\npublic class EGL14 {\n"
        "  public static final int EGL_DEFAULT_DISPLAY=0, EGL_RENDERABLE_TYPE=0x3040, EGL_OPENGL_ES2_BIT=4,\n"
        "    EGL_SURFACE_TYPE=0x3033, EGL_PBUFFER_BIT=1, EGL_RED_SIZE=0x3024, EGL_GREEN_SIZE=0x3023,\n"
        "    EGL_BLUE_SIZE=0x3022, EGL_ALPHA_SIZE=0x3021, EGL_NONE=0x3038, EGL_CONTEXT_CLIENT_VERSION=0x3098,\n"
        "    EGL_WIDTH=0x3057, EGL_HEIGHT=0x3056;\n"
        "  public static final EGLContext EGL_NO_CONTEXT=null;\n"
        "  public static final EGLSurface EGL_NO_SURFACE=null;\n"
        "  public static EGLDisplay eglGetDisplay(int d){return null;}\n"
        "  public static boolean eglInitialize(EGLDisplay d, int[] maj, int mo, int[] min, int io){return false;}\n"
        "  public static boolean eglChooseConfig(EGLDisplay d, int[] a, int ao, EGLConfig[] c, int co, int cs, int[] n, int no){return false;}\n"
        "  public static EGLContext eglCreateContext(EGLDisplay d, EGLConfig c, EGLContext s, int[] a, int ao){return null;}\n"
        "  public static EGLSurface eglCreatePbufferSurface(EGLDisplay d, EGLConfig c, int[] a, int ao){return null;}\n"
        "  public static boolean eglMakeCurrent(EGLDisplay d, EGLSurface dr, EGLSurface rd, EGLContext c){return false;}\n"
        "  public static boolean eglDestroySurface(EGLDisplay d, EGLSurface s){return false;}\n"
        "  public static boolean eglDestroyContext(EGLDisplay d, EGLContext c){return false;}\n"
        "  public static boolean eglTerminate(EGLDisplay d){return false;}\n}\n"
    ),
    "android/opengl/GLES20.java": (
        "package android.opengl;\npublic class GLES20 {\n"
        "  public static final int GL_VENDOR=0x1F00, GL_RENDERER=0x1F01, GL_VERSION=0x1F02, GL_COLOR_BUFFER_BIT=0x4000;\n"
        "  public static String glGetString(int n){return null;}\n"
        "  public static void glClearColor(float r,float g,float b,float a){}\n"
        "  public static void glClear(int m){}\n"
        "  public static void glFinish(){}\n"
        "  public static int glGetError(){return 0;}\n}\n"
    ),
    "CodecProbe.java": r"""
import android.graphics.ImageFormat;
import android.media.*;
import android.opengl.*;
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
            long t0 = System.nanoTime();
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
            long ms = Math.max(1L, (System.nanoTime() - t0) / 1000000L);
            if (outFrames > 0) {
                long fps = (outFrames * 1000L) / ms;
                if (group.equals("FHD_HW") && fps < 60) {
                    System.out.println("FAIL|" + group + "|" + actual + "|frames=" + outFrames + " fps=" + fps + " (<60) ms=" + ms);
                } else {
                    System.out.println("PASS|" + group + "|" + actual + "|frames=" + outFrames + " fps=" + fps + " ms=" + ms);
                }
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

    static void testVideoEncode(String group, String codecName, String mime, int w, int h) {
        MediaCodec mc = null;
        try {
            mc = MediaCodec.createByCodecName(codecName);
            MediaFormat fmt = MediaFormat.createVideoFormat(mime, w, h);
            fmt.setInteger(MediaFormat.KEY_BIT_RATE, 1000000);
            fmt.setInteger(MediaFormat.KEY_FRAME_RATE, 30);
            fmt.setInteger(MediaFormat.KEY_I_FRAME_INTERVAL, 1);
            fmt.setInteger(MediaFormat.KEY_COLOR_FORMAT, 0x7f420888);
            long t0 = System.nanoTime();
            mc.configure(fmt, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE);
            mc.start();
            MediaCodec.BufferInfo info = new MediaCodec.BufferInfo();
            byte[] yuv = new byte[w * h * 3 / 2];
            int inFrames = 0, outPackets = 0, totalBytes = 0;
            boolean eosSent = false, outDone = false;
            long deadline = System.currentTimeMillis() + 5000;
            while (!outDone && System.currentTimeMillis() < deadline) {
                if (!eosSent) {
                    int idx = mc.dequeueInputBuffer(10000);
                    if (idx >= 0) {
                        if (inFrames < 10) {
                            ByteBuffer b = mc.getInputBuffer(idx);
                            b.clear();
                            int len = Math.min(b.remaining(), yuv.length);
                            b.put(yuv, 0, len);
                            mc.queueInputBuffer(idx, 0, len, inFrames * 33333L, 0);
                            inFrames++;
                        } else {
                            mc.queueInputBuffer(idx, 0, 0, 0, MediaCodec.BUFFER_FLAG_END_OF_STREAM);
                            eosSent = true;
                        }
                    }
                }
                int oidx = mc.dequeueOutputBuffer(info, 10000);
                if (oidx >= 0) {
                    if (info.size > 0) { outPackets++; totalBytes += info.size; }
                    mc.releaseOutputBuffer(oidx, false);
                    if ((info.flags & MediaCodec.BUFFER_FLAG_END_OF_STREAM) != 0) outDone = true;
                }
            }
            long ms = (System.nanoTime() - t0) / 1000000L;
            System.out.println((outPackets > 0 ? "PASS" : "FAIL") + "|" + group + "|" + codecName + "|pkts=" + outPackets + " bytes=" + totalBytes + " ms=" + ms);
        } catch (Throwable t) {
            String msg = t.getMessage() == null ? "" : t.getMessage().replace('\n', ' ').trim();
            System.out.println("FAIL|" + group + "|" + codecName + "|" + t.getClass().getSimpleName() + (msg.isEmpty() ? "" : ": " + msg));
        } finally {
            try { if (mc != null) { mc.stop(); mc.release(); } } catch (Throwable ignored) {}
        }
    }

    static void testAudioEncode(String group, String codecName, String mime) {
        MediaCodec mc = null;
        try {
            mc = MediaCodec.createByCodecName(codecName);
            MediaFormat fmt = MediaFormat.createAudioFormat(mime, 48000, 2);
            fmt.setInteger(MediaFormat.KEY_BIT_RATE, 128000);
            if (mime.equals("audio/mp4a-latm")) fmt.setInteger(MediaFormat.KEY_AAC_PROFILE, 2);
            long t0 = System.nanoTime();
            mc.configure(fmt, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE);
            mc.start();
            MediaCodec.BufferInfo info = new MediaCodec.BufferInfo();
            byte[] pcm = new byte[4096];
            int inCnt = 0, outPackets = 0, totalBytes = 0;
            boolean eosSent = false, outDone = false;
            long deadline = System.currentTimeMillis() + 5000;
            while (!outDone && System.currentTimeMillis() < deadline) {
                if (!eosSent) {
                    int idx = mc.dequeueInputBuffer(10000);
                    if (idx >= 0) {
                        if (inCnt < 12) {
                            ByteBuffer b = mc.getInputBuffer(idx);
                            b.clear();
                            int len = Math.min(b.remaining(), pcm.length);
                            b.put(pcm, 0, len);
                            mc.queueInputBuffer(idx, 0, len, inCnt * 21333L, 0);
                            inCnt++;
                        } else {
                            mc.queueInputBuffer(idx, 0, 0, 0, MediaCodec.BUFFER_FLAG_END_OF_STREAM);
                            eosSent = true;
                        }
                    }
                }
                int oidx = mc.dequeueOutputBuffer(info, 10000);
                if (oidx >= 0) {
                    if (info.size > 0) { outPackets++; totalBytes += info.size; }
                    mc.releaseOutputBuffer(oidx, false);
                    if ((info.flags & MediaCodec.BUFFER_FLAG_END_OF_STREAM) != 0) outDone = true;
                }
            }
            long ms = (System.nanoTime() - t0) / 1000000L;
            System.out.println((outPackets > 0 ? "PASS" : "FAIL") + "|" + group + "|" + codecName + "|pkts=" + outPackets + " bytes=" + totalBytes + " ms=" + ms);
        } catch (Throwable t) {
            String msg = t.getMessage() == null ? "" : t.getMessage().replace('\n', ' ').trim();
            System.out.println("FAIL|" + group + "|" + codecName + "|" + t.getClass().getSimpleName() + (msg.isEmpty() ? "" : ": " + msg));
        } finally {
            try { if (mc != null) { mc.stop(); mc.release(); } } catch (Throwable ignored) {}
        }
    }

    static void testAudioTrack() {
        AudioTrack at = null;
        try {
            int sr = 48000;
            int minBuf = AudioTrack.getMinBufferSize(sr, AudioFormat.CHANNEL_OUT_STEREO, AudioFormat.ENCODING_PCM_16BIT);
            at = new AudioTrack.Builder()
                .setAudioAttributes(new AudioAttributes.Builder()
                    .setUsage(AudioAttributes.USAGE_MEDIA)
                    .setContentType(AudioAttributes.CONTENT_TYPE_MUSIC).build())
                .setAudioFormat(new AudioFormat.Builder()
                    .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                    .setSampleRate(sr)
                    .setChannelMask(AudioFormat.CHANNEL_OUT_STEREO).build())
                .setBufferSizeInBytes(Math.max(minBuf, 4096))
                .setTransferMode(AudioTrack.MODE_STREAM)
                .build();
            int st = at.getState();
            at.setVolume(0.0f);
            at.play();
            short[] silence = new short[2048];
            int written = at.write(silence, 0, silence.length);
            at.stop();
            System.out.println((st == AudioTrack.STATE_INITIALIZED && written > 0 ? "PASS" : "FAIL")
                + "|AUDIO_OUT|AudioTrack|state=" + st + " minBuf=" + minBuf + " written=" + written);
        } catch (Throwable t) {
            String msg = t.getMessage() == null ? "" : t.getMessage().replace('\n', ' ').trim();
            System.out.println("FAIL|AUDIO_OUT|AudioTrack|" + t.getClass().getSimpleName() + (msg.isEmpty() ? "" : ": " + msg));
        } finally {
            try { if (at != null) at.release(); } catch (Throwable ignored) {}
        }
    }

    static void testEGL() {
        try {
            EGLDisplay dpy = EGL14.eglGetDisplay(EGL14.EGL_DEFAULT_DISPLAY);
            int[] vers = new int[2];
            if (!EGL14.eglInitialize(dpy, vers, 0, vers, 1)) {
                System.out.println("FAIL|EGL|EGL14|eglInitialize failed");
                return;
            }
            int[] cfgAttr = {
                EGL14.EGL_RENDERABLE_TYPE, EGL14.EGL_OPENGL_ES2_BIT,
                EGL14.EGL_SURFACE_TYPE, EGL14.EGL_PBUFFER_BIT,
                EGL14.EGL_RED_SIZE, 8, EGL14.EGL_GREEN_SIZE, 8, EGL14.EGL_BLUE_SIZE, 8, EGL14.EGL_ALPHA_SIZE, 8,
                EGL14.EGL_NONE
            };
            EGLConfig[] cfgs = new EGLConfig[1];
            int[] num = new int[1];
            EGL14.eglChooseConfig(dpy, cfgAttr, 0, cfgs, 0, 1, num, 0);
            EGLContext ctx = EGL14.eglCreateContext(dpy, cfgs[0], EGL14.EGL_NO_CONTEXT,
                new int[]{EGL14.EGL_CONTEXT_CLIENT_VERSION, 3, EGL14.EGL_NONE}, 0);
            EGLSurface surf = EGL14.eglCreatePbufferSurface(dpy, cfgs[0],
                new int[]{EGL14.EGL_WIDTH, 64, EGL14.EGL_HEIGHT, 64, EGL14.EGL_NONE}, 0);
            EGL14.eglMakeCurrent(dpy, surf, surf, ctx);
            String vendor = GLES20.glGetString(GLES20.GL_VENDOR);
            String renderer = GLES20.glGetString(GLES20.GL_RENDERER);
            String version = GLES20.glGetString(GLES20.GL_VERSION);
            GLES20.glClearColor(0.2f, 0.4f, 0.6f, 1.0f);
            GLES20.glClear(GLES20.GL_COLOR_BUFFER_BIT);
            GLES20.glFinish();
            int err = GLES20.glGetError();
            EGL14.eglMakeCurrent(dpy, EGL14.EGL_NO_SURFACE, EGL14.EGL_NO_SURFACE, EGL14.EGL_NO_CONTEXT);
            EGL14.eglDestroySurface(dpy, surf);
            EGL14.eglDestroyContext(dpy, ctx);
            EGL14.eglTerminate(dpy);
            boolean ok = err == 0 && renderer != null && renderer.contains("Adreno");
            System.out.println((ok ? "PASS" : "FAIL")
                + "|EGL|" + renderer + "|EGL " + vers[0] + "." + vers[1] + ", " + vendor + ", " + version + ", err=" + err);
        } catch (Throwable t) {
            String msg = t.getMessage() == null ? "" : t.getMessage().replace('\n', ' ').trim();
            System.out.println("FAIL|EGL|EGL14|" + t.getClass().getSimpleName() + (msg.isEmpty() ? "" : ": " + msg));
        }
    }

    public static void main(String[] args) {
        String dir = args.length > 0 ? args[0] : "/data/local/tmp/neva_codec_test";
        // Landscape HW decode
        testDecode("HW", dir + "/test_h264_aac.mp4", "video/", "OMX.qcom.video.decoder.avc", true);
        testDecode("HW", dir + "/test_hevc_aac.mp4", "video/", "OMX.qcom.video.decoder.hevc", true);
        testDecode("HW", dir + "/test_vp9_opus.webm", "video/", "OMX.qcom.video.decoder.vp9", true);
        // Portrait HW decode (verifies can-swap-width-height)
        testDecode("PORTRAIT_HW", dir + "/p_h264.mp4", "video/", "OMX.qcom.video.decoder.avc", true);
        testDecode("PORTRAIT_HW", dir + "/p_hevc.mp4", "video/", "OMX.qcom.video.decoder.hevc", true);
        testDecode("PORTRAIT_HW", dir + "/p_vp9.webm", "video/", "OMX.qcom.video.decoder.vp9", true);
        // 1080p60 HW decode throughput
        testDecode("FHD_HW", dir + "/fhd_h264.mp4", "video/", "OMX.qcom.video.decoder.avc", true);
        testDecode("FHD_HW", dir + "/fhd_hevc.mp4", "video/", "OMX.qcom.video.decoder.hevc", true);
        // SW video decode
        testDecode("SW", dir + "/test_h264_aac.mp4", "video/", "c2.android.avc.decoder", true);
        testDecode("SW", dir + "/test_hevc_aac.mp4", "video/", "c2.android.hevc.decoder", true);
        testDecode("SW", dir + "/test_vp9_opus.webm", "video/", "c2.android.vp9.decoder", true);
        testDecode("SW", dir + "/test_av1.mp4", "video/", "c2.android.av1-dav1d.decoder", true);
        // Audio decode
        testDecode("AUDIO", dir + "/test_h264_aac.mp4", "audio/", "c2.android.aac.decoder", false);
        testDecode("AUDIO", dir + "/test_vp9_opus.webm", "audio/", "c2.android.opus.decoder", false);
        // HW & SW video encode
        testVideoEncode("VID_ENC", "OMX.qcom.video.encoder.avc", "video/avc", 640, 360);
        testVideoEncode("VID_ENC", "OMX.qcom.video.encoder.hevc", "video/hevc", 640, 360);
        testVideoEncode("VID_ENC", "OMX.qcom.video.encoder.vp8", "video/x-vnd.on2.vp8", 640, 360);
        testVideoEncode("VID_ENC", "c2.android.avc.encoder", "video/avc", 640, 360);
        // Audio encode
        testAudioEncode("AUD_ENC", "c2.android.aac.encoder", "audio/mp4a-latm");
        testAudioEncode("AUD_ENC", "c2.android.opus.encoder", "audio/opus");
        // Live AudioTrack & EGL/GLES render probes
        testAudioTrack();
        testEGL();
        System.out.flush();
        System.exit(0);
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
    """Compile CodecProbe.dex and generate tiny test media clips on the host."""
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
        ("p_h264.mp4", [ffmpeg, "-y", "-hide_banner", "-loglevel", "error", "-f", "lavfi", "-i", "testsrc=duration=0.5:size=360x640:rate=30", "-c:v", "libx264", "-pix_fmt", "yuv420p"]),
        ("p_hevc.mp4", [ffmpeg, "-y", "-hide_banner", "-loglevel", "error", "-f", "lavfi", "-i", "testsrc=duration=0.5:size=360x640:rate=30", "-c:v", "libx265", "-tag:v", "hvc1", "-pix_fmt", "yuv420p"]),
        ("p_vp9.webm", [ffmpeg, "-y", "-hide_banner", "-loglevel", "error", "-f", "lavfi", "-i", "testsrc=duration=0.5:size=360x640:rate=30", "-c:v", "libvpx-vp9", "-pix_fmt", "yuv420p"]),
        ("fhd_h264.mp4", [ffmpeg, "-y", "-hide_banner", "-loglevel", "error", "-f", "lavfi", "-i", "testsrc=duration=1.0:size=1920x1080:rate=60", "-c:v", "libx264", "-preset", "ultrafast", "-pix_fmt", "yuv420p"]),
        ("fhd_hevc.mp4", [ffmpeg, "-y", "-hide_banner", "-loglevel", "error", "-f", "lavfi", "-i", "testsrc=duration=1.0:size=1920x1080:rate=60", "-c:v", "libx265", "-preset", "ultrafast", "-tag:v", "hvc1", "-pix_fmt", "yuv420p"]),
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


def parse_gfxinfo(text: str) -> Dict[str, Optional[float]]:
    out: Dict[str, Optional[float]] = {"total": None, "jank_pct": None, "p50": None, "p90": None}
    mt = re.search(r"Total frames rendered:\s*(\d+)", text)
    if mt:
        out["total"] = float(mt.group(1))
    mj = re.search(r"Janky frames:\s*\d+\s*\(([\d.]+)%\)", text)
    if mj:
        out["jank_pct"] = float(mj.group(1))
    m50 = re.search(r"50th percentile:\s*(\d+)ms", text)
    if m50:
        out["p50"] = float(m50.group(1))
    m90 = re.search(r"90th percentile:\s*(\d+)ms", text)
    if m90:
        out["p90"] = float(m90.group(1))
    return out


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
        self.test_graphics_and_performance()
        self.test_port_fixes_and_regressions()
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

        # Inspect ALL tombstones (do not filter out pre-NTP 1970/2025 timestamps)
        _, tomb_out = self.sh(
            'for f in /data/tombstones/tombstone_[0-9][0-9]; do '
            '  [ -f "$f" ] || continue; '
            '  grep -m1 "^Cmdline:" "$f"; '
            'done; '
            '[ -f /data/neva/.disable_nfc ] && echo "__DISABLE_NFC__=1"'
        )
        disable_nfc = "__DISABLE_NFC__=1" in tomb_out
        tomb_cmds = Counter()
        for ln in tomb_out.splitlines():
            m = re.match(r"Cmdline:\s*(\S+)", ln.strip())
            if m:
                tomb_cmds[m.group(1)] += 1
        if not tomb_cmds:
            self.record(suite, "No tombstones", "PASS", "clean")
        elif (
            self.codename == "apollo"
            and disable_nfc
            and set(tomb_cmds.keys()) == {"/vendor/bin/hw/android.hardware.nfc-service.nxp"}
        ):
            cnt = tomb_cmds["/vendor/bin/hw/android.hardware.nfc-service.nxp"]
            self.record(suite, "No tombstones", "WARN", f"{cnt} pre-guard Docomo NFC tombstone(s)")
        else:
            desc = ", ".join(f"{k} x{v}" for k, v in tomb_cmds.most_common(4))
            self.record(suite, "No tombstones", "FAIL", f"{sum(tomb_cmds.values())} total: {desc}")

        # ANR check
        _, anr_out = self.sh(
            'for f in /data/anr/anr_*; do '
            '  [ -f "$f" ] || continue; '
            '  subj=$(grep -m1 "^Subject:" "$f" | sed "s/^Subject: //"); '
            '  wd=$(grep -m1 "^Watchdog-Type:" "$f" | sed "s/^Watchdog-Type: //"); '
            '  echo "ANR|${wd}|${subj}"; '
            'done'
        )
        anr_lines = [l for l in anr_out.splitlines() if l.startswith("ANR|")]
        if not anr_lines:
            self.record(suite, "No ANRs / pre_watchdog", "PASS", "clean")
        else:
            wd_cnt = sum(1 for l in anr_lines if l.startswith("ANR|pre_watchdog|"))
            first_subj = anr_lines[0].split("|", 2)[2][:70]
            self.record(
                suite,
                "No ANRs / pre_watchdog",
                "WARN",
                f"{len(anr_lines)} ANR(s) ({wd_cnt} pre_watchdog); e.g. {first_subj}",
            )

        # Kernel panics/oops & SELinux AVC seqno storm using non-blocking dmesg -S
        rc_dm, panics = self.sh(
            '(dmesg -S 2>/dev/null || timeout 5 dmesg 2>/dev/null) | '
            'grep -vE "avc:  denied" | '
            'grep -iE "kernel panic|(^|[^a-zA-Z])(BUG|Oops):|Unable to handle kernel"',
            timeout=15,
        )
        if rc_dm == 124:
            self.record(suite, "No kernel panics/oops", "FAIL", panics)
        else:
            self.record(suite, "No kernel panics/oops", "PASS" if not panics else "FAIL", panics.splitlines()[0][:100] if panics else "clean")

        rc_sq, seqno_cnt_s = self.sh(
            '(dmesg -S 2>/dev/null || timeout 5 dmesg 2>/dev/null) | '
            'grep -cE "SELinux: avc:  seqno [0-9]+ < latest_notif [0-9]+"',
            timeout=15,
        )
        seqno_cnt = int(seqno_cnt_s.splitlines()[-1]) if seqno_cnt_s and seqno_cnt_s.splitlines()[-1].isdigit() else 0
        if rc_sq == 124:
            self.record(suite, "No SELinux AVC seqno storm", "FAIL", "dmesg timeout")
        elif seqno_cnt > 0:
            self.record(suite, "No SELinux AVC seqno storm", "FAIL", f"{seqno_cnt} seqno < latest_notif lines in dmesg")
        else:
            self.record(suite, "No SELinux AVC seqno storm", "PASS", "0 lines")

        # Idle logd runaway CPU check
        _, logd_line = self.sh('top -b -n 1 -o PID,%CPU,ARGS 2>/dev/null | grep -E " logd$" | head -n 1')
        logd_cpu = 0.0
        parts = logd_line.split()
        if len(parts) >= 2:
            try:
                logd_cpu = float(parts[1])
            except ValueError:
                logd_cpu = 0.0
        self.record(
            suite,
            "Idle logd CPU normal (<40%)",
            "PASS" if logd_cpu < 40.0 else "FAIL",
            f"logd={logd_cpu:.1f}% CPU",
        )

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
            self.sh("cmd wifi stop-softap 2>/dev/null; sleep 0.5")
            if self.codename == "apollo" and orig_wifi_on:
                self.sh("cmd wifi set-wifi-enabled disabled && sleep 2")
            self.sh('logcat -b main -b system -c && cmd wifi start-softap "NevaTestAP" wpa2 "12345678" -b 2')
            time.sleep(3.5)
            _, ap_ifaces = self.sh('ip -o addr show | grep -E "wlan[12]|ap|softap" | awk "{print \\$2,\\$4}"')
            rc_err, ap_errs = self.sh(
                'logcat -b main -b system -d | grep -v "adbd" | '
                'grep -E "tetherpost_counters|prog_tethering_stats|iptablesRestoreFunction add v[46].*return -1" | head -n 3',
                timeout=15,
            )
            self.sh("cmd wifi stop-softap")
            if self.codename == "apollo" and orig_wifi_on:
                self.sh("cmd wifi set-wifi-enabled enabled && sleep 2")

            if rc_err == 124:
                self.record(suite, "Wi-Fi Hotspot / SoftAP", "FAIL", "logcat timeout checking netd errors")
            elif ap_errs:
                self.record(suite, "Wi-Fi Hotspot / SoftAP + netd BPF", "WARN", ap_errs.splitlines()[0][:100])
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

        # Wake screen so backlight sysfs reflects active brightness instead of 0
        self.sh("input keyevent KEYCODE_WAKEUP && sleep 0.3")
        _, bl_out = self.sh(
            'b=$(cat /sys/class/leds/lcd-backlight/brightness /sys/class/backlight/*/brightness 2>/dev/null | head -n 1); '
            'm=$(cat /sys/class/leds/lcd-backlight/max_brightness /sys/class/backlight/*/max_brightness 2>/dev/null | head -n 1); '
            'echo "${b:-missing}/${m:-?}"'
        )
        bl_val = 0
        if "/" in bl_out and bl_out.split("/", 1)[0].isdigit():
            bl_val = int(bl_out.split("/", 1)[0])
        if not self.quick:
            self.sh("settings put secure night_display_activated 1 && sleep 0.4")
            _, nd = self.sh('dumpsys color_display | grep -A 2 "Night display:"')
            self.sh("settings put secure night_display_activated 0")
            nd_ok = "Activated: true" in nd
            self.record(
                suite,
                "Backlight & Night Display",
                "PASS" if (bl_val > 0 and nd_ok) else "WARN",
                f"brightness={bl_out}, nd_ok={nd_ok}",
            )
        else:
            self.record(suite, "Backlight sysfs", "PASS" if bl_val > 0 else "WARN", f"brightness={bl_out}")

        _, drm = self.sh('ps -ef | grep -iE "widevine|clearkey|drmserver" | grep -v grep | wc -l')
        drm_cnt = int(drm) if drm.isdigit() else 0
        self.record(suite, "DRM daemons (Widevine/Clearkey)", "PASS" if drm_cnt >= 3 else "FAIL", f"{drm_cnt} running")

        _, wv = self.sh('dumpsys webviewupdate | grep -m1 "Current WebView package"')
        self.record(suite, "WebView provider", "PASS" if "com.android.webview" in wv else "FAIL", wv)

        _, sc = self.sh("screencap -p /data/local/tmp/neva_test_sc.png && ls -l /data/local/tmp/neva_test_sc.png && rm -f /data/local/tmp/neva_test_sc.png")
        self.record(suite, "Screencap", "PASS" if "neva_test_sc.png" in sc else "FAIL", sc.split()[-4] + " bytes" if len(sc.split()) >= 5 else sc)

    def run_live_codec_probe(self, suite: str):
        if not self.codec_bundle:
            self.record(suite, "Live MediaCodec/Audio/EGL probe", "WARN", self.codec_skip_reason or "skipped")
            return

        remote_dir = "/data/local/tmp/neva_codec_test"
        _, sw_pid_before = self.sh("pidof media.swcodec")
        self.sh(f"rm -rf {remote_dir} && mkdir -p {remote_dir}")
        rc_push, out_push = self.adb("push", *[str(p) for p in self.codec_bundle], f"{remote_dir}/", timeout=60)
        if rc_push != 0:
            self.sh(f"rm -rf {remote_dir}")
            self.record(suite, "Live MediaCodec/Audio/EGL probe", "FAIL", f"adb push failed: {out_push[:120]}")
            return

        rc_probe, probe_out = self.sh(
            f"CLASSPATH={remote_dir}/classes.dex app_process64 /system/bin CodecProbe {remote_dir}",
            timeout=90,
        )
        _, sw_pid_after = self.sh("pidof media.swcodec")
        self.sh(f"rm -rf {remote_dir}")

        if rc_probe == 124:
            self.record(suite, "Live MediaCodec/Audio/EGL probe", "FAIL", probe_out)
            return

        groups = ("HW", "PORTRAIT_HW", "FHD_HW", "SW", "AUDIO", "VID_ENC", "AUD_ENC", "AUDIO_OUT", "EGL")
        grouped: Dict[str, List[Tuple[str, str, str]]] = {g: [] for g in groups}
        for line in probe_out.splitlines():
            parts = line.strip().split("|", 3)
            if len(parts) == 4 and parts[1] in grouped:
                grouped[parts[1]].append((parts[0], parts[2], parts[3]))

        if not any(grouped.values()):
            self.record(suite, "Live MediaCodec/Audio/EGL probe", "FAIL", f"rc={rc_probe}: {probe_out[:120]}")
            return

        labels = {
            "HW": "HW Video Decoders (landscape)",
            "PORTRAIT_HW": "HW Video Decoders (portrait swap)",
            "FHD_HW": "1080p60 HW Decode throughput",
            "SW": "SW Video Decoders (c2.android)",
            "AUDIO": "Audio Decoders (c2.android)",
            "VID_ENC": "Video Encoders (HW+SW)",
            "AUD_ENC": "Audio Encoders (c2.android)",
            "AUDIO_OUT": "Live AudioTrack 48kHz PCM out",
            "EGL": "Live EGL 1.5 / GLES 3.2 render",
        }
        for grp in groups:
            items = [x for x in grouped[grp] if x[0] != "SKIP"]
            if not items:
                self.record(suite, labels[grp], "WARN", "no tests ran")
                continue
            fails = [f"{name}({detail})" for st, name, detail in items if st != "PASS"]
            sw_died = grp == "SW" and sw_pid_before and (sw_pid_before != sw_pid_after)
            if sw_died:
                fails.append(f"mediaswcodec restarted ({sw_pid_before}->{sw_pid_after or 'dead'})")
            if not fails:
                if grp in ("AUDIO_OUT", "EGL"):
                    self.record(suite, labels[grp], "PASS", f"{items[0][1]}: {items[0][2]}")
                elif grp == "FHD_HW":
                    summary = ", ".join(f"{name.rsplit('.', 1)[-1]} {detail}" for _, name, detail in items)
                    self.record(suite, labels[grp], "PASS", summary)
                else:
                    self.record(suite, labels[grp], "PASS", f"{len(items)}/{len(items)} passed")
            else:
                passed = len([x for x in items if x[0] == "PASS"])
                self.record(suite, labels[grp], "FAIL", f"{passed}/{len(items)} passed; " + "; ".join(fails[:2]))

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

    # 6. Graphics, Renderer & Performance
    def test_graphics_and_performance(self):
        suite = "Graphics, Renderer & Performance"
        self.section(suite)

        # Vulkan HAL (cmd gpu vkjson)
        _, vk = self.sh('cmd gpu vkjson 2>/dev/null | grep -E "deviceName|apiVersion" | head -n 6')
        exp_gpu = self.meta.get("gpu_name", "Adreno")
        vk_ok = exp_gpu in vk and "apiVersion" in vk
        m_dev = re.search(r'"deviceName"\s*:\s*"([^"]+)"', vk)
        self.record(
            suite,
            "Vulkan HAL (vkjson)",
            "PASS" if vk_ok else "FAIL",
            m_dev.group(1) if m_dev else (vk.replace("\n", "; ")[:80] or "missing"),
        )

        # SurfaceFlinger & RenderEngine & phase durations
        _, sf = self.sh(
            'dumpsys SurfaceFlinger 2>/dev/null | grep -E "GLES:|activeMode=" | head -n 4; '
            'echo "re=$(getprop debug.renderengine.backend)"; '
            'echo "hwui=$(getprop debug.hwui.renderer)"; '
            'echo "sf_dur=$(getprop debug.sf.late.sf.duration)"; '
            'echo "app_dur=$(getprop debug.sf.late.app.duration)"; '
            'echo "use_dur=$(getprop debug.sf.use_phase_offsets_as_durations)"'
        )
        sf_kv = dict(line.split("=", 1) for line in sf.splitlines() if "=" in line and not line.strip().startswith("activeMode="))
        sf_ok = (
            "GLES: Qualcomm, Adreno" in sf
            and "60.00 Hz" in sf
            and sf_kv.get("re") == "skiagl"
            and sf_kv.get("hwui") == "skiagl"
            and sf_kv.get("sf_dur") == "5000000"
            and sf_kv.get("app_dur") == "10500000"
            and sf_kv.get("use_dur") == "1"
        )
        self.record(
            suite,
            "SurfaceFlinger / RenderEngine / durations",
            "PASS" if sf_ok else "WARN",
            f"re={sf_kv.get('re')}, hwui={sf_kv.get('hwui')}, sf={sf_kv.get('sf_dur')}, app={sf_kv.get('app_dur')}, use_dur={sf_kv.get('use_dur')}",
        )

        # Live UI Frame Pacing (full mode only)
        if not self.quick:
            _, ui_out = self.sh(
                'input keyevent KEYCODE_WAKEUP; sleep 0.3; '
                'wm dismiss-keyguard; sleep 0.3; '
                'input keyevent KEYCODE_HOME; sleep 0.5; '
                'dumpsys gfxinfo com.android.launcher reset >/dev/null 2>&1; '
                'dumpsys gfxinfo com.android.systemui reset >/dev/null 2>&1; '
                'input swipe 900 1000 180 1000 200; sleep 0.6; '
                'input swipe 180 1000 900 1000 200; sleep 0.6; '
                'input swipe 540 30 540 1200 250; sleep 0.8; '
                'input swipe 540 1200 540 200 250; sleep 0.6; '
                'echo "===LAUNCHER==="; dumpsys gfxinfo com.android.launcher 2>/dev/null | grep -E "Total frames|Janky frames:|50th percentile|90th percentile"; '
                'echo "===SYSTEMUI==="; dumpsys gfxinfo com.android.systemui 2>/dev/null | grep -E "Total frames|Janky frames:|50th percentile|90th percentile"',
                timeout=30,
            )
            l_txt, s_txt = "", ""
            if "===LAUNCHER===" in ui_out and "===SYSTEMUI===" in ui_out:
                l_txt = ui_out.split("===LAUNCHER===", 1)[1].split("===SYSTEMUI===", 1)[0]
                s_txt = ui_out.split("===SYSTEMUI===", 1)[1]
            lg = parse_gfxinfo(l_txt)
            sg = parse_gfxinfo(s_txt)
            l_p50 = lg["p50"]
            status = "PASS" if (l_p50 is not None and l_p50 <= 20) else "WARN"
            self.record(
                suite,
                "Live UI frame pacing (Launcher & SystemUI)",
                status,
                f"Launcher p50={lg['p50']}ms p90={lg['p90']}ms jank={lg['jank_pct']}%; "
                f"SystemUI p50={sg['p50']}ms p90={sg['p90']}ms jank={sg['jank_pct']}%",
            )

        # CPU Frequency Boost & Scheduler Tuning
        _, cpu_perf = self.sh(
            'for i in 1 2 3 4 5 6 7 8; do (awk "BEGIN{for(i=0;i<2000000;i++) x+=i}" >/dev/null 2>&1) & done; '
            'sleep 0.4; '
            'for c in 0 4; do '
            '  cur=$(cat /sys/devices/system/cpu/cpu$c/cpufreq/scaling_cur_freq 2>/dev/null || echo 0); '
            '  hw=$(cat /sys/devices/system/cpu/cpu$c/cpufreq/cpuinfo_max_freq 2>/dev/null || echo 0); '
            '  hi=$(cat /sys/devices/system/cpu/cpu$c/cpufreq/schedutil/hispeed_freq 2>/dev/null || echo ""); '
            '  dl=$(cat /sys/devices/system/cpu/cpu$c/cpufreq/schedutil/down_rate_limit_us 2>/dev/null || echo ""); '
            '  echo "cpu$c=$cur/$hw hi=$hi dl=$dl"; '
            'done; wait; '
            'if [ -d /proc/vendor_sched ]; then '
            '  echo "vsched=$(cat /proc/vendor_sched/ta_prefer_idle 2>/dev/null)/$(cat /proc/vendor_sched/fg_prefer_idle 2>/dev/null)/$(cat /proc/vendor_sched/sf_prefer_idle 2>/dev/null)"; '
            'else '
            '  echo "walt=$(cat /proc/sys/kernel/sched_downmigrate 2>/dev/null)/$(cat /proc/sys/kernel/sched_upmigrate 2>/dev/null)"; '
            '  echo "stune=$( [ -d /dev/stune/top-app ] && [ -d /dev/stune/foreground ] && echo ok || echo missing )"; '
            'fi'
        )
        boost_ok = True
        for c in (0, 4):
            m = re.search(rf"cpu{c}=(\d+)/(\d+)", cpu_perf)
            if not m or int(m.group(2)) == 0 or (int(m.group(1)) / int(m.group(2))) < 0.90:
                boost_ok = False
        if self.codename == "poplar":
            sched_ok = "vsched=true/true/true" in cpu_perf
        else:
            sched_ok = "walt=45/65" in cpu_perf and "stune=ok" in cpu_perf
        self.record(
            suite,
            "CPU boost & scheduler tuning",
            "PASS" if (boost_ok and sched_ok) else "WARN",
            cpu_perf.replace("\n", "; "),
        )

        # zRAM, VM & UFS I/O
        _, io_out = self.sh(
            'echo "zram=$(cat /sys/block/zram0/disksize 2>/dev/null || echo 0)"; '
            'echo "alg=$(cat /sys/block/zram0/comp_algorithm 2>/dev/null)"; '
            'echo "swap=$(cat /proc/sys/vm/swappiness 2>/dev/null)"; '
            'echo "pc=$(cat /proc/sys/vm/page-cluster 2>/dev/null)"; '
            'echo "sched=$(cat /sys/block/sda/queue/scheduler 2>/dev/null)"; '
            'echo "ra=$(cat /sys/block/sda/queue/read_ahead_kb 2>/dev/null)"'
        )
        ikv = dict(line.split("=", 1) for line in io_out.splitlines() if "=" in line)
        zram_b = int(ikv["zram"]) if ikv.get("zram", "").isdigit() else 0
        sched = ikv.get("sched", "")
        sched_ok = ("[noop]" in sched or "[deadline]" in sched) and "[cfq]" not in sched
        io_ok = zram_b >= 2147483648 and "[lz4]" in ikv.get("alg", "") and ikv.get("swap") == "100" and ikv.get("pc") == "0" and sched_ok and ikv.get("ra") == "128"
        self.record(
            suite,
            "zRAM / VM / UFS I/O tuning",
            "PASS" if io_ok else "WARN",
            f"zram={zram_b // (1024 * 1024)}MiB alg={ikv.get('alg')} swappiness={ikv.get('swap')} pc={ikv.get('pc')} sched={sched} ra={ikv.get('ra')}",
        )

        # Core UI AOT (neva_core_dexopt)
        _, stamp = self.sh("cat /data/neva/.core_dexopt_stamp 2>/dev/null")
        not_speed = []
        for pkg in AOT_SPEED_PKGS:
            _, st = self.sh(f'pm dump {pkg} 2>/dev/null | grep -m1 "status="')
            if "status=speed" not in st:
                not_speed.append(pkg.rsplit(".", 1)[-1])
        aot_ok = bool(stamp) and not not_speed
        self.record(
            suite,
            "Core UI AOT (neva_core_dexopt)",
            "PASS" if aot_ok else "FAIL",
            f"stamp={'ok' if stamp else 'missing'}, {len(AOT_SPEED_PKGS) - len(not_speed)}/{len(AOT_SPEED_PKGS)} speed"
            + (f" (missing={','.join(not_speed)})" if not_speed else ""),
        )

    # 7. Port Fixes & Regressions
    def test_port_fixes_and_regressions(self):
        suite = "Port Fixes & Regressions"
        self.section(suite)

        # Default interactive Xperia LWP
        exp_lwp = self.meta.get("lwp_component", "")
        _, wp = self.sh('dumpsys wallpaper 2>/dev/null | grep -E "mWallpaperComponent=|engine\\(s\\):" | head -n 6')
        wp_ok = bool(exp_lwp) and exp_lwp in wp and "engine(s): Proxy@" in wp
        self.record(suite, "Default interactive Xperia LWP", "PASS" if wp_ok else "FAIL", f"expected={exp_lwp}, active_engine={'Proxy@' in wp}")

        # Static RRO overlays
        _, ov = self.sh("cmd overlay list 2>/dev/null | grep -iE 'neva\\.(poplar|apollo)\\.'")
        disp_ov = self.meta.get("display_overlay", "")
        sysui_ov = self.meta.get("systemui_overlay", "")
        ov_ok = f"[x] {disp_ov}" in ov and f"[x] {sysui_ov}" in ov
        self.record(suite, "Static RRO overlays enabled", "PASS" if ov_ok else "FAIL", ov.replace("\n", "; ") or "none")

        # Keystore2 / Keymaster / Gatekeeper
        _, sec_ps = self.sh('ps -ef | grep -E "keystore2|keymaster@3\\.0|gatekeeper" | grep -v grep')
        has_ks = "keystore2" in sec_ps
        has_km = "keymaster@3.0" in sec_ps
        has_gk = "gatekeeper" in sec_ps
        self.record(
            suite,
            "Keystore2 / Keymaster / Gatekeeper",
            "PASS" if (has_ks and has_km and has_gk) else "FAIL",
            f"keystore2={has_ks}, keymaster={has_km}, gatekeeper={has_gk}",
        )

        # Hardware sensor features
        _, feats = self.sh("pm list features 2>/dev/null")
        missing_feats = [f.rsplit(".", 1)[-1] for f in REQUIRED_SENSOR_FEATURES if f"feature:{f}" not in feats]
        self.record(
            suite,
            "Hardware sensor features declared",
            "PASS" if not missing_feats else "WARN",
            "all present" if not missing_feats else f"missing={','.join(missing_feats)}",
        )

        # OnePlus red '1' clock default
        _, red_one = self.sh("settings get system oneplus_red_one_enable")
        self.record(suite, "OnePlus red '1' clock default OFF", "PASS" if red_one.strip() == "0" else "WARN", f"value={red_one.strip()}")

        # GMS whitelist, no_frozen & Quick Share QS tile
        _, gms_chk = self.sh(
            'wl=$(dumpsys deviceidle whitelist 2>/dev/null); '
            'nf=$(settings get secure no_frozen 2>/dev/null); '
            'qs=$(settings get secure oplus_sysui_qs_tiles 2>/dev/null); '
            'wl_ok=1; nf_ok=1; '
            'for p in com.google.android.gms com.google.android.gsf com.android.vending; do '
            '  echo "$wl" | grep -q "$p" || wl_ok=0; '
            '  case ",$nf," in *",$p,"*) ;; *) nf_ok=0 ;; esac; '
            'done; '
            'qs_ok=0; case "$qs" in *SharingTileService*) qs_ok=1 ;; esac; '
            'echo "wl=$wl_ok nf=$nf_ok qs=$qs_ok"'
        )
        gkv = dict(tok.split("=", 1) for tok in gms_chk.split() if "=" in tok)
        gms_ok = gkv.get("wl") == "1" and gkv.get("nf") == "1" and gkv.get("qs") == "1"
        self.record(
            suite,
            "GMS whitelist, no_frozen & Quick Share tile",
            "PASS" if gms_ok else "WARN",
            gms_chk or "unknown",
        )

        # Disabled OPLUS daemons
        running_bad = []
        for d in DISABLED_OPLUS_DAEMONS:
            _, st = self.sh(f"getprop init.svc.{d}")
            if st.strip() == "running":
                running_bad.append(d)
        self.record(
            suite,
            "Disabled OPLUS daemons stopped",
            "PASS" if not running_bad else "FAIL",
            "all stopped" if not running_bad else f"running={','.join(running_bad)}",
        )

        # Bluetooth audio policy & HAL
        _, bt_ap = self.sh(
            'dumpsys media.audio_policy 2>/dev/null | grep -E "Config source:|Handle: [0-9]+;" | head -n 15; '
            'echo "===OFFLOAD==="; '
            'dumpsys bluetooth_manager 2>/dev/null | grep -m1 "mA2dpOffloadEnabled" || true'
        )
        cfg_src = ""
        hw_mods = []
        offload_enabled = None
        for line in bt_ap.splitlines():
            s = line.strip()
            if s.startswith("Config source:"):
                cfg_src = s.split(":", 1)[1].strip()
            elif s.startswith(("1.", "2.", "3.", "4.", "5.", "6.")) and "Handle:" in s:
                m = re.search(r'"([^"]+)"', s)
                if m:
                    hw_mods.append(m.group(1))
            elif "mA2dpOffloadEnabled:" in s:
                offload_enabled = s.split(":", 1)[1].strip().lower() == "true"
        src_ok = cfg_src.startswith("/vendor/etc/")
        bt_mod_ok = True if offload_enabled else ("bluetooth" in hw_mods)
        bt_ap_ok = src_ok and bt_mod_ok
        bt_detail = f"src={cfg_src or 'unknown'}, mods={','.join(hw_mods) or 'none'}, offload={offload_enabled}"
        self.record(suite, "Bluetooth audio policy & HAL", "PASS" if bt_ap_ok else "FAIL", bt_detail)

        # Zero fixed HAL spam in main/system logcat (E/W only; ignore benign I logs)
        _, spam = self.sh(
            f'logcat -b main -b system -d | grep -v "adbd" | grep -E " [EW] .*({FIXED_HAL_SPAM_REGEX})" | head -n 5',
            timeout=15,
        )
        spam_lines = [l for l in spam.splitlines() if l.strip()]
        self.record(
            suite,
            "Zero fixed HAL/framework spam",
            "PASS" if not spam_lines else "FAIL",
            "0 hits" if not spam_lines else f"{len(spam_lines)}+ hit(s): {spam_lines[0][:90]}",
        )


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
    parser.add_argument("--quick", "-q", action="store_true", help="Read-only quick checks (skip toggles/launches/UI swipes)")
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
