#!/usr/bin/env python3
"""
Sony Xperia XZ2 Compact (apollo / sdm845) Compatibility Module (order=30)
Handles XZ2c-specific hardware, Linux 4.9 compat (Bionic MADV_WIPEONFORK, EROFS->EXT4 APEXes,
/system/xinit first-stage init, BPF/netbpfload, ashmem/memfd, Gralloc2, gpuservice, /metadata tmpfs),
SDM845 HWC 2.3 brightness normalization, raise-to-wake bridge, camera, and overlays.
Shared ColorOS 17 patches are applied beforehand by coloros_common (order=25).
"""

import os
import re
import shutil
import struct
import subprocess
import tempfile
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from engine.extractors import unpack_image
from engine.fs_utils import copy_tree_merge, patch_file_content
from engine.isa_check import audit_and_substitute
from engine.patch_utils import (
    dex_resolve,
    drop_lines_containing,
    dt_needed_elf64,
    find_build_tool,
    mark_service_updatable,
    patch_elf_symbol_ret0,
    patch_jar_methods,
    resolve_sar_root,
    resolve_target_sys_inner,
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


def _patch_apollo_jars(sys_inner: Path, logger):
    """Apply XZ2c-specific JAR/DEX patches (HWC 2.3 brightness, ONE_SHOT sensor, SoundTriggerModule)."""
    # Normalize ColorOS 0..8191 perceptual OLED brightness to [0.016f, 1.0f] with gamma 2.0
    patch_jar_methods(
        sys_inner / "framework" / "oplus-services.jar",
        {
            ("Lcom/android/server/display/LocalDisplayDeviceExtImpl;", "getBacklightFromBrightness"): bytes.fromhex(
                "14000000803f"
                "2d010400"
                "3d011400"
                "140100f8ff45"
                "c914"
                "2d010400"
                "3d010300"
                "0104"
                "c844"
                "14006f12833c"
                "2e010400"
                "3b010300"
                "0104"
                "0f04"
            ),
            ("Lcom/android/server/hans/OplusTrafficStats;", "handleUpdateTrafficStats"): bytes.fromhex("0e00"),
        },
        logger,
    )

    patch_jar_methods(
        sys_inner / "framework" / "framework.jar",
        {
            ("Landroid/hardware/SystemSensorManager;", "registerListenerImpl"): (
                "replace",
                bytes.fromhex("0a06122733760a001a06"),
                bytes.fromhex("0a06127733760a001a06"),
            ),
            ("Landroid/hardware/SystemSensorManager;", "unregisterListenerImpl"): (
                "replace",
                bytes.fromhex("0a001221331003000e00"),
                bytes.fromhex("0a001271331003000e00"),
            ),
        },
        logger,
    )

    patch_jar_methods(
        sys_inner / "framework" / "services.jar",
        {
            ("Lcom/android/server/soundtrigger_middleware/SoundTriggerModule;", "attachToHal"): (
                "replace",
                bytes.fromhex("0d001a028e5171308418210028de"),
                bytes.fromhex("0d002700000000000000000028de"),
            ),
        },
        logger,
    )


def _patch_raise_to_wake(sys_inner: Path, logger):
    """Port Raise to Wake to XZ2c by bridging Oplus pickup/tilt (0x1004b, 22) -> SOMC pickup_gesture (25)."""
    fw_jar = sys_inner / "framework" / "framework.jar"
    if fw_jar.exists():
        with zipfile.ZipFile(fw_jar, "r") as zf:
            if "classes2.dex" in zf.namelist():
                dex2 = zf.read("classes2.dex")
                t_map, m_map, _ = dex_resolve(
                    dex2,
                    types=("Ljava/util/ArrayList;", "Landroid/hardware/Sensor;"),
                    methods=(
                        ("Landroid/hardware/SensorManager;", "getFullSensorList", "()Ljava/util/List;"),
                        ("Ljava/util/ArrayList;", "<init>", "()V"),
                        ("Ljava/util/List;", "iterator", "()Ljava/util/Iterator;"),
                        ("Ljava/util/Iterator;", "hasNext", "()Z"),
                        ("Ljava/util/Iterator;", "next", "()Ljava/lang/Object;"),
                        ("Landroid/hardware/Sensor;", "getType", "()I"),
                        ("Ljava/util/List;", "add", "(Ljava/lang/Object;)Z"),
                        ("Ljava/util/Collections;", "unmodifiableList", "(Ljava/util/List;)Ljava/util/List;"),
                    ),
                )
                if all(v is not None for v in (*t_map.values(), *m_map.values())):
                    units = [
                        0x0014, 0x004b, 0x0001,
                        0x7032, 0x0004,
                        0x0013, 22,
                        0x7033, 0x0004,
                        0x0713, 25,
                        0x106e, m_map[("Landroid/hardware/SensorManager;", "getFullSensorList", "()Ljava/util/List;")], 0x0006,
                        0x000c,
                        0xf112,
                        0x1733, 0x0003,
                        0x0011,
                        0x0122, t_map["Ljava/util/ArrayList;"],
                        0x1070, m_map[("Ljava/util/ArrayList;", "<init>", "()V")], 0x0001,
                        0x1072, m_map[("Ljava/util/List;", "iterator", "()Ljava/util/Iterator;")], 0x0000,
                        0x020c,
                        0x1072, m_map[("Ljava/util/Iterator;", "hasNext", "()Z")], 0x0002,
                        0x030a,
                        0x0338, 0x0012,
                        0x1072, m_map[("Ljava/util/Iterator;", "next", "()Ljava/lang/Object;")], 0x0002,
                        0x030c,
                        0x031f, t_map["Landroid/hardware/Sensor;"],
                        0x106e, m_map[("Landroid/hardware/Sensor;", "getType", "()I")], 0x0003,
                        0x040a,
                        0x7433, 0x0005,
                        0x2072, m_map[("Ljava/util/List;", "add", "(Ljava/lang/Object;)Z")], 0x0031,
                        0xeb28,
                        0x1071, m_map[("Ljava/util/Collections;", "unmodifiableList", "(Ljava/util/List;)Ljava/util/List;")], 0x0001,
                        0x010c,
                        0x0111,
                    ]
                    units.extend([0x0000] * (66 - len(units)))
                    units.extend([0x000d, 0x0027, 0x0000])
                    code_fw = struct.pack(f"<{len(units)}H", *units)
                    patch_jar_methods(fw_jar, {("Landroid/hardware/SensorManager;", "getSensorList"): code_fw}, logger)
                else:
                    logger.warn("  [!] Missing DEX symbols in framework.jar for SensorManager.getSensorList; skipping raise-to-wake remap.")

    oplus_fw_jar = sys_inner / "framework" / "oplus-framework.jar"
    if oplus_fw_jar.exists():
        with zipfile.ZipFile(oplus_fw_jar, "r") as zf:
            if "classes.dex" in zf.namelist():
                dex1 = zf.read("classes.dex")
                _, m_map, f_map = dex_resolve(
                    dex1,
                    methods=(("Landroid/hardware/Sensor;", "getType", "()I"),),
                    fields=(("Landroid/hardware/SensorEvent;", "values", "[F"),),
                )
                if all(v is not None for v in (*m_map.values(), *f_map.values())):
                    units = [
                        0x0938, 0x0016,
                        0x0a38, 0x0014,
                        0x106e, m_map[("Landroid/hardware/Sensor;", "getType", "()I")], 0x0009,
                        0x000a,
                        0x0113, 25,
                        0x1033, 0x000c,
                        0xa054, f_map[("Landroid/hardware/SensorEvent;", "values", "[F")],
                        0x0038, 0x0008,
                        0x0121,
                        0x013d, 0x0005,
                        0x0112,
                        0x014b, 0x0100,
                        0x000e,
                    ]
                    units.extend([0x0000] * (0x8a - len(units)))
                    units.extend([0x000d, 0x000e])
                    code_ofw = struct.pack(f"<{len(units)}H", *units)
                    patch_jar_methods(
                        oplus_fw_jar,
                        {("Landroid/hardware/SystemSensorManagerExtImpl$StaticExtImpl;", "injectForSmartOrientation"): code_ofw},
                        logger,
                    )
                else:
                    logger.warn("  [!] Missing DEX symbols in oplus-framework.jar for injectForSmartOrientation; skipping.")


def _patch_service_connectivity_jar(jar_path: Path, logger):
    """Gate Android 16/17-only BpfNetMaps entries in service-connectivity.jar for Linux 4.9 netd.o."""
    cls_bpf = "Landroid/net/connectivity/com/android/server/BpfNetMaps;"
    cls_dep = "Landroid/net/connectivity/com/android/server/BpfNetMaps$Dependencies;"
    cls_lne = "Landroid/net/connectivity/com/android/server/connectivity/LocalNetEventListener;"
    cls_lne_dep = "Landroid/net/connectivity/com/android/server/connectivity/LocalNetEventListener$Dependencies;"
    ret_false = bytes.fromhex("12000f00")
    ret_void = bytes.fromhex("0e00")
    patches = {
        (cls_bpf, "initBpfMaps"): (
            "replace",
            bytes.fromhex("7100220b00000a0038009f00"),
            bytes.fromhex("0e0000000000000000000000"),
        ),
        (cls_bpf, "isL4sSupported"): ret_false,
        (cls_bpf, "isAccessLocalNetworkPermissionEnabled"): ret_false,
        (cls_bpf, "isLocalNetMetricsEnabled"): ret_false,
        (cls_bpf, "isLoopbackAccessMetricsEnabled"): ret_false,
        (cls_bpf, "isPermissionPropagationEnabled"): ret_false,
        (cls_bpf, "isUidMigrationEnabled"): ret_false,
        (cls_bpf, "getChunkPermForUid"): ret_false,
        (cls_dep, "isAccessLocalNetworkPermissionEnabled"): ret_false,
        (cls_lne_dep, "getFileDescriptor"): bytes.fromhex("12001100"),
        (cls_lne, "start"): ret_void,
        (cls_lne, "consumeEvents"): ret_false,
    }
    for m_name in (
        "addUidToLocalNetBlockMap",
        "removeUidFromLocalNetBlockMap",
        "addLocalNetAccess",
        "removeLocalNetAccess",
        "addLocalNetUidAccess",
        "removeLocalNetUidAccess",
        "addLocalNetUidHostAccess",
        "removeLocalNetHostAllowlistForInterface",
        "updateLocalNetAccessMap",
        "updateLocalNetUidHostAllowlistMap",
        "incrementLnpGenerationId",
        "setL4sEnabled",
        "setChunkPermListForUids",
        "dumpL4sEnabledConfig",
        "dumpLocalNetNoteOpsConfig",
        "dumpLoopbackAccessMetricsConfig",
        "dumpLoopbackChecksConfig",
        "dumpPermissionPropagationConfig",
        "dumpUidMigrationConfig",
    ):
        patches[(cls_bpf, m_name)] = ret_void
    patch_jar_methods(jar_path, patches, logger)


def _patch_libcutils_ashmem(sys_inner: Path, logger):
    """Force /dev/ashmem instead of memfd (F_SEAL_FUTURE_WRITE unsupported on Linux 4.9)."""
    for rel_path in ("lib64/libcutils.so", "lib/libcutils.so"):
        so_path = sys_inner / rel_path
        if so_path.exists() and not so_path.is_symlink():
            patch_elf_symbol_ret0(so_path, "_Z9use_memfdv", logger, f"{rel_path} (use_memfd)")
            patch_elf_symbol_ret0(so_path, "_ZL11__use_memfdv", logger, f"{rel_path} (__use_memfd)")


def _patch_libhwui_memfd_seal(sys_inner: Path, logger):
    """Strip F_SEAL_FUTURE_WRITE (0x10 -> 0x06) in Bitmap_writeToParcel for Linux 4.9."""
    specs = {
        "lib64/libhwui.so": (
            bytes.fromhex("7f030072c8028052c9008052218180522211881a"),
            bytes.fromhex("7f030072c8008052c9008052218180522211881a"),
        ),
        "lib/libhwui.so": (
            bytes.fromhex("079916223c98002940f2094118bf0622"),
            bytes.fromhex("079906223c98002940f2094118bf0622"),
        ),
    }
    for rel_path, (old_b, new_b) in specs.items():
        so_path = sys_inner / rel_path
        if not so_path.exists() or so_path.is_symlink():
            continue
        data = so_path.read_bytes()
        hits = data.count(old_b)
        if hits == 1:
            so_path.write_bytes(data.replace(old_b, new_b, 1))
            logger.info(f"  [+] Stripped F_SEAL_FUTURE_WRITE in {rel_path} (Bitmap_writeToParcel)")
        elif new_b in data:
            logger.info(f"  [*] {rel_path} already has F_SEAL_FUTURE_WRITE stripped")
        else:
            logger.warn(f"  [!] Expected 1 F_SEAL_FUTURE_WRITE site in {rel_path}, found {hits}")


def _patch_libprocessgroup_setup(sys_inner: Path, logger):
    """Strip Linux 6.x cpuset_v2_mode mount option from libprocessgroup_setup.so for Linux 4.9 cgroup v1."""
    old = b",noprefix,cpuset_v2_mode\x00"
    new = b",noprefix" + b"\x00" * 16
    assert len(old) == len(new)
    for rel_path in ("lib64/libprocessgroup_setup.so", "lib/libprocessgroup_setup.so"):
        so_path = sys_inner / rel_path
        if not so_path.exists() or so_path.is_symlink():
            continue
        data = so_path.read_bytes()
        if old in data:
            so_path.write_bytes(data.replace(old, new))
            logger.info(f"  [+] Stripped cpuset_v2_mode from {rel_path}")


def _patch_libui_gralloc2(sys_inner: Path, logger):
    """Bypass API > 35 Gralloc4+ gate in libui.so so Gralloc 2.1 mapper works on apollo."""
    specs = {
        "lib64/libui.so": [
            (bytes.fromhex("f9b200941f8c0071ac050054"), bytes.fromhex("f9b200941f8c00711f2003d5")),
            (bytes.fromhex("2fb000941f8c0071ac030054"), bytes.fromhex("2fb000941f8c00711f2003d5")),
            (bytes.fromhex("b82400941f8c00716c000054"), bytes.fromhex("b82400941f8c00711f2003d5")),
        ],
        "lib/libui.so": [
            (bytes.fromhex("24f03eea23281bdc"), bytes.fromhex("24f03eea232800bf")),
            (bytes.fromhex("07f0feed232803dc"), bytes.fromhex("07f0feed232800bf")),
        ],
    }
    for rel_path, pairs in specs.items():
        so_path = sys_inner / rel_path
        if not so_path.exists() or so_path.is_symlink():
            continue
        data = so_path.read_bytes()
        patched = 0
        for old_b, new_b in pairs:
            assert len(old_b) == len(new_b)
            if new_b in data and old_b not in data:
                continue
            hits = data.count(old_b)
            assert hits == 1, f"Expected 1 occurrence of {old_b.hex()} in {rel_path}, found {hits}"
            data = data.replace(old_b, new_b, 1)
            patched += 1
        if patched:
            so_path.write_bytes(data)
            logger.info(f"  [+] Bypassed API>35 gralloc4+ gate ({patched} site(s)) in {rel_path}")


def _patch_gpuservice_ebpf(sys_inner: Path, logger):
    """No-op GpuWorkeBPF::initialize() and GpuWork::initialize() for Linux 4.9."""
    sym_name = "_ZN7android11GpuWorkeBPF10initializeEv"
    for rel_path in ("system_ext/lib64/libgpuserviceextimpl.so", "system_ext/lib/libgpuserviceextimpl.so"):
        patch_elf_symbol_ret0(sys_inner / rel_path, sym_name, logger, "android::GpuWorkeBPF::initialize")

    gpuwork_sym = "_ZN7android7gpuwork7GpuWork10initializeEv"
    for rel_path in ("lib64/libgpuwork.so", "lib/libgpuwork.so"):
        patch_elf_symbol_ret0(sys_inner / rel_path, gpuwork_sym, logger, "android::gpuwork::GpuWork::initialize")


def _patch_metadata_tmpfs(sys_inner: Path, logger):
    """Mount tmpfs on /metadata in early-init so aconfigd, apexd, and vold have writable /metadata."""
    init_rc = sys_inner / "etc" / "init" / "hw" / "init.rc"
    if not init_rc.exists():
        return
    txt = init_rc.read_text(encoding="utf-8", errors="ignore")
    if "mount tmpfs tmpfs /metadata" in txt:
        return
    anchor = "    restorecon /metadata\n"
    assert anchor in txt, "Expected '    restorecon /metadata' in /system/etc/init/hw/init.rc"
    txt = txt.replace(
        anchor,
        "    # apollo has no /metadata partition; mount tmpfs for aconfigd/apexd/vold\n"
        "    mount tmpfs tmpfs /metadata nosuid nodev mode=0755,uid=0,gid=0\n"
        + anchor,
        1,
    )
    init_rc.write_text(txt, encoding="utf-8")
    logger.info("  [+] Patched /system/etc/init/hw/init.rc to mount tmpfs on /metadata in early-init")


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


def _patch_bionic_file(path: Path, is_64: bool) -> bool:
    """Replace MADV_WIPEONFORK (0x12) with MADV_NORMAL (0x0) in Bionic _rs_init for Linux 4.9 compat."""
    if not path.exists() or path.is_symlink() or not path.is_file():
        return False
    if is_64:
        old = bytes.fromhex("018a805242028052f30300aa")
        new = bytes.fromhex("018a805202008052f30300aa")
    else:
        old = bytes.fromhex("20464ff489611222")
        new = bytes.fromhex("20464ff489610022")
    data = path.read_bytes()
    if data.count(old) == 0:
        return False
    path.write_bytes(data.replace(old, new, 1))
    return True


def _patch_bionic_madv_wipeonfork(sys_inner: Path, logger):
    """Patch bootstrap Bionic libc.so and linker/linker64 so Linux 4.9 doesn't abort on MADV_WIPEONFORK."""
    targets = (
        ("lib64/bootstrap/libc.so", True),
        ("bin/bootstrap/linker64", True),
        ("lib/bootstrap/libc.so", False),
        ("bin/bootstrap/linker", False),
    )
    patched = sum(1 for rel, is_64 in targets if _patch_bionic_file(sys_inner / rel, is_64))
    logger.info(f"  [+] Patched MADV_WIPEONFORK -> MADV_NORMAL in {patched} bootstrap Bionic binary/binaries")


def _convert_single_erofs_apex(
    apex_path: Path,
    pubkey_bytes: bytes,
    avb_key: Path,
    pk8: Path,
    cert: Path,
    bin_dir: Path,
    mke2fs_bin: Path,
    e2fsdroid_bin: Path,
    avbtool_bin: Path,
    zipalign_bin: Path,
    apksigner_bin: Path,
    logger=None,
) -> str:
    """Convert one EROFS APEX to EXT4 (re-signing AVB + APK) if EROFS or runtime/uprobestats/tethering."""
    with zipfile.ZipFile(apex_path, "r") as zin:
        if "apex_payload.img" not in zin.namelist():
            return "skip"
        pay_hdr = zin.open("apex_payload.img").read(2048)

    is_erofs = len(pay_hdr) >= 1028 and struct.unpack_from("<I", pay_hdr, 1024)[0] == 0xE0F5E1E2
    is_runtime = apex_path.name == "com.android.runtime.apex"
    is_uprobestats = apex_path.name == "com.android.uprobestats.apex"
    is_tethering = apex_path.name == "com.android.tethering.apex"
    if not is_erofs and not is_runtime and not is_uprobestats and not is_tethering:
        return "skip"

    with tempfile.TemporaryDirectory(prefix=f"apex_{apex_path.stem}_") as td:
        td_p = Path(td)
        raw_pay = td_p / "apex_payload.img"
        with zipfile.ZipFile(apex_path, "r") as zin:
            raw_pay.write_bytes(zin.read("apex_payload.img"))

        unp = td_p / "unp"
        unpack_image(raw_pay, unp, bin_dir)
        payload_root = unp / "apex_payload" if (unp / "apex_payload").is_dir() else unp

        if is_runtime:
            for rel, is_64 in (
                ("lib64/bionic/libc.so", True),
                ("bin/linker64", True),
                ("lib/bionic/libc.so", False),
                ("bin/linker", False),
            ):
                _patch_bionic_file(payload_root / rel, is_64)

        if is_uprobestats:
            (payload_root / "bin" / "uprobestatsbpfload").unlink(missing_ok=True)
            shutil.rmtree(payload_root / "etc" / "bpf", ignore_errors=True)
        if is_tethering:
            _patch_service_connectivity_jar(payload_root / "javalib" / "service-connectivity.jar", logger)

        shutil.rmtree(payload_root / "lost+found", ignore_errors=True)

        orig_fs = unp / "config" / "apex_payload_fs_config"
        norm_fs = td_p / "fs_config"
        fs_lines = []
        seen_fs = set()
        root_line = "/ 1000 1000 0755\n"
        if orig_fs.exists():
            for ln in orig_fs.read_text(encoding="utf-8", errors="ignore").splitlines():
                parts = ln.strip().split()
                if len(parts) < 4:
                    continue
                p_raw = parts[0].strip("/")
                if p_raw == "apex_payload" or p_raw == "":
                    root_line = f"/ {' '.join(parts[1:])}\n"
                    continue
                p_rel = p_raw[len("apex_payload/"):] if p_raw.startswith("apex_payload/") else p_raw
                if is_uprobestats and (p_rel == "bin/uprobestatsbpfload" or p_rel == "etc/bpf" or p_rel.startswith("etc/bpf/")):
                    continue
                if is_tethering and p_rel == "bin/for-system/clatd":
                    parts[3] = "6755"
                if p_rel and p_rel not in seen_fs:
                    seen_fs.add(p_rel)
                    fs_lines.append(f"{p_rel} {' '.join(parts[1:])}\n")
        norm_fs.write_text(root_line + "".join(fs_lines), encoding="utf-8")

        orig_fc = unp / "config" / "apex_payload_file_contexts"
        norm_fc = td_p / "file_contexts"
        fc_lines = ["/.* u:object_r:system_file:s0\n"]
        seen_fc = {"/.* u:object_r:system_file:s0"}
        if orig_fc.exists():
            for ln in orig_fc.read_text(encoding="utf-8", errors="ignore").splitlines():
                s = ln.strip()
                if not s or s.startswith("#") or not s.isascii():
                    continue
                parts = s.split()
                if len(parts) < 2 or not parts[-1].startswith("u:object_r:"):
                    continue
                pat = parts[0]
                if pat in ("/", "/apex_payload", "/apex_payload/"):
                    continue
                if pat.startswith("/apex_payload/"):
                    pat = pat[len("/apex_payload"):]
                entry = f"{pat} {parts[-1]}"
                if entry not in seen_fc:
                    seen_fc.add(entry)
                    fc_lines.append(entry + "\n")
        norm_fc.write_text("".join(fc_lines), encoding="utf-8")

        content_bytes = 0
        inode_count = 1
        for root, dirs, files in os.walk(payload_root, followlinks=False):
            inode_count += len(dirs) + len(files)
            for fn in files:
                fp = Path(root) / fn
                if not fp.is_symlink():
                    try:
                        content_bytes += fp.stat().st_size
                    except OSError:
                        pass

        img_size = max(content_bytes + 4 * 1024 * 1024, int(content_bytes * 1.15))
        img_size = ((img_size + 4095) // 4096) * 4096
        num_inodes = max(inode_count + 256, int(inode_count * 1.25))

        ext4_pay = td_p / "ext4_payload.img"
        subprocess.run(
            [
                str(mke2fs_bin), "-t", "ext4", "-b", "4096",
                "-O", "^has_journal,ext_attr,dir_index,filetype,extent,sparse_super,large_file,huge_file,uninit_bg,dir_nlink,extra_isize",
                "-m", "0", "-N", str(num_inodes), "-F", str(ext4_pay), str(img_size // 4096),
            ],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        subprocess.run(
            [
                str(e2fsdroid_bin), "-e", "-T", "0",
                "-C", str(norm_fs), "-S", str(norm_fc),
                "-f", str(payload_root), "-a", "/", str(ext4_pay),
            ],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        subprocess.run(
            [
                os.sys.executable, str(avbtool_bin), "add_hashtree_footer",
                "--do_not_generate_fec", "--hash_algorithm", "sha256",
                "--key", str(avb_key), "--algorithm", "SHA256_RSA4096",
                "--image", str(ext4_pay),
            ],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )

        unaligned = td_p / "unaligned.apex"
        aligned = td_p / "aligned.apex"
        with zipfile.ZipFile(apex_path, "r") as zin, zipfile.ZipFile(unaligned, "w") as zout:
            for info in zin.infolist():
                if info.filename.startswith("META-INF/"):
                    continue
                zi = zipfile.ZipInfo(info.filename, date_time=info.date_time)
                zi.external_attr = info.external_attr
                if info.filename == "apex_payload.img":
                    zi.compress_type = zipfile.ZIP_STORED
                    zout.writestr(zi, ext4_pay.read_bytes())
                elif info.filename == "apex_pubkey":
                    zi.compress_type = zipfile.ZIP_STORED
                    zout.writestr(zi, pubkey_bytes)
                else:
                    zi.compress_type = info.compress_type
                    zout.writestr(zi, zin.read(info.filename))

        subprocess.run([str(zipalign_bin), "-f", "4096", str(unaligned), str(aligned)], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        subprocess.run(
            [
                str(apksigner_bin), "sign",
                "--key", str(pk8), "--cert", str(cert),
                "--v1-signing-enabled", "true", "--v2-signing-enabled", "true", "--v3-signing-enabled", "true",
                str(aligned),
            ],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )

        with open(aligned, "rb") as f, zipfile.ZipFile(f, "r") as zchk:
            pi = zchk.getinfo("apex_payload.img")
            if pi.compress_type != zipfile.ZIP_STORED:
                raise RuntimeError(f"{apex_path.name}: apex_payload.img not ZIP_STORED")
            f.seek(pi.header_offset + 26)
            fn_l, ex_l = struct.unpack("<HH", f.read(4))
            data_off = pi.header_offset + 30 + fn_l + ex_l
            if data_off % 4096 != 0:
                raise RuntimeError(f"{apex_path.name}: apex_payload.img misaligned ({data_off})")
            f.seek(data_off + 1080)
            if struct.unpack("<H", f.read(2))[0] != 0xEF53:
                raise RuntimeError(f"{apex_path.name}: apex_payload.img not EXT4")

        shutil.copy2(aligned, apex_path)
        apex_path.chmod(0o644)
    return "converted"


def _convert_erofs_apexes_to_ext4(sys_inner: Path, base_dir: Path, bin_dir: Path, logger):
    """Convert EROFS APEX payloads in system/system_ext/product to EXT4 for Linux 4.9 compatibility."""
    apex_dirs = [
        d for d in (
            sys_inner / "apex",
            sys_inner / "system_ext" / "apex",
            sys_inner / "product" / "apex",
        )
        if d.is_dir()
    ]
    if not apex_dirs:
        return
    mke2fs_bin = bin_dir / "mke2fs"
    e2fsdroid_bin = bin_dir / "e2fsdroid"
    avbtool_bin = bin_dir / "avbtool"
    zipalign_bin = find_build_tool("zipalign")
    apksigner_bin = find_build_tool("apksigner")
    avb_key = base_dir / "security" / "avb" / "testkey_rsa4096.pem"
    pk8 = base_dir / "security" / "aosp_platform.pk8"
    cert = base_dir / "security" / "aosp_platform.x509.pem"
    if not all(p and p.exists() for p in (mke2fs_bin, e2fsdroid_bin, avbtool_bin, zipalign_bin, apksigner_bin, avb_key, pk8, cert)):
        logger.error("  [-] Missing tools/keys for EROFS->EXT4 APEX conversion!")
        raise RuntimeError("Missing tools/keys for EROFS->EXT4 APEX conversion")

    with tempfile.TemporaryDirectory(prefix="apex_pubkey_") as td:
        pubkey_path = Path(td) / "apex_pubkey"
        subprocess.run(
            [os.sys.executable, str(avbtool_bin), "extract_public_key", "--key", str(avb_key), "--output", str(pubkey_path)],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        pubkey_bytes = pubkey_path.read_bytes()

    apex_files = sorted(ap for d in apex_dirs for ap in d.glob("*.apex"))
    logger.info(f"  [*] Converting EROFS APEXes in system/system_ext/product to EXT4 ({len(apex_files)} candidates)...")
    converted = 0
    workers = min(8, os.cpu_count() or 4)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futs = [
            pool.submit(
                _convert_single_erofs_apex,
                ap, pubkey_bytes, avb_key, pk8, cert, bin_dir,
                mke2fs_bin, e2fsdroid_bin, avbtool_bin, zipalign_bin, apksigner_bin, logger,
            )
            for ap in apex_files
        ]
        for fut in futs:
            if fut.result() == "converted":
                converted += 1
    logger.success(f"  [+] Converted {converted} APEX(es) to EXT4 (4096-byte aligned & AVB/APK signed)")


def _install_apollo_first_stage_init(sar_root: Path, sys_inner: Path, target_sys_inner: Path, logger):
    """Port stock apollo first-stage init + isolated linker64/libs in /system/xinit for legacy SAR handoff."""
    src_init = target_sys_inner / "bin" / "init"
    src_linker = target_sys_inner / "bin" / "bootstrap" / "linker64"
    if not src_init.exists() or not src_linker.exists():
        logger.warn("  [!] Missing apollo stock init or bootstrap linker64; skipping /system/xinit.")
        return

    xinit_dir = sys_inner / "xinit"
    shutil.rmtree(xinit_dir, ignore_errors=True)
    xinit_dir.mkdir(parents=True, exist_ok=True)
    xinit_dir.chmod(0o755)

    linker_bytes = src_linker.read_bytes()
    old_lib = b"/system/lib64\x00"
    new_lib = b"/system/xinit\x00"
    old_lcfg = b"/linkerconfig/ld.config.txt\x00"
    new_lcfg = b"/system/xinit/ld.config.txt\x00"
    assert len(old_lib) == len(new_lib)
    assert len(old_lcfg) == len(new_lcfg)
    if old_lib not in linker_bytes:
        raise RuntimeError("Expected /system/lib64\\0 in apollo bootstrap linker64")
    if old_lcfg not in linker_bytes:
        raise RuntimeError("Expected /linkerconfig/ld.config.txt\\0 in apollo bootstrap linker64")
    dst_linker = xinit_dir / "linker64"
    dst_linker.write_bytes(linker_bytes.replace(old_lib, new_lib).replace(old_lcfg, new_lcfg))
    dst_linker.chmod(0o755)

    init_bytes = src_init.read_bytes()
    old_interp = b"/system/bin/bootstrap/linker64\x00"
    new_interp = b"/system/xinit/linker64" + b"\x00" * 9
    assert len(old_interp) == len(new_interp)
    if init_bytes.count(old_interp) != 1:
        raise RuntimeError(f"Expected 1 PT_INTERP in apollo init, found {init_bytes.count(old_interp)}")
    dst_init = xinit_dir / "init"
    dst_init.write_bytes(init_bytes.replace(old_interp, new_interp, 1))
    dst_init.chmod(0o755)

    bionic_libs = ("libc.so", "libm.so", "libdl.so", "libdl_android.so")
    copied = 0
    for lib in bionic_libs:
        src_so = target_sys_inner / "lib64" / "bootstrap" / lib
        if src_so.exists():
            dst_so = xinit_dir / lib
            shutil.copy2(src_so, dst_so)
            dst_so.chmod(0o644)
            copied += 1

    bionic_set = set(bionic_libs)
    queue = [d for d in dt_needed_elf64(src_init) if d not in bionic_set]
    bpf_bin = sys_inner / "bin" / "bpfloader"
    if bpf_bin.exists() and not bpf_bin.is_symlink():
        queue.extend(d for d in dt_needed_elf64(bpf_bin) if d not in bionic_set and d not in queue)
    seen = set(queue)
    tgt_lib64 = target_sys_inner / "lib64"
    while queue:
        name = queue.pop(0)
        src_so = tgt_lib64 / name
        if not src_so.exists() or src_so.is_symlink():
            continue
        dst_so = xinit_dir / name
        if not dst_so.exists():
            shutil.copy2(src_so, dst_so)
            dst_so.chmod(0o644)
            copied += 1
        for dep in dt_needed_elf64(src_so):
            if dep not in seen and dep not in bionic_set:
                seen.add(dep)
                queue.append(dep)

    if bpf_bin.exists() and not bpf_bin.is_symlink():
        ld64_link = xinit_dir / "ld64"
        if ld64_link.is_symlink() or ld64_link.exists():
            ld64_link.unlink(missing_ok=True)
        os.symlink("linker64", ld64_link)
        bpf_bytes = bpf_bin.read_bytes()
        old_bpf_interp = b"/system/bin/linker64\x00"
        new_bpf_interp = b"/system/xinit/ld64\x00\x00\x00"
        assert len(old_bpf_interp) == len(new_bpf_interp)
        if bpf_bytes.count(old_bpf_interp) == 1:
            bpf_bin.write_bytes(bpf_bytes.replace(old_bpf_interp, new_bpf_interp, 1))
            bpf_bin.chmod(0o755)
            logger.info("  [+] Isolated /system/bin/bpfloader PT_INTERP -> /system/xinit/ld64")

    root_init = sar_root / "init"
    if root_init.is_symlink() or root_init.exists():
        root_init.unlink(missing_ok=True)
    os.symlink("/system/xinit/init", root_init)

    plat_fc = sys_inner / "etc" / "selinux" / "plat_file_contexts"
    if plat_fc.exists():
        fc_txt = plat_fc.read_text(encoding="utf-8", errors="ignore")
        if "/system/xinit" not in fc_txt:
            with open(plat_fc, "a", encoding="utf-8") as f:
                f.write(
                    "\n# apollo first-stage init\n"
                    "/system/xinit(/.*)?         u:object_r:system_file:s0\n"
                    "/system/xinit/init          u:object_r:init_exec:s0\n"
                    "/system/xinit/linker64      u:object_r:system_linker_exec:s0\n"
                    "/system/xinit/ld64          u:object_r:system_linker_exec:s0\n"
                )

    logger.info(f"  [+] Ported apollo first-stage init -> /system/xinit/init ({copied} libs, /init -> /system/xinit/init)")


def _install_apollo_display_overlay(sys_inner: Path, base_dir: Path, logger):
    """Build and install static RRO ApolloDisplayOverlay.apk (16dp corners, debounce, XZ2c lux table)."""
    aapt2 = find_build_tool("aapt2")
    apksigner = find_build_tool("apksigner")
    zipalign = find_build_tool("zipalign")
    fw_res = sys_inner / "framework" / "framework-res.apk"
    key_pk8 = base_dir / "security" / "aosp_platform.pk8"
    cert_pem = base_dir / "security" / "aosp_platform.x509.pem"
    if not (aapt2 and apksigner and fw_res.exists() and key_pk8.exists() and cert_pem.exists()):
        logger.warn("  [!] Missing build-tools/framework-res/keys for ApolloDisplayOverlay; skipping.")
        return

    with tempfile.TemporaryDirectory(prefix="apollo_rro_") as td:
        td_p = Path(td)
        res_dir = td_p / "res" / "values"
        res_dir.mkdir(parents=True, exist_ok=True)
        (td_p / "AndroidManifest.xml").write_text(
            '<?xml version="1.0" encoding="utf-8"?>\n'
            '<manifest xmlns:android="http://schemas.android.com/apk/res/android"\n'
            '    package="com.neva.apollo.display.overlay">\n'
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
        (res_dir / "arrays.xml").write_text(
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
        dst_apk = sys_inner / "product" / "overlay" / "ApolloDisplayOverlay.apk"
        dst_apk.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(aligned_apk, dst_apk)
        dst_apk.chmod(0o644)
        logger.info("  [+] Built & installed /system/product/overlay/ApolloDisplayOverlay.apk")


def _install_apollo_systemui_overlay(sys_inner: Path, base_dir: Path, logger):
    """Build and install static RRO ApolloSystemUIOverlay.apk to trim right-side status bar padding."""
    aapt2 = find_build_tool("aapt2")
    apksigner = find_build_tool("apksigner")
    zipalign = find_build_tool("zipalign")
    fw_res = sys_inner / "framework" / "framework-res.apk"
    sysui_apk = sys_inner / "system_ext" / "priv-app" / "SystemUI" / "SystemUI.apk"
    key_pk8 = base_dir / "security" / "aosp_platform.pk8"
    cert_pem = base_dir / "security" / "aosp_platform.x509.pem"
    if not (aapt2 and apksigner and fw_res.exists() and sysui_apk.exists() and key_pk8.exists() and cert_pem.exists()):
        logger.warn("  [!] Missing build-tools/SystemUI.apk/keys for ApolloSystemUIOverlay; skipping.")
        return

    with tempfile.TemporaryDirectory(prefix="apollo_sysui_rro_") as td:
        td_p = Path(td)
        res_dir = td_p / "res" / "values"
        res_dir.mkdir(parents=True, exist_ok=True)
        (td_p / "AndroidManifest.xml").write_text(
            '<?xml version="1.0" encoding="utf-8"?>\n'
            '<manifest xmlns:android="http://schemas.android.com/apk/res/android"\n'
            '    package="com.neva.apollo.systemui.overlay">\n'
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
        dst_apk = sys_inner / "product" / "overlay" / "ApolloSystemUIOverlay.apk"
        dst_apk.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(aligned_apk, dst_apk)
        dst_apk.chmod(0o644)
        logger.info("  [+] Built & installed /system/product/overlay/ApolloSystemUIOverlay.apk")


def apply(context):
    fs_dir = Path(context["fs_dir"])
    target_fs_dir = Path(context["target_fs_dir"])
    base_dir = Path(context["base_dir"])
    bin_dir = Path(context["bin_dir"])
    config = context.get("config", {})
    logger = context["logger"]

    target_dev = config.get("target_device", {})
    fs_type = target_dev.get("system_fs_type", "ext4").lower()
    isa_level = target_dev.get("isa_level", "armv8.2")

    sar_root = resolve_sar_root(fs_dir)
    sys_inner = sar_root / "system"
    target_sys_inner = resolve_target_sys_inner(target_fs_dir)
    target_vendor = target_fs_dir / "vendor"

    logger.info("Applying Sony Xperia XZ2 Compact (apollo / sdm845) compatibility layer...")

    # 1. ARMv8.2-A ISA audit
    if target_sys_inner.exists():
        logger.info(f"  [*] Auditing core ELFs for {isa_level} (sdm845) ISA compatibility...")
        sub, unres = audit_and_substitute(sys_inner, target_sys_inner, CORE_ELF_PATHS, logger, isa_level=isa_level)
        logger.info(f"  [*] ISA audit complete: {len(sub)} substituted, {len(unres)} unresolved")
    else:
        logger.warn(f"Target system dir not found at {target_sys_inner}; skipping ISA audit.")

    # 2. 32-bit Vendor HAL Bridge
    is_64bit_only_donor = not (sys_inner / "bin" / "app_process32").exists()
    has_target_32bit = (
        (target_sys_inner / "lib" / "bootstrap" / "libc.so").exists()
        or (target_sys_inner / "lib" / "libc.so").is_symlink()
    )
    if is_64bit_only_donor and has_target_32bit:
        logger.info("  [*] Donor is 64-bit-only; preserving apollo 32-bit Bionic runtime for vendor HALs...")
        target_runtime_apex = target_sys_inner / "apex" / "com.android.runtime.apex"
        if target_runtime_apex.exists():
            shutil.copy2(target_runtime_apex, sys_inner / "apex" / "com.android.runtime.apex")
            logger.info("  [+] Ported apollo dual-arch (64+32-bit) com.android.runtime.apex")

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
        logger.info(f"  [+] Preserved {copied_32} 32-bit runtime libraries from apollo base")

    # 3. Root mountpoints (/persist, /cache -> /data/cache) & symlinks (/bt_firmware, /firmware)
    for dir_name in ("persist", "bt_firmware", "firmware"):
        p = sar_root / dir_name
        if p.is_symlink():
            p.unlink()
        elif p.is_dir() and dir_name in ("bt_firmware", "firmware"):
            shutil.rmtree(p, ignore_errors=True)
    (sar_root / "persist").mkdir(parents=True, exist_ok=True)
    cache_p = sar_root / "cache"
    if not cache_p.exists() and not cache_p.is_symlink():
        os.symlink("/data/cache", cache_p)
    for link_name, target in (("bt_firmware", "/vendor/bt_firmware"), ("firmware", "/vendor/firmware_mnt")):
        lp = sar_root / link_name
        if not lp.exists() and not lp.is_symlink():
            os.symlink(target, lp)

    # 3b. Linux 4.9 uprobestats APEX, netbpfload + BPF objects, bpfloader, & /system/etc/bpf
    apex_dir = sys_inner / "apex"
    target_uprobestats = target_sys_inner / "apex" / "com.android.uprobestats.capex"
    if target_uprobestats.exists():
        for old_ap in apex_dir.glob("com.*uprobestats*"):
            old_ap.unlink(missing_ok=True)
        with zipfile.ZipFile(target_uprobestats, "r") as z:
            if "original_apex" in z.namelist():
                dst_ap = apex_dir / "com.android.uprobestats.apex"
                dst_ap.write_bytes(z.read("original_apex"))
                dst_ap.chmod(0o644)
                logger.info("  [+] Ported apollo 4.9-compatible com.android.uprobestats.apex")
            else:
                shutil.copy2(target_uprobestats, apex_dir / "com.android.uprobestats.capex")
                logger.info("  [+] Ported apollo 4.9-compatible com.android.uprobestats.capex")
    else:
        logger.info("  [+] Keeping donor com.android.uprobestats.apex (uprobestatsbpfload/bpf will be stripped during EXT4 conversion)")

    target_tethering = target_sys_inner / "apex" / "com.android.tethering.capex"
    if target_tethering.exists():
        has_mainline_bpf = False
        with tempfile.TemporaryDirectory(prefix="apollo_teth_") as td:
            td_p = Path(td)
            with zipfile.ZipFile(target_tethering) as z:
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
                logger.info("  [+] Ported apollo 4.9-compatible /system/bin/netbpfload")

            src_bpf_mainline = unpacked / "etc" / "bpf" / "mainline"
            src_bpf_dir = unpacked / "etc" / "bpf"
            if src_bpf_mainline.exists():
                has_mainline_bpf = True
                dst_bpf_teth = sys_inner / "etc" / "bpf_tethering"
                shutil.rmtree(dst_bpf_teth, ignore_errors=True)
                copy_tree_merge(src_bpf_mainline, dst_bpf_teth, overwrite=True)
                for obj in dst_bpf_teth.glob("*.o"):
                    obj.chmod(0o644)
                logger.info("  [+] Ported apollo 4.9-compatible /system/etc/bpf_tethering/*.o (mainline)")
            elif src_bpf_dir.exists():
                dst_bpf_teth = sys_inner / "etc" / "bpf_tethering"
                shutil.rmtree(dst_bpf_teth, ignore_errors=True)
                copy_tree_merge(src_bpf_dir, dst_bpf_teth, overwrite=True)
                for obj in dst_bpf_teth.rglob("*.o"):
                    obj.chmod(0o644)
                logger.info("  [+] Ported apollo 4.9-compatible /system/etc/bpf_tethering/ (full etc/bpf)")

            src_netd_upd = unpacked / "lib64" / "libnetd_updatable.so"
            if src_netd_upd.exists():
                dst_netd_dir = sys_inner / "lib64" / "apollo_tethering"
                dst_netd_dir.mkdir(parents=True, exist_ok=True)
                dst_netd_upd = dst_netd_dir / "libnetd_updatable.so"
                upd_bytes = src_netd_upd.read_bytes()
                old_fmt = b"_ZN3fmt3v117vformatENS0_17basic_string_viewIcEENS0_17basic_format_argsINS0_7contextEEE\x00"
                new_fmt = b"_ZN3fmt3v127vformatENS0_17basic_string_viewIcEENS0_17basic_format_argsINS0_7contextEEE\x00"
                assert len(old_fmt) == len(new_fmt)
                if old_fmt in upd_bytes:
                    upd_bytes = upd_bytes.replace(old_fmt, new_fmt)
                    dst_netd_upd.write_bytes(upd_bytes)
                    dst_netd_upd.chmod(0o644)
                    logger.info("  [+] Ported apollo 4.9-compatible /system/lib64/apollo_tethering/libnetd_updatable.so (fmt::v11 -> v12)")
                elif new_fmt in upd_bytes:
                    dst_netd_upd.write_bytes(upd_bytes)
                    dst_netd_upd.chmod(0o644)
                    logger.info("  [+] Ported apollo 4.9-compatible /system/lib64/apollo_tethering/libnetd_updatable.so")
                else:
                    raise RuntimeError("Expected fmt::v11::vformat symbol in apollo libnetd_updatable.so")

        nbpf_rc = sys_inner / "etc" / "init" / "netbpfload.rc"
        if nbpf_rc.exists():
            rc_txt = nbpf_rc.read_text(encoding="utf-8", errors="ignore")
            if "netbpfload_apollo" not in rc_txt:
                if "    exec_start bpfloader" not in rc_txt:
                    logger.error("  [-] Expected '    exec_start bpfloader' in netbpfload.rc")
                    return False
                bpf_mount_target = "/apex/com.android.tethering/etc/bpf/mainline" if has_mainline_bpf else "/apex/com.android.tethering/etc/bpf"
                rc_txt = rc_txt.replace(
                    "    exec_start bpfloader",
                    "    mount none /system/bin/netbpfload /apex/com.android.tethering/bin/netbpfload bind\n"
                    f"    mount none /system/etc/bpf_tethering {bpf_mount_target} bind\n"
                    "    mount none /system/lib64/apollo_tethering/libnetd_updatable.so /apex/com.android.tethering/lib64/libnetd_updatable.so bind\n"
                    "    exec_start netbpfload_apollo",
                    1,
                )
                if not rc_txt.endswith("\n"):
                    rc_txt += "\n"
                rc_txt += (
                    "\nservice netbpfload_apollo /system/bin/netbpfload\n"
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
                logger.info(f"  [+] Patched /system/etc/init/netbpfload.rc for netbpfload_apollo ({bpf_mount_target})")

    target_bpfloader = target_sys_inner / "bin" / "bpfloader"
    if target_bpfloader.exists():
        shutil.copy2(target_bpfloader, sys_inner / "bin" / "bpfloader")
        (sys_inner / "bin" / "bpfloader").chmod(0o755)
        logger.info("  [+] Ported apollo 4.9-compatible /system/bin/bpfloader")

    target_bpf = target_sys_inner / "etc" / "bpf"
    if target_bpf.exists():
        dst_bpf = sys_inner / "etc" / "bpf"
        shutil.rmtree(dst_bpf, ignore_errors=True)
        copy_tree_merge(target_bpf, dst_bpf, overwrite=True)
        logger.info("  [+] Ported apollo 4.9-compatible /system/etc/bpf")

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

    _patch_metadata_tmpfs(sys_inner, logger)
    _patch_libcutils_ashmem(sys_inner, logger)
    _patch_libhwui_memfd_seal(sys_inner, logger)
    _patch_libprocessgroup_setup(sys_inner, logger)
    _patch_libui_gralloc2(sys_inner, logger)
    _patch_gpuservice_ebpf(sys_inner, logger)
    _patch_apollo_jars(sys_inner, logger)
    _patch_raise_to_wake(sys_inner, logger)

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

    plat_cil = sys_inner / "etc" / "selinux" / "plat_sepolicy.cil"
    plat_debug_cil = sys_inner / "system_ext" / "etc" / "selinux" / "plat_sepolicy_debug.cil"
    prod_cil = sys_inner / "product" / "etc" / "selinux" / "product_sepolicy.cil"

    cil_unsupported = ["(nlmsg ", "(policycap netlink_xperm)", "(policycap functionfs_seclabel)"]
    for sc in (plat_cil, plat_debug_cil, sysext_cil, sysext_debug_cil, prod_cil):
        drop_lines_containing(sc, cil_unsupported)
    logger.info("  [+] Stripped Linux 6.13+ nlmsg xperms & unsupported policycaps from CIL files")

    secilc = bin_dir / "secilc"
    vendor_cil = target_vendor / "etc" / "selinux" / "vendor_sepolicy.cil"
    plat_pub_cil = target_vendor / "etc" / "selinux" / "plat_pub_versioned.cil"
    vers_file = target_vendor / "etc" / "selinux" / "plat_sepolicy_vers.txt"
    vers = vers_file.read_text(encoding="utf-8", errors="ignore").strip() if vers_file.exists() else "202404"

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

    # 5. Boot compat, Camera, WebView, LatinIME, and Overlays
    _install_apollo_boot_compat(sys_inner, logger)
    _port_camera(sys_inner, target_sys_inner, logger)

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

    _install_apollo_display_overlay(sys_inner, base_dir, logger)
    _install_apollo_systemui_overlay(sys_inner, base_dir, logger)

    # 6. Linux 4.9 Bionic MADV_WIPEONFORK, EROFS -> EXT4 APEX conversion, & apollo first-stage init
    _patch_bionic_madv_wipeonfork(sys_inner, logger)
    if fs_type == "ext4":
        _convert_erofs_apexes_to_ext4(sys_inner, base_dir, bin_dir, logger)
    _install_apollo_first_stage_init(sar_root, sys_inner, target_sys_inner, logger)

    logger.success("XZ2 Compact (apollo) compatibility layer applied.")
    return True
