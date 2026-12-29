#!/usr/bin/env python3
"""
ColorOS 17 Common Donor Compatibility Module (order=25)
Applies shared OnePlus Ace 3 (ColorOS 17) patches independent of target Sony device:
- ELF/HAL no-ops (liboplusbindermonitor, libdmabufheap, OplusPerformanceController, lib_inputflingerEx, libupdateprof, libavenhancements, libcap_rust, libqti-perfd-client_system, liboplus-uah-client, liboplusNetd, servicemanager BinderStats)
- Multimedia_Daemon_List.xml VPP/audioBoost cleanup
- Shared JAR/DEX patches (oplus-services, oplus-wifi-service, framework, oplus-framework, services)
- Incompatible OPLUS/QTI init service disables (horae, theia, readdump, midasd, etc.)
- Shared incompatible OPLUS hardware/display/5G/satellite/vibrator feature XML stripping
- Google Play Store (Phonesky) & CN GMS/WebView restriction removal
- Stock audio relocation & static default wallpaper fix
- Persistent boot logger (/data/neva/boot.log) & shared /system/bin/neva_coloros_boot.sh
"""

import re
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

from engine.extractors import unpack_image
from engine.patch_utils import (
    disable_init_services,
    install_boot_logger,
    patch_elf_symbol_ret0,
    patch_jar_methods,
    resolve_sar_root,
    resolve_target_sys_inner,
    strip_xml_features,
)


def _patch_oplus_bindermonitor(sys_inner: Path, logger):
    so_path = sys_inner / "system_ext" / "lib64" / "liboplusbindermonitor.so"
    if not so_path.exists():
        return
    old = bytes.fromhex("D40000B500088052")
    new = bytes.fromhex("D40000B500078052")
    data = so_path.read_bytes()
    if old in data:
        so_path.write_bytes(data.replace(old, new))
        logger.info("  [+] Applied OPLUS liboplusbindermonitor.so hexpatch")


def _patch_libdmabufheap(sys_inner: Path, logger):
    """No-op BufferAllocator::DmabufSetName so it returns 0 without calling DMA_BUF_SET_NAME_B."""
    sym_name = "_ZN15BufferAllocator13DmabufSetNameEjRKNSt3__112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE"
    for rel_path in ("lib64/libdmabufheap.so", "lib/libdmabufheap.so"):
        so_path = sys_inner / rel_path
        if so_path.exists():
            patch_elf_symbol_ret0(so_path, sym_name, logger, "BufferAllocator::DmabufSetName")


def _patch_oplus_performance_hal(sys_inner: Path, logger):
    """No-op OplusPerformanceController::initHal() so MediaCodec/Audio don't block 5s/20s on missing IPerformance."""
    sym_name = "_ZN6vendor5oplus8hardware11performance26OplusPerformanceController7initHalEv"
    for rel_path in (
        "lib64/oplus_performance_shared.so",
        "lib64/liboplusvideoboostservice.so",
        "system_ext/lib64/libaudioclientextimpl.so",
        "system_ext/lib64/libaudioflingerextimpl.so",
        "system_ext/lib64/libcsextimpl.so",
        "lib/oplus_performance_shared.so",
        "lib/liboplusvideoboostservice.so",
        "system_ext/lib/libaudioclientextimpl.so",
        "system_ext/lib/libaudioflingerextimpl.so",
        "system_ext/lib/libcsextimpl.so",
    ):
        patch_elf_symbol_ret0(sys_inner / rel_path, sym_name, logger, "OplusPerformanceController::initHal")


def _patch_inputflinger_ex(sys_inner: Path, logger):
    """No-op OPLUS saupwk stability-HAL hooks in lib_inputflingerEx.so that block InputReader on power key."""
    targets = (
        ("_ZN7android16saupwkProcessKeyEib", "android::saupwkProcessKey"),
        ("_ZN7android23getStatbilityHalServiceEv", "android::getStatbilityHalService"),
        ("_ZN7android12saupwkIMInitEv", "android::saupwkIMInit"),
    )
    for rel_path in ("system_ext/lib64/lib_inputflingerEx.so", "system_ext/lib/lib_inputflingerEx.so"):
        so_path = sys_inner / rel_path
        if not so_path.exists():
            continue
        for sym, label in targets:
            patch_elf_symbol_ret0(so_path, sym, logger, label)


def _patch_qti_updateprof(sys_inner: Path, logger):
    """No-op update_profiles in libupdateprof.qti.so so android.display doesn't block on missing qspmhal AIDL."""
    so_path = sys_inner / "system_ext/lib64/libupdateprof.qti.so"
    if not so_path.exists():
        return
    for sym, label in (
        ("update_profiles", "update_profiles"),
        ("_Z31getQspmhalViaSnapdragonServicesv", "getQspmhalViaSnapdragonServices"),
    ):
        patch_elf_symbol_ret0(so_path, sym, logger, label)


def _patch_avenhancements_vpp(sys_inner: Path, logger):
    """No-op ExtendedACodec::setupOmxVpp so missing OMX.qti.vdec.vpp doesn't SIGSEGV in LWOmxNode::freeNode()."""
    sym_name = "_ZN7android14ExtendedACodec11setupOmxVppERKNS_2spINS_8AMessageEEE"
    for rel_path in ("system_ext/lib64/libavenhancements.so", "system_ext/lib/libavenhancements.so"):
        so_path = sys_inner / rel_path
        if so_path.exists():
            patch_elf_symbol_ret0(so_path, sym_name, logger, "ExtendedACodec::setupOmxVpp")


def _patch_qti_perfd_client(sys_inner: Path, logger):
    """Short-circuit libqti-perfd-client_system.so AIDL/HIDL probes to eliminate IPerf/default servicemanager spam."""
    so_path = sys_inner / "system_ext" / "lib64" / "libqti-perfd-client_system.so"
    if not so_path.exists() or so_path.is_symlink():
        return
    data = so_path.read_bytes()
    patches = [
        (
            "isHalTypeAidl->true",
            bytes.fromhex("3f2303d5ff0302d1fd7b06a9f33b00f9fd830191730000d0"),
            bytes.fromhex("20008052c0035fd6fd7b06a9f33b00f9fd830191730000d0"),
        ),
        (
            "getPerfAidlService->false",
            bytes.fromhex("3f2303d5ffc302d1fd7b08a9f65709a9f44f0aa9fd030291"),
            bytes.fromhex("00008052c0035fd6fd7b08a9f65709a9f44f0aa9fd030291"),
        ),
    ]
    changed = 0
    for label, old, new in patches:
        if new in data and old not in data:
            logger.info(f"  [*] libqti-perfd-client_system.so {label} already patched")
            continue
        hits = data.count(old)
        if hits == 1:
            data = data.replace(old, new, 1)
            changed += 1
            logger.info(f"  [+] Patched libqti-perfd-client_system.so ({label})")
        else:
            logger.warn(f"  [!] Expected 1 {label} pattern in libqti-perfd-client_system.so, found {hits}")
    if changed:
        so_path.write_bytes(data)


def _patch_oplus_uah_client(sys_inner: Path, logger):
    """Short-circuit liboplus-uah-client.so missing URCC HAL lookups (void urcc_get_hal + int uah_get_urcc_hal)."""
    so_path = sys_inner / "system_ext" / "lib64" / "liboplus-uah-client.so"
    if not so_path.exists() or so_path.is_symlink():
        return
    data = so_path.read_bytes()
    patches = [
        (
            "urcc_get_hal->ret",
            bytes.fromhex("3f2303d5ffc301d1fd7b03a9f72300f9f65705a9f44f06a9fdc300911f2003d5f3940d10"),
            bytes.fromhex("c0035fd6ffc301d1fd7b03a9f72300f9f65705a9f44f06a9fdc300911f2003d5f3940d10"),
        ),
        (
            "uah_get_urcc_hal->-1",
            bytes.fromhex("3f2303d5ff8301d1fd7b02a9f71b00f9f65704a9f44f05a9fd8300911f2003d5336c0710"),
            bytes.fromhex("00008012c0035fd6fd7b02a9f71b00f9f65704a9f44f05a9fd8300911f2003d5336c0710"),
        ),
    ]
    changed = 0
    for label, old, new in patches:
        if new in data and old not in data:
            logger.info(f"  [*] liboplus-uah-client.so {label} already patched")
            continue
        hits = data.count(old)
        if hits == 1:
            data = data.replace(old, new, 1)
            changed += 1
            logger.info(f"  [+] Patched liboplus-uah-client.so ({label})")
        else:
            logger.warn(f"  [!] Expected 1 {label} pattern in liboplus-uah-client.so, found {hits}")
    if changed:
        so_path.write_bytes(data)


def _patch_oplus_netd_and_servicemanager(sys_inner: Path, logger):
    """Silence liboplusNetd parseCmd dlopen spam and servicemanager BinderStats probe errors."""
    targets = [
        (
            sys_inner / "system_ext" / "lib64" / "liboplusNetd.so",
            "liboplusNetd.so oplusNetdCmdParse",
            # cbz x8, #40 -> cbz x8, #152 (skip missing OPLUS_NETD log, return Status::ok())
            bytes.fromhex("080000b008bd45f9080140f9480100b4080000b0"),
            bytes.fromhex("080000b008bd45f9080140f9c80400b4080000b0"),
        ),
        (
            sys_inner / "bin" / "servicemanager",
            "servicemanager initBinderStats",
            # b.ne #500 -> b #500 (skip BinderStats fd probe, jump directly to ret)
            bytes.fromhex("082040391f050071a10f00543f2303d5ff8301d1fd7b03a9"),
            bytes.fromhex("082040391f0500717d0000143f2303d5ff8301d1fd7b03a9"),
        ),
        (
            sys_inner / "bin" / "netd",
            "netd TetherController forward_stats BPF",
            # NOP bl 0x6f844 (skip OPLUS tetherpost_counters -m bpf /sys/fs/bpf/prog_tethering_stats_skfilter_forward_stats_{tx,rx} rule that fails iptables-restore on legacy kernels)
            bytes.fromhex("e00313aae10315aae20314aa0b020094e0fcff90"),
            bytes.fromhex("e00313aae10315aae20314aa1f2003d5e0fcff90"),
        ),
        (
            sys_inner / "lib64" / "libandroid_servers.so",
            "libandroid_servers.so HardwarePropertiesManagerService getThermalHalLocked",
            # cbnz x8, #0x510 -> b #0x510 (jump directly to PAC-safe epilogue; Xperia stock vendor has no AIDL/HIDL IThermal HAL)
            bytes.fromhex("380300d0370300d008d347f9e9aa47f9080109aa882800b5080300f0"),
            bytes.fromhex("380300d0370300d008d347f9e9aa47f9080109aa44010014080300f0"),
        ),
    ]
    for path, label, old, new in targets:
        if not path.exists() or path.is_symlink():
            continue
        data = path.read_bytes()
        if new in data and old not in data:
            logger.info(f"  [*] {label} already patched")
            continue
        hits = data.count(old)
        if hits == 1:
            path.write_bytes(data.replace(old, new, 1))
            logger.info(f"  [+] Patched {label}")
        else:
            logger.warn(f"  [!] Expected 1 pattern in {label}, found {hits}")


def _patch_libcap_rust_cap_within_bound(sys_inner: Path, logger):
    """Treat cap_get_bound() == -1 (EINVAL) as Ok(false) for <5.8 kernels lacking CAP_PERFMON/CAP_BPF/CAP_CHECKPOINT_RESTORE."""
    so_path = sys_inner / "lib64" / "libcap_rust.dylib.so"
    if not so_path.exists() or so_path.is_symlink():
        return
    # cmn w0, #1; b.eq #36; cmp w0, #0; mov w19, #7; cset w0, gt; orr x0, x19, x0, lsl #32
    old = bytes.fromhex("1f040031200100541f000071f3008052e0d79f1a608200aa")
    # NOP the b.eq #36 so -1 falls through to cmp w0, #0; cset w0, gt -> Ok(false)
    new = bytes.fromhex("1f0400311f2003d51f000071f3008052e0d79f1a608200aa")
    data = so_path.read_bytes()
    if new in data and old not in data:
        logger.info("  [*] libcap_rust.dylib.so cap_within_bound already patched")
        return
    hits = data.count(old)
    if hits == 1:
        so_path.write_bytes(data.replace(old, new, 1))
        logger.info("  [+] Patched libcap_rust.dylib.so cap_within_bound (treat EINVAL as Ok(false) for <5.8 kernels)")
    else:
        logger.warn(f"  [!] Expected 1 cap_within_bound pattern in libcap_rust.dylib.so, found {hits}")


def _clean_multimedia_daemon_list(sys_inner: Path, logger):
    """Disable Oplus VPP/audioBoost and mediaserver/sched boost blocks in Multimedia_Daemon_List.xml."""
    xml_path = sys_inner / "system_ext" / "etc" / "Multimedia_Daemon_List.xml"
    if not xml_path.is_file():
        return
    raw = xml_path.read_text(encoding="utf-8", errors="ignore")
    text = re.sub(
        r"(<name>vendor\.media\.vpp\.(?:sr|osie)\.internal\.enable</name>\s*<attribute>)1(</attribute>)",
        r"\g<1>0\g<2>",
        raw,
    )
    text = re.sub(
        r"(<name>audioBoostEnable</name>\s*<attribute>)true(</attribute>)",
        r"\g<1>false\g<2>",
        text,
    )
    text = re.sub(
        r"<mediaserver-boost>.*?</mediaserver-boost>",
        "<mediaserver-boost>\n    </mediaserver-boost>",
        text,
        flags=re.S,
    )
    text = re.sub(
        r"<media-sched-boost>.*?</media-sched-boost>",
        "<media-sched-boost>\n    </media-sched-boost>",
        text,
        flags=re.S,
    )
    if text != raw:
        xml_path.write_text(text, encoding="utf-8")
        logger.info("  [+] Disabled VPP/audioBoost hooks in system_ext/etc/Multimedia_Daemon_List.xml")


def _patch_common_jars(sys_inner: Path, logger):
    """Apply shared ColorOS 17 framework/service DEX stubs."""
    oplus_svc_patches = {
        ("Lcom/android/server/OplusBatteryServiceFeature;", "connectIChargerService"): bytes.fromhex("0e00"),
        ("Lcom/android/server/OplusBatteryServiceFeature;", "getPsyBatteryNotify"): bytes.fromhex("12000f00"),
        ("Lcom/android/server/OplusBatteryServiceFeature;", "getNodeData"): bytes.fromhex("12100f00"),
        ("Lcom/android/server/OplusBatteryService;", "getDataFromHalByOldInterface"): bytes.fromhex("0e00"),
        ("Lcom/android/server/OplusBatteryService;", "getBroadcastDataFromHal"): bytes.fromhex("0e00"),
        ("Lcom/android/server/OplusBatteryService;", "getDataFromHalByUpdate"): bytes.fromhex("0e00"),
        ("Lcom/android/server/LedExtImpl;", "isIgnoreUpdateLights"): bytes.fromhex("12000f00"),
        ("Lcom/android/server/theia/TheiaUtil;", "notePowerkeyProcessStagePoint"): bytes.fromhex("0e00"),
        ("Lcom/android/server/theia/TheiaUtil;", "notePowerkeyProcessEvent"): bytes.fromhex("0e00"),
        ("Lcom/android/server/app/features/GameGpuControlPanel;", "onBootCompleted"): bytes.fromhex("0e00"),
        ("Lcom/android/server/am/AppErrorsExtImpl;", "notifyZygoteProcessAppCrashed"): bytes.fromhex("0e00"),
        ("Lcom/android/server/display/color/ColorDisplayServiceExtImpl;", "setColorModeExt"): bytes.fromhex("0e00"),
        ("Lcom/android/server/display/color/feature/OplusFeatureColorMode;", "updateColorMode"): bytes.fromhex("0e00"),
        ("Lcom/android/server/display/DisplayManagerServiceExtImpl;", "enterDCAndLowBrightnessModeLocked"): bytes.fromhex("0e00"),
        ("Lcom/android/server/hans/OplusTrafficStats;", "handleUpdateTrafficStats"): bytes.fromhex("0e00"),
    }
    patch_jar_methods(sys_inner / "framework" / "oplus-services.jar", oplus_svc_patches, logger)

    patch_jar_methods(
        sys_inner / "system_ext" / "framework" / "oplus-wifi-service.jar",
        {("Lcom/oplus/server/wifi/OplusWifiServiceImpl;", "notifyBatteryInfoChanged"): bytes.fromhex("0e00")},
        logger,
    )

    patch_jar_methods(
        sys_inner / "framework" / "framework.jar",
        {
            ("Landroid/os/PerformanceManager;", "getPerformanceService"): bytes.fromhex("12001100"),
            ("Landroid/os/ProjectManager;", "getProjectService"): (
                bytes.fromhex("1a007d91"),
                bytes.fromhex("12001100"),
            ),
        },
        logger,
    )

    patch_jar_methods(
        sys_inner / "framework" / "oplus-framework.jar",
        {
            ("Landroid/hardware/face/OplusFaceManager$1;", "create"): bytes.fromhex("12001100"),
            ("Landroid/hardware/face/OplusFaceManager;", "getLockoutAttemptDeadline"): bytes.fromhex("160000001000"),
            ("Lcom/oplus/util/OplusStatisticsImpl$FrameworkEventRuleCache;", "shouldDrop"): bytes.fromhex("12000f00"),
        },
        logger,
    )

    patch_jar_methods(
        sys_inner / "framework" / "services.jar",
        {("Lcom/android/server/locksettings/LockSettingsService;", "enforceFrpNotActive"): bytes.fromhex("0e00")},
        logger,
    )

    patch_jar_methods(
        sys_inner / "system_ext" / "framework" / "oplus-lbs-services.jar",
        {("Lcom/android/server/location/aidl/OplusLocationAidlClient;", "bindOplusLocationService"): bytes.fromhex("12000f00")},
        logger,
    )


def _patch_ion_file_contexts(sys_inner: Path, logger):
    """Restore /dev/ion -> ion_device label dropped from Android 17 plat_file_contexts."""
    fc_path = sys_inner / "etc" / "selinux" / "plat_file_contexts"
    if not fc_path.is_file():
        return
    txt = fc_path.read_text(encoding="utf-8", errors="ignore")
    if re.search(r"^/dev/ion\s", txt, re.M):
        logger.info("  [*] plat_file_contexts already contains /dev/ion label")
        return
    sep = "" if (not txt or txt.endswith("\n")) else "\n"
    fc_path.write_text(f"{txt}{sep}/dev/ion\tu:object_r:ion_device:s0\n", encoding="utf-8")
    logger.info("  [+] Restored /dev/ion -> u:object_r:ion_device:s0 in plat_file_contexts")


def _disable_incompatible_services(sys_inner: Path, logger):
    """Disable OPLUS/QTI services that cause boot timeouts, lock-screen lag, or binder spam."""
    se_init = sys_inner / "system_ext" / "etc" / "init"
    disable_init_services(se_init / "init.boot_monitor_service.rc", {"boot_monitor_service"}, logger)
    disable_init_services(se_init / "loc_sys_service.rc", {"loc_sys_service"}, logger)
    disable_init_services(se_init / "self_init_theia.rc", {"oplus_theias", "oplus_suspend_resume_monitors"}, logger)
    disable_init_services(se_init / "self_init_theia_screen_monitor.rc", {"theia_screen_monitor"}, logger)
    disable_init_services(se_init / "horae.rc", {"horae"}, logger)
    disable_init_services(se_init / "init.oplus.debug.rc", {"readdump"}, logger)
    disable_init_services(se_init / "midasd.rc", {"midasd"}, logger)
    disable_init_services(se_init / "oplus_kmsg_wb_helper.rc", {"oplus_kmsg_wb_helper"}, logger)
    nandswap_rc = sys_inner / "product" / "etc" / "init" / "init.oplus.nandswap.rc"
    if nandswap_rc.exists() or nandswap_rc.is_symlink():
        nandswap_rc.unlink(missing_ok=True)
        logger.info("  [-] Removed product/etc/init/init.oplus.nandswap.rc (no hybridswap partition on Xperia)")


def _strip_common_oplus_features(sar_root: Path, logger):
    """Remove donor Ace 3 hardware/display/5G/satellite/vibrator features incompatible with Xperia targets."""
    rules = [
        (
            sar_root / "my_product" / "etc" / "permissions" / "oplus.product.display_features.xml",
            [
                "oplus.software.display.aod_support",
                "oplus.software.display.aod_prevent_burn_support",
                "oplus.software.display.screen_heteromorphism",
                "oplus.software.display.dynamic_fps_switch",
                "oplus.software.display.refreshrate_default_smart",
                "oplus.software.fingeprint_optical_enabled",
                "oplus.software.display.origin_roundcorner_support",
                "oplus.software.display.screen_select",
                "oplus.software.display.colormode_support",
                "oplus.software.display.colormode_calibrate_support",
                "oplus.software.display.multibits_dimming_support",
                "oplus.software.display.screen_gloablehbm_support",
                "oplus.software.display.enhance_brightness_with_uidimming",
                "oplus.software.display.oha_support",
                "oplus.software.display.dual_sensor_support",
                "oplus.software.display.dual_lightsensor_support",
                "oplus.software.display.screen_calibrate_100apl",
                "oplus.software.display.pixelworks_x7p_enable",
                "oplus.software.display.game.memc_enable",
                "oplus.software.display.game.sr.fully_enable",
                "oplus.software.display.game.hdr2.0_enable",
                "oplus.software.display.adfr_v32_hp",
                "oplus.software.display.lhdr_only_dimming_support",
                "oplus.software.display.peak_brightness_test_support",
            ],
        ),
        (
            sar_root / "my_product" / "etc" / "extension" / "com.oplus.app-features.xml",
            [
                "com.oplus.systemui.panoramic_aod.enable",
                "oplus.power.wirelesschgwhenwired.support",
                "os.charge.settings.wirelesscharging.power",
                "oplus.power.onwirelesscharger.support",
                "os.charge.settings.wirelesscharge.support",
                "os.charge.settings.wirelesschargingcoil.position",
                "com.oplus.plc_charge.support",
                "com.oplus.fullscene_plc_charge.support",
                "com.aiunit.aon.",
                "com.oplus.actionbutton_title_unified_show",
            ],
        ),
        (
            sar_root / "my_product" / "etc" / "extension" / "feature_com.android.battery.xml",
            ["oplus.power.onwirelesscharger.support"],
        ),
        (
            sar_root / "my_product" / "etc" / "extension" / "com.oplus.oplus-feature.xml",
            [
                "oplus.software.vibrator.",
                "oplus.software.radio.support_5g",
                "oplus.software.radio.support_dual_nr",
                "oplus.software.radio.smart5g_",
                "oplus.software.radio.vonr_",
                "oplus.software.radio.support_vonr_plus",
                "oplus.software.radio.tt_satellite_support",
                "oplus.software.radio.satellite_earpiece_disable",
                "oplus.software.aon_",
                "oplus.hardware.aon_enable",
                "oplus.hardware.face.alternate_face_support",
            ],
        ),
        (
            sar_root / "my_product" / "etc" / "permissions" / "oplus.feature.android.xml",
            [
                "vibrator_lmvibrator",
                "vibrator_richctap",
                "vibrator_oplus_v1",
                "vibrator_xlinear_type",
                "vibration_keyboard_convert",
                "oplus.software.vibrator_qcom_lmvibrator",
                "oplus.hardware.vibrator_style_switch",
                "oplus.software.vibrator_luxunvibrator",
                "oplus.software.face_closeeye_detect",
                "oplus.software.gesture_proximitysensor",
            ],
        ),
        (
            sar_root / "my_stock" / "etc" / "permissions" / "com.oplus.android-features.xml",
            ["android.hardware.biometrics.face"],
        ),
        (
            sar_root / "my_product" / "etc" / "extension" / "feature_com.android.settings.xml",
            ["com.android.settings.colored_mask_for_aon_face_enroll"],
        ),
        (
            sar_root / "my_product" / "etc" / "permissions" / "com.oppo.features_allnet_android.xml",
            [
                "vibrator_qcom_lmvibrator",
                "oplus.power.onwirelesscharger.support",
                "oppo.hardware.fingerprint.optical.support",
                "oppo.common.support.curved.display",
                "oppo.ovs.smartmic.support",
                "oppo.breeno.three.words.support",
                "android.hardware.biometrics.face",
            ],
        ),
        (
            sar_root / "my_product" / "etc" / "permissions" / "oplus.features.connectivity.xml",
            ["oplus.software.bt.satellite_coex"],
        ),
        (
            sar_root / "my_product" / "etc" / "permissions" / "oplus.product.feature_multimedia_unique.xml",
            [
                "analog_headphone_unsupport",
                "effect.combined",
                "super_volume_3x",
                "super_volume_call_earpiece",
                "spatializer_speaker",
                "oplus.software.display.dynamic_fps_switch",
                "oplus.software.display.multi_device_decrease_refresh_rate",
                "oplus.software.display.refreshrate_default_smart",
                "oplus.software.audio.alert_slider",
                "oplus.software.display.adfr",
                "oplus.software.display.oha_support",
                "oplus.software.haptic_vibrator_v1.support",
                "oplus.software.haptic_vibrator_v2.support",
                "oplus.software.display.resolution_switch_support",
                "oplus.software.display.wm_size_resolution_switch_support",
                "oplus.software.app_resolution_switch",
                "oplus.software.display.resolution_switch_disableauto_support",
                "oplus.software.display.sharpness_switch",
                "oplus.software.display.game_color_plus_v2_support",
                "oplus.software.video.sr_support",
                "oplus.software.video.osie_support",
                "oplus.software.audio.haptic_channel_support",
            ],
        ),
        (
            sar_root / "my_product" / "etc" / "permissions" / "oplus.product.feature_video_unique.xml",
            [
                "oplus.software.video.sr_support",
                "oplus.software.video.osie_support",
            ],
        ),
        (
            sar_root / "my_product" / "etc" / "permissions" / "oplus.product.feature_aon.xml",
            [
                "oplus.hardware.aon_enable",
                "oplus.software.aon_",
            ],
        ),
        (
            sar_root / "my_product" / "etc" / "permissions" / "oplus.product.features_dolby_stereo.xml",
            [
                "oplus.software.audio.audioeffect_support",
                "oplus.software.audio.dolby_support",
            ],
        ),
        (
            sar_root / "my_product" / "etc" / "permissions" / "oplus.product.features_audiox.xml",
            [
                "audiox_support",
                "audioeffect_support",
            ],
        ),
        (
            sar_root / "my_product" / "etc" / "permissions" / "oplus.product.feature_for_third_app_multimedia_unique.xml",
            ["super_volume_3x"],
        ),
    ]
    for xml_path, needles in rules:
        if xml_path.exists() and strip_xml_features(xml_path, needles):
            logger.info(f"  [+] Stripped incompatible OPLUS features from {xml_path.relative_to(sar_root)}")

    feat_android_xml = sar_root / "my_product" / "etc" / "permissions" / "oplus.feature.android.xml"
    if feat_android_xml.exists():
        txt = feat_android_xml.read_text(encoding="utf-8", errors="ignore")
        feat = "oplus.software.disable_aod_open_double_tap_enable"
        if feat not in txt and "</oplus-config>" in txt:
            txt = txt.replace("</oplus-config>", f'    <oplus-feature name="{feat}" />\n</oplus-config>', 1)
            feat_android_xml.write_text(txt, encoding="utf-8")
            logger.info("  [+] Disabled unsupported screen-off double-tap in oplus.feature.android.xml")


def _install_play_store(sar_root: Path, base_dir: Path, layer_dir: Path, work_dir: Path, bin_dir: Path, logger):
    """Install Google Play Store (Phonesky) and strip CN GMS/WebView restrictions."""
    prebuilt_apk = base_dir / "input" / "Phonesky.apk"
    bundled_zst = layer_dir / "prebuilt" / "Phonesky.apk.zst"
    legacy_cache_apk = work_dir / "gms_cache" / "Phonesky" / "Phonesky.apk"
    if not prebuilt_apk.exists() and not bundled_zst.exists() and legacy_cache_apk.exists():
        prebuilt_apk.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(legacy_cache_apk, prebuilt_apk)
        logger.info(f"  [+] Promoted cached Phonesky.apk -> {prebuilt_apk}")

    if not prebuilt_apk.exists() and not bundled_zst.exists():
        cph_zips = sorted((base_dir / "input").glob("CPH2865*.zip"))
        if cph_zips:
            from engine.extractors import extract_payload_from_zip
            with tempfile.TemporaryDirectory(prefix="cph_gms_") as td:
                td_p = Path(td)
                extract_payload_from_zip(
                    cph_zips[0],
                    td_p / "parts",
                    target_partitions={"my_product"},
                    zstd_bin=bin_dir / "zstd",
                )
                img = td_p / "parts" / "my_product.img"
                if img.exists():
                    unpack_image(img, td_p / "unpacked", bin_dir)
                    for cand in (
                        td_p / "unpacked" / "my_product" / "priv-app" / "Phonesky" / "Phonesky.apk",
                        td_p / "unpacked" / "priv-app" / "Phonesky" / "Phonesky.apk",
                    ):
                        if cand.exists():
                            prebuilt_apk.parent.mkdir(parents=True, exist_ok=True)
                            shutil.copy2(cand, prebuilt_apk)
                            break

    my_prod = sar_root / "my_product"
    dst_dir = my_prod / "priv-app" / "Phonesky"
    dst_apk = dst_dir / "Phonesky.apk"
    if prebuilt_apk.exists():
        dst_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(prebuilt_apk, dst_apk)
        dst_apk.chmod(0o644)
        logger.info("  [+] Installed Google Play Store (from input/Phonesky.apk) -> /my_product/priv-app/Phonesky/Phonesky.apk")
    elif bundled_zst.exists():
        dst_dir.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            [str(bin_dir / "zstd"), "-d", "-f", "-o", str(dst_apk), str(bundled_zst)],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        dst_apk.chmod(0o644)
        logger.info("  [+] Installed Google Play Store (from layer prebuilt/Phonesky.apk.zst) -> /my_product/priv-app/Phonesky/Phonesky.apk")
    else:
        logger.warn("  [!] Phonesky.apk could not be located; skipping Play Store APK install (still stripping CN GMS overlay).")

    updater_dir = my_prod / "priv-app" / "GooglePlayServicesUpdater"
    if updater_dir.exists():
        shutil.rmtree(updater_dir, ignore_errors=True)
        logger.info("  [-] Removed CN stub /my_product/priv-app/GooglePlayServicesUpdater")

    cn_gms_xml = my_prod / "etc" / "permissions" / "oplus_google_cn_gms_features.xml"
    if cn_gms_xml.exists():
        cn_gms_xml.write_text(
            '<?xml version="1.0" encoding="utf-8"?>\n'
            "<permissions>\n"
            '    <feature name="com.google.android.feature.GOOGLE_BUILD" />\n'
            '    <feature name="com.google.android.feature.GOOGLE_EXPERIENCE" />\n'
            '    <feature name="com.google.android.feature.EXCHANGE_6_2" />\n'
            "</permissions>\n",
            encoding="utf-8",
        )
        cn_gms_xml.chmod(0o644)
        logger.info("  [+] Rewrote oplus_google_cn_gms_features.xml to global GMS feature set")

    for cn_rel in (
        "etc/permissions/oplus.feature.control_cn_gms.xml",
        "etc/config/sys_gms_download_app_whitelist.xml",
        "overlay/GmsConfigOverlayCommonCN",
    ):
        p = my_prod / cn_rel
        if p.is_dir() and not p.is_symlink():
            shutil.rmtree(p, ignore_errors=True)
            logger.info(f"  [-] Removed CN GMS restriction /my_product/{cn_rel}")
        elif p.exists() or p.is_symlink():
            p.unlink(missing_ok=True)
            logger.info(f"  [-] Removed CN GMS restriction /my_product/{cn_rel}")

    for scan_dir in (my_prod / "etc" / "permissions", sar_root / "my_region" / "etc" / "extension"):
        if not scan_dir.is_dir():
            continue
        for xml_p in scan_dir.rglob("*.xml"):
            if xml_p.is_file() and strip_xml_features(xml_p, ["oplus.software.disable_cn_gms"]):
                logger.info(f"  [-] Stripped oplus.software.disable_cn_gms from {xml_p.relative_to(sar_root)}")

    bbds_xml = sar_root / "system" / "system_ext" / "etc" / "sys_stability_bbds_config.xml"
    if bbds_xml.is_file():
        bbds_raw = bbds_xml.read_text(encoding="utf-8", errors="ignore")
        bbds_new = re.sub(
            r"<GmsWVRestrictedSwitch>[^<]*</GmsWVRestrictedSwitch>",
            "<GmsWVRestrictedSwitch>0</GmsWVRestrictedSwitch>",
            bbds_raw,
        )
        bbds_new = re.sub(
            r"<GservicesRestrictedSwitch>[^<]*</GservicesRestrictedSwitch>",
            "<GservicesRestrictedSwitch>0</GservicesRestrictedSwitch>",
            bbds_new,
        )
        if bbds_new != bbds_raw:
            bbds_xml.write_text(bbds_new, encoding="utf-8")
            logger.info("  [+] Disabled GmsWVRestrictedSwitch & GservicesRestrictedSwitch in sys_stability_bbds_config.xml")


def _install_stock_audio(sar_root: Path, sys_inner: Path, logger):
    """Copy stock ColorOS ringtones, notifications, and alarms into /system/product/media/audio."""
    sources = [
        (sar_root / "my_product" / "res" / "audio" / "ringtones", sys_inner / "product" / "media" / "audio" / "ringtones"),
        (sar_root / "my_product" / "res" / "audio" / "notifications", sys_inner / "product" / "media" / "audio" / "notifications"),
        (sar_root / "my_stock" / "media" / "audio" / "alarms", sys_inner / "product" / "media" / "audio" / "alarms"),
    ]
    copied = 0
    for src_dir, dst_dir in sources:
        if not src_dir.is_dir():
            continue
        dst_dir.mkdir(parents=True, exist_ok=True)
        for fp in src_dir.iterdir():
            if fp.is_file():
                dst = dst_dir / fp.name
                if not dst.exists():
                    shutil.move(str(fp), str(dst))
                    dst.chmod(0o644)
                    copied += 1
    if copied:
        logger.info(f"  [+] Copied {copied} stock audio file(s) into /system/product/media/audio")


def _fix_default_wallpaper(sar_root: Path, logger):
    """Switch first-boot default wallpaper from broken Zhufeng video live wallpaper to static default_wallpaper.webp."""
    maps_xml = sar_root / "my_product" / "decouping_wallpaper" / "default" / "phone_color_default_theme_maps.xml"
    if not maps_xml.exists():
        return
    txt = maps_xml.read_text(encoding="utf-8", errors="ignore")
    updated = txt.replace("<DefaultWallpaper>NA</DefaultWallpaper>", "<DefaultWallpaper>default_wallpaper.webp</DefaultWallpaper>")
    updated = updated.replace("<DefaultWallpaperLock>NA</DefaultWallpaperLock>", "<DefaultWallpaperLock>default_wallpaper_lock.webp</DefaultWallpaperLock>")
    updated = re.sub(r"^[ \t]*<DefaultWallpaperComponent>.*?</DefaultWallpaperComponent>[ \t]*\r?\n?", "", updated, flags=re.MULTILINE)
    if updated != txt:
        ET.fromstring(updated)
        maps_xml.write_text(updated, encoding="utf-8")
        logger.info("  [+] Switched default first-boot wallpaper to static default_wallpaper.webp")


def _install_common_boot_script(sys_inner: Path, logger):
    """Install /system/bin/neva_coloros_boot.sh for GMS login/push, Quick Share, 2GB zRAM, and core UI AOT."""
    bin_dir = sys_inner / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    boot_sh = bin_dir / "neva_coloros_boot.sh"
    boot_sh.write_text(
        """#!/system/bin/sh
# Shared ColorOS 17 post-boot helper (called by device boot compat script)

# Tune UFS flash I/O queue (replace HDD cfq scheduler & 512KB readahead with low-latency deadline/noop + 128KB)
for blk in /sys/block/sd*; do
    [ -d "$blk/queue" ] || continue
    if grep -q "deadline" "$blk/queue/scheduler" 2>/dev/null; then
        echo deadline > "$blk/queue/scheduler" 2>/dev/null || true
    elif grep -q "noop" "$blk/queue/scheduler" 2>/dev/null; then
        echo noop > "$blk/queue/scheduler" 2>/dev/null || true
    fi
    echo 128 > "$blk/queue/read_ahead_kb" 2>/dev/null || true
    echo 0 > "$blk/queue/iostats" 2>/dev/null || true
    echo 0 > "$blk/queue/add_random" 2>/dev/null || true
done

# Clear stale dirty-flashed OPLUS NFC verbose debug props
setprop persist.nfc.oplus_debug_enabled false 2>/dev/null || true
setprop persist.nfc.oplus_vendor_debug_enabled false 2>/dev/null || true
setprop log.tag.libnfc_nci ERROR 2>/dev/null || true

# Keep SurfaceFlinger OPLUS display trace disabled on dirty flashes
setprop debug.sf.oplus_display_trace.enable 0 2>/dev/null || true

# Roll back prior QS blur override if present from an earlier dirty flash
if [ -f /data/neva/.qs_blur_opt_v1 ]; then
    setprop persist.sys.oplus.material_blur_switch true 2>/dev/null || true
    setprop persist.sys.oplus.systemui.dynamic_blur "" 2>/dev/null || true
    setprop persist.sys.drag.blur "" 2>/dev/null || true
    /system/bin/settings put system system_material_blur_enable 1 2>/dev/null || true
    rm -f /data/neva/.qs_blur_opt_v1 2>/dev/null || true
fi

# Default OnePlus red "1" clock style toggle in Home Screen settings to OFF (one-time so user can still toggle it back on)
if [ ! -f /data/neva/.red_one_clock_default_v1 ]; then
    mkdir -p /data/neva 2>/dev/null || true
    /system/bin/settings put system oneplus_red_one_enable 0 2>/dev/null || true
    touch /data/neva/.red_one_clock_default_v1 2>/dev/null || true
fi

# Ensure GMS / GSF / Play Store stay enabled and unrestricted for Google login
pm enable com.google.android.gms 2>/dev/null || true
pm enable com.google.android.gsf 2>/dev/null || true
pm enable com.android.vending 2>/dev/null || true
/system/bin/settings delete system disable_gms_apps_settings 2>/dev/null || true
/system/bin/settings put secure google_restric_info 0 2>/dev/null || true
/system/bin/settings put secure GmsWVRestrictedSwitch 0 2>/dev/null || true
/system/bin/settings put system customize_control_cn_gms 1 2>/dev/null || true
setprop persist.sys.oplus.wvrestricted 0 2>/dev/null || true
rm -f /data/oplus/common/gms/sys_gms_download_app_whitelist.xml 2>/dev/null || true
pm grant com.google.android.gms android.permission.GET_ACCOUNTS 2>/dev/null || true
pm grant com.google.android.gsf android.permission.GET_ACCOUNTS 2>/dev/null || true
cmd appops set com.google.android.gms GET_ACCOUNTS allow 2>/dev/null || true
cmd appops set com.android.vending GET_ACCOUNTS allow 2>/dev/null || true

# Google Quick Share receive surface + QS tile
pm enable com.google.android.gms/.nearby.sharing.ReceiveSurfaceService 2>/dev/null || true
pm enable com.google.android.gms/.nearby.sharing.SharingTileService 2>/dev/null || true
pm enable com.google.android.gms/.nearby.sharing.main.MainActivity 2>/dev/null || true
pm enable com.google.android.gms/.nearby.sharing.main.SettingsMainActivity 2>/dev/null || true
cur_tiles="$(/system/bin/settings get secure oplus_sysui_qs_tiles 2>/dev/null || echo "")"
case "$cur_tiles" in
    ""|"null"|*SharingTileService*) ;;
    *) /system/bin/settings put secure oplus_sysui_qs_tiles "${cur_tiles},custom(com.google.android.gms/.nearby.sharing.SharingTileService)" 2>/dev/null || true ;;
esac

# GMS push reliability: doze whitelist + background ops + no_frozen
for pkg in com.google.android.gms com.google.android.gsf com.android.vending; do
    dumpsys deviceidle whitelist +$pkg 2>/dev/null || true
    cmd appops set $pkg RUN_IN_BACKGROUND allow 2>/dev/null || true
    cmd appops set $pkg RUN_ANY_IN_BACKGROUND allow 2>/dev/null || true
done
cur_nf="$(/system/bin/settings get secure no_frozen 2>/dev/null || echo "")"
[ "$cur_nf" = "null" ] && cur_nf=""
while [ "${cur_nf%,}" != "$cur_nf" ]; do cur_nf="${cur_nf%,}"; done
for pkg in com.google.android.gms com.google.android.gsf com.android.vending; do
    case ",$cur_nf," in
        *",$pkg,"*) ;;
        *) cur_nf="${cur_nf:+$cur_nf,}$pkg" ;;
    esac
done
/system/bin/settings put secure no_frozen "$cur_nf" 2>/dev/null || true

# 4GB RAM optimization: expand zRAM to 2GiB lz4 and tune VM swap behavior
if [ -b /dev/block/zram0 ] && [ -w /sys/block/zram0/disksize ]; then
    cur_zram="$(cat /sys/block/zram0/disksize 2>/dev/null || echo 0)"
    if [ "$cur_zram" -lt 2147483648 ] 2>/dev/null; then
        /system/bin/swapoff /dev/block/zram0 2>/dev/null || true
        echo 1 > /sys/block/zram0/reset 2>/dev/null || true
        echo lz4 > /sys/block/zram0/comp_algorithm 2>/dev/null || true
        echo 2147483648 > /sys/block/zram0/disksize 2>/dev/null || true
        /system/bin/mkswap /dev/block/zram0 2>/dev/null || true
        /system/bin/swapon /dev/block/zram0 2>/dev/null || true
    fi
fi
# Tune Linux VM for zRAM-only 4GB RAM devices (avoid wasted readahead latency)
echo 100 > /proc/sys/vm/swappiness 2>/dev/null || true
echo 0 > /proc/sys/vm/page-cluster 2>/dev/null || true
echo 100 > /proc/sys/vm/vfs_cache_pressure 2>/dev/null || true
""",
        encoding="utf-8",
    )
    boot_sh.chmod(0o755)
    logger.info("  [+] Installed /system/bin/neva_coloros_boot.sh")

    late_sh = bin_dir / "neva_coloros_late.sh"
    late_sh.write_text(
        """#!/system/bin/sh
# Re-apply Quick Share QS tile and GMS no_frozen after ColorOS SystemUI / Hans
# finish populating defaults on a clean-flash first boot.
# On warm reboots where both are already present, exits immediately.
QS_TILE="custom(com.google.android.gms/.nearby.sharing.SharingTileService)"

has_all() {
    tiles="$(/system/bin/settings get secure oplus_sysui_qs_tiles 2>/dev/null || echo "")"
    nf="$(/system/bin/settings get secure no_frozen 2>/dev/null || echo "")"
    case "$tiles" in
        *SharingTileService*) ;;
        *) return 1 ;;
    esac
    case ",$nf," in
        *,com.coloros.*,*|*,com.coloros.*) ;;
        *) return 1 ;;
    esac
    for pkg in com.google.android.gms com.google.android.gsf com.android.vending; do
        case ",$nf," in
            *",$pkg,"*) ;;
            *) return 1 ;;
        esac
    done
    return 0
}

if has_all; then
    exit 0
fi

# Wait up to 60s for SystemUI QS tiles and Hans default no_frozen list to settle
i=0
while [ "$i" -lt 30 ]; do
    tiles="$(/system/bin/settings get secure oplus_sysui_qs_tiles 2>/dev/null || echo "")"
    nf="$(/system/bin/settings get secure no_frozen 2>/dev/null || echo "")"
    tiles_ready=0
    nf_ready=0
    [ -n "$tiles" ] && [ "$tiles" != "null" ] && tiles_ready=1
    case "$nf" in
        *com.coloros.*) nf_ready=1 ;;
    esac
    if [ "$tiles_ready" = "1" ] && [ "$nf_ready" = "1" ]; then
        break
    fi
    sleep 2
    i=$((i + 1))
done
sleep 3

# Idempotently append Quick Share QS tile
cur_tiles="$(/system/bin/settings get secure oplus_sysui_qs_tiles 2>/dev/null || echo "")"
while [ "${cur_tiles%,}" != "$cur_tiles" ]; do cur_tiles="${cur_tiles%,}"; done
case "$cur_tiles" in
    ""|"null"|*SharingTileService*) ;;
    *) /system/bin/settings put secure oplus_sysui_qs_tiles "${cur_tiles},${QS_TILE}" 2>/dev/null || true ;;
esac

# Idempotently append GMS/GSF/Play Store to no_frozen (trimming trailing commas)
cur_nf="$(/system/bin/settings get secure no_frozen 2>/dev/null || echo "")"
[ "$cur_nf" = "null" ] && cur_nf=""
while [ "${cur_nf%,}" != "$cur_nf" ]; do cur_nf="${cur_nf%,}"; done
for pkg in com.google.android.gms com.google.android.gsf com.android.vending; do
    case ",$cur_nf," in
        *",$pkg,"*) ;;
        *) cur_nf="${cur_nf:+$cur_nf,}$pkg" ;;
    esac
done
[ -n "$cur_nf" ] && /system/bin/settings put secure no_frozen "$cur_nf" 2>/dev/null || true
""",
        encoding="utf-8",
    )
    late_sh.chmod(0o755)
    logger.info("  [+] Installed /system/bin/neva_coloros_late.sh")

    dexopt_sh = bin_dir / "neva_core_dexopt.sh"
    dexopt_sh.write_text(
        """#!/system/bin/sh
# Stamp-aware synchronous AOT compilation of core UI & GMS apps.
# Invalidates automatically across dirty flashes when framework/SystemUI change.
STAMP_FILE="/data/neva/.core_dexopt_stamp"
LEGACY_MARKER="/data/neva/.core_dexopt_v1"
mkdir -p /data/neva 2>/dev/null || true

build_stamp() {
    bdate="$(getprop ro.neva.build_date)"
    parts="$bdate"
    for f in /system/framework/framework.jar /system/framework/services.jar /system/system_ext/priv-app/SystemUI/SystemUI.apk; do
        if [ -f "$f" ]; then
            s="$(stat -c '%s:%Y' "$f" 2>/dev/null || ls -l "$f" 2>/dev/null | awk '{print $5}')"
            parts="${parts}|${s}"
        fi
    done
    echo "$parts"
}

CUR_STAMP="$(build_stamp)"
PREV_STAMP=""
[ -f "$STAMP_FILE" ] && PREV_STAMP="$(cat "$STAMP_FILE" 2>/dev/null)"
SYSUI_STATUS="$(pm dump com.android.systemui 2>/dev/null | grep -m1 "status=")"
if [ -n "$CUR_STAMP" ] && [ "$PREV_STAMP" = "$CUR_STAMP" ] && echo "$SYSUI_STATUS" | grep -q "status=speed"; then
    exit 0
fi

# Wait briefly for PackageManager if boot_completed fired early
i=0
while [ "$i" -lt 30 ]; do
    pm path com.android.systemui >/dev/null 2>&1 && break
    sleep 1
    i=$((i + 1))
done

renice -n 10 $$ 2>/dev/null || true
for pkg in com.android.systemui com.android.launcher com.android.settings com.android.inputmethod.latin com.oplus.gesture com.oplus.exsystemservice; do
    cmd package compile -m speed -f "$pkg" >/dev/null 2>&1 || true
done
for pkg in com.android.vending com.google.android.gms; do
    cmd package compile -m speed-profile -f "$pkg" >/dev/null 2>&1 || true
done

SYSUI_AFTER="$(pm dump com.android.systemui 2>/dev/null | grep -m1 "status=")"
if echo "$SYSUI_AFTER" | grep -q "status=speed"; then
    echo "$CUR_STAMP" > "$STAMP_FILE" 2>/dev/null || true
    touch "$LEGACY_MARKER" 2>/dev/null || true
fi
""",
        encoding="utf-8",
    )
    dexopt_sh.chmod(0o755)

    init_dir = sys_inner / "etc" / "init"
    init_dir.mkdir(parents=True, exist_ok=True)
    dexopt_rc = init_dir / "neva_core_dexopt.rc"
    dexopt_rc.write_text(
        """on property:sys.boot_completed=1
    start neva_core_dexopt

service neva_core_dexopt /system/bin/sh /system/bin/neva_core_dexopt.sh
    user root
    group root
    seclabel u:r:shell:s0
    ioprio idle 0
    disabled
    oneshot
""",
        encoding="utf-8",
    )
    dexopt_rc.chmod(0o644)
    logger.info("  [+] Installed /system/bin/neva_core_dexopt.sh + /system/etc/init/neva_core_dexopt.rc")


def apply(context):
    fs_dir = Path(context["fs_dir"])
    target_fs_dir = Path(context["target_fs_dir"])
    base_dir = Path(context["base_dir"])
    layer_dir = Path(context.get("layer_dir") or (base_dir / "layers" / "coloros17"))
    work_dir = Path(context["work_dir"])
    bin_dir = Path(context["bin_dir"])
    config = context.get("config", {})
    logger = context["logger"]

    sar_root = resolve_sar_root(fs_dir)
    sys_inner = sar_root / "system"
    target_sys_inner = resolve_target_sys_inner(target_fs_dir)
    target_vendor = target_fs_dir / "vendor"
    target_dev = config.get("target_device", {})
    fs_type = target_dev.get("system_fs_type", "ext4").lower()
    zram_patch = target_dev.get("zram_patch")
    rom_name = config.get("rom_name", "ColorOS-Xperia")

    _patch_oplus_bindermonitor(sys_inner, logger)
    _patch_libdmabufheap(sys_inner, logger)
    _patch_oplus_performance_hal(sys_inner, logger)
    _patch_inputflinger_ex(sys_inner, logger)
    _patch_qti_updateprof(sys_inner, logger)
    _patch_avenhancements_vpp(sys_inner, logger)
    _patch_qti_perfd_client(sys_inner, logger)
    _patch_oplus_uah_client(sys_inner, logger)
    _patch_oplus_netd_and_servicemanager(sys_inner, logger)
    _patch_libcap_rust_cap_within_bound(sys_inner, logger)
    _clean_multimedia_daemon_list(sys_inner, logger)
    _patch_common_jars(sys_inner, logger)
    _patch_ion_file_contexts(sys_inner, logger)
    _disable_incompatible_services(sys_inner, logger)
    _strip_common_oplus_features(sar_root, logger)
    _install_play_store(sar_root, base_dir, layer_dir, work_dir, bin_dir, logger)
    _install_stock_audio(sar_root, sys_inner, logger)
    _fix_default_wallpaper(sar_root, logger)
    install_boot_logger(sys_inner, target_vendor, logger, fs_type=fs_type, zram_patch=zram_patch, rom_name=rom_name)
    _install_common_boot_script(sys_inner, logger)

    # Ensure target_sys_inner is touched only as needed by device compat
    _ = target_sys_inner
    return True
