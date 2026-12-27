#!/usr/bin/env python3
"""Linux 4.19 BPF compatibility helpers for Sony Xperia XZ1 (poplar / msm8998)."""

import shutil
import tempfile
import zipfile
from pathlib import Path

from engine.extractors import unpack_image
from engine.fs_utils import copy_tree_merge


def _port_poplar_bpf_stack(sys_inner: Path, target_sys_inner: Path, bin_dir: Path, logger) -> bool:
    """Port Linux 4.19 uprobestats APEX, netbpfload + mainline BPF, bpfloader, & /system/etc/bpf."""
    apex_dir = sys_inner / "apex"
    poplar_uprobestats = target_sys_inner / "apex" / "com.android.uprobestats.capex"
    if poplar_uprobestats.exists():
        for old_ap in apex_dir.glob("com.*uprobestats*"):
            old_ap.unlink(missing_ok=True)
        with zipfile.ZipFile(poplar_uprobestats, "r") as z:
            if "original_apex" in z.namelist():
                dst_ap = apex_dir / "com.android.uprobestats.apex"
                dst_ap.write_bytes(z.read("original_apex"))
                dst_ap.chmod(0o644)
                logger.info("  [+] Ported poplar 4.19-compatible com.android.uprobestats.apex (uncompressed)")
            else:
                shutil.copy2(poplar_uprobestats, apex_dir / "com.android.uprobestats.capex")
                logger.info("  [+] Ported poplar 4.19-compatible com.android.uprobestats.capex")

    poplar_tethering = target_sys_inner / "apex" / "com.android.tethering.capex"
    if poplar_tethering.exists():
        with tempfile.TemporaryDirectory(prefix="poplar_teth_") as td:
            td_p = Path(td)
            with zipfile.ZipFile(poplar_tethering) as z:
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
                logger.info("  [+] Ported poplar 4.19-compatible /system/bin/netbpfload")

            src_bpf_mainline = unpacked / "etc" / "bpf" / "mainline"
            if src_bpf_mainline.exists():
                dst_bpf_teth = sys_inner / "etc" / "bpf_tethering"
                shutil.rmtree(dst_bpf_teth, ignore_errors=True)
                copy_tree_merge(src_bpf_mainline, dst_bpf_teth, overwrite=True)
                for obj in dst_bpf_teth.glob("*.o"):
                    obj.chmod(0o644)
                logger.info("  [+] Ported poplar 4.19-compatible /system/etc/bpf_tethering/*.o")

            src_netd_upd = unpacked / "lib64" / "libnetd_updatable.so"
            if src_netd_upd.exists():
                dst_netd_dir = sys_inner / "lib64" / "poplar_tethering"
                dst_netd_dir.mkdir(parents=True, exist_ok=True)
                dst_netd_upd = dst_netd_dir / "libnetd_updatable.so"
                shutil.copy2(src_netd_upd, dst_netd_upd)
                dst_netd_upd.chmod(0o644)
                logger.info("  [+] Ported poplar 4.19-compatible /system/lib64/poplar_tethering/libnetd_updatable.so")

        nbpf_rc = sys_inner / "etc" / "init" / "netbpfload.rc"
        if nbpf_rc.exists():
            rc_txt = nbpf_rc.read_text(encoding="utf-8", errors="ignore")
            if "netbpfload_poplar" not in rc_txt:
                if "    exec_start bpfloader" not in rc_txt:
                    logger.error("  [-] Expected '    exec_start bpfloader' in netbpfload.rc")
                    return False
                rc_txt = rc_txt.replace(
                    "    exec_start bpfloader",
                    "    mount none /system/etc/bpf_tethering /apex/com.android.tethering/etc/bpf/mainline bind\n"
                    "    mount none /system/lib64/poplar_tethering/libnetd_updatable.so /apex/com.android.tethering/lib64/libnetd_updatable.so bind\n"
                    "    exec_start netbpfload_poplar",
                    1,
                )
                if not rc_txt.endswith("\n"):
                    rc_txt += "\n"
                rc_txt += (
                    "\nservice netbpfload_poplar /system/bin/netbpfload\n"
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
                logger.info("  [+] Patched /system/etc/init/netbpfload.rc for netbpfload_poplar")

    poplar_bpfloader = target_sys_inner / "bin" / "bpfloader"
    if poplar_bpfloader.exists():
        shutil.copy2(poplar_bpfloader, sys_inner / "bin" / "bpfloader")
        (sys_inner / "bin" / "bpfloader").chmod(0o755)
        logger.info("  [+] Ported poplar 4.19-compatible /system/bin/bpfloader")

    poplar_bpf = target_sys_inner / "etc" / "bpf"
    if poplar_bpf.exists():
        dst_bpf = sys_inner / "etc" / "bpf"
        shutil.rmtree(dst_bpf, ignore_errors=True)
        copy_tree_merge(poplar_bpf, dst_bpf, overwrite=True)
        logger.info("  [+] Ported poplar 4.19-compatible /system/etc/bpf")

    return True
