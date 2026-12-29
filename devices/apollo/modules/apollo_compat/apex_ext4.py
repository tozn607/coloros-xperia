#!/usr/bin/env python3
"""EROFS -> EXT4 APEX payload converter for Sony Xperia XZ2 Compact (apollo / Linux 4.9)."""

import os
import re
import shutil
import struct
import subprocess
import tempfile
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from devices.apollo.modules.apollo_compat.linux49 import (
    _patch_apex_linux49_libs,
    _patch_bionic_file,
    _patch_service_connectivity_jar,
)
from engine.ext4.filesystem import Ext4Filesystem, ROOT_INODE
from engine.extractors import unpack_image
from engine.patch_utils import find_build_tool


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
    is_swcodec = apex_path.name == "com.android.media.swcodec.apex"
    is_media = apex_path.name == "com.android.media.apex"
    if not is_erofs and not is_runtime and not is_uprobestats and not is_tethering and not is_swcodec and not is_media:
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
        if is_swcodec or is_media:
            _patch_apex_linux49_libs(apex_path.name, payload_root, logger)

        shutil.rmtree(payload_root / "lost+found", ignore_errors=True)

        orig_fs = unp / "config" / "apex_payload_fs_config"
        orig_fc = unp / "config" / "apex_payload_file_contexts"
        norm_fs = td_p / "fs_config"
        norm_fc = td_p / "file_contexts"
        fs_lines = []
        seen_fs = set()
        fc_lines = ["/.* u:object_r:system_file:s0\n"]
        seen_fc = {"/.* u:object_r:system_file:s0"}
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
        else:
            # EXT4 payloads unpacked via engine.ext4 don't emit config/* files; read metadata directly.
            with Ext4Filesystem(str(raw_pay)) as efs:
                root_ino = efs.read_inode(ROOT_INODE)
                root_line = f"/ {root_ino.uid} {root_ino.gid} {root_ino.mode & 0o7777:04o}\n"

                def _walk_ext4(ino_num: int, prefix: str = ""):
                    ino = efs.read_inode(ino_num)
                    for name_b, child_num in efs.iter_dir(ino):
                        n = os.fsdecode(name_b)
                        if n == "lost+found":
                            continue
                        p_rel = f"{prefix}/{n}" if prefix else n
                        if is_uprobestats and (p_rel == "bin/uprobestatsbpfload" or p_rel == "etc/bpf" or p_rel.startswith("etc/bpf/")):
                            continue
                        ci = efs.read_inode(child_num)
                        if os.path.lexists(payload_root / p_rel):
                            if p_rel not in seen_fs:
                                seen_fs.add(p_rel)
                                mode_str = "6755" if (is_tethering and p_rel == "bin/for-system/clatd") else f"{ci.mode & 0o7777:04o}"
                                fs_lines.append(f"{p_rel} {ci.uid} {ci.gid} {mode_str}\n")
                            if not orig_fc.exists():
                                lbl = efs.selinux_label(ci)
                                if lbl:
                                    lbl_s = lbl.decode("ascii", errors="ignore")
                                    if lbl_s.isascii() and lbl_s.startswith("u:object_r:"):
                                        entry = f"{re.escape('/' + p_rel)} {lbl_s}"
                                        if entry not in seen_fc:
                                            seen_fc.add(entry)
                                            fc_lines.append(entry + "\n")
                        if ci.is_dir:
                            _walk_ext4(child_num, p_rel)

                _walk_ext4(ROOT_INODE)

        for root, dirs, files in os.walk(payload_root, followlinks=False):
            rel_root = Path(root).relative_to(payload_root)
            for d in dirs:
                p_rel = (rel_root / d).as_posix() if str(rel_root) != "." else d
                if p_rel not in seen_fs:
                    seen_fs.add(p_rel)
                    fs_lines.append(f"{p_rel} 0 2000 0755\n")
            for fn in files:
                p_rel = (rel_root / fn).as_posix() if str(rel_root) != "." else fn
                if p_rel not in seen_fs:
                    seen_fs.add(p_rel)
                    if p_rel.startswith("bin/"):
                        fs_lines.append(f"{p_rel} 0 2000 0755\n")
                    else:
                        fs_lines.append(f"{p_rel} 1000 1000 0644\n")

        norm_fs.write_text(root_line + "".join(fs_lines), encoding="utf-8")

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


