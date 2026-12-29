#!/usr/bin/env python3
"""
Shared low-level patching utilities for ColorOS-Xperia modules:
- SAR / target path resolution
- DEX / JAR Dalvik bytecode patching & resolution
- ELF32 / ELF64 symbol ret-0 patching (with .gnu_debugdata fallback) & DT_NEEDED inspection
- init .rc service disable/updatable, XML feature stripping, fstab patching
- Host build-tool lookup & persistent boot logger installer
"""

import hashlib
import lzma
import re
import shutil
import struct
import subprocess
import tempfile
import xml.etree.ElementTree as ET
import zipfile
import zlib
from pathlib import Path


def resolve_sar_root(fs_dir: Path) -> Path:
    base = fs_dir / "system"
    nested = base / "system"
    if nested.exists() and (nested / "system").is_dir():
        return nested
    return base


def resolve_target_sys_inner(target_fs_dir: Path) -> Path:
    for cand in (
        target_fs_dir / "system" / "system" / "system",
        target_fs_dir / "system" / "system",
        target_fs_dir / "system",
    ):
        if (cand / "bin").is_dir() and (cand / "lib64").is_dir():
            return cand
    return target_fs_dir / "system" / "system"


def drop_lines_containing(path: Path, needles):
    if not path.exists() or not path.is_file():
        return
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        lines = f.readlines()
    filtered = [ln for ln in lines if not any(n in ln for n in needles)]
    if len(filtered) != len(lines):
        with open(path, "w", encoding="utf-8") as f:
            f.writelines(filtered)


def read_uleb128(buf: bytes, pos: int):
    val = 0
    shift = 0
    while True:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return val, pos
        shift += 7


def dex_resolve(dex: bytes, types=(), methods=(), fields=()):
    """Resolve type, method, and field indices by descriptor/name/proto in a DEX buffer."""
    str_off = struct.unpack_from("<I", dex, 60)[0]
    type_sz, type_off, _psz, proto_off, fld_sz, fld_off, mth_sz, mth_off = struct.unpack_from("<IIIIIIII", dex, 64)

    def _s(idx):
        so = struct.unpack_from("<I", dex, str_off + idx * 4)[0]
        _, p = read_uleb128(dex, so)
        return dex[p:dex.find(b"\x00", p)].decode("utf-8", "ignore")

    def _t(idx):
        return _s(struct.unpack_from("<I", dex, type_off + idx * 4)[0])

    type_map = {t: None for t in types}
    if type_map:
        for i in range(type_sz):
            td = _t(i)
            if td in type_map:
                type_map[td] = i

    method_map = {m: None for m in methods}
    if method_map:
        for i in range(mth_sz):
            c_idx, p_idx, n_idx = struct.unpack_from("<HHI", dex, mth_off + i * 8)
            mn = _s(n_idx)
            cd = _t(c_idx)
            for req in method_map:
                if req[0] == cd and req[1] == mn:
                    if len(req) == 2:
                        method_map[req] = i
                    else:
                        shorty_idx, ret_idx, params_off = struct.unpack_from("<III", dex, proto_off + p_idx * 12)
                        params = []
                        if params_off:
                            cnt = struct.unpack_from("<I", dex, params_off)[0]
                            params = [_t(struct.unpack_from("<H", dex, params_off + 4 + k * 2)[0]) for k in range(cnt)]
                        sig = f"({''.join(params)}){_t(ret_idx)}"
                        if sig == req[2]:
                            method_map[req] = i

    field_map = {f: None for f in fields}
    if field_map:
        for i in range(fld_sz):
            c_idx, t_idx, n_idx = struct.unpack_from("<HHI", dex, fld_off + i * 8)
            cd = _t(c_idx)
            fn = _s(n_idx)
            for req in field_map:
                if req[0] == cd and req[1] == fn:
                    if len(req) == 2 or _t(t_idx) == req[2]:
                        field_map[req] = i

    return type_map, method_map, field_map


def patch_dex_methods(dex_bytes: bytes, patches: dict, logger) -> tuple[bytes, list[tuple[str, str]]]:
    """
    Patch Dalvik bytecode of specific (class_descriptor, method_name) entries in a DEX buffer.
    Supports raw bytecode replacement, (expected_prefix, new_prefix), or ("replace", old, new).
    Preserves outs_size/tries_size, pads remaining insns with NOPs, and updates DEX SHA-1 + Adler32.
    """
    if len(dex_bytes) < 112 or dex_bytes[:4] != b"dex\n":
        return dex_bytes, []

    data = bytearray(dex_bytes)
    (
        string_ids_size, string_ids_off,
        type_ids_size, type_ids_off,
        _proto_ids_size, _proto_ids_off,
        _field_ids_size, _field_ids_off,
        method_ids_size, method_ids_off,
        class_defs_size, class_defs_off,
    ) = struct.unpack_from("<IIIIIIIIIIII", data, 56)

    def get_string(idx: int) -> str:
        if idx >= string_ids_size:
            return ""
        str_off = struct.unpack_from("<I", data, string_ids_off + idx * 4)[0]
        _, p = read_uleb128(data, str_off)
        end = data.find(b"\x00", p)
        return data[p:end].decode("utf-8", errors="ignore") if end != -1 else ""

    def get_type(idx: int) -> str:
        if idx >= type_ids_size:
            return ""
        s_idx = struct.unpack_from("<I", data, type_ids_off + idx * 4)[0]
        return get_string(s_idx)

    target_classes = {cls for (cls, _) in patches}
    applied = []

    for i in range(class_defs_size):
        c_off = class_defs_off + i * 32
        class_idx, _acc, _sup, _ifaces, _src, _ann, class_data_off, _sval = struct.unpack_from("<IIIIIIII", data, c_off)
        if class_data_off == 0:
            continue
        cls_desc = get_type(class_idx)
        if cls_desc not in target_classes:
            continue

        pos = class_data_off
        static_fields_sz, pos = read_uleb128(data, pos)
        instance_fields_sz, pos = read_uleb128(data, pos)
        direct_methods_sz, pos = read_uleb128(data, pos)
        virtual_methods_sz, pos = read_uleb128(data, pos)

        for _ in range(static_fields_sz + instance_fields_sz):
            _, pos = read_uleb128(data, pos)
            _, pos = read_uleb128(data, pos)

        for count in (direct_methods_sz, virtual_methods_sz):
            m_idx = 0
            for _ in range(count):
                delta, pos = read_uleb128(data, pos)
                _, pos = read_uleb128(data, pos)
                code_off, pos = read_uleb128(data, pos)
                m_idx += delta
                if code_off == 0 or m_idx >= method_ids_size:
                    continue
                _c_idx, _p_idx, name_idx = struct.unpack_from("<HHI", data, method_ids_off + m_idx * 8)
                m_name = get_string(name_idx)
                key = (cls_desc, m_name)
                if key in patches:
                    spec = patches[key]
                    regs_sz, _ins, _outs, _tries, _dbg, insns_size = struct.unpack_from("<HHHHII", data, code_off)
                    ins_start = code_off + 16
                    if isinstance(spec, tuple) and len(spec) == 3 and spec[0] == "replace":
                        _, old_b, new_b = spec
                        ins_end = ins_start + insns_size * 2
                        ins_slice = bytes(data[ins_start:ins_end])
                        if len(old_b) == len(new_b) and ins_slice.count(old_b) == 1:
                            pos_in_ins = ins_slice.index(old_b)
                            data[ins_start + pos_in_ins:ins_start + pos_in_ins + len(new_b)] = new_b
                            applied.append(key)
                    elif isinstance(spec, tuple):
                        expected_prefix, new_prefix = spec
                        if insns_size * 2 >= len(expected_prefix) and len(expected_prefix) == len(new_prefix):
                            if data[ins_start:ins_start + len(expected_prefix)] == expected_prefix:
                                data[ins_start:ins_start + len(new_prefix)] = new_prefix
                                applied.append(key)
                    elif insns_size * 2 >= len(spec) and (regs_sz >= 1 or spec == b"\x0e\x00"):
                        padded = spec + b"\x00" * (insns_size * 2 - len(spec))
                        if data[ins_start:ins_start + len(padded)] != padded:
                            data[ins_start:ins_start + len(padded)] = padded
                        applied.append(key)

    if applied:
        sig = hashlib.sha1(data[32:]).digest()
        data[12:32] = sig
        cksum = zlib.adler32(data[12:]) & 0xFFFFFFFF
        struct.pack_into("<I", data, 8, cksum)
        return bytes(data), applied
    return dex_bytes, []


def patch_jar_methods(jar_path: Path, patches: dict, logger):
    """Patch Dalvik bytecode methods inside a framework JAR while preserving 4-byte ZIP_STORED alignment."""
    if not jar_path.exists():
        return

    total_applied = []
    tmp_jar = jar_path.with_suffix(".jar.tmp")
    with zipfile.ZipFile(jar_path, "r") as zin, zipfile.ZipFile(tmp_jar, "w") as zout:
        for info in zin.infolist():
            raw = zin.read(info.filename)
            if info.filename.startswith("classes") and info.filename.endswith(".dex"):
                new_dex, applied = patch_dex_methods(raw, patches, logger)
                raw = new_dex
                total_applied.extend(applied)
            zi = zipfile.ZipInfo(info.filename, date_time=info.date_time)
            zi.compress_type = info.compress_type
            zi.external_attr = info.external_attr
            if info.compress_type == zipfile.ZIP_STORED:
                cur_off = zout.fp.tell()
                header_len = 30 + len(info.filename.encode("utf-8"))
                pad = (4 - ((cur_off + header_len) % 4)) % 4
                zi.extra = b"\x00" * pad
            else:
                zi.extra = b""
            zout.writestr(zi, raw)

    with open(tmp_jar, "rb") as f:
        with zipfile.ZipFile(f, "r") as zchk:
            for info in zchk.infolist():
                if info.compress_type == zipfile.ZIP_STORED:
                    f.seek(info.header_offset + 26)
                    fn_len, ex_len = struct.unpack("<HH", f.read(4))
                    data_off = info.header_offset + 30 + fn_len + ex_len
                    if data_off % 4 != 0:
                        raise RuntimeError(f"Unaligned ZIP_STORED entry {info.filename} at {data_off}")

    shutil.move(str(tmp_jar), str(jar_path))
    jar_path.with_name(jar_path.name + ".fsv_meta").unlink(missing_ok=True)
    if total_applied:
        names = ", ".join(f"{c.split('/')[-1][:-1]}.{m}" for c, m in total_applied)
        logger.info(f"  [+] Patched {len(total_applied)} method(s) in {jar_path.name}: {names}")


def patch_elf_symbol_ret0(so_path: Path, sym_name: str, logger, label: str = None) -> bool:
    """Patch an exported ELF32/ELF64 symbol in-place to immediately return 0."""
    if not so_path.exists():
        return False
    data = bytearray(so_path.read_bytes())
    if len(data) < 64 or data[:4] != b"\x7fELF":
        logger.warn(f"  [!] Skipping non-ELF {so_path.name}")
        return False

    ei_class = data[4]
    patched = False
    if ei_class == 2:
        e_phoff, e_shoff = struct.unpack_from("<QQ", data, 32)
        e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHHHH", data, 54)
        phdrs = [struct.unpack_from("<IIQQQQQQ", data, e_phoff + i * e_phentsize) for i in range(e_phnum)]
        shdrs = [struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize) for i in range(e_shnum)]
        for sh in shdrs:
            if sh[1] not in (2, 11):  # SHT_SYMTAB or SHT_DYNSYM
                continue
            strtab = shdrs[sh[6]]
            strs = data[strtab[4]:strtab[4] + strtab[5]]
            for off in range(sh[4], sh[4] + sh[5], sh[9]):
                st_name, _, _, _, st_val, _ = struct.unpack_from("<IBBHQQ", data, off)
                if st_val == 0:
                    continue
                end = strs.find(b"\x00", st_name)
                name = strs[st_name:end].decode("utf-8", errors="ignore") if end != -1 else ""
                if name == sym_name:
                    for p_type, _, p_off, p_vaddr, _, p_filesz, _, _ in phdrs:
                        if p_type == 1 and p_vaddr <= st_val < p_vaddr + p_filesz:
                            foff = p_off + (st_val - p_vaddr)
                            data[foff:foff + 8] = bytes.fromhex("00008052c0035fd6")  # mov w0, #0; ret
                            patched = True
                            break
                    break
            if patched:
                break
        if not patched and e_shstrndx < len(shdrs):
            shstr = shdrs[e_shstrndx]
            shstrs = data[shstr[4]:shstr[4] + shstr[5]]
            for sh in shdrs:
                end = shstrs.find(b"\x00", sh[0])
                sname = shstrs[sh[0]:end].decode("utf-8", errors="ignore") if end != -1 else ""
                if sname != ".gnu_debugdata":
                    continue
                try:
                    dbg = lzma.decompress(bytes(data[sh[4]:sh[4] + sh[5]]))
                except Exception:
                    break
                if len(dbg) < 64 or dbg[:4] != b"\x7fELF":
                    break
                d_shoff = struct.unpack_from("<Q", dbg, 40)[0]
                d_shentsize, d_shnum = struct.unpack_from("<HH", dbg, 58)
                d_shdrs = [struct.unpack_from("<IIQQQQIIQQ", dbg, d_shoff + i * d_shentsize) for i in range(d_shnum)]
                for dsh in d_shdrs:
                    if dsh[1] != 2 or not dsh[9]:  # SHT_SYMTAB
                        continue
                    dstr = d_shdrs[dsh[6]]
                    dstrs = dbg[dstr[4]:dstr[4] + dstr[5]]
                    for off in range(dsh[4], dsh[4] + dsh[5], dsh[9]):
                        st_name, _, _, _, st_val, _ = struct.unpack_from("<IBBHQQ", dbg, off)
                        if st_val == 0:
                            continue
                        end = dstrs.find(b"\x00", st_name)
                        name = dstrs[st_name:end].decode("utf-8", errors="ignore") if end != -1 else ""
                        if name == sym_name:
                            for p_type, _, p_off, p_vaddr, _, p_filesz, _, _ in phdrs:
                                if p_type == 1 and p_vaddr <= st_val < p_vaddr + p_filesz:
                                    foff = p_off + (st_val - p_vaddr)
                                    data[foff:foff + 8] = bytes.fromhex("00008052c0035fd6")
                                    patched = True
                                    break
                            break
                    if patched:
                        break
                break
    elif ei_class == 1:
        e_phoff, e_shoff = struct.unpack_from("<II", data, 28)
        e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHHHH", data, 42)
        phdrs = [struct.unpack_from("<IIIIIIII", data, e_phoff + i * e_phentsize) for i in range(e_phnum)]
        shdrs = [struct.unpack_from("<IIIIIIIIII", data, e_shoff + i * e_shentsize) for i in range(e_shnum)]
        for sh in shdrs:
            if sh[1] not in (2, 11):
                continue
            strtab = shdrs[sh[6]]
            strs = data[strtab[4]:strtab[4] + strtab[5]]
            for off in range(sh[4], sh[4] + sh[5], sh[9]):
                st_name, st_val, _, _, _, _ = struct.unpack_from("<IIIBBH", data, off)
                if st_val == 0:
                    continue
                end = strs.find(b"\x00", st_name)
                name = strs[st_name:end].decode("utf-8", errors="ignore") if end != -1 else ""
                if name == sym_name:
                    is_thumb = bool(st_val & 1)
                    va = st_val & ~1
                    for p_type, p_off, p_vaddr, _, p_filesz, _, _, _ in phdrs:
                        if p_type == 1 and p_vaddr <= va < p_vaddr + p_filesz:
                            foff = p_off + (va - p_vaddr)
                            stub = bytes.fromhex("00207047" if is_thumb else "0000a0e31eff2fe1")
                            data[foff:foff + len(stub)] = stub
                            patched = True
                            break
                    break
            if patched:
                break
        if not patched and e_shstrndx < len(shdrs):
            shstr = shdrs[e_shstrndx]
            shstrs = data[shstr[4]:shstr[4] + shstr[5]]
            for sh in shdrs:
                end = shstrs.find(b"\x00", sh[0])
                sname = shstrs[sh[0]:end].decode("utf-8", errors="ignore") if end != -1 else ""
                if sname != ".gnu_debugdata":
                    continue
                try:
                    dbg = lzma.decompress(bytes(data[sh[4]:sh[4] + sh[5]]))
                except Exception:
                    break
                if len(dbg) < 52 or dbg[:4] != b"\x7fELF":
                    break
                d_shoff = struct.unpack_from("<I", dbg, 32)[0]
                d_shentsize, d_shnum = struct.unpack_from("<HH", dbg, 46)
                d_shdrs = [struct.unpack_from("<IIIIIIIIII", dbg, d_shoff + i * d_shentsize) for i in range(d_shnum)]
                for dsh in d_shdrs:
                    if dsh[1] != 2 or not dsh[9]:
                        continue
                    dstr = d_shdrs[dsh[6]]
                    dstrs = dbg[dstr[4]:dstr[4] + dstr[5]]
                    for off in range(dsh[4], dsh[4] + dsh[5], dsh[9]):
                        st_name, st_val, _, _, _, _ = struct.unpack_from("<IIIBBH", dbg, off)
                        if st_val == 0:
                            continue
                        end = dstrs.find(b"\x00", st_name)
                        name = dstrs[st_name:end].decode("utf-8", errors="ignore") if end != -1 else ""
                        if name == sym_name:
                            is_thumb = bool(st_val & 1)
                            va = st_val & ~1
                            for p_type, p_off, p_vaddr, _, p_filesz, _, _, _ in phdrs:
                                if p_type == 1 and p_vaddr <= va < p_vaddr + p_filesz:
                                    foff = p_off + (va - p_vaddr)
                                    stub = bytes.fromhex("00207047" if is_thumb else "0000a0e31eff2fe1")
                                    data[foff:foff + len(stub)] = stub
                                    patched = True
                                    break
                            break
                    if patched:
                        break
                break

    if patched:
        so_path.write_bytes(data)
        logger.info(f"  [+] Patched {label or sym_name} -> return 0 in {so_path.name}")
    return patched


def disable_init_services(rc_path: Path, service_names: set[str], logger):
    """Disable targeted init services (comment `start` triggers and add `disabled`)."""
    if not rc_path.exists():
        return
    raw = rc_path.read_text(encoding="utf-8", errors="ignore")
    normalized = raw.replace("\r\n", "\n").replace("\r", "\n")
    out_lines = []
    in_svc = False
    has_disabled = False
    svc_header_idx = None

    def _flush_svc():
        nonlocal in_svc, has_disabled, svc_header_idx
        if in_svc and not has_disabled and svc_header_idx is not None:
            out_lines.insert(svc_header_idx + 1, "    disabled\n")
        in_svc = False
        has_disabled = False
        svc_header_idx = None

    for line in normalized.splitlines(keepends=True):
        stripped = line.strip()
        m_start = re.match(r"^\s*start\s+(\S+)\b", line)
        if m_start and m_start.group(1) in service_names:
            line = "# " + line
        else:
            is_top_level = bool(line) and not line[0].isspace() and not stripped.startswith("#")
            if is_top_level:
                _flush_svc()
                m_svc = re.match(r"^service\s+(\S+)\s+", line)
                if m_svc and m_svc.group(1) in service_names:
                    in_svc = True
                    svc_header_idx = len(out_lines)
            elif in_svc and re.match(r"^\s+disabled\b", line):
                has_disabled = True
        out_lines.append(line)

    _flush_svc()
    new_text = "".join(out_lines)
    if new_text != raw:
        rc_path.write_text(new_text, encoding="utf-8")
        logger.info(f"  [+] Disabled {', '.join(sorted(service_names))} in {rc_path.name}")


def mark_service_updatable(rc_path: Path, service_names: set[str], logger):
    """Add `updatable` to targeted init services so init defers them until APEXes are ready."""
    if not rc_path.exists():
        return
    raw = rc_path.read_text(encoding="utf-8", errors="ignore")
    normalized = raw.replace("\r\n", "\n").replace("\r", "\n")
    lines = normalized.splitlines(keepends=True)

    out_lines = []
    added = []
    current_svc = None
    has_updatable = False
    last_indented_idx = None

    def _flush_service():
        nonlocal current_svc, has_updatable, last_indented_idx
        if current_svc and not has_updatable and last_indented_idx is not None:
            out_lines.insert(last_indented_idx + 1, "    updatable\n")
            added.append(current_svc)
        current_svc = None
        has_updatable = False
        last_indented_idx = None

    for line in lines:
        stripped = line.strip()
        is_top_level = bool(line) and not line[0].isspace() and not stripped.startswith("#")
        if is_top_level:
            _flush_service()
            m = re.match(r"^service\s+(\S+)\s+", line)
            if m and m.group(1) in service_names:
                current_svc = m.group(1)
        elif current_svc:
            if re.match(r"^\s+updatable\b", line):
                has_updatable = True
            if stripped and not stripped.startswith("#") and line[0].isspace():
                last_indented_idx = len(out_lines)
        out_lines.append(line)

    _flush_service()
    new_text = "".join(out_lines)
    if new_text != raw:
        rc_path.write_text(new_text, encoding="utf-8")
        if added:
            logger.info(f"  [+] Marked {', '.join(added)} as updatable in {rc_path.name}")


def strip_xml_features(xml_path: Path, needles: list[str]) -> bool:
    """Remove single-line or multi-line XML feature elements matching any needle without breaking XML."""
    raw = xml_path.read_text(encoding="utf-8", errors="ignore")
    updated = raw
    for needle in needles:
        esc = re.escape(needle)
        updated = re.sub(
            rf"^[ \t]*<([A-Za-z0-9_:-]+)\b[^>]*{esc}[^>]*>(?:(?!</\1>).)*</\1>[ \t]*\r?\n?",
            "",
            updated,
            flags=re.MULTILINE | re.DOTALL,
        )
        updated = re.sub(
            rf"^[ \t]*<[^>]*{esc}[^>]*/>[ \t]*\r?\n?",
            "",
            updated,
            flags=re.MULTILINE,
        )
    if updated == raw:
        return False
    ET.fromstring(updated)
    xml_path.write_text(updated, encoding="utf-8")
    return True


def patch_fstab_text(txt: str, fs_type: str = "ext4", zram_patch: dict | None = None) -> str:
    if fs_type == "erofs" and "erofs" not in txt:
        erofs_line = (
            "/dev/block/by-name/system                                    "
            "/system                   erofs   ro"
            "                                                                                                   "
            "wait,first_stage_mount"
        )
        new_lines = []
        inserted = False
        for ln in txt.splitlines():
            if not inserted and "/dev/block/by-name/system" in ln and "/system" in ln and "ext4" in ln:
                new_lines.append(erofs_line)
                inserted = True
            new_lines.append(ln)
        txt = "\n".join(new_lines) + "\n"
    txt = re.sub(r",?fileencryption=[^, \t\r\n]+", "", txt)
    txt = re.sub(r",?avb(?:=[^, \t\r\n]+)?", "", txt)
    txt = re.sub(r",,+", ",", txt)
    txt = re.sub(r",([ \t])", r"\1", txt)
    if zram_patch and zram_patch.get("from") and zram_patch.get("to"):
        txt = txt.replace(f"zramsize={zram_patch['from']}", f"zramsize={zram_patch['to']}")
    return txt


def dt_needed_elf64(so_path: Path) -> list[str]:
    """Read DT_NEEDED library names from an ELF64 shared object."""
    data = so_path.read_bytes()
    if len(data) < 64 or data[:5] != b"\x7fELF\x02":
        return []
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum = struct.unpack_from("<HH", data, 58)
    shdrs = [struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    needed = []
    for sh in shdrs:
        if sh[1] == 6:  # SHT_DYNAMIC
            strtab = shdrs[sh[6]]
            strs = data[strtab[4]:strtab[4] + strtab[5]]
            for off in range(sh[4], sh[4] + sh[5], 16):
                tag, val = struct.unpack_from("<qQ", data, off)
                if tag == 0:
                    break
                if tag == 1:  # DT_NEEDED
                    end = strs.find(b"\x00", val)
                    if end != -1:
                        needed.append(strs[val:end].decode("utf-8", "ignore"))
    return needed


def find_build_tool(name: str):
    p = shutil.which(name)
    if p:
        return Path(p)
    for bt_dir in sorted(Path("/opt/homebrew/share/android-commandlinetools/build-tools").glob("*"), reverse=True):
        cand = bt_dir / name
        if cand.exists():
            return cand
    return None


def build_rro_overlay(
    apk_out: Path,
    package_name: str,
    target_package: str,
    resource_files: dict[str, str],
    sys_inner: Path,
    base_dir: Path,
    logger,
    extra_includes: list[Path] | None = None,
    priority: int = 100,
    min_sdk: int = 34,
    target_sdk: int = 37,
) -> bool:
    """Compile, align, sign, and install a static Android RRO overlay APK."""
    aapt2 = find_build_tool("aapt2")
    apksigner = find_build_tool("apksigner")
    zipalign = find_build_tool("zipalign")
    fw_res = sys_inner / "framework" / "framework-res.apk"
    key_pk8 = base_dir / "security" / "aosp_platform.pk8"
    cert_pem = base_dir / "security" / "aosp_platform.x509.pem"
    includes = [fw_res] + (list(extra_includes) if extra_includes else [])

    if not (aapt2 and apksigner and key_pk8.exists() and cert_pem.exists() and all(p.exists() for p in includes)):
        logger.warn(f"  [!] Missing build-tools/includes/keys for {apk_out.name}; skipping.")
        return False

    with tempfile.TemporaryDirectory(prefix="neva_rro_") as td:
        td_p = Path(td)
        res_dir = td_p / "res" / "values"
        res_dir.mkdir(parents=True, exist_ok=True)
        (td_p / "AndroidManifest.xml").write_text(
            '<?xml version="1.0" encoding="utf-8"?>\n'
            '<manifest xmlns:android="http://schemas.android.com/apk/res/android"\n'
            f'    package="{package_name}">\n'
            '    <application android:hasCode="false" />\n'
            f'    <overlay android:targetPackage="{target_package}" android:isStatic="true" android:priority="{priority}" />\n'
            '</manifest>\n',
            encoding="utf-8",
        )
        for filename, content in resource_files.items():
            (res_dir / filename).write_text(content, encoding="utf-8")

        compiled_zip = td_p / "res.zip"
        unaligned_apk = td_p / "unaligned.apk"
        aligned_apk = td_p / "aligned.apk"

        subprocess.run(
            [str(aapt2), "compile", "--dir", str(td_p / "res"), "-o", str(compiled_zip)],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        link_cmd = [str(aapt2), "link"]
        for inc in includes:
            link_cmd.extend(["-I", str(inc)])
        link_cmd.extend([
            "--manifest", str(td_p / "AndroidManifest.xml"),
            "--min-sdk-version", str(min_sdk),
            "--target-sdk-version", str(target_sdk),
            "-o", str(unaligned_apk), str(compiled_zip),
        ])
        subprocess.run(link_cmd, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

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
        apk_out.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(aligned_apk, apk_out)
        apk_out.chmod(0o644)
    return True


def install_boot_logger(
    sys_inner: Path,
    target_vendor: Path,
    logger,
    fs_type: str = "ext4",
    zram_patch: dict | None = None,
    rom_name: str = "ColorOS-Xperia",
):
    vendor_fstab = target_vendor / "etc" / "fstab.qcom"
    if vendor_fstab.exists():
        sys_fstab = sys_inner / "etc" / "fstab.qcom"
        sys_fstab.write_text(
            patch_fstab_text(vendor_fstab.read_text(encoding="utf-8", errors="ignore"), fs_type=fs_type, zram_patch=zram_patch),
            encoding="utf-8",
        )
        logger.info("  [+] Installed /system/etc/fstab.qcom (no avb / fileencryption=ice)")

    bin_dir = sys_inner / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    bootlog_sh = bin_dir / "neva_bootlog.sh"
    bootlog_sh.write_text(
        """#!/system/bin/sh
rm -f /data/neva/boot.log /data/neva/boot.log.*
/system/bin/logcat -b all -v threadtime -r 4096 -n 2 -f /data/neva/boot.log &
lc_pid=$!
while true; do
    /system/bin/dmesg -S > /data/neva/dmesg.txt 2>/dev/null || /system/bin/dmesg > /data/neva/dmesg.txt 2>/dev/null || true
    /system/bin/getprop > /data/neva/props.txt 2>/dev/null || true
    if [ "$(/system/bin/getprop sys.boot_completed)" = "1" ]; then
        kill "$lc_pid" 2>/dev/null || true
        break
    fi
    /system/bin/sleep 2 || break
done
""",
        encoding="utf-8",
    )
    bootlog_sh.chmod(0o755)

    init_dir = sys_inner / "etc" / "init"
    init_dir.mkdir(parents=True, exist_ok=True)
    rc_path = init_dir / "neva_bootlog.rc"
    rc_content = f"""# {rom_name} persistent boot diagnostic logger
on post-fs-data
    mkdir /data/neva 0775 shell log
    start neva_bootlog

on property:sys.boot_completed=1
    stop neva_bootlog

service neva_bootlog /system/bin/sh /system/bin/neva_bootlog.sh
    user shell
    group shell log readproc system
    seclabel u:r:shell:s0
    disabled
    oneshot
"""
    rc_path.write_text(rc_content, encoding="utf-8")
    logger.info("  [+] Installed /system/etc/init/neva_bootlog.rc + /system/bin/neva_bootlog.sh -> /data/neva/boot.log")
