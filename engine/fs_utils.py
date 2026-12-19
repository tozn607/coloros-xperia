#!/usr/bin/env python3
"""
Neva Filesystem Utilities
Shared helpers for text patching, directory merging, and XML feature injection.
"""

import os
import re
import shutil
from pathlib import Path
from engine.logger import Logger


def patch_file_content(filepath, pattern, replacement):
    filepath = Path(filepath)
    if not filepath.exists():
        return False
    try:
        with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
        new_content, count = re.subn(pattern, replacement, content, flags=re.MULTILINE)
        if count > 0:
            with open(filepath, "w", encoding="utf-8") as f:
                f.write(new_content)
            return True
    except Exception as e:
        Logger.warn(f"Failed to patch {filepath.name}: {e}")
    return False


def copy_tree_merge(src_dir, dst_dir, overwrite=True):
    src_dir = Path(src_dir)
    dst_dir = Path(dst_dir)
    if not src_dir.exists():
        return 0
    dst_dir.mkdir(parents=True, exist_ok=True)
    count = 0
    for root, dirs, files in os.walk(src_dir):
        rel = Path(root).relative_to(src_dir)
        target_root = dst_dir / rel
        target_root.mkdir(parents=True, exist_ok=True)
        for d in dirs:
            (target_root / d).mkdir(parents=True, exist_ok=True)
        for f in files:
            src_file = Path(root) / f
            dst_file = target_root / f
            if not dst_file.exists() or overwrite:
                try:
                    if dst_file.is_symlink() or dst_file.exists():
                        dst_file.unlink(missing_ok=True)
                    shutil.copy2(src_file, dst_file, follow_symlinks=False)
                    count += 1
                except Exception:
                    pass
    return count


def inject_xml_feature(filepath, tag, value):
    filepath = Path(filepath)
    if not filepath.exists():
        return False
    try:
        with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
        if f'<{tag}>' in content:
            new_content = re.sub(rf'<{tag}>.*?</{tag}>', f'<{tag}>{value}</{tag}>', content)
        else:
            closing_tags = ["</SecFloatingFeatureSet>", "</SamsungMobileFeature>", "</FeatureSet>"]
            injected = False
            for ct in closing_tags:
                if ct in content:
                    new_content = content.replace(ct, f'    <{tag}>{value}</{tag}>\n{ct}')
                    injected = True
                    break
            if not injected:
                return False
        with open(filepath, "w", encoding="utf-8") as f:
            f.write(new_content)
        return True
    except Exception as e:
        Logger.warn(f"Failed to inject XML feature into {filepath.name}: {e}")
    return False

