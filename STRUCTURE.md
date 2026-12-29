# ColorOS-Xperia Repository Structure & Device Reference

> **Purpose:** Reference map for debugging or extending a single device (`poplar` or `apollo`) without scanning unrelated device directories.

---

## 1. Repository Layout

```text
coloros-xperia/
├── port_engine.py                         # Unified engine (--device <codename>)
├── neva.sh                                # CLI wrapper (./neva.sh --device <codename> --img|--zip)
├── pull_boot_log.sh                       # ADB/TWRP boot log & ramoops puller
├── STRUCTURE.md                           # This file
├── README.md                              # Concise quick-start
├── bin/                                   # Shared host tools (mkfs.erofs, mke2fs, e2fsdroid, magiskboot, avbtool, secilc, zstd, ...)
├── security/                              # Shared AOSP test/platform keys & AVB RSA keys
├── input/                                 # Shared firmware ZIPs (gitignored)
├── work/<codename>/                       # Per-device workspace, .neva_checkpoint.json, compiled update-binary (gitignored)
├── output/<codename>/                     # Per-device boot.img, system.img, vendor.img, flashable ZIP (gitignored)
│
├── engine/                                # Shared core engine
│   ├── checkpoint.py                      # Stage checkpointing
│   ├── compat_utils.py                    # Shared Xperia/ColorOS 17 compat steps (32-bit runtime, SELinux CIL, Sony camera, WebView/IME)
│   ├── extractors.py                      # A/B payload.bin + A-only .new.dat.br + EROFS/EXT4 unpack
│   ├── fs_utils.py                        # Tree merge, regex file patching, image unpack wrapper
│   ├── isa_check.py                       # AArch64 ELF ISA scanner (armv8.0 vs armv8.2)
│   ├── logger.py                          # Console logger
│   ├── module_manager.py                  # Multi-directory module discovery sorted by (order, id)
│   ├── patch_utils.py                     # Shared DEX/JAR/ELF/XML/init-rc/fstab/aapt2/boot-logger helpers
│   └── ext4/                              # Pure-Python EXT4 extractor
│
├── layers/coloros17/                      # Shared OnePlus Ace 3 (PJE110) ColorOS 17 donor layer
│   ├── config.json                        # Shared donor partitions, debloat, restore_del_apps, common props
│   ├── neva_info.json                     # Shared ROM metadata (version, build_type, build_date, maintainer)
│   ├── prebuilt/Phonesky.apk.zst          # Bundled Google Play Store APK (compressed once)
│   └── modules/
│       ├── oplus_merge/       [order=10]  # Merge system_ext/product/my_* into SAR + strip A/B OTA
│       ├── debloat/           [order=20]  # Debloat, restore del-apps, extract compressed arm64 .so libs
│       ├── coloros_common/    [order=25]  # Shared ELF/JAR/XML/GMS/4GB-RAM/AOT patches + neva_coloros_boot.sh
│       └── props/             [order=40]  # Inject neva_info.json + merged build_prop_tweaks + 64-bit Zygote props
│
└── devices/
    ├── poplar/                            # Sony Xperia XZ1
    │   ├── config.json
    │   ├── src/updater.c
    │   └── modules/poplar_compat/ [order=30]  # apply.py + linux419.py, overlays.py
    └── apollo/                            # Sony Xperia XZ2 Compact
        ├── config.json
        ├── src/updater.c
        └── modules/apollo_compat/ [order=30]  # apply.py + linux49.py, apex_ext4.py, overlays.py
```

---

## 2. Module Pipeline & Config Merging

### Execution Order (`ModuleManager`)
Discovers `layers/coloros17/modules/*` and `devices/<codename>/modules/*`:
1. **`[10] oplus_merge`** — Merges `system_ext`, `product`, and `my_*` into SAR `/system`, merges `my_*` `build.prop`s, strips A/B OTA files.
2. **`[20] debloat`** — Restores `restore_del_apps` (extracting compressed `arm64-v8a` `.so` libs), applies `debloat` globs, purges stale dexpreopt/oat/vdex caches.
3. **`[25] coloros_common`** — Applies donor-wide ColorOS 17 fixes (HAL/ELF ret-0 stubs, `Multimedia_Daemon_List.xml`, common JAR stubs, incompatible OPLUS service disables, Ace 3 feature XML strips, Play Store & CN GMS/WebView unblock, stock audio, static default wallpaper, `/data/neva/boot.log`, `/system/bin/neva_coloros_boot.sh`).
4. **`[30] <device>_compat`** — Applies target-specific kernel, ISA, HAL, camera, NFC, SELinux CIL, and RRO overlay patches.
5. **`[40] props`** — Injects `layers/coloros17/neva_info.json` (`ro.neva.*`) and merged `build_prop_tweaks`, plus 64-bit Zygote props when `app_process32` is absent.

### Config Merging (`layers/coloros17/config.json` + `devices/<codename>/config.json`)
- **`target_device` & top-level metadata:** Taken from `devices/<codename>/config.json`.
- **`debloat`:** Union per partition, minus any entries in device `debloat_keep`.
- **`restore_del_apps`:** Union per partition.
- **`build_prop_tweaks`:** Base list merged with device list; device entries override base entries with the same property key.

---

## 3. Device Reference Cards

### `poplar` — Sony Xperia XZ1 (`devices/poplar/`)
| Attribute | Value |
|---|---|
| **SoC / ISA** | Qualcomm MSM8998 (Snapdragon 835, Kryo 280) — `armv8.0` (flags `DOTPROD`, `BF16`, `I8MM`, `SVE`, `SME`, `MOPS`, `CSSC`) |
| **Target Base** | LineageOS 24.0 (`poplar`), Android 17, **Linux 4.19** |
| **Partition / FS** | **A-only**, `system.img` = **EROFS (`lz4hc,9`)**, max `5,242,880,000` bytes (~5000 MB); `vendor.img` = `1,610,612,736` bytes |
| **Target Extraction** | `boot.img` + `system.new.dat.br` + `vendor.new.dat.br` |
| **Vendor In-Place Patches** | Strip `fileencryption=ice`, add `can-swap-width-height` to HEVC/VP8/VP9 decoders, `zramsize=50%` → `zramsize=60%` |
| **Boot Patches** | Ramdisk `system/etc/fstab.qcom` (insert EROFS `/system` mount, strip `fileencryption`/`avb`, `zramsize=50%->60%`), cmdline `androidboot.selinux=permissive`, sync `os_version` & `os_patch_level` with donor `build.prop` for QTI Keymaster 3.0 |
| **Display / GPU** | 5.2" 1080x1920 60Hz LCD, `430` DPI, Adreno 540 (`skiagl`, `use_buffer_age=false`, `disable_client_composition_cache=1`) |
| **`poplar_compat` Scope** | • ARMv8.0-A ISA audit & 32-bit Bionic runtime preservation<br>• Linux 4.19 `uprobestats` APEX, `netbpfload`, `bpfloader`, `/system/etc/bpf`<br>• Root mountpoints (`/cache`, `/persist`, `/bt_firmware`, `/firmware -> /vendor/firmware`)<br>• SELinux CIL conflict resolution + `secilc` validation<br>• Sony Camera (`SemcCameraUI`) + `libgui` Surface `0x488 -> 0x590` patch<br>• Poplar NFC fix (remove `libnfc_vendor_extn.so`, port `libnfc-nci.conf`)<br>• Unsupported raise-to-wake & somatosensory gesture disable<br>• `PoplarDisplayOverlay.apk` (16dp corners + brightness debounce) & `PoplarSystemUIOverlay.apk`<br>• `neva_poplar_boot.sh` (calls `neva_coloros_boot.sh` + density guard) |
| **Updater (`src/updater.c`)** | A-only EROFS raw block flasher (`boot`, `system`, `vendor`) |

---

### `apollo` — Sony Xperia XZ2 Compact (`devices/apollo/`)
| Attribute | Value |
|---|---|
| **SoC / ISA** | Qualcomm SDM845 (Snapdragon 845, Kryo 385) — `armv8.2` (`DOTPROD` supported; flags `BF16`, `I8MM`, `SVE`, `SME`, `MOPS`, `CSSC`) |
| **Target Base** | LineageOS 22.2 (`apollo`, ZIP alias `xz2c`), Android 15, **Linux 4.9** |
| **Partition / FS** | **A/B**, `system.img` = **EXT4** (`mke2fs` + `e2fsdroid`), max `8,589,934,592` bytes (8192 MiB); `vendor.img` = `1,056,714,752` bytes |
| **Target Extraction** | `payload.bin` (`boot`, `dtbo`, `vbmeta`, `system`, `vendor`) |
| **Vendor In-Place Patches** | Strip `fileencryption=ice` & `,avb`, add `can-swap-width-height` to HEVC/VP8/VP9 decoders, `hvdcp_opti` ubsan mul-overflow bypass, `zramsize=25%` → `zramsize=60%` |
| **Boot Patches** | Ramdisk `fstab.qcom` (strip `fileencryption`/`avb`, `zramsize=25%->60%`), cmdline `androidboot.selinux=permissive loglevel=4`, sync `os_version` & `os_patch_level` with donor `build.prop` for QTI Keymaster 3.0 |
| **Display / GPU** | 5.0" 1080x2160 60Hz LCD, `480` DPI, Adreno 630 (`skiaglthreaded`, `use_buffer_age=true`, `disable_client_composition_cache=0`, triple buffering) |
| **`apollo_compat` Scope** | • ARMv8.2-A ISA audit & 32-bit Bionic runtime preservation<br>• Linux 4.9 suite: Bionic `MADV_WIPEONFORK -> MADV_NORMAL`, EROFS→EXT4 APEX conversion (`clatd` 6755, `uprobestats` strip), `/system/xinit` first-stage init + isolated `bpfloader`, `libnetd_updatable.so` (`fmt::v11 -> v12`), `service-connectivity.jar` BPF 4.9 gating, `libcutils` ashmem + `__use_memfd`, `libhwui` `F_SEAL_FUTURE_WRITE` strip, `libprocessgroup_setup` (`cpuset_v2_mode` strip), `libui` Gralloc2 bypass, `gpuservice`/`libgpuwork` eBPF no-op, `/metadata` tmpfs mount, SELinux CIL `nlmsg`/`policycaps` strip + `secilc`<br>• HWC 2.3 brightness normalization (`getBacklightFromBrightness` gamma 2.0)<br>• Raise-to-wake bridge to SOMC `pickup_gesture` (type 25) + `SoundTriggerModule` rethrow<br>• Camera (`SemcCameraUI` or `Aperture`) + 32-bit `libEGL.so` & `configstore`<br>• `ApolloDisplayOverlay.apk` (16dp corners, debounce, XZ2c lux table) & `ApolloSystemUIOverlay.apk`<br>• `neva_apollo_compat.rc` (masks `CneApp`/`IWlanService`) & `neva_apollo_boot.sh` (calls `neva_coloros_boot.sh` + SDM845 schedutil + NXP NFC SIGABRT guard) |
| **Updater (`src/updater.c`)** | A/B EXT4 slot-aware flasher (`boot`, `system`, `vendor`, `vbmeta`) |
