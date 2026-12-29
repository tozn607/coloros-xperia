# TODO

Minor non-blocking items noted during clean-flash verification on `poplar` (Xperia XZ1) and `apollo` (Xperia XZ2 Compact) after commit `1f7b721`.

## 1. Clean-flash `neva_coloros_late.sh` timing

- **Where:** `layers/coloros17/modules/coloros_common/apply.py`
- **Problem:** On a clean flash, `neva_coloros_late.sh` starts on `sys.boot_completed=1` and times out after 60s (`30 x 2s`). If Setup Wizard takes longer than 60s, `OplusHansManager` and SystemUI populate `no_frozen` and `oplus_sysui_qs_tiles` afterward, leaving:
  - `com.google.android.gms`, `com.google.android.gsf`, and `com.android.vending` missing from `settings secure no_frozen` on both `poplar` and `apollo` (`nf=0`) until the next reboot.
  - `SharingTileService` missing from `settings secure oplus_sysui_qs_tiles` on `poplar` (`qs=0`) until the next reboot (it is already present in `sysui_qs_tiles`).
- **Planned fix:** Wait for `device_provisioned=1` and `user_setup_complete=1` (in a background subshell or a dedicated init trigger on `sys.user.0.ce_available` with a longer timeout) before applying the `no_frozen` and `oplus_sysui_qs_tiles` fixups, and check whether `poplar` SystemUI uses an additional split/classic QS tiles overlay resource.

## 2. One-time `E [UAH_CLIENT]: uah_get_urcc_hal_and_link_to_death error:-1` log

- **Where:** `layers/coloros17/modules/coloros_common/apply.py` (`_patch_oplus_uah_client`)
- **Problem:** `/system_ext/lib64/liboplus-uah-client.so` logs `E [UAH_CLIENT]: uah_get_urcc_hal_and_link_to_death error:-1` twice in `system_server` after boot on both `poplar` and `apollo` (not a spam loop). Because `_patch_oplus_uah_client` returns `-1` from `uah_get_urcc_hal`, the caller logs the error, which also trips `test_device.py`'s strict 0-hit check.
- **Planned fix:** Either silence/short-circuit the caller (`uahInit` / `uah_get_urcc_hal_and_link_to_death` error log path) in `/system_ext/lib64/liboplus-uah-client.so` or verify whether returning `0` / skipping the log is safe.
