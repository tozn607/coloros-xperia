# ColorOS 17 for Xperia

Unified ColorOS 17 ROM porting tool for Sony Xperia devices, using **OnePlus Ace 3 (`PJE110`, ColorOS 17)** as the system donor and **LineageOS** as the device/vendor base. (No, this is not a GSI.)   
   
**Note: Made for Apple Silicon Mac.**

## Supported Devices
- **Sony Xperia XZ1** (`poplar`)
- **Sony Xperia XZ2 Compact** (`apollo`)

See [STRUCTURE.md](STRUCTURE.md) for the repository layout, module pipeline, and per-device technical details.

## Prebuilt ROMs
- [Google Drive](https://drive.google.com/drive/folders/1ZbAquHqRBA2e6Co8CUDQhzyJWaQa3NmX?usp=share_link)
- [Telegram Updates Channel](https://t.me/ping2109posts)
- [Telegram Support Group](https://t.me/ping2109chat)

<img width="1280" height="851" alt="DSC01245 Large" src="https://github.com/user-attachments/assets/6c5aaafc-4c35-4726-bf43-e9d3b3adaf21" />

## Quick Start

Place the donor ColorOS 17 ZIP and target LineageOS ZIP in `input/`, then run:

```bash
# List available devices
./neva.sh --list-devices

# Build standalone fastboot images (output/<device>/)
./neva.sh --device poplar --clean --img

# Build a TWRP/Recovery flashable ZIP (output/<device>/)
./neva.sh --device apollo --clean --zip
```

## Credits
- XZ1 base: https://github.com/h0353914-yoshino/lineageos-releases
- XZ2c base: https://github.com/lineageos
- Patches: https://github.com/MysticGSI/mysticgsi
- Stock Xperia wallpapers: https://t.me/durmiss
