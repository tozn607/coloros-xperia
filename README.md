# ColorOS-Xperia

Unified ColorOS 17 ROM porting tool for Sony Xperia devices, using **OnePlus Ace 3 (`PJE110`, ColorOS 17)** as the system donor and **LineageOS** as the device/vendor base.

## Supported Devices
- **Sony Xperia XZ1** (`poplar`)
- **Sony Xperia XZ2 Compact** (`apollo`)

See [STRUCTURE.md](STRUCTURE.md) for the repository layout, module pipeline, and per-device technical details.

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
- https://github.com/h0353914-yoshino/lineageos-releases
- https://github.com/MysticGSI/mysticgsi
