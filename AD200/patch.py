#!/usr/bin/env python3
"""
Godox AD200 (Original / Non-Pro) — Special Request Firmware Patcher
===================================================================
⚠️  WARNING — UNTESTED SPECIAL REQUEST FIRMWARE  ⚠️
This Special Request firmware (`SR001`) has NOT been tested on physical
hardware. It was developed strictly through static ARM Cortex-M0 disassembly
of official `AD200 V2.6.dfu`. Flash at your own peril!

Supported Special Requests (base V2.6):
---------------------------------------
- SR001 (`AD200_V2.6_SR001_e2_ntc_bypass.dfu`, LCD boot display: `S-2.6`):
  Requested by Reddit user (https://www.reddit.com/r/Godox/comments/1x7729i/comment/ph762sq/):
    "Could you make this for the normal ad200? I have THREE that constantly
     yell E2 barely after being on, and two had their board replaced!"

  Modifications in SR001:
  1. Bypass hardware NTC thermistor polling (`fn_080096b4` at `0x080096B4`,
     payload offset `0x66B4`, `.dfu` offset `0x67D9`):
     `70 b5` (`push {r4, r5, r6, lr}`) -> `70 47` (`bx lr`).
     Prevents a shorted/degraded NTC thermistor or board sense trace (`ADC_IN11`
     on `PC1`, stored at `[0x20000022]`) from setting `[0x200000E8] = 1` (`E2` /
     blinking thermometer + 10-minute charge inhibit lockout via `fn_080051cc`)
     or `[0x200000E8] = 2` (`E0`) 1.1 seconds after power-on.
  2. Update boot version indicator (`fn_0800864c` at `0x0800879A`, payload
     offset `0x579A`, `.dfu` offset `0x58BF`):
     `13 20` (`movs r0, #0x13` = `'U'`) -> `14 20` (`movs r0, #0x14` = `'S'`).
     Holding `MODE` during power-on displays `S-2.6` instead of `U-2.6`.
  3. Recompute the 4-byte STMicroelectronics DfuSe suffix CRC32 at `.dfu` offset
     `0x9FD5` (`zlib.crc32(data[:-4]) ^ 0xFFFFFFFF`) so Godox G2 accepts the file.

  Note: Software shot-counter thermal protection (`fn_08007944` / `fn_08007ad4`
  and all four heat lookup tables `0x0800CC42`–`0x0800CCF1`) is left 100% STOCK.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tools"))
import fwversion  # noqa: E402
import patchlib  # noqa: E402
from patchlib import Base, patch_bytes  # noqa: E402

MODEL_ID = "AD200"
OUT_PREFIX = "AD200"
TIERS = ("SR001",)

# Godox version -> official image (293-byte DfuSe header + 40,612-byte payload + 16-byte suffix)
BASES = {
    "V2.6": Base("AD200 V2.6.dfu", 40921,
                 "aafad9dc8fc739c1681ad473366bdd10b36ffa1fac91737218f0cf133a1b4af2"),
}

# Memory & DfuSe container layout
FLASH_BASE = 0x08003000
DFUSE_PAYLOAD_OFFSET = 0x0125  # 293-byte DfuSe v1 prefix + target prefix + 8-byte element header


def flash_to_dfu_offset(flash_addr: int) -> int:
    """Convert an MCU flash address (0x08003000+) to its byte offset inside `AD200 V2.6.dfu`."""
    return DFUSE_PAYLOAD_OFFSET + (flash_addr - FLASH_BASE)


# Patch 1: Bypass NTC thermistor polling routine `fn_080096b4`
# Flash 0x080096B4 -> Payload 0x66B4 -> .dfu offset 0x67D9
NTC_POLL_FLASH_ADDR = 0x080096B4
NTC_POLL_STOCK_BYTES = b"\x70\xb5"    # push {r4, r5, r6, lr}
NTC_POLL_PATCH_BYTES = b"\x70\x47"    # bx lr

# Patch 2: Boot version display prefix in `fn_0800864c` (`loc_08008798`, shown when holding MODE at power-on)
# Flash 0x0800879A -> Payload 0x579A -> .dfu offset 0x58BF
# Font table `0x0800C4B4` index 0x13 = 'U' (0xA7), index 0x14 = 'S' (0xCB)
VER_PREFIX_FLASH_ADDR = 0x0800879A
VER_PREFIX_STOCK_BYTES = b"\x13\x20"  # movs r0, #0x13 ('U' -> "U-2.6")
VER_PREFIX_PATCH_BYTES = b"\x14\x20"  # movs r0, #0x14 ('S' -> "S-2.6")


def apply_ntc_bypass(data: bytearray) -> None:
    """Patch `fn_080096b4` to return immediately (`bx lr`), keeping `[0x200000E8] == 0`."""
    patch_bytes(data, flash_to_dfu_offset(NTC_POLL_FLASH_ADDR),
                NTC_POLL_STOCK_BYTES, NTC_POLL_PATCH_BYTES, "NTC polling (fn_080096b4)")


def apply_version_indicator(data: bytearray) -> None:
    """Change boot version display from `U-2.6` to `S-2.6` when holding MODE at power-on."""
    patch_bytes(data, flash_to_dfu_offset(VER_PREFIX_FLASH_ADDR),
                VER_PREFIX_STOCK_BYTES, VER_PREFIX_PATCH_BYTES, "boot version prefix (fn_0800864c)")


def build_image(base_data: bytes, version: str, sr_id: str) -> bytes:
    """The complete `.dfu` for one Special Request. Pure: no files are read or written."""
    if version not in BASES:
        raise ValueError(f"Unsupported AD200 base version: {version!r}")
    if sr_id not in TIERS:
        raise ValueError(f"Unsupported Special Request for AD200: {sr_id!r} (available: {', '.join(TIERS)})")
    if not fwversion.verify_dfuse_crc(bytes(base_data)):
        raise ValueError("Input DfuSe (.dfu) suffix CRC32 verification failed")

    data = bytearray(base_data)
    apply_ntc_bypass(data)
    apply_version_indicator(data)
    fwversion.update_dfuse_crc(data)
    return bytes(data)


if __name__ == "__main__":
    sys.exit(patchlib.main(MODEL_ID, BASES))
