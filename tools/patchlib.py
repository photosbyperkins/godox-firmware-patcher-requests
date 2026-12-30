#!/usr/bin/env python3
"""
Shared plumbing for the per-model patchers (<Model>/patch.py).

A patch.py only describes *what* to change: its `BASES` table and a pure
`build_image(base_data, version, sr_id) -> bytes`. Everything around that lives
here or in patcher_core.py, so an image is always hash-checked before it is
written to disk.
"""
import hashlib
import os
import sys
from dataclasses import dataclass

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@dataclass(frozen=True)
class Base:
    """An official Godox image that a patch.py can build from."""
    filename: str
    size: int
    sha256: str
    source: str = "download it from https://www.godox.com/firmware-flash/"


def patch_bytes(data, offset, old, new, what):
    """Replace `old` with `new` at file `offset`; raise if `old` isn't there."""
    if len(old) != len(new):
        raise ValueError(f"{what}: replacement length differs from the original")
    found = bytes(data[offset:offset + len(old)])
    if found != old:
        raise ValueError(f"{what}: unexpected bytes at 0x{offset:X} "
                         f"(found {found.hex(' ')}, expected {old.hex(' ')})")
    data[offset:offset + len(old)] = new


def write_atomic(path, data):
    """Write `data` so that `path` holds either the complete file or nothing new."""
    tmp = f"{path}.{os.getpid()}.part"
    with open(tmp, "xb") as f:  # x: a new file only, never one that exists or a link to it
        try:
            f.write(data)
            f.close()
            os.replace(tmp, path)
        except BaseException:
            f.close()
            os.remove(tmp)
            raise


def find_base_files(model_id, bases):
    """Paths of the OEM images present locally: next to patch.py, in
    _local_godox_assets/<Model>/, or in the repository root (first match per base; upper and
    lower case don't matter, nor do spaces and underscores)."""
    def key(name):
        return name.lower().replace(" ", "_")

    folders = (os.path.join(REPO_ROOT, model_id),
               os.path.join(REPO_ROOT, "_local_godox_assets", model_id),
               REPO_ROOT)
    found = []
    for base in bases.values():
        for folder in folders:
            names = os.listdir(folder) if os.path.isdir(folder) else ()
            name = next((n for n in sorted(names) if key(n) == key(base.filename)), None)
            if name:
                found.append(os.path.join(folder, name))
                break
    return found


def main(model_id, bases):
    """Command line of a standalone patch.py: build every Special Request next to the script."""
    import patcher_core as core  # imported here because patcher_core loads patch.py

    names = " or ".join(repr(b.filename) for b in bases.values())
    args = sys.argv[1:]
    if args and args[0] in ("-h", "--help"):
        print(f"Usage: python patch.py [path to {names}]")
        print("Builds every Special Request from the official OEM image and checks each SHA-256.")
        return 0

    print("[!] WARNING: SPECIAL REQUEST FIRMWARES ARE UNTESTED -- FLASH AT YOUR OWN PERIL!")
    paths = args[:1] or find_base_files(model_id, bases)
    if not paths:
        print(f"[-] Official base firmware not found: {names}", file=sys.stderr)
        for base in bases.values():
            print(f"    {base.filename}: {base.source}", file=sys.stderr)
        print("    Place it next to this script, or run: python patch.py \"<path to the .dfu>\"", file=sys.stderr)
        return 1

    out_dir = os.path.join(REPO_ROOT, model_id)
    try:
        for path in paths:
            det = core.identify_firmware(path)
            if det.status != "oem_match" or det.model.model_id != model_id:
                raise ValueError(f"{path} is not a supported {model_id} OEM image. {det.message}")
            print(f"[*] {det.message}")
            for built in core.build_selected_tiers(path, det.model, [t.tier_key for t in det.model.tiers], out_dir):
                print(f"[+] {os.path.basename(built.output_path)}  SHA-256 {built.sha256}")
                print(f"    Warning: {built.tier.risk}")
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"[-] {exc}", file=sys.stderr)
        return 1
    print("[+] Build complete. Flash via Godox G2 firmware upgrade utility.")
    return 0


def sha256(data):
    return hashlib.sha256(data).hexdigest()
