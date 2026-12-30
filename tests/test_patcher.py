"""
Tests for the patchers. Standard library only:

    python -m unittest discover tests

Most tests need no Godox files: they run on a synthetic `.dfu` that holds just the original bytes
at each patch site. The full SHA-256 check runs when the official image is found in <Model>/,
_local_godox_assets/<Model>/ or the repository root, and is skipped (visibly) otherwise.
Run it with the image present before trusting a change.
"""
import contextlib
import dataclasses
import hashlib
import importlib.util
import io
import os
import re
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import build_executable  # noqa: E402
import fwversion  # noqa: E402
import patcher_core as core  # noqa: E402
import patcher_gui  # noqa: E402
import patchlib  # noqa: E402

# What each Special Request may touch: (.dfu offset, stock bytes, patched bytes). Written down here
# on purpose, from the byte-diff table in FINDINGS.md, and not derived from patch.py, which it checks.
SITES = {
    ("AD200", "V2.6", "SR001"): [
        (0x58BF, "13 20", "14 20"),   # boot version prefix 'U' -> 'S'
        (0x67D9, "70 b5", "70 47"),   # NTC polling: push {r4, r5, r6, lr} -> bx lr
    ],
}
# DfuSe checksums from FINDINGS.md: (stock, patched); the field is the last four bytes of the file
CHECKSUMS = {("AD200", "V2.6", "SR001"): (0x3EBB4967, 0x2FBD2F2E)}

PATCHERS = {m.model_id: core._load_model_patcher(m.model_id) for m in core.MODEL_SPECS}
CASES = [(m, t) for m in core.MODEL_SPECS for t in m.tiers]


def read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as f:
        return f.read()


def sites(model, tier):
    return [(offset, bytes.fromhex(old), bytes.fromhex(new))
            for offset, old, new in SITES[model.model_id, model.base_version_str, tier.tier_key]]


def with_checksum(data):
    data = bytearray(data)
    fwversion.update_dfuse_crc(data)
    return bytes(data)


def checksum(data):
    return struct.unpack("<I", data[-4:])[0]


def synthetic_base(model):
    """A `.dfu` of the right size: signatures, checksum, and the original bytes at every patch site."""
    data = bytearray(model.expected_size)
    data[:6] = b"DfuSe\x01"
    data[-8:-4] = b"UFD\x10"
    for tier in model.tiers:
        for offset, old, _new in sites(model, tier):
            data[offset:offset + len(old)] = old
    return with_checksum(data)


class Registry(unittest.TestCase):
    """The same facts are kept in several places on purpose; they must agree."""

    def test_patchers_match_model_specs(self):
        for model in core.MODEL_SPECS:
            patcher = PATCHERS[model.model_id]
            base = patcher.BASES[model.base_version_str]
            self.assertEqual((base.filename, base.size, base.sha256),
                             (model.oem_filename, model.expected_size, model.expected_sha256))
            self.assertEqual(tuple(t.tier_key for t in model.tiers), patcher.TIERS)

    def test_special_requests_match(self):
        self.assertEqual({t.tier_key for _, t in CASES}, set(fwversion.SPECIAL_REQUESTS))
        for model, tier in CASES:
            sr = fwversion.SPECIAL_REQUESTS[tier.tier_key]
            self.assertEqual((sr["model_id"], sr["base_version"], sr["code"], sr["name"], sr["display_version"]),
                             (model.model_id, model.base_version_str, tier.tier_code, tier.name, tier.display_version))
            self.assertEqual(tier.output_filename, fwversion.sr_output_name(
                PATCHERS[model.model_id].OUT_PREFIX, model.base_version_str, tier.tier_key,
                os.path.splitext(model.oem_filename)[1]))

    def test_every_special_request_says_what_it_takes_away(self):
        for _model, tier in CASES:
            self.assertTrue(tier.risk, tier.tier_key)

    def test_docs_list_every_hash(self):
        """Each file name shares a table row with its hash."""
        for model in core.MODEL_SPECS:
            files = [(model.oem_filename, model.expected_sha256)]
            files += [(t.output_filename, t.expected_sha256) for t in model.tiers]
            for doc in ("README.md", f"{model.model_id}/README.md"):
                for name, sha256 in files:
                    with self.subTest(doc=doc, name=name):
                        self.assertRegex(read(doc), rf"{re.escape(name)}`.*{sha256}")

    def test_app_bundles_every_model(self):
        self.assertEqual(set(build_executable.MODEL_DIRS), {m.model_id for m in core.MODEL_SPECS})


class PatchSites(unittest.TestCase):
    """What build_image() touches, checked without any Godox file."""

    def test_sites_are_listed_for_every_build(self):
        expected = {(m.model_id, m.base_version_str, t.tier_key) for m, t in CASES}
        self.assertEqual((set(SITES), set(CHECKSUMS)), (expected, expected))

    def test_edits_are_exactly_the_documented_ones(self):
        for model, tier in CASES:
            with self.subTest(tier.tier_key):
                base = synthetic_base(model)
                expected = bytearray(base)
                for offset, _old, new in sites(model, tier):
                    expected[offset:offset + len(new)] = new
                image = PATCHERS[model.model_id].build_image(base, model.base_version_str, tier.tier_key)
                self.assertEqual(image, with_checksum(expected))
                self.assertNotEqual(checksum(image), checksum(base))

    def test_edits_explain_the_documented_checksums(self):
        """How much a CRC changes depends only on the edits and their distance from the end, so a
        synthetic image must show the same change as Godox's file."""
        for model, tier in CASES:
            with self.subTest(tier.tier_key):
                base = synthetic_base(model)
                image = PATCHERS[model.model_id].build_image(base, model.base_version_str, tier.tier_key)
                stock, patched = CHECKSUMS[model.model_id, model.base_version_str, tier.tier_key]
                self.assertEqual(checksum(base) ^ checksum(image), stock ^ patched)

    def test_every_wrong_original_byte_is_refused(self):
        for model, tier in CASES:
            base = synthetic_base(model)
            for offset, old, _new in sites(model, tier):
                for i in range(offset, offset + len(old)):
                    data = bytearray(base)
                    data[i] ^= 0x01
                    with self.subTest(f"0x{i:X}"), self.assertRaisesRegex(ValueError, "unexpected bytes"):
                        PATCHERS[model.model_id].build_image(
                            with_checksum(data), model.base_version_str, tier.tier_key)

    def test_damaged_input_is_refused(self):
        model, tier = CASES[0]
        data = bytearray(synthetic_base(model))
        data[0x1000] ^= 0x01  # outside every patch site
        with self.assertRaisesRegex(ValueError, "CRC32"):
            PATCHERS[model.model_id].build_image(data, model.base_version_str, tier.tier_key)

    def test_unknown_version_or_request_is_refused(self):
        model, tier = CASES[0]
        base, build = synthetic_base(model), PATCHERS[model.model_id].build_image
        for version, sr_id in (("V9.9", tier.tier_key), (model.base_version_str, "SR999")):
            with self.subTest(version + sr_id), self.assertRaisesRegex(ValueError, "Unsupported"):
                build(base, version, sr_id)

    def test_base_image_is_not_modified(self):
        for model, tier in CASES:
            base = synthetic_base(model)
            data = bytearray(base)
            PATCHERS[model.model_id].build_image(data, model.base_version_str, tier.tier_key)
            self.assertEqual(bytes(data), base)


class Listings(unittest.TestCase):
    """A listing with instruction bytes and data is a full copy of Godox's firmware (tools/disasm.py --full)."""

    def test_committed_listings_are_code_only(self):
        full = re.compile(r"^    [0-9a-f]{8}  (?:\.(?:word|byte|asciz) |[0-9a-f]{4}(?:[0-9a-f]{4})? )", re.M)
        listings = [os.path.join(path, name) for model in core.MODEL_SPECS
                    for path, _, names in os.walk(os.path.join(ROOT, model.model_id))
                    for name in names if name.endswith(".asm")]
        self.assertTrue(listings)
        for path in listings:
            with self.subTest(os.path.relpath(path, ROOT)):
                match = full.search(read(path))
                self.assertIsNone(match, match and match[0])

    @unittest.skipUnless(importlib.util.find_spec("capstone"), "capstone not installed")
    def test_complete_listings_are_refused_in_committed_folders(self):
        import disasm
        with tempfile.TemporaryDirectory() as tmp:
            image = os.path.join(tmp, "x.bin")
            with open(image, "wb") as f:
                f.write(bytes(64))
            for out in (os.path.join(ROOT, "AD200", "disasm"), ROOT):
                with self.subTest(out), self.assertRaisesRegex(SystemExit, "refusing"):
                    disasm.process(image, 0x08003000, out, "x", full=True)
                self.assertFalse(os.path.exists(os.path.join(out, "x.asm")))
            self.assertFalse(disasm.is_committed(os.path.join(ROOT, "_local_godox_assets", "AD200", "disasm")))
            self.assertFalse(disasm.is_committed(tmp))


class Building(unittest.TestCase):
    """patcher_core.build_selected_tiers() on a synthetic model."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = os.path.join(tmp.name, "in")
        self.out = os.path.join(tmp.name, "out")
        os.mkdir(self.folder)
        real = core.MODEL_SPECS[0]
        base = synthetic_base(real)
        self.source = os.path.join(self.folder, real.oem_filename)
        with open(self.source, "wb") as f:
            f.write(base)
        tiers = tuple(dataclasses.replace(t, expected_sha256=patchlib.sha256(
            PATCHERS[real.model_id].build_image(base, real.base_version_str, t.tier_key))) for t in real.tiers)
        self.model = dataclasses.replace(real, expected_sha256=patchlib.sha256(base), tiers=tiers)
        self.keys = [t.tier_key for t in tiers]

    def test_writes_verified_files(self):
        built = core.build_selected_tiers(self.source, self.model, self.keys, self.out)
        self.assertEqual(sorted(os.listdir(self.out)), sorted(t.output_filename for t in self.model.tiers))
        for b in built:
            with open(b.output_path, "rb") as f:
                self.assertEqual(patchlib.sha256(f.read()), b.tier.expected_sha256)

    def test_wrong_output_hash_writes_nothing(self):
        bad = dataclasses.replace(self.model.tiers[-1], expected_sha256="0" * 64)
        model = dataclasses.replace(self.model, tiers=self.model.tiers[:-1] + (bad,))
        with self.assertRaisesRegex(RuntimeError, "build was written"):
            core.build_selected_tiers(self.source, model, self.keys, self.out)
        self.assertFalse(os.path.exists(self.out))

    def test_wrong_base_is_refused(self):
        with open(self.source, "r+b") as f:
            f.write(b"\xff")
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            core.build_selected_tiers(self.source, self.model, self.keys, self.out)
        self.assertFalse(os.path.exists(self.out))

    def test_unknown_request_is_refused(self):
        with self.assertRaisesRegex(ValueError, "SR999 is not available"):
            core.build_selected_tiers(self.source, self.model, self.keys + ["SR999"], self.out)
        self.assertFalse(os.path.exists(self.out))

    def test_official_image_is_never_overwritten(self):
        named_like_an_output = os.path.join(self.folder, self.model.tiers[0].output_filename)
        os.rename(self.source, named_like_an_output)
        with self.assertRaisesRegex(ValueError, "would be overwritten"):
            core.build_selected_tiers(named_like_an_output, self.model, self.keys)
        self.assertEqual(os.listdir(self.folder), [os.path.basename(named_like_an_output)])
        with open(named_like_an_output, "rb") as f:
            self.assertEqual(patchlib.sha256(f.read()), self.model.expected_sha256)

    def test_failed_write_leaves_no_file(self):
        with mock.patch.object(patchlib.os, "replace", side_effect=OSError("disk full")), \
                self.assertRaises(OSError):
            patchlib.write_atomic(os.path.join(self.folder, "image.dfu"), b"data")
        self.assertEqual(os.listdir(self.folder), [os.path.basename(self.source)])

    def test_images_are_found_whatever_their_spelling(self):
        bases = {"V9.9": patchlib.Base("AD200 V9.9.dfu", 1, "")}
        for name in ("AD200 V9.9.dfu", "ad200_v9.9.DFU"):
            with self.subTest(name), tempfile.TemporaryDirectory() as root:
                os.mkdir(os.path.join(root, "AD200"))
                path = os.path.join(root, "AD200", name)
                with open(path, "wb"):
                    pass
                with mock.patch.object(patchlib, "REPO_ROOT", root):
                    self.assertEqual(patchlib.find_base_files("AD200", bases), [path])


class CommandLine(unittest.TestCase):
    def test_problems_are_one_line_and_exit_1(self):
        for path in ("no such file.dfu", os.path.join(ROOT, "README.md")):
            with self.subTest(path):
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    status = patcher_gui.run_cli(path, "SR001", None)
                self.assertEqual(status, 1)
                self.assertRegex(err.getvalue(), r"\AError: .+\n\Z")
                self.assertIn("UNTESTED", out.getvalue())

    def test_cli_works_without_tkinter(self):
        code = ("import sys; sys.modules['tkinter'] = None; sys.path.insert(0, 'tools'); "
                "import patcher_gui; sys.exit(patcher_gui.run_cli('missing.dfu', 'SR001', None))")
        res = subprocess.run([sys.executable, "-B", "-c", code], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual((res.returncode, res.stderr), (1, "Error: File not found: missing.dfu\n"))

    def test_standalone_patcher_refuses_other_files(self):
        for model in core.MODEL_SPECS:
            script = os.path.join(ROOT, model.model_id, "patch.py")
            res = subprocess.run([sys.executable, "-B", script, os.path.join(ROOT, "README.md")],
                                 capture_output=True, text=True)
            self.assertEqual(res.returncode, 1)
            self.assertRegex(res.stderr, r"\A\[-\] .+ is not a supported .+\n\Z")


class OfficialImages(unittest.TestCase):
    """Full check against the real images, where they are present."""

    def test_every_build_hash(self):
        for model in core.MODEL_SPECS:
            with self.subTest(model.model_id):
                base = PATCHERS[model.model_id].BASES[model.base_version_str]
                found = patchlib.find_base_files(model.model_id, {model.base_version_str: base})
                if not found:
                    self.skipTest(f"{model.oem_filename} not present")
                with tempfile.TemporaryDirectory() as out:
                    core.build_selected_tiers(found[0], model, [t.tier_key for t in model.tiers], out)
                    written = {}
                    for name in os.listdir(out):
                        with open(os.path.join(out, name), "rb") as f:
                            written[name] = hashlib.sha256(f.read()).hexdigest()
                self.assertEqual(written, {t.output_filename: t.expected_sha256 for t in model.tiers})


if __name__ == "__main__":
    unittest.main()
