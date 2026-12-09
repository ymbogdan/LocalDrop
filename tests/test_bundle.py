from __future__ import annotations

import tempfile
import unittest
import zipfile
from pathlib import Path

from app.transfer.bundle import MARKER, extract_member, is_bundle, pack_folder, unpack_bundle


class BundleTests(unittest.TestCase):
    def test_folder_round_trip_and_slip(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            source = root / "Foto"
            nested = source / "estate"
            nested.mkdir(parents=True)
            (nested / "a.txt").write_text("ciao", encoding="utf-8")
            (source / "b.txt").write_text("ok", encoding="utf-8")
            packed = pack_folder(source, root / "out")
            self.assertTrue(is_bundle(packed))
            with zipfile.ZipFile(packed, "a") as archive:
                info = zipfile.ZipInfo("../segreto.txt")
                archive.writestr(info, b"no")
            opened = unpack_bundle(packed, root / "save")
            self.assertEqual((opened / "estate" / "a.txt").read_text(encoding="utf-8"), "ciao")
            self.assertEqual((opened / "b.txt").read_text(encoding="utf-8"), "ok")
            self.assertFalse((root / "segreto.txt").exists())
            self.assertFalse((opened / "segreto.txt").exists())
            member = extract_member(packed, 0, root / "one")
            self.assertIsNotNone(member)
            self.assertTrue(member.is_file())
            with zipfile.ZipFile(packed) as archive:
                self.assertEqual(archive.comment, MARKER)
