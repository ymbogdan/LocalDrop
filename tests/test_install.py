from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from app.gui.place import center_origin
from app.install import InstallApi, default_install_dir, installer_url, needs_setup


class InstallTests(unittest.TestCase):
    def test_source_run_opens_the_app(self) -> None:
        self.assertFalse(needs_setup(False, Path("LocalDrop.exe"), None))

    def test_a_new_exe_reinstalls_over_the_saved_folder(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            installed = root / "LocalDrop" / "LocalDrop.exe"
            installed.parent.mkdir()
            installed.write_bytes(b"old")
            incoming = root / "download" / "LocalDrop.exe"
            incoming.parent.mkdir()
            incoming.write_bytes(b"new")
            self.assertTrue(needs_setup(True, incoming, installed))
            self.assertFalse(needs_setup(True, installed, installed))

    def test_a_missing_install_asks_again(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            missing = Path(folder) / "LocalDrop" / "LocalDrop.exe"
            self.assertTrue(needs_setup(True, missing, missing))

    def test_an_update_reuses_the_saved_folder(self) -> None:
        recorded = Path(r"E:\Apps\LocalDrop\LocalDrop.exe")
        self.assertEqual(default_install_dir(recorded), Path(r"E:\Apps\LocalDrop"))
        page = Path("app/gui/install.html").resolve()
        url = installer_url(page, recorded)
        self.assertEqual(url, page.as_uri())
        self.assertNotIn("?", url)
        self.assertNotIn("#", url)
        with tempfile.TemporaryDirectory() as folder:
            exe = Path(folder) / "LocalDrop" / "LocalDrop.exe"
            exe.parent.mkdir()
            exe.write_bytes(b"old")
            data = InstallApi({"launch": None}, exe).boot()
        self.assertEqual(Path(data["folder"]), exe.parent)
        self.assertTrue(data["update"])

    def test_js_bridge_does_not_walk_the_native_window(self) -> None:
        api = InstallApi({"launch": None}, None)

        class Loop:
            def __getattribute__(self, name: str):
                raise RecursionError(name)

        api._window = Loop()
        for name in dir(api):
            if name.startswith("_"):
                continue
            getattr(api, name)

    def test_installer_page_is_shipped(self) -> None:
        root = Path(__file__).resolve().parents[1] / "app" / "gui"
        self.assertTrue((root / "install.html").is_file())
        self.assertTrue((root / "glass.css").is_file())

    def test_window_opens_in_the_middle_of_the_work_area(self) -> None:
        self.assertEqual(center_origin(10, 20, 1920, 1080, 580, 860), (680, 130))
        self.assertEqual(center_origin(0, 40, 800, 600, 900, 860), (0, 40))
