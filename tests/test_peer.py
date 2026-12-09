from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from app.gui.frame import HTBOTTOMLEFT, HTTOPLEFT, border_hit
from app.network.peer_link import PeerSession
from app.phone.server import PhoneBridge


class BorderHitTests(unittest.TestCase):
    def test_edges_and_center(self) -> None:
        self.assertEqual(border_hit(200, 120, 1, 1), HTTOPLEFT)
        self.assertEqual(border_hit(200, 120, 2, 116), HTBOTTOMLEFT)
        self.assertIsNone(border_hit(200, 120, 40, 40))
        self.assertIsNone(border_hit(8, 8, 1, 1))


class PeerLinkTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.bridge = PhoneBridge(Path(self.directory.name), max_file_bytes=1_000_000)
        self.bridge.device_name = "Other"
        self.bridge.start(0)
        self.session = PeerSession()
        self.shared = Path(self.directory.name) / "note.txt"
        self.shared.write_text("hello", encoding="utf-8")
        self.bridge.share([self.shared])

    def tearDown(self) -> None:
        self.session.close()
        self.bridge.stop()
        self.directory.cleanup()

    def test_the_code_opens_the_other_computer(self) -> None:
        self.assertEqual(self.session.open([("127.0.0.1", self.bridge.port)], "1234", self.bridge.pin), "short")
        self.assertEqual(self.session.open([("127.0.0.1", self.bridge.port)], self.bridge.pin, self.bridge.pin), "self")
        self.assertEqual(self.session.open([("127.0.0.1", self.bridge.port)], self.bridge.pin, "00000000"), "")
        view = self.session.view()
        self.assertIsNotNone(view)
        assert view is not None
        self.assertEqual(view["name"], "Other")
        shares = view["shares"]
        assert isinstance(shares, list)
        self.assertEqual(shares[0]["name"], "note.txt")
        folder = Path(self.directory.name) / "out"
        saved = self.session.download(str(shares[0]["id"]), folder)
        self.assertIsNotNone(saved)
        assert saved is not None
        self.assertEqual(saved.read_text(encoding="utf-8"), "hello")
        outgoing = Path(self.directory.name) / "back.txt"
        outgoing.write_text("back", encoding="utf-8")
        self.assertTrue(self.session.upload([outgoing]))
        self.assertTrue(any(path.name == "back.txt" or path.is_file() for path in self.bridge._inbox.values()))
