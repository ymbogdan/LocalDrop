from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from app.gui.frame import HTBOTTOMLEFT, HTTOPLEFT, border_hit
from app.network.peer_link import PeerSession, local_peer_targets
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

    def test_the_host_code_stays_after_the_other_computer_connects(self) -> None:
        pin = self.bridge.pin
        self.bridge.appearance = "moon"
        self.assertEqual(self.session.open([("127.0.0.1", self.bridge.port)], pin, "00000000"), "")
        token = self.bridge.token
        renewed = self.bridge.pin
        self.assertNotEqual(renewed, pin)
        view = self.session.snapshot()
        self.assertEqual(self.bridge.token, token)
        self.assertEqual(self.bridge.pin, renewed)
        self.assertIsNotNone(view)
        assert view is not None
        self.assertEqual(view["look"], "moon")
        self.assertEqual(self.session.snapshot(), view)
        self.bridge.appearance = "crimson"
        changed = self.session.snapshot()
        self.assertIsNotNone(changed)
        assert changed is not None
        self.assertEqual(changed["look"], "crimson")
        self.assertEqual(self.bridge.pin, renewed)
        self.assertEqual(self.session.open([("127.0.0.1", self.bridge.port)], "11111111", "00000000"), "refused")
        self.assertEqual(self.bridge.pin, renewed)

    def test_the_qr_stays_while_a_computer_is_connected(self) -> None:
        self.session.device_name = "Client"
        self.bridge.share_clipboard = True
        pin = self.bridge.pin
        ticket = self.bridge.fresh_ticket()
        self.assertEqual(self.session.open([("127.0.0.1", self.bridge.port)], pin, "00000000"), "")
        renewed = self.bridge.pin
        self.assertNotEqual(renewed, pin)
        self.assertNotEqual(self.bridge.fresh_ticket(), ticket)
        stable = self.bridge.fresh_ticket()
        self.assertTrue(self.bridge.phone_online())
        self.session.snapshot()
        self.assertEqual(self.bridge.pin, renewed)
        self.assertEqual(self.bridge.fresh_ticket(), stable)
        self.assertEqual([row["name"] for row in self.bridge.phone_rows()], ["Client"])
        self.assertTrue(self.bridge.push_clip("dal host", "pc"))
        found = self.session.clips()
        self.assertIsNotNone(found)
        assert found is not None
        self.assertIn("dal host", [item["text"] for item in found["items"]])
        self.assertTrue(self.session.send_clip("dal client"))
        mirrored = [item["text"] for item in self.bridge.clip_snapshot()["items"]]
        self.assertIn("dal client", mirrored)
        view = self.session.snapshot()
        assert view is not None
        shares = view["shares"]
        assert isinstance(shares, list)
        self.assertTrue(self.session.dismiss([str(shares[0]["id"])]))
        again = self.session.snapshot()
        assert again is not None
        self.assertEqual(again["shares"], [])

    def test_same_computer_uses_the_other_window_port(self) -> None:
        own = {"192.168.1.20"}
        self.assertEqual(
            local_peer_targets([("192.168.1.20", 47933)], own, 47923),
            [("127.0.0.1", 47933)],
        )
        self.assertEqual(
            local_peer_targets([("10.0.0.8", 47823)], own, 47823),
            [("10.0.0.8", 47823)],
        )
