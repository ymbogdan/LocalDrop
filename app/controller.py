from __future__ import annotations

import asyncio
import logging
import os
import queue
import threading
from pathlib import Path

from app.device.identity import load_or_create
from app.i18n import normalize_language, tr
from app.network.constants import DISCOVERY_PORT, PHONE_PORT
from app.network.discovery import DiscoveryService, Peer
from app.network.peer_link import PeerSession, local_peer_targets
from app.network.secure_channel import SecureError, SecureNode
from app.phone.server import PhoneBridge
from app.security.crypto_identity import load_or_create_crypto
from app.security.limits import Limits
from app.security.pairing import format_verification_code
from app.settings_store import Settings, _appearance
from app.transfer.bundle import is_bundle, pack_folder, unpack_bundle
from app.transfer.service import TransferService

log = logging.getLogger("localdrop")


def _env_port(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if raw.isdigit():
        port = int(raw)
        if 0 < port < 65536:
            return port
    return default


class DesktopApp:
    def __init__(self, events: queue.Queue, commands: queue.Queue) -> None:
        self.events = events
        self.commands = commands
        self.loop = asyncio.new_event_loop()
        self.identity = load_or_create()
        label = os.environ.get("LOCALDROP_DEVICE_NAME", "").strip()
        if label:
            try:
                self.identity.rename(label)
            except ValueError:
                pass
        self.settings_path = self.identity.path.parent / "settings.json"
        self.settings = Settings.load(self.settings_path)
        self.crypto = load_or_create_crypto(self.identity.path.parent, self.identity.device_id)
        if self.settings.download_dir:
            self.identity.rename(self.identity.device_name)
        self.node = SecureNode(
            self.crypto,
            self.identity.device_name,
            self.identity.path.parent / "trusted.json",
            confirm_pairing=self._confirm_pairing,
        )
        self.transfers = TransferService(
            self.settings.download_dir,
            limits=self._limits(),
            accept_transfer=self._accept_transfer,
            on_progress=self._progress,
        )
        self.node.on_incoming = self.transfers.receive
        self.phone = PhoneBridge(
            self.settings.download_dir,
            self.settings.max_file_bytes,
            on_event=self._phone_event,
            cert_dir=self.identity.path.parent,
        )
        if not self.settings.share_clipboard:
            self.settings.share_clipboard = True
            self.settings.save(self.settings_path)
        self.phone.share_clipboard = True
        self.phone.expire_seconds = self.settings.expire_minutes * 60
        self.phone.language = self.settings.language
        self.phone.appearance = self.settings.appearance
        self.phone.device_name = self.identity.device_name
        self._transfer_id = ""
        self._transfer_name = ""
        self.peer = PeerSession()
        self.peer.device_name = self.identity.device_name
        self._peer_view: dict[str, object] | None = None
        self._peer_clips: dict[str, object] | None = None
        self._peer_misses = 0
        self.discovery: DiscoveryService | None = None
        self.peers: dict[str, Peer] = {}
        self.sessions = {}

    def _limits(self) -> Limits:
        return Limits(
            max_file_bytes=self.settings.max_file_bytes,
            max_concurrent_transfers=self.settings.max_concurrent_transfers,
        )

    def start(self) -> None:
        self.events.put(("language", self.settings.language))
        self.events.put(("appearance", self.settings.appearance))
        self.phone.start(_env_port("LOCALDROP_PHONE_PORT", PHONE_PORT))
        threading.Thread(target=self._run_loop, daemon=True).start()

    def _run_loop(self) -> None:
        asyncio.set_event_loop(self.loop)
        self.loop.create_task(self._serve())
        self.loop.create_task(self._commands())
        self.loop.run_forever()

    async def _serve(self) -> None:
        port = await self.node.start()
        self.discovery = DiscoveryService(
            self.identity.device_id,
            self.identity.device_name,
            port,
            discovery_port=_env_port("LOCALDROP_DISCOVERY_PORT", DISCOVERY_PORT),
            phone_port=self.phone.port,
        )
        self.discovery.add_listener(self._on_peer)
        await self.discovery.start()
        log.info("Secure connection established")

    def _on_peer(self, kind: str, peer: Peer) -> None:
        if kind == "disappeared":
            self.peers.pop(peer.device_id, None)
        else:
            self.peers[peer.device_id] = peer
            log.info("Device discovered")
        self._publish_devices()

    def _publish_devices(self) -> None:
        view = {}
        for peer in self.peers.values():
            trusted = self.node.trust.is_paired(peer.device_id)
            state = "Trusted · Available" if trusted else "Pairing required"
            mark = "🟢" if trusted else "🔴"
            view[peer.device_id] = f"{mark} {peer.device_name}   {state}   {peer.address}"
        self.events.put(("devices", view))

    async def _commands(self) -> None:
        last_link = None
        last_phones = None
        tick = 0
        while True:
            rows = self.phone.phone_rows()
            frozen = tuple((row["name"], row["sending"], row["online"]) for row in rows)
            link = (
                tuple(self.phone.urls()),
                self.phone.pin_text,
                str(self.phone.download_dir),
                self.phone.fresh_ticket(),
                self.phone.cert_fingerprint,
                self.phone.phone_online(),
                self.identity.device_name,
            )
            if link != last_link:
                last_link = link
                self.events.put(("phone-link", list(link[0]), link[1], link[2], link[3], link[4], link[5], link[6]))
                self.phone.publish_clips()
            if frozen != last_phones:
                last_phones = frozen
                self.events.put(("phones", rows))
            tick += 1
            if self.peer.connected and tick % 6 == 0:
                await self._refresh_peer()
            await asyncio.sleep(0.2)
            try:
                command = self.commands.get_nowait()
            except queue.Empty:
                continue
            kind = command[0]
            if kind == "quit":
                self.phone.stop()
                if self.discovery is not None:
                    await self.discovery.stop()
                await self.node.stop()
                self.loop.stop()
                return
            if kind == "share":
                targets = [str(item) for item in command[2]] if len(command) > 2 else []
                phone_targets = [item for item in targets if item != "peer"]
                paths = self._ready_paths([Path(path) for path in command[1]])
                if paths:
                    self.phone.share(paths, phone_targets)
                    if self.peer.connected and (not targets or "peer" in targets):
                        await asyncio.to_thread(self.peer.upload, paths)
            elif kind == "drop-phone":
                self.phone.drop_phone(str(command[1]))
            elif kind == "connect-pc":
                await asyncio.to_thread(self._connect_pc, str(command[1]))
                if self.peer.connected:
                    await self._pull_peer_clips()
            elif kind == "disconnect-pc":
                self.peer.close()
                self._peer_view = None
                self._peer_clips = None
                self._peer_misses = 0
                self.events.put(("pc-status", {"connected": False, "error": "", "name": "", "look": "", "shares": []}))
                self.phone.publish_clips()
            elif kind == "dismiss-peer":
                await asyncio.to_thread(self.peer.dismiss, [str(item) for item in command[1]])
                await self._refresh_peer()
            elif kind == "pull-peer":
                await asyncio.to_thread(self._pull_peer, list(command[1]), str(command[2]))
            elif kind == "clear-shares":
                self.phone.clear_shares()
            elif kind == "clear-history":
                self.phone.clear_history()
            elif kind == "resend-share":
                self.phone.resend_share(command[1])
            elif kind == "offer-incoming":
                self.phone.offer_incoming(list(command[1]))
            elif kind == "save-incoming":
                self.phone.save_incoming(list(command[1]), command[2])
            elif kind == "discard-incoming":
                self.phone.discard_incoming(list(command[1]))
            elif kind == "send":
                await self._send(command[1], command[2])
            elif kind == "settings":
                trusted = [(item.device_id, item.device_name) for item in self.node.trust._devices.values()]
                self.events.put(("settings", {
                    "device_name": self.identity.device_name,
                    "download_dir": str(self.settings.download_dir),
                    "max_file_bytes": self.settings.max_file_bytes,
                    "max_concurrent_transfers": self.settings.max_concurrent_transfers,
                    "share_clipboard": self.settings.share_clipboard,
                    "expire_minutes": self.settings.expire_minutes,
                    "appearance": self.settings.appearance,
                    "trusted": trusted,
                }))
            elif kind == "save-settings":
                self._save_settings(command[1], command[2], command[3], command[4], command[5], command[6])
            elif kind == "set-language":
                self.phone.set_language(command[1])
            elif kind == "set-appearance":
                self.settings.appearance = _appearance(command[1])
                self.phone.appearance = self.settings.appearance
                self.settings.save(self.settings_path)
            elif kind == "transfer-hold":
                self.phone.set_transfer_paused(str(command[1]), bool(command[2]))
                if command[1] == self._transfer_name and self._transfer_id:
                    self.transfers.pause(self._transfer_id, bool(command[2]))
            elif kind == "transfer-stop":
                self.phone.stop_transfer(str(command[1]))
                if command[1] == self._transfer_name and self._transfer_id:
                    self.transfers.cancel(self._transfer_id)
            elif kind == "share-clipboard":
                self.settings.share_clipboard = True
                self.settings.save(self.settings_path)
                self.phone.share_clipboard = True
                self.phone.publish_clips()
            elif kind == "clip-to-phone":
                text = str(command[1])
                if self.peer.connected:
                    sent = await asyncio.to_thread(self.peer.send_clip, text)
                    if sent:
                        await self._pull_peer_clips()
                        self.events.put(("phone-log", tr(self.settings.language, "text_sent")))
                    else:
                        self.events.put(("error", tr(self.settings.language, "notes_off")))
                elif self.phone.push_clip(text, "pc"):
                    self.events.put(("phone-log", tr(self.settings.language, "text_sent")))
                else:
                    self.events.put(("error", tr(self.settings.language, "notes_off")))
            elif kind == "forget":
                self.node.trust.forget(command[1])
                self._publish_devices()

    async def _send(self, device_id: str, paths: list[str]) -> None:
        peer = self.peers.get(device_id)
        if peer is None:
            self.events.put(("error", tr(self.settings.language, "device_unavailable")))
            return
        try:
            session = self.sessions.get(device_id)
            if session is None or session.state.value != "READY":
                session = await self.node.connect(peer.address, peer.port)
                self.sessions[device_id] = session
            await self.transfers.send_files(session, [Path(path) for path in paths])
        except SecureError as exc:
            self.events.put(("error", exc.code))
        except OSError as exc:
            self.events.put(("error", str(exc)))

    def _save_settings(self, name: str, folder: str, limit: str, slots: str, minutes: str, share: str) -> None:
        try:
            self.identity.rename(name)
            self.node.device_name = self.identity.device_name
            self.phone.device_name = self.identity.device_name
            self.peer.device_name = self.identity.device_name
            self.settings.download_dir = Path(folder)
            self.settings.max_file_bytes = int(limit)
            self.settings.max_concurrent_transfers = int(slots)
            try:
                chosen = int(minutes)
            except (TypeError, ValueError):
                chosen = 5
            self.settings.expire_minutes = min(240, max(1, chosen))
            self.settings.share_clipboard = True
            self.settings.save(self.settings_path)
            self.transfers.download_dir = self.settings.download_dir
            self.transfers.limits = self._limits()
            self.phone.download_dir = self.settings.download_dir
            self.phone.max_file_bytes = self.settings.max_file_bytes
            self.phone.expire_seconds = self.settings.expire_minutes * 60
            self.phone.share_clipboard = self.settings.share_clipboard
            self.phone.publish_clips()
        except ValueError as exc:
            self.events.put(("error", str(exc)))

    def _connect_pc(self, code: str) -> None:
        own = set()
        for url in self.phone.urls():
            host = url.split("://", 1)[-1].rsplit(":", 1)[0]
            if host:
                own.add(host)
        found = [(peer.address, int(peer.phone_port or 0)) for peer in self.peers.values()]
        targets = local_peer_targets(found, own, int(self.phone.port))
        error = self.peer.open(targets, code, self.phone.pin)
        if error:
            self.peer.close()
            self._peer_view = None
            self._peer_misses = 0
            self.events.put(("pc-status", {"connected": False, "error": error, "name": "", "look": "", "shares": []}))
            return
        self._peer_misses = 0
        self._emit_peer(self.peer.view())

    def _pull_peer(self, file_ids: list[str], folder: str) -> None:
        directory = Path(folder) if folder.strip() else self.settings.download_dir
        for file_id in file_ids:
            saved = self.peer.download(str(file_id), directory)
            if saved is None:
                self.events.put(("phone-log", tr(self.settings.language, "save_failed")))
                continue
            if is_bundle(saved):
                try:
                    opened = unpack_bundle(saved, saved.parent)
                    saved.unlink(missing_ok=True)
                    saved = opened
                except (OSError, ValueError):
                    self.events.put(("phone-log", tr(self.settings.language, "save_failed")))
                    continue
            self.events.put(("phone-log", tr(self.settings.language, "saved", path=saved)))

    async def _refresh_peer(self) -> None:
        view = await asyncio.to_thread(self.peer.snapshot)
        if view is None:
            self._peer_misses += 1
            if self._peer_misses < 3:
                return
            self.peer.close()
            self._peer_view = None
            self._peer_clips = None
            self._peer_misses = 0
            self.events.put(("pc-status", {"connected": False, "error": "missing", "name": "", "look": "", "shares": []}))
            self.phone.publish_clips()
            return
        self._peer_misses = 0
        if view != self._peer_view:
            self._emit_peer(view)
        await self._pull_peer_clips()

    async def _pull_peer_clips(self) -> None:
        payload = await asyncio.to_thread(self.peer.clips)
        if not isinstance(payload, dict):
            return
        items = []
        for item in payload.get("items") or []:
            if not isinstance(item, dict):
                continue
            copy = dict(item)
            copy["way"] = "pc" if item.get("way") == "phone" else "phone"
            items.append(copy)
        shown = dict(payload)
        shown["items"] = items
        if shown == self._peer_clips:
            return
        self._peer_clips = shown
        self.events.put(("phone-clips", shown))

    def _emit_peer(self, view: dict[str, object] | None) -> None:
        if view is None:
            return
        self._peer_view = view
        self.events.put(("pc-status", {
            "connected": True,
            "error": "",
            "name": view["name"],
            "look": view.get("look") or "",
            "shares": view["shares"],
        }))

    def _confirm_pairing(self, device_name: str, fingerprint: str, code: str) -> bool:
        result: dict[str, bool] = {}
        done = threading.Event()
        self.events.put(("pair", device_name, fingerprint, format_verification_code(code), result, done))
        done.wait(timeout=120)
        return bool(result.get("ok"))

    def _accept_transfer(self, name: str, size: int, sender: str) -> bool:
        result: dict[str, bool] = {}
        done = threading.Event()
        self.events.put(("incoming", name, size, sender, result, done))
        done.wait(timeout=120)
        return bool(result.get("ok"))

    def _ready_paths(self, paths: list[Path]) -> list[Path]:
        ready: list[Path] = []
        for path in paths:
            if path.is_dir():
                try:
                    ready.append(pack_folder(path, self.phone._sent_dir))
                except (OSError, ValueError):
                    self.events.put(("phone-log", tr(self.settings.language, "folder_unavailable")))
            elif path.is_file():
                ready.append(path)
        return ready

    def _progress(self, transfer_id: str, name: str, sent: int, total: int, speed: float, eta: float, state: str) -> None:
        if state == "TRANSFERRING":
            self._transfer_id = transfer_id
            self._transfer_name = name
        elif self._transfer_id == transfer_id:
            self._transfer_id = ""
            self._transfer_name = ""
        self.events.put(("progress", transfer_id, name, sent, total, speed, eta, state))

    def _phone_event(self, kind: str, payload: object) -> None:
        if kind == "language":
            self.settings.language = normalize_language(payload)
            self.settings.save(self.settings_path)
            self.phone.language = self.settings.language
        self.events.put((kind, payload))
