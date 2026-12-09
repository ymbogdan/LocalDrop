from __future__ import annotations

import json
import os
import queue
import threading
import time
from pathlib import Path

import webview
from webview.dom import DOMEventHandler

from app.gui.clipboard import clear_if, read_text, write_text
from app.gui.folders import choose_folder, choose_items
from app.gui.frame import attach, toggle_zoom
from app.gui.place import center_window
from app.i18n import normalize_language, tr
from app.phone.media import qr_data_url

WINDOW_WIDTH = 580
WINDOW_HEIGHT = 860


def _phone_ids(phones: object) -> list[str]:
    if isinstance(phones, (list, tuple)):
        return [str(item) for item in phones if str(item).strip()]
    return []


class DesktopApi:
    def __init__(self, commands: queue.Queue) -> None:
        self.commands = commands
        self._result: dict[str, bool] | None = None
        self._done: threading.Event | None = None
        self._connect_lock = threading.Lock()
        self._connect_busy = False

    def choose_files(self, phones=None) -> list:
        picked = choose_items()
        if picked is not None:
            return picked
        selected = webview.windows[0].create_file_dialog(webview.OPEN_DIALOG, allow_multiple=True)
        return [str(item) for item in (selected or [])]

    def send_paths(self, paths, phones=None) -> None:
        clean = [str(item) for item in (paths or []) if str(item)]
        if clean:
            self.commands.put(("share", clean, _phone_ids(phones)))

    def share_folder(self, phones=None) -> None:
        window = webview.windows[0]
        folder = choose_folder(getattr(window, "native", None))
        if folder:
            self.commands.put(("share", [folder], _phone_ids(phones)))

    def drop_phone(self, phone_id: str) -> None:
        if phone_id:
            self.commands.put(("drop-phone", str(phone_id)))

    def transfer_pause(self, name: str, paused: bool) -> None:
        self.commands.put(("transfer-hold", str(name), bool(paused)))

    def transfer_cancel(self, name: str) -> None:
        self.commands.put(("transfer-stop", str(name)))

    def clear_shares(self) -> None:
        self.commands.put(("clear-shares",))

    def clear_history(self) -> None:
        self.commands.put(("clear-history",))

    def copy_text(self, value: str) -> None:
        webview.windows[0].evaluate_js(
            "navigator.clipboard.writeText(" + json.dumps(value) + ")"
        )

    def open_settings(self) -> None:
        self.commands.put(("settings",))

    def save_settings(self, name: str, folder: str, limit: str, slots: str, minutes: str, share: bool) -> None:
        enabled = share is True or str(share).lower() in {"1", "true", "on", "yes"}
        self.commands.put(("save-settings", name, folder, limit, slots, str(minutes), "true" if enabled else "false"))

    def set_appearance(self, look: str) -> None:
        self.commands.put(("set-appearance", look))

    def set_share_clipboard(self, enabled: bool) -> None:
        self.commands.put(("share-clipboard", bool(enabled)))

    def read_clipboard(self) -> str:
        return read_text()

    def send_clip(self, text: str) -> None:
        self.commands.put(("clip-to-phone", text))

    def pick_folder(self) -> str:
        window = webview.windows[0]
        return choose_folder(getattr(window, "native", None))

    def save_incoming(self, file_ids: list[str], folder: str) -> None:
        if file_ids:
            self.commands.put(("save-incoming", list(file_ids), folder or ""))

    def discard_incoming(self, file_ids: list[str]) -> None:
        if file_ids:
            self.commands.put(("discard-incoming", list(file_ids)))

    def resend_share(self, file_id: str) -> None:
        self.commands.put(("resend-share", file_id))

    def offer_incoming(self, file_ids: list[str]) -> None:
        if file_ids:
            self.commands.put(("offer-incoming", list(file_ids)))

    def set_language(self, language: str) -> None:
        self.commands.put(("set-language", language))

    def forget(self, device_id: str) -> None:
        self.commands.put(("forget", device_id))

    def connect_pc(self, code: str) -> None:
        digits = "".join(ch for ch in str(code or "") if ch.isdigit())
        if len(digits) != 8:
            return
        with self._connect_lock:
            if self._connect_busy:
                return
            self._connect_busy = True
        self.commands.put(("connect-pc", digits))

    def _connect_finished(self) -> None:
        with self._connect_lock:
            self._connect_busy = False

    def disconnect_pc(self) -> None:
        self.commands.put(("disconnect-pc",))

    def pull_peer(self, file_ids: list[str], folder: str) -> None:
        if file_ids:
            self.commands.put(("pull-peer", list(file_ids), folder or ""))

    def dismiss_peer(self, file_ids: list[str]) -> None:
        if file_ids:
            self.commands.put(("dismiss-peer", list(file_ids)))

    def window_minimize(self) -> None:
        webview.windows[0].minimize()

    def window_zoom(self) -> bool:
        return toggle_zoom(webview.windows[0])

    def window_close(self) -> None:
        webview.windows[0].destroy()

    def answer(self, ok: bool) -> None:
        if self._result is not None:
            self._result["ok"] = bool(ok)
        if self._done is not None:
            self._done.set()
        self._result = None
        self._done = None


class MainWindow:
    def __init__(self, commands: queue.Queue, events: queue.Queue) -> None:
        self.commands = commands
        self.events = events
        self.api = DesktopApi(commands)
        self.window: webview.Window | None = None
        self._activity: list[str] = []
        self._seen_clips: set[str] = set()
        self.language = "en"
        self._drop_installed = False

    def _install_drop(self) -> None:
        window = self.window
        if window is None or self._drop_installed:
            return
        self._drop_installed = True
        ready = False
        for _ in range(150):
            ready = bool(self._drag_ready())
            if ready:
                break
            time.sleep(0.2)
        if not ready:
            return
        try:
            window.dom.body.on(
                "drop",
                DOMEventHandler(self._on_drop_files, prevent_default=True),
            )
        except Exception:
            pass

    def _drag_ready(self) -> bool | None:
        window = self.window
        if window is None:
            return None
        result: object = None
        try:
            result = window.evaluate_js("!!(window.pywebview&&window.pywebview._eventHandlers)")
        except (AttributeError, TypeError, RuntimeError):
            result = None
        return bool(result) or None

    def _on_drop_files(self, event: dict) -> None:
        files = (event.get("dataTransfer") or {}).get("files") or []
        paths = [str(file["pywebviewFullPath"]) for file in files if file.get("pywebviewFullPath")]
        if paths:
            self._push(f"window.localdrop.stage({json.dumps(paths)})")

    def _push(self, script: str) -> None:
        window = self.window
        if window is not None:
            window.evaluate_js(script)

    def _pump(self) -> None:
        while True:
            event = self.events.get()
            kind = event[0]
            if kind == "language":
                self.language = normalize_language(event[1])
                self._push(f"window.localdrop.language({json.dumps(self.language)})")
            elif kind == "appearance":
                self._push(f"window.localdrop.look({json.dumps(event[1])})")
            elif kind == "phone-link":
                urls, pin, folder, ticket, fingerprint, online, name = event[1:]
                mark = str(fingerprint).replace(":", "")
                opened = f"{urls[0]}/?t={ticket}#fp={mark}" if urls and ticket else ""
                qr = qr_data_url(opened) if opened else ""
                self._push(
                    "window.localdrop.link("
                    + json.dumps(urls) + ", "
                    + json.dumps(pin) + ", "
                    + json.dumps(folder) + ", "
                    + json.dumps(qr) + ", "
                    + json.dumps(str(fingerprint)) + ", "
                    + json.dumps(bool(online)) + ", "
                    + json.dumps(name) + ")"
                )
            elif kind == "phones":
                self._push(f"window.localdrop.phones({json.dumps(event[1])})")
            elif kind == "phone-shares":
                self._push(f"window.localdrop.shares({json.dumps(event[1])})")
            elif kind == "phone-sent":
                self._push(f"window.localdrop.sent({json.dumps(event[1])})")
            elif kind == "phone-inbox":
                self._push(f"window.localdrop.inbox({json.dumps(event[1])})")
            elif kind == "phone-progress":
                self._push(f"window.localdrop.progress({json.dumps(event[1])})")
            elif kind == "phone-log":
                self._push(f"window.localdrop.log({json.dumps(event[1])})")
            elif kind == "phone-history":
                self._push("window.localdrop.activity([])")
            elif kind == "phone-clips":
                payload = event[1]
                for text in payload.get("dropped", []):
                    clear_if(str(text))
                fresh = False
                for item in payload.get("items", []):
                    if item.get("way") == "phone" and item.get("id") not in self._seen_clips:
                        self._seen_clips.add(str(item.get("id")))
                        write_text(str(item.get("text") or ""))
                        fresh = True
                if fresh:
                    self._push(f"window.localdrop.log({json.dumps(tr(self.language, 'clip_on_computer'))})")
                self._push(f"window.localdrop.clips({json.dumps(payload)})")
            elif kind == "progress":
                _transfer_id, name, sent, total, speed, eta, state = event[1:]
                percent = 0 if total == 0 else int(sent * 100 / total)
                line = f"{name}  {percent}%  {state}"
                self._push(f"window.localdrop.log({json.dumps(line)})")
                self._push(
                    "window.localdrop.progress("
                    + json.dumps({
                        "name": name,
                        "sent": sent,
                        "total": total,
                        "speed": speed,
                        "eta": eta,
                        "way": "out",
                    })
                    + ")"
                )
            elif kind == "pair":
                name, fingerprint, code, result, done = event[1:]
                self.api._result = result
                self.api._done = done
                body = tr(self.language, "pair_body", name=name, fingerprint=fingerprint, code=code)
                self._push(f"window.localdrop.ask('pair', {json.dumps(tr(self.language, 'pair_title'))}, {json.dumps(body)})")
            elif kind == "incoming":
                name, size, sender, result, done = event[1:]
                self.api._result = result
                self.api._done = done
                body = tr(self.language, "incoming_body", name=name, size=size, sender=sender)
                self._push(f"window.localdrop.ask('incoming', {json.dumps(tr(self.language, 'incoming_title'))}, {json.dumps(body)})")
            elif kind == "settings":
                self._push(f"window.localdrop.settings({json.dumps(event[1])})")
            elif kind == "pc-status":
                self.api._connect_finished()
                self._push(f"window.localdrop.pc({json.dumps(event[1])})")
            elif kind == "error":
                self._push(f"window.localdrop.ask('error', 'LocalDrop', {json.dumps(event[1])})")
            elif kind == "closed":
                return

    def run(self) -> None:
        page = Path(__file__).resolve().parent / "desktop.html"
        title = os.environ.get("LOCALDROP_TITLE", "").strip() or "LocalDrop"
        self.window = webview.create_window(
            title,
            url=page.as_uri(),
            js_api=self.api,
            width=WINDOW_WIDTH,
            height=WINDOW_HEIGHT,
            min_size=(500, 720),
            background_color="#1A1030",
            frameless=True,
            easy_drag=False,
        )
        self.window.events.loaded += lambda: threading.Thread(target=self._pump, daemon=True).start()
        self.window.events.loaded += lambda: threading.Thread(target=self._install_drop, daemon=True).start()
        self.window.events.shown += self._reveal
        self.window.events.closing += self.close
        webview.start()

    def _reveal(self) -> None:
        window = self.window
        if window is None:
            return

        def work() -> None:
            try:
                center_window(window, WINDOW_WIDTH, WINDOW_HEIGHT)
                raw_shift = os.environ.get("LOCALDROP_WINDOW_SHIFT", "").strip()
                shift = int(raw_shift) if raw_shift.lstrip("-").isdigit() else 0
                move = getattr(window, "move", None)
                if shift and move is not None:
                    move(int(getattr(window, "x", 0)) + shift, int(getattr(window, "y", 0)))
                attach(window)
            except (OSError, AttributeError, RuntimeError, TypeError, ValueError):
                pass

        threading.Thread(target=work, daemon=True).start()

    def close(self) -> None:
        self.commands.put(("quit",))
        self.events.put(("closed",))
