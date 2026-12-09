from __future__ import annotations

import ctypes
import json
import logging
import os
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

import webview

from app import __version__
from app.device.identity import default_data_dir
from app.gui.folders import choose_folder
from app.gui.frame import attach, toggle_zoom
from app.gui.place import center_window
from app.i18n import normalize_language

log = logging.getLogger("localdrop")

INSTALL_WIDTH = 500
INSTALL_HEIGHT = 620

_COPY = {
    "en": {
        "folder_invalid": "Choose a folder for LocalDrop.",
        "copy_failed": "The new version could not be written. Close LocalDrop and try again.",
        "still_open": "LocalDrop is still open. Close it and try again.",
    },
    "it": {
        "folder_invalid": "Scegli una cartella per LocalDrop.",
        "copy_failed": "Non riesco a scrivere la nuova versione. Chiudi LocalDrop e riprova.",
        "still_open": "LocalDrop è ancora aperto. Chiudilo e riprova.",
    },
}


class InstallError(Exception):
    pass


def needs_setup(frozen: bool, current: Path, recorded: Path | None) -> bool:
    if not frozen:
        return False
    if recorded is None:
        return True
    try:
        if current.resolve() != recorded.resolve():
            return True
    except OSError:
        return True
    return not recorded.is_file()


def recorded_exe() -> Path | None:
    path = default_data_dir() / "install.json"
    if not path.is_file():
        return None
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeError):
        return None
    text = str(raw.get("exe") or "").strip()
    if not text:
        return None
    return Path(text)


def maybe_offer() -> bool:
    current = Path(sys.executable)
    recorded = recorded_exe()
    if not needs_setup(bool(getattr(sys, "frozen", False)), current, recorded):
        return False
    outcome: dict[str, Path | None] = {"launch": None}
    page = Path(__file__).resolve().parent / "gui" / "install.html"
    if not page.is_file():
        log.error("Installer page missing")
        return False
    api = InstallApi(outcome, recorded)
    try:
        window = webview.create_window(
            "LocalDrop",
            url=installer_url(page, recorded),
            js_api=api,
            width=INSTALL_WIDTH,
            height=INSTALL_HEIGHT,
            min_size=(440, 520),
            background_color="#1A1030",
            frameless=True,
            easy_drag=False,
        )
        api._window = window
        window.events.shown += lambda: _place(window)
        webview.start()
    except Exception:
        log.exception("Installer failed")
        return False
    launch_path = outcome["launch"]
    if isinstance(launch_path, Path):
        launch(launch_path)
    return True


def launch(dest: Path) -> None:
    flags = subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP
    subprocess.Popen([str(dest)], cwd=str(dest.parent), close_fds=True, creationflags=flags)


class InstallApi:
    def __init__(self, outcome: dict[str, Path | None], recorded: Path | None) -> None:
        self.outcome = outcome
        self.recorded = recorded
        self._window: webview.Window | None = None
        self.language = interface_language()

    def boot(self) -> dict[str, object]:
        return {
            "folder": str(default_install_dir(self.recorded)),
            "update": self.recorded is not None and self.recorded.is_file(),
            "version": __version__,
            "language": self.language,
        }

    def window_minimize(self) -> None:
        window = self._window or webview.windows[0]
        window.minimize()

    def window_zoom(self) -> bool:
        window = self._window or webview.windows[0]
        return toggle_zoom(window)

    def window_close(self) -> None:
        window = self._window or webview.windows[0]
        window.destroy()

    def pick_folder(self) -> str:
        window = self._window or webview.windows[0]
        return choose_folder(getattr(window, "native", None))

    def install(self, folder: str, desktop: bool, menu: bool) -> str:
        try:
            dest = install_to(folder, _flag(desktop), _flag(menu), self.language)
        except InstallError as exc:
            return str(exc)
        except Exception:
            log.exception("Install failed")
            return _text(self.language, "copy_failed")
        self.outcome["launch"] = dest
        threading.Thread(target=self._close, daemon=True).start()
        return ""

    def _close(self) -> None:
        time.sleep(0.15)
        window = self._window
        if window is not None:
            window.destroy()


def install_to(folder: str, desktop: bool, menu: bool, language: str) -> Path:
    chosen = folder.strip()
    target_dir = Path(chosen)
    if not chosen:
        raise InstallError(_text(language, "folder_invalid"))
    try:
        target_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise InstallError(_text(language, "copy_failed")) from exc
    if not target_dir.is_dir():
        raise InstallError(_text(language, "folder_invalid"))
    dest = target_dir / "LocalDrop.exe"
    current = Path(sys.executable)
    previous = recorded_exe()
    if not _same_file(dest, current):
        if dest.exists() and not _stop_exe(dest):
            raise InstallError(_text(language, "still_open"))
        try:
            shutil.copy2(current, dest)
        except OSError as exc:
            raise InstallError(_text(language, "copy_failed")) from exc
    if previous is not None and not _same_file(previous, dest) and not _same_file(previous, current):
        _stop_exe(previous)
        try:
            previous.unlink()
        except OSError:
            pass
    _write_record(dest)
    _shortcuts(dest, desktop, menu)
    log.info("LocalDrop installed at %s", dest)
    return dest


def default_install_dir(recorded: Path | None) -> Path:
    if recorded is not None:
        return recorded.parent
    base = os.environ.get("LOCALAPPDATA")
    root = Path(base) if base else Path.home() / "AppData" / "Local"
    return root / "LocalDrop"


def installer_url(page: Path, recorded: Path | None = None) -> str:
    del recorded
    return page.resolve().as_uri()


def interface_language() -> str:
    path = default_data_dir() / "settings.json"
    if path.is_file():
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, UnicodeError):
            raw = {}
        if "language" in raw:
            return normalize_language(raw.get("language"))
    if os.name == "nt":
        try:
            lang_id = int(ctypes.windll.kernel32.GetUserDefaultUILanguage())
        except (OSError, AttributeError, ValueError):
            lang_id = 0
        if lang_id & 0x3FF == 0x10:
            return "it"
    return "en"


def _place(window: webview.Window) -> None:
    def work() -> None:
        try:
            center_window(window, INSTALL_WIDTH, INSTALL_HEIGHT)
            attach(window)
        except (OSError, AttributeError, RuntimeError, TypeError, ValueError):
            pass

    threading.Thread(target=work, daemon=True).start()


def _write_record(dest: Path) -> None:
    path = default_data_dir() / "install.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {"exe": str(dest), "version": __version__}
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def _shortcuts(dest: Path, desktop: bool, menu: bool) -> None:
    desktop_dir = _known_folder("Desktop")
    menu_dir = _known_folder("Programs")
    if desktop_dir is not None:
        _shortcut(desktop_dir / "LocalDrop.lnk", dest, desktop)
    if menu_dir is not None:
        _shortcut(menu_dir / "LocalDrop.lnk", dest, menu)


def _shortcut(path: Path, target: Path, create: bool) -> None:
    if not create:
        try:
            path.unlink(missing_ok=True)
        except OSError:
            log.info("Shortcut left in place")
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    script = (
        "$shell = New-Object -ComObject WScript.Shell; "
        f"$link = $shell.CreateShortcut({_ps(path)}); "
        f"$link.TargetPath = {_ps(target)}; "
        f"$link.WorkingDirectory = {_ps(target.parent)}; "
        "$link.Save()"
    )
    completed = _powershell(script)
    if completed.returncode != 0:
        log.info("Shortcut was not created")


def _known_folder(name: str) -> Path | None:
    completed = _powershell(f"[Environment]::GetFolderPath({_ps(name)})")
    text = completed.stdout.strip()
    if completed.returncode != 0 or not text:
        return None
    return Path(text)


def _powershell(script: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["powershell", "-NoProfile", "-Command", script],
        capture_output=True,
        text=True,
        creationflags=subprocess.CREATE_NO_WINDOW,
        timeout=20,
        check=False,
    )


def _stop_exe(path: Path) -> bool:
    target = _key(path)
    me = os.getpid()
    for pid, image in _localdrop_processes():
        if pid == me or _key(Path(image)) != target:
            continue
        _terminate(pid)
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        if not _running(path):
            return True
        time.sleep(0.1)
    return not _running(path)


def _running(path: Path) -> bool:
    target = _key(path)
    me = os.getpid()
    return any(pid != me and _key(Path(image)) == target for pid, image in _localdrop_processes())


def _localdrop_processes() -> list[tuple[int, str]]:
    script = (
        "Get-CimInstance Win32_Process -Filter \"Name = 'LocalDrop.exe'\" "
        "| Select-Object ProcessId, ExecutablePath | ConvertTo-Json -Compress"
    )
    try:
        completed = _powershell(script)
    except (OSError, subprocess.TimeoutExpired):
        return []
    raw = completed.stdout.strip()
    if not raw:
        return []
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return []
    rows = data if isinstance(data, list) else [data]
    found: list[tuple[int, str]] = []
    for item in rows:
        if not isinstance(item, dict):
            continue
        try:
            pid = int(item.get("ProcessId") or 0)
        except (TypeError, ValueError):
            continue
        image = str(item.get("ExecutablePath") or "")
        if pid and image:
            found.append((pid, image))
    return found


def _terminate(pid: int) -> None:
    kernel = ctypes.windll.kernel32
    kernel.OpenProcess.restype = ctypes.c_void_p
    kernel.OpenProcess.argtypes = [ctypes.c_uint, ctypes.c_int, ctypes.c_uint]
    kernel.TerminateProcess.argtypes = [ctypes.c_void_p, ctypes.c_uint]
    kernel.TerminateProcess.restype = ctypes.c_int
    kernel.CloseHandle.argtypes = [ctypes.c_void_p]
    handle = kernel.OpenProcess(0x0001, 0, pid)
    if not handle:
        return
    try:
        kernel.TerminateProcess(handle, 0)
    finally:
        kernel.CloseHandle(handle)


def _same_file(left: Path, right: Path) -> bool:
    try:
        return left.resolve() == right.resolve()
    except OSError:
        return _key(left) == _key(right)


def _key(path: Path) -> str:
    return os.path.normcase(os.path.normpath(str(path)))


def _ps(value: object) -> str:
    return "'" + str(value).replace("'", "''") + "'"


def _flag(value: object) -> bool:
    if isinstance(value, bool):
        return value
    return str(value).lower() in {"1", "true", "on", "yes"}


def _text(language: str, key: str) -> str:
    lang = "it" if normalize_language(language) == "it" else "en"
    return _COPY[lang][key]
