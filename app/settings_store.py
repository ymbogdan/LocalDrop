from __future__ import annotations

import ctypes
import json
import os
from ctypes import wintypes
from dataclasses import dataclass
from pathlib import Path

from app.i18n import normalize_language
from app.security.limits import DEFAULT_LIMITS


def default_download_dir() -> Path:
    fallback = Path.home() / "Downloads"
    if os.name != "nt":
        return fallback
    try:
        class GUID(ctypes.Structure):
            _fields_ = [
                ("Data1", wintypes.DWORD),
                ("Data2", wintypes.WORD),
                ("Data3", wintypes.WORD),
                ("Data4", wintypes.BYTE * 8),
            ]

        guid = GUID()
        ole32 = ctypes.windll.ole32
        if ole32.CLSIDFromString("{374DE290-123F-4565-9164-39C4925E467B}", ctypes.byref(guid)) != 0:
            return fallback
        found = ctypes.c_wchar_p()
        shell32 = ctypes.windll.shell32
        shell32.SHGetKnownFolderPath.argtypes = [
            ctypes.POINTER(GUID),
            wintypes.DWORD,
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_wchar_p),
        ]
        shell32.SHGetKnownFolderPath.restype = ctypes.c_long
        if shell32.SHGetKnownFolderPath(ctypes.byref(guid), 0, None, ctypes.byref(found)) != 0 or not found.value:
            return fallback
        folder = Path(found.value)
        ole32.CoTaskMemFree(found)
        return folder
    except (OSError, AttributeError, ValueError):
        return fallback


_ALIAS = {
    "glass": "nebula",
    "violet": "purple-rain",
    "green": "jungle",
    "electric": "sapphire",
}
_LOOKS = {"nebula", "crimson", "sapphire", "jungle", "purple-rain", "moon", "tiffany"}


def _appearance(value: object) -> str:
    text = str(value or "").strip().lower().replace(" ", "-")
    text = _ALIAS.get(text, text)
    return text if text in _LOOKS else "nebula"


@dataclass
class Settings:
    download_dir: Path
    max_file_bytes: int = DEFAULT_LIMITS.max_file_bytes
    max_concurrent_transfers: int = DEFAULT_LIMITS.max_concurrent_transfers
    share_clipboard: bool = True
    expire_minutes: int = 5
    language: str = "en"
    appearance: str = "nebula"

    @classmethod
    def load(cls, path: Path) -> "Settings":
        default_dir = default_download_dir()
        if not path.exists():
            settings = cls(download_dir=default_dir)
            settings.save(path)
            return settings
        raw = json.loads(path.read_text(encoding="utf-8"))
        minutes = int(raw.get("expire_minutes", 5) or 5)
        return cls(
            download_dir=Path(str(raw.get("download_dir") or default_dir)),
            max_file_bytes=int(raw.get("max_file_bytes", DEFAULT_LIMITS.max_file_bytes)),
            max_concurrent_transfers=int(raw.get("max_concurrent_transfers", DEFAULT_LIMITS.max_concurrent_transfers)),
            share_clipboard=True if "share_clipboard" not in raw else bool(raw.get("share_clipboard", True)),
            expire_minutes=min(240, max(1, minutes)),
            language=normalize_language(raw.get("language", "en")),
            appearance=_appearance(raw.get("appearance", "nebula")),
        )

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "download_dir": str(self.download_dir),
            "max_file_bytes": self.max_file_bytes,
            "max_concurrent_transfers": self.max_concurrent_transfers,
            "share_clipboard": self.share_clipboard,
            "expire_minutes": self.expire_minutes,
            "language": normalize_language(self.language),
            "appearance": _appearance(self.appearance),
        }
        path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
