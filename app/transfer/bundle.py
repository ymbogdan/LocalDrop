from __future__ import annotations

import shutil
import zipfile
from pathlib import Path

from app.security.validation import SecurityError, unique_destination

MARKER = b"localdrop-folder"


def pack_folder(folder: Path, dest_dir: Path) -> Path:
    root = folder.resolve()
    if not root.is_dir():
        raise OSError("not a folder")
    label = _label(root.name)
    target = unique_destination(dest_dir, f"{label}.ldzip")
    with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.comment = MARKER
        for path in root.rglob("*"):
            if not path.is_file() or path.is_symlink():
                continue
            resolved = path.resolve()
            if not resolved.is_relative_to(root):
                continue
            archive.write(resolved, resolved.relative_to(root).as_posix())
    return target


def is_bundle(path: Path) -> bool:
    if path.suffix.lower() != ".ldzip" or not path.is_file():
        return False
    try:
        with zipfile.ZipFile(path) as archive:
            return archive.comment == MARKER
    except (OSError, zipfile.BadZipFile):
        return False


def unpack_bundle(path: Path, dest_dir: Path) -> Path:
    label = _label(path.name[:-6] if path.name.lower().endswith(".ldzip") else path.stem)
    root = dest_dir / label
    index = 1
    while root.exists():
        root = dest_dir / f"{label} ({index})"
        index += 1
    root.mkdir(parents=True)
    base = root.resolve()
    with zipfile.ZipFile(path) as archive:
        for info in archive.infolist():
            relative = _safe_member(info.filename)
            if relative is None:
                continue
            target = (base / relative).resolve()
            if not target.is_relative_to(base):
                continue
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(info) as source, target.open("wb") as handle:
                shutil.copyfileobj(source, handle)
    return root


def bundle_members(path: Path) -> list[str]:
    names: list[str] = []
    with zipfile.ZipFile(path) as archive:
        if archive.comment != MARKER:
            return names
        for info in archive.infolist():
            if info.is_dir() or _safe_member(info.filename) is None:
                continue
            names.append(info.filename.replace("\\", "/"))
    return names


def extract_member(path: Path, index: int, dest: Path) -> Path | None:
    with zipfile.ZipFile(path) as archive:
        if archive.comment != MARKER:
            return None
        infos = [info for info in archive.infolist() if not info.is_dir() and _safe_member(info.filename) is not None]
        if index < 0 or index >= len(infos):
            return None
        info = infos[index]
        relative = _safe_member(info.filename)
        if relative is None:
            return None
        label = _label(Path(relative).name)
        try:
            target = unique_destination(dest, label)
        except (OSError, SecurityError):
            return None
        with archive.open(info) as source, target.open("wb") as handle:
            shutil.copyfileobj(source, handle)
    return target


def _safe_member(name: str) -> str | None:
    cleaned = name.replace("\\", "/").strip()
    if not cleaned or cleaned.startswith("/"):
        return None
    parts = [part for part in cleaned.split("/") if part not in {"", "."}]
    if not parts or any(part == ".." for part in parts):
        return None
    return "/".join(parts)


def _label(name: str) -> str:
    cleaned = "".join(ch for ch in name if ord(ch) >= 32 and ch not in '<>:"|?*\\/').strip().strip(".")
    return cleaned or "folder"
