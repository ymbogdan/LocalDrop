from __future__ import annotations

import logging
import subprocess
from pathlib import Path

log = logging.getLogger("localdrop")

_SCRIPT = r"""
Add-Type -AssemblyName System.Windows.Forms
$dialog = New-Object System.Windows.Forms.FolderBrowserDialog
$dialog.Description = 'LocalDrop'
$dialog.ShowNewFolderButton = $true
$result = $dialog.ShowDialog()
if ($result -eq [System.Windows.Forms.DialogResult]::OK) {
    [Console]::Out.Write($dialog.SelectedPath)
}
"""


def choose_items() -> list[str] | None:
    try:
        completed = subprocess.run(
            ["powershell", "-STA", "-NoProfile", "-Command", _ITEMS],
            capture_output=True,
            text=True,
            timeout=600,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.TimeoutExpired):
        log.exception("File dialog failed")
        return None
    if completed.returncode != 0:
        log.info("File dialog closed")
        return None
    found = []
    for line in completed.stdout.splitlines():
        cleaned = _clean_item(line)
        if cleaned and cleaned not in found:
            found.append(cleaned)
    return found


_ITEMS = r"""
Add-Type -AssemblyName System.Windows.Forms
$dialog = New-Object System.Windows.Forms.OpenFileDialog
$dialog.Multiselect = $true
$dialog.Title = 'LocalDrop'
$dialog.Filter = 'All files (*.*)|*.*'
$dialog.CheckFileExists = $false
$dialog.ValidateNames = $false
$dialog.CheckPathExists = $true
$dialog.FileName = 'Select'
$result = $dialog.ShowDialog()
if ($result -eq [System.Windows.Forms.DialogResult]::OK) {
    foreach ($name in $dialog.FileNames) {
        [Console]::Out.WriteLine($name)
    }
}
"""


def _clean_item(raw: str) -> str:
    text = raw.strip().strip('"')
    if not text:
        return ""
    path = Path(text)
    if path.is_file() or path.is_dir():
        return str(path)
    if path.name.lower() == "select" and path.parent.is_dir():
        return str(path.parent)
    return ""


def choose_folder(owner: object = None) -> str:
    del owner
    try:
        completed = subprocess.run(
            ["powershell", "-STA", "-NoProfile", "-Command", _SCRIPT],
            capture_output=True,
            text=True,
            timeout=600,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.TimeoutExpired):
        log.exception("Folder dialog failed")
        return ""
    if completed.returncode != 0:
        log.info("Folder dialog closed")
        return ""
    return completed.stdout.strip().strip('"')
