from __future__ import annotations

import ctypes
import os
from ctypes import wintypes

HTLEFT = 10
HTRIGHT = 11
HTTOP = 12
HTTOPLEFT = 13
HTTOPRIGHT = 14
HTBOTTOM = 15
HTBOTTOMLEFT = 16
HTBOTTOMRIGHT = 17

_ZOOM: dict[int, tuple[int, int, int, int]] = {}
_USER32 = ctypes.WinDLL("user32", use_last_error=False)


def border_hit(width: int, height: int, x: int, y: int, border: int = 6) -> int | None:
    if width <= border * 2 or height <= border * 2:
        return None
    left = x < border
    right = x >= width - border
    top = y < border
    bottom = y >= height - border
    if top and left:
        return HTTOPLEFT
    if top and right:
        return HTTOPRIGHT
    if bottom and left:
        return HTBOTTOMLEFT
    if bottom and right:
        return HTBOTTOMRIGHT
    if left:
        return HTLEFT
    if right:
        return HTRIGHT
    if top:
        return HTTOP
    if bottom:
        return HTBOTTOM
    return None


def attach(window: object) -> None:
    if os.name != "nt":
        return
    native = getattr(window, "native", None)
    handle = getattr(native, "Handle", None) if native is not None else None
    if handle is None:
        return
    hwnd = int(handle.ToInt64()) if hasattr(handle, "ToInt64") else int(handle.ToInt32())
    preference = ctypes.c_int(2)
    dwmapi = ctypes.WinDLL("dwmapi", use_last_error=False)
    dwmapi.DwmSetWindowAttribute.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_void_p, ctypes.c_uint]
    dwmapi.DwmSetWindowAttribute.restype = ctypes.c_int
    dwmapi.DwmSetWindowAttribute(hwnd, 33, ctypes.byref(preference), ctypes.sizeof(preference))


def toggle_zoom(window: object) -> bool:
    if os.name != "nt":
        zoomed = bool(getattr(window, "_ld_zoomed", False))
        if zoomed:
            window.restore()
            window._ld_zoomed = False
            return False
        window.maximize()
        window._ld_zoomed = True
        return True
    native = getattr(window, "native", None)
    handle = getattr(native, "Handle", None) if native is not None else None
    if handle is None:
        return False
    hwnd = int(handle.ToInt64()) if hasattr(handle, "ToInt64") else int(handle.ToInt32())
    user32 = _USER32
    if hwnd in _ZOOM:
        left, top, width, height = _ZOOM.pop(hwnd)
        _place(user32, hwnd, left, top, width, height)
        return False
    rect = _rect(user32, hwnd)
    work = _work_area(user32, hwnd)
    if rect is None or work is None:
        return False
    _ZOOM[hwnd] = rect
    _place(user32, hwnd, work[0], work[1], work[2] - work[0], work[3] - work[1])
    return True


def _rect(user32, hwnd: int) -> tuple[int, int, int, int] | None:
    class RECT(ctypes.Structure):
        _fields_ = [("l", ctypes.c_long), ("t", ctypes.c_long), ("r", ctypes.c_long), ("b", ctypes.c_long)]

    user32.GetWindowRect.argtypes = [ctypes.c_void_p, ctypes.POINTER(RECT)]
    user32.GetWindowRect.restype = ctypes.c_int
    box = RECT()
    if not user32.GetWindowRect(hwnd, ctypes.byref(box)):
        return None
    return int(box.l), int(box.t), int(box.r - box.l), int(box.b - box.t)


def _work_area(user32, hwnd: int) -> tuple[int, int, int, int] | None:
    class RECT(ctypes.Structure):
        _fields_ = [("l", ctypes.c_long), ("t", ctypes.c_long), ("r", ctypes.c_long), ("b", ctypes.c_long)]

    class MONITORINFO(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.DWORD),
            ("rcMonitor", RECT),
            ("rcWork", RECT),
            ("dwFlags", wintypes.DWORD),
        ]

    user32.MonitorFromWindow.argtypes = [ctypes.c_void_p, wintypes.DWORD]
    user32.MonitorFromWindow.restype = ctypes.c_void_p
    user32.GetMonitorInfoW.argtypes = [ctypes.c_void_p, ctypes.POINTER(MONITORINFO)]
    user32.GetMonitorInfoW.restype = wintypes.BOOL
    monitor = user32.MonitorFromWindow(hwnd, 2)
    if not monitor:
        return None
    info = MONITORINFO()
    info.cbSize = ctypes.sizeof(MONITORINFO)
    if not user32.GetMonitorInfoW(monitor, ctypes.byref(info)):
        return None
    work = info.rcWork
    return int(work.l), int(work.t), int(work.r), int(work.b)


def _place(user32, hwnd: int, x: int, y: int, width: int, height: int, flags: int = 0x0004) -> None:
    user32.SetWindowPos.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_uint,
    ]
    user32.SetWindowPos.restype = ctypes.c_int
    user32.SetWindowPos(hwnd, None, x, y, width, height, flags)


