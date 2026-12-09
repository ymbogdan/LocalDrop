from __future__ import annotations

import ctypes
import os
from ctypes import wintypes


def center_origin(work_x: float, work_y: float, work_w: float, work_h: float, width: int, height: int) -> tuple[int, int]:
    x = int(work_x + max(0.0, work_w - width) / 2)
    y = int(work_y + max(0.0, work_h - height) / 2)
    return x, y


def center_window(window: object, width: int, height: int) -> None:
    import webview

    spot = _cursor_work_area()
    scale = _window_scale(window)
    if spot is None:
        screens = webview.screens()
        if not screens:
            return
        screen = screens[0]
        x, y = center_origin(screen.x, screen.y, screen.width, screen.height, width, height)
    else:
        left, top, right, bottom = spot
        x, y = center_origin(left / scale, top / scale, (right - left) / scale, (bottom - top) / scale, width, height)
    move = getattr(window, "move", None)
    if move is not None:
        move(x, y)


def _window_scale(window: object) -> float:
    native = getattr(window, "native", None)
    if native is None:
        return 1.0
    try:
        scale = float(getattr(native, "_scale", 1.0) or 1.0)
    except (TypeError, ValueError):
        return 1.0
    if scale <= 0:
        return 1.0
    return scale


def _cursor_work_area() -> tuple[int, int, int, int] | None:
    if os.name != "nt":
        return None
    try:
        user32 = ctypes.WinDLL("user32", use_last_error=False)

        class POINT(ctypes.Structure):
            _fields_ = [("x", ctypes.c_long), ("y", ctypes.c_long)]

        class RECT(ctypes.Structure):
            _fields_ = [
                ("left", ctypes.c_long),
                ("top", ctypes.c_long),
                ("right", ctypes.c_long),
                ("bottom", ctypes.c_long),
            ]

        class MONITORINFO(ctypes.Structure):
            _fields_ = [
                ("cbSize", ctypes.c_ulong),
                ("rcMonitor", RECT),
                ("rcWork", RECT),
                ("dwFlags", ctypes.c_ulong),
            ]

        user32.GetCursorPos.argtypes = [ctypes.POINTER(POINT)]
        user32.GetCursorPos.restype = wintypes.BOOL
        user32.MonitorFromPoint.argtypes = [POINT, wintypes.DWORD]
        user32.MonitorFromPoint.restype = ctypes.c_void_p
        user32.GetMonitorInfoW.argtypes = [ctypes.c_void_p, ctypes.POINTER(MONITORINFO)]
        user32.GetMonitorInfoW.restype = wintypes.BOOL
        point = POINT()
        if not user32.GetCursorPos(ctypes.byref(point)):
            return None
        monitor = user32.MonitorFromPoint(point, 2)
        if not monitor:
            return None
        info = MONITORINFO()
        info.cbSize = ctypes.sizeof(MONITORINFO)
        if not user32.GetMonitorInfoW(monitor, ctypes.byref(info)):
            return None
        work = info.rcWork
        return int(work.left), int(work.top), int(work.right), int(work.bottom)
    except (OSError, AttributeError, ValueError):
        return None
