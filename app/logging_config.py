from __future__ import annotations

import logging
import sys
import traceback

LOGGER_NAME = "localdrop"


def configure_logging(level: int = logging.INFO) -> logging.Logger:
    logger = logging.getLogger(LOGGER_NAME)
    logger.setLevel(level)
    logger.propagate = False
    if logger.handlers:
        return logger
    formatter = logging.Formatter("[%(levelname)s] %(message)s")
    stream = logging.StreamHandler()
    stream.setFormatter(formatter)
    logger.addHandler(stream)
    try:
        from app.device.identity import default_data_dir

        folder = default_data_dir()
        folder.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(folder / "localdrop.log", encoding="utf-8")
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)
        crash = (folder / "crash.log").open("a", encoding="utf-8")

        def _hook(exc_type, exc, tb) -> None:
            traceback.print_exception(exc_type, exc, tb, file=crash)
            crash.flush()

        sys.excepthook = _hook
    except OSError:
        pass
    return logger
