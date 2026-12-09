from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path


def main() -> None:
    root = Path(__file__).resolve().parents[1]
    base = Path(tempfile.gettempdir()) / "LocalDropPair"
    slots = (
        ("Host", "47923", "-280"),
        ("Client", "47933", "280"),
    )
    processes = []
    for name, phone, shift in slots:
        home = base / name
        home.mkdir(parents=True, exist_ok=True)
        env = os.environ.copy()
        env["LOCALDROP_HOME"] = str(home)
        env["LOCALDROP_PHONE_PORT"] = phone
        env["LOCALDROP_DISCOVERY_PORT"] = "47921"
        env["LOCALDROP_DEVICE_NAME"] = name
        env["LOCALDROP_TITLE"] = f"LocalDrop {name}"
        env["LOCALDROP_WINDOW_SHIFT"] = shift
        processes.append(subprocess.Popen([sys.executable, "-m", "app.main"], cwd=root, env=env))
    print("Host: premi Crea e leggi il codice.")
    print("Client: premi Connettiti e inserisci quel codice.")
    print("I file restano in attesa finche non premi il tasto verde.")
    print("Chiudi le due finestre per terminare.")
    codes = [process.wait() for process in processes]
    raise SystemExit(codes[-1] if codes else 0)


if __name__ == "__main__":
    main()
