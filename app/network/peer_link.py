from __future__ import annotations

import hmac
import ipaddress
import json
import re
import socket
import ssl
import threading
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPSConnection
from pathlib import Path
from urllib.parse import quote

from app.network.constants import PHONE_PORT
from app.network.discovery import local_ipv4_networks
from app.security.validation import SecurityError, unique_destination

_CSRF = re.compile(r'name="csrf" value="([^"]+)"')
_ID = re.compile(r"^[0-9a-f]{32}$")
_PEER_AGENT = "LocalDrop-Peer"


def _peer_headers(cookie: str = "", csrf: str = "", content_type: str = "", length: int | None = None, name: str = "") -> dict[str, str]:
    headers = {"User-Agent": _PEER_AGENT}
    if name:
        headers["X-LocalDrop-Name"] = quote(name)
    if cookie:
        headers["Cookie"] = cookie
    if csrf:
        headers["X-LocalDrop-CSRF"] = csrf
    if content_type:
        headers["Content-Type"] = content_type
    if length is not None:
        headers["Content-Length"] = str(length)
    return headers


class PeerSession:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._ssl = ssl._create_unverified_context()
        self.host = ""
        self.port = 0
        self.cookie = ""
        self.csrf = ""
        self.name = ""
        self.device_name = ""
        self.look = "nebula"
        self.shares: list[dict[str, str]] = []

    def _headers(self, cookie: str = "", csrf: str = "", content_type: str = "", length: int | None = None) -> dict[str, str]:
        return _peer_headers(cookie, csrf, content_type, length, self.device_name)

    @property
    def connected(self) -> bool:
        with self._lock:
            return bool(self.host)

    def close(self) -> None:
        self._bye()
        with self._lock:
            self.host = ""
            self.port = 0
            self.cookie = ""
            self.csrf = ""
            self.name = ""
            self.look = "nebula"
            self.shares = []

    def _bye(self) -> None:
        with self._lock:
            host, port, cookie, csrf = self.host, self.port, self.cookie, self.csrf
        if not host:
            return
        self._status(host, port, "POST", "/bye", cookie, csrf, b"", "text/plain")

    def open(self, targets: list[tuple[str, int]], pin: str, own_pin: str) -> str:
        digits = "".join(ch for ch in pin if ch.isdigit())
        if len(digits) != 8:
            return "short"
        if own_pin and len(digits) == len(own_pin) and hmac.compare_digest(digits, own_pin):
            return "self"
        refused = False
        for host, port in targets:
            state = self._login(host, port, digits)
            if state == "ok":
                return ""
            if state == "refused":
                refused = True
        return "refused" if refused else "missing"

    def view(self) -> dict[str, object] | None:
        with self._lock:
            if not self.host:
                return None
            return {"name": self.name, "look": self.look, "shares": [dict(item) for item in self.shares]}

    def snapshot(self) -> dict[str, object] | None:
        with self._lock:
            host, port, cookie = self.host, self.port, self.cookie
        if not host:
            return None
        status, payload = self._json(host, port, "GET", "/desk", cookie, "")
        if status != 200 or not payload.get("ok"):
            return None
        shares = []
        for item in payload.get("shares") or []:
            if isinstance(item, dict) and _ID.match(str(item.get("id") or "")):
                shares.append({"id": str(item["id"]), "name": str(item.get("name") or "file")})
        name = str(payload.get("name") or host)
        look = str(payload.get("look") or "nebula")
        csrf = str(payload.get("csrf") or "")
        with self._lock:
            if self.host != host:
                return None
            self.csrf = csrf or self.csrf
            self.name = name
            self.look = look
            self.shares = shares
            return {"name": self.name, "look": self.look, "shares": list(self.shares)}

    def upload(self, paths: list[Path]) -> bool:
        with self._lock:
            host, port, cookie, csrf = self.host, self.port, self.cookie, self.csrf
        files = [path for path in paths if path.is_file()]
        if not host or not files:
            return False
        boundary = "localdrop-peer"
        body = bytearray()
        for path in files:
            name = path.name.replace('"', "")
            body.extend(f"--{boundary}\r\n".encode())
            body.extend(
                f'Content-Disposition: form-data; name="files"; filename="{name}"\r\n'.encode()
            )
            body.extend(b"Content-Type: application/octet-stream\r\n\r\n")
            body.extend(path.read_bytes())
            body.extend(b"\r\n")
        body.extend(f"--{boundary}--\r\n".encode())
        status = self._status(
            host,
            port,
            "POST",
            "/upload",
            cookie,
            csrf,
            bytes(body),
            f"multipart/form-data; boundary={boundary}",
        )
        return status in {200, 303}

    def dismiss(self, file_ids: list[str]) -> bool:
        clean = [item for item in file_ids if _ID.match(item)]
        with self._lock:
            host, port, cookie, csrf = self.host, self.port, self.cookie, self.csrf
            if clean:
                self.shares = [item for item in self.shares if item["id"] not in set(clean)]
        if not host or not clean:
            return False
        body = "&".join(f"id={quote(item)}" for item in clean).encode()
        status = self._status(
            host,
            port,
            "POST",
            "/dismiss",
            cookie,
            csrf,
            body,
            "application/x-www-form-urlencoded",
        )
        return status == 200

    def clips(self) -> dict[str, object] | None:
        with self._lock:
            host, port, cookie = self.host, self.port, self.cookie
        if not host:
            return None
        status, payload = self._json(host, port, "GET", "/clips", cookie, "")
        if status != 200 or not isinstance(payload, dict):
            return None
        return payload

    def send_clip(self, text: str) -> bool:
        with self._lock:
            host, port, cookie, csrf = self.host, self.port, self.cookie, self.csrf
        if not host or not text.strip():
            return False
        body = f"text={quote(text)}".encode()
        status = self._status(
            host,
            port,
            "POST",
            "/clip",
            cookie,
            csrf,
            body,
            "application/x-www-form-urlencoded",
        )
        return status == 200

    def download(self, file_id: str, folder: Path) -> Path | None:
        if not _ID.match(file_id):
            return None
        with self._lock:
            host, port, cookie = self.host, self.port, self.cookie
            name = next((item["name"] for item in self.shares if item["id"] == file_id), "file")
        if not host:
            return None
        conn = self._conn(host, port)
        try:
            conn.request("GET", f"/file/{file_id}", headers=self._headers(cookie))
            response = conn.getresponse()
            data = response.read()
        except OSError:
            return None
        finally:
            conn.close()
        if response.status != 200:
            return None
        try:
            folder.mkdir(parents=True, exist_ok=True)
            target = unique_destination(folder, name)
            partial = target.with_name(target.name + ".localdrop-partial")
            partial.write_bytes(data)
            partial.replace(target)
        except (OSError, SecurityError):
            return None
        return target

    def _login(self, host: str, port: int, pin: str) -> str:
        conn = self._conn(host, port)
        try:
            conn.request("GET", "/", headers=self._headers())
            page = conn.getresponse()
            html = page.read().decode("utf-8", "replace")
            token = _CSRF.search(html)
            if page.status != 200 or token is None:
                return "missing"
            body = f"pin={quote(pin)}&csrf={quote(token.group(1))}"
            conn.request(
                "POST",
                "/unlock",
                body,
                self._headers(content_type="application/x-www-form-urlencoded", length=len(body)),
            )
            opened = conn.getresponse()
            opened.read()
        except OSError:
            return "missing"
        finally:
            conn.close()
        if opened.status != 303:
            return "refused" if opened.status in {401, 403} else "missing"
        cookie = _cookie(opened.getheader("Set-Cookie") or "")
        if not cookie:
            return "missing"
        status, payload = self._json(host, port, "GET", "/desk", cookie, "")
        if status != 200 or not payload.get("ok"):
            return "missing"
        shares = []
        for item in payload.get("shares") or []:
            if isinstance(item, dict) and _ID.match(str(item.get("id") or "")):
                shares.append({"id": str(item["id"]), "name": str(item.get("name") or "file")})
        with self._lock:
            self.host = host
            self.port = port
            self.cookie = cookie
            self.csrf = str(payload.get("csrf") or token.group(1))
            self.name = str(payload.get("name") or host)
            self.look = str(payload.get("look") or "nebula")
            self.shares = shares
        return "ok"

    def _json(self, host: str, port: int, method: str, path: str, cookie: str, csrf: str):
        conn = self._conn(host, port)
        headers = self._headers(cookie, csrf)
        try:
            conn.request(method, path, headers=headers)
            response = conn.getresponse()
            raw = response.read()
            status = response.status
        except OSError:
            return 0, {}
        finally:
            conn.close()
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeError, json.JSONDecodeError):
            payload = {}
        if not isinstance(payload, dict):
            payload = {}
        return status, payload

    def _status(self, host, port, method, path, cookie, csrf, body, content_type) -> int:
        conn = self._conn(host, port)
        headers = self._headers(cookie, csrf, content_type, len(body))
        try:
            conn.request(method, path, body, headers)
            response = conn.getresponse()
            response.read()
            return response.status
        except OSError:
            return 0
        finally:
            conn.close()

    def _conn(self, host: str, port: int) -> HTTPSConnection:
        return HTTPSConnection(host, port, timeout=4, context=self._ssl)


def local_peer_targets(found: list[tuple[str, int]], own: set[str], own_port: int) -> list[tuple[str, int]]:
    targets: list[tuple[str, int]] = []
    seen: set[tuple[str, int]] = set()
    for address, port in found:
        service = port if port else PHONE_PORT
        local = address in own or address.startswith("127.")
        if local and service == own_port:
            continue
        host = "127.0.0.1" if local else address
        key = (host, service)
        if key in seen:
            continue
        seen.add(key)
        targets.append(key)
    if targets:
        return targets
    return phone_targets([], own)


def phone_targets(peers: list[str], own: set[str]) -> list[tuple[str, int]]:
    found: list[tuple[str, int]] = []
    seen: set[str] = set()
    for host in peers:
        if host in own or host in seen:
            continue
        seen.add(host)
        found.append((host, PHONE_PORT))
    if found:
        return found
    for host in _probe(own):
        if host in seen:
            continue
        seen.add(host)
        found.append((host, PHONE_PORT))
    return found


def _probe(own: set[str]) -> list[str]:
    addresses: list[str] = []
    for interface in local_ipv4_networks():
        if interface.ip.is_loopback or interface.ip.is_link_local:
            continue
        network = interface.network
        if network.prefixlen < 24:
            network = ipaddress.ip_network(f"{interface.ip}/24", strict=False)
        for host in network.hosts():
            text = str(host)
            if text == str(interface.ip) or text in own:
                continue
            addresses.append(text)
            if len(addresses) >= 512:
                break
    found: list[str] = []
    lock = threading.Lock()

    def check(host: str) -> None:
        sock = socket.socket()
        sock.settimeout(0.2)
        try:
            sock.connect((host, PHONE_PORT))
        except OSError:
            return
        finally:
            sock.close()
        with lock:
            found.append(host)

    with ThreadPoolExecutor(max_workers=64) as pool:
        list(pool.map(check, addresses))
    return found


def _cookie(header: str) -> str:
    for part in header.split(";"):
        item = part.strip()
        if item.startswith("ld="):
            return item
    return ""
