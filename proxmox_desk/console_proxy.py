"""Мост WebSocket между окном и консолью Proxmox.

Браузер говорит только с 127.0.0.1. Билет VNC на Proxmox уходит отсюда,
в страницу попадает лишь короткий ключ сессии и пароль кадра VNC.
"""

from __future__ import annotations

import base64
import hashlib
import os
import socket
import ssl
import threading
import time
import urllib.parse
_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_MAX_FRAME = 32 * 1024 * 1024
_TTL = 120
_LOCK = threading.Lock()
_SESSIONS: dict[str, dict] = {}


def accept_key(key: str) -> str:
    digest = hashlib.sha1((key.strip() + _GUID).encode()).digest()
    return base64.b64encode(digest).decode()


def stash(session: dict) -> str:
    token = base64.urlsafe_b64encode(os.urandom(18)).decode().rstrip("=")
    item = dict(session)
    item["exp"] = time.time() + _TTL
    with _LOCK:
        _drop_expired()
        _SESSIONS[token] = item
    return token


def take(token: str) -> dict | None:
    with _LOCK:
        _drop_expired()
        return _SESSIONS.pop(token, None)


def _drop_expired() -> None:
    now = time.time()
    dead = [key for key, item in _SESSIONS.items() if item.get("exp", 0) <= now]
    for key in dead:
        _SESSIONS.pop(key, None)


def clear_sessions() -> None:
    with _LOCK:
        _SESSIONS.clear()


def upstream_path(session: dict) -> str:
    node = urllib.parse.quote(str(session["node"]), safe="")
    port = urllib.parse.quote(str(session["port"]), safe="")
    ticket = urllib.parse.quote(str(session["ticket"]), safe="")
    guest = str(session.get("guest") or "")
    if guest == "shell":
        return f"/api2/json/nodes/{node}/vncwebsocket?port={port}&vncticket={ticket}"
    vmid = int(session["vmid"])
    return (
        f"/api2/json/nodes/{node}/{guest}/{vmid}/vncwebsocket"
        f"?port={port}&vncticket={ticket}"
    )


def write_frame(stream, opcode: int, payload: bytes, mask: bool) -> None:
    if len(payload) > _MAX_FRAME:
        raise OSError("кадр консоли слишком большой")
    head = bytes([0x80 | (opcode & 0x0F)])
    length = len(payload)
    if length < 126:
        head += bytes([(0x80 if mask else 0) | length])
    elif length < 65536:
        head += bytes([(0x80 if mask else 0) | 126]) + length.to_bytes(2, "big")
    else:
        head += bytes([(0x80 if mask else 0) | 127]) + length.to_bytes(8, "big")
    if mask:
        key = os.urandom(4)
        payload = bytes(byte ^ key[index % 4] for index, byte in enumerate(payload))
        stream.write(head + key + payload)
    else:
        stream.write(head + payload)
    flush = getattr(stream, "flush", None)
    if flush:
        flush()


def read_frame(stream) -> tuple[int, bytes]:
    first = _read_exact(stream, 2)
    opcode = first[0] & 0x0F
    masked = first[1] & 0x80
    length = first[1] & 0x7F
    if length == 126:
        length = int.from_bytes(_read_exact(stream, 2), "big")
    elif length == 127:
        length = int.from_bytes(_read_exact(stream, 8), "big")
    if length > _MAX_FRAME:
        raise OSError("кадр консоли слишком большой")
    mask = _read_exact(stream, 4) if masked else b""
    payload = _read_exact(stream, length) if length else b""
    if mask:
        payload = bytes(byte ^ mask[index % 4] for index, byte in enumerate(payload))
    return opcode, payload


def _read_exact(stream, count: int) -> bytes:
    buf = bytearray()
    while len(buf) < count:
        chunk = stream.read(count - len(buf))
        if not chunk:
            raise EOFError
        buf += chunk
    return bytes(buf)


class _Pushback:
    def __init__(self, sock: socket.socket, pending: bytes) -> None:
        self._sock = sock
        self._pending = pending

    def read(self, count: int) -> bytes:
        if self._pending:
            take = self._pending[:count]
            self._pending = self._pending[count:]
            if len(take) == count:
                return take
            rest = self._sock.recv(count - len(take))
            return take + rest
        return self._sock.recv(count)

    def write(self, data: bytes) -> None:
        self._sock.sendall(data)

    def close(self) -> None:
        try:
            self._sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self._sock.close()


def connect_upstream(session: dict) -> _Pushback:
    parsed = urllib.parse.urlparse(session["base"])
    host = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    raw = socket.create_connection((host, port), timeout=20)
    raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    if parsed.scheme == "https":
        ctx = ssl.create_default_context()
        if not session.get("verify"):
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        raw = ctx.wrap_socket(raw, server_hostname=host)
    key = base64.b64encode(os.urandom(16)).decode()
    lines = [
        f"GET {upstream_path(session)} HTTP/1.1",
        f"Host: {parsed.netloc}",
        "Upgrade: websocket",
        "Connection: Upgrade",
        f"Sec-WebSocket-Key: {key}",
        "Sec-WebSocket-Version: 13",
        "Sec-WebSocket-Protocol: binary",
    ]
    for name, value in (session.get("headers") or {}).items():
        lines.append(f"{name}: {value}")
    raw.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = raw.recv(4096)
        if not chunk:
            raw.close()
            raise OSError("Proxmox закрыл консоль")
        data += chunk
        if len(data) > 65536:
            raw.close()
            raise OSError("рукопожатие консоли слишком длинное")
    head, rest = data.split(b"\r\n\r\n", 1)
    status = head.split(b"\r\n", 1)[0]
    if b" 101 " not in status:
        raw.close()
        raise OSError(status.decode("latin1", "replace")[:180])
    raw.settimeout(None)
    return _Pushback(raw, rest)


def bridge(browser_read, browser_write, upstream) -> None:
    done = threading.Event()
    locks = {id(browser_write): threading.Lock(), id(upstream): threading.Lock()}

    def send(stream, opcode: int, payload: bytes, mask: bool) -> None:
        with locks[id(stream)]:
            write_frame(stream, opcode, payload, mask)

    def pump(source, dest, mask: bool, reply) -> None:
        try:
            while not done.is_set():
                opcode, payload = read_frame(source)
                if opcode == 8:
                    try:
                        send(dest, 8, payload[:2], mask)
                    except OSError:
                        pass
                    return
                if opcode == 9:
                    send(reply, 10, payload, not mask)
                    continue
                if opcode == 10:
                    continue
                send(dest, opcode, payload, mask)
        except (OSError, EOFError):
            return
        finally:
            done.set()

    left = threading.Thread(
        target=pump, args=(browser_read, upstream, True, browser_write), name="console-up", daemon=True
    )
    right = threading.Thread(
        target=pump, args=(upstream, browser_write, False, upstream), name="console-down", daemon=True
    )
    left.start()
    right.start()
    left.join()
    right.join()
    try:
        upstream.close()
    except OSError:
        pass


def handshake_response(key: str, protocol: str) -> bytes:
    lines = [
        "HTTP/1.1 101 Switching Protocols",
        "Upgrade: websocket",
        "Connection: Upgrade",
        f"Sec-WebSocket-Accept: {accept_key(key)}",
    ]
    if "binary" in protocol:
        lines.append("Sec-WebSocket-Protocol: binary")
    return ("\r\n".join(lines) + "\r\n\r\n").encode()
