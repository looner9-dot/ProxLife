"""Разговор с API Proxmox VE и Proxmox Backup.

Билет и CSRF держатся в памяти процесса. На диск они не пишутся.
Токен уходит заголовком, пароль — только в обмен на билет.
"""

from __future__ import annotations

import json
import secrets
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Callable

from proxmox_desk import __version__

UrlOpen = Callable[..., object]
_CACHE: dict[tuple, dict] = {}
_CACHE_LOCK = threading.Lock()
_TICKET_TTL = 60 * 50


class ProxmoxError(Exception):
    def __init__(self, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.status = status


def clear_tickets() -> None:
    with _CACHE_LOCK:
        _CACHE.clear()


def host_for_url(host: str) -> str:
    if ":" in host and not host.startswith("["):
        return f"[{host}]"
    return host


def cluster_facts(status: list) -> dict:
    """Локальный узел и кворум из /cluster/status."""
    if not isinstance(status, list):
        status = []
    cluster = next((item for item in status if item.get("type") == "cluster"), {})
    nodes = [item for item in status if item.get("type") == "node"]
    local = next((item for item in nodes if item.get("local")), None)
    if local is None and len(nodes) == 1:
        local = nodes[0]
    quorate = cluster.get("quorate")
    if quorate is None:
        quorate = 1 if len(nodes) <= 1 else 0
    return {
        "name": cluster.get("name") or "",
        "quorate": bool(quorate),
        "nodes": nodes,
        "local": local.get("name") if local else None,
    }


def _message(body: str) -> str:
    try:
        parsed = json.loads(body) if body else {}
    except json.JSONDecodeError:
        return body.strip()[:300]
    if not isinstance(parsed, dict):
        return body.strip()[:300]
    errors = parsed.get("errors")
    if isinstance(errors, dict) and errors:
        parts = [f"{key}: {value}" for key, value in errors.items()]
        return "; ".join(parts)[:300]
    message = parsed.get("message")
    if message:
        text = str(message)
        if text.lower() in {"tfa", "authentication failed", "permission denied"}:
            if text.lower() == "tfa":
                return "для этого входа нужен второй фактор. Сделайте API-токен"
            if text.lower() == "permission denied":
                return "нет прав на это действие"
        return text[:300]
    return body.strip()[:300] or "пустой ответ"


class Proxmox:
    def __init__(
        self,
        *,
        kind: str,
        host: str,
        port: int,
        user: str,
        secret: str,
        auth: str = "password",
        token_name: str = "",
        verify: bool = False,
        scheme: str = "https",
        urlopen: UrlOpen | None = None,
        timeout: float = 30,
    ) -> None:
        self.kind = kind
        self.user = user
        self.secret = secret
        self.auth = auth
        self.token_name = token_name
        self.verify = verify
        self.timeout = timeout
        self.urlopen = urlopen or urllib.request.urlopen
        self.base = f"{scheme}://{host_for_url(host)}:{int(port)}"
        self.ticket = ""
        self.csrf = ""
        self._remembered = False

    @classmethod
    def from_conn(cls, conn: dict, urlopen: UrlOpen | None = None) -> Proxmox:
        return cls(
            kind=conn["kind"],
            host=conn["host"],
            port=int(conn["port"]),
            user=conn["user"],
            secret=conn["secret"],
            auth=conn.get("auth") or "password",
            token_name=conn.get("token_name") or "",
            verify=bool(conn.get("verify_tls")),
            scheme=conn.get("scheme") or "https",
            urlopen=urlopen,
        )

    def _cache_key(self) -> tuple:
        return (self.base, self.kind, self.user, self.auth, self.token_name, self.secret)

    def _load_ticket(self) -> bool:
        if self.auth != "password":
            return True
        with _CACHE_LOCK:
            hit = _CACHE.get(self._cache_key())
        if not hit or hit["exp"] <= time.time():
            return False
        self.ticket = hit["ticket"]
        self.csrf = hit["csrf"]
        self._remembered = True
        return True

    def _save_ticket(self) -> None:
        with _CACHE_LOCK:
            _CACHE[self._cache_key()] = {
                "ticket": self.ticket,
                "csrf": self.csrf,
                "exp": time.time() + _TICKET_TTL,
            }
        self._remembered = True

    def _drop_ticket(self) -> None:
        with _CACHE_LOCK:
            _CACHE.pop(self._cache_key(), None)
        self.ticket = ""
        self.csrf = ""
        self._remembered = False

    def login(self) -> None:
        data = self._once(
            "POST",
            "/access/ticket",
            form={"username": self.user, "password": self.secret},
            signed=False,
        )
        if not isinstance(data, dict) or not data.get("ticket"):
            raise ProxmoxError("сервер не пустил. Проверьте пользователя и пароль", 401)
        self.ticket = str(data["ticket"])
        self.csrf = str(data.get("CSRFPreventionToken") or "")
        self._save_ticket()

    def _headers(self, write: bool, signed: bool) -> dict[str, str]:
        headers = {
            "Accept": "application/json",
            "User-Agent": f"proxmox-desk/{__version__}",
        }
        if not signed:
            return headers
        if self.auth == "token":
            prefix = "PBSAPIToken" if self.kind == "pbs" else "PVEAPIToken"
            headers["Authorization"] = f"{prefix}={self.user}!{self.token_name}={self.secret}"
            return headers
        cookie = "PBSAuthCookie" if self.kind == "pbs" else "PVEAuthCookie"
        headers["Cookie"] = f"{cookie}={self.ticket}"
        if write:
            headers["CSRFPreventionToken"] = self.csrf
        return headers

    def _ssl(self) -> ssl.SSLContext | None:
        if not self.base.startswith("https"):
            return None
        ctx = ssl.create_default_context()
        if not self.verify:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        return ctx

    def auth_headers(self) -> dict[str, str]:
        if self.auth == "password" and not self.ticket and not self._load_ticket():
            self.login()
        return self._headers(False, True)

    def _once(
        self,
        method: str,
        path: str,
        query: dict | None = None,
        form: dict | None = None,
        signed: bool = True,
        headers: dict | None = None,
        envelope: bool = False,
    ):
        url = self.base + "/api2/json" + path
        if query:
            url += "?" + urllib.parse.urlencode(query)
        payload = None
        merged = self._headers(method != "GET", signed)
        if headers:
            merged.update(headers)
        headers = merged
        if method != "GET":
            payload = urllib.parse.urlencode(form or {}).encode()
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        request = urllib.request.Request(url, data=payload, headers=headers, method=method)
        kwargs: dict = {"timeout": self.timeout}
        ctx = self._ssl()
        if ctx is not None:
            kwargs["context"] = ctx
        try:
            response = self.urlopen(request, **kwargs)
            raw = response.read()
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", "replace")
            raise ProxmoxError(_message(body) or f"ошибка {exc.code}", exc.code) from None
        except TimeoutError:
            raise ProxmoxError("сервер не ответил вовремя", 504) from None
        except urllib.error.URLError as exc:
            raise ProxmoxError(_network_message(exc.reason), 502) from None
        except OSError as exc:
            raise ProxmoxError(_network_message(exc), 502) from None
        return _decode(raw, envelope)

    def post_upload(self, path: str, *, content: str, filename: str, fileobj, size: int):
        """Поток файла на хранилище. Тело не копится в памяти."""
        if self.auth == "password" and not self.ticket and not self._load_ticket():
            self.login()
        try:
            return self._upload_once(path, content, filename, fileobj, size)
        except ProxmoxError as exc:
            if exc.status != 401 or self.auth != "password" or not self._remembered:
                raise
            self._drop_ticket()
            self.login()
            fileobj.seek(0)
            return self._upload_once(path, content, filename, fileobj, size)

    def _upload_once(self, path: str, content: str, filename: str, fileobj, size: int):
        boundary = "proxlife" + secrets.token_hex(16)
        head = (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="content"\r\n\r\n'
            f"{content}\r\n"
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="filename"; filename="{filename}"\r\n'
            f"Content-Type: application/octet-stream\r\n\r\n"
        ).encode("ascii")
        tail = f"\r\n--{boundary}--\r\n".encode("ascii")
        headers = self._headers(True, True)
        headers["Content-Type"] = f"multipart/form-data; boundary={boundary}"
        headers["Content-Length"] = str(len(head) + int(size) + len(tail))
        request = urllib.request.Request(
            self.base + "/api2/json" + path,
            data=_UploadBody(head, fileobj, int(size), tail),
            headers=headers,
            method="POST",
        )
        kwargs: dict = {"timeout": None}
        ctx = self._ssl()
        if ctx is not None:
            kwargs["context"] = ctx
        try:
            response = self.urlopen(request, **kwargs)
            raw = response.read()
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", "replace")
            raise ProxmoxError(_message(body) or f"ошибка {exc.code}", exc.code) from None
        except TimeoutError:
            raise ProxmoxError("сервер не ответил вовремя", 504) from None
        except urllib.error.URLError as exc:
            raise ProxmoxError(_network_message(exc.reason), 502) from None
        except OSError as exc:
            raise ProxmoxError(_network_message(exc), 502) from None
        return _decode(raw, False)

    def request(
        self,
        method: str,
        path: str,
        query: dict | None = None,
        form: dict | None = None,
        headers: dict | None = None,
        envelope: bool = False,
    ):
        if self.auth == "password" and not self.ticket and not self._load_ticket():
            self.login()
        try:
            return self._once(
                method, path, query=query, form=form, signed=True, headers=headers, envelope=envelope,
            )
        except ProxmoxError as exc:
            if exc.status != 401 or self.auth != "password" or not self._remembered:
                raise
            self._drop_ticket()
            self.login()
            return self._once(
                method, path, query=query, form=form, signed=True, headers=headers, envelope=envelope,
            )

    def get(self, path: str, query: dict | None = None, envelope: bool = False):
        return self.request("GET", path, query=query, envelope=envelope)

    def post(self, path: str, form: dict | None = None, headers: dict | None = None):
        return self.request("POST", path, form=form, headers=headers)

    def put(self, path: str, form: dict | None = None, headers: dict | None = None):
        return self.request("PUT", path, form=form, headers=headers)

    def delete(self, path: str, query: dict | None = None):
        return self.request("DELETE", path, query=query)


def _decode(raw: bytes, envelope: bool):
    text = raw.decode("utf-8", "replace") if raw else ""
    if not text:
        return None
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        raise ProxmoxError("ответ не JSON", 502) from None
    if envelope and isinstance(parsed, dict):
        return parsed
    if isinstance(parsed, dict) and "data" in parsed:
        return parsed["data"]
    return parsed


class _UploadBody:
    """Голова, файл и хвост multipart. read отдаёт кусками, файл целиком не читает."""

    def __init__(self, head: bytes, fileobj, size: int, tail: bytes) -> None:
        self.head = head
        self.fileobj = fileobj
        self.size = size
        self.tail = tail
        self.pos = 0

    def read(self, n: int = -1) -> bytes:
        if n is None or n < 0:
            chunks = []
            while True:
                block = self._read(1024 * 1024)
                if not block:
                    break
                chunks.append(block)
            return b"".join(chunks)
        return self._read(n)

    def _read(self, n: int) -> bytes:
        if n <= 0:
            return b""
        out = bytearray()
        head_end = len(self.head)
        file_end = head_end + self.size
        total = file_end + len(self.tail)
        if self.pos < head_end:
            take = min(n, head_end - self.pos)
            out += self.head[self.pos : self.pos + take]
            self.pos += take
            n -= take
        while n and self.pos < file_end:
            want = min(n, file_end - self.pos)
            chunk = self.fileobj.read(want)
            if not chunk:
                raise ProxmoxError("файл оборвался")
            if len(chunk) > want:
                chunk = chunk[:want]
            self.pos += len(chunk)
            out += chunk
            n -= len(chunk)
        if n and file_end <= self.pos < total:
            start = self.pos - file_end
            take = min(n, len(self.tail) - start)
            out += self.tail[start : start + take]
            self.pos += take
        return bytes(out)


def _network_message(reason: object) -> str:
    text = str(reason)
    low = text.lower()
    if isinstance(reason, TimeoutError) or "timed out" in low:
        return "сервер не ответил вовремя"
    if "certificate" in low or "CERTIFICATE" in text:
        return "сертификат не сошёлся. Снимите проверку TLS, если он самоподписанный"
    if "refused" in low:
        return "порт закрыт или это не Proxmox"
    if "name or service not known" in low or "temporary failure in name resolution" in low or "nodename nor servname" in low:
        return "такой адрес не находится"
    return f"нет связи: {text}"
