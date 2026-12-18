"""Локальный HTTP. Слушает только 127.0.0.1 и наружу не открывается."""

from __future__ import annotations

import json
import os
import re
import socketserver
import stat
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

from proxmox_desk import __version__
from proxmox_desk import agent_api
from proxmox_desk.client import ProxmoxError
from proxmox_desk.console_proxy import bridge, connect_upstream, handshake_response, stash, take
from proxmox_desk.service import Desk
from proxmox_desk.paths import bundle_root, upload_dir
from proxmox_desk.store import Store, StoreError, default_path
from proxmox_desk.vault import default_vault

ROOT = bundle_root()
PAGE = ROOT / "static" / "index.html"
VENDOR = ROOT / "static" / "vendor"
_MAX_BODY = 64 * 1024
_MAX_UPLOAD = 64 * 1024 * 1024 * 1024
_UPLOAD_OVERHEAD = 1024 * 1024
_PROGRESS_LOCK = threading.Lock()
_PROGRESS: dict[str, tuple[int, int]] = {}
_PROGRESS_TOKEN = re.compile(r"^[A-Za-z0-9_-]{1,40}$")


def note_upload(token: str, sent: int, total: int) -> None:
    if not isinstance(token, str) or not _PROGRESS_TOKEN.fullmatch(token):
        return
    try:
        pair = (max(0, int(sent)), max(0, int(total)))
    except (TypeError, ValueError):
        return
    with _PROGRESS_LOCK:
        _PROGRESS[token] = pair


def upload_progress(token: str) -> tuple[int, int]:
    if not isinstance(token, str) or not _PROGRESS_TOKEN.fullmatch(token):
        return (0, 0)
    with _PROGRESS_LOCK:
        return _PROGRESS.get(token, (0, 0))


def clear_upload(token: str) -> None:
    if not isinstance(token, str) or not _PROGRESS_TOKEN.fullmatch(token):
        return
    with _PROGRESS_LOCK:
        _PROGRESS.pop(token, None)
_VENDOR_TYPES = {
    ".js": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".txt": "text/plain; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
}


class DeskHandler(BaseHTTPRequestHandler):
    server_version = "proxmox-desk/" + __version__

    def do_GET(self) -> None:
        if (self.headers.get("Upgrade") or "").lower() == "websocket":
            self._websocket()
            return
        self._route("GET")

    def do_POST(self) -> None:
        self._route("POST")

    def do_PUT(self) -> None:
        self._route("PUT")

    def do_DELETE(self) -> None:
        self._route("DELETE")

    def log_message(self, fmt: str, *args) -> None:
        if getattr(self.server, "quiet", False):
            return
        super().log_message(fmt, *args)

    def _route(self, method: str) -> None:
        try:
            host = (self.headers.get("Host") or "").strip()
            if host and not _loopback_host(host):
                self._json(403, {"error": "Host must be localhost"})
                return
            parsed = urlparse(self.path)
            parts = [piece for piece in parsed.path.split("/") if piece]
            query = {key: values[-1] for key, values in parse_qs(parsed.query).items()}
            self._dispatch(method, parts, query)
        except (StoreError, ProxmoxError) as exc:
            status = getattr(exc, "status", 400) or 400
            self._json(status, {"error": str(exc)})
        except Exception as exc:
            if not getattr(self.server, "quiet", False):
                self.log_message("сбой %s", exc)
            self._json(500, {"error": "внутренняя ошибка"})

    def _base_url(self) -> str:
        host = (self.headers.get("Host") or "").strip()
        if not host:
            host = f"127.0.0.1:{self.server.server_address[1]}"
        return f"http://{host}"

    def _dispatch(self, method: str, parts: list[str], query: dict) -> None:
        if parts[:2] == ["api", "v1"]:
            if parts == ["api", "v1", "docs"] and method == "GET":
                self._bytes(200, agent_api.docs_html(self._base_url()).encode("utf-8"), "text/html; charset=utf-8")
                return
            body = self._body() if method in ("POST", "PUT", "PATCH", "DELETE") else {}
            factory = getattr(self.server, "desk_factory", None)
            status, payload = agent_api.dispatch(
                self.server.store,
                method,
                parts[2:],
                query,
                body,
                self.headers,
                self._base_url(),
                desk_factory=factory,
            )
            extra = {"WWW-Authenticate": "Bearer"} if status == 401 else None
            self._json(status, payload, headers=extra)
            return
        if parts == [] and method == "GET":
            self._page()
            return
        if parts == ["favicon.ico"] and method == "GET":
            self._asset("proxlife.png", "image/png")
            return
        if parts and parts[0] == "vendor" and method == "GET":
            self._vendor(parts[1:])
            return
        if parts == ["logo.svg"] and method == "GET":
            self._asset("logo.svg", "image/svg+xml")
            return
        if parts == ["logo-dark.svg"] and method == "GET":
            self._asset("logo-dark.svg", "image/svg+xml")
            return
        if parts == ["author.jpg"] and method == "GET":
            self._asset("author.jpg", "image/jpeg")
            return
        if parts == ["console.js"] and method == "GET":
            self._asset("console.js", "text/javascript; charset=utf-8")
            return
        if parts == ["api", "files"] and method == "GET":
            self._json(200, list_local_dir(query.get("path")))
            return
        if parts == ["api", "meta"] and method == "GET":
            path = self.server.store.path
            home = str(Path.home())
            shown = str(path)
            if shown.startswith(home):
                shown = "~" + shown[len(home) :]
            self._json(200, {
                "version": __version__,
                "secrets": shown,
                "theme": self.server.store.theme(),
                "lang": self.server.store.lang(),
                "last_id": self.server.store.last_id(),
                "vault": self.server.store.vault_kind(),
            })
            return
        if parts == ["api", "last-host"] and method == "POST":
            self._json(200, {"id": self.server.store.set_last_id(str(self._body().get("id") or ""))})
            return
        if parts == ["api", "api-keys"] and method == "GET":
            self._json(200, {"keys": self.server.store.list_api_keys(), "vault": self.server.store.vault_kind()})
            return
        if parts == ["api", "api-keys"] and method == "POST":
            self._json(200, self.server.store.create_api_key(self._body().get("name")))
            return
        if len(parts) == 3 and parts[:2] == ["api", "api-keys"] and method == "DELETE":
            self.server.store.revoke_api_key(parts[2])
            self._json(200, {"ok": True})
            return
        if parts == ["api", "audit"] and method == "GET":
            try:
                limit = int(query.get("limit") or 100)
            except (TypeError, ValueError):
                limit = 100
            self._json(200, {"entries": self.server.store.read_audit(limit)})
            return
        if parts == ["api", "theme"] and method == "PUT":
            self._json(200, {"theme": self.server.store.set_theme(self._body().get("theme"))})
            return
        if parts == ["api", "lang"] and method == "PUT":
            self._json(200, {"lang": self.server.store.set_lang(self._body().get("lang"))})
            return
        if parts == ["api", "connections"] and method == "GET":
            self._json(200, {"connections": self.server.store.list()})
            return
        if parts == ["api", "connections"] and method == "POST":
            self._json(200, self.server.store.create(self._body()))
            return
        if parts == ["api", "probe"] and method == "POST":
            self._json(200, _desk(self.server.store, self._body()).probe())
            return
        if len(parts) >= 3 and parts[0] == "api" and parts[1] == "connections":
            conn_id = parts[2]
            tail = parts[3:]
            if not tail and method == "PUT":
                self._json(200, self.server.store.update(conn_id, self._body()))
                return
            if not tail and method == "DELETE":
                self.server.store.delete(conn_id)
                self._json(200, {"ok": True})
                return
            if tail == ["move"] and method == "POST":
                body = self._body()
                if "index" in body:
                    rows = self.server.store.place(conn_id, body.get("index"))
                else:
                    rows = self.server.store.move(conn_id, str(body.get("dir") or ""))
                self._json(200, {"connections": rows})
                return
            if tail == ["credentials"] and method == "GET":
                if (self.headers.get("X-Proxlife-UI") or "") != "1":
                    self._json(403, {"error": "только для локального интерфейса"})
                    return
                self._json(200, self.server.store.reveal(conn_id))
                return
            saved = self.server.store.get(conn_id)
            desk = Desk(saved)
            if tail == ["overview"] and method == "GET":
                self._json(200, desk.overview({
                    "kind": query.get("focus", ""),
                    "node": query.get("node", ""),
                    "vmid": query.get("vmid", ""),
                }))
                return
            if tail == ["backups"] and method == "GET":
                self._json(200, desk.backups(query.get("node", "")))
                return
            if tail == ["backup-jobs"] and method == "GET":
                self._json(200, desk.backup_jobs())
                return
            if tail == ["snapshots"] and method == "GET":
                self._json(200, desk.snapshots(query.get("store", "")))
                return
            if tail == ["snapshot-files"] and method == "GET":
                self._json(200, desk.snapshot_files(
                    query.get("store", ""),
                    query.get("backup-type", ""),
                    query.get("backup-id", ""),
                    query.get("backup-time", ""),
                ))
                return
            if tail == ["restore-targets"] and method == "GET":
                self._json(200, desk.restore_targets())
                return
            if tail == ["act"] and method == "POST":
                self._json(200, desk.act(self._body()))
                return
            if tail == ["series"] and method == "GET":
                self._json(
                    200,
                    desk.series(query.get("scope", ""), query.get("node", ""), query.get("vmid", ""), query.get("timeframe", "hour")),
                )
                return
            if tail == ["node"] and method == "GET":
                self._json(200, desk.node_info(query.get("name", "")))
                return
            if tail == ["guest"] and method == "GET":
                self._json(200, desk.guest_info(query.get("node", ""), query.get("guest", ""), query.get("vmid", "")))
                return
            if tail == ["tasks"] and method == "GET":
                self._json(200, desk.guest_tasks(query.get("node", ""), query.get("vmid", "")))
                return
            if tail == ["nextid"] and method == "GET":
                self._json(200, desk.next_vmid())
                return
            if tail == ["media"] and method == "GET":
                self._json(200, desk.media(query.get("node", ""), query.get("content", "")))
                return
            if tail == ["library"] and method == "GET":
                self._json(200, desk.library(query.get("node", "")))
                return
            if tail == ["upload-progress"] and method == "GET":
                sent, total = upload_progress(query.get("token", ""))
                self._json(200, {"sent": sent, "total": total})
                return
            if tail == ["task"] and method == "GET":
                self._json(200, desk.task(query.get("node", ""), query.get("upid", "")))
                return
            if tail == ["task-log"] and method == "GET":
                self._json(200, desk.task_log(query.get("node", ""), query.get("upid", "")))
                return
            if tail == ["upload"] and method == "POST":
                self._upload(conn_id)
                return
            if tail == ["console"] and method == "POST":
                self._json(200, _console_session(saved, desk, self._body()))
                return
        self._json(404, {"error": "нет такой страницы"})

    def _upload(self, conn_id: str) -> None:
        self.close_connection = True
        ctype = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
        if ctype == "application/json":
            self._upload_path(conn_id)
            return
        length = int(self.headers.get("Content-Length") or 0)
        folder = upload_dir()
        folder.mkdir(parents=True, exist_ok=True)
        try:
            folder.chmod(0o700)
        except OSError:
            pass
        parsed = parse_upload(self.rfile, length, self.headers.get("Content-Type") or "", folder)
        try:
            saved = self.server.store.get(conn_id)
            with open(parsed["path"], "rb") as handle:
                result = Desk(saved).upload(
                    parsed["node"],
                    parsed["storage"],
                    parsed["content"],
                    parsed["filename"],
                    handle,
                    parsed["size"],
                )
            self._json(200, result)
        finally:
            Path(parsed["path"]).unlink(missing_ok=True)

    def _upload_path(self, conn_id: str) -> None:
        body = self._body()
        token = str(body.get("token") or "")
        handle, size, filename = open_local_file(str(body.get("path") or ""))
        try:
            if token:
                note_upload(token, 0, size)
            saved = self.server.store.get(conn_id)
            result = Desk(saved).upload(
                body.get("node"),
                body.get("storage"),
                str(body.get("content") or ""),
                filename,
                handle,
                size,
                (lambda sent, total: note_upload(token, sent, total)) if token else None,
            )
            self._json(200, result)
        finally:
            handle.close()
            clear_upload(token)

    def _body(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        if length < 0 or length > _MAX_BODY:
            raise StoreError("слишком большой запрос")
        raw = self.rfile.read(length) if length else b""
        if not raw:
            return {}
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise StoreError("это не JSON") from None
        if not isinstance(data, dict):
            raise StoreError("нужен объект")
        return data

    def _vendor(self, parts: list[str]) -> None:
        if not parts or any(piece in ("", ".", "..") or "/" in piece or "\\" in piece for piece in parts):
            self._json(404, {"error": "нет такой страницы"})
            return
        path = VENDOR.joinpath(*parts).resolve()
        if not path.is_relative_to(VENDOR.resolve()) or not path.is_file():
            self._json(404, {"error": "нет такой страницы"})
            return
        kind = _VENDOR_TYPES.get(path.suffix.lower())
        if not kind:
            self._json(404, {"error": "нет такой страницы"})
            return
        self._bytes(200, path.read_bytes(), kind)

    def _websocket(self) -> None:
        parsed = urlparse(self.path)
        parts = [piece for piece in parsed.path.split("/") if piece]
        if len(parts) != 5 or parts[0] != "api" or parts[1] != "connections" or parts[3] != "console":
            self._json(404, {"error": "нет такой страницы"})
            return
        key = self.headers.get("Sec-WebSocket-Key") or ""
        session = take(parts[4]) if key else None
        if not key or not session:
            self._json(404, {"error": "сессия консоли истекла"})
            return
        try:
            upstream = connect_upstream(session)
        except Exception:
            self._json(502, {"error": "консоль Proxmox не открылась"})
            return
        self.close_connection = True
        try:
            self.wfile.write(handshake_response(key, self.headers.get("Sec-WebSocket-Protocol") or ""))
            self.wfile.flush()
            bridge(self.rfile, self.wfile, upstream)
        except Exception:
            try:
                upstream.close()
            except Exception:
                pass

    def _asset(self, name: str, content_type: str) -> None:
        path = ROOT / "static" / name
        if not path.is_file():
            self._json(404, {"error": "нет такой страницы"})
            return
        self._bytes(200, path.read_bytes(), content_type)

    def _page(self) -> None:
        text = PAGE.read_text(encoding="utf-8")
        if self.server.store.theme() == "dark":
            text = text.replace('data-theme="light"', 'data-theme="dark"', 1)
        lang = self.server.store.lang()
        if lang in ("en", "uk"):
            text = text.replace('lang="ru"', f'lang="{lang}"', 1)
            text = text.replace('data-lang="ru"', f'data-lang="{lang}"', 1)
        self._bytes(200, text.encode(), "text/html; charset=utf-8")

    def _json(self, status: int, payload: dict, headers: dict | None = None) -> None:
        self._bytes(status, json.dumps(payload, ensure_ascii=False).encode(), "application/json; charset=utf-8", headers=headers)

    def _bytes(self, status: int, body: bytes, content_type: str, headers: dict | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)


def _console_session(saved: dict, desk: Desk, body: dict) -> dict:
    info = desk.console(str(body.get("node") or ""), str(body.get("guest") or ""), body.get("vmid"))
    api = desk.api
    token = stash({
        "base": api.base,
        "verify": bool(getattr(api, "verify", False)),
        "headers": api.auth_headers(),
        "node": info["node"],
        "guest": info["guest"],
        "vmid": info["vmid"],
        "port": info["port"],
        "ticket": info["ticket"],
    })
    return {
        "mode": info["mode"],
        "token": token,
        "user": info["user"],
        "password": info["ticket"],
    }


def parse_upload(stream, length: int, content_type: str, directory: Path) -> dict:
    """Разбирает multipart и пишет файл на диск. В память образ не читается."""
    if length < 1 or length > _MAX_UPLOAD + _UPLOAD_OVERHEAD:
        raise StoreError("не тот размер файла")
    match = re.search(r"boundary=([^;]+)", content_type or "", re.IGNORECASE)
    if not match:
        raise StoreError("это не файл")
    token = match.group(1).strip().strip('"')
    try:
        boundary = token.encode("ascii")
    except UnicodeEncodeError:
        raise StoreError("это не файл") from None
    if not boundary or len(boundary) > 200 or b" " in boundary:
        raise StoreError("это не файл")
    reader = _ChunkReader(stream, length)
    first = reader.readline()
    if first.rstrip(b"\r\n") != b"--" + boundary:
        raise StoreError("это не файл")
    fields: dict[str, str] = {}
    filename = ""
    path = ""
    size = 0
    try:
        while True:
            headers = _part_headers(reader)
            name, part_name = _part_names(headers.get("content-disposition", ""))
            if part_name:
                if path:
                    raise StoreError("нужен один файл")
                if len(part_name) > 255:
                    raise StoreError("имя файла слишком длинное")
                filename = part_name
                handle = tempfile.NamedTemporaryFile(delete=False, dir=directory, prefix="upload-")
                path = handle.name
                try:
                    size = _copy_until(reader, b"\r\n--" + boundary, handle, _MAX_UPLOAD)
                finally:
                    handle.close()
                try:
                    os.chmod(path, 0o600)
                except OSError:
                    pass
            else:
                raw = _take_until(reader, b"\r\n--" + boundary, 4000)
                if name:
                    fields[name] = raw.decode("utf-8", "replace").strip()
            if _boundary_closed(reader):
                break
        if not path or size < 1 or not filename:
            raise StoreError("нужен файл")
        kind = fields.get("content") or ""
        if kind not in {"iso", "vztmpl", "import"}:
            raise StoreError("не тот тип файла")
        if not fields.get("node") or not fields.get("storage"):
            raise StoreError("не хватает полей")
        return {
            "node": fields["node"],
            "storage": fields["storage"],
            "content": kind,
            "filename": filename,
            "path": path,
            "size": size,
        }
    except Exception:
        if path:
            Path(path).unlink(missing_ok=True)
        raise
    finally:
        reader.drain()


def _part_headers(reader) -> dict[str, str]:
    headers: dict[str, str] = {}
    while True:
        line = reader.readline()
        if line in (b"\r\n", b"\n", b""):
            return headers
        text = line.decode("utf-8", "replace").strip()
        if ":" not in text:
            continue
        key, value = text.split(":", 1)
        headers[key.strip().lower()] = value.strip()


def _part_names(header: str) -> tuple[str, str]:
    name = ""
    filename = ""
    found = re.search(r'name="([^"]*)"', header)
    if found:
        name = found.group(1)
    elif (found := re.search(r"name=([^;]+)", header)):
        name = found.group(1).strip().strip('"')
    encoded = re.search(r"filename\*=(?:UTF-8|utf-8)''([^;]+)", header)
    if encoded:
        filename = unquote(encoded.group(1).strip())
    else:
        found = re.search(r'filename="([^"]*)"', header)
        if found:
            filename = found.group(1)
        elif (found := re.search(r"filename=([^;]+)", header)):
            filename = found.group(1).strip().strip('"')
    return name, filename


def _take_until(reader, needle: bytes, limit: int) -> bytes:
    chunks = bytearray()

    def sink(piece: bytes) -> None:
        if len(chunks) + len(piece) > limit:
            raise StoreError("слишком большой запрос")
        chunks.extend(piece)

    _scan_until(reader, needle, sink)
    return bytes(chunks)


def _copy_until(reader, needle: bytes, handle, limit: int) -> int:
    total = 0

    def sink(piece: bytes) -> None:
        nonlocal total
        total += len(piece)
        if total > limit:
            raise StoreError("не тот размер файла")
        handle.write(piece)

    _scan_until(reader, needle, sink)
    return total


def _scan_until(reader, needle: bytes, sink) -> None:
    hold = b""
    keep = len(needle) - 1
    while True:
        chunk = reader.read(1024 * 1024)
        data = hold + chunk
        at = data.find(needle)
        if at >= 0:
            sink(data[:at])
            reader.push(data[at + len(needle) :])
            return
        if not chunk:
            raise StoreError("загрузка оборвалась")
        if len(data) > keep:
            sink(data[:-keep])
            hold = data[-keep:]
        else:
            hold = data


def _boundary_closed(reader) -> bool:
    marker = reader.read(2)
    if marker == b"--":
        reader.readline()
        return True
    if marker == b"\r\n":
        return False
    raise StoreError("это не файл")


class _ChunkReader:
    def __init__(self, stream, length: int) -> None:
        self.stream = stream
        self.left = length
        self.buf = bytearray()

    def push(self, data: bytes) -> None:
        if data:
            self.buf = bytearray(data) + self.buf

    def read(self, n: int) -> bytes:
        while len(self.buf) < n and self.left:
            chunk = self.stream.read(min(1024 * 1024, self.left))
            if not chunk:
                break
            self.left -= len(chunk)
            self.buf += chunk
        take = min(n, len(self.buf))
        out = bytes(self.buf[:take])
        del self.buf[:take]
        return out

    def drain(self) -> None:
        self.buf.clear()
        while self.left:
            chunk = self.stream.read(min(1024 * 1024, self.left))
            if not chunk:
                break
            self.left -= len(chunk)

    def readline(self, limit: int = 8192) -> bytes:
        while b"\n" not in self.buf and self.left and len(self.buf) < limit:
            chunk = self.stream.read(min(4096, self.left))
            if not chunk:
                break
            self.left -= len(chunk)
            self.buf += chunk
        if b"\n" in self.buf:
            at = self.buf.index(b"\n")
            if at + 1 > limit:
                raise StoreError("слишком большой запрос")
            line = bytes(self.buf[: at + 1])
            del self.buf[: at + 1]
            return line
        if len(self.buf) > limit:
            raise StoreError("слишком большой запрос")
        line = bytes(self.buf)
        self.buf.clear()
        return line


_LIST_CAP = 4000
_BLOCKED = ("/proc", "/sys", "/dev")


def _blocked(path: Path) -> bool:
    if os.name == "nt":
        text = str(path)
        return text.startswith("\\\\.\\") or text.startswith("//./")
    try:
        text = path.resolve().as_posix()
    except (OSError, RuntimeError, ValueError):
        return True
    return any(text == root or text.startswith(root + "/") for root in _BLOCKED)


def _resolve_local(path: str, missing: str) -> Path:
    if not isinstance(path, str) or not path.strip() or "\x00" in path:
        raise StoreError(missing)
    try:
        resolved = Path(path).expanduser().resolve(strict=True)
    except (OSError, RuntimeError, ValueError):
        raise StoreError(missing) from None
    if _blocked(resolved):
        raise StoreError("сюда заходить не нужно")
    return resolved


def local_places() -> list[dict]:
    rows = [{"key": "home", "path": str(Path.home())}]
    if os.name == "nt":
        for letter in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
            root = Path(f"{letter}:\\")
            if root.exists():
                rows.append({"key": "drive", "name": f"{letter}:", "path": str(root)})
        return rows
    for key, candidate in (("media", Path("/media")), ("media", Path("/run/media")), ("mnt", Path("/mnt"))):
        try:
            if candidate.is_dir() and os.access(candidate, os.R_OK | os.X_OK):
                rows.append({"key": key, "path": str(candidate)})
        except OSError:
            continue
    return rows


def _list_entry(child: Path) -> dict | None:
    name = child.name
    if not name or name.startswith(".") or name in {".", ".."} or "/" in name or "\\" in name:
        return None
    try:
        info = child.lstat()
    except OSError:
        return None
    if stat.S_ISLNK(info.st_mode):
        try:
            target = child.resolve(strict=True)
        except (OSError, RuntimeError, ValueError):
            return None
        if _blocked(target):
            return None
        if target.is_dir():
            return {"name": name, "dir": True, "path": str(child)}
        try:
            followed = target.stat()
        except OSError:
            return None
        if not stat.S_ISREG(followed.st_mode):
            return None
        return {"name": name, "dir": False, "size": followed.st_size, "path": str(child)}
    if stat.S_ISDIR(info.st_mode):
        return {"name": name, "dir": True, "path": str(child)}
    if stat.S_ISREG(info.st_mode):
        return {"name": name, "dir": False, "size": info.st_size, "path": str(child)}
    return None


def list_local_dir(path: str | None = None) -> dict:
    """Папка на этом компьютере. Скрытые имена и /proc, /sys, /dev не показываются."""
    if path is None or path == "":
        try:
            resolved = Path.home().resolve(strict=True)
        except (OSError, RuntimeError, ValueError):
            raise StoreError("папка не открылась") from None
    else:
        resolved = _resolve_local(path, "папка не открылась")
    if _blocked(resolved):
        raise StoreError("сюда заходить не нужно")
    if not resolved.is_dir():
        raise StoreError("это не папка")
    try:
        children = sorted(resolved.iterdir(), key=lambda item: item.name.casefold())
    except OSError:
        raise StoreError("папка не открылась") from None
    entries = []
    truncated = False
    for child in children:
        if len(entries) >= _LIST_CAP:
            truncated = True
            break
        row = _list_entry(child)
        if row:
            entries.append(row)
    entries.sort(key=lambda item: (not item["dir"], item["name"].casefold()))
    parent = None if resolved.parent == resolved else str(resolved.parent)
    if parent is not None and _blocked(Path(parent)):
        parent = None
    return {
        "path": str(resolved),
        "parent": parent,
        "places": local_places(),
        "entries": entries,
        "truncated": truncated,
    }


def open_local_file(path: str):
    """Обычный файл для отдачи на Proxmox. Каталог и устройство не открываются."""
    resolved = _resolve_local(path, "файл не открылся")
    shown = Path(path).name
    if not shown or shown in {".", ".."} or "/" in shown or "\\" in shown:
        raise StoreError("файл не открылся")
    try:
        info = resolved.stat()
    except OSError:
        raise StoreError("файл не открылся") from None
    if not stat.S_ISREG(info.st_mode):
        raise StoreError("это не файл")
    if info.st_size < 1 or info.st_size > _MAX_UPLOAD:
        raise StoreError("не тот размер файла")
    try:
        handle = open(resolved, "rb")
    except IsADirectoryError:
        raise StoreError("это не файл") from None
    except OSError:
        raise StoreError("файл не открылся") from None
    try:
        current = os.fstat(handle.fileno())
        if not stat.S_ISREG(current.st_mode):
            raise StoreError("это не файл")
        if current.st_size < 1 or current.st_size > _MAX_UPLOAD:
            raise StoreError("не тот размер файла")
    except Exception:
        handle.close()
        raise
    return handle, current.st_size, shown


def _desk(store: Store, body: dict) -> Desk:
    """Проверка связи до сохранения. Пустой секрет при правке берётся из файла."""
    conn_id = body.get("id")
    if conn_id and not body.get("secret"):
        saved = store.get(str(conn_id))
        body = dict(body)
        body["secret"] = saved["secret"]
        body.setdefault("scheme", saved.get("scheme") or "https")
    item = store_preview(body)
    return Desk(item)


def store_preview(body: dict) -> dict:
    from proxmox_desk.store import clean

    item = clean(body)
    if not item["secret"]:
        raise StoreError("нужен пароль" if item["auth"] == "password" else "нужен секрет токена")
    item["id"] = "probe"
    return item


def _loopback_host(host: str) -> bool:
    name = host.strip().lower()
    if name.startswith("["):
        end = name.find("]")
        return end > 0 and name[1:end] in ("::1", "0:0:0:0:0:0:0:1")
    if ":" in name:
        name = name.rsplit(":", 1)[0]
    return name in ("127.0.0.1", "localhost", "::1")


class _LocalServer(ThreadingHTTPServer):
    """HTTPServer без обратного DNS на старте: на macOS getfqdn(127.0.0.1) ждёт mDNS."""

    daemon_threads = True

    def server_bind(self) -> None:
        socketserver.TCPServer.server_bind(self)
        self.server_name = "localhost"
        self.server_port = self.server_address[1]


def make_server(store: Store | None = None, host: str = "127.0.0.1", port: int = 0) -> ThreadingHTTPServer:
    if host not in {"127.0.0.1", "localhost"}:
        raise ValueError("приложение слушает только этот компьютер")
    httpd = _LocalServer((host, port), DeskHandler)
    httpd.store = store or Store(vault=default_vault())
    httpd.desk_factory = None
    return httpd


def secrets_hint() -> str:
    return str(default_path())
