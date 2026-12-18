"""Подключения, которые пользователь добавил сам.

Секрет лежит в ~/.local/share/proxmox-desk/connections.json.
Права файла 600 там, где система их понимает.
В ответах интерфейса секрета нет.
"""

from __future__ import annotations

import json
import os
import re
import uuid
from pathlib import Path

KINDS = {"cluster", "node", "pbs"}
AUTHS = {"password", "token"}
_USER = re.compile(r"^[^@\s]+@[^@\s]+$")
_TOKEN = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$")
_NAME = re.compile(r"^[^\r\n]{1,80}$")


class StoreError(Exception):
    def __init__(self, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.status = status


def default_path(platform: str | None = None) -> Path:
    system = platform or os.name
    if system == "nt":
        root = os.environ.get("APPDATA") or str(Path.home() / "AppData" / "Roaming")
        return Path(root) / "proxmox-desk" / "connections.json"
    root = os.environ.get("XDG_DATA_HOME", str(Path.home() / ".local" / "share"))
    return Path(root) / "proxmox-desk" / "connections.json"


def split_endpoint(host: str, port: int | None, kind: str) -> tuple[str, str, int]:
    default = 8007 if kind == "pbs" else 8006
    scheme = "https"
    raw = (host or "").strip()
    if "://" in raw:
        scheme, raw = raw.split("://", 1)
        if scheme not in ("https", "http"):
            raise StoreError("нужен адрес http или https")
    raw = raw.split("/")[0].strip()
    if not raw:
        raise StoreError("нужен адрес")
    if raw.startswith("["):
        end = raw.find("]")
        if end < 0:
            raise StoreError("не тот IPv6")
        name = raw[1:end]
        rest = raw[end + 1 :]
        if rest.startswith(":") and rest[1:].isdigit():
            return scheme, name, _port(int(rest[1:]))
        return scheme, name, _port(port if port else default)
    if raw.count(":") == 1:
        name, maybe = raw.rsplit(":", 1)
        if maybe.isdigit():
            return scheme, name, _port(int(maybe))
    if not raw or any(ch.isspace() for ch in raw):
        raise StoreError("нужен адрес")
    return scheme, raw, _port(port if port else default)


def _port(value: int) -> int:
    if value < 1 or value > 65535:
        raise StoreError("порт от 1 до 65535")
    return value


def clean(body: dict, *, partial: bool = False) -> dict:
    if not isinstance(body, dict):
        raise StoreError("нужен объект")
    kind = body.get("kind") or ("cluster" if partial else None)
    if kind not in KINDS:
        raise StoreError("тип: кластер, сервер или backup")
    name = str(body.get("name") or "").strip()
    if not _NAME.fullmatch(name):
        raise StoreError("назовите подключение, без перевода строки, до 80 знаков")
    raw_host = str(body.get("host") or "")
    scheme, host, port = split_endpoint(raw_host, _optional_port(body.get("port")), kind)
    if body.get("scheme") in ("http", "https") and "://" not in raw_host:
        scheme = body["scheme"]
    auth = body.get("auth") or "password"
    if auth not in AUTHS:
        raise StoreError("вход паролем или токеном")
    user = str(body.get("user") or "").strip()
    if not _USER.fullmatch(user):
        raise StoreError("пользователь в виде root@pam или root@pbs")
    token_name = str(body.get("token_name") or "").strip()
    if auth == "token" and not _TOKEN.fullmatch(token_name):
        raise StoreError("нужно имя токена")
    secret = body.get("secret", "")
    if secret is None:
        secret = ""
    secret = str(secret).replace("\r", "").replace("\n", "")
    if len(secret) > 4096:
        raise StoreError("секрет слишком длинный")
    verify = bool(body.get("verify_tls"))
    item = {
        "name": name,
        "kind": kind,
        "scheme": scheme,
        "host": host,
        "port": port,
        "verify_tls": verify,
        "auth": auth,
        "user": user,
        "token_name": token_name if auth == "token" else "",
        "secret": secret,
    }
    return item


def _optional_port(value) -> int | None:
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        raise StoreError("порт от 1 до 65535") from None


def public(conn: dict) -> dict:
    shown = {key: value for key, value in conn.items() if key != "secret"}
    shown["has_secret"] = bool(conn.get("secret"))
    return shown


class Store:
    def __init__(self, path: Path | None = None) -> None:
        self.path = Path(path) if path else default_path()

    def list(self) -> list[dict]:
        return [public(item) for item in self._read().get("connections", [])]

    def get(self, conn_id: str) -> dict:
        for item in self._read().get("connections", []):
            if item.get("id") == conn_id:
                return item
        raise StoreError("нет такого подключения", 404)

    def create(self, body: dict) -> dict:
        item = clean(body)
        if not item["secret"]:
            raise StoreError("нужен пароль" if item["auth"] == "password" else "нужен секрет токена")
        item["id"] = str(uuid.uuid4())

        def add(data: dict) -> None:
            rows = data.setdefault("connections", [])
            if len(rows) >= 100:
                raise StoreError("уже сто подключений")
            rows.append(item)

        self._mutate(add)
        return public(item)

    def update(self, conn_id: str, body: dict) -> dict:
        current = self.get(conn_id)
        merged_body = {
            "name": body.get("name", current["name"]),
            "kind": body.get("kind", current["kind"]),
            "host": body.get("host", current["host"]),
            "port": body.get("port", current["port"]),
            "verify_tls": body.get("verify_tls", current.get("verify_tls")),
            "auth": body.get("auth", current.get("auth")),
            "user": body.get("user", current["user"]),
            "token_name": body.get("token_name", current.get("token_name")),
            "secret": body.get("secret", ""),
        }
        # Пустой адрес не затирает сохранённую схему, если её не прислали заново.
        if "://" not in str(merged_body["host"]) and "scheme" not in body:
            merged_body["host"] = f"{current.get('scheme') or 'https'}://{merged_body['host']}"
        item = clean(merged_body)
        if not item["secret"]:
            if item["auth"] != current.get("auth"):
                raise StoreError("для нового способа входа нужен секрет")
            item["secret"] = current["secret"]
        item["id"] = conn_id
        found = False

        def replace(data: dict) -> None:
            nonlocal found
            for index, row in enumerate(data.get("connections", [])):
                if row.get("id") == conn_id:
                    data["connections"][index] = item
                    found = True
                    return

        self._mutate(replace)
        if not found:
            raise StoreError("нет такого подключения", 404)
        return public(item)

    def move(self, conn_id: str, direction: str) -> list[dict]:
        if direction not in ("up", "down"):
            raise StoreError("вверх или вниз")
        found = False

        def swap(data: dict) -> None:
            nonlocal found
            rows = data.get("connections")
            if not isinstance(rows, list):
                return
            index = next((i for i, row in enumerate(rows) if isinstance(row, dict) and row.get("id") == conn_id), -1)
            if index < 0:
                return
            found = True
            target = index - 1 if direction == "up" else index + 1
            if target < 0 or target >= len(rows):
                return
            rows[index], rows[target] = rows[target], rows[index]

        self._mutate(swap)
        if not found:
            raise StoreError("нет такого подключения", 404)
        return self.list()

    def place(self, conn_id: str, index: object) -> list[dict]:
        if isinstance(index, bool) or not isinstance(index, int):
            raise StoreError("нужен номер места")
        found = False

        def reorder(data: dict) -> None:
            nonlocal found
            rows = data.get("connections")
            if not isinstance(rows, list):
                return
            current = next((i for i, row in enumerate(rows) if isinstance(row, dict) and row.get("id") == conn_id), -1)
            if current < 0:
                return
            found = True
            if current == index:
                return
            row = rows.pop(current)
            rows.insert(max(0, min(index, len(rows))), row)

        self._mutate(reorder)
        if not found:
            raise StoreError("нет такого подключения", 404)
        return self.list()

    def theme(self) -> str:
        value = self._read().get("theme")
        return value if value in ("light", "dark") else "light"

    def set_theme(self, value: str) -> str:
        if value not in ("light", "dark"):
            raise StoreError("тема светлая или тёмная")

        def change(data: dict) -> None:
            data["theme"] = value

        self._mutate(change)
        return value

    def lang(self) -> str:
        value = self._read().get("lang")
        return value if value in ("ru", "en", "uk") else "ru"

    def set_lang(self, value: str) -> str:
        if value not in ("ru", "en", "uk"):
            raise StoreError("язык: ru, en или uk")

        def change(data: dict) -> None:
            data["lang"] = value

        self._mutate(change)
        return value

    def delete(self, conn_id: str) -> None:
        found = False

        def remove(data: dict) -> None:
            nonlocal found
            rows = data.get("connections", [])
            kept = [row for row in rows if row.get("id") != conn_id]
            found = len(kept) != len(rows)
            data["connections"] = kept

        self._mutate(remove)
        if not found:
            raise StoreError("нет такого подключения", 404)

    def _read(self) -> dict:
        with self._lock() as held:
            return self._load(held)

    def _mutate(self, change) -> None:
        with self._lock() as held:
            data = self._load(held)
            change(data)
            self._write(data)

    def _lock(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.path.parent, 0o700)
        except OSError:
            pass
        handle = self.path.with_suffix(".lock").open("a+b")
        return _FileLock(handle)

    def _load(self, _held) -> dict:
        if not self.path.exists():
            return {"connections": []}
        raw = self.path.read_text(encoding="utf-8")
        if not raw.strip():
            return {"connections": []}
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            return {"connections": []}
        if not isinstance(data, dict):
            return {"connections": []}
        rows = data.get("connections")
        if not isinstance(rows, list):
            data["connections"] = []
        return data

    def _write(self, data: dict) -> None:
        tmp = self.path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.path)
        os.chmod(self.path, 0o600)


class _FileLock:
    """Эксклюзивная блокировка. На Windows fcntl нет, там msvcrt."""

    def __init__(self, handle) -> None:
        self.handle = handle

    def __enter__(self) -> "_FileLock":
        if os.name == "nt":
            import msvcrt
            import time

            self.handle.seek(0)
            if self.handle.read(1) == b"":
                self.handle.write(b"\0")
                self.handle.flush()
            self.handle.seek(0)
            while True:
                try:
                    msvcrt.locking(self.handle.fileno(), msvcrt.LK_LOCK, 1)
                    break
                except OSError:
                    time.sleep(0.05)
        else:
            import fcntl

            fcntl.flock(self.handle, fcntl.LOCK_EX)
        return self

    def __exit__(self, *_args) -> None:
        try:
            if os.name == "nt":
                import msvcrt

                self.handle.seek(0)
                msvcrt.locking(self.handle.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(self.handle, fcntl.LOCK_UN)
        except OSError:
            pass
        self.handle.close()
