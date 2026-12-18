"""Файл запущенного экземпляра: порт, адрес и PID для CLI и MCP-сервера."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

from proxmox_desk import __version__
from proxmox_desk.paths import runtime_path


def write_runtime(port: int) -> Path:
    path = runtime_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    data = {
        "url": f"http://127.0.0.1:{int(port)}",
        "port": int(port),
        "pid": os.getpid(),
        "version": __version__,
        "started": int(time.time()),
    }
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path)
    return path


def clear_runtime(port: int | None = None) -> None:
    path = runtime_path()
    try:
        if port is not None:
            info = read_runtime()
            if info.get("port") != int(port):
                return
        path.unlink(missing_ok=True)
    except OSError:
        pass


def read_runtime() -> dict:
    path = runtime_path()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    if not isinstance(data, dict) or not data.get("port"):
        return {}
    return data
