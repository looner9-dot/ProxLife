"""Корень файлов программы и системные папки для macOS, Windows и Linux."""

from __future__ import annotations

import os
import sys
from pathlib import Path

APP_NAME = "ProxLife"


def bundle_root() -> Path:
    if getattr(sys, "frozen", False):
        meipass = getattr(sys, "_MEIPASS", None)
        if meipass:
            return Path(meipass)
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent


def _system(platform: str | None) -> str:
    if platform is not None:
        return platform
    if sys.platform == "darwin":
        return "darwin"
    if sys.platform == "win32":
        return "nt"
    return os.name


def data_dir(platform: str | None = None, environ: dict | None = None, home: Path | None = None) -> Path:
    """Папка с подключениями, ключами API и журналом."""
    env = os.environ if environ is None else environ
    system = _system(platform)
    base = Path(home) if home is not None else Path.home()
    if system in ("win32", "nt"):
        root = env.get("APPDATA")
        if root:
            return Path(root) / "proxmox-desk"
        return base / "AppData" / "Roaming" / "proxmox-desk"
    if system == "darwin":
        return base / "Library" / "Application Support" / APP_NAME
    root = env.get("XDG_DATA_HOME") or str(base / ".local" / "share")
    return Path(root) / "proxmox-desk"


def cache_dir(platform: str | None = None, environ: dict | None = None, home: Path | None = None) -> Path:
    """Временные файлы: загрузки образов и кэш окна."""
    env = os.environ if environ is None else environ
    system = _system(platform)
    base = Path(home) if home is not None else Path.home()
    if system in ("win32", "nt"):
        root = env.get("LOCALAPPDATA") or env.get("APPDATA")
        if root:
            return Path(root) / APP_NAME / "Cache"
        return base / "AppData" / "Local" / APP_NAME / "Cache"
    if system == "darwin":
        return base / "Library" / "Caches" / APP_NAME
    root = env.get("XDG_CACHE_HOME") or str(base / ".cache")
    return Path(root) / "proxmox-desk"


def runtime_path() -> Path:
    """Файл с адресом и портом запущенного приложения. Читается CLI и MCP-сервером."""
    return data_dir() / "runtime.json"


def upload_dir() -> Path:
    return cache_dir() / "upload"
