"""Запуск приложения. --server — без окна для ИИ-агентов и отладки, --browser — в браузере."""

from __future__ import annotations

import os
import sys
import threading
import webbrowser
from pathlib import Path

from proxmox_desk import __version__
from proxmox_desk.runtime import clear_runtime, write_runtime
from proxmox_desk.web import make_server


def want_browser(
    argv: list[str] | None = None,
    platform: str | None = None,
    environ: dict | None = None,
) -> bool:
    args = sys.argv if argv is None else argv
    system = sys.platform if platform is None else platform
    env = os.environ if environ is None else environ
    if "--browser" in args:
        return True
    if system == "win32" or system == "darwin":
        return False
    return not env.get("DISPLAY")


def browser_should_wait_for_dialog(platform: str, stderr_is_tty: bool) -> bool:
    """Без консоли процесс нечем остановить, когда страница уже в браузере."""
    return platform == "win32" and not stderr_is_tty


def _flag_value(args: list[str], name: str) -> str:
    for index, item in enumerate(args):
        if item == name and index + 1 < len(args):
            return args[index + 1]
        if item.startswith(name + "="):
            return item.split("=", 1)[1]
    return ""


def _port(args: list[str]) -> int:
    raw = _flag_value(args, "--port") or os.environ.get("PROXLIFE_PORT") or ""
    if not raw:
        return 0
    try:
        value = int(raw)
    except ValueError:
        return 0
    return value if 0 <= value <= 65535 else 0


def main(argv: list[str] | None = None) -> None:
    args = list(sys.argv[1:] if argv is None else argv)
    if "--mcp" in args:
        # stdio MCP: stdout должен остаться чистым каналом JSON-RPC.
        from proxmox_desk.mcp_server import main as mcp_main

        mcp_main()
        return
    if "--version" in args or "-V" in args:
        print(f"ProxLife {__version__}")
        return
    _capture_windows_log()
    port = _port(args)
    if "--server" in args:
        _run_headless(port)
        return
    if not want_browser(args):
        try:
            from proxmox_desk.window import run

            run(port=port)
        except Exception as exc:
            print(f"окно не открылось ({exc}), открываю браузер", file=sys.stderr)
        else:
            return
    _run_browser(port)


def _run_headless(port: int) -> None:
    httpd = make_server(port=port)
    port = httpd.server_address[1]
    write_runtime(port)
    thread = threading.Thread(target=httpd.serve_forever, name="proxmox-desk", daemon=True)
    thread.start()
    print(f"Proxlife API слушает http://127.0.0.1:{port}/ (Ctrl+C — стоп)", flush=True)
    try:
        thread.join()
    except KeyboardInterrupt:
        print()
    finally:
        clear_runtime(port)
        httpd.shutdown()
        httpd.server_close()


def _run_browser(port: int) -> None:
    httpd = make_server(port=port)
    port = httpd.server_address[1]
    write_runtime(port)
    thread = threading.Thread(target=httpd.serve_forever, name="proxmox-desk", daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{port}/"
    print(f"Proxlife слушает {url}")
    webbrowser.open(url)
    try:
        if browser_should_wait_for_dialog(sys.platform, _stderr_is_tty()):
            _windows_hold_dialog()
        else:
            thread.join()
    except KeyboardInterrupt:
        print()
    finally:
        clear_runtime(port)
        httpd.shutdown()
        httpd.server_close()


def _stderr_is_tty() -> bool:
    err = sys.stderr
    if err is None:
        return False
    try:
        return bool(err.isatty())
    except Exception:
        return False


def _windows_hold_dialog() -> None:
    import ctypes

    user32 = ctypes.windll.user32
    user32.MessageBoxW.argtypes = [
        ctypes.c_void_p,
        ctypes.c_wchar_p,
        ctypes.c_wchar_p,
        ctypes.c_uint,
    ]
    user32.MessageBoxW.restype = ctypes.c_int
    user32.MessageBoxW(
        None,
        "Окно не открылось, Proxlife открыт в браузере.\nЗакройте это сообщение, когда закончите.",
        "Proxlife",
        0x00000040,
    )


def _capture_windows_log() -> None:
    if sys.platform != "win32":
        return
    err = sys.stderr
    if err is not None:
        try:
            if err.isatty():
                return
        except Exception:
            pass
    folder = Path(os.environ.get("APPDATA") or Path.home()) / "proxmox-desk"
    try:
        folder.mkdir(parents=True, exist_ok=True)
        handle = open(folder / "proxlife.log", "a", encoding="utf-8")
    except OSError:
        return
    sys.stdout = handle
    sys.stderr = handle


if __name__ == "__main__":
    main()
