"""Запуск окна. Без дисплея или с --browser открывается браузер."""

from __future__ import annotations

import os
import sys
import threading
import webbrowser
from pathlib import Path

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
    if system == "win32":
        return False
    return not env.get("DISPLAY")


def browser_should_wait_for_dialog(platform: str, stderr_is_tty: bool) -> bool:
    """Без консоли процесс иначе нечем остановить, когда страница уже в браузере."""
    return platform == "win32" and not stderr_is_tty


def main() -> None:
    _capture_windows_log()
    if not want_browser():
        try:
            from proxmox_desk.window import run

            run()
        except Exception as exc:
            print(f"окно не открылось ({exc}), открываю браузер", file=sys.stderr)
        else:
            return
    httpd = make_server()
    thread = threading.Thread(target=httpd.serve_forever, name="proxmox-desk", daemon=True)
    thread.start()
    port = httpd.server_address[1]
    url = f"http://127.0.0.1:{port}/"
    print(f"Proxlife слушает {url}")
    if "--browser" in sys.argv or sys.platform == "win32":
        webbrowser.open(url)
    try:
        if browser_should_wait_for_dialog(sys.platform, _stderr_is_tty()):
            _windows_hold_dialog()
        else:
            thread.join()
    except KeyboardInterrupt:
        print()
    finally:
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
