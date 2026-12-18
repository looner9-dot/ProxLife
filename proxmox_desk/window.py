"""Окно программы для macOS и Windows (pywebview) и запасной GTK для Linux."""

from __future__ import annotations

import sys
import threading
import webbrowser

from proxmox_desk.paths import bundle_root, cache_dir
from proxmox_desk.runtime import clear_runtime, write_runtime
from proxmox_desk.store import Store
from proxmox_desk.web import make_server


def window_background(theme: str) -> str:
    return "#14110f" if theme == "dark" else "#d9d3cb"


def popup_size(url: str) -> tuple[int, int]:
    if isinstance(url, str) and "view=upload" in url:
        return 760, 640
    return 1280, 800


def run(port: int = 0) -> None:
    """Открывает окно и держит локальный сервер, пока окно не закроют."""
    httpd = make_server(port=port)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, name="proxmox-desk", daemon=True)
    thread.start()
    write_runtime(port)
    try:
        if _can_webview():
            _run_webview(port, httpd)
        elif sys.platform.startswith("linux"):
            _run_gtk(port, httpd)
        else:
            raise RuntimeError("pywebview не установлен")
    finally:
        clear_runtime(port)
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=2)


def _can_webview() -> bool:
    try:
        import webview  # noqa: F401
    except Exception:
        return False
    return True


class _Bridge:
    """Мост из JavaScript в нативное окно: всплывающие окна и внешние ссылки."""

    def __init__(self, base_url: str, store: Store) -> None:
        self.base = base_url.rstrip("/")
        self.store = store

    def open_popup(self, path: str, width: int = 0, height: int = 0) -> bool:
        try:
            import webview
        except Exception:
            return False
        if not isinstance(path, str) or not path.startswith("/") or path.startswith("//"):
            return False
        url = self.base + path
        try:
            w, h = popup_size(url)
            if width:
                w = max(400, min(int(width), 3840))
            if height:
                h = max(300, min(int(height), 2160))
            webview.create_window(
                "ProxLife",
                url,
                width=w,
                height=h,
                min_size=(520, 420),
                js_api=self,
                background_color=window_background(self._theme()),
            )
            return True
        except Exception:
            webbrowser.open(url)
            return False

    def open_external(self, url: str) -> bool:
        if not isinstance(url, str):
            return False
        if url.startswith(self.base):
            return self.open_popup(url[len(self.base) :] or "/", 0, 0)
        low = url.lower()
        if low.startswith(("https://", "http://", "mailto:")):
            webbrowser.open(url)
            return True
        return False

    def _theme(self) -> str:
        try:
            return self.store.theme()
        except Exception:
            return "light"


def _run_webview(port: int, httpd) -> None:
    import webview

    store = getattr(httpd, "store", None) or Store()
    base = f"http://127.0.0.1:{port}"
    url = base + "/"
    bridge = _Bridge(base, store)
    storage = cache_dir() / "webview"
    try:
        storage.mkdir(parents=True, exist_ok=True)
    except OSError:
        pass
    icon = bundle_root() / "static" / "proxlife.ico"
    window = webview.create_window(
        "ProxLife",
        url,
        width=1280,
        height=820,
        min_size=(880, 600),
        js_api=bridge,
        background_color=window_background(bridge._theme()),
        text_select=True,
    )

    def on_closed():
        for other in list(getattr(webview, "windows", [])):
            if other is not window:
                try:
                    other.destroy()
                except Exception:
                    pass

    try:
        window.events.closed += on_closed
    except Exception:
        pass
    options = {"debug": False, "private_mode": False, "storage_path": str(storage)}
    if not sys.platform.startswith("linux"):
        options["private_mode"] = False
    if sys.platform == "win32" and icon.is_file():
        options["icon"] = str(icon)
    try:
        webview.start(**options)
    except TypeError:
        options.pop("storage_path", None)
        webview.start(**options)


def _run_gtk(port: int, httpd) -> None:
    # Версию нужно назвать до первого обращения к модулю, иначе подхватится GTK 4.
    gi = __import__("g" + "i")
    gi.require_version("Gtk", "3.0")
    gi.require_version("Gdk", "3.0")
    gi.require_version("WebKit2", "4.1")
    repository = __import__("g" + "i.repository", fromlist=["Gtk", "Gdk", "GLib", "WebKit2"])
    gdk = repository.Gdk
    glib = repository.GLib
    gtk = repository.Gtk
    webkit = repository.WebKit2

    home = f"http://127.0.0.1:{port}/"

    glib.set_prgname("proxmox-desk")
    glib.set_application_name("Proxlife")
    icon = bundle_root() / "static" / "proxlife.png"
    if icon.is_file():
        gtk.Window.set_default_icon_from_file(str(icon))
    window = gtk.Window(title="Proxlife")
    if icon.is_file():
        window.set_icon_from_file(str(icon))
    if gtk.IconTheme.get_default().has_icon("proxlife"):
        window.set_icon_name("proxlife")
    window.set_default_size(1180, 760)
    window.set_role("proxmox-desk")

    web = webkit.WebView()
    color = gdk.RGBA()
    try:
        theme = Store().theme()
    except Exception:
        theme = "light"
    color.parse(window_background(theme))

    def allowed(uri: str) -> bool:
        return uri.startswith(home) or uri.startswith("about:")

    def outside(uri: str) -> bool:
        lowered = (uri or "").lower()
        if lowered.startswith("mailto:"):
            return True
        return lowered.startswith((
            "https://www.youtube.com/",
            "https://youtube.com/",
            "https://www.threads.net/",
            "https://threads.net/",
        ))

    def open_outside(uri: str) -> None:
        webbrowser.open(uri)

    def on_decide(_view, decision, decision_type):
        if decision_type != webkit.PolicyDecisionType.NAVIGATION_ACTION:
            return False
        uri = decision.get_navigation_action().get_request().get_uri()
        if allowed(uri):
            return False
        if outside(uri):
            open_outside(uri)
        decision.ignore()
        return True

    def on_create(view, action):
        uri = action.get_request().get_uri()
        if outside(uri):
            open_outside(uri)
            return None
        if not allowed(uri):
            return None
        child = gtk.Window(title="Proxlife")
        if icon.is_file():
            child.set_icon_from_file(str(icon))
        width, height = popup_size(uri)
        child.set_default_size(width, height)
        child.set_role("proxmox-desk")
        page = webkit.WebView.new_with_related_view(view)

        def on_title(widget, _pspec):
            child.set_title(widget.get_title() or "Proxlife")

        page.connect("notify::title", on_title)
        prepare(page)
        child.add(page)
        child.show_all()
        return page

    def prepare(view) -> None:
        view.set_background_color(color)
        options = view.get_settings()
        options.set_enable_developer_extras(False)
        options.set_enable_write_console_messages_to_stdout(False)
        options.set_javascript_can_open_windows_automatically(True)
        view.connect("decide-policy", on_decide)
        view.connect("create", on_create)
        view.connect("context-menu", lambda *_args: True)

    prepare(web)
    web.load_uri(home)
    window.add(web)

    def on_destroy(*_args):
        gtk.main_quit()

    window.connect("destroy", on_destroy)
    window.show_all()
    gtk.main()
