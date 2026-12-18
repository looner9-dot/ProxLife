"""Окно программы. GTK и WebKit."""

from __future__ import annotations

import threading

from proxmox_desk.paths import bundle_root
from proxmox_desk.store import Store
from proxmox_desk.web import make_server


def window_background(theme: str) -> str:
    return "#14110f" if theme == "dark" else "#d9d3cb"


def popup_size(url: str) -> tuple[int, int]:
    if isinstance(url, str) and "view=upload" in url:
        return 760, 640
    return 1280, 800


def run() -> None:
    _run_gtk()


def _run_gtk() -> None:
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

    httpd = make_server()
    thread = threading.Thread(target=httpd.serve_forever, name="proxmox-desk", daemon=True)
    thread.start()
    port = httpd.server_address[1]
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
        import webbrowser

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
        httpd.shutdown()
        httpd.server_close()
        gtk.main_quit()

    window.connect("destroy", on_destroy)
    window.show_all()
    gtk.main()
    thread.join(timeout=2)
