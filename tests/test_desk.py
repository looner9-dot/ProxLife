"""Клиент, хранилище, разделение сервера и кластера, полный круг через HTTP."""

from __future__ import annotations

import json
import os
import ssl
import stat
import tempfile
import threading
import unittest
from io import BytesIO
from unittest import mock
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from proxmox_desk.client import Proxmox, ProxmoxError, clear_tickets, cluster_facts
from proxmox_desk.service import (
    Desk,
    _ProgressFile,
    merge_node_rrd,
    os_mark,
    shape_disks,
    shape_guest,
    shape_pve,
    shape_rrd,
    shape_volumes,
)
from proxmox_desk.__main__ import browser_should_wait_for_dialog, want_browser
from proxmox_desk.paths import bundle_root
from proxmox_desk.store import Store, StoreError, default_path
from proxmox_desk.web import (
    clear_upload,
    list_local_dir,
    make_server,
    note_upload,
    open_local_file,
    parse_upload,
    upload_progress,
)
from proxmox_desk.window import popup_size, window_background


def _response(status, payload, headers=None):
    body = json.dumps({"data": payload}).encode()
    header = {"Content-Type": "application/json"}
    if headers:
        header.update(headers)
    return status, header, body


class ApiBox(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def do_GET(self):
        self._take()

    def do_POST(self):
        self._take()

    def do_DELETE(self):
        self._take()

    def _take(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        hit = {
            "method": self.command,
            "path": self.path.split("?")[0],
            "query": self.path,
            "headers": {key.lower(): value for key, value in self.headers.items()},
            "body": raw.decode(),
        }
        self.server.hits.append(hit)
        status, header, body = self.server.reply(hit)
        self.send_response(status)
        for key, value in header.items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def serve(reply):
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), ApiBox)
    httpd.reply = reply
    httpd.hits = []
    httpd.quiet = True
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    return httpd, thread


def stop(httpd, thread):
    httpd.shutdown()
    httpd.server_close()
    thread.join(timeout=3)


def call(method, url, body=None):
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(url, data=data, method=method)
    if data is not None:
        request.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, json.loads(response.read().decode())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode())


class ClientTests(unittest.TestCase):
    def setUp(self):
        clear_tickets()

    def test_password_sends_cookie_and_csrf_then_retries_stale_ticket(self):
        gets = {"n": 0}

        def reply(hit):
            if hit["path"].endswith("/access/ticket"):
                self.assertIn("username=root%40pam", hit["body"])
                self.assertIn("password=secret", hit["body"])
                return _response(200, {"ticket": "PVE:fresh::sig", "CSRFPreventionToken": "csrf-1"})
            gets["n"] += 1
            cookie = hit["headers"].get("cookie", "")
            if "stale" in cookie or gets["n"] == 1 and "fresh" not in cookie:
                return _response(401, None, {})
            self.assertEqual(cookie, "PVEAuthCookie=PVE:fresh::sig")
            if hit["method"] == "POST":
                self.assertEqual(hit["headers"].get("csrfpreventiontoken"), "csrf-1")
                return _response(200, "UPID:pve:1:shutdown")
            return _response(200, {"version": "8.4.0", "release": "8.4"})

        httpd, thread = serve(reply)
        try:
            port = httpd.server_address[1]
            api = Proxmox(
                kind="cluster",
                host="127.0.0.1",
                port=port,
                user="root@pam",
                secret="secret",
                scheme="http",
            )
            api.ticket = "stale"
            api.csrf = "old"
            api._remembered = True
            api._save_ticket()
            version = api.get("/version")
            self.assertEqual(version["release"], "8.4")
            upid = api.post("/nodes/pve/qemu/100/status/shutdown", {})
            self.assertTrue(upid.startswith("UPID:"))
        finally:
            stop(httpd, thread)

    def test_token_header_differs_for_backup(self):
        seen = {}

        def urlopen(request, timeout=None, context=None):
            seen["header"] = request.get_header("Authorization")
            seen["context"] = context
            return FakeBody(b'{"data":{"version":"3.4"}}')

        api = Proxmox(
            kind="pbs",
            host="backup.local",
            port=8007,
            user="root@pbs",
            secret="tokensecret",
            auth="token",
            token_name="desk",
            verify=False,
            urlopen=urlopen,
        )
        self.assertEqual(api.get("/version")["version"], "3.4")
        self.assertEqual(seen["header"], "PBSAPIToken=root@pbs!desk=tokensecret")
        self.assertEqual(seen["context"].verify_mode, ssl.CERT_NONE)

    def test_get_can_keep_fields_beside_data(self):
        def urlopen(request, timeout=None, context=None):
            return FakeBody(b'{"data":[{"iface":"vmbr0"}],"changes":"pending"}')

        api = Proxmox(
            kind="node",
            host="pve.local",
            port=8006,
            user="root@pam",
            secret="x",
            auth="token",
            token_name="desk",
            verify=False,
            urlopen=urlopen,
        )
        self.assertEqual(api.get("/nodes/pve/network"), [{"iface": "vmbr0"}])
        full = api.get("/nodes/pve/network", envelope=True)
        self.assertEqual(full["changes"], "pending")
        self.assertEqual(full["data"][0]["iface"], "vmbr0")

    def test_verified_tls_keeps_checks(self):
        seen = {}

        def urlopen(request, timeout=None, context=None):
            seen["context"] = context
            raise ProxmoxError("stop", 500)

        api = Proxmox(
            kind="node",
            host="pve.local",
            port=8006,
            user="root@pam",
            secret="x",
            auth="token",
            token_name="desk",
            verify=True,
            urlopen=urlopen,
        )
        with self.assertRaises(ProxmoxError):
            api.get("/version")
        self.assertNotEqual(seen["context"].verify_mode, ssl.CERT_NONE)
        self.assertTrue(seen["context"].check_hostname)

    def test_upload_streams_the_file_without_buffering_it(self):
        seen = {}

        def reply(hit):
            if hit["path"].endswith("/access/ticket"):
                return _response(200, {"ticket": "PVE:t::s", "CSRFPreventionToken": "csrf-up"})
            seen["hit"] = hit
            self.assertIn("multipart/form-data", hit["headers"].get("content-type", ""))
            self.assertEqual(hit["headers"].get("csrfpreventiontoken"), "csrf-up")
            self.assertIn('name="content"', hit["body"])
            self.assertIn("\r\niso\r\n", hit["body"])
            self.assertIn('filename="debian.iso"', hit["body"])
            self.assertIn("hello-iso", hit["body"])
            self.assertTrue(hit["body"].rstrip().endswith("--"))
            return _response(200, "UPID:a:1:1:1:imgcopy::root@pam:")

        httpd, thread = serve(reply)
        try:
            api = Proxmox(
                kind="node",
                host="127.0.0.1",
                port=httpd.server_address[1],
                user="root@pam",
                secret="secret",
                scheme="http",
            )
            upid = api.post_upload(
                "/nodes/a/storage/local/upload",
                content="iso",
                filename="debian.iso",
                fileobj=BytesIO(b"hello-iso"),
                size=9,
            )
            self.assertEqual(upid, "UPID:a:1:1:1:imgcopy::root@pam:")
            self.assertEqual(seen["hit"]["path"], "/api2/json/nodes/a/storage/local/upload")
        finally:
            stop(httpd, thread)


class FakeBody:
    def __init__(self, raw):
        self.raw = raw

    def read(self):
        return self.raw


class ShapeTests(unittest.TestCase):
    def test_server_mode_hides_the_rest_of_the_cluster(self):
        status = [
            {"type": "cluster", "name": "home", "quorate": 1},
            {"type": "node", "name": "a", "local": 1, "online": 1, "ip": "10.0.0.1"},
            {"type": "node", "name": "b", "online": 1, "ip": "10.0.0.2"},
        ]
        resources = [
            {"type": "node", "node": "a", "status": "online", "cpu": 0.2, "maxcpu": 4, "mem": 10, "maxmem": 20},
            {"type": "node", "node": "b", "status": "online", "cpu": 0.9, "maxcpu": 8},
            {"type": "qemu", "vmid": 100, "name": "web", "node": "a", "status": "running", "disk": 5, "maxdisk": 50, "netin": 3, "diskread": 9},
            {"type": "qemu", "vmid": 200, "name": "db", "node": "b", "status": "running"},
            {"type": "storage", "storage": "local", "node": "a", "content": "backup,images", "plugintype": "dir"},
            {"type": "storage", "storage": "local", "node": "b", "content": "backup"},
        ]
        view = shape_pve("node", {"version": "8.4.1", "release": "8.4"}, status, resources, [{"node": "b", "type": "vzdump", "starttime": 5}])
        self.assertEqual([item["name"] for item in view["nodes"]], ["a"])
        self.assertEqual([item["vmid"] for item in view["guests"]], [100])
        self.assertEqual(view["guests"][0]["disk"], 5)
        self.assertEqual(view["guests"][0]["maxdisk"], 50)
        self.assertEqual(view["guests"][0]["netin"], 3)
        self.assertEqual(view["guests"][0]["diskread"], 9)
        self.assertEqual([item["node"] for item in view["storages"]], ["a"])
        self.assertEqual(view["tasks"], [])
        self.assertIn("только a", view["note"])
        whole = shape_pve("cluster", {}, status, resources, [])
        self.assertEqual(len(whole["guests"]), 2)
        self.assertTrue(whole["quorate"])
        self.assertEqual(cluster_facts(status)["local"], "a")

    def test_server_mode_refuses_the_other_node(self):
        class Api:
            def __init__(self):
                self.posts = []

            def get(self, path, query=None):
                if path == "/cluster/status":
                    return [
                        {"type": "node", "name": "a", "local": 1, "online": 1},
                        {"type": "node", "name": "b", "online": 1},
                    ]
                raise AssertionError(path)

            def post(self, path, form=None):
                self.posts.append((path, form))
                return "UPID:ok"

        api = Api()
        desk = Desk({"kind": "node"}, api=api)
        with self.assertRaises(ProxmoxError) as caught:
            desk.act({"op": "guest", "guest": "qemu", "node": "b", "vmid": 200, "action": "stop"})
        self.assertIn("только эту машину", str(caught.exception))
        self.assertEqual(api.posts, [])
        result = desk.act({"op": "guest", "guest": "qemu", "node": "a", "vmid": 100, "action": "shutdown"})
        self.assertEqual(result["upid"], "UPID:ok")
        self.assertEqual(api.posts[0][0], "/nodes/a/qemu/100/status/shutdown")

    def test_backup_verify_and_forget_are_not_ve_actions(self):
        class Api:
            def __init__(self):
                self.posts = []
                self.deletes = []

            def post(self, path, form=None):
                self.posts.append((path, form))
                return "UPID:verify"

            def delete(self, path, query=None):
                self.deletes.append((path, query))
                return None

            def get(self, path, query=None):
                raise AssertionError("VE status is not needed")

        api = Api()
        desk = Desk({"kind": "pbs"}, api=api)
        desk.act({"op": "verify", "store": "tank"})
        desk.act({"op": "forget", "store": "tank", "backup_type": "vm", "backup_id": "100", "backup_time": 50})
        self.assertEqual(api.posts, [("/admin/datastore/tank/verify", {})])
        self.assertEqual(api.deletes[0][1]["backup-id"], "100")
        with self.assertRaises(ProxmoxError):
            desk.act({"op": "guest", "guest": "qemu", "node": "a", "vmid": 100, "action": "start"})

    def test_charts_and_disks_keep_node_mode(self):
        points = shape_rrd([
            {"time": 10, "cpu": 0.5, "iowait": 0.1, "loadavg": "1.5", "memused": 100, "memtotal": 400, "netin": 8, "rootused": 5, "roottotal": 10},
            {"time": 4, "cpu": None, "mem": 3, "maxmem": 6, "diskread": 9, "diskwrite": 1},
        ])
        self.assertEqual([item["time"] for item in points], [4, 10])
        self.assertEqual(points[1]["cpu"], 0.5)
        self.assertEqual(points[1]["mem"], 100)
        self.assertEqual(points[0]["diskread"], 9)
        disks = shape_disks([
            {"devpath": "/dev/sda", "vendor": "Samsung", "model": "SSD", "serial": "ABC", "type": "ssd", "size": 1000, "used": "LVM", "health": "PASSED", "wearout": 98, "gpt": 1},
        ])
        self.assertEqual(disks[0]["dev"], "/dev/sda")
        self.assertEqual(disks[0]["model"], "Samsung SSD")
        self.assertEqual(disks[0]["wearout"], 98)
        volumes = shape_volumes([{"name": "rpool", "size": 100, "alloc": 40, "free": 60, "health": "ONLINE"}], [], [])
        self.assertEqual(volumes[0]["used"], 40)
        guest = shape_guest("qemu", "a", {"cpu": 0.2, "cpus": 2, "mem": 10, "maxmem": 20}, {
            "scsi0": "local-lvm:vm-100-disk-0,size=32G,ssd=1",
            "ide2": "none,media=cdrom",
            "net0": "virtio=AA:BB:CC:DD:EE:FF,bridge=vmbr0",
        })
        scsi = next(item for item in guest["disks"] if item["bus"] == "scsi0")
        self.assertEqual(scsi["storage"], "local-lvm")
        self.assertEqual(scsi["size"], "32G")
        self.assertEqual(next(item for item in guest["disks"] if item["bus"] == "ide2")["media"], "cdrom")
        self.assertEqual(guest["nets"][0]["bridge"], "vmbr0")
        self.assertEqual(guest["addresses"], [])
        self.assertEqual(guest["snapshots"], [])

        class Api:
            def get(self, path, query=None):
                if path == "/cluster/status":
                    return [
                        {"type": "node", "name": "a", "local": 1, "online": 1},
                        {"type": "node", "name": "b", "online": 1},
                    ]
                if path == "/nodes/a/rrddata":
                    self.frame = query["timeframe"]
                    self.cf = (query or {}).get("cf")
                    return [{"time": 10, "cpu": 0.25, "memused": 1, "memtotal": 4}]
                if path == "/nodes/a/qemu/100/rrddata":
                    return [{"time": 10, "cpu": 0.4, "diskread": 12}]
                raise AssertionError(path)

        api = Api()
        desk = Desk({"kind": "node"}, api=api)
        series = desk.series("node", "a", None, "day")
        self.assertEqual(api.frame, "day")
        self.assertEqual(api.cf, "AVERAGE")
        self.assertEqual(series["points"][0]["cpu"], 0.25)
        self.assertEqual(desk.series("qemu", "a", 100, "hour")["points"][0]["diskread"], 12)
        with self.assertRaises(ProxmoxError) as caught:
            desk.series("node", "b", None, "hour")
        self.assertIn("только эту машину", str(caught.exception))
        with self.assertRaises(ProxmoxError):
            desk.series("node", "a", None, "decade")


class StoreTests(unittest.TestCase):
    def test_secret_stays_out_of_the_list_and_file_is_private(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Store(Path(tmp) / "connections.json")
            created = store.create(
                {
                    "name": "Дом",
                    "kind": "cluster",
                    "host": "https://10.0.0.5:8006/api",
                    "auth": "password",
                    "user": "root@pam",
                    "secret": "super-secret",
                }
            )
            self.assertNotIn("secret", created)
            self.assertTrue(created["has_secret"])
            self.assertEqual(created["host"], "10.0.0.5")
            self.assertEqual(created["port"], 8006)
            mode = stat.S_IMODE(os.stat(store.path).st_mode)
            if os.name != "nt":
                self.assertEqual(mode, 0o600)
            updated = store.update(created["id"], {"name": "Дом 2", "secret": ""})
            self.assertEqual(updated["name"], "Дом 2")
            self.assertEqual(store.get(created["id"])["secret"], "super-secret")
            raw = store.path.read_text(encoding="utf-8")
            self.assertNotIn("super-secret", json.dumps(store.list()))
            self.assertIn("super-secret", raw)
            with self.assertRaises(StoreError):
                store.create({"name": "x", "kind": "nope", "host": "a", "user": "root@pam", "secret": "z"})
            self.assertEqual(store.theme(), "light")
            self.assertEqual(store.set_theme("dark"), "dark")
            self.assertEqual(store.theme(), "dark")
            self.assertEqual(store.lang(), "ru")
            self.assertEqual(store.set_lang("uk"), "uk")
            self.assertEqual(store.lang(), "uk")
            self.assertEqual(store.get(created["id"])["secret"], "super-secret")
            with self.assertRaises(StoreError):
                store.set_theme("blue")
            with self.assertRaises(StoreError):
                store.set_lang("de")

    def test_move_reorders_and_keeps_the_secret(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Store(Path(tmp) / "connections.json")
            body = {
                "kind": "node",
                "host": "10.0.0.8",
                "auth": "password",
                "user": "root@pam",
                "secret": "aaa",
            }
            first = store.create({**body, "name": "Альфа"})
            second = store.create({**body, "name": "Бета", "host": "10.0.0.9", "secret": "bbb"})
            moved = store.move(second["id"], "up")
            self.assertEqual([row["name"] for row in moved], ["Бета", "Альфа"])
            self.assertNotIn("secret", moved[0])
            self.assertEqual(store.get(first["id"])["secret"], "aaa")
            self.assertEqual(store.get(second["id"])["secret"], "bbb")
            parked = store.move(second["id"], "up")
            self.assertEqual([row["id"] for row in parked], [second["id"], first["id"]])
            down = store.move(second["id"], "down")
            self.assertEqual([row["name"] for row in down], ["Альфа", "Бета"])
            with self.assertRaises(StoreError):
                store.move(first["id"], "sideways")
            with self.assertRaises(StoreError) as caught:
                store.move("missing", "down")
            self.assertEqual(caught.exception.status, 404)

    def test_place_moves_to_an_index_and_keeps_the_secret(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Store(Path(tmp) / "connections.json")
            body = {
                "kind": "node",
                "host": "10.0.0.8",
                "auth": "password",
                "user": "root@pam",
                "secret": "aaa",
            }
            first = store.create({**body, "name": "Альфа"})
            second = store.create({**body, "name": "Бета", "host": "10.0.0.9", "secret": "bbb"})
            third = store.create({**body, "name": "Гамма", "host": "10.0.0.10", "secret": "ccc"})
            placed = store.place(third["id"], 0)
            self.assertEqual([row["name"] for row in placed], ["Гамма", "Альфа", "Бета"])
            self.assertNotIn("secret", placed[0])
            self.assertEqual(store.get(third["id"])["secret"], "ccc")
            self.assertEqual(store.get(first["id"])["secret"], "aaa")
            same = store.place(third["id"], 0)
            self.assertEqual([row["id"] for row in same], [third["id"], first["id"], second["id"]])
            end = store.place(third["id"], 99)
            self.assertEqual([row["name"] for row in end], ["Альфа", "Бета", "Гамма"])
            start = store.place(third["id"], -4)
            self.assertEqual([row["name"] for row in start], ["Гамма", "Альфа", "Бета"])
            with self.assertRaises(StoreError):
                store.place(first["id"], True)
            with self.assertRaises(StoreError):
                store.place(first["id"], "0")
            with self.assertRaises(StoreError) as caught:
                store.place("missing", 0)
            self.assertEqual(caught.exception.status, 404)


class FlowTests(unittest.TestCase):
    def setUp(self):
        clear_tickets()

    def test_button_path_talks_to_the_added_server_only(self):
        def reply(hit):
            if hit["path"].endswith("/access/ticket"):
                return _response(200, {"ticket": "PVE:ok::1", "CSRFPreventionToken": "csrf"})
            if hit["path"].endswith("/version"):
                self.assertEqual(hit["headers"].get("cookie"), "PVEAuthCookie=PVE:ok::1")
                return _response(200, {"version": "8.4.1", "release": "8.4"})
            if hit["path"].endswith("/cluster/status"):
                return _response(200, [
                    {"type": "cluster", "name": "lab", "quorate": 1},
                    {"type": "node", "name": "pve", "local": 1, "online": 1, "ip": "10.1.1.1"},
                    {"type": "node", "name": "other", "online": 1, "ip": "10.1.1.2"},
                ])
            if hit["path"].endswith("/cluster/resources"):
                return _response(200, [
                    {"type": "node", "node": "pve", "status": "online", "cpu": 0.1, "maxcpu": 2, "mem": 1, "maxmem": 4},
                    {"type": "qemu", "vmid": 100, "name": "wiki", "node": "pve", "status": "running", "maxcpu": 2},
                    {"type": "lxc", "vmid": 101, "name": "mail", "node": "other", "status": "stopped"},
                ])
            if hit["path"].endswith("/cluster/tasks"):
                return _response(200, [])
            if hit["path"].endswith("/qemu/100/status/shutdown"):
                self.assertEqual(hit["headers"].get("csrfpreventiontoken"), "csrf")
                return _response(200, "UPID:pve:0001:shutdown")
            return _response(500, None)

        pve, pve_thread = serve(reply)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        app = make_server(Store(Path(tmp.name) / "connections.json"))
        app.quiet = True
        app_thread = threading.Thread(target=app.serve_forever, daemon=True)
        app_thread.start()
        self.addCleanup(lambda: stop(app, app_thread))
        self.addCleanup(lambda: stop(pve, pve_thread))
        base = f"http://127.0.0.1:{app.server_address[1]}"
        page_status, page = urllib.request.urlopen(base + "/", timeout=5).status, urllib.request.urlopen(base + "/", timeout=5).read().decode()
        self.assertEqual(page_status, 200)
        self.assertIn("Кластер VE", page)
        self.assertIn("Сервер VE", page)
        self.assertIn("Proxmox Backup Server", page)
        self.assertIn("Тёмная тема", page)
        self.assertIn("Править", page)
        self.assertIn("Переместить", page)
        self.assertIn("vm-board", page)
        self.assertIn("pencil", page)
        self.assertNotIn("nudge", page)
        self.assertIn("Графики и диски", page)
        self.assertIn("Сеть узла", page)
        self.assertIn("Новая сеть", page)
        self.assertIn("Сети для машин", page)
        self.assertIn("Только этот компьютер", page)
        self.assertIn("Между машинами", page)
        self.assertIn("Shell", page)
        self.assertIn("Мигрировать", page)
        self.assertIn("Восстановить", page)
        self.assertIn("os-mark", page)
        self.assertIn("Узлы кластера", page)
        self.assertIn("Расписание копий", page)
        self.assertIn("Изменить машину", page)
        self.assertIn("task-log", page)
        self.assertIn("Копировать", page)
        self.assertIn('"LA"', page)
        self.assertIn("Виртуальная машина", page)
        self.assertIn('data-theme="light"', page)
        status, created = call("POST", base + "/api/connections", {
            "name": "Лаба",
            "kind": "node",
            "host": "127.0.0.1",
            "port": pve.server_address[1],
            "scheme": "http",
            "verify_tls": False,
            "auth": "password",
            "user": "root@pam",
            "secret": "pw",
        })
        self.assertEqual(status, 200, created)
        self.assertNotIn("secret", created)
        status, parked = call("POST", base + "/api/connections/" + created["id"] + "/move", {"index": 0})
        self.assertEqual(status, 200, parked)
        self.assertEqual(parked["connections"][0]["id"], created["id"])
        self.assertNotIn("secret", parked["connections"][0])
        status, rejected = call("POST", base + "/api/connections/" + created["id"] + "/move", {"index": True})
        self.assertEqual(status, 400, rejected)
        listed = urllib.request.urlopen(base + "/api/connections", timeout=5).read().decode()
        self.assertNotIn("pw", listed)
        status, view = call("GET", base + "/api/connections/" + created["id"] + "/overview")
        self.assertEqual(status, 200, view)
        self.assertEqual([item["vmid"] for item in view["guests"]], [100])
        self.assertIn("только pve", view["note"])
        status, acted = call("POST", base + "/api/connections/" + created["id"] + "/act", {
            "op": "guest",
            "guest": "qemu",
            "node": "pve",
            "vmid": 100,
            "action": "shutdown",
        })
        self.assertEqual(status, 200, acted)
        self.assertEqual(acted["upid"], "UPID:pve:0001:shutdown")
        status, denied = call("POST", base + "/api/connections/" + created["id"] + "/act", {
            "op": "guest",
            "guest": "qemu",
            "node": "other",
            "vmid": 101,
            "action": "start",
        })
        self.assertEqual(status, 400)
        self.assertIn("только эту машину", denied["error"])

    def test_open_card_reads_charts_and_disks(self):
        def reply(hit):
            path = hit["path"]
            if path.endswith("/access/ticket"):
                return _response(200, {"ticket": "PVE:ok::1", "CSRFPreventionToken": "csrf"})
            if path.endswith("/version"):
                return _response(200, {"version": "8.4.1", "release": "8.4"})
            if path.endswith("/cluster/status"):
                return _response(200, [
                    {"type": "node", "name": "pve", "local": 1, "online": 1},
                    {"type": "node", "name": "other", "online": 1},
                ])
            if path.endswith("/nodes/pve/rrddata"):
                self.assertIn("timeframe=day", hit["query"])
                self.assertIn("cf=AVERAGE", hit["query"])
                return _response(200, [{"time": 10, "cpu": 0.25, "memused": 1, "memtotal": 4, "netin": 8, "netout": 2}])
            if path.endswith("/nodes/pve/status"):
                return _response(200, {
                    "cpu": 0.2,
                    "cpuinfo": {"model": "Test CPU", "cpus": 2},
                    "memory": {"used": 1, "total": 4},
                    "rootfs": {"used": 2, "total": 8},
                    "loadavg": ["0.10", "0.20", "0.30"],
                    "uptime": 50,
                    "kversion": "Linux test",
                })
            if path.endswith("/nodes/pve/disks/list"):
                return _response(200, [{
                    "devpath": "/dev/sda", "model": "Foo", "type": "ssd", "size": 100,
                    "health": "PASSED", "wearout": 90, "used": "LVM",
                }])
            if path.endswith("/nodes/pve/disks/zfs"):
                return _response(200, [{"name": "rpool", "size": 100, "alloc": 40, "free": 60, "health": "ONLINE"}])
            if "/disks/lvm" in path:
                return _response(200, [])
            if path.endswith("/nodes/pve/storage"):
                return _response(200, [{"storage": "local", "type": "dir", "content": "backup", "used": 10, "total": 20, "avail": 10}])
            if path.endswith("/qemu/100/status/current"):
                return _response(200, {
                    "status": "running", "vmid": 100, "name": "wiki", "cpu": 0.5, "cpus": 2,
                    "mem": 100, "maxmem": 200, "uptime": 5, "diskread": 3, "diskwrite": 4,
                })
            if path.endswith("/qemu/100/config"):
                return _response(200, {
                    "scsi0": "local-lvm:vm-100-disk-0,size=32G",
                    "net0": "virtio=AA:BB:CC:DD:EE:FF,bridge=vmbr0",
                    "ostype": "l26",
                })
            if path.endswith("/qemu/100/rrddata"):
                return _response(200, [{"time": 12, "cpu": 0.4, "mem": 100, "maxmem": 200, "diskread": 7, "diskwrite": 1}])
            return _response(500, {"message": path})

        pve, pve_thread = serve(reply)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        app = make_server(Store(Path(tmp.name) / "connections.json"))
        app.quiet = True
        app_thread = threading.Thread(target=app.serve_forever, daemon=True)
        app_thread.start()
        self.addCleanup(lambda: stop(app, app_thread))
        self.addCleanup(lambda: stop(pve, pve_thread))
        base = f"http://127.0.0.1:{app.server_address[1]}"
        status, created = call("POST", base + "/api/connections", {
            "name": "Лаба",
            "kind": "node",
            "host": "127.0.0.1",
            "port": pve.server_address[1],
            "scheme": "http",
            "auth": "password",
            "user": "root@pam",
            "secret": "pw",
        })
        self.assertEqual(status, 200, created)
        root = base + "/api/connections/" + created["id"]
        status, node = call("GET", root + "/node?name=pve")
        self.assertEqual(status, 200, node)
        self.assertEqual(node["status"]["model"], "Test CPU")
        self.assertEqual(node["disks"][0]["dev"], "/dev/sda")
        self.assertEqual(node["volumes"][0]["name"], "rpool")
        self.assertEqual(node["storages"][0]["storage"], "local")
        status, series = call("GET", root + "/series?scope=node&node=pve&timeframe=day")
        self.assertEqual(status, 200, series)
        self.assertEqual(series["points"][0]["cpu"], 0.25)
        status, guest = call("GET", root + "/guest?node=pve&guest=qemu&vmid=100")
        self.assertEqual(status, 200, guest)
        self.assertEqual(guest["disks"][0]["size"], "32G")
        self.assertEqual(guest["nets"][0]["bridge"], "vmbr0")
        self.assertEqual(guest["ostype"], "l26")
        self.assertEqual(guest["snapshots"], [])
        self.assertTrue(guest["snap_error"])
        status, denied = call("GET", root + "/node?name=other")
        self.assertEqual(status, 400)
        self.assertIn("только эту машину", denied["error"])
        status, theme = call("PUT", base + "/api/theme", {"theme": "dark"})
        self.assertEqual(theme["theme"], "dark")
        page = urllib.request.urlopen(base + "/", timeout=5).read().decode()
        self.assertIn('data-theme="dark"', page)


class ConsoleTests(unittest.TestCase):
    def _desk(self):
        class Api:
            base = "https://pve.local:8006"

            def __init__(self):
                self.posts = []
                self.deletes = []
                self.gets = []

            def get(self, path, query=None):
                self.gets.append((path, query))
                if path == "/cluster/status":
                    return [
                        {"type": "node", "name": "a", "local": 1, "online": 1},
                        {"type": "node", "name": "b", "online": 1},
                    ]
                if path == "/nodes/a/tasks":
                    return [{
                        "node": "a", "type": "qmstart", "starttime": 10, "endtime": 12,
                        "status": "OK", "user": "root@pam", "upid": "UPID:a:1", "id": "100",
                    }]
                if path.endswith("/vncwebsocket"):
                    return {"port": (query or {}).get("port")}
                raise AssertionError(path)

            def post(self, path, form=None, headers=None):
                self.posts.append((path, form, headers))
                if path.endswith("/vncproxy"):
                    return {"port": 5900, "ticket": "TICKET", "user": "root@pam"}
                if path.endswith("/termproxy"):
                    return {"port": 5901, "ticket": "TERM", "user": "root@pam"}
                return "UPID:snap"

            def delete(self, path, query=None):
                self.deletes.append(path)
                return "UPID:del"

        api = Api()
        return Desk({"kind": "node"}, api=api), api

    def test_snapshot_create_rollback_delete_and_bad_name(self):
        desk, api = self._desk()
        with self.assertRaises(ProxmoxError):
            desk.act({"op": "snapshot", "action": "create", "guest": "qemu", "node": "b", "vmid": 100, "name": "Before"})
        self.assertEqual(api.posts, [])
        with self.assertRaises(ProxmoxError):
            desk.act({"op": "snapshot", "action": "create", "guest": "qemu", "node": "a", "vmid": 100, "name": "1bad"})
        made = desk.act({
            "op": "snapshot", "action": "create", "guest": "qemu", "node": "a", "vmid": 100,
            "name": "Before_1", "description": "перед\nправкой", "ram": True,
        })
        self.assertEqual(made["upid"], "UPID:snap")
        path, form, headers = api.posts[0]
        self.assertEqual(path, "/nodes/a/qemu/100/snapshot")
        self.assertEqual(form["snapname"], "Before_1")
        self.assertEqual(form["description"], "перед правкой")
        self.assertEqual(form["vmstate"], "1")
        self.assertIsNone(headers)
        rolled = desk.act({"op": "snapshot", "action": "rollback", "guest": "qemu", "node": "a", "vmid": 100, "name": "Before_1"})
        self.assertEqual(rolled["upid"], "UPID:snap")
        self.assertEqual(api.posts[1][0], "/nodes/a/qemu/100/snapshot/Before_1/rollback")
        deleted = desk.act({"op": "snapshot", "action": "delete", "guest": "lxc", "node": "a", "vmid": 101, "name": "Before_1"})
        self.assertEqual(deleted["upid"], "UPID:del")
        self.assertEqual(api.deletes, ["/nodes/a/lxc/101/snapshot/Before_1"])

    def test_console_qemu_vnc_and_lxc_term_and_tasks(self):
        desk, api = self._desk()
        qemu = desk.console("a", "qemu", 100)
        self.assertEqual(qemu["mode"], "vnc")
        self.assertEqual(qemu["ticket"], "TICKET")
        self.assertEqual(api.posts[0][0], "/nodes/a/qemu/100/vncproxy")
        self.assertEqual(api.posts[0][1], {"websocket": "1"})
        self.assertIsNone(api.posts[0][2])
        lxc = desk.console("a", "lxc", 101)
        self.assertEqual(lxc["mode"], "xterm")
        self.assertEqual(api.posts[1][0], "/nodes/a/lxc/101/termproxy")
        referer = api.posts[1][2]["Referer"]
        self.assertIn("xtermjs=1", referer)
        self.assertIn("vmid=101", referer)
        self.assertIn("node=a", referer)
        with self.assertRaises(ProxmoxError):
            desk.console("b", "qemu", 200)
        self.assertTrue(any(path.endswith("/vncwebsocket") for path, _query in api.gets))
        tasks = desk.guest_tasks("a", 100)
        self.assertEqual(tasks["tasks"][0]["type"], "qmstart")
        self.assertEqual(api.gets[-1][1]["vmid"], "100")
        self.assertEqual(api.gets[-1][1]["limit"], "40")

    def test_node_shell_uses_termproxy_without_a_guest(self):
        from proxmox_desk.console_proxy import upstream_path

        desk, api = self._desk()
        with self.assertRaises(ProxmoxError):
            desk.console("b", "shell", None)
        self.assertEqual(api.posts, [])
        shell = desk.console("a", "shell", None)
        self.assertEqual(shell["mode"], "xterm")
        self.assertEqual(shell["guest"], "shell")
        self.assertEqual(shell["vmid"], 0)
        self.assertEqual(shell["ticket"], "TERM")
        path, form, headers = api.posts[0]
        self.assertEqual(path, "/nodes/a/termproxy")
        self.assertEqual(form, {"cmd": "login"})
        self.assertIn("console=shell", headers["Referer"])
        self.assertIn("xtermjs=1", headers["Referer"])
        self.assertIn("node=a", headers["Referer"])
        self.assertIn("cmd=login", headers["Referer"])
        preflight = [item for item, _query in api.gets if str(item).endswith("/vncwebsocket")]
        self.assertEqual(preflight, ["/nodes/a/vncwebsocket"])
        self.assertEqual(
            upstream_path({"node": "home-04", "guest": "shell", "port": 5901, "ticket": "A B"}),
            "/api2/json/nodes/home-04/vncwebsocket?port=5901&vncticket=A%20B",
        )
        self.assertEqual(
            upstream_path({"node": "a", "guest": "qemu", "vmid": 100, "port": 5900, "ticket": "T"}),
            "/api2/json/nodes/a/qemu/100/vncwebsocket?port=5900&vncticket=T",
        )

    def test_create_vm_and_edit_guest_config(self):
        class Api:
            def __init__(self):
                self.posts = []
                self.puts = []

            def get(self, path, query=None):
                if path == "/cluster/status":
                    return [{"type": "node", "name": "a", "local": 1, "online": 1}]
                if path == "/cluster/nextid":
                    return "120"
                if path == "/nodes/a/storage":
                    return [
                        {"storage": "local-lvm", "content": "images,rootdir", "type": "lvmthin", "active": 1},
                        {"storage": "network-backup", "content": "backup", "type": "pbs", "active": 1},
                        {"storage": "local", "content": "iso,images", "type": "dir", "active": 1},
                        {"storage": "off", "content": "images", "type": "dir", "active": 0},
                    ]
                raise AssertionError(path)

            def post(self, path, form=None, headers=None):
                self.posts.append((path, form))
                return "UPID:create"

            def put(self, path, form=None, headers=None):
                self.puts.append((path, form))
                return None

        api = Api()
        desk = Desk({"kind": "node"}, api=api)
        self.assertEqual(desk.next_vmid()["vmid"], 120)
        with self.assertRaises(ProxmoxError):
            desk.act({
                "op": "create-vm", "node": "a", "vmid": 120, "name": "bad name",
                "cores": 2, "memory": 2048, "disk": 32, "storage": "local-lvm",
            })
        with self.assertRaises(ProxmoxError):
            desk.act({
                "op": "create-vm", "node": "a", "vmid": 120, "name": "lab",
                "cores": 2, "memory": 2048, "disk": 32, "storage": "network-backup",
            })
        with self.assertRaises(ProxmoxError):
            desk.act({
                "op": "create-vm", "node": "a", "vmid": 120, "name": "lab",
                "cores": 2, "memory": 2048, "disk": 32, "storage": "off",
            })
        self.assertEqual(api.posts, [])
        made = desk.act({
            "op": "create-vm", "node": "a", "vmid": 120, "name": "lab",
            "cores": 2, "memory": 2048, "disk": 32, "storage": "local-lvm", "bridge": "vmbr0",
        })
        self.assertEqual(made["upid"], "UPID:create")
        self.assertEqual(api.posts[0][0], "/nodes/a/qemu")
        form = api.posts[0][1]
        self.assertEqual(form["name"], "lab")
        self.assertEqual(form["scsi0"], "local-lvm:32")
        self.assertEqual(form["net0"], "virtio,bridge=vmbr0")
        self.assertEqual(form["memory"], "2048")
        self.assertEqual(form["boot"], "order=scsi0")
        self.assertEqual(form["ostype"], "l26")
        self.assertEqual(form["agent"], "1")
        self.assertEqual(form["sockets"], "1")
        self.assertNotIn("start", form)
        self.assertEqual(
            set(form),
            {"vmid", "name", "memory", "cores", "sockets", "ostype", "scsihw", "scsi0", "net0", "boot", "agent"},
        )
        desk.act({
            "op": "create-vm", "node": "a", "vmid": 121, "name": "files",
            "cores": 1, "memory": 512, "disk": 8, "storage": "local",
        })
        self.assertEqual(api.posts[1][1]["scsi0"], "local:8,format=qcow2")
        edited = desk.act({
            "op": "config", "guest": "qemu", "node": "a", "vmid": 100,
            "name": "Wiki", "cores": 4, "memory": 4096, "onboot": True,
            "tags": "web, home", "description": "заметка\nвторая",
        })
        self.assertTrue(edited["ok"])
        self.assertNotIn("upid", edited)
        self.assertEqual(api.puts[0][0], "/nodes/a/qemu/100/config")
        put = api.puts[0][1]
        self.assertEqual(put["name"], "Wiki")
        self.assertEqual(put["cores"], "4")
        self.assertEqual(put["memory"], "4096")
        self.assertEqual(put["onboot"], "1")
        self.assertEqual(put["tags"], "web;home")
        self.assertEqual(put["description"], "заметка\nвторая")
        desk.act({
            "op": "config", "guest": "qemu", "node": "a", "vmid": 100,
            "description": "", "tags": "",
        })
        self.assertEqual(api.puts[1][1]["delete"], "description,tags")
        self.assertNotIn("description", api.puts[1][1])
        desk.act({
            "op": "config", "guest": "lxc", "node": "a", "vmid": 101,
            "name": "mail", "onboot": False,
        })
        self.assertEqual(api.puts[2][0], "/nodes/a/lxc/101/config")
        self.assertEqual(api.puts[2][1]["hostname"], "mail")
        self.assertEqual(api.puts[2][1]["onboot"], "0")
        self.assertNotIn("name", api.puts[2][1])
        with self.assertRaises(ProxmoxError):
            desk.act({"op": "config", "guest": "qemu", "node": "a", "vmid": 100})

    def test_create_wizard_vm_and_lxc(self):
        class Api:
            def __init__(self):
                self.posts = []

            def get(self, path, query=None):
                if path == "/cluster/status":
                    return [{"type": "node", "name": "a", "local": 1, "online": 1}]
                if path == "/nodes/a/storage":
                    return [
                        {"storage": "local-lvm", "content": "images,rootdir", "type": "lvmthin", "active": 1},
                        {"storage": "local", "content": "iso,vztmpl,images,rootdir", "type": "dir", "active": 1},
                        {"storage": "off", "content": "iso,vztmpl", "type": "dir", "active": 0},
                    ]
                if path == "/nodes/a/storage/local/content" and query == {"content": "iso"}:
                    return [{"volid": "local:iso/debian.iso", "size": 100, "format": "iso"}]
                if path == "/nodes/a/storage/local/content" and query == {"content": "vztmpl"}:
                    return [{"volid": "local:vztmpl/debian.tar.zst", "size": 80, "format": "tzst"}]
                raise AssertionError((path, query))

            def post(self, path, form=None, headers=None):
                self.posts.append((path, form))
                return "UPID:create"

        api = Api()
        desk = Desk({"kind": "node"}, api=api)
        listed = desk.media("a", "iso")
        self.assertEqual([item["volid"] for item in listed["volumes"]], ["local:iso/debian.iso"])
        self.assertEqual(desk.media("a", "vztmpl")["volumes"][0]["name"], "debian.tar.zst")
        with self.assertRaises(ProxmoxError):
            desk.media("a", "backup")
        made = desk.act({
            "op": "create-vm", "node": "a", "vmid": 130, "name": "desk",
            "cores": 2, "sockets": 1, "memory": 2048, "disk": 32, "storage": "local-lvm",
            "ostype": "l26", "machine": "q35", "bios": "ovmf", "efistorage": "local-lvm",
            "preenroll": True, "tpm": True, "scsihw": "virtio-scsi-single", "bus": "scsi",
            "iothread": True, "discard": True, "ssd": True, "cache": "writeback",
            "cpu": "host", "vga": "virtio", "agent": True, "balloon": 0,
            "iso": "local:iso/debian.iso", "model": "virtio", "bridge": "vmbr0",
            "firewall": True, "vlan": 10, "mac": "AA:BB:CC:DD:EE:FF",
        })
        self.assertEqual(made, {"ok": True, "upid": "UPID:create"})
        form = api.posts[0][1]
        self.assertEqual(form["machine"], "q35")
        self.assertEqual(form["bios"], "ovmf")
        self.assertEqual(form["efidisk0"], "local-lvm:1,efitype=4m,pre-enrolled-keys=1")
        self.assertEqual(form["tpmstate0"], "local-lvm:1,version=v2.0")
        self.assertEqual(form["scsi0"], "local-lvm:32,cache=writeback,discard=on,ssd=1,iothread=1")
        self.assertEqual(form["ide2"], "local:iso/debian.iso,media=cdrom")
        self.assertEqual(form["cpu"], "host")
        self.assertEqual(form["vga"], "virtio")
        self.assertEqual(form["balloon"], "0")
        self.assertEqual(form["net0"], "virtio,bridge=vmbr0,firewall=1,tag=10,macaddr=aa:bb:cc:dd:ee:ff")
        self.assertEqual(form["boot"], "order=scsi0;ide2;net0")
        self.assertNotIn("start", form)
        with self.assertRaises(ProxmoxError):
            desk.act({
                "op": "create-vm", "node": "a", "vmid": 131, "name": "bad",
                "cores": 1, "memory": 512, "disk": 8, "storage": "local-lvm",
                "iso": "local:iso/../../etc/passwd",
            })
        self.assertEqual(len(api.posts), 1)
        bare = desk.act({
            "op": "create-vm", "node": "a", "vmid": 132, "name": "nonet",
            "cores": 1, "memory": 512, "disk": 4, "storage": "local", "nonet": True,
        })
        self.assertNotIn("password", bare)
        self.assertNotIn("net0", api.posts[1][1])
        self.assertEqual(api.posts[1][1]["scsi0"], "local:4,format=qcow2")
        self.assertEqual(api.posts[1][1]["boot"], "order=scsi0")
        with self.assertRaises(ProxmoxError):
            desk.act({
                "op": "create-lxc", "node": "a", "vmid": 200, "name": "ct",
                "cores": 1, "memory": 512, "swap": 512, "disk": 8, "storage": "local-lvm",
                "template": "local:vztmpl/debian.tar.zst",
            })
        guest = desk.act({
            "op": "create-lxc", "node": "a", "vmid": 200, "name": "ct",
            "cores": 2, "memory": 512, "swap": 256, "disk": 8, "storage": "local-lvm",
            "template": "local:vztmpl/debian.tar.zst", "password": "test-pass",
            "unprivileged": True, "nesting": True, "firewall": True, "bridge": "vmbr0",
            "ip": "dhcp", "searchdomain": "home.lan", "nameserver": "1.1.1.1",
        })
        self.assertEqual(set(guest), {"ok", "upid"})
        lxc = api.posts[2][1]
        self.assertEqual(api.posts[2][0], "/nodes/a/lxc")
        self.assertEqual(lxc["hostname"], "ct")
        self.assertEqual(lxc["ostemplate"], "local:vztmpl/debian.tar.zst")
        self.assertEqual(lxc["rootfs"], "local-lvm:8")
        self.assertEqual(lxc["unprivileged"], "1")
        self.assertEqual(lxc["features"], "nesting=1")
        self.assertEqual(lxc["password"], "test-pass")
        self.assertEqual(lxc["net0"], "name=eth0,bridge=vmbr0,ip=dhcp,firewall=1")
        self.assertEqual(lxc["searchdomain"], "home.lan")
        self.assertEqual(lxc["nameserver"], "1.1.1.1")
        self.assertNotIn("start", lxc)
        static = desk.act({
            "op": "create-lxc", "node": "a", "vmid": 201, "name": "mail",
            "cores": 1, "memory": 256, "swap": 0, "disk": 4, "storage": "local-lvm",
            "template": "local:vztmpl/debian.tar.zst", "unprivileged": False,
            "ssh": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyForTheDeskOnly comment",
            "ip": "192.168.1.50/24", "gw": "192.168.1.1", "nonet": False,
        })
        self.assertNotIn("password", static)
        quiet = api.posts[3][1]
        self.assertNotIn("password", quiet)
        self.assertEqual(quiet["unprivileged"], "0")
        self.assertNotIn("features", quiet)
        self.assertEqual(quiet["net0"], "name=eth0,bridge=vmbr0,ip=192.168.1.50/24,gw=192.168.1.1")
        self.assertIn("ssh-public-keys", quiet)
        with self.assertRaises(ProxmoxError):
            desk.act({
                "op": "create-lxc", "node": "a", "vmid": 202, "name": "mail",
                "cores": 1, "memory": 256, "disk": 4, "storage": "local-lvm",
                "template": "local:vztmpl/missing.tar.zst", "password": "test-pass",
            })

    def test_upload_iso_normalizes_the_name_and_rejects_the_wrong_store(self):
        class Api:
            def __init__(self):
                self.uploads = []

            def get(self, path, query=None):
                if path == "/cluster/status":
                    return [{"type": "node", "name": "a", "local": 1, "online": 1}]
                if path == "/nodes/a/storage":
                    return [
                        {"storage": "local", "content": "iso,vztmpl,import,images", "type": "dir", "active": 1},
                        {"storage": "thin", "content": "iso,images,rootdir", "type": "lvmthin", "active": 1},
                        {"storage": "off", "content": "iso", "type": "dir", "active": 0},
                    ]
                if path.startswith("/nodes/a/tasks/"):
                    return {"status": "stopped", "exitstatus": "OK"}
                raise AssertionError(path)

            def post_upload(self, path, *, content, filename, fileobj, size):
                self.uploads.append((path, content, filename, fileobj.read(), size))
                return "UPID:a:1:1:1:imgcopy::root@pam:"

        api = Api()
        desk = Desk({"kind": "node"}, api=api)
        made = desk.upload("a", "local", "iso", "My Disk.iso", BytesIO(b"iso-bytes"), 9)
        self.assertEqual(made["filename"], "My_Disk.iso")
        self.assertEqual(made["volid"], "local:iso/My_Disk.iso")
        self.assertEqual(api.uploads[0][0], "/nodes/a/storage/local/upload")
        self.assertEqual(api.uploads[0][1:], ("iso", "My_Disk.iso", b"iso-bytes", 9))
        slipped = desk.upload("a", "local", "iso", "../secret.iso", BytesIO(b"x"), 1)
        self.assertEqual(slipped["filename"], "secret.iso")
        with self.assertRaises(ProxmoxError):
            desk.upload("a", "local", "iso", "notes.txt", BytesIO(b"x"), 1)
        self.assertEqual(len(api.uploads), 2)
        with self.assertRaises(ProxmoxError) as blocked:
            desk.upload("a", "thin", "iso", "disk.iso", BytesIO(b"x"), 1)
        self.assertIn("файлы не кладут", str(blocked.exception))
        with self.assertRaises(ProxmoxError):
            desk.upload("a", "off", "iso", "disk.iso", BytesIO(b"x"), 1)
        with self.assertRaises(ProxmoxError):
            desk.upload("a", "local", "iso", "disk.iso", BytesIO(b""), 0)
        disk = desk.upload("a", "local", "import", "vm.qcow2", BytesIO(b"qcow"), 4)
        self.assertEqual(disk["volid"], "local:import/vm.qcow2")
        status = desk.task("a", "UPID:a:1:1:1:imgcopy::root@pam:")
        self.assertEqual(status, {"status": "stopped", "exitstatus": "OK"})
        with self.assertRaises(ProxmoxError):
            desk.task("a", "not-a-task")
        marks = []
        paced = desk.upload(
            "a", "local", "iso", "paced.iso", BytesIO(b"iso-bytes"), 9,
            lambda sent, total: marks.append((sent, total)),
        )
        self.assertEqual(paced["filename"], "paced.iso")
        self.assertEqual(marks[0], (0, 9))
        self.assertEqual(marks[-1], (9, 9))
        self.assertEqual(api.uploads[-1][3], b"iso-bytes")
        raw = BytesIO(b"abcdef")
        seen = []
        wrapped = _ProgressFile(raw, 6, lambda sent, total: seen.append((sent, total)))
        self.assertEqual(wrapped.read(3), b"abc")
        wrapped.seek(0)
        self.assertEqual(wrapped.read(), b"abcdef")
        self.assertIn((0, 6), seen)
        self.assertEqual(seen[-1], (6, 6))

    def test_task_log_returns_the_lines(self):
        class Api:
            def __init__(self):
                self.query = None

            def get(self, path, query=None):
                if path == "/cluster/status":
                    return [{"type": "node", "name": "a", "local": 1, "online": 1}]
                if path.startswith("/nodes/a/tasks/") and path.endswith("/status"):
                    return {"status": "stopped", "exitstatus": "command 'qm start' failed"}
                if path.startswith("/nodes/a/tasks/") and path.endswith("/log"):
                    self.query = query
                    return [{"n": 1, "t": "start"}, {"n": 2, "t": "TASK ERROR: no disk"}]
                raise AssertionError((path, query))

        api = Api()
        desk = Desk({"kind": "node"}, api=api)
        log = desk.task_log("a", "UPID:a:1")
        self.assertEqual(log["status"], "stopped")
        self.assertEqual(log["exitstatus"], "command 'qm start' failed")
        self.assertEqual(log["lines"], ["start", "TASK ERROR: no disk"])
        self.assertEqual(api.query, {"start": "0", "limit": "400"})
        with self.assertRaises(ProxmoxError):
            desk.task_log("a", "not-a-task")

    def test_pbs_task_log_shell_and_power(self):
        class Api:
            def __init__(self):
                self.posts = []
                self.query = None

            def auth_headers(self):
                return {}

            def get(self, path, query=None):
                if path == "/nodes":
                    return [{"node": "backup"}]
                if path == "/version":
                    return {"version": "3.2", "release": "3.2"}
                if path == "/admin/datastore":
                    return [{"name": "tank", "comment": "night", "gc-schedule": "daily"}]
                if path == "/admin/datastore/tank/status":
                    return {"total": 100, "used": 40, "avail": 60, "counts": {"vm": 2, "ct": 1, "host": 0}}
                if path == "/nodes/backup/tasks":
                    return [
                        {"upid": "UPID:backup:1", "node": "localhost", "type": "verify", "starttime": 9, "status": "OK", "endtime": 10},
                        {
                            "upid": "UPID:backup:000002C7:00000D2D:000000E6:6AE907E0:logrotate::root@pam:",
                            "node": "localhost",
                            "type": "logrotate",
                            "starttime": 8,
                            "status": "OK",
                            "endtime": 9,
                        },
                    ]
                if path == "/nodes/backup/status":
                    return {
                        "cpu": 0.2,
                        "cpuinfo": {"cpus": 4, "model": "PBS CPU"},
                        "memory": {"used": 10, "total": 40},
                        "loadavg": ["0.4", "0.3", "0.2"],
                        "uptime": 80,
                        "info": {"fingerprint": "AA:BB"},
                    }
                if path.startswith("/nodes/backup/tasks/") and path.endswith("/status"):
                    return {"status": "stopped", "exitstatus": "OK"}
                if path.startswith("/nodes/backup/tasks/") and path.endswith("/log"):
                    self.query = query
                    return [{"t": "verify done"}]
                if path == "/nodes/backup/vncwebsocket":
                    return {}
                if path == "/admin/datastore/tank/files":
                    self.query = query
                    return {"comment": "night", "verification": {"state": "ok"}, "files": [{"filename": "index.json", "size": 12, "crypt-mode": "none"}]}
                raise AssertionError((path, query))

            def post(self, path, form=None, headers=None):
                self.posts.append((path, form))
                return {"port": 5900, "ticket": "TICKET", "user": "root@pbs"} if path.endswith("/termproxy") else "UPID:power"

        api = Api()
        desk = Desk({"kind": "pbs", "id": "pbs-1"}, api=api)
        view = desk.overview()
        self.assertEqual(view["node"], "backup")
        self.assertEqual(view["cpu"], 0.2)
        self.assertEqual(view["fingerprint"], "AA:BB")
        self.assertEqual(view["disk"], 40)
        self.assertEqual(view["tasks"][0]["node"], "backup")
        self.assertEqual(view["tasks"][1]["node"], "backup")
        second = desk.overview()
        self.assertEqual(second["mem"], 10)
        log = desk.task_log("localhost", "UPID:backup:000002C7:00000D2D:000000E6:6AE907E0:logrotate::root@pam:")
        self.assertEqual(log["lines"], ["verify done"])
        log = desk.task_log("backup", "UPID:backup:1")
        self.assertEqual(log["lines"], ["verify done"])
        self.assertEqual(api.query, {"start": "0", "limit": "400"})
        power = desk.act({"op": "node", "node": "backup", "action": "reboot"})
        self.assertEqual(power["upid"], "UPID:power")
        self.assertEqual(api.posts[0], ("/nodes/backup/status", {"command": "reboot"}))
        shell = desk.console("backup", "shell", 0)
        self.assertEqual(shell["mode"], "xterm")
        self.assertEqual(api.posts[1][0], "/nodes/backup/termproxy")
        opened = desk.snapshot_files("tank", "vm", "100", 50)
        self.assertEqual(opened["files"][0]["filename"], "index.json")
        self.assertEqual(opened["verified"], "ok")
        with self.assertRaises(ProxmoxError) as guest:
            desk.console("backup", "qemu", 100)
        self.assertIn("виртуальных", str(guest.exception))

    def test_cluster_series_migrate_and_restore(self):
        self.assertEqual(os_mark("l26"), "linux")
        self.assertEqual(os_mark("win11"), "windows")
        self.assertEqual(os_mark("solaris"), "solaris")
        self.assertEqual(os_mark(""), "")
        points = merge_node_rrd([
            [{"time": 10, "cpu": 0.5, "maxcpu": 2, "memused": 10, "memtotal": 40, "netin": 3, "loadavg": 1, "rootused": 4, "roottotal": 8}],
            [{"time": 10, "cpu": 1, "maxcpu": 2, "memused": 20, "memtotal": 40, "netin": 5, "loadavg": 2, "rootused": 6, "roottotal": 8}],
        ])
        self.assertEqual(points[0]["cpu"], 0.75)
        self.assertEqual(points[0]["mem"], 30)
        self.assertEqual(points[0]["netin"], 8)
        self.assertEqual(points[0]["load"], 3)
        self.assertEqual(points[0]["root"], 10)

        class Api:
            def __init__(self):
                self.posts = []

            def get(self, path, query=None):
                if path == "/cluster/status":
                    return [
                        {"type": "cluster", "name": "lab", "quorate": 1},
                        {"type": "node", "name": "a", "local": 1, "online": 1},
                        {"type": "node", "name": "b", "online": 1},
                    ]
                if path == "/cluster/resources":
                    return [
                        {"type": "storage", "storage": "pbs", "node": "a", "plugintype": "pbs", "content": "backup", "status": "available"},
                        {"type": "storage", "storage": "local-lvm", "node": "a", "plugintype": "lvmthin", "content": "images,rootdir", "status": "available"},
                        {"type": "qemu", "vmid": 100, "name": "web", "node": "a", "status": "running"},
                    ]
                if path in ("/nodes/a/rrddata", "/nodes/b/rrddata"):
                    cpu = 0.25 if path.endswith("/a/rrddata") else 0.75
                    return [{"time": 10, "cpu": cpu, "maxcpu": 2, "memused": 10, "memtotal": 20}]
                if path == "/nodes/a/storage":
                    return [{"storage": "local-lvm", "content": "images,rootdir", "type": "lvmthin", "active": 1}]
                if path == "/nodes/a/qemu/100/config":
                    return {"ostype": "win10"}
                raise AssertionError((path, query))

            def post(self, path, form=None, headers=None):
                self.posts.append((path, form))
                return "UPID:move"

        api = Api()
        desk = Desk({"kind": "cluster", "id": "lab"}, api=api)
        series = desk.series("cluster", "", None, "hour")
        self.assertEqual(series["points"][0]["cpu"], 0.5)
        self.assertEqual(series["points"][0]["mem"], 20)
        moved = desk.act({
            "op": "migrate", "guest": "qemu", "node": "a", "vmid": 100,
            "target": "b", "online": True, "with_local_disks": True,
        })
        self.assertEqual(moved["upid"], "UPID:move")
        self.assertEqual(api.posts[0][0], "/nodes/a/qemu/100/migrate")
        self.assertEqual(api.posts[0][1]["target"], "b")
        self.assertEqual(api.posts[0][1]["with-local-disks"], "1")
        with self.assertRaises(ProxmoxError) as same:
            desk.act({"op": "migrate", "guest": "qemu", "node": "a", "vmid": 100, "target": "a", "online": True})
        self.assertIn("тот же узел", str(same.exception))
        targets = desk.restore_targets()
        self.assertEqual(targets["nodes"][0]["pbs"], ["pbs"])
        self.assertEqual(targets["nodes"][0]["disks"][0]["storage"], "local-lvm")
        restored = desk.act({
            "op": "restore", "node": "a", "vmid": 110,
            "volume": "pbs:backup/vm/100/2024-01-01T00:00:00Z",
            "storage": "local-lvm",
        })
        self.assertEqual(restored["upid"], "UPID:move")
        self.assertEqual(api.posts[1][0], "/nodes/a/qemu")
        self.assertEqual(api.posts[1][1]["archive"], "pbs:backup/vm/100/2024-01-01T00:00:00Z")
        self.assertEqual(api.posts[1][1]["unique"], "1")
        with self.assertRaises(ProxmoxError) as host:
            desk.act({
                "op": "restore", "node": "a", "vmid": 110,
                "volume": "pbs:backup/host/pve/2024-01-01T00:00:00Z",
                "storage": "local-lvm",
            })
        self.assertIn("нельзя развернуть", str(host.exception))
        lone = Desk({"kind": "node"}, api=api)
        with self.assertRaises(ProxmoxError) as refused:
            lone.act({"op": "migrate", "guest": "qemu", "node": "a", "vmid": 100, "target": "b"})
        self.assertIn("кластера", str(refused.exception))

    def test_backup_job_pbs_disk_and_aligned_cluster_charts(self):
        points = shape_rrd([
            {"time": 5, "cpu": 0.1, "used": 4, "total": 8, "loadavg": "0.2", "read_bytes": 3, "write_bytes": 4},
        ])
        self.assertEqual(points[0]["root"], 4)
        self.assertEqual(points[0]["maxroot"], 8)
        self.assertEqual(points[0]["load"], 0.2)
        self.assertEqual(points[0]["diskread"], 3)
        self.assertEqual(points[0]["diskwrite"], 4)
        prefer = shape_rrd([
            {"time": 5, "rootused": 1, "roottotal": 2, "used": 9, "total": 9, "diskread": 7, "read_bytes": 8},
        ])
        self.assertEqual(prefer[0]["root"], 1)
        self.assertEqual(prefer[0]["maxroot"], 2)
        self.assertEqual(prefer[0]["diskread"], 7)
        split = merge_node_rrd([
            [{"time": 10, "cpu": 1, "maxcpu": 1, "memused": 5, "memtotal": 10}],
            [{"time": 80, "cpu": 1, "maxcpu": 1, "memused": 7, "memtotal": 10}],
        ], "hour")
        self.assertEqual([item["time"] for item in split], [0, 60])
        self.assertEqual(split[0]["mem"], 5)
        self.assertEqual(split[1]["mem"], 12)
        gone = merge_node_rrd([
            [{"time": 10, "cpu": 1, "maxcpu": 1, "memused": 5, "memtotal": 10}],
            [
                {"time": 80, "cpu": 1, "maxcpu": 1, "memused": 7, "memtotal": 10},
                {"time": 140, "cpu": 1, "maxcpu": 1, "memused": 9, "memtotal": 10},
            ],
        ], "hour")
        self.assertEqual([item["time"] for item in gone], [0, 60, 120])
        self.assertEqual(gone[1]["mem"], 12)
        self.assertEqual(gone[2]["mem"], 9)

        class Api:
            def __init__(self):
                self.posts = []
                self.puts = []
                self.deleted = []

            def get(self, path, query=None):
                if path == "/cluster/status":
                    return [
                        {"type": "cluster", "name": "lab", "quorate": 1},
                        {"type": "node", "name": "a", "local": 1, "online": 1},
                    ]
                if path == "/cluster/resources":
                    return [{"type": "storage", "storage": "pbs", "node": "a", "content": "backup", "status": "available"}]
                if path == "/cluster/backup":
                    return [{
                        "id": "backup-1",
                        "schedule": "21:00",
                        "storage": "pbs",
                        "mode": "snapshot",
                        "all": 1,
                        "enabled": 1,
                    }]
                raise AssertionError(path)

            def post(self, path, form=None, headers=None):
                self.posts.append((path, form))
                return None

            def put(self, path, form=None, headers=None):
                self.puts.append((path, form))
                return None

            def delete(self, path, query=None):
                self.deleted.append(path)
                return None

        api = Api()
        desk = Desk({"kind": "cluster", "id": "lab"}, api=api)
        jobs = desk.backup_jobs()
        self.assertEqual(jobs["jobs"][0]["schedule"], "21:00")
        self.assertTrue(jobs["jobs"][0]["all"])
        desk.act({"op": "backup-job", "schedule": "21:00", "storage": "pbs", "mode": "snapshot", "all": True})
        self.assertEqual(api.posts[0][0], "/cluster/backup")
        self.assertEqual(api.posts[0][1]["all"], "1")
        self.assertEqual(api.posts[0][1]["compress"], "zstd")
        desk.act({
            "op": "backup-job",
            "schedule": "mon..fri 21:00",
            "storage": "pbs",
            "mode": "suspend",
            "all": False,
            "vmid": "100, 101",
            "node": "a",
        })
        self.assertEqual(api.posts[1][1]["vmid"], "100,101")
        self.assertNotIn("all", api.posts[1][1])
        self.assertEqual(api.posts[1][1]["node"], "a")
        desk.act({"op": "delete-backup-job", "id": "backup-1"})
        self.assertEqual(api.deleted, ["/cluster/backup/backup-1"])
        with self.assertRaises(ProxmoxError) as bad:
            desk.act({"op": "backup-job", "schedule": "rm -rf", "storage": "pbs", "all": True})
        self.assertIn("расписание", str(bad.exception))
        with self.assertRaises(ProxmoxError) as store:
            desk.act({"op": "backup-job", "schedule": "hourly", "storage": "local", "all": True})
        self.assertIn("не принимает", str(store.exception))
        lone = Desk({"kind": "node", "id": "one"}, api=api)
        with self.assertRaises(ProxmoxError) as refused:
            lone.act({"op": "backup-job", "schedule": "21:00", "storage": "pbs", "all": True})
        self.assertIn("кластере", str(refused.exception))
        desk.act({"op": "config", "guest": "qemu", "node": "a", "vmid": 100, "ostype": "win11"})
        self.assertEqual(api.puts[0][0], "/nodes/a/qemu/100/config")
        self.assertEqual(api.puts[0][1]["ostype"], "win11")

    def test_library_lists_images_and_delete_rejects_disks(self):
        class Api:
            def __init__(self):
                self.deletes = []
                self.storage_gets = 0

            def get(self, path, query=None):
                if path == "/cluster/status":
                    return [{"type": "node", "name": "a", "local": 1, "online": 1}]
                if path == "/nodes/a/storage":
                    self.storage_gets += 1
                    return [
                        {"storage": "local", "content": "iso,vztmpl,import,images", "type": "dir", "active": 1},
                        {"storage": "off", "content": "iso", "type": "dir", "active": 0},
                        {"storage": "extra", "content": "iso", "type": "dir", "active": 1},
                    ]
                if path == "/nodes/a/storage/local/content" and query == {"content": "iso"}:
                    return [
                        {"volid": "local:iso/debian.iso", "size": 100, "format": "iso"},
                        {"volid": "local:images/vm-100-disk-0", "size": 9},
                    ]
                if path == "/nodes/a/storage/local/content" and query == {"content": "vztmpl"}:
                    return [{"volid": "local:vztmpl/debian.tar.zst", "size": 80, "format": "tzst"}]
                if path == "/nodes/a/storage/local/content" and query == {"content": "import"}:
                    return [{"volid": "local:import/disk.qcow2", "size": 40, "format": "qcow2"}]
                if path == "/nodes/a/storage/extra/content" and query == {"content": "iso"}:
                    raise ProxmoxError("нет")
                raise AssertionError((path, query))

            def delete(self, path, query=None):
                self.deletes.append(path)
                return "UPID:a:1:1:1:imgdel::root@pam:"

        api = Api()
        desk = Desk({"kind": "node"}, api=api)
        names = [(item["content"], item["name"]) for item in desk.library("a")["volumes"]]
        self.assertEqual(names, [("iso", "debian.iso"), ("vztmpl", "debian.tar.zst"), ("import", "disk.qcow2")])
        self.assertEqual(api.storage_gets, 1)
        gone = desk.act({
            "op": "delete-media", "node": "a", "storage": "local",
            "content": "iso", "volume": "local:iso/debian.iso",
        })
        self.assertTrue(gone["ok"])
        self.assertEqual(len(api.deletes), 1)
        self.assertIn("local%3Aiso%2Fdebian.iso", api.deletes[0])
        with self.assertRaises(ProxmoxError) as disk:
            desk.act({
                "op": "delete-media", "node": "a", "storage": "local",
                "content": "iso", "volume": "local:images/vm-100-disk-0",
            })
        self.assertIn("не тот образ", str(disk.exception))
        with self.assertRaises(ProxmoxError) as kind:
            desk.act({
                "op": "delete-media", "node": "a", "storage": "local",
                "content": "images", "volume": "local:images/vm-100-disk-0",
            })
        self.assertIn("не тот тип", str(kind.exception))
        self.assertEqual(len(api.deletes), 1)

    def test_console_refused_when_cluster_has_no_quorum(self):
        class Api:
            def get(self, path, query=None):
                if path == "/cluster/status":
                    return [
                        {"type": "cluster", "name": "HOME", "quorate": 0, "nodes": 4},
                        {"type": "node", "name": "a", "local": 1, "online": 1},
                    ]
                if path.endswith("/vncwebsocket"):
                    raise ProxmoxError("permission denied - invalid PVEVNC ticket", 401)
                raise AssertionError(path)

            def post(self, path, form=None, headers=None):
                return {"port": 5900, "ticket": "TICKET", "user": "root@pam"}

        desk = Desk({"kind": "node"}, api=Api())
        with self.assertRaises(ProxmoxError) as caught:
            desk.console("a", "qemu", 100)
        self.assertIn("кворума", str(caught.exception))
        self.assertEqual(caught.exception.status, 401)

    def test_websocket_accept_and_masked_frame(self):
        from io import BytesIO

        from proxmox_desk.console_proxy import accept_key, handshake_response, read_frame, write_frame

        self.assertEqual(accept_key("dGhlIHNhbXBsZSBub25jZQ=="), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
        reply = handshake_response("dGhlIHNhbXBsZSBub25jZQ==", "binary")
        self.assertIn(b" 101 ", reply)
        self.assertIn(b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", reply)
        self.assertIn(b"Sec-WebSocket-Protocol: binary", reply)
        plain = handshake_response("dGhlIHNhbXBsZSBub25jZQ==", "")
        self.assertNotIn(b"Sec-WebSocket-Protocol", plain)
        buf = BytesIO()
        write_frame(buf, 2, b"hello", True)
        write_frame(buf, 0, b"more", False)
        buf.seek(0)
        self.assertEqual(read_frame(buf), (2, b"hello"))
        self.assertEqual(read_frame(buf), (0, b"more"))


class WindowsPortTests(unittest.TestCase):
    def test_secrets_file_on_windows_uses_appdata(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"APPDATA": tmp}):
                path = default_path("nt")
            self.assertEqual(path, Path(tmp) / "proxmox-desk" / "connections.json")

    def test_secrets_file_on_linux_stays_in_xdg(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"XDG_DATA_HOME": tmp}):
                path = default_path("posix")
            self.assertEqual(path, Path(tmp) / "proxmox-desk" / "connections.json")

    def test_popup_size_and_window_background(self):
        home = "http://127.0.0.1:9/"
        self.assertEqual(popup_size(home + "?view=upload&id=a"), (760, 640))
        self.assertEqual(popup_size(home + "?view=console"), (1280, 800))
        self.assertEqual(window_background("dark"), "#14110f")
        self.assertEqual(window_background("light"), "#d9d3cb")

    def test_browser_flag_and_windows_do_not_use_display(self):
        self.assertTrue(want_browser(["prog", "--browser"], "win32", {"DISPLAY": ":0"}))
        self.assertFalse(want_browser(["prog"], "win32", {}))
        self.assertFalse(want_browser(["prog"], "linux", {"DISPLAY": ":0"}))
        self.assertTrue(want_browser(["prog"], "linux", {}))
        self.assertTrue(browser_should_wait_for_dialog("win32", False))
        self.assertFalse(browser_should_wait_for_dialog("win32", True))
        self.assertFalse(browser_should_wait_for_dialog("linux", False))

    def test_pages_come_from_the_program_directory(self):
        root = bundle_root()
        self.assertTrue((root / "static" / "index.html").is_file())
        self.assertTrue((root / "static" / "proxlife.ico").is_file())
        page = (root / "static" / "index.html").read_text(encoding="utf-8")
        self.assertIn("Загрузить", page)
        self.assertIn("/upload", page)
        self.assertIn('view: "upload"', page)
        self.assertIn("proxlife-upload", page)
        self.assertIn("Образы", page)
        self.assertIn("upload-progress", page)
        self.assertNotIn('id="secret-path"', page)
        self.assertNotIn("secretLine", page)
        self.assertNotIn('type: "file"', page)
        self.assertNotIn("--bg: #f4f0eb", page)
        self.assertIn("--bg: #100e0c", page)


class LocalFileTests(unittest.TestCase):
    def test_upload_progress_is_local_and_forgets_unknown_tokens(self):
        note_upload("tok", 4, 10)
        self.addCleanup(clear_upload, "tok")
        self.assertEqual(upload_progress("tok"), (4, 10))
        self.assertEqual(upload_progress("missing"), (0, 0))
        note_upload("../x", 1, 2)
        self.assertEqual(upload_progress("../x"), (0, 0))
        clear_upload("tok")
        self.assertEqual(upload_progress("tok"), (0, 0))

    @unittest.skipIf(os.name == "nt", "needs POSIX pipes and symlinks")
    def test_listing_skips_hidden_and_blocked_places(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "My Disk.iso").write_bytes(b"iso-bytes")
            (root / ".secret.iso").write_bytes(b"hidden")
            (root / "notes.txt").write_bytes(b"x")
            (root / "empty.iso").write_bytes(b"")
            (root / "subdir").mkdir()
            os.mkfifo(root / "pipe")
            link = root / "alias.iso"
            link.symlink_to(root / "My Disk.iso")
            if Path("/proc").is_dir():
                os.symlink("/proc", root / "proc-link")
            listed = list_local_dir(str(root))
            names = [item["name"] for item in listed["entries"]]
            self.assertEqual(listed["path"], str(root.resolve()))
            self.assertIn("My Disk.iso", names)
            self.assertIn("alias.iso", names)
            self.assertIn("notes.txt", names)
            self.assertIn("subdir", names)
            self.assertNotIn(".secret.iso", names)
            self.assertNotIn("pipe", names)
            self.assertNotIn("proc-link", names)
            self.assertTrue(listed["parent"])
            self.assertEqual(listed["places"][0]["key"], "home")
            dirs = [item for item in listed["entries"] if item["dir"]]
            self.assertEqual(dirs[0]["name"], "subdir")
            with self.assertRaises(StoreError) as folder:
                list_local_dir(str(root / "My Disk.iso"))
            self.assertIn("не папка", str(folder.exception))
            with self.assertRaises(StoreError) as missing:
                list_local_dir(str(root / "nope"))
            self.assertIn("не открылась", str(missing.exception))
            if Path("/proc").is_dir():
                with self.assertRaises(StoreError) as blocked:
                    list_local_dir("/proc")
                self.assertIn("заходить", str(blocked.exception))
                with self.assertRaises(StoreError) as device:
                    open_local_file("/dev/null")
                self.assertIn("заходить", str(device.exception))
            handle, size, name = open_local_file(str(link))
            self.addCleanup(handle.close)
            self.assertEqual(name, "alias.iso")
            self.assertEqual(size, len(b"iso-bytes"))
            self.assertEqual(handle.read(), b"iso-bytes")
            with self.assertRaises(StoreError):
                open_local_file(str(root / "subdir"))
            with self.assertRaises(StoreError):
                open_local_file(str(root / "empty.iso"))

    def test_path_upload_streams_the_file_and_normalizes_the_name(self):
        class Api:
            def __init__(self):
                self.uploads = []

            def get(self, path, query=None):
                if path == "/cluster/status":
                    return [{"type": "node", "name": "a", "local": 1, "online": 1}]
                if path == "/nodes/a/storage":
                    return [{"storage": "local", "content": "iso,vztmpl,import", "type": "dir", "active": 1}]
                raise AssertionError(path)

            def post_upload(self, path, *, content, filename, fileobj, size):
                chunk = fileobj.read(4)
                rest = fileobj.read()
                self.uploads.append((path, content, filename, chunk + rest, size))
                return "UPID:a:1:1:1:imgcopy::root@pam:"

        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "My Disk.iso"
            source.write_bytes(b"iso-bytes")
            handle, size, name = open_local_file(str(source))
            try:
                api = Api()
                made = Desk({"kind": "node"}, api=api).upload("a", "local", "iso", name, handle, size)
            finally:
                handle.close()
            self.assertEqual(made["filename"], "My_Disk.iso")
            self.assertEqual(made["volid"], "local:iso/My_Disk.iso")
            self.assertEqual(api.uploads[0][1:], ("iso", "My_Disk.iso", b"iso-bytes", len(b"iso-bytes")))
            self.assertTrue(source.is_file())

    def test_files_route_lists_a_folder_and_rejects_a_directory_upload(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "disk.iso").write_bytes(b"abc")
            store = Store(root / "connections.json")
            created = store.create({
                "name": "Дом",
                "kind": "node",
                "host": "10.0.0.5",
                "auth": "password",
                "user": "root@pam",
                "secret": "secret",
            })
            app = make_server(store)
            app.quiet = True
            thread = threading.Thread(target=app.serve_forever, daemon=True)
            thread.start()
            self.addCleanup(lambda: stop(app, thread))
            base = f"http://127.0.0.1:{app.server_address[1]}"
            status, listed = call("GET", base + "/api/files?path=" + urllib.parse.quote(str(root)))
            self.assertEqual(status, 200)
            self.assertIn("disk.iso", [item["name"] for item in listed["entries"]])
            status, rejected = call("POST", base + "/api/connections/" + created["id"] + "/upload", {
                "node": "a",
                "storage": "local",
                "content": "iso",
                "path": str(root),
            })
            self.assertEqual(status, 400)
            self.assertEqual(rejected["error"], "это не файл")
            status, missing = call("POST", base + "/api/connections/missing/upload", {
                "node": "a",
                "storage": "local",
                "content": "iso",
                "path": str(root / "disk.iso"),
            })
            self.assertEqual(status, 404)
            self.assertEqual((root / "disk.iso").read_bytes(), b"abc")


class UploadParseTests(unittest.TestCase):
    def test_multipart_keeps_bytes_that_look_like_a_boundary(self):
        boundary = "proxlife-test"
        payload = b"ISO\r\n--not-the-end\r\n"
        body = (
            f"--{boundary}\r\n"
            'Content-Disposition: form-data; name="node"\r\n\r\n'
            "pve\r\n"
            f"--{boundary}\r\n"
            'Content-Disposition: form-data; name="storage"\r\n\r\n'
            "local\r\n"
            f"--{boundary}\r\n"
            'Content-Disposition: form-data; name="content"\r\n\r\n'
            "iso\r\n"
            f"--{boundary}\r\n"
            'Content-Disposition: form-data; name="file"; filename="debian.iso"\r\n'
            "Content-Type: application/octet-stream\r\n\r\n"
        ).encode() + payload + f"\r\n--{boundary}--\r\n".encode()
        with tempfile.TemporaryDirectory() as tmp:
            parsed = parse_upload(
                BytesIO(body),
                len(body),
                f"multipart/form-data; boundary={boundary}",
                Path(tmp),
            )
            self.addCleanup(Path(parsed["path"]).unlink, missing_ok=True)
            self.assertEqual(parsed["node"], "pve")
            self.assertEqual(parsed["storage"], "local")
            self.assertEqual(parsed["content"], "iso")
            self.assertEqual(parsed["filename"], "debian.iso")
            self.assertEqual(parsed["size"], len(payload))
            self.assertEqual(Path(parsed["path"]).read_bytes(), payload)
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(os.stat(parsed["path"]).st_mode), 0o600)


class NetworkTests(unittest.TestCase):
    def _desk(self):
        class Api:
            def __init__(self):
                self.posts = []
                self.puts = []
                self.deletes = []

            def get(self, path, query=None, envelope=False):
                if path == "/cluster/status":
                    return [{"type": "node", "name": "a", "local": 1, "online": 1}]
                if path == "/nodes/a/network":
                    self.network_query = query
                    if envelope:
                        return {
                            "data": [
                                {
                                    "iface": "vmbr0",
                                    "type": "bridge",
                                    "active": 1,
                                    "method": "dhcp",
                                    "bridge_ports": "eth0",
                                    "autostart": 1,
                                },
                                {"iface": "eth0", "type": "eth", "active": 0, "method": "manual"},
                            ],
                            "changes": "iface vmbr1\n",
                        }
                    return []
                if path == "/cluster/sdn/zones":
                    return [{"zone": "lab", "type": "simple", "dhcp": "dnsmasq", "state": "new", "nodes": "a"}]
                if path == "/cluster/sdn/vnets":
                    return [{"vnet": "vlab", "zone": "lab", "state": "new"}]
                if path == "/cluster/sdn/vnets/vlab/subnets":
                    return [{
                        "subnet": "lab-10.20.0.0-24",
                        "gateway": "10.20.0.1",
                        "snat": 1,
                        "dhcp-range": ["start-address=10.20.0.50,end-address=10.20.0.200"],
                    }]
                if path == "/nodes/a/qemu/100/config":
                    return {"net0": "virtio=AA:BB:CC:DD:EE:FF,bridge=vmbr0,firewall=1"}
                if path == "/nodes/a/lxc/101/config":
                    return {"net0": "name=eth0,bridge=vmbr0,hwaddr=AA:BB:CC:DD:EE:FF,ip=dhcp"}
                if path.endswith("/status"):
                    return {}
                return []

            def post(self, path, form=None, headers=None):
                self.posts.append((path, form))
                return "UPID:net"

            def put(self, path, form=None, headers=None):
                self.puts.append((path, form))
                return "UPID:apply"

            def delete(self, path, query=None):
                self.deletes.append((path, query))
                return None

        api = Api()
        return Desk({"kind": "node"}, api=api), api

    def test_node_screen_shows_link_dhcp_and_pending_zone(self):
        desk, api = self._desk()
        info = desk.node_info("a")
        self.assertEqual(api.network_query, {"type": "include_sdn"})
        bridge = next(row for row in info["interfaces"] if row["iface"] == "vmbr0")
        self.assertEqual(bridge["method"], "dhcp")
        self.assertTrue(bridge["active"])
        self.assertEqual(bridge["ports"], "eth0")
        self.assertFalse(next(row for row in info["interfaces"] if row["iface"] == "eth0")["active"])
        self.assertTrue(info["network_pending"])
        self.assertIn("vmbr1", info["network_diff"])
        zone = info["sdn"]["zones"][0]
        self.assertEqual(zone["mode"], "nat")
        self.assertEqual(zone["dhcp"], "dnsmasq")
        self.assertEqual(zone["state"], "new")
        self.assertTrue(info["sdn"]["pending"])
        subnet = zone["vnets"][0]["subnets"][0]
        self.assertEqual(subnet["cidr"], "10.20.0.0/24")
        self.assertEqual(subnet["dhcp"], ["10.20.0.50–10.20.0.200"])
        self.assertTrue(subnet["snat"])

    def test_host_iface_is_static_or_without_address(self):
        desk, api = self._desk()
        made = desk.act({"op": "create-iface", "node": "a", "type": "bridge", "iface": "vmbr8"})
        self.assertTrue(made["ok"])
        self.assertNotIn("upid", made)
        form = api.posts[0][1]
        self.assertEqual(api.posts[0][0], "/nodes/a/network")
        self.assertEqual(form["type"], "bridge")
        self.assertEqual(form["autostart"], "1")
        self.assertNotIn("cidr", form)
        self.assertNotIn("method", form)
        self.assertEqual(api.puts, [])
        desk.act({
            "op": "create-iface",
            "node": "a",
            "type": "bridge",
            "iface": "vmbr9",
            "cidr": "10.9.0.1/24",
            "gateway": "10.9.0.254",
            "ports": "eth1, eth2",
            "vlan_aware": True,
            "apply": True,
        })
        form = api.posts[1][1]
        self.assertEqual(form["cidr"], "10.9.0.1/24")
        self.assertEqual(form["gateway"], "10.9.0.254")
        self.assertEqual(form["bridge_ports"], "eth1 eth2")
        self.assertEqual(form["bridge_vlan_aware"], "1")
        self.assertEqual(api.puts[0], ("/nodes/a/network", {}))
        desk.act({
            "op": "create-iface",
            "node": "a",
            "type": "vlan",
            "iface": "lab10",
            "parent": "vmbr0",
            "vlan": 10,
        })
        self.assertEqual(api.posts[2][1]["vlan-id"], "10")
        self.assertEqual(api.posts[2][1]["vlan-raw-device"], "vmbr0")
        desk.act({
            "op": "create-iface",
            "node": "a",
            "type": "bond",
            "iface": "bond0",
            "slaves": "eth1 eth2",
            "bond_mode": "active-backup",
        })
        self.assertEqual(api.posts[3][1]["bond_mode"], "active-backup")
        self.assertEqual(api.posts[3][1]["slaves"], "eth1 eth2")
        for body in (
            {"op": "create-iface", "node": "a", "type": "bridge", "iface": "vmbr1", "gateway": "10.0.0.1"},
            {"op": "create-iface", "node": "a", "type": "bridge", "iface": "bad name"},
            {"op": "create-iface", "node": "a", "type": "bridge", "iface": "vmbr1", "cidr": "10.9.0.0/24"},
            {"op": "create-iface", "node": "a", "type": "vlan", "iface": "lab11", "vlan": 11},
            {"op": "create-iface", "node": "a", "type": "bond", "iface": "bond1", "slaves": "eth1", "bond_mode": "lacp-balance-slb"},
            {"op": "create-iface", "node": "b", "type": "bridge", "iface": "vmbr1"},
        ):
            with self.assertRaises(ProxmoxError):
                desk.act(body)
        self.assertEqual(len(api.posts), 4)

    def test_test_network_with_dhcp_and_without(self):
        desk, api = self._desk()
        made = desk.act({
            "op": "create-net",
            "type": "simple",
            "zone": "lab",
            "vnet": "vlab",
            "cidr": "10.20.0.0/24",
            "gateway": "10.20.0.1",
            "dhcp": True,
            "dhcp_start": "10.20.0.50",
            "dhcp_end": "10.20.0.200",
            "snat": True,
            "nodes": "a",
            "apply": True,
        })
        self.assertEqual(made["upid"], "UPID:apply")
        self.assertEqual(api.posts[0][0], "/cluster/sdn/zones")
        self.assertEqual(api.posts[0][1]["dhcp"], "dnsmasq")
        self.assertEqual(api.posts[0][1]["type"], "simple")
        self.assertEqual(api.posts[0][1]["nodes"], "a")
        self.assertEqual(api.posts[1][1]["vnet"], "vlab")
        subnet = api.posts[2][1]
        self.assertEqual(api.posts[2][0], "/cluster/sdn/vnets/vlab/subnets")
        self.assertEqual(subnet["subnet"], "10.20.0.0/24")
        self.assertEqual(subnet["gateway"], "10.20.0.1")
        self.assertEqual(subnet["snat"], "1")
        self.assertEqual(subnet["dhcp-range"], '["start-address=10.20.0.50,end-address=10.20.0.200"]')
        self.assertEqual(api.puts[0][0], "/cluster/sdn")
        desk.act({
            "op": "create-net",
            "type": "simple",
            "zone": "quiet",
            "vnet": "qnet",
            "cidr": "10.21.0.0/24",
            "dhcp": False,
            "apply": False,
        })
        self.assertNotIn("dhcp", api.posts[3][1])
        self.assertEqual(api.posts[5][1]["subnet"], "10.21.0.0/24")
        self.assertNotIn("dhcp-range", api.posts[5][1])
        self.assertNotIn("gateway", api.posts[5][1])
        self.assertEqual(len(api.puts), 1)
        desk.act({
            "op": "create-net",
            "type": "vlan",
            "zone": "vlanz",
            "vnet": "v10",
            "cidr": "10.10.0.0/24",
            "bridge": "vmbr0",
            "tag": 10,
        })
        self.assertEqual(api.posts[6][1]["bridge"], "vmbr0")
        self.assertEqual(api.posts[7][1]["tag"], "10")
        desk.act({
            "op": "create-net",
            "type": "qinq",
            "zone": "qinqz",
            "vnet": "qin",
            "cidr": "10.11.0.0/24",
            "bridge": "vmbr0",
            "service": 100,
            "tag": 20,
        })
        self.assertEqual(api.posts[9][1]["tag"], "100")
        self.assertEqual(api.posts[10][1]["tag"], "20")
        desk.act({
            "op": "create-net",
            "type": "vxlan",
            "zone": "vx1",
            "vnet": "vxnet",
            "cidr": "10.12.0.0/24",
            "peers": "10.0.0.2, 10.0.0.3",
            "tag": 10000,
        })
        self.assertEqual(api.posts[12][1]["peers"], "10.0.0.2,10.0.0.3")
        self.assertEqual(api.posts[13][1]["tag"], "10000")
        for body in (
            {"op": "create-net", "type": "evpn", "zone": "evpnz", "vnet": "enet", "cidr": "10.1.0.0/24"},
            {"op": "create-net", "type": "simple", "zone": "toolongname", "vnet": "net", "cidr": "10.1.0.0/24"},
            {"op": "create-net", "type": "simple", "zone": "lab2", "vnet": "net2", "cidr": "10.1.0.1/24", "gateway": "10.9.0.1"},
            {
                "op": "create-net", "type": "simple", "zone": "lab3", "vnet": "net3", "cidr": "10.1.0.0/24",
                "gateway": "10.1.0.1", "dhcp": True, "dhcp_start": "10.1.0.1", "dhcp_end": "10.1.0.20",
            },
            {"op": "create-net", "type": "vlan", "zone": "lab4", "vnet": "net4", "cidr": "10.1.0.0/24"},
            {"op": "create-net", "type": "vxlan", "zone": "lab5", "vnet": "net5", "cidr": "10.1.0.0/24", "tag": 5},
            {"op": "create-net", "type": "simple", "zone": "lab6", "vnet": "net6", "cidr": "10.1.0.0/24", "dhcp": True},
        ):
            with self.assertRaises(ProxmoxError):
                desk.act(body)
        self.assertEqual(len(api.posts), 15)

    def test_virtualbox_networks_and_guest_bridge(self):
        desk, api = self._desk()
        desk.act({"op": "create-net", "type": "nat", "name": "nat1", "dhcp": True, "nodes": "a"})
        self.assertEqual(api.posts[0][1]["type"], "simple")
        self.assertEqual(api.posts[0][1]["zone"], "nat1")
        self.assertEqual(api.posts[0][1]["dhcp"], "dnsmasq")
        self.assertEqual(api.posts[1][1]["vnet"], "nat1")
        subnet = api.posts[2][1]
        self.assertEqual(subnet["subnet"], "10.0.2.0/24")
        self.assertEqual(subnet["gateway"], "10.0.2.1")
        self.assertEqual(subnet["snat"], "1")
        self.assertEqual(subnet["dhcp-range"], '["start-address=10.0.2.10,end-address=10.0.2.254"]')
        desk.act({
            "op": "create-net",
            "type": "hostonly",
            "name": "host1",
            "cidr": "192.168.56.0/24",
            "dhcp": True,
            "snat": True,
        })
        self.assertNotIn("snat", api.posts[5][1])
        self.assertEqual(api.posts[5][1]["gateway"], "192.168.56.1")
        self.assertEqual(api.posts[5][1]["dhcp-range"], '["start-address=192.168.56.10,end-address=192.168.56.254"]')
        desk.act({"op": "create-net", "type": "internal", "name": "lab1"})
        self.assertEqual(api.posts[8][1]["subnet"], "10.10.0.0/24")
        self.assertNotIn("gateway", api.posts[8][1])
        self.assertNotIn("snat", api.posts[8][1])
        self.assertNotIn("dhcp-range", api.posts[8][1])
        self.assertNotIn("dhcp", api.posts[6][1])
        desk.act({
            "op": "create-net",
            "type": "nat",
            "name": "nat30",
            "cidr": "10.1.0.0/30",
            "dhcp": True,
        })
        self.assertEqual(api.posts[11][1]["gateway"], "10.1.0.1")
        self.assertEqual(api.posts[11][1]["dhcp-range"], '["start-address=10.1.0.2,end-address=10.1.0.2"]')
        for body in (
            {"op": "create-net", "type": "internal", "name": "labx", "gateway": "10.10.0.1"},
            {"op": "create-net", "type": "internal", "name": "laby", "dhcp": True},
            {"op": "create-net", "type": "nat", "name": "n", "dhcp": True},
            {"op": "create-net", "type": "hostonly", "name": "host2", "cidr": "192.168.57.0/24", "dhcp": True, "dhcp_start": "192.168.57.1", "dhcp_end": "192.168.57.20"},
        ):
            with self.assertRaises(ProxmoxError):
                desk.act(body)
        moved = desk.act({"op": "set-net", "guest": "qemu", "node": "a", "vmid": 100, "net": "net0", "bridge": "nat1"})
        self.assertEqual(moved["upid"], "UPID:apply")
        self.assertEqual(api.puts[-1][1]["net0"], "virtio=AA:BB:CC:DD:EE:FF,bridge=nat1,firewall=1")
        desk.act({"op": "set-net", "guest": "lxc", "node": "a", "vmid": 101, "net": "net0", "bridge": "lab1"})
        self.assertEqual(
            api.puts[-1][1]["net0"],
            "name=eth0,bridge=lab1,hwaddr=AA:BB:CC:DD:EE:FF,ip=dhcp",
        )
        for body in (
            {"op": "set-net", "guest": "qemu", "node": "a", "vmid": 100, "net": "eth0", "bridge": "vmbr0"},
            {"op": "set-net", "guest": "qemu", "node": "a", "vmid": 100, "net": "net1", "bridge": "vmbr0"},
        ):
            with self.assertRaises(ProxmoxError):
                desk.act(body)

    def test_delete_apply_and_revert(self):
        desk, api = self._desk()
        desk.act({"op": "delete-iface", "node": "a", "iface": "vmbr8"})
        self.assertEqual(api.deletes[0][0], "/nodes/a/network/vmbr8")
        desk.act({"op": "apply-iface", "node": "a"})
        self.assertEqual(api.puts[0][0], "/nodes/a/network")
        desk.act({"op": "revert-iface", "node": "a"})
        self.assertEqual(api.deletes[1][0], "/nodes/a/network")
        desk.act({"op": "delete-net", "zone": "lab"})
        self.assertEqual(
            [path for path, _query in api.deletes[2:]],
            [
                "/cluster/sdn/vnets/vlab/subnets/lab-10.20.0.0-24",
                "/cluster/sdn/vnets/vlab",
                "/cluster/sdn/zones/lab",
            ],
        )
        desk.act({"op": "apply-sdn"})
        self.assertEqual(api.puts[1][0], "/cluster/sdn")
        desk.act({"op": "revert-sdn"})
        self.assertEqual(api.posts[0][0], "/cluster/sdn/rollback")
        with self.assertRaises(ProxmoxError):
            desk.act({"op": "delete-iface", "node": "a", "iface": "lo"})


if __name__ == "__main__":
    unittest.main()
