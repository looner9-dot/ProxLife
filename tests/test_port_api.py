"""macOS/Windows port, secure credential autofill, multiple hosts dropdown data, Agent API and MCP."""

from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

from proxmox_desk import agent_api
from proxmox_desk.__main__ import want_browser
from proxmox_desk.mcp_server import Client, handle_message
from proxmox_desk.paths import cache_dir, data_dir
from proxmox_desk.store import Store, StoreError, default_path
from proxmox_desk.web import _loopback_host, make_server


class FakeVault:
    kind = "test-keychain"

    def __init__(self):
        self.rows = {}

    def get(self, account):
        return self.rows.get(account)

    def set(self, account, secret):
        self.rows[account] = secret

    def delete(self, account):
        self.rows.pop(account, None)


class FakeDesk:
    def __init__(self, conn):
        self.conn = conn
        self.calls = []

    def overview(self, focus=None):
        return {
            "nodes": [{"name": "pve", "online": 1}],
            "guests": [
                {"kind": "qemu", "vmid": 100, "node": "pve", "name": "web", "status": "running"},
                {"kind": "lxc", "vmid": 101, "node": "pve", "name": "db", "status": "stopped"},
            ],
            "storages": [],
            "tasks": [],
        }

    def guest_info(self, node, guest, vmid):
        self.calls.append(("guest_info", node, guest, vmid))
        return {"kind": guest, "vmid": int(vmid), "node": node, "name": "web", "snapshots": [{"name": "before"}]}

    def act(self, body):
        self.calls.append(("act", dict(body)))
        return {"upid": "UPID:pve:1:test"}

    def guest_tasks(self, node, vmid):
        return {"tasks": [{"upid": "UPID:1", "vmid": vmid, "node": node}]}


class VaultAndStoreTests(unittest.TestCase):
    def test_keychain_keeps_secret_out_of_file_and_autofills(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = FakeVault()
            store = Store(Path(tmp) / "connections.json", vault=vault)
            made = store.create(
                {
                    "name": "Home",
                    "kind": "cluster",
                    "host": "10.0.0.5",
                    "auth": "password",
                    "user": "root@pam",
                    "secret": "super-secret",
                }
            )
            self.assertEqual(made["id"], store.last_id() or made["id"])
            raw = (Path(tmp) / "connections.json").read_text(encoding="utf-8")
            self.assertNotIn("super-secret", raw)
            self.assertIn("secret_ref", raw)
            self.assertEqual(vault.get("connection:" + made["id"]), "super-secret")
            self.assertEqual(store.get(made["id"])["secret"], "super-secret")
            self.assertEqual(store.reveal(made["id"])["secret"], "super-secret")
            self.assertEqual(store.vault_kind(), "test-keychain")
            updated = store.update(made["id"], {"name": "Home 2", "secret": ""})
            self.assertEqual(updated["name"], "Home 2")
            self.assertEqual(vault.get("connection:" + made["id"]), "super-secret")
            updated = store.update(made["id"], {"secret": "next-secret"})
            self.assertEqual(vault.get("connection:" + made["id"]), "next-secret")
            self.assertNotIn("next-secret", (Path(tmp) / "connections.json").read_text(encoding="utf-8"))
            store.set_last_id(made["id"])
            self.assertEqual(store.last_id(), made["id"])
            store.delete(made["id"])
            self.assertNotIn("connection:" + made["id"], vault.rows)
            self.assertEqual(store.last_id(), "")

    def test_vault_failure_falls_back_to_private_file(self):
        class BrokenVault(FakeVault):
            def set(self, account, secret):
                raise RuntimeError("locked")

        with tempfile.TemporaryDirectory() as tmp:
            store = Store(Path(tmp) / "connections.json", vault=BrokenVault())
            made = store.create(
                {"name": "A", "kind": "node", "host": "10.0.0.6", "auth": "password", "user": "root@pam", "secret": "fallback"}
            )
            raw = (Path(tmp) / "connections.json").read_text(encoding="utf-8")
            self.assertIn("fallback", raw)
            self.assertEqual(store.get(made["id"])["secret"], "fallback")

    def test_multiple_hosts_keep_order_and_last_host(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Store(Path(tmp) / "connections.json")
            base = {"kind": "node", "auth": "token", "token_name": "desk", "user": "root@pam", "secret": "tok"}
            first = store.create({**base, "name": "One", "host": "10.0.0.1"})
            second = store.create({**base, "name": "Two", "host": "10.0.0.2"})
            self.assertEqual([row["name"] for row in store.list()], ["One", "Two"])
            store.set_last_id(second["id"])
            self.assertEqual(store.last_id(), second["id"])
            self.assertEqual(store.list()[1]["id"], second["id"])
            with self.assertRaises(StoreError):
                store.set_last_id("missing")


class ApiKeyTests(unittest.TestCase):
    def test_key_is_hashed_shown_once_and_revocable(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Store(Path(tmp) / "connections.json")
            made = store.create_api_key("Claude Desktop")
            self.assertTrue(made["key"].startswith("plx_"))
            self.assertEqual(made["prefix"], made["key"][:12])
            raw = (Path(tmp) / "connections.json").read_text(encoding="utf-8")
            self.assertNotIn(made["key"], raw)
            listed = store.list_api_keys()
            self.assertEqual(listed[0]["name"], "Claude Desktop")
            self.assertNotIn("key", listed[0])
            self.assertNotIn("hash", listed[0])
            self.assertIsNotNone(store.verify_api_key(made["key"]))
            self.assertIsNone(store.verify_api_key("plx_wrong"))
            self.assertIsNone(store.verify_api_key("not-a-key"))
            store.revoke_api_key(made["id"])
            self.assertIsNone(store.verify_api_key(made["key"]))
            with self.assertRaises(StoreError):
                store.revoke_api_key(made["id"])


class PathTests(unittest.TestCase):
    def test_macos_and_windows_use_native_folders(self):
        home = Path("/Users/tester")
        self.assertEqual(data_dir("darwin", home=home), home / "Library" / "Application Support" / "ProxLife")
        self.assertEqual(cache_dir("darwin", home=home), home / "Library" / "Caches" / "ProxLife")
        self.assertEqual(data_dir("nt", {"APPDATA": "/tmp/roam"}, home=home), Path("/tmp/roam") / "proxmox-desk")
        self.assertEqual(cache_dir("nt", {"LOCALAPPDATA": "/tmp/local"}, home=home), Path("/tmp/local") / "ProxLife" / "Cache")
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch("pathlib.Path.home", return_value=Path(tmp)):
                self.assertEqual(default_path("darwin"), Path(tmp) / "Library" / "Application Support" / "ProxLife" / "connections.json")

    def test_mac_does_not_force_browser_and_loopback_host_check(self):
        self.assertFalse(want_browser(["prog"], "darwin", {}))
        self.assertTrue(want_browser(["prog", "--browser"], "darwin", {}))
        self.assertTrue(_loopback_host("127.0.0.1:8000"))
        self.assertTrue(_loopback_host("localhost:8000"))
        self.assertTrue(_loopback_host("[::1]:8000"))
        self.assertFalse(_loopback_host("evil.example:8000"))


class AgentApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.tmp.name) / "connections.json")
        self.conn = self.store.create(
            {
                "name": "Lab",
                "kind": "cluster",
                "host": "10.0.0.5",
                "auth": "password",
                "user": "root@pam",
                "secret": "pw",
            }
        )
        self.key = self.store.create_api_key("agent")["key"]
        self.fakes = []
        app = make_server(self.store)
        holder = self

        def factory(conn):
            desk = FakeDesk(conn)
            holder.fakes.append(desk)
            return desk

        app.desk_factory = factory
        self.app = app
        self.thread = threading.Thread(target=app.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{app.server_address[1]}"

    def tearDown(self):
        self.app.shutdown()
        self.app.server_close()
        self.thread.join(timeout=3)
        self.tmp.cleanup()

    def call(self, method, path, body=None, key=None, headers=None):
        data = None if body is None else json.dumps(body).encode()
        request = urllib.request.Request(self.base + path, data=data, method=method)
        if data is not None:
            request.add_header("Content-Type", "application/json")
        if key:
            request.add_header("Authorization", "Bearer " + key)
        for name, value in (headers or {}).items():
            request.add_header(name, value)
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status, json.loads(response.read().decode())
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode())

    def test_auth_and_key_formats(self):
        status, data = self.call("GET", "/api/v1/health")
        self.assertEqual(status, 200)
        self.assertTrue(data["ok"])
        status, data = self.call("GET", "/api/v1/hosts")
        self.assertEqual(status, 401)
        self.assertFalse(data["ok"])
        status, data = self.call("GET", "/api/v1/hosts", key=self.key)
        self.assertEqual(status, 200)
        self.assertEqual(data["data"]["hosts"][0]["name"], "Lab")
        self.assertNotIn("secret", data["data"]["hosts"][0])
        status, data = self.call("GET", "/api/v1/hosts", headers={"X-API-Key": self.key})
        self.assertEqual(status, 200)
        status, data = self.call("GET", "/api/v1/openapi.json")
        self.assertEqual(status, 200)
        self.assertIn("/api/v1/hosts/{host_id}/guests/{kind}/{vmid}/action", data["data"]["paths"])
        status, _ = self.call("GET", "/api/v1/hosts", key="plx_wrong")
        self.assertEqual(status, 401)

    def test_guest_list_action_snapshot_and_audit(self):
        host = self.conn["id"]
        status, data = self.call("GET", f"/api/v1/hosts/{host}/guests?kind=lxc&status=stopped", key=self.key)
        self.assertEqual(status, 200)
        self.assertEqual([g["vmid"] for g in data["data"]["guests"]], [101])
        status, data = self.call("GET", f"/api/v1/hosts/{host}/guests/qemu/100", key=self.key)
        self.assertEqual(status, 200)
        self.assertEqual(data["data"]["node"], "pve")
        status, data = self.call(
            "POST",
            f"/api/v1/hosts/{host}/guests/qemu/100/action",
            {"action": "start"},
            key=self.key,
        )
        self.assertEqual(status, 200)
        self.assertTrue(data["data"]["upid"].startswith("UPID:"))
        action = self.fakes[-1].calls[-1][1]
        self.assertEqual(action, {"op": "guest", "guest": "qemu", "vmid": 100, "node": "pve", "action": "start"})
        status, data = self.call(
            "POST",
            f"/api/v1/hosts/{host}/guests/lxc/101/snapshot",
            {"action": "create", "name": "before-upgrade", "description": "x"},
            key=self.key,
        )
        self.assertEqual(status, 200)
        status, _ = self.call(
            "POST",
            f"/api/v1/hosts/{host}/guests/lxc/101/action",
            {"action": "suspend"},
            key=self.key,
        )
        self.assertEqual(status, 400)
        entries = self.store.read_audit()
        self.assertTrue(entries)
        self.assertEqual(entries[0]["key_name"], "agent")
        self.assertEqual(entries[0]["host_id"], host)
        self.assertTrue((Path(self.tmp.name) / "api-audit.jsonl").is_file())

    def test_ui_credentials_autofill_requires_ui_header(self):
        host = self.conn["id"]
        status, data = self.call("GET", f"/api/connections/{host}/credentials")
        self.assertEqual(status, 403)
        status, data = self.call(
            "GET",
            f"/api/connections/{host}/credentials",
            headers={"X-Proxlife-UI": "1"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(data["secret"], "pw")
        self.assertEqual(data["user"], "root@pam")
        status, data = self.call("POST", "/api/last-host", {"id": host}, headers={"X-Proxlife-UI": "1"})
        self.assertEqual(status, 200)
        self.assertEqual(self.store.last_id(), host)

    def test_audit_redacts_secret_fields(self):
        red = agent_api.redact({"op": "create-lxc", "password": "hunter2", "nested": {"secret": "x"}, "cores": 2})
        self.assertEqual(red["password"], "***")
        self.assertEqual(red["nested"]["secret"], "***")
        self.assertEqual(red["cores"], 2)


class McpTests(unittest.TestCase):
    def test_initialize_and_tool_list(self):
        init = handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}})
        self.assertEqual(init["result"]["protocolVersion"], "2024-11-05")
        self.assertEqual(init["result"]["serverInfo"]["name"], "proxlife")
        listed = handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        names = [tool["name"] for tool in listed["result"]["tools"]]
        self.assertIn("list_hosts", names)
        self.assertIn("guest_action", names)
        self.assertIn("create_guest", names)
        self.assertIsNone(handle_message({"jsonrpc": "2.0", "method": "notifications/initialized"}))

    def test_tool_call_uses_agent_api(self):
        seen = []

        class FakeClient(Client):
            def request(self, method, path, body=None, query=None):
                seen.append((method, path, body, query))
                return {"guests": [{"vmid": 100}]}

        response = handle_message(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "list_guests", "arguments": {"host_id": "abc", "kind": "qemu"}},
            },
            client=FakeClient(),
        )
        self.assertIn("100", response["result"]["content"][0]["text"])
        self.assertEqual(seen[0][0], "GET")
        self.assertEqual(seen[0][1], "/api/v1/hosts/abc/guests")
        self.assertEqual(seen[0][3]["kind"], "qemu")
        error = handle_message(
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "nope", "arguments": {}}},
            client=FakeClient(),
        )
        self.assertTrue(error["result"]["isError"])


if __name__ == "__main__":
    unittest.main()
