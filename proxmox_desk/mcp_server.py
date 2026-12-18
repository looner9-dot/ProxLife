"""MCP-сервер для ИИ-агентов (Claude Desktop, Claude Code, Codex, Cursor).

Транспорт: stdio, JSON-RPC 2.0 по одному сообщению на строку.
Запуск: PROXLIFE_API_KEY=plx_... python -m proxmox_desk.mcp_server
Адрес приложения берётся из PROXLIFE_URL или из runtime.json работающего ProxLife.
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

from proxmox_desk import __version__
from proxmox_desk.runtime import read_runtime


class McpError(Exception):
    pass


class Client:
    def __init__(self, base_url: str = "", api_key: str = "") -> None:
        self.base_url = (base_url or os.environ.get("PROXLIFE_URL") or "").rstrip("/")
        self.api_key = api_key or os.environ.get("PROXLIFE_API_KEY") or ""

    def _base(self) -> str:
        if not self.base_url:
            runtime = read_runtime()
            self.base_url = str(runtime.get("url") or "").rstrip("/")
        if not self.base_url:
            raise McpError("ProxLife is not running. Start the ProxLife app first.")
        return self.base_url

    def request(self, method: str, path: str, body: dict | None = None, query: dict | None = None) -> dict:
        if not self.api_key:
            raise McpError("PROXLIFE_API_KEY is not set. Create a key in ProxLife → AI / API and set the env var.")
        url = self._base() + path
        if query:
            clean = {key: value for key, value in query.items() if value not in (None, "")}
            if clean:
                url += "?" + urllib.parse.urlencode(clean)
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Authorization": f"Bearer {self.api_key}", "Accept": "application/json"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=120) as response:
                raw = response.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", "replace")
            try:
                parsed = json.loads(raw)
                message = parsed.get("error") or raw
            except json.JSONDecodeError:
                message = raw or f"HTTP {exc.code}"
            raise McpError(str(message)) from None
        except urllib.error.URLError as exc:
            raise McpError(f"ProxLife is not reachable at {self.base_url}: {exc.reason}") from None
        try:
            parsed = json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            raise McpError("ProxLife returned a non-JSON response") from None
        if isinstance(parsed, dict) and parsed.get("ok") is False:
            raise McpError(str(parsed.get("error") or "request failed"))
        if isinstance(parsed, dict) and "data" in parsed:
            return parsed["data"]
        return parsed


def _quote(value: object) -> str:
    return urllib.parse.quote(str(value), safe="")


def _host(path: str) -> str:
    return "/api/v1" + path


_H = {"type": "string", "description": "Host id from list_hosts"}
_KIND = {"type": "string", "enum": ["qemu", "lxc"], "description": "qemu = VM, lxc = container"}
_VMID = {"type": ["integer", "string"], "description": "Guest numeric id"}

TOOLS = [
    {
        "name": "list_hosts",
        "description": "List saved Proxmox VE clusters, standalone nodes and PBS servers (no secrets).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "get_overview",
        "description": "Overview of a host: nodes, guests (VMs/LXCs), storages, tasks. Optional focus on one node or guest for live metrics.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "host_id": _H,
                "kind": {"type": "string", "enum": ["node", "qemu", "lxc"]},
                "node": {"type": "string"},
                "vmid": _VMID,
            },
            "required": ["host_id"],
        },
    },
    {
        "name": "list_guests",
        "description": "List VMs and LXC containers on a host, with optional filters.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "host_id": _H,
                "kind": _KIND,
                "status": {"type": "string", "description": "running, stopped, paused"},
                "node": {"type": "string"},
                "search": {"type": "string", "description": "Match name, VMID or node"},
            },
            "required": ["host_id"],
        },
    },
    {
        "name": "get_guest",
        "description": "Details for one guest: status, CPU/memory, disks, network, addresses and snapshots.",
        "inputSchema": {
            "type": "object",
            "properties": {"host_id": _H, "kind": _KIND, "vmid": _VMID, "node": {"type": "string"}},
            "required": ["host_id", "kind", "vmid"],
        },
    },
    {
        "name": "guest_action",
        "description": "Power action on a guest: start, shutdown, stop, reboot, suspend, resume, reset. LXC supports start/shutdown/stop/reboot.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "host_id": _H,
                "kind": _KIND,
                "vmid": _VMID,
                "action": {"type": "string", "enum": ["start", "shutdown", "stop", "reboot", "suspend", "resume", "reset"]},
                "node": {"type": "string"},
            },
            "required": ["host_id", "kind", "vmid", "action"],
        },
    },
    {
        "name": "create_guest",
        "description": "Create a VM or LXC container. For qemu: node, vmid, name, cores, memory, disk, storage (optional iso, bridge, ostype, sockets, vga, cpu, agent, nonet). For lxc: node, vmid, name, cores, memory, disk, storage, template, password or ssh, optional bridge, ip, gw, unprivileged, nesting, vlan.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "host_id": _H,
                "kind": _KIND,
                "config": {"type": "object", "description": "Creation parameters passed to Proxmox"},
            },
            "required": ["host_id", "kind", "config"],
        },
    },
    {
        "name": "snapshot_guest",
        "description": "Create, roll back or delete a snapshot of a guest.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "host_id": _H,
                "kind": _KIND,
                "vmid": _VMID,
                "action": {"type": "string", "enum": ["create", "rollback", "delete"]},
                "name": {"type": "string", "description": "Snapshot name: letter then letters/digits/_/-"},
                "description": {"type": "string"},
                "ram": {"type": "boolean", "description": "Include RAM state (QEMU only)"},
                "node": {"type": "string"},
            },
            "required": ["host_id", "kind", "vmid", "action", "name"],
        },
    },
    {
        "name": "migrate_guest",
        "description": "Migrate a VM or container to another node in the same cluster.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "host_id": _H,
                "kind": _KIND,
                "vmid": _VMID,
                "target": {"type": "string", "description": "Target node name"},
                "online": {"type": "boolean"},
                "node": {"type": "string"},
            },
            "required": ["host_id", "kind", "vmid", "target"],
        },
    },
    {
        "name": "backup_guest",
        "description": "Run a vzdump backup of a guest to a node storage.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "host_id": _H,
                "kind": _KIND,
                "vmid": _VMID,
                "storage": {"type": "string"},
                "mode": {"type": "string", "enum": ["snapshot", "suspend", "stop"]},
                "node": {"type": "string"},
            },
            "required": ["host_id", "kind", "vmid", "storage"],
        },
    },
    {
        "name": "edit_guest",
        "description": "Edit guest settings: name, cores, memory, onboot, description, tags, ostype (QEMU).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "host_id": _H,
                "kind": _KIND,
                "vmid": _VMID,
                "changes": {"type": "object", "description": "Fields to change"},
                "node": {"type": "string"},
            },
            "required": ["host_id", "kind", "vmid", "changes"],
        },
    },
    {
        "name": "list_tasks",
        "description": "List recent tasks on a host, or fetch a single task when node and upid are given.",
        "inputSchema": {
            "type": "object",
            "properties": {"host_id": _H, "node": {"type": "string"}, "upid": {"type": "string"}, "log": {"type": "boolean"}},
            "required": ["host_id"],
        },
    },
    {
        "name": "list_backups",
        "description": "List vzdump backup files for a node, or backup schedules when node is omitted.",
        "inputSchema": {
            "type": "object",
            "properties": {"host_id": _H, "node": {"type": "string"}},
            "required": ["host_id"],
        },
    },
    {
        "name": "list_pbs_snapshots",
        "description": "List snapshots in a Proxmox Backup Server datastore.",
        "inputSchema": {
            "type": "object",
            "properties": {"host_id": _H, "store": {"type": "string"}},
            "required": ["host_id", "store"],
        },
    },
    {
        "name": "run_action",
        "description": "Power-user action matching the desktop API. Body.op: guest, node, vzdump, backup-job, delete-backup-job, delete-backup, delete-media, verify, gc, forget, restore, migrate, snapshot, create-vm, create-lxc, config, create-iface, delete-iface, apply-iface, revert-iface, create-net, set-net, delete-net, apply-sdn, revert-sdn. Use list_guests/get_guest/overview first to read current state.",
        "inputSchema": {
            "type": "object",
            "properties": {"host_id": _H, "action": {"type": "object", "description": "Object with op and its parameters"}},
            "required": ["host_id", "action"],
        },
    },
    {
        "name": "get_audit",
        "description": "Recent agent actions recorded by ProxLife (secrets redacted).",
        "inputSchema": {"type": "object", "properties": {"limit": {"type": "integer", "default": 50}}},
    },
]


def call_tool(client: Client, name: str, args: dict | None):
    args = args or {}
    def host(host_id):
        return _quote(host_id)
    if name == "list_hosts":
        return client.request("GET", _host("/hosts"))
    if name == "get_overview":
        query = {"kind": args.get("kind"), "node": args.get("node"), "vmid": args.get("vmid")}
        return client.request("GET", _host(f"/hosts/{host(args['host_id'])}/overview"), query=query)
    if name == "list_guests":
        query = {key: args.get(key) for key in ("kind", "status", "node", "search")}
        return client.request("GET", _host(f"/hosts/{host(args['host_id'])}/guests"), query=query)
    if name == "get_guest":
        path = _host(f"/hosts/{host(args['host_id'])}/guests/{_quote(args['kind'])}/{_quote(args['vmid'])}")
        return client.request("GET", path, query={"node": args.get("node")})
    if name == "guest_action":
        path = _host(f"/hosts/{host(args['host_id'])}/guests/{_quote(args['kind'])}/{_quote(args['vmid'])}/action")
        return client.request("POST", path, {"action": args.get("action"), "node": args.get("node")})
    if name == "create_guest":
        path = _host(f"/hosts/{host(args['host_id'])}/guests")
        config = dict(args.get("config") or {})
        config["kind"] = args.get("kind")
        return client.request("POST", path, config)
    if name == "snapshot_guest":
        path = _host(f"/hosts/{host(args['host_id'])}/guests/{_quote(args['kind'])}/{_quote(args['vmid'])}/snapshot")
        body = {key: args.get(key) for key in ("action", "name", "description", "ram", "node")}
        return client.request("POST", path, body)
    if name == "migrate_guest":
        path = _host(f"/hosts/{host(args['host_id'])}/guests/{_quote(args['kind'])}/{_quote(args['vmid'])}/migrate")
        body = {key: args.get(key) for key in ("target", "online", "node")}
        return client.request("POST", path, body)
    if name == "backup_guest":
        path = _host(f"/hosts/{host(args['host_id'])}/guests/{_quote(args['kind'])}/{_quote(args['vmid'])}/backup")
        body = {key: args.get(key) for key in ("storage", "mode", "node")}
        return client.request("POST", path, body)
    if name == "edit_guest":
        path = _host(f"/hosts/{host(args['host_id'])}/guests/{_quote(args['kind'])}/{_quote(args['vmid'])}/config")
        body = {**(args.get("changes") or {}), "node": args.get("node")}
        return client.request("POST", path, body)
    if name == "list_tasks":
        if args.get("upid"):
            path = _host(f"/hosts/{host(args['host_id'])}/" + ("task-log" if args.get("log") else "task"))
            return client.request("GET", path, query={"node": args.get("node"), "upid": args.get("upid")})
        return client.request("GET", _host(f"/hosts/{host(args['host_id'])}/tasks"), query={"node": args.get("node")})
    if name == "list_backups":
        if args.get("node"):
            return client.request("GET", _host(f"/hosts/{host(args['host_id'])}/backups"), query={"node": args.get("node")})
        return client.request("GET", _host(f"/hosts/{host(args['host_id'])}/backup-jobs"))
    if name == "list_pbs_snapshots":
        return client.request("GET", _host(f"/hosts/{host(args['host_id'])}/snapshots"), query={"store": args.get("store")})
    if name == "run_action":
        return client.request("POST", _host(f"/hosts/{host(args['host_id'])}/act"), args.get("action") or {})
    if name == "get_audit":
        return client.request("GET", _host("/audit"), query={"limit": args.get("limit")})
    raise McpError(f"Unknown tool: {name}")


def handle_message(message: dict, client: Client | None = None) -> dict | None:
    if not isinstance(message, dict):
        return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid request"}}
    method = message.get("method")
    msg_id = message.get("id")
    if method is None:
        return None
    if method == "notifications/initialized" or (isinstance(method, str) and method.startswith("notifications/")):
        return None
    if method == "initialize":
        requested = ""
        params = message.get("params") or {}
        if isinstance(params, dict):
            requested = str(params.get("protocolVersion") or "")
        protocol = requested if requested else "2024-11-05"
        result = {
            "protocolVersion": protocol,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": "proxlife", "version": __version__},
            "instructions": "ProxLife controls Proxmox VE and Proxmox Backup. Call list_hosts first, then list_guests/get_guest. Mutating calls are audited. Ask the user before destructive actions.",
        }
        return {"jsonrpc": "2.0", "id": msg_id, "result": result}
    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        params = message.get("params") or {}
        name = params.get("name") if isinstance(params, dict) else ""
        args = params.get("arguments") if isinstance(params, dict) else {}
        try:
            data = call_tool(client or Client(), str(name), args if isinstance(args, dict) else {})
            text = json.dumps(data, ensure_ascii=False, indent=2)
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {"content": [{"type": "text", "text": text}], "structuredContent": {"data": data}},
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {"content": [{"type": "text", "text": f"Error: {exc}"}], "isError": True},
            }
    if method == "resources/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"resources": []}}
    if method == "prompts/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"prompts": []}}
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def serve(stream_in=None, stream_out=None, client: Client | None = None) -> None:
    source = stream_in or sys.stdin
    sink = stream_out or sys.stdout
    for line in source:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            response = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
        else:
            response = handle_message(message, client=client)
        if response is not None:
            sink.write(json.dumps(response, ensure_ascii=False) + "\n")
            sink.flush()


def main() -> None:
    if "--list-tools" in sys.argv:
        print(json.dumps(TOOLS, ensure_ascii=False, indent=2))
        return
    for stream in (sys.stdin, sys.stdout):
        try:
            stream.reconfigure(encoding="utf-8", newline="\n")
        except Exception:
            pass
    serve()


if __name__ == "__main__":
    main()
