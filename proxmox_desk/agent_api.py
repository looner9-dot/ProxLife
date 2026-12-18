"""REST API для ИИ-агентов: /api/v1/*.

Доступ только по ключу (Authorization: Bearer plx_... или X-API-Key).
Сервер по-прежнему слушает только 127.0.0.1, поэтому API доступен локальным
агентам, MCP-серверу и скриптам на этом компьютере.
"""

from __future__ import annotations

import html
import json
import time
import urllib.parse
from typing import Callable

from proxmox_desk import __version__
from proxmox_desk.client import ProxmoxError
from proxmox_desk.service import Desk
from proxmox_desk.store import Store, StoreError, public

_ACTIONS = {"qemu": {"start", "shutdown", "stop", "reboot", "suspend", "resume", "reset"}, "lxc": {"start", "shutdown", "stop", "reboot"}}
_SENSITIVE = {"password", "secret", "token", "ssh", "ssh-public-keys", "ssh_keys", "new_password"}


def extract_token(headers) -> str:
    auth = ""
    if headers is not None:
        auth = headers.get("Authorization") or headers.get("authorization") or ""
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    api_key = headers.get("X-API-Key") or headers.get("x-api-key") or "" if headers is not None else ""
    return api_key.strip()


def redact(value, depth: int = 0):
    if depth > 6:
        return "..."
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            if str(key).lower() in _SENSITIVE:
                result[key] = "***"
            else:
                result[key] = redact(item, depth + 1)
        return result
    if isinstance(value, list):
        return [redact(item, depth + 1) for item in value[:100]]
    if isinstance(value, str) and len(value) > 1000:
        return value[:1000] + "…"
    return value


def _guest_kind(value: object) -> str:
    kind = str(value or "").strip().lower()
    if kind in ("qemu", "vm", "kvm"):
        return "qemu"
    if kind in ("lxc", "ct", "container"):
        return "lxc"
    raise StoreError("kind must be qemu or lxc")


def _vmid(value: object) -> int:
    if isinstance(value, bool):
        raise StoreError("vmid must be a number")
    try:
        number = int(str(value))
    except (TypeError, ValueError):
        raise StoreError("vmid must be a number") from None
    if number < 1 or number > 999_999_999:
        raise StoreError("vmid out of range")
    return number


def _resolve_node(desk: Desk, kind: str, vmid: int, given: object) -> str:
    node = str(given or "").strip()
    if node:
        return node
    view = desk.overview() or {}
    for guest in view.get("guests") or []:
        if guest.get("kind") == kind and str(guest.get("vmid")) == str(vmid):
            found = str(guest.get("node") or "")
            if found:
                return found
    raise StoreError("guest not found; pass node explicitly", 404)


def _territory(parts: list[str], method: str, query: dict, body: dict, desk: Desk, store: Store) -> object:
    head = parts[0]
    tail = parts[1:]
    if head in ("vms", "containers") and not tail and method == "POST":
        op = "create-vm" if head == "vms" else "create-lxc"
        return desk.act({**body, "op": op})

    if head == "guests":
        if not tail:
            if method == "GET":
                view = desk.overview() or {}
                guests = list(view.get("guests") or [])
                kind_filter = str(query.get("kind") or "").strip().lower()
                if kind_filter:
                    wanted = _guest_kind(kind_filter)
                    guests = [g for g in guests if g.get("kind") == wanted]
                status_filter = str(query.get("status") or "").strip().lower()
                if status_filter:
                    guests = [g for g in guests if str(g.get("status") or "").lower() == status_filter]
                node_filter = str(query.get("node") or "").strip()
                if node_filter:
                    guests = [g for g in guests if g.get("node") == node_filter]
                text = str(query.get("search") or "").strip().lower()
                if text:
                    guests = [
                        g
                        for g in guests
                        if text in str(g.get("name") or "").lower()
                        or text in str(g.get("vmid") or "")
                        or text in str(g.get("node") or "").lower()
                    ]
                return {"guests": guests, "count": len(guests), "nodes": view.get("nodes") or []}
            if method == "POST":
                kind = _guest_kind(body.get("kind") or body.get("type") or "qemu")
                op = "create-vm" if kind == "qemu" else "create-lxc"
                return desk.act({**body, "op": op})
            raise StoreError("method not allowed", 405)
        if len(tail) >= 2:
            kind = _guest_kind(tail[0])
            vmid = _vmid(tail[1])
            rest = tail[2:]
            if not rest and method == "GET":
                node = _resolve_node(desk, kind, vmid, query.get("node"))
                return desk.guest_info(node, kind, vmid)
            if rest == ["action"] and method == "POST":
                action = str(body.get("action") or "").strip()
                if action not in _ACTIONS[kind]:
                    raise StoreError(f"action must be one of: {', '.join(sorted(_ACTIONS[kind]))}")
                node = _resolve_node(desk, kind, vmid, body.get("node") or query.get("node"))
                return desk.act({"op": "guest", "guest": kind, "vmid": vmid, "node": node, "action": action})
            if rest == ["snapshots"] and method == "GET":
                node = _resolve_node(desk, kind, vmid, query.get("node"))
                info = desk.guest_info(node, kind, vmid)
                return {"snapshots": info.get("snapshots") or [], "snap_error": info.get("snap_error") or ""}
            if rest == ["snapshot"] and method == "POST":
                node = _resolve_node(desk, kind, vmid, body.get("node") or query.get("node"))
                action = str(body.get("action") or "").strip()
                if action not in ("create", "rollback", "delete"):
                    raise StoreError("snapshot action must be create, rollback or delete")
                payload = {
                    "op": "snapshot",
                    "guest": kind,
                    "node": node,
                    "vmid": vmid,
                    "action": action,
                    "name": body.get("name"),
                    "description": body.get("description", ""),
                    "ram": body.get("ram", False),
                }
                return desk.act(payload)
            if rest == ["migrate"] and method == "POST":
                node = _resolve_node(desk, kind, vmid, body.get("node") or query.get("node"))
                payload = {
                    "op": "migrate",
                    "guest": kind,
                    "node": node,
                    "vmid": vmid,
                    "target": body.get("target"),
                    "online": body.get("online", False),
                    "with_local_disks": body.get("with_local_disks", True),
                }
                return desk.act(payload)
            if rest == ["backup"] and method == "POST":
                node = _resolve_node(desk, kind, vmid, body.get("node") or query.get("node"))
                payload = {
                    "op": "vzdump",
                    "node": node,
                    "vmid": vmid,
                    "storage": body.get("storage"),
                    "mode": body.get("mode") or "snapshot",
                }
                return desk.act(payload)
            if rest == ["config"] and method in ("POST", "PUT", "PATCH"):
                node = _resolve_node(desk, kind, vmid, body.get("node") or query.get("node"))
                payload = {**body, "op": "config", "guest": kind, "node": node, "vmid": vmid}
                return desk.act(payload)
            if rest == ["tasks"] and method == "GET":
                node = _resolve_node(desk, kind, vmid, query.get("node"))
                return desk.guest_tasks(node, vmid)
        raise StoreError("not found", 404)
    raise StoreError("not found", 404)


def _host_route(conn_id: str, parts: list[str], method: str, query: dict, body: dict, store: Store, desk_factory) -> tuple[object, dict]:
    if not parts:
        if method == "GET":
            return public(store.get(conn_id)), {}
        if method in ("PUT", "PATCH"):
            return store.update(conn_id, body), {}
        if method == "DELETE":
            store.delete(conn_id)
            return {"deleted": conn_id}, {}
        raise StoreError("method not allowed", 405)
    conn = store.get(conn_id)
    desk = desk_factory(conn)
    head = parts[0]
    tail = parts[1:]
    if head == "overview" and not tail and method == "GET":
        focus = {"kind": query.get("kind", ""), "node": query.get("node", ""), "vmid": query.get("vmid", "")}
        return desk.overview(focus), {}
    if head in ("guests", "vms", "containers") and method in ("GET", "POST"):
        return _territory(parts, method, query, body, desk, store), {}
    if head == "nodes" and not tail and method == "GET":
        view = desk.overview() or {}
        return {"nodes": view.get("nodes") or []}, {}
    if head == "node" and not tail and method == "GET":
        return desk.node_info(str(query.get("name") or "")), {}
    if head == "series" and not tail and method == "GET":
        return desk.series(
            str(query.get("scope") or ""),
            str(query.get("node") or ""),
            query.get("vmid", ""),
            str(query.get("timeframe") or "hour"),
        ), {}
    if head == "tasks" and not tail and method == "GET":
        node = str(query.get("node") or "")
        upid = str(query.get("upid") or "")
        if upid:
            return desk.task(node, upid), {}
        view = desk.overview() or {}
        return {"tasks": view.get("tasks") or []}, {}
    if head == "task" and not tail and method == "GET":
        return desk.task(str(query.get("node") or ""), str(query.get("upid") or "")), {}
    if head == "task-log" and not tail and method == "GET":
        return desk.task_log(str(query.get("node") or ""), str(query.get("upid") or "")), {}
    if head == "backups" and not tail and method == "GET":
        return desk.backups(str(query.get("node") or "")), {}
    if head == "backup-jobs" and not tail and method == "GET":
        return desk.backup_jobs(), {}
    if head == "snapshots" and not tail and method == "GET":
        return desk.snapshots(str(query.get("store") or "")), {}
    if head == "restore-targets" and not tail and method == "GET":
        return desk.restore_targets(), {}
    if head == "media" and not tail and method == "GET":
        return desk.media(str(query.get("node") or ""), str(query.get("content") or "")), {}
    if head == "library" and not tail and method == "GET":
        return desk.library(str(query.get("node") or "")), {}
    if head == "nextid" and not tail and method == "GET":
        return desk.next_vmid(), {}
    if head == "act" and not tail and method == "POST":
        return desk.act(body), {}
    if (head in ("guests", "vms", "containers")) and method == "GET":
        return _territory(parts, method, query, body, desk, store), {}
    raise StoreError("not found", 404)


def _route(store: Store, method: str, parts: list[str], query: dict, body: dict, base_url: str, desk_factory=None) -> tuple[object, dict]:
    desk_factory = desk_factory or Desk
    if not parts:
        return {
            "name": "ProxLife Agent API",
            "version": __version__,
            "docs": base_url + "/api/v1/docs",
            "openapi": base_url + "/api/v1/openapi.json",
        }, {}
    head = parts[0]
    tail = parts[1:]
    if head == "health" and not tail and method == "GET":
        return {"ok": True, "version": __version__}, {}
    if head == "openapi.json" and not tail and method == "GET":
        return openapi_spec(base_url), {}
    if head == "audit" and not tail and method == "GET":
        limit = query.get("limit") or 100
        return {"entries": store.read_audit(int(limit))}, {}
    if head == "hosts":
        if not tail:
            if method == "GET":
                return {"hosts": store.list(), "count": len(store.list())}, {}
            if method == "POST":
                created = store.create(body)
                return created, {"host_id": created.get("id")}
            raise StoreError("method not allowed", 405)
        conn_id = tail[0]
        rest = tail[1:]
        if rest and rest[0] == "guests" and len(rest) >= 3:
            return _host_route(conn_id, rest, method, query, body, store, desk_factory)
        if not rest and method in ("GET", "PUT", "PATCH", "DELETE"):
            payload, meta = _host_route(conn_id, [], method, query, body, store, desk_factory)
            meta["host_id"] = conn_id
            return payload, meta
        payload, meta = _host_route(conn_id, rest, method, query, body, store, desk_factory)
        meta.setdefault("host_id", conn_id)
        return payload, meta
    raise StoreError("not found", 404)


def dispatch(store: Store, method: str, parts: list[str], query: dict, body: dict, headers, base_url: str, desk_factory=None) -> tuple[int, dict]:
    """Возвращает (HTTP-статус, JSON-ответ). Все ответы в оболочке ok/data/error."""
    started = time.monotonic()
    public_routes = (
        not parts
        or parts == ["health"]
        or parts == ["openapi.json"]
    )
    key = None
    if not public_routes or method != "GET":
        token = extract_token(headers)
        key = store.verify_api_key(token) if token else None
        if not key:
            return 401, {
                "ok": False,
                "error": "API key required. Send Authorization: Bearer plx_... or X-API-Key. Create a key in ProxLife → AI / API.",
            }
    audit_info = {}
    try:
        payload, meta = _route(store, method, parts, query, body, base_url, desk_factory=desk_factory)
        status = 200
        response = {"ok": True, "data": payload}
        audit_info = meta
    except (StoreError, ProxmoxError) as exc:
        status = int(getattr(exc, "status", 400) or 400)
        response = {"ok": False, "error": str(exc), "status": status}
    except Exception:
        status = 500
        response = {"ok": False, "error": "internal error", "status": 500}
    if not public_routes or method != "GET":
        path = "/api/v1" + ("/" + "/".join(parts) if parts else "")
        store.append_audit(
            {
                "ts": int(time.time()),
                "key_id": (key or {}).get("id", ""),
                "key_name": (key or {}).get("name", ""),
                "key_prefix": (key or {}).get("prefix", ""),
                "method": method,
                "path": path,
                "host_id": audit_info.get("host_id", parts[1] if parts and parts[0] == "hosts" and len(parts) > 1 else ""),
                "status": status,
                "duration_ms": int((time.monotonic() - started) * 1000),
                "action": body.get("op") or body.get("action") or "",
                "body": redact(body) if method != "GET" else {},
            }
        )
    return status, response


def openapi_spec(base_url: str) -> dict:
    host_id = {"name": "host_id", "in": "path", "required": True, "schema": {"type": "string"}}
    op_body = {"required": True, "content": {"application/json": {"schema": {"type": "object"}}}}
    ok = {"description": "OK, envelope {ok: true, data: ...}"}
    paths = {
        "/api/v1/health": {"get": {"summary": "Health check (no key)", "responses": {"200": ok}}},
        "/api/v1/openapi.json": {"get": {"summary": "OpenAPI document (no key)", "responses": {"200": ok}}},
        "/api/v1/hosts": {
            "get": {"summary": "List saved Proxmox VE clusters, nodes and PBS servers", "responses": {"200": ok}},
            "post": {"summary": "Add a host", "requestBody": op_body, "responses": {"200": ok}},
        },
        "/api/v1/hosts/{host_id}": {
            "get": {"summary": "Get one host", "parameters": [host_id], "responses": {"200": ok}},
            "put": {"summary": "Update a host", "parameters": [host_id], "requestBody": op_body, "responses": {"200": ok}},
            "delete": {"summary": "Remove a host", "parameters": [host_id], "responses": {"200": ok}},
        },
        "/api/v1/hosts/{host_id}/overview": {
            "get": {
                "summary": "Full overview: nodes, guests, storages, tasks. Optional focus: kind=node|qemu|lxc, node, vmid",
                "parameters": [host_id, {"name": "kind", "in": "query", "schema": {"type": "string"}}, {"name": "node", "in": "query", "schema": {"type": "string"}}, {"name": "vmid", "in": "query", "schema": {"type": "string"}}],
                "responses": {"200": ok},
            }
        },
        "/api/v1/hosts/{host_id}/guests": {
            "get": {
                "summary": "List VMs and LXCs with optional filters kind, status, node, search",
                "parameters": [host_id, {"name": "kind", "in": "query", "schema": {"type": "string", "enum": ["qemu", "lxc"]}}, {"name": "status", "in": "query", "schema": {"type": "string"}}, {"name": "node", "in": "query", "schema": {"type": "string"}}, {"name": "search", "in": "query", "schema": {"type": "string"}}],
                "responses": {"200": ok},
            },
            "post": {"summary": "Create a guest. body.kind=qemu runs create-vm, lxc runs create-lxc (same fields as the desktop wizard)", "parameters": [host_id], "requestBody": op_body, "responses": {"200": ok}},
        },
        "/api/v1/hosts/{host_id}/vms": {"post": {"summary": "Create a QEMU VM (body fields match desk.act op=create-vm)", "parameters": [host_id], "requestBody": op_body, "responses": {"200": ok}}},
        "/api/v1/hosts/{host_id}/containers": {"post": {"summary": "Create an LXC container (body fields match desk.act op=create-lxc)", "parameters": [host_id], "requestBody": op_body, "responses": {"200": ok}}},
        "/api/v1/hosts/{host_id}/guests/{kind}/{vmid}": {
            "get": {"summary": "Guest details, disks, network, snapshots. kind=qemu|lxc, optional node query", "parameters": [host_id, {"name": "kind", "in": "path", "required": True, "schema": {"type": "string"}}, {"name": "vmid", "in": "path", "required": True, "schema": {"type": "integer"}}, {"name": "node", "in": "query", "schema": {"type": "string"}}], "responses": {"200": ok}},
        },
        "/api/v1/hosts/{host_id}/guests/{kind}/{vmid}/action": {
            "post": {"summary": "Power action: start, shutdown, stop, reboot, suspend, resume, reset (QEMU); LXC supports start/shutdown/stop/reboot", "parameters": [host_id, {"name": "kind", "in": "path", "required": True, "schema": {"type": "string"}}, {"name": "vmid", "in": "path", "required": True, "schema": {"type": "integer"}}], "requestBody": {"required": True, "content": {"application/json": {"schema": {"type": "object", "properties": {"action": {"type": "string"}, "node": {"type": "string"}}, "required": ["action"]}}}}, "responses": {"200": ok}},
        },
        "/api/v1/hosts/{host_id}/guests/{kind}/{vmid}/snapshots": {"get": {"summary": "List snapshots", "parameters": [host_id, {"name": "kind", "in": "path", "required": True, "schema": {"type": "string"}}, {"name": "vmid", "in": "path", "required": True, "schema": {"type": "integer"}}, {"name": "node", "in": "query", "schema": {"type": "string"}}], "responses": {"200": ok}}},
        "/api/v1/hosts/{host_id}/guests/{kind}/{vmid}/snapshot": {"post": {"summary": "Snapshot create/rollback/delete: body {action, name, description?, ram?, node?}", "parameters": [host_id, {"name": "kind", "in": "path", "required": True, "schema": {"type": "string"}}, {"name": "vmid", "in": "path", "required": True, "schema": {"type": "integer"}}], "requestBody": op_body, "responses": {"200": ok}}},
        "/api/v1/hosts/{host_id}/guests/{kind}/{vmid}/migrate": {"post": {"summary": "Migrate guest to another cluster node: body {target, online?, with_local_disks?, node?}", "parameters": [host_id, {"name": "kind", "in": "path", "required": True, "schema": {"type": "string"}}, {"name": "vmid", "in": "path", "required": True, "schema": {"type": "integer"}}], "requestBody": op_body, "responses": {"200": ok}}},
        "/api/v1/hosts/{host_id}/guests/{kind}/{vmid}/backup": {"post": {"summary": "Run vzdump backup: body {storage, mode?=snapshot|suspend|stop, node?}", "parameters": [host_id, {"name": "kind", "in": "path", "required": True, "schema": {"type": "string"}}, {"name": "vmid", "in": "path", "required": True, "schema": {"type": "integer"}}], "requestBody": op_body, "responses": {"200": ok}}},
        "/api/v1/hosts/{host_id}/guests/{kind}/{vmid}/config": {"post": {"summary": "Edit guest: name, cores, memory, onboot, description, tags, ostype. Include node if needed", "parameters": [host_id, {"name": "kind", "in": "path", "required": True, "schema": {"type": "string"}}, {"name": "vmid", "in": "path", "required": True, "schema": {"type": "integer"}}], "requestBody": op_body, "responses": {"200": ok}}},
        "/api/v1/hosts/{host_id}/guests/{kind}/{vmid}/tasks": {"get": {"summary": "Tasks for a guest", "parameters": [host_id, {"name": "kind", "in": "path", "required": True, "schema": {"type": "string"}}, {"name": "vmid", "in": "path", "required": True, "schema": {"type": "integer"}}], "responses": {"200": ok}}},
        "/api/v1/hosts/{host_id}/nodes": {"get": {"summary": "Cluster nodes", "parameters": [host_id], "responses": {"200": ok}}},
        "/api/v1/hosts/{host_id}/node": {"get": {"summary": "Node details: ?name=node", "parameters": [host_id, {"name": "name", "in": "query", "schema": {"type": "string"}}], "responses": {"200": ok}}},
        "/api/v1/hosts/{host_id}/series": {"get": {"summary": "RRD chart series: ?scope=node|qemu|lxc|cluster&node=&vmid=&timeframe=hour|day|week|month|year", "parameters": [host_id], "responses": {"200": ok}}},
        "/api/v1/hosts/{host_id}/tasks": {"get": {"summary": "Recent tasks, or one task with ?node=&upid=", "parameters": [host_id], "responses": {"200": ok}}},
        "/api/v1/hosts/{host_id}/task": {"get": {"summary": "Task status: ?node=&upid=", "parameters": [host_id], "responses": {"200": ok}}},
        "/api/v1/hosts/{host_id}/task-log": {"get": {"summary": "Task log: ?node=&upid=", "parameters": [host_id], "responses": {"200": ok}}},
        "/api/v1/hosts/{host_id}/backups": {"get": {"summary": "vzdump backup files on storages: ?node=", "parameters": [host_id], "responses": {"200": ok}}},
        "/api/v1/hosts/{host_id}/backup-jobs": {"get": {"summary": "Backup schedules (PVE)", "parameters": [host_id], "responses": {"200": ok}}},
        "/api/v1/hosts/{host_id}/snapshots": {"get": {"summary": "PBS datastore snapshots: ?store=", "parameters": [host_id], "responses": {"200": ok}}},
        "/api/v1/hosts/{host_id}/restore-targets": {"get": {"summary": "Restore targets for PBS archives", "parameters": [host_id], "responses": {"200": ok}}},
        "/api/v1/hosts/{host_id}/media": {"get": {"summary": "ISO/templates/import disks: ?node=&content=iso|vztmpl|import", "parameters": [host_id], "responses": {"200": ok}}},
        "/api/v1/hosts/{host_id}/library": {"get": {"summary": "Available VM/container templates and ISOs: ?node=", "parameters": [host_id], "responses": {"200": ok}}},
        "/api/v1/hosts/{host_id}/nextid": {"get": {"summary": "Next free VMID", "parameters": [host_id], "responses": {"200": ok}}},
        "/api/v1/hosts/{host_id}/act": {"post": {"summary": "Power-user escape hatch. Body.op matches Desk.act ops: guest, node, vzdump, backup-job, delete-backup-job, delete-backup, delete-media, verify, gc, forget, restore, migrate, snapshot, create-vm, create-lxc, config, create-iface, delete-iface, apply-iface, revert-iface, create-net, set-net, delete-net, apply-sdn, revert-sdn. See proxmox_desk/service.py", "parameters": [host_id], "requestBody": op_body, "responses": {"200": ok}}},
        "/api/v1/audit": {"get": {"summary": "Recent agent actions (redacted)", "responses": {"200": ok}}},
    }
    return {
        "openapi": "3.0.3",
        "info": {
            "title": "ProxLife Agent API",
            "version": __version__,
            "description": "Local REST API for AI agents to manage Proxmox VE hosts, VMs and LXC containers. Loopback only. Responses use {ok, data} or {ok:false, error}. Mutating calls are written to the audit log with secrets redacted.",
        },
        "servers": [{"url": base_url}],
        "components": {
            "securitySchemes": {
                "bearerAuth": {"type": "http", "scheme": "bearer", "bearerFormat": "plx_..."},
                "apiKeyAuth": {"type": "apiKey", "in": "header", "name": "X-API-Key"},
            }
        },
        "security": [{"bearerAuth": []}, {"apiKeyAuth": []}],
        "paths": paths,
    }


def docs_html(base_url: str) -> str:
    base = html.escape(base_url)
    examples = [
        ("List hosts", f"curl -s -H 'Authorization: Bearer $PROXLIFE_API_KEY' {base}/api/v1/hosts"),
        ("Guests of a host", f"curl -s -H 'Authorization: Bearer $PROXLIFE_API_KEY' {base}/api/v1/hosts/HOST_ID/guests"),
        ("Start a VM", f"curl -s -X POST -H 'Authorization: Bearer $PROXLIFE_API_KEY' -H 'Content-Type: application/json' -d '{{\"action\":\"start\"}}' {base}/api/v1/hosts/HOST_ID/guests/qemu/100/action"),
        ("Snapshot a container", f"curl -s -X POST -H 'Authorization: Bearer $PROXLIFE_API_KEY' -H 'Content-Type: application/json' -d '{{\"action\":\"create\",\"name\":\"before-upgrade\"}}' {base}/api/v1/hosts/HOST_ID/guests/lxc/101/snapshot"),
        ("OpenAPI spec", f"{base}/api/v1/openapi.json"),
    ]
    rows = "\n".join(f"<h3>{html.escape(title)}</h3><pre>{html.escape(cmd)}</pre>" for title, cmd in examples)
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>ProxLife Agent API</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
:root {{ color-scheme: light dark; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; }}
body {{ max-width: 880px; margin: 0 auto; padding: 32px 20px 64px; line-height: 1.55; }}
pre {{ background: rgba(127,127,127,.14); padding: 12px 14px; border-radius: 10px; overflow: auto; }}
code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }}
h1 {{ margin-bottom: 4px; }} .muted {{ opacity: .7; }}
table {{ border-collapse: collapse; width: 100%; margin: 18px 0; }}
td, th {{ text-align: left; padding: 7px 8px; border-bottom: 1px solid rgba(127,127,127,.25); vertical-align: top; }}
</style></head><body>
<h1>ProxLife Agent API</h1>
<p class="muted">Local REST API on 127.0.0.1 · version {html.escape(__version__)} · <a href="{base}/api/v1/openapi.json">OpenAPI JSON</a></p>
<p>Create an API key in ProxLife under <b>AI / API</b>, then send it as <code>Authorization: Bearer plx_…</code> or <code>X-API-Key: plx_…</code>.</p>
<h2>Quick start</h2>
{rows}
<h2>Endpoints</h2>
<table>
<tr><th>Method</th><th>Path</th><th>Purpose</th></tr>
<tr><td>GET</td><td><code>/api/v1/hosts</code></td><td>List connected Proxmox hosts (clusters, nodes, PBS)</td></tr>
<tr><td>POST</td><td><code>/api/v1/hosts</code></td><td>Add a host</td></tr>
<tr><td>GET</td><td><code>/api/v1/hosts/{{id}}/overview</code></td><td>Nodes, guests, storages, tasks</td></tr>
<tr><td>GET</td><td><code>/api/v1/hosts/{{id}}/guests</code></td><td>List VMs and containers (<code>kind</code>, <code>status</code>, <code>node</code>, <code>search</code>)</td></tr>
<tr><td>POST</td><td><code>/api/v1/hosts/{{id}}/guests</code></td><td>Create VM or LXC (<code>kind: qemu|lxc</code>)</td></tr>
<tr><td>GET</td><td><code>/api/v1/hosts/{{id}}/guests/{{kind}}/{{vmid}}</code></td><td>Guest details and snapshots</td></tr>
<tr><td>POST</td><td><code>/api/v1/hosts/{{id}}/guests/{{kind}}/{{vmid}}/action</code></td><td>Start, stop, shutdown, reboot, suspend, resume, reset</td></tr>
<tr><td>POST</td><td><code>/api/v1/hosts/{{id}}/guests/{{kind}}/{{vmid}}/snapshot</code></td><td>Create, roll back or delete a snapshot</td></tr>
<tr><td>POST</td><td><code>/api/v1/hosts/{{id}}/guests/{{kind}}/{{vmid}}/migrate</code></td><td>Migrate to another node</td></tr>
<tr><td>POST</td><td><code>/api/v1/hosts/{{id}}/guests/{{kind}}/{{vmid}}/backup</code></td><td>Run vzdump</td></tr>
<tr><td>POST</td><td><code>/api/v1/hosts/{{id}}/guests/{{kind}}/{{vmid}}/config</code></td><td>Edit cores, memory, name, tags, onboot</td></tr>
<tr><td>GET</td><td><code>/api/v1/hosts/{{id}}/tasks</code></td><td>Task status and log</td></tr>
<tr><td>GET</td><td><code>/api/v1/hosts/{{id}}/backups</code></td><td>Backup files, jobs, PBS snapshots</td></tr>
<tr><td>POST</td><td><code>/api/v1/hosts/{{id}}/act</code></td><td>Any desktop action (<code>op</code>) including SDN, restore, PBS verify/GC</td></tr>
<tr><td>GET</td><td><code>/api/v1/audit</code></td><td>Recent agent actions (secrets redacted)</td></tr>
</table>
<p>MCP server for Claude Desktop / Codex / other MCP clients: run <code>python -m proxmox_desk.mcp_server</code> (or the module inside the installed app) with <code>PROXLIFE_API_KEY</code> set. It discovers the running app through the runtime file automatically.</p>
</body></html>"""
