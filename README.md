# ProxLife

Local desktop for Proxmox VE and Proxmox Backup, with native builds for **macOS**, **Windows** and **Linux**. Listens on `127.0.0.1` only.

Original project by [looner9-dot/ProxLife](https://github.com/looner9-dot/ProxLife); this fork by [onlinegill](https://github.com/onlinegill/ProxLife) adds the macOS/Windows desktop builds, a multi-host switcher, secure saved logins and a local AI-agent API + MCP server.

<img src="shots/cluster.png" alt="Cluster" width="100%">

## Install

### macOS (Apple Silicon and Intel)

Download `ProxLife-1.5.0-macOS-arm64.dmg` (or `x86_64`) from the [Releases](../../releases) page, open it and drag **ProxLife** into Applications.

The build is ad-hoc signed (no paid Apple Developer ID), so the first launch may need right-click → **Open**. If macOS still blocks it:

```bash
xattr -dr com.apple.quarantine /Applications/ProxLife.app
```

Build it yourself on a Mac with Python 3.10+ (creates `.app` and `.dmg`):

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements-desktop.txt
./build-macos.sh          # dist/ProxLife.app, dist/ProxLife-1.5.0-macOS-<arch>.dmg
```

### Windows (x64)

Download `ProxLife-1.5.0-Windows-x64.zip` from [Releases](../../releases) and extract it:

- `ProxLife.exe` — desktop app (uses the WebView2 runtime included with Windows 11 and current Windows 10).
- `ProxLife-mcp.exe` — MCP stdio server for AI agents (see below).

Build it yourself in PowerShell:

```powershell
py -3 -m pip install -r requirements-desktop.txt
./build-windows.ps1
```

GitHub Actions (`.github/workflows/build.yml`) builds both platforms on every push and attaches the DMG / EXE zip to a release when a `v*` tag is pushed.

### Linux (Ubuntu 26.04 LTS)

```bash
sudo apt install ./proxlife_1.5.0-1_all.deb
```

Proxlife shows up in the application menu. Remove it with `sudo apt remove proxlife`.

From a checkout, `./build-deb.sh` writes `dist/proxlife_1.5.0-1_all.deb`. Without the package, `./start.sh` in the folder does the same thing.

## What's new in this fork

### Multi-host dropdown

A **Proxmox host** dropdown at the top of the sidebar switches between every saved cluster, node and PBS connection. It stays in sync with the existing sidebar list and remembers the last host you used, so the app reopens on it next time.

### Saved logins, auto-filled (secured by the OS keychain)

- Passwords and API-token secrets are stored in **macOS Keychain** (`security`), **Windows Credential Manager**, or **Linux `secret-tool`** when available. If no keychain is available, they fall back to `connections.json` with mode `600`.
- Stored secrets are never included in `/api/connections` or in exported data.
- Opening **Edit connection** automatically fills the saved user and secret from the keychain (with a **Show / Hide** toggle). Leaving the secret field empty keeps the existing secret.
- Secrets are revealed only to the local UI through `GET /api/connections/<id>/credentials`, which requires the `X-Proxlife-UI: 1` header plus a localhost `Host` header.

Data locations:

| OS | Connections, keys, audit log | Cache |
| --- | --- | --- |
| macOS | `~/Library/Application Support/ProxLife/` | `~/Library/Caches/ProxLife/` |
| Windows | `%APPDATA%\proxmox-desk\` | `%LOCALAPPDATA%\ProxLife\Cache\` |
| Linux | `$XDG_DATA_HOME/proxmox-desk/` (`~/.local/share/...`) | `$XDG_CACHE_HOME/proxmox-desk/` |

Set `PROXLIFE_VAULT=file` to disable the OS keychain and keep secrets in the 600 file only.

### AI-agent REST API

Open **AI / API** in the sidebar to create a key (shown once, stored hashed), open the docs, or revoke keys. The API listens on `127.0.0.1` only and uses `Authorization: Bearer plx_...` (or `X-API-Key`).

```bash
curl -s -H "Authorization: Bearer $PROXLIFE_API_KEY" http://127.0.0.1:<port>/api/v1/hosts
curl -s -H "Authorization: Bearer $PROXLIFE_API_KEY" http://127.0.0.1:<port>/api/v1/hosts/<host_id>/guests
curl -s -X POST -H "Authorization: Bearer $PROXLIFE_API_KEY" -H "Content-Type: application/json" \
  -d '{"action":"start"}' \
  http://127.0.0.1:<port>/api/v1/hosts/<host_id>/guests/qemu/100/action
```

- `GET /api/v1/health` and `GET /api/v1/openapi.json` need no key. HTML docs: `GET /api/v1/docs`.
- Endpoints cover hosts (list/get/add/update/remove), groups of `vms`, `containers`, and `guests`, details, `action` (start/shutdown/stop/reboot/suspend/resume/reset), `snapshot` (create/rollback/delete), `migrate`, `backup` (vzdump), `config` edit, `tasks`, `task-log`, `backups`, `backup-jobs`, `snapshots`, `restore-targets`, `media`, `library`, `nextid`, and `/act` for every desktop operation (SDN, PBS verify/GC, restore, etc.).
- Responses use `{"ok": true, "data": ...}` or `{"ok": false, "error": ...}`.
- Every call is written to `api-audit.jsonl` with secrets redacted. `GET /api/v1/audit` returns recent entries.
- The app writes its port to `runtime.json` in the data folder so agents can find it. You can also run headless: `ProxLife --server --port 8765`.

### MCP server for Claude Desktop / Claude Code / Codex / Cursor

The MCP server speaks JSON-RPC over stdio and calls the local API. Start ProxLife first, then configure your MCP client:

```json
{
  "mcpServers": {
    "proxlife": {
      "command": "/Applications/ProxLife.app/Contents/MacOS/ProxLife",
      "args": ["--mcp"],
      "env": { "PROXLIFE_API_KEY": "plx_your_key_here" }
    }
  }
}
```

On Windows use `"command": "C:\\path\\to\\ProxLife-mcp.exe"` with no args. From a checkout: `python -m proxmox_desk.mcp_server`. If `PROXLIFE_URL` is not set, the server discovers the running app through `runtime.json`.

Tools: `list_hosts`, `get_overview`, `list_guests`, `get_guest`, `guest_action`, `create_guest`, `snapshot_guest`, `migrate_guest`, `backup_guest`, `edit_guest`, `list_tasks`, `list_backups`, `list_pbs_snapshots`, `run_action`, `get_audit`.

## Features

This build has the cluster and node summary, the guest list, charts, backup schedules, PBS datastores and snapshots, noVNC for VMs, a terminal for LXC, migrate, shell and power. Languages are Russian, English and Ukrainian.

Full manual: [`MANUAL.md`](MANUAL.md).

## Screens

<table>
<tr>
<td width="50%">
<img src="shots/guest.png" alt="Guest" width="100%"><br>
Guest
</td>
<td width="50%">
<img src="shots/node.png" alt="Node" width="100%"><br>
Node
</td>
</tr>
<tr>
<td width="50%">
<img src="shots/shell.png" alt="Shell" width="100%"><br>
Shell
</td>
<td width="50%">
<img src="shots/tasks.png" alt="Tasks" width="100%"><br>
Tasks
</td>
</tr>
</table>

## Credits

Original ProxLife and its interface were created by **looner9-dot** — <https://github.com/looner9-dot/ProxLife>. Copyright belongs to the original author; this fork keeps the original attribution and code notice intact.
