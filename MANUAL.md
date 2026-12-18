# Proxlife

Local desk for Proxmox VE and Proxmox Backup. Version 1.5.0. No default addresses. A cluster, a single server, and a Backup server are added by hand.

Proxlife listens only on `127.0.0.1`. It does not open a port on the LAN or the internet. It talks to Proxmox from this computer, at the address on the connection card.

## Folder

- `start.sh` starts the program
- `build-deb.sh` builds `dist/proxlife_1.5.0-1_all.deb`
- `build-macos.sh` builds `dist/ProxLife.app` and the macOS DMG (pywebview/WKWebView)
- `build-windows.ps1` builds `dist/ProxLife.exe` and `dist/ProxLife-mcp.exe`
- `install-desktop.sh` adds a menu entry
- `proxmox_desk/` is the program. The window is `window.py`
- `proxmox_desk/agent_api.py` is the local AI-agent REST API; `mcp_server.py` is the MCP stdio server
- `static/` holds the page, the Proxlife icon, noVNC, and xterm
- `tests/` checks the program with no live Proxmox
- `README.md` is the short note. This file is the full manual

Passwords are not written into the project folder.

## Ubuntu

Python 3.10 or newer, GTK 3, and WebKit2 4.1:

```bash
sudo apt install python3 python3-gi gir1.2-gtk-3.0 gir1.2-webkit2-4.1
```

The menu shortcut also wants Pillow, package `python3-pil`. The window opens without it.

Package:

```bash
./build-deb.sh
sudo apt install ./dist/proxlife_1.5.0-1_all.deb
```

Menu item: Proxlife. Remove: `sudo apt remove proxlife`.

From the project directory:

```bash
./start.sh
```

With no display the window is not built. The terminal prints `http://127.0.0.1:<port>/`. `--browser` also opens that address:

```bash
./start.sh --browser
```

Menu entry:

```bash
./install-desktop.sh
```

The icon goes to `~/.local/share/icons/hicolor`. The desktop file goes to `~/.local/share/applications/proxmox-desk.desktop`.

## macOS and Windows

macOS and Windows use the same local server and the same page, shown in a native WebKit (macOS) or WebView2 (Windows) window through pywebview. Python 3.10+ and `pip install -r requirements-desktop.txt` are needed to build from source.

On macOS, data lives in `~/Library/Application Support/ProxLife/connections.json` and cache in `~/Library/Caches/ProxLife/`. On Windows, data stays in `%APPDATA%\proxmox-desk\connections.json`. On Linux, `$XDG_DATA_HOME/proxmox-desk/connections.json`.

`--server` runs without a window for agents and scripts; `--browser` opens the page in the default browser; `--port N` picks a port. The running app writes its address to `runtime.json` in the data folder.

## Passwords and tokens

Passwords and token secrets are kept in the OS keychain: macOS Keychain, Windows Credential Manager, or Linux `secret-tool` when installed. If no keychain is available, they fall back to `connections.json` (directory `700`, file `600`). Set `PROXLIFE_VAULT=file` to always use the file. The connection metadata (name, address, user) is in `connections.json`.

The secret is never listed in `/api/connections`. Opening Edit connection asks the local server for the saved secret (`GET /api/connections/<id>/credentials`, allowed only with the `X-Proxlife-UI: 1` header and a localhost Host header) and fills the form automatically; Show / Hide toggles visibility. An empty secret field on save keeps the old secret. `connections.lock` beside the file stops two writes from mixing. Theme, language and the last selected host are in the same json.

## Connections

Button Add. Three types:

- VE cluster. One address. All nodes and all guests are listed. Default port 8006.
- VE server. This machine only, even when it is a member of a cluster. Other nodes stay hidden and receive no commands. Port 8006.
- Backup. Proxmox Backup Server: datastores, snapshots, verify, garbage collection. Port 8007.

Address forms: `10.0.0.5`, `10.0.0.5:8006`, `https://10.0.0.5:8006`. `http` is accepted when it is written in the address.

Login is a password (`root@pam`, `root@pbs`) or an API token. On VE the token is created under Datacenter → Permissions → API Tokens. On Backup it is created under Configuration → Access Control. Management needs a role that can change guests and storage, for example Administrator. Token id has its own field. Token secret goes in the secret field.

A Proxmox certificate is usually self-signed, so the TLS check stays off until it is turned on in the card.

Six dots on the left of a card are the drag handle. Up and down on those dots move the card from the keyboard. The pencil opens edit. Under a selected VE server its guests drop out: name, VM or CT, id, status dot.

Light and dark theme, languages RU, EN, UA: bottom left. The choice is saved.

The Proxmox host dropdown at the top of the sidebar switches between all saved connections and remembers the last one. The sidebar list below it still works as before.

## AI / API

The AI / API button in the sidebar opens API keys for local AI agents (Claude, Codex, Cursor) and links to the REST docs. Keys start with `plx_`, are shown once and stored hashed. The REST API is under `http://127.0.0.1:<port>/api/v1/` and requires `Authorization: Bearer plx_...` or `X-API-Key`. It lists hosts, reads overviews, lists guests, starts/stops/reboots/suspends/resumes guests, creates VMs and containers, takes/rolls back/deletes snapshots, migrates, runs vzdump backups, edits config, reads tasks and backups, and exposes `POST /act` for any desktop operation. Every call is written to `api-audit.jsonl` with secrets redacted.

`GET /api/v1/docs` is the HTML reference and `GET /api/v1/openapi.json` is the OpenAPI spec. `--mcp` starts the MCP stdio server (`python -m proxmox_desk.mcp_server` from a checkout, `ProxLife-mcp.exe` on Windows). Set `PROXLIFE_API_KEY` for the MCP server; it finds the running app through `runtime.json` or `PROXLIFE_URL`.

## VE screen

The top block is the summary of the selected connection. A node card shows CPU, memory, disk, running guests, stopped guests, and uptime. A click opens that node's page. Left menu: Summary, Network, Charts, Disks. Summary comes from the server list at once. Charts load only on the Charts tab.

Buttons on a node card:

- Network opens the network tab and does not wait for charts
- Shell is the node terminal, with no guest session
- Reboot asks for the node name typed in. Every guest on that node stops
- Shut down is the same request, for node power

The guest list is below. Search matches name, VMID, node, and tags. Backup files lists vzdump files on storage. PBS snapshots live in the Backup view. A guest's own snapshots live on its Snapshots tab. Deleting a backup file asks for confirmation.

Create opens two wizards, stepped like the Proxmox web UI. The VM and the container are created powered off.

Virtual machine: general (node, name, VMID), OS and ISO, platform (i440fx or q35, SeaBIOS or OVMF, controller, video, agent, TPM), disk (bus, storage, size, cache, discard/TRIM, IO thread), CPU, memory with ballooning and a minimum, network. The network list is the node's bridges plus networks already created. A host bridge, usually `vmbr0`, puts the guest on the home LAN. An empty image item leaves the VM with no ISO. On file storage the disk defaults to qcow2. Upload on the image step opens another Proxlife window. The ISO is picked in that window. The system file manager stays closed. The file goes to the chosen storage.

Container: name, password or SSH key, Unprivileged, template, rootfs disk, cores, memory and swap, network (DHCP or an address), DNS. The template comes from a storage that holds `vztmpl`. Upload on the template step uses the same Proxlife window and puts the template archive on the storage. The password goes out only in the create request and is not shown back.

A guest tile has Start, Shut down, More. More can hold Stop, Reboot, Pause on a running VM, Back up, and Edit guest. Stop and Reset cut power at once. The guest OS gets no time to shut down. Shut down asks for confirmation. Start does not.

A guest backup is vzdump. Older copies stay on storage. Modes: Snapshot, guest keeps running; Short pause; Stop for the duration of the backup. Storage is taken from the same node, where content includes `backup`.

Node storages sit under the guest list: name, node, type, space bar. On Disks, disks, volumes, storages, and images use the same columns. A storage row shows name, type with status, used, and total. The content list is omitted there. A file storage that allows ISO, templates, or disk images has Upload in its own column. That button opens the Proxlife window with folders on this computer. ISO is `.iso` and `.img`. A container template is `.tar`, `.tar.gz`, `.tar.xz`, `.tar.zst`, `.tar.bz2`. A disk image is `.qcow2`, `.raw`, `.vmdk`, `.ova`. The file is read from disk and sent to the server. The window shows a bar: bytes sent, then a full bar while the server copies the file into the directory. The file is missing from the list until that task finishes. Under the storages on Disks is this node's image list: ISO, templates, disk images. Delete asks for the file name typed in. Guest disks are left alone. A disk image lands in the import catalog. No guest is created from it here. LVM, ZFS, and a Ceph disk have no directory, so a file cannot be placed that way.

## Network

Network is a tab on the node page. It opens from Network on the node card or from Network on the left. Charts are not requested. Two blocks, one under the other: Node network and Guest networks. Each row is one interface or one network.

Node network lists this machine's interfaces. A row has type, link state (up or down), address, method, and ports. Method is static, DHCP, no address, loopback, or auto. DHCP in this table means the node is already configured that way. This window does not create a host NIC on DHCP. Proxmox writes static when an address is given, and no address when it is not.

Interface creates a bridge, a VLAN, or a bond. Bridge ports may be left empty. That makes a separate bridge on this node. VLAN needs a parent interface and a number from 1 to 4094. A bond needs ports and a mode. The entry starts with the node. Apply now reloads the node network. Without it the entry sits in the config, pending changes shows at the top, and the pending text is visible. Apply does the same reload. Roll back drops every unapplied interface edit on this node. Delete removes the config entry. Until Apply, the interface on the node is still up. Apply can drop the link for a second, so Proxlife asks for the node name. A physical port stays in the list.

Guest networks follow the VirtualBox set: NAT, host only, internal, bridged. Button New network.

- NAT. Guests see each other and reach the internet through this computer. Default subnet `10.0.2.0/24`, host `10.0.2.1`, DHCP from `10.0.2.10` to `10.0.2.254`.
- Host only. Guests see each other and this computer. They have no route of their own to the internet. Default `192.168.56.0/24`, host `192.168.56.1`, DHCP from `.10` to `.254`.
- Internal. Guests see only each other. Addresses are set by hand. No DHCP. Proxmox serves DHCP only on a network where this computer has an address.
- Bridged to the LAN creates no new network. The guest uses a node bridge, usually `vmbr0`. The address comes from the home router.

The same type list continues with VLAN, QinQ, and VXLAN. VLAN is a tag on an existing bridge. QinQ is an outer service tag plus an inner tag. VXLAN lists nodes by address. EVPN is absent. It needs its own controller.

A network name is 2 to 8 characters and starts with a letter. The same name is the bridge that comes up on the node, and it shows up in the guest's network list. VLAN, QinQ, and VXLAN take a zone name and a network name separately. A subnet is a network address, for example `10.20.0.0/24`. An empty subnet on NAT, Host only, and Internal uses the default. With DHCP checked, a gateway and a range are required. The gateway must fall outside the range. An empty range is filled from the tenth address of the network to the address before broadcast. Nodes defaults to the current node. Empty means every cluster node.

Apply writes the network and reloads it on the nodes. Until Apply, the network is marked new and is down for guests. Roll back returns every unapplied edit of these networks. Delete removes the network from the config. It stays up on the node until the network is reloaded.

On a guest, the Hardware tab and the card on the right give a NIC the action Change network. The NIC moves to a node bridge or to a created network. MAC and the other NIC options stay. The link on that NIC drops for a moment.

DHCP on the node needs dnsmasq from the Proxmox network package. If the package is missing, or the token lacks `SDN.Allocate` and `Sys.Modify`, Proxmox puts the error on the red line. NAT port forwarding is absent. NAT guests go out. An inbound port is not opened from here. There is one shared NAT network. Guests on it see each other.

## Guest page

A click on a guest in the left list, or on a tile, opens:

- Summary. Uptime, cores, sockets, and memory in the center. Disks and network in one table below.
- Console. VM screen, or a CT terminal.
- Hardware on a VM, Resources on a CT. Cores, sockets, memory, CPU type, BIOS, video, and controller in one strip, then disks and network in the same columns. The CT strip is shorter: cores, sockets, memory, CPU type, architecture.
- Options. Onboot, agent, protection, start order, boot, HA, lock, PID, tags, DNS, description. An empty field shows a dash. Empty tags and an empty description are cleared on save.
- Edit guest saves name, cores, memory, autostart, tags, description, and the bridge of each NIC.
- Monitor. Charts for hour, day, week, month, year. Filters hide single charts. The period is shared.
- Backup. This guest's vzdump files, and a new backup.
- Snapshots. The guest's own Proxmox snapshots. Take, roll back, delete. The snapshot name has no space. Include RAM stores memory in the snapshot.
- Tasks. Proxmox tasks for this guest. A row opens the task output, including the error text. Copy in that window puts the text on the clipboard.

A VM console is noVNC. A CT console and the node Shell are a terminal. Buttons: Connect, Disconnect, and on a VM also Ctrl+Alt+Del, Paste, and New window. New window is another window of this program. A powered-off guest can still open a console. While the console is live, list refresh leaves it alone.

A template has no Start and no Shut down.

Node and guest charts read load from Proxmox. The hour archive is written about once a minute. The day archive is written less often. While the hour chart is open, the right edge is drawn from the current load: CPU and memory for a node and a guest, plus disk and network rate on a guest. The list, the summary, and that edge update about every two seconds, in place. The archive is fetched less often. A guest's read, write, and network counters start at guest boot. The charts show rate.

## Backup

With a PBS selected, CPU, memory, disk and LA are shown. Charts are not. Datastores are listed below. Each has Snapshots, Verify, GC.

Verify runs verify on the datastore or on one snapshot. GC starts garbage collection. Forget removes a snapshot from the PBS catalog. A protected snapshot has no Forget button.

The Snapshots tab on a VM is a different list. Those snapshots live on Proxmox VE. vzdump files are a third kind: ordinary archives on a node disk.

## Missing

No screens for firewall, replication, HA, permissions, or Cloud-Init. Guest disks stay as they are. Editable fields are name, cores, memory, autostart, tags, description, and the NIC network. No EVPN. No creating Open vSwitch. An interface of that kind, when it already exists, still appears in the list. No port forwarding. DHCP is not written onto a host NIC from here. DHCP needs a NAT or Host only network. The node console is present. An ISO installer is not built into this window. An image can be uploaded to storage and picked in the wizard.

## Failures

A Proxmox error goes to the red line or to a popup. Usual causes: wrong address or port, a self-signed certificate with the TLS check on, a token missing the right, a cluster with no quorum. With no quorum a VM console does not open.

With no GTK or no WebKit the window is not built. The terminal prints the page address.

Checks with no live server, from the project directory:

```bash
python3 -m unittest discover -s tests
```
