# Proxlife

Local desktop for Proxmox VE and Proxmox Backup. Listens on 127.0.0.1.

<img src="shots/cluster.png" alt="Cluster" width="100%">

## Install

Ubuntu 26.04 LTS:

```bash
sudo apt install ./proxlife_1.4.0-1_all.deb
```

Proxlife shows up in the application menu. Remove it with `sudo apt remove proxlife`.

From a checkout, `./build-deb.sh` writes `dist/proxlife_1.4.0-1_all.deb`. Without the package, `./start.sh` in the folder does the same thing.

Passwords go to `~/.local/share/proxmox-desk/connections.json`. The interface does not print the secret back.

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
