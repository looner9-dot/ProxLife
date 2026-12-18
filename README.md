Ubuntu 26.04LTS install:

sudo apt install ./proxlife_1.4.0-1_all.deb

Proxlife shows up in the application menu. Remove it with sudo apt remove proxlife.

From a checkout, ./build-deb.sh writes dist/proxlife_1.4.0-1_all.deb. Without the package, ./start.sh in the folder does the same thing.

Passwords go to ~/.local/share/proxmox-desk/connections.json. The interface does not print the secret back.

This build has the cluster and node summary, the guest list, charts, backup schedules, PBS datastores and snapshots, noVNC for VMs, a terminal for LXC, migrate, shell and power. Languages are Russian, English and Ukrainian.
Full manual: `MANUAL.md`.
