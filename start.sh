#!/bin/bash
cd "$(dirname "$0")"
exec python3 -m proxmox_desk "$@"
