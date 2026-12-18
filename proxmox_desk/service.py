"""Снимки состояния и действия. Кластер, один сервер и Backup разведены здесь."""

from __future__ import annotations

import json
import re
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor

from proxmox_desk.client import Proxmox, ProxmoxError, cluster_facts

_NODE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}[A-Za-z0-9])?$")
_STORAGE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$")
_BACKUP_ID = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
_GUEST_ACTIONS = {
    "qemu": {"start", "shutdown", "stop", "reboot", "suspend", "resume", "reset"},
    "lxc": {"start", "shutdown", "stop", "reboot"},
}
_VZDUMP_MODES = {"snapshot", "suspend", "stop"}
_BACKUP_TYPES = {"vm", "ct", "host"}
_SNAP = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,39}$")
_GUEST_NAME = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)
_BRIDGE = re.compile(r"^[A-Za-z][A-Za-z0-9._-]{0,15}$")
_IFACE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{1,20}(?:[:.]\d+)?$")
_SDN_ID = re.compile(r"^[A-Za-z][A-Za-z0-9]{1,7}$")
_SDN_READ = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,20}$")
_SUBNET_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,80}$")
_ZONE_TYPES = {"simple", "vlan", "qinq", "vxlan"}
# Версия, список задач и loadavg почти не двигают стрелки. Живые cpu/mem идут отдельно.
_SLOW_TTL = 4.0
_OS_TTL = 300.0
_overview_slow: dict[str, tuple[float, dict]] = {}
_os_cache: dict[str, tuple[float, str]] = {}
_WINDOWS = {"w2k", "wxp", "w2k3", "w2k8", "wvista", "win7", "win8", "win10", "win11"}
_ARCHIVE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}:backup/[A-Za-z0-9_./:+~-]{1,220}$")
_VBOX_TYPES = {"nat", "hostonly", "internal"}
_VBOX_CIDR = {"nat": "10.0.2.0/24", "hostonly": "192.168.56.0/24", "internal": "10.10.0.0/24"}
_IFACE_TYPES = {"bridge", "vlan", "bond"}
_BOND_MODES = {"balance-rr", "active-backup", "balance-xor", "broadcast", "802.3ad", "balance-tlb", "balance-alb"}
_SDN_STATES = {"new", "changed", "deleted"}
_TAG = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_+\-.]{0,31}$")
_FILE_STORES = {"dir", "nfs", "cifs", "btrfs"}
_BLOCK_STORES = {"lvm", "lvmthin", "zfspool", "zfs", "rbd", "iscsi", "iscsidirect", "pbs", "esxi"}
_UPLOAD_KIND = {
    "iso": re.compile(r"\.(?:iso|img)\Z", re.IGNORECASE),
    "vztmpl": re.compile(r"\.(?:tar\.gz|tar\.xz|tar\.zst|tar\.bz2|tar)\Z", re.IGNORECASE),
    "import": re.compile(r"\.(?:qcow2|raw|vmdk|ova)\Z", re.IGNORECASE),
}
_UPLOAD_MISSING = {
    "iso": "на этом хранилище нет образов",
    "vztmpl": "на этом хранилище нет шаблонов",
    "import": "это хранилище не принимает образы дисков",
}
_MEDIA_KINDS = ("iso", "vztmpl", "import")
_MEDIA_PREFIX = {"iso": "iso/", "vztmpl": "vztmpl/", "import": "import/"}
_UPID = re.compile(r"^UPID:[A-Za-z0-9._:@/+-]{1,240}$")
_JOB = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$")
_SCHEDULE = re.compile(
    r"^(?:minutely|hourly|daily|weekly|monthly|"
    r"[0-9]{1,2}:[0-9]{2}(?::[0-9]{2})?|"
    r"(?:mon|tue|wed|thu|fri|sat|sun)(?:\.\.(?:mon|tue|wed|thu|fri|sat|sun))? [0-9]{1,2}:[0-9]{2})$"
)
_MAX_UPLOAD = 64 * 1024 * 1024 * 1024
_OS_TYPES = {
    "l26", "l24", "other", "solaris",
    "w2k", "wxp", "w2k3", "w2k8", "wvista", "win7", "win8", "win10", "win11",
}
_MACHINES = {"pc", "q35"}
_BIOS = {"seabios", "ovmf"}
_SCSIHW = {"virtio-scsi-single", "virtio-scsi-pci", "lsi", "lsi53c810", "megasas", "pvscsi"}
_VGA = {"std", "virtio", "qxl", "serial0", "none"}
_CPU_TYPES = {"kvm64", "qemu64", "host", "max", "x86-64-v2", "x86-64-v2-AES", "x86-64-v3", "x86-64-v4"}
_BUSES = {"scsi", "virtio", "sata", "ide"}
_CACHES = {"none", "writethrough", "writeback", "unsafe", "directsync"}
_FORMATS = {"qcow2", "raw"}
_NICS = {"virtio", "e1000", "rtl8139", "vmxnet3"}
_MAC = re.compile(r"^(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")
_VOLID = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.:/+~-]{0,240}$")
_SSH_LINE = re.compile(
    r"^(?:ssh-(?:ed25519|rsa)|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com)"
    r" [A-Za-z0-9+/=]+(?: [^\r\n]{0,200})?$"
)
_DNS_NAME = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)


def shape_pve(kind: str, version: dict | None, status: list, resources: list, tasks: list) -> dict:
    facts = cluster_facts(status)
    local = facts["local"]
    if kind == "node" and not local:
        raise ProxmoxError("не вижу локальный узел")
    if kind == "node":
        resources = [item for item in resources if item.get("node") == local]
        tasks = [item for item in tasks if item.get("node") in (None, "", local)]
    ips = {item.get("name"): item.get("ip") or "" for item in facts["nodes"]}
    nodes = []
    guests = []
    storages = []
    for item in resources:
        if item.get("type") == "node":
            name = item.get("node") or ""
            nodes.append(
                {
                    "name": name,
                    "status": item.get("status") or "unknown",
                    "online": item.get("status") == "online",
                    "cpu": item.get("cpu"),
                    "maxcpu": item.get("maxcpu"),
                    "mem": item.get("mem"),
                    "maxmem": item.get("maxmem"),
                    "disk": item.get("disk"),
                    "maxdisk": item.get("maxdisk"),
                    "uptime": item.get("uptime") or 0,
                    "local": name == local,
                    "ip": ips.get(name) or "",
                }
            )
        elif item.get("type") in ("qemu", "lxc"):
            guests.append(
                {
                    "kind": item["type"],
                    "vmid": item.get("vmid"),
                    "name": item.get("name") or "",
                    "node": item.get("node") or "",
                    "status": item.get("status") or "unknown",
                    "cpu": item.get("cpu"),
                    "maxcpu": item.get("maxcpu"),
                    "mem": item.get("mem"),
                    "maxmem": item.get("maxmem"),
                    "disk": _num(item.get("disk")),
                    "maxdisk": _num(item.get("maxdisk")),
                    "netin": _num(item.get("netin")),
                    "netout": _num(item.get("netout")),
                    "diskread": _num(item.get("diskread")),
                    "diskwrite": _num(item.get("diskwrite")),
                    "uptime": item.get("uptime") or 0,
                    "template": bool(item.get("template")),
                    "tags": item.get("tags") or "",
                }
            )
        elif item.get("type") == "storage":
            storage = item.get("storage") or ""
            if not _STORAGE.fullmatch(storage):
                continue
            storages.append(
                {
                    "storage": storage,
                    "node": item.get("node") or "",
                    "status": item.get("status") or "",
                    "content": item.get("content") or "",
                    "disk": item.get("disk"),
                    "maxdisk": item.get("maxdisk"),
                    "plugin": item.get("plugintype") or "",
                }
            )
    seen = {row["name"] for row in nodes}
    for item in facts["nodes"]:
        name = item.get("name") or ""
        if not name or name in seen:
            continue
        if kind == "node" and name != local:
            continue
        nodes.append(
            {
                "name": name,
                "status": "online" if item.get("online") else "offline",
                "online": bool(item.get("online")),
                "cpu": None,
                "maxcpu": None,
                "mem": None,
                "maxmem": None,
                "disk": None,
                "maxdisk": None,
                "uptime": 0,
                "local": name == local,
                "ip": item.get("ip") or "",
            }
        )
    nodes.sort(key=lambda row: (not row["local"], row["name"]))
    guests.sort(key=lambda row: (row["vmid"] is None, row["vmid"] or 0))
    note = ""
    count = len(facts["nodes"])
    if kind == "node" and count > 1:
        note = f"Машина в кластере из {count} узлов. Здесь только {local}."
    version = version or {}
    return {
        "kind": kind,
        "release": version.get("release") or "",
        "version": version.get("version") or "",
        "cluster_name": facts["name"],
        "quorate": facts["quorate"],
        "node_count": count,
        "local": local,
        "note": note,
        "nodes": nodes,
        "guests": guests,
        "storages": storages,
        "tasks": _tasks(tasks),
    }


def shape_task(item: dict) -> dict:
    end = item.get("endtime") or item.get("end")
    start = item.get("starttime") or item.get("start") or 0
    status = item.get("status") or ""
    if not end and not status:
        status = "running"
    return {
        "upid": item.get("upid") or "",
        "node": item.get("node") or "",
        "type": item.get("type") or item.get("worker_type") or "",
        "status": status,
        "user": item.get("user") or "",
        "start": start,
        "end": end or 0,
    }


def _tasks(rows: list) -> list[dict]:
    shaped = [shape_task(item) for item in rows if isinstance(item, dict)]
    shaped.sort(key=lambda item: item["start"] or 0, reverse=True)
    return shaped[:20]


def shape_snapshot(item: dict) -> dict:
    verification = item.get("verification") or {}
    return {
        "backup_type": item.get("backup-type") or "",
        "backup_id": item.get("backup-id") or "",
        "backup_time": item.get("backup-time") or 0,
        "size": item.get("size"),
        "owner": item.get("owner") or "",
        "comment": item.get("comment") or "",
        "verified": verification.get("state") or "",
        "protected": bool(item.get("protected")),
    }


def task_result(data) -> dict:
    if isinstance(data, str) and data.startswith("UPID:"):
        return {"ok": True, "upid": data}
    return {"ok": True, "result": data}


_FRAMES = {"hour", "day", "week", "month", "year"}
_DISK_KEY = re.compile(r"^(?:ide|sata|scsi|virtio|mp|efidisk|tpmstate|unused)\d+$|^rootfs$")
_NET_KEY = re.compile(r"^net\d+$")


def _num(value):
    if value is None or value == "":
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    if number != number or number in (float("inf"), float("-inf")):
        return None
    if number.is_integer():
        return int(number)
    return number


def _whole(value) -> int:
    number = _num(value)
    if number is None:
        return 0
    return int(number)


def shape_rrd(rows: list) -> list[dict]:
    """Один вид точек для узла и машины. У узла память называется memused, у машины mem."""
    points = []
    if not isinstance(rows, list):
        return points
    for item in rows:
        if not isinstance(item, dict):
            continue
        when = _num(item.get("time"))
        if when is None:
            continue
        mem = item.get("memused")
        if mem is None:
            mem = item.get("mem")
        maxmem = item.get("memtotal")
        if maxmem is None:
            maxmem = item.get("maxmem")
        root = _num(item.get("rootused"))
        maxroot = _num(item.get("roottotal"))
        if root is None:
            root = _num(item.get("used"))
        if maxroot is None:
            maxroot = _num(item.get("total"))
        points.append(
            {
                "time": int(when),
                "cpu": _num(item.get("cpu")),
                "iowait": _num(item.get("iowait")),
                "load": _first_num(item.get("loadavg")),
                "mem": _num(mem),
                "maxmem": _num(maxmem),
                "netin": _num(item.get("netin")),
                "netout": _num(item.get("netout")),
                "diskread": _num(item.get("diskread") if item.get("diskread") is not None else item.get("read_bytes")),
                "diskwrite": _num(item.get("diskwrite") if item.get("diskwrite") is not None else item.get("write_bytes")),
                "root": root,
                "maxroot": maxroot,
                "swap": _num(item.get("swapused")),
                "maxswap": _num(item.get("swaptotal")),
            }
        )
    points.sort(key=lambda row: row["time"])
    return points[-1500:]


def _first_num(value):
    if isinstance(value, str):
        parts = value.split()
        return _num(parts[0]) if parts else None
    return _num(value)


def _add_num(slot: dict, flag: str, key: str, value) -> None:
    number = _num(value)
    if number is None:
        return
    slot[key] = slot.get(key, 0) + number
    slot[flag] = True


_RRD_STEP = {"hour": 60, "day": 1800, "week": 10800, "month": 43200, "year": 604800}


def _rrd_fields(item: dict) -> dict:
    mem = item.get("memused")
    if mem is None:
        mem = item.get("mem")
    maxmem = item.get("memtotal")
    if maxmem is None:
        maxmem = item.get("maxmem")
    root = item.get("rootused")
    maxroot = item.get("roottotal")
    if root is None:
        root = item.get("used")
    if maxroot is None:
        maxroot = item.get("total")
    return {
        "cpu": _num(item.get("cpu")),
        "weight": _num(item.get("maxcpu")) or 1,
        "iowait": _num(item.get("iowait")),
        "mem": mem,
        "maxmem": maxmem,
        "netin": item.get("netin"),
        "netout": item.get("netout"),
        "load": _first_num(item.get("loadavg")),
        "root": root,
        "maxroot": maxroot,
        "swap": item.get("swapused"),
        "maxswap": item.get("swaptotal"),
    }


def merge_node_rrd(batches: list, timeframe: str = "hour") -> list[dict]:
    """Одна шкала кластера. Точки узлов садятся в один шаг архива, иначе сумма прыгает."""
    step = _RRD_STEP.get(timeframe, 60)
    series: list[dict[int, dict]] = []
    for rows in batches:
        snapped: dict[int, dict] = {}
        if isinstance(rows, list):
            ordered = sorted(
                (item for item in rows if isinstance(item, dict) and _num(item.get("time")) is not None),
                key=lambda item: int(_num(item.get("time")) or 0),
            )
            for item in ordered:
                bucket = int(_num(item.get("time")) or 0)
                bucket -= bucket % step
                snapped[bucket] = item
        series.append(snapped)
    times = sorted({stamp for node in series for stamp in node})
    last: list[tuple[int, dict] | None] = [None] * len(series)
    points = []
    for when in times:
        slot: dict = {}
        for index, node in enumerate(series):
            item = node.get(when)
            previous = last[index]
            if item is not None:
                last[index] = (when, item)
            elif previous is not None and when - previous[0] <= step:
                item = previous[1]
            else:
                continue
            fields = _rrd_fields(item)
            cpu = fields["cpu"]
            weight = fields["weight"]
            if cpu is not None and weight > 0:
                slot["cpu_sum"] = slot.get("cpu_sum", 0) + cpu * weight
                slot["cpu_w"] = slot.get("cpu_w", 0) + weight
            if fields["iowait"] is not None:
                slot["iowait_sum"] = slot.get("iowait_sum", 0) + fields["iowait"]
                slot["iowait_n"] = slot.get("iowait_n", 0) + 1
            _add_num(slot, "has_mem", "mem", fields["mem"])
            _add_num(slot, "has_maxmem", "maxmem", fields["maxmem"])
            _add_num(slot, "has_netin", "netin", fields["netin"])
            _add_num(slot, "has_netout", "netout", fields["netout"])
            _add_num(slot, "has_load", "load", fields["load"])
            _add_num(slot, "has_root", "root", fields["root"])
            _add_num(slot, "has_maxroot", "maxroot", fields["maxroot"])
            _add_num(slot, "has_swap", "swap", fields["swap"])
            _add_num(slot, "has_maxswap", "maxswap", fields["maxswap"])
        points.append(
            {
                "time": when,
                "cpu": (slot["cpu_sum"] / slot["cpu_w"]) if slot.get("cpu_w") else None,
                "iowait": (slot["iowait_sum"] / slot["iowait_n"]) if slot.get("iowait_n") else None,
                "load": slot.get("load") if slot.get("has_load") else None,
                "mem": slot.get("mem") if slot.get("has_mem") else None,
                "maxmem": slot.get("maxmem") if slot.get("has_maxmem") else None,
                "netin": slot.get("netin") if slot.get("has_netin") else None,
                "netout": slot.get("netout") if slot.get("has_netout") else None,
                "diskread": None,
                "diskwrite": None,
                "root": slot.get("root") if slot.get("has_root") else None,
                "maxroot": slot.get("maxroot") if slot.get("has_maxroot") else None,
                "swap": slot.get("swap") if slot.get("has_swap") else None,
                "maxswap": slot.get("maxswap") if slot.get("has_maxswap") else None,
            }
        )
    now = int(time.time())
    closed = [row for row in points if now - int(row["time"]) >= step]
    return (closed or points)[-1500:]


def os_mark(ostype: str) -> str:
    text = str(ostype or "")
    if text in ("l26", "l24"):
        return "linux"
    if text in _WINDOWS:
        return "windows"
    if text == "solaris":
        return "solaris"
    if text:
        return "other"
    return ""


def shape_disks(rows: list) -> list[dict]:
    out = []
    if not isinstance(rows, list):
        return out
    for item in rows:
        if not isinstance(item, dict):
            continue
        vendor = str(item.get("vendor") or "").strip()
        model = str(item.get("model") or "").strip()
        used = item.get("used")
        if isinstance(used, list):
            usage = ", ".join(str(part) for part in used)
        elif used is None:
            usage = ""
        else:
            usage = str(used)
        wear = item.get("wearout")
        if wear in ("N/A", "n/a", ""):
            wear = None
        wear = _num(wear)
        if wear is not None and wear < 0:
            wear = None
        out.append(
            {
                "dev": str(item.get("devpath") or item.get("name") or ""),
                "model": " ".join(part for part in (vendor, model) if part),
                "serial": str(item.get("serial") or ""),
                "type": str(item.get("type") or ""),
                "size": _num(item.get("size")),
                "usage": usage,
                "health": str(item.get("health") or ""),
                "wearout": wear,
                "gpt": bool(item.get("gpt")),
            }
        )
    out.sort(key=lambda row: row["dev"])
    return out


def _volume(kind: str, name: str, size, used, free, health: str) -> dict:
    return {
        "kind": kind,
        "name": name,
        "size": _num(size),
        "used": _num(used),
        "free": _num(free),
        "health": health or "",
    }


def shape_volumes(zfs: list, lvm: list, thin: list) -> list[dict]:
    rows = []
    for item in zfs or []:
        if isinstance(item, dict) and item.get("name"):
            rows.append(_volume("zfs", str(item.get("name")), item.get("size"), item.get("alloc"), item.get("free"), str(item.get("health") or "")))
    for item in lvm or []:
        if not isinstance(item, dict):
            continue
        name = str(item.get("vg") or item.get("name") or "")
        if not name:
            continue
        size = _num(item.get("size"))
        free = _num(item.get("free"))
        used = None if size is None or free is None else max(0, size - free)
        rows.append(_volume("lvm", name, size, used, free, ""))
    for item in thin or []:
        if not isinstance(item, dict):
            continue
        vg = str(item.get("vg") or "")
        lv = str(item.get("lv") or item.get("name") or "")
        name = f"{vg}/{lv}" if vg and lv else lv or vg
        if not name:
            continue
        rows.append(_volume("lvm-thin", name, item.get("lv_size"), item.get("used"), None, ""))
    return rows


def shape_storages(rows: list) -> list[dict]:
    out = []
    if not isinstance(rows, list):
        return out
    for item in rows:
        if not isinstance(item, dict):
            continue
        name = str(item.get("storage") or "")
        if not _STORAGE.fullmatch(name):
            continue
        out.append(
            {
                "storage": name,
                "plugin": str(item.get("type") or item.get("plugintype") or ""),
                "content": str(item.get("content") or ""),
                "active": item.get("active") not in (0, False) and item.get("enabled") not in (0, False),
                "shared": bool(item.get("shared")),
                "disk": _num(item.get("used")),
                "avail": _num(item.get("avail")),
                "maxdisk": _num(item.get("total")),
            }
        )
    return out


def shape_node_status(raw: dict) -> dict:
    if not isinstance(raw, dict):
        raw = {}
    cpuinfo = raw.get("cpuinfo") if isinstance(raw.get("cpuinfo"), dict) else {}
    memory = raw.get("memory") if isinstance(raw.get("memory"), dict) else {}
    swap = raw.get("swap") if isinstance(raw.get("swap"), dict) else {}
    rootfs = raw.get("rootfs") if isinstance(raw.get("rootfs"), dict) else {}
    load_raw = raw.get("loadavg")
    if isinstance(load_raw, str):
        load = [part for part in load_raw.split() if part]
    elif isinstance(load_raw, list):
        load = [str(item) for item in load_raw if item is not None and str(item) != ""]
    else:
        load = []
    kernel = str(raw.get("kversion") or "")
    if not kernel and isinstance(raw.get("current-kernel"), dict):
        kernel = str(raw["current-kernel"].get("release") or "")
    return {
        "cpu": _num(raw.get("cpu")),
        "wait": _num(raw.get("wait")),
        "cores": _num(cpuinfo.get("cpus") if cpuinfo.get("cpus") is not None else cpuinfo.get("cores")),
        "sockets": _num(cpuinfo.get("sockets")),
        "model": str(cpuinfo.get("model") or ""),
        "mhz": _num(cpuinfo.get("mhz")),
        "mem": _num(memory.get("used")),
        "maxmem": _num(memory.get("total")),
        "swap": _num(swap.get("used")),
        "maxswap": _num(swap.get("total")),
        "root": _num(rootfs.get("used")),
        "maxroot": _num(rootfs.get("total")),
        "load": load[:3],
        "uptime": _whole(raw.get("uptime")),
        "kernel": kernel,
        "pve": str(raw.get("pveversion") or ""),
    }


def shape_guest_disks(config: dict) -> list[dict]:
    if not isinstance(config, dict):
        return []
    rows = []
    for key, value in config.items():
        bus = str(key)
        if not _DISK_KEY.fullmatch(bus) or not isinstance(value, str) or not value:
            continue
        rows.append(_guest_disk(bus, value))
    rows.sort(key=lambda row: (row["media"] == "unused", row["bus"]))
    return rows


def _guest_disk(bus: str, value: str) -> dict:
    parts = value.split(",")
    head = parts[0]
    opts = {}
    for piece in parts[1:]:
        if "=" in piece:
            key, val = piece.split("=", 1)
            opts[key] = val
    storage = ""
    if ":" in head and not head.startswith("/"):
        storage = head.split(":", 1)[0]
    media = opts.get("media") or "disk"
    if bus.startswith("unused"):
        media = "unused"
    elif bus.startswith("efidisk") or bus.startswith("tpmstate"):
        media = "meta"
    elif media not in ("disk", "cdrom"):
        media = "disk"
    mount = opts.get("mp") or ("/" if bus == "rootfs" else "")
    return {
        "bus": bus,
        "storage": storage,
        "volume": head,
        "size": opts.get("size") or "",
        "media": media,
        "cache": opts.get("cache") or "",
        "discard": opts.get("discard") == "on" or opts.get("discard") == "1",
        "ssd": opts.get("ssd") == "1",
        "iothread": opts.get("iothread") == "1",
        "mount": mount,
    }


def shape_nets(config: dict) -> list[dict]:
    if not isinstance(config, dict):
        return []
    rows = []
    for key in sorted(config):
        if not _NET_KEY.fullmatch(str(key)) or not isinstance(config[key], str):
            continue
        parts = config[key].split(",")
        model, _, mac = parts[0].partition("=")
        opts = {}
        for piece in parts[1:]:
            if "=" in piece:
                name, val = piece.split("=", 1)
                opts[name] = val
        rows.append(
            {
                "name": str(key),
                "model": model,
                "mac": mac,
                "bridge": opts.get("bridge") or "",
                "tag": opts.get("tag") or "",
                "firewall": opts.get("firewall") == "1",
                "rate": opts.get("rate") or "",
            }
        )
    return rows


def shape_addresses(config: dict) -> list[dict]:
    if not isinstance(config, dict):
        return []
    rows = []
    for key in sorted(config):
        if not str(key).startswith("ipconfig") or not isinstance(config[key], str):
            continue
        rows.append({"name": str(key), "text": config[key][:180]})
    return rows


def shape_vm_snapshots(rows: list) -> list[dict]:
    shaped = []
    for item in rows:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "")
        if not name:
            continue
        text = str(item.get("description") or "").replace("\r", "")
        shaped.append(
            {
                "name": name,
                "description": text[:160],
                "time": _whole(item.get("snaptime")),
                "parent": str(item.get("parent") or ""),
                "ram": str(item.get("vmstate") or "0") == "1",
            }
        )
    shaped.sort(key=lambda row: (row["name"] == "current", -(row["time"] or 0)))
    return shaped[:100]


def agent_addresses(payload) -> list[dict]:
    items = payload.get("result") if isinstance(payload, dict) else payload
    if not isinstance(items, list):
        return []
    rows = []
    for nic in items:
        if not isinstance(nic, dict):
            continue
        name = str(nic.get("name") or "")
        if name == "lo":
            continue
        for ip in nic.get("ip-addresses") or []:
            if not isinstance(ip, dict):
                continue
            addr = str(ip.get("ip-address") or "")
            if not addr or addr.startswith("127.") or addr == "::1" or addr.startswith("fe80:"):
                continue
            prefix = ip.get("prefix")
            text = addr if prefix is None else f"{addr}/{prefix}"
            rows.append({"name": name or "net", "text": text[:80]})
    return rows[:20]


def lxc_addresses(payload) -> list[dict]:
    items = payload.get("result") if isinstance(payload, dict) else payload
    rows = []
    for item in items if isinstance(items, list) else []:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "")
        if name == "lo":
            continue
        bits = [item.get("inet"), item.get("inet6")]
        text = " · ".join(str(bit) for bit in bits if bit)
        if text:
            rows.append({"name": name, "text": text[:180]})
    return rows


def _short(config: dict, key: str, limit: int = 120) -> str:
    value = config.get(key)
    if value is None:
        return ""
    return str(value).replace("\r", "")[:limit]


def shape_guest(kind: str, node: str, raw, config) -> dict:
    raw = raw if isinstance(raw, dict) else {}
    config = config if isinstance(config, dict) else {}
    name = raw.get("name") or config.get("name") or config.get("hostname") or ""
    maxmem = _num(raw.get("maxmem"))
    if maxmem is None:
        mb = _num(config.get("memory"))
        maxmem = None if mb is None else mb * 1024 * 1024
    ha = raw.get("ha")
    if isinstance(ha, dict):
        ha = ha.get("state") or ""
    text = str(config.get("description") or "").replace("\r", "")
    if len(text) > 400:
        text = text[:400]
    return {
        "kind": kind,
        "node": node,
        "vmid": raw.get("vmid"),
        "name": name,
        "status": raw.get("status") or raw.get("qmpstatus") or "unknown",
        "cpu": _num(raw.get("cpu")),
        "maxcpu": _num(raw.get("cpus") if raw.get("cpus") is not None else raw.get("maxcpu") or config.get("cores")),
        "mem": _num(raw.get("mem")),
        "maxmem": maxmem,
        "disk": _num(raw.get("disk")),
        "maxdisk": _num(raw.get("maxdisk")),
        "diskread": _num(raw.get("diskread")),
        "diskwrite": _num(raw.get("diskwrite")),
        "netin": _num(raw.get("netin")),
        "netout": _num(raw.get("netout")),
        "uptime": _whole(raw.get("uptime")),
        "pid": raw.get("pid"),
        "ostype": str(config.get("ostype") or ""),
        "onboot": str(config.get("onboot") or "0") == "1",
        "agent": str(config.get("agent") or ""),
        "tags": str(raw.get("tags") or config.get("tags") or ""),
        "ha": str(ha or ""),
        "description": text,
        "cores": _whole(config.get("cores")),
        "sockets": _whole(config.get("sockets")),
        "cputype": _short(config, "cpu", 80),
        "memory_mb": _whole(config.get("memory")),
        "balloon_mb": _whole(config.get("balloon")),
        "bios": _short(config, "bios", 40),
        "machine": _short(config, "machine", 60),
        "scsihw": _short(config, "scsihw", 40),
        "boot": _short(config, "boot") or _short(config, "bootdisk"),
        "startup": _short(config, "startup"),
        "vga": _short(config, "vga", 40),
        "arch": _short(config, "arch", 20),
        "citype": _short(config, "citype", 40),
        "ciuser": _short(config, "ciuser", 40),
        "nameserver": _short(config, "nameserver"),
        "searchdomain": _short(config, "searchdomain"),
        "lock": str(raw.get("lock") or ""),
        "protection": str(config.get("protection") or "0") == "1",
        "unprivileged": str(config.get("unprivileged") or "0") == "1",
        "disks": shape_guest_disks(config),
        "nets": shape_nets(config),
        "addresses": shape_addresses(config),
        "snapshots": [],
        "snap_error": "",
    }


class Desk:
    def __init__(self, conn: dict, api: Proxmox | None = None, urlopen=None) -> None:
        self.conn = conn
        self.api = api or Proxmox.from_conn(conn, urlopen=urlopen)
        self._facts = None

    def probe(self) -> dict:
        version = self.api.get("/version") or {}
        base = {
            "ok": True,
            "kind": self.conn["kind"],
            "release": version.get("release") or "",
            "version": version.get("version") or "",
        }
        if self.conn["kind"] == "pbs":
            try:
                stores = self.api.get("/admin/datastore") or []
                base["detail"] = f"Backup отвечает. Хранилищ: {len(stores)}."
            except ProxmoxError as exc:
                base["detail"] = f"Вход есть, но хранилища не открылись: {exc}"
            return base
        facts = cluster_facts(self.api.get("/cluster/status"))
        self._facts = facts
        local = facts["local"] or "не вижу"
        count = len(facts["nodes"])
        if self.conn["kind"] == "node":
            extra = ""
            if count > 1:
                extra = f" Она в кластере из {count} узлов, но этот режим показывает только её."
            base["detail"] = f"Сервер {local} отвечает.{extra}"
        else:
            quorum = "кворум есть" if facts["quorate"] else "кворума нет"
            name = facts["name"] or "без имени"
            base["detail"] = f"Кластер {name}: узлов {count}, {quorum}. Локальная машина {local}."
        return base

    def overview(self, focus: dict | None = None) -> dict:
        if self.conn["kind"] == "pbs":
            return self._pbs()
        key = str(self.conn.get("id") or self.conn.get("host") or "")
        now = time.monotonic()
        cached = _overview_slow.get(key)
        slow = cached[1] if cached and now - cached[0] < _SLOW_TTL else None
        self.api.auth_headers()
        fresh = None
        tried_focus = False
        if slow is None:
            version, status, resources, tasks = self._overview_parts()
            slow = {"version": version, "status": status, "tasks": tasks, "loads": None}
            _overview_slow[key] = (now, slow)
        else:
            resources, fresh = self._resources_and_focus(focus)
            tried_focus = True
        view = shape_pve(self.conn["kind"], slow["version"], slow["status"], resources, slow["tasks"])
        if slow.get("loads") is None:
            slow["loads"] = self._loads([row["name"] for row in view["nodes"] if row.get("online")])
        loads = slow["loads"] or {}
        for row in view["nodes"]:
            row["load"] = loads.get(row["name"]) or []
        if fresh is None and not tried_focus:
            fresh = self._focus_fetch(focus)
        if fresh:
            self._apply_focus(view, fresh)
        self._attach_os(view["guests"])
        return view

    def _resources_and_focus(self, focus: dict | None):
        if not focus or not str(focus.get("kind") or ""):
            return self.api.get("/cluster/resources") or [], None
        with ThreadPoolExecutor(max_workers=2) as pool:
            resources_job = pool.submit(lambda: self.api.get("/cluster/resources") or [])
            focus_job = pool.submit(self._focus_fetch, focus)
            return resources_job.result(), focus_job.result()

    def _overview_parts(self) -> tuple:
        jobs = (
            ("/version", False),
            ("/cluster/status", False),
            ("/cluster/resources", False),
            ("/cluster/tasks", True),
        )

        def fetch(job: tuple[str, bool]):
            path, optional = job
            try:
                return self.api.get(path) or ([] if path != "/version" else {})
            except ProxmoxError:
                if optional:
                    return []
                raise

        with ThreadPoolExecutor(max_workers=len(jobs)) as pool:
            version, status, resources, tasks = pool.map(fetch, jobs)
        return version or {}, status or [], resources or [], tasks or []

    def _focus_fetch(self, focus: dict | None):
        """Живые цифры открытой машины. Общий список ресурсов обновляется реже, чем этот запрос."""
        if not isinstance(focus, dict):
            return None
        kind = str(focus.get("kind") or "")
        node = str(focus.get("node") or "")
        if kind not in ("node", "qemu", "lxc") or not _NODE.fullmatch(node):
            return None
        if kind == "node":
            path = f"/nodes/{urllib.parse.quote(node)}/status"
        else:
            try:
                number = _vmid(focus.get("vmid"))
            except ProxmoxError:
                return None
            path = f"/nodes/{urllib.parse.quote(node)}/{kind}/{number}/status/current"
        try:
            raw = self.api.get(path) or {}
        except ProxmoxError:
            return None
        if not isinstance(raw, dict):
            return None
        return {"kind": kind, "node": node, "vmid": focus.get("vmid"), "raw": raw}

    def _apply_focus(self, view: dict, fresh: dict) -> None:
        kind = fresh["kind"]
        node = fresh["node"]
        raw = fresh["raw"]
        if kind == "node":
            if not any(row.get("name") == node for row in view["nodes"]):
                return
            shaped = shape_node_status(raw)
            for row in view["nodes"]:
                if row.get("name") != node:
                    continue
                if shaped["cpu"] is not None:
                    row["cpu"] = shaped["cpu"]
                if shaped["mem"] is not None:
                    row["mem"] = shaped["mem"]
                    row["maxmem"] = shaped["maxmem"]
                if shaped["root"] is not None:
                    row["disk"] = shaped["root"]
                    row["maxdisk"] = shaped["maxroot"]
                if shaped["load"]:
                    row["load"] = shaped["load"]
                if shaped["uptime"]:
                    row["uptime"] = shaped["uptime"]
            return
        try:
            number = _vmid(fresh.get("vmid"))
        except ProxmoxError:
            return
        for guest in view["guests"]:
            if guest.get("kind") != kind or guest.get("node") != node or str(guest.get("vmid")) != str(number):
                continue
            if raw.get("status"):
                guest["status"] = raw.get("status")
            for key in ("cpu", "mem", "maxmem", "disk", "maxdisk", "netin", "netout", "diskread", "diskwrite", "uptime"):
                value = _num(raw.get(key))
                if value is not None:
                    guest[key] = value
            if raw.get("cpus") is not None:
                guest["maxcpu"] = _num(raw.get("cpus"))
            return

    def _loads(self, names: list[str]) -> dict[str, list[str]]:
        """Короткая нагрузка узла. На графике она догоняет запуск машины."""
        ordered = [name for name in dict.fromkeys(names) if name]
        if not ordered:
            return {}

        def one(name: str) -> tuple[str, list[str]]:
            try:
                raw = self.api.get(f"/nodes/{urllib.parse.quote(name)}/status") or {}
            except ProxmoxError:
                return name, []
            if not isinstance(raw, dict):
                return name, []
            load = raw.get("loadavg")
            if isinstance(load, str):
                parts = [part for part in load.split() if part]
            elif isinstance(load, list):
                parts = [str(item) for item in load if item is not None and str(item) != ""]
            else:
                parts = []
            return name, parts[:3]

        if len(ordered) == 1:
            rows = [one(ordered[0])]
        else:
            with ThreadPoolExecutor(max_workers=min(4, len(ordered))) as pool:
                rows = list(pool.map(one, ordered))
        return {name: parts for name, parts in rows if parts}

    def _attach_os(self, guests: list) -> None:
        """Тип системы берётся из конфига и лежит в кэше. Пустой опрос его не ждёт заново."""
        if self.conn["kind"] == "pbs":
            return
        now = time.monotonic()
        prefix = str(self.conn.get("id") or self.conn.get("host") or "")
        missing = []
        for guest in guests:
            if not isinstance(guest, dict):
                continue
            if guest.get("kind") == "lxc":
                guest["os"] = "lxc"
                continue
            if guest.get("kind") != "qemu":
                guest["os"] = ""
                continue
            key = prefix + ":qemu:" + str(guest.get("node") or "") + ":" + str(guest.get("vmid"))
            hit = _os_cache.get(key)
            if hit and now - hit[0] < _OS_TTL:
                guest["os"] = hit[1]
                continue
            guest["os"] = ""
            missing.append((key, guest))
        batch = missing[:6]
        if not batch:
            return

        def one(item: tuple[str, dict]) -> tuple[str, str]:
            key, guest = item
            node = str(guest.get("node") or "")
            if not _NODE.fullmatch(node):
                return key, ""
            try:
                number = _vmid(guest.get("vmid"))
            except ProxmoxError:
                return key, ""
            try:
                config = self.api.get(f"/nodes/{urllib.parse.quote(node)}/qemu/{number}/config") or {}
            except ProxmoxError:
                return key, ""
            if not isinstance(config, dict):
                return key, ""
            return key, os_mark(str(config.get("ostype") or ""))

        if len(batch) == 1:
            found = [one(batch[0])]
        else:
            with ThreadPoolExecutor(max_workers=min(6, len(batch))) as pool:
                found = list(pool.map(one, batch))
        marks = {key: mark for key, mark in found}
        stamp = time.monotonic()
        for key, guest in batch:
            mark = marks.get(key, "")
            if mark:
                _os_cache[key] = (stamp, mark)
            else:
                _os_cache[key] = (stamp - _OS_TTL + 30, "")
            guest["os"] = mark

    def series(self, scope: str, node: str, vmid, timeframe: str) -> dict:
        frame = timeframe or "hour"
        if frame not in _FRAMES:
            raise ProxmoxError("период: час, сутки, неделя, месяц или год")
        guest = None
        if scope == "cluster":
            self._require_pve()
            if self.conn["kind"] != "cluster":
                raise ProxmoxError("это один сервер, не кластер")
            facts = self._load_facts()
            names = [item.get("name") or "" for item in facts["nodes"] if item.get("online") and item.get("name")]

            def one(name: str):
                try:
                    rows = self.api.get(
                    f"/nodes/{urllib.parse.quote(name)}/rrddata",
                    {"timeframe": frame, "cf": "AVERAGE"},
                ) or []
                except ProxmoxError:
                    return []
                return rows if isinstance(rows, list) else []

            if len(names) > 1:
                with ThreadPoolExecutor(max_workers=min(4, len(names))) as pool:
                    batches = list(pool.map(one, names))
            else:
                batches = [one(name) for name in names]
            return {"scope": "cluster", "node": "", "vmid": None, "timeframe": frame, "points": merge_node_rrd(batches, frame)}
        if scope == "node":
            node = self._named_node(node)
            path = f"/nodes/{urllib.parse.quote(node)}/rrddata"
        elif scope in ("qemu", "lxc"):
            self._require_pve()
            node = self._node(node)
            guest = _vmid(vmid)
            path = f"/nodes/{urllib.parse.quote(node)}/{scope}/{guest}/rrddata"
        else:
            raise ProxmoxError("не тот график")
        rows = self.api.get(path, {"timeframe": frame, "cf": "AVERAGE"}) or []
        return {"scope": scope, "node": node, "vmid": guest, "timeframe": frame, "points": shape_rrd(rows)}

    def node_info(self, name: str) -> dict:
        node = self._named_node(name)
        quoted = urllib.parse.quote(node)
        status = self.api.get(f"/nodes/{quoted}/status") or {}
        disks, disk_error = self._try_list(f"/nodes/{quoted}/disks/list")
        zfs, _err = self._try_list(f"/nodes/{quoted}/disks/zfs")
        lvm, _err = self._try_list(f"/nodes/{quoted}/disks/lvm")
        thin, _err = self._try_list(f"/nodes/{quoted}/disks/lvmthin")
        stores, _err = self._try_list(f"/nodes/{quoted}/storage")
        if self.conn["kind"] == "pbs":
            interfaces, network_error, network_pending, network_diff = [], "", False, ""
            sdn, sdn_error = {"zones": [], "pending": False}, ""
        else:
            interfaces, network_error, network_pending, network_diff = self._interfaces(quoted)
            sdn, sdn_error = self._sdn()
        return {
            "node": node,
            "status": shape_node_status(status),
            "disks": shape_disks(disks),
            "volumes": shape_volumes(zfs, lvm, thin),
            "storages": shape_storages(stores),
            "disk_error": disk_error,
            "interfaces": interfaces,
            "network_error": network_error,
            "network_pending": network_pending,
            "network_diff": network_diff,
            "sdn": sdn,
            "sdn_error": sdn_error,
        }

    def guest_tasks(self, node: str, vmid) -> dict:
        self._require_pve()
        name = self._node(node)
        number = _vmid(vmid)
        rows = self.api.get(f"/nodes/{urllib.parse.quote(name)}/tasks", {"vmid": str(number), "limit": "40"}) or []
        return {"tasks": _tasks(rows if isinstance(rows, list) else [])}

    def next_vmid(self) -> dict:
        self._require_pve()
        data = self.api.get("/cluster/nextid")
        if isinstance(data, dict):
            data = data.get("vmid")
        try:
            number = int(data)
        except (TypeError, ValueError):
            raise ProxmoxError("не вижу свободный VMID") from None
        if number < 1 or number > 999_999_999:
            raise ProxmoxError("не вижу свободный VMID")
        return {"vmid": number}

    def media(self, node: str, content: str) -> dict:
        self._require_pve()
        kind = str(content or "")
        if kind not in _MEDIA_KINDS:
            raise ProxmoxError("не тот тип файла")
        return {"volumes": self._list_content(self._node(node), kind)}

    def library(self, node: str) -> dict:
        self._require_pve()
        name = self._node(node)
        jobs: list[tuple[str, str]] = []
        for row in self._storage_rows(name):
            parts = [part.strip() for part in str(row.get("content") or "").split(",")]
            storage = str(row.get("storage") or "")
            for kind in _MEDIA_KINDS:
                if kind in parts:
                    jobs.append((storage, kind))

        def tagged(job: tuple[str, str]) -> list:
            storage, kind = job
            found = []
            for item in self._volumes_of(name, storage, kind):
                copied = dict(item)
                copied["content"] = kind
                found.append(copied)
            return found

        if len(jobs) > 1:
            with ThreadPoolExecutor(max_workers=min(6, len(jobs))) as pool:
                batches = list(pool.map(tagged, jobs))
        else:
            batches = [tagged(job) for job in jobs]
        volumes = [item for batch in batches for item in batch]
        volumes.sort(key=lambda item: (item["name"].lower(), item["storage"].lower()))
        return {"volumes": volumes}

    def _storage_rows(self, node: str) -> list:
        rows = self.api.get(f"/nodes/{urllib.parse.quote(node)}/storage") or []
        kept = []
        for row in rows if isinstance(rows, list) else []:
            if not isinstance(row, dict):
                continue
            storage = str(row.get("storage") or "")
            if not _STORAGE.fullmatch(storage):
                continue
            if row.get("enabled") in (0, False) or row.get("active") in (0, False):
                continue
            kept.append(row)
        return kept

    def _volumes_of(self, node: str, storage: str, kind: str) -> list:
        try:
            items = self.api.get(
                f"/nodes/{urllib.parse.quote(node)}/storage/{urllib.parse.quote(storage)}/content",
                {"content": kind},
            ) or []
        except ProxmoxError:
            return []
        volumes = []
        for item in items if isinstance(items, list) else []:
            if not isinstance(item, dict):
                continue
            volid = str(item.get("volid") or "")
            if not _safe_volid(volid, storage, kind):
                continue
            volumes.append(
                {
                    "volid": volid,
                    "storage": storage,
                    "name": volid.split("/", 1)[-1],
                    "size": item.get("size"),
                    "format": item.get("format") or "",
                }
            )
        return volumes

    def _list_content(self, node: str, kind: str) -> list:
        volumes = []
        for row in self._storage_rows(node):
            parts = [part.strip() for part in str(row.get("content") or "").split(",")]
            if kind not in parts:
                continue
            volumes.extend(self._volumes_of(node, str(row.get("storage") or ""), kind))
        volumes.sort(key=lambda item: item["name"].lower())
        return volumes

    def upload(self, node: str, storage: str, kind: str, filename: str, fileobj, size: int, on_progress=None) -> dict:
        self._require_pve()
        name = self._node(node)
        safe = _upload_filename(filename, kind)
        if not isinstance(size, int) or isinstance(size, bool) or size < 1 or size > _MAX_UPLOAD:
            raise ProxmoxError("не тот размер файла")
        where, plugin = self._content_storage(name, storage, kind, _UPLOAD_MISSING[kind])
        if plugin in _BLOCK_STORES:
            raise ProxmoxError("в это хранилище файлы не кладут")
        stream = fileobj
        if on_progress is not None:
            stream = _ProgressFile(fileobj, size, on_progress)
            try:
                on_progress(0, size)
            except Exception:
                pass
        upid = self.api.post_upload(
            f"/nodes/{urllib.parse.quote(name)}/storage/{urllib.parse.quote(where)}/upload",
            content=kind,
            filename=safe,
            fileobj=stream,
            size=size,
        )
        if not isinstance(upid, str):
            upid = ""
        return {"ok": True, "upid": upid, "volid": f"{where}:{kind}/{safe}", "filename": safe}

    def task(self, node: str, upid: str) -> dict:
        text = str(upid or "")
        if not _UPID.fullmatch(text):
            raise ProxmoxError("не то задание")
        name = self._task_node(node, text)
        data = self.api.get(
            f"/nodes/{urllib.parse.quote(name)}/tasks/{urllib.parse.quote(text, safe='')}/status"
        )
        if not isinstance(data, dict):
            raise ProxmoxError("задание не открылось")
        exitstatus = data.get("exitstatus")
        return {
            "status": str(data.get("status") or ""),
            "exitstatus": "" if exitstatus is None else str(exitstatus),
        }

    def task_log(self, node: str, upid: str) -> dict:
        text = str(upid or "")
        if not _UPID.fullmatch(text):
            raise ProxmoxError("не то задание")
        name = self._task_node(node, text)
        status = self.task(name, text)
        rows = self.api.get(
            f"/nodes/{urllib.parse.quote(name)}/tasks/{urllib.parse.quote(text, safe='')}/log",
            {"start": "0", "limit": "400"},
        ) or []
        lines = []
        for item in rows if isinstance(rows, list) else []:
            if isinstance(item, dict):
                lines.append(str(item.get("t") or ""))
            elif isinstance(item, str):
                lines.append(item)
        return {"status": status["status"], "exitstatus": status["exitstatus"], "lines": lines}

    def console(self, node: str, guest: str, vmid) -> dict:
        if guest not in ("qemu", "lxc", "shell"):
            raise ProxmoxError("не тот тип машины")
        if self.conn["kind"] == "pbs":
            if guest != "shell":
                raise ProxmoxError("это Backup, здесь нет виртуальных машин")
            name = self._pbs_node(node)
        else:
            name = self._node(node)
        quoted = urllib.parse.quote(name)
        if guest == "shell":
            path = f"/nodes/{quoted}/termproxy"
            form = {"cmd": "login"}
            number = 0
            mode = "xterm"
            base = getattr(self.api, "base", "")
            headers = {"Referer": f"{base}/?console=shell&xtermjs=1&node={quoted}&cmd=login"}
        else:
            number = _vmid(vmid)
            if guest == "qemu":
                path = f"/nodes/{quoted}/qemu/{number}/vncproxy"
                form = {"websocket": "1"}
                headers = None
                mode = "vnc"
            else:
                path = f"/nodes/{quoted}/lxc/{number}/termproxy"
                form = {}
                base = getattr(self.api, "base", "")
                headers = {
                    "Referer": f"{base}/?console=lxc&xtermjs=1&vmid={number}&node={quoted}&cmd="
                }
                mode = "xterm"
        data = self.api.post(path, form, headers=headers)
        if not isinstance(data, dict) or not data.get("port") or not data.get("ticket"):
            raise ProxmoxError("консоль не открылась")
        self._check_console_ticket(name, guest, number, str(data["port"]), str(data["ticket"]))
        return {
            "mode": mode,
            "node": name,
            "guest": guest,
            "vmid": number,
            "port": str(data["port"]),
            "ticket": str(data["ticket"]),
            "user": str(data.get("user") or ""),
        }

    def _check_console_ticket(self, node: str, guest: str, vmid: int, port: str, ticket: str) -> None:
        quoted = urllib.parse.quote(node)
        if guest == "shell":
            path = f"/nodes/{quoted}/vncwebsocket"
        else:
            path = f"/nodes/{quoted}/{guest}/{vmid}/vncwebsocket"
        try:
            self.api.get(path, {"port": port, "vncticket": ticket})
        except ProxmoxError as exc:
            if exc.status != 401:
                raise
            raise ProxmoxError(self._console_refused(), 401) from None

    def _console_refused(self) -> str:
        plain = "Proxmox не принял консоль."
        try:
            rows = self.api.get("/cluster/status") or []
        except ProxmoxError:
            return plain
        for row in rows if isinstance(rows, list) else []:
            if isinstance(row, dict) and row.get("type") == "cluster" and row.get("quorate") in (0, False):
                return "Proxmox не принял консоль. Кластер без кворума, и ключ консоли не обновляется."
        return plain

    def guest_info(self, node: str, guest: str, vmid) -> dict:
        self._require_pve()
        if guest not in ("qemu", "lxc"):
            raise ProxmoxError("не тот тип машины")
        node = self._node(node)
        number = _vmid(vmid)
        base = f"/nodes/{urllib.parse.quote(node)}/{guest}/{number}"
        status = self.api.get(base + "/status/current") or {}
        disk_error = ""
        try:
            config = self.api.get(base + "/config") or {}
        except ProxmoxError as exc:
            config = {}
            disk_error = str(exc)
        shaped = shape_guest(guest, node, status, config)
        shaped["vmid"] = shaped["vmid"] or number
        shaped["disk_error"] = disk_error
        snaps, snap_error = self._try_list(base + "/snapshot")
        shaped["snapshots"] = shape_vm_snapshots(snaps)
        shaped["snap_error"] = snap_error
        if shaped["status"] == "running":
            try:
                if guest == "qemu" and str(config.get("agent") or "").startswith("1"):
                    shaped["addresses"].extend(agent_addresses(self.api.get(base + "/agent/network-get-interfaces")))
                elif guest == "lxc":
                    shaped["addresses"].extend(lxc_addresses(self.api.get(base + "/interfaces")))
            except ProxmoxError:
                pass
        return shaped

    def snapshots(self, store: str) -> dict:
        self._require_pbs()
        name = _storage(store)
        rows = self.api.get(f"/admin/datastore/{urllib.parse.quote(name)}/snapshots") or []
        shaped = [shape_snapshot(item) for item in rows if isinstance(item, dict)]
        shaped.sort(key=lambda item: item["backup_time"] or 0, reverse=True)
        return {"snapshots": shaped[:500]}

    def snapshot_files(self, store: str, backup_type: str, backup_id: str, backup_time) -> dict:
        self._require_pbs()
        name = _storage(store)
        query = {
            "backup-type": _backup_type(backup_type),
            "backup-id": _backup_id(backup_id),
            "backup-time": str(_when(backup_time)),
        }
        data = self.api.get(f"/admin/datastore/{urllib.parse.quote(name)}/files", query) or {}
        files = data.get("files") if isinstance(data, dict) else data
        rows = []
        for item in files if isinstance(files, list) else []:
            if not isinstance(item, dict):
                continue
            rows.append(
                {
                    "filename": str(item.get("filename") or ""),
                    "size": _num(item.get("size")),
                    "crypt": str(item.get("crypt-mode") or item.get("crypt_mode") or ""),
                }
            )
        verification = data.get("verification") if isinstance(data, dict) and isinstance(data.get("verification"), dict) else {}
        comment = str(data.get("comment") or "") if isinstance(data, dict) else ""
        return {"files": rows, "comment": comment, "verified": str(verification.get("state") or "")}

    def restore_targets(self) -> dict:
        self._require_pve()
        facts = self._load_facts()
        resources = self.api.get("/cluster/resources") or []
        by_node: dict[str, dict] = {}
        for item in resources if isinstance(resources, list) else []:
            if not isinstance(item, dict) or item.get("type") != "storage":
                continue
            storage = str(item.get("storage") or "")
            node = str(item.get("node") or "")
            if not _STORAGE.fullmatch(storage) or not _NODE.fullmatch(node):
                continue
            if item.get("status") in ("disabled", "inactive"):
                continue
            content = [part.strip() for part in str(item.get("content") or "").split(",") if part.strip()]
            plugin = str(item.get("plugintype") or "")
            bucket = by_node.setdefault(node, {"pbs": [], "disks": []})
            if plugin == "pbs":
                if storage not in bucket["pbs"]:
                    bucket["pbs"].append(storage)
                continue
            if "images" in content or "rootdir" in content:
                bucket["disks"].append({"storage": storage, "plugin": plugin, "content": ",".join(content)})
        local = facts["local"]
        nodes = []
        for item in facts["nodes"]:
            name = item.get("name") or ""
            if not item.get("online") or not name:
                continue
            if self.conn["kind"] == "node" and name != local:
                continue
            pack = by_node.get(name, {"pbs": [], "disks": []})
            nodes.append({"name": name, "local": name == local, "pbs": pack["pbs"], "disks": pack["disks"]})
        return {"nodes": nodes}

    def backups(self, node: str) -> dict:
        self._require_pve()
        node = self._node(node)
        rows = []
        errors = []
        listing = self.api.get(f"/nodes/{urllib.parse.quote(node)}/storage") or []
        for storage in listing:
            if not isinstance(storage, dict):
                continue
            name = storage.get("storage") or ""
            content = storage.get("content") or ""
            if not _STORAGE.fullmatch(name) or "backup" not in content.split(","):
                continue
            if storage.get("active") is False or storage.get("enabled") is False:
                continue
            try:
                items = self.api.get(
                    f"/nodes/{urllib.parse.quote(node)}/storage/{urllib.parse.quote(name)}/content",
                    {"content": "backup"},
                ) or []
            except ProxmoxError as exc:
                errors.append(f"{name}: {exc}")
                continue
            for item in items:
                if not isinstance(item, dict):
                    continue
                rows.append(
                    {
                        "storage": name,
                        "node": node,
                        "volid": item.get("volid") or "",
                        "vmid": item.get("vmid"),
                        "size": item.get("size"),
                        "ctime": item.get("ctime") or 0,
                        "format": item.get("format") or "",
                        "notes": item.get("notes") or "",
                    }
                )
        rows.sort(key=lambda item: item["ctime"] or 0, reverse=True)
        return {"backups": rows, "errors": errors}

    def act(self, body: dict) -> dict:
        if not isinstance(body, dict):
            raise ProxmoxError("нужен объект")
        op = body.get("op")
        if op == "guest":
            return self._guest(body)
        if op == "node":
            return self._node_power(body)
        if op == "vzdump":
            return self._vzdump(body)
        if op == "backup-job":
            return self._backup_job(body)
        if op == "delete-backup-job":
            return self._delete_backup_job(body)
        if op == "delete-backup":
            return self._delete_backup(body)
        if op == "delete-media":
            return self._delete_media(body)
        if op == "verify":
            return self._verify(body)
        if op == "gc":
            return self._gc(body)
        if op == "forget":
            return self._forget(body)
        if op == "restore":
            return self._restore(body)
        if op == "migrate":
            return self._migrate(body)
        if op == "snapshot":
            return self._snapshot(body)
        if op == "create-vm":
            return self._create_vm(body)
        if op == "create-lxc":
            return self._create_lxc(body)
        if op == "config":
            return self._edit_guest(body)
        if op == "create-iface":
            return self._create_iface(body)
        if op == "delete-iface":
            return self._delete_iface(body)
        if op == "apply-iface":
            return self._apply_iface(body)
        if op == "revert-iface":
            return self._revert_iface(body)
        if op == "create-net":
            return self._create_net(body)
        if op == "set-net":
            return self._set_net(body)
        if op == "delete-net":
            return self._delete_net(body)
        if op == "apply-sdn":
            return self._apply_sdn()
        if op == "revert-sdn":
            return self._revert_sdn()
        raise ProxmoxError("неизвестное действие")

    def _pbs(self) -> dict:
        key = "pbs:" + str(self.conn.get("id") or self.conn.get("host") or "")
        now = time.monotonic()
        cached = _overview_slow.get(key)
        slow = cached[1] if cached and now - cached[0] < _SLOW_TTL else None
        auth = getattr(self.api, "auth_headers", None)
        if auth:
            auth()
        if slow is None:
            slow = self._pbs_slow()
            _overview_slow[key] = (now, slow)
        node = slow["node"]
        status = {}
        try:
            raw = self.api.get(f"/nodes/{urllib.parse.quote(node)}/status") or {}
            if isinstance(raw, dict):
                status = raw
        except ProxmoxError:
            status = {}
        shaped = shape_node_status(status)
        info = status.get("info") if isinstance(status.get("info"), dict) else {}
        disk = shaped["root"]
        maxdisk = shaped["maxroot"]
        if disk is None:
            used = 0
            total = 0
            have = False
            for card in slow["datastores"]:
                if card.get("used") is None or card.get("total") is None:
                    continue
                used += _whole(card.get("used"))
                total += _whole(card.get("total"))
                have = True
            if have:
                disk, maxdisk = used, total
        tasks = []
        for task in slow["tasks"]:
            row = dict(task)
            # PBS list_tasks writes node "localhost" on every row. The real name is /nodes.
            if row.get("node") in ("", "localhost"):
                row["node"] = node
            tasks.append(row)
        return {
            "kind": "pbs",
            "release": slow["version"].get("release") or "",
            "version": slow["version"].get("version") or "",
            "node": node,
            "note": "",
            "cpu": shaped["cpu"],
            "maxcpu": shaped["cores"],
            "mem": shaped["mem"],
            "maxmem": shaped["maxmem"],
            "disk": disk,
            "maxdisk": maxdisk,
            "load": shaped["load"],
            "uptime": shaped["uptime"],
            "model": shaped["model"],
            "fingerprint": str(info.get("fingerprint") or ""),
            "datastores": slow["datastores"],
            "tasks": tasks,
        }

    def _pbs_slow(self) -> dict:
        version = self.api.get("/version") or {}
        nodes = self.api.get("/nodes") or []
        node = "localhost"
        if nodes and isinstance(nodes[0], dict) and nodes[0].get("node"):
            node = str(nodes[0]["node"])
        stores = self.api.get("/admin/datastore") or []
        cards = []
        for store in stores:
            if not isinstance(store, dict):
                continue
            name = store.get("name") or ""
            if not _STORAGE.fullmatch(name):
                continue
            try:
                status = self.api.get(f"/admin/datastore/{urllib.parse.quote(name)}/status") or {}
                error = ""
            except ProxmoxError as exc:
                status = {}
                error = str(exc)
            counts = status.get("counts") or {}
            cards.append(
                {
                    "name": name,
                    "comment": store.get("comment") or "",
                    "schedule": store.get("gc-schedule") or "",
                    "total": status.get("total"),
                    "used": status.get("used"),
                    "avail": status.get("avail"),
                    "vms": counts.get("vm"),
                    "cts": counts.get("ct"),
                    "hosts": counts.get("host"),
                    "error": error,
                }
            )
        try:
            tasks = self.api.get(f"/nodes/{urllib.parse.quote(node)}/tasks") or []
        except ProxmoxError:
            tasks = []
        return {"version": version if isinstance(version, dict) else {}, "node": node, "datastores": cards, "tasks": _tasks(tasks if isinstance(tasks, list) else [])}

    def _snapshot(self, body: dict) -> dict:
        self._require_pve()
        guest = body.get("guest")
        if guest not in ("qemu", "lxc"):
            raise ProxmoxError("не тот тип машины")
        action = body.get("action")
        node = self._node(body.get("node"))
        vmid = _vmid(body.get("vmid"))
        name = str(body.get("name") or "")
        if not _SNAP.fullmatch(name):
            raise ProxmoxError("имя снимка: буква, затем буквы, цифры, _ или -")
        base = f"/nodes/{urllib.parse.quote(node)}/{guest}/{vmid}/snapshot"
        if action == "create":
            form = {"snapname": name}
            text = str(body.get("description") or "").replace("\n", " ").strip()
            if text:
                form["description"] = text[:200]
            if guest == "qemu" and body.get("ram"):
                form["vmstate"] = "1"
            return task_result(self.api.post(base, form))
        quoted = urllib.parse.quote(name, safe="")
        if action == "rollback":
            return task_result(self.api.post(f"{base}/{quoted}/rollback", {}))
        if action == "delete":
            return task_result(self.api.delete(f"{base}/{quoted}"))
        raise ProxmoxError("не то действие со снимком")

    def _create_vm(self, body: dict) -> dict:
        self._require_pve()
        node = self._node(body.get("node"))
        vmid = _vmid(body.get("vmid"))
        name = _guest_name(body.get("name"))
        cores = _bounded(body.get("cores"), 1, 128, "не то число ядер")
        memory = _bounded(body.get("memory"), 32, 1_048_576, "не тот объём памяти")
        disk = _bounded(body.get("disk"), 1, 131_072, "не тот размер диска")
        storage, plugin = self._image_storage(node, body.get("storage"))
        bus = _choice(body.get("bus") or "scsi", _BUSES, "не та шина диска")
        disk_key = f"{bus}0"
        scsihw = _choice(body.get("scsihw") or "virtio-scsi-single", _SCSIHW, "не тот контроллер")
        options = []
        if plugin in _FILE_STORES:
            options.append("format=" + _choice(body.get("format") or "qcow2", _FORMATS, "не тот формат диска"))
        elif body.get("format"):
            raise ProxmoxError("формат только на файловом хранилище")
        cache = str(body.get("cache") or "")
        if cache:
            options.append("cache=" + _choice(cache, _CACHES, "не тот кэш диска"))
        if _on(body.get("discard")):
            options.append("discard=on")
        if _on(body.get("ssd")):
            options.append("ssd=1")
        if _on(body.get("iothread")):
            if bus != "scsi" or scsihw != "virtio-scsi-single":
                raise ProxmoxError("поток диска только у VirtIO SCSI")
            options.append("iothread=1")
        volume = f"{storage}:{disk}"
        if options:
            volume += "," + ",".join(options)
        ostype = _choice(body.get("ostype") or "l26", _OS_TYPES, "не тот тип системы")
        sockets = _bounded(body.get("sockets") if body.get("sockets") not in (None, "") else 1, 1, 16, "не то число сокетов")
        agent = "1" if ("agent" not in body or _on(body.get("agent"))) else "0"
        form = {
            "vmid": str(vmid),
            "name": name,
            "memory": str(memory),
            "cores": str(cores),
            "sockets": str(sockets),
            "ostype": ostype,
            "scsihw": scsihw,
            disk_key: volume,
            "agent": agent,
        }
        machine = str(body.get("machine") or "")
        if machine:
            machine = _choice(machine, _MACHINES, "не та машина")
            if machine == "q35":
                form["machine"] = "q35"
        bios = _choice(body.get("bios") or "seabios", _BIOS, "не тот BIOS")
        if bios == "ovmf":
            efi_storage, _plugin = self._image_storage(node, body.get("efistorage") or storage)
            enroll = "0" if _off(body.get("preenroll", True)) else "1"
            form["bios"] = "ovmf"
            form["efidisk0"] = f"{efi_storage}:1,efitype=4m,pre-enrolled-keys={enroll}"
        if _on(body.get("tpm")):
            tpm_storage, _plugin = self._image_storage(node, body.get("tpmstorage") or storage)
            form["tpmstate0"] = f"{tpm_storage}:1,version=v2.0"
        vga = str(body.get("vga") or "")
        if vga:
            form["vga"] = _choice(vga, _VGA, "не тот видеоадаптер")
        cpu = str(body.get("cpu") or "")
        if cpu:
            form["cpu"] = _choice(cpu, _CPU_TYPES, "не тот тип процессора")
        if "balloon" in body and body.get("balloon") is not None:
            form["balloon"] = str(_bounded(body.get("balloon"), 0, memory, "не тот объём памяти"))
        iso = str(body.get("iso") or "").strip()
        cd_key = "ide2"
        if iso:
            form[cd_key] = self._guest_volume(node, iso, "iso") + ",media=cdrom"
        boot = [disk_key]
        if iso:
            boot.append(cd_key)
        if _on(body.get("nonet")):
            net = ""
        else:
            bridge = _bridge(body.get("bridge") or "vmbr0")
            model = _choice(body.get("model") or "virtio", _NICS, "не та сетевая карта")
            parts = [model, f"bridge={bridge}"]
            if _on(body.get("firewall")):
                parts.append("firewall=1")
            if body.get("vlan") not in (None, ""):
                parts.append("tag=" + str(_bounded(body.get("vlan"), 1, 4094, "не тот VLAN")))
            mac = str(body.get("mac") or "").strip()
            if mac:
                if not _MAC.fullmatch(mac):
                    raise ProxmoxError("не тот MAC")
                parts.append("macaddr=" + mac.lower())
            net = ",".join(parts)
            form["net0"] = net
        if net and any(key in body for key in ("model", "firewall", "vlan", "mac", "iso")):
            boot.append("net0")
        form["boot"] = "order=" + ";".join(boot)
        return task_result(self.api.post(f"/nodes/{urllib.parse.quote(node)}/qemu", form))

    def _create_lxc(self, body: dict) -> dict:
        self._require_pve()
        node = self._node(body.get("node"))
        vmid = _vmid(body.get("vmid"))
        hostname = _guest_name(body.get("name") or body.get("hostname"))
        cores = _bounded(body.get("cores"), 1, 128, "не то число ядер")
        memory = _bounded(body.get("memory"), 16, 1_048_576, "не тот объём памяти")
        swap = _bounded(body.get("swap") if "swap" in body else 512, 0, 1_048_576, "не тот объём подкачки")
        disk = _bounded(body.get("disk"), 1, 131_072, "не тот размер диска")
        storage, _plugin = self._content_storage(node, body.get("storage"), "rootdir", "на этом хранилище нет дисков контейнеров")
        template = self._guest_volume(node, body.get("template"), "vztmpl")
        password = str(body.get("password") or "")
        ssh = _ssh_keys(body.get("ssh"))
        if not password and not ssh:
            raise ProxmoxError("нужен пароль или ключ SSH")
        if password and (len(password) < 5 or len(password) > 128 or any(ch in password for ch in "\r\n\x00")):
            raise ProxmoxError("пароль: от 5 до 128 символов, одной строкой")
        form = {
            "vmid": str(vmid),
            "hostname": hostname,
            "ostemplate": template,
            "rootfs": f"{storage}:{disk}",
            "cores": str(cores),
            "memory": str(memory),
            "swap": str(swap),
            "unprivileged": "0" if _off(body.get("unprivileged")) else "1",
        }
        if password:
            form["password"] = password
        if ssh:
            form["ssh-public-keys"] = ssh
        if _on(body.get("nesting")):
            form["features"] = "nesting=1"
        if not _on(body.get("nonet")):
            bridge = _bridge(body.get("bridge") or "vmbr0")
            ip = str(body.get("ip") or "dhcp").strip()
            if ip == "dhcp":
                net = f"name=eth0,bridge={bridge},ip=dhcp"
            else:
                net = f"name=eth0,bridge={bridge},ip={_cidr(ip)}"
                gw = str(body.get("gw") or "").strip()
                if gw:
                    net += ",gw=" + _ipv4(gw, "не тот шлюз")
            if _on(body.get("firewall")):
                net += ",firewall=1"
            if body.get("vlan") not in (None, ""):
                net += ",tag=" + str(_bounded(body.get("vlan"), 1, 4094, "не тот VLAN"))
            form["net0"] = net
        search = _searchdomain(body.get("searchdomain"))
        if search:
            form["searchdomain"] = search
        dns = _nameserver(body.get("nameserver"))
        if dns:
            form["nameserver"] = dns
        return task_result(self.api.post(f"/nodes/{urllib.parse.quote(node)}/lxc", form))

    def _edit_guest(self, body: dict) -> dict:
        self._require_pve()
        guest = body.get("guest")
        if guest not in ("qemu", "lxc"):
            raise ProxmoxError("не тот тип машины")
        node = self._node(body.get("node"))
        vmid = _vmid(body.get("vmid"))
        form: dict[str, str] = {}
        deletes = []
        if "name" in body:
            form["hostname" if guest == "lxc" else "name"] = _guest_name(body.get("name"))
        if "cores" in body:
            form["cores"] = str(_bounded(body.get("cores"), 1, 128, "не то число ядер"))
        if "memory" in body:
            form["memory"] = str(_bounded(body.get("memory"), 16, 1_048_576, "не тот объём памяти"))
        if "onboot" in body:
            form["onboot"] = "1" if body.get("onboot") else "0"
        if "description" in body:
            text = str(body.get("description") or "").replace("\r", "").strip()
            if len(text) > 2000:
                raise ProxmoxError("описание слишком длинное")
            if text:
                form["description"] = text
            else:
                deletes.append("description")
        if "tags" in body:
            tags = _tags(body.get("tags"))
            if tags:
                form["tags"] = tags
            else:
                deletes.append("tags")
        if guest == "qemu" and body.get("ostype") not in (None, ""):
            form["ostype"] = _choice(body.get("ostype"), _OS_TYPES, "не тот тип системы")
            prefix = str(self.conn.get("id") or self.conn.get("host") or "")
            _os_cache.pop(prefix + ":qemu:" + node + ":" + str(vmid), None)
        if deletes:
            form["delete"] = ",".join(deletes)
        if not form:
            raise ProxmoxError("нечего сохранять")
        path = f"/nodes/{urllib.parse.quote(node)}/{guest}/{vmid}/config"
        return task_result(self.api.put(path, form))

    def _image_storage(self, node: str, name: object) -> tuple[str, str]:
        return self._content_storage(node, name, "images", "на этом хранилище нет дисков машин")

    def _content_storage(self, node: str, name: object, kind: str, missing: str) -> tuple[str, str]:
        storage = _storage(name)
        rows = self.api.get(f"/nodes/{urllib.parse.quote(node)}/storage") or []
        for row in rows if isinstance(rows, list) else []:
            if not isinstance(row, dict) or row.get("storage") != storage:
                continue
            content = [part.strip() for part in str(row.get("content") or "").split(",")]
            if kind not in content:
                raise ProxmoxError(missing)
            if row.get("enabled") in (0, False) or row.get("active") in (0, False):
                raise ProxmoxError("хранилище выключено")
            return storage, str(row.get("type") or row.get("plugintype") or "")
        raise ProxmoxError("такого хранилища нет")

    def _guest_volume(self, node: str, volid: object, kind: str) -> str:
        text = str(volid or "").strip()
        message = "не тот шаблон" if kind == "vztmpl" else "не тот образ"
        storage, _sep, _rest = text.partition(":")
        if not _safe_volid(text, storage, kind):
            raise ProxmoxError(message)
        missing = _UPLOAD_MISSING.get(kind) or "не тот тип файла"
        self._content_storage(node, storage, kind, missing)
        items = self.api.get(
            f"/nodes/{urllib.parse.quote(node)}/storage/{urllib.parse.quote(storage)}/content",
            {"content": kind},
        ) or []
        if not any(isinstance(item, dict) and item.get("volid") == text for item in items):
            raise ProxmoxError(message)
        return text

    def _guest(self, body: dict) -> dict:
        self._require_pve()
        guest = body.get("guest")
        if guest not in _GUEST_ACTIONS:
            raise ProxmoxError("не тот тип машины")
        action = body.get("action")
        if action not in _GUEST_ACTIONS[guest]:
            raise ProxmoxError("такого действия у этой машины нет")
        node = self._node(body.get("node"))
        vmid = _vmid(body.get("vmid"))
        path = f"/nodes/{urllib.parse.quote(node)}/{guest}/{vmid}/status/{action}"
        return task_result(self.api.post(path, {}))

    def _node_power(self, body: dict) -> dict:
        action = body.get("action")
        if action not in ("reboot", "shutdown"):
            raise ProxmoxError("не та команда")
        if self.conn["kind"] == "pbs":
            node = self._pbs_node(str(body.get("node") or ""))
        else:
            node = self._node(body.get("node"))
        return task_result(self.api.post(f"/nodes/{urllib.parse.quote(node)}/status", {"command": action}))

    def _restore(self, body: dict) -> dict:
        self._require_pve()
        node = self._node(body.get("node"))
        volume = _archive(body.get("volume"))
        guest = _archive_guest(volume)
        asked = body.get("guest")
        if asked and asked != guest:
            raise ProxmoxError("не тот тип машины")
        vmid = _vmid(body.get("vmid"))
        storage = _storage(body.get("storage"))
        unique = "0" if _off(body.get("unique", True)) else "1"
        start = "1" if _on(body.get("start")) else "0"
        force = "1" if _on(body.get("force")) else "0"
        if guest == "qemu":
            self._image_storage(node, storage)
            form = {
                "vmid": str(vmid),
                "archive": volume,
                "storage": storage,
                "unique": unique,
                "start": start,
                "force": force,
            }
            return task_result(self.api.post(f"/nodes/{urllib.parse.quote(node)}/qemu", form))
        self._content_storage(node, storage, "rootdir", "на этом хранилище нет дисков контейнеров")
        form = {
            "vmid": str(vmid),
            "ostemplate": volume,
            "restore": "1",
            "storage": storage,
            "unique": unique,
            "force": force,
        }
        if start == "1":
            form["start"] = "1"
        return task_result(self.api.post(f"/nodes/{urllib.parse.quote(node)}/lxc", form))

    def _migrate(self, body: dict) -> dict:
        self._require_pve()
        if self.conn["kind"] != "cluster":
            raise ProxmoxError("миграция только внутри кластера")
        guest = body.get("guest")
        if guest not in ("qemu", "lxc"):
            raise ProxmoxError("не тот тип машины")
        node = self._node(body.get("node"))
        target = str(body.get("target") or "")
        if not _NODE.fullmatch(target):
            raise ProxmoxError("не то имя узла")
        facts = self._load_facts()
        online = {item.get("name") for item in facts["nodes"] if item.get("online")}
        if target not in online:
            raise ProxmoxError("такого узла нет")
        if target == node:
            raise ProxmoxError("это тот же узел")
        vmid = _vmid(body.get("vmid"))
        online_move = "1" if body.get("online") else "0"
        if guest == "qemu":
            form = {
                "target": target,
                "online": online_move,
                "with-local-disks": "0" if _off(body.get("with_local_disks", True)) else "1",
            }
            path = f"/nodes/{urllib.parse.quote(node)}/qemu/{vmid}/migrate"
        else:
            form = {"target": target, "online": online_move}
            path = f"/nodes/{urllib.parse.quote(node)}/lxc/{vmid}/migrate"
        return task_result(self.api.post(path, form))

    def _vzdump(self, body: dict) -> dict:
        self._require_pve()
        node = self._node(body.get("node"))
        vmid = _vmid(body.get("vmid"))
        storage = _storage(body.get("storage"))
        mode = body.get("mode") or "snapshot"
        if mode not in _VZDUMP_MODES:
            raise ProxmoxError("режим копии: снимок, пауза или остановка")
        form = {"vmid": str(vmid), "storage": storage, "mode": mode, "compress": "zstd", "remove": "0"}
        return task_result(self.api.post(f"/nodes/{urllib.parse.quote(node)}/vzdump", form))

    def backup_jobs(self) -> dict:
        self._require_pve()
        if self.conn["kind"] != "cluster":
            raise ProxmoxError("расписание копий задаётся на кластере")
        rows = self.api.get("/cluster/backup") or []
        jobs = []
        for item in rows if isinstance(rows, list) else []:
            if not isinstance(item, dict):
                continue
            enabled = item.get("enabled")
            jobs.append(
                {
                    "id": str(item.get("id") or ""),
                    "schedule": str(item.get("schedule") or ""),
                    "storage": str(item.get("storage") or ""),
                    "mode": str(item.get("mode") or "snapshot"),
                    "enabled": enabled not in (0, "0", False),
                    "all": item.get("all") not in (0, "0", False, None, ""),
                    "vmid": str(item.get("vmid") or ""),
                    "node": str(item.get("node") or ""),
                    "compress": str(item.get("compress") or ""),
                }
            )
        jobs.sort(key=lambda row: (row["schedule"], row["storage"], row["id"]))
        return {"jobs": jobs}

    def _backup_storage(self, name: object) -> str:
        storage = _storage(name)
        resources = self.api.get("/cluster/resources") or []
        for item in resources if isinstance(resources, list) else []:
            if not isinstance(item, dict) or item.get("type") != "storage":
                continue
            if str(item.get("storage") or "") != storage:
                continue
            content = [part.strip() for part in str(item.get("content") or "").split(",") if part.strip()]
            if "backup" in content:
                return storage
        raise ProxmoxError("хранилище не принимает копии")

    def _backup_job(self, body: dict) -> dict:
        self._require_pve()
        if self.conn["kind"] != "cluster":
            raise ProxmoxError("расписание копий задаётся на кластере")
        schedule = _schedule(body.get("schedule"))
        storage = self._backup_storage(body.get("storage"))
        mode = body.get("mode") or "snapshot"
        if mode not in _VZDUMP_MODES:
            raise ProxmoxError("режим копии: снимок, пауза или остановка")
        form = {
            "schedule": schedule,
            "storage": storage,
            "mode": mode,
            "compress": "zstd",
            "enabled": "0" if _off(body.get("enabled", True)) else "1",
        }
        if _off(body.get("all", True)):
            form["vmid"] = _vmid_list(body.get("vmid"))
        else:
            form["all"] = "1"
        node = str(body.get("node") or "").strip()
        if node:
            form["node"] = self._node(node)
        return task_result(self.api.post("/cluster/backup", form))

    def _delete_backup_job(self, body: dict) -> dict:
        self._require_pve()
        if self.conn["kind"] != "cluster":
            raise ProxmoxError("расписание копий задаётся на кластере")
        job = str(body.get("id") or "")
        if not _JOB.fullmatch(job):
            raise ProxmoxError("не то расписание")
        self.api.delete(f"/cluster/backup/{urllib.parse.quote(job, safe='')}")
        return {"ok": True}

    def _delete_backup(self, body: dict) -> dict:
        self._require_pve()
        node = self._node(body.get("node"))
        storage = _storage(body.get("storage"))
        volume = str(body.get("volume") or "")
        if not volume.startswith(storage + ":"):
            raise ProxmoxError("том не из этого хранилища")
        if ".." in volume or any(ch in volume for ch in "\n\r") or len(volume) > 512:
            raise ProxmoxError("не то имя тома")
        path = (
            f"/nodes/{urllib.parse.quote(node)}/storage/{urllib.parse.quote(storage)}"
            f"/content/{urllib.parse.quote(volume, safe='')}"
        )
        return task_result(self.api.delete(path))

    def _delete_media(self, body: dict) -> dict:
        self._require_pve()
        node = self._node(body.get("node"))
        kind = str(body.get("content") or "")
        if kind not in _MEDIA_KINDS:
            raise ProxmoxError("не тот тип файла")
        storage = _storage(body.get("storage"))
        volume = self._guest_volume(node, body.get("volume"), kind)
        if not volume.startswith(storage + ":"):
            raise ProxmoxError("том не из этого хранилища")
        path = (
            f"/nodes/{urllib.parse.quote(node)}/storage/{urllib.parse.quote(storage)}"
            f"/content/{urllib.parse.quote(volume, safe='')}"
        )
        return task_result(self.api.delete(path))

    def _verify(self, body: dict) -> dict:
        self._require_pbs()
        name = _storage(body.get("store"))
        form = {}
        if body.get("backup_id"):
            form = {
                "backup-type": _backup_type(body.get("backup_type")),
                "backup-id": _backup_id(body.get("backup_id")),
                "backup-time": str(_when(body.get("backup_time"))),
            }
        return task_result(self.api.post(f"/admin/datastore/{urllib.parse.quote(name)}/verify", form))

    def _gc(self, body: dict) -> dict:
        self._require_pbs()
        name = _storage(body.get("store"))
        return task_result(self.api.post(f"/admin/datastore/{urllib.parse.quote(name)}/gc", {}))

    def _forget(self, body: dict) -> dict:
        self._require_pbs()
        name = _storage(body.get("store"))
        query = {
            "backup-type": _backup_type(body.get("backup_type")),
            "backup-id": _backup_id(body.get("backup_id")),
            "backup-time": str(_when(body.get("backup_time"))),
        }
        return task_result(self.api.delete(f"/admin/datastore/{urllib.parse.quote(name)}/snapshots", query))

    def _interfaces(self, quoted: str) -> tuple[list, str, bool, str]:
        try:
            payload = self._network_payload(quoted, {"type": "include_sdn"})
        except ProxmoxError as first:
            try:
                payload = self._network_payload(quoted, None)
            except ProxmoxError:
                return [], str(first), False, ""
        rows = payload.get("data") if isinstance(payload.get("data"), list) else []
        diff = payload.get("changes") or ""
        if not isinstance(diff, str):
            diff = ""
        diff = diff.strip()
        if len(diff) > 4000:
            diff = diff[:4000] + "\n…"
        shaped = [shape_iface(item) for item in rows if isinstance(item, dict)]
        return shaped, "", bool(diff), diff

    def _network_payload(self, quoted: str, query: dict | None) -> dict:
        payload = self.api.get(f"/nodes/{quoted}/network", query, envelope=True)
        if isinstance(payload, list):
            return {"data": payload}
        if not isinstance(payload, dict):
            return {"data": []}
        return payload

    def _sdn(self) -> tuple[dict, str]:
        try:
            zones = self.api.get("/cluster/sdn/zones", {"pending": "1"}) or []
            vnets = self.api.get("/cluster/sdn/vnets", {"pending": "1"}) or []
        except ProxmoxError as exc:
            return {"zones": [], "pending": False}, str(exc)
        if not isinstance(zones, list):
            zones = []
        if not isinstance(vnets, list):
            vnets = []
        subnets: dict[str, list] = {}
        errors = []
        for row in vnets:
            if not isinstance(row, dict):
                continue
            name = str(row.get("vnet") or "")
            if not _SDN_READ.fullmatch(name):
                continue
            try:
                items = self.api.get(
                    f"/cluster/sdn/vnets/{urllib.parse.quote(name)}/subnets",
                    {"pending": "1"},
                ) or []
            except ProxmoxError as exc:
                errors.append(f"{name}: {exc}")
                items = []
            if not isinstance(items, list):
                items = []
            subnets[name] = [shape_subnet(item) for item in items if isinstance(item, dict)]
        return _sdn_view(zones, vnets, subnets), "; ".join(errors)

    def _create_iface(self, body: dict) -> dict:
        self._require_pve()
        node = self._node(body.get("node"))
        kind = str(body.get("type") or "")
        if kind not in _IFACE_TYPES:
            raise ProxmoxError("тип интерфейса: мост, vlan или бонд")
        iface = _iface_name(body.get("iface"))
        cidr = str(body.get("cidr") or "").strip()
        gateway = str(body.get("gateway") or "").strip()
        if gateway and not cidr:
            raise ProxmoxError("шлюз без адреса не ставится")
        form = {"iface": iface, "type": kind, "autostart": "1"}
        if cidr:
            address, _prefix, _number = _parse_cidr(cidr, "адрес пишется как 10.0.0.1/24")
            _assert_in_network(address, f"{address}/{_prefix}", "адрес пишется как 10.0.0.1/24")
            form["cidr"] = f"{address}/{_prefix}"
        if gateway:
            gateway = _ipv4(gateway, "шлюз: адрес IPv4")
            if gateway == form["cidr"].split("/", 1)[0]:
                raise ProxmoxError("шлюз совпадает с адресом интерфейса")
            _assert_in_network(gateway, form["cidr"], "шлюз: адрес IPv4")
            form["gateway"] = gateway
        if kind == "bridge":
            ports = _iface_list(body.get("ports"), "порты моста: имена интерфейсов через пробел", False)
            if ports:
                form["bridge_ports"] = ports
            if _flag_on(body.get("vlan_aware")):
                form["bridge_vlan_aware"] = "1"
        elif kind == "vlan":
            parent = str(body.get("parent") or "").strip()
            if not parent or parent == iface:
                raise ProxmoxError("для VLAN нужен родительский интерфейс")
            parent = _iface_name(parent)
            form["vlan-raw-device"] = parent
            form["vlan-id"] = str(_bounded(body.get("vlan"), 1, 4094, "VLAN: число от 1 до 4094"))
        else:
            slaves = _iface_list(body.get("slaves"), "для бонда нужны порты", True)
            mode = str(body.get("bond_mode") or "")
            if mode not in _BOND_MODES:
                raise ProxmoxError(
                    "режим бонда: balance-rr, active-backup, balance-xor, broadcast, 802.3ad, balance-tlb или balance-alb"
                )
            form["slaves"] = slaves
            form["bond_mode"] = mode
        quoted = urllib.parse.quote(node)
        self.api.post(f"/nodes/{quoted}/network", form)
        if _flag_on(body.get("apply")):
            try:
                return task_result(self.api.put(f"/nodes/{quoted}/network", {}))
            except ProxmoxError as exc:
                raise ProxmoxError(f"{exc} Запись уже в конфиге, сеть ещё не перечитана.") from None
        return {"ok": True}

    def _delete_iface(self, body: dict) -> dict:
        self._require_pve()
        node = self._node(body.get("node"))
        iface = _iface_name(body.get("iface"))
        if iface == "lo":
            raise ProxmoxError("петлю не удаляют")
        self.api.delete(f"/nodes/{urllib.parse.quote(node)}/network/{urllib.parse.quote(iface)}")
        return {"ok": True}

    def _apply_iface(self, body: dict) -> dict:
        self._require_pve()
        node = self._node(body.get("node"))
        return task_result(self.api.put(f"/nodes/{urllib.parse.quote(node)}/network", {}))

    def _revert_iface(self, body: dict) -> dict:
        self._require_pve()
        node = self._node(body.get("node"))
        self.api.delete(f"/nodes/{urllib.parse.quote(node)}/network")
        return {"ok": True}

    def _create_net(self, body: dict) -> dict:
        self._require_pve()
        kind = str(body.get("type") or "")
        vbox = kind in _VBOX_TYPES
        if not vbox and kind not in _ZONE_TYPES:
            raise ProxmoxError("тип сети: NAT, только этот компьютер, между машинами, vlan, qinq или vxlan")
        if vbox:
            zone = _sdn_id(
                body.get("name") or body.get("zone") or body.get("vnet"),
                "имя сети: буква и ещё до 7 знаков",
            )
            vnet = zone
        else:
            zone = _sdn_id(body.get("zone"), "имя зоны: буква и ещё до 7 знаков")
            vnet = _sdn_id(body.get("vnet"), "имя сети: буква и ещё до 7 знаков")
        raw_cidr = str(body.get("cidr") or "").strip()
        if vbox and not raw_cidr:
            raw_cidr = _VBOX_CIDR[kind]
        cidr = _network_cidr(raw_cidr)
        gateway = str(body.get("gateway") or "").strip()
        dhcp = _flag_on(body.get("dhcp"))
        snat = _flag_on(body.get("snat"))
        if kind == "internal":
            if dhcp:
                raise ProxmoxError("на сети между машинами DHCP не ставится")
            if gateway or snat:
                raise ProxmoxError("у сети между машинами нет адреса на этом компьютере")
        elif kind == "nat":
            snat = True
            if not gateway:
                gateway = _default_gateway(cidr)
        elif kind == "hostonly":
            snat = False
            if not gateway:
                gateway = _default_gateway(cidr)
        if gateway:
            gateway = _ipv4(gateway, "шлюз: адрес IPv4")
            _assert_in_network(gateway, cidr, "шлюз: адрес IPv4")
        if dhcp and not gateway:
            raise ProxmoxError("для DHCP нужен шлюз в этой подсети")
        if snat and not gateway:
            raise ProxmoxError("NAT без шлюза не ставится")
        start = end = ""
        if dhcp:
            raw_start = str(body.get("dhcp_start") or "").strip()
            raw_end = str(body.get("dhcp_end") or "").strip()
            if vbox and not raw_start and not raw_end:
                start, end = _default_dhcp(cidr, gateway)
            else:
                start = _ipv4(raw_start, "начало DHCP: адрес IPv4")
                end = _ipv4(raw_end, "конец DHCP: адрес IPv4")
            _assert_in_network(start, cidr, "начало DHCP: адрес IPv4")
            _assert_in_network(end, cidr, "конец DHCP: адрес IPv4")
            if _ip_int(start) > _ip_int(end):
                raise ProxmoxError("начало DHCP дальше конца")
            if gateway and _ip_int(start) <= _ip_int(gateway) <= _ip_int(end):
                raise ProxmoxError("шлюз не должен попадать в диапазон DHCP")
        zone_form = {"type": "simple" if vbox else kind, "zone": zone}
        if dhcp:
            zone_form["dhcp"] = "dnsmasq"
        nodes = _node_list(body.get("nodes"))
        if nodes:
            zone_form["nodes"] = ",".join(nodes)
        if kind in ("vlan", "qinq"):
            zone_form["bridge"] = _bridge(body.get("bridge"))
        if kind == "qinq":
            zone_form["tag"] = str(_bounded(body.get("service"), 1, 4094, "сервисный VLAN: число от 1 до 4094"))
        if kind == "vxlan":
            zone_form["peers"] = _peers(body.get("peers"))
        vnet_form = {"type": "vnet", "vnet": vnet, "zone": zone}
        if kind in ("vlan", "qinq"):
            vnet_form["tag"] = str(_bounded(body.get("tag"), 1, 4094, "VLAN сети: число от 1 до 4094"))
        elif kind == "vxlan":
            vnet_form["tag"] = str(_bounded(body.get("tag"), 1, 16777215, "VNI: число от 1 до 16777215"))
        subnet_form = {"type": "subnet", "subnet": cidr, "vnet": vnet}
        if gateway:
            subnet_form["gateway"] = gateway
        if snat:
            subnet_form["snat"] = "1"
        if dhcp:
            # Запятая внутри строки диапазона. JSON-массив, потому что список через запятую её разрежет.
            subnet_form["dhcp-range"] = json.dumps([f"start-address={start},end-address={end}"], separators=(",", ":"))
        self.api.post("/cluster/sdn/zones", zone_form)
        try:
            self.api.post("/cluster/sdn/vnets", vnet_form)
            self.api.post(f"/cluster/sdn/vnets/{urllib.parse.quote(vnet)}/subnets", subnet_form)
        except ProxmoxError as exc:
            raise ProxmoxError(f"{exc} Зона {zone} уже записана, её можно удалить.") from None
        if _flag_on(body.get("apply")):
            try:
                return task_result(self.api.put("/cluster/sdn", {}))
            except ProxmoxError as exc:
                raise ProxmoxError(f"{exc} Запись уже в конфиге, сеть ещё не перечитана.") from None
        return {"ok": True}

    def _set_net(self, body: dict) -> dict:
        self._require_pve()
        guest = body.get("guest")
        if guest not in ("qemu", "lxc"):
            raise ProxmoxError("не тот тип машины")
        node = self._node(body.get("node"))
        vmid = _vmid(body.get("vmid"))
        name = str(body.get("net") or "")
        if not _NET_KEY.fullmatch(name):
            raise ProxmoxError("не та сетевая карта")
        bridge = _bridge(body.get("bridge"))
        base = f"/nodes/{urllib.parse.quote(node)}/{guest}/{vmid}"
        config = self.api.get(base + "/config") or {}
        raw = config.get(name) if isinstance(config, dict) else None
        if not isinstance(raw, str) or not raw:
            raise ProxmoxError("такой сетевой карты нет")
        return task_result(self.api.put(base + "/config", {name: _replace_bridge(raw, bridge)}))

    def _delete_net(self, body: dict) -> dict:
        self._require_pve()
        zone = _sdn_id(body.get("zone"), "имя зоны: буква и ещё до 7 знаков")
        vnets = self.api.get("/cluster/sdn/vnets", {"pending": "1"}) or []
        if not isinstance(vnets, list):
            vnets = []
        names = []
        for row in vnets:
            if not isinstance(row, dict) or str(row.get("zone") or "") != zone:
                continue
            name = str(row.get("vnet") or "")
            if not _SDN_READ.fullmatch(name):
                raise ProxmoxError("не то имя сети")
            names.append(name)
        for name in names:
            quoted = urllib.parse.quote(name)
            subs = self.api.get(f"/cluster/sdn/vnets/{quoted}/subnets", {"pending": "1"}) or []
            if not isinstance(subs, list):
                subs = []
            for sub in subs:
                if not isinstance(sub, dict):
                    continue
                sid = str(sub.get("subnet") or "")
                if not _SUBNET_ID.fullmatch(sid) or ".." in sid:
                    raise ProxmoxError("не тот идентификатор подсети")
                self.api.delete(f"/cluster/sdn/vnets/{quoted}/subnets/{urllib.parse.quote(sid, safe='')}")
            self.api.delete(f"/cluster/sdn/vnets/{quoted}")
        self.api.delete(f"/cluster/sdn/zones/{urllib.parse.quote(zone)}")
        if _flag_on(body.get("apply")):
            return task_result(self.api.put("/cluster/sdn", {}))
        return {"ok": True}

    def _apply_sdn(self) -> dict:
        self._require_pve()
        return task_result(self.api.put("/cluster/sdn", {}))

    def _revert_sdn(self) -> dict:
        self._require_pve()
        self.api.post("/cluster/sdn/rollback", {})
        return {"ok": True}

    def _require_pve(self) -> None:
        if self.conn["kind"] == "pbs":
            raise ProxmoxError("это Backup, здесь нет виртуальных машин")

    def _require_pbs(self) -> None:
        if self.conn["kind"] != "pbs":
            raise ProxmoxError("это сервер VE, не Backup")

    def _node(self, name: object) -> str:
        node = str(name or "")
        if not _NODE.fullmatch(node):
            raise ProxmoxError("не то имя узла")
        facts = self._load_facts()
        known = {item.get("name") for item in facts["nodes"]}
        if node not in known:
            raise ProxmoxError("такого узла нет")
        if self.conn["kind"] == "node" and node != facts["local"]:
            raise ProxmoxError("в режиме сервера можно трогать только эту машину")
        return node

    def _load_facts(self) -> dict:
        if self._facts is None:
            self._facts = cluster_facts(self.api.get("/cluster/status") or [])
        return self._facts

    def _task_node(self, name: str, upid: str = "") -> str:
        if self.conn["kind"] != "pbs":
            return self._node(name)
        rows = self.api.get("/nodes") or []
        known = []
        for item in rows:
            if isinstance(item, dict) and _NODE.fullmatch(str(item.get("node") or "")):
                known.append(item["node"])
        asked = str(name or "")
        if asked in known and asked != "localhost":
            return asked
        parts = str(upid or "").split(":")
        from_upid = parts[1] if len(parts) > 1 else ""
        if from_upid in known:
            return from_upid
        if len(known) == 1:
            return known[0]
        if asked and asked != "localhost":
            raise ProxmoxError("такого узла нет")
        if not known:
            raise ProxmoxError("не вижу узел Backup")
        raise ProxmoxError("нужно имя узла")

    def _named_node(self, name: str) -> str:
        if self.conn["kind"] == "pbs":
            return self._pbs_node(name)
        return self._node(name)

    def _pbs_node(self, name: str | None) -> str:
        rows = self.api.get("/nodes") or []
        known = []
        for item in rows:
            if isinstance(item, dict) and _NODE.fullmatch(str(item.get("node") or "")):
                known.append(item["node"])
        if name:
            if name not in known:
                raise ProxmoxError("такого узла нет")
            return name
        if len(known) == 1:
            return known[0]
        if not known:
            raise ProxmoxError("не вижу узел Backup")
        raise ProxmoxError("нужно имя узла")

    def _try_list(self, path: str) -> tuple[list, str]:
        try:
            rows = self.api.get(path) or []
        except ProxmoxError as exc:
            return [], str(exc)
        if not isinstance(rows, list):
            return [], ""
        return [item for item in rows if isinstance(item, dict)], ""


def _vmid(value) -> int:
    if isinstance(value, bool):
        raise ProxmoxError("не тот VMID")
    try:
        vmid = int(value)
    except (TypeError, ValueError):
        raise ProxmoxError("не тот VMID") from None
    if vmid < 1 or vmid > 999_999_999:
        raise ProxmoxError("не тот VMID")
    return vmid


def _vmid_list(value) -> str:
    text = str(value or "").replace(" ", "")
    if not text:
        raise ProxmoxError("нужен номер машины")
    parts = text.split(",")
    if len(parts) > 64:
        raise ProxmoxError("слишком много машин")
    return ",".join(str(_vmid(part)) for part in parts)


def _schedule(value) -> str:
    text = " ".join(str(value or "").split())
    if not _SCHEDULE.fullmatch(text):
        raise ProxmoxError("расписание: 21:00, hourly или mon..fri 21:00")
    return text


def _bounded(value, low: int, high: int, message: str) -> int:
    if isinstance(value, bool) or isinstance(value, float):
        raise ProxmoxError(message)
    try:
        number = int(value)
    except (TypeError, ValueError):
        raise ProxmoxError(message) from None
    if number < low or number > high:
        raise ProxmoxError(message)
    return number


def _guest_name(value) -> str:
    name = str(value or "").strip()
    if not name or not _GUEST_NAME.fullmatch(name):
        raise ProxmoxError("имя машины: буквы, цифры и дефис")
    return name


def _bridge(value) -> str:
    name = str(value or "").strip()
    if not _BRIDGE.fullmatch(name):
        raise ProxmoxError("не тот мост")
    return name


def _tags(value) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    parts = [part.strip() for part in re.split(r"[,;\s]+", text) if part.strip()]
    for part in parts:
        if not _TAG.fullmatch(part):
            raise ProxmoxError("тег: буквы, цифры, _ + . -")
    return ";".join(parts)


def _upload_filename(name: object, kind: str) -> str:
    text = str(name or "").replace("\\", "/").split("/")[-1]
    text = text.replace("\r", "").replace("\n", "").strip()
    text = re.sub(r"[^A-Za-z0-9_.-]", "_", text)
    if not text or text in {".", ".."} or ".." in text or len(text) > 255:
        raise ProxmoxError("не то имя файла")
    pattern = _UPLOAD_KIND.get(kind)
    if pattern is None:
        raise ProxmoxError("не тот тип файла")
    if not pattern.search(text):
        raise ProxmoxError("не то расширение")
    return text


def _storage(value) -> str:
    name = str(value or "")
    if not _STORAGE.fullmatch(name):
        raise ProxmoxError("не то хранилище")
    return name


def _choice(value, allowed: set[str], message: str) -> str:
    text = str(value or "")
    if text not in allowed:
        raise ProxmoxError(message)
    return text


def _on(value) -> bool:
    return value is True or value in (1, "1")


def _off(value) -> bool:
    return value is False or value in (0, "0")


class _ProgressFile:
    """Считает отданные байты. seek(0) сбрасывает счётчик для повтора после 401."""

    def __init__(self, raw, size: int, callback) -> None:
        self.raw = raw
        self.size = size
        self.callback = callback
        self.sent = 0
        self.mark = -1

    def read(self, n=-1):
        chunk = self.raw.read(n)
        if not chunk:
            return chunk
        self.sent += len(chunk)
        step = max(1, self.size // 40)
        if self.sent - self.mark >= step or self.sent >= self.size:
            self.mark = self.sent
            self._tell()
        return chunk

    def seek(self, offset, whence=0):
        moved = self.raw.seek(offset, whence)
        if whence == 0 and offset == 0:
            self.sent = 0
            self.mark = -1
            self._tell()
        return moved

    def _tell(self) -> None:
        try:
            self.callback(min(self.sent, self.size), self.size)
        except Exception:
            return


def _safe_volid(volid: str, storage: str, kind: str) -> bool:
    prefix = _MEDIA_PREFIX.get(kind, "")
    if not prefix or not storage or not _STORAGE.fullmatch(storage):
        return False
    if not _VOLID.fullmatch(volid) or ".." in volid or "//" in volid:
        return False
    return volid.startswith(storage + ":" + prefix) and len(volid) > len(storage) + 1 + len(prefix)


def _ipv4(value, message: str) -> str:
    text = str(value or "").strip()
    parts = text.split(".")
    if len(parts) != 4:
        raise ProxmoxError(message)
    for part in parts:
        if not part.isdigit() or (len(part) > 1 and part.startswith("0")) or int(part) > 255:
            raise ProxmoxError(message)
    return text


def _cidr(value) -> str:
    text = str(value or "").strip()
    ip, sep, bits = text.partition("/")
    if not sep or not bits.isdigit() or (len(bits) > 1 and bits.startswith("0")):
        raise ProxmoxError("не тот адрес")
    number = int(bits)
    if number < 0 or number > 32:
        raise ProxmoxError("не тот адрес")
    _ipv4(ip, "не тот адрес")
    return text


def _ssh_keys(value) -> str:
    text = str(value or "").replace("\r", "").strip()
    if not text:
        return ""
    if len(text) > 8000:
        raise ProxmoxError("не тот ключ SSH")
    lines = [line.strip() for line in text.split("\n") if line.strip()]
    if not lines or len(lines) > 8 or any(not _SSH_LINE.fullmatch(line) for line in lines):
        raise ProxmoxError("не тот ключ SSH")
    return "\n".join(lines)


def _searchdomain(value) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    if len(text) > 253 or not _DNS_NAME.fullmatch(text):
        raise ProxmoxError("не тот домен")
    return text


def _nameserver(value) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    parts = text.split()
    if len(parts) > 3:
        raise ProxmoxError("не тот DNS")
    for part in parts:
        _ipv4(part, "не тот DNS")
    return " ".join(parts)


def _archive(value) -> str:
    text = str(value or "")
    if not _ARCHIVE.fullmatch(text) or ".." in text or "//" in text:
        raise ProxmoxError("не тот том копии")
    return text


def _archive_guest(volume: str) -> str:
    rest = volume.split(":", 1)[1]
    if rest.startswith("backup/vm/") or "/vzdump-qemu-" in rest or rest.startswith("backup/vzdump-qemu-"):
        return "qemu"
    if rest.startswith("backup/ct/") or "/vzdump-lxc-" in rest or rest.startswith("backup/vzdump-lxc-"):
        return "lxc"
    raise ProxmoxError("эту копию нельзя развернуть как машину")


def _backup_type(value) -> str:
    text = str(value or "")
    if text not in _BACKUP_TYPES:
        raise ProxmoxError("не тот тип копии")
    return text


def _backup_id(value) -> str:
    text = str(value or "")
    if not _BACKUP_ID.fullmatch(text):
        raise ProxmoxError("не тот номер копии")
    return text


def _when(value) -> int:
    try:
        when = int(value)
    except (TypeError, ValueError):
        raise ProxmoxError("не то время снимка") from None
    if when < 0 or when > 4_000_000_000:
        raise ProxmoxError("не то время снимка")
    return when


def _flag_on(value) -> bool:
    return value in (True, 1, "1")


def _text(value, limit: int = 80) -> str:
    if isinstance(value, list):
        value = " ".join(str(part) for part in value)
    text = str(value or "").replace("\n", " ").replace("\r", " ").strip()
    if len(text) > limit:
        return text[:limit]
    return text


def _vlan(value):
    if isinstance(value, bool) or value in (None, ""):
        return None
    try:
        number = int(value)
    except (TypeError, ValueError):
        return None
    if number < 1 or number > 16777215:
        return None
    return number


def _flag(value):
    if value in (None, ""):
        return None
    if value in (1, True, "1", "true", "yes", "on"):
        return True
    if value in (0, False, "0", "false", "no", "off"):
        return False
    return None


def shape_iface(row: dict) -> dict:
    address = _text(row.get("cidr") or "", 64)
    if not address and row.get("address"):
        address = _text(row.get("address"), 64)
        mask = row.get("netmask")
        if mask not in (None, ""):
            address = f"{address}/{mask}"
    address6 = _text(row.get("cidr6") or "", 80)
    if not address6 and row.get("address6"):
        address6 = _text(row.get("address6"), 64)
        mask6 = row.get("netmask6")
        if mask6 not in (None, ""):
            address6 = f"{address6}/{mask6}"
    ports = _text(row.get("bridge_ports") or row.get("slaves") or row.get("ovs_ports") or "", 120)
    return {
        "iface": _text(row.get("iface"), 32),
        "type": _text(row.get("type") or "unknown", 20),
        "active": _flag(row.get("active")),
        "exists": _flag(row.get("exists")),
        "method": _text(row.get("method"), 16),
        "method6": _text(row.get("method6"), 16),
        "address": address,
        "address6": address6,
        "gateway": _text(row.get("gateway") or row.get("gateway6") or "", 64),
        "ports": ports,
        "parent": _text(row.get("vlan-raw-device") or "", 32),
        "vlan": _vlan(row.get("vlan-id") if row.get("vlan-id") not in (None, "") else row.get("ovs_tag")),
        "bond_mode": _text(row.get("bond_mode"), 24),
        "autostart": _flag(row.get("autostart")),
        "mtu": row.get("mtu") if isinstance(row.get("mtu"), int) else None,
        "comments": _text(row.get("comments"), 80),
    }


def _range_text(value) -> str:
    if isinstance(value, dict):
        start = value.get("start-address") or value.get("start") or ""
        end = value.get("end-address") or value.get("end") or ""
        if start and end:
            return f"{start}–{end}"
        return ""
    found = dict(re.findall(r"(start-address|end-address)=([^,\s]+)", str(value or "")))
    if found.get("start-address") and found.get("end-address"):
        return f"{found['start-address']}–{found['end-address']}"
    return _text(value, 80)


def _cidr_from_subnet_id(value: str) -> str:
    match = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})-(\d{1,2})$", value or "")
    if not match:
        return ""
    return f"{match.group(1)}/{match.group(2)}"


def shape_subnet(row: dict) -> dict:
    ranges = row.get("dhcp-range") if row.get("dhcp-range") not in (None, "") else row.get("dhcp_range")
    if isinstance(ranges, str):
        ranges = [ranges]
    if not isinstance(ranges, list):
        ranges = []
    sid = str(row.get("subnet") or "")
    cidr = _text(row.get("cidr") or "", 64) or _cidr_from_subnet_id(sid)
    return {
        "id": sid,
        "cidr": cidr,
        "gateway": _text(row.get("gateway"), 64),
        "snat": row.get("snat") in (1, True, "1"),
        "dhcp": [text for text in (_range_text(item) for item in ranges) if text],
        "state": _sdn_state(row.get("state")),
    }


def _sdn_state(value) -> str:
    text = str(value or "")
    if text in _SDN_STATES:
        return text
    return ""


def _sdn_view(zones: list, vnets: list, subnets: dict) -> dict:
    by_zone: dict[str, list] = {}
    pending = False
    for row in vnets:
        if not isinstance(row, dict):
            continue
        name = str(row.get("vnet") or "")
        if not name:
            continue
        item = {
            "vnet": name,
            "tag": _vlan(row.get("tag")),
            "state": _sdn_state(row.get("state")),
            "alias": _text(row.get("alias"), 80),
            "subnets": subnets.get(name, []),
        }
        if item["state"] or any(sub.get("state") for sub in item["subnets"]):
            pending = True
        by_zone.setdefault(str(row.get("zone") or ""), []).append(item)
    grouped = []
    seen = set()
    for row in zones:
        if not isinstance(row, dict):
            continue
        name = str(row.get("zone") or "")
        state = _sdn_state(row.get("state"))
        if state:
            pending = True
        seen.add(name)
        grouped.append(
            {
                "zone": name,
                "type": _text(row.get("type"), 16),
                "dhcp": _text(row.get("dhcp"), 16),
                "nodes": _text(row.get("nodes"), 120),
                "bridge": _text(row.get("bridge"), 20),
                "tag": _vlan(row.get("tag")),
                "peers": _text(row.get("peers"), 160),
                "state": state,
                "vnets": by_zone.get(name, []),
                "mode": _zone_mode(_text(row.get("type"), 16), by_zone.get(name, [])),
            }
        )
    for name, items in by_zone.items():
        if name in seen:
            continue
        grouped.append(
            {
                "zone": name,
                "type": "",
                "dhcp": "",
                "nodes": "",
                "bridge": "",
                "tag": None,
                "peers": "",
                "state": "",
                "vnets": items,
                "mode": _zone_mode("", items),
            }
        )
    grouped.sort(key=lambda item: item["zone"])
    return {"zones": grouped, "pending": pending}


def _iface_name(value) -> str:
    name = str(value or "").strip()
    if not _IFACE.fullmatch(name):
        raise ProxmoxError("имя интерфейса: буква, затем буквы, цифры или _")
    return name


def _iface_list(value, message: str, required: bool) -> str:
    parts = [part for part in re.split(r"[,;\s]+", str(value or "").strip()) if part]
    if required and not parts:
        raise ProxmoxError(message)
    if len(parts) > 16:
        raise ProxmoxError(message)
    for part in parts:
        if not _IFACE.fullmatch(part):
            raise ProxmoxError(message)
    return " ".join(parts)


def _sdn_id(value, message: str) -> str:
    text = str(value or "").strip()
    if not _SDN_ID.fullmatch(text):
        raise ProxmoxError(message)
    return text


def _node_list(value) -> list[str]:
    parts = [part for part in re.split(r"[,;\s]+", str(value or "").strip()) if part]
    if len(parts) > 32:
        raise ProxmoxError("не то имя узла")
    for part in parts:
        if not _NODE.fullmatch(part):
            raise ProxmoxError("не то имя узла")
    return parts


def _peers(value) -> str:
    parts = [part for part in re.split(r"[,;\s]+", str(value or "").strip()) if part]
    if not parts:
        raise ProxmoxError("для VXLAN нужен список адресов узлов")
    if len(parts) > 16:
        raise ProxmoxError("слишком много адресов VXLAN")
    return ",".join(_ipv4(part, "адрес узла VXLAN: IPv4") for part in parts)


def _ipv4(value, message: str) -> str:
    text = str(value or "").strip()
    parts = text.split(".")
    if len(parts) != 4:
        raise ProxmoxError(message)
    numbers = []
    for part in parts:
        if not part.isdigit() or (len(part) > 1 and part.startswith("0")):
            raise ProxmoxError(message)
        number = int(part)
        if number > 255:
            raise ProxmoxError(message)
        numbers.append(number)
    return ".".join(str(number) for number in numbers)


def _ip_int(text: str) -> int:
    numbers = [int(part) for part in text.split(".")]
    return (numbers[0] << 24) | (numbers[1] << 16) | (numbers[2] << 8) | numbers[3]


def _parse_cidr(value, message: str) -> tuple[str, int, int]:
    text = str(value or "").strip()
    if text.count("/") != 1:
        raise ProxmoxError(message)
    ip, raw_prefix = text.split("/", 1)
    ip = _ipv4(ip, message)
    if not raw_prefix.isdigit() or (len(raw_prefix) > 1 and raw_prefix.startswith("0")):
        raise ProxmoxError(message)
    prefix = int(raw_prefix)
    if prefix < 1 or prefix > 32:
        raise ProxmoxError(message)
    return ip, prefix, _ip_int(ip)


def _network_cidr(value) -> str:
    ip, prefix, number = _parse_cidr(value, "подсеть пишется как 10.20.0.0/24")
    if prefix > 30:
        raise ProxmoxError("для тестовой подсети маска от 1 до 30")
    mask = (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF
    if number & (~mask & 0xFFFFFFFF):
        raise ProxmoxError("в подсети нужен адрес сети, например 10.20.0.0/24")
    return f"{ip}/{prefix}"


def _ip_text(number: int) -> str:
    return ".".join(str((number >> shift) & 255) for shift in (24, 16, 8, 0))


def _network_span(cidr: str) -> tuple[int, int]:
    _ip, prefix, number = _parse_cidr(cidr, "подсеть пишется как 10.20.0.0/24")
    mask = (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF
    base = number & mask
    broadcast = base | (~mask & 0xFFFFFFFF)
    return base, broadcast


def _default_gateway(cidr: str) -> str:
    base, broadcast = _network_span(cidr)
    if base + 1 >= broadcast:
        raise ProxmoxError("в этой подсети нет места для шлюза")
    return _ip_text(base + 1)


def _default_dhcp(cidr: str, gateway: str) -> tuple[str, str]:
    base, broadcast = _network_span(cidr)
    gateway_ip = _ip_int(gateway)
    hosts = [item for item in range(base + 1, broadcast) if item != gateway_ip]
    pool = [item for item in hosts if item >= base + 10] or hosts
    if not pool:
        raise ProxmoxError("в этой подсети нет диапазона DHCP")
    return _ip_text(pool[0]), _ip_text(pool[-1])


def _zone_mode(zone_type: str, vnets: list) -> str:
    if zone_type != "simple":
        return zone_type
    subnets = []
    for vnet in vnets:
        subnets.extend(vnet.get("subnets") or [])
    if any(item.get("snat") for item in subnets):
        return "nat"
    if any(item.get("gateway") for item in subnets):
        return "hostonly"
    return "internal"


def _replace_bridge(raw: str, bridge: str) -> str:
    parts = str(raw).split(",")
    found = False
    out = []
    for piece in parts:
        if piece.startswith("bridge="):
            out.append("bridge=" + bridge)
            found = True
        else:
            out.append(piece)
    if not found:
        out.append("bridge=" + bridge)
    return ",".join(out)


def _assert_in_network(ip: str, cidr: str, message: str) -> None:
    _host, prefix, number = _parse_cidr(cidr, message)
    want = _ip_int(_ipv4(ip, message))
    mask = (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF
    if (want & mask) != (number & mask):
        raise ProxmoxError("адрес вне этой подсети")
    if prefix <= 30:
        base = number & mask
        broadcast = base | (~mask & 0xFFFFFFFF)
        if want in (base, broadcast):
            raise ProxmoxError("этот адрес — адрес сети или широковещательный")
