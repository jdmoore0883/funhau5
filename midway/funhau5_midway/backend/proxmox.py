# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 jdmoore0883
"""Live figures from Proxmox, read with the Midway's read-only token.

Stage 1 makes the token (midway@pve!readonly, PVEAuditor on /: it sees the
whole host and changes nothing); Stage 2 puts it in
/etc/funhau5/midway/proxmox-readonly as KEY=value lines, readable by barker
only. The host's certificate is pinned by the SHA-256 fingerprint in that
file, not checked against any authority.

One call, /cluster/resources, gives every figure the front page shows: the
guests, the node and its storages. Nothing is stored; the answer is kept for a
few seconds so several open pages don't each ask Proxmox. The honeypot slots
(T-043) take two more: the host's network settings and the firewall VM's
config, kept for the same few seconds so the count follows installs and
deletes.
"""

import hashlib
import http.client
import json
import re
import ssl
import threading
import time

FIELDS = ("PVE_HOST", "PVE_PORT", "PVE_NODE", "PVE_FINGERPRINT", "PVE_TOKEN_ID", "PVE_TOKEN_SECRET")
TIMEOUT = 5
# How long one answer is reused.
CACHE_SECONDS = 5
# The largest answer accepted (a small host gives a few kB).
MAX_ANSWER = 4 * 2**20
# The tag every Funhau5 guest has.
TAG = "funhau5"
# A Proxmox VM has at most 32 NICs (net0 ... net31).
NIC_LIMIT = 32
# How long the network settings and the firewall's config are reused.
SLOTS_CACHE_SECONDS = CACHE_SECONDS
# A honeypot segment's bridge comment ("Funhau5 HP01"), and a spare's.
SEGMENT_COMMENT = re.compile(r"^Funhau5 HP[0-9]{2}$")
SPARE_COMMENT = "Funhau5 spare"


class ProxmoxError(Exception):
    pass


def read_access(path):
    """The access file's values. Read as KEY=value lines, never run."""
    values = {}
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                values[key.strip()] = value.strip()
    except FileNotFoundError:
        raise ProxmoxError(f"No read-only Proxmox token ({path}).") from None
    except OSError as e:
        raise ProxmoxError(f"Can't read the read-only Proxmox token: {e.strerror}.") from None
    missing = [k for k in FIELDS if not values.get(k)]
    if missing:
        raise ProxmoxError(f"The read-only Proxmox token file lacks {', '.join(missing)}.")
    return values


def normalize_fingerprint(text):
    return text.replace(":", "").strip().lower()


class Snapshot:
    """Proxmox's answers read once by the root runner (proxmox_facts), served
    like a Reader's: for the job worker, which can't read the read-only
    token (T-098). A path the runner didn't read is an error."""

    def __init__(self, node, answers):
        self._node = node
        self._answers = dict(answers)

    def resources(self):
        value = self._answers.get("/cluster/resources")
        if not isinstance(value, list):
            raise ProxmoxError("The runner didn't read Proxmox's resources.")
        return value

    def node(self):
        if not self._node:
            raise ProxmoxError("The runner didn't name this host's node.")
        return self._node

    def get(self, path, seconds=None):
        del seconds
        if path not in self._answers:
            raise ProxmoxError(f"The runner didn't read {path}.")
        return self._answers[path]


class Reader:
    """Asks the Proxmox API, with the certificate pinned."""

    def __init__(self, access_file, timeout=TIMEOUT, cache_seconds=CACHE_SECONDS):
        self.access_file = access_file
        self.timeout = timeout
        self.cache_seconds = cache_seconds
        self._lock = threading.Lock()
        self._cached = None  # (time, value or ProxmoxError)
        self._other = {}  # path: (time, value or ProxmoxError)

    def resources(self):
        """The /cluster/resources list, at most a few seconds old."""
        with self._lock:
            now = time.monotonic()
            if self._cached and now - self._cached[0] < self.cache_seconds:
                value = self._cached[1]
            else:
                try:
                    value = self._get("/cluster/resources")
                    if not isinstance(value, list):
                        raise ProxmoxError("Proxmox gave an unexpected answer.")
                except ProxmoxError as e:
                    value = e
                self._cached = (now, value)
        if isinstance(value, ProxmoxError):
            raise value
        return value

    def node(self):
        return read_access(self.access_file)["PVE_NODE"]

    def get(self, path, seconds=SLOTS_CACHE_SECONDS):
        """Any other GET, its answer kept for a while."""
        with self._lock:
            now = time.monotonic()
            cached = self._other.get(path)
            if cached and now - cached[0] < seconds:
                value = cached[1]
            else:
                try:
                    value = self._get(path)
                except ProxmoxError as e:
                    value = e
                self._other[path] = (now, value)
        if isinstance(value, ProxmoxError):
            raise value
        return value

    def _get(self, path):
        access = read_access(self.access_file)
        try:
            port = int(access["PVE_PORT"])
        except ValueError:
            raise ProxmoxError("The read-only Proxmox token file has a bad port.") from None
        # No authority to check against: the fingerprint is checked instead,
        # before anything (the token) is sent.
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        conn = http.client.HTTPSConnection(
            access["PVE_HOST"], port, timeout=self.timeout, context=context
        )
        try:
            conn.connect()
            cert = conn.sock.getpeercert(binary_form=True)
            if hashlib.sha256(cert).hexdigest() != normalize_fingerprint(access["PVE_FINGERPRINT"]):
                raise ProxmoxError(
                    "Proxmox's certificate doesn't match the fingerprint Stage 1 recorded."
                )
            token = f"PVEAPIToken={access['PVE_TOKEN_ID']}={access['PVE_TOKEN_SECRET']}"
            conn.request("GET", "/api2/json" + path, headers={"Authorization": token})
            answer = conn.getresponse()
            body = answer.read(MAX_ANSWER + 1)
        except (OSError, http.client.HTTPException) as e:
            raise ProxmoxError(f"Proxmox didn't answer: {e}") from None
        finally:
            conn.close()
        if answer.status != 200:
            raise ProxmoxError(f"Proxmox refused: {answer.status} {answer.reason}.")
        if len(body) > MAX_ANSWER:
            raise ProxmoxError("Proxmox's answer was too large.")
        try:
            return json.loads(body)["data"]
        except (ValueError, KeyError, TypeError):
            raise ProxmoxError("Proxmox gave an unexpected answer.") from None


def _number(value):
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def _cpu(entry):
    cpu = _number(entry.get("cpu"))
    return None if cpu is None else cpu * 100


def find_guest(resources, name, kind="qemu"):
    """The one Funhau5 guest of this kind (qemu: a VM, lxc: a container) with
    this name (tagged funhau5), or None."""
    found = [
        r
        for r in resources
        if r.get("type") == kind
        and r.get("name") == name
        and TAG in str(r.get("tags", "")).split(";")
    ]
    return found[0] if len(found) == 1 else None


def guest_figures(entry):
    """State, CPU, RAM and uptime of one guest, as the front page shows them."""
    if entry is None:
        return {
            "state": "unknown",
            "cpu": None,
            "mem_used": None,
            "mem_total": None,
            "uptime": None,
        }
    state = str(entry.get("status") or "unknown")
    running = state == "running"
    return {
        "state": state,
        "cpu": _cpu(entry) if running else None,
        "mem_used": _number(entry.get("mem")) if running else None,
        "mem_total": _number(entry.get("maxmem")),
        "uptime": _number(entry.get("uptime")) if running else None,
    }


# What a storage may hold (Proxmox's "content" words) -> what it is for.
_GUEST_DISKS = {"images", "rootdir"}
_INSTALL_FILES = {"iso", "vztmpl", "import"}


def storage_function(content):
    """What a storage is for, from what Proxmox lets it hold."""
    holds = {c.strip() for c in str(content or "").split(",")}
    disks, files = bool(holds & _GUEST_DISKS), bool(holds & _INSTALL_FILES)
    if disks and files:
        return "VM and ISO/template storage"
    if disks:
        return "VM storage"
    if files:
        return "ISO/template storage"
    return "Backup storage" if "backup" in holds else "Storage"


def disk_volume(config, serial):
    """The volume (storage:name) of the VM disk with this serial, or None."""
    if not isinstance(config, dict):
        return None
    for key, value in config.items():
        if not re.match(r"^(scsi|virtio|sata)[0-9]+$", key) or not isinstance(value, str):
            continue
        volume, *options = value.split(",")
        if f"serial={serial}" in options and ":" in volume:
            return volume
    return None


def boot_storage(config):
    """The storage of a VM's first disk (not a CD drive), or None."""
    if not isinstance(config, dict):
        return None
    for key in sorted(config):
        value = config[key]
        if not re.match(r"^(scsi|virtio|sata)[0-9]+$", key) or not isinstance(value, str):
            continue
        volume, *options = value.split(",")
        if "media=cdrom" in options or ":" not in volume or volume.startswith("none"):
            continue
        return volume.split(":", 1)[0]
    return None


def disk_storage(config, serial):
    """The storage holding the VM disk with this serial, or None."""
    volume = disk_volume(config, serial)
    return volume.split(":", 1)[0] if volume else None


_SIZE_UNITS = {"": 1, "K": 2**10, "M": 2**20, "G": 2**30, "T": 2**40}
_DISK_KEY = re.compile(r"^(?:(?:scsi|virtio|sata|ide|efidisk|tpmstate)[0-9]+|rootfs|mp[0-9]+)$")


def parse_size(text):
    """A disk's size= value (e.g. 10G, 512M, 1.5T) in bytes, or None."""
    m = re.fullmatch(r"([0-9]+(?:\.[0-9]+)?)([KMGT]?)", str(text or ""))
    return int(float(m.group(1)) * _SIZE_UNITS[m.group(2)]) if m else None


def config_volumes(config, vmid, kind="qemu"):
    """A guest's disks, from its config: [{"volid", "vmid", "content",
    "size"}]. A storage's content list hides guests' volumes from a token
    that may only look (PVEAuditor), but the configs show them. CD drives
    (the cloud-init one included) and unused disks are left out."""
    found = []
    if not isinstance(config, dict):
        return found
    for key, value in config.items():
        if not _DISK_KEY.match(key) or not isinstance(value, str):
            continue
        volume, *options = value.split(",")
        if "media=cdrom" in options or ":" not in volume or volume.startswith("none"):
            continue
        size = next((parse_size(o[5:]) for o in options if o.startswith("size=")), None)
        found.append(
            {
                "volid": volume[:300],
                "vmid": vmid,
                "content": "rootdir" if kind == "lxc" else "images",
                "size": size or 0,
            }
        )
    return found


def storage_entry(resource, volumes):
    """One storage for the ledger (storage.ledger): its size, its use, and
    each volume it holds (Proxmox's /nodes/<node>/storage/<name>/content)."""
    found = []
    for v in volumes if isinstance(volumes, list) else []:
        if not isinstance(v, dict) or not isinstance(v.get("volid"), str):
            continue
        vmid = v.get("vmid")
        try:
            vmid = int(vmid) if vmid not in (None, "") else None
        except (TypeError, ValueError):
            vmid = None
        found.append(
            {
                "volid": v["volid"][:300],
                "vmid": vmid,
                "content": str(v.get("content") or "")[:20],
                "size": int(_number(v.get("size")) or 0),
            }
        )
    return {
        "name": str(resource.get("storage")),
        "total": int(_number(resource.get("maxdisk")) or 0),
        "used": int(_number(resource.get("disk")) or 0),
        "volumes": found,
    }


def host_figures(resources, node):
    """The node's CPU, RAM and uptime, and each of its storages."""
    entry = next((r for r in resources if r.get("type") == "node" and r.get("node") == node), None)
    if entry is None:
        return None
    storages = sorted(
        (
            {
                "name": str(r.get("storage")),
                "function": storage_function(r.get("content")),
                "content": str(r.get("content") or ""),
                "used": _number(r.get("disk")),
                "total": _number(r.get("maxdisk")),
                "state": str(r.get("status") or "unknown"),
            }
            for r in resources
            if r.get("type") == "storage" and r.get("node") == node and r.get("storage")
        ),
        key=lambda s: s["name"],
    )
    online = entry.get("status") == "online"
    return {
        "name": node,
        "state": str(entry.get("status") or "unknown"),
        "cpu": _cpu(entry) if online else None,
        "mem_used": _number(entry.get("mem")) if online else None,
        "mem_total": _number(entry.get("maxmem")),
        "uptime": _number(entry.get("uptime")) if online else None,
        "storages": storages,
    }


def slots(network, firewall_config):
    """Honeypot slots: the firewall's NICs left for segments, and those in use.

    network: the host's /nodes/<node>/network list; firewall_config: the
    firewall VM's config. The firewall's own NICs (LAN 1, the WANs, DNS) are
    the ones not on a segment's or a spare's bridge; every other NIC, up to
    NIC_LIMIT, can carry a segment. In use: the segments there now.
    """
    if not isinstance(network, list) or not isinstance(firewall_config, dict):
        return None
    segments, spares = set(), set()
    for iface in network:
        if not isinstance(iface, dict) or iface.get("type") != "bridge":
            continue
        comment = str(iface.get("comments", "")).strip()
        if SEGMENT_COMMENT.match(comment):
            segments.add(iface.get("iface"))
        elif comment == SPARE_COMMENT:
            spares.add(iface.get("iface"))
    own = 0
    for key, value in firewall_config.items():
        if re.match(r"^net[0-9]+$", key) and isinstance(value, str):
            bridge = re.search(r"(?:^|,)bridge=([^,]+)", value)
            if not bridge or bridge.group(1) not in segments | spares:
                own += 1
    return {"used": len(segments), "total": max(0, NIC_LIMIT - own)}


MAC = re.compile(r"^[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}$")


def nics(config):
    """A guest's NICs from its config: [{"key", "bridge", "mac"}], by key
    (netN; a VM gives the MAC as model=MAC, a container as hwaddr=MAC)."""
    out = []
    if not isinstance(config, dict):
        return out
    for key, value in config.items():
        if not re.match(r"^net[0-9]+$", str(key)) or not isinstance(value, str):
            continue
        bridge = mac = None
        for part in value.split(","):
            name, _, v = part.partition("=")
            if name == "bridge":
                bridge = v
            elif MAC.match(v) and (name == "hwaddr" or mac is None):
                mac = v.upper()
        out.append({"key": key, "bridge": bridge, "mac": mac})
    return sorted(out, key=lambda n: int(n["key"][3:]))


# The detail page's ranges -> Proxmox's RRD timeframes.
TIMEFRAMES = {"24h": "day", "7d": "week", "30d": "month"}
# How long one guest's history is reused (Proxmox adds a point every minute
# or more).
HISTORY_CACHE_SECONDS = 30
MIB = 2**20


def history_path(node, guest_type, vmid, range_name):
    """The rrddata call for one guest, or None if anything doesn't fit."""
    if guest_type not in ("lxc", "qemu") or not isinstance(vmid, int) or isinstance(vmid, bool):
        return None
    timeframe = TIMEFRAMES.get(range_name)
    if timeframe is None or not 100 <= vmid <= 999_999_999:
        return None
    return f"/nodes/{node}/{guest_type}/{vmid}/rrddata?timeframe={timeframe}&cf=AVERAGE"


def history_series(points, chart):
    """One chart's rows from Proxmox's rrddata list: [[time, value...]].

    cpu: percent; mem: used and total in MiB; net: in and out in bytes/s.
    A missing figure stays None (a gap in the chart)."""
    rows = []
    if not isinstance(points, list):
        return rows
    for p in points:
        if not isinstance(p, dict) or _number(p.get("time")) is None:
            continue
        if chart == "cpu":
            cpu = _number(p.get("cpu"))
            values = [None if cpu is None else round(cpu * 100, 2)]
        elif chart == "mem":
            values = [
                None if _number(p.get(k)) is None else round(p[k] / MIB, 1)
                for k in ("mem", "maxmem")
            ]
        elif chart == "net":
            values = [
                None if _number(p.get(k)) is None else round(p[k], 1) for k in ("netin", "netout")
            ]
        else:
            raise ValueError(chart)
        rows.append([int(p["time"]), *values])
    rows.sort(key=lambda r: r[0])
    return rows
