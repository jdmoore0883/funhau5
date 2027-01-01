# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 jdmoore0883
"""Storage allotments (T-075): the ledger, a module's total need, the check.

Free space is counted by what is allotted, not by what is written: a guest
disk counts at its full size, a log folder at its whole quota. The ledger is
worked out afresh each time from where the figures already are (Proxmox's
storage contents, each log folder's settings.json, the fixed core lines);
nothing is stored.

- The guest storage (the one holding the main server's disks, so the log
  disk too): every guest disk at its size (from the guests' configs: a
  read-only token doesn't see them in the storage's contents); 8 GiB never
  allotted.
- The files storage (local: templates, images, ISOs, backups): a folder on
  the Proxmox host's own root file system, so what is allotted is what is
  in use, the host's own files included; 4 GiB never allotted. Backups
  are in that figure but not listed one by one (the read-only token can't
  see them).
- The log disk: each log folder's figure (its retention's size), plus room
  for raw files not yet parsed, plus its export cache; Fluent Bit's
  in-flight folder; 5 % of the disk (at least 512 MiB) never allotted.

The log disk only grows: a honeypot whose logs don't fit, or a log folder's
larger size (T-113), grows it by the shortfall (whole GiB), taken from the
guest storage.
"""

import math

from . import retention

GIB = 2**30
MIB = 2**20
# Each log folder: room for raw files not yet parsed (the core's
# honeypot_logs_raw_bytes) and the export cache, a share of the figure with
# a floor (the core's honeypot_logs_cache_share and _min). Keep them in step.
RAW_BYTES = retention.RAW_BYTES
CACHE_SHARE = 0.25
CACHE_MIN = 128 * MIB
# Fluent Bit's in-flight batches (2026-12-22): a core line on the log disk.
FLUENT_BIT_BYTES = 64 * MIB
# Never allotted.
GUEST_RESERVE = 8 * GIB
FILES_RESERVE = 4 * GIB
LOGS_RESERVE_SHARE = 0.05
LOGS_RESERVE_MIN = 512 * MIB
# Where the core puts templates and clean backups (honeypot_template_storage
# and honeypot_backup_storage).
FILES_STORAGE = "local"
# A clean backup before it exists: a share of the guest's disk (they are
# compressed; Portspoof's 2 GB disk gives about 160 MB). A guess, open to change.
BACKUP_SHARE = 0.25

CONTENT_WORDS = {
    "images": "disk",
    "rootdir": "disk",
    "backup": "backup",
    "vztmpl": "template",
    "iso": "ISO image",
    "import": "disk image",
    "snippets": "snippet",
}


def cache_bytes(figure):
    """A log folder's export cache, from its figure."""
    return max(int(figure * CACHE_SHARE), CACHE_MIN)


def folder_bytes(figure):
    """A log folder's whole allotment (its quota): figure, raw room, cache."""
    return figure + RAW_BYTES + cache_bytes(figure)


def logs_reserve(total):
    return max(int(total * LOGS_RESERVE_SHARE), LOGS_RESERVE_MIN)


def _logs_room(logs, grow):
    """What the log disk (its ledger entry) has left to allot once it has
    grown by this much. The reserve is a share of the disk: it grows too."""
    total = logs["total"] + grow
    return total - logs_reserve(total) - logs["allotted"]


def _logs_growth(wanted, logs):
    """How much the log disk must grow (bytes, whole GiB) to have this much
    left to allot; 0 if it has."""
    short = wanted - logs["available"]
    if short <= 0:
        return 0
    grow = math.ceil(short / GIB) * GIB
    while _logs_room(logs, grow) < wanted:
        grow += GIB
    return grow


def _num(value):
    if isinstance(value, (int, float)) and not isinstance(value, bool) and value >= 0:
        return int(value)
    return 0


def _who(vmid, names):
    if vmid is None:
        return ""
    return names.get(vmid) or f"guest {vmid}"


def _storage(entry, role, names, logs_volume):
    """One storage's ledger entry."""
    total = _num(entry.get("total"))
    used = _num(entry.get("used"))
    lines = []
    for v in entry.get("volumes") or []:
        volid = str(v.get("volid") or "")
        what = CONTENT_WORDS.get(v.get("content"), "file")
        if volid and volid == logs_volume:
            what = "log disk"
        elif volid.endswith("-cloudinit"):
            what = "cloud-init drive"
        lines.append(
            {
                "who": _who(v.get("vmid"), names),
                "what": what,
                "name": volid.split(":", 1)[-1],
                "bytes": _num(v.get("size")),
            }
        )
    lines.sort(key=lambda line: (line["who"] == "", line["who"], line["what"], line["name"]))
    listed = sum(line["bytes"] for line in lines)
    if role == "guest":
        allotted, reserve = listed, GUEST_RESERVE
    elif role == "files":
        # The host's own files share it: what is in use is allotted.
        allotted, reserve = max(used, listed), FILES_RESERVE
        if used > listed:
            lines.append(
                {
                    "who": "",
                    "what": "Proxmox host, backups and other files",
                    "name": "",
                    "bytes": used - listed,
                }
            )
    else:
        allotted, reserve = used, 0
    return {
        "name": str(entry.get("name") or ""),
        "role": role,
        "total": total,
        "used": used,
        "allotted": allotted,
        "reserve": reserve,
        "available": total - reserve - allotted,
        "lines": lines,
    }


def _logs(disk, folders):
    """The log disk's ledger entry, or None if it isn't known."""
    if not disk or not _num(disk.get("total")):
        return None
    total = _num(disk["total"])
    lines = []
    for f in folders:
        figure = f.get("bytes") or retention.DEFAULT_BYTES
        lines.append(
            {
                "who": f.get("title") or f["folder"],
                "what": "kept logs" if f.get("state") == "kept" else "logs",
                "folder": f["folder"],
                "figure": figure,
                "raw": RAW_BYTES,
                "cache": cache_bytes(figure),
                "bytes": folder_bytes(figure),
            }
        )
    lines.append(
        {
            "who": "Fluent Bit",
            "what": "log exports in flight",
            "folder": None,
            "figure": None,
            "raw": None,
            "cache": None,
            "bytes": FLUENT_BIT_BYTES,
        }
    )
    allotted = sum(line["bytes"] for line in lines)
    reserve = logs_reserve(total)
    return {
        "name": "Log disk",
        "role": "logs",
        "total": total,
        "used": _num(disk.get("used")),
        "allotted": allotted,
        "reserve": reserve,
        "available": total - reserve - allotted,
        "size": _num(disk.get("size")) or None,
        "raw": RAW_BYTES,
        "storage": disk.get("storage"),
        "lines": lines,
    }


def ledger(store, folders, names=None):
    """The whole ledger.

    store: {"storages": [{"name", "total", "used", "volumes": [{"volid",
    "vmid", "content", "size"}]}], "guest_storage": its name or None,
    "logs_disk": {"total", "used" (the file system), "size" (the volume),
    "volume", "storage"} or None}; None if Proxmox can't be read.
    folders: every log folder ({"folder", "title", "state", "bytes"}).
    names: {vmid: guest name}.

    {"storages": [...], "guest": the guest storage's entry or None, "files":
    the files storage's or None, "logs": the log disk's or None}."""
    names = names or {}
    out = {"storages": [], "guest": None, "files": None, "logs": None}
    if store is None:
        out["logs"] = _logs(None, folders)
        return out
    disk = store.get("logs_disk") or {}
    guest_name = store.get("guest_storage")
    for entry in store.get("storages") or []:
        name = entry.get("name")
        role = "guest" if name == guest_name else "files" if name == FILES_STORAGE else "other"
        found = _storage(entry, role, names, disk.get("volume"))
        out["storages"].append(found)
        if role in ("guest", "files"):
            out[role] = found
    out["logs"] = _logs(disk, folders)
    return out


def need(values, kept=None):
    """A honeypot's total need, before it is installed, from its settings
    (details.py: logs_bytes, disk_gb): {"figure", "raw", "cache", "logs"
    (what the log disk must still allot), "folder" (its whole folder),
    "kept", "disk", "backup" (a guess)}. kept: a kept log folder of its
    module it carries on in (T-079; {"folder", "bytes"}): allotted already,
    so only a larger retention needs more."""
    figure = values["logs_bytes"]
    disk = (values.get("disk_gb") or 0) * GIB
    whole = folder_bytes(figure)
    held = folder_bytes(kept["bytes"]) if kept and kept.get("bytes") else 0
    return {
        "figure": figure,
        "raw": RAW_BYTES,
        "cache": cache_bytes(figure),
        "folder": whole,
        "kept": kept["folder"] if kept else None,
        "kept_bytes": held,
        "logs": max(whole - held, 0),
        "disk": disk,
        "backup": int(disk * BACKUP_SHARE),
    }


def check(wanted, led):
    """Whether a module's need fits: {"ok" (True, False, or None if it
    can't be told), "lines": [{"where", "needed", "available", "short",
    "grow"}], "grow" (bytes the log disk grows by), "logs_disk_gb" (its
    new size, 0 if it doesn't grow), "reason"}."""
    out = {"ok": None, "lines": [], "grow": 0, "logs_disk_gb": 0, "reason": None}
    logs, guest, files = led.get("logs"), led.get("guest"), led.get("files")
    if logs is None or guest is None or files is None:
        out["reason"] = "The storage can't be read, so the check can't be made."
        return out
    short = wanted["logs"] - logs["available"]
    grow = _logs_growth(wanted["logs"], logs)
    out["lines"].append(
        {
            "where": "Log disk",
            "needed": wanted["logs"],
            "available": max(logs["available"], 0),
            "short": max(short, 0),
            "grow": grow,
        }
    )
    for where, needed in ((guest, wanted["disk"] + grow), (files, wanted["backup"])):
        out["lines"].append(
            {
                "where": where["name"],
                "needed": needed,
                "available": max(where["available"], 0),
                "short": max(needed - where["available"], 0),
                "grow": 0,
            }
        )
    out["grow"] = grow
    if grow and not logs.get("size"):
        out["ok"] = False
        out["reason"] = "The log disk would have to grow, but its size in Proxmox can't be read."
        return out
    if grow:
        out["logs_disk_gb"] = math.ceil(logs["size"] / GIB) + grow // GIB
    shorts = [line for line in out["lines"][1:] if line["short"] > 0]
    out["ok"] = not shorts
    if shorts:
        out["reason"] = (
            "Not enough storage: "
            + "; ".join(f"{line['where']} is {_gib(line['short'])} short" for line in shorts)
            + "."
        )
    return out


def resize(figure, now, led):
    """Whether a log folder's size can go from now to figure (bytes, T-113):
    {"ok" (True, False, or None if it can't be told), "more" (what it needs
    more of the log disk), "available", "grow" (bytes the log disk must grow
    by first), "from_gb", "logs_disk_gb" (its size now and then, GiB; 0 if it
    doesn't grow), "storage", "storage_left" (where the growth comes from),
    "largest" (the largest size that fits, if this one doesn't), "reason"}."""
    logs, guest = led.get("logs"), led.get("guest")
    more = folder_bytes(figure) - folder_bytes(now)
    out = {
        "ok": True,
        "more": max(more, 0),
        "available": max(logs["available"], 0) if logs else None,
        "grow": 0,
        "from_gb": 0,
        "logs_disk_gb": 0,
        "storage": guest["name"] if guest else None,
        "storage_left": max(guest["available"], 0) if guest else None,
        "largest": None,
        "reason": None,
    }
    if more <= 0:
        return out
    if logs is None:
        out.update(ok=None, reason="The storage can't be read, so a larger size can't be checked.")
        return out
    grow = _logs_growth(more, logs)
    if not grow:
        return out
    if guest is None or not logs.get("size"):
        out.update(
            ok=None,
            reason="The log disk would have to grow, but its size or its storage in Proxmox"
            " can't be read.",
        )
        return out
    short = grow - out["storage_left"]
    if short > 0:
        room = _logs_room(logs, out["storage_left"] // GIB * GIB)
        out["ok"] = False
        out["largest"] = _largest(now, max(room, logs["available"]))
        out["reason"] = (
            f"That size needs the log disk to grow by {_gib(grow)}, but {guest['name']} has only"
            f" {_gib(out['storage_left'])} left to allot: {_gib(short)} short. "
        ) + (
            f"The largest size that fits is {out['largest'] // MIB:,} MiB."
            if out["largest"] > now
            else "No larger size fits until some space is freed."
        )
        return out
    size = math.ceil(logs["size"] / GIB)
    out.update(grow=grow, from_gb=size, logs_disk_gb=size + grow // GIB)
    return out


def _largest(now, room):
    """The largest size (bytes, whole MiB) a folder of size now can have when
    it can take this much more; now if there is none larger."""
    low, high = now // MIB, retention.MIB.stop - 1
    while low < high:
        mid = (low + high + 1) // 2
        if folder_bytes(mid * MIB) - folder_bytes(now) <= room:
            low = mid
        else:
            high = mid - 1
    return max(low * MIB, now)


def _gib(n):
    return f"{n / GIB:.1f} GiB"


def honeypot_lines(led, vmid, folder):
    """A honeypot's own lines in the ledger: [{"where", "who", "what",
    "bytes", ...}] (its disk, its backups, its log folder)."""
    out = []
    for s in (led.get("guest"), led.get("files")):
        if s is None:
            continue
        for line in s["lines"]:
            if vmid is not None and line["who"] and _matches(line, s, vmid):
                out.append(dict(line, where=s["name"]))
    logs = led.get("logs")
    if logs is not None and folder:
        out += [dict(line, where="Log disk") for line in logs["lines"] if line["folder"] == folder]
    return out


def _matches(line, storage, vmid):
    # Lines carry the guest's name; the volume's name carries its ID.
    name = line["name"]
    return f"-{vmid}-" in name or name.startswith(f"vm-{vmid}-")
