# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 jdmoore0883
"""Every honeypot log folder on the log disk, live or kept: the Logs page.

A folder is <segment>-<id> (honeypots.LOG_FOLDER), made by the core at
create. The core writes owner.json (who it belongs to, "live" or "kept")
and settings.json (its retention), and adds each reset to resets.json (a
list of Unix times, T-059); the parser writes db/summary.json. Only small
files are read, and only checked fields are taken from them.
"""

import json
import os
import re
from pathlib import Path

from . import honeypots

STATES = ("live", "kept")
OWNER_MAX_BYTES = 16 * 1024
NAME = honeypots.GUEST_NAME
# The DNS resolver's folder (built by Stage 2, not a honeypot).
RESOLVER = "resolver"
RESOLVER_NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
# The firewall's log folder (the syslog listener's stream, T-054).
FIREWALL_FOLDER = re.compile(r"^fw-[0-9]{1,12}$")


def is_dns(folder):
    """Whether a log folder holds the DNS resolver's lookups."""
    return folder.startswith("dns-")


def _module(value):
    return isinstance(value, str) and (value == RESOLVER or honeypots.MODULE.match(value))


def _small_json(path, limit=OWNER_MAX_BYTES):
    try:
        with open(path, "rb") as f:
            raw = f.read(limit + 1)
        if len(raw) > limit:
            return {}
        data = json.loads(raw)
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _int(value, low=0, high=2**53):
    if isinstance(value, int) and not isinstance(value, bool) and low <= value <= high:
        return value
    return None


def resets(root, folder):
    """When the honeypot was reset to its clean backup (Unix times, oldest
    first), from resets.json in its log folder: [] if none or unreadable."""
    if not isinstance(folder, str) or not honeypots.LOG_FOLDER.match(folder):
        return []
    try:
        with open(Path(root) / folder / "resets.json", "rb") as f:
            raw = f.read(OWNER_MAX_BYTES + 1)
        data = json.loads(raw) if len(raw) <= OWNER_MAX_BYTES else []
    except (OSError, ValueError):
        return []
    if not isinstance(data, list):
        return []
    return sorted(t for t in data if _int(t) is not None)


def info(root, folder):
    """One folder's facts, or None if the name doesn't fit or it isn't there."""
    if not isinstance(folder, str) or not honeypots.LOG_FOLDER.match(folder):
        return None
    base = Path(root) / folder
    if not base.is_dir():
        return None
    owner = _small_json(base / "owner.json")
    retention = _small_json(base / "settings.json")
    name = owner.get("name")
    module = owner.get("module")
    state = owner.get("state")
    name_ok = RESOLVER_NAME if is_dns(folder) else NAME
    # A folder carried on in (T-079) keeps the name of the segment it was
    # made on; its owner file says where its honeypot is now.
    segment = owner.get("segment")
    if not (isinstance(segment, str) and re.fullmatch(r"hp[0-9]{2}", segment)):
        segment = folder.split("-")[0]
    out = {
        "folder": folder,
        "dns": is_dns(folder),
        "segment": segment.upper(),
        "name": name if isinstance(name, str) and name and name_ok.match(name) else None,
        "module": module if _module(module) else None,
        "vmid": _int(owner.get("vmid"), 100, 999999999),
        "created": _int(owner.get("created")) or _int(int(folder.split("-")[1])),
        "deleted": _int(owner.get("deleted")),
        "state": state if state in STATES else "unknown",
        "days": _int(retention.get("days"), 1),
        "bytes": _int(retention.get("bytes"), 1),
        "summary": honeypots.read_summary(root, folder),
    }
    out["title"] = out["name"] or folder
    summary = out["summary"] or {}
    # Kept logs keep aging out: the last one goes this long after it came.
    if out["state"] == "kept" and out["days"] and summary.get("last_event"):
        out["empty_by"] = summary["last_event"] + out["days"] * 86400
    else:
        out["empty_by"] = None
    return out


def listing(root):
    """Every log folder: live ones first, then the newest first."""
    try:
        names = os.listdir(root)
    except OSError:
        return []
    found = [info(root, n) for n in names if honeypots.LOG_FOLDER.match(n)]
    found = [f for f in found if f is not None]
    found.sort(key=lambda f: (f["state"] != "live", -(f["created"] or 0), f["folder"]))
    return found


def allotted(root):
    """Every folder on the log disk with a quota, for the storage ledger:
    the honeypots' and the resolver's (as listing gives them) and the
    firewall's (fw-<id>, T-054). Each: folder, title, state, bytes."""
    out = [
        {"folder": f["folder"], "title": f["title"], "state": f["state"], "bytes": f["bytes"]}
        for f in listing(root)
    ]
    try:
        names = sorted(n for n in os.listdir(root) if FIREWALL_FOLDER.match(n))
    except OSError:
        names = []
    for name in names:
        if not (Path(root) / name).is_dir():
            continue
        keep = _small_json(Path(root) / name / "settings.json")
        out.append(
            {
                "folder": name,
                "title": "Firewall",
                "state": "live",
                "bytes": _int(keep.get("bytes"), 1),
            }
        )
    return out


def kept_of(root, module):
    """A module's kept log folder to carry on in (T-079): the newest, or None."""
    found = [
        f for f in listing(root) if not f["dns"] and f["state"] == "kept" and f["module"] == module
    ]
    return max(found, key=lambda f: f["created"] or 0, default=None)


def resolver_folder(root, vmid=None):
    """The DNS resolver's live log folder (the newest), or None. vmid: its
    container, if known; a folder of another container isn't its own."""
    try:
        names = os.listdir(root)
    except OSError:
        return None
    found = [info(root, n) for n in names if is_dns(n)]
    found = [
        f
        for f in found
        if f is not None
        and f["state"] == "live"
        and (vmid is None or f["vmid"] is None or f["vmid"] == vmid)
    ]
    return max(found, key=lambda f: f["created"] or 0, default=None)


def clean_filters(args):
    """The list's filters: {"state": "live"/"kept"/None, "module": name/None}."""
    state = args.get("state", "")
    module = args.get("module", "")
    return {
        "state": state if state in STATES else None,
        "module": module if _module(module) else None,
    }


def matching(items, filters):
    return [
        f
        for f in items
        if (filters["state"] is None or f["state"] == filters["state"])
        and (filters["module"] is None or f["module"] == filters["module"])
    ]
