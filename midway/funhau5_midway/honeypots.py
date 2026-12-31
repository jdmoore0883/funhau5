# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 jdmoore0883
"""Honeypots: the front page's rows, the register, and their jobs.

One honeypot per module for now: a row is a module, installed or not.
Proxmox decides which honeypots exist (the guest tagged funhau5, honeypot,
its segment and its module) and their power state; the register (the
honeypots table) keeps what Proxmox doesn't know: the version and build,
whether it is enabled, whether it holds WAN 2's catch-all, the last error.
A register row without its guest, or a guest without its row, is an error.

Enable is start and expose, disable is unexpose and stop (decided
2026-12-15). Honeypots don't start with the host: when the job worker
starts, it queues an enable for every enabled honeypot.
"""

import json
import logging
import re
from pathlib import Path

import yaml

from . import db, jobs, limits

log = logging.getLogger("funhau5.honeypots")

MODULE = re.compile(r"^honeypot_[a-z0-9_]{1,40}$")
GUEST_NAME = re.compile(r"^([a-z][a-z0-9-]{0,62})?$")
SEGMENT = re.compile(r"^HP(0[1-9]|[1-9][0-9])$")
SEGMENT_TAG = re.compile(r"^hp(0[1-9]|[1-9][0-9])$")
EXPOSED_TAG = "exposed"
# On a honeypot's guest while it has internet access (the core sets it).
INTERNET_TAG = "internet"
KINDS = (
    "honeypot_create",
    "honeypot_enable",
    "honeypot_disable",
    "honeypot_reset",
    "honeypot_rebuild",
    "honeypot_update",
    "honeypot_internet",
    "honeypot_cap",
    "honeypot_delete",
    "honeypot_purge",
)
# Jobs that make a fresh guest on the same segment (an update: from its
# module's newer version in the catalogue, T-108).
REBUILDS = ("honeypot_rebuild", "honeypot_update")
# Jobs that keep a row's actions off while they wait or run (module_remove:
# older queued jobs; Purge replaces it, T-079).
BUSY_KINDS = (*KINDS, "module_remove")
# In a module's folder if it was uploaded (the root runner puts it there).
UPLOADED_MARK = "uploaded.json"
# A log folder on the log disk: <segment>-<id> (dns: the DNS resolver's).
LOG_FOLDER = re.compile(r"^(?:hp[0-9]{2}|dns)-[0-9]{1,12}$")
# The parser writes its summary every few seconds; older than this, it has
# stopped (or the stream has).
SUMMARY_STALE = 60
SUMMARY_MAX_BYTES = 64 * 1024
DESCRIPTION_MAX = 600
# A module's own ports on WAN 2 (the core checks the same before it builds).
FORWARD_FIELDS = {"name", "protocol", "port"}
FORWARD_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._()-]{0,39}$")
MAX_FORWARDS = 20
# Who queues the start-up enables (shown in the job list).
STARTUP = "midway (start-up)"


# ------------------------------------------------------------ modules


def read_modules(folder):
    """The honeypot modules installed in folder: one manifest.yml each.

    Each: name, title, description, version, catch_all, forwards, internet,
    limits, default_name, uploaded. A module whose manifest is missing or doesn't
    fit is left out (and logged).
    """
    found = []
    base = Path(folder)
    if not base.is_dir():
        return found
    for path in sorted(base.iterdir()):
        if not path.is_dir() or not MODULE.match(path.name):
            continue
        try:
            module = read_module(path)
        except ValueError as e:
            log.warning("honeypot module %s left out: %s", path.name, e)
            continue
        found.append(module)
    return found


def read_module(path):
    """One module's folder; ValueError (why) if its manifest doesn't fit."""
    try:
        data = yaml.safe_load((path / "manifest.yml").read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as e:
        raise ValueError(f"its manifest can't be read ({type(e).__name__})") from e
    module = clean_module(data, path.name)
    module["uploaded"] = (path / UPLOADED_MARK).is_file()
    module["catalogue"] = _catalogue_version(path / UPLOADED_MARK)
    return module


def _catalogue_version(mark):
    """The catalogue version a module was fetched as ("" if uploaded or built in)."""
    try:
        value = json.loads(mark.read_text(encoding="utf-8")[:4096])
    except (OSError, ValueError, UnicodeDecodeError):
        return ""
    version = value.get("catalogue") if isinstance(value, dict) else None
    return version if isinstance(version, str) and re.fullmatch(r"[0-9.]{5,20}", version) else ""


def clean_forwards(entries, ssh_port=22):
    """The ports a module asks for on WAN 2, each forwarded to the same port
    on its guest; ValueError if any doesn't fit. TCP only for now."""
    if entries is None:
        return []
    if not isinstance(entries, list) or len(entries) > MAX_FORWARDS:
        raise ValueError(f"its forwards aren't a list of up to {MAX_FORWARDS}")
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != FORWARD_FIELDS:
            raise ValueError("a forward needs exactly: name, port, protocol")
        if not isinstance(entry["name"], str) or not FORWARD_NAME.fullmatch(entry["name"]):
            raise ValueError("a forward's name isn't valid")
        if entry["protocol"] != "tcp":
            raise ValueError("a forward's protocol must be tcp")
        if type(entry["port"]) is not int or not 1 <= entry["port"] <= 65535:
            raise ValueError("a forward's port must be a whole number from 1 to 65535")
        if entry["port"] == ssh_port:
            raise ValueError("a forward can't use the SSH server's port")
    for field in ("name", "port"):
        if len({entry[field] for entry in entries}) != len(entries):
            raise ValueError(f"two forwards have the same {field}")
    return [dict(entry) for entry in entries]


def clean_module(data, folder_name):
    if not isinstance(data, dict) or data.get("kind") != "honeypot":
        raise ValueError("not a honeypot module's manifest")
    if data.get("name") != folder_name:
        raise ValueError("its manifest names another module")
    guest = data.get("guest") if isinstance(data.get("guest"), dict) else {}
    default_name = guest.get("default_name", "")
    if not isinstance(default_name, str) or not GUEST_NAME.match(default_name):
        raise ValueError("its default name isn't a valid name")
    description = data.get("description", "")
    if not isinstance(description, str):
        raise ValueError("its description isn't text")
    forwards = clean_forwards(data.get("forwards"), data.get("ssh_port", 22))
    keep = data.get("logs_retention") if isinstance(data.get("logs_retention"), dict) else {}
    if not forwards and data.get("catch_all") is not True:
        raise ValueError("it has no way in: no forwards and no catch_all")
    return {
        "name": folder_name,
        "title": str(data.get("title") or folder_name)[:60],
        "description": " ".join(description.split())[:DESCRIPTION_MAX],
        "version": str(data.get("version") or "")[:30],
        "catch_all": data.get("catch_all") is True,
        "forwards": forwards,
        # How a new honeypot starts; no access unless the manifest says so.
        "internet": data.get("internet") is True,
        # The upload limits it suggests (the interface cap isn't its to set).
        "limits": limits.clean(data.get("limits")),
        "default_name": default_name,
        # For its storage need (T-075) and its details page (T-079): its
        # guest's resources, and its own retention (logs_retention), if set.
        "disk_gb": _whole(guest.get("disk_gb"), 1, 4096),
        "cores": _whole(guest.get("cores"), 1, 64),
        "memory": _whole(guest.get("memory"), 16, 262144),
        "logs_bytes": _whole(keep.get("bytes"), 16 * 2**20, 2**40),
        "logs_days": _whole(keep.get("days"), 1, 1825),
    }


def _whole(value, low, high):
    """A whole number from low to high, or None."""
    if type(value) is int and low <= value <= high:
        return value
    return None


# ------------------------------------------------------------ the register


def register(con):
    return {row["module"]: dict(row) for row in con.execute("SELECT * FROM honeypots")}


def _upsert(con, module, **fields):
    fields["updated"] = db.now()
    names = ", ".join(fields)
    marks = ", ".join("?" for _ in fields)
    updates = ", ".join(f"{k} = excluded.{k}" for k in fields)
    con.execute(
        f"INSERT INTO honeypots (module, {names}) VALUES (?, {marks})"  # noqa: S608 (fixed names)
        f" ON CONFLICT (module) DO UPDATE SET {updates}",
        (module, *fields.values()),
    )


def forget_uninstalled(con, module):
    """Drop a module's register row if it has no guest: what a failed install
    left (its error) doesn't belong to the module once it is removed or
    uploaded again."""
    with db.transaction(con):
        con.execute("DELETE FROM honeypots WHERE module = ? AND vmid IS NULL", (module,))


def module_of(con, params):
    """The module a job is about: given (create), or by its segment."""
    if params.get("module"):
        return params["module"]
    row = con.execute(
        "SELECT module FROM honeypots WHERE segment = ?", (params.get("segment"),)
    ).fetchone()
    return row["module"] if row else None


def record(con, job, ok, message, data, catch_all=False, suggested=(), applied=None):
    """Bring the register up to date after a honeypot job. suggested: the
    upload limits for a new honeypot (its saved settings', or its module's);
    applied: what a create or rebuild built its guest with (details.py)."""
    kind = job["kind"]
    if kind not in KINDS:
        return
    params = json.loads(job["params"])
    module = module_of(con, params)
    if module is None:
        return
    data = data if isinstance(data, dict) else {}
    with db.transaction(con):
        if not ok and kind in REBUILDS and data.get("vmid"):
            # Rebuilt, but not enabled again: the new guest, stopped, with the error.
            _upsert(
                con,
                module,
                vmid=data.get("vmid"),
                name=data.get("name"),
                segment=data.get("segment"),
                address=data.get("address"),
                version=data.get("module_version"),
                build=data.get("build"),
                logs=data.get("logs"),
                catch_all=0,
                settings=json.dumps(applied or {}),
                created=db.now(),
                last_error=str(message)[:1000],
                error_at=db.now(),
            )
        elif not ok:
            # A failed enable leaves "enabled" as it was: the start-up pass
            # tries again after the next restart.
            _upsert(con, module, last_error=str(message)[:1000], error_at=db.now())
        elif kind == "honeypot_create":
            _upsert(
                con,
                module,
                vmid=data.get("vmid"),
                name=data.get("name"),
                segment=data.get("segment"),
                address=data.get("address"),
                version=data.get("module_version"),
                build=data.get("build"),
                logs=data.get("logs"),
                enabled=0,
                catch_all=0,
                cap_mbit=data.get("cap"),
                limits=json.dumps(list(suggested)),
                settings=json.dumps(applied or {}),
                created=db.now(),
                last_error=None,
                error_at=None,
            )
        elif kind in REBUILDS:
            # A fresh guest on the same segment and logs; enabled again, or
            # left stopped, as before. Its upload limits and cap stay.
            on = data.get("state") == "exposed"
            _upsert(
                con,
                module,
                vmid=data.get("vmid"),
                name=data.get("name"),
                segment=data.get("segment"),
                address=data.get("address"),
                version=data.get("module_version"),
                build=data.get("build"),
                logs=data.get("logs"),
                enabled=int(on),
                catch_all=1 if catch_all and on else 0,
                cap_mbit=data.get("cap"),
                settings=json.dumps(applied or {}),
                created=db.now(),
                last_error=None,
                error_at=None,
            )
        elif kind == "honeypot_enable":
            holds = 1 if catch_all and data.get("forwards") else 0
            _upsert(con, module, enabled=1, catch_all=holds, last_error=None, error_at=None)
        elif kind == "honeypot_disable":
            _upsert(con, module, enabled=0, catch_all=0, last_error=None, error_at=None)
        elif kind == "honeypot_reset":
            # Enabled again, or left stopped, as it was before (the job's "after").
            on = data.get("state") == "exposed"
            holds = 1 if catch_all and on else 0
            _upsert(con, module, enabled=int(on), catch_all=holds, last_error=None, error_at=None)
        elif kind == "honeypot_internet":
            # The access itself is Proxmox's to keep (the guest's tag).
            _upsert(con, module, last_error=None, error_at=None)
        elif kind == "honeypot_cap":
            _upsert(con, module, cap_mbit=data.get("cap"), last_error=None, error_at=None)
        elif kind in ("honeypot_delete", "honeypot_purge"):
            con.execute("DELETE FROM honeypots WHERE module = ?", (module,))
    log.info("register: %s after %s (%s)", module, kind, "ok" if ok else "failed")


def start_enabled(con, boot_id=None):
    """Queue an enable for every enabled honeypot, once per boot.

    The job worker calls this when it starts. It also restarts when Stage 2
    updates the Midway, before Stage 2 has updated the core: so only the
    first start after a boot (boot_id, the kernel's) starts honeypots.
    Without a boot ID, every start does."""
    if boot_id:
        if db.get_setting(con, "startup_boot") == boot_id:
            return 0
        db.set_setting(con, "startup_boot", boot_id)
    queued = 0
    for row in register(con).values():
        if row["enabled"] and row["segment"] and not pending_for(con, row["module"]):
            jobs.enqueue(con, "honeypot_enable", STARTUP, {"segment": row["segment"]})
            queued += 1
    return queued


# ------------------------------------------------------------ jobs


def _pending_jobs(con):
    marks = ", ".join("?" for _ in BUSY_KINDS)
    return con.execute(
        "SELECT * FROM jobs WHERE state IN ('queued', 'running')"  # noqa: S608 (fixed names)
        f" AND kind IN ({marks}) ORDER BY id",
        BUSY_KINDS,
    ).fetchall()


def pending_for(con, module, segment=None):
    """The waiting or running job about this module (or segment), or None."""
    for job in _pending_jobs(con):
        params = json.loads(job["params"])
        if params.get("module") == module or (segment and params.get("segment") == segment):
            return job
        if module_of(con, params) == module:
            return job
    return None


# ------------------------------------------------------------ the rows


def _tags(guest):
    return [t.strip() for t in str(guest.get("tags", "")).split(";") if t.strip()]


def honeypot_guests(resources):
    """The honeypot guests in Proxmox's /cluster/resources list."""
    return [
        r
        for r in resources
        if r.get("type") in ("lxc", "qemu") and {"funhau5", "honeypot"} <= set(_tags(r))
    ]


def read_summary(root, folder):
    """The parser's summary for one log folder, or None.

    Only the folder's own name is used (checked), and only plain numbers
    are taken from the file (the parser writes it; what it counts came
    from honeypots)."""
    if not isinstance(folder, str) or not LOG_FOLDER.match(folder):
        return None
    path = Path(root) / folder / "db" / "summary.json"
    try:
        with path.open("rb") as f:
            raw = f.read(SUMMARY_MAX_BYTES + 1)
        if len(raw) > SUMMARY_MAX_BYTES:
            return None
        data = json.loads(raw)
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    out = {}
    for key in ("updated", "hits_24h", "sources_24h", "events", "last_event", "db_bytes"):
        value = data.get(key)
        if isinstance(value, (int, float)) and not isinstance(value, bool) and value >= 0:
            out[key] = value
    export = data.get("export")
    if isinstance(export, dict):
        out["export"] = {
            key: value
            for key in ("events", "failed", "files_trimmed", "bytes")
            if type(value := export.get(key)) is int and value >= 0
        }
    return out


def activity_text(summary, now=None, words=("hit", "source")):
    """The Activity column: hits and unique sources (words: what they are
    called, e.g. the resolver's lookups and honeypots)."""
    if not summary or "hits" not in summary:
        return None
    hits = int(summary["hits"])
    sources = int(summary.get("sources", 0))
    text = (
        f"{hits:,} {words[0]}{'s' if hits != 1 else ''}"
        f" · {sources:,} {words[1]}{'s' if sources != 1 else ''}"
    )
    now = db.now() if now is None else now
    if now - summary.get("updated", 0) > SUMMARY_STALE:
        text += " (not updated: is the parser running?)"
    return text


def rows(con, modules, guests, figures, activity=None):
    """One front page row per module. guests is None if Proxmox can't be read;
    figures(guest) gives a guest's state, CPU, RAM and uptime; activity(folder)
    the hits and sources in its logs (or None)."""
    reg = register(con)
    out = []
    for module in modules:
        name = module["name"]
        rec = reg.get(name)
        mine = [g for g in guests if name in _tags(g)] if guests is not None else None
        row = {
            "kind": "honeypot",
            "module": name,
            "name": (rec and rec["name"]) or module["default_name"] or module["title"],
            "default_name": module["default_name"],
            "uploaded": module["uploaded"],
            "catalogue": bool(module.get("catalogue")),
            "role": f"{module['title']} · v{module['version']}"
            + (" · catch-all" if module["catch_all"] else "")
            + (
                " · from the catalogue"
                if module.get("catalogue")
                else (" · uploaded" if module["uploaded"] else "")
            ),
            "state": "unknown",
            "cpu": None,
            "mem_used": None,
            "mem_total": None,
            "uptime": None,
            "ports": None,
            "activity": None,
            "reboot": None,
            "segment": rec["segment"] if rec else None,
            "installed": False,
            # Its entry is left, its guest isn't there any more.
            "gone": False,
            # Whether the register says enabled (a reset returns it to that).
            "enabled": bool(rec and rec["enabled"]),
            # Its internet access (None: not known), and whether the switch may change it.
            "internet": None,
            "internet_switch": False,
            "actions": [],
            "note": None,
            "todo": None,
            "error": rec["last_error"] if rec else None,
            "job": None,
        }
        if mine is None:
            row["note"] = "Proxmox can't be read."
        elif len(mine) > 1:
            row["state"] = "error"
            row["note"] = "More than one guest is tagged " + name + "; check them in Proxmox."
        elif not mine:
            if rec and rec["vmid"]:
                row["state"] = "error"
                row["note"] = f"Its guest ({rec['vmid']}) is gone from Proxmox."
                row["todo"] = "Delete it here to clean up what is left, then install it again."
                row["installed"] = row["gone"] = True
                row["actions"] = ["delete", "purge"]
            else:
                row["state"] = "not installed"
                row["actions"] = ["create", "purge"]
        else:
            guest = mine[0]
            segs = [t.upper() for t in _tags(guest) if SEGMENT_TAG.match(t)]
            row["segment"] = segs[0] if len(segs) == 1 else row["segment"]
            row["name"] = str(guest.get("name") or row["name"])
            row["installed"] = True
            row.update(figures(guest))
            row["internet"] = INTERNET_TAG in _tags(guest)
            row["internet_switch"] = len(segs) == 1
            exposed = EXPOSED_TAG in _tags(guest)
            running = row["state"] == "running"
            if running and exposed:
                row["state"] = "exposed"
                row["ports"] = _outside_ports(module, rec)
                if module["catch_all"]:
                    row["ports"].append("all TCP")
            if not rec or rec["vmid"] != guest.get("vmid"):
                row["state"] = "error"
                row["note"] = "Not in the Midway's register (made outside the Midway)."
                row["todo"] = "Delete it here, then install it again from the Midway."
                row["actions"] = ["disable", "delete"] if running or exposed else ["delete"]
            else:
                if running and exposed:
                    row["actions"] = ["disable", "reset", "rebuild", "delete", "purge"]
                elif running or exposed:
                    row["actions"] = ["enable", "disable", "reset", "rebuild", "delete", "purge"]
                else:
                    row["actions"] = ["enable", "reset", "rebuild", "delete", "purge"]
                if rec["enabled"] and not (running and exposed):
                    row["note"] = "Enabled, but not running and exposed."
                    row["todo"] = (
                        "Enable it again to start and expose it, or disable it to keep it off."
                    )
            if not row["segment"]:
                row["actions"] = []
                row["state"] = "error"
                row["note"] = "Its guest has no segment tag; check it in Proxmox."
        if rec and rec.get("logs") and activity is not None and row["installed"]:
            row["activity"] = activity_text(activity(rec["logs"]))
        if row["error"] and row["state"] not in ("unknown",):
            row["state"] = "error"
        job = pending_for(con, name, row["segment"])
        if job is not None:
            row["job"] = {"id": job["id"], "kind": job["kind"], "state": job["state"]}
            row["actions"] = []
            row["internet_switch"] = False
            if job["kind"] in ("honeypot_create", *REBUILDS):
                row["state"] = "building"
        out.append(row)
    return out


def applied(rec):
    """What a honeypot's guest was last built with ({} if not known)."""
    try:
        data = json.loads((rec or {}).get("settings") or "{}")
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def _outside_ports(module, rec):
    """Its forwards on WAN 2, as its guest was built (off ones left out)."""
    ports = applied(rec).get("ports")
    ports = ports if isinstance(ports, dict) else {}
    out = []
    for f in module["forwards"]:
        outside = ports.get(str(f["port"]), f["port"])
        if isinstance(outside, int) and outside:
            out.append(f"{outside}/{f['protocol']}")
    return out


def guest_of(guests, module):
    """The one Proxmox guest tagged with this module, or None."""
    if guests is None:
        return None
    mine = [g for g in guests if module in _tags(g)]
    return mine[0] if len(mine) == 1 else None


def slots_text(slots):
    if not slots:
        return None
    return f"{slots['used']} of {slots['total']} honeypot slots in use"
