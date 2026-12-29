# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 jdmoore0883
"""A module's settings from its honeypot's details page (T-079).

What the operator may change before Install, saved per module and kept
through deletes and rebuilds until a purge: its name in Proxmox, cores,
memory, disk size, log retention, internet access, upload limits and its
forwards' ports on WAN 2 (each one's outside port, or off). What isn't saved
is the module's own (its manifest), or the default retention for new
honeypots (the Settings page).

Once it is installed, retention, internet access and upload limits change at
once on its page, as before; name, cores, memory, disk size and ports apply
at its next Rebuild (decided 2026-12-22). The register keeps what its guest
was last built with (applied), so the page can say what is waiting.
"""

import contextlib
import json
import re

from . import db, limits, retention

NAME = re.compile(r"^[a-z][a-z0-9-]{0,62}$")
CORES = range(1, 65)
MEMORY_MB = range(64, 262145)
DISK_GB = range(1, 4097)
PORTS = range(1, 65536)
# Applied at a rebuild (not at once), and what a rebuild is built with.
REBUILD_FIELDS = ("name", "cores", "memory", "disk_gb", "ports")
FIELD_WORDS = {
    "name": "name",
    "cores": "cores",
    "memory": "memory",
    "disk_gb": "disk size",
    "ports": "ports",
}


def defaults(module, keep):
    """A module's own settings. keep: the default retention ({"days", "bytes"})."""
    return {
        "name": module.get("default_name") or "",
        "cores": module.get("cores") or 1,
        "memory": module.get("memory") or 256,
        "disk_gb": module.get("disk_gb") or 2,
        "logs_days": module.get("logs_days") or keep["days"],
        "logs_bytes": module.get("logs_bytes") or keep["bytes"],
        "internet": bool(module.get("internet")),
        "ports": {f["port"]: f["port"] for f in module.get("forwards") or []},
        "limits": list(module.get("limits") or []),
    }


def saved(con, name):
    """What was saved for a module (only what was saved; {} if nothing)."""
    row = con.execute("SELECT settings FROM module_settings WHERE module = ?", (name,)).fetchone()
    if row is None:
        return {}
    try:
        data = json.loads(row["settings"])
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def load(con, module, keep):
    """A module's settings: what was saved, over its own. Anything saved
    that no longer fits the module (e.g. a forward it dropped) is left out."""
    out = defaults(module, keep)
    return merge(out, saved(con, module["name"]), module)


def merge(base, given, module):
    out = dict(base, ports=dict(base["ports"]), limits=list(base["limits"]))
    checks = {
        "name": lambda v: isinstance(v, str) and NAME.match(v),
        "cores": lambda v: type(v) is int and v in CORES,
        "memory": lambda v: type(v) is int and v in MEMORY_MB,
        "disk_gb": lambda v: type(v) is int and v in DISK_GB and v >= (module.get("disk_gb") or 1),
        "logs_days": lambda v: type(v) is int and v in retention.DAYS,
        "logs_bytes": lambda v: type(v) is int and v // 2**20 in retention.MIB,
        "internet": lambda v: isinstance(v, bool),
    }
    for field, ok in checks.items():
        if field in given and ok(given[field]):
            out[field] = given[field]
    ports = given.get("ports")
    if isinstance(ports, dict):
        for key, outside in ports.items():
            port = int(key) if str(key).isdigit() else None
            if port in out["ports"] and type(outside) is int and (outside == 0 or outside in PORTS):
                out["ports"][port] = outside
    if "limits" in given:
        with contextlib.suppress(ValueError):
            out["limits"] = limits.clean(given["limits"])
    return out


def save(con, name, values):
    """Save a module's settings (all of them, as the page shows them)."""
    data = dict(values)
    data["ports"] = {str(k): v for k, v in (values.get("ports") or {}).items()}
    con.execute(
        "INSERT INTO module_settings (module, settings, updated) VALUES (?, ?, ?)"
        " ON CONFLICT (module) DO UPDATE SET settings = excluded.settings,"
        " updated = excluded.updated",
        (name, json.dumps(data), db.now()),
    )


def update(con, module, keep, **fields):
    """Change some of a module's settings, the others as they are."""
    values = load(con, module, keep)
    values.update(fields)
    save(con, module["name"], values)


def forget(con, name):
    """Back to the module's own (a purge)."""
    con.execute("DELETE FROM module_settings WHERE module = ?", (name,))


def ports_text(ports):
    """The ports as a job passes them: "23:2323,80:0" (guest's : WAN 2's)."""
    return ",".join(f"{port}:{outside}" for port, outside in sorted(ports.items()))


def outside_ports(module, ports):
    """A module's forwards as they will be on WAN 2: "2323/tcp" each, the
    ones turned off left out."""
    out = []
    for f in module.get("forwards") or []:
        outside = ports.get(f["port"], f["port"])
        if outside:
            out.append(f"{outside}/{f['protocol']}")
    return out


def job_params(values, module, cap=-1, logs_folder=""):
    """What honeypot_create (and _rebuild) are given, but for the log disk's
    growth: the settings, the cap (-1: the core's default) and a kept log
    folder to carry on in."""
    return {
        "module": module["name"],
        "name": "" if values["name"] == module.get("default_name") else values["name"],
        "logs_days": values["logs_days"],
        "logs_bytes": values["logs_bytes"],
        "cores": values["cores"],
        "memory": values["memory"],
        "disk_gb": values["disk_gb"],
        "internet": "on" if values["internet"] else "off",
        "ports": ports_text(values["ports"]),
        "cap": cap,
        "logs_folder": logs_folder,
    }


def applied_of(params, module):
    """What a create or rebuild job built the guest with (for the register)."""
    ports = {}
    for pair in (params.get("ports") or "").split(","):
        if ":" in pair:
            port, outside = pair.split(":")
            ports[str(int(port))] = int(outside)
    return {
        "name": params.get("name") or module.get("default_name") or "",
        "cores": params.get("cores"),
        "memory": params.get("memory"),
        "disk_gb": params.get("disk_gb"),
        "ports": ports,
    }


def waiting(values, applied):
    """The settings that apply at the next rebuild: the words for those
    that differ from what its guest was built with ([] if none, or if that
    isn't known)."""
    if not isinstance(applied, dict) or not applied:
        return []
    out = []
    for field in REBUILD_FIELDS:
        now = values[field]
        then = applied.get(field)
        if field == "ports":
            now = {str(k): v for k, v in now.items()}
            then = then if isinstance(then, dict) else {}
            # A honeypot built before T-079 has the module's ports.
            then = {k: then.get(k, int(k)) for k in now}
        if then is not None and now != then:
            out.append(FIELD_WORDS[field])
    return out


def _int(text, allowed):
    text = str(text or "").strip()
    if not re.fullmatch(r"[0-9]{1,9}", text) or int(text) not in allowed:
        return None
    return int(text)


def clean_form(form, module, current, installed):
    """The details form: (values, errors). current: the settings as they are
    (what the form doesn't hold stays). Before Install it holds everything;
    once installed, only what applies at the next rebuild."""
    values = dict(current)
    values["ports"] = dict(current["ports"])
    errors = []
    name = str(form.get("name", "")).strip().lower()
    if not NAME.match(name):
        errors.append(
            "The name must start with a letter and use only lower case a-z, 0-9 and -"
            " (no capital letters), up to 63."
        )
    values["name"] = name
    for field, allowed, what in (
        ("cores", CORES, f"Cores must be a whole number from 1 to {CORES.stop - 1}."),
        (
            "memory",
            MEMORY_MB,
            f"Memory must be from {MEMORY_MB.start} to {MEMORY_MB.stop - 1:,} MB.",
        ),
    ):
        number = _int(form.get(field), allowed)
        if number is None:
            errors.append(what)
        values[field] = number
    low = module.get("disk_gb") or 1
    disk = _int(form.get("disk_gb"), range(low, DISK_GB.stop))
    if disk is None:
        errors.append(f"The disk must be from {low} GB (the module's) to {DISK_GB.stop - 1:,} GB.")
    values["disk_gb"] = disk
    taken = {}
    for f in module.get("forwards") or []:
        port = f["port"]
        if not form.get(f"on_{port}"):
            values["ports"][port] = 0
            continue
        outside = _int(form.get(f"port_{port}"), PORTS)
        if outside is None:
            errors.append(f"{f['name']}: its port on WAN 2 must be from 1 to 65535.")
            continue
        if outside in taken:
            errors.append(f"{f['name']} and {taken[outside]} can't both use port {outside}.")
        taken[outside] = f["name"]
        values["ports"][port] = outside
    if not installed:
        keep, more = retention.clean(form)
        errors += more
        if keep:
            values["logs_days"], values["logs_bytes"] = keep["days"], keep["bytes"]
        values["internet"] = form.get("internet") == "on"
    return values, errors
