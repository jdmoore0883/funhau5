# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 jdmoore0883
"""The honeypot catalogue (T-084): honeypots to add, from the install's repo.

The job worker asks the runner once a day (catalogue_check); the front
page's "Select from catalogue" popup shows the last answer, with Check again.
Add queues catalogue_fetch: the runner adds the module's files the way an
upload is added, so it joins the honeypots list ready to install. Portspoof
is built in and never in the catalogue.
Update, on a newer version: the module's files alone if no honeypot is made
from it (catalogue_fetch again); else honeypot_update (T-108), which also
rebuilds the honeypot from them, its logs, settings and state kept.
"""

import json
import logging
import re

from . import db, jobs

log = logging.getLogger(__name__)

CHECK_EVERY = 24 * 3600
RETRY_EVERY = 3600
_KEY = "catalogue_status"
_NAME = re.compile(r"^honeypot_[a-z0-9_]{1,40}$")
_VERSION = re.compile(r"^(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})$")
_CORE = re.compile(r"^[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}(-(dev|alpha|beta)(\.[0-9]{1,6})?)?$")
MAX_MODULES = 200


def load(con):
    """The last check's result, or None."""
    raw = db.get_setting(con, _KEY)
    try:
        value = json.loads(raw) if raw else None
    except ValueError:
        return None
    return value if isinstance(value, dict) else None


def _plain(value, limit):
    return re.sub(r"[^ -~]", "?", str(value or ""))[:limit]


def _clean(modules):
    """The runner's modules, checked again; the ones that don't fit are left out."""
    out = []
    for m in modules if isinstance(modules, list) else []:
        if not isinstance(m, dict) or len(out) >= MAX_MODULES:
            continue
        name, version, core = m.get("name"), str(m.get("version", "")), str(m.get("core", ""))
        if not (isinstance(name, str) and _NAME.match(name) and _VERSION.match(version)):
            continue
        out.append(
            {
                "name": name,
                "title": _plain(m.get("title") or name, 60),
                "version": version,
                "core": core if _CORE.match(core) else "",
                "summary": _plain(m.get("summary"), 300),
                "installable": m.get("installable") is True,
            }
        )
    return out


def save(con, ok, message, data):
    """Keep one check's result; a failed check keeps the last good list."""
    before = load(con) or {}
    status = {
        "checked": db.now(),
        "ok": bool(ok),
        "message": _plain(message, 300),
        "modules": before.get("modules", []),
    }
    if ok and isinstance(data, dict):
        status["modules"] = _clean(data.get("modules"))
    db.set_setting(con, _KEY, json.dumps(status))


def due(con):
    """True when the last check is a day old (an hour after a failure), or there is none."""
    status = load(con)
    if status is None or not isinstance(status.get("checked"), (int, float)):
        return True
    wait = CHECK_EVERY if status.get("ok") else RETRY_EVERY
    return db.now() - status["checked"] >= wait


def check(con, backend):
    """The daily check, run by the job worker between jobs."""
    ok, message, data = False, "The check gave no result.", None
    try:
        for event in backend.run_action("catalogue_check", {}):
            if event.get("type") == "result":
                ok, message = event.get("ok") is True, str(event.get("message", ""))
                data = event.get("data")
    except Exception as e:  # a failed check must not stop the worker
        log.exception("the catalogue check crashed")
        ok, message = False, f"The check failed: {e}"
    save(con, ok, message, data)


def _version_key(text):
    found = _VERSION.match(str(text or ""))
    return tuple(int(x) for x in found.groups()) if found else None


def entries(con, modules, rows=()):
    """The popup's list: each catalogue module with what can be done with it.

    action: "add" (not here), "update" (a newer version), None (here, or it
    can't be installed: then why says so). honeypot: the row of the honeypot
    an update replaces, or None. page: the module whose page why links to, or
    None. busy: a job is at work on it. modules: the back end's list; rows: the front
    page's."""
    status = load(con) or {}
    here = {m["name"]: m for m in modules}
    installed = {r["module"]: r for r in rows if r.get("kind") == "honeypot" and r["installed"]}
    updating = {json.loads(j["params"])["module"] for j in jobs.waiting(con, "honeypot_update")}
    adding = {json.loads(j["params"]).get("module") for j in jobs.waiting(con, "catalogue_fetch")}
    out = []
    for entry in status.get("modules", []):
        item, mine = dict(entry), here.get(entry["name"])
        item["installed"] = mine["version"] if mine else ""
        item["action"], item["why"], item["honeypot"], item["page"] = None, "", None, None
        item["busy"] = entry["name"] in adding or entry["name"] in updating
        if entry["name"] in adding:
            item["why"] = "Adding…"
        elif entry["name"] in updating:
            item["why"] = "Updating…"
        elif mine is not None and not mine.get("uploaded"):
            item["why"] = "Built in"
        elif not entry["installable"]:
            item["why"] = f"Needs core {entry['core']} or newer"
        elif mine is None:
            item["action"] = "add"
        elif (_version_key(entry["version"]) or ()) > (_version_key(mine["version"]) or ()):
            _update(item, installed.get(entry["name"]))
        else:
            item["why"] = "Added"
        out.append(item)
    return out


def _update(item, row):
    """Offer the newer version, unless its honeypot can't be rebuilt now."""
    if row is not None and row.get("job"):
        item["why"], item["busy"] = f"{row['name']} is busy", True
    elif row is not None and row.get("gone"):
        # A failed update or rebuild leaves the entry without its guest.
        what = "The last build failed" if row.get("error") else "Its guest is gone"
        item["why"] = f"{what}: delete {row['name']}'s entry first"
        item["page"] = row["module"]
    elif row is not None and "rebuild" not in row["actions"]:
        item["why"], item["page"] = f"See {row['name']} first", row["module"]
    elif row is not None and row.get("rebuild_blocked"):
        item["why"] = row["rebuild_blocked"]
    else:
        item["action"], item["honeypot"] = "update", row


def offered(con, modules, rows, name):
    """The module's entry if it can be added or updated now, else None."""
    found = (e for e in entries(con, modules, rows) if e["name"] == name and e["action"])
    return next(found, None)
