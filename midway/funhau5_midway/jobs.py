# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 jdmoore0883
"""The job queue: a table in the central database.

The Midway adds jobs; the job worker (its own service) takes them one at a
time, runs them through the back end and records their progress. One job at
a time also means one firewall change at a time.
"""

import json
import logging
import re
import time

from . import db
from .backend import JOB_ACTIONS

log = logging.getLogger(__name__)

# What each kind of job may be given; the runner checks again. Fixed
# parameters, or a check for the caller's: {field: pattern for text, or a
# range for a whole number}.
JOB_PARAMS = {
    "firewall_status": {},
    "gatekeeper_status": {},
    # Built from the database when it runs (exports.apply_params), so a
    # waiting one always sends what the pages hold then.
    "exports_apply": {},
    # The newest release on the install's channel (updates.py, T-083).
    "update_check": {},
    # The honeypot catalogue's list (catalogue.py, T-084).
    "catalogue_check": {},
}
# A release tag (updates.py, T-083).
RELEASE_TAG = (
    r"^v(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})"
    r"(-(dev|alpha|beta)(\.([1-9][0-9]{0,5}))?)?$"
)
# A commit: what a dev install updates to (the dev channel has no tags, T-099).
COMMIT = r"^[0-9a-f]{40}$"
_SEGMENT = re.compile(r"^HP(0[1-9]|[1-9][0-9])$")
_FOLDER = re.compile(r"^(?:hp[0-9]{2}|dns)-[0-9]{1,12}$")
_DAYS = range(1, 1826)
_BYTES = range(16 * 2**20, 2**40 + 1)
_IPV4 = r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}"
_PORT_PAIR = r"[0-9]{1,5}:[0-9]{1,5}"
# A new honeypot, with its settings (details.py, T-079).
_CREATE = {
    "module": re.compile(r"^honeypot_[a-z0-9_]{1,40}$"),
    "name": re.compile(r"^([a-z][a-z0-9-]{0,62})?$"),
    "logs_days": _DAYS,
    "logs_bytes": _BYTES,
    # The log disk's new size in GiB, grown before the build (0: none; T-075).
    "logs_disk_gb": range(0, 65537),
    "cores": range(0, 65),
    "memory": range(0, 262145),
    "disk_gb": range(0, 4097),
    "internet": re.compile(r"^(on|off)$"),
    "ports": re.compile(rf"^({_PORT_PAIR}(?:,{_PORT_PAIR}){{0,19}})?$"),
    # The interface cap (-1: the core's default).
    "cap": range(-1, 10001),
    # A kept log folder of the module to carry on in ("": a new one).
    "logs_folder": re.compile(r"^(hp[0-9]{2}-[0-9]{1,12})?$"),
}
JOB_CHECKS = {
    "firewall_wan": {
        "wan": re.compile(r"^wan[12]$"),
        "mode": re.compile(r"^(dhcp|static)$"),
        "address": re.compile(rf"^({_IPV4}/[0-9]{{1,2}})?$"),
        "gateway": re.compile(rf"^({_IPV4})?$"),
    },
    # A WAN's MAC (wanmac.py, T-076).
    "wan_mac": {
        "wan": re.compile(r"^wan[12]$"),
        "mac": re.compile(r"^[0-9A-F]{2}(?::[0-9A-F]{2}){5}$"),
    },
    "honeypot_create": _CREATE,
    "honeypot_rebuild": {
        **_CREATE,
        "segment": _SEGMENT,
        "after": re.compile(r"^(enable|stop)$"),
    },
    # A rebuild onto the catalogue's version of its module (T-108).
    "honeypot_update": {
        **_CREATE,
        "segment": _SEGMENT,
        "after": re.compile(r"^(enable|stop)$"),
    },
    "honeypot_purge": {
        "module": re.compile(r"^honeypot_[a-z0-9_]{1,40}$"),
        "segment": re.compile(r"^(HP(0[1-9]|[1-9][0-9]))?$"),
    },
    "honeypot_enable": {"segment": _SEGMENT},
    "honeypot_disable": {"segment": _SEGMENT},
    "honeypot_reset": {"segment": _SEGMENT, "after": re.compile(r"^(enable|stop)$")},
    "honeypot_internet": {"segment": _SEGMENT, "internet": re.compile(r"^(on|off)$")},
    "honeypot_cap": {"segment": _SEGMENT, "mbit": range(0, 10001)},
    "honeypot_delete": {"segment": _SEGMENT, "logs": re.compile(r"^(keep|delete)$")},
    "logs_delete": {"folder": _FOLDER},
    "logs_retention": {
        "folder": _FOLDER,
        "days": _DAYS,
        "bytes": _BYTES,
        # As honeypot_create's: grown before the change (0: none; T-113).
        "logs_disk_gb": range(0, 65537),
    },
    "module_add": {"upload": re.compile(r"^[0-9a-f]{32}\.(tgz|zip|7z)$")},
    "module_remove": {"module": re.compile(r"^honeypot_[a-z0-9_]{1,40}$")},
    "resolver_upstream": {"servers": re.compile(rf"^({_IPV4}(?:,{_IPV4}){{0,3}})?$")},
    "gatekeeper_dns": {"servers": re.compile(rf"^({_IPV4}(?:,{_IPV4}){{0,2}})?$")},
    "exports_test": {"server": range(1, 1000)},
    # One of setup's sections (T-083, setup.py).
    "setup_section": {
        "section": re.compile(r"^(base|midway|tools|firewall|resolver|logs|exports|desktop)$"),
        "resume": re.compile(r"^(yes|no)$"),
        # A queue holds up to the eight sections and the opening act.
        "position": range(1, 10),
        "total": range(1, 10),
    },
    # Install a newer release, or on dev a newer commit (updates.py); the
    # runner checks it is newer.
    "update_apply": {"to": re.compile(f"{RELEASE_TAG}|{COMMIT}")},
    # One module from the catalogue, added ready to install.
    "catalogue_fetch": {"module": re.compile(r"^honeypot_[a-z0-9_]{1,40}$")},
}
# Kinds that only need to wait once: asking again while one is waiting gives
# the waiting job back.
ONCE = (
    "firewall_status",
    "gatekeeper_status",
    "exports_apply",
    "update_check",
    "update_apply",
    "catalogue_check",
)
# Keep this many finished jobs.
KEEP_FINISHED = 200
# Where a failure's full story is, on the main server.
MORE_LOGS = "/var/log/funhau5/runner.log and /var/log/funhau5/core.log"


def _params(kind, params):
    if kind in JOB_PARAMS:
        if params:
            raise ValueError(f"{kind} takes no parameters")
        return JOB_PARAMS[kind]
    checks = JOB_CHECKS[kind]
    if not isinstance(params, dict) or set(params) != set(checks):
        raise ValueError(f"{kind} needs exactly: {', '.join(sorted(checks))}")
    for field, check in checks.items():
        value = params[field]
        if isinstance(check, range):
            ok = type(value) is int and value in check
        else:
            ok = isinstance(value, str) and check.match(value) is not None
        if not ok:
            raise ValueError(f"{kind}: {field} is not valid")
    return dict(params)


def enqueue(con, kind, user, params=None):
    if kind not in JOB_ACTIONS or (kind not in JOB_PARAMS and kind not in JOB_CHECKS):
        raise ValueError(f"Unknown job: {kind}")
    params = _params(kind, params)
    if kind in ONCE:
        row = con.execute(
            "SELECT id FROM jobs WHERE kind = ? AND state = 'queued' ORDER BY id LIMIT 1", (kind,)
        ).fetchone()
        if row is not None:
            return row["id"]
    cur = con.execute(
        "INSERT INTO jobs (kind, params, state, requested_by, created)"
        " VALUES (?, ?, 'queued', ?, ?)",
        (kind, json.dumps(params), user, db.now()),
    )
    log.info("job %s queued: %s by %s", cur.lastrowid, kind, user)
    return cur.lastrowid


def get(con, job_id):
    return con.execute("SELECT * FROM jobs WHERE id = ?", (job_id,)).fetchone()


def events(con, job_id):
    return con.execute(
        "SELECT * FROM job_events WHERE job_id = ? ORDER BY id", (job_id,)
    ).fetchall()


def recent(con, limit=50, offset=0):
    return con.execute(
        "SELECT * FROM jobs ORDER BY id DESC LIMIT ? OFFSET ?", (limit, offset)
    ).fetchall()


def count(con):
    return con.execute("SELECT COUNT(*) FROM jobs").fetchone()[0]


def active(con):
    """The running job, else the oldest queued one, else None."""
    return con.execute(
        "SELECT * FROM jobs WHERE state IN ('running', 'queued')"
        " ORDER BY state = 'running' DESC, id LIMIT 1"
    ).fetchone()


def pending(con, kind):
    """True if a job of this kind is waiting or running."""
    row = con.execute(
        "SELECT 1 FROM jobs WHERE kind = ? AND state IN ('queued', 'running') LIMIT 1", (kind,)
    ).fetchone()
    return row is not None


def waiting(con, kind):
    """The jobs of this kind waiting or running, oldest first."""
    return con.execute(
        "SELECT * FROM jobs WHERE kind = ? AND state IN ('queued', 'running') ORDER BY id",
        (kind,),
    ).fetchall()


def done_part(job):
    """How much of a running job is done, from 0 to 1: its finished steps, so
    the one at work doesn't count. None if it can't tell (no steps, or one)."""
    if job["state"] != "running" or not job["steps"] or job["steps"] < 2:
        return None
    return min(max((job["step"] or 0) - 1, 0) / job["steps"], 1)


def queued_count(con):
    return con.execute("SELECT COUNT(*) FROM jobs WHERE state = 'queued'").fetchone()[0]


# ------------------------------------------------------------ the worker's side


def fail_orphans(con):
    """Jobs left running by a worker that stopped can't be resumed: fail them."""
    with db.transaction(con):
        rows = con.execute("SELECT * FROM jobs WHERE state = 'running'").fetchall()
        for row in rows:
            message = "The job worker stopped while this job was running."
            _notes(con, row, message)
            _finish(con, row["id"], False, message)
    return len(rows)


def claim_next(con):
    with db.transaction(con):
        row = con.execute(
            "SELECT * FROM jobs WHERE state = 'queued' ORDER BY id LIMIT 1"
        ).fetchone()
        if row is None:
            return None
        con.execute(
            "UPDATE jobs SET state = 'running', started = ?, message = 'Starting' WHERE id = ?",
            (db.now(), row["id"]),
        )
    return get(con, row["id"])


def run(con, backend, job):
    """Run one claimed job to the end and record what happened.

    Returns (ok, message, data): data is the result's own data, if it gave any.
    """
    log.info("job %s started: %s", job["id"], job["kind"])
    ok, message, data = False, "The job ended without a result.", None
    try:
        params = json.loads(job["params"])
        if job["kind"] == "exports_apply":
            from . import exports  # exports needs honeypots, which needs jobs

            params = exports.apply_params(con, backend.logs_root(), backend.node_name())
        for event in backend.run_action(job["kind"], params):
            kind = event.get("type")
            text = str(event.get("message", ""))[:2000]
            if kind == "progress":
                con.execute(
                    "UPDATE jobs SET step = ?, steps = ?, message = ?, step_started = ?,"
                    " task = NULL WHERE id = ?",
                    (
                        _int(event.get("step")),
                        _int(event.get("steps")),
                        text,
                        _since(event.get("at")),
                        job["id"],
                    ),
                )
                _event(con, job["id"], "progress", text)
            elif kind == "task":
                con.execute("UPDATE jobs SET task = ? WHERE id = ?", (text[:200], job["id"]))
            elif kind in ("log", "error"):
                _event(con, job["id"], kind, text)
            elif kind == "result":
                ok, message, data = event.get("ok") is True, text, event.get("data")
                break
    except Exception as e:  # a broken job must not stop the worker
        log.exception("job %s crashed", job["id"])
        ok, message = False, f"The job failed: {e}"
        _event(con, job["id"], "error", f"job worker: {type(e).__name__}: {e}"[:2000])
    with db.transaction(con):
        if not ok:
            _notes(con, get(con, job["id"]), message)
        _finish(con, job["id"], ok, message)
    log.info("job %s %s: %s", job["id"], "done" if ok else "failed", message)
    return ok, message, data


def prune(con):
    con.execute(
        "DELETE FROM jobs WHERE state IN ('done', 'failed') AND id NOT IN"
        " (SELECT id FROM jobs WHERE state IN ('done', 'failed') ORDER BY id DESC LIMIT ?)",
        (KEEP_FINISHED,),
    )


def _notes(con, job, message):
    """A failed job's notes, in its log: what failed, where, and where to look."""
    params = json.loads(job["params"] or "{}")
    at = "before its first step"
    if job["step"]:
        at = f"at step {job['step']}" + (f" of {job['steps']}" if job["steps"] else "")
        if job["message"]:
            at += f" ({job['message']})"
    notes = [
        f"Failed {at}: {message}",
        "Asked with: " + (", ".join(f"{k}={v}" for k, v in sorted(params.items())) or "nothing"),
    ]
    has_detail = con.execute(
        "SELECT 1 FROM job_events WHERE job_id = ? AND type = 'error' LIMIT 1", (job["id"],)
    ).fetchone()
    if not has_detail:
        notes.append("No error details came back with it.")
    notes.append(f"More on the main server, in {MORE_LOGS}.")
    for note in notes:
        _event(con, job["id"], "note", note[:2000])


def text_log(job, rows):
    """One job and its events as a plain text log, for download."""

    def at(timestamp):
        if timestamp is None:
            return "-"
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(timestamp))

    params = json.loads(job["params"] or "{}")
    lines = [
        f"Funhau5 job #{job['id']}: {job['kind']}",
        f"State:     {job['state']}",
        f"Message:   {job['message'] or ''}",
        "Asked with: " + (", ".join(f"{k}={v}" for k, v in sorted(params.items())) or "nothing"),
        f"Asked for: {at(job['created'])} by {job['requested_by']}",
        f"Started:   {at(job['started'])}",
        f"Finished:  {at(job['finished'])}",
        "",
        "Events (UTC):",
    ]
    lines += [f"{at(e['at'])} {e['type'].upper():8} {e['message']}" for e in rows]
    if not rows:
        lines.append("None yet.")
    return "\n".join(lines) + "\n"


def _finish(con, job_id, ok, message):
    con.execute(
        "UPDATE jobs SET state = ?, finished = ?, message = ?, result = ? WHERE id = ?",
        ("done" if ok else "failed", db.now(), message, json.dumps({"ok": ok}), job_id),
    )
    _event(con, job_id, "result", message)


def _event(con, job_id, kind, message):
    con.execute(
        "INSERT INTO job_events (job_id, at, type, message) VALUES (?, ?, ?, ?)",
        (job_id, db.now(), kind, message),
    )


def _since(value):
    """When a step started: as the runner says, never later than now."""
    now = db.now()
    return min(value, now) if type(value) in (int, float) and value > 0 else now


def _int(value):
    return value if isinstance(value, int) and 0 <= value <= 10_000 else None
