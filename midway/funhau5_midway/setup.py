# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 jdmoore0883
"""The install's setup queue (T-083): setup's sections, run as jobs.

bootstrap.sh (in the checkout's setup/ folder) installs the Midway with the
base and midway sections, then writes the rest to SETUP_DIR/queue.json:
{"id": TEXT, "sections": [...]}. The job worker imports a queue it hasn't
seen (a new id) into the setup table and runs one section at a time, in
order, as setup_section jobs.

A failure the runner calls transient (the network or a far end didn't
answer) is tried again after 1, 2, 5, 10 and 15 minutes; any other failure,
or a sixth, stops the queue until Retry. A section left running by a worker
that stopped (the midway section restarts the worker) is picked up again:
the runner follows the run still going, or gives the result of one that
ended meanwhile.

The last step of a full queue, portspoof (the opening act, opening.py), is
not a section of setup.sh: the job worker takes it itself, with the honeypot
jobs, through the mark_ helpers below.
"""

import json
import logging
import os
import re

from . import db, jobs

log = logging.getLogger(__name__)

SECTIONS = (
    "base",
    "midway",
    "tools",
    "firewall",
    "logs",
    "resolver",
    "exports",
    "desktop",
    "portspoof",
)
NAMES = {
    "base": "Base: the Midway's packages and the certificate",
    "midway": "The Midway",
    "tools": "Tools and system updates",
    "firewall": "Gatekeeper and firewall",
    "logs": "Log disk, stream and parser",
    "resolver": "DNS resolver for the honeypots",
    "exports": "Log exports (Bigtop)",
    "desktop": "Desktop over RDP, with Firefox",
    "portspoof": "The opening act: Portspoof, built and started",
}
# Seconds before each try again after a transient failure.
RETRY_DELAYS = (60, 120, 300, 600, 900)
QUEUE_FILE = "queue.json"
MAX_QUEUE_FILE = 4096
_ID = re.compile(r"^[A-Za-z0-9._:+-]{1,100}$")
_SETTING = "setup_queue_id"
USER = "setup"


def queue_path(settings):
    return os.path.join(settings["SETUP_DIR"], QUEUE_FILE)


def read_queue(path):
    """The queue file's (id, sections), or None if there is none or it's not valid."""
    try:
        with open(path, encoding="utf-8") as f:
            raw = f.read(MAX_QUEUE_FILE + 1)
    except FileNotFoundError:
        return None
    except OSError as e:
        log.warning("the setup queue can't be read: %s", e)
        return None
    try:
        value = json.loads(raw) if len(raw) <= MAX_QUEUE_FILE else None
        queue_id, sections = value["id"], value["sections"]
    except (ValueError, TypeError, KeyError):
        log.warning("the setup queue %s is not valid", path)
        return None
    if (
        not isinstance(queue_id, str)
        or not _ID.match(queue_id)
        or not isinstance(sections, list)
        or not sections
        or len(set(sections)) != len(sections)
        or any(s not in SECTIONS for s in sections)
    ):
        log.warning("the setup queue %s is not valid", path)
        return None
    return queue_id, sorted(sections, key=SECTIONS.index)


def import_queue(con, path):
    """Take in a queue file not seen before. True if it was taken in."""
    queue = read_queue(path)
    if queue is None:
        return False
    queue_id, sections = queue
    if db.get_setting(con, _SETTING) == queue_id:
        return False
    now = db.now()
    with db.transaction(con):
        con.execute("DELETE FROM setup")
        for position, section in enumerate(sections, 1):
            con.execute(
                "INSERT INTO setup (section, position, state, next_try, message, updated)"
                " VALUES (?, ?, 'waiting', ?, 'Waiting for its turn', ?)",
                (section, position, now, now),
            )
        db.set_setting(con, _SETTING, queue_id)
    log.info("setup queue %s taken in: %s", queue_id, ", ".join(sections))
    return True


class Watcher:
    """Takes in a new queue file when its time stamp changes (cheap to ask often)."""

    def __init__(self, path):
        self.path = path
        self._seen = None

    def poll(self, con):
        try:
            stamp = os.stat(self.path).st_mtime_ns
        except OSError:
            return False
        if stamp == self._seen:
            return False
        self._seen = stamp
        return import_queue(con, self.path)


def steps(con):
    return con.execute("SELECT * FROM setup ORDER BY position").fetchall()


def summary(con):
    """None if there is no queue; else what the pages show about it."""
    rows = steps(con)
    if not rows:
        return None
    current = next((r for r in rows if r["state"] != "done"), None)
    done = sum(r["state"] == "done" for r in rows)
    return {
        "total": len(rows),
        "done": done,
        # The bar's length: the sections done, and the part done of the one at work.
        "value": round(done + _part(con, current), 3),
        "current": current,
        "name": NAMES.get(current["section"], current["section"]) if current else None,
        "failed": current is not None and current["state"] == "failed",
        "complete": current is None,
        "now": db.now(),
    }


def _part(con, row):
    """How much of the section at work is done, from 0 to 1 (its job's stages)."""
    if row is None or row["state"] != "running" or row["job_id"] is None:
        return 0
    job = jobs.get(con, row["job_id"])
    if job is None or job["kind"] != "setup_section":
        return 0
    return jobs.done_part(job) or 0


def busy(con):
    """True while a queue has sections still to set up."""
    row = con.execute("SELECT 1 FROM setup WHERE state != 'done' LIMIT 1").fetchone()
    return row is not None


def waiting_for(con, *sections):
    """True while the queue still has any of these sections to set up."""
    return any(r["section"] in sections and r["state"] != "done" for r in steps(con))


def resume_orphans(con):
    """Sections left running by a worker that stopped: pick them up again."""
    with db.transaction(con):
        cur = con.execute(
            "UPDATE setup SET state = 'waiting', resume = 1, next_try = ?,"
            " message = 'Picking it up again after the job worker restarted', updated = ?"
            " WHERE state = 'running'",
            (db.now(), db.now()),
        )
    return cur.rowcount


def due(con):
    """The section to start now, or None."""
    if jobs.pending(con, "setup_section"):
        return None
    row = con.execute(
        "SELECT * FROM setup WHERE state != 'done' ORDER BY position LIMIT 1"
    ).fetchone()
    if row is None or row["state"] != "waiting":
        return None
    if row["next_try"] is not None and row["next_try"] > db.now():
        return None
    return row


def start(con, row):
    """Queue the job for one section."""
    # setup.sh's sections only: the runner marks the VM's Notes "set up" after
    # the last of them (the opening act that may follow is the Midway's).
    total = con.execute("SELECT COUNT(*) FROM setup WHERE section != 'portspoof'").fetchone()[0]
    params = {
        "section": row["section"],
        "resume": "yes" if row["resume"] else "no",
        "position": row["position"],
        "total": total,
    }
    job_id = jobs.enqueue(con, "setup_section", USER, params)
    con.execute(
        "UPDATE setup SET state = 'running', resume = 0, job_id = ?, message = ?, updated = ?"
        " WHERE section = ?",
        (
            job_id,
            "Running" if not row["resume"] else "Picking it up again",
            db.now(),
            row["section"],
        ),
    )
    return job_id


def record(con, job, ok, message, data):
    """A section's job has ended: done, tried again later, or stopped."""
    try:
        section = json.loads(job["params"])["section"]
    except (ValueError, KeyError, TypeError):
        return
    row = con.execute("SELECT * FROM setup WHERE section = ?", (section,)).fetchone()
    if row is None or row["job_id"] != job["id"]:
        return  # an old queue's job, or a section run by hand
    if ok:
        mark_done(con, section, message)
    else:
        mark_failed(con, section, message, data)


def mark_done(con, section, message):
    con.execute(
        "UPDATE setup SET state = 'done', next_try = NULL, message = ?, updated = ?"
        " WHERE section = ?",
        (message, db.now(), section),
    )


def mark_running(con, section, job_id, message):
    con.execute(
        "UPDATE setup SET state = 'running', resume = 0, job_id = ?, message = ?, updated = ?"
        " WHERE section = ?",
        (job_id, message, db.now(), section),
    )


def mark_waiting(con, section, message, delay=0):
    """Its turn again after delay seconds (not a failure: no try counted)."""
    now = db.now()
    con.execute(
        "UPDATE setup SET state = 'waiting', resume = 0, next_try = ?, message = ?, updated = ?"
        " WHERE section = ?",
        (now + delay, message, now, section),
    )


def mark_failed(con, section, message, data):
    """A failed try: a transient one (data's "transient") is tried again
    after RETRY_DELAYS; any other, or one too many, stops the queue."""
    row = con.execute("SELECT * FROM setup WHERE section = ?", (section,)).fetchone()
    if row is None:
        return
    now = db.now()
    attempts = row["attempts"] + 1
    transient = isinstance(data, dict) and data.get("transient") is True
    if transient and attempts <= len(RETRY_DELAYS):
        delay = RETRY_DELAYS[attempts - 1]
        con.execute(
            "UPDATE setup SET state = 'waiting', attempts = ?, next_try = ?, message = ?,"
            " updated = ? WHERE section = ?",
            (
                attempts,
                now + delay,
                f"{message} Trying again in {delay // 60} min (try {attempts + 1}"
                f" of {len(RETRY_DELAYS) + 1}).",
                now,
                section,
            ),
        )
        return
    why = "" if not transient else f" Tried {attempts} times."
    con.execute(
        "UPDATE setup SET state = 'failed', attempts = ?, next_try = NULL, message = ?,"
        " updated = ? WHERE section = ?",
        (attempts, f"{message}{why}", now, section),
    )


def retry(con):
    """Try a stopped section again. True if there was one."""
    cur = con.execute(
        "UPDATE setup SET state = 'waiting', attempts = 0, next_try = ?, resume = 0,"
        " message = 'Asked to try again', updated = ? WHERE state = 'failed'",
        (db.now(), db.now()),
    )
    return cur.rowcount > 0
