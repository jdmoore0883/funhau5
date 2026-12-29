# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 jdmoore0883
"""Updates (T-083): the newest release on the install's channel, and installing it.

The job worker asks the runner (update_check) once a day, and the Setup page
on a button; the answer is kept in the settings table. Installing a newer
release is a job (update_apply): the runner fetches it, switches the
checkout and writes a setup queue of the sections its changes touch, which
the worker then runs like any other (setup.py). Never while setup has
sections still to run, and never to an older release (the runner checks).
The dev channel has no release tags (T-099): there the check compares the
checkout's commit with the dev branch's newest, and an update installs that
commit.
"""

import json
import logging
import re

from . import db, jobs

log = logging.getLogger(__name__)

CHECK_EVERY = 24 * 3600
# After a failed check (the network, GitHub), ask again sooner.
RETRY_EVERY = 3600
_KEY = "update_status"
TAG = re.compile(jobs.RELEASE_TAG)
COMMIT = re.compile(jobs.COMMIT)
_NOTES = re.compile(r"^(https://github\.com/[A-Za-z0-9._/-]{1,200})?$")
USER = "updates"


def load(con):
    """The last check's result, or None."""
    raw = db.get_setting(con, _KEY)
    try:
        value = json.loads(raw) if raw else None
    except ValueError:
        return None
    return value if isinstance(value, dict) else None


def _tag(value):
    return value if isinstance(value, str) and TAG.match(value) else ""


def _commit(value):
    return value if isinstance(value, str) and COMMIT.match(value) else ""


def target(status):
    """What the update button installs: the newer release, or on dev the newer commit."""
    if not status or not status.get("newer"):
        return ""
    return status.get("latest_commit") or status.get("latest") or ""


def save(con, ok, message, data):
    """Keep one check's result; a failed check keeps the last good answer."""
    before = load(con) or {}
    status = {
        "checked": db.now(),
        "ok": bool(ok),
        "message": str(message)[:300],
        "current": before.get("current", ""),
        "latest": before.get("latest", ""),
        "newer": before.get("newer", False),
        "notes": before.get("notes", ""),
        "channel": before.get("channel", ""),
        "commit": before.get("commit", ""),
        "latest_commit": before.get("latest_commit", ""),
    }
    if ok and isinstance(data, dict):
        notes = data.get("notes")
        latest, latest_commit = _tag(data.get("latest")), _commit(data.get("latest_commit"))
        status.update(
            current=_tag(data.get("current")),
            latest=latest,
            commit=_commit(data.get("commit")),
            latest_commit=latest_commit,
            newer=data.get("newer") is True and bool(latest or latest_commit),
            notes=notes if isinstance(notes, str) and _NOTES.match(notes) else "",
            channel=str(data.get("channel", ""))[:10],
        )
    db.set_setting(con, _KEY, json.dumps(status))


def applied(con, ok, message, data):
    """An update job has ended: the release it installed is the current one."""
    status = load(con) or {}
    to = data.get("to") if ok and isinstance(data, dict) else None
    if _commit(to):
        status.update(commit=to, newer=False)
    elif _tag(to):
        status.update(current=to)
        status["newer"] = bool(status.get("latest")) and status["latest"] != to
    status["applied"] = str(message)[:300]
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
        for event in backend.run_action("update_check", {}):
            if event.get("type") == "result":
                ok, message = event.get("ok") is True, str(event.get("message", ""))
                data = event.get("data")
    except Exception as e:  # a failed check must not stop the worker
        log.exception("the update check crashed")
        ok, message = False, f"The check failed: {e}"
    save(con, ok, message, data)


def pending(con):
    """True while an update check or install is waiting or running."""
    return bool(jobs.pending(con, "update_apply"))
