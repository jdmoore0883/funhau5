# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 jdmoore0883
"""The opening act: setup's last step, Portspoof built and started.

Every full setup run ends with it (bootstrap.sh's queue, an update that sets
everything up again, funhau5-setup --all), so WAN 2 takes traffic as soon as
setup is done. It is a step of the setup queue (setup.py), but not one of
setup.sh's sections: the job worker takes it itself, with the same jobs the
honeypot's buttons queue.

The job worker can't read the Midway's read-only Proxmox token, so each turn
reads Proxmox through the root runner (the back end's with_runner_facts),
then looks at Portspoof's front page row: not installed, it queues
honeypot_create with its saved settings (as Install does, storage check
included); installed but not exposed, honeypot_enable; running and exposed,
the step is done. A job that ends well brings the next turn; one that fails
is tried again like a section (setup.py).
"""

import logging

from . import db, details, honeypots, jobs, logfolders, retention, setup, storage

log = logging.getLogger("funhau5.opening")

SECTION = "portspoof"
MODULE = "honeypot_portspoof"
USER = "setup (the opening act)"
# While another job about Portspoof waits or runs: look again after this.
WAIT_SECONDS = 30
_LAST = "opening_last_job"


def start(con, backend, row):
    """One turn of the step: queue the job it needs, or finish it."""
    try:
        decision = _decide(con, backend)
    except Exception as e:  # Proxmox or the modules couldn't be read
        log.exception("the opening act couldn't look at Portspoof")
        setup.mark_failed(
            con, SECTION, f"Portspoof's state couldn't be read ({e}).", {"transient": True}
        )
        return None
    what, value = decision
    if what == "retry":
        setup.mark_failed(con, SECTION, value, {"transient": True})
        return None
    if what == "done":
        db.set_setting(con, _LAST, "")
        setup.mark_done(con, SECTION, value)
        log.info("the opening act is done: %s", value)
        return None
    if what == "wait":
        setup.mark_waiting(con, SECTION, value, WAIT_SECONDS)
        return None
    if what == "fail":
        setup.mark_failed(con, SECTION, value, {"transient": False})
        return None
    kind, params = value
    if kind == "honeypot_create" and db.get_setting(con, _LAST) == "honeypot_create":
        # Built a moment ago, yet still not installed: never build twice.
        setup.mark_failed(
            con,
            SECTION,
            "Portspoof was built, but its guest can't be found. See its page.",
            {"transient": False},
        )
        return None
    job_id = jobs.enqueue(con, kind, USER, params)
    words = "Building Portspoof" if kind == "honeypot_create" else "Starting Portspoof"
    setup.mark_running(con, SECTION, job_id, f"{words} (job {job_id})")
    log.info("the opening act queued job %s: %s", job_id, kind)
    return job_id


def _decide(con, backend):
    """("done", message), ("wait", message), ("retry", message) (tried
    again later), ("fail", message) or ("job", (kind, params))."""
    backend = backend.with_runner_facts()
    mod = next((m for m in backend.modules() if m["name"] == MODULE), None)
    if mod is None:
        return "fail", "Portspoof's module isn't installed on the main server."
    data = backend.overview()
    guests = data.get("guests")
    if guests is None:
        raise RuntimeError("Proxmox can't be read")
    (row,) = honeypots.rows(con, [mod], guests, backend.figures)
    if row["job"] is not None:
        return "wait", f"Waiting for job {row['job']['id']} about Portspoof."
    # Running, exposed and in the register: its row offers no Enable, but Reset.
    if "reset" in row["actions"] and "enable" not in row["actions"]:
        return "done", "Portspoof is running and exposed on WAN 2."
    if "enable" in row["actions"]:
        return "job", ("honeypot_enable", {"segment": row["segment"]})
    if "create" in row["actions"]:
        return _create(con, backend, mod, data)
    note = row["note"] or "Portspoof can't be built or started as it is."
    todo = f" {row['todo']}" if row["todo"] else ""
    return "fail", f"{note}{todo}"


def _create(con, backend, mod, data):
    """Portspoof's create job, as Install queues it: its saved settings, its
    kept logs if any, and the log disk grown first if they don't fit."""
    slots = data.get("slots")
    if slots and slots["used"] >= slots["total"]:
        return "fail", "Every honeypot slot is in use."
    values = details.load(con, mod, retention.default(con))
    root = backend.logs_root()
    kept = logfolders.kept_of(root, MODULE)
    store, names = backend.storage()
    led = storage.ledger(store, logfolders.allotted(root), names)
    found = storage.check(storage.need(values, kept), led)
    if found["ok"] is None:
        return "retry", f"Portspoof can't be built yet: {found['reason']}"
    if found["ok"] is not True:
        return "fail", f"Portspoof can't be built: {found['reason']}"
    params = details.job_params(values, mod, logs_folder=kept["folder"] if kept else "")
    params["logs_disk_gb"] = found["logs_disk_gb"]
    return "job", ("honeypot_create", params)


def record(con, job, ok, message, data):
    """A job ended: if it was the opening act's, the step goes on."""
    row = con.execute("SELECT * FROM setup WHERE section = ?", (SECTION,)).fetchone()
    if row is None or row["job_id"] != job["id"] or row["state"] != "running":
        return
    if not ok:
        db.set_setting(con, _LAST, "")
        transient = isinstance(data, dict) and data.get("transient") is True
        setup.mark_failed(con, SECTION, str(message), {"transient": transient})
        return
    db.set_setting(con, _LAST, job["kind"])
    # Look again at once: a new Portspoof is enabled next, an enabled one is done.
    setup.mark_waiting(con, SECTION, f"{message} Checking Portspoof again.", 0)
