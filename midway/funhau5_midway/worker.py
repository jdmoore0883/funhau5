# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 jdmoore0883
"""The job worker: takes jobs off the queue, one at a time.

On the main server it runs as its own service and user (roustabout), the only
user allowed to start the root runner for jobs. Between jobs it checks the
firewall's status every few minutes (firewall.py): one thing at a time, so
never during a job. After each honeypot job it brings the register up to
date; when it starts, it queues an enable for every enabled honeypot, as
honeypots don't start with the host (honeypots.py). A thread of its own keeps
the blocklists up to date (blocklists.py); new addresses of DNS over HTTPS
servers go to the firewall between jobs too.

It also runs the install's setup queue (setup.py, T-083): one section at a
time, as jobs, taking in a new queue file when bootstrap.sh writes one. The
queue's last step, the opening act (opening.py), builds and starts Portspoof
with the honeypot jobs.
While sections are still to set up, it doesn't push lists to the firewall and
checks the routers' status only once their own section is done, so the front
page shows the WANs' addresses early (check_new_routers). Once a day it asks
whether a newer release is out (updates.py), and what the honeypot
catalogue lists (catalogue.py). It also keeps the deadline of a WAN 1 MAC
change (wanmac.py, T-076): not kept in time, the old MAC goes back.
"""

import json
import logging
import threading
import time

from . import (
    blocklists,
    catalogue,
    db,
    details,
    firewall,
    honeypots,
    jobs,
    opening,
    retention,
    setup,
    updates,
    wanmac,
)
from . import settings as settings_mod
from .backend import make_backend

log = logging.getLogger("funhau5.worker")


def _boot_id():
    """This boot's ID (None if it can't be read)."""
    try:
        with open("/proc/sys/kernel/random/boot_id") as f:
            return f.read().strip() or None
    except OSError:
        return None


def run_forever(settings, stop=None, poll=1.0):
    stop = stop or threading.Event()
    con = db.connect(settings["DATABASE"])
    db.migrate(con)
    backend = make_backend(settings)
    lists = blocklists.folder_of(settings["DATABASE"])
    failed = jobs.fail_orphans(con)
    if failed:
        log.warning("%s job(s) were left running by the last worker: marked failed", failed)
    queue = setup.Watcher(setup.queue_path(settings))
    queue.poll(con)
    if setup.resume_orphans(con):
        log.info("a setup section left running is picked up again")
    started = honeypots.start_enabled(con, _boot_id())
    if started:
        log.info("%s enabled honeypot(s) queued to start", started)
    updater = threading.Thread(
        target=blocklists.run_updater, args=(settings, backend.fetch_list, stop), daemon=True
    )
    updater.start()
    log.info("job worker ready (%s back end)", backend.name)
    while not stop.is_set():
        if wanmac.due(con):
            # WAN 1's MAC change not kept in time: the old one goes back
            # (a job, queued at once).
            wanmac.act(con)
        job = jobs.claim_next(con)
        if job is not None:
            ok, message, data = jobs.run(con, backend, job)
            if job["kind"] in ("firewall_status", "gatekeeper_status"):
                firewall.save(con, ok, message, data, job["kind"].removesuffix("_status"))
            elif job["kind"] == "firewall_wan":
                # Show the new address right away, on the device that owns it.
                wan = json.loads(job["params"]).get("wan")
                firewall.check(con, backend, firewall.OWNER.get(wan, "firewall"))
            elif job["kind"] == "wan_mac":
                # WAN 1's deadline starts; the address may have changed.
                wan = json.loads(job["params"]).get("wan")
                wanmac.after_job(con, job, ok, data)
                firewall.check(con, backend, firewall.OWNER.get(wan, "firewall"))
            elif job["kind"] == "gatekeeper_dns":
                firewall.check(con, backend, "gatekeeper")
            elif job["kind"] == "setup_section":
                setup.record(con, job, ok, message, data)
                if ok:
                    check_new_routers(con, backend, json.loads(job["params"])["section"])
            elif job["kind"] == "update_check":
                updates.save(con, ok, message, data)
            elif job["kind"] == "update_apply":
                updates.applied(con, ok, message, data)
            elif job["kind"] == "catalogue_check":
                catalogue.save(con, ok, message, data)
            else:
                after_job(con, backend, job, ok, message, data)
                opening.record(con, job, ok, message, data)
            jobs.prune(con)
        elif queue.poll(con):
            continue
        elif (row := setup.due(con)) is not None:
            if row["section"] == opening.SECTION:
                opening.start(con, backend, row)
            else:
                setup.start(con, row)
        elif setup.busy(con):
            stop.wait(poll)
        elif updates.due(con):
            updates.check(con, backend)
        elif catalogue.due(con):
            catalogue.check(con, backend)
        elif which := next((d for d in firewall.DEVICES if firewall.due(con, d)), None):
            firewall.check(con, backend, which)
        elif (row := blocklists.push_due(con)) is not None:
            blocklists.push(con, backend, lists, row)
        else:
            stop.wait(poll)
    updater.join(5)
    con.close()


def check_new_routers(con, backend, section):
    """After a section of the setup: check both routers once their own
    section (firewall) is done; after each later one, again only a router whose
    last check failed or gave no address for its WAN (a slow DHCP answer)."""
    states = {r["section"]: r["state"] for r in setup.steps(con)}
    if states.get("firewall") != "done":
        return
    for wan, which in firewall.OWNER.items():
        status = firewall.load(con, which)
        known = status is not None and status["ok"] and status["addresses"].get(wan)
        if section == "firewall" or not known:
            firewall.check(con, backend, which)


def after_job(con, backend, job, ok, message, data):
    """Bring the honeypot register up to date after a honeypot or module job."""
    if job["kind"] in honeypots.KINDS:
        after_honeypot_job(con, backend, job, ok, message, data)
    elif job["kind"] in ("module_add", "module_remove", "catalogue_fetch") and ok:
        after_module_job(con, job, data)


def after_honeypot_job(con, backend, job, ok, message, data):
    try:
        modules = {m["name"]: m for m in backend.modules()}
        params = json.loads(job["params"])
        module = honeypots.module_of(con, params)
        mod = modules.get(module, {})
        suggested, applied = mod.get("limits", ()), None
        if mod and job["kind"] in ("honeypot_create", *honeypots.REBUILDS):
            # Its saved upload limits (its module's, if none were saved), and
            # what its guest was built with (T-079).
            suggested = details.load(con, mod, retention.default(con))["limits"]
            applied = details.applied_of(params, mod)
        honeypots.record(
            con, job, ok, message, data, mod.get("catch_all", False), suggested, applied
        )
        if ok and mod and job["kind"] == "honeypot_internet":
            # The switch changes the saved setting too: a rebuild keeps it.
            details.update(
                con, mod, retention.default(con), internet=params.get("internet") == "on"
            )
        elif ok and module and job["kind"] == "honeypot_purge":
            details.forget(con, module)
            honeypots.forget_uninstalled(con, module)
    except Exception:  # the register must not stop the worker
        log.exception("the register couldn't be updated after job %s", job["id"])


def after_module_job(con, job, data):
    """A module removed or uploaded starts afresh: not installed, no old error."""
    try:
        module = json.loads(job["params"]).get("module") or (
            data.get("module") if isinstance(data, dict) else None
        )
        if module:
            honeypots.forget_uninstalled(con, str(module))
    except Exception:  # the register must not stop the worker
        log.exception("the register couldn't be updated after job %s", job["id"])


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    logging.Formatter.converter = time.gmtime
    run_forever(settings_mod.load())
