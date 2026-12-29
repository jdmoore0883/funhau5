# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 jdmoore0883
"""A WAN's MAC address (T-076): set from the form on the device that owns it
(WAN 1 the gatekeeper's, WAN 2 the firewall's), as a wan_mac job. The runner
changes the card in Proxmox and reboots the guest.

WAN 1 is confirmed or undone, like the back gate's close: once the job is
done, the operator has CONFIRM_SECONDS to reach the Midway through WAN 1 and
press Keep. Otherwise the job worker queues the same job with the old MAC.
The worker keeps the deadline: the main server sits behind the gatekeeper and
never loses its way to Proxmox. What it needs is one row in the settings
table (STATE_KEY).

Each WAN's default is the MAC it had before its first change here (setup
picks one at random from its prefix: PREFIXES).
"""

import json
import logging
import re
import secrets

from . import db, jobs
from .backgate import CONFIRM_SECONDS

log = logging.getLogger("funhau5.wanmac")

# The setup's prefixes (roles/firewall/defaults: firewall_wan1_mac_prefix,
# firewall_wan2_mac_prefix); a random MAC fills in the rest.
PREFIXES = {"wan1": "5A:FE:C0:DE", "wan2": "BA:17:ED"}
MAC = re.compile(r"^[0-9A-F]{2}(:[0-9A-F]{2}){5}$")
STATE_KEY = "wan1_mac_change"
DEFAULT_KEY = "wan_mac_default_{}"
# The states of a WAN 1 change: changing (its job waits or runs), waiting
# (done; Keep before the deadline), kept, undoing (the undo's job waits or
# runs), undone, failed (the change didn't go through), undo_failed.
OPEN = ("changing", "waiting", "undoing")
# How long a finished change stays on the gatekeeper's page.
SHOWN_SECONDS = 60 * 60


def random_mac(wan):
    """The WAN's prefix, and random bytes for the rest."""
    prefix = PREFIXES[wan]
    left = 6 - len(prefix.split(":"))
    return ":".join([prefix, *(f"{b:02X}" for b in secrets.token_bytes(left))])


def check(text):
    """(the MAC in upper case, None) or (None, why not)."""
    mac = text.strip().upper().replace("-", ":")
    if not MAC.match(mac):
        return None, "A MAC address is 6 pairs of hex digits, e.g. 5A:FE:C0:DE:12:34."
    if int(mac[:2], 16) & 1:
        return None, f"{mac} is a multicast address: a card needs a unicast one."
    if mac == "00:00:00:00:00:00":
        return None, "00:00:00:00:00:00 can't be a card's MAC."
    return mac, None


def default(con, wan):
    """The MAC the WAN had before its first change here, or None."""
    return db.get_setting(con, DEFAULT_KEY.format(wan))


def clean(con, wan, form, current):
    """The form: (the new MAC or None, errors). current: the WAN's MAC now."""
    choice = form.get("choice", "")
    errors = []
    mac = None
    if current is None:
        errors.append("The WAN's MAC can't be read just now: try again in a minute.")
    elif choice == "random":
        mac = random_mac(wan)
    elif choice == "default":
        mac = default(con, wan)
        if mac is None:
            errors.append("This WAN still has its default MAC.")
    elif choice == "set":
        mac, why = check(form.get("mac", ""))
        if why:
            errors.append(why)
    else:
        errors.append("Choose a random MAC, the default, or type one.")
    if mac is not None and current is not None and mac == current:
        errors.append(f"The WAN has {mac} already.")
    if form.get("confirm") != "yes":
        errors.append(
            "Tick the box: the WAN's guest reboots, and your router's reservation must follow."
        )
    return (None if errors else mac), errors


# ------------------------------------------------------------ the change


def load(con):
    """WAN 1's last change (a dict), or None."""
    try:
        state = json.loads(db.get_setting(con, STATE_KEY) or "null")
    except ValueError:
        return None
    return state if isinstance(state, dict) and state.get("state") else None


def _save(con, state):
    db.set_setting(con, STATE_KEY, json.dumps(state))


def busy(con, wan):
    """Why a new change can't be asked for now, or None."""
    if jobs.pending(con, "wan_mac"):
        return "A MAC change is running: wait for it to end."
    state = load(con)
    if wan == "wan1" and state and state["state"] in OPEN:
        return "WAN 1's last MAC change isn't kept or undone yet."
    return None


def start(con, wan, mac, user, current):
    """Queue the change; return its job's id. current: the WAN's MAC now
    (kept as its default the first time)."""
    with db.transaction(con):
        if default(con, wan) is None:
            db.set_setting(con, DEFAULT_KEY.format(wan), current)
        job_id = jobs.enqueue(con, "wan_mac", user, {"wan": wan, "mac": mac})
        if wan == "wan1":
            _save(
                con,
                {
                    "state": "changing",
                    "old": current,
                    "new": mac,
                    "job": job_id,
                    "by": user,
                    "at": db.now(),
                    "deadline": 0,
                },
            )
    log.info("%s's MAC: %s -> %s asked for by %s (job %s)", wan, current, mac, user, job_id)
    return job_id


def after_job(con, job, ok, data):
    """Record a finished wan_mac job (WAN 1 only: WAN 2 needs nothing more)."""
    with db.transaction(con):
        state = load(con)
        if not state:
            return
        data = data if isinstance(data, dict) else {}
        if job["id"] == state.get("job") and state["state"] == "changing":
            # The runner read the MAC it replaced: the one to put back.
            if isinstance(data.get("old"), str) and MAC.match(data["old"]):
                state["old"] = data["old"]
            if ok and data.get("changed") is True:
                state.update(state="waiting", deadline=db.now() + CONFIRM_SECONDS)
            elif ok:
                state.update(state="kept", note="It had that MAC already.")
            elif data.get("changed") is True:
                # The MAC went through but something after it failed.
                state.update(state="waiting", deadline=db.now() + CONFIRM_SECONDS)
            else:
                state.update(state="failed")
        elif job["id"] == state.get("undo_job") and state["state"] == "undoing":
            state.update(state="undone" if ok else "undo_failed")
        else:
            return
        state["message"] = str(job_message(con, job["id"]))[:500]
        state["at"] = db.now()
        _save(con, state)
    log.info("WAN 1's MAC change: %s (job %s)", state["state"], job["id"])


def job_message(con, job_id):
    row = jobs.get(con, job_id)
    return (row and row["message"]) or ""


def due(con):
    """True when the worker has something to do: an unkept change past its
    deadline, or a change whose job ended without being recorded (the worker
    stopped)."""
    state = load(con)
    if not state or state["state"] not in OPEN:
        return False
    if state["state"] == "waiting":
        return db.now() >= state["deadline"]
    row = jobs.get(con, state.get("job" if state["state"] == "changing" else "undo_job"))
    return row is None or row["state"] in ("done", "failed")


def act(con):
    """What due() found: undo a change past its deadline; or, for a job that
    ended unrecorded, start the deadline (a change) or ask again (an undo)."""
    with db.transaction(con):
        state = load(con)
        if not state or state["state"] not in OPEN:
            return None
        if state["state"] == "changing":
            # Its MAC may have changed: the deadline keeps WAN 1 safe either way.
            state.update(state="waiting", deadline=db.now() + CONFIRM_SECONDS)
            _save(con, state)
            return None
        if state["state"] == "waiting" and db.now() < state["deadline"]:
            return None
        job_id = jobs.enqueue(con, "wan_mac", "midway", {"wan": "wan1", "mac": state["old"]})
        state.update(state="undoing", undo_job=job_id, at=db.now())
        _save(con, state)
    log.warning("WAN 1's MAC change wasn't kept: putting %s back (job %s)", state["old"], job_id)
    return job_id


def keep(con, user):
    """Keep WAN 1's new MAC; False if there is nothing to keep (any more)."""
    with db.transaction(con):
        state = load(con)
        if not state or state["state"] != "waiting" or db.now() >= state["deadline"]:
            return False
        state.update(state="kept", by=user, at=db.now(), message="")
        _save(con, state)
    log.info("WAN 1's MAC %s kept by %s", state["new"], user)
    return True


def view(con, now=None):
    """WAN 1's change as the pages show it, or None when there is nothing to
    show (none, or finished over SHOWN_SECONDS ago)."""
    state = load(con)
    if not state:
        return None
    now = db.now() if now is None else now
    if state["state"] not in OPEN and now - state.get("at", 0) > SHOWN_SECONDS:
        return None
    left = max(int(state["deadline"] - now), 0) if state["state"] == "waiting" else 0
    return {
        "state": state["state"],
        "old": state.get("old"),
        "new": state.get("new"),
        "job": state.get("undo_job") if state["state"] in ("undoing", "undone") else state["job"],
        "deadline": state.get("deadline", 0),
        "seconds_left": left,
        "message": state.get("message", ""),
        "note": state.get("note", ""),
    }
