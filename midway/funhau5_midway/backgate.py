# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 jdmoore0883
"""The back gate (T-094): the recovery way in on the host's WAN bridge.

Closed, the normal state, everything is reached through WAN 1. Open (after a
fresh install, or opened again), the host's own address and the main
server's first card are on the WAN bridge too. The Midway asks the host to
close, confirm or open it through two files in the host folder on this
server: request.json (the Midway's) and state.json (the host's, rewritten
every minute, and every 15 seconds while a close is unconfirmed). The host
acts on each request's id once, and ignores one over 2 minutes old.
"""

import json
import logging
import os
import re
import secrets
import tempfile
import time
from pathlib import Path

log = logging.getLogger("funhau5.backgate")

ACTIONS = ("close", "confirm", "open", "open_restore")
# One timeout for every timer that undoes a change unless it is confirmed
# (2026-12-28): 10 minutes. The host's back gate uses the same (Rollout's
# CONFIRM_SECONDS); so does WAN 1's MAC change (wanmac.py).
CONFIRM_SECONDS = 600
CONFIRM_MINUTES = CONFIRM_SECONDS // 60
# The host ignores a request older than this (funhau5-backgate's REQUEST_MAX_AGE).
REQUEST_MAX_AGE = 120
# How long the last request's outcome stays on the host page.
OUTCOME_SECONDS = 15 * 60
MAX_FILE = 64 * 1024
# The host's own lines about an SSH session mean nothing for a request.
SESSION_LINE = re.compile(r"^(No SSH session|This session came)")

DONE = {
    "close": (
        f"The back gate is closed. Press Keep within {CONFIRM_MINUTES} minutes, or it opens again."
    ),
    "confirm": "The back gate stays closed.",
    "open": "The back gate is open, with an address by DHCP.",
    "open_restore": "The back gate is open, with the original fixed settings.",
}
ASKED = {
    "close": "Close the back gate",
    "confirm": "Keep it closed",
    "open": "Open the back gate",
    "open_restore": "Open the back gate (original settings)",
}


def _load(path):
    try:
        with open(path, encoding="utf-8") as f:
            data = json.loads(f.read(MAX_FILE))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _int(value):
    return value if isinstance(value, int) and not isinstance(value, bool) else 0


def _text(value, limit=200):
    return value[:limit] if isinstance(value, str) else ""


def read_state(host_dir):
    """The host's state.json, checked, or None when there is none (yet)."""
    data = _load(Path(host_dir) / "state.json")
    if data is None or not isinstance(data.get("backgate_open"), bool):
        return None
    req = data.get("request")
    if isinstance(req, dict):
        req = {
            "id": _text(req.get("id"), 64),
            "action": _text(req.get("action"), 20),
            "result": _text(req.get("result"), 20),
            "message": _text(req.get("message"), 4000),
            "at": _int(req.get("at")),
        }
    else:
        req = None
    return {
        "open": data["backgate_open"],
        "since": _int(data.get("since")),
        "deadline": _int(data.get("deadline")),
        "confirmed": data.get("confirmed") is True,
        "wan1": _text(data.get("wan1"), 64),
        "bridge": _text(data.get("bridge"), 32),
        "bridge_address": _text(data.get("bridge_address"), 64).split("/")[0],
        "updated_at": _int(data.get("updated_at")),
        "request": req,
    }


def read_request(host_dir):
    """The Midway's last request.json, or None."""
    data = _load(Path(host_dir) / "request.json")
    if data is None or data.get("action") not in ACTIONS:
        return None
    return {
        "id": _text(data.get("id"), 64),
        "action": data["action"],
        "asked_at": _int(data.get("asked_at")),
    }


def ask(host_dir, action, now=None):
    """Write a new request for the host to read; return it."""
    if action not in ACTIONS:
        raise ValueError(f"unknown action {action!r}")
    req = {
        "id": f"{int(now or time.time())}-{secrets.token_hex(4)}",
        "action": action,
        "asked_at": int(now or time.time()),
    }
    folder = Path(host_dir)
    fd, tmp = tempfile.mkstemp(prefix=".request.", dir=folder)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(req, f)
        os.chmod(tmp, 0o644)
        os.replace(tmp, folder / "request.json")
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    return req


def _host_message(text):
    lines = [line for line in text.splitlines() if not SESSION_LINE.match(line)]
    return "\n".join(lines).strip()


def view(state, req, now=None):
    """What the pages show: the state, any countdown, the request waiting
    for the host and the last one's outcome."""
    now = int(now or time.time())
    out = {
        "known": state is not None,
        "open": None,
        "closing": False,
        "seconds_left": 0,
        "deadline": 0,
        "wan1": "",
        "bridge_address": "",
        "last_heard": 0,
        "pending": None,
        "outcome": None,
    }
    if state is not None:
        closing = not state["open"] and not state["confirmed"] and state["deadline"] > 0
        out.update(
            open=state["open"],
            closing=closing,
            deadline=state["deadline"],
            seconds_left=max(state["deadline"] - now, 0) if closing else 0,
            wan1=state["wan1"],
            bridge_address=state["bridge_address"],
            last_heard=state["updated_at"],
        )
    if req is None:
        return out
    answer = state["request"] if state else None
    age = now - req["asked_at"]
    if answer and answer["id"] == req["id"]:
        if age <= OUTCOME_SECONDS:
            ok = answer["result"] == "ok"
            out["outcome"] = {
                "action": req["action"],
                "asked": ASKED[req["action"]],
                "result": answer["result"] or "unknown",
                "ok": ok,
                "message": DONE[req["action"]] if ok else _host_message(answer["message"]),
                "at": answer["at"],
            }
    elif age <= REQUEST_MAX_AGE:
        out["pending"] = {
            "action": req["action"],
            "asked": ASKED[req["action"]],
            "asked_at": req["asked_at"],
        }
    elif age <= OUTCOME_SECONDS:
        out["outcome"] = {
            "action": req["action"],
            "asked": ASKED[req["action"]],
            "result": "no answer",
            "ok": False,
            "message": "The host didn't answer: nothing changed.",
            "at": req["asked_at"] + REQUEST_MAX_AGE,
        }
    return out


def current(host_dir, now=None):
    """view() of what the host folder holds now."""
    return view(read_state(host_dir), read_request(host_dir), now)
