# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 jdmoore0883
"""The DNS resolver: its front page row, and where it gets its answers.

Stage 2 builds it, not the Midway: it is part of the core, like the main
server and the firewall. Proxmox gives its state and figures (the container
tagged funhau5 and resolver); its lookups are in its log folder (dns-<id>)
on the log disk, streamed and parsed like a honeypot's.

Its upstream: it looks names up itself, or forwards to the DNS servers set
on its page (a resolver_upstream job). The core keeps the choice in a file.
"""

import ipaddress
import json
import re
from pathlib import Path

from . import honeypots, logfolders

ROLE = "DNS resolver"
# Shown until Proxmox or its log folder gives the name.
DEFAULT_NAME = "0r4c13"
TAGS = {"funhau5", "resolver"}
WORDS = ("lookup", "honeypot")
MAX_SERVERS = 4
RUN_AGAIN = "run sudo funhau5-setup resolver in a terminal on the main server."


def find(resources):
    """The containers tagged as the resolver in Proxmox's /cluster/resources
    list: one, unless something is wrong."""
    return [
        r
        for r in resources
        if r.get("type") == "lxc" and {t.strip() for t in str(r.get("tags", "")).split(";")} >= TAGS
    ]


def status(backend, found, activity=None, setting_up=False):
    """Its row, its guest and its log folder: (row, guest or None, folder's
    facts or None). found: find()'s list, or None if Proxmox can't be read.
    activity(folder): the lookups and honeypots in its logs, if wanted.
    setting_up: the setup still has it to do (setup.waiting_for), so what is
    missing isn't a problem yet."""
    guest = found[0] if found and len(found) == 1 else None
    folder = logfolders.resolver_folder(backend.logs_root(), guest.get("vmid") if guest else None)
    row = {
        "kind": "core",
        "resolver": True,
        "name": (folder and folder["name"]) or DEFAULT_NAME,
        "role": ROLE,
        "state": "unknown",
        "cpu": None,
        "mem_used": None,
        "mem_total": None,
        "uptime": None,
        "ports": None,
        "activity": None,
        "reboot": None,
        "note": None,
        "todo": None,
    }
    if found is None:
        row["note"] = "Proxmox can't be read."
    elif guest is not None:
        row["name"] = str(guest.get("name") or row["name"])
        row.update(backend.figures(guest))
        if folder is None and not setting_up:
            row["note"] = "No log stream: its lookups aren't fetched."
            row["todo"] = f"To set it up, {RUN_AGAIN}"
    elif found:
        row["state"] = "error"
        row["note"] = "More than one container is tagged resolver; check them in Proxmox."
    elif folder is not None:
        row["state"] = "error"
        row["note"] = "Its container is gone from Proxmox."
        row["todo"] = f"To rebuild it, {RUN_AGAIN}"
    else:
        row["state"] = "not installed"
        if not setting_up:
            row["note"] = "No container tagged resolver in Proxmox."
            row["todo"] = f"To build it, {RUN_AGAIN}"
    if folder is not None and activity is not None:
        row["activity"] = honeypots.activity_text(activity(folder["folder"]), words=WORDS)
    return row, guest, folder


def read_upstream(path):
    """The DNS servers it forwards to ([]: it looks names up itself), or None
    if the core's file can't be read. No file: never changed."""
    try:
        servers = json.loads(Path(path).read_text(encoding="utf-8"))["servers"]
        return [str(ipaddress.IPv4Address(s)) for s in servers]
    except FileNotFoundError:
        return []
    except (OSError, ValueError, KeyError, TypeError):
        return None


def clean_upstream(form):
    """The upstream form: ({"servers": "a,b"}, errors); "" to look names up
    itself. With errors, servers is the text as typed, to show again."""
    mode = form.get("mode", "")
    typed = form.get("servers", "").strip()[:200]
    if mode == "self":
        return {"servers": ""}, []
    if mode != "forward":
        return {"servers": typed}, ["Choose where the answers come from."]
    errors, servers = [], []
    for part in re.split(r"[\s,;]+", typed):
        if not part:
            continue
        try:
            address = ipaddress.IPv4Address(part)
        except ValueError:
            errors.append(f"{part} isn't an IPv4 address.")
            continue
        if not address.is_global or address.is_multicast:
            errors.append(
                f"{part} isn't a public address. The resolver is kept away from private and "
                "internal networks, so it can't use a DNS server there."
            )
        elif str(address) not in servers:
            servers.append(str(address))
    if not errors and not servers:
        errors.append("Give at least one DNS server.")
    if len(servers) > MAX_SERVERS:
        errors.append(f"Give at most {MAX_SERVERS} DNS servers.")
    return {"servers": typed if errors else ",".join(servers)}, errors
