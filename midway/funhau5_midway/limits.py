# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 jdmoore0883
"""Rate limits: each honeypot's upload limits, its interface cap, and the
limit on everything leaving WAN 2.

Upload limits are kept in the neutral format, a list of entries such as

    {direction: inbound, protocol: tcp, port: 23, per: ip, up_kbit: 56}

direction is who opened the connection (inbound: a visitor, outbound: the
honeypot); up_kbit is what leaves through WAN 2, in kbit/s; per is ip (each
external IP gets that much) or all (shared by everyone). No entry, no limit.
A module's manifest may suggest some (limits); they are copied when its
honeypot is created, and only the honeypot's page changes them after that.

The firewall modules can't apply upload limits yet (APPLIED): they are kept
here, and the pages say so. The interface cap is separate and does apply:
Proxmox holds it, the core sets it (job honeypot_cap), and a manifest has no
say in it.
"""

import json
import re

from . import db

# True once the firewall modules can apply the upload limits.
APPLIED = False

KBIT = range(8, 10_000_001)  # 8 kbit/s to 10 Gbit/s
PORTS = range(1, 65536)
MAX_PORTS = 20  # ports with limits of their own, per honeypot
CAP_MBIT = range(0, 10_001)  # 0: no cap
FIELDS = {"direction", "protocol", "port", "per", "up_kbit"}
WAN2_SETTING = "wan2_up_kbit"
_MBIT = re.compile(r"^[0-9]{1,5}(\.[0-9]{1,3})?$")


def _is_int(value, allowed):
    return type(value) is int and value in allowed


def clean(entries):
    """A list of entries, checked and in order; ValueError if any doesn't fit."""
    if entries is None:
        return []
    if not isinstance(entries, list):
        raise ValueError("its limits aren't a list")
    found = {}
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != FIELDS:
            raise ValueError(f"a limit needs exactly: {', '.join(sorted(FIELDS))}")
        what = (entry["direction"], entry["protocol"], entry["per"])
        if what in (("inbound", "tcp", "ip"), ("inbound", "tcp", "all")):
            if not _is_int(entry["port"], PORTS):
                raise ValueError("a limit on visitors needs a TCP port, 1 to 65535")
        elif what != ("outbound", "any", "all") or entry["port"] != "any":
            raise ValueError(
                "a limit is inbound, tcp, a port, per ip or all; or outbound, any, any, all"
            )
        if not _is_int(entry["up_kbit"], KBIT):
            raise ValueError(f"up_kbit must be a whole number from {KBIT.start} to {KBIT.stop - 1}")
        key = (entry["direction"], entry["port"], entry["per"])
        if key in found:
            raise ValueError("the same limit is there twice")
        found[key] = dict(entry)
    if len({port for direction, port, _ in found if direction == "inbound"}) > MAX_PORTS:
        raise ValueError(f"limits on more than {MAX_PORTS} ports")
    # Visitors first, by port, each IP's before the total.
    return [
        found[key]
        for key in sorted(
            found, key=lambda k: (k[0] != "inbound", k[1] if k[1] != "any" else 0, k[2] != "ip")
        )
    ]


def _entry(direction, protocol, port, per, up_kbit):
    return {
        "direction": direction,
        "protocol": protocol,
        "port": port,
        "per": per,
        "up_kbit": up_kbit,
    }


def table(entries):
    """The entries as the page shows them: {"ports": [{"port", "ip", "all"}],
    "outbound"}, an empty text for no limit."""
    ports, outbound = {}, ""
    for entry in entries:
        if entry["direction"] == "outbound":
            outbound = entry["up_kbit"]
        else:
            row = ports.setdefault(entry["port"], {"port": entry["port"], "ip": "", "all": ""})
            row[entry["per"]] = entry["up_kbit"]
    return {"ports": list(ports.values()), "outbound": outbound}


def _number(text, allowed):
    """A whole number in allowed, "" if empty, None if it is neither."""
    text = text.strip()
    if not text:
        return ""
    if not re.fullmatch(r"[0-9]{1,8}", text) or int(text) not in allowed:
        return None
    return int(text)


def clean_form(form):
    """The page's form: (entries, errors, the table to show again)."""
    rows = list(zip(form.getlist("port"), form.getlist("ip"), form.getlist("all"), strict=False))
    again = {
        "ports": [
            {"port": p[:8], "ip": i[:8], "all": a[:8]}
            for p, i, a in rows[: MAX_PORTS + 3]
            if p.strip() or i.strip() or a.strip()
        ],
        "outbound": form.get("outbound", "")[:8],
    }
    entries, errors, seen = [], [], set()
    speeds = f"a whole number from {KBIT.start} to {KBIT.stop - 1:,} kbit/s, or empty"
    for row in again["ports"]:
        port = _number(row["port"], PORTS)
        if not port:
            errors.append("Each row needs a TCP port from 1 to 65535; empty a row to remove it.")
            continue
        if port in seen:
            errors.append(f"Port {port} is there twice.")
            continue
        seen.add(port)
        for per in ("ip", "all"):
            speed = _number(row[per], KBIT)
            if speed is None:
                errors.append(f"Port {port}: a limit must be {speeds}.")
            elif speed:
                entries.append(_entry("inbound", "tcp", port, per, speed))
    if len(again["ports"]) > MAX_PORTS:
        errors.append(f"Up to {MAX_PORTS} ports can have limits of their own.")
    outbound = _number(again["outbound"], KBIT)
    if outbound is None:
        errors.append(f"Connections it starts: the limit must be {speeds}.")
    elif outbound:
        entries.append(_entry("outbound", "any", "any", "all", outbound))
    if errors:
        return None, list(dict.fromkeys(errors)), again
    return clean(entries), [], again


# ------------------------------------------------------------ kept in the database


def load(rec):
    """One register row's limits; none if they can't be read."""
    try:
        return clean(json.loads((rec or {}).get("limits") or "[]"))
    except ValueError:
        return []


def save(con, module, entries):
    con.execute(
        "UPDATE honeypots SET limits = ?, updated = ? WHERE module = ?",
        (json.dumps(clean(entries)), db.now(), module),
    )


def clean_cap(text):
    """The cap form's Mbit/s (empty: 0, no cap), or None if it doesn't fit."""
    value = _number(text, CAP_MBIT)
    return 0 if value == "" else value


def wan2(con):
    """What may leave through WAN 2, in kbit/s; None for no limit."""
    try:
        value = int(db.get_setting(con, WAN2_SETTING) or 0)
    except ValueError:
        return None
    return value if value in KBIT else None


def clean_wan2(text):
    """The WAN 2 form's Mbit/s as kbit/s (0: no limit), or None if it doesn't fit."""
    text = text.strip()
    if not text:
        return 0
    if not _MBIT.match(text):
        return None
    kbit = round(float(text) * 1000)
    return kbit if kbit in KBIT else None


def save_wan2(con, kbit):
    db.set_setting(con, WAN2_SETTING, kbit)


def mbit_text(kbit):
    """20000 as 20, 2500 as 2.5; nothing for no limit."""
    return f"{kbit / 1000:.3f}".rstrip("0").rstrip(".") if kbit else ""
