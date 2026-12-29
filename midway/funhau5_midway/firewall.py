# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 jdmoore0883
"""The status of the two routers, the one thing the Midway saves about them,
and their WANs: the firewall (the honeypots' side, WAN 2) and the gatekeeper
(the management router, WAN 1, T-071).

The job worker asks the runner's firewall_status and gatekeeper_status (each
module's status entry point) every CHECK_EVERY seconds, and whenever "Check
now" is pressed (a job of that kind). Each device's last check and the
figures from the last one that worked are kept in one row of its own table;
the pages read them. A failed check keeps the last good figures and says why
it failed. The WANs may get their addresses by DHCP, so these checks are also
how the Midway follows them. Changing a WAN is a firewall_wan job;
clean_wan() checks its form. The gatekeeper's status also says what its
management DNS forwards to (T-073); clean_dns() checks that form.

WAN 1's forwards (T-094) are read from the file the core keeps
(read_wan1_forwards): what each reaches, the main server or the Proxmox host.
"""

import ipaddress
import json
import logging

from . import db

log = logging.getLogger("funhau5.firewall")

CHECK_EVERY = 300
DEVICES = ("firewall", "gatekeeper")
TABLES = {"firewall": "firewall_status", "gatekeeper": "gatekeeper_status"}
WANS = {"wan1": "Management", "wan2": "Honeypots"}
# Which device owns each WAN.
OWNER = {"wan1": "gatekeeper", "wan2": "firewall"}
DNS_SERVERS_MAX = 3
# The core's own networks (LAN 1; the honeypots' segments and the resolver's).
INTERNAL = tuple(ipaddress.ip_network(n) for n in ("203.0.113.0/24", "198.18.0.0/15"))


def load(con, which="firewall"):
    """The last status as a dict, or None if the device was never checked."""
    row = con.execute(f"SELECT * FROM {TABLES[which]} WHERE id = 1").fetchone()  # noqa: S608
    if row is None:
        return None
    status = dict(row)
    status["ok"] = bool(status["ok"])
    for field in ("addresses", "uplinks", "dns"):
        if field not in status:
            continue
        try:
            status[field] = json.loads(status[field] or "{}")
        except ValueError:
            status[field] = {}
    if status.get("reboot_pending") is not None:
        status["reboot_pending"] = bool(status["reboot_pending"])
    return status


def save(con, ok, message, data, which="firewall"):
    """Record one check; data is the runner's result data (only if ok)."""
    message = str(message)[:500]
    before = load(con, which)
    good = _clean(data, with_dns=which == "gatekeeper") if ok else None
    if ok and good is None:
        ok, message = False, f"The {which}'s status came back without figures."
    table = TABLES[which]
    with db.transaction(con):
        if good is not None:
            fields = {
                "version": good["version"],
                "addresses": json.dumps(good["addresses"]),
                "uplinks": json.dumps(good["uplinks"]),
                "reboot_pending": good["reboot_pending"],
            }
            if which == "gatekeeper":
                del fields["reboot_pending"]
                fields["dns"] = json.dumps(good["dns"])
            names = ", ".join(fields)
            marks = ", ".join("?" * len(fields))
            updates = ", ".join(f"{n} = excluded.{n}" for n in fields)
            con.execute(
                f"INSERT INTO {table} (id, checked, ok, message, good, {names})"  # noqa: S608
                f" VALUES (1, ?, 1, ?, ?, {marks})"
                " ON CONFLICT (id) DO UPDATE SET checked = excluded.checked, ok = 1,"
                f" message = excluded.message, good = excluded.good, {updates}",
                (db.now(), message, db.now(), *fields.values()),
            )
        else:
            con.execute(
                f"INSERT INTO {table} (id, checked, ok, message) VALUES (1, ?, 0, ?)"  # noqa: S608
                " ON CONFLICT (id) DO UPDATE SET checked = excluded.checked, ok = 0,"
                " message = excluded.message",
                (db.now(), message),
            )
    # Log changes only: a stopped device would otherwise fill the log.
    if before is None or before["ok"] != ok:
        if ok:
            log.info("%s status: %s", which, message)
        else:
            log.warning("%s status check failed: %s", which, message)


def due(con, which="firewall"):
    """True when the last check is CHECK_EVERY seconds old, or there is none."""
    row = con.execute(f"SELECT checked FROM {TABLES[which]} WHERE id = 1").fetchone()  # noqa: S608
    return row is None or db.now() - row["checked"] >= CHECK_EVERY


def check(con, backend, which="firewall"):
    """One scheduled check, run by the job worker between jobs."""
    ok, message, data = False, "The check gave no result.", None
    try:
        for event in backend.run_action(f"{which}_status", {}):
            if event.get("type") == "result":
                ok, message = event.get("ok") is True, str(event.get("message", ""))
                data = event.get("data")
    except Exception as e:  # a failed check must not stop the worker
        log.exception("the %s status check crashed", which)
        ok, message = False, f"The check failed: {e}"
    save(con, ok, message, data, which)


def annotate(row, status):
    """Add the saved status to the firewall's front page row."""
    row["check"] = status
    if status is None or status["good"] is None or status.get("reboot_pending") is None:
        row["reboot"] = None
    else:
        row["reboot"] = "pending" if status["reboot_pending"] else "no"


def _clean(data, with_dns=False):
    """The runner's figures, checked again; None if they don't fit."""
    if not isinstance(data, dict):
        return None
    version = data.get("version")
    addresses = data.get("addresses")
    reboot = data.get("reboot_pending")
    if not isinstance(version, str) or not 0 < len(version) <= 100:
        return None
    if not isinstance(addresses, dict) or not all(
        isinstance(k, str) and isinstance(v, str) and len(k) <= 32 and len(v) <= 64
        for k, v in addresses.items()
    ):
        return None
    if reboot is not None and not isinstance(reboot, bool):
        return None
    uplinks = data.get("uplinks", {})
    if not isinstance(uplinks, dict) or not all(_uplink_fits(u) for u in uplinks.values()):
        return None
    out = {
        "version": version,
        "addresses": addresses,
        "uplinks": uplinks,
        "reboot_pending": reboot,
    }
    if with_dns:
        dns = data.get("dns")
        if not isinstance(dns, dict):
            return None
        lists = [dns.get("servers", []), dns.get("uplink_servers", [])]
        if not all(
            isinstance(x, list)
            and len(x) <= 8
            and all(isinstance(a, str) and len(a) <= 45 for a in x)
            for x in lists
        ):
            return None
        out["dns"] = {"servers": lists[0], "uplink_servers": lists[1]}
    return out


def _uplink_fits(uplink):
    return isinstance(uplink, dict) and all(
        isinstance(uplink.get(k), str) and len(uplink[k]) <= 64
        for k in ("mode", "prefix", "gateway")
    )


# ------------------------------------------------------------ the WANs


def read_wan1_forwards(path):
    """WAN 1's forwards as the core last set them, each with name, protocol,
    port (on WAN 1), target ("main", "host" or "other") and to_port; [] when
    there is no file yet, None when it can't be read."""
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except FileNotFoundError:
        return []
    except (OSError, ValueError):
        return None
    out = []
    try:
        for f in data["forwards"]:
            out.append(
                {
                    "name": str(f["name"])[:60],
                    "protocol": "udp" if f.get("protocol") == "udp" else "tcp",
                    "port": int(f["port"]),
                    "target": f.get("target") if f.get("target") in ("main", "host") else "other",
                    "to_port": int(f.get("to_port", f["port"])),
                }
            )
    except (KeyError, TypeError, ValueError):
        return None
    return out


def wan1_ports(forwards, target="main"):
    """One target's WAN 1 ports as the front page lists them ("443/tcp → WAN 1"),
    by port; None when there are none or they can't be read."""
    ports = sorted((f["port"], f["protocol"]) for f in forwards or [] if f["target"] == target)
    return [f"{p}/{proto} → WAN 1" for p, proto in ports] or None


def wans(statuses):
    """Each WAN as the pages show it: its address, and how it gets it, from
    the status of the device that owns it (statuses: {device: load()}).
    mode, prefix and gateway are "" when not known."""
    out = []
    for name, use in WANS.items():
        status = statuses.get(OWNER[name])
        uplink = (status and status["uplinks"].get(name)) or {}
        out.append(
            {
                "name": name,
                "device": OWNER[name],
                "title": f"WAN {name[-1]}",
                "use": use,
                "address": (status and status["addresses"].get(name)) or "",
                "mode": uplink.get("mode", ""),
                "prefix": uplink.get("prefix", ""),
                "gateway": uplink.get("gateway", ""),
            }
        )
    return out


def clean_wan(wan, form, statuses):
    """A WAN's form: (the job's parameters, errors)."""
    params = {"wan": wan, "mode": form.get("mode", ""), "address": "", "gateway": ""}
    errors = []
    if params["mode"] == "static":
        params["address"] = form.get("address", "").strip()
        params["gateway"] = form.get("gateway", "").strip()
        other = next((w["address"] for w in wans(statuses) if w["name"] != wan), "")
        errors = _static_errors(params["address"], params["gateway"], other)
        if wan == "wan1" and dns_from_wan1(statuses.get("gatekeeper")):
            errors.append(
                "The management DNS asks the servers WAN 1 gets by DHCP, and a static WAN 1"
                " gets none: set DNS servers in Settings first."
            )
    elif params["mode"] != "dhcp":
        errors = ["Choose DHCP or a static address."]
    if wan == "wan1" and form.get("confirm") != "yes":
        errors.append("Tick the box: changing WAN 1 can cut off this page and remote desktop.")
    return params, errors


def _static_errors(address, gateway, other):
    try:
        if "/" not in address:
            raise ValueError
        mine = ipaddress.IPv4Interface(address)
        if str(mine) != address or not 8 <= mine.network.prefixlen <= 30:
            raise ValueError
    except ValueError:
        return ["The address must be IPv4 with its prefix (/8 to /30), e.g. 192.168.1.50/24."]
    try:
        gw = ipaddress.IPv4Address(gateway)
    except ValueError:
        return ["The gateway must be an IPv4 address, e.g. 192.168.1.1."]
    net = mine.network
    ends = (net.network_address, net.broadcast_address)
    errors = []
    if mine.ip in ends or mine.is_multicast or mine.is_loopback or mine.is_link_local:
        errors.append(f"{mine.ip} can't be used as an address.")
    if gw not in net or gw in ends or gw == mine.ip:
        errors.append(f"The gateway must be another address in {net}.")
    if any(net.overlaps(n) for n in INTERNAL):
        errors.append(f"{net} overlaps Funhau5's own internal networks.")
    if str(mine.ip) == other:
        errors.append(f"{mine.ip} is the other WAN's address.")
    return errors


# ------------------------------------------------------------ management DNS


def dns_from_wan1(status):
    """True when the gatekeeper's DNS is known to forward to WAN 1's DHCP servers."""
    dns = status and status.get("dns")
    return isinstance(dns, dict) and "servers" in dns and not dns["servers"]


def dns(status):
    """The management DNS as Settings shows it: mode ("wan1", "set" or "" when
    not known), the servers set, and the ones WAN 1 got by DHCP."""
    found = (status and status.get("dns")) or None
    if not isinstance(found, dict):
        return {"mode": "", "servers": [], "uplink_servers": []}
    return {
        "mode": "set" if found.get("servers") else "wan1",
        "servers": list(found.get("servers") or []),
        "uplink_servers": list(found.get("uplink_servers") or []),
    }


def clean_dns(form, statuses):
    """The management DNS form: (the job's parameters, errors)."""
    mode = form.get("mode", "")
    if mode == "wan1":
        wan1 = next(w for w in wans(statuses) if w["name"] == "wan1")
        if wan1["mode"] == "static":
            return {"servers": ""}, [
                "WAN 1 has a static address, so it gets no DNS servers by DHCP: enter servers."
            ]
        return {"servers": ""}, []
    if mode != "set":
        return {"servers": ""}, ["Choose WAN 1's servers or your own."]
    text = form.get("servers", "")[:200]
    words = [w for w in text.replace(",", " ").split() if w]
    errors, servers = [], []
    if not words:
        errors.append("Enter at least one DNS server.")
    if len(words) > DNS_SERVERS_MAX:
        errors.append(f"At most {DNS_SERVERS_MAX} DNS servers.")
    for word in words[:DNS_SERVERS_MAX]:
        try:
            ip = ipaddress.IPv4Address(word)
        except ValueError:
            errors.append(f"{word} isn't an IPv4 address.")
            continue
        if (
            ip.is_unspecified
            or ip.is_loopback
            or ip.is_multicast
            or ip.is_link_local
            or ip.is_reserved
        ):
            errors.append(f"{ip} can't be a DNS server.")
        elif any(ip in n for n in INTERNAL):
            errors.append(f"{ip} is inside Funhau5's own internal networks.")
        elif str(ip) in servers:
            errors.append(f"{ip} is listed twice.")
        else:
            servers.append(str(ip))
    return {"servers": ",".join(servers) if not errors else text}, errors
