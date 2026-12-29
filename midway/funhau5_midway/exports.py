# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 jdmoore0883
"""Bigtop exports (T-066): the log servers, the install name and the maximum
event size, and what the root runner gets (exports_apply).

Each log server has a type with its own settings (TYPES: syslog for now; a
new type is one class here and its entry in the runner). Each one takes the
sources switched on for it: a honeypot by its log folder (so a new honeypot
on the same segment starts switched off; a rebuild keeps its folder), the DNS
resolver and the firewall by name. Every change is applied as a job.
"""

import ipaddress
import json
import re
import secrets

from . import db, honeypots, logfolders

# One log server for the MVP: a limit, not part of the design.
MAX_SERVERS = 1
# The largest event, in KiB (the operator's setting; 2026-12-21, 2026-12-23).
MAX_EVENT_KIB = range(2, 65)
DEFAULT_MAX_EVENT = 8192
# Many syslog receivers take no more than this over UDP.
UDP_SAFE = 2048
MAX_CA = 32 * 1024
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._()-]{0,39}$")
INSTALL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")
LABEL = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
CA_BLOCK = re.compile(
    r"-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]{16,16384}-----END CERTIFICATE-----"
)
# Funhau5's own ranges (zone 1, zone 2): never a log server.
OWN = [ipaddress.ip_network("203.0.113.0/24"), ipaddress.ip_network("198.18.0.0/15")]
# Fluent Bit's alias for each server: s<id> (the runner's).
CORE_SOURCES = {"dns": "DNS resolver", "fw": "Firewall"}

# The random install name (project/wordlists/install-names.md):
# adjective-colour-carnival word-four digits.
ADJECTIVES = [
    "bold",
    "brave",
    "bright",
    "bouncy",
    "breezy",
    "bubbly",
    "cheeky",
    "chirpy",
    "clever",
    "curious",
    "dapper",
    "daring",
    "dashing",
    "dizzy",
    "dreamy",
    "eager",
    "fancy",
    "fizzy",
    "flashy",
    "frisky",
    "gallant",
    "giddy",
    "gleeful",
    "glossy",
    "goofy",
    "grand",
    "happy",
    "hearty",
    "jaunty",
    "jazzy",
    "jolly",
    "jumpy",
    "keen",
    "lively",
    "lucky",
    "mellow",
    "merry",
    "mighty",
    "nifty",
    "nimble",
    "peppy",
    "perky",
    "plucky",
    "quirky",
    "sassy",
    "shiny",
    "silly",
    "sleek",
    "snappy",
    "sparky",
    "spiffy",
    "spry",
    "sunny",
    "swanky",
    "swift",
    "twirly",
    "wacky",
    "wiggly",
    "witty",
    "wobbly",
    "wonky",
    "zany",
    "zesty",
    "zippy",
]
COLOURS = [
    "amber",
    "aqua",
    "azure",
    "blue",
    "bronze",
    "cerise",
    "coral",
    "crimson",
    "cyan",
    "emerald",
    "fuchsia",
    "gold",
    "green",
    "indigo",
    "jade",
    "lemon",
    "lilac",
    "lime",
    "magenta",
    "mauve",
    "mint",
    "orange",
    "peach",
    "pink",
    "plum",
    "purple",
    "red",
    "ruby",
    "scarlet",
    "silver",
    "teal",
    "violet",
]
CARNIVAL = [
    "acrobat",
    "arcade",
    "balloon",
    "banner",
    "barker",
    "bigtop",
    "bugle",
    "calliope",
    "candyfloss",
    "caramel",
    "carousel",
    "clown",
    "coaster",
    "confetti",
    "drum",
    "dunktank",
    "fortune",
    "gondola",
    "gumdrop",
    "hoopla",
    "jester",
    "juggler",
    "kazoo",
    "lantern",
    "lemonade",
    "lollipop",
    "magician",
    "marionette",
    "maze",
    "midway",
    "mime",
    "mirror",
    "peanut",
    "pennant",
    "pinwheel",
    "popcorn",
    "pretzel",
    "prize",
    "puppet",
    "ribbon",
    "ringmaster",
    "ringtoss",
    "sideshow",
    "slide",
    "sparkler",
    "spotlight",
    "stilts",
    "streamer",
    "striker",
    "strongman",
    "swing",
    "teacup",
    "tent",
    "ticket",
    "toffee",
    "token",
    "tophat",
    "trapeze",
    "trophy",
    "trumpet",
    "tuba",
    "unicycle",
    "whistle",
    "yoyo",
]


def random_install_name():
    pick = secrets.choice
    return f"{pick(ADJECTIVES)}-{pick(COLOURS)}-{pick(CARNIVAL)}-{secrets.randbelow(10000):04d}"


# ------------------------------------------------------------ settings


def install_name(con, node=None):
    """The install name: the operator's, else the Proxmox node's name."""
    value = db.get_setting(con, "export_install")
    if value and INSTALL.match(value):
        return value
    return node if node and INSTALL.match(node) else "funhau5"


def keep_install_name(con, node):
    """Save the install name the pages show, if none is saved yet: the job
    worker can't read the node's name (the Proxmox token is the web side's),
    so it must find the name here."""
    if not db.get_setting(con, "export_install"):
        db.set_setting(con, "export_install", install_name(con, node))


def max_event(con):
    try:
        value = int(db.get_setting(con, "export_max_event", DEFAULT_MAX_EVENT))
    except ValueError:
        return DEFAULT_MAX_EVENT
    return value if value // 1024 in MAX_EVENT_KIB and value % 1024 == 0 else DEFAULT_MAX_EVENT


def clean_settings(form):
    """The Settings page's export form: ({install, max_event}, errors)."""
    errors = []
    install = str(form.get("install", "")).strip()
    if not INSTALL.match(install):
        errors.append(
            "The install name must start with a letter or digit and use only letters,"
            " digits, '.', '_' and '-', up to 63."
        )
    text = str(form.get("max_event_kib", "")).strip()
    kib = int(text) if text.isdigit() and len(text) <= 3 else 0
    if kib not in MAX_EVENT_KIB:
        low, high = MAX_EVENT_KIB.start, MAX_EVENT_KIB.stop - 1
        errors.append(f"The largest event must be {low} to {high} KiB.")
    return {"install": install, "max_event": kib * 1024}, errors


def save_settings(con, values):
    db.set_setting(con, "export_install", values["install"])
    db.set_setting(con, "export_max_event", values["max_event"])


# ------------------------------------------------------------ types


def check_host(text):
    """A log server's address, or an error: an IP address or a host name,
    never Funhau5's own ranges, loopback, link-local or multicast."""
    if not text or len(text) > 253:
        return None, "Enter the log server's address or host name."
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        labels = text.rstrip(".").split(".")
        if not all(LABEL.match(p) for p in labels) or labels[-1].isdigit():
            return None, f"{text[:60]} isn't an IP address or a host name."
        return text, None
    if (
        address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_unspecified
        or any(address in n for n in OWN if n.version == address.version)
    ):
        return None, f"{text} can't be a log server: it is Funhau5's own, or not a host."
    return str(address), None


def clean_ca(text):
    text = (text or "").replace("\r\n", "\n").strip()
    if not text:
        return "", None
    if len(text) > MAX_CA:
        return "", "The CA certificate is too long (32 KiB at most)."
    if not re.fullmatch(rf"(?:{CA_BLOCK.pattern}\s*)+", text):
        return "", "The CA certificate must be PEM: BEGIN CERTIFICATE ... END CERTIFICATE."
    return text + "\n", None


class Syslog:
    """Syslog, RFC 5424 with the JSON event as the message (2026-12-23)."""

    name = "syslog"
    title = "Syslog (RFC 5424)"

    @staticmethod
    def defaults():
        return {"host": "", "port": 514, "transport": "tcp", "tls": False, "verify": True, "ca": ""}

    @staticmethod
    def clean(form, current=None, ca_upload=None):
        """The form: (settings, errors). current: the settings saved now (an
        empty CA field keeps their CA, unless remove_ca); ca_upload: an
        uploaded file's text, if any."""
        errors = []
        host, error = check_host(str(form.get("host", "")).strip())
        if error:
            errors.append(error)
        transport = form.get("transport", "")
        if transport not in ("tcp", "udp"):
            errors.append("Choose TCP or UDP.")
            transport = "tcp"
        tls = form.get("tls") == "on"
        verify = form.get("verify") == "on"
        if tls and transport == "udp":
            errors.append("TLS needs TCP.")
        port_text = str(form.get("port", "")).strip()
        if not port_text:
            port_text = "6514" if tls else "514"
        port = int(port_text) if port_text.isdigit() and len(port_text) <= 5 else 0
        if not 1 <= port <= 65535:
            errors.append("The port must be 1 to 65535.")
        pasted = ca_upload if ca_upload else str(form.get("ca", ""))
        ca, error = clean_ca(pasted)
        if error:
            errors.append(error)
        elif not ca and current and form.get("remove_ca") != "on":
            ca = current.get("ca", "")
        settings = {
            "host": host or str(form.get("host", "")).strip()[:253],
            "port": port or port_text[:5],
            "transport": transport,
            "tls": tls,
            "verify": verify,
            "ca": ca if not error else pasted[:MAX_CA],
        }
        return settings, errors

    @staticmethod
    def describe(settings):
        how = settings["transport"].upper()
        if settings["tls"]:
            check = "certificate checked" if settings["verify"] else "certificate NOT checked"
            how = f"TCP with TLS ({check})"
        return f"{settings['host']}:{settings['port']}, {how}"

    @staticmethod
    def warnings(settings, max_event_bytes):
        out = []
        if settings["transport"] == "udp" and max_event_bytes > UDP_SAFE:
            out.append(
                f"UDP: many receivers take at most {UDP_SAFE // 1024} KiB per message, and the"
                f" largest event is {max_event_bytes // 1024} KiB (Settings). Larger ones may be"
                " cut or lost; UDP also gives no word when something is lost."
            )
        if settings["tls"] and not settings["verify"]:
            out.append(
                "The certificate isn't checked: anyone between here and the log server could"
                " read or change what is sent."
            )
        if settings["transport"] == "tcp" and not settings["tls"]:
            out.append("Plain TCP: what is sent can be read on the way. TLS is safer.")
        return out


TYPES = {t.name: t for t in (Syslog,)}


# ------------------------------------------------------------ servers


def servers(con):
    rows = con.execute("SELECT * FROM log_servers ORDER BY id").fetchall()
    out = []
    for row in rows:
        kind = TYPES.get(row["type"])
        if kind is None:
            continue
        try:
            settings = {**kind.defaults(), **json.loads(row["settings"])}
        except ValueError:
            settings = kind.defaults()
        sources = {
            r["source"]
            for r in con.execute(
                "SELECT source FROM log_server_sources WHERE server_id = ?", (row["id"],)
            )
        }
        out.append(
            {
                "id": row["id"],
                "name": row["name"],
                "type": row["type"],
                "kind": kind,
                "enabled": bool(row["enabled"]),
                "settings": settings,
                "sources": sources,
            }
        )
    return out


def server(con, server_id):
    return next((s for s in servers(con) if s["id"] == server_id), None)


def clean_name(text):
    text = str(text or "").strip()
    if not NAME.match(text):
        return text[:40], "The name must be letters, digits, spaces or . _ ( ) -, up to 40."
    return text, None


def create(con, name, kind, settings):
    now = db.now()
    cur = con.execute(
        "INSERT INTO log_servers (name, type, enabled, settings, created, updated)"
        " VALUES (?, ?, 1, ?, ?, ?)",
        (name, kind, json.dumps(settings), now, now),
    )
    return cur.lastrowid


def update(con, server_id, name, settings):
    con.execute(
        "UPDATE log_servers SET name = ?, settings = ?, updated = ? WHERE id = ?",
        (name, json.dumps(settings), db.now(), server_id),
    )


def set_enabled(con, server_id, on):
    con.execute(
        "UPDATE log_servers SET enabled = ?, updated = ? WHERE id = ?",
        (int(on), db.now(), server_id),
    )


def set_source(con, server_id, source, on):
    if on:
        con.execute(
            "INSERT OR IGNORE INTO log_server_sources (server_id, source) VALUES (?, ?)",
            (server_id, source),
        )
    else:
        con.execute(
            "DELETE FROM log_server_sources WHERE server_id = ? AND source = ?",
            (server_id, source),
        )


def delete(con, server_id):
    con.execute("DELETE FROM log_servers WHERE id = ?", (server_id,))


# ------------------------------------------------------------ sources


def available(root):
    """What can be exported now: the live honeypots (by log folder), the DNS
    resolver and the firewall. Each: key (what is stored), segment (what the
    runner gets), title, kind, folder."""
    out = []
    for f in logfolders.allotted(root):
        if f["state"] != "live":
            continue
        prefix = f["folder"].split("-", 1)[0]
        if prefix in CORE_SOURCES:
            out.append(
                {
                    "key": prefix,
                    "segment": prefix,
                    "title": CORE_SOURCES[prefix],
                    "kind": "resolver" if prefix == "dns" else "firewall",
                    "folder": f["folder"],
                }
            )
        else:
            out.append(
                {
                    "key": f["folder"],
                    "segment": prefix,
                    "title": f"{f['title']} ({prefix.upper()})",
                    "kind": "honeypot",
                    "folder": f["folder"],
                }
            )
    order = {"honeypot": 0, "resolver": 1, "firewall": 2}
    return sorted(out, key=lambda s: (order[s["kind"]], s["segment"]))


def held_bytes(root, sources):
    """What the events files hold now, from the parser's summaries."""
    total = 0
    for s in sources:
        summary = honeypots.read_summary(root, s["folder"]) or {}
        total += summary.get("export", {}).get("bytes", 0)
    return total


# ------------------------------------------------------------ the runner


def apply_params(con, root, node=None):
    """exports_apply's input: every server, its sources as segments (only the
    ones live now), the install name and the largest event."""
    live = {s["key"]: s["segment"] for s in available(root)}
    out = []
    for s in servers(con):
        out.append(
            {
                "id": s["id"],
                "name": s["name"],
                "type": s["type"],
                "on": s["enabled"],
                "settings": s["settings"],
                "sources": sorted({live[k] for k in s["sources"] if k in live}),
            }
        )
    return {"install": install_name(con, node), "max_event": max_event(con), "servers": out}


# ------------------------------------------------------------ status


def status(con, metrics, server_list):
    """Each server's state from Fluent Bit's counters (metrics: {alias: {...}},
    or None when Fluent Bit isn't running): {id: {...}}. The counters only
    count, so the time of the last send is noted here when sent goes up."""
    out = {}
    for s in server_list:
        seen = _seen(con, s["id"])
        st = {"state": "off", "sent": None, "retries": None, "errors": None, "dropped": None,
              "last_sent": seen.get("at")}  # fmt: skip
        m = (metrics or {}).get(f"s{s['id']}")
        if s["enabled"] and m is None:
            st["state"] = "not running"
        elif s["enabled"]:
            sent, retries = _count(m.get("proc_records")), _count(m.get("retries"))
            st.update(
                sent=sent,
                retries=retries,
                errors=_count(m.get("errors")),
                dropped=_count(m.get("dropped_records")),
            )
            # Fluent Bit's counters start again from 0 when it restarts: its
            # start time (from its uptime) tells, or else counters going down.
            up = m.get("uptime")
            started = round(db.now() - up) if type(up) is int and up >= 0 else None
            restarted = (
                started is not None
                and abs(started - seen.get("started", started)) > 10
                or sent < seen.get("records", 0)
                or retries < seen.get("retries", 0)
            )
            before = {} if restarted else seen
            stuck = retries > before.get("retries", retries) and sent == before.get("records")
            st["state"] = "retrying" if stuck else "sending"
            new_start = started is not None and "started" not in seen
            changed = sent != seen.get("records") or retries != seen.get("retries")
            if restarted or new_start or changed:
                if sent > before.get("records", 0):
                    st["last_sent"] = db.now()
                note = {"records": sent, "retries": retries, "at": st["last_sent"]}
                if started is not None:
                    note["started"] = started
                db.set_setting(con, f"export_seen_{s['id']}", json.dumps(note))
        out[s["id"]] = st
    return out


def _seen(con, server_id):
    try:
        data = json.loads(db.get_setting(con, f"export_seen_{server_id}", "{}"))
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def _count(value):
    return value if type(value) is int and value >= 0 else 0
