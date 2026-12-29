# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 jdmoore0883
"""One honeypot's events, read from its database on the log disk.

The parser (funhau5-logparse, as fortuneteller) writes
<logs>/<folder>/db/events.sqlite; the Midway (barker, in the fortuneteller
group) only reads it: opened read-only, every query cut off after
a few seconds so a slow one can't hold the parser up for long. What is in it
came from honeypots: the pages escape it (Jinja does), and nothing here
trusts its shape beyond the parser's own checks.
"""

import ipaddress
import sqlite3
import time
from pathlib import Path

from .honeypots import LOG_FOLDER

# Chart and list ranges: name -> (seconds, chart bucket in seconds, label).
RANGES = {
    "24h": (86400, 600, "24 hours"),
    "7d": (7 * 86400, 3600, "7 days"),
    "30d": (30 * 86400, 4 * 3600, "30 days"),
}
DEFAULT_RANGE = "24h"
# The front page's Activity column: name -> (seconds, label). Counted again at
# every refresh, so they stay short; 24 hours comes from the parser's summary.
ACTIVITY = {
    "15m": (900, "15 minutes"),
    "1h": (3600, "1 hour"),
    "6h": (6 * 3600, "6 hours"),
    "24h": (86400, "24 hours"),
}
DEFAULT_ACTIVITY = "1h"
PAGE_SIZE = 50
TOP = 10
QUERY_SECONDS = 2.0
# The DNS charts check every lookup in the range against the blocklists, slow
# the first time. Still well under the 10 seconds the parser waits.
FLAGGED_SECONDS = 5.0
BUSY_MS = 2000
NAME_MAX = 255


class EventsError(Exception):
    pass


def path_of(root, folder):
    """The database of one log folder, or None if the name doesn't fit."""
    if not isinstance(folder, str) or not LOG_FOLDER.match(folder):
        return None
    return Path(root) / folder / "db" / "events.sqlite"


def open_ro(root, folder, flagged=None, seconds=QUERY_SECONDS):
    """flagged: gives the blocklist a lookup (name, answer) is on, or 0.
    seconds: the time limit for everything asked of it."""
    path = path_of(root, folder)
    if path is None:
        raise EventsError("Not a log folder.")
    if not path.is_file():
        raise EventsError("No events yet: the parser hasn't written this honeypot's database.")
    try:
        con = sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True, timeout=BUSY_MS / 1000)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA query_only = 1")
        if flagged is not None:
            con.create_function("flagged", 2, flagged, deterministic=True)
    except sqlite3.Error as e:
        raise EventsError(f"The events database can't be opened: {e}") from None
    deadline = time.monotonic() + seconds
    # Called every 10,000 steps; a non-zero answer stops the query.
    con.set_progress_handler(lambda: int(time.monotonic() > deadline), 10000)
    return con


def _query(con, sql, args=()):
    try:
        return con.execute(sql, args).fetchall()
    except sqlite3.OperationalError as e:
        if "interrupted" in str(e):
            raise EventsError("That took too long; narrow it down.") from None
        raise EventsError(f"The events database couldn't be read: {e}") from None
    except sqlite3.DatabaseError as e:
        raise EventsError(f"The events database couldn't be read: {e}") from None


def range_of(name):
    return name if name in RANGES else DEFAULT_RANGE


def activity_of(name):
    return name if name in ACTIVITY else DEFAULT_ACTIVITY


def totals(con, seconds, now):
    """Hits and unique sources in the last so many seconds."""
    sql = "SELECT COUNT(*), COUNT(DISTINCT src) FROM events WHERE t >= ?"
    return tuple(_query(con, sql, (now - seconds,))[0])


def hits_series(con, range_name, now):
    """Hits and unique sources per bucket over the range, oldest first.

    Every bucket is there, empty ones as 0, so the chart has no gaps."""
    seconds, step, _ = RANGES[range_of(range_name)]
    end = int(now // step) * step + step
    start = end - seconds
    rows = _query(
        con,
        "SELECT CAST(t / ? AS INTEGER) * ? AS b, COUNT(*), COUNT(DISTINCT src)"
        " FROM events WHERE t >= ? AND t < ? GROUP BY b",
        (step, step, start, end),
    )
    found = {int(r[0]): (r[1], r[2]) for r in rows}
    return [[b, *found.get(b, (0, 0))] for b in range(start, end, step)]


def top(con, column, range_name, now, limit=TOP):
    """The most frequent sources or ports in the range: [(value, hits)]."""
    if column not in ("src", "port", "name"):
        raise ValueError(column)
    seconds = RANGES[range_of(range_name)][0]
    rows = _query(
        con,
        f"SELECT {column}, COUNT(*) AS n FROM events"  # noqa: S608 (fixed names)
        f" WHERE t >= ? AND {column} IS NOT NULL GROUP BY {column} ORDER BY n DESC LIMIT ?",
        (now - seconds, limit),
    )
    return [(r[0], r[1]) for r in rows]


# What became of a lookup, for the DNS charts: label -> the results in it.
OUTCOMES = {
    "Answered": ("NOERROR",),
    "No such name": ("NXDOMAIN",),
    "Failed": ("SERVFAIL", "NOREPLY"),
    "Other": (),  # everything else
}


def flagged_series(con, lists, range_name, now):
    """Flagged lookups per bucket over the range, oldest first: one count for
    each blocklist in lists (ids). A lookup counts once, for its first match."""
    seconds, step, _ = RANGES[range_of(range_name)]
    end = int(now // step) * step + step
    start = end - seconds
    rows = _query(
        con,
        "SELECT CAST(t / ? AS INTEGER) * ? AS b, flagged(name, answer) AS l, COUNT(*)"
        " FROM events WHERE t >= ? AND t < ? AND flagged(name, answer) GROUP BY b, l",
        (step, step, start, end),
    )
    found = {(int(b), list_id): n for b, list_id, n in rows}
    return [[b, *(found.get((b, i), 0) for i in lists)] for b in range(start, end, step)]


def top_flagged(con, range_name, now, limit=TOP):
    """The flagged names looked up most: dicts of name, lookups, honeypots and
    answers (some of the flagged lookups' answers, to say which lists)."""
    since = now - RANGES[range_of(range_name)][0]
    # +name: read the range in time order, not the whole index of names.
    rows = _query(
        con,
        "SELECT name, COUNT(*) AS lookups, COUNT(DISTINCT src) AS honeypots FROM events"
        " WHERE t >= ? AND name IS NOT NULL AND flagged(name, answer)"
        " GROUP BY +name ORDER BY lookups DESC, name LIMIT ?",
        (since, limit),
    )
    out = [dict(r) for r in rows]
    for row in out:
        answers = _query(
            con,
            "SELECT DISTINCT answer FROM events"
            " WHERE name = ? AND t >= ? AND flagged(name, answer) LIMIT 50",
            (row["name"], since),
        )
        row["answers"] = [a[0] for a in answers]
    return out


def outcomes(con, range_name, now, limit=TOP):
    """Lookups by record type and outcome, the most common types first:
    [(type, total, [count per OUTCOMES])]; the types past limit in one row."""
    rows = _query(
        con,
        "SELECT rtype, result, COUNT(*) FROM events WHERE t >= ? AND parsed GROUP BY rtype, result",
        (now - RANGES[range_of(range_name)][0],),
    )
    place = {r: i for i, results in enumerate(OUTCOMES.values()) for r in results}
    types = {}
    for rtype, result, n in rows:
        counts = types.setdefault(rtype or "unknown", [0] * len(OUTCOMES))
        counts[place.get(result, len(OUTCOMES) - 1)] += n
    ordered = sorted(types.items(), key=lambda x: (-sum(x[1]), x[0]))
    out, rest = ordered[:limit], ordered[limit:]
    if rest:
        out.append((f"{len(rest)} more", [sum(c) for c in zip(*(c for _, c in rest), strict=True)]))
    return [(rtype, sum(counts), counts) for rtype, counts in out]


def clean_filters(args, dns=False):
    """The list's filters from the query string; anything that doesn't fit
    is dropped (and named in errors). dns: the resolver's lookups, filtered
    by name (it and everything under it) or flagged only, instead of port."""
    out = {"range": range_of(args.get("range", "")), "src": None, "port": None, "name": None}
    errors = []
    src = (args.get("src") or "").strip()
    if src:
        try:
            out["src"] = str(ipaddress.ip_address(src))
        except ValueError:
            errors.append("The source isn't an IP address.")
    if dns:
        out["flagged"] = args.get("flagged") == "1"
        name = (args.get("name") or "").strip().lower()
        name = name.rstrip(".") or name[:1]  # "." alone is the root
        if len(name) > NAME_MAX:
            errors.append("The name is too long.")
        elif name:
            out["name"] = name
        return out, errors
    port = (args.get("port") or "").strip()
    if port:
        if port.isdigit() and 0 <= int(port) <= 65535:
            out["port"] = int(port)
        else:
            errors.append("The port isn't a number from 0 to 65535.")
    return out, errors


def _where(filters, now):
    where = ["t >= ?"]
    args = [now - RANGES[filters["range"]][0]]
    if filters["src"] is not None:
        where.append("src = ?")
        args.append(filters["src"])
    if filters["port"] is not None:
        where.append("port = ?")
        args.append(filters["port"])
    if filters.get("name") is not None:
        # substr, not LIKE: nothing in a name is a wildcard.
        where.append("(name = ? OR substr(name, -length(?)) = ?)")
        under = "." + filters["name"]
        args += [filters["name"], under, under]
    if filters.get("flagged"):
        where.append("flagged(name, answer)")
    return " AND ".join(where), args


def count(con, filters, now):
    """How many events match the filters."""
    where, args = _where(filters, now)
    return _query(con, f"SELECT COUNT(*) FROM events WHERE {where}", args)[0][0]  # noqa: S608


def page(con, filters, now, limit=PAGE_SIZE, offset=0, dns=False):
    """One page of the matching events, newest first. dns: with a lookup's
    own columns."""
    more = ", name, rtype, result, answer, dropped" if dns else ""
    where, args = _where(filters, now)
    rows = _query(
        con,
        f"SELECT id, t, src, sport, port, detail, parsed{more} FROM events"  # noqa: S608 (fixed parts)
        f" WHERE {where} ORDER BY t DESC, id DESC LIMIT ? OFFSET ?",
        (*args, limit, offset),
    )
    return [dict(r) for r in rows]
