# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 jdmoore0883
"""The lists the Midway downloads: known-bad names, and DNS over HTTPS servers.

The lists themselves (name, address, on or off) are rows in the central
database, edited on the resolver's page. The job worker's updater (a thread of
its own, so a slow download never holds up a job) fetches each one once a day
and keeps its names in <database folder>/lists/<id>.sqlite: built beside the
old copy and swapped in whole, so a download that fails changes nothing.

Nothing is blocked. A lookup is flagged when its name, or a name in its answer
(a CNAME's target, for example), or a name above either, is on a list that is
on. The lists are in order of priority: the first match gives the lookup its
colour, and every match is named. That is worked out when the page is shown, so older
lookups are flagged too once a list has the name.

One more list of its own kind (doh) holds the addresses of known DNS over
HTTPS servers. It is fetched the same way, into <id>.txt, then passed to the
firewall by the worker between jobs (push), which blocks port 443 to them for
every honeypot. It is always on; only its address can be changed.

What is downloaded isn't trusted: https only, limits on size, time and
number of names, and only lines that are proper names are kept.
"""

import contextlib
import ipaddress
import logging
import os
import re
import sqlite3
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

from . import db

log = logging.getLogger("funhau5.blocklists")

MAX_LISTS = 20
# The colours a list can have; app.css gives each one its shade (flag-<name>).
COLORS = ("red", "orange", "yellow", "green", "blue", "purple", "pink", "grey")
NAME_MAX = 60
URL_MAX = 500
UPDATE_SECONDS = 86400
RETRY_SECONDS = 3600  # after a failed download
MAX_BYTES = 64 * 2**20
MAX_NAMES = 3_000_000
MAX_ADDRESSES = 4000  # the runner's limit too
PUSH_RETRY_SECONDS = 600  # after the firewall didn't take the addresses
SOCKET_SECONDS = 30
DOWNLOAD_SECONDS = 600
CACHE_NAMES = 200_000
# Says nothing about what is asking.
USER_AGENT = "blocklist-updater/1.0"


class ListError(Exception):
    """Why a list couldn't be updated, in words for the resolver's page."""


def folder_of(database):
    return Path(database).parent / "lists"


# ------------------------------------------------------------ the list of lists


def listing(con, kind="names"):
    """The lists of one kind (names or doh), or of every kind (None), in
    order of priority."""
    rows = con.execute(
        "SELECT * FROM blocklists WHERE kind = ? OR ? IS NULL ORDER BY position, id", (kind,) * 2
    )
    return [dict(r) for r in rows]


def get(con, list_id):
    row = con.execute("SELECT * FROM blocklists WHERE id = ?", (list_id,)).fetchone()
    return dict(row) if row else None


def file_of(folder, row):
    return Path(folder) / f"{row['id']}.{'txt' if row['kind'] == 'doh' else 'sqlite'}"


def clean(con, form, list_id=None):
    """The add or change form: (values, errors). list_id: the one changed."""
    values = {
        "name": " ".join(form.get("name", "").split()),
        "url": form.get("url", "").strip(),
        "enabled": int(list_id is None or form.get("enabled") == "1"),
    }
    errors = []
    row = get(con, list_id) if list_id is not None else None
    others = [r for r in listing(con) if r["id"] != list_id]
    values["color"] = form.get("color") or (row["color"] if row else next_color(others))
    if row and row["kind"] == "doh":
        values.update(name=row["name"], enabled=1, color=row["color"])
    if not values["name"] or len(values["name"]) > NAME_MAX or not values["name"].isprintable():
        errors.append(f"Give the list a name of up to {NAME_MAX} characters.")
    elif values["name"].lower() in {r["name"].lower() for r in others}:
        errors.append("Another list has that name.")
    if not _url_ok(values["url"]):
        errors.append("The address must be a full https:// address, without a login in it.")
    elif values["url"] in {r["url"] for r in others}:
        errors.append("That address is on the list already.")
    if values["color"] not in COLORS:
        errors.append("Pick one of the colours.")
    if list_id is None and len(others) >= MAX_LISTS:
        errors.append(f"There can be up to {MAX_LISTS} lists.")
    return values, errors


def next_color(rows):
    """A colour no list has yet, for a new one."""
    used = {r["color"] for r in rows}
    return next((c for c in COLORS if c not in used), COLORS[0])


def _url_ok(url):
    if not 0 < len(url) <= URL_MAX or not re.fullmatch(r"[\x21-\x7e]+", url):
        return False
    try:
        parts = urlsplit(url)
        _ = parts.port  # raises if it isn't a number
    except ValueError:
        return False
    return parts.scheme == "https" and bool(parts.hostname) and "@" not in parts.netloc


def add(con, values):
    """At the bottom: the lowest priority."""
    return con.execute(
        "INSERT INTO blocklists (name, url, enabled, color, position) VALUES (:name, :url,"
        " :enabled, :color, (SELECT COALESCE(MAX(position), 0) + 1 FROM blocklists))",
        values,
    ).lastrowid


def move(con, list_id, step):
    """One place up (step -1) or down (1) among the lists of names."""
    with db.transaction(con):
        ids = [r["id"] for r in listing(con)]
        if list_id not in ids:
            return
        here = ids.index(list_id)
        there = here + step
        if 0 <= there < len(ids):
            ids[here], ids[there] = ids[there], ids[here]
            con.executemany(
                "UPDATE blocklists SET position = ? WHERE id = ?", list(enumerate(ids, 1))
            )


def change(con, list_id, values):
    """A new address starts afresh: the old one's names no longer count."""
    with db.transaction(con):
        con.execute(
            "UPDATE blocklists SET checked = NULL, updated = NULL, entries = NULL, etag = NULL,"
            " error = NULL WHERE id = ? AND url <> ?",
            (list_id, values["url"]),
        )
        con.execute(
            "UPDATE blocklists SET name = :name, url = :url, enabled = :enabled,"
            " color = :color WHERE id = :id",
            dict(values, id=list_id),
        )


def remove(con, list_id):
    """Its file goes at the updater's next look (tidy)."""
    con.execute("DELETE FROM blocklists WHERE id = ?", (list_id,))


def ask(con, list_id):
    """Update it (and the firewall, if that failed) as soon as possible."""
    con.execute(
        "UPDATE blocklists SET wanted = 1, push_tried = NULL WHERE id = ? AND enabled = 1",
        (list_id,),
    )


def waiting(row):
    """True while its update is asked for or its first one is to come."""
    return bool(row["enabled"] and (row["wanted"] or row["checked"] is None))


def busy(row):
    """True while its page should look again: an update or the firewall is on its way."""
    return waiting(row) or (_to_push(row) and row["push_error"] is None)


def _to_push(row):
    """True if the firewall doesn't have the addresses as they are now."""
    return bool(
        row["kind"] == "doh"
        and row["updated"] is not None
        and row["changed"] is not None
        and (row["pushed"] is None or row["pushed"] < row["changed"])
    )


# ------------------------------------------------------------ which names are flagged


# Where the name is in an answer's text ("CNAME www.example.com.").
_NAME_AT = {"CNAME": 1, "DNAME": 1, "NS": 1, "PTR": 1, "MX": 2, "HTTPS": 2, "SVCB": 2, "SRV": 4}


def answer_name(line):
    """The name an answer points to, or None (an address or text has none)."""
    words = line.split()
    at = _NAME_AT.get(words[0]) if words else None
    if at is None or len(words) <= at:
        return None
    return words[at].rstrip(".") or None


class Matcher:
    """Looks names up in the lists that are on. One per request; what it finds
    is remembered across requests until a list changes."""

    _lock = threading.Lock()
    _key = None
    _found = ({}, {})  # names, answers: the lists each is on

    def __init__(self, con, folder):
        self.lists = {}
        self._dbs = []
        key = [str(folder)]
        for row in listing(con):
            path = file_of(folder, row)
            if not row["enabled"] or row["updated"] is None:
                continue
            try:
                stamp = path.stat()
                names = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro&immutable=1", uri=True)
            except (OSError, sqlite3.Error) as e:
                log.warning("list %s can't be read: %s", row["id"], e)
                continue
            self.lists[row["id"]] = {"name": row["name"], "color": row["color"]}
            self._dbs.append((row["id"], names))
            key.append((row["id"], stamp.st_mtime_ns, stamp.st_size))
        with Matcher._lock:
            if Matcher._key != key:
                Matcher._key, Matcher._found = key, ({}, {})
            self._cache, self._answers = Matcher._found

    def close(self):
        for _, names in self._dbs:
            names.close()

    def of(self, name):
        """The lists it is on (often none), highest priority first: name, color."""
        return [self.lists[i] for i in self._ids(name)] if name else []

    def all_of(self, name, answers):
        """The lists a name, or any of the answers it got, is on."""
        found = {*self._ids(name), *(i for a in answers if a for i in self._ids_in(a))}
        return [v for i, v in self.lists.items() if i in found]

    def lookup(self, name, answer):
        """One lookup's flags: color (the first match's, or None), on (the
        lists its name is on) and answers: [(line, the lists its name is on)]."""
        found = set(self._ids(name)) if name else set()
        answers = []
        for line in (answer or "").split("\n"):
            target = answer_name(line)
            found.update(self._ids(target) if target else ())
            answers.append((line, self.of(target)))
        color = next((v["color"] for i, v in self.lists.items() if i in found), None)
        return {"color": color, "on": self.of(name), "answers": answers}

    def flagged(self, name, answer):
        """The first list it matches (its id), or 0. For the "Flagged only"
        filter and the charts: run once per lookup in the range."""
        if not self._dbs:
            return 0
        found = self._cache.get(name)
        if found is None:
            found = self._ids(name) if name else ()
        # Only an address is the usual answer, with nothing to look up.
        if answer and not (answer.startswith("A ") and "\n" not in answer):
            more = self._answers.get(answer)
            if more is None:
                more = self._ids_in(answer)
            if more:
                found = {*found, *more}
        return next((i for i in self.lists if i in found), 0) if found else 0

    def _ids_in(self, answer):
        targets = {answer_name(line) for line in answer.split("\n")}
        found = tuple({i for t in targets if t for i in self._ids(t)})
        if len(self._answers) >= CACHE_NAMES:
            self._answers.clear()
        self._answers[answer] = found
        return found

    def _ids(self, name):
        found = self._cache.get(name)
        if found is None:
            found = self._look_up(name)
            if len(self._cache) >= CACHE_NAMES:
                self._cache.clear()
            self._cache[name] = found
        return found

    def _look_up(self, name):
        labels = name.lower().rstrip(".").split(".")[-127:]
        names = [".".join(labels[i:]) for i in range(len(labels))]
        sql = f"SELECT 1 FROM names WHERE name IN ({','.join('?' * len(names))}) LIMIT 1"  # noqa: S608
        found = []
        for list_id, con in self._dbs:
            try:
                if con.execute(sql, names).fetchone():
                    found.append(list_id)
            except sqlite3.Error as e:
                log.warning("list %s can't be read: %s", list_id, e)
        return tuple(found)


# ------------------------------------------------------------ reading a list

_LABEL = re.compile(r"[a-z0-9_-]{1,63}")
_DNSMASQ = re.compile(r"(?:local|server|address)=/(.+)/[^/]*")
_ADBLOCK = re.compile(r"\|\|([^\^/$]+)\^?(?:\$.*)?")


def _name(text, single=False):
    """A proper name in lower case, or None. single: a top-level domain alone
    is fine (written as a wildcard)."""
    text = text.lower().rstrip(".")
    if not text.isascii():
        try:
            text = text.encode("idna").decode("ascii")
        except UnicodeError:
            return None
    labels = text.split(".")
    if len(text) > 253 or (len(labels) < 2 and not single) or labels[-1].isdigit():
        return None
    return text if all(_LABEL.fullmatch(x) for x in labels) else None


def names_in(line):
    """The names on one line of a list: [] if it has none (a comment), None
    if it makes no sense. Knows plain names, *.name, hosts files, dnsmasq and
    Adblock lines."""
    line = re.split(r"\s#", line.strip(), maxsplit=1)[0].strip()
    if not line or line[0] in "#!;[" or line.startswith("@@"):
        return []
    match = _ADBLOCK.fullmatch(line)
    if match:
        found = [_name(match.group(1).removeprefix("*."), single=True)]
    elif match := _DNSMASQ.fullmatch(line):
        found = [_name(x, single=True) for x in match.group(1).split("/")]
    else:
        words = line.split()
        if len(words) == 1:
            found = [_name(line.removeprefix("*."), single=line.startswith("*."))]
        else:
            try:
                ipaddress.ip_address(words[0])
            except ValueError:
                return None
            return [n for n in map(_name, words[1:]) if n]  # not localhost and the like
    return None if None in found else found


def build(source, target):
    """Make the database of names from a downloaded list; how many there are."""
    good = bad = 0

    def rows():
        nonlocal good, bad
        with open(source, encoding="utf-8-sig", errors="replace") as lines:
            for line in lines:
                found = names_in(line)
                if found is None:
                    bad += 1
                    continue
                good += len(found)
                if good > MAX_NAMES:
                    raise ListError(f"It has more than {MAX_NAMES:,} names.")
                for name in found:
                    yield (name,)

    Path(target).unlink(missing_ok=True)
    con = sqlite3.connect(target)
    try:
        con.execute("PRAGMA journal_mode = OFF")
        con.execute("CREATE TABLE names (name TEXT PRIMARY KEY) WITHOUT ROWID")
        con.executemany("INSERT OR IGNORE INTO names VALUES (?)", rows())
        con.commit()
        if good == 0 or bad > good:
            raise ListError("What came back isn't a list of names.")
        return con.execute("SELECT COUNT(*) FROM names").fetchone()[0]
    finally:
        con.close()


def build_addresses(source, target):
    """The public IPv4 addresses in a downloaded list, sorted, one per line
    (comments, IPv6 and private ones left out); how many there are."""
    found, bad = set(), 0
    with open(source, encoding="utf-8-sig", errors="replace") as lines:
        for line in lines:
            line = line.split("#", 1)[0].split()
            if not line:
                continue
            try:
                address = ipaddress.ip_address(line[0])
            except ValueError:
                bad += 1
                continue
            if address.version == 4 and address.is_global and not address.is_multicast:
                found.add(address)
            if len(found) > MAX_ADDRESSES:
                raise ListError(f"It has more than {MAX_ADDRESSES:,} addresses.")
    if not found or bad > len(found):
        raise ListError("What came back isn't a list of addresses.")
    Path(target).write_text("".join(f"{a}\n" for a in sorted(found)), encoding="ascii")
    return len(found)


# ------------------------------------------------------------ fetching


class _HttpsOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.lower().startswith("https://"):
            raise ListError("The address sends on to one without https.")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def download(url, etag, target):
    """Fetch a list into the file target. Returns (changed, etag): not changed
    if the server says it is still the one with the etag given."""
    if not _url_ok(url):
        raise ListError("The address isn't a full https:// address.")
    headers = {"User-Agent": USER_AGENT}
    if etag:
        headers["If-None-Match"] = etag
    opener = urllib.request.build_opener(_HttpsOnly)
    deadline = time.monotonic() + DOWNLOAD_SECONDS
    try:
        request = urllib.request.Request(url, headers=headers)  # noqa: S310 (https, checked)
        with opener.open(request, timeout=SOCKET_SECONDS) as answer, open(target, "wb") as out:
            size = 0
            while chunk := answer.read(65536):
                size += len(chunk)
                if size > MAX_BYTES:
                    raise ListError(f"It is larger than {MAX_BYTES // 2**20} MiB.")
                if time.monotonic() > deadline:
                    raise ListError("The download took too long.")
                out.write(chunk)
            expected = answer.headers.get("Content-Length", "")
            if expected.isdigit() and int(expected) != size:
                raise ListError("The download was cut short.")
            return True, (answer.headers.get("ETag") or "")[:200] or None
    except urllib.error.HTTPError as e:
        if e.code == 304 and etag:
            return False, etag
        raise ListError(f"The server answered {e.code}.") from None
    except urllib.error.URLError as e:
        raise ListError(f"The server can't be reached: {e.reason}") from None
    except (OSError, ValueError) as e:
        raise ListError(f"The download failed: {e}") from None


# ------------------------------------------------------------ the updater


def due(con, folder):
    """The lists to update now."""
    found = []
    for row in listing(con, None):
        if not row["enabled"]:
            continue
        wait = RETRY_SECONDS if row["error"] else UPDATE_SECONDS
        lost = row["updated"] is not None and not file_of(folder, row).is_file()
        if waiting(row) or db.now() - row["checked"] >= wait or (lost and not row["error"]):
            found.append(row)
    return found


def update(con, fetch, folder, row):
    """Update one list. fetch: download(), or a back end's own."""
    final = file_of(folder, row)
    text, part = folder / f"{row['id']}.download", folder / f"{row['id']}.part"
    etag = row["etag"] if row["updated"] is not None and final.is_file() else None
    entries, error, changed = row["entries"], None, False
    try:
        changed, etag = fetch(row["url"], etag, text)
        if changed:
            entries = (build_addresses if row["kind"] == "doh" else build)(text, part)
            if row["kind"] == "doh" and final.is_file():
                changed = final.read_bytes() != part.read_bytes()
    except ListError as e:
        error = str(e)
    except Exception as e:
        log.exception("list %s failed", row["id"])
        error = f"It couldn't be updated: {e}"
    try:
        with db.transaction(con):
            now = get(con, row["id"])
            if now is None or now["url"] != row["url"]:
                return  # removed or changed while it was fetched
            if error is None and changed:
                os.replace(part, final)
                con.execute("UPDATE blocklists SET changed = ? WHERE id = ?", (db.now(), row["id"]))
            if error is None:
                con.execute(
                    "UPDATE blocklists SET wanted = 0, checked = ?, updated = ?, entries = ?,"
                    " etag = ?, error = NULL WHERE id = ?",
                    (db.now(), db.now(), entries, etag, row["id"]),
                )
            else:
                con.execute(
                    "UPDATE blocklists SET wanted = 0, checked = ?, error = ? WHERE id = ?",
                    (db.now(), error[:300], row["id"]),
                )
    finally:
        for path in (text, part):
            path.unlink(missing_ok=True)
    if error:
        log.warning("list %s (%s) not updated: %s", row["id"], row["name"], error)
    else:
        log.info("list %s (%s) up to date: %s names", row["id"], row["name"], entries)


def tidy(con, folder):
    """Delete what belongs to no list, and what an update left half done."""
    keep = {file_of(folder, r).name for r in listing(con, None)}
    for path in folder.iterdir():
        if path.is_file() and path.name not in keep:
            with contextlib.suppress(OSError):
                path.unlink()


def push_due(con):
    """The list the firewall should get now, or None."""
    for row in listing(con, "doh"):
        tried = row["push_tried"]
        if _to_push(row) and (tried is None or db.now() - tried >= PUSH_RETRY_SECONDS):
            return row
    return None


def push(con, backend, folder, row):
    """Pass the addresses to the firewall. The worker does it between jobs,
    like the status checks: one firewall change at a time."""
    ok, message = False, "The update gave no result."
    try:
        addresses = file_of(folder, row).read_text(encoding="ascii").split()
        for event in backend.run_action("doh_servers", {"addresses": ",".join(addresses)}):
            if event.get("type") == "result":
                ok, message = event.get("ok") is True, str(event.get("message", ""))
    except Exception as e:  # it must not stop the worker
        log.exception("the DNS over HTTPS servers couldn't be passed on")
        message = f"The update failed: {e}"
    con.execute(
        "UPDATE blocklists SET push_tried = ?, push_error = ?, pushed = ? WHERE id = ?",
        (
            db.now(),
            None if ok else message[:500],
            row["changed"] if ok else row["pushed"],
            row["id"],
        ),
    )
    if ok:
        log.info("%s", message)
    elif message[:500] != row["push_error"]:  # not the same line every 10 minutes
        log.warning("the firewall didn't get the DNS over HTTPS servers: %s", message)


def run_updater(settings, fetch, stop, poll=5.0):
    """The worker's thread: update what is due, until stop."""
    folder = folder_of(settings["DATABASE"])
    con = db.connect(settings["DATABASE"])
    try:
        while not stop.is_set():
            try:
                folder.mkdir(exist_ok=True)
                tidy(con, folder)
                for row in due(con, folder):
                    if stop.is_set():
                        break
                    update(con, fetch, folder, row)
            except Exception:  # it must not stop
                log.exception("the lists couldn't be updated")
                stop.wait(60)
            stop.wait(poll)
    finally:
        con.close()
