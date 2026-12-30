# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 jdmoore0883
"""The central database (SQLite): settings, sessions, login failures, jobs,
the firewall's last status, the honeypots' register, the list of blocklists,
the log servers (Bigtop exports).

The Midway and the job worker share one file. Each connection is in
autocommit mode; anything that must not interleave uses BEGIN IMMEDIATE.
The tables are created or upgraded when the app or the worker starts.
"""

import os
import sqlite3
import time
from contextlib import contextmanager

SCHEMA_VERSION = 14

SCHEMA = """
CREATE TABLE settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
-- Only a hash of the session ID is kept: a copy of the database can't be
-- used to take over a live session.
CREATE TABLE sessions (
    id_hash   TEXT PRIMARY KEY,
    user      TEXT NOT NULL,
    csrf      TEXT NOT NULL,
    created   REAL NOT NULL,
    last_seen REAL NOT NULL,
    source    TEXT
);
CREATE TABLE login_failures (
    id     INTEGER PRIMARY KEY,
    at     REAL NOT NULL,
    user   TEXT NOT NULL,
    source TEXT
);
CREATE TABLE jobs (
    id           INTEGER PRIMARY KEY,
    kind         TEXT NOT NULL,
    params       TEXT NOT NULL,
    state        TEXT NOT NULL CHECK (state IN ('queued', 'running', 'done', 'failed')),
    requested_by TEXT NOT NULL,
    created      REAL NOT NULL,
    started      REAL,
    finished     REAL,
    step         INTEGER,
    steps        INTEGER,
    message      TEXT,
    result       TEXT
);
CREATE INDEX jobs_state ON jobs (state, id);
CREATE TABLE job_events (
    id      INTEGER PRIMARY KEY,
    job_id  INTEGER NOT NULL REFERENCES jobs (id) ON DELETE CASCADE,
    at      REAL NOT NULL,
    type    TEXT NOT NULL,
    message TEXT NOT NULL
);
CREATE INDEX job_events_job ON job_events (job_id, id);
"""


def _doh_list(con):
    """kind: names (known-bad names), or doh (DNS over HTTPS servers'
    addresses, one row: changed is when they last did, pushed when the
    firewall got them). Some databases got these with version 6, so only what
    is missing is added."""
    have = {row[1] for row in con.execute("PRAGMA table_info(blocklists)")}
    for column, kind in {
        "kind": "TEXT NOT NULL DEFAULT 'names'",
        "changed": "REAL",
        "pushed": "REAL",
        "push_tried": "REAL",
        "push_error": "TEXT",
    }.items():
        if column not in have:
            con.execute(f"ALTER TABLE blocklists ADD COLUMN {column} {kind}")
    if con.execute("SELECT 1 FROM blocklists WHERE kind = 'doh'").fetchone() is None:
        con.execute(
            "INSERT INTO blocklists (kind, name, url, position) VALUES"
            " ('doh', 'DNS over HTTPS servers (HaGeZi)',"
            " 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/ips/doh.txt',"
            " (SELECT COALESCE(MAX(position), 0) + 1 FROM blocklists))"
        )


# Each upgrade, by the version it brings the database to.
# One per version, as it was first installed: never change one, add another.
UPGRADES = {
    # The firewall's last status (one row): the last check, and the figures
    # from the last one that worked.
    2: """
CREATE TABLE firewall_status (
    id             INTEGER PRIMARY KEY CHECK (id = 1),
    checked        REAL NOT NULL,
    ok             INTEGER NOT NULL,
    message        TEXT NOT NULL,
    good           REAL,
    version        TEXT,
    addresses      TEXT,
    reboot_pending INTEGER
);
""",
    # The honeypots' register: what Proxmox doesn't know about each one (one
    # per module for now). Proxmox decides which honeypots exist; a row
    # without its guest, or a guest without its row, shows as an error.
    3: """
CREATE TABLE honeypots (
    module     TEXT PRIMARY KEY,
    vmid       INTEGER,
    name       TEXT,
    segment    TEXT,
    address    TEXT,
    version    TEXT,
    build      TEXT,
    enabled    INTEGER NOT NULL DEFAULT 0,
    catch_all  INTEGER NOT NULL DEFAULT 0,
    created    REAL,
    updated    REAL NOT NULL,
    last_error TEXT,
    error_at   REAL
);
""",
    # Each honeypot's log folder on the log disk (<segment>-<id>), from its
    # create job: the Activity column reads the parser's summary there.
    4: """
ALTER TABLE honeypots ADD COLUMN logs TEXT;
""",
    # How each WAN gets its address (JSON: mode, prefix, gateway per WAN).
    5: """
ALTER TABLE firewall_status ADD COLUMN uplinks TEXT;
""",
    # The blocklists (blocklists.py) and the ones to start with. IDs aren't
    # used twice: they name the lists' files.
    6: """
CREATE TABLE blocklists (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    name    TEXT NOT NULL,
    url     TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    wanted  INTEGER NOT NULL DEFAULT 0,
    checked REAL,
    updated REAL,
    entries INTEGER,
    etag    TEXT,
    error   TEXT
);
INSERT INTO blocklists (name, url) VALUES
    ('Threat Intelligence Feeds (HaGeZi)',
     'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif-onlydomains.txt'),
    ('Dynamic DNS (HaGeZi)',
     'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/dyndns-onlydomains.txt');
""",
    # Each blocklist's colour (blocklists.COLORS) and place: the first list a
    # name is on gives its lookup the colour.
    7: """
ALTER TABLE blocklists ADD COLUMN color TEXT NOT NULL DEFAULT 'red';
ALTER TABLE blocklists ADD COLUMN position INTEGER NOT NULL DEFAULT 0;
UPDATE blocklists SET position = id;
UPDATE blocklists SET color = 'yellow' WHERE url LIKE '%/dyndns-onlydomains.txt';
""",
    8: _doh_list,
    # Each honeypot's interface cap (Mbit/s; 0: none, NULL: not known) and its
    # upload limits (JSON, limits.py).
    9: """
ALTER TABLE honeypots ADD COLUMN cap_mbit INTEGER;
ALTER TABLE honeypots ADD COLUMN limits TEXT;
""",
    # The gatekeeper's last status (one row, like the firewall's; T-071), and
    # what its management DNS forwards to (JSON: servers, uplink_servers).
    10: """
CREATE TABLE gatekeeper_status (
    id        INTEGER PRIMARY KEY CHECK (id = 1),
    checked   REAL NOT NULL,
    ok        INTEGER NOT NULL,
    message   TEXT NOT NULL,
    good      REAL,
    version   TEXT,
    addresses TEXT,
    uplinks   TEXT,
    dns       TEXT
);
""",
    # Each module's settings from its details page (T-079: JSON, details.py),
    # kept through deletes and rebuilds until a purge; and in the register,
    # the settings its honeypot was last built with.
    11: """
CREATE TABLE module_settings (
    module   TEXT PRIMARY KEY,
    settings TEXT NOT NULL,
    updated  REAL NOT NULL
);
ALTER TABLE honeypots ADD COLUMN settings TEXT;
""",
    # Bigtop exports (T-066): the log servers (each with its type's settings,
    # JSON: exports.py) and which sources each one takes (hp01, dns, fw...).
    12: """
CREATE TABLE log_servers (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    name     TEXT NOT NULL,
    type     TEXT NOT NULL,
    enabled  INTEGER NOT NULL DEFAULT 1,
    settings TEXT NOT NULL,
    created  REAL NOT NULL,
    updated  REAL NOT NULL
);
CREATE TABLE log_server_sources (
    server_id INTEGER NOT NULL REFERENCES log_servers (id) ON DELETE CASCADE,
    source    TEXT NOT NULL,
    PRIMARY KEY (server_id, source)
);
""",
    # The install's setup queue (T-083, setup.py): one row per section, in
    # order, imported from bootstrap.sh's queue file.
    13: """
CREATE TABLE setup (
    section  TEXT PRIMARY KEY,
    position INTEGER NOT NULL,
    state    TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_try REAL,
    resume   INTEGER NOT NULL DEFAULT 0,
    job_id   INTEGER,
    message  TEXT,
    updated  REAL NOT NULL
);
""",
    # The job bar (T-078): when a job's step started, and the task at work.
    14: """
ALTER TABLE jobs ADD COLUMN step_started REAL;
ALTER TABLE jobs ADD COLUMN task TEXT;
""",
}


def now():
    """The current time; tests replace it."""
    return time.time()


def connect(path):
    _create(path)
    con = sqlite3.connect(path, timeout=10, isolation_level=None)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode = WAL")
    con.execute("PRAGMA foreign_keys = ON")
    con.execute("PRAGMA busy_timeout = 10000")
    return con


def _create(path):
    """Make the file ourselves, writable by the shared group.

    SQLite would make it 0644 less the umask: the group could only read it,
    and its -wal and -shm files copy the database file's mode.
    """
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o660)
    except FileExistsError:
        return
    os.close(fd)


def migrate(con):
    """Create the tables, or upgrade them to SCHEMA_VERSION."""
    with transaction(con):
        version = con.execute("PRAGMA user_version").fetchone()[0]
        if version > SCHEMA_VERSION:
            raise RuntimeError(
                f"The database is newer (version {version}) than this Midway ({SCHEMA_VERSION})."
            )
        if version == 0:
            _run(con, SCHEMA)
            version = 1
        for target in range(version + 1, SCHEMA_VERSION + 1):
            step = UPGRADES[target]
            step(con) if callable(step) else _run(con, step)
        con.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")


def _run(con, script):
    for statement in script.split(";"):
        if statement.strip():
            con.execute(statement)


@contextmanager
def transaction(con):
    con.execute("BEGIN IMMEDIATE")
    try:
        yield con
    except BaseException:
        con.execute("ROLLBACK")
        raise
    con.execute("COMMIT")


def get_setting(con, key, default=None):
    row = con.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else default


def set_setting(con, key, value):
    con.execute(
        "INSERT INTO settings (key, value) VALUES (?, ?)"
        " ON CONFLICT (key) DO UPDATE SET value = excluded.value",
        (key, str(value)),
    )
