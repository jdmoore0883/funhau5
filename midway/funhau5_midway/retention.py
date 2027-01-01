# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 jdmoore0883
"""Log retention: the default for new honeypots, and each log folder's own.

The parser drops events older than the days, then the oldest ones while the
database is over the size; whichever comes first. A new honeypot starts with
its module's own logs_retention, else the default (the Settings page), and
its page can change it before Install (details.py, T-079). A folder's own
(its settings.json and its disk quota) changes through a job
(logs_retention). A larger size must fit what the log disk has left to allot
(storage.py); if it doesn't, the page offers to grow the log disk first
(T-113), and refuses it when the guest storage can't cover that.
"""

import shutil

from . import db

DEFAULT_DAYS = 30
DEFAULT_BYTES = 2**30
DAYS = range(1, 1826)  # up to five years
MIB = range(16, 1024 * 1024 + 1)  # 16 MiB to 1 TiB
# Each quota also holds raw files not yet parsed (the core's
# honeypot_logs_raw_bytes; keep the two in step).
RAW_BYTES = 256 * 2**20


def default(con):
    """The default for new honeypots: {"days", "bytes"}."""
    days = _int(db.get_setting(con, "logs_days"))
    size = _int(db.get_setting(con, "logs_bytes"))
    return {
        "days": days if days in DAYS else DEFAULT_DAYS,
        "bytes": size if size and size // 2**20 in MIB else DEFAULT_BYTES,
    }


def save_default(con, values):
    db.set_setting(con, "logs_days", values["days"])
    db.set_setting(con, "logs_bytes", values["bytes"])


def _int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def clean(form):
    """A retention form's days and size (MiB): ({"days", "bytes"}, errors)."""
    errors = []
    days = _int(str(form.get("days", "")).strip())
    if days not in DAYS:
        errors.append(f"Days must be a whole number from {DAYS.start} to {DAYS.stop - 1:,}.")
    mib = _int(str(form.get("size", "")).strip())
    if mib not in MIB:
        errors.append(f"Size must be a whole number of MiB from {MIB.start} to {MIB.stop - 1:,}.")
    if errors:
        return None, errors
    return {"days": days, "bytes": mib * 2**20}, []


def booked(folders):
    """What the folders' quotas add up to, raw room included."""
    return sum((f.get("bytes") or DEFAULT_BYTES) + RAW_BYTES for f in folders)


def disk_total(root):
    """The log disk's size in bytes, or None if it can't be read."""
    try:
        return shutil.disk_usage(root).total
    except OSError:
        return None


def booking(folders, root):
    """{"booked", "disk", "over", "raw"}: the quotas against the log disk."""
    total = booked(folders)
    disk = disk_total(root)
    return {"booked": total, "disk": disk, "over": bool(disk) and total > disk, "raw": RAW_BYTES}
