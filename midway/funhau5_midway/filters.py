# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 jdmoore0883
"""Template filters: numbers and times as the pages show them."""

import time

from . import db


def percent(value):
    return "–" if value is None else f"{value:.0f}%"


def _memory_parts(value):
    """The number and its unit: whole MB under 1 GB, else GB."""
    mb = round(value / 2**20)
    return (f"{mb}", "MB") if mb < 1024 else (f"{value / 2**30:.1f}", "GB")


def memory(used, total):
    """Memory, e.g. 1.6 / 4.0 GB, 92 / 256 MB or 922 MB / 2.0 GB."""
    if used is None or total is None:
        return "–"
    used, used_unit = _memory_parts(used)
    total, total_unit = _memory_parts(total)
    if used_unit == total_unit:
        return f"{used} / {total} {total_unit}"
    return f"{used} {used_unit} / {total} {total_unit}"


def size(used, total):
    """Disk space, e.g. 18 / 94 GB (TB from 1000 GB)."""
    if used is None or total is None:
        return "–"
    unit, scale = ("TB", 2**40) if total >= 1000 * 2**30 else ("GB", 2**30)
    return f"{used / scale:.0f} / {total / scale:.0f} {unit}"


def allotted(value, total):
    """What is allotted of a storage, e.g. 49.0 / 350 GB: one decimal below
    100 (TB from 1000 GB)."""
    if value is None or total is None:
        return "–"
    unit, scale = ("TB", 2**40) if total >= 1000 * 2**30 else ("GB", 2**30)
    n = value / scale
    shown = f"{n:.0f}" if n >= 100 else f"{n:.1f}"
    return f"{shown} / {total / scale:.0f} {unit}"


def nbytes(value):
    """A size in bytes, e.g. 512 KiB, 3.4 MiB, 1 GiB."""
    if value is None:
        return "–"
    for unit, scale in (("GiB", 2**30), ("MiB", 2**20), ("KiB", 2**10)):
        if value >= scale:
            n = value / scale
            return f"{n:.0f} {unit}" if n >= 100 or n == int(n) else f"{n:.1f} {unit}"
    return f"{int(value)} B"


def duration(seconds):
    if seconds is None:
        return "–"
    seconds = int(seconds)
    days, rest = divmod(seconds, 86400)
    hours, rest = divmod(rest, 3600)
    minutes = rest // 60
    if days:
        return f"{days} d {hours} h"
    if hours:
        return f"{hours} h {minutes} min"
    return f"{minutes} min"


def elapsed(timestamp):
    """The time since then, to the second: 42 s, 9 min 42 s, 1 h 2 min."""
    if timestamp is None:
        return "–"
    seconds = max(0, int(db.now() - timestamp))
    if seconds < 60:
        return f"{seconds} s"
    if seconds < 3600:
        return f"{seconds // 60} min {seconds % 60} s"
    return duration(seconds)


def clock(timestamp):
    """A time as UTC, e.g. 2026-12-09 21:04:05 UTC."""
    if timestamp is None:
        return "–"
    return time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(timestamp))


def ago(timestamp):
    """How long ago, e.g. 3 min ago; "just now" under a minute."""
    if timestamp is None:
        return "–"
    seconds = max(0, db.now() - timestamp)
    return "just now" if seconds < 60 else f"{duration(seconds)} ago"


def register(app):
    app.add_template_filter(percent)
    app.add_template_filter(nbytes)
    app.add_template_filter(ago)
    app.add_template_filter(duration)
    app.add_template_filter(elapsed)
    app.add_template_filter(clock)
    app.add_template_global(memory)
    app.add_template_global(size)
    app.add_template_global(allotted)
