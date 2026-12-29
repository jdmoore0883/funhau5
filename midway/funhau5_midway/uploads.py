# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 jdmoore0883
"""Uploaded module packages.

The Midway only saves a package, under a random name, in a folder of its own
(UPLOADS_DIR); it never opens it. The job module_add has the root runner
unpack, check and add it, and delete the package. One left behind (its job
never ran) goes with a later upload.

Packages are small for now. Later ones may bring ISOs or disk images: what
changes then is the limit, the folder (a setting) and how they are sent.
"""

import contextlib
import os
import secrets
import shutil
import time
from pathlib import Path

# The runner's MAX_PACKAGE, and nginx's limit for the upload page (a bit
# more), are kept in step with this.
MAX_BYTES = 16 * 2**20
# What else the form holds (the CSRF token, the parts' headers).
FORM_BYTES = 64 * 1024
# The endings taken: what each is saved as, and how such a file starts.
ENDINGS = {
    ".tar.gz": ("tgz", b"\x1f\x8b"),
    ".tgz": ("tgz", b"\x1f\x8b"),
    ".zip": ("zip", b"PK\x03\x04"),
    ".7z": ("7z", b"7z\xbc\xaf\x27\x1c"),
}
# For the page: the endings, as people write them.
ENDINGS_TEXT = ", ".join(ENDINGS)
STALE = 2 * 86400

TOO_BIG = f"The package is too big: {MAX_BYTES // 2**20} MB at most."


class UploadError(Exception):
    """Why a package wasn't taken, for the person uploading it."""


def save(file, folder):
    """Save an uploaded package (werkzeug's FileStorage): its name in folder."""
    if file is None or not file.filename:
        raise UploadError("Pick a package first.")
    name = file.filename.lower()
    found = next((spec for ending, spec in ENDINGS.items() if name.endswith(ending)), None)
    if found is None:
        raise UploadError(f"A package must be one of: {', '.join(sorted(ENDINGS))}.")
    ending, start = found
    head = file.stream.read(len(start))
    if head != start:
        raise UploadError("The file isn't what its name says; pack it again.")
    file.stream.seek(0, os.SEEK_END)
    if file.stream.tell() > MAX_BYTES:
        raise UploadError(TOO_BIG)
    file.stream.seek(0)
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    _tidy(folder)
    saved = f"{secrets.token_hex(16)}.{ending}"
    try:
        with (folder / saved).open("xb") as target:
            shutil.copyfileobj(file.stream, target)
    except OSError:
        discard(folder, saved)
        raise
    return saved


def discard(folder, saved):
    with contextlib.suppress(OSError):
        (Path(folder) / saved).unlink()


def _tidy(folder):
    for path in folder.iterdir():
        with contextlib.suppress(OSError):
            if time.time() - path.stat().st_mtime > STALE:
                path.unlink()
