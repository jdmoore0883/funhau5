# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 jdmoore0883
"""Themes: one folder each, with theme.css, theme.yml and optional fonts/.

Built-in themes come with the Midway; the operator's own go in
/etc/funhau5/midway/themes/. Where both have a folder of the same name, the
first folder in THEME_DIRS (the built-in one) wins. A theme can only change
the look: its files are served as CSS and fonts, and the Content Security
Policy keeps them from loading anything from elsewhere.
"""

import re
from pathlib import Path

import yaml

NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,47}$")
FONT_FILE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.(woff2|woff|ttf|otf)$")
FIELDS = ("title", "author", "licence", "version", "description")


def find(theme_dirs):
    """Every valid theme by folder name, in the order of theme_dirs."""
    themes = {}
    for base in theme_dirs:
        base = Path(base).resolve()
        if not base.is_dir():
            continue
        for folder in sorted(base.iterdir()):
            if folder.name in themes or not NAME.match(folder.name) or not folder.is_dir():
                continue
            info = _read(folder)
            if info is not None:
                themes[folder.name] = info
    return themes


def _read(folder):
    if not (folder / "theme.css").is_file():
        return None
    try:
        data = yaml.safe_load((folder / "theme.yml").read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError):
        return None
    if not isinstance(data, dict):
        return None
    info = {key: str(data.get(key, ""))[:200] for key in FIELDS}
    info["title"] = info["title"] or folder.name
    info["name"] = folder.name
    info["path"] = folder
    # Added to the stylesheet's link, so browsers fetch it again once it changes.
    info["stamp"] = int((folder / "theme.css").stat().st_mtime)
    return info


def asset(themes, name, filename):
    """The path of a theme file that may be served, or None."""
    theme = themes.get(name)
    if theme is None:
        return None
    if filename == "theme.css":
        path = theme["path"] / "theme.css"
    elif filename.startswith("fonts/") and FONT_FILE.match(filename[len("fonts/") :]):
        path = theme["path"] / "fonts" / filename[len("fonts/") :]
    else:
        return None
    return path if path.is_file() else None
