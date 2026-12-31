# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 jdmoore0883
"""The Midway's settings.

Each setting has a default for the main server and can be changed through an
environment variable FUNHAU5_<NAME> (systemd reads them from
/etc/funhau5/midway/midway.env). Tests pass their own values to create_app().
"""

import getpass
import os

DEFAULTS = {
    # The back end (backend.BACKENDS); only "real" runs as the service user.
    "BACKEND": "real",
    "DATABASE": "/var/lib/funhau5/midway/funhau5.db",
    # Built-in themes first, then the operator's own; the first one found wins.
    # (separated by ":" on Linux, ";" on Windows).
    "THEME_DIRS": os.pathsep.join(["/opt/funhau5/midway/themes", "/etc/funhau5/midway/themes"]),
    "DEFAULT_THEME": "midnight-midway",
    "HTMX_FILE": "/usr/share/javascript/htmx/htmx.min.js",
    # Debian's dygraphs (libjs-dygraphs): the honeypot page's charts.
    "DYGRAPHS_DIR": "/usr/share/javascript/dygraphs",
    # The root runner's socket (funhau5-run.socket; group midway).
    "RUNNER_SOCKET": "/run/funhau5-run.sock",
    "LOGIN_USER": "ringmaster",
    # The read-only Proxmox token (Stage 1 makes it, Stage 2 puts it here).
    "PROXMOX_FILE": "/etc/funhau5/midway/proxmox-readonly",
    # The firewall VM's name (Stage 2's firewall section gives it).
    "FIREWALL_NAME": "p4ch1nk0",
    # The gatekeeper's (the management router, a container; T-071).
    "GATEKEEPER_NAME": "g473k33p3r",
    # The honeypot modules, built in or uploaded (one folder each).
    "MODULES_DIR": "/opt/funhau5/modules/honeypot",
    # Where uploaded module packages wait for the runner (uploads.py).
    "UPLOADS_DIR": "/var/lib/funhau5/uploads",
    # The setup queue bootstrap.sh writes (queue.json, T-083).
    "SETUP_DIR": "/var/lib/funhau5/setup",
    "LOGS_DIR": "/var/lib/funhau5/logs",
    # Where the resolver gets its answers, as the core last set it.
    "UPSTREAM_FILE": "/etc/funhau5/resolver/upstream.json",
    # WAN 1's forwards, as the core last set them (T-094).
    "WAN1_FORWARDS_FILE": "/etc/funhau5/wan1-forwards.json",
    # The back gate's exchange with the host (T-094): request.json in,
    # state.json out.
    "HOST_DIR": "/var/lib/funhau5/host",
    "SOURCE_URL": "https://github.com/jdmoore0883/funhau5",
    # The installed release, as setup and updates write it (on dev with the
    # commit: 0.2.0-dev+9dd7c62), shown in the footer.
    "VERSION_FILE": "/etc/funhau5/version",
    # nginx in front: trust one X-Forwarded-For hop for the logged address.
    "BEHIND_PROXY": "yes",
}

# The user the Midway runs as on the main server.
SERVICE_USER = "barker"


def current_user():
    """The user this process runs as (by user ID on Linux, not the environment)."""
    try:
        import pwd
    except ImportError:  # Windows, development only
        return getpass.getuser()
    return pwd.getpwuid(os.geteuid()).pw_name


def load(overrides=None):
    """Return the settings: defaults, then the environment, then overrides."""
    settings = dict(DEFAULTS)
    for name in DEFAULTS:
        value = os.environ.get(f"FUNHAU5_{name}")
        if value is not None:
            settings[name] = value
    if overrides:
        unknown = set(overrides) - set(DEFAULTS)
        if unknown:
            raise ValueError(f"Unknown settings: {', '.join(sorted(unknown))}")
        settings.update(overrides)
    if settings["BACKEND"] != "real" and current_user() == SERVICE_USER:
        raise RuntimeError(f"Only the real back end runs as {SERVICE_USER}.")
    if isinstance(settings["THEME_DIRS"], str):
        settings["THEME_DIRS"] = [p for p in settings["THEME_DIRS"].split(os.pathsep) if p]
    settings["BEHIND_PROXY"] = str(settings["BEHIND_PROXY"]).lower() in ("1", "yes", "true")
    return settings
