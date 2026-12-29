# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 jdmoore0883
"""Midway, the Funhau5 web UI (Flask)."""

import logging
import re
import secrets
from pathlib import Path

from flask import Flask, g, request
from werkzeug.middleware.proxy_fix import ProxyFix

from . import auth, db, filters, views
from . import settings as settings_mod
from .backend import make_backend

__version__ = "0.1.0.dev0"

log = logging.getLogger("funhau5")
_VERSION = re.compile(r"^[0-9A-Za-z.+-]{1,64}$")


def installed_version(path):
    """The installed release (the version file), or this package's version."""
    try:
        with open(path, encoding="utf-8") as f:
            text = f.read(65).strip()
    except OSError:
        return __version__
    return text if _VERSION.match(text) else __version__


CSP = "; ".join(
    [
        "default-src 'none'",
        "script-src 'self'",
        "style-src 'self'",
        "font-src 'self'",
        "img-src 'self' data:",
        "connect-src 'self'",
        "form-action 'self'",
        "frame-ancestors 'none'",
        "base-uri 'none'",
    ]
)


def create_app(overrides=None):
    settings = settings_mod.load(overrides)
    app = Flask(__name__)
    # Flask's own signed cookie isn't used (sessions are in the database);
    # the key is still set so nothing falls back to an empty one.
    app.config.update(
        SECRET_KEY=secrets.token_bytes(32),
        SETTINGS=settings,
        BACKEND=make_backend(settings),
        MAX_CONTENT_LENGTH=64 * 1024,
    )
    if settings["BEHIND_PROXY"]:
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

    con = db.connect(settings["DATABASE"])
    db.migrate(con)
    con.close()

    @app.before_request
    def open_db():
        g.db = db.connect(settings["DATABASE"])

    @app.teardown_request
    def close_db(_exc):
        con = g.pop("db", None)
        if con is not None:
            con.close()

    @app.after_request
    def headers(response):
        response.headers["Content-Security-Policy"] = CSP
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "same-origin"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        if response.mimetype == "text/html":
            response.headers["Cache-Control"] = "no-store"
        return response

    # Added to app.css's link, so browsers fetch it again after an update.
    css_stamp = int((Path(app.static_folder) / "app.css").stat().st_mtime)

    @app.context_processor
    def page_values():
        return {
            "user": g.get("user"),
            "csrf": g.get("csrf"),
            "theme": views.current_theme(),
            "version": installed_version(settings["VERSION_FILE"]),
            "source_url": settings["SOURCE_URL"],
            "path": request.path,
            "css_stamp": css_stamp,
            "backgate": views.backgate_now(),
            "wanmac": views.wanmac_now(),
            "confirm_minutes": views.backgate.CONFIRM_MINUTES,
        }

    app.register_error_handler(413, views.too_big)
    filters.register(app)
    app.register_blueprint(auth.bp)
    app.register_blueprint(views.bp)
    log.info("Midway %s ready (%s back end)", __version__, settings["BACKEND"])
    return app
