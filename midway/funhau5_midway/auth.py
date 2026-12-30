# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 jdmoore0883
"""Logins, sessions and CSRF.

- Sessions live in the central database; the cookie holds only a random ID,
  and the database only its hash. 30 minutes idle, 12 hours in all.
- Every request that changes something (POST) must carry the session's CSRF
  token, in the form or in htmx's X-CSRF-Token header. The login form, which
  comes before any session, uses a separate double-submit cookie.
- After a few failed logins in a row, further attempts wait: 1 minute after
  the 5th failure, doubling each time, at most an hour. The wait is for the
  login as a whole (there is one user), and every failure is logged with its
  source address.
"""

import hashlib
import hmac
import logging
import secrets

from flask import (
    Blueprint,
    abort,
    current_app,
    g,
    redirect,
    render_template,
    request,
    url_for,
)

from . import db, uploads

log = logging.getLogger("funhau5.auth")
bp = Blueprint("auth", __name__)

SESSION_COOKIE = "__Host-funhau5-session"
LOGIN_COOKIE = "__Host-funhau5-login"
IDLE_LIMIT = 30 * 60
TOTAL_LIMIT = 12 * 60 * 60
# Write last_seen at most this often (one write per request isn't needed).
TOUCH_EVERY = 30
FREE_FAILURES = 5
FIRST_WAIT = 60
LONGEST_WAIT = 60 * 60
MAX_PASSWORD = 1024

# Pages anyone may open: the login page and what it needs to look right.
PUBLIC = {"auth.login", "main.favicon", "main.theme_asset", "main.htmx", "static"}


def _hash(session_id):
    return hashlib.sha256(session_id.encode()).hexdigest()


def _source():
    return request.remote_addr or "unknown"


def cookie_args():
    return {"secure": True, "httponly": True, "samesite": "Strict", "path": "/"}


# ------------------------------------------------------------ every request


@bp.before_app_request
def load_session():
    g.user = None
    g.csrf = None
    session_id = request.cookies.get(SESSION_COOKIE)
    if session_id and len(session_id) <= 128:
        con = g.db
        row = con.execute(
            "SELECT * FROM sessions WHERE id_hash = ?", (_hash(session_id),)
        ).fetchone()
        t = db.now()
        if row and (t - row["last_seen"] > IDLE_LIMIT or t - row["created"] > TOTAL_LIMIT):
            con.execute("DELETE FROM sessions WHERE id_hash = ?", (row["id_hash"],))
            row = None
        if row:
            g.user = row["user"]
            g.csrf = row["csrf"]
            if t - row["last_seen"] > TOUCH_EVERY:
                con.execute(
                    "UPDATE sessions SET last_seen = ? WHERE id_hash = ?", (t, row["id_hash"])
                )
    if g.user is None and request.endpoint not in PUBLIC:
        if request.headers.get("HX-Request"):
            # htmx: send the whole page to the login, not just the part.
            response = current_app.response_class(status=401)
            response.headers["HX-Redirect"] = url_for("auth.login")
            return response
        return redirect(url_for("auth.login"))
    if request.endpoint == "main.module_upload":
        # Only here, and only once logged in: the form is read just below.
        request.max_content_length = uploads.MAX_BYTES + uploads.FORM_BYTES
    if request.method not in ("GET", "HEAD") and request.endpoint != "auth.login":
        sent = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token", "")
        if not g.csrf or not hmac.compare_digest(sent.encode(), g.csrf.encode()):
            log.warning(
                "CSRF token missing or wrong: %s %s from %s",
                request.method,
                request.path,
                _source(),
            )
            abort(403)
    return None


# ------------------------------------------------------------ login failures


def wait_left(con):
    """Seconds until the next login attempt is allowed (0 if now)."""
    since = float(db.get_setting(con, "login_last_success", 0))
    row = con.execute(
        "SELECT COUNT(*) AS n, MAX(at) AS last FROM login_failures WHERE at > ?", (since,)
    ).fetchone()
    if row["n"] < FREE_FAILURES:
        return 0
    wait = min(FIRST_WAIT * 2 ** (row["n"] - FREE_FAILURES), LONGEST_WAIT)
    return max(0, int(row["last"] + wait - db.now()) + 1)


def _failed(con, user, why):
    t = db.now()
    con.execute(
        "INSERT INTO login_failures (at, user, source) VALUES (?, ?, ?)",
        (t, user[:64], _source()),
    )
    con.execute("DELETE FROM login_failures WHERE at < ?", (t - 30 * 24 * 3600,))
    log.warning("login failed for %r from %s: %s", user[:64], _source(), why)


def count_failure(con, user, why):
    """A wrong password given elsewhere (the password change): counted like a
    failed login, so the same wait applies."""
    _failed(con, user, why)


def end_other_sessions(con):
    """Log out every other session (after a password change)."""
    session_id = request.cookies.get(SESSION_COOKIE, "")
    con.execute("DELETE FROM sessions WHERE id_hash != ?", (_hash(session_id),))


def minutes(seconds):
    return _minutes(seconds)


# ------------------------------------------------------------ pages


@bp.route("/login", methods=["GET", "POST"])
def login():
    con = g.db
    if g.user is not None:
        return redirect(url_for("main.index"))
    error = None
    status = 200
    if request.method == "POST":
        user = request.form.get("user", "")
        password = request.form.get("password", "")
        sent = request.form.get("login_token", "")
        cookie = request.cookies.get(LOGIN_COOKIE, "")
        wait = wait_left(con)
        if not cookie or not hmac.compare_digest(sent.encode(), cookie.encode()):
            error, status = "The login form expired. Please try again.", 400
        elif wait:
            # Logged, not counted: counting would let anyone keep the wait going.
            log.warning("login refused for %r from %s: waiting %s s", user[:64], _source(), wait)
            error, status = f"Too many failed logins. Try again in {_minutes(wait)}.", 429
        elif not user or not password or len(password) > MAX_PASSWORD:
            _failed(con, user, "empty or too long")
            error, status = "Wrong user name or password.", 401
        else:
            try:
                ok = current_app.config["BACKEND"].check_login(user, password)
            except Exception:
                log.exception("login check failed")
                error, status = "The login check isn't working. See the Midway's log.", 503
            else:
                if ok:
                    return _start_session(con, user)
                _failed(con, user, "wrong user name or password")
                error, status = "Wrong user name or password.", 401
    token = secrets.token_urlsafe(32)
    response = current_app.make_response(
        (render_template("login.html", error=error, login_token=token), status)
    )
    response.set_cookie(LOGIN_COOKIE, token, **cookie_args())
    return response


def _start_session(con, user):
    session_id = secrets.token_urlsafe(32)
    t = db.now()
    with db.transaction(con):
        con.execute(
            "INSERT INTO sessions (id_hash, user, csrf, created, last_seen, source)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (_hash(session_id), user, secrets.token_urlsafe(32), t, t, _source()),
        )
        con.execute(
            "DELETE FROM sessions WHERE last_seen < ? OR created < ?",
            (t - IDLE_LIMIT, t - TOTAL_LIMIT),
        )
        db.set_setting(con, "login_last_success", t)
    log.info("login for %r from %s", user, _source())
    response = redirect(url_for("main.index"))
    response.set_cookie(SESSION_COOKIE, session_id, **cookie_args())
    response.delete_cookie(LOGIN_COOKIE, **cookie_args())
    return response


@bp.route("/logout", methods=["POST"])
def logout():
    session_id = request.cookies.get(SESSION_COOKIE, "")
    g.db.execute("DELETE FROM sessions WHERE id_hash = ?", (_hash(session_id),))
    log.info("logout for %r from %s", g.user, _source())
    response = redirect(url_for("auth.login"))
    response.delete_cookie(SESSION_COOKIE, **cookie_args())
    return response


def _minutes(seconds):
    minutes = (seconds + 59) // 60
    return "1 minute" if minutes == 1 else f"{minutes} minutes"
