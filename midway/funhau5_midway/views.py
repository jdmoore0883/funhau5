# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 jdmoore0883
"""The pages: the front page and its honeypots, the main server, the firewall, the
resolver, jobs, settings, and the files they need."""

import json
import logging
import os
from contextlib import contextmanager

from flask import (
    Blueprint,
    abort,
    current_app,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    url_for,
)

from . import (
    attention,
    auth,
    backgate,
    blocklists,
    catalogue,
    db,
    details,
    devices,
    events,
    exports,
    firewall,
    honeypots,
    jobs,
    limits,
    logfolders,
    paging,
    passwords,
    resolver,
    retention,
    setup,
    storage,
    themes,
    updates,
    uploads,
    wanmac,
)
from .backend import proxmox
from .filters import ago

log = logging.getLogger("funhau5.views")
bp = Blueprint("main", __name__)


ACTIVITY_COOKIE = "funhau5_activity"


def _activity(backend, window):
    """What counts one log folder's hits and sources over the window."""

    def count(folder):
        found = backend.activity(folder)
        if found is None:
            return None
        if window == "24h":  # the parser has counted it already
            if "hits_24h" not in found:
                return None
            return dict(found, hits=found["hits_24h"], sources=found.get("sources_24h", 0))
        try:
            con = events.open_ro(backend.logs_root(), folder)
            try:
                hits, sources = events.totals(con, events.ACTIVITY[window][0], db.now())
            finally:
                con.close()
        except events.EventsError as e:
            log.debug("the activity of %s couldn't be counted: %s", folder, e)
            return None
        return dict(found, hits=hits, sources=sources)

    return count


def _overview(window=None):
    """The front page's data. window: the Activity column's (events.ACTIVITY);
    without one it isn't counted, as only the front page shows it."""
    backend = current_app.config["BACKEND"]
    try:
        data = backend.overview()
        modules = backend.modules()
    except Exception:
        log.exception("the front page's data failed")
        empty = {"host": None, "host_error": None, "rows": [], "slots": None}
        return empty, "The front page's data couldn't be read. See the Midway's log."
    activity = _activity(backend, window) if window else None
    statuses = {d: firewall.load(g.db, d) for d in firewall.DEVICES}
    for row in data["rows"]:
        which = next((d for d in firewall.DEVICES if row.get(d)), None)
        if which:
            firewall.annotate(row, statuses[which])
            row["checking"] = jobs.pending(g.db, f"{which}_status")
    dns_row, _, _ = resolver.status(
        backend, data.get("resolvers"), activity, setup.waiting_for(g.db, "logs", "resolver")
    )
    data["rows"] = [
        *data["rows"],
        dns_row,
        *honeypots.rows(g.db, modules, data.get("guests"), backend.figures, activity),
    ]
    data["ledger"] = _ledger(backend)
    _storage_checks(data["rows"], modules, data["ledger"])
    for row in data["rows"]:
        row["url"] = _row_url(row)
        row["attention"] = attention.of(row)
    data["wans"] = _wans_with_macs(statuses)
    slots = data.get("slots")
    data["slots_full"] = bool(slots) and slots["used"] >= slots["total"]
    data["slots_text"] = honeypots.slots_text(slots)
    return data, None


def _ledger(backend):
    """The storage ledger (storage.ledger), worked out afresh."""
    try:
        store, names = backend.storage()
    except Exception:
        log.exception("the storage ledger's figures failed")
        store, names = None, {}
    return storage.ledger(store, logfolders.allotted(backend.logs_root()), names)


STORAGE_TODO = (
    "Free some space (delete kept logs, old backups or guests you no longer need), "
    "or lower its log storage, then open this page again."
)


def _storage_checks(rows, modules, led):
    """Each module that can be installed: its total need, from its saved
    settings (T-079), and whether it fits (T-075). One that doesn't gets a
    note (the "!") and its Install is off. A module with kept logs carries
    on in them. An installed one whose disk is to grow at its next rebuild:
    whether that fits."""
    by_name = {m["name"]: m for m in modules}
    keep = retention.default(g.db)
    root = current_app.config["BACKEND"].logs_root()
    reg = honeypots.register(g.db)
    for row in rows:
        if row.get("kind") != "honeypot" or row["module"] not in by_name:
            continue
        mod = by_name[row["module"]]
        values = details.load(g.db, mod, keep)
        row["settings"] = values
        if not row["installed"]:
            row["name"] = row["default_name"] = values["name"]
        if "rebuild" in row["actions"]:
            _rebuild_check(row, values, honeypots.applied(reg.get(row["module"])), led)
        kept = logfolders.kept_of(root, row["module"]) if not row["installed"] else None
        row["kept"] = kept
        wanted = storage.need(values, kept)
        row["need"] = wanted
        if "create" not in row["actions"]:
            continue
        found = storage.check(wanted, led)
        row["storage"] = found
        if found["ok"] is not True:
            row["install_blocked"] = found["reason"]
            if found["ok"] is False:
                # Not installed, and it can't be: that is an error to fix.
                row["state"] = "error"
            if not row["note"]:
                row["note"] = found["reason"]
                row["todo"] = STORAGE_TODO


def _rebuild_check(row, values, applied, led):
    """A rebuild makes a new guest: if its disk grows (a setting waiting for
    it), the guest storage must have the difference. Its logs stay as they are."""
    before = applied.get("disk_gb") if isinstance(applied.get("disk_gb"), int) else None
    if before is None or values["disk_gb"] <= before:
        return
    grow = (values["disk_gb"] - before) * storage.GIB
    found = storage.check(
        {"logs": 0, "disk": grow, "backup": int(grow * storage.BACKUP_SHARE)}, led
    )
    if found["ok"] is not True:
        row["rebuild_blocked"] = found["reason"]


def _wan1_from_host(state):
    """WAN 1's address as the host reports it every minute (state: the back
    gate's, backgate.view or read_state), once the gatekeeper is up and WAN 1's
    forwards are in place; "" until then."""
    if not state or not state["wan1"]:
        return ""
    # [] is "none yet"; None (can't be read) doesn't hold it back.
    return state["wan1"] if current_app.config["BACKEND"].wan1_forwards() != [] else ""


def _wans(statuses):
    """firewall.wans, with WAN 1's address from the host until the
    gatekeeper's status has one: the setup checks it after the firewall section."""
    wans = firewall.wans(statuses)
    for w in wans:
        if w["name"] == "wan1" and not w["address"]:
            folder = current_app.config["SETTINGS"]["HOST_DIR"]
            w["address"] = _wan1_from_host(backgate.read_state(folder))
    return wans


def _wans_with_macs(statuses):
    """_wans, each with its "mac" (None when it can't be read)."""
    try:
        macs = current_app.config["BACKEND"].wan_macs()
    except Exception:
        log.exception("the WANs' MAC addresses couldn't be read")
        macs = {}
    wans = _wans(statuses)
    for w in wans:
        w["mac"] = macs.get(w["name"])
    return wans


def _row_url(row):
    """The row's own page."""
    if row["kind"] == "honeypot":
        return url_for("main.honeypot_page", module=row["module"])
    if row.get("resolver"):
        return url_for("main.resolver_page")
    which = next((d for d in firewall.DEVICES if row.get(d)), "main-server")
    return url_for("main.core_page", which=which)


@bp.route("/")
def index():
    """?activity= picks the Activity column's window; a cookie remembers it."""
    asked = request.args.get("activity")
    response = current_app.make_response(_front_page(asked))
    if asked in events.ACTIVITY:
        response.set_cookie(ACTIVITY_COOKIE, asked, max_age=365 * 86400, **auth.cookie_args())
    return response


def _front_page(asked=None, upload_error=None):
    window = events.activity_of(asked or request.cookies.get(ACTIVITY_COOKIE))
    data, error = _overview(window)
    return render_template(
        "index.html",
        data=data,
        error=error,
        window=window,
        windows=events.ACTIVITY,
        upload={
            "error": upload_error,
            "endings": uploads.ENDINGS_TEXT,
            "max_mb": uploads.MAX_BYTES // 2**20,
        },
        catalogue=_catalogue_popup(data["rows"]),
    )


def _catalogue_popup(rows, fresh=False):
    """What the "Select from catalogue" popup shows (catalogue.py, T-084).
    rows: the front page's."""
    con = g.db
    try:
        modules = current_app.config["BACKEND"].modules()
    except Exception:
        log.exception("the honeypot modules couldn't be read for the catalogue")
        modules = []
    entries = catalogue.entries(con, modules, rows)
    check = next(iter(jobs.waiting(con, "catalogue_check")), None)
    running = jobs.active(con)
    waits = check and check["state"] == "queued" and running["state"] == "running"
    return {
        "status": catalogue.load(con),
        "entries": entries,
        "checking": check is not None,
        # The job a queued check waits for (they run one at a time), or None.
        "waits_for": running["id"] if waits else None,
        "busy": check is not None or any(e["busy"] for e in entries),
        # False in the front page's own copy: it fetches a fresh one when opened.
        "fresh": fresh,
    }


@bp.route("/parts/catalogue")
def catalogue_part():
    data, _ = _overview()
    popup = _catalogue_popup(data["rows"], fresh=True)
    return render_template("parts/catalogue.html", catalogue=popup)


@bp.route("/modules/upload", methods=["POST"])
def module_upload():
    """Keep an uploaded module package and queue the job that adds it."""
    folder = current_app.config["SETTINGS"]["UPLOADS_DIR"]
    file = request.files.get("package")
    try:
        kept = uploads.save(file, folder)
    except uploads.UploadError as e:
        return _front_page(upload_error=str(e)), 400
    except OSError:
        log.exception("an uploaded package couldn't be kept")
        return _front_page(upload_error="It couldn't be saved. See the Midway's log."), 500
    try:
        job_id = jobs.enqueue(g.db, "module_add", g.user, {"upload": kept})
    except Exception:
        uploads.discard(folder, kept)
        raise
    log.info("package %r uploaded by %s as %s (job %s)", file.filename[:100], g.user, kept, job_id)
    return redirect(url_for("main.job_detail", job_id=job_id), code=303)


def too_big(error):
    """A request over its size limit: said on the page if it was a package."""
    if request.endpoint == "main.module_upload" and g.get("user"):
        return _front_page(upload_error=uploads.TOO_BIG), 413
    return error


# The figures refresh themselves (every 5 seconds) without reloading the page.
@bp.route("/parts/overview")
def overview_part():
    window = events.activity_of(request.args.get("activity"))
    data, error = _overview(window)
    return render_template(
        "parts/overview.html", data=data, error=error, window=window, windows=events.ACTIVITY
    )


# The address bar under the masthead (parts/addresses.html), every 5 seconds.
@bp.route("/parts/addresses")
def addresses_part():
    statuses = {d: firewall.load(g.db, d) for d in firewall.DEVICES}
    data = {"wans": _wans_with_macs(statuses)}
    return render_template("parts/addresses.html", data=data)


# ------------------------------------------------------------ the Proxmox host


@bp.route("/host")
def host_page():
    """The Proxmox host's figures, its ways in through WAN 1 (T-094) and the
    storage ledger in full (T-075)."""
    backend = current_app.config["BACKEND"]
    try:
        data = backend.overview()
    except Exception:
        log.exception("the host's figures failed")
        data = {"host": None, "host_error": "The host's figures couldn't be read."}
    forwards = backend.wan1_forwards()
    statuses = {d: firewall.load(g.db, d) for d in firewall.DEVICES}
    wan1 = next(w for w in _wans(statuses) if w["name"] == "wan1")
    return render_template(
        "host.html",
        host=data.get("host"),
        host_error=data.get("host_error"),
        ledger=_ledger(backend),
        wan1_forwards=None if forwards is None else [f for f in forwards if f["target"] == "host"],
        wan1_address=wan1["address"],
        **_backgate_switch(backgate_now()),
    )


# ------------------------------------------------------------ the back gate (T-094 B3)

# Why the host page turned a request away (?backgate=...).
BACKGATE_REFUSED = {
    "busy": "A request is already waiting for the host: wait for its answer first.",
    "tick": "Tick the box to say you have read what happens, then close it again.",
    "state": "The back gate isn't in a state for that just now; see it below.",
    "unknown": "The back gate's state isn't known yet: the host hasn't written it.",
    "write": "The request couldn't be written. See the Midway's log.",
}


def backgate_now():
    """The back gate as the pages show it (backgate.view), for a signed-in
    user; None otherwise. "can_close": whether it is open and can be
    closed, with the gatekeeper up (the host knows WAN 1's address) and
    WAN 1's forwards in place; the alerts and the Close button wait for it."""
    if not g.get("user"):
        return None
    gate = backgate.current(current_app.config["SETTINGS"]["HOST_DIR"])
    gate["can_close"] = bool(gate["open"] and _wan1_from_host(gate))
    return gate


def _request_host():
    """The address this page was opened on, without a port."""
    host = request.host
    if host.startswith("["):
        return host[1:].split("]", 1)[0]
    return host.rsplit(":", 1)[0] if host.count(":") == 1 else host


def _backgate_switch(gate):
    """What the host page's back gate section needs."""
    facts = {"first_card": None, "wan1_mac": None}
    if gate["known"] and gate["open"]:
        bridge = backgate.read_state(current_app.config["SETTINGS"]["HOST_DIR"]) or {}
        facts = current_app.config["BACKEND"].backgate_facts(bridge.get("bridge"))
    here = _request_host()
    return {
        "gate": gate,
        "facts": facts,
        "on_first_card": bool(facts["first_card"]) and here == facts["first_card"],
        "refused": BACKGATE_REFUSED.get(request.args.get("backgate", "")),
    }


@bp.route("/parts/backgate")
def backgate_banner():
    page = _safe_next(request.args.get("page")) or url_for("main.index")
    return render_template("parts/backgate_banner.html", page_path=page)


@bp.route("/parts/backgate-switch")
def backgate_switch():
    return render_template("parts/backgate_switch.html", **_backgate_switch(backgate_now()))


def _safe_next(target):
    """A path on this site to go back to, or None."""
    if (
        isinstance(target, str)
        and target.startswith("/")
        and not target.startswith("//")
        and "\\" not in target
    ):
        return target
    return None


@bp.route("/host/backgate", methods=["POST"])
def backgate_ask():
    """Ask the host to close, keep (confirm) or open the back gate."""
    action = request.form.get("action", "")
    if action == "open" and request.form.get("restore") == "on":
        action = "open_restore"
    if action not in backgate.ACTIONS:
        abort(400)
    back = _safe_next(request.form.get("next"))
    gate = backgate_now()
    problem = None
    if not gate["known"]:
        problem = "unknown"
    elif gate["pending"]:
        problem = "busy"
    elif action == "close" and request.form.get("understood") != "on":
        problem = "tick"
    elif (
        (action == "close" and not gate["open"])
        or (action == "confirm" and not gate["closing"])
        or (action in ("open", "open_restore") and gate["open"])
    ):
        problem = "state"
    if problem is None:
        try:
            req = backgate.ask(current_app.config["SETTINGS"]["HOST_DIR"], action)
        except OSError:
            log.exception("the back gate request couldn't be written")
            problem = "write"
        else:
            log.info("back gate: %s asked for by %s (request %s)", action, g.user, req["id"])
            if back:
                return redirect(back, code=303)
    if problem:
        log.info("back gate: %s by %s turned away (%s)", action, g.user, problem)
        return redirect(url_for("main.host_page", backgate=problem, _anchor="backgate"), code=303)
    return redirect(url_for("main.host_page", _anchor="backgate"), code=303)


# ------------------------------------------------------------ jobs


@bp.route("/parts/jobbar")
def jobbar():
    con = g.db
    job = jobs.active(con)
    return render_template(
        "parts/jobbar.html",
        job=job,
        part=jobs.done_part(job) if job else None,
        queued=jobs.queued_count(con),
        setup_info=setup.summary(con),
    )


# ------------------------------------------------------------ setup (T-083)


@bp.route("/setup")
def setup_page():
    con = g.db
    return render_template(
        "setup.html",
        steps=setup.steps(con),
        info=setup.summary(con),
        names=setup.NAMES,
        update=updates.load(con),
        checking=jobs.pending(con, "update_check"),
        updating=updates.pending(con),
        busy=setup.busy(con),
    )


@bp.route("/setup/retry", methods=["POST"])
def setup_retry():
    setup.retry(g.db)
    return redirect(url_for("main.setup_page"), code=303)


@bp.route("/setup/update/check", methods=["POST"])
def update_check():
    job_id = jobs.enqueue(g.db, "update_check", g.user)
    log.info("update check asked for by %s (job %s)", g.user, job_id)
    return redirect(url_for("main.setup_page"), code=303)


@bp.route("/setup/update/apply", methods=["POST"])
def update_apply():
    """Install the newer release (dev: the newer commit) the last check found, only that one."""
    con = g.db
    to = request.form.get("to", "")
    if not to or to != updates.target(updates.load(con)):
        abort(409)
    if setup.busy(con) or updates.pending(con):
        abort(409)
    job_id = jobs.enqueue(con, "update_apply", g.user, {"to": to})
    log.info("update to %s asked for by %s (job %s)", to, g.user, job_id)
    return redirect(url_for("main.job_detail", job_id=job_id), code=303)


@bp.route("/catalogue/check", methods=["POST"])
def catalogue_check():
    job_id = jobs.enqueue(g.db, "catalogue_check", g.user)
    log.info("catalogue check asked for by %s (job %s)", g.user, job_id)
    if "HX-Request" in request.headers:  # from the popup, which stays open
        return catalogue_part()
    return redirect(url_for("main.index", _anchor="upload"), code=303)


@bp.route("/catalogue/add", methods=["POST"])
def catalogue_add():
    """Add (or update) one module the last catalogue check listed. An update
    of a module in use rebuilds its honeypot from the new version (T-108)."""
    con = g.db
    name = request.form.get("module", "")
    modules = current_app.config["BACKEND"].modules()
    data, _ = _overview()
    entry = catalogue.offered(con, modules, data["rows"], name)
    if entry is None:
        abort(409)
    kind, params = "catalogue_fetch", {"module": name}
    if entry["honeypot"] is not None:
        mod = next(m for m in modules if m["name"] == name)
        kind, params = "honeypot_update", _rebuild_params(entry["honeypot"], mod)
    job_id = jobs.enqueue(con, kind, g.user, params)
    log.info("%s asked for from the catalogue by %s (job %s)", name, g.user, job_id)
    return redirect(url_for("main.job_detail", job_id=job_id), code=303)


@bp.route("/jobs")
def job_list():
    p = paging.from_args(request.args, jobs.count(g.db))
    return render_template("jobs.html", jobs=jobs.recent(g.db, p.size, p.offset), page=p)


@bp.route("/<any(firewall, gatekeeper):which>/check", methods=["POST"])
def status_check(which):
    job_id = jobs.enqueue(g.db, f"{which}_status", g.user)
    log.info("%s status check asked for by %s (job %s)", which, g.user, job_id)
    return redirect(url_for("main.core_page", which=which), code=303)


# ------------------------------------------------------------ a device's page (devices.py)


def _device_context(dev):
    """What the page's refreshing top needs, whatever the device."""
    tab = dev.tab(request.args.get("tab"))
    return {
        **dev.context,
        "dev": dev,
        "row": dev.row,
        "tab": tab,
        "where": dev.where(tab.key),
        "summary": _summary(current_app.config["BACKEND"], dev.folder),
        "ranges": events.RANGES,
    }


def _device_page(dev):
    context = _device_context(dev)
    if context["tab"].key in ("stats", "logs"):
        filters, errors, listing = _events(dev.folder)
        context.update(filters=filters, errors=errors, listing=listing)
    if context["tab"].key == "logs":
        context["keep"] = _retention(dev.folder) if dev.folder else None
    if context["tab"].key == "dns":
        context.update(_dns_charts(dev.folder))
    return render_template("device.html", **context)


# The state, actions and tiles refresh themselves (every 10 seconds).
def _device_part(dev):
    return render_template("parts/device.html", **_device_context(dev))


# ------------------------------------------------------------ the main server and the routers

CORE = "<any(firewall, gatekeeper, 'main-server'):which>"


def _core(which):
    """The front page's data and the main server's, the firewall's or the
    gatekeeper's row."""
    data, error = _overview()
    if error:
        abort(503)
    flag = which if which in firewall.DEVICES else "main"
    row = next((r for r in data["rows"] if r.get(flag)), None)
    if row is None:
        abort(404)
    return data, row


def _core_device(which, form=None, errors=(), wan2_form=None, mac_form=None, mac_errors=()):
    """form, errors: a WAN's form to show again as it was filled in; wan2_form:
    the WAN 2 upload limit's, when it doesn't fit; mac_form, mac_errors: the
    MAC form's (T-076)."""
    data, row = _core(which)
    guest = row.get("guest")
    facts = [("Guest", guest and guest.get("vmid"), None)]
    dev = devices.Device(
        row=row,
        about="Runs the Midway, builds and manages the honeypots, and keeps their logs.",
        page="main.core_page",
        part="main.core_part",
        chart="main.core_chart",
        args={"which": which},
        facts=facts,
        guest=guest,
        context={"data": data},
    )
    wans = [(f"{w['use'].removesuffix('s')} IP", w["address"], w["title"]) for w in data["wans"]]
    if which in firewall.DEVICES:
        facts.append(("Version", row["check"] and row["check"]["version"], None))
        facts += [w for w, d in zip(wans, data["wans"], strict=True) if d["device"] == which]
        dev.actions = "parts/actions_firewall.html"
        dev.settings = ["parts/wans.html", "parts/wan_mac.html"]
        dev.context.update(
            wan_job=next(iter(jobs.waiting(g.db, "firewall_wan")), None), form=form, errors=errors
        )
        dev.context.update(_mac_form(which, mac_form, mac_errors))
    if which == "gatekeeper":
        dev.about = (
            "The management router: stands between your network and the main server, "
            "and answers the management side's DNS. Honeypot traffic to and from the "
            "internet never passes through it."
        )
        good = row["check"] and row["check"]["good"] is not None
        lan1 = good and row["check"]["addresses"].get("lan1")
        dns = firewall.dns(row["check"])
        facts.append(("LAN 1", lan1, "the main server's gateway"))
        facts.append(
            (
                "Management DNS",
                dns["servers"] or dns["uplink_servers"] or None,
                {"set": "set in Settings", "wan1": "from WAN 1 (DHCP)"}.get(dns["mode"]),
            )
        )
    elif which == "firewall":
        dev.about = (
            "Stands between your network and the honeypots. "
            "Everything to and from a honeypot goes through it."
        )
        dev.settings.append("parts/wan2_limit.html")
        dev.context.update(
            limits_applied=limits.APPLIED,
            wan2_mbit=limits.mbit_text(limits.wan2(g.db)) if wan2_form is None else wan2_form,
            wan2_saved=request.args.get("saved") == "wan2",
            wan2_error=None
            if wan2_form is None
            else "The limit must be a number from 0.008 to 10000 Mbit/s, or empty.",
        )
    else:
        facts.append(wans[0])
    return dev


@bp.route(f"/{CORE}")
def core_page(which):
    return _device_page(_core_device(which))


@bp.route(f"/parts/{CORE}")
def core_part(which):
    return _device_part(_core_device(which))


@bp.route(f"/{CORE}/chart/<chart>")
def core_chart(which, chart):
    if chart not in ("cpu", "mem", "net"):
        abort(404)
    _, row = _core(which)
    return _guest_chart(row.get("guest"), chart)


@bp.route("/wan/<any(wan1, wan2):wan>", methods=["POST"])
def wan_change(wan):
    """Set one WAN to DHCP or a static address, as a job, on the device that
    owns it (WAN 1 the gatekeeper, WAN 2 the firewall)."""
    if jobs.pending(g.db, "firewall_wan"):
        abort(409)
    statuses = {d: firewall.load(g.db, d) for d in firewall.DEVICES}
    params, errors = firewall.clean_wan(wan, request.form, statuses)
    if errors:
        page = _core_device(firewall.OWNER[wan], form=params, errors=errors)
        return _device_page(page), 400
    job_id = jobs.enqueue(g.db, "firewall_wan", g.user, params)
    log.info("firewall %s set to %s asked for by %s (job %s)", wan, params["mode"], g.user, job_id)
    return redirect(url_for("main.job_detail", job_id=job_id), code=303)


def _mac_form(which, form, errors):
    """What a router's MAC form needs (T-076): its WAN, the MAC now and the
    default, the job running, WAN 1's change and the form to show again."""
    wan = next(w for w, d in firewall.OWNER.items() if d == which)
    return {
        "mac_wan": wan,
        "mac_now": _wan_mac_now(wan),
        "mac_default": wanmac.default(g.db, wan),
        "mac_prefix": wanmac.PREFIXES[wan],
        "mac_job": next(iter(jobs.waiting(g.db, "wan_mac")), None),
        "mac_busy": wanmac.busy(g.db, wan),
        "mac_change": wanmac.view(g.db) if wan == "wan1" else None,
        "mac_form": form or {},
        "mac_errors": errors,
        "confirm_minutes": backgate.CONFIRM_MINUTES,
    }


def _wan_mac_now(wan):
    try:
        return current_app.config["BACKEND"].wan_macs().get(wan)
    except Exception:
        log.exception("the WANs' MAC addresses couldn't be read")
        return None


@bp.route("/wan/<any(wan1, wan2):wan>/mac", methods=["POST"])
def wan_mac_change(wan):
    """A WAN's new MAC, as a job: the guest reboots with it (T-076)."""
    if wanmac.busy(g.db, wan):
        abort(409)
    form = {
        "choice": request.form.get("choice", "")[:10],
        "mac": request.form.get("mac", "")[:20],
        "confirm": request.form.get("confirm", ""),
    }
    current = _wan_mac_now(wan)
    mac, errors = wanmac.clean(g.db, wan, form, current)
    if errors:
        page = _core_device(firewall.OWNER[wan], mac_form=form, mac_errors=errors)
        return _device_page(page), 400
    job_id = wanmac.start(g.db, wan, mac, g.user, current)
    return redirect(url_for("main.job_detail", job_id=job_id), code=303)


@bp.route("/wan/wan1/mac/keep", methods=["POST"])
def wan_mac_keep():
    """Keep WAN 1's new MAC before its deadline."""
    if not wanmac.keep(g.db, g.user):
        log.info("WAN 1's MAC: Keep by %s came too late or for nothing", g.user)
    back = _safe_next(request.form.get("next"))
    return redirect(
        back or url_for("main.core_page", which="gatekeeper", _anchor="wan-mac"), code=303
    )


def wanmac_now():
    """WAN 1's MAC change as the banner shows it, for a signed-in user."""
    if not g.get("user"):
        return None
    return wanmac.view(g.db)


@bp.route("/parts/wan-mac")
def wanmac_banner():
    page = _safe_next(request.args.get("page")) or url_for("main.index")
    return render_template("parts/wan_mac_banner.html", page_path=page)


@bp.route("/firewall/wan2-limit", methods=["POST"])
def firewall_wan2_limit():
    """The limit on what leaves through WAN 2 (kept; limits.APPLIED)."""
    text = request.form.get("mbit", "")[:12]
    kbit = limits.clean_wan2(text)
    if kbit is None:
        return _device_page(_core_device("firewall", wan2_form=text)), 400
    limits.save_wan2(g.db, kbit)
    log.info("WAN 2 upload limit set to %s kbit/s by %s", kbit, g.user)
    return redirect(
        url_for("main.core_page", which="firewall", saved="wan2", _anchor="wan2-limit"), code=303
    )


# ------------------------------------------------------------ honeypots


@bp.route("/honeypots/<module>/<action>", methods=["POST"])
def honeypot_action(module, action):
    """Install (create), enable, disable, reset, rebuild, delete or purge one
    module's honeypot, as a job.

    Only what its row offers right now is accepted, so a stale page can't
    queue something that no longer fits."""
    if action not in ("create", "enable", "disable", "reset", "rebuild", "delete", "purge"):
        abort(404)
    data, error = _overview()
    if error:
        abort(503)
    row = next((r for r in data["rows"] if r.get("module") == module), None)
    if row is None:
        abort(404)
    if action not in row["actions"]:
        abort(409)
    mod = next((m for m in current_app.config["BACKEND"].modules() if m["name"] == module), None)
    if mod is None:
        abort(404)
    if action == "create":
        if data["slots_full"] or row.get("install_blocked") or not row.get("storage"):
            abort(409)
        values = row["settings"]
        # The name in its row, if changed there, is saved with its settings.
        name = request.form.get("name", "").strip().lower()
        if name and name != values["name"]:
            if not details.NAME.match(name):
                abort(400)
            values = dict(values, name=name)
            details.save(g.db, module, values)
        kept = row.get("kept")
        params = details.job_params(values, mod, logs_folder=kept["folder"] if kept else "")
        # Grown first if the logs don't fit (0: no change; T-075).
        params["logs_disk_gb"] = row["storage"]["logs_disk_gb"]
    elif action == "rebuild":
        if row.get("rebuild_blocked"):
            abort(409)
        params = _rebuild_params(row, mod)
    elif action == "delete":
        # Its logs are always kept (T-079): a purge deletes them.
        params = {"segment": row["segment"], "logs": "keep"}
    elif action == "reset":
        # Back to how it was: enabled again if the register says enabled.
        params = {"segment": row["segment"], "after": "enable" if row["enabled"] else "stop"}
    elif action == "purge":
        # Confirmed by typing its name.
        if request.form.get("confirm", "").strip() != row["name"]:
            return _device_page(_honeypot_device(module, purge_error=True)), 400
        params = {"module": module, "segment": row["segment"] if row["installed"] else ""}
    else:
        params = {"segment": row["segment"]}
    try:
        job_id = jobs.enqueue(g.db, f"honeypot_{action}", g.user, params)
    except ValueError:
        abort(400)
    log.info("honeypot %s %s asked for by %s (job %s)", module, action, g.user, job_id)
    return redirect(url_for("main.job_detail", job_id=job_id), code=303)


def _rebuild_params(row, mod):
    """A rebuild: its saved settings; its retention, internet access and cap
    as they are now (they change at once, not at a rebuild)."""
    rec = honeypots.register(g.db).get(row["module"]) or {}
    values = dict(row["settings"])
    folder = logfolders.info(current_app.config["BACKEND"].logs_root(), rec.get("logs"))
    if folder and folder["days"] and folder["bytes"]:
        values["logs_days"], values["logs_bytes"] = folder["days"], folder["bytes"]
    if row["internet"] is not None:
        values["internet"] = row["internet"]
    cap = rec.get("cap_mbit")
    params = details.job_params(values, mod, cap=cap if isinstance(cap, int) else -1)
    params.update(
        logs_disk_gb=0,
        segment=row["segment"],
        after="enable" if row["enabled"] else "stop",
    )
    return params


@bp.route("/honeypots/<module>/details", methods=["POST"])
def honeypot_details(module):
    """Save one module's settings (T-079). Before Install they are what it is
    built with; once installed, what its next Rebuild is built with."""
    _, row, mod, _, _ = _honeypot(module)
    if row.get("job") or "settings" not in row:
        abort(409)
    values, errors = details.clean_form(request.form, mod, row["settings"], row["installed"])
    if errors:
        return _device_page(
            _honeypot_device(module, details_form=values, details_errors=errors)
        ), 400
    details.save(g.db, module, values)
    log.info("honeypot %s: settings saved by %s", module, g.user)
    return redirect(
        url_for("main.honeypot_page", module=module, saved="details", _anchor="details"), code=303
    )


@bp.route("/honeypots/<module>/internet", methods=["POST"])
def honeypot_internet(module):
    """Allow or block one honeypot's internet access, as a job. The form says
    which (not "the other way"), so a stale page can't flip it by mistake."""
    _, row, _, _, _ = _honeypot(module)
    want = request.form.get("internet", "")
    if want not in ("on", "off"):
        abort(400)
    if not row["internet_switch"]:
        abort(409)
    params = {"segment": row["segment"], "internet": want}
    job_id = jobs.enqueue(g.db, "honeypot_internet", g.user, params)
    log.info("honeypot %s internet %s asked for by %s (job %s)", module, want, g.user, job_id)
    return redirect(url_for("main.job_detail", job_id=job_id), code=303)


@bp.route("/honeypots/<module>/cap", methods=["POST"])
def honeypot_cap(module):
    """Change the cap on one honeypot's network interface, as a job."""
    _, row, _, _, _ = _honeypot(module)
    if not row["internet_switch"]:
        abort(409)
    mbit = limits.clean_cap(request.form.get("mbit", ""))
    if mbit is None:
        error = f"The cap must be a whole number up to {limits.CAP_MBIT.stop - 1:,}, or empty."
        return _device_page(_honeypot_device(module, cap_error=error)), 400
    params = {"segment": row["segment"], "mbit": mbit}
    job_id = jobs.enqueue(g.db, "honeypot_cap", g.user, params)
    log.info("honeypot %s cap %s asked for by %s (job %s)", module, mbit, g.user, job_id)
    return redirect(url_for("main.job_detail", job_id=job_id), code=303)


@bp.route("/honeypots/<module>/limits", methods=["POST"])
def honeypot_limits(module):
    """One honeypot's upload limits (kept; limits.APPLIED). Before Install,
    they are saved with its settings (T-079); once installed, on its
    register row too."""
    _, row, mod, rec, _ = _honeypot(module)
    installed = rec is not None and row["installed"]
    if "settings" not in row or (row["installed"] and not installed):
        abort(409)
    entries, errors, again = limits.clean_form(request.form)
    if errors:
        return _device_page(_honeypot_device(module, table=again, errors=errors)), 400
    if installed:
        limits.save(g.db, module, entries)
    details.update(g.db, mod, retention.default(g.db), limits=entries)
    log.info("honeypot %s: %s upload limit(s) saved by %s", module, len(entries), g.user)
    return redirect(
        url_for("main.honeypot_page", module=module, saved="limits", _anchor="limits"), code=303
    )


def _honeypot(module):
    """One honeypot's row, register entry, module and guest; 404 if none."""
    if not honeypots.MODULE.match(module):
        abort(404)
    data, error = _overview()
    if error:
        abort(503)
    row = next(
        (r for r in data["rows"] if r.get("kind") == "honeypot" and r.get("module") == module),
        None,
    )
    if row is None:
        abort(404)
    backend = current_app.config["BACKEND"]
    mod = next((m for m in backend.modules() if m["name"] == module), {})
    rec = honeypots.register(g.db).get(module)
    guest = honeypots.guest_of(data.get("guests"), module)
    return data, row, mod, rec, guest


def _summary(backend, folder):
    if not folder:
        return None
    found = backend.activity(folder)
    if found is None:
        return None
    return dict(found, stale=db.now() - found.get("updated", 0) > honeypots.SUMMARY_STALE)


def _events(folder):
    """The events list (and the most seen) of one log folder, as the
    request's filters and page ask."""
    backend = current_app.config["BACKEND"]
    dns = bool(folder) and logfolders.is_dns(folder)
    filters, errors = events.clean_filters(request.args, dns)
    second = "name" if dns else "port"
    listing = {"rows": [], "page": None, "error": None, "dns": dns, "top_src": []}
    listing["top_" + second] = []
    listing["flags"] = {}  # the most seen names: the blocklists each is on
    if folder:
        now = db.now()
        matcher = None
        try:
            if dns:
                lists = blocklists.folder_of(current_app.config["SETTINGS"]["DATABASE"])
                matcher = blocklists.Matcher(g.db, lists)
            con = events.open_ro(backend.logs_root(), folder, matcher and matcher.flagged)
            try:
                p = paging.from_args(request.args, events.count(con, filters, now))
                listing["page"] = p
                listing["rows"] = events.page(con, filters, now, p.size, p.offset, dns)
                listing["top_src"] = events.top(con, "src", filters["range"], now)
                listing["top_" + second] = events.top(con, second, filters["range"], now)
            finally:
                con.close()
            if matcher:
                for row in listing["rows"]:
                    row["flags"] = matcher.lookup(row["name"], row["answer"])
                listing["flags"] = {n: matcher.of(n) for n, _ in listing["top_name"]}
        except events.EventsError as e:
            listing["error"] = str(e)
        finally:
            if matcher:
                matcher.close()
    return filters, errors, listing


def _events_part(where, folder):
    """The events list alone, for the pager and the filters. The address bar
    shows the full page's address, so a reload or a bookmark comes back to
    the same list."""
    filters, errors, listing = _events(folder)
    html = render_template(
        "parts/events.html",
        where=where,
        filters=filters,
        errors=errors,
        listing=listing,
        ranges=events.RANGES,
    )
    known = ("range", "src", "port", "name", "flagged", "page", "size")
    keep = {k: v for k, v in request.args.items() if k in known}
    return html, {"HX-Push-Url": url_for(where["page"], **where["args"], **keep)}


def _hits_chart(folder):
    if not folder:
        return jsonify(error="It has no logs.")
    try:
        con = events.open_ro(current_app.config["BACKEND"].logs_root(), folder)
        try:
            rows = events.hits_series(con, events.range_of(request.args.get("range", "")), db.now())
        finally:
            con.close()
    except events.EventsError as e:
        return jsonify(error=str(e))
    labels = CHARTS["lookups" if logfolders.is_dns(folder) else "hits"]
    if logfolders.is_dns(folder):
        return jsonify(labels=labels, rows=rows)
    # Each reset in the range, as a marker (T-059).
    since = rows[0][0] if rows else 0
    marks = [
        {"at": t, "label": "Reset"}
        for t in logfolders.resets(current_app.config["BACKEND"].logs_root(), folder)
        if t >= since
    ]
    return jsonify(labels=labels, rows=rows, marks=marks)


@contextmanager
def _lookup_events(folder):
    """A resolver's events and the blocklists to flag them with. Each use has
    the events' time limit to itself."""
    backend = current_app.config["BACKEND"]
    matcher = blocklists.Matcher(
        g.db, blocklists.folder_of(current_app.config["SETTINGS"]["DATABASE"])
    )
    try:
        con = events.open_ro(backend.logs_root(), folder, matcher.flagged, events.FLAGGED_SECONDS)
        try:
            yield con, matcher
        finally:
            con.close()
    finally:
        matcher.close()


def _dns_charts(folder):
    """The DNS charts tab, but for its charts over time (charts.js asks)."""
    range_name, now = events.range_of(request.args.get("range", "")), db.now()
    out = {
        "filters": {"range": range_name},
        "legends": {},
        "outcomes": list(events.OUTCOMES),
        "types": [],
        "types_error": None,
        "flagged": [],
        "flagged_error": None,
    }
    try:
        with _lookup_events(folder) as (con, _):
            out["types"] = events.outcomes(con, range_name, now)
    except events.EventsError as e:
        out["types_error"] = str(e)
    try:
        with _lookup_events(folder) as (con, matcher):
            out["legends"]["flagged"] = list(matcher.lists.values())
            if matcher.lists:
                out["flagged"] = events.top_flagged(con, range_name, now)
            for row in out["flagged"]:
                row["on"] = matcher.all_of(row["name"], row["answers"])
    except events.EventsError as e:
        out["flagged_error"] = str(e)
    return out


def _flagged_chart(folder):
    """Flagged lookups over time, one series per blocklist, in its colour."""
    if not folder:
        return jsonify(error="It has no logs.")
    range_name = events.range_of(request.args.get("range", ""))
    try:
        with _lookup_events(folder) as (con, matcher):
            if not matcher.lists:
                return jsonify(error="No blocklist is in use.")
            rows = events.flagged_series(con, list(matcher.lists), range_name, db.now())
            lists = list(matcher.lists.values())
    except events.EventsError as e:
        return jsonify(error=str(e))
    if not any(any(r[1:]) for r in rows):
        return jsonify(error="No flagged lookups in this range.")
    return jsonify(
        labels=["Time", *(x["name"] for x in lists)],
        flags=[x["color"] for x in lists],
        rows=rows,
    )


def _honeypot_device(
    module,
    table=None,
    errors=(),
    cap_error=None,
    details_form=None,
    details_errors=(),
    purge_error=False,
):
    """table, errors: its upload limits' form to show again as it was filled
    in; details_form, details_errors: its settings' form, likewise."""
    data, row, mod, rec, guest = _honeypot(module)
    internet = {None: None, True: "allowed", False: "blocked"}[row["internet"]]
    settings = row.get("settings")
    waiting = details.waiting(settings, honeypots.applied(rec)) if settings and rec else []
    if rec and row["installed"]:
        shown_limits = limits.load(rec)
    else:
        shown_limits = (settings or {}).get("limits") or []
    rec = rec or {}
    return devices.Device(
        row=row,
        about=mod.get("description") or "",
        page="main.honeypot_page",
        part="main.honeypot_part",
        events="main.honeypot_events_part",
        chart="main.honeypot_chart",
        args={"module": module},
        facts=[
            ("Segment", row["segment"], rec.get("address")),
            (
                "Guest",
                rec.get("vmid"),
                f"created {ago(rec['created'])}" if rec.get("created") else None,
            ),
            ("Ports", list(row["ports"] or []) or "none exposed", None),
            ("Internet", internet, None),
        ]
        if row["installed"]
        else [],
        settings=(["parts/details.html"] if settings else [])
        + ["parts/storage.html"]
        + (
            ["parts/internet.html", "parts/cap.html"] + (["parts/limits.html"] if rec else [])
            if row["installed"]
            else (["parts/limits.html"] if settings else [])
        ),
        actions="parts/actions_honeypot.html",
        guest=guest,
        installed=row["installed"],
        keeps_logs=True,
        folder=rec.get("logs") if row["installed"] else None,
        context={
            "data": data,
            "module": mod,
            "cap": rec.get("cap_mbit"),
            "cap_error": cap_error,
            "limits": table or limits.table(shown_limits),
            "details": details_form or settings,
            "details_errors": details_errors,
            "details_saved": request.args.get("saved") == "details",
            "details_waiting": waiting,
            "purge_error": purge_error,
            "retention_default": retention.default(g.db),
            "limit_errors": errors,
            "limits_saved": request.args.get("saved") == "limits",
            "limits_applied": limits.APPLIED,
            "storage_lines": storage.honeypot_lines(
                data["ledger"], rec.get("vmid"), rec.get("logs") if row["installed"] else None
            ),
        },
    )


@bp.route("/honeypots/<module>")
def honeypot_page(module):
    return _device_page(_honeypot_device(module))


# The events list alone: the pager and the filters swap only this.
@bp.route("/parts/honeypots/<module>/events")
def honeypot_events_part(module):
    dev = _honeypot_device(module)
    return _events_part(dev.where("logs"), dev.folder)


@bp.route("/parts/honeypots/<module>")
def honeypot_part(module):
    return _device_part(_honeypot_device(module))


CHARTS = {
    "hits": ["Time", "Hits", "Sources"],
    "lookups": ["Time", "Lookups", "Honeypots"],  # hits, from the resolver's log
    "cpu": ["Time", "CPU %"],
    "mem": ["Time", "Used MiB", "Total MiB"],
    "net": ["Time", "In B/s", "Out B/s"],
}


PAGE_CHARTS = ("hits", "cpu", "mem", "net")


@bp.route("/honeypots/<module>/chart/<chart>")
def honeypot_chart(module, chart):
    """One chart's data as JSON: {"labels": [...], "rows": [[time, ...]]}
    or {"error": why}. Times are Unix seconds."""
    if chart not in PAGE_CHARTS:
        abort(404)
    data, row, mod, rec, guest = _honeypot(module)
    if chart == "hits":
        return _hits_chart(rec.get("logs") if rec else None)
    return _guest_chart(guest, chart)


def _guest_chart(guest, chart):
    """CPU, RAM or network of one guest, from Proxmox's history."""
    if guest is None:
        return jsonify(error="Its guest isn't in Proxmox.")
    backend = current_app.config["BACKEND"]
    range_name = events.range_of(request.args.get("range", ""))
    try:
        rows = proxmox.history_series(backend.history(guest, range_name), chart)
    except proxmox.ProxmoxError as e:
        return jsonify(error=str(e))
    return jsonify(labels=CHARTS[chart], rows=rows)


# ------------------------------------------------------------ the resolver


def _resolver():
    """The DNS resolver's row, guest and log folder (guest, folder: or None)."""
    backend = current_app.config["BACKEND"]
    try:
        row, guest, folder = resolver.status(
            backend,
            backend.overview().get("resolvers"),
            setting_up=setup.waiting_for(g.db, "logs", "resolver"),
        )
        row["attention"] = attention.of(row)
        return row, guest, folder
    except Exception:
        log.exception("the resolver's data failed")
        abort(503)


def _resolver_device(form=None, errors=(), lists=None):
    """form, errors: the upstream form to show again as it was filled in; lists:
    the same for a blocklist's (form, errors, editing)."""
    names = blocklists.listing(g.db)
    row, guest, folder = _resolver()
    upstream = current_app.config["BACKEND"].upstream()
    answers = None if upstream is None else ", ".join(upstream) or "looks names up itself"
    return devices.Device(
        row=row,
        about="Answers the honeypots' DNS queries and logs every lookup: which honeypot asked, "
        "for what, and the answer it got.",
        page="main.resolver_page",
        part="main.resolver_part",
        events="main.resolver_events_part",
        chart="main.resolver_chart",
        facts=[("Guest", guest and guest.get("vmid"), None), ("Answers from", answers, None)],
        settings=[*(["parts/upstream.html"] if guest else []), "parts/lists.html"],
        guest=guest,
        installed=bool(guest or folder),
        keeps_logs=True,
        folder=folder and folder["folder"],
        dns=True,
        extra=[
            devices.Tab(
                "dns",
                "DNS charts",
                ["parts/over_time.html", "parts/dns_charts.html"],
                [("hits", "Lookups and honeypots"), ("flagged", "Flagged lookups")],
            )
        ]
        if folder
        else [],
        context={
            "upstream": upstream,
            "upstream_job": next(iter(jobs.waiting(g.db, "resolver_upstream")), None),
            "form": form,
            "errors": errors,
            "lists": {
                "rows": names,
                "doh": blocklists.listing(g.db, "doh"),
                "max": blocklists.MAX_LISTS,
                "colors": blocklists.COLORS,
                "next_color": blocklists.next_color(names),
                "busy": blocklists.busy,
                **(lists or {}),
            },
        },
    )


@bp.route("/resolver")
def resolver_page():
    return _device_page(_resolver_device())


@bp.route("/resolver/upstream", methods=["POST"])
def resolver_upstream():
    """Where the resolver gets its answers, as a job."""
    _, guest, _ = _resolver()
    if guest is None or jobs.pending(g.db, "resolver_upstream"):
        abort(409)
    params, errors = resolver.clean_upstream(request.form)
    if errors:
        form = {"mode": request.form.get("mode", ""), "servers": params["servers"]}
        return _device_page(_resolver_device(form=form, errors=errors)), 400
    job_id = jobs.enqueue(g.db, "resolver_upstream", g.user, params)
    log.info(
        "resolver upstream set to %s asked for by %s (job %s)",
        params["servers"] or "itself",
        g.user,
        job_id,
    )
    return redirect(url_for("main.job_detail", job_id=job_id), code=303)


def _lists_url(part="lists"):
    return url_for("main.resolver_page", tab="details", _anchor=part)


@bp.route("/resolver/lists", methods=["POST"])
def resolver_list_add():
    values, errors = blocklists.clean(g.db, request.form)
    if errors:
        again = {"form": values, "errors": errors, "editing": None}
        return _device_page(_resolver_device(lists=again)), 400
    list_id = blocklists.add(g.db, values)
    log.info("blocklist %s (%s) added by %s", list_id, values["url"], g.user)
    return redirect(_lists_url(), code=303)


@bp.route("/resolver/lists/<int:list_id>", methods=["POST"])
def resolver_list(list_id):
    """One blocklist: save, update now, move up or down, or remove."""
    row = blocklists.get(g.db, list_id)
    if row is None:
        abort(404)
    what = request.form.get("do", "")
    if what == "save":
        values, errors = blocklists.clean(g.db, request.form, list_id)
        if errors:
            again = {"form": values, "errors": errors, "editing": list_id}
            return _device_page(_resolver_device(lists=again)), 400
        blocklists.change(g.db, list_id, values)
    elif what == "update":
        blocklists.ask(g.db, list_id)
    elif what in ("up", "down") and row["kind"] == "names":
        blocklists.move(g.db, list_id, -1 if what == "up" else 1)
    elif what == "remove" and row["kind"] == "names":
        blocklists.remove(g.db, list_id)
    else:
        abort(400)
    log.info("blocklist %s: %s by %s", list_id, what, g.user)
    return redirect(_lists_url("doh" if row["kind"] == "doh" else "lists"), code=303)


@bp.route("/parts/lists/<int:list_id>")
def list_status(list_id):
    row = blocklists.get(g.db, list_id)
    if row is None:
        abort(404)
    return render_template("parts/list_status.html", l=row, busy=blocklists.busy(row))


@bp.route("/parts/resolver")
def resolver_part():
    return _device_part(_resolver_device())


@bp.route("/parts/resolver/events")
def resolver_events_part():
    dev = _resolver_device()
    if dev.folder is None:
        abort(404)
    return _events_part(dev.where("logs"), dev.folder)


@bp.route("/resolver/chart/<chart>")
def resolver_chart(chart):
    if chart not in (*PAGE_CHARTS, "flagged"):
        abort(404)
    _, guest, folder = _resolver()
    if chart == "flagged":
        return _flagged_chart(folder and folder["folder"])
    if chart == "hits":
        return _hits_chart(folder and folder["folder"])
    return _guest_chart(guest, chart)


# ------------------------------------------------------------ logs


@bp.route("/logs")
def logs_list():
    """Every log folder, live and kept, filtered and paged."""
    backend = current_app.config["BACKEND"]
    error = None
    try:
        found = logfolders.listing(backend.logs_root())
    except Exception:
        log.exception("the log folders couldn't be listed")
        found, error = [], "The log folders couldn't be read. See the Midway's log."
    filters = logfolders.clean_filters(request.args)
    modules = sorted(
        {f["module"] for f in found if f["module"]} | {m["name"] for m in backend.modules()}
    )
    matched = logfolders.matching(found, filters)
    p = paging.from_args(request.args, len(matched))
    return render_template(
        "logs.html",
        folders=matched[p.offset : p.offset + p.size],
        page=p,
        filters=filters,
        modules=modules,
        error=error,
    )


def _log_folder(folder):
    if not honeypots.LOG_FOLDER.match(folder):
        abort(404)
    found = logfolders.info(current_app.config["BACKEND"].logs_root(), folder)
    if found is None:
        abort(404)
    return found


def _log_where(folder):
    return {
        "page": "main.log_page",
        "part": "main.log_events_part",
        "chart": "main.log_chart",
        "args": {"folder": folder},
    }


def _folder_job(kind, folder):
    """The waiting or running job of this kind for this folder, if any."""
    for job in jobs.waiting(g.db, kind):
        if json.loads(job["params"]).get("folder") == folder:
            return job
    return None


def _retention(folder):
    """The retention form's data for one folder: its values, the booking
    against the log disk, and a change already waiting."""
    root = current_app.config["BACKEND"].logs_root()
    found = logfolders.info(root, folder)
    if found is None:
        return None
    return {
        "folder": folder,
        "days": found["days"] or retention.DEFAULT_DAYS,
        "bytes": found["bytes"] or retention.DEFAULT_BYTES,
        "booking": _ledger(current_app.config["BACKEND"])["logs"],
        "job": _folder_job("logs_retention", folder),
        "errors": [],
    }


@bp.route("/logs/<folder>")
def log_page(folder):
    f = _log_folder(folder)
    filters, errors, listing = _events(folder)
    live_module = None
    if f["state"] == "live":
        live_module = next(
            (m for m, r in honeypots.register(g.db).items() if r.get("logs") == folder), None
        )
    return render_template(
        "log.html",
        f=f,
        where=_log_where(folder),
        live_module=live_module,
        job=_folder_job("logs_delete", folder),
        keep=_retention(folder),
        filters=filters,
        errors=errors,
        listing=listing,
        ranges=events.RANGES,
    )


@bp.route("/parts/logs/<folder>/events")
def log_events_part(folder):
    _log_folder(folder)
    return _events_part(_log_where(folder), folder)


@bp.route("/logs/<folder>/chart/<chart>")
def log_chart(folder, chart):
    if chart != "hits":
        abort(404)
    _log_folder(folder)
    return _hits_chart(folder)


@bp.route("/logs/<folder>/delete", methods=["POST"])
def log_delete(folder):
    """Kept logs only: a live honeypot's logs go with its delete."""
    f = _log_folder(folder)
    if f["state"] != "kept":
        abort(409)
    job = _folder_job("logs_delete", folder)
    if job is None:
        job_id = jobs.enqueue(g.db, "logs_delete", g.user, {"folder": folder})
        log.info("logs %s delete asked for by %s (job %s)", folder, g.user, job_id)
    else:
        job_id = job["id"]
    return redirect(url_for("main.job_detail", job_id=job_id), code=303)


def _retention_resize(folder, new_bytes):
    """Whether the folder's new size fits, or the log disk must grow for it
    (storage.resize, T-113)."""
    backend = current_app.config["BACKEND"]
    found = logfolders.info(backend.logs_root(), folder)
    now = (found and found["bytes"]) or retention.DEFAULT_BYTES
    return storage.resize(new_bytes, now, _ledger(backend))


def _log_space_job(resize):
    """The waiting or running job a larger size must wait for, if any: the
    ledger doesn't count what a job will take until it is done. A change that
    grows the log disk waits for any job that takes log space; one that fits
    waits only for a job that grows it (that one counted the same space)."""
    if not resize["more"]:
        return None
    for kind in ("logs_retention", "honeypot_create"):
        for job in jobs.waiting(g.db, kind):
            if resize["grow"] or json.loads(job["params"]).get("logs_disk_gb"):
                return job
    return None


def _retention_again(folder, values, **more):
    """The log page again, the retention not changed: why not, or what there
    is to confirm. The form keeps what was asked for."""
    filters, errors, listing = _events(folder)
    page = render_template(
        "log.html",
        f=_log_folder(folder),
        where=_log_where(folder),
        live_module=None,
        job=_folder_job("logs_delete", folder),
        keep=dict(_retention(folder), days=values["days"], bytes=values["bytes"], **more),
        filters=filters,
        errors=errors,
        listing=listing,
        ranges=events.RANGES,
    )
    return page, 409


@bp.route("/logs/<folder>/retention", methods=["POST"])
def log_retention(folder):
    """A log folder's own retention (live or kept), as a job. If the log disk
    must grow for it, the page asks first; "grow" is the size (GiB) that was
    confirmed, only compared with the one worked out here."""
    _log_folder(folder)
    values, errors = retention.clean(request.form)
    if errors:
        abort(400)
    if _folder_job("logs_retention", folder) is not None:
        abort(409)
    resize = _retention_resize(folder, values["bytes"])
    if resize["ok"] is not True:
        return _retention_again(folder, values, errors=[resize["reason"]])
    wait = _log_space_job(resize)
    if wait is not None:
        return _retention_again(folder, values, wait=wait)
    if resize["grow"] and request.form.get("grow") != str(resize["logs_disk_gb"]):
        return _retention_again(folder, values, resize=resize)
    job_id = jobs.enqueue(
        g.db,
        "logs_retention",
        g.user,
        {
            "folder": folder,
            "days": values["days"],
            "bytes": values["bytes"],
            "logs_disk_gb": resize["logs_disk_gb"],
        },
    )
    log.info("logs %s retention change asked for by %s (job %s)", folder, g.user, job_id)
    return redirect(url_for("main.job_detail", job_id=job_id), code=303)


@bp.route("/jobs/<int:job_id>")
def job_detail(job_id):
    job = jobs.get(g.db, job_id)
    if job is None:
        abort(404)
    return render_template("job.html", job=job, events=jobs.events(g.db, job_id))


@bp.route("/jobs/<int:job_id>/log")
def job_log(job_id):
    """The job and its events as a text file, whatever its state."""
    job = jobs.get(g.db, job_id)
    if job is None:
        abort(404)
    response = current_app.make_response(jobs.text_log(job, jobs.events(g.db, job_id)))
    response.mimetype = "text/plain"
    name = f"funhau5-job-{job['id']}-{job['kind']}.log"
    response.headers["Content-Disposition"] = f'attachment; filename="{name}"'
    response.headers["Cache-Control"] = "no-store"
    return response


@bp.route("/parts/jobs/<int:job_id>")
def job_part(job_id):
    job = jobs.get(g.db, job_id)
    if job is None:
        abort(404)
    return render_template("parts/job.html", job=job, events=jobs.events(g.db, job_id))


# ------------------------------------------------------------ settings


def _settings_page(
    keep=None,
    errors=(),
    saved=None,
    status=200,
    dns_form=None,
    dns_errors=(),
    export_form=None,
    export_errors=(),
    password_errors=(),
):
    backend = current_app.config["BACKEND"]
    if export_form is None:
        export_form = {
            "install": exports.install_name(g.db, backend.node_name()),
            "max_event_kib": exports.max_event(g.db) // 1024,
        }
    page = render_template(
        "settings.html",
        export_form=export_form,
        export_errors=export_errors,
        password_errors=password_errors,
        password_limits=(passwords.MIN, passwords.MAX),
        logins=_login_status(),
        export_limits=exports.MAX_EVENT_KIB,
        udp_safe_kib=exports.UDP_SAFE // 1024,
        dns=firewall.dns(firewall.load(g.db, "gatekeeper")),
        dns_job=next(iter(jobs.waiting(g.db, "gatekeeper_dns")), None),
        dns_form=dns_form,
        dns_errors=dns_errors,
        themes=_themes(),
        keep=keep or retention.default(g.db),
        errors=errors,
        saved=saved,
        booking=_ledger(backend)["logs"],
        limits={"days": retention.DAYS, "mib": retention.MIB},
    )
    return page, status


@bp.route("/settings")
def settings_page():
    return _settings_page(saved=request.args.get("saved"))


@bp.route("/settings/retention", methods=["POST"])
def settings_retention():
    """The default retention for new honeypots."""
    values, errors = retention.clean(request.form)
    if errors:
        form = {"days": request.form.get("days", ""), "mib": request.form.get("size", "")}
        return _settings_page(keep=form, errors=errors, status=400)
    retention.save_default(g.db, values)
    log.info(
        "default retention set to %s days, %s bytes by %s", values["days"], values["bytes"], g.user
    )
    return redirect(url_for("main.settings_page", saved="retention"), code=303)


@bp.route("/settings/dns", methods=["POST"])
def settings_dns():
    """The management DNS (T-073): the gatekeeper's upstream servers, as a job."""
    if jobs.pending(g.db, "gatekeeper_dns"):
        abort(409)
    statuses = {d: firewall.load(g.db, d) for d in firewall.DEVICES}
    params, errors = firewall.clean_dns(request.form, statuses)
    if errors:
        form = {"mode": request.form.get("mode", ""), "servers": params["servers"]}
        return _settings_page(dns_form=form, dns_errors=errors, status=400)
    job_id = jobs.enqueue(g.db, "gatekeeper_dns", g.user, params)
    log.info("management DNS set to %r by %s (job %s)", params["servers"], g.user, job_id)
    return redirect(url_for("main.job_detail", job_id=job_id), code=303)


def _login_status():
    """Where the password stands on each firewall, or None if not known."""
    try:
        return current_app.config["BACKEND"].login_status()
    except Exception:
        log.exception("password status failed")
        return None


@bp.route("/parts/logins")
def logins_part():
    return render_template("parts/logins.html", logins=_login_status())


@bp.route("/settings/password", methods=["POST"])
def settings_password():
    """The operator's own password (T-034): set on the main server, which
    passes it on to the firewalls. Never kept or logged here."""
    con = g.db
    current = request.form.get("current", "")
    new = request.form.get("new", "")
    again = request.form.get("again", "")
    errors = []
    status = 400
    wait = auth.wait_left(con)
    if wait:
        errors.append(f"Too many wrong passwords. Try again in {auth.minutes(wait)}.")
        status = 429
    elif not current or len(current) > auth.MAX_PASSWORD:
        errors.append("Give your current password.")
    elif problem := passwords.problem(new):
        errors.append(problem)
    elif new != again:
        errors.append("The new passwords don't match.")
    else:
        try:
            ok, message, wrong = current_app.config["BACKEND"].change_password(g.user, current, new)
        except Exception:
            log.exception("password change failed")
            ok, message, wrong = (
                False,
                "The password change isn't working. See the Midway's log.",
                False,
            )
            status = 503
        if ok:
            auth.end_other_sessions(con)
            log.info("password changed by %s; other sessions ended", g.user)
            return redirect(url_for("main.settings_page", saved="password") + "#password", code=303)
        if wrong:
            auth.count_failure(con, g.user, "wrong current password (password change)")
            status = 401
        else:
            log.warning("password change refused for %s: %s", g.user, message)
        errors.append(message)
    return _settings_page(password_errors=errors, status=status)


@bp.route("/settings/theme", methods=["POST"])
def settings_theme():
    name = request.form.get("theme", "")
    if name not in _themes():
        abort(400)
    db.set_setting(g.db, "theme", name)
    log.info("theme changed to %s by %s", name, g.user)
    return redirect(url_for("main.settings_page"), code=303)


# ------------------------------------------------------------ log servers


def _apply_exports(why):
    """Send what the pages hold now to the runner (one waiting job does)."""
    exports.keep_install_name(g.db, current_app.config["BACKEND"].node_name())
    job_id = jobs.enqueue(g.db, "exports_apply", g.user)
    log.info("exports: %s by %s (job %s)", why, g.user, job_id)
    return job_id


def _log_server(server_id):
    found = exports.server(g.db, server_id)
    if found is None:
        abort(404)
    return found


def _read_ca_upload():
    """An uploaded CA file's text: (text or None, error or None)."""
    file = request.files.get("ca_file")
    if file is None or not file.filename:
        return None, None
    raw = file.read(exports.MAX_CA + 1)
    if len(raw) > exports.MAX_CA:
        return None, "The CA file is too big (32 KiB at most)."
    try:
        return raw.decode("ascii"), None
    except UnicodeDecodeError:
        return None, "The CA file must be PEM text (BEGIN CERTIFICATE ...)."


@bp.route("/log-servers")
def log_servers():
    backend = current_app.config["BACKEND"]
    found = exports.servers(g.db)
    sources = exports.available(backend.logs_root())
    status = exports.status(g.db, backend.exports_status(), found)
    max_event = exports.max_event(g.db)
    return render_template(
        "log_servers.html",
        servers=found,
        sources=sources,
        status=status,
        types=exports.TYPES,
        can_add=len(found) < exports.MAX_SERVERS,
        apply_job=next(iter(jobs.waiting(g.db, "exports_apply")), None),
        test_jobs={
            json.loads(j["params"]).get("server"): j for j in jobs.waiting(g.db, "exports_test")
        },
        held=exports.held_bytes(backend.logs_root(), sources),
        warnings={s["id"]: s["kind"].warnings(s["settings"], max_event) for s in found},
        install=exports.install_name(g.db, backend.node_name()),
        max_event=max_event,
    )


def _server_form(kind, server=None, form=None, errors=(), status=200):
    settings = form if form is not None else (server["settings"] if server else kind.defaults())
    page = render_template(
        "log_server_form.html",
        kind=kind,
        server=server,
        name=(form or {}).get("name", server["name"] if server else ""),
        settings=settings,
        has_ca=bool(server and server["settings"].get("ca")),
        errors=errors,
        max_event=exports.max_event(g.db),
        udp_safe=exports.UDP_SAFE,
    )
    return page, status


def _clean_server_form(kind, server=None):
    name, name_error = exports.clean_name(request.form.get("name"))
    upload, upload_error = _read_ca_upload()
    current = server["settings"] if server else None
    settings, errors = kind.clean(request.form, current, upload)
    errors = [e for e in (name_error, upload_error) if e] + errors
    return name, settings, errors


@bp.route("/log-servers/new", methods=["GET", "POST"])
def log_server_new():
    kind = exports.TYPES.get(request.values.get("type", ""))
    if kind is None:
        abort(404)
    if len(exports.servers(g.db)) >= exports.MAX_SERVERS:
        abort(409)
    if request.method == "GET":
        return _server_form(kind)
    name, settings, errors = _clean_server_form(kind)
    if errors:
        return _server_form(kind, form={**settings, "name": name}, errors=errors, status=400)
    with db.transaction(g.db):
        server_id = exports.create(g.db, name, kind.name, settings)
    _apply_exports(f"log server {server_id} ({name}) added")
    return redirect(url_for("main.log_servers", _anchor=f"s{server_id}"), code=303)


@bp.route("/log-servers/<int:server_id>", methods=["GET", "POST"])
def log_server_edit(server_id):
    server = _log_server(server_id)
    kind = server["kind"]
    if request.method == "GET":
        return _server_form(kind, server)
    name, settings, errors = _clean_server_form(kind, server)
    if errors:
        form = {**settings, "name": name}
        return _server_form(kind, server, form=form, errors=errors, status=400)
    with db.transaction(g.db):
        exports.update(g.db, server_id, name, settings)
    _apply_exports(f"log server {server_id} ({name}) changed")
    return redirect(url_for("main.log_servers", _anchor=f"s{server_id}"), code=303)


@bp.route("/log-servers/<int:server_id>/switch", methods=["POST"])
def log_server_switch(server_id):
    """Switch a log server on or off. The form says which, so a stale page
    can't flip it by mistake."""
    server = _log_server(server_id)
    want = request.form.get("on", "")
    if want not in ("on", "off"):
        abort(400)
    if server["enabled"] != (want == "on"):
        exports.set_enabled(g.db, server_id, want == "on")
        _apply_exports(f"log server {server_id} switched {want}")
    return redirect(url_for("main.log_servers", _anchor=f"s{server_id}"), code=303)


@bp.route("/log-servers/<int:server_id>/source", methods=["POST"])
def log_server_source(server_id):
    """Send one source to a log server, or stop."""
    server = _log_server(server_id)
    source, want = request.form.get("source", ""), request.form.get("on", "")
    if want not in ("on", "off"):
        abort(400)
    live = {s["key"] for s in exports.available(current_app.config["BACKEND"].logs_root())}
    if source not in live and not (want == "off" and source in server["sources"]):
        abort(400)
    if (source in server["sources"]) != (want == "on"):
        exports.set_source(g.db, server_id, source, want == "on")
        _apply_exports(f"source {source} switched {want} for log server {server_id}")
    return redirect(url_for("main.log_servers", _anchor=f"s{server_id}"), code=303)


@bp.route("/log-servers/<int:server_id>/test", methods=["POST"])
def log_server_test(server_id):
    """Send a test event (as a job: it waits for Fluent Bit's word)."""
    server = _log_server(server_id)
    if not server["enabled"] or jobs.pending(g.db, "exports_apply"):
        abort(409)
    job_id = jobs.enqueue(g.db, "exports_test", g.user, {"server": server_id})
    log.info("test event to log server %s asked for by %s (job %s)", server_id, g.user, job_id)
    return redirect(url_for("main.job_detail", job_id=job_id), code=303)


@bp.route("/log-servers/<int:server_id>/delete", methods=["POST"])
def log_server_delete(server_id):
    server = _log_server(server_id)
    with db.transaction(g.db):
        exports.delete(g.db, server_id)
        g.db.execute("DELETE FROM settings WHERE key = ?", (f"export_seen_{server_id}",))
    _apply_exports(f"log server {server_id} ({server['name']}) deleted")
    return redirect(url_for("main.log_servers"), code=303)


@bp.route("/settings/exports", methods=["POST"])
def settings_exports():
    """The install name and the largest event, for every log server."""
    if request.form.get("random") == "1":
        form = {"install": exports.random_install_name(),
                "max_event_kib": request.form.get("max_event_kib", "")}  # fmt: skip
        return _settings_page(export_form=form)
    values, errors = exports.clean_settings(request.form)
    if errors:
        form = {k: str(request.form.get(k, ""))[:80] for k in ("install", "max_event_kib")}
        return _settings_page(export_form=form, export_errors=errors, status=400)
    exports.save_settings(g.db, values)
    if exports.servers(g.db):
        _apply_exports(f"install name {values['install']}, largest event {values['max_event']}")
    return redirect(url_for("main.settings_page", saved="exports", _anchor="exports"), code=303)


# ------------------------------------------------------------ files


@bp.route("/themes/<name>/<path:filename>")
def theme_asset(name, filename):
    path = themes.asset(_themes(), name, filename)
    if path is None:
        abort(404)
    return send_file(path, max_age=3600)


@bp.route("/favicon.ico")
def favicon():
    """There is no icon. Browsers ask for one by themselves: sent on to the
    login page, that would replace the token of the login form just opened."""
    response = current_app.response_class(status=204)
    response.cache_control.max_age = 86400
    return response


@bp.route("/vendor/htmx.min.js")
def htmx():
    # On the main server nginx serves this file itself (Debian's libjs-htmx).
    try:
        path = os.path.abspath(current_app.config["SETTINGS"]["HTMX_FILE"])
        return send_file(path, mimetype="text/javascript", max_age=3600)
    except FileNotFoundError:
        abort(404)


@bp.route("/vendor/dygraphs/<name>")
def dygraphs(name):
    # Debian's libjs-dygraphs; only its two built files.
    types = {"dygraph.min.js": "text/javascript", "dygraph.min.css": "text/css"}
    if name not in types:
        abort(404)
    try:
        folder = os.path.abspath(current_app.config["SETTINGS"]["DYGRAPHS_DIR"])
        return send_file(os.path.join(folder, name), mimetype=types[name], max_age=3600)
    except FileNotFoundError:
        abort(404)


def _themes():
    return themes.find(current_app.config["SETTINGS"]["THEME_DIRS"])


def current_theme():
    """The chosen theme's name, falling back to the default if it is gone."""
    found = _themes()
    con = g.get("db")
    chosen = db.get_setting(con, "theme") if con is not None else None
    if chosen in found:
        return found[chosen]
    default = current_app.config["SETTINGS"]["DEFAULT_THEME"]
    return found.get(default) or next(iter(found.values()), None)
