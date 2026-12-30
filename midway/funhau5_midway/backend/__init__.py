# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 jdmoore0883
"""The Midway's two outside connections, behind one interface.

A back end has these methods:

- check_login(user, password) -> bool
- overview() -> the front page's data: {"host": the Proxmox host's figures or
  None, "host_error": why they're missing or None, "rows": one per core
  guest, "guests": the honeypot guests (/cluster/resources entries, None if
  Proxmox can't be read), "slots": {"used", "total"} or None, "logs_disk":
  {"used", "total", "storage": the Proxmox storage it is on, or None} or
  None}. Each core row carries "guest", its
  /cluster/resources entry or None; the main server's also "disk".
- modules() -> the honeypot modules installed (honeypots.read_modules)
- storage() -> (store, names): what the storage ledger needs (storage.ledger;
  store is None if Proxmox can't be read) and {vmid: guest name}
- figures(guest) -> one guest's state, CPU, RAM and uptime
- activity(folder) -> the log parser's summary for one honeypot's log folder
  (honeypots.read_summary), or None
- logs_root() -> the folder holding the honeypots' log folders
- history(guest, range_name) -> one guest's Proxmox history (rrddata
  points; range_name 24h, 7d or 30d); raises proxmox.ProxmoxError
- wan1_forwards() -> WAN 1's forwards (firewall.read_wan1_forwards): [] when
  there are none yet, None when they can't be read
- backgate_facts(bridge) -> what the back gate's warnings need beyond the
  host's state.json: {"first_card": the main server's address on its first
  card or None, "wan1_mac": the gatekeeper's WAN 1 MAC or None}
- wan_macs() -> {"wan1": the gatekeeper's WAN 1 MAC, "wan2": the
  firewall's WAN 2 MAC}, each None when it can't be read
- upstream() -> the DNS servers the resolver forwards to ([]: it looks names
  up itself), or None if that can't be read
- fetch_list(url, etag, target) -> (changed, etag): a blocklist into a file
- node_name() -> the Proxmox node's name (the install name's default), or None
- exports_status() -> Fluent Bit's counters by output ({"s1": {proc_records,
  retries, errors, dropped_records, ..., uptime}}; uptime: seconds since
  Fluent Bit started), or None when it isn't running
- run_action(action, params) -> iterator of events, used only by the job
  worker. Events are dicts with a "type": "progress" (step, steps, message;
  at: when the step started, if not now), "task" (message: the task at work,
  shown but not kept), "log" (message) and, last, one "result" (ok, message, and for some
  actions "data": firewall_status gives version, addresses, uplinks, reboot_pending;
  gatekeeper_status the same, with dns: servers and uplink_servers).

"real" asks the root runner (funhau5-run, through its socket) for actions and
reads live figures from Proxmox with the read-only token. It is the only back
end here; BACKENDS maps a name to its maker, so another can be added before
the app starts.
"""

# The runner actions a job may run (the runner checks its own list as well).
JOB_ACTIONS = (
    "test",
    "firewall_status",
    "gatekeeper_status",
    "gatekeeper_dns",
    "firewall_wan",
    "wan_mac",
    "honeypot_create",
    "honeypot_enable",
    "honeypot_disable",
    "honeypot_reset",
    "honeypot_rebuild",
    "honeypot_update",
    "honeypot_internet",
    "honeypot_cap",
    "honeypot_delete",
    "honeypot_purge",
    "logs_delete",
    "logs_retention",
    "module_add",
    "module_remove",
    "resolver_upstream",
    "exports_apply",
    "exports_test",
    "setup_section",
    "update_check",
    "update_apply",
    "catalogue_check",
    "catalogue_fetch",
)


def _real(settings):
    from .real import RealBackend

    return RealBackend(settings)


BACKENDS = {"real": _real}


def make_backend(settings):
    maker = BACKENDS.get(settings["BACKEND"])
    if maker is None:
        raise ValueError(f"No back end named {settings['BACKEND']!r}")
    return maker(settings)
