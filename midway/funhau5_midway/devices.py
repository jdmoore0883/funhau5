# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 jdmoore0883
"""A device's page: one template (device.html) for every honeypot, the
firewall, the main server and the DNS resolver.

views.py describes each device as a Device; the template does the rest. The
top (what needs attention, state, actions, the tabs, the tab's tiles)
refreshes itself; below it come the tab's parts, templates under parts/.

Tabs: Details always; Stats once there is a guest or a log to count; Logs for
what keeps logs; then the device's own, if it has any (extra):

    extra=[Tab("peers", "Peers", ["parts/peers.html"])]

A part finds what it needs in the template's variables: dev, row, data, and
whatever the device gives in context.
"""

from dataclasses import dataclass, field


@dataclass
class Tab:
    key: str  # in the address: ?tab=<key>
    title: str
    parts: list
    charts: list = field(default_factory=list)  # (name, title), for parts/over_time.html


@dataclass
class Device:
    row: dict  # its front page row
    about: str  # what it is, in a sentence or two
    # Endpoints, and what names this device in them.
    page: str
    part: str
    chart: str
    args: dict = field(default_factory=dict)
    events: str | None = None
    # (label, value, note or None): the Details tab's tiles.
    facts: list = field(default_factory=list)
    settings: list = field(default_factory=list)  # Details: its settings' parts
    actions: str | None = None  # the part with its buttons
    guest: dict | None = None  # its Proxmox entry
    installed: bool = True
    keeps_logs: bool = False
    folder: str | None = None  # its log folder
    dns: bool = False  # its log is lookups, not hits
    extra: list = field(default_factory=list)  # its own tabs
    context: dict = field(default_factory=dict)  # for its own parts

    @property
    def tabs(self):
        out = [Tab("details", "Details", ["parts/about.html", *self.settings])]
        if self.installed and (self.guest or self.folder):
            parts = ["parts/over_time.html"]
            if self.folder:
                parts.append("parts/most_seen.html")
            out.append(Tab("stats", "Stats", parts, self.charts))
        if self.installed and self.keeps_logs:
            parts = ["parts/events.html", "parts/retention.html"]
            out.append(Tab("logs", "Logs", parts if self.folder else []))
        return out + list(self.extra)

    def tab(self, key):
        """The tab asked for, or the first: a tab can be gone by the time its
        address is opened (e.g. a deleted honeypot's logs)."""
        return next((t for t in self.tabs if t.key == key), self.tabs[0])

    def where(self, key):
        """The addresses the shared parts link to, staying on this tab."""
        return {
            "page": self.page,
            "part": self.events,
            "chart": self.chart,
            "args": {**self.args, "tab": key},
            "events_args": {**self.args, "tab": "logs"},
        }

    @property
    def charts(self):
        out = []
        if self.folder:
            out.append(("hits", "Lookups and honeypots" if self.dns else "Hits and sources"))
        if self.guest:
            out += [("cpu", "CPU"), ("mem", "RAM"), ("net", "Network")]
        return out
