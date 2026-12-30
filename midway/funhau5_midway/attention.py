# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 jdmoore0883
"""What needs the operator's attention, per front page row.

The front page only marks the row with a "!"; the row's own page says what is
wrong and what to do about it.
"""

# The whole host's problem, not one guest's: the host strip already says so.
HOST_WIDE = ("Proxmox can't be read.",)

MAIN_REBOOT = (
    "Updates are installed that need a reboot.",
    "When no job is running, run sudo reboot in a terminal on the main server. "
    "The Midway is away until it is back up.",
)
FIREWALL_REBOOT = (
    "An update is waiting that restarts the firewall when it is installed.",
    "Install it from the firewall's own web page, at a quiet time: every honeypot "
    "and this page lose their connection while it restarts.",
)
JOB_FAILED = "Look at the job under Jobs, fix what it says, then try again."
CHECK_FAILED = (
    "See that the firewall is running, then press Check now. "
    "If it keeps failing, run sudo funhau5-setup firewall in a terminal on the main server."
)


def of(row):
    """The row's list of {"what", "do" (or None)}, empty if all is well."""
    out = []

    def add(what, do=None):
        out.append({"what": what, "do": do})

    if row.get("reboot") == "pending":
        add(*(FIREWALL_REBOOT if row.get("firewall") else MAIN_REBOOT))
    check = row.get("check")
    if check and not check["ok"]:
        add(f"The last status check failed: {check['message']}", CHECK_FAILED)
    note = row.get("note")
    if note and note not in HOST_WIDE:
        add(note, row.get("todo"))
    if row.get("error"):
        add(f"Last job failed: {row['error']}", JOB_FAILED)
    return out
