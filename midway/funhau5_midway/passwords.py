# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 jdmoore0883
"""The operator's password rules (T-034): Stage 1's (Proxmox's limits), the
same ones the runner's password_change checks again."""

MIN = 8
MAX = 64


def problem(password):
    """Why a new password can't be used, or "" if it can."""
    if password != password.strip():
        return "The new password can't start or end with a space."
    if not MIN <= len(password) <= MAX:
        return f"The new password must be {MIN} to {MAX} characters long."
    if any(ord(c) < 32 or ord(c) == 127 for c in password):
        return "The new password can't hold control characters."
    return ""
