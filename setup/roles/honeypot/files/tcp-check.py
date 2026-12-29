#!/usr/bin/python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 jdmoore0883
"""tcp-check.py: a honeypot's health check, from the main server.

Usage: tcp-check.py ADDRESS TIMEOUT PORT...

Connects to each port, sends a line end (some services wait for the client
first), and reads what comes back within TIMEOUT seconds. Prints one JSON
object: "open" (ports that accepted), "closed" (ports that didn't),
"banners" (ports that sent something). What comes back is hostile input: it
is only counted, never printed or kept. Exit status 0; 2 for a usage error.
"""

import ipaddress
import json
import socket
import sys


def check(address, port, timeout):
    """(accepted, sent something)."""
    try:
        conn = socket.create_connection((address, port), timeout=min(timeout, 5))
    except OSError:
        return False, False
    with conn:
        try:
            conn.sendall(b"\r\n")
            conn.settimeout(timeout)
            return True, bool(conn.recv(256))
        except OSError:  # timeouts included
            return True, False


def main(argv):
    if len(argv) < 4:
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    try:
        address = str(ipaddress.IPv4Address(argv[1]))
        timeout = float(argv[2])
        ports = [int(p) for p in argv[3:]]
    except ValueError:
        print("tcp-check.py: invalid address, timeout or port", file=sys.stderr)
        return 2
    if not 0 < timeout <= 120 or not all(0 < p < 65536 for p in ports) or len(ports) > 64:
        print("tcp-check.py: timeout or ports out of range", file=sys.stderr)
        return 2
    result = {"open": [], "closed": [], "banners": []}
    for port in ports:
        accepted, banner = check(address, port, timeout)
        result["open" if accepted else "closed"].append(port)
        if banner:
            result["banners"].append(port)
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
