# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 jdmoore0883
#
# iperf 2's server report (-y C, read with jq -R: one CSV line per stream,
# written when it ends) to one log line: time, src, sport, port, detail.
# Called with --argjson port <the server's port>. Every other line (the
# header, the sum line of a multi-stream test, anything malformed) is
# dropped.
#
# The columns (legacy CSV, without -e): time, local address, local port,
# remote address, remote port, transfer id, interval, bytes, bits/s. The sum
# line of a multi-stream test has transfer id -1.

def size:
  if type != "number" then "?"
  elif . >= 1e9 then "\((. / 1e8 | floor) / 10) GB"
  elif . >= 1e6 then "\((. / 1e5 | floor) / 10) MB"
  elif . >= 1e3 then "\((. / 1e2 | floor) / 10) kB"
  else "\(floor) B" end;

def rate:
  if type != "number" then "?"
  elif . >= 1e9 then "\((. / 1e8 | floor) / 10) Gbit/s"
  elif . >= 1e6 then "\((. / 1e5 | floor) / 10) Mbit/s"
  elif . >= 1e3 then "\((. / 1e2 | floor) / 10) kbit/s"
  else "\(floor) bit/s" end;

split(",")
| select(length >= 9)
| select(.[5] != "-1")
| select(.[4] | test("^[0-9]{1,5}$"))
| {
    time: now,
    src: (.[3] | sub("^::ffff:"; "")),
    sport: (.[4] | tonumber),
    port: $port,
    detail: "iperf 2, \(.[6]) s: \((.[7] | tonumber? // null) | size) at \((.[8] | tonumber? // null) | rate)"
  }
