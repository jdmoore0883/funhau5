# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 jdmoore0883
#
# iperf 2's server report (-y C, read with jq -R: one CSV line per stream,
# written when it ends) to one log line: time, src, sport, port, detail.
# Called with --argjson port <the server's port> and --arg self <this
# guest's address>. Every other line (the header, the sum lines, anything
# malformed) is dropped.
#
# The columns (legacy CSV, without -e): time, sender's address, sender's
# port, receiver's address, receiver's port, transfer id, interval, bytes,
# bits/s. The visitor is the sender in a normal test and the receiver in a
# reverse one; a full-duplex test gives a line for each way. Sum lines have a
# negative transfer id (-1, then -2 and so on for later tests); a full-duplex
# test's has more columns, under a header of its own.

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
| select(length == 9)
| select(.[5] | test("^[0-9]+$"))
| (if .[1] == $self then .[3:5] else .[1:3] end) as $visitor
| select($visitor[1] | test("^[0-9]{1,5}$"))
| {
    time: now,
    src: $visitor[0],
    sport: ($visitor[1] | tonumber),
    port: $port,
    detail: "iperf 2, \(.[6]) s: \((.[7] | tonumber? // null) | size) at \((.[8] | tonumber? // null) | rate)"
  }
