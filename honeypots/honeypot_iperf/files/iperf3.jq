# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 jdmoore0883
#
# iperf3's server report (--json: one object per test, written when it ends)
# to one log line: time, src, sport, port, detail. Called with
# --argjson port <the server's port>. Per-second reports are dropped.
#
# Bytes: in a normal test the client sends and this server receives; with
# --reverse this server sends; with --bidir both. The keys read here are
# iperf3's own (sum_sent, sum_received, sum_sent_bidir_reverse).

def size:
  if type != "number" then "?"
  elif . >= 1e9 then "\((. / 1e8 | floor) / 10) GB"
  elif . >= 1e6 then "\((. / 1e5 | floor) / 10) MB"
  elif . >= 1e3 then "\((. / 1e2 | floor) / 10) kB"
  else "\(floor) B" end;

def addr: if type == "string" then sub("^::ffff:"; "") else null end;
def num: if type == "number" then . else null end;

(.start // {}) as $s
| ($s.test_start // {}) as $t
| (.end // {}) as $e
| ($s.connected // [] | first // {}) as $c
| {
    time: now,
    src: (($s.accepted_connection.host // $c.remote_host) | addr),
    sport: (($s.accepted_connection.port // $c.remote_port) | num),
    port: $port,
    detail: (
      "iperf3 \($t.protocol // "?")"
      + ", \($t.num_streams // "?") stream" + (if $t.num_streams == 1 then "" else "s" end)
      + ", \($t.duration // "?") s asked"
      + (if $t.bidir == 1 then ", both ways" elif $t.reverse == 1 then ", reverse" else "" end)
      + (if $e.sum_sent == null then ""
         elif $t.bidir == 1 then "; sent \($e.sum_sent_bidir_reverse.bytes | size), received \($e.sum_received.bytes | size)"
         elif $t.reverse == 1 then "; sent \($e.sum_sent.bytes | size)"
         else "; received \($e.sum_received.bytes | size)" end)
      + (if ($e.sum_sent.seconds | type) == "number" then " in \(($e.sum_sent.seconds * 10 | floor) / 10) s" else "" end)
      + (if .error then "; error: \(.error)" else "" end)
    )
  }
