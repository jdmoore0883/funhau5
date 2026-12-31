# Known issues

What doesn't work yet, or works with a catch. The README lists the main ones;
this is the full list for this build.

## Install

- **One node, default storage only.** Proxmox VE 9.0+ on one node with ext4
  and LVM-thin. ZFS, multi-disk servers and clusters aren't supported yet.
- **Some of Rollout's files keep an older name** on the host:
  `/var/lib/funhau5-stage1/` and the `funhau5-stage1` unit.
- **Self-made certificates.** Your browser warns the first time you open the
  Midway. The main server's desktop trusts them already.

## Honeypots

- **VM honeypots need an Intel or AMD host** (amd64), not an ARM one.
- **Bandwidth caps only.** Each honeypot has a bandwidth cap; the finer upload
  limits are saved but not applied yet. Visitors can ask iperf to send, so its
  cap is all that keeps them from filling your upload: set it well under your
  upload speed.
- **ICMP (ping) is blocked, not answered.**
- **iperf logs some visits without an address.** iperf3 doesn't say who opened a
  connection that never became a speed test, such as a port scan. The firewall's
  log does: look there for the same time and port 5201.
- **A broken connection can stop iperf 2.** It starts again by itself within
  about 2 seconds. A test running on port 5001 at that moment is cut off.

## Network

- **IPv4 only.** IPv6 is turned off on the Proxmox host.

## Releases

- **Builds aren't signed yet.** On the `dev` channel the one-liner and the
  updates follow the `dev` branch's newest commit; alpha, beta and main will
  be pinned to this repo's tags.

Found one that isn't here? [Open an issue](../../../issues), without your
public IPs, logs, passwords or hashes.
