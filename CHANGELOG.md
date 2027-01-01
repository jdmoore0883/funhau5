# Changelog

Every release of The Funhau5, newest first. Versions follow
[Semantic Versioning](https://semver.org/). The `dev` channel has no
numbered releases: it's always the latest push to the `dev` branch
(`0.2.0-dev`, shown with its commit, such as `0.2.0-dev+9dd7c62`), and can
change anything.

## 0.2.0-dev

### Added

- **VM honeypots**, beside the containers: a honeypot module can ask for a
  Debian VM. They need an Intel or AMD host.
- **The iperf speed test server as a VM**, in the catalogue. It and the
  container version are the same honeypot in two kinds of guest.
- **The right time for every honeypot**, with or without internet access: all
  their time requests (NTP) go to the resolver, which answers them itself.
- **The log disk grows when you raise a log's retention**: a size that doesn't
  fit no longer stops at an error. The page says how much the disk would grow,
  and grows it once you confirm.

### Changed

- **Blocking a honeypot's internet access** no longer ends its open
  connections: it can't start new ones. To cut one off now, disable the
  honeypot.
- **The firewall has room for full port scans**: up to 500,000 connections at
  once, and closed ones are dropped sooner. New installs only; on an older one,
  set both in OPNsense, under Firewall, Settings, Advanced (Firewall Maximum
  States: 500000; Firewall Optimization: aggressive).
- **Every honeypot's logs are rotated by size**, set up by the core the same way
  in each, so a long scan can't fill a honeypot's disk and stop its log.
  Rebuild a honeypot you already have to get it. A module of your own must no
  longer rotate its streamed logs itself.
- **The iperf honeypot** is now called "iperf speed test (container)".

### Fixed

- **Portspoof logs where a port scan comes from.** Most scans used to show with
  no source and no port. Rebuild Portspoof to get it.
- **The firewall's log no longer stops in the Midway** once it reaches 64 MB.
- **A long scan no longer fills the firewall's disk** with OPNsense's own logs:
  they're now limited in size. This also shortens how far back OPNsense's other
  logs go, to 5 files each.
- **Growing the log disk leaves enough room**: it could end up a little short,
  since the space kept in reserve grows with the disk.

### Removed

- **The "Run a test job" button** on the Jobs page, and the job behind it.

## 0.1.0-dev

The first builds on the `dev` channel. Expect rough edges.

### Added

- **Rollout**, the installer: one command on an empty Proxmox VE 9.0+ host,
  one settings screen (or none, unattended). It creates the main server,
  `b1g70p`, and the Proxmox access Funhau5 needs, and hands the rest to the
  Midway.
- **The Midway**, the web dashboard: follows the setup, builds, starts, stops
  and resets honeypots, shows their logs, and applies updates from the `dev`
  branch (each new push, shown with its commit). Its front page shows WAN 1's and WAN 2's addresses and MAC
  addresses, for your router's reservations. Each WAN's MAC can be changed
  from the gatekeeper's or the firewall's page; a WAN 1 change you don't
  confirm within 10 minutes undoes itself.
- **The network**: a gatekeeper (OpenWrt) for management on WAN 1, and a
  firewall (OPNsense) in front of the honeypots on WAN 2. Every honeypot sits
  on its own segment, with its own way out and no way back in.
- **Managed through one address**: the Midway, the main server's desktop
  (RDP), the main server's SSH, the Proxmox web UI (8006) and the host's SSH
  (2222) are all reached on WAN 1's address; plain HTTP is sent to HTTPS.
- **The back gate**: once the setup is done, close it from the Midway and only
  WAN 1 and WAN 2 stay on your network. A close you don't confirm undoes
  itself after 10 minutes; open it again from the Midway or the host's console.
- **Portspoof**, the catch-all, on every port forwarded to The Funhau5. The
  setup's last step, the opening act, builds and starts it, so WAN 2 takes
  traffic as soon as the setup is done; every full setup run brings it back if
  it was deleted or disabled.
- **The honeypot catalogue**, with an iperf speed test server (iperf 2 and
  iperf3). Update replaces a honeypot with its newer version in one go: its
  logs and settings are kept, and it's enabled again if it was.
- **Log exports** to your SIEM or syslog server, plain or over TLS.
- **One `ringmaster` login** for the Midway, the main server, its desktop,
  the firewall's and the gatekeeper's web UIs and the Proxmox web UI, changed
  from the Midway.
- **The main server's desktop** over RDP, with a browser for the Proxmox web
  UI.
- **Ride at your own risk**: the no-warranty, no-liability notice (the
  licence's sections 15 to 17) in the README, on Rollout's first screen and in
  the Midway's footer, with links to the licence and the source.

### Known issues

See [docs/known-issues.md](docs/known-issues.md).
