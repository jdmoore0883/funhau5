# Installing The Funhau5

Everything from an empty Proxmox VE host to a running show. The short version
is in the [README](../README.md#gates-open).

## Before you start

Check you've got [what to bring to the fair](../README.md#what-to-bring-to-the-fair):
a dedicated Proxmox VE 9.0+ host (4 cores, 8 GB of RAM, one disk of 128 GB
or more), two addresses on your network, and a web browser.

### Addresses

The Funhau5 runs on two addresses on your network: one to manage it (the
gatekeeper's WAN 1) and one for the honeypots (the firewall's WAN 2, where
your forwarded ports go). DHCP with reservations is best; static addresses
work too, set from the Midway (Settings).

The install takes two more along the way, the **back gate**: the main server
gets its own address by DHCP on the bridge you pick, so you can reach the
Midway before the gatekeeper and the firewall exist, and the Proxmox host
keeps its own. Rollout's summary shows them. Once the setup is done, you
[close the back gate](#5-close-the-back-gate) and only the two above stay.

### Which one is which: read the MAC

Once the setup has built the two routers, your own router's device list shows
two new devices. Their MAC addresses tell you which is which:

| MAC address starts with | Reads as | Which address | What it's for |
| --- | --- | --- | --- |
| `5A:FE:C0:DE` | "safe code" | WAN 1, the gatekeeper | **Safe: management.** The Midway, remote desktop, SSH. Never forward ports from the internet here. |
| `BA:17:ED` | "baited" | WAN 2, the firewall | **Bait: the honeypots.** Forward your ports here. |

The rest of each address is random, picked once by the setup, so it stays the
same and two Funhau5s can share a network. Reserve an address for each in your
router's DHCP. If you change a MAC in the Midway, change its reservation too.

The joke stays on your own network: visitors from the internet never see these
MAC addresses. The honeypots' own cards use real vendors' addresses.

## 1. Run Rollout

Rollout is Funhau5's installer. On the Proxmox host's shell (the web UI's
**Shell**, or SSH), as root, paste the install one-liner from the
[README](../README.md#install). On the `dev` channel it follows the `dev`
branch: Rollout takes the branch's newest commit once, at the start, and the
host's tools and the main server both come from that same commit. Alpha,
beta and main will be pinned to one release.

Rollout checks the host first (Proxmox version, CPU cores, RAM), then shows
the fine print, "Ride at your own risk" (**I understand** or **Cancel**), then
its settings screen.

## 2. The settings screen

One screen, with defaults that suit most hosts. Change any line, then pick
**>>> Install**.

| Line | What it is | Default |
| --- | --- | --- |
| Storage | Where the main server's disk goes | `local-lvm`, or the first suitable |
| Network | The bridge that connects the main server to your network (address by DHCP) | `vmbr0`, or the first bridge |
| vCPUs, RAM, minimum RAM, memory shares, disk | The main server's size | 2 vCPUs, 4096 MiB ballooning to 2048, shares 2000, 20 GiB |
| SSH key | A public key for SSH to the main server as `ringmaster` | none |
| Password | The `ringmaster` password, at least 8 characters | empty: one is made for you |
| Host settings | The free no-subscription repository, no subscription pop-up, ignore a laptop's lid | all on |

Hosts with an active subscription keep their repositories and pop-up.

## 3. What Rollout does

After the screen, Rollout works on its own, as the systemd unit
`funhau5-stage1`. Closing the window doesn't stop it, and running Rollout
again follows it. It:

- fetches the host's tools for this build (the back gate, the password
  sync, the standby route through the gatekeeper);
- fetches the Debian cloud image (kept on the `local` storage for reuse);
- adds the Proxmox API access Funhau5 uses (the `funhau5` pools, the users
  `stagemanager@pve` and `midway@pve`, the `Funhau5-*` roles);
- adds your own Proxmox login, `ringmaster@pam`, with the same password (no
  shell, no SSH on the host);
- creates the main server, VM `b1g70p`, and starts it;
- turns IPv6 off on the host (loopback kept);
- applies the host settings you left ticked.

When the main server is up, Rollout shows a summary: its address, the
`ringmaster` password, and a link to the Midway. **A password made for you is
shown only this once:** write it down.

## 4. Finish in the Midway

Open the Midway link in your browser. Your browser warns about the
certificate the first time: it's The Funhau5's own, made on the main server.
Log in as `ringmaster`.

The rest of the setup runs from the Midway's setup page, one section after
another, about 30 minutes in all: the gatekeeper (the management router) and
the firewall, the logs, the honeypots' DNS resolver, the log exports and the
main server's desktop. The last step is the opening act: it builds Portspoof,
the catch-all, and starts it on WAN 2. The setup is done once Portspoof is up.
A step that fails because something didn't answer is tried again by itself.
You can close Rollout's window.

Every full setup run ends with the opening act (a reset, an update that sets
everything up again, or `funhau5-setup --all` on the main server): a missing
Portspoof is built again, and a disabled one is started again.

Lost the link? It's in the main server's Notes too (Proxmox web UI, VM
`b1g70p`, Summary).

## 5. Close the back gate

Once the gatekeeper is up and WAN 1's ports are forwarded, every Midway page
says so while the back gate is open. Once the setup is
done, reserve WAN 1's address for the gatekeeper in your router's DHCP (the
device whose [MAC](#which-one-is-which-read-the-mac) starts with `5A:FE:C0:DE`), then
open the Midway at `https://<WAN 1>` and, on the Proxmox host's page, pick
**Close the back gate**. The popup lists the addresses that stop working, the
ones to use instead and the gatekeeper's WAN 1 MAC; tick the box and close.

The host acts on it within a minute. Then press **Keep**, in the banner,
within 10 minutes: until you do, the back gate opens again by itself, so a
close that cut you off undoes itself.

To open it again, for recovery or development: **Open the back gate** on the
same page, or on the Proxmox host's console, as root, `funhau5-backgate open`
(`--restore` puts back the host's original fixed settings).

## 6. Forward the ports

Portspoof is already up and waiting. First, reserve WAN 2's address for the
firewall in your router's DHCP: the device whose
[MAC](#which-one-is-which-read-the-mac) starts with `BA:17:ED`. Then, on your edge firewall or router, forward
every port you don't already use, TCP and UDP, to The Funhau5's honeypot
address (WAN 2). Keep your real services as they are. See [Where The Funhau5 goes](../README.md#where-the-funhau5-goes).

## Running the show

Every way in uses the `ringmaster` login and its one password, except SSH to
the Proxmox host: that's `root`, with the host's own password. Change
`ringmaster`'s password from the Midway (Settings): it follows everywhere else.

| Way in | What it's for |
| --- | --- |
| **The Midway**, in your browser | The dashboard: honeypots, logs, log servers, settings, updates. At `https://<WAN 1>`; plain `http://` is sent there. |
| **The main server's desktop**, over RDP | A desktop on the management side, with a browser for the Proxmox web UI. At `<WAN 1>`, port 3389. |
| **SSH to the main server** | A shell, with your SSH key or the password: `ssh ringmaster@<WAN 1>`. |
| **The Proxmox web UI** | Proxmox's own view of Funhau5's guests, realm "Linux PAM". From the main server's desktop, or as a backup at `https://<WAN 1>:8006`. |
| **The firewall's and the gatekeeper's web UIs** | OPNsense's and OpenWrt's own pages (LuCI), for a closer look. From the main server's desktop: both are bookmarked in Firefox. |
| **SSH to the Proxmox host** | A root shell on the host, at port 2222 on WAN 1: `ssh -p 2222 root@<WAN 1>`, with the host's own root password, not `ringmaster`'s. |

## Unattended install

Rollout can skip its screens. Every answer has a variable, set in the
environment or as `KEY="value"` lines in `/var/lib/funhau5-stage1/stage1.conf`
(the environment wins). The full list is in Rollout's help:

```sh
bash /var/lib/funhau5-stage1/rollout.sh --help
```

The main ones:

| Variable | What it does |
| --- | --- |
| `FUNHAU5_UNATTENDED=yes` | No menus |
| `FUNHAU5_PASSWORD_FILE` | A root-only file whose first line is the password (read, never saved) |
| `FUNHAU5_SSH_KEY` | Your SSH public key |
| `FUNHAU5_STORAGE`, `FUNHAU5_BRIDGE` | Where the disk goes, which bridge |
| `FUNHAU5_ACTION` | `summary`, `reset` or `uninstall`, when Rollout is already complete |
| `FUNHAU5_ALLOW_DESTROY=yes` | Lets an unattended run remove the main server |

## Running Rollout again

Run the one-liner again at any time:

- while it works, it follows the work;
- if it stopped, it picks up where it left off;
- once it's complete, it offers the summary again, a reset or an uninstall.

A reset removes all of The Funhau5 (below) and builds it again from scratch,
with the same settings unless you change them. The confirm screen lists what
goes.

## Updating

The Midway checks for a new build once a day, on the setup page (`/setup`),
or when you pick **Check now**. Pick **Update to …**: it fetches the
build and sets up again only what changed.

On the `dev` channel, a new build is any new commit on the `dev` branch.
The setup page shows the version with its commit, such as
`0.1.0-dev (9dd7c62)`, and links to what changed on GitHub; the footer shows
the same build as `0.1.0-dev+9dd7c62`.

## Uninstalling

Run the uninstall one-liner from the [README](../README.md#updating-and-uninstalling).
It opens the back gate first, so the host keeps a way in. The confirm screen
lists everything it removes:

- the main server, the gatekeeper, the firewall, the resolver and every
  honeypot, with their disks;
- the bridges Funhau5 added, and the honeypots' clean backups;
- the Proxmox API users, roles and pools, and the `ringmaster@pam` login;
- the host's tools (the back gate, the password sync, the standby route), and
  IPv6 is turned back on;
- Rollout's files (the log can stay).

It finds them by Funhau5's own marks (the `funhau5` tag, bridges commented
"Funhau5"), so nothing else on the host is touched. The VM honeypots' image goes
too; other downloaded images and host settings (repositories, pop-up, lid) stay. Add `--purge` after `--uninstall`
to remove the Debian image too.

## When something goes wrong

- Rollout's log: `/var/lib/funhau5-stage1/stage1.log` on the host.
- Rollout's work: `journalctl -u funhau5-stage1` on the host.
- The setup: the Midway's setup page and Jobs, each with its full output.
- Still stuck? [Open an issue](../../../issues), without your public IPs,
  logs, passwords or hashes.
