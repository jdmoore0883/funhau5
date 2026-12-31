# Glossary

Funhau5's carnival names: what each one is here, what the real thing is, and
why it got the name. Names with digits in them are spelled in "leet" (`4` is
A, `3` is E, `1` is I or L, `0` is O, `5` is S, `7` is T).

## The show

| Name | What it is here | The real thing, and why the name |
| --- | --- | --- |
| **The Funhau5** | The whole show: the honeypots, the firewall in front of them, and the main server that runs it all. Say "funhouse". | A carnival building full of tricks and false doors. Visitors walk in by themselves, and nothing inside is what it seems. |
| **Rollout** | The installer: `rollout.sh`, run once on the Proxmox host. | The day the carnival rolls into town and sets up. |
| **The Midway** | The web dashboard, on the main server. | The strip of a carnival where the attractions stand in a row, as the front page lists every honeypot. |
| **Attraction**, **act** | A honeypot. | What visitors come to a carnival to see. |
| **Opening act** | Portspoof, the catch-all built into every install, and the setup's last step, which builds and starts it. | The act that goes on first and warms up the crowd. |
| **The catalogue** | The honeypots the Midway can add with a click. | A plain name: a list to pick from. |
| **Bigtop** | The log exports: every visit sent on to your SIEM or syslog server. | The big top is the main tent, where everyone sees the show. The exports put it in front of your own tools. |
| **The back gate** | The recovery way in to the Proxmox host and the main server, straight from your network. Open during the install, closed for normal use. | The crew's entrance, away from the crowd. Shut while the show is on. |
| **Clean backup** | A copy of a honeypot as it was built, restored when it's reset. | A plain name. |

## The machines

| Name | What it is here | The real thing, and why the name |
| --- | --- | --- |
| **`b1g70p`** (big top) | The main server, the VM Rollout creates. Runs the Midway and the setup. | The circus's main tent: the whole show is run from it. |
| **`g473k33p3r`** (gatekeeper) | The management router (OpenWrt), on the management address (WAN 1). | The person at the gate who decides who gets in. Every way in to the management side passes it. |
| **`p4ch1nk0`** (pachinko) | The firewall (OPNsense) in front of the honeypots, on the honeypot address (WAN 2). | A Japanese arcade game: balls fall through a field of pins and only a few reach the gate, like packets through a firewall's rules. |
| **`0r4c13`** (oracle) | The resolver: answers the honeypots' DNS, and tells them the time. | The seer of ancient Greece. Whatever you ask, it answers, and this one remembers every question. |
| **`h4ll0fm1rr0r5`** (hall of mirrors) | Portspoof, the catch-all honeypot. | A room of mirrors where you can't tell the real door from its reflections. Here every TCP port looks open, and none of the services are real. |
| **`z037r0p3`** (zoetrope) | The iperf honeypot as a container, from the catalogue. | A spinning drum with pictures inside that seem to move. It can spin as fast as you like and still go nowhere, like a speed test against a honeypot. |
| **`pr4x1n05c0p3`** (praxinoscope) | The iperf honeypot as a VM, from the catalogue. | The zoetrope's successor: mirrors in place of slits, for a clearer picture. The same act on a bigger machine. |

## The addresses

| Name | What it is here | Why the name |
| --- | --- | --- |
| **Safe code** (`5A:FE:C0:DE`) | How the gatekeeper's MAC address starts on your network (WAN 1). | Reads as "safe code". Safe: management. |
| **Baited** (`BA:17:ED`) | How the firewall's MAC address starts on your network (WAN 2). | Reads as "baited". Bait: the honeypots. |

More in [Which one is which](install.md#which-one-is-which-read-the-mac).

## The crew: users

Each job has a user of its own, with only the rights that job needs. Only
`ringmaster` is yours to log in with.

### Users on the main server

| Name | What it does here | The real thing, and why the name |
| --- | --- | --- |
| **`ringmaster`** | Your login, with one password everywhere: the Midway, the main server, its desktop, the firewall's and the gatekeeper's web UIs, and the Proxmox web UI (`ringmaster@pam`). | The one in charge of the circus ring. That's you. |
| **`barker`** | Runs the Midway's web pages. | The voice at the front of the tent who talks to the crowd, and holds no keys. |
| **`roustabout`** | Runs the Midway's jobs, one after another. | The carnival's labourer, who puts things up and takes them down. |
| **`stagemanager`** | Works the firewall and the gatekeeper: their settings and rules. | Runs everything behind the curtain so the show goes on. |
| **`rigger`** | Builds the honeypots, and can't read the main server's secrets. | Puts up the tents and the rigging before the show. |
| **`usher`** | Brings in the logs: the honeypots', the resolver's and the firewall's. | Shows people to their seats, as this one takes each log line to its place. |
| **`fortuneteller`** | Reads the raw logs and turns them into the visits you see. No network access. | Reads the signs and tells you what they mean. |
| **`crier`** | Sends the log exports to your log servers. | The town crier, who calls the news out to everyone. |

### Users in Proxmox

| Name | What it does here | Why the name |
| --- | --- | --- |
| **`stagemanager@pve`** | The API user the main server works through. No password, and only the rights it needs. | The main server's `stagemanager`, on the Proxmox side. |
| **`midway@pve`** | A read-only API user, for the Midway's figures. | Named after the Midway, the only thing that uses it. |

### Users on the resolver and in the honeypots

These names are plain on purpose. In a honeypot, a carnival name would give
the show away.

| Name | Where | What it does |
| --- | --- | --- |
| **`stagemanager`** | The resolver | The main server's way in, to set it up. The one carnival name here: no visitor ever gets this far. |
| **`dnstap`** | The resolver | Saves the full DNS capture. |
| **`dnslog`** | The resolver | Writes the log of lookups. |
| **`monitor`** | The resolver and every honeypot | Hands the logs to the main server. |
| **`netsvc`** | Portspoof | Runs Portspoof. |
| **`iperf`** | The iperf honeypots | Runs the iperf servers. |

## Behind the curtain: background tasks

These have plain names, so you can tell what they do in a list of services.

### Tasks on the Proxmox host

| Task | What it does | Runs |
| --- | --- | --- |
| **`funhau5-backgate-watch`** | Opens the back gate again if you closed it and didn't press Keep in time. | Every 15 seconds |
| **`funhau5-ringmaster-sync`** | Copies `ringmaster`'s password from the main server, for the Proxmox web UI. | Every minute |
| **`funhau5-standby-route`** | Keeps a spare way out for the host, through the gatekeeper. | Every minute |

### Tasks on the main server

| Task | What it does | Runs |
| --- | --- | --- |
| **`funhau5-bootstrap`** | Fetches Funhau5 and starts the setup. | At the install |
| **`funhau5-midway`** | The Midway's web pages, as `barker`. | Always |
| **`funhau5-worker`** | The Midway's jobs, as `roustabout`. | Always |
| **`funhau5-run`** | The root runner: does the few things that need root, from a fixed list, for the Midway and its jobs. | When asked |
| **`funhau5-logstream`** | Brings in one log, as `usher`. One for each log. | While there is a log to follow |
| **`funhau5-logparse`** | Turns raw logs into visits, as `fortuneteller`. | Always |
| **`funhau5-crier`** | Sends the log exports (Fluent Bit), as `crier`. | Once a log server is on |
| **`funhau5-login-watch`** | Passes a new `ringmaster` password on to the firewall and the gatekeeper. | When the password changes |
| **`funhau5-login-retry`** | Tries again for one that couldn't be reached. | Every 2 minutes |

### Tasks on the resolver

| Task | What it does | Runs |
| --- | --- | --- |
| **`dnstap-capture`** | Saves every DNS question and answer, in full. | Always |
| **`dnslog`** | Writes one line for each lookup, for the Midway. | Always |
