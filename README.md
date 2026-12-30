# ![Funhau5: Defence Through Deception](docs/images/banner.svg)

> *How to increase your security posture by overwhelming your adversaries with
> everything they think they want, and more.*

---

> [!WARNING]
> **You're on the `dev` channel: the first, roughest build.** It's always
> the latest push to the `dev` branch, like a nightly build, and things will
> break. There's no promised upgrade path from one dev build to the next, and
> a reinstall may be needed. Use a dedicated host you're happy to wipe. Not
> for production. Looking for something steadier? See
> [Gates open](#gates-open).

## Step right up

Ladies and gentlemen, scanners and script kiddies, bots of all ages...
**welcome to The Funhau5!** (funhouse)

Out there, the old ways still rule: open the ports you use, drop the rest. Set
it and forget it. And what does that do? It hands every scanner on the internet
a neat little map with your real services circled in red.

Not here, folks. Here, every port you **don't** use opens into The Funhau5:

- 🎯 Looking for open ports? Step right up, take your pick, they're **all** open!
- 🐚 Looking for SSH? Come on in, the shell's warm!
- 📂 Want some files? We've got files! Piles of them! (They're trash.)
- 📬 Want to send some email? Send it all, we'll take every last one!

<!-- markdownlint-disable MD033 -->
<br>

<p align="center">
  <a href="docs/images/barker.png"><img src="docs/images/barker-800.jpg" width="800" alt="The barker at the door: &quot;If we don't got it, you don't want it.&quot;"></a><br>
  <b>🎪 If we don't got it, you don't want it. 🎪</b>
</p>
<!-- markdownlint-enable MD033 -->

## Step inside

On a fresh Proxmox VE host that does nothing else, as root:

```sh
bash -c "$(curl -fsSL https://raw.githubusercontent.com/jdmoore0883/funhau5/dev/rollout.sh)"
```

First, check [what to bring to the fair](#what-to-bring-to-the-fair). Every
step, and what's in this build: [Gates open](#gates-open).

## Why run The Funhau5?

Most of what knocks on your door isn't a mastermind. It's mass campaigns going
after low-hanging fruit, run like a business: low effort, high payout.

So we raise the fruit a little, and then hang out decoy fruit. Bushels of it!
None of it is worth picking, and every piece costs them time to check.
Go ahead, find Waldo in *that*.

We've had a proof of concept running for years, and we've watched the act play
out over and over:

1. The scanners roll in.
2. They find something shiny.
3. They grab the goods and run.
4. They open it up... and it's garbage.
5. A few rounds of that and they cross the IP off their list and go bother
   someone else.

A new public IP brings the crowd back, but they thin out faster every time.

That's the theory, anyway. It isn't proven yet. Funhau5 is how we prove it.

## Every visitor is a lead

Nobody has a good reason to walk into The Funhau5. Nobody. So everyone who
does is up to no good: **no false positives, no guessing.**

Funhau5 sends every visit to your own SIEM or syslog server, plain or over
TLS. From there, it's yours: alerts, blocklists for your real firewall,
reports for the team. Anything that takes syslog can join the show.

The Funhau5 isn't just a sideshow. It's a lookout.

## Not your average sideshow

"Isn't that just a honeypot?" Well... kind of. Have a look:

| Attraction | What it's for |
| --- | --- |
| **Canary tokens** | Tripwires around the safe. |
| **Honeypots** | A researcher watching a rat in a maze. |
| **Funhau5** | A funhouse. Mirrors, trapdoors and a whole lot of wasted time. |

We're not here to get attackers to spill their secrets (if they do, we'll take
it), but the real show is keeping them busy, wearing them out and getting your
IP off their list.

And folks, this is **not** a replacement for good security. It's one more
layer on top.

## Under the big top

- 🔦 **Every visitor is a lead**: no one has a reason to be there, so there
  are no false positives. Send every visit to your SIEM or syslog server.
- 🃏 **Waste their time**: every port answers, and every answer looks real.
  Opening act: [Portspoof](https://github.com/drk1wi/portspoof), the
  catch-all.
- 🎭 **No cardboard cut-outs**: honeypots and their gateway show up as real
  brand-name hardware, right down to the network card.
- 🎡 **The Midway**, the dashboard: build, start and stop honeypots with a
  click, with an attack map and a page for every act.
- 🧱 **Presume compromise**: every honeypot is walled off on its own, with its
  own way out to the internet and no way back into your network. Escape one
  mirror and you're still in The Funhau5.
- 🪞 **Honeypots as modules**: every attraction is a module, and you can bring
  your own act.

## Where The Funhau5 goes

Funhau5 doesn't take over your public IP address. It takes the ports you
**don't** use.

Say you already run a few services behind your public IP:

| Port on your public IP | Goes to |
| --- | --- |
| TCP 80 and 443 | Your web server, exactly as today |
| TCP 25, 465, 587 and 993 | Your mail server, exactly as today |
| UDP 51820 | Your WireGuard VPN, exactly as today |
| TCP 25565 | Your kids' Minecraft server, exactly as today |
| Every other port, TCP and UDP | The Funhau5 |

On your edge firewall or router, keep forwarding your real services as they
are, and forward the rest of the ports to Funhau5. Your services stay
untouched: their traffic never goes near The Funhau5. A scanner knocking on
any other port no longer finds a closed door. It walks right in.

## Coming attractions

Ideas in the wings, in no particular order (ideas, not promises):

- SSH and Telnet shells that are *thrilled* to see you
- Mail servers that accept everything and deliver nothing
- File shares stuffed with generated "data breaches"
- DNS that answers every question, wrongly
- Web servers where every page exists (HTTP 200, page not found 😈)
- Fake data that lines up across services, so it holds up to a second look

## What to bring to the fair

🎢 The Funhau5 isn't for every backyard. Pack these before you head out:

- 📏 **A dedicated host.** An old desktop or a dusty laptop is plenty, but it
  does nothing else. Don't tuck The Funhau5 into your main cluster: assume it
  *will* get compromised, and plan for it.
- 💪 **4 CPU cores, 8 GB of RAM and one disk of 128 GB**, at least.
- 🧰 **A fresh, plain Proxmox VE 9.0 or later**, one node, with the
  installer's default storage (ext4 and LVM-thin). ZFS, multi-disk servers
  and clusters can't ride yet.
- 🌐 **A spot right behind your edge firewall**, as close to the internet as
  you can get it, on a firewall or router that can forward a range of ports
  (see [Where The Funhau5 goes](#where-the-funhau5-goes)).
- 🔢 **Two addresses on that network**: one to manage The Funhau5, and one for
  the honeypots, where your forwarded ports go. DHCP with reservations is
  best; static addresses work too.
- 🖥️ **A web browser.** That's all it takes to run the show (the other ways
  in: [docs/install.md](docs/install.md#running-the-show)).
- ☁️ **Not in the cloud. Please.** You don't control how much traffic gets
  thrown at it, and the bill can bankrupt you just as well as ransomware can.
  Either way, you're offline.
- 📶 **Bandwidth you can spare.** Funhau5 holds every honeypot to dial-up
  speeds, but visitors never hang up: our Telnet act at 56K still moved about
  750 GB a month. Check your plan's data cap.

## Gates open

🎪 **The `dev` build is out!** Here's what's in this one:

- 🎟️ **One-command install** on an empty Proxmox VE host.
- 🎡 **The Midway**, the dashboard, where you follow the setup and run the
  show.
- 🧱 **A firewall** (OPNsense) in front of the honeypots, and **management on
  its own network**, apart from the honeypots.
- 🚪 **Everything through one address** (WAN 1), with a back gate for
  recovery.
- 🃏 **Portspoof**, the catch-all on every port you forward to Funhau5, built
  and started by the setup.
- 🎠 **The honeypot catalogue**, with its first act: an open iperf speed
  test server.
- 🔦 **Log exports** to your SIEM or syslog server, plain or over TLS.
- 🔑 **One `ringmaster` login** for everything, changed from the Midway.

### Before you start

Check you've got [what to bring to the fair](#what-to-bring-to-the-fair).

### Install

On the Proxmox host's shell, as root:

```sh
bash -c "$(curl -fsSL https://raw.githubusercontent.com/jdmoore0883/funhau5/dev/rollout.sh)"
```

Rollout shows one settings screen, with defaults that suit most hosts: where
the main server's disk goes, which bridge connects it to your network, its
size, and your `ringmaster` password (leave it empty and one is made for you).
Change any line you like, then pick **>>> Install**.

When the main server is up, Rollout shows its address, the password and a link
to the Midway, the dashboard. Open the link in your browser and log in as
`ringmaster`: the rest of the setup runs there (about 30 minutes), and you can
close the terminal. Lost the link? It's in the main server's Notes too
(Proxmox web UI, VM `b1g70p`, Summary).

The setup ends with the opening act: it builds and starts Portspoof, so as
soon as the setup is done, you can forward your ports to WAN 2
([where](docs/install.md#6-forward-the-ports)).

When the setup is done, close the back gate from the Midway
([how](docs/install.md#5-close-the-back-gate)): from then on, everything is
reached through WAN 1.

Rather skip the screen? Rollout also runs unattended, with its answers in
environment variables or a settings file.

Step by step, and every Rollout option: [docs/install.md](docs/install.md)

### Running the show

Every way in uses the `ringmaster` login and its one password, except SSH to
the Proxmox host: that's `root`, with the host's own password.

| Way in | What it's for |
| --- | --- |
| **The Midway**, in your browser | The dashboard: honeypots, logs, log servers, settings, updates. At `https://<WAN 1>`; plain `http://` is sent there. |
| **The main server's desktop**, over RDP | A desktop on the management side, with a browser for the Proxmox web UI. At `<WAN 1>`, port 3389. |
| **SSH to the main server** | A shell, for the curious: `ssh ringmaster@<WAN 1>`. Add your SSH key in Rollout's settings screen, or use the password. |
| **The Proxmox web UI** | Proxmox's own view of Funhau5's guests, realm "Linux PAM". From the main server's desktop, or as a backup at `https://<WAN 1>:8006`. |
| **The firewall's and the gatekeeper's web UIs** | OPNsense's and OpenWrt's own pages (LuCI), for a closer look. From the main server's desktop: both are bookmarked in Firefox. |
| **SSH to the Proxmox host** | A root shell on the host, at port 2222 on WAN 1: `ssh -p 2222 root@<WAN 1>`, with the host's own root password, not `ringmaster`'s. |

### Updating and uninstalling

- **Updates:** the Midway checks the `dev` channel once a day and
  offers each new build on its setup page (`/setup`); on `dev`, that's each
  new push to the `dev` branch. Pick **Update to …**: it sets up again only
  what the update changed.
- **Uninstall:** on the Proxmox host's shell, as root. It removes everything
  Funhau5 created on the host: its guests, bridges, backups, logins and
  files. Downloaded images and host settings stay.

  ```sh
  bash -c "$(curl -fsSL https://raw.githubusercontent.com/jdmoore0883/funhau5/dev/rollout.sh)" rollout --uninstall
  ```

### Known limitations

- Releases aren't signed yet.
- Honeypots are containers only; VM honeypots are coming.
- Each honeypot has a bandwidth cap; the finer upload limits are saved but not
  applied yet.
- ICMP (ping) to The Funhau5 is blocked for now, not answered.
- More in [docs/known-issues.md](docs/known-issues.md).

### Found a bug?

Open an [issue](../../issues) with what you did, what you expected and what
happened. **Don't post your public IPs, logs, passwords or hashes:** cut them
out first.

## Ride at your own risk

The fine print is on the ticket: Funhau5 is provided as is. Sections 15 to
17 of its [licence](LICENSE) (the GNU AGPL v3) apply in full, and are quoted
here word for word.

> **15. Disclaimer of Warranty.**
>
> THERE IS NO WARRANTY FOR THE PROGRAM, TO THE EXTENT PERMITTED BY
> APPLICABLE LAW.  EXCEPT WHEN OTHERWISE STATED IN WRITING THE COPYRIGHT
> HOLDERS AND/OR OTHER PARTIES PROVIDE THE PROGRAM "AS IS" WITHOUT WARRANTY
> OF ANY KIND, EITHER EXPRESSED OR IMPLIED, INCLUDING, BUT NOT LIMITED TO,
> THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
> PURPOSE.  THE ENTIRE RISK AS TO THE QUALITY AND PERFORMANCE OF THE PROGRAM
> IS WITH YOU.  SHOULD THE PROGRAM PROVE DEFECTIVE, YOU ASSUME THE COST OF
> ALL NECESSARY SERVICING, REPAIR OR CORRECTION.
>
> **16. Limitation of Liability.**
>
> IN NO EVENT UNLESS REQUIRED BY APPLICABLE LAW OR AGREED TO IN WRITING
> WILL ANY COPYRIGHT HOLDER, OR ANY OTHER PARTY WHO MODIFIES AND/OR CONVEYS
> THE PROGRAM AS PERMITTED ABOVE, BE LIABLE TO YOU FOR DAMAGES, INCLUDING ANY
> GENERAL, SPECIAL, INCIDENTAL OR CONSEQUENTIAL DAMAGES ARISING OUT OF THE
> USE OR INABILITY TO USE THE PROGRAM (INCLUDING BUT NOT LIMITED TO LOSS OF
> DATA OR DATA BEING RENDERED INACCURATE OR LOSSES SUSTAINED BY YOU OR THIRD
> PARTIES OR A FAILURE OF THE PROGRAM TO OPERATE WITH ANY OTHER PROGRAMS),
> EVEN IF SUCH HOLDER OR OTHER PARTY HAS BEEN ADVISED OF THE POSSIBILITY OF
> SUCH DAMAGES.
>
> **17. Interpretation of Sections 15 and 16.**
>
> If the disclaimer of warranty and limitation of liability provided
> above cannot be given local legal effect according to their terms,
> reviewing courts shall apply local law that most closely approximates
> an absolute waiver of all civil liability in connection with the
> Program, unless a warranty or assumption of liability accompanies a
> copy of the Program in return for a fee.

## Licence

© 2026 jdmoore0883 · [AGPL-3.0-or-later](LICENSE)

Banner lettering: [Rye](https://fonts.google.com/specimen/Rye) by Sorkin Type (SIL Open Font License 1.1), White Rabbit by Matthew Welch, and Toxigenesis by Typodermic Fonts.

Funhau5's carnival names explained: [docs/glossary.md](docs/glossary.md)
