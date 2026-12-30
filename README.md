# ![Funhau5: Defence Through Deception](docs/images/banner.svg)

> *How to increase your security posture by overwhelming your adversaries with
> everything they think they want, and more.*

---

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

🚧 **Still under construction**, but you can take an early peek:
[try the `dev` build](../../tree/dev#step-inside). It's the first, roughest
build and things break, so use a dedicated test host only.

Every channel, as it opens: [Gates open](#gates-open).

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
  in: [docs/install.md](../../blob/dev/docs/install.md#running-the-show)).
- ☁️ **Not in the cloud. Please.** You don't control how much traffic gets
  thrown at it, and the bill can bankrupt you just as well as ransomware can.
  Either way, you're offline.
- 📶 **Bandwidth you can spare.** Funhau5 holds every honeypot to dial-up
  speeds, but visitors never hang up: our Telnet act at 56K still moved about
  750 GB a month. Check your plan's data cap.

## Gates open

🚧 **Still under construction**, but you can take an early peek:

| Channel | What to expect | Where |
| --- | --- | --- |
| `dev` | The first, roughest build. Things break. Dedicated test host only. | [Try it](../../tree/dev#gates-open) |

⭐ Star or watch the repo to be first in line when steadier builds open!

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

Banner lettering: [Rye](https://fonts.google.com/specimen/Rye) by Sorkin Type (SIL Open Font License 1.1), and White Rabbit by Matthew Welch.

Funhau5's carnival names explained: [docs/glossary.md](../../blob/dev/docs/glossary.md)
