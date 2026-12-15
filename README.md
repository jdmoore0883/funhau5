# ![Funhau5: Defence Through Deception](docs/images/banner.svg)

> *How to increase your security posture by overwhelming your adversaries with
> everything they think they want, and more.*

🎪 **Hurry, hurry, hurry! The funhouse is still being built. Stay tuned!**

---

## Step right up

Ladies and gentlemen, scanners and script kiddies, bots of all ages...
**welcome to the funhouse!**

Out there, the old ways still rule: open the ports you use, drop the rest. Set
it and forget it. And what does that do? It hands every scanner on the internet
a neat little map with your real services circled in red.

Not here, folks. Here, every port you **don't** use opens into the funhouse:

- 🎯 Looking for open ports? Step right up, take your pick, they're **all** open!
- 🐚 Looking for SSH? Come on in, the shell's warm!
- 📂 Want some files? We've got files! Piles of them! (They're trash.)
- 📬 Want to send some email? Send it all, we'll take every last one!

If we don't got it, you don't want it.

## Why run a funhouse?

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

- 🎟️ **Bring an empty Proxmox VE host**, even a dusty old laptop, and leave
  with the whole carnival: a main server, a firewall and a dashboard, all
  set up for you.
- 🎡 **The Midway**, the dashboard: build, start and stop honeypots with
  a click. The Ringmaster runs the whole show from here.
- 🪞 **Honeypots as modules**: every attraction is a module, and you can bring
  your own act.
- 🧱 **Presume compromise**: every honeypot gets its own isolated segment and
  its own way out to the internet, with no way back into your network.
  Escape one mirror and you're still in the funhouse.
- 🃏 **Opening act: [Portspoof](https://github.com/drk1wi/portspoof)**, the
  catch-all. Every port answers, and every answer looks real.

## Coming attractions

Ideas in the wings, in no particular order (ideas, not promises):

- SSH and Telnet shells that are *thrilled* to see you
- Mail servers that accept everything and deliver nothing
- File shares stuffed with generated "data breaches"
- DNS that answers every question, wrongly
- Web servers where every page exists (HTTP 200, page not found 😈)
- Fake data that lines up across services, so it holds up to a second look

## House rules

Keep your hands and feet inside the ride at all times:

- **Dedicated hardware.** Don't tuck the funhouse into your main cluster.
  Assume it *will* get compromised and plan for it.
- **Not in the cloud. Please.** You don't control how much traffic gets thrown
  at it, and the bill can bankrupt you just as well as ransomware can. Either
  way, you're offline.
- **Rate-limit everything.** Dial-up speeds are plenty. Our Telnet act at 56K
  still moved about 750 GB a month, just from visitors who never hung up.

## Gates open soon

🚧 **Under construction.** The install stages, the firewall and the Midway are
being built and tested right now. The opening act is next. Nothing to download
yet.

⭐ Star or watch the repo, and you'll be first in line when the gates open!

## Licence

[AGPL-3.0-or-later](LICENSE)

Banner lettering: [Rye](https://fonts.google.com/specimen/Rye) by Sorkin Type (SIL Open Font License 1.1), White Rabbit by Matthew Welch, and Toxigenesis by Typodermic Fonts.
