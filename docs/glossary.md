# Glossary

Funhau5's carnival names, and what each one is.

| Name | What it is |
| --- | --- |
| **The Funhau5** | The whole show: the honeypots, the firewall in front of them, and the main server that runs it all. Say "funhouse". |
| **Rollout** | The installer: `rollout.sh`, run once on the Proxmox host. |
| **The Midway** | The web dashboard, on the main server. |
| **`ringmaster`** | Your login, with one password everywhere: the Midway, the main server, its desktop, the firewall's and the gatekeeper's web UIs, and the Proxmox web UI (`ringmaster@pam`). |
| **`b1g70p`** (big top) | The main server, the VM Rollout creates. Runs the Midway and the setup. |
| **`g473k33p3r`** (gatekeeper) | The management router (OpenWrt), on the management address (WAN 1). |
| **`p4ch1nk0`** (pachinko) | The firewall (OPNsense) in front of the honeypots, on the honeypot address (WAN 2). |
| **`0r4c13`** (oracle) | The resolver: answers the honeypots' DNS. |
| **Bigtop** | The log exports: every visit sent on to your SIEM or syslog server. |
| **`stagemanager@pve`** | The Proxmox API user the main server works through. |
| **`midway@pve`** | A read-only Proxmox API user, for the Midway's figures. |
| **Attraction**, **act** | A honeypot. |
| **Opening act** | Portspoof, the catch-all built into every install, and the setup's last step, which builds and starts it. |
| **The catalogue** | The honeypots the Midway can add with a click. |
| **Clean backup** | A copy of a honeypot as it was built, restored when it's reset. |
