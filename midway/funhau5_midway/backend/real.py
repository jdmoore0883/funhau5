# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 jdmoore0883
"""The real back end: the root runner through its socket, and Proxmox.

The runner (funhau5-run) is its own systemd unit: each connection to its
socket starts one root instance, which reads one request line, a JSON object
{"action": NAME, "input": {...}}, and answers in JSON lines. It knows who is
calling from the socket: the Midway may run only check_login,
password_change and login_status, the job worker every action.

Live figures (state, CPU, RAM, uptime; the host and its storages) come from
Proxmox with the read-only token (proxmox.py). If Proxmox can't be read, the
main server's row falls back to its own figures. The firewall's pending
reboot comes from its saved status (firewall.py), added by the pages.
"""

import copy
import json
import logging
import os
import socket
import subprocess
import time
import urllib.request
from pathlib import Path

from .. import blocklists, firewall, honeypots, resolver
from . import proxmox

log = logging.getLogger("funhau5.backend")

# A login check should answer quickly; PAM adds its own delay on a failure.
LOGIN_TIMEOUT = 20
# The longest line the runner may send (one event).
MAX_LINE = 64 * 1024
# How long to wait for the runner to answer at all.
CONNECT_TIMEOUT = 10
# Reading Proxmox through the runner (proxmox_facts): every answer.
FACTS_TIMEOUT = 120
# Fluent Bit's counters (the exports section, T-066).
EXPORTS_METRICS = "http://127.0.0.1:2020/api/v1/metrics"
EXPORTS_UPTIME = "http://127.0.0.1:2020/api/v1/uptime"
# The log disk's serial (Stage 2's logs_disk_serial).
LOGS_DISK_SERIAL = "funhau5-logs"
# How long each storage's list of contents is kept (the front page polls).
STORAGE_CACHE_SECONDS = 30


def _local_address(mac):
    """This server's IPv4 address on the interface with this MAC, or None."""
    try:
        found = subprocess.run(
            ["/usr/sbin/ip", "-j", "-4", "addr", "show"],
            capture_output=True,
            text=True,
            timeout=5,
            check=True,
        )
        for iface in json.loads(found.stdout):
            if str(iface.get("address", "")).upper() != mac.upper():
                continue
            for a in iface.get("addr_info", []):
                if a.get("family") == "inet" and a.get("scope") == "global":
                    return str(a.get("local"))
    except (OSError, ValueError, subprocess.SubprocessError, AttributeError) as e:
        log.info("this server's addresses can't be read: %s", e)
    return None


class RunnerError(Exception):
    pass


class RealBackend:
    name = "real"

    def __init__(self, settings):
        self.socket_path = settings["RUNNER_SOCKET"]
        self.login_user = settings["LOGIN_USER"]
        self.firewall_name = settings["FIREWALL_NAME"]
        self.gatekeeper_name = settings["GATEKEEPER_NAME"]
        self.proxmox = proxmox.Reader(settings["PROXMOX_FILE"])
        self.modules_dir = settings["MODULES_DIR"]
        self.logs_dir = settings["LOGS_DIR"]
        self.upstream_file = settings["UPSTREAM_FILE"]
        self.wan1_forwards_file = settings["WAN1_FORWARDS_FILE"]
        self._last_error = None

    def _events(self, action, params, timeout=None):
        """Send one request to the runner; yield its events as they come."""
        request = json.dumps({"action": action, "input": params}) + "\n"
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(CONNECT_TIMEOUT)
            sock.connect(self.socket_path)
            sock.sendall(request.encode())
            sock.shutdown(socket.SHUT_WR)
            sock.settimeout(timeout)
            with sock.makefile("r", encoding="utf-8", newline="\n") as answers:
                while True:
                    line = answers.readline(MAX_LINE + 1)
                    if not line:
                        return
                    event = _parse(line)
                    if event is not None:
                        yield event

    def _result(self, action, params, what):
        """One quick call the Midway itself makes: its result event."""
        result = None
        try:
            for event in self._events(action, params, LOGIN_TIMEOUT):
                if event["type"] == "result":
                    result = event
        except OSError as e:
            raise RunnerError(f"The {what} didn't answer: {e}") from e
        if result is None:
            raise RunnerError(f"The {what} gave no result.")
        return result

    def with_runner_facts(self):
        """A copy of this back end that reads Proxmox from the runner's
        answers (its proxmox_facts action, the read-only token's view): for
        the job worker, which can't read that token (T-098)."""
        answers, result = {}, None
        try:
            for event in self._events("proxmox_facts", {}, FACTS_TIMEOUT):
                if event["type"] == "read":
                    answers[event["path"]] = event.get("data")
                elif event["type"] == "result":
                    result = event
        except OSError as e:
            raise RunnerError(f"The runner didn't answer: {e}") from e
        if result is None or not result.get("ok"):
            why = (result or {}).get("message") or "no result"
            raise RunnerError(f"Proxmox couldn't be read through the runner: {why}")
        view = copy.copy(self)
        view.proxmox = proxmox.Snapshot((result.get("data") or {}).get("node"), answers)
        view._last_error = None
        return view

    def check_login(self, user, password):
        if user != self.login_user:
            return False
        result = self._result("check_login", {"user": user, "password": password}, "login check")
        return result.get("ok") is True

    def change_password(self, user, current, new):
        """(changed, message, wrong): wrong if the current password was."""
        result = self._result(
            "password_change",
            {"user": user, "current": current, "new": new},
            "password change",
        )
        data = result.get("data") if isinstance(result.get("data"), dict) else {}
        return (
            result.get("ok") is True,
            str(result.get("message", ""))[:300],
            data.get("wrong") is True,
        )

    def login_status(self):
        """Where the password stands on each firewall (the runner's
        login_status data), or None if it can't be read."""
        result = self._result("login_status", {}, "password status")
        data = result.get("data")
        if result.get("ok") is not True or not isinstance(data, dict):
            log.warning("login_status: %s", result.get("message", "no data"))
            return None
        return data

    def run_action(self, action, params):
        result = None
        try:
            for event in self._events(action, params):
                if event["type"] == "result":
                    result = event
                else:
                    yield event
        except OSError as e:
            yield {"type": "result", "ok": False, "message": f"The runner didn't answer: {e}"}
            return
        if result is None:
            result = {
                "type": "result",
                "ok": False,
                "message": "The runner gave no result; see /var/log/funhau5/runner.log.",
            }
        if action == "module_add" and result.get("ok") is True:
            result = self._check_added(result)
        yield result

    def _check_added(self, result):
        """The pages leave out a module they can't use (honeypots.read_module).
        Take such a one off again, and say why."""
        name = str((result.get("data") or {}).get("module", ""))
        try:
            if not honeypots.MODULE.match(name):
                raise ValueError("the runner gave no valid name")
            honeypots.read_module(Path(self.modules_dir) / name)
        except ValueError as e:
            message = f"The module couldn't be added: {e}."
            log.warning("%s", message)
            for event in self._events("module_remove", {"module": name}):
                if event["type"] == "result" and event.get("ok") is not True:
                    message += f" {event.get('message', '')}"
            return {"type": "result", "ok": False, "message": message}
        return result

    def modules(self):
        return honeypots.read_modules(self.modules_dir)

    def figures(self, guest):
        return proxmox.guest_figures(guest)

    def activity(self, folder):
        return honeypots.read_summary(self.logs_dir, folder)

    def logs_root(self):
        return self.logs_dir

    def node_name(self):
        try:
            return self.proxmox.node()
        except (OSError, KeyError, ValueError, proxmox.ProxmoxError):
            return None

    def exports_status(self):
        """Fluent Bit's counters, from its local metrics (no login needed:
        it listens on 127.0.0.1 only)."""
        try:
            with urllib.request.urlopen(EXPORTS_METRICS, timeout=2) as r:  # noqa: S310 (fixed local URL)
                data = json.loads(r.read(1024 * 1024))
            with urllib.request.urlopen(EXPORTS_UPTIME, timeout=2) as r:  # noqa: S310 (fixed local URL)
                uptime = json.loads(r.read(64 * 1024)).get("uptime_sec")
        except (OSError, ValueError, AttributeError):
            return None
        out = data.get("output") if isinstance(data, dict) else None
        if not isinstance(out, dict):
            return None
        return {k: v | {"uptime": uptime} for k, v in out.items() if isinstance(v, dict)}

    def history(self, guest, range_name):
        """One guest's Proxmox history (rrddata) over the range."""
        path = proxmox.history_path(
            self.proxmox.node(), guest.get("type"), guest.get("vmid"), range_name
        )
        if path is None:
            raise proxmox.ProxmoxError("No history for this guest.")
        return self.proxmox.get(path, seconds=proxmox.HISTORY_CACHE_SECONDS)

    def backgate_facts(self, bridge):
        """What the back gate's warnings need beyond the host's state.json:
        {"first_card": the main server's own address on its first card (on
        the WAN bridge) or None, "wan1_mac": the gatekeeper's WAN 1 MAC or
        None}. bridge: the WAN bridge's name, from state.json."""
        out = {"first_card": None, "wan1_mac": None}
        try:
            resources = self.proxmox.resources()
            node = self.proxmox.node()
            main = proxmox.find_guest(resources, socket.gethostname())
            gk = proxmox.find_guest(resources, self.gatekeeper_name, "lxc")
            if main is not None and isinstance(main.get("vmid"), int):
                config = self.proxmox.get(f"/nodes/{node}/qemu/{main['vmid']}/config")
                first = next((n for n in proxmox.nics(config) if n["key"] == "net0"), None)
                if first and first["mac"] and (not bridge or first["bridge"] == bridge):
                    out["first_card"] = _local_address(first["mac"])
            if gk is not None and isinstance(gk.get("vmid"), int):
                config = self.proxmox.get(f"/nodes/{node}/lxc/{gk['vmid']}/config")
                wan = [n for n in proxmox.nics(config) if bridge and n["bridge"] == bridge]
                if len(wan) == 1:
                    out["wan1_mac"] = wan[0]["mac"]
        except (OSError, KeyError, ValueError, proxmox.ProxmoxError) as e:
            log.info("the back gate's addresses can't all be read: %s", e)
        return out

    def wan_macs(self):
        """{"wan1": the gatekeeper's MAC, "wan2": the firewall's, each on the
        WAN bridge (the main server's first card's) or None}. Kept a minute:
        the front page's address bar asks every 5 seconds."""
        now = time.monotonic()
        kept = getattr(self, "_wan_macs", None)
        if kept and now - kept[0] < 60:
            return kept[1]
        out = {"wan1": None, "wan2": None}
        try:
            resources = self.proxmox.resources()
            node = self.proxmox.node()
            main = proxmox.find_guest(resources, socket.gethostname())
            if main is None or not isinstance(main.get("vmid"), int):
                return out
            config = self.proxmox.get(f"/nodes/{node}/qemu/{main['vmid']}/config")
            first = next((n for n in proxmox.nics(config) if n["key"] == "net0"), None)
            bridge = first and first["bridge"]
            if not bridge:
                return out
            for wan, name, kind in (
                ("wan1", self.gatekeeper_name, "lxc"),
                ("wan2", self.firewall_name, "qemu"),
            ):
                guest = proxmox.find_guest(resources, name, kind)
                if guest is None or not isinstance(guest.get("vmid"), int):
                    continue
                config = self.proxmox.get(f"/nodes/{node}/{kind}/{guest['vmid']}/config")
                on = [n for n in proxmox.nics(config) if n["bridge"] == bridge]
                if len(on) == 1:
                    out[wan] = on[0]["mac"]
        except (OSError, KeyError, ValueError, proxmox.ProxmoxError) as e:
            log.info("the WANs' MAC addresses can't all be read: %s", e)
            return out
        self._wan_macs = (now, out)
        return out

    def upstream(self):
        return resolver.read_upstream(self.upstream_file)

    def wan1_forwards(self):
        return firewall.read_wan1_forwards(self.wan1_forwards_file)

    def fetch_list(self, url, etag, target):
        return blocklists.download(url, etag, target)

    def _logs_disk(self):
        """The log disk's use, or None if it isn't mounted."""
        try:
            if not os.path.ismount(self.logs_dir):
                return None
            st = os.statvfs(self.logs_dir)
        except OSError:
            return None
        return _disk(st)

    def _logs_storage(self, main):
        """The Proxmox storage the log disk is on, or None if not known."""
        if main is None or not isinstance(main.get("vmid"), int):
            return None
        try:
            config = self.proxmox.get(f"/nodes/{self.proxmox.node()}/qemu/{main['vmid']}/config")
        except proxmox.ProxmoxError as e:
            log.info("the log disk's storage is unknown: %s", e)
            return None
        return proxmox.disk_storage(config, LOGS_DISK_SERIAL)

    def storage(self):
        """What the storage ledger needs (storage.ledger's store) and the
        guests' names: (store, {vmid: name}); store is None if Proxmox
        can't be read. Each storage's contents are kept a while."""
        try:
            resources = self.proxmox.resources()
            node = self.proxmox.node()
        except proxmox.ProxmoxError as e:
            log.info("the storage ledger can't be made: %s", e)
            return None, {}
        names = {
            r["vmid"]: str(r.get("name") or "")
            for r in resources
            if r.get("type") in ("qemu", "lxc") and isinstance(r.get("vmid"), int)
        }
        storages = []
        try:
            for r in resources:
                if r.get("type") != "storage" or r.get("node") != node or not r.get("storage"):
                    continue
                if r.get("status") not in (None, "available"):
                    continue
                path = f"/nodes/{node}/storage/{r['storage']}/content"
                volumes = self.proxmox.get(path, seconds=STORAGE_CACHE_SECONDS)
                storages.append(proxmox.storage_entry(r, volumes))
            # Guests' disks come from their configs: the content lists hide
            # them from a token that may only look.
            disks = []
            for r in resources:
                if r.get("type") not in ("qemu", "lxc") or r.get("node") != node:
                    continue
                if not isinstance(r.get("vmid"), int) or r.get("template"):
                    continue
                path = f"/nodes/{node}/{r['type']}/{r['vmid']}/config"
                found = self.proxmox.get(path, seconds=STORAGE_CACHE_SECONDS)
                disks += proxmox.config_volumes(found, r["vmid"], r["type"])
            main = proxmox.find_guest(resources, socket.gethostname())
            config = None
            if main is not None and isinstance(main.get("vmid"), int):
                config = self.proxmox.get(f"/nodes/{node}/qemu/{main['vmid']}/config")
        except proxmox.ProxmoxError as e:
            log.info("the storage ledger can't be made: %s", e)
            return None, names
        for entry in storages:
            listed = {v["volid"] for v in entry["volumes"]}
            entry["volumes"] += [
                v
                for v in disks
                if v["volid"].split(":", 1)[0] == entry["name"] and v["volid"] not in listed
            ]
        volume = proxmox.disk_volume(config, LOGS_DISK_SERIAL)
        guest_storage = volume.split(":", 1)[0] if volume else proxmox.boot_storage(config)
        disk = self._logs_disk()
        if disk is not None:
            disk["volume"] = volume
            disk["storage"] = guest_storage if volume else None
            disk["size"] = next(
                (
                    v["size"]
                    for s in storages
                    for v in s["volumes"]
                    if volume and v["volid"] == volume
                ),
                None,
            )
        return {"storages": storages, "guest_storage": guest_storage, "logs_disk": disk}, names

    def overview(self):
        host = host_error = resources = None
        try:
            resources = self.proxmox.resources()
            host = proxmox.host_figures(resources, self.proxmox.node())
            if host is None:
                host_error = "Proxmox doesn't list this node."
        except proxmox.ProxmoxError as e:
            host_error = str(e)
        if host_error != self._last_error:
            if host_error:
                log.warning("Proxmox figures unavailable: %s", host_error)
            elif self._last_error:
                log.info("Proxmox figures available again")
            self._last_error = host_error
        main = self._main_server()
        firewall = _unknown(self.firewall_name, "Firewall")
        gatekeeper = _unknown(self.gatekeeper_name, "Gatekeeper", "gatekeeper")
        guests = slots = resolvers = None
        logs_disk = self._logs_disk()
        if resources is not None:
            guests = honeypots.honeypot_guests(resources)
            resolvers = resolver.find(resources)
            slots = self._slots(resources)
            name = socket.gethostname()
            entry = proxmox.find_guest(resources, name)
            if entry is not None:
                main.update(proxmox.guest_figures(entry), guest=entry)
            if logs_disk is not None:
                logs_disk["storage"] = self._logs_storage(entry)
            entry = proxmox.find_guest(resources, self.firewall_name)
            firewall.update(proxmox.guest_figures(entry), guest=entry)
            entry = proxmox.find_guest(resources, self.gatekeeper_name, "lxc")
            gatekeeper.update(proxmox.guest_figures(entry), guest=entry)
        return {
            "host": host,
            "host_error": host_error,
            "rows": [main, gatekeeper, firewall],
            "guests": guests,
            "resolvers": resolvers,
            "slots": slots,
            "logs_disk": logs_disk,
        }

    def _slots(self, resources):
        entry = proxmox.find_guest(resources, self.firewall_name)
        if entry is None or not isinstance(entry.get("vmid"), int):
            return None
        try:
            node = self.proxmox.node()
            network = self.proxmox.get(f"/nodes/{node}/network")
            config = self.proxmox.get(f"/nodes/{node}/qemu/{entry['vmid']}/config")
        except proxmox.ProxmoxError as e:
            log.info("honeypot slots unavailable: %s", e)
            return None
        return proxmox.slots(network, config)

    def _main_server(self):
        """The main server's own figures, used when Proxmox can't be read."""
        mem_total = mem_available = None
        try:
            with open("/proc/meminfo") as f:
                info = dict(line.split(":", 1) for line in f if ":" in line)
            mem_total = int(info["MemTotal"].split()[0]) * 1024
            mem_available = int(info["MemAvailable"].split()[0]) * 1024
        except (OSError, KeyError, ValueError):
            pass
        uptime = None
        try:
            with open("/proc/uptime") as f:
                uptime = float(f.read().split()[0])
        except (OSError, ValueError, IndexError):
            pass
        try:
            disk = _disk(os.statvfs("/"))
        except (AttributeError, OSError):  # no statvfs on Windows (tests)
            disk = None
        return {
            "main": True,
            "guest": None,
            "disk": disk,
            "name": socket.gethostname(),
            "role": "Main server",
            "kind": "core",
            "state": "running",
            "cpu": None,
            "mem_used": mem_total - mem_available if mem_total and mem_available else None,
            "mem_total": mem_total,
            "uptime": uptime,
            "ports": firewall.wan1_ports(self.wan1_forwards()),
            "activity": None,
            "reboot": "pending" if os.path.exists("/run/reboot-required") else "no",
        }


def _disk(st):
    """A filesystem's use, from statvfs."""
    total = st.f_blocks * st.f_frsize
    return {"used": total - st.f_bfree * st.f_frsize, "total": total, "storage": None}


def _unknown(name, role, flag="firewall"):
    return {
        "guest": None,
        flag: True,
        "name": name,
        "role": role,
        "kind": "core",
        "state": "unknown",
        "cpu": None,
        "mem_used": None,
        "mem_total": None,
        "uptime": None,
        "ports": None,
        "activity": None,
        "reboot": None,
    }


def _parse(line):
    """One event from the runner, or None if the line isn't a valid event."""
    if len(line) > MAX_LINE:
        return None
    try:
        event = json.loads(line)
    except ValueError:
        return None
    if not isinstance(event, dict) or event.get("type") not in (
        "progress",
        "task",
        "log",
        "result",
        "read",
    ):
        return None
    if event["type"] == "read":
        # One Proxmox answer (proxmox_facts): its data may be any JSON.
        return event if isinstance(event.get("path"), str) else None
    if not isinstance(event.get("message", ""), str):
        return None
    if "data" in event and not isinstance(event["data"], dict):
        del event["data"]
    return event
