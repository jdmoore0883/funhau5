#!/usr/bin/python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 jdmoore0883
"""openwrt-uci.py: the OpenWrt firewall module's helper, run on the main server.

Usage: openwrt-uci.py ENTRY_POINT INPUT_JSON [OUT_DIR]

ENTRY_POINT is one of build, wait_ready, status, set_uplink, apply_policy,
update_lists, expose, unexpose, set_dns, set_login; INPUT_JSON is the core's input (the module
contract's funhau5_input) as JSON. Prints the entry point's results as one
JSON object on stdout.

build talks to nothing: it writes the first-boot script (OUT_DIR/setup.sh)
that OpenWrt runs once from /etc/uci-defaults/. Every other entry point talks
to OpenWrt's rpcd (ubus JSON-RPC over HTTPS, the certificate in the input the
only one trusted) with the API key file the input names. Changes are staged
in rpcd's session, then applied with rollback and confirmed only once a new
connection reaches the API again; a change that cuts the module off is undone
by OpenWrt itself.

The neutral description becomes fw4's UCI: one zone per segment, a segment's
rules as rules from its zone (each twice, for traffic to the router itself
and for traffic through it, so the order holds in both chains), lists as
ipsets, forwards as DNAT redirects (with an SNAT nat section for a forward
with source_nat, so its target answers the router). dnsmasq resolves for the segments the
input's dns names (never the uplink), forwarding to its servers, or to the
ones the uplink got by DHCP. set_login gives the operator's login a new
password hash through the module's own rpcd plugin (funhau5.set_operator,
put in by build; the module's login may touch nothing else of rpcd's
settings). Every section this module owns is named
and starts with "f5"; nothing else in /etc/config/firewall is kept after
build.

Exit status 0; 1 when the entry point failed (the reason on stderr); 2 for a
usage error.
"""

import ipaddress
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.request

ROLLBACK_SECONDS = 30  # OpenWrt undoes an applied change not confirmed by then
SETTLE_SECONDS = 4  # time for the services to reload before the first confirm
CONFIRM_EVERY = 2
HTTP_TIMEOUT = 10
NULL_SESSION = "0" * 32

UBUS_STATUS = {
    1: "invalid command",
    2: "invalid argument",
    3: "method not found",
    4: "not found",
    5: "no data",
    6: "permission denied",
    7: "timeout",
    8: "not supported",
    9: "unknown error",
    10: "connection failed",
}

SEGMENT_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9]{0,9}$")
LIST_NAME = re.compile(r"^[a-z][a-z0-9_]{0,24}$")
PORT_RANGE = re.compile(r"^([0-9]{1,5})-([0-9]{1,5})$")
SAFE_TEXT = re.compile(r"^[A-Za-z0-9 .,:;()/_+=@#%&*!?<>\[\]-]*$")
HASH = re.compile(r"^[$][56][$][./0-9A-Za-z$]{8,120}$")
USER_NAME = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
HOST_NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
ROLES = ("uplink", "management", "transit")
DNS_SECTION = "f5_dns"  # the one dnsmasq instance, named so it can be compared
DNS_SERVERS_MAX = 3


class Failed(Exception):
    """The entry point can't do what was asked; the message says why."""


class RpcError(Exception):
    """rpcd answered with an error."""

    def __init__(self, message, code):
        super().__init__(message)
        self.code = code


# ---------------------------------------------------------------- input


def ipv4(value, what):
    try:
        return ipaddress.IPv4Address(str(value))
    except ValueError:
        raise Failed(f"{what}: {value!r} is not an IPv4 address") from None


def ipv4_net(value, what):
    try:
        return ipaddress.IPv4Network(str(value), strict=False)
    except ValueError:
        raise Failed(f"{what}: {value!r} is not an IPv4 address or network") from None


def text(value, what, limit=60):
    """A name for OpenWrt's settings: plain characters only, never quotes."""
    value = " ".join(str(value).split())
    if not value or len(value) > limit or not SAFE_TEXT.match(value):
        raise Failed(f"{what}: {value!r} has characters this module won't pass on, or is too long")
    return value


def port_value(value, what, allow_any=True):
    """'22', '1000-2000', or None for any."""
    if allow_any and str(value) == "any":
        return None
    if (isinstance(value, int) or str(value).isdigit()) and 1 <= int(value) <= 65535:
        return str(int(value))
    m = PORT_RANGE.match(str(value))
    if m and 1 <= int(m[1]) < int(m[2]) <= 65535:
        return f"{int(m[1])}-{int(m[2])}"
    raise Failed(f"{what}: {value!r} is not a port or a range")


def check_segments(segments):
    """The segments, by name; each with name, role and nic, and an address."""
    if not isinstance(segments, list) or not segments:
        raise Failed("segments: none given")
    out = {}
    for s in segments:
        name = str(s.get("name", ""))
        if not SEGMENT_NAME.match(name):
            raise Failed(
                f"segment {name!r}: names are a letter, then letters and digits (at most 10)"
            )
        if name in out:
            raise Failed(f"segment {name}: listed twice")
        if s.get("role") not in ROLES:
            raise Failed(f"segment {name}: role {s.get('role')!r} is not one of {', '.join(ROLES)}")
        nic = s.get("nic")
        if not isinstance(nic, int) or not 0 <= nic <= 9:
            raise Failed(f"segment {name}: nic {nic!r} is not 0 to 9")
        seg = {"name": name, "role": s["role"], "nic": nic, "device": f"eth{nic}"}
        address = s.get("address")
        if address is not None and address != "dhcp":
            prefix = s.get("prefix")
            if not isinstance(prefix, int) or not 1 <= prefix <= 32:
                raise Failed(f"segment {name}: prefix {prefix!r} is not 1 to 32")
            seg["address"] = ipv4(address, f"segment {name}")
            seg["network"] = ipaddress.IPv4Network(f"{address}/{prefix}", strict=False)
        elif address == "dhcp":
            seg["address"] = "dhcp"
        seg["routes"] = []
        for r in s.get("routes") or []:
            seg["routes"].append(
                {
                    "network": ipv4_net(r.get("network"), f"segment {name} route"),
                    "via": ipv4(r.get("via"), f"segment {name} route"),
                }
            )
        out[name] = seg
    if [s["role"] for s in out.values()].count("uplink") != 1:
        raise Failed("segments: exactly one uplink is needed")
    if [s["role"] for s in out.values()].count("management") != 1:
        raise Failed("segments: exactly one management segment is needed")
    nics = [s["nic"] for s in out.values()]
    if len(nics) != len(set(nics)):
        raise Failed("segments: two segments on one NIC")
    return out


def check_lists(lists, segs):
    """The lists, as networks; a segment's name stands for its network."""
    if lists is None:
        return {}
    if not isinstance(lists, dict):
        raise Failed("lists: not a mapping")
    out = {}
    for name, entries in lists.items():
        if not LIST_NAME.match(str(name)):
            raise Failed(f"list {name!r}: names are lower-case letters, digits and _")
        if not isinstance(entries, list):
            raise Failed(f"list {name}: not a list")
        nets = []
        for e in entries:
            if str(e) in segs:
                seg = segs[str(e)]
                if "network" not in seg:
                    raise Failed(
                        f"list {name}: segment {e} has no fixed address, so it can't be listed"
                    )
                nets.append(seg["network"])
            else:
                nets.append(ipv4_net(e, f"list {name}"))
        out[name] = sorted(set(nets))
    return out


# ------------------------------------------------- neutral description to UCI


def check_dns(dns, segs):
    """The input's dns: the segments to resolve for (by default the management
    and transit ones), and the servers to forward to ([]: the uplink's)."""
    if dns is None:
        dns = {}
    if not isinstance(dns, dict):
        raise Failed("dns: not a mapping")
    serve = dns.get("serve")
    if serve is None:
        serve = [n for n, s in segs.items() if s["role"] in ("management", "transit")]
    if not isinstance(serve, list):
        raise Failed("dns.serve: not a list of segment names")
    for name in serve:
        seg = segs.get(str(name))
        if seg is None:
            raise Failed(f"dns.serve: {name!r} is not listed in segments")
        if seg["role"] == "uplink":
            raise Failed(f"dns.serve: {name} is the uplink; this router never resolves there")
        if "network" not in seg:
            raise Failed(f"dns.serve: {name} has no fixed address")
    servers = dns.get("servers") or []
    if not isinstance(servers, list) or len(servers) > DNS_SERVERS_MAX:
        raise Failed(f"dns.servers: a list of at most {DNS_SERVERS_MAX} IPv4 addresses")
    out = []
    for value in servers:
        ip = ipv4(value, "dns.servers")
        if ip.is_unspecified or ip.is_loopback or ip.is_multicast or ip.is_link_local:
            raise Failed(f"dns.servers: {ip} can't be a DNS server")
        if any(
            ip in s["network"] for s in segs.values() if "network" in s and s["role"] != "uplink"
        ):
            raise Failed(f"dns.servers: {ip} is on one of this router's own segments")
        if str(ip) not in out:
            out.append(str(ip))
    return {"serve": [str(n) for n in serve], "servers": out}


def dns_sections(dns):
    """dnsmasq: DNS only (no DHCP sections), on loopback and the served segments."""
    values = {
        "interface": ["loopback", *dns["serve"]],
        "nonwildcard": "1",
        "localservice": "1",
        "domainneeded": "1",
        "boguspriv": "1",
        "rebind_protection": "1",
        "readethers": "0",
        "cachesize": "1000",
        # dnsmasq runs in OpenWrt's sandbox (ujail), which can't make device
        # nodes in an unprivileged container: without this it can't start.
        "addnmount": ["/dev/urandom"],
    }
    if dns["servers"]:
        values.update(noresolv="1", server=list(dns["servers"]))
    else:
        values["resolvfile"] = "/tmp/resolv.conf.d/resolv.conf.auto"  # noqa: S108 (OpenWrt's own)
    return [section(DNS_SECTION, "dnsmasq", **values)]


def section(sname, kind, /, **values):
    """One UCI section: (name, type, options); options are strings or lists."""
    return (sname, kind, {k: v for k, v in values.items() if v is not None})


def zone_sections(segs):
    out = []
    for s in segs.values():
        uplink = s["role"] == "uplink"
        out.append(
            section(
                f"f5z_{s['name']}",
                "zone",
                name=s["name"],
                network=[s["name"]],
                family="ipv4",
                input="DROP",
                output="ACCEPT",
                forward="DROP",
                log="1",
                masq="1" if uplink else None,
                mtu_fix="1" if uplink else None,
            )
        )
    return out


def no_empty(lists):
    """fw4 can't empty a set in place (reload-sets skips empty ones): only build may."""
    empty = sorted(name for name, nets in lists.items() if not nets)
    if empty:
        raise Failed(f"lists: {', '.join(empty)} empty; only build can start a list empty")


def ipset_sections(lists):
    return [
        section(
            f"f5l_{name}",
            "ipset",
            name=f"f5_{name}",
            family="ipv4",
            match=["net"],
            entry=[str(n) for n in nets] or None,
        )
        for name, nets in lists.items()
    ]


def match_side(value, side, segs, lists, where):
    """Options for one side ('src' or 'dest') of a rule, and a zone it names."""
    value = str(value if value is not None else "any").strip()
    if value == "any":
        return {}, None
    negate = value.startswith("!")
    body = value[1:].strip() if negate else value
    bang = "!" if negate else ""
    if body.startswith("list:"):
        name = body[5:]
        if name not in lists:
            raise Failed(f"{where}: list {name!r} is not among the lists given")
        return {"ipset": f"{bang}f5_{name} {side}"}, None
    if body in segs:
        seg = segs[body]
        if side == "dest" and not negate:
            return {}, body
        if "network" not in seg:
            raise Failed(f"{where}: segment {body} has no fixed address, so it can't be matched")
        return {f"{side}_ip": f"{bang}{seg['network']}"}, None
    net = ipv4_net(body, where)
    shown = str(net.network_address) if net.prefixlen == 32 else str(net)
    return {f"{side}_ip": f"{bang}{shown}"}, None


def rule_sections(seg, rules, segs, lists):
    """A segment's ordered rules; each as an input rule and a forward rule."""
    if not isinstance(rules, list):
        raise Failed(f"rules for {seg}: not a list")
    out = []
    for n, r in enumerate(rules, 1):
        where = f"rule {n} of {seg}"
        action = r.get("action")
        if action not in ("allow", "block"):
            raise Failed(f"{where}: action {action!r}: this module does allow and block only")
        target = "ACCEPT" if action == "allow" else "DROP"
        name = text(r.get("name", f"{seg} {n}"), where)
        src, _ = match_side(r.get("from"), "src", segs, lists, where)
        dst, dest_zone = match_side(r.get("to"), "dest", segs, lists, where)
        if "ipset" in src and "ipset" in dst:
            raise Failed(f"{where}: a list on both sides is more than fw4 can match in one rule")
        via = r.get("via")
        if via is not None:
            if str(via) not in segs:
                raise Failed(f"{where}: via {via!r} is not a segment")
            if dest_zone is not None and dest_zone != str(via):
                raise Failed(f"{where}: to and via name different segments")
            dest_zone = str(via)
        protocol = str(r.get("protocol", "any"))
        if protocol not in ("tcp", "udp", "icmp", "any"):
            raise Failed(f"{where}: protocol {protocol!r} is not tcp, udp, icmp or any")
        port = port_value(r.get("port", "any"), where)
        if port is not None and protocol == "icmp":
            raise Failed(f"{where}: icmp has no ports")
        proto = {"any": "tcp udp" if port else "all"}.get(protocol, protocol)
        common = dict(
            name=name,
            src=seg,
            family="ipv4",
            proto=proto,
            dest_port=port,
            target=target,
            log="1",
            **src,
            **dst,
        )
        if dest_zone is None:
            out.append(section(f"f5r_{seg}_{n:03d}i", "rule", **common))
        out.append(section(f"f5r_{seg}_{n:03d}f", "rule", dest=dest_zone or "*", **common))
    return out


def forward_sections(wan, forwards, segs):
    """One WAN's forwards as DNAT redirects, in the core's order, the catch-all last."""
    out = []
    mine = [f for f in forwards if str(f.get("from")) == wan]
    for n, f in enumerate(mine, 1):
        where = f"forward {f.get('name')!r}"
        name = text(f.get("name", f"{wan} {n}"), where)
        to = ipv4(f.get("to"), where)
        zone = next(
            (s["name"] for s in segs.values() if "network" in s and to in s["network"]), None
        )
        if f.get("catch_all"):
            if n != len(mine):
                raise Failed(f"{where}: the catch-all must be the last forward on {wan}")
            if str(f.get("protocol", "tcp")) != "tcp":
                raise Failed(f"{where}: the catch-all is TCP only")
            sport, dport, proto = None, None, "tcp"
        else:
            proto = str(f.get("protocol"))
            if proto not in ("tcp", "udp"):
                raise Failed(f"{where}: protocol {proto!r} is not tcp or udp")
            sport = port_value(f.get("port"), where, allow_any=False)
            dport = port_value(f.get("to_port", f.get("port")), where, allow_any=False)
        out.append(
            section(
                f"f5f_{wan}_{n:03d}",
                "redirect",
                name=name,
                src=wan,
                family="ipv4",
                proto=proto,
                src_dport=sport,
                dest_ip=str(to),
                dest_port=dport,
                dest=zone,
                target="DNAT",
                reflection="0",
                log="1",
            )
        )
        snat = f.get("source_nat", False)
        if not isinstance(snat, bool):
            raise Failed(f"{where}: source_nat {snat!r} is not true or false")
        if snat:
            # The target answers the router, not the client: for a target whose
            # default route doesn't lead back here. Matched after the DNAT, on
            # the translated address and port, as the traffic leaves for it.
            if f.get("catch_all"):
                raise Failed(f"{where}: a catch-all can't take source_nat")
            if zone is None or not isinstance(segs[zone].get("address"), ipaddress.IPv4Address):
                raise Failed(
                    f"{where}: source_nat needs a target on a segment with a fixed address here"
                )
            out.append(
                section(
                    f"f5f_{wan}_{n:03d}s",
                    "nat",
                    name=text(f"{name} (source NAT)", where),
                    src=zone,
                    family="ipv4",
                    proto=proto,
                    dest_ip=str(to),
                    dest_port=dport,
                    target="SNAT",
                    snat_ip=str(segs[zone]["address"]),
                )
            )
    return out


def check_forwards(forwards, segs):
    if not isinstance(forwards, list):
        raise Failed("forwards: not a list")
    for f in forwards:
        wan = str(f.get("from"))
        if wan not in segs or segs[wan]["role"] != "uplink":
            raise Failed(f"forward {f.get('name')!r}: from {wan!r} is not this router's uplink")
    if sum(1 for f in forwards if f.get("catch_all")) > 1:
        raise Failed("forwards: more than one catch-all")


def interface_sections(seg, uplink=None):
    """A segment's network interface. uplink: set_uplink's segment (address, prefix, gateway)."""
    values = {"device": seg["device"]}
    if uplink is not None:
        address, gateway = uplink["address"], uplink.get("gateway")
        net = (
            None
            if address == "dhcp"
            else ipaddress.IPv4Network(f"{address}/{uplink['prefix']}", strict=False)
        )
    else:
        address, gateway, net = seg.get("address"), None, seg.get("network")
    if address == "dhcp":
        values["proto"] = "dhcp"
    elif address is None:
        values["proto"] = "none"
    else:
        values.update(proto="static", ipaddr=str(address), netmask=str(net.netmask))
        if gateway:
            values["gateway"] = str(gateway)
    return [section(seg["name"], "interface", **values)]


def network_sections(segs):
    out = []
    for s in segs.values():
        out.append(section(f"f5d_{s['device']}", "device", name=s["device"], ipv6="0"))
        out += interface_sections(s)
        for n, r in enumerate(s["routes"], 1):
            out.append(
                section(
                    f"f5t_{s['name']}_{n:02d}",
                    "route",
                    interface=s["name"],
                    target=str(r["network"].network_address),
                    netmask=str(r["network"].netmask),
                    gateway=str(r["via"]),
                )
            )
    return out


# ---------------------------------------------------- comparing with OpenWrt


def plan(config, current, desired, in_scope):
    """The ubus uci calls that turn current into desired, for the sections in scope.

    current: uci get's values ({name: {".type", ".index", option: value}});
    desired: [(name, type, options)]; in_scope(name) says which existing
    sections this call owns (those not desired are deleted). Order within the
    scope is the desired order; sections outside it keep theirs.
    """
    calls = []
    wanted = {name for name, _, _ in desired}
    for name, kind, values in desired:
        cur = current.get(name)
        if cur is not None and cur.get(".type") != kind:
            raise Failed(
                f"{config}.{name} is a {cur.get('.type')}, not a {kind}: remove it by hand"
            )
        if cur is None:
            calls.append(("add", {"config": config, "type": kind, "name": name, "values": values}))
            continue
        changed = {k: v for k, v in values.items() if cur.get(k) != v}
        extra = sorted(k for k in cur if not k.startswith(".") and k not in values)
        if changed:
            calls.append(("set", {"config": config, "section": name, "values": changed}))
        if extra:
            calls.append(("delete", {"config": config, "section": name, "options": extra}))
    for name in sorted(current):
        if in_scope(name) and name not in wanted:
            calls.append(("delete", {"config": config, "section": name}))
    order_now = [n for n, _ in sorted(current.items(), key=lambda kv: kv[1].get(".index", 0))]
    kept = [n for n in order_now if not (in_scope(n) or n in wanted)]
    after = [n for n in order_now if n in wanted] + [n for n, _, _ in desired if n not in current]
    if after != [n for n, _, _ in desired]:
        calls.append(("order", {"config": config, "sections": kept + [n for n, _, _ in desired]}))
    return calls


# ------------------------------------------------------------------- rpcd


class Rpc:
    """ubus JSON-RPC through uhttpd, one new HTTPS connection per call."""

    def __init__(self, inp):
        api = inp.get("api") or {}
        key = read_key(api.get("key_file", ""))
        self.host = key["FIREWALL_HOST"]
        self.url = f"https://{self.host}:{key.get('FIREWALL_PORT', '443')}/ubus"
        self.user = key["FIREWALL_USER"]
        self.secret = key["FIREWALL_SECRET"]
        if not api.get("certificate_file"):
            raise Failed("api.certificate_file: missing")
        self.ctx = ssl.create_default_context(cafile=api["certificate_file"])
        self.sid = NULL_SESSION

    def _post(self, body):
        # Always https://, built from the API key file.
        req = urllib.request.Request(  # noqa: S310
            self.url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"}
        )
        with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT, context=self.ctx) as resp:  # noqa: S310
            return json.loads(resp.read())

    def call(self, obj, method, args=None):
        answer = self._post(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "call",
                "params": [self.sid, obj, method, args or {}],
            }
        )
        if "error" in answer:
            err = answer["error"] or {}
            raise RpcError(f"{obj} {method}: {err.get('message', 'error')}", err.get("code"))
        result = answer.get("result") or [9]
        if result[0] != 0:
            raise RpcError(f"{obj} {method}: {UBUS_STATUS.get(result[0], result[0])}", result[0])
        return result[1] if len(result) > 1 else {}

    def login(self):
        self.sid = NULL_SESSION
        data = self.call(
            "session", "login", {"username": self.user, "password": self.secret, "timeout": 900}
        )
        self.sid = data["ubus_rpc_session"]

    def uci_get(self, config):
        try:
            return self.call("uci", "get", {"config": config}).get("values", {})
        except RpcError as e:
            if e.code == 4:
                return {}
            raise

    def run(self, calls_by_config):
        """Stage the calls, apply them with rollback, confirm. True if anything changed."""
        calls = [(c, m, a) for c, cs in calls_by_config for m, a in cs]
        if not calls:
            return False
        for _config, method, args in calls:
            self.call("uci", method, args)
        self.call("uci", "apply", {"rollback": True, "timeout": ROLLBACK_SECONDS})
        time.sleep(SETTLE_SECONDS)
        deadline = time.monotonic() + ROLLBACK_SECONDS - SETTLE_SECONDS - 4
        while True:
            try:
                self.call("uci", "confirm")
                break
            except (OSError, urllib.error.URLError) as e:
                last = e
            except RpcError as e:
                raise Failed(
                    f"OpenWrt refused to confirm the change ({e}); it rolls it back"
                    f" within {ROLLBACK_SECONDS} seconds"
                ) from None
            if time.monotonic() > deadline:
                raise Failed(
                    f"the change cut this module off from OpenWrt ({last}); OpenWrt rolls"
                    f" it back within {ROLLBACK_SECONDS} seconds"
                ) from None
            time.sleep(CONFIRM_EVERY)
        if any(
            args.get("section", args.get("name", "")).startswith("f5l_") for _c, _m, args in calls
        ):
            self.reload_sets()
        return True

    def reload_sets(self):
        """fw4 keeps a list's old entries on reload; reload-sets swaps them in one step."""
        answer = self.call(
            "file", "exec", {"command": "/sbin/fw4", "params": ["-q", "reload-sets"]}
        )
        if answer.get("code", 0) != 0:
            raise Failed(
                f"the lists are in place, but fw4 reload-sets failed: {answer.get('stderr', '')}"
            )


def read_key(path):
    try:
        with open(path, encoding="utf-8") as f:
            lines = f.read().splitlines()
    except OSError as e:
        raise Failed(f"can't read the API key file {path!r}: {e.strerror}") from None
    key = dict(re.findall(r"^([A-Z_][A-Z0-9_]*)=(.*)$", "\n".join(lines), re.M))
    missing = [k for k in ("FIREWALL_HOST", "FIREWALL_USER", "FIREWALL_SECRET") if not key.get(k)]
    if missing:
        raise Failed(f"the API key file {path} is incomplete (missing: {', '.join(missing)})")
    return key


def why(err):
    """A short reason for an error reaching OpenWrt; 'cert' for the wrong certificate."""
    reason = err if isinstance(err, ssl.SSLError) else getattr(err, "reason", err)
    if isinstance(reason, ssl.SSLCertVerificationError):
        return "cert"
    return str(reason)


# ------------------------------------------------------------ entry points


def build(inp, out_dir):
    segs = check_segments(inp.get("segments"))
    fw = inp.get("firewall") or {}
    hostname = str(fw.get("name", ""))
    if not HOST_NAME.match(hostname):
        raise Failed(f"firewall.name {hostname!r} is not a host name")
    logins = inp.get("logins") or {}
    root_hash = str(logins.get("root_hash", ""))
    operator = logins.get("operator") or {}
    api = inp.get("api") or {}
    for value, what in (
        (root_hash, "logins.root_hash"),
        (str(operator.get("hash", "")), "logins.operator.hash"),
        (str(api.get("secret_hash", "")), "api.secret_hash"),
    ):
        if not HASH.match(value):
            raise Failed(f"{what}: not a $5$ or $6$ password hash")
    for value, what in (
        (str(operator.get("name", "")), "logins.operator.name"),
        (str(api.get("user", "")), "api.user"),
    ):
        if not USER_NAME.match(value) or value == "root":
            raise Failed(f"{what}: {value!r} is not a user name this module accepts")
    mgmt = next(s for s in segs.values() if s["role"] == "management")
    if "network" not in mgmt:
        raise Failed(f"segment {mgmt['name']}: the management segment needs a fixed address")
    lists = check_lists(inp.get("lists"), segs)
    rules = inp.get("rules") or {}
    forwards = inp.get("forwards") or []
    check_forwards(forwards, segs)
    dns = check_dns(inp.get("dns"), segs)

    firewall = zone_sections(segs) + ipset_sections(lists)
    for seg in segs:
        firewall += rule_sections(seg, rules.get(seg, []), segs, lists)
    for wan in [s["name"] for s in segs.values() if s["role"] == "uplink"]:
        firewall += forward_sections(wan, forwards, segs)

    lines = [
        "# Funhau5: first-boot settings, from the firewall module's build.",
        "# OpenWrt runs this once, from /etc/uci-defaults/, then deletes it.",
        "",
        "# Start from nothing: OpenWrt's own network, DHCP and firewall settings go.",
        "for t in zone forwarding rule redirect include ipset nat; do",
        '  while uci -q delete "firewall.@$t[0]"; do :; done',
        "done",
        "while uci -q delete dhcp.@dnsmasq[0]; do :; done",
        "while uci -q delete network.@device[0]; do :; done",
        "for s in network.lan network.wan network.wan6 network.globals.ula_prefix \\",
        "         dhcp.lan dhcp.wan \\",
        "         uhttpd.main.listen_http uhttpd.main.listen_https; do",
        '  uci -q delete "$s"',
        "done",
        "",
        "uci -q batch <<'EOF'",
        f"set system.@system[0].hostname={quote(hostname)}",
        "set dropbear.@dropbear[0].enable='0'",
        "set firewall.@defaults[0].input='DROP'",
        "set firewall.@defaults[0].output='ACCEPT'",
        "set firewall.@defaults[0].forward='DROP'",
        "set firewall.@defaults[0].drop_invalid='1'",
        "set firewall.@defaults[0].synflood_protect='1'",
        f"add_list uhttpd.main.listen_https={quote(str(mgmt['address']) + ':443')}",
        "set uhttpd.main.redirect_https='0'",
        "set uhttpd.main.cert='/etc/uhttpd.crt'",
        "set uhttpd.main.key='/etc/uhttpd.key'",
    ]
    lines += batch_lines(
        "rpcd",
        [
            section(
                "f5_module",
                "login",
                username=str(api["user"]),
                password=str(api["secret_hash"]),
                read=["funhau5"],
                write=["funhau5"],
            ),
            section(
                "f5_operator",
                "login",
                username=str(operator["name"]),
                password=str(operator["hash"]),
                read=["*"],
                write=["*"],
            ),
        ],
    )
    lines += batch_lines("network", network_sections(segs))
    lines += batch_lines("dhcp", dns_sections(dns))
    lines += batch_lines("firewall", firewall)
    lines += [
        "commit",
        "EOF",
        "",
        "# root's password (the console's login).",
        f"sed -i 's|^root:[^:]*:|root:{root_hash}:|' /etc/shadow",
        "/etc/init.d/odhcpd disable",
        "exit 0",
        "",
    ]
    path = os.path.join(out_dir, "setup.sh")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines))
    return {
        "setup": "setup.sh",
        "dns": ", ".join(dns["servers"]) or "the uplink's",
        "rules": sum(1 for s in firewall if s[1] == "rule"),
        "forwards": sum(1 for s in firewall if s[1] == "redirect"),
    }


def quote(value):
    value = str(value)
    if "'" in value or "\\" in value or "\n" in value:
        raise Failed(f"{value!r}: quotes, backslashes and line ends aren't passed on")
    return f"'{value}'"


def batch_lines(config, sections):
    lines = []
    for name, kind, values in sections:
        lines.append(f"set {config}.{name}={kind}")
        for key, value in values.items():
            if isinstance(value, list):
                lines += [f"add_list {config}.{name}.{key}={quote(v)}" for v in value]
            else:
                lines.append(f"set {config}.{name}.{key}={quote(value)}")
    return lines


def wait_ready(inp):
    rpc = Rpc(inp)
    try:
        rpc.login()
        board = rpc.call("system", "board")
    except RpcError as e:
        if e.code in (6, -32002):
            return {
                "ready": False,
                "detail": str(e),
                "fatal": f"OpenWrt at {rpc.host} refused the API key ({inp['api']['key_file']})."
                " Was the gatekeeper built by an earlier run? Remove it in Proxmox, then run"
                " Stage 2 again.",
            }
        return {"ready": False, "fatal": "", "detail": str(e)}
    except (OSError, urllib.error.URLError) as e:
        if why(e) == "cert":
            return {
                "ready": False,
                "detail": "wrong certificate",
                "fatal": f"OpenWrt at {rpc.host} shows a different certificate than the one made"
                " for it. Stopping.",
            }
        return {"ready": False, "fatal": "", "detail": "no answer yet"}
    return {
        "ready": True,
        "fatal": "",
        "detail": (board.get("release") or {}).get("description", ""),
    }


def connect(inp):
    rpc = Rpc(inp)
    try:
        rpc.login()
    except RpcError as e:
        raise Failed(f"OpenWrt at {rpc.host} refused the login: {e}") from None
    except (OSError, urllib.error.URLError) as e:
        reason = why(e)
        raise Failed(
            f"OpenWrt at {rpc.host} showed another certificate"
            if reason == "cert"
            else f"OpenWrt at {rpc.host} did not answer ({reason})"
        ) from None
    return rpc


def interfaces(rpc):
    return {
        i.get("interface"): i for i in rpc.call("network.interface", "dump").get("interface", [])
    }


def status(inp):
    segs = check_segments(inp.get("segments"))
    rpc = connect(inp)
    board = rpc.call("system", "board")
    ifs = interfaces(rpc)
    addresses, uplinks, uplink_dns = {}, {}, []
    for name, s in segs.items():
        i = ifs.get(name, {})
        a4 = (i.get("ipv4-address") or [{}])[0]
        addresses[name] = a4.get("address", "")
        if s["role"] == "uplink":
            gw = next(
                (
                    r.get("nexthop", "")
                    for r in i.get("route") or []
                    if r.get("target") == "0.0.0.0" and r.get("mask") == 0  # noqa: S104 (the default route)
                ),
                "",
            )
            uplink_dns = [str(d) for d in i.get("dns-server") or []]
            uplinks[name] = {
                "mode": i.get("proto") if i.get("proto") in ("dhcp", "static") else "",
                "prefix": str(a4.get("mask", "")),
                "gateway": gw,
            }
    dnsmasq = rpc.uci_get("dhcp").get(DNS_SECTION) or {}
    servers = dnsmasq.get("server") or []
    return {
        "version": (board.get("release") or {}).get("description", "unknown"),
        "addresses": addresses,
        "uplinks": uplinks,
        "reboot_pending": None,
        # What dnsmasq forwards to: the servers set, or else the uplink's.
        "dns": {"servers": [str(x) for x in servers], "uplink_servers": uplink_dns},
    }


def set_uplink(inp):
    segs = check_segments(inp.get("segments"))
    seg_in = inp.get("segment") or {}
    name = str(seg_in.get("name", ""))
    if name not in segs or segs[name]["role"] != "uplink":
        raise Failed(f"set_uplink: {name!r} is not this router's uplink")
    if seg_in.get("address") == "dhcp":
        uplink = {"address": "dhcp"}
    else:
        prefix = seg_in.get("prefix")
        if not isinstance(prefix, int) or not 1 <= prefix <= 32:
            raise Failed(f"set_uplink: prefix {prefix!r} is not 1 to 32")
        uplink = {
            "address": ipv4(seg_in.get("address"), "set_uplink address"),
            "prefix": prefix,
            "gateway": ipv4(seg_in.get("gateway"), "set_uplink gateway"),
        }
    rpc = connect(inp)
    desired = interface_sections(segs[name], uplink)
    changed = rpc.run(
        [("network", plan("network", rpc.uci_get("network"), desired, lambda n: n == name))]
    )
    address = ""
    for _ in range(20):
        a4 = (interfaces(rpc).get(name, {}).get("ipv4-address") or [{}])[0]
        address = a4.get("address", "")
        if address and (uplink["address"] == "dhcp" or address == str(uplink["address"])):
            break
        time.sleep(2)
    mode = "DHCP" if uplink["address"] == "dhcp" else f"{uplink['address']}/{uplink['prefix']}"
    return {
        "changed": changed,
        "address": address,
        "detail": f"{name} set to {mode}" if changed else f"{name} already {mode}",
    }


def apply_policy(inp):
    segs = check_segments(inp.get("segments"))
    seg = str((inp.get("segment") or {}).get("name", ""))
    if seg not in segs:
        raise Failed(f"apply_policy: segment {seg!r} is not listed in segments")
    if (inp.get("segment") or {}).get("end_connections") is not None:
        raise Failed("apply_policy: end_connections isn't supported by this module")
    rules = (inp.get("rules") or {}).get(seg)
    if rules is None:
        raise Failed(f"apply_policy: no rules for {seg}")
    lists = check_lists(inp.get("lists"), segs)
    no_empty(lists)
    desired = (
        [s for s in zone_sections(segs) if s[0] == f"f5z_{seg}"]
        + ipset_sections(lists)
        + rule_sections(seg, rules, segs, lists)
    )
    names = {s[0] for s in desired}
    rpc = connect(inp)
    calls = plan(
        "firewall",
        rpc.uci_get("firewall"),
        desired,
        lambda n: n == f"f5z_{seg}" or n.startswith(f"f5r_{seg}_") or n in names,
    )
    changed = rpc.run([("firewall", calls)])
    return {
        "changed": changed,
        "detail": f"{seg}: {len(rules)} rules in place" if changed else f"{seg}: rules unchanged",
    }


def update_lists(inp):
    segs = check_segments(inp.get("segments"))
    lists = check_lists(inp.get("lists"), segs)
    if not lists:
        raise Failed("update_lists: no lists given")
    no_empty(lists)
    desired = ipset_sections(lists)
    names = {s[0] for s in desired}
    rpc = connect(inp)
    calls = plan("firewall", rpc.uci_get("firewall"), desired, lambda n: n in names)
    changed = rpc.run([("firewall", calls)])
    shown = ", ".join(sorted(lists))
    return {
        "changed": changed,
        "detail": f"lists updated: {shown}" if changed else "lists unchanged",
    }


def set_dns(inp):
    segs = check_segments(inp.get("segments"))
    if inp.get("dns") is None:
        raise Failed("set_dns: dns is missing")
    dns = check_dns(inp["dns"], segs)
    rpc = connect(inp)
    calls = plan("dhcp", rpc.uci_get("dhcp"), dns_sections(dns), lambda n: n == DNS_SECTION)
    changed = rpc.run([("dhcp", calls)])
    to = ", ".join(dns["servers"]) or "the servers the uplink got by DHCP"
    return {
        "changed": changed,
        "detail": f"DNS forwards to {to}" if changed else f"DNS already forwards to {to}",
    }


def set_login(inp):
    login = inp.get("login")
    if not isinstance(login, dict):
        raise Failed("login is missing")
    name, pw_hash = str(login.get("name", "")), str(login.get("hash", ""))
    if not USER_NAME.match(name):
        raise Failed("login.name: not a user name")
    if not HASH.match(pw_hash):
        raise Failed("login.hash: not a $5$ or $6$ crypt hash")
    rpc = connect(inp)
    try:
        answer = rpc.call("funhau5", "set_operator", {"name": name, "hash": pw_hash})
    except RpcError as e:
        if e.code in (3, 4, 6, -32000, -32002):  # no such object or method, or not allowed
            raise Failed(
                "this OpenWrt lacks the module's set_login plugin (built before it existed): "
                "rebuild it"
            ) from None
        raise
    if answer.get("error"):
        raise Failed(f"OpenWrt refused the password: {answer['error']}")
    changed = bool(answer.get("changed"))
    return {"changed": changed, "detail": f"{name}'s password: {'set' if changed else 'unchanged'}"}


def sync_forwards(inp, expose):
    segs = check_segments(inp.get("segments"))
    forwards = inp.get("forwards") or []
    check_forwards(forwards, segs)
    change = inp.get("change")
    if not isinstance(change, list) or not change:
        raise Failed("change: the forwards this call is about are missing")
    names = [str(f.get("name")) for f in forwards]
    for c in change:
        if str(c.get("from")) not in segs:
            raise Failed(f"change {c.get('name')!r}: from {c.get('from')!r} is not a segment")
        if expose != (str(c.get("name")) in names):
            raise Failed(
                f"change {c.get('name')!r}: "
                + ("not in forwards" if expose else "still in forwards")
            )
    wans = sorted({str(c["from"]) for c in change})
    desired = [s for wan in wans for s in forward_sections(wan, forwards, segs)]
    rpc = connect(inp)
    calls = plan(
        "firewall",
        rpc.uci_get("firewall"),
        desired,
        lambda n: any(n.startswith(f"f5f_{wan}_") for wan in wans),
    )
    changed = rpc.run([("firewall", calls)])
    return {
        "changed": changed,
        "detail": f"forwards on {', '.join(wans)} in step ({len(desired)})"
        if changed
        else "forwards unchanged",
    }


ENTRY_POINTS = {
    "wait_ready": wait_ready,
    "status": status,
    "set_uplink": set_uplink,
    "apply_policy": apply_policy,
    "update_lists": update_lists,
    "expose": lambda inp: sync_forwards(inp, True),
    "unexpose": lambda inp: sync_forwards(inp, False),
    "set_dns": set_dns,
    "set_login": set_login,
}


def main(argv):
    if (
        len(argv) not in (3, 4)
        or (argv[1] not in ENTRY_POINTS and argv[1] != "build")
        or (argv[1] == "build") != (len(argv) == 4)
    ):
        print(__doc__.split("\n\n")[1], file=sys.stderr)
        return 2
    try:
        with open(argv[2], encoding="utf-8") as f:
            inp = json.load(f)
        if not isinstance(inp, dict):
            raise Failed("the input is not a mapping")
        result = build(inp, argv[3]) if argv[1] == "build" else ENTRY_POINTS[argv[1]](inp)
    except Failed as e:
        print(f"{argv[1]}: {e}", file=sys.stderr)
        return 1
    except RpcError as e:
        print(f"{argv[1]}: OpenWrt answered: {e}", file=sys.stderr)
        return 1
    except (OSError, ValueError) as e:
        print(f"{argv[1]}: {why(e)}", file=sys.stderr)
        return 1
    result.setdefault("requests", [])
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
