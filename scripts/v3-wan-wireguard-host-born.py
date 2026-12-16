#!/usr/bin/env python3
"""Move a locally born WireGuard interface into an isolated signer netns.

The UDP socket stays in the birth namespace. Caller independently verifies
the signed floor scope and provider peer, resolves the gateway outside the
signer namespace, owns the private key and tears down the exact namespace.
No provider call, default route, DNS or secret output.
"""
import base64
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys


def require(ok):
    if not ok:
        raise ValueError("host-born WireGuard scope refused")


def cmd(*args):
    return subprocess.check_output(args, stderr=subprocess.DEVNULL, text=True)


def ip_json(*args):
    return json.loads(cmd("ip", "-j", *args))


def public_key(s):
    require(re.fullmatch(r"[A-Za-z0-9+/]{43}=", s))
    raw = base64.b64decode(s, validate=True)
    require(len(raw) == 32 and any(raw) and base64.b64encode(raw).decode() == s)


def attach(ns, iface, keyfile, original, gateway, endpoint, assigned, target, lab_birth=None):
    require(os.geteuid() == 0)
    require(re.fullmatch(r"z3n[0-9a-f]{12}", ns))
    require(re.fullmatch(r"z3w[0-9a-f]{12}", iface))
    require(ns[3:] == iface[3:])
    require(re.fullmatch(r"/etc/wireguard/zephyr-v3-[0-9a-f]{12}\.key", keyfile))
    require(keyfile.endswith(ns[3:] + ".key"))
    st = os.lstat(keyfile)
    require(stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o600
            and st.st_uid == 0 and st.st_nlink == 1)
    public_key(original)
    public_key(gateway)
    require(original != gateway)
    # No hostname is resolved inside the signer namespace. Numeric
    # endpoint is selected independently by the caller from the pinned
    # gateway DNS name, using the provider transport outside this helper.
    match = re.fullmatch(r"(?:\[([0-9a-f:]+)\]|([0-9.]+)):([0-9]{1,5})", endpoint)
    require(match is not None)
    underlay = ipaddress.ip_address(match[1] or match[2])
    require(not (underlay.is_unspecified or underlay.is_multicast or underlay.is_loopback))
    port = int(match[3])
    require(1 <= port <= 65535)
    local, remote = ipaddress.IPv6Interface(assigned), ipaddress.IPv6Network(target, strict=True)
    require(re.fullmatch(r"fdaa:[0-9a-f:]+/120", assigned)
            and re.fullmatch(r"fdaa:[0-9a-f:]+/128", target)
            and remote.network_address != local.ip
            and remote.network_address in ipaddress.IPv6Network((local.ip, 48), strict=False))
    # Create named namespaces from the initial mount namespace. In the
    # fixture only, select the existing birth network via ip -n; nesting
    # ip netns add inside ip netns exec creates an inaccessible mount.
    birth = []
    if lab_birth is not None:
        require(lab_birth == "z3b" + ns[3:])
        require({x["ifname"] for x in ip_json("-n", lab_birth, "link", "show")}
                == {"lo", "za" + ns[3:]})
        require(not any(x.get("dst") == "default" for x in
                        ip_json("-n", lab_birth, "route", "show", "table", "main")))
        require(not any(x.get("dst") == "default" for x in
                        ip_json("-n", lab_birth, "-6", "route", "show", "table", "main")))
        birth = ["-n", lab_birth]
    require(ns not in [line.split()[0] for line in cmd("ip", "netns", "list").splitlines()])
    require(not any(x.get("ifname") == iface for x in ip_json(*birth, "link", "show")))
    owned_ns = owned_iface = moved = False
    try:
        cmd("ip", "netns", "add", ns)
        owned_ns = True
        cmd("ip", *birth, "link", "add", "dev", iface, "type", "wireguard")
        owned_iface = True
        cmd("ip", *birth, "link", "set", "dev", iface, "netns", ns)
        moved = True
        cmd("ip", "-n", ns, "link", "set", "lo", "up")
        cmd("ip", "netns", "exec", ns, "wg", "set", iface, "private-key", keyfile,
            "peer", gateway, "endpoint", endpoint, "allowed-ips", target,
            "persistent-keepalive", "5")
        require(cmd("ip", "netns", "exec", ns, "wg", "show", iface, "public-key").strip() == original)
        cmd("ip", "-n", ns, "link", "set", "dev", iface, "up")
        helper = str(Path(__file__).resolve().with_name("v3-wan-wireguard-single-floor-route.py"))
        cmd("ip", "netns", "exec", ns, "python3", helper, iface, assigned, target)
        links = ip_json("-n", ns, "link", "show")
        require({x["ifname"] for x in links} == {"lo", iface})
        require(not ip_json("-n", ns, "-4", "route", "show", "table", "main"))
        routes = ip_json("-n", ns, "-6", "route", "show", "table", "main")
        require(len(routes) == 1 and routes[0].get("dev") == iface
                and ipaddress.IPv6Network(routes[0]["dst"]) == remote)
        require(not any(x.get("ifname") == iface for x in ip_json(*birth, "link", "show")))
    except Exception:
        if owned_iface and not moved:
            subprocess.run(["ip", *birth, "link", "delete", "dev", iface], check=False,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if owned_ns:
            subprocess.run(["ip", "netns", "delete", ns], check=False,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        raise


if __name__ == "__main__":
    try:
        require(len(sys.argv) in (9, 10))
        attach(*sys.argv[1:])
        print("ZEPHYR_V3_HOST_BORN_WG_EXACT_SIGNER_NAMESPACE_CONFIGURED")
    except Exception:
        print("NO-GO: host-born WireGuard setup refused; verify exact owned teardown", file=sys.stderr)
        sys.exit(1)
