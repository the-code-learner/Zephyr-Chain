#!/usr/bin/env python3
"""Configure only the approved IPv6 /128 on an already-owned WG interface.

The caller must validate the signed floor scope and provider peer receipt,
own the interface, and delete it on exit. This is not a provider client.
"""
import ipaddress
import json
import re
import subprocess
import sys


def command(*args):
    return subprocess.check_output(args, stderr=subprocess.DEVNULL, text=True)


def ip_json(*args):
    return json.loads(command("ip", "-j", *args))


def require(condition):
    if not condition:
        raise ValueError("scope refused")


def configure(iface, assigned, target):
    require(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,14}", iface))
    require(re.fullmatch(r"fdaa:[0-9a-f:]+/120", assigned))
    require(re.fullmatch(r"fdaa:[0-9a-f:]+/128", target))
    local = ipaddress.IPv6Interface(assigned)
    remote = ipaddress.IPv6Network(target, strict=True)
    require(remote.network_address != local.ip)
    require(remote.network_address in ipaddress.IPv6Network((local.ip, 48), strict=False))
    # No unrelated existing peer, address or route may be adopted.
    peers = command("wg", "show", iface, "allowed-ips").splitlines()
    require(len(peers) == 1)
    fields = peers[0].split()
    require(len(fields) == 2 and ipaddress.IPv6Network(fields[1]) == remote)
    links = ip_json("-d", "link", "show", "dev", iface)
    require(len(links) == 1 and links[0].get("linkinfo", {}).get("info_kind") == "wireguard")
    require("UP" in links[0].get("flags", []))
    def global_addresses():
        records = ip_json("-6", "address", "show", "dev", iface)
        require(len(records) == 1)
        return [a for a in records[0].get("addr_info", []) if a.get("scope") == "global"]

    def routes():
        return ip_json("-6", "route", "show", "table", "main", "dev", iface)

    require(not global_addresses() and not routes())
    # Reject an existing exact route on another device before touching
    # this interface. Never replace an existing route or use wg-quick.
    require(not ip_json("-6", "route", "show", "table", "main", "exact", str(remote)))
    address_added = route_added = False
    try:
        # Keep the actual provider /120 address but suppress the automatic
        # connected prefix. Only the exact floor /128 becomes routable.
        command("ip", "-6", "address", "add", str(local), "dev", iface, "noprefixroute")
        address_added = True
        command("ip", "-6", "route", "add", str(remote), "dev", iface, "src", str(local.ip))
        route_added = True
        addresses = global_addresses()
        require(len(addresses) == 1 and addresses[0].get("prefixlen") == 120
                and ipaddress.IPv6Address(addresses[0]["local"]) == local.ip)
        entries = routes()
        require(len(entries) == 1 and entries[0].get("dev") == iface
                and ipaddress.IPv6Network(entries[0]["dst"]) == remote)
        selected = ip_json("-6", "route", "get", str(remote.network_address), "from", str(local.ip))
        require(len(selected) == 1 and selected[0].get("dev") == iface)
    except Exception:
        # Roll back only mutations acknowledged by the kernel. The owning
        # caller must still delete its interface if any outcome is uncertain.
        if route_added:
            subprocess.run(["ip", "-6", "route", "del", str(remote), "dev", iface],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        if address_added:
            subprocess.run(["ip", "-6", "address", "del", str(local), "dev", iface],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        raise


if __name__ == "__main__":
    try:
        require(len(sys.argv) == 4)
        configure(*sys.argv[1:])
        print("ZEPHYR_V3_WG_EXACT_SINGLE_FLOOR_ROUTE_CONFIGURED")
    except Exception:
        print("NO-GO: exact owned WireGuard route refused; owner must verify teardown", file=sys.stderr)
        sys.exit(1)
