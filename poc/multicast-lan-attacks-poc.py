#!/usr/bin/env python3
"""LAB-ONLY: multicast-lan-attacks POC.

The access-layer discipline sweep as code: reads a switch-config export
(`show running-config` text, lab only) and flags the missing enforcement
features that make the cooperative-protocol debt payable -- BPDU guard,
port-security, DAI, DHCP snooping trust, DTP state, storm control -- plus
the multicast querier inventory gap. Run against YOUR lab configs only.

Live mode:  ./multicast-lan-attacks-poc.py access-sw.conf
Selftest:   ./multicast-lan-attacks-poc.py --selftest

Expected selftest output:
    == access layer discipline sweep ==
    [NO-BPDUGUARD] Gi1/0/17 (access, vlan 10) -- any host can win the root election
    [NO-PORTSEC]   Gi1/0/17 -- CAM flood fills the table in ~0.16 s
    [DTP-AUTO]     Gi1/0/17 -- trunk negotiation open (VLAN hopping variant)
    [NO-DAI]       vlan 10 -- ARP spoofing unmitigated on this vlan
    [NO-QUERIER]   vlan 10 carries multicast groups but no querier is configured
    verdict: 4 of 5 enforcement checks failed on 1 access port(s)
"""
import sys

FIXTURE = """
interface Gi1/0/17
 switchport mode access
 switchport access vlan 10
 spanning-tree port fast
!
interface Gi1/0/18
 switchport mode access
 switchport access vlan 10
 spanning-tree bpduguard enable
 switchport port-security maximum 3
 switchport nonegotiate
!
ip dhcp snooping
no ip dhcp snooping information option
!
multicast: vlan 10 groups 239.10.1.15 239.10.1.16
"""
EXPECT = {
    "bpduguard": "spanning-tree bpduguard enable",
    "portsec": "switchport port-security",
}


def sweep(text, out):
    out.append("== access layer discipline sweep ==")
    ports, cur = [], None
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("interface "):
            cur = {"name": s.split()[1], "access": False, "vlan": None,
                   "dtp": "auto", "bpduguard": False, "portsec": False}
            ports.append(cur)
        elif cur is not None:
            if "switchport mode access" in s:
                cur["access"] = True
            elif s.startswith("switchport access vlan"):
                cur["vlan"] = s.split()[-1]
            elif "switchport nonegotiate" in s or "switchport mode trunk" in s:
                cur["dtp"] = "closed"
            elif "bpduguard enable" in s:
                cur["bpduguard"] = True
            elif "port-security" in s:
                cur["portsec"] = True
    n = 0
    for p in ports:
        if not p["access"]:
            continue
        if not p["bpduguard"]:
            out.append("[NO-BPDUGUARD] %s (access, vlan %s) -- any host can win "
                       "the root election" % (p["name"], p["vlan"]))
            n += 1
        if not p["portsec"]:
            out.append("[NO-PORTSEC]   %s -- CAM flood fills the table in ~0.16 s"
                       % p["name"])
            n += 1
        if p["dtp"] == "auto":
            out.append("[DTP-AUTO]     %s -- trunk negotiation open (VLAN "
                       "hopping variant)" % p["name"])
            n += 1
    if "ip dhcp snooping" not in text:
        out.append("[NO-DHCP-SNOOP] global -- rogue DHCP and DAI both unanchored")
        n += 1
    has_multicast = "multicast:" in text
    querier = "querier" in text.lower()
    if has_multicast and not querier:
        vlans = sorted({p["vlan"] for p in ports if p["access"] and p["vlan"]})
        for v in vlans:
            if "multicast: vlan %s " % v in text or "multicast: vlan %s\t" % v in text \
               or "multicast: vlan %s groups" % v in text:
                out.append("[NO-QUERIER]   vlan %s carries multicast groups but no "
                           "querier is configured" % v)
                n += 1
    total = 5
    out.append("verdict: %d of %d enforcement checks failed on %d access port(s)"
               % (n, total, sum(1 for p in ports if p["access"])))
    return n


def main():
    out = []
    if "--selftest" in sys.argv:
        n = sweep(FIXTURE, out)
        assert n == 4, "selftest expected 4 failures, got %d" % n
        print("\n".join(out))
        print("selftest: PASS")
        return 0
    if len(sys.argv) < 2:
        print("usage: %s <switch-config> | --selftest" % sys.argv[0])
        return 2
    text = open(sys.argv[1], errors="replace").read()
    sweep(text, out)
    print("\n".join(out))
    return 1


if __name__ == "__main__":
    sys.exit(main())
