# Multicast and LAN attack surface: the data plane enforces what the control plane never authenticated

One third of a VLAN's traffic on demo days: an unencrypted financial market-data multicast that had been flowing for years to every access VLAN that owned a single subscribed receiver. Nobody owned it. Nothing was logged. The trading-data vendor considered it a feature. It was never in the data-flow inventory because it never touched a server, a share, or a login -- it was only ever Ethernet frames, and every control the client owned was built for something with a protocol above layer 4. Layer 2 is the layer everyone assumes and nobody tests, and after years of internal engagements my thesis is this: enterprise LANs are only as segmented as their switches' data-plane enforcement, and the control-plane protocols that make Ethernet usable -- spanning tree, IGMP snooping, DHCP, ARP -- were designed for cooperative networks. Attackers are not cooperative. Multicast is the part of that surface with the least governance and the least telemetry, which is why it gets top billing here rather than a footnote under spanning tree.

## Spanning tree as an election any attached host can join

STP exists to prevent loops by electing a root bridge, and classic STP (IEEE 802.1D) and RSTP (802.1w) carry no authentication whatsoever. BPDUs are link-local frames to the reserved multicast address 01:80:c2:00:00:00, never forwarded by compliant switches, and never signed. The root is simply whoever advertises the lowest bridge ID (priority concatenated with MAC), so a laptop sending superior BPDUs with priority 0 wins an election no human voted in. Root bridge control means topology control: traffic re-converges through or around the attacker's host, and interception or selective blackholing becomes a configuration exercise.

The defenses are decades old -- BPDU Guard on access ports, root guard on designated uplinks -- and my assessments keep finding them absent on ports that were "temporary": conference rooms, labs, printer drops, the wireless AP uplink someone installed on a Tuesday. The variant that stings even protected networks is different: a topology change itself is the attack. A repeated TCN (topology change notification) flushes CAM entries across the broadcast domain, forcing unicast flooding -- traffic delivered to every port in the VLAN -- which is simultaneously a bandwidth lever and a passive capture opportunity. Even where root protection is deployed, an authenticated host can degrade the LAN toward hub behavior, and confidentiality degrades with it.

## IGMP snooping trusts the report, not the receiver

Multicast is the LAN's least-governed traffic class. IGMP snooping constrains multicast forwarding to ports with interested receivers, but the mechanism's trust model is the problem: it believes IGMP membership reports, and any host can forge them.

The wire detail matters. An IGMPv2 join is a Membership Report, type field 0x16, sent to the group address itself; an IGMPv3 report is type 0x22 sent to 224.0.0.22, carrying group records that name exactly what the host wants. Nothing in that packet authenticates the sender or authorizes the group. A host on any VLAN with a snooping switch can therefore join an internal IPTV feed, a market-data stream, a video-distribution channel, or multicast routing control traffic -- or flood the snooping table with thousands of joins and exhaust the multicast forwarding entries themselves.

Where snooping is off, or on but with no querier (the switch never issues General Query type 0x11 packets to 224.0.0.1, so membership tables age out and never form), multicast behaves like broadcast and every stream replicates to every port. Multicast forwarding decisions are made per-group, not per-VLAN policy, and per-group policy is almost never written down anywhere in the estate. Who can name the active querier for each VLAN? On most networks, nobody.

## Multicast quietly crosses the VLAN walls you built

This is the finding that surprises clients most, so it gets its own accounting. Unicast segmentation policy is VLAN-shaped: ACLs, firewall zones, and NAC decisions all key on VLAN membership. But multicast routing (PIM, or even simple inter-VLAN snooping querier deployment) deliberately crosses those walls to deliver a feed to receivers in multiple VLANs. On estates I have assessed, joining an internal video-distribution stream from a workstation VLAN worked more often than not, because the multicast boundary followed the routing design, not the security design. The measurement method is deliberately boring: sample the groups actually flowing, identify which carry content that is sensitive or expensive, then test whether an unauthenticated host can subscribe.

```
    tcpdump -i eth0 -c 200 -e igmp
    # 16:41:02 eth0 > 224.0.0.22: igmp v3 report, 1 group record(s)
    # 16:41:05 eth0 > 239.10.1.15: igmp v2 report [gaddr 239.10.1.15]
    # any host can send the second packet; nothing verifies entitlement

    tshark -i eth0 -Y "igmp.type == 0x16 || igmp.type == 0x22" \
           -T fields -e ip.src -e igmp.maddr
```

If the stream is unencrypted (most internal IPTV is), the join IS the exfiltration path -- no SMB share, no database credential, no logged file read. A data channel that produces no authentication event and no file-access event is invisible to every control built for unicast.

## One mitigation set covers the whole L2 abuse stack

The same trust model produces the classic LAN attack set, and they belong together because the mitigations form a single stack: MAC flooding to exhaust CAM tables (port-security with a sane maximum-MAC count); ARP spoofing for on-path interception (Dynamic ARP Inspection fed by DHCP snooping bindings); rogue DHCP (DHCP snooping with trusted-port discipline); VLAN hopping in the DTP-negotiation variant (disable DTP, force access mode) and the double-tagging variant that only works with native-VLAN mismatches. Yersinia wraps most of these into one attacker tool -- STP, DTP, DHCP, CDP, VTP, HSRP modules -- which is convenient for the tester and should be inconvenient for the defender, because it means one misconfigured port class exposes all of it. The hardening block I hand clients is short and it all fits:

```
    interface range GigabitEthernet1/0/1-48
     switchport mode access
     switchport nonegotiate
     switchport port-security maximum 3
     switchport port-security violation restrict
     ip arp inspection limit rate 15
     spanning-tree portfast
     spanning-tree bpduguard enable
     ip dhcp snooping limit rate 10
     storm-control multicast level 2.00
     storm-control action trap
```

Every line enforces an assumption the protocol itself lacked, and every feature is disabled by default. An access layer in default state is a network where any attached host can become the root bridge, the DHCP server, the ARP authority, and a member of every multicast group -- all without a single authentication event appearing in any log.

## Availability as an unaccounted shared resource

Interception gets the headlines; disruption and resource abuse are what actually happen on unmanaged LANs. A host that can trigger STP topology changes can degrade a floor of users into flooding and re-convergence cycles without ever "owning" anything, and diagnosis is genuinely hard because every event looks like a legitimate switch recomputation. Multicast adds a bandwidth dimension: video distribution engineered for one receiver per port becomes congestion when a misbehaving host joins every group, or when snooping is absent and a popular stream replicates to all ports. I quantify both in the assessment -- what share of VLAN traffic is multicast today, what happens fail-wise when the querier disappears, and what a single unauthenticated host can add. On a flat LAN, availability is a shared resource with no per-tenant accounting, so every attached device is a denial-of-service participant whether it means to be or not.

## Defender telemetry: the switch is screaming into a void

Years of this work taught me one observation that changes the whole defensive picture: L2 attacks are loud to the switch and silent to the SOC. BPDU storms, CAM floods, rogue DHCP, mass IGMP joins -- all produce counters, syslog messages, and SNMP deltas that no central monitoring reads, because access-layer logs go nowhere. Ship them. The syslog facilities to wire into the SIEM, with alerts that should never fire at all in a hardened estate:

| Signal | Syslog / telemetry | Attack class | Expected noise |
|---|---|---|---|
| BPDU received on access port | %SPANTREE-2-BLOCK_BPDUGUARD | rogue root / STP injection | near zero |
| Superior BPDU on uplink | %SPANTREE-2-ROOTGUARD_BLOCK | root election attempt | zero |
| MAC count violation | %PORT_SECURITY-2-PSECURE_VIOLATION | CAM flooding, rogue bridging | low |
| ARP drop by binding table | %SW_DAI-5-DHCP_SNOOPING_DENY | ARP spoofing | low |
| Snooping rate exceeded | %DHCP_SNOOPING-5-RATE_LIMIT_EXCEEDED | rogue DHCP / exhaustion | low |
| Multicast flood threshold | storm-control trap (SNMP linkDown-style trap) | group-join flood | low |

An environment where BPDU Guard fires and nobody notices is an environment with unlimited attacker retries. Pair the syslog pipeline with a quarterly re-validation of port discipline (port-security on, DAI on, BPDU guard on, DTP off, voice VLAN intentional, storm-control set) and with a querier inventory: for every VLAN carrying multicast, someone should be able to name the active querier in one command. Where that question has no answer, the snooping tables are held together by luck.

Segmentation is not a diagram; it is the sum of the enforcement features nobody enabled, plus the traffic classes nobody inventoried. If a laptop on any port can win your root bridge election or subscribe to your video distribution group, your network diagram is fiction with good typography.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
