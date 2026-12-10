# Multicast and LAN attack surface: the data plane enforces what the control plane never authenticated

One third of a VLAN's traffic on demo days: an unencrypted financial market-data multicast that had been flowing for years to every access VLAN that owned a single subscribed receiver. Nobody owned it. Nothing was logged. The trading-data vendor considered it a feature. It was never in the data-flow inventory because it never touched a server, a share, or a login -- it was only ever Ethernet frames, and every control the client owned was built for something with a protocol above layer 4. Layer 2 is the layer everyone assumes and nobody tests, and my thesis after years of internal engagements: enterprise LANs are only as segmented as their switches' data-plane enforcement, and the control-plane protocols that make Ethernet usable -- spanning tree, IGMP snooping, DHCP, ARP -- were designed for cooperative networks. Attackers are not cooperative. Multicast is the part of that surface with the least governance and the least telemetry, which is why it gets top billing here rather than a footnote under spanning tree.

I call the underlying accounting problem cooperative protocol debt: every L2 control protocol assumed all speakers behave, so each one quietly took out a loan against future hostility. STP borrowed "nobody sends superior BPDUs." IGMP borrowed "everyone who joins is entitled." DHCP borrowed "one server per segment." ARP borrowed "replies are honest." The interest on those loans compounds on your access layer, and it is paid in exactly two currencies: interception and flooding. When I score an access layer, I am really measuring how much of that debt has been refinanced with enforcement features -- and the answer is usually "almost none of it."

## Spanning tree as an election any attached host can join

STP exists to prevent loops by electing a root bridge, and classic STP (IEEE 802.1D) and RSTP (802.1w) carry no authentication whatsoever. BPDUs are link-local frames to the reserved multicast address 01:80:c2:00:00:00, never forwarded by compliant switches, and never signed. The root is simply whoever advertises the lowest bridge ID (priority concatenated with MAC), so a laptop sending superior BPDUs with priority 0 wins an election no human voted in. Root bridge control means topology control: traffic re-converges through or around the attacker's host, and interception or selective blackholing becomes a configuration exercise.

The defenses are decades old -- BPDU Guard on access ports, root guard on designated uplinks -- and my assessments keep finding them absent on ports that were "temporary": conference rooms, labs, printer drops, the wireless AP uplink someone installed on a Tuesday. The variant that stings even protected networks is different: a topology change itself is the attack. A repeated TCN flushes CAM entries across the broadcast domain, forcing unicast flooding -- traffic delivered to every port in the VLAN -- which is simultaneously a bandwidth lever and a passive capture opportunity. Even where root protection is deployed, an authenticated host can degrade the LAN toward hub behavior.

## IGMP snooping trusts the report, not the receiver

Multicast is the LAN's least-governed traffic class. IGMP snooping constrains multicast forwarding to ports with interested receivers, but the trust model is the problem: it believes IGMP membership reports, and any host can forge them.

The wire detail matters. An IGMPv2 join is a Membership Report, type field 0x16, sent to the group address itself; an IGMPv3 report is type 0x22 sent to 224.0.0.22, carrying group records that name exactly what the host wants. Nothing in that packet authenticates the sender or authorizes the group. A host on any VLAN with a snooping switch can therefore join an internal IPTV feed, a market-data stream, a video-distribution channel, or multicast routing control traffic -- or flood the snooping table with thousands of joins and exhaust the forwarding entries themselves.

Where snooping is off, or on but with no querier (the switch never issues General Query type 0x11 packets to 224.0.0.1, so membership tables age out and never form), multicast behaves like broadcast and every stream replicates to every port. Multicast forwarding decisions are made per-group, not per-VLAN policy, and per-group policy is almost never written down anywhere in the estate. Who can name the active querier for each VLAN? On most networks, nobody.

## Multicast quietly crosses the VLAN walls you built

This is the finding that surprises clients most, so it gets its own accounting. Unicast segmentation policy is VLAN-shaped: ACLs, firewall zones, and NAC decisions all key on VLAN membership. But multicast routing (PIM, or even simple inter-VLAN snooping querier deployment) deliberately crosses those walls to deliver a feed to receivers in multiple VLANs. On estates I have assessed, joining an internal video-distribution stream from a workstation VLAN worked more often than not, because the multicast boundary followed the routing design, not the security design. The measurement method is boring by design: sample the groups actually flowing, identify which carry sensitive or expensive content, then test whether an unauthenticated host can subscribe.

```
    tcpdump -i eth0 -c 200 -e igmp
    # 16:41:02 eth0 > 224.0.0.22: igmp v3 report, 1 group record(s)
    # 16:41:05 eth0 > 239.10.1.15: igmp v2 report [gaddr 239.10.1.15]
    # any host can send the second packet; nothing verifies entitlement

    tshark -i eth0 -Y "igmp.type == 0x16 || igmp.type == 0x22" \
           -T fields -e ip.src -e igmp.maddr
```

If the stream is unencrypted (most internal IPTV is), the join IS the exfiltration path -- no SMB share, no database credential, no logged file read. A data channel producing no authentication event and no file-access event is invisible to every control built for unicast.

## The operator's decision path

Walk the tree the way I actually walk it on day one of an internal. First fork: sample passively or join actively. Passive sniffing of 224.0.0.22 traffic tells you which groups exist but only for groups currently flowing on your segment -- it misses everything the snooping tables are already pruning away from you, which is precisely the interesting set. The wrong turn is staying passive because it feels safe: you conclude "no multicast on this VLAN" when the truth is "no multicast reaches this VLAN, unauthenticated, yet." The right move is one forged IGMPv2 join to a group observed elsewhere in the estate, then re-sniff. One packet, and the switch either delivers the feed (finding) or stays silent (segmentation working -- also data).

Second fork: after the join succeeds, escalate to volume or stop. The tempting option is a scripted loop over the 239.0.0.0/8 range at 50 joins per second. That is the wrong turn, for two reasons. Snooping tables on access switches commonly hold a few thousand entries; a sweep at that rate can evict legitimate receivers' state and turn your quiet test into an outage with your source MAC on it. And each join is a forge the switch counts: mcast snooping violation logs and storm-control traps are exactly the telemetry a mature SOC ships. One join proves the trust model is broken. Five thousand joins prove you are careless.

Third fork: interception or not. If the stream decodes to anything sensitive -- market data, internal video, telemetry feeds -- capture a bounded sample (seconds, not minutes), hash it into the evidence file, and stop. Sitting on a tapped feed for hours adds detection surface without adding report value.

## The arithmetic of the surface

Numbers make this concrete. A single 8 Mbps IPTV stream captured for one hour is 8,000,000 bits/s * 3600 s / 8 = 3.6 GB per hour -- a quiet exfiltration channel no DLP agent sees because it is not a file transfer. A CAM table flood on a 16K-entry table at 100,000 frames/s fills the table in about 0.16 seconds; at 5,000 spoofed MACs/s it takes a bit over 3 seconds, which is why port-security maximum-MAC counts of 3-5 actually matter. TCN-driven flooding is worse arithmetic: a VLAN with 200 endpoints averaging 2 Mbps of unicast each turns into 400 Mbps replicated to every port the moment flooding starts -- a 200x amplification on the access uplink. And the IGMP exhaustion case: at 50 joins/s, a 4,000-entry table fills in 80 seconds. Every one of these numbers fits inside a coffee break.

## One mitigation set covers the whole L2 abuse stack

The same trust model produces the classic LAN attack set, and they belong together because the mitigations form a single stack: MAC flooding to exhaust CAM tables (port-security with a sane maximum-MAC count); ARP spoofing for on-path interception (Dynamic ARP Inspection fed by DHCP snooping bindings); rogue DHCP (DHCP snooping with trusted-port discipline); VLAN hopping in the DTP-negotiation variant (disable DTP, force access mode) and the double-tagging variant that only works with native-VLAN mismatches. Yersinia wraps most of these into one attacker tool -- STP, DTP, DHCP, CDP, VTP, HSRP modules -- convenient for the tester and inconvenient for the defender, because one misconfigured port class exposes all of it. The hardening block I hand clients is short:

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

## What each technique costs the attacker

Opsec accounting on the LAN is unusual: the switches see everything and the SOC sees almost none of it, so cost is measured in switch-side artifacts, not SIEM alerts. Forged BPDUs are the loudest item -- root-guard or bpduguard-enabled ports log and err-disable, and even unprotected networks show the topology change in `%SPANTREE-5-TOPOCHANGE` syslog plus a convergence blip users notice. CAM flooding is loud in a different way: it burns the table (self-DoS on some platforms) and trips port-security on the first extra MAC. Forged IGMP joins are the quietest technique in the set -- one snooping-table entry, no security log line on most platforms, zero user-visible effect. Rogue DHCP sits in the middle: DHCP snooping rate-limits log it, but unsnooped networks see nothing until address conflicts surface. The loudest step is always the one that changes switch forwarding state visibly; the quietest only adds membership. That asymmetry matters before you sequence a test.

## Availability as an unaccounted shared resource

Interception gets the headlines; disruption and resource abuse are what actually happen on unmanaged LANs. A host that can trigger STP topology changes can degrade a floor of users into flooding and re-convergence cycles without ever "owning" anything, and diagnosis is genuinely hard because every event looks like a legitimate switch recomputation. Multicast adds a bandwidth dimension: video distribution engineered for one receiver per port becomes congestion when a misbehaving host joins every group. I quantify both in the assessment -- what share of VLAN traffic is multicast today, what happens fail-wise when the querier disappears, and what a single unauthenticated host can add. On a flat LAN, availability is a shared resource with no per-tenant accounting.

## Failure modes and how they look from the wire

The join test fails in three recognizable ways. Silent silence: you send the 0x16 report, sniff for two minutes, nothing. The wrong recovery is to assume segmentation and move on -- the right one is to check whether a querier exists at all (`tshark -Y "igmp.type == 0x11"`); with no querier, membership tables never form and joins are meaningless, but multicast may be flooding to every port anyway, which is a *worse* finding. Err-disable surprise: your access port drops and shows `%PORT_SECURITY-2-PSECURE_VIOLATION` or BPDU guard trips because your test rig bridges two NICs and leaks a BPDU. Right recovery: stop, disclose, and log it as a control-confirmation finding -- the guard fired, which is the client's win. And the capture-nothing failure: the join succeeded, the switch forwards, but the stream is encrypted or the source died last quarter. Right recovery: check `show ip mroute` / the snooping table for the group's outgoing interfaces -- a live forwarding entry with no decodable payload still tells you the group exists, who sources it, and at what rate.

## Defender telemetry: the switch is screaming into a void

Years of this work taught me one observation that changes the whole defensive picture: L2 attacks are loud to the switch and silent to the SOC. BPDU storms, CAM floods, rogue DHCP, mass IGMP joins -- all produce counters, syslog messages, and SNMP deltas that no central monitoring reads, because access-layer logs go nowhere. Ship them. The syslog facilities to wire into the SIEM, with alerts that should never fire in a hardened estate:

| Signal | Syslog / telemetry | Attack class | Expected noise |
|---|---|---|---|
| BPDU received on access port | %SPANTREE-2-BLOCK_BPDUGUARD | rogue root / STP injection | near zero |
| Superior BPDU on uplink | %SPANTREE-2-ROOTGUARD_BLOCK | root election attempt | zero |
| MAC count violation | %PORT_SECURITY-2-PSECURE_VIOLATION | CAM flooding, rogue bridging | low |
| ARP drop by binding table | %SW_DAI-5-DHCP_SNOOPING_DENY | ARP spoofing | low |
| Snooping rate exceeded | %DHCP_SNOOPING-5-RATE_LIMIT_EXCEEDED | rogue DHCP / exhaustion | low |
| Multicast flood threshold | storm-control trap (SNMP linkDown-style trap) | group-join flood | low |

An environment where BPDU Guard fires and nobody notices is an environment with unlimited attacker retries. Pair the syslog pipeline with quarterly re-validation of port discipline (port-security on, DAI on, BPDU guard on, DTP off, voice VLAN intentional, storm-control set) and a querier inventory: for every VLAN carrying multicast, someone should be able to name the active querier in one command. Where that question has no answer, the tables are held together by luck.

Segmentation is not a diagram; it is the sum of the enforcement features nobody enabled, plus the traffic classes nobody inventoried. If a laptop on any port can win your root bridge election or subscribe to your video distribution group, your network diagram is fiction with good typography.

## The dialectic: cooperation versus enforcement at layer 2

Every finding in this repo sits on the same debate, and it decides how you spend a network-security budget. One side says the LAN is intrinsically cooperative: the switches are trusted appliances, the hosts are corporate-managed, and the right investment is NAC, 802.1X, and endpoint posture -- keep misbehaving devices off and the cooperative protocols stay cooperative. The other side says attach is not authorization: managed endpoints get compromised, visitors happen, one rogue device wins every election on the segment, so the data plane must enforce what the protocols never authenticated -- BPDU guard, DAI, snooping, storm control -- regardless of who attached. I have watched estates built on the first worldview fall to a visitor laptop with Yersinia and a USB dongle. My synthesis: attachment controls and data-plane enforcement are orthogonal layers, not substitutes, and the failure mode I find most often is an estate that bought the first, documented it heavily, and skipped the second -- whose absence produces no incident ticket until someone joins a market-data group from a printer VLAN. Which of the two layers did your last network refresh actually fund?

## End-to-end trace: one join, from laptop NIC to exfiltrated feed

Trace the life of a single forged IGMP packet and you can count how many unenforced boundaries it crosses. The laptop on port Gi1/0/17 builds an IGMPv2 Membership Report, type 0x16, destination 239.10.1.15 -- a group address learned from watching an uplink, not from this VLAN. The snooping switch parses the report; no authentication check exists, only parsing. It consults whether a querier has been seen on the VLAN (one leaked in from another VLAN via the mrouter port counts), installs the forwarding entry, and sends the report upstream; the multicast router merges the new member into its (*, G) state. Frames from the source -- an IPTV encoder on a server VLAN the laptop's ACLs could never reach over unicast -- begin replicating down Gi1/0/17. What did not happen: no 802.1X re-evaluation, no ACL consultation, no firewall state, no log line, no NetFlow record. The user opens VLC, and a 3.6 GB/hour channel exists between two security zones whose inter-zone policy was signed off at great expense, while every exfiltration counter reads zero. Trace it once and the mitigation priorities rearrange themselves: the cheap control -- snooping with immediate-query and per-port group limits -- sits at the first hop.

## Actor tiers and what each would do with this surface

The tier model keeps the assessment proportionate. Tier one, the opportunistic insider, never sends a crafted frame: they notice the internal training-video stream is reachable and watch content they were not entitled to -- an accident of configuration, but a data-governance finding all the same. Tier two, the curious employee, runs a discovery tool, joins groups visible on the local segment, and stops when nothing interesting appears. Tier three, the competent internal attacker, does what this repo describes: passive uplink observation, a few targeted joins to groups found elsewhere in the estate, bounded capture, clean exit -- zero security events on a default access layer. Tier four, the red team or APT operator, treats the LAN as lateral-movement terrain: multicast crosses VLAN walls that unicast policy defends, and STP or flooding becomes a deliberate availability lever during other operations. Tier five, the external attacker, needs a physical or wireless foothold first -- so these findings land hardest when scope includes building access, visitor networks bridged into corporate VLANs, or supply-chain devices on the same floor. Scoring a level-4 technique against a tier-1 threat model wastes budget; the reverse gets you breached.

## Detection engineering: from switch counters to working alerts

The telemetry exists; the problem is that it arrives at devices nobody pipes anywhere. Build the pipeline concretely. Source: access-layer switches, not core -- that is where BPDU guards, port-security, DAI drops, and snooping rate limits fire. Transport: syslog over TLS, plus SNMP traps for storm-control events. Parse: normalize the mnemonics (`%SPANTREE-2-BLOCK_BPDUGUARD`, `%PORT_SECURITY-2-PSECURE_VIOLATION`, `%SW_DAI-5-DHCP_SNOOPING_DENY`) into event classes with port, MAC, and VLAN as fields -- raw-message matching breaks at the first software upgrade. Detect: three rules carry most of the value. Any BPDU-guard or root-guard trip (expected volume in a hardened estate is zero, so one event is an incident). DAI drop rate per port per five minutes, which catches tooling even when the binding table blocked it. And the multicast-specific rule: delta on snooping-table group count per port -- a workstation going from zero to twenty groups in a minute is running a join sweep, and this is the only signal that fires for the quietest attack in the repo. Tune against a baseline week, because IP telephony legitimately multicasts for paging, then test the chain by injecting on a lab port: an alert path that has never fired on a real BPDU is decoration.

## What I would hunt next

Three continuations, sequenced by yield. First, the querier and group inventory: sample uplinks for PIM and IGMP traffic for an hour, list the groups flowing estate-wide, then from one test port per major VLAN attempt a single join per group and record which walls leak. That groups-by-VLANs matrix with entitlement results is the deliverable that changes how clients think about multicast. Second, the rest of the L2 debt stack: DAI coverage, DHCP snooping trust discipline, native-VLAN consistency, and DTP state are one `show` command away per switch, and a config-diff sweep usually finds the floor where someone's exceptions became the standard. Third, the wireless bridging path: verify with a test client whether the guest SSID is anchored to a dead-end VLAN or whether mDNS, multicast, or a flat trunk connects it to the corporate floor. Each item replaces an assumption -- "multicast is internal-only," "the standard is enforced," "guest is isolated" -- with a measurement. After that, the frontier is operational: scheduled purple-team drills so the access layer is re-proven quarterly instead of rediscovered during the next incident.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
