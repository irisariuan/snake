# How it works

For people who know iptables: everything that Snake puts into the router.

```
LAN client ──► mangle PREROUTING -i br+/wgs+/tun2+ ─► SNAKE
                 WAN/tunnel NAT affinity, then isolated connection policy │ private dst → RETURN
                 SNAKE_P<id> (in policy order):
                   mac / ipset(dnsmasq-learned, ASN+CIDR, WebRTC peers/servers)  ─► SNAKE_M<id>: MARK id<<16, save connmark
                 SNAKE_RTC: NFQUEUE for session clients' new UDP flows
            ─► ip rule  pref 5200+id  fwmark id<<16/0xc0ff0000 → table 1000+id
               table 1000+id: default dev <active tunnel> | unreachable (kill switch) | empty (→ main/WAN)
            ─► nat POSTROUTING SNAKE_NAT: MASQUERADE marked traffic out of tunnels
filter FORWARD SNAKE_FWD: connections open when a rule began to block them (SNK_CUT4/6) → REJECT, then DoT/DoH/QUIC/IPv6 rejects, then accept LAN⇄tunnel
nat PREROUTING SNAKE_DNS: port-53 REDIRECT; TCP 443 → SNAKE_SNI: unclaimed → REDIRECT to the SNI proxy
                 TCP 443 claimed by a policy with sites to intercept → SNAKE_I<id> → SNI proxy, a port per policy
                 TCP 443 of device + address in SNK_<id>_m4/6 (redirect: rule, intercepted) → SNAKE_LED → SNI proxy
                 device + address that a redirect: rule with a port led it to → SNAKE_MOVE → DNAT to that port
filter FORWARD SNAKE_QUIC: QUIC to intercepted names (SNK_QR), unclaimed → REJECT, the device falls back to TCP
raw PREROUTING SNAKE_RAW: new UDP 443 flows (not in SNK_QF) → NFQUEUE → QUIC server name → policy set
raw PREROUTING SNAKE_RDNS: new connections of matchreversedns=1 policies (UDP not in SNK_RF) → NFQUEUE → reverse DNS name → device session
dnsmasq: ipset=/netflix.com/.../SNK_1_d4,SNK_1_d6   server=/netflix.com/9.9.9.9
mangle OUTPUT SNAKE_DNSO: dnsmasq's UDP and TCP answers → NFQUEUE → DNS inspector → SNK_<id>_d4/d6
```

- fwmark bits `0x00ff0000` (configurable, Settings → Advanced). Policy ids use bits 16-18, the
  Broadcom flow-id field that Merlin's VPN Director (`0xf000`) also uses. On Broadcom routers
  every mark bit has a vendor meaning: bits 24-31 (egress port, WAN flag, IPsec, policy routing)
  break routed traffic and are rejected. A short-lived version used `0x3fc00000`; configs with
  it are moved back automatically.
- Connection policy ownership uses `0x3fc00000`, separate from Adaptive QoS classification
  (`0xc03fffff`) and VPN Director (`0xf000`). Only these owned connection bits are changed;
  firmware classification is preserved. Packet routing requires the QoS direction bits clear, so
  QoS categories cannot match VPN rules. After routing, classified VPN packets regain their QoS
  packet mark for egress scheduling; NAT uses isolated connection ownership. Overlapping custom
  connection masks are rejected even when QoS is off, so enabling it later does not invalidate
  the configuration. Other addons must not claim Snake's documented masks, tables or priorities.
- ip rule priorities 4980–5499, routing tables 1000–1354 (probe tables 1301–1310 for the
  firmware clients, 1311–1330 for `wgx1`–`wgx20`, 1331–1350 for `ovx1`–`ovx20` and 1351–1354 for
  `skx1`–`skx4`; the probe rules of the last three use priorities 5401–5444).
- All chains are loaded with `iptables-restore --noflush`, so each table is updated atomically.
  Chains of removed policies are deleted in the same transaction.
- Learned DNS sets are saved to `/jffs/addons/snake/ipsets.save` every 30 minutes and on
  shutdown, so they're warm after a reboot. Domains are also pre-resolved at startup. In a full
  set the oldest addresses make room ([How long addresses stay](RULES.md#how-long-addresses-stay)).

## Connections keep their route

Only new connections are matched against policies. A connection that started on WAN stays on WAN
when its destination later joins a policy set (shared CDN addresses are answered for many
names), because moving it would send its WAN NAT binding into the tunnel and stall it. The next
connection to that address follows the policy. Where a rule starts or ends [by the
clock](RULES.md#rules-by-the-clock), the connections it is about are deleted from conntrack, for the
policy's devices only, so that they start again by the new rules. Failover clears policy connections so they move
to the new tunnel. A connection that went into a tunnel is recognised by its NAT address (the
tunnel's own address), so it stays in the tunnel even if another firmware component rewrites its
conntrack mark. Accelerated packets reported as INVALID or UNTRACKED keep their existing route
too; only NEW connections are evaluated against policy destinations. Existing WAN connections
are recognised by their NAT address before marks are restored: firmware can overwrite a WAN
connection mark with bits that look like a VPN policy, even with Adaptive QoS disabled.

## Scripts of the firmware

| Script | Action |
|---|---|
| `services-start` | mount web page, add watchdog cron, start daemon |
| `services-stop` | stop daemon (saves sets) |
| `firewall-start`, `nat-start` | re-apply rules (directly if the daemon is not up yet) |
| `dnsmasq.postconf` | include `/jffs/addons/snake/dnsmasq.conf` |
| `post-mount` | only with Snake on a USB drive: start the daemon when the drive is there |
| `wgclient-start/stop`, `openvpn-event` | trigger an immediate health check |

The daemon also notices missing hooks (firewall restarted without running the scripts) within 30
s and re-applies.
