# Leak protection

A site can leave the tunnel in more ways than its own connection: its name is looked up, its
IPv6 address is used, or the browser hides the name. Each policy has switches against that. A
new policy has all of them on, except blocking QUIC, routing HTTPS by server name and encrypted
DNS to the policy's resolver.

```
 device ──▶ "where is netflix.com?" ──▶ router ──▶ through the tunnel ──▶ DNS server
        ──▶ asks another DNS server ──▶ led to the router
        ──▶ asks in secret (DoH, DoT) ─▶ blocked, so it asks openly
        ──▶ uses IPv6 ────────────────▶ in the tunnel, or refused
```

## The switches

The short names in brackets are used in these documents.

| Switch | What it does |
|---|---|
| **Resolve policy domains through the tunnel** (*Resolve via tunnel*) | `server=/domain/<resolver>` in dnsmasq, and an `ip rule` sends the router's queries to that resolver through the policy's tunnel. CDNs then pick servers near the VPN exit, not near you. The router can talk to the resolver in plain DNS, [encrypted](#encrypted-dns-through-the-tunnel). |
| **Redirect hardcoded DNS (port 53) to the router** (*Hijack DNS*) | Redirects port 53 from scoped clients to the router, so devices with hardcoded DNS (e.g. `8.8.8.8`) are still seen by dnsmasq. |
| **Block DNS-over-HTTPS resolvers** (*Block DoH*) | Rejects TCP/UDP 443 to the dedicated addresses of known DoH resolvers (8.8.8.8, 1.1.1.1, Quad9, AdGuard, NextDNS, ...). When DoH is blocked for the whole LAN (a destination-only policy, or Settings → *Always*), DoH hostnames such as `dns.google` also get NXDOMAIN from dnsmasq, so browsers fall back to normal DNS. Addresses are never learned from DNS answers: names like `dns.google.com` share addresses with ordinary Google sites, and blocking those cut Google downloads. Also answers the Firefox and iCloud Private Relay canary domains with NXDOMAIN (network-wide, Settings → *DoH canary*). All three lists are editable, below. |
| **Block DNS-over-TLS / QUIC (port 853)** (*Block DoT*) | Rejects port 853 (DoT/DoQ), so Android "Private DNS" falls back to normal DNS. |
| **Block QUIC (UDP 443)** (*Block QUIC*) | Rejects UDP 443 (optional). |
| **Route HTTPS by TLS server name (SNI proxy)** (*Route HTTPS by server name*) | HTTPS connections no set matched go through Snake's transparent SNI proxy, which routes them by the name in the TLS ClientHello. Lets devices keep DoH/DoT. [More](#routing-https-by-server-name) |
| IPv6 | *tunnel*: route IPv6 through the tunnel if it has IPv6, else reject IPv6 policy traffic so clients fall back to IPv4. A tunnel "has IPv6" when its interface has an IPv6 address **and** IPv6 works through it: the health check also completes a TLS handshake over IPv6 (a browser-sized hello out, certificates back, so paths that only pass small packets fail too), so an IPv6 address or `::/0` in the config of a provider that carries IPv4 only is detected (Overview shows *IPv6 not working*) and treated as no IPv6. *block*: always reject. *off*: untouched. |
| WebRTC | Keeps calls in the tunnel. [More](WEBRTC.md) |

**Settings → DNS** can override *Block DoT* and *Block DoH* router-wide, each on its own: *Per
policy* (the toggles above), *Always* (blocked for every device on the LAN, whatever the
policies say) or *Never* (allowed everywhere; devices that use it bypass Snake's domain rules).

The lists behind *Block DoH* and the canaries are editable presets in **Settings → DNS**: *DoH
resolver addresses* (IPs or CIDRs, IPv4 and IPv6), *DoH hostnames* and *Canary domains*. Each
starts as Snake's built-in list, grouped by provider. Untick a group, or put `#` in front of a
line, to stop blocking it without losing it; add your own entries on new lines; *Restore
defaults* brings back the built-in list. If an app or service stops working with DoH blocking on
(for example an Apple service that needs iCloud Private Relay), switch off the matching group.
In the config file they are `settings.doh_addresses`, `settings.doh_domains` and
`settings.canary_domains`; a missing list means the preset, an empty one blocks nothing.
`GET /api/presets/doh` returns the presets.

"Scoped clients" means the policy's devices. For destination-only policies it means the whole
LAN, because any device might reach those destinations. "The LAN" includes the clients of the
router's own VPN servers, below.

## VPN server clients

Clients connected to the router's VPN servers are covered like LAN devices. *Settings → Client
interfaces* (`lan_interfaces`) lists the iptables interface patterns Snake treats as clients;
the default is `br+ wgs+ tun2+`:

| Pattern | Clients |
|---|---|
| `br+` | LAN, guest networks, and OpenVPN servers in TAP mode (bridged into br0) |
| `wgs+` | WireGuard server peers (`wgs1`, default subnet 10.6.0.0/24) |
| `tun2+` | OpenVPN servers in TUN mode (`tun21` 10.8.0.0/24, `tun22` 10.16.0.0/24) |

Configurations from before this version that still had the old default (`br+`) are moved to the
new one; a customised value is kept. Remove a pattern to leave those clients alone.

For VPN server clients:

- Destination-only policies, leak protection, DNS inspection and the SNI proxy apply to them
  like to any LAN device.
- They have no MAC address at the router, so device-scoped policies select them by **IP address
  or subnet**: `10.6.0.2` for one WireGuard peer, `10.8.0.0/24` for every client of an OpenVPN
  server. The device picker lists WireGuard peers and OpenVPN client subnets from the router's
  settings. An address only matches its own family: add a peer's IPv6 address too if it has one,
  or its IPv6 traffic is not matched (set the policy's IPv6 to *block* to make it fall back to
  IPv4).
- DNS hijacking DNATs their port-53 traffic to the router's LAN address (dnsmasq may not listen
  on the VPN server's own address). IPv6 DNS of VPN clients is not hijacked.
- The VPN server must let its clients reach the Internet (*Client access: LAN + Internet* /
  *Internet only*), or the firmware drops their traffic before it can be routed into a tunnel.
- With *Internet only*, the firmware lets an OpenVPN server's clients reach nothing on the
  router itself except the DNS servers it advertises. What Snake redirects to the router for
  them (hijacked DNS, HTTPS on its way to the SNI proxy) is accepted by Snake's own `SNAKE_IN`
  chain in `filter INPUT`, as redirected connections only: the router's ports stay closed to
  those clients otherwise.
- A VPN provider can hand a tunnel the same private range the router's VPN server uses
  (10.8.0.0/24 is the customary OpenVPN default on both sides). The router then has two routes
  for that range and sends the replies for the VPN server's clients into the tunnel: those
  clients get no Internet at all, while LAN devices and the other VPN server keep working. Snake
  cannot renumber either side; it shows a warning on the Overview page and in `snake status`
  naming the two interfaces. Change the VPN server's subnet (*VPN → VPN Server*), for example to
  10.9.0.0.

## Encrypted DNS through the tunnel

With *Resolve via tunnel* on, pick how the router talks to the policy's resolver:

| Protocol | What goes through the tunnel |
|---|---|
| Plain DNS (default) | UDP/TCP 53. The tunnel encrypts it on your ISP link; the resolver's network sees it in clear. |
| DNS over TLS | TLS to `<resolver>:853` (RFC 7858). |
| DNS over HTTPS | HTTPS POST to `https://<name><path>` at `<resolver>:443` (RFC 8484). |

Plain DNS stays in the router's dnsmasq, which binds its upstream queries to the selected tunnel
interface. Snake does not start a plain-DNS listener.

For DoT and DoH the daemon runs a small forwarder per policy on loopback.
`dns_forward_port + policy id` is a preferred port; mDNS port 5353 and occupied UDP/TCP ports
are skipped automatically. Overview shows the actual listener. Only successfully bound endpoints
are published to dnsmasq. If a listener cannot start, its policy domains are handled locally
without forwarding; other policies continue to work.

The forwarder dials the resolver **by IP**, with a socket mark selecting the policy's active
tunnel, so no bootstrap lookup is needed. Multiple policies may use the same resolver IP through
different tunnels; ordinary router DNS traffic to that resolver is not diverted. The certificate
is checked against *Certificate name*, which is filled in for well-known resolvers (Quad9,
Cloudflare, Google, AdGuard, OpenDNS, Mullvad). Connections are reused, and the Overview page
shows queries, latency and errors per policy.

If the resolver can't be reached, lookups for those domains fail with SERVFAIL. They never fall
back to plain DNS. While the daemon is stopped, those domains don't resolve (the watchdog
restarts it within a minute; *Emergency disable* removes the dnsmasq lines). Other domains keep
using the router's normal DNS settings.

## Routing HTTPS by server name

Domain rules normally work by watching the router's DNS answers. A device using DNS over HTTPS
or DNS over TLS hides its lookups, which is why the policies block DoH and DoT by default. With
*Route HTTPS by server name* on, the policy's domains are also recognised in the connections
themselves, so DoH/DoT can stay allowed (Settings → DNS → *Never*, or the policy toggles off).

### How it works

- New TCP 443 connections from the policy's devices (the whole LAN for a destination-only
  policy) that **no policy claimed** (not in a set, not a routed device) are REDIRECTed to a
  proxy in the daemon (`sni_proxy_port`, default 5340). Connections the kernel already routes
  never touch it.
- The proxy reads the TLS ClientHello, which carries the server name (SNI) in clear text, and
  matches it against the domain rules (wildcards, regexes, keywords, exclusions, `drop:`).
  Nothing is decrypted: the bytes are relayed unchanged and the client verifies the real
  certificate.
- It dials the original destination itself. On a match the socket carries the policy's fwmark,
  so the policy's routing table applies: the active tunnel, the kill switch, or WAN when the
  policy has neither. Anything else is dialled without a mark and leaves via WAN as before. A
  `drop:` match resets the connection.
- A matched destination is added to the policy's domain set (as a DNS answer would be), so later
  connections to it take the fast kernel path, and a WebRTC session window is opened for the
  client.
- **QUIC (HTTP/3)** is routed by server name too, without a proxy. Its first packets (Initial
  packets) are encrypted with keys anyone can derive from the packet itself (RFC 9001), so Snake
  decrypts them and reads the ClientHello inside, as for TCP:
  - The first UDP 443 packets of new flows from the policy's devices are queued to the daemon
    from the `raw` table (NFQUEUE, before connection tracking). Browsers split a ClientHello
    with post-quantum key shares over two or three packets; they are held until it is complete,
    usually microseconds later.
  - On a match the destination is added to the policy's set (or a session starts) **before** the
    packets are released, so the policy's own rules route the connection from its first packet
    and policy order is kept. `drop:` matches are released into the drop set, so the router
    rejects them and the browser falls back to TCP at once. ECH modes apply as for TCP (*Drop*
    drops the packets; *Route* marks the connection without learning the CDN address).
  - Unmatched QUIC, and UDP 443 traffic that is not a readable QUIC Initial (other protocols,
    unknown QUIC versions), goes on unchanged, via WAN unless a policy claims it, like non-TLS
    TCP.
  - Flows that had a reply are remembered in `SNK_QF4/6` (client address and port, server
    address; 2 minutes), so their packets skip the queue: each connection costs the daemon a few
    packets, not its whole transfer.
  - QUIC v1, v2 and draft-29 are read. It works on IPv6 even without `ip6tables` NAT, since
    nothing is redirected.
  - Needs NFQUEUE, the `raw` table and the `hash:ip,port,ip` ipset type (see the Overview page).
    Without them, unclaimed QUIC is **rejected** for those devices instead, so browsers fall
    back to TCP, which is sniffed.

### What it costs, and where it stops

- **Router CPU.** Every unclaimed HTTPS connection of those devices is terminated on the router
  and relayed (with `splice`, so data stays in the kernel). Expect lower throughput than the
  kernel path and no hardware acceleration for those connections; for a destination-only policy
  that is most of the LAN's HTTPS. Prefer device-scoped policies.
- **Encrypted Client Hello (ECH)** encrypts the real server name behind a public one (e.g.
  `cloudflare-ech.com` for every ECH site on Cloudflare). Each policy chooses what happens to
  its devices' ECH connections (*Encrypted Client Hello* in the policy editor, `ech` in the
  config):

  | Mode | What happens |
  |---|---|
  | **Relay** (`relay`, default) | Routed by the **public name** like any other connection: add it to the policy (`cloudflare-ech.com`) to send them through its tunnel, which then carries all ECH traffic to that CDN, or leave it out and they go on to the next policy (via WAN if none takes them). `drop:` rules for the public name apply. Once the destination is learned, other connections to that CDN address follow it too. |
  | **Drop** (`drop`) | **Reset**, so a hidden name cannot get past the policy's `drop:` rules. Browsers using DoH do not retry without ECH, so sites behind ECH-enabled CDNs (much of Cloudflare) stop loading on those devices. ECH adds no risk to the router or the network: only choose this if you rely on `drop:` rules for blocking. Later policies do not get the connection. |
  | **Route** (`route`) | **All through the tunnel**, whatever the public name, so sites hidden behind ECH cannot get around the policy. Also catches ECH sites you did not add. Rules for the public name (`drop:` rules included) still apply first, and later policies do not get the connection. The shared CDN address is not learned, so connections to it without ECH are still matched by their own name. |
  | **Passthrough** (`passthrough`) | **Left alone**: relayed via WAN untouched. The policy does not route them by the public name and its `drop:` rules do not apply to them. Later policies do not get the connection either. |

  When several policies cover a device, they are tried **in policy order** and the first that
  takes the connection decides. Drop, Route and Passthrough take every ECH connection (Route
  after checking its own rules); Relay takes it only when its rules match the public name, and
  otherwise passes it on to the next policy. With no taker, it goes via WAN. So a Drop policy
  only resets ECH connections that no earlier policy took: put it first if its `drop:` rules
  must not be bypassed. The Overview page counts ECH connections, and how many were dropped,
  routed or passed through.

  Chrome and Firefox also send a **made-up ECH extension** to every site they have no ECH
  configuration for (RFC 9849, section 6.2), and nothing in the packet tells it from a real one.
  Such a connection names its site openly and is matched like one without ECH. To find out, the
  proxy asks the site: it opens a connection of its own with a made-up extension for the same
  name. A site that does ECH must answer with its current configurations; only if one of them
  has this very name as its public name may the connection hide another. The site is asked only
  when the answer matters (Drop, Route, Passthrough, or the interception experiment), through a
  policy that takes the connection, and its answer is kept for an hour per name and address. The
  question shows the site's name on the network, as the device's own connection does. Where the
  router would intercept the connection and hide the name on its own one, the question hides it
  too: the site's ECH configuration is looked up first and used for it. The first connection to
  a site waits for it: one more TLS handshake, 5 seconds at most. QUIC does not ask: where the
  answer matters and is not known, it is dropped, so the device goes on over TCP (*Route* keeps
  it in the tunnel). A site that gives no valid answer is asked again after a minute. Until then
  Drop refuses the connection and Route sends it through the tunnel, while Passthrough follows
  the rules for the name, if there are any; a `drop:` rule for it always applies. The counter in
  the Overview page includes made-up ECH.

  Older configs convert by themselves: `refuse_ech: true` becomes Drop, anything else Relay
  (`refuse_ech` is kept in step for older versions).

- **Only TLS on port 443.** Other ports, plain HTTP, and non-TLS protocols on 443 (sent via WAN
  after 5 seconds of silence) are not routed by name.
- **IPv6 through an IPv4-only tunnel.** A device connecting over IPv6 has its connection to the
  proxy open before the proxy knows where it belongs, so it can no longer fall back to IPv4 by
  itself. When the policy's tunnel cannot carry IPv6 (or its IPv6 turns out not to answer), the
  proxy resolves the server name through the policy's DNS and connects over IPv4 instead.
- **IPv6** HTTPS over TCP is sniffed only when `ip6tables` has NAT. Without it, IPv6 HTTPS of
  devices using encrypted DNS bypasses the domain rules (the leak audit says so); IPv6 QUIC is
  still read.
- **Daemon down.** The redirect is removed when the daemon stops normally. It also depends on a
  heartbeat: the daemon refreshes the `SNK_UP4/6` sets every few seconds, and HTTPS is
  redirected only while they are filled. If the daemon dies (a crash, the kernel's out-of-memory
  killer), HTTPS from those devices is refused for at most 15 seconds, then goes on without the
  proxy (routed only by the sets) until the watchdog restarts the daemon, within a minute. What
  the daemon printed as it died is kept in `/tmp/snake-crash.log.1` and logged at the next
  start. The QUIC queue is fail-open too: while the daemon is down, QUIC goes on unread.
