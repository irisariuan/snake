# Tunnels

| Kind | Who runs it | How many |
|---|---|---|
| Firmware VPN clients (`wgc1`–`wgc5`, `ovpnc1`–`ovpnc5`) | the router | 5 WireGuard, 5 OpenVPN |
| Saved WireGuard and OpenVPN tunnels (`wgx…`, `ovx…`) | Snake | 20 of each |
| Snakey tunnels (`skx…`) | Snake | 4 |

A policy can mix them.

## Saved tunnels

You save the files that VPN services hand out for their WireGuard or OpenVPN apps.

1. **Exits → Tunnels** → **+ Add WireGuard tunnel** or **+ Add OpenVPN tunnel**.
2. Paste the file (or **Load .conf/.ovpn file…**), give it a name, and **Save & apply**.
3. Add it to a policy's tunnels. It can be mixed with `wgc`/`ovpnc` clients in a failover list.
   On **Save & apply** Snake starts it; it is used once its health check passes, a few seconds
   later.

**A saved tunnel runs only while an enabled policy uses it**, as its main tunnel or as a
failover backup (backups are kept connected so failover is instant and their health is known).
Saved tunnels no enabled policy lists stay stopped. Snake never starts the firmware's own
clients, and stops them only when it [takes them over](#taking-over-the-firmwares-vpn-clients).

Turn on **Always start saved tunnels** (**Exits → Tunnels**, setting `always_start_tunnels`) to
keep every enabled saved tunnel connected, also those no enabled policy uses. Those carry no
traffic and are not health-checked until a policy uses them.

**Disconnect when idle** (a policy's switch, `stop_idle`): once the policy has had no connection
for `idle_stop_after` seconds (Settings, default 300), its saved WireGuard tunnels disconnect.
The interface and the routes stay; the keepalive and the health checks stop, so nothing is sent
and the VPN server sees no client. The first packet makes WireGuard handshake again, so traffic
neither waits for Snake nor leaves via WAN, and within a few seconds Snake resumes the keepalive
and the health checks. A tunnel several policies use disconnects only when all of them have the
switch on and are idle. A connection that stays open counts as a connection, also when it
carries nothing. Saved OpenVPN tunnels and the firmware's clients are not covered: they hold a
session for as long as they run. With a [`matchReverseDNS`](RULES.md#reverse-dns-names) rule, a
connection to an address nobody looked up counts too, because its name is asked for through the
tunnel.

**Restart saved tunnels** (**Exits → Tunnels**; **Restart** on one tunnel; **Restart tunnels**
on **Overview**; `POST /api/tunnels/restart?ids=wgx1,ovx2`) reconnects the running saved
tunnels: WireGuard interfaces are created again and OpenVPN clients are started again.
Connections through them drop for a few seconds. The firmware's own clients are not restarted.

Snake routes the traffic itself: the tunnel gets no routes of its own, and like a firmware
client in VPN Director mode it carries only what Snake's policies send into it. DNS settings in
the files are ignored (each policy chooses its resolver) and their scripts are never run.

### WireGuard files

```ini
[Interface]
PrivateKey = <your private key>
Address = 10.64.1.2/32, fc00:bbbb::2/128
DNS = 10.64.0.1              # ignored: each policy chooses its resolver

[Peer]
PublicKey = <server public key>
Endpoint = jp-tyo.example.net:51820
AllowedIPs = 0.0.0.0/0, ::/0 # keep: it limits what the tunnel accepts
PersistentKeepalive = 25
```

- `PrivateKey`, `Address`, and a `[Peer]` with `PublicKey`, `Endpoint` and `AllowedIPs` are
  required; `ListenPort`, `MTU` (default 1420), `PresharedKey` and `PersistentKeepalive` are
  optional. Keepalive defaults to 25 seconds: a tunnel only counts as healthy after a recent
  handshake, and without keepalives an idle tunnel never handshakes.
- wg-quick's `Table`, `FwMark`, `SaveConfig` and `PreUp`/`PostUp`/`PreDown`/`PostDown` are
  accepted and ignored.
- Snake creates the interface with `ip` and configures it with `wg`. Changing a tunnel's peers
  reconfigures it with `wg syncconf`, which keeps the session when it can.
- A tunnel is not started while another WireGuard interface (a firmware client such as `wgc1`,
  or another saved tunnel) uses the same private key with the same server: the server keeps one
  connection per key, so both would keep dropping. The error names the other interface. The same
  key with different servers is fine.
- While a tunnel has no recent handshake, Snake looks up its `Endpoint` host name again (like
  wireguard-tools' `reresolve-dns`), so a server whose address changed is reached again without
  reconfiguring it.

### OpenVPN files

- A client configuration (`client`, one or more `remote` lines) for a routed (`dev tun`) server.
  Certificates and keys must be inline (`<ca>…</ca>`, `<cert>`, `<key>`, `<tls-auth>`,
  `<tls-crypt>`), as in the files most providers hand out: the router has no copy of separate
  files.
- If the file has `auth-user-pass`, enter the username and password in the fields next to it.
- Snake runs the router's `openvpn` with the provider's options plus its own, which win: the
  interface (`dev ovxN`), `route-nopull` (pushed routes, redirect-gateway and DNS are ignored),
  `script-security 1` (no scripts) and `persist-tun`. Directives for routes, DNS, scripts,
  logging, management and privileges are removed from the file. The client logs to the system
  log as `snake-ovxN`.
- Generated files, including the credentials, live in `/tmp/snake-openvpn` (mode 0600; nothing
  is written to flash) and are removed when the client stops. A client that exits (wrong
  password, server unreachable) is started again at most every 30 seconds; changing its file or
  credentials restarts it at once.

### Where they are kept

- Saved tunnels are kept in `config.json` and `settings.json` (mode 0600); private keys and
  passwords are shown in the web UI, which needs the API token.
- Disabling a saved tunnel, or deleting it, stops it on **Save & apply**. *Emergency disable*
  leaves running tunnels up but sends no traffic into them. Running tunnels stay up across Snake
  restarts and updates. `snake uninstall` stops them all.
- Needs the firmware's WireGuard support (kernel module and `wg`) for WireGuard and its
  `openvpn` for OpenVPN; both are on any model that offers those VPN clients. Also needs the
  default 8-bit `mark_mask`.

## Taking over the firmware's VPN clients

Instead of setting each firmware client to "VPN Director" by hand, Snake can run them itself:
**Exits → Tunnels → Take over the firmware's VPN clients** (or `snake takeover`, which previews;
`snake takeover --yes [wgc1 ovpnc2 ...]` does it). For each client you pick:

1. its configuration is copied into a saved tunnel (`wgc1` becomes the next free `wgx`, `ovpnc1`
   the next free `ovx`, named after the client);
2. every policy that listed the client lists the copy instead;
3. the firmware client is stopped and switched off (`wgc<n>_enable=0`, or removed from the
   OpenVPN clients started at boot), so the VPN server sees one connection, not two.

From then on the firmware's options for that client (redirect mode, VPN Director rules, kill
switch, DNS) have no effect: the tunnel carries only what Snake's policies send into it. The
policies' connections drop for a few seconds while the copies connect. The firmware keeps the
clients' settings, so turning one back on in *VPN → VPN Client* (and removing the copy) undoes
it.

WireGuard clients are read from NVRAM. OpenVPN clients are read from the configuration the
firmware wrote when it last started the client (`/etc/openvpn/client<n>/`), with its certificate
and key files pasted inline; a client that was never started since boot must be started once
first. A client taken over twice is not copied twice.

## Snakey

[Snakey](https://github.com/irisariuan/snakey-protocol) is a family of five tunnel protocols.
Snake runs it by itself, in both directions.

| Protocol | Built on | Good for | Out | In |
|---|---|---|---|---|
| **Mamba** | Noise over UDP, like WireGuard | the fastest to connect | yes | yes, UDP 7443 |
| **Krait** | Mamba, by way of a meeting point | servers without an open port | yes | no |
| **Cobra** | Noise over several TCP connections | networks that block UDP. Faster than Boa | yes | yes, TCP 7443 |
| **Viper** | HTTP/3 (QUIC) over UDP | looking like web traffic | yes | yes, UDP 4443 |
| **Boa** | WebSocket over TLS on TCP | networks that block UDP | yes | yes, TCP 4443 |

Snakey costs far more of the router's processor than WireGuard. Its tunnels are part of Snake,
so they connect again when Snake restarts or updates.

### Out: this router connects to a Snakey server

1. **Exits → Tunnels → + Add Snakey tunnel**, then **Pair with a server (icons)** in its card.
   The server shows five icons (`snakey device pair`, or **Pair a device** on another router).
   Enter them here.
2. **Save & apply**, then add the tunnel to a policy.

Without icons: paste the server's invite (`snakey-invite:…`) and save. The router then shows its
**device code**. The server's owner adds that with `snakey device add`, or under **+ Add
device** on another Snake router.

**Protocol** is **Automatic** by default: it tries what the server offers, in the order of the
table. While the tunnel is not connected, the policy uses its next one. `"congestion": "bbr"` in
the tunnel's configuration turns on BBR for what the router sends. `snake apply` alone does not
start these tunnels: the daemon does.

### In: devices connect to this router

**Devices → Snakey server** lets your devices come home from outside:

1. Switch it on, choose the protocols, and give the router a name that leads to it from outside.
   Without one, its DDNS name is used.
2. **Pair a device (icons)**: the router shows five icons, and you enter them in the Snake App
   or in `snakey setup client`. Or add a device by its device code, and give it the invite.

| Setting | What it does |
|---|---|
| **Devices send** | everything through home, or only traffic for the home network |
| **Home networks** | which of your networks may open connections to these devices. At first only the main one. The devices themselves reach every home network |
| **DNS for devices** | the router (so home names and your policies' rules work), servers you name, or none |
| **UDP offload** | the kernel joins and splits Mamba's packets, about 20% faster. Snakey does without where the kernel cannot |
| **Regenerate the invite** | the old invite stops working, and every device that joined with it must be set up again |

Connected devices get addresses in `10.99.0.0/24` and stand in the device picker as
`snakey: NAME`, so policies can be about them. Adding or removing one leaves the others
connected. Any other change restarts the server for some seconds. Inside the tunnel the server
is IPv4 only.

## Failover

Each tunnel used by an enabled policy is checked every `health_interval` seconds (default 15):

- Interface exists and is up. For WireGuard, the latest handshake is newer than
  `handshake_max_age`. A handshake that is up to a minute older is checked once more with a
  probe, which makes WireGuard handshake again: an idle tunnel can pass the limit just before it
  re-keys, and failing over then would cut every connection. For the firmware's OpenVPN clients,
  `vpn_clientN_state` is 2 (connected); Snake's own (`ovxN`) rely on the probes below.
- TCP connects to `probe_targets` **through the tunnel**. The sockets carry a per-tunnel probe
  fwmark routed by a table with an unreachable fallback, so a dead tunnel can never look healthy
  via WAN. After `probe_failures` consecutive failures, the tunnel is down.
- Exit IP and country are fetched through the tunnel (`geo_url`, default ipinfo.io). This
  happens every `geo_interval` and whenever a tunnel recovers.

If the active tunnel fails, the policy switches immediately to the highest-priority usable one.
With auto fail-back on, it returns to a better tunnel once that tunnel has been healthy for
`failback_hold` seconds.

### Choosing again, and choosing by hand

The Overview page has two ways to step in:

- **Reconsider tunnels** (one policy: **Reconsider**) checks the tunnels now and chooses again
  without the waits that normally keep a policy on a working tunnel (`failback_hold`, the
  auto-switch margin and hold, and auto fail-back being off).
- **Choose tunnel…** puts a policy on one of its own tunnels: for a time you pick, or
  permanently until you press **Back to automatic**. Health checks go on as usual meanwhile.
  When the time is over, the policy chooses anew by its normal order.

A tunnel chosen by hand must still be usable (healthy, right exit country). While it is not, the
policy uses its other tunnels, and returns to the chosen one after it has been healthy for
`failback_hold` seconds. With no usable tunnel at all, the kill switch decides as always. A
choice survives a restart and an update (`overrides.json`); removing the tunnel from the policy
ends it.

The API: `POST /api/reconsider[?policy=ID]`, `PUT /api/policies/ID/tunnel` with
`{"tunnel": "wgc1", "seconds": 3600}` or `"permanent": true` (0 seconds: one `health_interval`),
and `DELETE` on the same path.

### Automatic tunnel selection

By default a policy uses its tunnels in list order (*Tunnel selection: Priority*). It can
instead pick the best usable tunnel by measurement (`selection` in the config):

| Selection | Picks the tunnel with |
|---|---|
| **Priority** (`priority`, default) | the first usable place in the list |
| **Lowest latency** (`latency`) | the lowest probe round trip: the TCP connect time to `probe_targets`, smoothed over recent checks, divided by the share of probes that succeed (30 ms with 50% loss counts as 60 ms) |
| **Fastest download** (`speed`) | the highest measured throughput |
| **Balanced** (`balanced`) | the lowest latency × throughput cost, each relative to the best tunnel (2× the latency for 4× the throughput wins) |

- **Throughput** is measured for the tunnels of `speed` and `balanced` policies only: Snake
  downloads `speed_test_url` (default 5 MB from speed.cloudflare.com, at most 50 MB read)
  through the tunnel every `speed_test_interval` seconds (default 3600) and whenever the tunnel
  becomes healthy, one tunnel at a time. Each test uses that much data, and its result depends
  on what else uses the line at that moment.
- Only usable tunnels count (healthy, right exit country). List order breaks ties and is used
  until the tunnels have been measured; a `speed` policy only picks between speed tested
  tunnels.
- When the active tunnel fails, the policy switches to the best usable one at once.
- A working tunnel is left only for one at least `auto_switch_margin` percent better (default
  20), healthy for `failback_hold` seconds, after the current one has been active for
  `auto_switch_hold` seconds (default 900). Switching moves the policy's traffic to another exit
  IP, which breaks its open connections, so this keeps it from flapping.
- Overview shows each tunnel's average latency, loss and speed, and each candidate's score (1 =
  best). The event log says why a policy switched.

Route changes use `ip route replace` and add-before-delete rule reconciliation, so traffic never
falls through to WAN mid-update. Conntrack entries of the policy are flushed when the
`conntrack` tool exists.
