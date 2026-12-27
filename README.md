# Snake for the router

Snake decides on your **Asuswrt-Merlin** router which way each connection goes: through a VPN,
or directly. You say it once in a **policy**, such as "Netflix goes through the US tunnel" or
"the TV goes through the UK", and it counts for every device at home.

```
 phone ─┐                        ┌── "netflix.com" ─────▶ US tunnel ──▶ internet
 TV ────┼──▶ router with Snake ──┼── "the TV" ──────────▶ UK tunnel ──▶ internet
 laptop ┘                        └── everything else ───▶ directly ───▶ internet
```

| | What you get |
|---|---|
| **Rules** | Sites, wildcards, networks (AS numbers), addresses, devices. They count from the first connection, because Snake reads each DNS answer before the device does |
| **Tunnels** | WireGuard, OpenVPN and Snakey. A policy moves to its next tunnel when one fails, or takes the fastest |
| **Protection** | A kill switch for each policy, and protection against leaks by DNS, IPv6 and WebRTC |
| **Looking inside** | HTTPS interception for sites you choose: watch, block, change |
| **A web page** | In the router's own menu, in five languages. There is a command line too |

The [Snake Apps](https://github.com/irisariuan/snake-app) for Mac, Windows, Android and iPhone
work alone, or together with this router.

## Start

You need a router with Asuswrt-Merlin 386 or newer, and a VPN: a file from a VPN service or the
VPN clients you have set up already.

```sh
scp snake-arm64 admin@router:/tmp/snake      # from the latest release
ssh admin@router 'chmod +x /tmp/snake && /tmp/snake install'
```

Write your own login and router address. [docs/INSTALL.md](docs/INSTALL.md) has every step, and
leads to a first policy.

## Documents

**For everybody**

| I want to | Read |
|---|---|
| Install, update or remove Snake | [docs/INSTALL.md](docs/INSTALL.md) |
| Make policies, and share exits | [docs/POLICIES.md](docs/POLICIES.md) |
| Write rules | [docs/RULES.md](docs/RULES.md) |
| Add tunnels, and choose among them | [docs/TUNNELS.md](docs/TUNNELS.md) |
| Stop leaks: DNS, IPv6, encrypted DNS | [docs/LEAK-PROTECTION.md](docs/LEAK-PROTECTION.md) |
| Keep calls (WebRTC) in the tunnel | [docs/WEBRTC.md](docs/WEBRTC.md) |
| Look into HTTPS connections, block or change parts | [docs/HTTPS.md](docs/HTTPS.md) |
| Do that on a second machine | [docs/HELPER.md](docs/HELPER.md) |
| Decide with a script of my own | [docs/EXTENSIONS.md](docs/EXTENSIONS.md) |
| Use the Snake Apps with this router | [docs/APPS.md](docs/APPS.md) |
| Try unfinished features | [docs/EXPERIMENTS.md](docs/EXPERIMENTS.md) |

**For experts and developers**

| I want to | Read |
|---|---|
| Use the command line, the API or the settings file | [docs/COMMAND.md](docs/COMMAND.md) |
| Know what Snake changes in the router | [docs/HOW-IT-WORKS.md](docs/HOW-IT-WORKS.md) |
| Build, test and release | [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) |
| Translate the web page | [web/i18n/README.md](web/i18n/README.md) |

## Which version these documents describe

There are two lines: **releases** (now 2.2) and **test builds** of the next one (now 2.3.0).
What only the test builds have is marked with "test builds of 2.3.0 only".

The page looks different in the two. These documents use the names of 2.3.0:

| In 2.3.0 | In 2.2 |
|---|---|
| Overview | Status |
| Activity → Live viewer | Interception → Live viewer |
| Activity → Learnings, Diagnostics | Learnings, Diagnostics |
| Exits → Tunnels | Tunnels |
| Library → Rule lists, Extensions | Rule lists, Extensions |
| Devices → Devices & groups | Devices & groups |
| Devices → Snakey server | Tunnels |
| Devices → Snake Apps | Policies |
| Settings → Import | Import |
| Settings → Interception | Interception |

## What Snake connects to

| Where | Why | Turn it off |
|---|---|---|
| Your VPN servers and DNS servers | the tunnels | |
| `1.1.1.1`, `8.8.8.8`, `9.9.9.9` (port 443) | to check each tunnel, through that tunnel | another list in `probe_targets` |
| `2606:4700:4700::1111`, `2001:4860:4860::8888`, `2620:fe::fe` | to check IPv6 in each tunnel, through that tunnel | |
| `ipinfo.io` | the address and country of each tunnel, through that tunnel | another address in `geo_url` |
| `speed.cloudflare.com` | speed tests, only for policies that choose by speed or "balanced" | choose by order or latency |
| `stat.ripe.net` | the addresses of a network, for `asn:` rules | no such rules |
| `api.github.com`, `github.com` | new versions | |
| `ntfy.sh` | to hear of a new version at once | **Release notices**: `off` |
| The addresses you enter for rule lists, MITM lists and extensions | to load them | remove them |
| `api.ipify.org`, STUN servers of Google and Cloudflare | asked by your browser, when you start its leak test | do not start it |

Snake has no server of its own and sends no statistics.

## Good to know

- Streaming services block many VPN addresses. Snake controls the way. Whether the service
  accepts your VPN is between the two.
- A device that hides its DNS lookups hides the sites from Snake. See [encrypted
  DNS](docs/LEAK-PROTECTION.md).
- For a TV app that will not follow, send the whole TV through the tunnel.

Snake was inspired by Ranger802004's [Domain VPN
Routing](https://github.com/Ranger802004/asusmerlin/tree/main/domain_vpn_routing) and can [take
over its policies](docs/INSTALL.md#coming-from-domain-vpn-routing).
