# Command line, web page and settings file

## Commands

Log in to the router over SSH. `snake` without anything lists all commands.

**Without Entware on the router, write the full path:** `/jffs/addons/snake/snake status`.

**See and test**

| Command | What it does |
|---|---|
| `snake status` | tunnels, policies, active routes |
| `snake policy list` | the policies |
| `snake test www.netflix.com` | which policy and tunnel take a site, and whether its addresses are known |
| `snake lookup NAME [type] [router\|wan\|TUNNEL] [resolver]` | a DNS lookup by a way of your choice, and the way it took |
| `snake version` | the version |

**Start and stop**

| Command | What it does |
|---|---|
| `snake start`, `snake stop`, `snake restart` | the daemon. `stop --flush` takes the rules out too |
| `snake disable`, `snake enable` | [everything off at once](INSTALL.md#turn-everything-off-at-once), and on again |
| `snake reload` | reads the settings file again |
| `snake apply` | puts all rules in again. `--dry-run` only shows the commands |
| `snake webui-mount` | puts the page into the router's menu again |

**Install and update**

| Command | What it does |
|---|---|
| `snake install`, `snake uninstall [--purge]` | [install, remove](INSTALL.md) |
| `snake update [--check]`, `snake rollback` | [newer, older](INSTALL.md#update) |
| `snake drive`, `snake drive move NAME\|internal` | [Snake on a USB drive](INSTALL.md#put-snake-on-a-usb-drive) (test builds of 2.3.0 only) |

**Settings**

| Command | What it does |
|---|---|
| `snake rules …` | rule lists |
| `snake learn …` | learned addresses |
| `snake takeover [--yes] [client …]`. Without `--yes` it only shows what it would do | [the firmware's VPN clients become saved tunnels](TUNNELS.md#taking-over-the-firmwares-vpn-clients) |
| `snake import-dvr [--yes]`. Without `--yes` it only shows what it would do | [policies of Domain VPN Routing](INSTALL.md#coming-from-domain-vpn-routing) |
| `snake token [--rotate]` | the token of the API and the full page. After `--rotate`, restart Snake |
| `snake helper …` | [on another machine](HELPER.md) |

The commands for rule lists are in [Rules](RULES.md#rule-files-and-rule-lists), those for
learned addresses in [Learnings](WEBRTC.md#on-the-command-line).

## The web page

| Place | What is there |
|---|---|
| Overview | whether the tunnels work, what each policy does now, events |
| Activity | live viewer, learnings, diagnostics |
| Policies | what is caught, and where it goes |
| Exits | the exits that policies share, the tunnels |
| Library | rule lists, extensions |
| Devices | devices and groups, Snake Apps, Snakey server |
| Settings | general, DNS, updates, experiments, import, interception |

These are the places in the test builds of 2.3.0. [Their names in
2.2](../README.md#which-version-these-documents-describe). The address of a page can be saved,
such as `#settings/dns`.

The Addons page is served by the router (behind its login). It talks to the daemon's API on
`http://<lan-ip>:8444`, or `https://...:8445` using the router's certificate when the WebUI is
on HTTPS. The API needs a bearer token that only the logged-in Addons page can read (it lives in
`custom_settings.txt`). It listens on the LAN address only. The CLI uses a root-only unix
socket.

The Addons page is a narrow (760 px) column inside the firmware's layout. **Open full page ↗**
at the top opens the same UI on the daemon's own page (`http://<lan-ip>:8444/`, or
`https://...:8445/`), with room for every control. It hands over the token in the URL fragment,
which is not sent to the server; the page stores it in the browser and removes it from the
address. The Addons page holds a copy of the UI: Snake rewrites it on install, at boot and after
every update or rollback (`snake webui-mount` does it by hand).

### Diagnostics

- **Test a domain**: which policy matches, resolved addresses, and whether each one is in a set.
- **DNS lookup**: any record type (A, AAAA, MX, TXT, PTR for an IP, ...) from the router's
  dnsmasq, straight out the WAN (to the router's own WAN DNS setting, DNS-over-TLS included,
  unless you name a resolver), or through a tunnel to a resolver of your choice, with the time
  it took and the route the query took: the policy that resolves the name through its tunnel,
  the interface, gateway and routing table, and the tunnel's exit address. **Compare all paths**
  runs the lookup over every path at once. CLI:
  `snake lookup <name> [type] [router|wan|<tunnel>] [resolver]`.
- **Router-side leak audit**: per-policy checklist of what is and isn't protected.
- **Browser leak test**: HTTP exit IP and WebRTC (STUN) public IPs of the device you're browsing
  from, labelled as WAN / tunnel.
- Daemon logs and the generated firewall rules. Learned addresses are in the Learnings page.

### The API

The page uses the same API that scripts can use. `snake token` prints the token:

```sh
curl -H "Authorization: Bearer $TOKEN" http://192.168.50.1:8444/api/status
```

The paths are in `internal/api`. They can change with each version.

## The settings file

`/jffs/addons/snake/config.json` is edited by the UI. You can also edit it by hand and run
`snake reload`. See `testdata/config.json` for an example. If you write interception commands
with quotation marks there, put `"quoted_sites": true` next to them under `mitm`. Without it,
Snake takes the lines for ones saved by an older version and reads the marks as part of the
text.

If you write `*` or `**` in such lines, or in a policy's `mitm`, put `"named_stars": true` there
too. Without it, Snake takes a lone `*` for one saved by an older version, which meant every
website, and writes it as `**`.

The daemon writes the same settings a second time to `settings.json` beside it, in the format of
the Snake Apps. It is there to find out that all settings can be kept in the new format, and is
read only with the experiment `settings`. Do not edit it; you may delete it. It holds your
tunnels' keys, as `config.json` does, and is left out when it would be larger than 256 KB.

The router's page also reads and saves the settings in that format (`/api/settings`).
`/api/config` still has them as in `config.json`.
