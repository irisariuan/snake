# snake

Split tunnelling for **Asuswrt-Merlin** routers, written in Go, with a web UI
in the router's *Addons* menu.

Pick what goes through which VPN client by domain rule (plain domains,
wildcards, regexes, keywords, exclusions, CNAME chains), ASN, CIDR or device. Each
policy has failover between tunnels, a per-policy kill switch, and leak
protection that covers DNS, DoH/DoT, IPv6 and WebRTC. The main use case is
streaming services (Netflix, Disney+, ...) that must exit in a specific country
while everything else stays on your normal connection.

Inspired by and able to import from Ranger802004's
[Domain VPN Routing](https://github.com/Ranger802004/asusmerlin/tree/main/domain_vpn_routing).

## What it does differently from Domain VPN Routing

| | Domain VPN Routing | snake |
|---|---|---|
| Domain → IP | `nslookup` polling on cron / AdGuardHome log | **in real time**: every DNS answer is matched before the client receives it |
| Domain rules | domain list | suffix, exact, subdomains-only, `*`/`**`/`?` wildcards, `~keyword`, `/regex/`, `!exclusions`, `drop:` blocking, CNAME-chain matching |
| Tunnels per policy | one | **ordered list with failover / fail-back, or automatic choice by latency / speed** |
| Health | – | interface + WireGuard handshake / OpenVPN state, TCP probes *through* the tunnel, **exit-country check** |
| Tunnel down | traffic goes via WAN | **kill switch** (per policy) or WAN, your choice |
| Device scoping | – | whole device, or device + destinations, groups of devices |
| DNS leaks | – | policy domains resolved **through the tunnel**, port-53 hijack, DoH/DoT/QUIC blocking, DoH canaries, or **routing HTTPS by TLS server name** so DoH/DoT can stay on |
| IPv6 | separate ipsets | routed via tunnel if it has IPv6, otherwise **blocked** for policy traffic |
| WebRTC | – | **session-affinity tracking** (see below) |
| Rule files | – | `.rules` files: import (file/URL, AdGuard/hosts/dnsmasq converted), export, reusable **rule lists**, built-in highlighting editor |
| UI | SSH menu | Merlin Addons page + CLI |

## Requirements

* Asuswrt-Merlin 386.x or newer (Addons API, `ipset`, `dnsmasq` with ipset support)
* One or more VPN clients configured in *VPN → VPN Client* (WireGuard `wgc1-5`
  and/or OpenVPN `ovpnc1-5`; mixing types in one failover list is fine), and/or
  saved WireGuard and OpenVPN configurations that snake runs itself
  ([below](#more-than-ten-vpns-saved-tunnels))
* JFFS custom scripts (the installer turns them on)

In each VPN client you want snake to use, set **"Redirect Internet traffic
through tunnel" to "VPN Director"** and add *no* VPN Director rules. The tunnel
stays up but carries nothing until snake routes traffic into it.

## Install

Download `snake-arm64` (64-bit HND models) or `snake-armv7` (32-bit) from the
[latest release](https://github.com/irisariuan/snake/releases/latest), or
build it yourself:

```sh
make arm64          # 64-bit HND models (RT-AX86U/AX88U/GT-AX6000/BE series)
make armv7          # 32-bit userspace models
scp dist/snake-arm64 admin@router:/tmp/snake
ssh admin@router '/tmp/snake install'
```

`install` copies the binary to `/jffs/addons/snake/snake`, adds hook lines to
`/jffs/scripts/*`, installs the web page and a cron watchdog, then starts the
daemon. Open the router WebUI → **Addons → snake**. If no other addon has
created an Addons menu, the page is under **Tools → snake**.

### Updates and rollback

**Settings → Updates** in the web UI shows the running version and the latest
[GitHub release](https://github.com/irisariuan/snake/releases), with
**Install**, **Roll back** and **Install another version…** buttons. Over
SSH: `snake update [--check]`, `snake update --list`,
`snake update --version <version>` and `snake rollback`.

* The daemon checks for a new release a few minutes after it starts and then
  twice a day. Turn on **Install updates automatically** to install new
  releases without asking.
* The daemon also learns of a release right away: the release workflow
  announces it on an [ntfy](https://ntfy.sh) topic, and the daemon keeps one
  outbound connection to that topic (**Release notices**, shown as
  *listening* when it is up). A notice only starts the normal check below;
  nothing in it is used, so a false one costs one extra check (at most one
  every 10 minutes). If the connection drops the daemon reconnects by itself,
  and the twice-daily check continues either way. The topic is on the public
  ntfy.sh service, which sees the router's address like any site it connects
  to. Set **Release notices** to another ntfy topic URL (for a fork or your
  own ntfy server), or to `off` for no connection.
* An update downloads the binary for this router's CPU, verifies it against
  the release's `SHA256SUMS`, and checks that it runs before replacing
  anything. The old binary is kept as `/jffs/addons/snake/snake.prev`.
* After an update or rollback the daemon restarts. If the new version does not
  start and answer within a minute, snake rolls back by itself and logs it to
  syslog.
* **Roll back** swaps the current and previous binaries, so rolling back twice
  returns you to where you started. Your configuration is not changed.
* **Install another version…** lists every published release (newest
  first, with the running version and the rollback copy marked) and installs
  the one you pick, older or newer: for going back further than the one
  version **Roll back** keeps. It is verified and checked like an update, the
  running version becomes the rollback copy, and if the chosen version does
  not start snake rolls back by itself. Over SSH: `snake update --list` and
  `snake update --version v1.2.3`.
* **Upload a file…** installs a release that you downloaded on another
  device, for when the router cannot get it from GitHub: take `snake-arm64`
  (or `snake-armv7`) and `SHA256SUMS` from the releases page and choose both.
  The router refuses a file that is not a Snake release for its CPU, and
  compares the file's checksum with the one GitHub publishes for that version
  before anything in the file runs. A file that differs, or a version that
  was never published, is refused. If GitHub cannot be asked, the file must
  match the `SHA256SUMS` you chose. That shows that it is not damaged, not
  that it is genuine, so the page warns and asks again. From there it goes on
  like any update, with the running version kept for **Roll back**. Releases
  older than this feature cannot be uploaded.
* An older version ignores settings it does not know, and refuses a
  configuration that uses features it lacks (it then fails to start and
  snake rolls back). Going back to an older version, with either button,
  turns **Install updates automatically** off; otherwise the next check
  would install the latest release again.
* Development builds (not a release tag) are never auto-updated. You can still
  install the latest release by hand.
* To use releases from a fork, change **Release repository**.

### Snake on a USB drive

Snake can live on a USB drive in the router's USB port instead of the router's
own storage: **Settings → General → Where Snake is stored → Move here**, or
over SSH `snake drive` (lists the drives), `snake drive move SSD` and
`snake drive move internal` (back). The program, settings, keys, learned
addresses and the version kept for **Roll back** all move.

```
router's flash (well under 1 MB)      USB drive, folder .__snake.txt
  snake     small start script          snake, snake.prev   programs
  guard/    kill switch rules           config.json, keys, learned data, …
  drive     which drive it is
```

* The router mounts USB drives only after its other services have started. Until
  then, and for as long as the drive is missing, the start script applies the
  kill switch by itself: **policies with a kill switch are blocked; the other
  policies use the normal connection**. Snake takes over once the drive is
  there.
* What is blocked without the drive: whole-device policies, address ranges, AS
  numbers and sites, by name and by the addresses known at the last save.
  Not covered: sites that match only by a wildcard inside the name, a regular
  expression or an extension, at addresses that Snake has not seen before.
* The drive must be formatted as ext4, ext3 or ext2. On FAT, exFAT and NTFS
  the router gives everybody access to all files, so the keys would be open.
* Snake runs from a copy in memory (about 25 MB). If the drive is pulled out,
  Snake goes on, but changes cannot be saved until it is back. It is found
  again under any name.
* **The settings are only on the drive.** If it breaks, they are lost. Whoever
  has the drive can read them. The folder has a name that the router hides
  from guests in network shares, but people with a login of their own for the
  whole drive can read and change it: give such logins only to people who may
  control the router.
* If the drive is lost, copy a downloaded Snake to the router as for a new
  installation and run `/tmp/snake install --internal`. It starts with new
  settings.
* Versions from before this feature do not find their settings on a drive. The
  buttons for updating and rolling back refuse them; do not run the `install`
  command of such a version either, but move Snake back first.

Uninstall with `snake uninstall`. This removes rules, routes, sets, hooks and
the page; add `--purge` to delete the config too.

## Experimental builds and experiments

TLS interception (below) was developed as an experiment and is part of
releases since 2.0.0. It is off until you turn it on in Settings →
Experiments or under Settings → Interception, and a release behaves as before
without it.

`compare`, `decide`, `manage` and `settings` (below) are part of releases
since 2.2.0. They too are off until you turn them on in Settings →
Experiments, and few routers have run them.

Unfinished features are developed on the `experiment` branch. Every push
there is published as an experimental build, `v<version>-exp.<n>` (for
example `v2.0.0-exp.1`), as a GitHub pre-release. `<version>` is the
release the experiments are heading for, from the file
`.experiment-version`.

- **A release never installs an experimental build by itself.** The
  update check of a release asks GitHub for the "latest release", which
  GitHub defines as the most recent release that is neither a pre-release
  nor a draft, and experimental builds are not announced on the release
  notice topic.
- To try one, open Settings → Updates → "Install another version" and pick
  it from the group "Experimental builds" (or `snake update --version
  v2.0.0-exp.1`). The running version is kept for "Roll back".
- A router that runs an experimental build follows newer experimental
  builds with its normal update check (when "Install updates
  automatically" is on). When the release those builds were heading for
  is out (`v2.0.0` after `v2.0.0-exp.N`), it is newer than all of them,
  and the router moves on to it and follows releases from then on. It is
  not moved to an older release by itself. To leave the channel earlier,
  pick a release under "Install another version"; picking the latest
  release keeps automatic updates on.

Settings has an **Experiments** page, and pages for the TLS interception
experiment under **Interception** (Overview, Networks and certificate, Sites,
Helper). Its live viewer is under **Activity**. Every
experiment is off until it is switched on, and can be on for

- the whole router,
- the clients of chosen policies, and/or
- chosen networks: the bridges the firmware creates for guest, IoT or VLAN
  Wi-Fi networks (`br52` ...). A network that shares the main LAN's
  bridge and addresses cannot be switched separately; use a policy with
  its devices.

The flags live in the configuration (`experiments`). A release keeps the
flag of an experiment it does not have yet and ignores it, so going back
to a release and forward again loses nothing.

A bigger version step than the next patch version is made with the file
`.release-version` on `main` (for example `2.0.0`): the next push to
`main` is released as that version while it is ahead of the last
release.

```json
"experiments": { "mitm": { "policies": [2], "networks": ["br52"] } },
"mitm": { "domains": ["example.com"] }
```

### Experiment `compare`: compare decisions with the apps' engine

The router and the Snake Apps each have code that decides what a policy's
rules do with a connection. This experiment prepares one engine for both:
for each new connection the router also asks the apps' engine
(`shared/ruleset` in snake-core) and counts where the two disagree. It
changes nothing about where traffic goes. It is on for the whole router
or off.

Settings → Experiments shows how many connections agree and a list of the
sites where they do not, with what each side would do and the rule. The list
names visited sites but no devices, is kept in memory only (up to 200
entries) and is gone when the experiment is turned off or snake restarts.

```
new connections ──► kernel table (every 20 s) ──┐
                ──► SNI proxy ──────────────────┴► what the router did ─┐
answers of lookups ──► names per device ──► the apps' engine ───────────┴► same / different
```

The counts start again when the rules change. Connections of a device whose
lookup was not seen (for example with DNS over HTTPS) are not compared, nor
are some while very many start at once: each round may take about a quarter
of a second. Where the two differ, but maybe for another reason than the
rules, the connection is counted apart: rules that remember (`session:`,
`if:`, `route:`, `drop[...]:`), calls (WebRTC), Encrypted Client Hello, and
connections an app chose a policy for. Connections the router blocks are not
in the kernel's table, so they are only seen when the SNI proxy refuses them.

For the devices that open connections (up to 4096 addresses), the router also asks the apps' engine
(`shared/decide`) which policies are for it, by hardware address, address,
range or group, and names the policies where the two disagree.

For each connection that can be judged, it also lets the apps' engine choose
among the policies (which count for the device, in their order), and counts
where that ends otherwise.

### Experiment `decide`: let the apps' engine choose the tunnel

With this experiment the apps' engine (`shared/decide` in snake-core) picks
the policy of each new connection: which policies are for the device, in which
order, and what each does with it. The kernel still carries the traffic. It
is on for the whole router or off, and needs a kernel with NFQUEUE, the raw
table and ipset over netlink.

```
first packet of a connection
        │
        ▼
  apps' engine ── a policy takes it ─────────► that policy's tunnel
        │
        └── no policy, or it cannot tell ────► the router's own rules, as before
            (also while Snake is stopped,         (tunnel, block or direct)
             busy or applying settings)
```

Nothing goes out directly because the engine said so: that is always left to
the router's rules. These stay with the router too:

* blocking (`drop:`), also of what an earlier policy routes (an
  [extension](#extensions-scripts-of-your-own) can block too);
* policies with rules that remember (`session:`, `if:`, `route:`,
  `drop[...]:`), and the policies after them for the same device;
* connections an app chose a policy for, `redirect:` rules, servers and peers
  of calls, and QUIC whose server name is read;
* addresses you removed under *Learned addresses*, until the next lookup.

What those rules remember, and which addresses are servers or peers of calls, is
kept by the apps' engine too: what a new decision does to an earlier one, and how
long each lasts. The router writes that into its firewall rules, as before.
Nothing is forgotten when the experiment is turned on or off. Two differences: a
changed *session length* counts from the next lookup of a site, and a policy with
more than 4096 decisions forgets 256 at a time, those that end soonest first.

Each new connection waits for the answer. A UDP flow asks with every packet
until the other side answers. A changed rule counts at once for sites that were
looked up before, where the router's own rules wait for the next lookup.

The Snake Apps decide some cases by the site's name where the router goes by
its address. With the experiment on, the router's rules keep meaning what
they mean without it:

| Case | Router, with and without the experiment | Snake Apps |
|---|---|---|
| Two sites share one address | the tunnel takes both if a rule names one | the site looked up last counts |
| A policy has an address range and leaves out a site in it with `!` | the range still routes the site | the site is left out |
| The same with an address, such as `!203.0.113.1` | the range still routes it | it is left out |
| A policy routes what a later policy blocks | blocked | routed |
| A policy for devices has only `!` rules | it routes nothing | it takes all but those sites |

### Extensions: scripts of your own

An extension is a small script in JavaScript that a rule asks. It never picks
a tunnel itself. Write, allow and try them under **Library → Extensions**.

```
rule in a policy              extension:NAME        connection(c) ──► yes / no / a word / "block"
                              extension:NAME;is:WORD
rule in a list of             extension:SITE;run:NAME
intercepted sites                                   request(r), answer(a) ──► changed, "block"
                                                                              or reply({...})
```

```js
// extension:work-hours in a policy: takes a site only from 9 to 17.
function connection(c) {
  return c.names.some(n => n.endsWith("example.com")) && c.hour >= 9 && c.hour < 17;
}
```

* **Rules in policies need the experiment `decide`.** Without it they do
  nothing, and *Leak check* says so. An extension is asked last, when no other
  rule of the policy decides. Rule lists cannot ask one. The script learns
  names, address, port, device and time; a router does not know the app.
* **Permission.** Code runs only after you allowed it on this page, and is
  asked about again when it changes. The permission stays on the router
  (`extensions-allowed.json`) and is not a part of the configuration.
* **Limits.** 10 ms for a connection, 250 ms for a request or answer, bodies up
  to 256 KB, 4 MB of memory. No files. It runs in a process of its own without
  rights. What it writes with `log("text")` is shown on that page and never saved.
* **Storage, network, messages.** A script that needs them asks in lines at the
  top of its code, and each line gets a switch of its own, off at first:

  ```js
  // @storage                    keeps values of its own
  // @shared ads                 a storage that extensions share
  // @download list https://example.com/list.txt every 6h
  // @network example.com        requests, to the sites of this rule only
  // @network !my.example.com    but never to these
  // @message to sorter          and "from sorter": messages to and from another
  ```

  The question also says what the script could send out by then: the sites you
  visit, the contents of pages. When that grows later, as when another extension
  shares more with it, its requests stop until you look at it again. The
  functions are listed in *RULES.md* of snake-core. Values are kept in
  `extensions-storage` on the router, are not a part of the configuration or a
  backup, and can be read and emptied under **Storage**. With `icloud` in the
  line they stay on the router all the same.
* **Where its requests go.** Only `https://`, never to your own network, and only
  by IPv4. A policy that names the site decides, whichever devices it is for: its
  tunnel is taken, and with a kill switch the request waits for no other way out.
  A site that any policy blocks for some device, or redirects, is not reached.
  That a policy takes all of a device does not count, as no device asks here. No extension is asked about another's requests:
  where the answer would depend on one, the more protected way is taken.
* **No answer** (an error, too slow, not allowed): the connection takes the more
  protected of the two ways it could go: a policy that takes it with a tunnel
  up or a kill switch wins over the way without a tunnel. A change of a
  request is left out. `extension[onfail=block]:NAME` blocks instead. After
  three failures in a row a script rests for a minute.
* **Nothing goes around a script.** While settings are applied, connections of
  the devices it is asked for wait (3 seconds at most, then the program tries
  again). QUIC and connections to addresses whose names are looked up are asked
  about too. A TCP connection that the kernel forgot, as when a policy's tunnel
  changes, is reset for these devices, so the program connects again; of such a
  UDP flow, or one that paused, a packet is lost before the script is asked. Nobody
  asks while snake is stopped or starting, or when thousands of packets wait.
* **Snake Apps that follow the router** get the code of the scripts that its
  policies' rules name. Each device asks its own person before it runs one, and
  again when the code changes. Apps older than extensions get the policies
  without these rules, and so does every app while `decide` is off here: the
  router does not ask the scripts then either. There a script runs on the
  device itself: `c.device` is empty, and `c.app` is known where the system
  tells it. A script that goes by the device's name answers differently there.
* **Blocked** by a policy's script means that the packets are dropped: the
  program gets no answer, where a refusal would tell it at once.
* A list of intercepted sites with an `extension:` line is not handed to a
  helper device: the router intercepts these connections itself.

### Experiment `manage`: manage the router from the Snake Apps

The router appears on the *Computers* page of the Snake App, next to the
computers it manages. It is the same code as on a computer (`shared/control`
in snake-core).

```
Snake App ── paired once by 5 icons, then known by its key ──► router, TCP 7446
             (TLS 1.3, both sides check each other's key)      main network only
```

| A paired device can | It cannot |
|---|---|
| see the policies and how their connections go now | read or change any other setting |
| see the tunnels, whether they work and their traffic | see visited sites, devices or keys |
| turn a policy on or off, for the whole home | say who else may manage the router |

To add a device, turn the experiment on and save, press *Pair a device* there
and enter the five icons in the Snake App (Computers, add a computer). Remove
it in the same place: it is refused from then on, also on an open connection.
The list is in `control.json` beside the configuration, with the router's key.

The port is bound to the main network's bridge, so guest networks, VPN clients
and the internet do not reach it. Pairing uses the port of the snakey server's
pairing (TCP 7445), so only one of the two waits at a time. Turning the
experiment off closes the port and keeps the list.

### Experiment `settings`: use the settings file of the Snake Apps

`config.json` and `settings.json` hold the same settings in two formats (see
*Configuration*). With this on, the daemon takes them from `settings.json` when
it starts and at `snake reload`, but only if both files hold the same.
Otherwise `config.json` counts, for example after you edited it or used an older
version, and the other file is written again. *Events* says which one was read.

`settings.json` is written ten seconds after a change, so a restart right after
one uses `config.json`. The experiment does nothing while there is no
`settings.json`: when it would be larger than 256 KB, or when some setting
cannot be written in the new format yet (*Events* names it).

### Experiment `mitm`: TLS interception with Encrypted Client Hello upstream

A device that sends the site name in clear (plain SNI) cannot be given
ECH from outside: the name is part of the handshake the device signs. The
only way is for the router to end the device's TLS connection itself and
open its own connection to the site, this time with ECH. That is what
this experiment does, for the domains you list.

**What this means.** The router decrypts and re-encrypts that traffic.
Whoever controls the router can read it. Devices must trust a certificate
authority that lives on the router. Use it only on your own devices and
for domains where hiding the site name from the network beyond the router
is worth that.

A connection is intercepted only when all of this holds; otherwise it is
relayed untouched, exactly as without the experiment:

- the experiment is on for the client and the list of intercepted sites
  that counts for the connection has the server name (*Interception rules*
  below). `*` alone covers every
  site. A line starting with `!` (`!mybank.example`) is never intercepted,
  and wins over every other line. With `*`, every app that pins certificates and every device
  without the authority fails one connection per site before it is passed
  through, and everything intercepted is readable on the router: exclude
  banking and other sensitive sites;
- the connection passes the SNI proxy and its destination port is 443.
  For a **network** the experiment is on for, snake sends all of that
  bridge's HTTPS to the proxy itself (and reads its QUIC), with no policy
  involved; no other network gets any new rule. With "whole router" or a
  policy scope, connections that no policy takes pass the proxy only for
  devices of a policy with "Route HTTPS by TLS server name" on. Connections
  that a policy takes pass it if the policy has sites on its list: see *What
  a list costs* below;
- the device does not hide the name itself with ECH already. (The made-up
  ECH extension that Chrome and Firefox send to every site without ECH does
  not count: see *Encrypted Client Hello* under the SNI proxy);
- with `mitm.ech_only` on: the site publishes an ECH configuration. This
  is a choice from older versions; the page only offers to take it back;
- the router's own handshake with the site succeeded (TLS 1.3 with ECH
  accepted, or ordinary TLS 1.2 or later for a site without ECH, or with *Upgrade connections to ECH* off) with a
  certificate valid for the name under the firmware's CA bundle. This
  happens before the device gets any answer. If it fails (bad
  certificate), the device's connection is relayed untouched and the
  device judges the site's certificate itself; the router never vouches
  for a certificate it could not verify. If the site answers an ECH
  rejection with a fresh configuration, the handshake is repeated once
  with it; if it turns ECH down altogether, the connection is made again
  with ordinary TLS (with `mitm.ech_only`: relayed untouched). A site
  that fails is not tried again for each connection: the device's
  connections to it pass through for five minutes (30 seconds if it could
  not be reached, a day if it asks for a client certificate). With
  `mitm.block_refused` that holds only for connections to the same
  address that offer the same protocols (ALPN) as the one that failed, so
  that one program does not open the site to the others, and QUIC to it
  stays refused. With `fake:` lines (below) a site that fails is not left
  to the device: those lines answer under the router's certificate, and
  other requests get an error page. Only a site that asks for a client
  certificate, or any with `mitm.ech_only`, still is, unless the lines
  answer every request to it;
- the device has not refused the router's certificate for this name in
  the last 24 hours. A device without the authority, or an app that pins
  the site's certificate, fails once; after that its connections to that
  name pass through. A Firefox that does not know the authority is left
  alone at every site after the first. Apps that hang up without a word
  during the handshake or right after it, three times in a row, are treated
  the same way. Settings lists these pairs and can clear them;
- fewer than `mitm.max_conns` (default 256) connections are being
  intercepted, and the router's clock is set.

**Upgrade connections to ECH** (on by default, off with
`mitm.ech_as_sent`). The router asks for the site's ECH configuration in its
HTTPS DNS record, through the policy's resolver and tunnel for routed
connections, otherwise through its own resolver.

| The site | Switch on | Switch off |
|---|---|---|
| publishes ECH | its name is hidden from the network beyond the router (exceptions below) | its name goes out as the device sent it |
| does not | its name goes out as the device sent it | the same |

With the switch on, the name is still readable in some cases:

- the router's lookup of the ECH configuration failed (it tries again after 30
  seconds) and none of the last day is known;
- the site refuses ECH and sends no new configuration: the router then connects
  without it;
- the ECH connection fails, for example because a network blocks ECH: the site
  is then left alone for a while, like any other that fails, and its name goes
  out as the device sends it;
- the router's resolver is not an encrypted one: the lookup shows the name.

The switch says nothing about which sites are on the lists. With `mitm.ech_only` it
counts as on. A helper of an older version always hides the names.

**A dedicated network.** The simplest setup: create a network (guest /
IoT / VLAN) in the firmware, switch the experiment on for that network
only, and list the domains. Devices that join it get interception for the
listed domains; everything else they do is relayed untouched, and devices
on every other network behave exactly as before. A connection that a policy with no sites on its list
takes does not pass the proxy and is not intercepted. If the experiment
cannot work (no authority, flag off), the network is not redirected.

**What a list costs.** The site's name is only in the connection, and most
connections of a policy are sorted by device or address. So once a policy has a
site on its list, and the experiment is on for it (or for the device's network):

| The policy's traffic | What happens |
|---|---|
| HTTPS (TCP port 443) | all of it passes the proxy, which opens the listed sites and relays the rest untouched, through the policy's tunnel. This takes the router's processor, and counts against the proxy's limit of 4096 connections |
| QUIC (UDP port 443) | refused, so that programs use HTTPS over TCP. A VPN app that uses this port needs another one |
| `http://` pages (TCP port 80) | pass the proxy too, in the same way |
| anything else | as before |

Rules that block an address, the kill switch and the join page hold as before
for new connections. A block that begins later does not end a connection that
the proxy already relays.
IPv6 is intercepted only where the tunnel carries it and the router can
translate IPv6 addresses. The proxy uses one port for each such policy
(by default 5550 + the number of the policy); if something else uses it, that
policy's sites stay closed and the status says so. While the daemon is down, the
connections go into the tunnel unopened.

**The join page.** On such a network, a device that does not trust the
authority yet gets its system's "sign in to network" window when it
joins, with the certificate and the steps for that system. Systems open
that window when a plain-HTTP test address does not give the expected
answer (Android `connectivitycheck.gstatic.com/generate_204`, Windows
`www.msftconnecttest.com/connecttest.txt`, Apple
`captive.apple.com/hotspot-detect.html`, NetworkManager, Firefox and the
older addresses), so snake redirects TCP port 80 of such a device to a
page it serves on the network's own gateway address (port `api_port` + 2;
the firmware does not let a separate network reach the router's main
address unless "access host services" is on for it). HTTPS is never
redirected: the internet works before and without the certificate.

The window stops for a device once its browser completed an HTTPS request
to the router with a certificate of the authority (the page tries by
itself; `api_port` + 3), or the proxy saw it use an intercepted
connection; "Not now" silences it for 24 hours. Devices are remembered by
MAC address in `/jffs/addons/snake/portal.json`; Settings → Interception can forget them.
Limits: no system lets a page install an authority by itself, so the
window only hands over the file and the steps; the iPhone's sign-in
window may not offer the profile download, so the page shows its address
to open in Safari; a system that tests over IPv6 on a router without IPv6
NAT is not shown the window; TVs show none. `mitm.portal_off` turns the
page off.

**Requiring the certificate.** Settings → Interception (Networks and
certificate) has a tick per network of the
experiment, "Require the certificate on these networks"
(`mitm.strict_networks`, bridge names). On such a network a device has no
internet access until its browser has passed the join page's check: the
router forwards nothing for it except DNS and local addresses (IPv4 and
IPv6, chain `SNAKE_STRICT`, connections are rejected, not left to time
out), and its HTTPS is not handed to the proxy. The join page, the
router's own pages and DHCP stay reachable, and the page offers no "Not
now" there. Once a device has passed, all its addresses are let through:
the router reads the neighbour table every few seconds and adds the IPv4
and IPv6 addresses of devices it knows by MAC address, and takes an
address out again when another device has it. Limits: a device is known
by its MAC address, so copying the MAC address of a device that passed
gets through; a device that cannot install a certificate (most TVs,
consoles, smart-home devices) stays offline there; apps that refuse the
router's certificate on a device that passed are still passed through
untouched, as everywhere else; DNS is open, so a DNS tunnel works. If the
daemon stops, the block stops within 15 seconds. It needs the join page
(`portal_off` must be unset).

**Interception rules.** The list of intercepted sites has one rule per
line. A line names a site, as in a policy (`example.com` with its
subdomains, `=example.com`, `*.example.com`, `~word`, `/regex/`). A
command in front says what to do with its traffic, in the shape of the
other rules: `COMMAND[options]:SITE;part:VALUE`.

| Line | What happens |
|---|---|
| `example.com` | the site is opened |
| `!~bank` | never opened, whatever other lines say |
| `drop:example.com/ads` | every request below that path is blocked |
| `drop:example.com;text:secret` | requests and answers that contain the text are blocked |
| `record:example.com`, `record:example.com;text:token` | requests, or what contains the text, are marked in the live viewer |
| `replace:example.com;text:old;to:new` | changes what the site sends |
| `remove:example.com;text:old` | takes the text out |
| `fake[status=404]:example.com/api;body:"not here"` | snake answers, the site gets nothing |
| `append:example.com;body:text` | adds the text to the end of what the site sends |
| `header:example.com;set:"User-Agent: Test"` | sets a header of what a device sends (also `add:`, and `delete:Name`) |
| `replace:example.com;field:user.name;to:Bob` | changes one field of JSON (also with `remove:`, and `append:` with `;value:`) |
| `extension:example.com;run:NAME` | an [extension](#extensions-scripts-of-your-own) reads the requests and answers, and may change or block them |
| `rewrite:example.com/v1;to:/v2` | asks the site for `/v2/a` when a device asks for `/v1/a`; `/old*` and `/new*` are for every path that begins so |
| `rewrite:example.com/v1;to:example.net/v2` | asks another site, see below |
| `slow[delay=2s;speed=50KB]:example.com` | waits before a request, at most a minute, and slows both ways |
| `replace:*;text:old;to:new` | `*` behind a command: every site that other lines open; opens none itself |

Options go in brackets: `drop[in=upload;part=headers]:example.com;text:x`.
`in=` is `upload` or `download`, `part=` is `url`, `headers`, `body` or
`message`, `regex=true` takes the text as a regular expression, and
`method=POST` or `status=404` (also `4xx`, `400-499`) limits a line to such
requests or answers.

More conditions, for every command: `param="id=1"` (a parameter behind the `?`
of the address), `reqheader="X-Test: 1"` (a header of the request) and
`respheader="Content-Type: text/html*"` (a header of the answer, not with
`fake:`). The value is the whole value, `*` in it is any text, and with only
the name any value will do. A line with several needs all of them:
`drop[param="id=1";reqheader=Authorization]:example.com/api`.

A `rewrite:` line with a site in front of the new path asks that site instead.
Paths that no such line names stay with the first site.

- Cookies and sign-in headers of the first site are left out, and cookies of
  the other one are not taken over. Its certificate is checked as its own. To
  the device the answer comes from the first site, so lead only to sites you
  trust.
- The request goes by the policy that has the connection to the first site,
  through its tunnel and its DNS. Without a tunnel it goes as the device's own
  connection to the other site would. That is also so when only the other
  site's policy has a kill switch.
- What a policy blocks for the device stays blocked.
- It cannot lead to your own network, nor to a site that a `redirect:` rule
  leads elsewhere. Requests that a helper device handles, and those of an app
  that chose its policy itself, cannot go to another site: they fail.
- The first site has to be reachable, as the device connects to it first.

`part=message` is for the messages of a WebSocket (chats, live prices), if
they are text: `replace[part=message]:example.com;text:old;to:new`. A blocked
message is left out and the connection goes on. `drop:` and `record:` with a
text also look in messages when `part=` is left out; `replace:`, `remove:`
and `append:` change messages only with `part=message`, and `header:`,
`slow:` and `fake:` do not work on them. A command sees the first 256 KB of
a message, and it cannot read what a service compresses or encrypts itself.

A value with a space, a colon, a semicolon or a quotation mark in it goes in
`""` or `''`: `replace:example.com;text:old;to:"new text"`. Without them the
line is refused. A backslash takes away the meaning of the character behind
it (`\"`, `\\`), and `\n`, `\r` and `\t` are a new line, a return and a tab; a
regular expression keeps its backslashes. Lines saved by an older version are
written the new way when the settings are loaded; an older version, also on a
helper device, reads the quotation marks as part of the text. If you save
the settings with an older version, check these lines after the next update:
they then have the quotation marks twice.

`fake:` answers a request itself. Its options are `status=` (200 to 599, else
200), `type=` (the Content-Type, else found out from the body), `header="Name:
value"` and `method=` (both as often as you like), `delay=` (one minute at
most), `vars=true` (`{url}`, `{host}`, `{path}`, `{query}` and `{method}` in the
body become the request's own), `as=base64` for a body that is no text, and
`part=` and `regex=` for a `;text:` in front of `;body:`. `drop:` lines and
content rules that block come first, then the first `fake:` line that fits.
A site of which every request is answered is not connected to, and one that is
down is no reason not to answer; where only some requests are answered, the
router tries to reach it first, for up to 10 seconds. But

- the site needs an address: the device does not connect to a name that does
  not exist;
- with the ECH extension, which Chrome and Firefox always send, the router
  first asks the site whether the name hides another one. When it cannot, and
  has no answer from the last hour, nothing is faked;
- with `mitm.ech_only`, a site without ECH, or one that is down, is left alone
  unless every request of it is answered;
- a helper device needs this version too: an older one lets the site answer.

A command that names a site also opens it. The commands come after the
content rules of the policy; at most 64 lines of a list can have one.

**One list per policy.** Each policy has its own list (policy editor,
*MITM*, or `mitm` in the policy), and it counts only for the connections
that this policy takes. The policy's own rules open nothing, unless
*MITM → Intercept sites that need it* is on (`mitm_auto`; on for a new policy,
off for one from before): then the sites that its `redirect:` rules lead to
another name are opened too, on the connections that a rule leads there. The
card lists them and says of each whether it is intercepted now. A `!` line still
leaves a site alone, and a rule from or to an address opens none. After a restart
of Snake such a site opens again once the device has looked it up anew.

| The connection | List that counts |
|---|---|
| a policy takes it | that policy's `mitm` |
| no policy takes it (it goes out via WAN) | *Intercepted sites, no policy* under Policies: `mitm.domains` and `mitm.site_rules` |

Before there were lists per policy, that last list was for every connection.
When such settings are loaded, each policy whose connections could be
intercepted until then (it sorts HTTPS by server name) gets the lines for
the sites it can take, those with `!` and the commands. The list itself
stays as it is.

Connections that a policy takes by address were never intercepted until
then. So a policy that has AS numbers, IP ranges, `session:` rules or rules
with conditions, or that apps can choose, gets lines for its own domain
rules only: `*` becomes one line for each of them, and `!` for each it
leaves out. Domains you add to it later need a line of their own in its
**MITM** tab. A site that the old list names stays when the policy has rules
with words, patterns or conditions, as it may take that site by them (with a
pattern such as `*.example.com` only sites below `example.com`), and is then
opened there also when only its address belongs to the policy. The same goes
for lines with words and for commands, which only test builds could save.

A policy with only domain rules keeps the lines as they are. They then also
count where it takes a connection by an address that was looked up before.
If the lines are too many for a list (10,000, or 1,000 with patterns), it
too gets lines for its own domain rules only. A policy gets no list if those
are too many as well, or if what it leaves out cannot be written as a line.

`mitm.per_policy` in the file says that this is done; a file edited by hand
needs it next to a list, or the lines are shared again with the policies
that have none. An older version ignores the lists of the policies, uses the
last one for every connection, and drops the others at its next save.

Several policies can share lines: *Rule lists → MITM rule lists* holds named
lists (`mitm_lists` in the settings file), and a policy names those it uses
(*MITM → Include MITM rule lists*, `mitm_lists` in the policy). Their lines
count behind the policy's own, and a `!` line in one of them leaves the site
alone in all. A list cannot have `extension:` lines.

```
 address ──once a day──► new version ──► waits ──your yes──► in use
                                           └─────your no───► not offered again
```

A list can follow an address (https only, up to 512 KB). The router looks at
it about once a day while the experiment is on for something, or when you press
Refresh. What has changed there waits until you have read it and said yes: such
a list decides whose traffic is opened. A line that cannot be used is left out,
but one with `!` that cannot be read refuses the whole version.

In the settings file, the list for no policy is in `mitm.domains` if it
has only plain names, `*` and `!name`. Any other is in `mitm.site_rules`,
whole, and `mitm.domains` is empty: a version from before these rules (also
on a helper device) then intercepts nothing rather than other sites. A
router that goes back to such a version loses the list at its next save.

**Content rules.** A policy can carry content rules for the HTTPS the
experiment intercepts from its devices (policy editor, or `content` in the
policy). They resolve like domain rules: the policies that apply to the
device are tried in policy order, the first one with a rule for the site
takes the connection, and its rules apply top to bottom. Each rule has

- a direction: `upload` (what the device sends) or `download` (what the
  site answers);
- a place: `url` (`https://host/path?query`, upload only), `headers`
  (each as a line `name: value`, name in lower case) or `body`;
- a pattern: plain text, matched without regard to case, or a regular
  expression (RE2 syntax);
- optional `sites`: names (with their subdomains), `*` or `!name`, each
  optionally with a path: `example.com/shop` is that path and everything below it (not
  `/shopping`), `example.com/shop*` every path that starts so, `*/api`
  the path on every site, and `!example.com/shop/private` leaves a part
  out. Paths are case-sensitive, compared without the query, and are the
  path the device asked for (also after a replace rule rewrote the
  address). A pasted address loses its scheme and query;
- an action: `record` (counted and shown in the live viewer), `block`
  (an address or header match answers 403 without asking the site; a body
  match cuts the message there), `replace` (every match becomes
  `replace`; `$1` stands for a group) or `route` (the site's address
  joins the policy's learned addresses, so later connections take its
  tunnel; a running connection cannot be moved).

The path only exists inside the decrypted request, so it can limit
content rules but not what is intercepted or how a connection is routed:
the list of intercepted sites and domain rules go by the server name, which is all the
router sees before it decides. A connection to a site with a rule for
any path is relayed as HTTP, and the rule is tried on each request.

With rules for a site (or the live viewer open), the proxy relays that
connection as HTTP/1.1 or HTTP/2 instead of copying bytes. Bodies are
matched as a stream, so a match across two chunks is found; they are
matched only when they are text (pages, JSON, XML, scripts, forms), after
decompression (gzip, deflate, brotli, zstd), up to the first 1 MB. A body
a replace rule applies to, or a compressed one a block rule applies to,
is sent on decompressed, without `Content-Length`. Limits: a block in a
download never passes on the match, but bytes before it may have arrived
already; a body in an encoding not listed above passes unread, and one
that is not, or not only, in the encoding it names is refused by a block
rule; a text that a device fetches in two separate parts is not seen
across them, and a replace rule changes each part by itself, so that its
length may no longer fit its `Content-Range`; a
rule with a regular expression that blocks or replaces delays the newest
4 KB of a live stream; replace breaks whatever verifies its content
(scripts with integrity hashes, signed downloads, app updates, request
signatures); a match of a regular expression longer than 4 KB that lies
across two chunks can be missed; a policy's rules do not look in the messages
of a WebSocket (command lines do), and other protocols after an upgrade are
not matched; the site sees Go's HTTP/2 behaviour,
not the browser's.

**Apps that refuse the certificate.** A device that does not accept the
router's certificate for a site (the authority is not installed, the app
ignores installed authorities as most Android apps do, or it pins its
own) fails that one connection, and its connections to that site then
pass through untouched for 24 hours: they work, but content rules and
the live viewer do not see them. With `mitm.block_refused` ("Drop the
connections of apps that refuse the certificate" under Sites) they are
dropped for those 24 hours instead, QUIC included, so no such app
reaches a listed site unread. What still passes unread: a site that
could not be verified or reached, or asks for a client certificate (see
the conditions above for how long), connections above `mitm.max_conns`,
those of which the router could not find out whether they hide the site's
name, and with `mitm.ech_only` sites without ECH. The option breaks every pinning app
(banking, app stores, system updates, much of Apple's and Google's own
services) and every device without the authority; exclude what you still
need with `!name`. "Try them again" on the Overview lifts the block until
the next refusal. Connections in which the device itself hides the name with ECH, and
anything not on TCP port 443 or 80, are not covered.

**`http://` pages** (TCP port 80) of the same sites go through the same lists
and rules. They need no certificate, so no device can refuse one, and nothing
proves who the site is. With `redirect:` to a name, the new server is asked for
the new name; `rewrite:` to another site asks that one over HTTPS. Nothing is
routed or blocked by the name in an `http://` request: the policies go by the
lookup and the address, as before. `fake:` rules answer there while the site can
be reached.

**iCloud Private Relay.** With the relay on, Safari sends its traffic
through Apple's relay in one tunnel the router cannot open, so none of it
is intercepted. While the experiment is in use, the router's DNS
therefore answers `mask.icloud.com` and `mask-h2.icloud.com` with NXDOMAIN
(Apple's documented way for a network to switch the relay off); the
device reports that Private Relay is unavailable on the network. dnsmasq
serves every network, so this reaches every Apple device behind the
router. `mitm.keep_private_relay` leaves the relay alone.

**Live viewer.** Activity → Live viewer shows the intercepted requests as
they happen (device, site, request, status, sizes, matching rules), with
filters. "Show content" also keeps headers, the first 64 KB of text and Protobuf
bodies, and the messages of a WebSocket both ways: the newest 100 of a
connection, of a binary one the first 64 bytes as numbers. Everything is in the router's memory only (the last 200
requests, and at most 4 MB of content, the oldest going first). Content is
dropped when the option is turned off, and 10 minutes after the last viewer
closed; turning interception off drops the requests too.

A changed list of sites, with its command lines, also counts for
connections that are open and whose requests are read: they end when their
site is no longer on the list. One that is only passed on as bytes ends when
such a line now applies to it, and otherwise stays until it closes. A
policy's content rules count for new connections.

While content is kept, requests can be used:

- **Pause requests** to the sites you name (`example.com`, `*` for all): each
  waits until you send it, change it or stop it. It goes on by itself after 5
  minutes, or soon after no viewer is open. A paused request stays at its site,
  and ends when a `redirect:` rule that led it changes.
  A body goes as it is when it is compressed, binary or above 256 KB.
- **Pause answers** of these sites, alone or with the requests: you see the
  status, the headers and the body before the app does, change them, pass the
  answer on or stop it. An answer whose body goes as it is waits for 2 minutes
  at most.
- **Send again**, changed or not: only to the site it was made for, from the
  router, the way the device's own request would go now. A policy that blocks
  the site also blocks this. Content rules do not change it.
  A site that a `redirect:` rule leads elsewhere is refused, and so is a request
  that such a rule led, also when the rule is gone.
- **Copy as cURL** and **Save as HAR**. A HAR file leaves out cookies and login
  headers unless you ask for them; bodies stay as they are.

- **New rule**: block the request, change something in it or in its answer, or
  fake the answer. Snake writes the line, shows what it would have done with
  this request, and puts it in the list of a policy (to begin with, the one that
  took the connection). It counts after "Save & apply".

What rules changed stands above the contents of a request: red is what came,
green what was passed on. "Test on a request", below each list of intercepted
sites, tries all its rules on a request that the viewer kept. Neither sends
anything.

Requests that a helper device handles can be exported, not paused or sent
again, and their answers cannot be paused.

The connection to the site leaves the same way it would have without the
experiment (through the policy's tunnel, or WAN), and the device speaks
the application protocol the site chose (HTTP/2 stays HTTP/2). QUIC to an
intercepted name is refused so the device falls back to TCP, but only where
that TCP connection would reach the proxy: what a policy with no sites on its list has claimed, private
addresses, and port forwards on the router's own address keep their QUIC
(chain `SNAKE_QUIC`, set `SNK_QR4/6`). QUIC never makes the router look a site
up. If only sites that publish an ECH configuration are intercepted, QUIC to
a listed site is refused until a TCP connection through the router's proxy has
found that it publishes none.

**The authority.** An ECDSA P-256 certificate authority is created on the
router the first time the experiment is switched on:
`/jffs/addons/snake/mitm-ca.key` (mode 0600, never served by the API in
the clear; with a helper device configured it is sent there, sealed, see
below) and
`mitm-ca.crt`. Certificates for sites are issued in memory, valid 14 days.
Devices download the authority's certificate without a token from

- `http://<router>:<api port>/mitm/ca.crt` (PEM),
- `.../mitm/ca.cer` (DER),
- `.../mitm/ca.mobileconfig` (Apple profile),

and Settings shows its SHA-256 fingerprint to compare, with the steps for
each system. Known limits: Android apps built for Android 7 or later
trust only the built-in authorities unless their developer opted in
(Chrome does accept it); Firefox is a case of its own, see below; most TVs and
streaming boxes cannot add an authority at all, so leave them out of the
experiment's scope. "New authority" replaces it; remove the old
certificate from your devices then, and remove it when you stop using the
experiment.

**Firefox** says "Did Not Connect: Potential Security Issue" while it does
not know the authority, and on a site with HSTS it offers no way past that.
HSTS is not the cause and Snake does not touch it; the certificate is what
is missing:

| Firefox on | Authority installed in the system | What Firefox needs |
|---|---|---|
| Mac, Windows | used (`security.enterprise_roots.enabled`, on by default) | to be quit and opened again: it reads the system's certificates when it starts |
| Android | not used by default | Settings → About Firefox, tap the logo five times, back, Secret Settings, "Use third party CA certificates", restart |
| Linux | not used | the file imported in its own list, under Authorities |

(Read in Mozilla's source, version 140: `security/manager/ssl/EnterpriseRoots.cpp`,
`nsNSSComponent.cpp`, and Firefox for Android's `Settings.kt`.) Firefox
answers the certificate with the alert `unknown_ca`, which is true of every
site. After the first one, Snake leaves this device's Firefox alone at all
sites for 24 hours; it knows Firefox by the order of its TLS ciphers. "Try
them again" under Overview ends that. Its QUIC to listed sites stays refused,
so it uses TCP. With `mitm.block_refused` a program that does not know the
authority is offered the certificate on each connection instead: nothing gets
through, and sites open as soon as it knows the authority.

### A helper device for interception

Interception is the heaviest work snake does, and a router's processor is
small. A second machine on the LAN (a Raspberry Pi 4 or 5, a mini PC) can
do it in the router's place. Settings → Interception → Helper:

1. Enter the helper's address (a fixed private IPv4 address), press
   "Generate" for a pairing token, and "Save & apply".
2. On the helper, load and start the image that every experimental
   release carries (`snake-helper-arm64.tar.gz` for a 64-bit Raspberry Pi
   OS, `snake-helper-amd64.tar.gz` for a PC); the page shows the commands
   with your values filled in:

   ```sh
   curl -LO https://github.com/irisariuan/snake/releases/download/<version>/snake-helper-arm64.tar.gz
   docker load -i snake-helper-arm64.tar.gz
   docker run -d --name snake-helper --restart unless-stopped --network host \
     -e SNAKE_ROUTER=<router address>:<api port> \
     -e SNAKE_TOKEN=<pairing token> \
     snake-helper:<version>
   ```

   Without Docker, the router's own binary does the same on any 64-bit ARM
   Linux: `snake-arm64 helper --router <address>:<port> --token <token>`.
   Use the same snake version on both sides.

How it works: the router keeps one connection to the helper open, on
which the helper writes its state every 300 ms. After ten ready beats in
a row (3 s) a firewall set (`SNK_HP4`, entries expire after 15 s) is
filled, and a NAT rule sends TCP 443 of the experiment's networks to the
helper's port (default 5350; the beat stream uses the next one). The set
is emptied, and the next connections go to the router's own proxy again
as they do without a helper, the moment that connection closes (the
helper stopped, crashed or restarted) or after 1 second without a beat
(the machine lost power or its link). When the snake daemon itself is
gone, both sets expire and traffic passes untouched. Connections that
were open on the helper when it failed are lost, and for up to about a
second after it falls silent new HTTPS connections of those networks
fail. The helper has to send steady beats for 3 s again before it gets
the traffic back, so a shaky Wi-Fi link does not flip the networks back
and forth every moment; if the page shows the state changing often, the
link is too weak for a helper. A helper of an older version without the
beat stream is asked every 3 s instead and dropped after two misses.

The helper keeps nothing on disk. Every 2 seconds it fetches the
router's settings (sites, content rules, which devices are known) and the
certificate authority **including its private key**, and it reports back
which devices accepted the certificate (for the join page and required
certificate), addresses matched by "route" content rules, and, while the
live viewer is open, the requests it sees. Router and helper speak plain
HTTP on the LAN with every message sealed (AES-256-GCM, key derived from
the pairing token, 10 minutes of clock tolerance): keep both clocks set.
Whoever controls the helper, or learns the token, can read everything
that is intercepted.

The speed test on the same page measures three numbers: interception
throughput of one core on the router and on the helper, and the link
between them (16 MB download). **Every intercepted byte crosses that link
twice**, router to helper and back out through the router, so a helper
on Wi-Fi carries at most about half of its Wi-Fi speed in total, however
fast its processor is. If that is less than the router manages alone, the
page says so; a cable to the helper is the fix.

Limits:

- Only networks ticked for the experiment are forwarded, not "Whole
  router" or policy scope, and not the network the helper itself is on
  (its devices would be answered directly, past the router's address
  translation): put the helper on the main network and the intercepted
  devices on another one. Such networks stay with the router's proxy.
- IPv4 only; IPv6 connections of those networks stay with the router.
- The helper opens the sites of *Intercepted sites, no policy* only, also
  for connections that a policy would take. While that list has no site,
  the helper is not used and the router's proxy goes by the policies' lists.
- The original destination is lost on the way, so the helper finds the
  site by the connection's server name, through the router's DNS. A
  connection without a server name is refused on the helper.
- The helper's connections to sites leave the router as the helper's own
  traffic: policies that route by device (a tunnel for the intercepted
  device) do not apply to them. Give the helper's address the policy you
  want its traffic to follow.
- The 256-connection cap and the 24-hour pass-through list for devices
  that refused the certificate are kept on the helper, and start empty
  when it restarts.

## The Snake App on devices

The Snake App has two modes. A **Snake Server** lets devices connect and
routes their traffic; a **Snake Client** routes its own device's traffic and
connects to a Snake Server. A router is both: a Snake Server for your devices,
and a Snake Client that connects through its tunnels. Both modes support
Snakey. All names are in snake-app's
[GLOSSARY.md](https://github.com/irisariuan/snake-app/blob/main/GLOSSARY.md).

As a Snake Client, the Snake App on a computer or phone can see what the router cannot: which
application opens a connection. At home it leaves routing to the router and
only tells it, per connection, which policy the connection belongs to.

Turn on **Offer to the Snake App on devices** in a policy. The policy gets a
tag (a DSCP value, one of 3, 5, 7, 25, 27, 29, 31, so at most seven policies).
A policy can be offered and have no rules of its own: then only connections
an app chose go through it.

* The app puts the tag on the packets of a connection it picked. The router
  matches the first packet, routes the connection by the policy and clears
  the tag, so it never leaves the router.
* Where a network strips the tag, the app registers the connection instead
  (its own address and port, the destination) just before it connects:
  `POST /api/client/flows`. From its first packet on, the router remembers the
  connection for as long as it lives, so it stays with the policy when the
  policy changes tunnel, is no longer offered, or the kernel forgets an idle
  one in between. (Silence ends that: 10 minutes once the kernel has
  forgotten it, an hour after a tunnel change.)
* The app finds the router with `GET /api/client/hello`. The answer is signed
  with a key of the router, so the app can tell its home network from another
  one. It lists the offered policies by name. It holds no tunnel settings or
  keys. It also says which DSCP value the request arrived with, so an app
  that sends the request tagged learns whether tags survive on this network
  (kernels from 4.2 on; older ones answer -1 and the app registers instead).

**Tunnels devices may pick.** A policy with more than one tunnel shows this
list under the switch (`client_tunnels` in the config). A device can send its
own connections of the policy through a ticked tunnel while the policy uses
another one. The policy and the other devices stay as they are, and the
policy's device list, kill switch and expected country still count. The tunnel
in use needs no tick: it is what a device that picks nothing gets. Any kind of
tunnel can be picked; for a connected Snakey tunnel the app can go straight to
its server, unless the policy lists devices. While a picked tunnel is not
usable, the device follows the policy's own tunnel. These connections are always registered, never tagged, so they take no
tag, and they need a router kernel that can register connections. Without one
the list is not offered to the app.

**Several servers in a row.** The server of a Snakey tunnel can pass traffic on
to another server, and that one to a third (`snakey next` there):

```
app ──▶ this router ──▶ server B ──▶ server C ──▶ internet
 └──────────── fast hop: straight to C ────┘
```

An app that knows this gets a pass for the furthest server that agrees, and
skips the router and the servers between. Each step needs the pass right at the
next one: B must let this router hand out passes, and C must let B. The app can
show the way and what stops it (`POST /api/client/path`).

This router can also be a step in the middle. A device of its own Snakey server
that may hand out passes can go straight to the server behind an outbound Snakey
tunnel, while **one policy sends everything of that device there**. It does not
while a policy that covers the device picks only some sites, or blocks some, or
while DNS over TLS or HTTPS is blocked for everybody, because the device's
connections would go past those rules. The home network stays with this router.

* What a policy's leak protection does (DNS to the router, DoT, DoH and QUIC
  blocked) does not reach a device that goes straight on, so there it can use
  DoH, for example. Its connections to the internet still all leave at the
  tunnel's server or one after it, never at this router's WAN. To keep a device
  on this router, do not let it hand out passes.
* A new rule, or taking the pass right away, ends such a pass within about two
  minutes, not at once.
* Whoever may use a policy that lists no devices can also see the names of the
  servers behind it.

**One tunnel for the router and all devices.** With **Keep the router and all
devices on one Snakey tunnel** (`client_sync`), the policy switches to one of
its Snakey tunnels when a device's app connects straight to that tunnel's
server, and stays there while any device is connected. Five minutes after the
last one left it chooses anew by its normal order. The switch happens only
once the server has let the device in, so a server that refuses moves
nothing.

* A tunnel [chosen by hand](#choosing-again-and-choosing-by-hand) comes first:
  while it is usable, the policy and all devices stay on it, through the
  router when it is not a Snakey tunnel.
* If that Snakey tunnel fails, the policy moves to its next Snakey tunnel, and
  to its other tunnels when none is left. From those it returns once a Snakey
  tunnel has been healthy for `failback_hold`.
* Devices cannot pick a tunnel of their own in this mode.
* Any device on the network can cause the switch. A policy that lists devices
  lets no app connect to the server itself, so the option does nothing there.

These two endpoints need no token, and "pairing" is nothing more than the
app's first request. What a device gains is limited to its own traffic: any
device on the network can send its own connections through an offered
policy. To limit that, list devices in the policy: then only they can.

### Devices that follow the policies

The Snake App can take over the policies as a profile of its own, use them
away from home too, and keep up with later changes. The device asks, and shows
up on the **Overview**, **Policies** and **Devices → Snake Apps** pages with a code; allow it if the app shows the same one.

- It gets the policies that apply to it: their sites, lists and options, the
  names of their tunnels, and the code of the extensions that their rules
  name, also when you allowed the device before there were extensions. Tunnel
  settings and keys never leave the router, and policies for other devices are
  only counted. Rules are sent as written,
  so a `share=` option shows the devices or group it names.
- **May change these policies** lets the device change their names,
  rules, protection and how a tunnel is chosen. It is off until you tick it, for each device. Which tunnels and
  devices a policy has, and whether it is on, is changed here only. When
  such a device changes rules, *Intercept sites that need it* goes off in every
  policy with a `redirect:` rule: turn it on here again once you have seen the
  change.
- A device that is removed keeps what it has and gets no more changes.

Requests are signed with the device's key, answers are signed with the
router's and encrypted (`shared/follow` in snake-core). The list is in
`followers.json`.

## More than ten VPNs: saved tunnels

The firmware has five WireGuard and five OpenVPN clients. For more, save the
files VPN providers hand out for their WireGuard or OpenVPN apps in snake: up
to 20 WireGuard tunnels (`wgx1`–`wgx20`) and 20 OpenVPN clients
(`ovx1`–`ovx20`), which snake runs itself.

**A saved tunnel runs only while an enabled policy uses it**, as its main
tunnel or as a failover backup (backups are kept connected so failover is
instant and their health is known). Saved tunnels no enabled policy lists
stay stopped. snake never starts the firmware's own clients, and stops
them only when it [takes them over](#taking-over-the-firmwares-vpn-clients).

Turn on **Always start saved tunnels** (**Exits → Tunnels**, setting
`always_start_tunnels`) to keep every enabled saved tunnel connected, also
those no enabled policy uses. Those carry no traffic and are not
health-checked until a policy uses them.

**Disconnect when idle** (a policy's switch, `stop_idle`): once the policy
has had no connection for `idle_stop_after` seconds (Settings, default
300), its saved WireGuard tunnels disconnect. The interface and the routes
stay; the keepalive and the health checks stop, so nothing is sent and the
VPN server sees no client. The first packet makes WireGuard handshake
again, so traffic neither waits for snake nor leaves via WAN, and within a
few seconds snake resumes the keepalive and the health checks. A tunnel
several policies use disconnects only when all of them have the switch on
and are idle. A connection that stays open counts as a connection, also
when it carries nothing. Saved OpenVPN tunnels and the firmware's clients
are not covered: they hold a session for as long as they run. With a
[`matchReverseDNS`](#reverse-dns-names) rule, a connection to an address
nobody looked up counts too, because its name is asked for through the tunnel.

**Restart saved tunnels** (**Exits → Tunnels**; **Restart** on one tunnel;
**Restart tunnels** on **Overview**; `POST /api/tunnels/restart?ids=wgx1,ovx2`)
reconnects the running saved tunnels: WireGuard interfaces are created
again and OpenVPN clients are started again. Connections through them drop
for a few seconds. The firmware's own clients are not restarted.

1. Web UI → **Exits → Tunnels** → **+ Add WireGuard tunnel** or **+ Add OpenVPN
   tunnel**.
2. Paste the file (or **Load .conf/.ovpn file…**), give it a name, and
   **Save & apply**.
3. Add it to a policy's tunnels. It can be mixed with `wgc`/`ovpnc` clients
   in a failover list. On **Save & apply** snake starts it; it is used once
   its health check passes, a few seconds later.

Either way, snake routes traffic itself: the tunnel gets no routes of its
own, and like a firmware client in VPN Director mode it carries only what
snake's policies send into it. DNS settings in the files are ignored (each
policy chooses its resolver) and their scripts are never run.

### WireGuard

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

* `PrivateKey`, `Address`, and a `[Peer]` with `PublicKey`, `Endpoint` and
  `AllowedIPs` are required; `ListenPort`, `MTU` (default 1420),
  `PresharedKey` and `PersistentKeepalive` are optional. Keepalive defaults
  to 25 seconds: a tunnel only counts as healthy after a recent handshake,
  and without keepalives an idle tunnel never handshakes.
* wg-quick's `Table`, `FwMark`, `SaveConfig` and
  `PreUp`/`PostUp`/`PreDown`/`PostDown` are accepted and ignored.
* snake creates the interface with `ip` and configures it with `wg`.
  Changing a tunnel's peers reconfigures it with `wg syncconf`, which keeps
  the session when it can.
* A tunnel is not started while another WireGuard interface (a firmware
  client such as `wgc1`, or another saved tunnel) uses the same private key
  with the same server: the server keeps one connection per key, so both
  would keep dropping. The error names the other interface. The same key
  with different servers is fine.
* While a tunnel has no recent handshake, snake looks up its `Endpoint`
  host name again (like wireguard-tools' `reresolve-dns`), so a server whose
  address changed is reached again without reconfiguring it.

### OpenVPN

* A client configuration (`client`, one or more `remote` lines) for a
  routed (`dev tun`) server. Certificates and keys must be inline
  (`<ca>…</ca>`, `<cert>`, `<key>`, `<tls-auth>`, `<tls-crypt>`), as in the
  files most providers hand out: the router has no copy of separate files.
* If the file has `auth-user-pass`, enter the username and password in the
  fields next to it.
* snake runs the router's `openvpn` with the provider's options plus its
  own, which win: the interface (`dev ovxN`), `route-nopull` (pushed routes,
  redirect-gateway and DNS are ignored), `script-security 1` (no scripts) and
  `persist-tun`. Directives for routes, DNS, scripts, logging, management and
  privileges are removed from the file. The client logs to the system log
  as `snake-ovxN`.
* Generated files, including the credentials, live in `/tmp/snake-openvpn`
  (mode 0600; nothing is written to flash) and are removed when the client
  stops. A client that exits (wrong password, server unreachable) is started
  again at most every 30 seconds; changing its file or credentials
  restarts it at once.

### Notes

* Saved tunnels are kept in `config.json` and `settings.json` (mode 0600); private keys and
  passwords are shown in the web UI, which needs the API token.
* Disabling a saved tunnel, or deleting it, stops it on **Save & apply**.
  *Emergency disable* leaves running tunnels up but sends no traffic into
  them. Running tunnels stay up across snake restarts and updates.
  `snake uninstall` stops them all.
* Needs the firmware's WireGuard support (kernel module and `wg`) for
  WireGuard and its `openvpn` for OpenVPN; both are on any model that offers
  those VPN clients. Also needs the default 8-bit `mark_mask`.

### Taking over the firmware's VPN clients

Instead of setting each firmware client to "VPN Director" by hand, snake can
run them itself: **Exits → Tunnels → Take over the firmware's VPN clients** (or
`snake takeover`, which previews; `snake takeover --yes [wgc1 ovpnc2 ...]`
does it). For each client you pick:

1. its configuration is copied into a saved tunnel (`wgc1` becomes the next
   free `wgx`, `ovpnc1` the next free `ovx`, named after the client);
2. every policy that listed the client lists the copy instead;
3. the firmware client is stopped and switched off (`wgc<n>_enable=0`, or
   removed from the OpenVPN clients started at boot), so the VPN server
   sees one connection, not two.

From then on the firmware's options for that client (redirect mode, VPN
Director rules, kill switch, DNS) have no effect: the tunnel carries only
what snake's policies send into it. The policies' connections drop for a few
seconds while the copies connect. The firmware keeps the clients' settings,
so turning one back on in *VPN → VPN Client* (and removing the copy) undoes
it.

WireGuard clients are read from NVRAM. OpenVPN clients are read from the
configuration the firmware wrote when it last started the client
(`/etc/openvpn/client<n>/`), with its certificate and key files pasted
inline; a client that was never started since boot must be started once
first. A client taken over twice is not copied twice.

## Snakey tunnels (experimental)

[Snakey](https://github.com/irisariuan/snakey-protocol) is a family of
five tunnel protocols, named after snakes. snake carries it inside the
daemon, in both directions: tunnels under **Exits → Tunnels**, the server under **Devices → Snakey server**.

| Protocol | Underneath | Good for |
| --- | --- | --- |
| **Mamba** | Noise over plain UDP, like WireGuard | the fastest to connect: its first packet already carries data |
| **Krait** | Mamba to a server without an open port, found through a meeting point | servers behind a router you cannot change; outgoing tunnels only |
| **Cobra** | Noise over several TCP connections | networks that block UDP; faster than Boa |
| **Viper** | HTTP/3 (QUIC) over UDP | looking like ordinary web traffic |
| **Boa** | a WebSocket over TLS, on TCP | networks that block UDP; slower |

**Out: the router connects to a Snakey server.** Up to 4 saved tunnels
(`skx1`–`skx4`). Paste the server's invite line (`snakey-invite:...`) as
the configuration and save: the router makes its own key pair and shows
its **device code** (its pin and, when the server offers Mamba, its
Mamba key), which the server's owner adds (`snakey device add` there,
which asks for the code; on another Snake router "+ Add device"). **Protocol** picks what the tunnel uses:
**Automatic** tries what the server offers in its order, or one protocol
only. A policy then uses the tunnel like any saved tunnel. While it is not connected its health is "down", so a policy's
fallbacks take over. Add `"congestion": "bbr"` to the configuration for
BBR on what the router sends; the default is none, like WireGuard.

**In: devices connect back to the router** (`snakey_server`). Choose
the protocols the router offers: **Viper** on UDP port 4443 (on by
default), **Boa** on the same TCP port, **Mamba** on UDP port 7443. Devices
try them in the order Mamba, Viper, Boa. The router gives each allowed device an address in `10.99.0.1/24`, and lets it
reach the home network and, with **Devices send: everything**, the
internet through the router. **Home networks** chooses which of the
router's networks may open connections to connected devices: only the
main network unless you tick others (guest networks are not let in by
default; a network that shares the main network's bridge follows it).
Connected devices can open connections to every home network either
way. Add a device by its name and pin (and its
Mamba key, for Mamba), then
**Show the invite** and give that line to the device. **DNS for
devices** is **Use router DNS** by default: devices are told to ask the
router at its tunnel address, and the router's dnsmasq answers on the
tunnel interface, so home names work and the DNS rules of your policies
apply (other choices: your own list of servers, or none). **Regenerate
the invite** makes a new one: the old invite stops working, and every
device that joined with it must be set up again with the new invite
(the devices in the list stay allowed). The router needs
a name or address that reaches it from outside (the DDNS name is used
when there is one). Connected devices show as `snakey: <name>` in the
device picker, so policies apply to them. Adding or removing a device
keeps the others connected; other changes restart the server, and
devices connect again within a few seconds (a Mamba device runs a new
handshake once its packets go unanswered). **UDP offload** (on by
default, also on each outgoing tunnel that has Mamba) lets the kernel
join and split Mamba's packets (UDP GSO/GRO), about 20% faster. The
server card shows what the kernel took: the RT-AX models' Linux 4.19
can join outgoing packets but not incoming ones, and Snakey falls back
by itself.

Limits: tunnels live inside the daemon, so they reconnect when it
restarts or updates, and a one-shot `snake apply` does not run them.
The server is IPv4 only inside the tunnel. Snakey runs in userspace and
costs far more CPU per megabit than kernel WireGuard.


## Policies

A policy is:

* **Tunnels**, in priority order. The first healthy one is used. Later ones are
  failover backups.
* **Match**: [rules](#domain-rules) (domain rules, `asn:`, `cidr:`), [rule lists](#rule-files-and-rule-lists)
  it includes, and/or devices (MACs, IP addresses or subnets, or groups of them;
  see [VPN server clients](#vpn-server-clients)).
  * destinations only → those destinations, for every device
  * devices only → the **whole device** (most reliable for TV apps)
  * both → those destinations, only for those devices
  * device groups that are all empty → the policy does nothing until one has a
    device; the Overview page says so. Deleting the last group of a policy turns
    the policy off
* **Excluded devices** (optional): devices or groups the policy never
  handles, also when they belong to an included group or subnet. With
  destinations only, this means "every device except these". An excluded
  device is not routed into the policy's tunnel (nor by its WebRTC tracking
  or SNI proxy), not blocked by its `drop:` rules, and not under its leak
  protection; other policies still apply to it. DNS for policy domains is
  resolved the same way for every device, because the router's DNS does
  not know which device will connect.
* **Kill switch**: if no tunnel is usable, block instead of falling back to WAN.
* **Expected exit country**: a tunnel whose exit country differs (for example,
  the VPN reconnected to another server) counts as failed for this policy.
* **Leak protection** toggles, below.

Policies are evaluated top to bottom; the first match wins.

## Domain rules

One rule per line:

| Rule | Matches |
|---|---|
| `example.com` | `example.com` and every subdomain |
| `.example.com` | subdomains only, not `example.com` |
| `=example.com` | exactly `example.com` |
| `*.example.com` | `*` = any text within one label: `a.example.com`, not `a.b.example.com` |
| `**.example.com` | `**` = any text across labels: `a.example.com`, `a.b.example.com` |
| `cdn-?.example.com` | `?` = one character (not a dot) |
| `api-*.*.example.com` | wildcards can appear anywhere |
| `~nflx` | any name containing `nflx` |
| `/^ipv4-c\d+-.*\.oca\.nflxvideo\.net$/` | RE2 regular expression, case-insensitive (`re:...` also works) |
| `!=ads.example.com` | exclusion: any rule prefixed with `!` |
| `drop:ads.example.com` | **block**: any domain rule after `drop:` (`drop:**.tracker.net`, `drop:~adserver`, `drop:/re/`) |
| `drop:or:(ads.com, track.com)`, `drop:and:(~ads, not:ok.com)` | **block by an [expression](#conditional-rules-if-then-else-finally)**: any of the names; names with "ads" in them, but not `ok.com` |
| `drop:asn:1234`, `drop:cidr:198.51.100.0/24` | **block** an autonomous system or an address range / single IP (`drop:ip:` also works) |
| `session:**.akamaized.net` | **device session**: any domain rule after `session:`; its answers are routed only for the device that looked the name up ([below](#device-sessions)) |
| `session[ttl=10m;onlookup=1]:x.example` | session with [options](#session-options) |
| `drop[type=pretend]:ads.example.com`, `drop[type=reject]:cidr:198.51.100.0/24` | **block, choosing the drop mode for this rule**: `pretend` = the connection opens and is never answered, `reject` = refused at once (see "Drop mode" below); without `type=` the policy's setting applies |
| `drop[blockDNS=true]:ads.example.com` | **block the lookup too**: the policy's devices are told that there is no such name, and no DNS server is asked (see "Lookups of blocked names" below) |
| `route[matchReverseDNS=true]:**.example.net` | **match addresses nobody looked up** by their reverse DNS name ([below](#reverse-dns-names)); names that are looked up are matched as with plain `route:` |
| `drop[share=kids]:ads.example.com` | **drop session**: blocked only for the device that looked the name up, plus the `share=` devices ([options](#session-options)) |
| `if:netflix.com;then:route:**.akamaized.net;else:drop:**.akamaized.net` | **conditional rule**: route or drop sessions per device ([below](#conditional-rules-if-then-else-finally)) |
| `com` | rejected: a bare top-level domain would route everything (`**.com` if you really mean it) |
| `# comment` | ignored; a trailing ` # comment` is allowed too (except in regexes) |

* **Connections keep their route.** Only new connections are matched against
  policies. A connection that started on WAN stays on WAN when its
  destination later joins a policy set (shared CDN addresses are answered for
  many names), because moving it would send its WAN NAT binding into the
  tunnel and stall it. The next connection to that address follows the
  policy. Failover clears policy connections so they move to the new tunnel. A connection that went into a tunnel is recognised by its NAT address
  (the tunnel's own address), so it stays in the tunnel even if another
  firmware component rewrites its conntrack mark.
  Accelerated packets reported as INVALID or UNTRACKED keep their existing
  route too; only NEW connections are evaluated against policy destinations.
  Existing WAN connections are recognised by their NAT address before marks
  are restored: firmware can overwrite a WAN connection mark with bits that
  look like a VPN policy, even with Adaptive QoS disabled.
* **Exclusions** veto a policy for that answer. A later policy can still match it.
* **Drop rules** block instead of route. DNS still answers, but the answered
  addresses go into the policy's drop set (`SNK_<id>_x4/6`; `drop:asn:` and
  `drop:cidr:` ranges go into `SNK_<id>_z4/6`), and the router rejects
  connections to them from the policy's devices, or from the whole LAN for a
  destination-only policy. TCP gets a reset and other traffic an ICMP error,
  so apps fail at once instead of timing out. This applies on IPv6 too, even
  when the policy leaves IPv6 alone.
  * Within a policy, `!` exclusions come first, then drop rules, then include
    rules: `drop:ads.example.com` blocks `ads.example.com` even if
    `example.com` routes the rest, and `!=ok.ads.example.com` still exempts
    that one name. `!drop:...` is an error; write the plain `!` rule.
  * `drop:or:(...)`, `drop:and:(...)` and `drop:not:...` take the
    expressions of [conditional rules](#conditional-rules-if-then-else-finally)
    and are drop rules like any other: for every device, with the same
    options. They are for names: `asn:` and `cidr:` go on lines of their own.
    What `not:` excepts is excepted for the whole answer, as with `!`:
    `drop:and:(~ads, not:ok.com)` does not block `ok.com` when that is an
    alias (CNAME) of `ads.cdn.net`. Such a rule may span lines while its
    parentheses are open. An older snake does not start with a configuration
    that has such a rule: remove it before you go back to an older version.
  * Drop rules do not change what a policy routes: a whole-device policy with
    only `drop:` lines still routes the whole device.
  * Blocking is by address. A CDN address shared by a dropped name and an
    allowed one is blocked for both.
  * Plain `drop:` domains are also handled by dnsmasq; wildcards, keywords,
    regexes and CNAME matches need the DNS inspector.
  * **Lookups of blocked names**: a plain `drop:` rule does not stop the DNS
    lookup, so the router's DNS server still sees the name.
    `drop[blockDNS=true]:ads.example.com` (saved as `blockdns=1`) refuses the
    lookup as well. The daemon reads the DNS queries (port 53, whichever
    server is asked) of the policy's devices from an NFQUEUE in the raw
    table, drops those for the name and answers "no such name" itself; over
    TCP it resets the connection, also when it cannot read what is sent there.
    Other devices are not affected.
    * For domain rules and for `drop` actions of conditional rules, where it
      holds while the rule blocks the name for the device. Not for `asn:` and
      `cidr:` (which names lead to an address is only known after the lookup)
      and not with `ttl`, `onlookup`, `share` or `set`.
    * The router learns a name's addresses from its lookups. When it refuses
      them all, it does not know them: a device that has an address from
      before, or from an encrypted lookup, can still connect. To block those
      too, turn on reading of server names (SNI) and block encrypted DNS in
      the policy's leak protection.
    * It goes by the name that is asked. A name that is an *alias* of a
      blocked one is still looked up; the connection is blocked.
    * Lookups over DoT or DoH are not seen: block those in the policy's leak
      protection. While the daemon is not running, names are looked up as if
      the option were not set.
    * It needs NFQUEUE and the raw table in the kernel. *Test a domain* says
      when a router cannot do it.
  * **Drop mode**: what the device sees of a blocked connection. Each rule
    can choose with the `type=` option, `drop[type=pretend]:ads.example.com`
    or `drop[type=reject]:...` (domain rules, `asn:` and `cidr:`; also with
    the drop session options, `drop[ttl=10m;type=pretend]:...`, and on drop
    actions of conditional rules). A rule without `type=` follows the
    policy's "Blocked connections" setting under Rules (`drop_mode` in the
    configuration). `type=` alone does not make a rule a drop session: it
    still blocks for every device.
    * `reject` (the default): refused at once, as described above.
    * `pretend`: the connection is **created and then stays silent**. The
      addresses of rules that pretend go into the policy's hold sets
      (`SNK_<id>_h4/6`, ranges `SNK_<id>_k4/6`) instead of its drop sets. New
      TCP connections to them and to drop sessions that pretend are redirected
      (nat `SNAKE_K<id>`) to the daemon's drop sink, a listener on the port
      after `sni_proxy_port` (5341). It completes the handshake, reads and
      discards what the device sends, and never answers, so the app waits
      for its own timeout instead of learning that it is blocked. A
      connection the SNI proxy blocks by server name is held the same way.
      Everything else (UDP, QUIC, ICMP) is discarded without an ICMP error.
    * The sink holds at most 512 connections, each for at most 10 minutes;
      beyond 512 the oldest is closed. The Overview page shows how many are held.
    * The block never depends on the sink: without the daemon the port is
      closed and the router refuses the connection itself; on IPv6 without
      NAT, and during one-shot applies (firewall restarts, until the daemon
      applies again within 30 seconds), blocked connections are discarded
      without any answer.
    * Blocking is by address: an address that one rule refuses and another
      pretends for is in both sets, and pretending wins for TCP.
* **Redirect rules** connect to another server in place of a site's own:
  `redirect:old.example.com;to:new.example.com` (or `;to:192.0.2.10`). The
  long form is `redirect[mode=connect]:`.

  ```
  device looks up old.example.com
            │  read before anybody is asked, as with blockDNS
            ▼
  snake looks up new.example.com  the way the policy asks for its names,
            │                     not at all while names go through a tunnel
            │                     that is down
            ▼
  device gets new.example.com's address, which first joins the policy's set
            │
            ▼
  connection takes the policy's tunnel, or stops at its kill switch
  ```

  * In front stands a site with its subdomains, or any other domain rule;
    behind `to:` one name or one address. `!` and `drop:` rules come first (one in
    an `if:` rule while its condition holds), and a `drop:` rule about the new
    site blocks it too.
  * The device still says the old name, so a secure site needs a certificate
    for the old name on the new server, unless the old name is on the policy's
    list of intercepted sites and interception is on for the device or the policy. The
    device then gets the router's own certificate, with nothing more to set up:

    ```
    device ── old.example.com ──► router ── new.example.com ──► new server
              router's certificate          its own certificate, always checked,
                                            through the policy's tunnel
    ```

    The new server is first asked as the old name; if it cannot prove to be
    that, it is asked as the new one, and the names in requests, redirects and
    cookies are changed on the way. It gets what the browser keeps for the old
    name (cookies, sign-ins), so lead only to servers you trust. The policy need
    not have `sniff_sni`. This is done on the router, also with a helper device,
    for ports 443 and 80 (`http://`, where the new server is asked for the new
    name at once and cannot prove who it is) and internet addresses. A device may have to look the name up
    again first (up to a minute). When the rule changes, the open connections to
    the site end. Devices get only the IPv4 addresses of the new site, if it has
    any: the router tells devices apart by their address, and those for IPv6
    change.
  * Nobody is asked for the old name, so it need not exist. IPv6 addresses are
    given only while the policy carries IPv6. On a router without a raw table
    for IPv6, lookups sent over IPv6 are not redirected.
  * `redirect[mode=connect]:` is the same rule. `mode=browser`, which sent the
    browser itself to the other site, is gone. A rule that still has it is kept
    and blocks its site, but not the one it led to, like a
    `drop[blockDNS=true]:` rule (so before other `redirect:` rules); the
    editor says so.
  * `redirect:203.0.113.7;to:192.0.2.10` starts from an address or a range
    (`203.0.113.0/24`) and leads to an address or a site. The policy takes the
    connections to it as if they were in its IP ranges, and the firewall then
    changes where they go (DNAT), so they still take the tunnel or stop at its
    kill switch. A site behind `to:` is looked up again about every minute (only
    every 15 minutes, or not at all once its address is known, while the policy's
    tunnel is disconnected because nothing uses it); while its
    address is not known, the connections are refused. Both must be internet
    addresses, of the same kind (IPv4 or IPv6), and IPv6 needs a policy that
    carries it: while IPv6 is *off* there, or no tunnel is up and the kill switch
    is off, IPv6 connections go to the old address directly. The firewall sees no
    names, so `!` rules and other redirects for a site do not help it at such an
    address. The policy's own `drop:` rules for names and addresses do;
    drop sessions (`drop[...]:`) do not. A changed rule restarts the policy's open
    connections.
  * Not in rule lists, which may come from elsewhere.
  * It works on lookups that snake can read: block DoT and DoH in the policy's
    leak protection. A lookup over TCP is reset. While the daemon is not running,
    or without NFQUEUE and the raw table, devices reach the old site itself, by
    the policy's way. *Test a domain* says so.
  * A device gets an address only once it is in the policy's set; until then the
    lookup fails.
  * An older snake does not start with a configuration that has such a rule.
* **CNAME chains**: when on (the default, per-policy toggle), a rule also
  matches when any name in the answer's CNAME chain matches. For example,
  `play.partner.tv → x1.cdn.nflxvideo.net` is caught by `**.nflxvideo.net`, and
  `**.akamaized.net` catches services that CNAME into Akamai.
* **Resolve via tunnel** applies to each rule's literal suffix: `nflxvideo.net`
  for `**.nflxvideo.net`, `oca.nflxvideo.net` for the regex above. Keywords and
  unanchored regexes have no suffix, so their DNS is resolved normally.

The policy editor has a live checker that flags bad lines and tests a name
against the rules. *Diagnostics → Test a domain* shows the real CNAME chain and
which rule matched.

## Rule files and rule lists

Rules can live in **rule lists**: named, reusable `.rules` files that any
number of policies include. A policy's own rules and those of all its lists
are merged. An exclusion anywhere applies to the whole policy.

```
# snake rules v1
@name Netflix
@description Netflix streaming
@source https://example.com/netflix.rules

# domains
netflix.com
**.nflxvideo.net
/^ipv4-c\d+-.*\.oca\.nflxvideo\.net$/
!=ads.netflix.com

asn:2906
cidr:23.246.0.0/18
ip:198.38.96.1
```

| Line | Meaning |
|---|---|
| domain rule | anything from the table above |
| `asn:2906` / `asn:AS2906` | all prefixes announced by that AS |
| `cidr:1.2.3.0/24`, `ip:1.2.3.4` | address range or single address |
| `@name`, `@description`, `@source` | list metadata; `@source` enables *Refresh* |
| `# ...` | comment (kept) |

**Import** from a file or a URL, in the web UI (*Library → Rule lists*, or *Import
file* in a policy's rules editor) or with `snake rules import`. Lines from
other list formats are converted:

| Format | Example | Becomes |
|---|---|---|
| AdGuard / AdBlock | `\|\|example.com^` | `example.com` |
| hosts | `0.0.0.0 example.com` | `=example.com` |
| dnsmasq | `server=/a.com/b.com/1.1.1.1`, `ipset=/a.com/SET` | `a.com`, `b.com` |

Invalid lines are skipped and reported.

**Export** a list or a policy (with or without its lists inlined) as a
`.rules` file.

**Editor.** Both *Library → Rule lists* and the policy editor use a built-in
editor for the format:
* syntax highlighting (wildcards, regexes, exclusions, ASNs/CIDRs, directives, comments)
* line numbers, with errors and warnings marked in the gutter and listed below (click to jump)
* live validation as you type, with a summary of rule kinds and counts
* suggestions while you type, as in the apps: rule words, options in brackets with their values, your device groups (arrow keys, then Enter or Tab; Ctrl+Space asks for them)
* a *test a name* box showing which rule matches or which exclusion vetoes
* *Tidy* (canonical formatting and de-duplication), import/append file, export
* Ctrl/Cmd+S to save, Tab inserts spaces

CLI:

```
snake rules list
snake rules check netflix.rules                  # file:line: error ... (exit 1 on errors)
snake rules import netflix.rules [--name NAME]   # or a URL; --no-convert to disable conversion
snake rules export Netflix -o netflix.rules
snake rules export --policy "Netflix US" --expand
```

### How matching works

* **Plain domain rules** (`example.com`) are also written as dnsmasq
  `ipset=` lines. They keep working even if the daemon is down.
* **The DNS inspector** handles everything else (and CNAME chains). It reads
  dnsmasq's answers to LAN clients (UDP and TCP) from an NFQUEUE on the
  router's OUTPUT path, matches every name in the answer, and adds the A/AAAA
  addresses to the set of every policy whose rules match (each policy's set
  applies to its own devices). Only then does it release the
  answer, so the client's first connection is already routed.
* **Latency.** Every DNS answer to the LAN passes through the inspector, so
  it is built to stay out of the way of names no policy routes:
  * Plain domain rules (`example.com`, `.example.com`, `=example.com`) are
    looked up in a hash index by the name and its parent domains. Only
    wildcards, keywords and regexes are tested one by one. 20,000 rules cost
    microseconds per answer.
  * Answers that need no set change are released immediately. Answers with
    new addresses are handled by a pool of workers, so a slow update never
    holds up other lookups.
  * Set entries are added over netlink (tens of microseconds) instead of by
    running the `ipset` tool (milliseconds). If the kernel rejects that,
    snake falls back to the tool; Overview shows *ipset netlink yes/no*.
* **Fail-open queue**: if the daemon stops, answers pass straight through.
* **Exclusions disable the dnsmasq fast path** for a policy, because dnsmasq
  cannot honour them.
* **Without NFQUEUE** in the kernel, only plain domain rules work (exclusions
  are ignored). Overview and the leak audit say so.
* **TCP DNS answers** (used when a UDP answer is truncated, or by clients set
  to always use TCP) are reassembled from the connection's segments: the
  segment that completes an answer is held until its addresses are in the
  set. A connection that was already open when the daemon started, or that
  loses a segment, is passed through uninspected.

## Leak protection

| Toggle | What it does |
|---|---|
| Resolve via tunnel | `server=/domain/<resolver>` in dnsmasq, and an `ip rule` sends the router's queries to that resolver through the policy's tunnel. CDNs then pick servers near the VPN exit, not near you. The router can talk to the resolver in plain DNS, **DNS over TLS** or **DNS over HTTPS** (see below). |
| Hijack DNS | Redirects port 53 from scoped clients to the router, so devices with hardcoded DNS (e.g. `8.8.8.8`) are still seen by dnsmasq. |
| Block DoH | Rejects TCP/UDP 443 to the dedicated addresses of known DoH resolvers (8.8.8.8, 1.1.1.1, Quad9, AdGuard, NextDNS, ...). When DoH is blocked for the whole LAN (a destination-only policy, or Settings → *Always*), DoH hostnames such as `dns.google` also get NXDOMAIN from dnsmasq, so browsers fall back to normal DNS. Addresses are never learned from DNS answers: names like `dns.google.com` share addresses with ordinary Google sites, and blocking those cut Google downloads. Also answers the Firefox and iCloud Private Relay canary domains with NXDOMAIN (network-wide, Settings → *DoH canary*). All three lists are editable, below. |
| Block DoT | Rejects port 853 (DoT/DoQ), so Android "Private DNS" falls back to normal DNS. |
| Block QUIC | Rejects UDP 443 (optional). |
| Route HTTPS by server name | HTTPS connections no set matched go through snake's transparent SNI proxy, which routes them by the name in the TLS ClientHello. Lets devices keep DoH/DoT. See below. |
| IPv6 | *tunnel*: route IPv6 through the tunnel if it has IPv6, else reject IPv6 policy traffic so clients fall back to IPv4. A tunnel "has IPv6" when its interface has an IPv6 address **and** IPv6 works through it: the health check also completes a TLS handshake over IPv6 (a browser-sized hello out, certificates back, so paths that only pass small packets fail too), so an IPv6 address or `::/0` in the config of a provider that carries IPv4 only is detected (Overview shows *IPv6 not working*) and treated as no IPv6. *block*: always reject. *off*: untouched. |
| WebRTC | See below. |

**Settings → DNS** can override *Block DoT* and *Block DoH* router-wide, each
on its own: *Per policy* (the toggles above), *Always* (blocked for every
device on the LAN, whatever the policies say) or *Never* (allowed everywhere;
devices that use it bypass snake's domain rules).

The lists behind *Block DoH* and the canaries are editable presets in
**Settings → DNS**: *DoH resolver addresses* (IPs or CIDRs, IPv4 and IPv6),
*DoH hostnames* and *Canary domains*. Each starts as snake's built-in list,
grouped by provider. Untick a group, or put `#` in front of a line, to stop
blocking it without losing it; add your own entries on new lines; *Restore
defaults* brings back the built-in list. If an app or service stops working
with DoH blocking on (for example an Apple service that needs iCloud Private
Relay), switch off the matching group. In the config file they are
`settings.doh_addresses`, `settings.doh_domains` and
`settings.canary_domains`; a missing list means the preset, an empty one
blocks nothing. `GET /api/presets/doh` returns the presets.

"Scoped clients" means the policy's devices. For destination-only policies it
means the whole LAN, because any device might reach those destinations.
"The LAN" includes the clients of the router's own VPN servers, below.

### VPN server clients

Clients connected to the router's VPN servers are covered like LAN devices.
*Settings → Client interfaces* (`lan_interfaces`) lists the iptables
interface patterns snake treats as clients; the default is
`br+ wgs+ tun2+`:

| Pattern | Clients |
|---|---|
| `br+` | LAN, guest networks, and OpenVPN servers in TAP mode (bridged into br0) |
| `wgs+` | WireGuard server peers (`wgs1`, default subnet 10.6.0.0/24) |
| `tun2+` | OpenVPN servers in TUN mode (`tun21` 10.8.0.0/24, `tun22` 10.16.0.0/24) |

Configurations from before this version that still had the old default
(`br+`) are moved to the new one; a customised value is kept. Remove a
pattern to leave those clients alone.

For VPN server clients:

* Destination-only policies, leak protection, DNS inspection and the SNI
  proxy apply to them like to any LAN device.
* They have no MAC address at the router, so device-scoped policies select
  them by **IP address or subnet**: `10.6.0.2` for one WireGuard peer,
  `10.8.0.0/24` for every client of an OpenVPN server. The device picker
  lists WireGuard peers and OpenVPN client subnets from the router's
  settings. An address only matches its own family: add a peer's IPv6
  address too if it has one, or its IPv6 traffic is not matched (set the
  policy's IPv6 to *block* to make it fall back to IPv4).
* DNS hijacking DNATs their port-53 traffic to the router's LAN address
  (dnsmasq may not listen on the VPN server's own address). IPv6 DNS of VPN
  clients is not hijacked.
* The VPN server must let its clients reach the Internet (*Client access:
  LAN + Internet* / *Internet only*), or the firmware drops their traffic
  before it can be routed into a tunnel.
* With *Internet only*, the firmware lets an OpenVPN server's clients reach
  nothing on the router itself except the DNS servers it advertises. What
  snake redirects to the router for them (hijacked DNS, HTTPS on its way
  to the SNI proxy) is accepted by snake's own `SNAKE_IN` chain in
  `filter INPUT`, as redirected connections only: the router's ports stay
  closed to those clients otherwise.
* A VPN provider can hand a tunnel the same private range the router's
  VPN server uses (10.8.0.0/24 is the customary OpenVPN default on both
  sides). The router then has two routes for that range and sends the
  replies for the VPN server's clients into the tunnel: those clients get
  no Internet at all, while LAN devices and the other VPN server keep
  working. snake cannot renumber either side; it shows a warning on the
  Overview page and in `snake status` naming the two interfaces. Change the
  VPN server's subnet (*VPN → VPN Server*), for example to 10.9.0.0.

### Encrypted DNS through the tunnel

With *Resolve via tunnel* on, pick how the router talks to the policy's
resolver:

| Protocol | What goes through the tunnel |
|---|---|
| Plain DNS (default) | UDP/TCP 53. The tunnel encrypts it on your ISP link; the resolver's network sees it in clear. |
| DNS over TLS | TLS to `<resolver>:853` (RFC 7858). |
| DNS over HTTPS | HTTPS POST to `https://<name><path>` at `<resolver>:443` (RFC 8484). |

Plain DNS stays in the router's dnsmasq, which binds its upstream queries
to the selected tunnel interface. Snake does not start a plain-DNS listener.

For DoT and DoH the daemon runs a small forwarder per policy on loopback.
`dns_forward_port + policy id` is a preferred port; mDNS port 5353 and occupied
UDP/TCP ports are skipped automatically. Overview shows the actual listener.
Only successfully bound endpoints are published to dnsmasq. If a listener
cannot start, its policy domains are handled locally without forwarding;
other policies continue to work.

The forwarder dials the resolver **by IP**, with a socket mark selecting
the policy's active tunnel, so no bootstrap lookup is needed. Multiple policies
may use the same resolver IP through different tunnels; ordinary router DNS
traffic to that resolver is not diverted. The certificate is checked against *Certificate name*, which is filled
in for well-known resolvers (Quad9, Cloudflare, Google, AdGuard, OpenDNS,
Mullvad). Connections are reused, and the Overview page shows queries, latency
and errors per policy.

If the resolver can't be reached, lookups for those domains fail with
SERVFAIL. They never fall back to plain DNS. While the daemon is stopped,
those domains don't resolve (the watchdog restarts it within a minute; *Emergency
disable* removes the dnsmasq lines). Other domains keep using the router's
normal DNS settings.

### Routing HTTPS by server name (SNI sniffing)

Domain rules normally work by watching the router's DNS answers. A device
using DNS over HTTPS or DNS over TLS hides its lookups, which is why the
policies block DoH and DoT by default. With *Route HTTPS by server name* on,
the policy's domains are also recognised in the connections themselves, so
DoH/DoT can stay allowed (Settings → DNS → *Never*, or the policy toggles
off).

How it works:

* New TCP 443 connections from the policy's devices (the whole LAN for a
  destination-only policy) that **no policy claimed** (not in a set, not a
  routed device) are REDIRECTed to a proxy in the daemon
  (`sni_proxy_port`, default 5340). Connections the kernel already routes
  never touch it.
* The proxy reads the TLS ClientHello, which carries the server name (SNI)
  in clear text, and matches it against the domain rules (wildcards,
  regexes, keywords, exclusions, `drop:`). Nothing is decrypted: the bytes
  are relayed unchanged and the client verifies the real certificate.
* It dials the original destination itself. On a match the socket carries
  the policy's fwmark, so the policy's routing table applies: the active
  tunnel, the kill switch, or WAN when the policy has neither. Anything else
  is dialled without a mark and leaves via WAN as before. A `drop:` match
  resets the connection.
* A matched destination is added to the policy's domain set (as a DNS answer
  would be), so later connections to it take the fast kernel path, and a
  WebRTC session window is opened for the client.
* **QUIC (HTTP/3)** is routed by server name too, without a proxy. Its
  first packets (Initial packets) are encrypted with keys anyone can derive
  from the packet itself (RFC 9001), so snake decrypts them and reads the
  ClientHello inside, as for TCP:
  * The first UDP 443 packets of new flows from the policy's devices are
    queued to the daemon from the `raw` table (NFQUEUE, before connection
    tracking). Browsers split a ClientHello with post-quantum key shares
    over two or three packets; they are held until it is complete, usually
    microseconds later.
  * On a match the destination is added to the policy's set (or a session
    starts) **before** the packets are released, so the policy's own
    rules route the connection from its first packet and policy order is
    kept. `drop:` matches are released into the drop set, so the router
    rejects them and the browser falls back to TCP at once. ECH modes apply
    as for TCP (*Drop* drops the packets; *Route* marks the connection
    without learning the CDN address).
  * Unmatched QUIC, and UDP 443 traffic that is not a readable QUIC Initial
    (other protocols, unknown QUIC versions), goes on unchanged, via WAN
    unless a policy claims it, like non-TLS TCP.
  * Flows that had a reply are remembered in `SNK_QF4/6` (client address
    and port, server address; 2 minutes), so their packets skip the queue:
    each connection costs the daemon a few packets, not its whole
    transfer.
  * QUIC v1, v2 and draft-29 are read. It works on IPv6 even without
    `ip6tables` NAT, since nothing is redirected.
  * Needs NFQUEUE, the `raw` table and the `hash:ip,port,ip` ipset type
    (see the Overview page). Without them, unclaimed QUIC is **rejected**
    for those devices instead, so browsers fall back to TCP, which is
    sniffed.

What it costs and where it stops:

* **Router CPU.** Every unclaimed HTTPS connection of those devices is
  terminated on the router and relayed (with `splice`, so data stays in the
  kernel). Expect lower throughput than the kernel path and no hardware
  acceleration for those connections; for a destination-only policy that is
  most of the LAN's HTTPS. Prefer device-scoped policies.
* **Encrypted Client Hello (ECH)** encrypts the real server name behind a
  public one (e.g. `cloudflare-ech.com` for every ECH site on Cloudflare).
  Each policy chooses what happens to its devices' ECH connections
  (*Encrypted Client Hello* in the policy editor, `ech` in the config):

  | Mode | What happens |
  |---|---|
  | **Relay** (`relay`, default) | Routed by the **public name** like any other connection: add it to the policy (`cloudflare-ech.com`) to send them through its tunnel, which then carries all ECH traffic to that CDN, or leave it out and they go on to the next policy (via WAN if none takes them). `drop:` rules for the public name apply. Once the destination is learned, other connections to that CDN address follow it too. |
  | **Drop** (`drop`) | **Reset**, so a hidden name cannot get past the policy's `drop:` rules. Browsers using DoH do not retry without ECH, so sites behind ECH-enabled CDNs (much of Cloudflare) stop loading on those devices. ECH adds no risk to the router or the network: only choose this if you rely on `drop:` rules for blocking. Later policies do not get the connection. |
  | **Route** (`route`) | **All through the tunnel**, whatever the public name, so sites hidden behind ECH cannot get around the policy. Also catches ECH sites you did not add. Rules for the public name (`drop:` rules included) still apply first, and later policies do not get the connection. The shared CDN address is not learned, so connections to it without ECH are still matched by their own name. |
  | **Passthrough** (`passthrough`) | **Left alone**: relayed via WAN untouched. The policy does not route them by the public name and its `drop:` rules do not apply to them. Later policies do not get the connection either. |

  When several policies cover a device, they are tried **in policy order**
  and the first that takes the connection decides. Drop, Route and
  Passthrough take every ECH connection (Route after checking its own
  rules); Relay takes it only when its rules match the public name, and
  otherwise passes it on to the next policy. With no taker, it goes via
  WAN. So a Drop policy only resets ECH connections that no earlier policy
  took: put it first if its `drop:` rules must not be bypassed. The Overview page
  counts ECH connections, and how many were dropped, routed or passed
  through.

  Chrome and Firefox also send a **made-up ECH extension** to every site they
  have no ECH configuration for (RFC 9849, section 6.2), and nothing in the
  packet tells it from a real one. Such a connection names its site openly
  and is matched like one without ECH. To find out, the proxy asks the site:
  it opens a connection of its own with a made-up extension for the same
  name. A site that does ECH must answer with its current configurations;
  only if one of them has this very name as its public name may the
  connection hide another. The site is asked only when the answer matters
  (Drop, Route, Passthrough, or the interception experiment), through a
  policy that takes the connection, and its answer is kept for an hour per
  name and address. The question shows the site's name on the network, as the
  device's own connection does. Where the router would intercept the
  connection and hide the name on its own one, the question hides it too: the
  site's ECH configuration is looked up first and used for it. The first connection to a site waits for it: one more TLS
  handshake, 5 seconds at most. QUIC does not ask: where the answer matters
  and is not known, it is dropped, so the device goes on over TCP (*Route*
  keeps it in the tunnel). A site that gives no valid answer is asked again
  after a minute. Until then Drop refuses the connection and Route sends it
  through the tunnel, while Passthrough follows the rules for the name, if
  there are any; a `drop:` rule for it always applies. The counter in the
  Overview page includes made-up ECH.

  Older configs convert by themselves: `refuse_ech: true` becomes Drop,
  anything else Relay (`refuse_ech` is kept in step for older versions).
* **Only TLS on port 443.** Other ports, plain HTTP, and non-TLS protocols
  on 443 (sent via WAN after 5 seconds of silence) are not routed by name.
* **IPv6 through an IPv4-only tunnel.** A device connecting over IPv6 has
  its connection to the proxy open before the proxy knows where it belongs,
  so it can no longer fall back to IPv4 by itself. When the policy's tunnel
  cannot carry IPv6 (or its IPv6 turns out not to answer), the proxy resolves
  the server name through the policy's DNS and connects over IPv4 instead.
* **IPv6** HTTPS over TCP is sniffed only when `ip6tables` has NAT.
  Without it, IPv6 HTTPS of devices using encrypted DNS bypasses the domain
  rules (the leak audit says so); IPv6 QUIC is still read.
* **Daemon down.** The redirect is removed when the daemon stops normally.
  It also depends on a heartbeat: the daemon refreshes the `SNK_UP4/6`
  sets every few seconds, and HTTPS is redirected only while they are
  filled. If the daemon dies (a crash, the kernel's out-of-memory killer),
  HTTPS from those devices is refused for at most 15 seconds, then goes
  on without the proxy (routed only by the sets) until the watchdog
  restarts the daemon, within a minute. What the daemon printed as it
  died is kept in `/tmp/snake-crash.log.1` and logged at the next start.
  The QUIC queue is fail-open too: while the daemon is down, QUIC goes on
  unread.

## Device sessions

A **session** is one device + one address that a policy routes for that
device only. Two things start sessions:

* **`session:` rules**: when a device looks up a name a `session:` rule
  matches (e.g. `session:**.akamaized.net`), the answered addresses are
  routed through the tunnel **for that device only**. They are not added to
  the policy's sets, not saved, and not handed to dnsmasq. The DNS inspector
  holds the answer until the route is in place, so the device's first
  connection already uses the tunnel. The SNI proxy does the same when it
  sees a connection matching a `session:` rule by its TLS server name.
* **WebRTC peers** revealed by a device's STUN during its session window
  ([WebRTC](#webrtc)).

A session lasts **`session_ttl`** (Settings, default 600 s) **after the
device's last connection** to the address: the daemon renews every session
that still has a live connection (it scans `/proc/net/nf_conntrack` every
20 s, which also sees hardware-accelerated flows), so the countdown only
starts once the last connection closed, and a new connection within the TTL
renews it. After it ends, the device's next lookup starts a new one.

* Precedence within a policy: `!` exclusions, then `drop:`, then
  `session:`, then plain rules. So `session:` narrows routing:
  `example.com` plus `session:cdn.example.com` routes `cdn.example.com`
  only per device.
* Use it for shared CDN names: routing a CDN's addresses for every device
  would also send other sites on those addresses through the tunnel, for
  everyone.
* `session:` rules need the DNS inspector (NFQUEUE). Sessions follow the
  policy's devices and excluded devices, and appear in **Activity → Learnings →
  Policy addresses** (kinds *Sessions* and *WebRTC peers*), where they can
  be ended. **Flush learned** ends a policy's sessions.
* Each policy has a session chain `SNAKE_Q<id>` with one rule per device +
  address (at most 4096 per policy), rewritten as sessions start and end.

### Session options

`CMD[SETTING=VALUE;SETTING=VALUE;...]:` sets options on `session:`,
`route:` and `drop:` rules and actions:

| Option | Meaning |
|---|---|
| `ttl=TIME` | this rule's session lifetime instead of `session_ttl`: seconds, or `90s`, `10m`, `1h` (10 s to 7 days). **Negative** (`ttl=-1`, `route` and `drop` only): the session never expires, see `set` |
| `set=1\|0\|toggle` | with a negative `ttl`, what a lookup does to the device's session for each answered address: `1` (default) turns it **on**, `0` turns it **off** (ends a route session for `route`, a drop session for `drop`), `toggle` flips it. Without a negative `ttl` it is rejected |
| `onlookup=0\|1` | `0` (default): the TTL counts from the device's last connection to the address. `1`: it counts from the lookup that started the session; a new lookup renews it, open connections do not |
| `blockdns=0\|1` | `drop` only: `1` also refuses the lookup of the name, see "Lookups of blocked names" above. Does not go with the other options of this table |
| `matchreversedns=0\|1` | `route` only: `1` also matches addresses that no device looked up, by their reverse DNS name, see [Reverse DNS names](#reverse-dns-names). Not with `onlookup=1`, `set=0` or `set=toggle` |
| `share=VALUE` | also route the session for other devices; repeat it for a list (`share=A,share=B`). `global`: every device the policy covers; a **device group** name (`kids`, or `group:kids`); or a **device**: IP address, subnet or MAC. The shared copies start, renew and end with the session, and a live connection from a shared device (one given by address; `global` counts any device) keeps it alive |

Options are separated by `;` or `,`.

**Permanent sessions (`ttl=-1`).** They stay until a `set=0` or
`set=toggle` lookup ends them (or *Flush learned*), whatever the
connections do, and are saved in `sessions.json` so they survive restarts.
`toggle` flips at **every** matching lookup, and devices look names up again
on their own, so it suits names a device looks up on purpose (a "switch"
name) rather than busy sites. A timed rule never shortens a permanent
session.

**Several rules, one address.** When one lookup matches several `route` /
`drop` rules (`route:`, `if:` rules and `drop[...]:` rules), all of them
apply **top to bottom**, so for an address the last one wins: a route
replaces a drop session for the device and address and vice versa, and a
`set=0` below a `set=1` turns it off again. Plain `drop:` (no options) still
blocks before any of them.

**Drop sessions.** A `drop:` rule with options (`drop[...]:`, domain rules
only) blocks per device instead of for everyone: when a device looks up a
matching name, the answered addresses are rejected for **that device** (and
the `share=` devices), and other devices still reach them, e.g. another site
on the same CDN address. A blocked device cannot keep a connection open, so
its TTL counts from its **last blocked attempt** (read from the rule's
packet counters) or, with `onlookup=1`, from the lookup. Plain `drop:`
without options keeps blocking for all the policy's devices. Drop sessions
use a filter chain per policy (`SNAKE_D<id>`) and are listed with the
sessions.

```
session[ttl=2m;onlookup=1]:**.example.org
if:netflix.com;then:route[ttl=30m]:**.akamaized.net
# the whole living room gets the CDN once one device starts Netflix
if:netflix.com;then:route[share=living-room,share=10.6.0.2]:**.nflxvideo.net
# example.tv: a lookup while the device is on netflix.com routes it with no
# expiry; a lookup while it is not ends that
if:netflix.com;then:route[ttl=-1;set=1]:example.tv;else:route[ttl=-1;set=0]:example.tv
# all of ads.example blocked for good, except one name (top to bottom)
drop[ttl=-1]:ads.example
drop[ttl=-1;set=0]:=ok.ads.example
```

### Reverse DNS names

Some programs connect to an address they never looked up, so no name is known
for it. `route[matchReverseDNS=true]:RULE` (saved as `matchreversedns=1`, off
by default, also for `route` actions of conditional rules) asks DNS for the
name of such an address and matches the rule against it:

```
 device ──▶ 203.0.113.80          no lookup seen, no server name read
              │  first packets are held (2 s at most)
              ▼
   "which name has 203.0.113.80?"          ┐ asked only through the
   host.example.net                        │ policy's own tunnel
   "which addresses has host.example.net?" │
   203.0.113.80  ✓ leads back              ┘
              ▼
   the rule matches: device session for the address, into the tunnel
```

* **Only a confirmed name counts.** Whoever owns an address can give it any
  reverse name, so the name must lead back to the same address.
* **Many addresses have no such name, or only a general one** of the hosting
  company (`ec2-203-0-113-80.compute-1.amazonaws.com`), not the name of the
  site. Where you know the addresses, `cidr:` and `asn:` are more exact.
* **Best effort.** An address is asked about for 2 seconds while its first
  packets wait. When the answer comes later, that connection goes on as if the
  option were not set, and only the next one can match. The same holds while
  the policy has no tunnel up, while the daemon is not running, and on a
  kernel without NFQUEUE or the raw table. So do not rely on it as the only
  thing that keeps traffic in a tunnel.
* **Who sees the questions:** the policy's DNS server, through the policy's
  active tunnel, encrypted if the policy's DNS is. They never go out by WAN.
  Private addresses and the networks on the router are never asked about. A
  question also wakes a tunnel that is disconnected for being idle. Answers
  are kept for an hour, failures for a minute.
* **When an address counts as looked up:** for 24 hours after any device was
  answered with it, as long as the daemon runs. After a restart of the daemon
  every address is unknown until the next lookup. With reading of server
  names (SNI) on, port 443 is left to that.
* `!` rules veto here too: `!=host.example.net` keeps that address out. Plain
  rules, `drop:` and `session:` rules do not use reverse names.
* An older version of snake does not load a configuration with this option:
  remove it before you go back.

### Conditional rules (`if:`, `then:`, `else:`, `finally:`)

```
if:COND;then:ACTION;else:ACTION;finally:ACTION
```

`else:` and `finally:` are optional. Each **ACTION** is `route[options]:EXPR`
(the names' answers start [sessions](#device-sessions) through the tunnel
for the device) or `drop[options]:EXPR` (they start [drop
sessions](#session-options): blocked for that device). Options are those of
`session[...]`: `ttl`, `onlookup`, `share`.

* Names matching the **`if:`** condition are routed like plain rules, for
  every device, and snake remembers which addresses they resolved to.
* When a device looks up a name of a branch, the condition is evaluated
  **for that device, at that moment**: an `if:` name counts when the device
  has a **live connection** to one of its addresses (from the kernel's
  connection table).
  * Condition holds: `then:` names get `then:`'s action.
  * Condition does not hold: `else:` names get `else:`'s action.
  * Either way, `finally:` names get `finally:`'s action, checked after the
    branch: a name in both uses the branch.
  * A name no applicable part has is not routed by this rule.
* The latest decision for a device and address wins: a route session
  replaces a drop session for the same address and vice versa (e.g. when the
  device opens the `if:` site after a blocked lookup).
* A plain `route[options]:EXPR` (no `if:`) always starts sessions: `session:`
  with expressions.

Expressions combine domain rules (`example.com`, `.sub`, `=exact`, globs,
`~keyword`, `/regex/`) with modifiers, nested freely:

| Modifier | Meaning |
|---|---|
| `not:X` | X does not hold |
| `and:(X, Y, ...)` | all hold |
| `or:(X, Y, ...)` | any holds |
| `(X, Y, ...)` | same as `and:` (`(X)` just groups) |

In an action an expression tests the looked-up name; in `if:` each domain
rule stands for "the device has a live connection to an address of a name it
matches". Only the non-negated `if:` rules are routed; negated ones are
still watched. A rule may span lines: it continues after a line ending in
`;`, before a line starting with `;`, `then:`, `else:` or `finally:`, and
while parentheses are open.

```
# Netflix video through the tunnel while the device is on netflix.com,
# blocked otherwise; the help site is routed either way.
if:netflix.com;
then:route[ttl=10m]:or:(**.akamaized.net, **.nflxvideo.net);
else:drop:**.nflxvideo.net;
finally:route:=help.netflix.com

# Akamai addresses, per device, while it is on Disney+ or Hulu
if:or:(disneyplus.com, and:(hulu.com, not:=help.hulu.com))
then:route[ttl=5m]:(**.akamaized.net, not:=ads.akamaized.net, and:(not:~ads, ~cdn))
```

* Precedence within a policy: `!` exclusions, `drop:`, `session:`, `if:`
  names, branch names, then plain rules.
* The condition is checked when the branch name is looked up. If a page
  looks it up at the same moment as the `if:` site, before any connection
  to that site exists, that lookup gets the `else:` branch; the next one
  after the connection opened gets `then:`.
* Addresses count for an `if:` rule for 24 h after the last answer that gave
  them. Conditional rules need the DNS inspector; the SNI proxy applies them
  to connections by server name too.
* **Older form.** `route[options]:EXPR;if:COND` was replaced. Saved
  configurations and imported rule files are rewritten on load to
  `if:COND;then:route[options]:EXPR` (same behaviour); typing the old form in
  a new rule is rejected with the new form in the message.

## WebRTC

WebRTC media goes to peer or TURN addresses that never show up in DNS, so
domain matching cannot catch it. Routing *all* STUN through a tunnel would
break every other app's calls. snake tracks it per policy instead:

1. **Session window.** When a device opens a connection to a policy
   destination, its IP enters a short-lived `SNK_<id>_s` set (default 120 s).
   The daemon keeps the window open while the device still has live
   policy-marked connections, by scanning `/proc/net/nf_conntrack`. This keeps
   working even when hardware acceleration offloads the flows.
2. **STUN learning (NFQUEUE).** While the window is open, new UDP flows from
   that device go to the daemon over NFQUEUE (header only, fail-open).
   * If the packet is a STUN message, it is re-injected with the policy mark,
     so the whole flow, including its NAT binding, uses the tunnel from the
     first packet. Its destination is learned:
     * **ICE connectivity checks** (binding requests carrying `USERNAME`,
       `PRIORITY` or `ICE-CONTROLLING/CONTROLLED`) and anything ambiguous
       start a [device session](#device-sessions) with the peer: it is
       routed for that device only, until `session_ttl` after its last
       connection to the peer (an ongoing call keeps it). Older versions
       kept peers in a policy-wide set (`SNK_<id>_r`, `peer_timeout`); that
       set is removed on upgrade and `peer_timeout` is no longer used.
     * **Server requests** (plain binding requests, i.e. server-reflexive
       candidate gathering, and TURN Allocate/Refresh/CreatePermission/
       ChannelBind/Send) are learned into a **learning group** (see below).
       A request to a server that is already in a group uses that group's
       routing instead of the session's policy.
   * Anything else passes through untouched.
3. **Learning groups (pre-session coverage).** Browsers often start
   gathering ICE candidates before the page's first connection to a policy
   destination, and that early binding request would reveal the WAN address.
   Learned STUN/TURN servers are therefore kept in groups that are not tied
   to the policy that found them, and are routed through a policy of your
   choice **even outside a session**. See [Learnings](#learnings).
4. **Fallback.** If the kernel has no NFQUEUE, only STUN/TURN ports
   (`3478,3479,5349,19302:19309`) from devices inside a window are routed.
   There is no server learning in this mode, but learning groups routed via
   the policy still apply.

WebRTC from other apps, or from the same device outside a session, stays on WAN,
except UDP to STUN/TURN servers of learning groups routed via the policy.

## Learnings

**Activity → Learnings** lists the learning groups. A group is created when a
device in a policy session contacts a STUN/TURN server that no group knows
yet. Every other new server the same device discovers during that session
window (kept open while the device has live policy connections) joins the
same group, so a service's STUN and TURN servers usually end up together. A
request to a server that is already known refreshes its group instead.

Each group records the sessions that were active when it was discovered:
every policy whose session window held the device, the tunnel each was
using, the device (IP, MAC, name) and up to five policy destinations the
device was connected to, named from the DNS inspector when it has seen them.

| Setting | Effect |
|---|---|
| Route via | Policy whose tunnel the group's servers use. It starts as the policy whose session discovered the group. *Off* sends them to WAN. Servers are routed for that policy's devices (the whole LAN for destination-only policies), even before a session starts, and UDP to one opens the device's session window so the ICE checks that follow are learned too. If the policy is deleted, disabled or has WebRTC tracking off, the servers are left alone and follow whatever session they show up in. |
| Enabled | Off: the group's servers go to WAN, also inside policy sessions. |
| Idle TTL | Each learned server is dropped once it has had no STUN request and no connection (any conntrack entry, checked every 20 s) for this long. Default: `stun_server_ttl` (1 day). |
| Pin | Nothing in the group expires. |
| Name, notes | Free text. A group you renamed or annotated is kept when its servers expire. |

You can also add addresses by hand (they never expire), remove them, move
them between groups, merge groups and delete groups. An address belongs to
one group at most.

### Policy addresses

The page's second view lists the addresses each policy has learned:

* **DNS answers** (`SNK_<id>_d4/6`): for each address, the name that was
  resolved (and the CNAME that matched), the rule that matched and whether
  it comes from the policy or a rule list, the device the answer went to,
  when it was last answered and how often. These details are recorded by
  the DNS inspector and saved in `dnslearn.json`. Without the inspector
  (no NFQUEUE), dnsmasq still fills the set and the view shows the kernel
  contents without details. A per-rule summary lets you remove everything
  a rule learned.
* **WebRTC peers** (`SNK_<id>_r4/6`), with the time left before they expire.

Removing an address takes it out of the kernel set; the policy learns it
again on the next DNS answer or ICE check. To stop routing a domain,
change the rule.

### CLI

```
snake learn list                            # groups
snake learn show 3                          # servers + discovery sessions
snake learn new "Discord" --route "Netflix US" 162.159.135.234
snake learn set 3 --name Discord --route off --pin --ttl 12h --notes "voice"
snake learn add|rm 3 ADDR...
snake learn move 3 4 ADDR...
snake learn merge 3 4
snake learn delete 3
snake learn addrs "Netflix US" [--kind dns|peer] [--filter nflxvideo]
snake learn forget "Netflix US" ADDR... | --rule "**.nflxvideo.net" | --all
```

`--ttl` takes seconds, a duration (`12h`) or `default`; `--route` takes a
policy name or id, or `off`. `list`, `show` and `addrs` accept `--json`.

### Storage and API

Groups live in `learnings.json` next to `config.json`, saved on every
discovery and edit. The daemon installs each policy's share into
`SNK_<id>_t4/6`. API: `GET/POST /api/learnings`,
`PUT/DELETE /api/learnings/{id}`, `POST /api/learnings/{id}/servers`
(`{"add":[…],"remove":[…]}`), `/move` (`{"servers":[…],"to":id}`) and
`/merge` (`{"into":id}`). Policy addresses: `GET /api/learned/{policy}?kind=dns|peer&q=&limit=`
and `POST /api/learned/{policy}/forget`
(`{"kind":…,"addrs":[…]}`, `{"rule":…}` or `{"all":true}`).

## Failover

Each tunnel used by an enabled policy is checked every `health_interval`
seconds (default 15):

* Interface exists and is up. For WireGuard, the latest handshake is newer than
  `handshake_max_age`. A handshake that is up to a minute older is checked
  once more with a probe, which makes WireGuard handshake again: an idle
  tunnel can pass the limit just before it re-keys, and failing over then
  would cut every connection. For the firmware's OpenVPN clients,
  `vpn_clientN_state` is 2 (connected); snake's own (`ovxN`) rely on the
  probes below.
* TCP connects to `probe_targets` **through the tunnel**. The sockets carry a
  per-tunnel probe fwmark routed by a table with an unreachable fallback, so a
  dead tunnel can never look healthy via WAN. After `probe_failures`
  consecutive failures, the tunnel is down.
* Exit IP and country are fetched through the tunnel (`geo_url`, default
  ipinfo.io). This happens every `geo_interval` and whenever a tunnel recovers.

If the active tunnel fails, the policy switches immediately to the
highest-priority usable one. With auto fail-back on, it returns to a better
tunnel once that tunnel has been healthy for `failback_hold` seconds.

### Choosing again, and choosing by hand

The Overview page has two ways to step in:

* **Reconsider tunnels** (one policy: **Reconsider**) checks the tunnels now
  and chooses again without the waits that normally keep a policy on a
  working tunnel (`failback_hold`, the auto-switch margin and hold, and auto
  fail-back being off).
* **Choose tunnel…** puts a policy on one of its own tunnels: for a time you
  pick, or permanently until you press **Back to automatic**. Health checks
  go on as usual meanwhile. When the time is over, the policy chooses anew by
  its normal order.

A tunnel chosen by hand must still be usable (healthy, right exit country).
While it is not, the policy uses its other tunnels, and returns to the chosen
one after it has been healthy for `failback_hold` seconds. With no usable
tunnel at all, the kill switch decides as always. A choice survives a restart
and an update (`overrides.json`); removing the tunnel from the policy ends it.

The API: `POST /api/reconsider[?policy=ID]`, `PUT /api/policies/ID/tunnel`
with `{"tunnel": "wgc1", "seconds": 3600}` or `"permanent": true` (0 seconds:
one `health_interval`), and `DELETE` on the same path.

### Automatic tunnel selection

By default a policy uses its tunnels in list order (*Tunnel selection:
Priority*). It can instead pick the best usable tunnel by measurement
(`selection` in the config):

| Selection | Picks the tunnel with |
|---|---|
| **Priority** (`priority`, default) | the first usable place in the list |
| **Lowest latency** (`latency`) | the lowest probe round trip: the TCP connect time to `probe_targets`, smoothed over recent checks, divided by the share of probes that succeed (30 ms with 50% loss counts as 60 ms) |
| **Fastest download** (`speed`) | the highest measured throughput |
| **Balanced** (`balanced`) | the lowest latency × throughput cost, each relative to the best tunnel (2× the latency for 4× the throughput wins) |

* **Throughput** is measured for the tunnels of `speed` and `balanced`
  policies only: snake downloads `speed_test_url` (default 5 MB from
  speed.cloudflare.com, at most 50 MB read) through the tunnel every
  `speed_test_interval` seconds (default 3600) and whenever the tunnel
  becomes healthy, one tunnel at a time. Each test uses that much data,
  and its result depends on what else uses the line at that moment.
* Only usable tunnels count (healthy, right exit country). List order
  breaks ties and is used until the tunnels have been measured; a
  `speed` policy only picks between speed tested tunnels.
* When the active tunnel fails, the policy switches to the best usable
  one at once.
* A working tunnel is left only for one at least `auto_switch_margin`
  percent better (default 20), healthy for `failback_hold` seconds, after
  the current one has been active for `auto_switch_hold` seconds (default
  900). Switching moves the policy's traffic to another exit IP, which
  breaks its open connections, so this keeps it from flapping.
* Overview shows each tunnel's average latency, loss and speed, and each
  candidate's score (1 = best). The event log says why a policy switched.

Route changes use `ip route replace` and add-before-delete rule
reconciliation, so traffic never falls through to WAN mid-update. Conntrack
entries of the policy are flushed when the `conntrack` tool exists.

## How it works

```
LAN client ──► mangle PREROUTING -i br+/wgs+/tun2+ ─► SNAKE
                 WAN/tunnel NAT affinity, then isolated connection policy │ private dst → RETURN
                 SNAKE_P<id> (in policy order):
                   mac / ipset(dnsmasq-learned, ASN+CIDR, WebRTC peers/servers)  ─► SNAKE_M<id>: MARK id<<16, save connmark
                 SNAKE_RTC: NFQUEUE for session clients' new UDP flows
            ─► ip rule  pref 5200+id  fwmark id<<16/0xc0ff0000 → table 1000+id
               table 1000+id: default dev <active tunnel> | unreachable (kill switch) | empty (→ main/WAN)
            ─► nat POSTROUTING SNAKE_NAT: MASQUERADE marked traffic out of tunnels
filter FORWARD SNAKE_FWD: DoT/DoH/QUIC/IPv6 rejects, then accept LAN⇄tunnel
nat PREROUTING SNAKE_DNS: port-53 REDIRECT; TCP 443 → SNAKE_SNI: unclaimed → REDIRECT to the SNI proxy
                 TCP 443 claimed by a policy with sites to intercept → SNAKE_I<id> → SNI proxy, a port per policy
                 TCP 443 of device + address in SNK_<id>_m4/6 (redirect: rule, intercepted) → SNAKE_LED → SNI proxy
filter FORWARD SNAKE_QUIC: QUIC to intercepted names (SNK_QR), unclaimed → REJECT, the device falls back to TCP
raw PREROUTING SNAKE_RAW: new UDP 443 flows (not in SNK_QF) → NFQUEUE → QUIC server name → policy set
raw PREROUTING SNAKE_RDNS: new connections of matchreversedns=1 policies (UDP not in SNK_RF) → NFQUEUE → reverse DNS name → device session
dnsmasq: ipset=/netflix.com/.../SNK_1_d4,SNK_1_d6   server=/netflix.com/9.9.9.9
mangle OUTPUT SNAKE_DNSO: dnsmasq's UDP and TCP answers → NFQUEUE → DNS inspector → SNK_<id>_d4/d6
```

* fwmark bits `0x00ff0000` (configurable, Settings → Advanced). Policy ids
  use bits 16-18, the Broadcom flow-id field that Merlin's VPN Director
  (`0xf000`) also uses. On Broadcom routers every mark bit has a vendor
  meaning: bits 24-31 (egress port, WAN flag, IPsec, policy routing) break
  routed traffic and are rejected. A short-lived version used `0x3fc00000`;
  configs with it are moved back automatically.
* Connection policy ownership uses `0x3fc00000`, separate from Adaptive
  QoS classification (`0xc03fffff`) and VPN Director (`0xf000`). Only these
  owned connection bits are changed; firmware classification is preserved.
  Packet routing requires the QoS direction bits clear, so QoS categories
  cannot match VPN rules. After routing, classified VPN packets regain
  their QoS packet mark for egress scheduling; NAT uses isolated connection
  ownership. Overlapping custom connection masks are rejected even when
  QoS is off, so enabling it later does not invalidate the configuration.
  Other addons must not claim snake's documented masks, tables or priorities.
* ip rule priorities 4980–5499, routing tables 1000–1350 (probe tables
  1301–1310 for the firmware clients, 1311–1330 for `wgx1`–`wgx20` and
  1331–1350 for `ovx1`–`ovx20`, whose probe rules use priorities
  5401–5440).
* All chains are loaded with `iptables-restore --noflush`, so each table is
  updated atomically. Chains of removed policies are deleted in the same
  transaction.
* Learned DNS sets are saved to `/jffs/addons/snake/ipsets.save` every 30
  minutes and on shutdown, so they're warm after a reboot. Domains are also
  pre-resolved at startup.

## Hooks

| Script | Action |
|---|---|
| `services-start` | mount web page, add watchdog cron, start daemon |
| `services-stop` | stop daemon (saves sets) |
| `firewall-start`, `nat-start` | re-apply rules (directly if the daemon is not up yet) |
| `dnsmasq.postconf` | include `/jffs/addons/snake/dnsmasq.conf` |
| `post-mount` | only with Snake on a USB drive: start the daemon when the drive is there |
| `wgclient-start/stop`, `openvpn-event` | trigger an immediate health check |

The daemon also notices missing hooks (firewall restarted without running the
scripts) within 30 s and re-applies.

## CLI

```
snake status                 tunnels, policies, active routes
snake test www.netflix.com   which policy, which tunnel, are the IPs in the sets?
snake apply [--dry-run]      re-apply (dry run prints every command, touches nothing)
snake reload                 re-read config.json
snake policy list
snake rules list|check|import|export
snake import-dvr [--dir /jffs/configs/domain_vpn_routing] [--yes]
snake takeover [--yes] [client ...]   # firmware VPN clients -> saved tunnels
snake token [--rotate]       API token for the standalone UI at http://router:8444/
snake start | stop [--flush] | restart
snake disable | enable       emergency switch (see below)
snake update [--check]       install the latest release (see Updates and rollback)
snake rollback               go back to the version before the last update
snake drive [move <name>|internal]   where Snake is stored (see Snake on a USB drive)
```

### Emergency disable

The red **Emergency disable** button at the top of the web UI (or
`snake disable` over SSH) removes every rule, route, ipset and dnsmasq option
snake installed. The router then behaves as if snake were not installed: all
traffic goes over the normal WAN connection, and **kill switches and leak
protection stop working**. The daemon keeps running so the UI stays usable;
your configuration and learned addresses are kept. Firewall/tunnel hooks and
configuration saves do not re-apply anything while disabled.

The state is a flag file (`/jffs/addons/snake/disabled`), so snake stays
disabled across restarts and reboots until you press **Enable snake** or run
`snake enable`.

## Web UI and API

The page has the same places as the Snake Apps:

| Place | What is there |
|---|---|
| Overview | tunnel health, what each policy does now, events |
| Activity | live viewer, learnings, diagnostics |
| Policies | what is caught, and where it goes |
| Exits | the exits that policies share; the tunnels |
| Library | rule lists, extensions |
| Devices | devices and groups, Snake Apps, Snakey server |
| Settings | general, DNS, updates, experiments, import, interception |

An **exit** is a named way out that policies share: tunnels in their order,
kill switch, idle disconnect, expected country and leak protection. **Make
exits** (**Exits**) makes them of what the policies say, one for all that say
the same; nothing goes another way after it. A policy's **Goes to** picks an
exit or its own tunnels. In `config.json` exits are in `exits`, and a policy
names one with `exit`. The policy keeps a copy of the exit's settings, so an
older version of snake, which knows no exits, routes the same. When
something that knows no exits (a script, a page from before the update)
changes the copy of a running router, the policy leaves the exit and goes by
what it says; at a start the exit counts.

Its address names the page (`#settings/dns`), also with the names from before
2.3 (`#tunnels`, `#mitm/live`).

The Addons page is served by the router (behind its login). It talks to the
daemon's API on `http://<lan-ip>:8444`, or `https://...:8445` using the
router's certificate when the WebUI is on HTTPS. The API needs a bearer token
that only the logged-in Addons page can read (it lives in
`custom_settings.txt`). It listens on the LAN address only. The CLI uses a
root-only unix socket.

The Addons page is a narrow (760 px) column inside the firmware's layout.
**Open full page ↗** at the top opens the same UI on the daemon's own page
(`http://<lan-ip>:8444/`, or `https://...:8445/`), with room for every
control. It hands over the token in the URL fragment, which is not sent to
the server; the page stores it in the browser and removes it from the
address. The Addons page holds a copy of the UI: snake rewrites it on
install, at boot and after every update or rollback (`snake webui-mount`
does it by hand).

Activity → Diagnostics:
* **Test a domain**: which policy matches, resolved addresses, and whether each
  one is in a set.
* **DNS lookup**: any record type (A, AAAA, MX, TXT, PTR for an IP, ...)
  from the router's dnsmasq, straight out the WAN (to the router's own WAN
  DNS setting, DNS-over-TLS included, unless you name a resolver), or
  through a tunnel to a resolver of your choice, with the time it took and
  the route the query took: the policy that
  resolves the name through its tunnel, the interface, gateway and routing
  table, and the tunnel's exit address. **Compare all paths** runs the
  lookup over every path at once. CLI: `snake lookup <name> [type]
  [router|wan|<tunnel>] [resolver]`.
* **Router-side leak audit**: per-policy checklist of what is and isn't
  protected.
* **Browser leak test**: HTTP exit IP and WebRTC (STUN) public IPs of the
  device you're browsing from, labelled as WAN / tunnel.
* Daemon logs and the generated firewall rules. Learned addresses are in the
  Learnings page.

## Importing from Domain VPN Routing

Use **Import** in the UI, or `snake import-dvr`. It reads
`domain_vpn_routing.conf`, each policy's domain list and `asn.conf`:
* Policies on `wan` are skipped.
* Imported policies get full leak protection with the kill switch **off**.
  Review them.
* Then uninstall Domain VPN Routing so the two don't compete for the same
  traffic.

## Configuration

`/jffs/addons/snake/config.json` is edited by the UI. You can also edit it by
hand and run `snake reload`. See `testdata/config.json` for an example.
If you write interception commands with quotation marks there, put
`"quoted_sites": true` next to them under `mitm`. Without it, Snake takes the
lines for ones saved by an older version and reads the marks as part of the
text.

The daemon writes the same settings a second time to `settings.json` beside it,
in the format of the Snake Apps. It is there to find out that all settings can
be kept in the new format, and is read only with the experiment `settings`. Do
not edit it; you may delete it. It holds your tunnels' keys, as `config.json`
does, and is left out when it would be larger than 256 KB.

The router's page also reads and saves the settings in that format
(`/api/settings`). `/api/config` still has them as in `config.json`.

## Caveats

* Streaming services block known VPN/datacenter IP ranges. snake controls
  *routing and leaks*; whether your VPN exit is accepted is up to the provider.
  Residential or dedicated IPs work best.
* Domain matching only works when the router's dnsmasq does the resolving.
  Keep DNS hijack and DoH/DoT blocking on for destination policies (or
  turn on *Route HTTPS by server name*). Smart-TV
  apps that pin their own encrypted DNS are best handled with a whole-device
  policy.
* DoT blocking and DoH canaries in a destination-only policy apply to the whole
  LAN (by design: any device might be a client of that service).
* IPv6 needs the kernel IPv6 stack and `ip6tables` NAT. Without NAT support,
  IPv6 policy traffic is blocked rather than leaked.

## Development

Building needs Go 1.26 or newer (with the default `GOTOOLCHAIN=auto`, an
older `go` downloads it) and, for the web UI, Node.js 22.

Code that the router and the Snake client apps both need is in the Go module
[`shared`](https://github.com/irisariuan/snake-core/tree/main/shared) of the
`snake-core` repository: rule matching, the rule file format, WireGuard
configuration files, reading server names, content rules and the engine
of HTTPS interception. `go.mod` pins one commit of it; after a change there,
run `go get github.com/irisariuan/snake-core/shared@<commit>`. Everything else
is in `internal/`.

The web UI is an [Astro](https://astro.build) + [React](https://react.dev) + [Tailwind CSS](https://tailwindcss.com)
project in `web/`:

* `web/src/pages/index.astro`: the page shell;
* `web/src/scripts/app.js`: the app, which renders the UI from the daemon's
  JSON API;
* `web/src/components/`: React components the app mounts in place
  (`src/scripts/react-bridge.js`): `DeviceSelector` (include/exclude
  devices, used for policies and for groups), `TunnelPicker` (failover
  order), `ChecklistPicker` (rule lists), and shared controls in
  `components/controls/` (`Button`, `Badge`/`TunnelHealth`, `SearchBox`,
  `FilterChips`, `SelectionToolbar`, `TriState`). React is compiled by
  Vite's React plugin; Astro's React integration is not used because its
  island runtime would add a second script, and the router page needs
  one. `npm test` runs the components' logic tests (`*.test.js`);
* `web/src/styles/global.css`: Tailwind theme and the UI's component
  classes. Utilities are prefixed (`tw:mt-2`, `tw:text-warn`) and there is no
  preflight reset, because the same CSS runs inside the router's own WebUI
  page.

`make web` builds it to a static page in `internal/webui/build/site` (not
committed), which the Go binary embeds. Its CSS and JS are inlined into the
standalone page and into the router's Addons page, which must be a single
file. `make arm64`, `make armv7` and `make test` build the UI first. A plain
`go build` without it still works; the binary then shows a "web UI not built"
notice instead of the UI.

Releases are built by GitHub Actions (`.github/workflows/release.yml`): every
push to `main` is released as the next patch version (`v1.2.3` → `v1.2.4`),
so merging to `main` ships to routers that auto-update. The workflow builds
the web UI, tests, builds `snake-arm64` and `snake-armv7`, and publishes them
with `SHA256SUMS` as a GitHub release, then announces the release on the
ntfy topic routers listen to (see Updates and rollback; the repository
variable `NTFY_TOPIC_URL` changes where, and the default must match
`DefaultNoticeURL` in `internal/update/notice.go`). To push to `main` without a release,
put `[skip release]` in the head commit's message. For another version, push
a tag like `v1.3.0`, or run the workflow by hand (Actions → Release → Run
workflow) with a tag.

Every push to any branch and every pull request also runs `ci.yml`: one job
builds the UI, runs `make test` and builds both binaries, and uploads them and
the static page as artifacts; another runs `make integration` as root, with
a check that fails if any test skipped itself (for example without OpenVPN or
NFQUEUE).

```
make web           # build the web UI (npm ci when web/package-lock.json changed)
make test          # web UI build and Go unit tests (fails if the UI is missing)
make ui-test       # by hand, not in CI: JS tests, and a Playwright smoke test of every UI screen
make integration   # real iptables/ipset/ip and OpenVPN in a throwaway netns (root)
make ui-dev        # UI against a fake engine at http://127.0.0.1:18444 (token "testtoken")
```

The smoke test needs Chromium once: `cd web && npx playwright install chromium`
(or set `PW_CHROMIUM` to an installed Chromium binary).
