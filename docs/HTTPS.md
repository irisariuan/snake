# HTTPS interception

Normally nobody between a device and a site can read an HTTPS connection. With interception on,
the router opens the connections to **the sites you list**. Then it can show them, block parts,
change them, and hide the name of the site from the network behind the router (ECH).

```
 device ◀── secured with the router's own certificate ──▶ router ◀── secured with the site's ──▶ site
                                                            │
                                                     your MITM rules
```

**Whoever controls the router can read this traffic.** Use it only for your own devices. A
device must trust the router's certificate, and some apps never will. It is off until you switch
it on.

## Set it up

1. **Choose the devices.** Under **Settings → Experiments**, switch interception on for a
   network, for some policies, or for the whole router. The simplest is [a network of its
   own](#a-dedicated-network) for this.
2. **Trust the certificate.** **Settings → Interception → Networks and certificate** has the
   download, and the steps for each system.
3. **List sites.** Open the policy that takes the site, and write the site in its **MITM** list.
   For sites that no policy takes, use *Intercepted sites, no policy* under **Policies**.
4. **Look.** **Activity → Live viewer** shows the requests.

Leave banks and other sensitive sites out, above all when you use `**` for all sites:
`!mybank.example`.

## What you can do

| I want to | Line in the MITM list |
|---|---|
| See a site's traffic | `example.com` |
| Never open a site | `!mybank.example` |
| Block requests | `drop:example.com/ads` |
| Change a text | `replace:example.com;text:old;to:new` |
| Change a field in JSON | `replace:example.com;field:user.name;to:Bob` |
| Change a field in Protobuf or gRPC, by its number | `replace:example.com;field:1.2;to:Bob` |
| Change a header | `header:example.com;set:"User-Agent: Test"` |
| Answer in the site's place | `fake[status=404]:example.com/api;body:"not here"` |
| Ask for another path | `rewrite:example.com/v1;to:/v2` |
| Make a site slow | `slow[delay=2s;speed=50KB]:example.com` |
| Decide with a script | `extension:example.com;run:NAME` |

All commands and options are in [RULES.md of
snake-core](https://github.com/irisariuan/snake-core/blob/main/RULES.md#mitm-rules). [What the
router adds to that](#mitm-rules-on-the-router) is below.

## When a connection is opened

All of this must be true. Otherwise the connection is passed on untouched, as without
interception:

| | |
|---|---|
| **The device** | interception is on for it (network, policy or whole router) |
| **The list** | [the list that counts](#which-list-counts) has the site, and no `!` line leaves it out. In a policy, `*` alone means the sites that its other rules name, and `**` every site. In the list for no policy both mean every site |
| **The way** | the connection goes to port 443 and passes the router's proxy, see below. For port 80 see [pages without HTTPS](#pages-without-https) |
| **The name** | the device does not hide the site's name by ECH. The made-up ECH that Chrome and Firefox send everywhere [does not count](LEAK-PROTECTION.md#what-it-costs-and-where-it-stops) |
| **The site** | the router reached it first, with TLS 1.2 or later, and its certificate is good. The router never vouches for a certificate that it could not check |
| **The app** | it has not refused the router's certificate for this site within a day |
| **The router** | its clock is set, and fewer than 256 connections are open this way (`mitm.max_conns`) |

**What passes the proxy:**

- With interception on for a **network**: all HTTPS of that network that no policy takes.
- With interception on for a **policy** or the **whole router**: what no policy takes, only for
  devices of a policy with [Route HTTPS by server
  name](LEAK-PROTECTION.md#routing-https-by-server-name).
- What a policy takes: when that policy has a site on its list. [What that
  costs](#what-a-list-costs).

**When the site cannot be opened:**

| What happened | Connections to it pass untouched for |
|---|---|
| bad certificate, or the handshake failed | 5 minutes. The device then judges the certificate itself |
| not reached | 30 seconds |
| the site asks for a certificate of the device | a day |

- If the site refuses ECH and sends a new configuration, the router tries once more with that.
  If it turns ECH down, the router connects without it.
- With [apps that refuse are blocked](#apps-that-refuse-the-certificate) on, this holds only for
  connections like the one that failed: the same address and the same protocols. QUIC to the
  site stays refused.
- With `fake:` lines such a site is not left to the device. Those lines answer, and other
  requests get an error page. A site that asks for a certificate of the device is left to it,
  unless the lines answer every request.

**When an app refuses the certificate,** it fails once, and its connections to that site then
pass untouched for a day. The same happens when it hangs up three times in a row. A Firefox that
does not know the authority is left alone at every site after the first. **Settings →
Interception** lists these, and can clear them.

With `mitm.ech_only`, a choice of older versions, only sites with ECH are opened. The page only
offers to take it back.

## Hiding the site's name (ECH)

The switch **Upgrade connections to ECH** is on by default (off: `mitm.ech_as_sent`). The router
asks for the site's ECH configuration in its HTTPS DNS record, through the policy's resolver and
tunnel for routed connections, otherwise through its own resolver.

| The site | Switch on | Switch off |
|---|---|---|
| publishes ECH | its name is hidden from the network beyond the router (exceptions below) | its name goes out as the device sent it |
| does not | its name goes out as the device sent it | the same |

With the switch on, the name is still readable in some cases:

- the router's lookup of the ECH configuration failed (it tries again after 30 seconds) and none
  of the last day is known;
- the site refuses ECH and sends no new configuration: the router then connects without it;
- the ECH connection fails, for example because a network blocks ECH: the site is then left
  alone for a while, like any other that fails, and its name goes out as the device sends it;
- the router's resolver is not an encrypted one: the lookup shows the name.

The switch says nothing about which sites are on the lists. With `mitm.ech_only` it counts as
on. A helper of an older version always hides the names.

## A dedicated network

The simplest setup: create a network (guest / IoT / VLAN) in the firmware, switch the experiment
on for that network only, and list the domains. Devices that join it get interception for the
listed domains; everything else they do is relayed untouched, and devices on every other network
behave exactly as before. A connection that a policy with no sites on its list takes does not
pass the proxy and is not intercepted. If the experiment cannot work (no authority, flag off),
the network is not redirected.

## What a list costs

The site's name is only in the connection, and most connections of a policy are sorted by device
or address. So once a policy has a site on its list, and the experiment is on for it (or for the
device's network):

| The policy's traffic | What happens |
|---|---|
| HTTPS (TCP port 443) | all of it passes the proxy, which opens the listed sites and relays the rest untouched, through the policy's tunnel. This takes the router's processor, and counts against the proxy's limit of 4096 connections |
| QUIC (UDP port 443) | refused, so that programs use HTTPS over TCP. A VPN app that uses this port needs another one |
| `http://` pages (TCP port 80) | in the test builds of 2.3.0 they pass the proxy too. In 2.2: as before |
| anything else | as before |

Rules that block an address, the kill switch and the join page hold as before for new
connections. A block that begins later does not end a connection that the proxy already relays.
IPv6 is intercepted only where the tunnel carries it and the router can translate IPv6
addresses. The proxy uses one port for each such policy (by default 5550 + the number of the
policy); if something else uses it, that policy's sites stay closed and the status says so.
While the daemon is down, the connections go into the tunnel unopened.

## The join page

On such a network, a device that does not trust the authority yet gets its system's "sign in to
network" window when it joins, with the certificate and the steps for that system. Systems open
that window when a plain-HTTP test address does not give the expected answer (Android
`connectivitycheck.gstatic.com/generate_204`, Windows `www.msftconnecttest.com/connecttest.txt`,
Apple `captive.apple.com/hotspot-detect.html`, NetworkManager, Firefox and the older addresses),
so Snake redirects TCP port 80 of such a device to a page it serves on the network's own gateway
address (port `api_port` + 2; the firmware does not let a separate network reach the router's
main address unless "access host services" is on for it). HTTPS is never redirected: the
internet works before and without the certificate.

The window stops for a device once its browser completed an HTTPS request to the router with a
certificate of the authority (the page tries by itself; `api_port` + 3), or the proxy saw it use
an intercepted connection; "Not now" silences it for 24 hours. Devices are remembered by MAC
address in `/jffs/addons/snake/portal.json`; Settings → Interception can forget them. Limits: no
system lets a page install an authority by itself, so the window only hands over the file and
the steps; the iPhone's sign-in window may not offer the profile download, so the page shows its
address to open in Safari; a system that tests over IPv6 on a router without IPv6 NAT is not
shown the window; TVs show none. `mitm.portal_off` turns the page off.

### Requiring the certificate

Settings → Interception (Networks and certificate) has a tick per network of the experiment,
"Require the certificate on these networks" (`mitm.strict_networks`, bridge names). On such a
network a device has no internet access until its browser has passed the join page's check: the
router forwards nothing for it except DNS and local addresses (IPv4 and IPv6, chain
`SNAKE_STRICT`, connections are rejected, not left to time out), and its HTTPS is not handed to
the proxy. The join page, the router's own pages and DHCP stay reachable, and the page offers no
"Not now" there. Once a device has passed, all its addresses are let through: the router reads
the neighbour table every few seconds and adds the IPv4 and IPv6 addresses of devices it knows
by MAC address, and takes an address out again when another device has it. Limits: a device is
known by its MAC address, so copying the MAC address of a device that passed gets through; a
device that cannot install a certificate (most TVs, consoles, smart-home devices) stays offline
there; apps that refuse the router's certificate on a device that passed are still passed
through untouched, as everywhere else; DNS is open, so a DNS tunnel works. If the daemon stops,
the block stops within 15 seconds. It needs the join page (`portal_off` must be unset).

## MITM rules on the router

A line that names a site also opens it. A line with `*` behind a command counts for every site
that other lines open, and opens none itself; one with `**` there opens every site. At most 64
lines of a list can have a command.

### Asking another site (`rewrite:`)

A `rewrite:` line with a site in front of the new path asks that site instead. Paths that no
such line names stay with the first site.

- Cookies and sign-in headers of the first site are left out, and cookies of the other one are
  not taken over. Its certificate is checked as its own. To the device the answer comes from the
  first site, so lead only to sites you trust.
- The request goes by the policy that has the connection to the first site, through its tunnel
  and its DNS. Without a tunnel it goes as the device's own connection to the other site would.
  That is also so when only the other site's policy has a kill switch.
- What a policy blocks for the device stays blocked.
- It cannot lead to your own network, nor to a site that a `redirect:` rule leads elsewhere.
  Requests that a helper device handles, and those of an app that chose its policy itself,
  cannot go to another site: they fail.
- The first site has to be reachable, as the device connects to it first.

### Messages of a WebSocket (`part=message`)

`part=message` is for the messages of a WebSocket (chats, live prices), if they are text:
`replace[part=message]:example.com;text:old;to:new`. A blocked message is left out and the
connection goes on. `drop:` and `record:` with a text also look in messages when `part=` is left
out; `replace:`, `remove:` and `append:` change messages only with `part=message`, and
`header:`, `slow:` and `fake:` do not work on them. A script gets them with
`extension[part=message]:example.com;run:NAME` ([extensions](EXTENSIONS.md)). A command sees the first 256 KB of a
message, and it cannot read what a service compresses or encrypts itself.

### Quotation marks

A value with a space, a colon, a semicolon or a quotation mark in it goes in `""` or `''`:
`replace:example.com;text:old;to:"new text"`. Without them the line is refused. A backslash
takes away the meaning of the character behind it (`\"`, `\\`), and `\n`, `\r` and `\t` are a
new line, a return and a tab; a regular expression keeps its backslashes. Lines saved by an
older version are written the new way when the settings are loaded; an older version, also on a
helper device, reads the quotation marks as part of the text. If you save the settings with an
older version, check these lines after the next update: they then have the quotation marks
twice.

### Answering yourself (`fake:`)

`fake:` answers a request itself. Its options are `status=` (200 to 599, else 200), `type=` (the
Content-Type, else found out from the body), `header="Name: value"` and `method=` (both as often
as you like), `delay=` (one minute at most), `vars=true` (`{url}`, `{host}`, `{path}`, `{query}`
and `{method}` in the body become the request's own), `as=base64` for a body that is no text,
and `part=` and `regex=` for a `;text:` in front of `;body:`. `drop:` lines and content rules
that block come first, then the first `fake:` line that fits. A site of which every request is
answered is not connected to, and one that is down is no reason not to answer; where only some
requests are answered, the router tries to reach it first, for up to 10 seconds. But

- the site needs an address: the device does not connect to a name that does not exist;
- with the ECH extension, which Chrome and Firefox always send, the router first asks the site
  whether the name hides another one. When it cannot, and has no answer from the last hour,
  nothing is faked;
- with `mitm.ech_only`, a site without ECH, or one that is down, is left alone unless every
  request of it is answered;
- a helper device needs this version too: an older one lets the site answer.

The commands come after the content rules of the policy.

### MITM rules in version 2 (Hiss)

> Only on the `experiment` branch.

A policy whose rules are in [version 2](RULES.md#version-2-of-the-rules-hiss) has its MITM tab
in version 2 too, with `@rules 2` as the first line. *Version of the rules* in the policy's *Rules*
card changes both together:

```
@rules 2
example.com -> record
shop.example/ads -> drop
* and method == POST -> slow(delay: 1s)
!mybank.example
```

- The router does not turn these into version 1: it carries them out as the Snake Apps do.
  `var` and `set` work. Each device, told by its address, has its own values. They end when
  Snake restarts, and when the policy or its tab is no longer in use. In version 2.1 the rules of
  the policy have [the same variables](RULES.md#variables).
- `*` has one meaning: every site that the policy takes or leads elsewhere, or that the tab
  names.
- The router refuses what it does not know there: `app(...)`, `device(...)`, `group(...)`,
  `network(...)`, `port` and `connected(...)`. Choose the devices in the policy.
- `time`, `weekday` and `night_of` go by the clock of the router, see [Rules by the
  clock](RULES.md#rules-by-the-clock). Until it is set, a `drop` that asks for the time blocks, and
  every other rule that does waits.
- With one mistake the tab is not saved, and you get the line and the reason.
- *New rule* in the live viewer adds its rule in version 2 to such a policy.
- Lists of MITM rules (`mitm_lists`) and the list for no policy stay in version 1. A policy in
  version 2 cannot use such lists yet.

### One text: version 2.1

With `@rules 2.1` as its first line a policy has one text. Its MITM rules stand in there, in a
block, and it has no MITM tab:

```
@rules 2.1
shop.example
ads.example -> drop

@place mitm {
  shop.example/ads -> drop
  shop.example and method == POST -> record
}
```

A rule list can have such a block too. A list can come from somewhere else, so its MITM rules
open nothing until you say yes to them, for each policy that uses the list:

```
rule list with @place mitm { } --> used in a policy --> its other rules count at once
                                                    \-> its MITM rules wait for your yes
the list's MITM rules change   --> they wait again, in each policy
```

On the page:

| Where | What you see |
|---|---|
| Policy, *Rules* | One text for both kinds of rules. Above it: *Opens HTTPS: 2 rules*. Below it: *Intercept sites that need it* and *Test on a request*, which tries the policy's own rules, not those of rule lists |
| Policy, *Version of the rules* | The change to version 2.1 and back. Where a rule no longer does the same, a dialog says which one and why before the text changes. Nothing is saved yet |
| A policy saved in version 2 | The same single text. It is saved so only after you change a rule. Where it would not do the same, it stays in version 2 until you choose |
| Policy, *Include rule lists* | *Review…* for a list whose MITM rules wait: you see the list and say yes, or later *Do not use them* |
| *Policies* and *Library → Rule lists* | What waits, with the same button. After you save or refresh a list the page asks at once |

The page does not offer version 2.1 yet: it waits until the Snake Apps have it as well
(`OfferNewer` in `internal/api/onetext.go`). A policy that is in version 2.1 already is shown this way
in any case.

- Rules that you paste or append go in without their own first line. Where that says they are MITM
  rules, they go in as a block.
- Comments and another name of the list are no change.
- A rule that is not only for sites that it names, as `* -> record`, is for what the policy takes.
  So the MITM rules of such a list also wait again when another list brings other sites, or when a
  device changes the policy. Your own rule with `*`, in the policy itself, goes with the policy's
  sites at once, also with those that a device adds. What you change on the router's page keeps your yes.
- `mitm_agreed` in the policy is what you said yes to. `POST /api/lists/NAME/mitm` with
  `{"policy": ID, "mark": "..."}` says it. The marks are in the answer of `PUT /api/lists/NAME`
  (`waiting`), of `POST /api/rulefile/parse` (`mitm_lists`) and of `GET /api/rulefile/state`, which
  has all that waits. `GET /api/lists/NAME/mitm` shows the list; the marks begin with its `rules`.
- A device that follows the router is not told the MITM rules, only that there are some. It
  cannot change the rules of a policy that has MITM rules in its text.
- `POST /api/rulefile/convert` with `"one": true` brings rules in version 1 or 2, and the MITM
  tab, to one text in version 2.1. Notes say where the meaning can change.
- Where two rules can be for the same connection and nothing tells which one counts, saving them
  is refused, with both lines.

## Which list counts

Each policy has its own list (policy editor, *MITM*, or `mitm` in the policy), and it counts
only for the connections that this policy takes. The policy's own rules open nothing, unless
*MITM → Intercept sites that need it* is on (`mitm_auto`; on for a new policy, off for one from
before): then the sites that its `redirect:` rules lead to another name are opened too, on the
connections that a rule leads there. The card lists them and says of each whether it is
intercepted now. A `!` line still leaves a site alone, and a rule from or to an address opens
none. After a restart of Snake such a site opens again once the device has looked it up anew.

| The connection | List that counts |
|---|---|
| a policy takes it | that policy's `mitm` |
| no policy takes it (it goes out via WAN) | *Intercepted sites, no policy* under Policies: `mitm.domains` and `mitm.site_rules` |

Before there were lists per policy, that last list was for every connection. When such settings
are loaded, each policy whose connections could be intercepted until then (it sorts HTTPS by
server name) gets the lines for the sites it can take, those with `!` and the commands. The list
itself stays as it is.

Connections that a policy takes by address were never intercepted until then. So a policy that
has AS numbers, IP ranges, `session:` rules or rules with conditions, or that apps can choose,
gets lines for its own domain rules only: a line for every site becomes one line for each of
them, and `!` for each it leaves out. Domains you add to it later need a line of their own in its **MITM** tab. A
site that the old list names stays when the policy has rules with words, patterns or conditions,
as it may take that site by them (with a pattern such as `*.example.com` only sites below
`example.com`), and is then opened there also when only its address belongs to the policy. The
same goes for lines with words and for commands, which only test builds could save.

A policy with only domain rules keeps the lines as they are. They then also count where it takes
a connection by an address that was looked up before. If the lines are too many for a list
(10,000, or 1,000 with patterns), it too gets lines for its own domain rules only. A policy gets
no list if those are too many as well, or if what it leaves out cannot be written as a line.

`mitm.per_policy` in the file says that this is done; a file edited by hand needs it next to a
list, or the lines are shared again with the policies that have none. An older version ignores
the lists of the policies, uses the last one for every connection, and drops the others at its
next save.

Several policies can share lines: *Rule lists → MITM rule lists* holds named lists (`mitm_lists`
in the settings file), and a policy names those it uses (*MITM → Include MITM rule lists*,
`mitm_lists` in the policy). Their lines count behind the policy's own, and a `!` line in one of
them leaves the site alone in all. A list cannot have `extension:` lines.

```
 address ──once a day──► new version ──► waits ──your yes──► in use
                                           └─────your no───► not offered again
```

A list can follow an address (https only, up to 512 KB). The router looks at it about once a day
while the experiment is on for something, or when you press Refresh. What has changed there
waits until you have read it and said yes: such a list decides whose traffic is opened. A line
that cannot be used is left out, but one with `!` that cannot be read refuses the whole version.

In the settings file, the list for no policy is in `mitm.domains` if it has only plain names,
`*` and `!name`. Any other is in `mitm.site_rules`, whole, and `mitm.domains` is empty: a
version from before these rules (also on a helper device) then intercepts nothing rather than
other sites. A router that goes back to such a version loses the list at its next save.

`(a.com|b.com)` stands for several names, and a path can have `*` and `**` in any place. The
forms are in [RULES.md](https://github.com/irisariuan/snake-core/blob/main/RULES.md#mitm-rules).
`*` alone meant every site in each list before. The router writes those lines as `**` once,
when it loads such a file, so nothing changes for them. `mitm.named_stars` in the file says
that `*` in it has the new meaning: put it next to such a line in a file edited by hand. An
older version of Snake reads `*` as every site: take it out before you go back to one.

## Content rules

A policy can carry content rules for the HTTPS the experiment intercepts from its devices
(policy editor, or `content` in the policy). They resolve like domain rules: the policies that
apply to the device are tried in policy order, the first one with a rule for the site takes the
connection, and its rules apply top to bottom. Each rule has

- a direction: `upload` (what the device sends) or `download` (what the site answers);
- a place: `url` (`https://host/path?query`, upload only), `headers` (each as a line
  `name: value`, name in lower case) or `body`;
- a pattern: plain text, matched without regard to case, or a regular expression (RE2 syntax);
- optional `sites`: names (with their subdomains), `*` or `!name`, each optionally with a path:
  `example.com/shop` is that path and everything below it (not `/shopping`), `example.com/shop*`
  every path that starts so, `*/api` the path on every site, and `!example.com/shop/private`
  leaves a part out. Paths are case-sensitive, compared without the query, and are the path the
  device asked for (also after a replace rule rewrote the address). A pasted address loses its
  scheme and query;
- an action: `record` (counted and shown in the live viewer), `block` (an address or header
  match answers 403 without asking the site; a body match cuts the message there), `replace`
  (every match becomes `replace`; `$1` stands for a group) or `route` (the site's address joins
  the policy's learned addresses, so later connections take its tunnel; a running connection
  cannot be moved).

The path only exists inside the decrypted request, so it can limit content rules but not what is
intercepted or how a connection is routed: the list of intercepted sites and domain rules go by
the server name, which is all the router sees before it decides. A connection to a site with a
rule for any path is relayed as HTTP, and the rule is tried on each request.

With rules for a site (or the live viewer open), the proxy relays that connection as HTTP/1.1 or
HTTP/2 instead of copying bytes. Bodies are matched as a stream, so a match across two chunks is
found; they are matched only when they are text (pages, JSON, XML, scripts, forms), after
decompression (gzip, deflate, brotli, zstd), up to the first 1 MB. A body a replace rule applies
to, or a compressed one a block rule applies to, is sent on decompressed, without
`Content-Length`. Limits: a block in a download never passes on the match, but bytes before it
may have arrived already; a body in an encoding not listed above passes unread, and one that is
not, or not only, in the encoding it names is refused by a block rule; a text that a device
fetches in two separate parts is not seen across them, and a replace rule changes each part by
itself, so that its length may no longer fit its `Content-Range`; a rule with a regular
expression that blocks or replaces delays the newest 4 KB of a live stream; replace breaks
whatever verifies its content (scripts with integrity hashes, signed downloads, app updates,
request signatures); a match of a regular expression longer than 4 KB that lies across two
chunks can be missed; a policy's rules do not look in the messages of a WebSocket (command lines
do), and other protocols after an upgrade are not matched; the site sees Go's HTTP/2 behaviour,
not the browser's.

## Apps that refuse the certificate

A device that does not accept the router's certificate for a site (the authority is not
installed, the app ignores installed authorities as most Android apps do, or it pins its own)
fails that one connection, and its connections to that site then pass through untouched for 24
hours: they work, but content rules and the live viewer do not see them. With
`mitm.block_refused` ("Drop the connections of apps that refuse the certificate" under Sites)
they are dropped for those 24 hours instead, QUIC included, so no such app reaches a listed site
unread. What still passes unread: a site that could not be verified or reached, or asks for a
client certificate (see the conditions above for how long), connections above `mitm.max_conns`,
those of which the router could not find out whether they hide the site's name, and with
`mitm.ech_only` sites without ECH. The option breaks every pinning app (banking, app stores,
system updates, much of Apple's and Google's own services) and every device without the
authority; exclude what you still need with `!name`. "Try them again" on the Overview lifts the
block until the next refusal. Connections in which the device itself hides the name with ECH,
and anything not on TCP port 443 (or 80, in the test builds of 2.3.0), are not covered.

## Pages without HTTPS

**In the test builds of 2.3.0 only.** `http://` pages (TCP port 80) of the same sites go through
the same lists and rules. They need no certificate, so no device can refuse one, and nothing
proves who the site is. With `redirect:` to a name, the new server is asked for the new name;
`rewrite:` to another site asks that one over HTTPS. Nothing is routed or blocked by the name in
an `http://` request: the policies go by the lookup and the address, as before. `fake:` rules
answer there while the site can be reached.

## iCloud Private Relay

With the relay on, Safari sends its traffic through Apple's relay in one tunnel the router
cannot open, so none of it is intercepted. While the experiment is in use, the router's DNS
therefore answers `mask.icloud.com` and `mask-h2.icloud.com` with NXDOMAIN (Apple's documented
way for a network to switch the relay off); the device reports that Private Relay is unavailable
on the network. dnsmasq serves every network, so this reaches every Apple device behind the
router. `mitm.keep_private_relay` leaves the relay alone.

## Live viewer

Activity → Live viewer shows the intercepted requests as they happen (device, site, request,
status, sizes, matching rules), with filters. "Show content" also keeps headers, the first 64 KB
of text and Protobuf bodies, and the messages of a WebSocket both ways: the newest 100 of a
connection, of a binary one the first 64 bytes as numbers. Everything is in the router's memory
only (the last 200 requests, and at most 4 MB of content, the oldest going first). Content is
dropped when the option is turned off, and 10 minutes after the last viewer closed; turning
interception off drops the requests too.

A changed list of sites, with its command lines, also counts for connections that are open and
whose requests are read: they end when their site is no longer on the list. One that is only
passed on as bytes ends when such a line now applies to it, and otherwise stays until it closes.
A policy's content rules count for new connections.

While content is kept, requests can be used:

- **Pause requests** to the sites you name (`example.com`, `*` for all): each waits until you
  send it, change it or stop it. It goes on by itself after 5 minutes, or soon after no viewer
  is open. A paused request stays at its site, and ends when a `redirect:` rule that led it
  changes. A body goes as it is when it is compressed, binary or above 256 KB. Protobuf and gRPC
  up to that size can be changed all the same, as a text with the numbers of its fields.
- **Pause answers** of these sites, alone or with the requests: you see the status, the headers
  and the body before the app does, change them, pass the answer on or stop it. An answer whose
  body goes as it is waits for 2 minutes at most.
- **Send again**, changed or not: only to the site it was made for, from the router, the way the
  device's own request would go now. A policy that blocks the site also blocks this. Content
  rules do not change it. A site that a `redirect:` rule leads elsewhere is refused, and so is a
  request that such a rule led, also when the rule is gone.
- **Copy as cURL** and **Save as HAR**. A HAR file leaves out cookies and login headers unless
  you ask for them; bodies stay as they are.

- **New rule**: block the request, change something in it or in its answer, or fake the answer.
  Snake writes the line, shows what it would have done with this request, and puts it in the
  list of a policy (to begin with, the one that took the connection). It counts after "Save &
  apply".

What rules changed stands above the contents of a request: red is what came, green what was
passed on. "Test on a request", below each list of intercepted sites, tries all its rules on a
request that the viewer kept. Neither sends anything.

Requests that a helper device handles can be exported, not paused or sent again, and their
answers cannot be paused.

The connection to the site leaves the same way it would have without the experiment (through the
policy's tunnel, or WAN), and the device speaks the application protocol the site chose (HTTP/2
stays HTTP/2). QUIC to an intercepted name is refused so the device falls back to TCP, but only
where that TCP connection would reach the proxy: what a policy with no sites on its list has
claimed, private addresses, and port forwards on the router's own address keep their QUIC (chain
`SNAKE_QUIC`, set `SNK_QR4/6`). QUIC never makes the router look a site up. If only sites that
publish an ECH configuration are intercepted, QUIC to a listed site is refused until a TCP
connection through the router's proxy has found that it publishes none.

## The certificate authority

An ECDSA P-256 certificate authority is created on the router the first time the experiment is
switched on: `/jffs/addons/snake/mitm-ca.key` (mode 0600, never served by the API in the clear;
with a helper device it is [sent there, sealed](HELPER.md)) and `mitm-ca.crt`. Certificates for
sites are issued in memory, valid 14 days. Devices download the authority's certificate without
a token from

- `http://<router>:<api port>/mitm/ca.crt` (PEM),
- `.../mitm/ca.cer` (DER),
- `.../mitm/ca.mobileconfig` (Apple profile),

and Settings shows its SHA-256 fingerprint to compare, with the steps for each system. Known
limits: Android apps built for Android 7 or later trust only the built-in authorities unless
their developer opted in (Chrome does accept it); [Firefox](#firefox) is a case of its own; most
TVs and streaming boxes cannot add an authority at all, so leave them out of the experiment's
scope. "New authority" replaces it; remove the old certificate from your devices then, and
remove it when you stop using the experiment.

### Firefox

Firefox says "Did Not Connect: Potential Security Issue" while it does not know the authority,
and on a site with HSTS it offers no way past that. HSTS is not the cause and Snake does not
touch it; the certificate is what is missing:

| Firefox on | Authority installed in the system | What Firefox needs |
|---|---|---|
| Mac, Windows | used (`security.enterprise_roots.enabled`, on by default) | to be quit and opened again: it reads the system's certificates when it starts |
| Android | not used by default | Settings → About Firefox, tap the logo five times, back, Secret Settings, "Use third party CA certificates", restart |
| Linux | not used | the file imported in its own list, under Authorities |

(Read in Mozilla's source, version 140: `security/manager/ssl/EnterpriseRoots.cpp`,
`nsNSSComponent.cpp`, and Firefox for Android's `Settings.kt`.) Firefox answers the certificate
with the alert `unknown_ca`, which is true of every site. After the first one, Snake leaves this
device's Firefox alone at all sites for 24 hours; it knows Firefox by the order of its TLS
ciphers. "Try them again" under Overview ends that. Its QUIC to listed sites stays refused, so
it uses TCP. With `mitm.block_refused` a program that does not know the authority is offered the
certificate on each connection instead: nothing gets through, and sites open as soon as it knows
the authority.
