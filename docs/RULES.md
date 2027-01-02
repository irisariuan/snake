# Rules on the router

A policy has one rule on each line. The words are the same as in the Snake Apps, and [RULES.md
of snake-core](https://github.com/irisariuan/snake-core/blob/main/RULES.md) explains every one.
This page says how they work on a router.

```
netflix.com                       # the site, with everything below it
**.nflxvideo.net                  # every name below it
asn:2906                          # all addresses of a network
!=ads.netflix.com                 # but not this name
drop:~tracker                     # block every name with "tracker" in it
```

The editor colors the rules, marks mistakes and suggests how to go on. **Activity → Diagnostics
→ Test a domain** shows which rule takes a site.

## What is special on a router

| Rule | On a router |
|---|---|
| `app:` | not possible: a router does not see which app asks |
| `session:` | works here only: the site goes through the tunnel just for the device that looked it up. [More](#device-sessions) |
| `share=` with a group | works here only |
| `extension:` in a policy | needs the experiment [Let the apps' engine choose the tunnel](EXPERIMENTS.md#let-the-apps-engine-choose-the-tunnel) |

**An older version does not start** with a rule that it does not know. Take new kinds of rules
out before you go back.

## Version 2 of the rules (Hiss)

> Only on the `experiment` branch.

The rules above are version 1. A policy or a rule list is in version 2, called **Hiss**, when
its first line is `@rules 2`, or `@rules 2.1` for the newest form of it, which is the one that the
page offers. [LANGUAGE.md of
snake-hiss](https://github.com/irisariuan/snake-hiss/blob/main/LANGUAGE.md) explains it.

```
@rules 2
const cdn = (**.nflxvideo.net|=cdn.example.com)

netflix.com
connected(netflix.com) and $cdn -> route(for: 1h)
~tracker and not ok.example -> drop
AS2906
```

You choose the version for each policy and each list: *Version of the rules* above the editor, or
the first line. What you have stays in version 1 until you change it.

```
version 1 --choose version 2.1-> the daemon writes your rules in Hiss --> the editor shows them
                                      |                                       |
                                      +-- something is not the same:          +-- saved only with
                                          you see it and say yes or no            Update policy, Save & apply
```

- Nothing turns version 2 into version 1. While the editor is open you can go back to the rules as
  they were before; later you begin again with an empty one.
- Colors, suggestions (Ctrl+Space), *Tidy* and the errors come from snake-hiss, as in the Snake Apps.
- When only the policy's rules or only its MITM rules are in version 2, choose version 2.1: it
  changes both and makes one text of them.
- A file in version 1 that you import into rules in version 2 or 2.1 is changed to that version
  first.

| Policy | Rule lists it can use |
|---|---|
| version 2 or 2.1 | all versions |
| version 1 | version 1 only |

- The firewall goes by addresses, so the router turns Hiss into rules of version 1 and works with
  those. Your text is saved as you wrote it.
- What a router cannot do is refused when you save, with the line and the reason. The table is in
  LANGUAGE.md under [On a router](https://github.com/irisariuan/snake-hiss/blob/main/LANGUAGE.md#on-a-router).
  No rule is left out silently.
- A new version of Snake can find a mistake in rules that an older one took. They stay as they
  are, and a warning says so: until you correct them, such a policy blocks the whole internet for
  its devices (IPv4 addresses at home and private IPv6 addresses stay open), and such MITM rules open no site.
  Names that such a policy would look up through its tunnel are looked up in the normal way then.
- Addresses and networks stand among the rules, as `203.0.113.0/24` and `AS2906`.
- A list has what its rules need: one with `connected(a.example)` also has a line for `a.example`.
- The policy's MITM tab is in version 2 as well: see [MITM rules in version
  2](HTTPS.md#mitm-rules-in-version-2-hiss).
- *Activity → Diagnostics* and *learned addresses* show the rule of version 1 that was used.
- Devices that follow this router get the text as it is, and of one in version 2.1 all but the MITM
  rules. Update the Snake Apps first: one that does not know a policy's version keeps **all**
  policies of this router as they were, until it is updated.
- In version 2.1 (`@rules 2.1`) the order of lines does not count: see [Who
  wins](https://github.com/irisariuan/snake-hiss/blob/main/LANGUAGE.md#on-a-router). The MITM
  rules stand [in the same text](HTTPS.md#one-text-version-21), which also says how the page shows it.

- In version 2.2 (`@rules 2.2`) the text names its rule lists: `use list "Ads"`. The boxes of the
  page write and remove these lines. An app block (`@place app { }`) is off on a router, which
  never knows which app connects; all else in the policy works.

### Rules by the clock

```
@rules 2.1
game.example and time in 21:00..07:00 -> drop
school.example and weekday in [mon, tue, wed, thu, fri]
on time(22:00) -> turn_off("Streaming")
on time(07:00) -> turn_on("Streaming")
```

The firewall does not know what time it is. So the daemon writes the rules for the present moment,
and again at the minute when others count:

```
20:59  school.example goes through the tunnel
21:00  game.example is blocked as well: the addresses that are known already, and open connections
07:01  game.example is open again
```

- The times are those of the router's own clock and time zone (*Administration → System*).
- The daemon remembers which address belongs to which site of such a policy (at most 65,536, in
  `known.json`), so no device has to look the name up again. Connections that the change is about
  are ended, and programs open them again by the new rules. With `flush_conntrack` off, a
  connection that is open keeps its way until it ends; a blocked address is blocked at once.
- A rule with `for:` or `connected(...)` counts for a device from its next lookup of the site. Its
  open connections to the site are ended as well when such a rule starts or ends (not those of a
  device for which a `for:` still goes on), but a program that remembers the address can connect
  again without a lookup, until that is too old.
- A kernel without NFQUEUE does not show Snake the lookups: an address that was looked up before
  such a rule starts or ends can go on by the other one. A warning says so.
- A program can keep the address of a site for which a `redirect` starts or ends until its own
  lookup is too old, mostly a few minutes.
- What `for:` remembered holds for as long as it says, also after the time of the rule, and then
  ends even if it is in use. Without `for:` it ends with the rule.
- Each of these rules also names a site. To block everything at night, make a policy for the
  devices and turn it on and off with `on time(...)`. A rule list cannot do that.
- `turn_on` and `turn_off` do what the switch of the policy does. If you use the switch yourself,
  that holds until the next time. What was due while the router was off is not made up for. A
  warning says so if no policy, or more than one, has the name.
- **After a start** the router does not know the time until it reached a time server. Until then a
  rule that blocks at some time blocks, one that routes at some time routes if nothing blocks the
  site, one that redirects at some time blocks its site, and `on time(...)` does nothing. Where
  rules for different times cannot count together, the policy blocks the whole internet for its
  devices. A warning says both.
- Devices that follow this router by [its own policies](APPS.md) get the rules as they are, and go
  by their own clock. A policy that asks for the time cannot be copied as rules of version 1.

### Variables

```
@rules 2.1
var work = false
start.example -> set($work, true, for: 8h)
stop.example -> set($work, false)
chat.example and $work -> drop
```

Each device has values of its own. The router sees what a device looks up, not which name a
connection is for:

```
phone looks start.example up --> $work is true for the phone, for 8 hours
                             \--> chat.example, which it looked up before, is blocked at once
phone looks chat.example up  --> blocked while $work is true, for this phone only
```

- A variable is set when a device looks the site up, before it gets the answer. The site need not
  exist, so a made-up name can be a switch. A site whose address the device still remembers sets
  nothing. Devices that hide their lookups (encrypted DNS that is not blocked) set nothing either.
- What a lookup sets counts for the site itself two seconds later, so that the first connection
  still goes by the value from before.
- For the other sites it counts for the next connections at once. What the MITM rules or
  `on time(...)` set, and the end of `for:`, count within about two seconds.
- The daemon remembers for a day what each device looked up that such a rule is about: 256 names
  of a device, 4096 in all. The oldest make room. For them the rule ends about ten minutes after
  the last use, and both the rule and a new value count again from the next lookup.
- A policy has at most 4096 sessions (a device and an address). For what is over that, the oldest
  end and the rule does nothing until the next lookup. A rule for `**` can get there, so name
  sites where you can, or route the whole device.
- An address that gets blocked is blocked at once, for open connections too. One that gets
  another way goes it when the connection is opened again.
- The rule holds as long as the variable has its value. With `for:` it starts at a lookup only,
  and holds as long as `for:` says, also when the variable has another value by then.
- The values are kept for each address of a device. What a lookup sets, it sets for all addresses
  of the device that the router knows then (see [Device sessions](#device-sessions)). A new
  address, such as an IPv6 address of the next day, starts with the first values, so a name that
  switches a variable (`not $work`) can then set the two apart: use one name for each value. What MITM
  rules set is for the address that the device connected from. The values are gone after a restart
  of Snake.
- `redirect` cannot ask a variable, and for a site that a `redirect` leads elsewhere a new value
  counts from the next lookup.
- Where several policies for a device have such rules for one name, the first that does something
  at the lookup acts, as for other rules that act for one device. When it stops, the next policy
  takes over at the next lookup, not before.
- A kernel without NFQUEUE does not show Snake the lookups, so these rules do nothing there. A
  warning says so.
- *Learned addresses* and the domain test show such a rule with its condition, as in
  `if:$work;then:drop:chat.example`. `snake rules export --expand` writes it as a comment, and a
  policy with variables cannot be copied to a device as rules of version 1.

## In which order rules count

1. `!` leaves a name out. A later policy can still take it.
2. `drop:` without `ttl=`, `onlookup=`, `share=` or `set=` blocks.
3. `drop:` with one of those options. If `route:` or `if:` rules have the same name, all of them
   apply from top to bottom, and the last one wins.
4. `redirect:` leads elsewhere, unless a `drop:` in an `if:` rule blocks the site at that
   moment.
5. `session:`
6. `if:` and `route:`, from top to bottom.
7. Plain rules, such as `example.com`.
8. `extension:` is asked only when nothing above decides.

## How each rule works

### Exclusions

A rule with `!` keeps a name out of this policy, whatever its other rules say. A later policy
can still take it.

### Blocking (`drop:`)

Drop rules block instead of route. DNS still answers, but the answered addresses go into the
policy's drop set (`SNK_<id>_x4/6`; `drop:asn:` and `drop:cidr:` ranges go into
`SNK_<id>_z4/6`), and the router rejects connections to them from the policy's devices, or from
the whole LAN for a destination-only policy. TCP gets a reset and other traffic an ICMP error,
so apps fail at once instead of timing out. This applies on IPv6 too, even when the policy
leaves IPv6 alone.

- Within a policy, `!` exclusions come first, then drop rules, then include rules:
  `drop:ads.example.com` blocks `ads.example.com` even if `example.com` routes the rest, and
  `!=ok.ads.example.com` still exempts that one name. `!drop:...` is an error; write the plain
  `!` rule.
- `drop:or:(...)`, `drop:and:(...)` and `drop:not:...` take the expressions of [conditional
  rules](#conditional-rules-if-then-else-finally) and are drop rules like any other: for every
  device, with the same options. They are for names: `asn:` and `cidr:` go on lines of their
  own. What `not:` excepts is excepted for the whole answer, as with `!`:
  `drop:and:(~ads, not:ok.com)` does not block `ok.com` when that is an alias (CNAME) of
  `ads.cdn.net`. Such a rule may span lines while its parentheses are open. An older Snake does
  not start with a configuration that has such a rule: remove it before you go back to an older
  version.
- Drop rules do not change what a policy routes: a whole-device policy with only `drop:` lines
  still routes the whole device.
- Blocking is by address. A CDN address shared by a dropped name and an allowed one is blocked
  for both.
- Plain `drop:` domains are also handled by dnsmasq; wildcards, keywords, regexes and CNAME
  matches need the DNS inspector.

#### Lookups of blocked names

A plain `drop:` rule does not stop the DNS lookup, so the router's DNS server still sees the
name. `drop[blockDNS=true]:ads.example.com` (saved as `blockdns=1`) refuses the lookup as well.
The daemon reads the DNS queries (port 53, whichever server is asked) of the policy's devices
from an NFQUEUE in the raw table, drops those for the name and answers "no such name" itself;
over TCP it resets the connection, also when it cannot read what is sent there. Other devices
are not affected.

- For domain rules and for `drop` actions of conditional rules, where it holds while the rule
  blocks the name for the device. Not for `asn:` and `cidr:` (which names lead to an address is
  only known after the lookup) and not with `ttl`, `onlookup`, `share` or `set`.
- The router learns a name's addresses from its lookups. When it refuses them all, it does not
  know them: a device that has an address from before, or from an encrypted lookup, can still
  connect. To block those too, turn on reading of server names (SNI) and block encrypted DNS in
  the policy's leak protection.
- It goes by the name that is asked. A name that is an *alias* of a blocked one is still looked
  up; the connection is blocked.
- Lookups over DoT or DoH are not seen: block those in the policy's leak protection. While the
  daemon is not running, names are looked up as if the option were not set.
- It needs NFQUEUE and the raw table in the kernel. *Test a domain* says when a router cannot do
  it.

#### What a blocked device sees

A blocked connection can be refused, or left without an answer. Each rule can choose with the
`type=` option, `drop[type=pretend]:ads.example.com` or `drop[type=reject]:...` (domain rules,
`asn:` and `cidr:`; also with the drop session options, `drop[ttl=10m;type=pretend]:...`, and on
drop actions of conditional rules). A rule without `type=` follows the policy's "Blocked
connections" setting under Rules (`drop_mode` in the configuration). `type=` alone does not make
a rule a drop session: it still blocks for every device.

- `reject` (the default): refused at once, as described above.
- `pretend`: the connection is **created and then stays silent**. The addresses of rules that
  pretend go into the policy's hold sets (`SNK_<id>_h4/6`, ranges `SNK_<id>_k4/6`) instead of
  its drop sets. New TCP connections to them and to drop sessions that pretend are redirected
  (nat `SNAKE_K<id>`) to the daemon's drop sink, a listener on the port after `sni_proxy_port`
  (5341). It completes the handshake, reads and discards what the device sends, and never
  answers, so the app waits for its own timeout instead of learning that it is blocked. A
  connection the SNI proxy blocks by server name is held the same way. Everything else (UDP,
  QUIC, ICMP) is discarded without an ICMP error.
- The sink holds at most 512 connections, each for at most 10 minutes; beyond 512 the oldest is
  closed. The Overview page shows how many are held.
- The block never depends on the sink: without the daemon the port is closed and the router
  refuses the connection itself; on IPv6 without NAT, and during one-shot applies (firewall
  restarts, until the daemon applies again within 30 seconds), blocked connections are discarded
  without any answer.
- Blocking is by address: an address that one rule refuses and another pretends for is in both
  sets, and pretending wins for TCP.

#### Connections that are open already

When a `drop:` rule starts to block a site, connections to it that are open end at once: when you
save the rule, when its time begins, and when a drop session starts. When a blocked site turns out
to have another address, connections to that one end a few seconds later.

| What is open | What the device sees |
|---|---|
| TCP, also when it is silent or handled by the router's hardware | a reset |
| UDP, such as QUIC | no more answers, and "unreachable" for what it still sends from that port in the next minute |
| HTTPS that Snake intercepts or reads the name of | a reset |

- A new rule also blocks the addresses that devices looked up before it. The daemon remembers the
  last 16,384 lookups for this, in memory only, so those from before its last start do not count:
  these addresses are blocked from the next lookup of the site on (`pre_resolve` does one for
  plain names when you save).
- A connection goes by its address. Where a blocked site and another one share an address, both
  end, as both are blocked.
- This needs sets of type `hash:ip,port,ip`, which the supported firmware
  has. Without them a connection ends when the device sends its next packet.

In version 2.2 of Hiss a rule can say more about open connections:

| Rule | New connections | Open connections |
|---|---|---|
| `ads.example -> drop` | blocked | end at once |
| `call.example -> drop(cut: false)` | blocked | go on |
| `login.example -> cut(media.example)` | not blocked | those to media.example end, once, when the device looks login.example up |
| `on time(22:00) -> cut(games.example)` | not blocked | end at 22:00, for every device of the policy |

- The lines with `drop` of one policy, those of its rule lists too, all have `cut: false` or none
  has: put the others into a policy of their own.
- The connection that the device opens after the lookup goes on. An app that still remembers the
  address looks nothing up, so nothing starts then.

### Another server (`redirect:`)

Redirect rules connect to another server in place of a site's own:
`redirect:old.example.com;to:new.example.com` (or `;to:192.0.2.10`). The long form is
`redirect[mode=connect]:`.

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

- In front stands a site with its subdomains, or any other domain rule; behind `to:` one name or
  one address. `!` and `drop:` rules come first (one in an `if:` rule while its condition
  holds), and a `drop:` rule about the new site blocks it too.
- The device still says the old name, so a secure site needs a certificate for the old name on
  the new server, unless the old name is on the policy's list of intercepted sites and
  interception is on for the device or the policy. The device then gets the router's own
  certificate, with nothing more to set up:

  ```
  device ── old.example.com ──► router ── new.example.com ──► new server
            router's certificate          its own certificate, always checked,
                                          through the policy's tunnel
  ```

  The new server is first asked as the old name; if it cannot prove to be that, it is asked as
  the new one, and the names in requests, redirects and cookies are changed on the way. It gets
  what the browser keeps for the old name (cookies, sign-ins), so lead only to servers you
  trust. The policy need not have `sniff_sni`. This is done on the router, also with a helper
  device, for port 443 and internet addresses, and in the test builds of 2.3.0 also for port 80
  (`http://`, where the new server is asked for the new name at once and cannot prove who it
  is). A device may have to look the name up again first (up to a minute). When the rule
  changes, the open connections to the site end. Devices get only the IPv4 addresses of the new
  site, if it has any: the router tells devices apart by their address, and those for IPv6
  change.

- Nobody is asked for the old name, so it need not exist. IPv6 addresses are given only while
  the policy carries IPv6. On a router without a raw table for IPv6, lookups sent over IPv6 are
  not redirected.
- `redirect[mode=connect]:` is the same rule. `mode=browser`, which sent the browser itself to
  the other site, is gone. A rule that still has it is kept and blocks its site, but not the one
  it led to, like a `drop[blockDNS=true]:` rule (so before other `redirect:` rules); the editor
  says so.
- `redirect:203.0.113.7;to:192.0.2.10` starts from an address or a range (`203.0.113.0/24`) and
  leads to an address or a site. The policy takes the connections to it as if they were in its
  IP ranges, and the firewall then changes where they go (DNAT), so they still take the tunnel
  or stop at its kill switch. A site behind `to:` is looked up again about every minute (only
  every 15 minutes, or not at all once its address is known, while the policy's tunnel is
  disconnected because nothing uses it); while its address is not known, the connections are
  refused. Both must be internet addresses, of the same kind (IPv4 or IPv6), and IPv6 needs a
  policy that carries it: while IPv6 is *off* there, or no tunnel is up and the kill switch is
  off, IPv6 connections go to the old address directly. The firewall sees no names, so `!` rules
  and other redirects for a site do not help it at such an address. The policy's own `drop:`
  rules for names and addresses do; drop sessions (`drop[...]:`) do not. A changed rule restarts
  the policy's open connections.
- To another port: in version 2.1 of the rules, `old.example.com -> redirect(new.example.com,
  port: 8443)`. TCP and UDP move there from every port. What the policy refuses by its port
  (DoT, DoH, QUIC) stays refused.

  ```
  device ── new address, port 443 ──► router ── new address, port 8443 ──► new server
  ```

  - The firewall goes by the device and the address: once a device was led there, it gets that
    port for every site at the address, for 6 hours after its last lookup. If two redirects
    lead it to one address, the last lookup counts. For a new site with IPv6 addresses only, it
    is every device of the policy.
  - So all redirects to one place need the same port, in two policies too if a device can be in
    both.
  - Only to internet addresses: devices in your own network reach each other without passing the
    router's firewall. If the new site is your router's own internet address, the port stays as
    it was, for the router's port forwards.
  - A program that keeps the address while Snake restarts gets its old port until it asks again.
    So do the oldest when there are more than 1024 pairs of device and address.
- Not in rule lists, which may come from elsewhere.
- It works on lookups that Snake can read: block DoT and DoH in the policy's leak protection. A
  lookup over TCP is reset. While the daemon is not running, or without NFQUEUE and the raw
  table, devices reach the old site itself, by the policy's way. *Test a domain* says so.
- A device gets an address only once it is in the policy's set; until then the lookup fails.
- An older Snake does not start with a configuration that has such a rule.

### Aliases (CNAME)

With *CNAME chains* on (the default, a switch in each policy), a rule also matches when any name
in the answer's CNAME chain matches. For example, `play.partner.tv → x1.cdn.nflxvideo.net` is
caught by `**.nflxvideo.net`, and `**.akamaized.net` catches services that CNAME into Akamai.

### Which names are resolved through the tunnel

*Resolve policy domains through the tunnel* applies to each rule's literal suffix:
`nflxvideo.net` for `**.nflxvideo.net`, `oca.nflxvideo.net` for
`/^ipv4-.*\.oca\.nflxvideo\.net$/`. Keywords and unanchored regexes have no suffix, so their DNS
is resolved normally.

The policy editor has a live checker that flags bad lines and tests a name against the rules.
*Diagnostics → Test a domain* shows the real CNAME chain and which rule matched.

## Rule files and rule lists

A **rule list** has a name, and any number of policies can use it. A policy's own rules and
those of its lists count together. An exclusion in one of them counts for the whole policy.

A `.rules` file is a rule list as text:

```
# snake rules v1
@name Netflix
@description Netflix streaming
@source https://example.com/netflix.rules

netflix.com
**.nflxvideo.net
asn:2906
cidr:23.246.0.0/18
```

`@source` is where **Refresh** gets a newer version.

In version 2 these are comments right below the first line, so every program that reads Hiss can
read the file:

```
@rules 2
# @name Netflix
# @source https://example.com/netflix.rules
netflix.com
```

A list in version 2 counts as a whole: with one mistake none of it is taken. `@rules 2` stands
above all comments.

**Import** from a file or a URL, in the web UI (*Library → Rule lists*, or *Import file* in a
policy's rules editor) or with `snake rules import`. Lines from other list formats are
converted:

| Format | Example | Becomes |
|---|---|---|
| AdGuard / AdBlock | `\|\|example.com^` | `example.com` |
| hosts | `0.0.0.0 example.com` | `=example.com` |
| dnsmasq | `server=/a.com/b.com/1.1.1.1`, `ipset=/a.com/SET` | `a.com`, `b.com` |

Invalid lines are skipped and reported. On *Library → Rule lists*, a file whose lines fit the
[MITM card](HTTPS.md) better opens as a list for that card. *Used in* changes it
before you save. An import as rules takes a line with `!` and more than one word, such as
`!bank.example # never`, for a comment, as block lists do; the MITM card leaves that site alone.

**Export** a list or a policy (with or without its lists inlined) as a `.rules` file. A policy in
version 2 with its lists inlined is written in version 1, as the router works with it.

### Editor

Both *Library → Rule lists* and the policy editor use a built-in editor for the format:

- syntax highlighting (wildcards, regexes, exclusions, ASNs/CIDRs, directives, comments)
- line numbers, with errors and warnings marked in the gutter and listed below (click to jump)
- live validation as you type, with a summary of rule kinds and counts
- suggestions while you type, as in the apps: rule words, options in brackets with their values,
  your device groups (arrow keys, then Enter or Tab; Ctrl+Space asks for them)
- a *test a name* box showing which rule matches or which exclusion vetoes
- *Tidy* (canonical formatting and de-duplication), import/append file, export
- Ctrl/Cmd+S to save, Tab inserts spaces

### On the command line

```
snake rules list
snake rules check netflix.rules                  # file:line: error ... (exit 1 on errors)
snake rules import netflix.rules [--name NAME]   # or a URL; --no-convert to disable conversion
snake rules export Netflix -o netflix.rules
snake rules export --policy "Netflix US" --expand
```

## How names are matched

### Plain names

Plain domain rules (`example.com`) are also written as dnsmasq `ipset=` lines. They keep working
even if the daemon is down.

### Everything else

The DNS inspector handles everything else (and CNAME chains). It reads dnsmasq's answers to LAN
clients (UDP and TCP) from an NFQUEUE on the router's OUTPUT path, matches every name in the
answer, and adds the A/AAAA addresses to the set of every policy whose rules match (each
policy's set applies to its own devices). Only then does it release the answer, so the client's
first connection is already routed.

### Latency

Every DNS answer to the LAN passes through the inspector, so it is built to stay out of the way
of names no policy routes:

- Plain domain rules (`example.com`, `.example.com`, `=example.com`) are looked up in a hash
  index by the name and its parent domains. Only wildcards, keywords and regexes are tested one
  by one. 20,000 rules cost microseconds per answer.
- Answers that need no set change are released immediately. Answers with new addresses are
  handled by a pool of workers, so a slow update never holds up other lookups.
- Set entries are added over netlink (tens of microseconds) instead of by running the `ipset`
  tool (milliseconds). If the kernel rejects that, Snake falls back to the tool; Overview shows
  *ipset netlink yes/no*.

### How long addresses stay

An address stays in a policy's set for good, unless *Domain set entry timeout* (**Settings →
WebRTC & sets**) says otherwise. A set holds up to 131,072 addresses for each of IPv4 and IPv6.
When it is nearly full (checked every hour), or refuses a new address, the quarter that was not
looked up for longest is taken out. An address stays if it was looked up, or added by the name in
a connection or by a content rule, in the last 24 hours, or if a connection to it is open. One
that was taken out comes back with the next lookup.

If nothing can be taken out, the device gets no answer for a new site of that policy, as it would
otherwise connect past the tunnel (or past the `drop:` rule). The log says so. Snake tries again
10 minutes later. A lookup that comes while room is being made for another one may have to be
repeated, which devices do by themselves.

### If Snake stops

If the daemon stops, answers pass straight through.

### With exclusions

Exclusions disable the dnsmasq fast path for a policy, because dnsmasq cannot honour them.

### Without NFQUEUE

Without NFQUEUE in the kernel, only plain domain rules work (exclusions are ignored). Overview
and the leak audit say so. Full sets are then noticed by the hourly check only, and it is not
known which addresses are old.

### Answers over TCP

TCP DNS answers (used when a UDP answer is truncated, or by clients set to always use TCP) are
reassembled from the connection's segments: the segment that completes an answer is held until
its addresses are in the set. A connection that was already open when the daemon started, or
that loses a segment, is passed through uninspected.

## Device sessions

A **session** is one device + one address that a policy routes for that device only. Two things
start sessions:

- **`session:` rules**: when a device looks up a name a `session:` rule matches (e.g.
  `session:**.akamaized.net`), the answered addresses are routed through the tunnel **for that
  device only**. They are not added to the policy's sets, not saved, and not handed to dnsmasq.
  The DNS inspector holds the answer until the route is in place, so the device's first
  connection already uses the tunnel. The SNI proxy does the same when it sees a connection
  matching a `session:` rule by its TLS server name.
- **WebRTC peers** revealed by a device's STUN during its session window ([WebRTC](WEBRTC.md)).

A session lasts **`session_ttl`** (Settings, default 600 s) **after the device's last
connection** to the address: the daemon renews every session that still has a live connection
(it scans `/proc/net/nf_conntrack` every 20 s, which also sees hardware-accelerated flows), so
the countdown only starts once the last connection closed, and a new connection within the TTL
renews it. After it ends, the device's next lookup starts a new one.

- A device that asks over IPv6 gets the sessions of a site's IPv4 addresses for its IPv4 address,
  and the other way round. The router finds the other addresses by the MAC address, in its table of
  neighbours and the DHCP leases: at most 8 of a device, those used last. So this is not for VPN
  clients, which have none, and an address that the router does not know yet counts from the next
  lookup. The `if:` part of a rule looks at the connections of all these addresses. Devices behind
  a repeater that gives them all its own MAC address can share sessions, conditions and variables.
- Precedence within a policy: `!` exclusions, then `drop:`, then `session:`, then plain rules.
  So `session:` narrows routing: `example.com` plus `session:cdn.example.com` routes
  `cdn.example.com` only per device.
- Use it for shared CDN names: routing a CDN's addresses for every device would also send other
  sites on those addresses through the tunnel, for everyone.
- `session:` rules need the DNS inspector (NFQUEUE). Sessions follow the policy's devices and
  excluded devices, and appear in **Activity → Learnings → Policy addresses** (kinds *Sessions*
  and *WebRTC peers*), where they can be ended. **Flush learned** ends a policy's sessions.
- Each policy has a session chain `SNAKE_Q<id>` with one rule per device + address (at most 4096
  per policy), rewritten as sessions start and end.

### Session options

`CMD[SETTING=VALUE;SETTING=VALUE;...]:` sets options on `session:`, `route:` and `drop:` rules
and actions:

| Option | Meaning |
|---|---|
| `ttl=TIME` | this rule's session lifetime instead of `session_ttl`: seconds, or `90s`, `10m`, `1h` (10 s to 7 days). **Negative** (`ttl=-1`, `route` and `drop` only): the session never expires, see `set` |
| `set=1\|0\|toggle` | with a negative `ttl`, what a lookup does to the device's session for each answered address: `1` (default) turns it **on**, `0` turns it **off** (ends a route session for `route`, a drop session for `drop`), `toggle` flips it. Without a negative `ttl` it is rejected |
| `onlookup=0\|1` | `0` (default): the TTL counts from the device's last connection to the address. `1`: it counts from the lookup that started the session; a new lookup renews it, open connections do not |
| `blockdns=0\|1` | `drop` only: `1` also refuses the lookup of the name, see "Lookups of blocked names" above. Does not go with the other options of this table |
| `matchreversedns=0\|1` | `route` only: `1` also matches addresses that no device looked up, by their reverse DNS name, see [Reverse DNS names](#reverse-dns-names). Not with `onlookup=1`, `set=0` or `set=toggle` |
| `share=VALUE` | also route the session for other devices; repeat it for a list (`share=A,share=B`). `global`: every device the policy covers; a **device group** name (`kids`, or `group:kids`); or a **device**: IP address, subnet or MAC. The shared copies start, renew and end with the session, and a live connection from a shared device (one given by address; `global` counts any device) keeps it alive |

Options are separated by `;` or `,`.

#### Permanent sessions (`ttl=-1`)

They stay until a `set=0` or `set=toggle` lookup ends them (or *Flush learned*), whatever the
connections do, and are saved in `sessions.json` so they survive restarts. `toggle` flips at
**every** matching lookup, for each address of the device by itself (one that is new, such as a
new IPv6 address, starts without a session), and devices look names up again on their own, so it suits names a
device looks up on purpose (a "switch" name) rather than busy sites. A timed rule never shortens
a permanent session.

#### Several rules, one address

When one lookup matches several `route` / `drop` rules (`route:`, `if:` rules and `drop[...]:`
rules), all of them apply **top to bottom**, so for an address the last one wins: a route
replaces a drop session for the device and address and vice versa, and a `set=0` below a `set=1`
turns it off again. Plain `drop:` (no options) still blocks before any of them.

#### Drop sessions

A `drop:` rule with options (`drop[...]:`, domain rules only) blocks per device instead of for
everyone: when a device looks up a matching name, the answered addresses are rejected for **that
device** (and the `share=` devices), and other devices still reach them, e.g. another site on
the same CDN address. A blocked device cannot keep a connection open, so its TTL counts from its
**last blocked attempt** (read from the rule's packet counters) or, with `onlookup=1`, from the
lookup. Plain `drop:` without options keeps blocking for all the policy's devices. Drop sessions
use a filter chain per policy (`SNAKE_D<id>`) and are listed with the sessions.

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

Some programs connect to an address they never looked up, so no name is known for it.
`route[matchReverseDNS=true]:RULE` (saved as `matchreversedns=1`, off by default, also for
`route` actions of conditional rules) asks DNS for the name of such an address and matches the
rule against it:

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

- **Only a confirmed name counts.** Whoever owns an address can give it any reverse name, so the
  name must lead back to the same address.
- **Many addresses have no such name, or only a general one** of the hosting company
  (`ec2-203-0-113-80.compute-1.amazonaws.com`), not the name of the site. Where you know the
  addresses, `cidr:` and `asn:` are more exact.
- **Best effort.** An address is asked about for 2 seconds while its first packets wait. When
  the answer comes later, that connection goes on as if the option were not set, and only the
  next one can match. The same holds while the policy has no tunnel up, while the daemon is not
  running, and on a kernel without NFQUEUE or the raw table. So do not rely on it as the only
  thing that keeps traffic in a tunnel.
- **Who sees the questions:** the policy's DNS server, through the policy's active tunnel,
  encrypted if the policy's DNS is. They never go out by WAN. Private addresses and the networks
  on the router are never asked about. A question also wakes a tunnel that is disconnected for
  being idle. Answers are kept for an hour, failures for a minute.
- **When an address counts as looked up:** for 24 hours after any device was answered with it,
  as long as the daemon runs. After a restart of the daemon every address is unknown until the
  next lookup. With reading of server names (SNI) on, port 443 is left to that.
- `!` rules veto here too: `!=host.example.net` keeps that address out. Plain rules, `drop:` and
  `session:` rules do not use reverse names.
- An older version of Snake does not load a configuration with this option: remove it before you
  go back.

### Conditional rules (`if:`, `then:`, `else:`, `finally:`)

```
if:COND;then:ACTION;else:ACTION;finally:ACTION
```

`else:` and `finally:` are optional. Each **ACTION** is `route[options]:EXPR` (the names'
answers start [sessions](#device-sessions) through the tunnel for the device) or
`drop[options]:EXPR` (they start [drop sessions](#session-options): blocked for that device).
Options are those of `session[...]`: `ttl`, `onlookup`, `share`.

- Names matching the **`if:`** condition are routed like plain rules, for every device, and
  Snake remembers which addresses they resolved to.
- When a device looks up a name of a branch, the condition is evaluated **for that device, at
  that moment**: an `if:` name counts when the device has a **live connection** to one of its
  addresses (from the kernel's connection table).
  - Condition holds: `then:` names get `then:`'s action.
  - Condition does not hold: `else:` names get `else:`'s action.
  - Either way, `finally:` names get `finally:`'s action, checked after the branch: a name in
    both uses the branch.
  - A name no applicable part has is not routed by this rule. A plain rule that matches it
    too (`netflix.com` and `if:disneyplus.com;then:drop:www.netflix.com`) then counts, for
    every device.
- The latest decision for a device and address wins: a route session replaces a drop session for
  the same address and vice versa (e.g. when the device opens the `if:` site after a blocked
  lookup).
- A plain `route[options]:EXPR` (no `if:`) always starts sessions: `session:` with expressions.

Expressions combine domain rules (`example.com`, `.sub`, `=exact`, globs, `~keyword`, `/regex/`)
with modifiers, nested freely:

| Modifier | Meaning |
|---|---|
| `not:X` | X does not hold |
| `and:(X, Y, ...)` | all hold |
| `or:(X, Y, ...)` | any holds |
| `(X, Y, ...)` | same as `and:` (`(X)` just groups) |

In an action an expression tests the looked-up name; in `if:` each domain rule stands for "the
device has a live connection to an address of a name it matches". Only the non-negated `if:`
rules are routed; negated ones are still watched. A rule may span lines: it continues after a
line ending in `;`, before a line starting with `;`, `then:`, `else:` or `finally:`, and while
parentheses are open.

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

- Precedence within a policy: `!` exclusions, `drop:`, `session:`, `if:` names, branch names,
  then plain rules.
- The condition is checked when the branch name is looked up. If a page looks it up at the same
  moment as the `if:` site, before any connection to that site exists, that lookup gets the
  `else:` branch; the next one after the connection opened gets `then:`.
- Addresses count for an `if:` rule for 24 h after the last answer that gave them. Conditional
  rules need the DNS inspector; the SNI proxy applies them to connections by server name too.
- **Older form.** `route[options]:EXPR;if:COND` was replaced. Saved configurations and imported
  rule files are rewritten on load to `if:COND;then:route[options]:EXPR` (same behaviour);
  typing the old form in a new rule is rejected with the new form in the message.
