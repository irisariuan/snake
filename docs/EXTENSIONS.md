# Extensions: scripts of your own

An extension is a small script in JavaScript that a rule asks. It never picks a tunnel itself.
Write, allow and try them under **Library → Extensions**.

```
rule in a policy              extension:NAME        connection(c) ──► yes / no / a word / "block"
                              extension:NAME;is:WORD
rule in a list of             extension:SITE;run:NAME
intercepted sites                                   request(r), answer(a) ──► changed, "block"
                                                                              or reply({...})
                              extension[part=message]:SITE;run:NAME
                                                    websocket(m) ──► changed or "block"
no rule                       // @timer tidy every 10m
                                                    timer(t), every 10 minutes
```

```js
// extension:work-hours in a policy: takes a site only from 9 to 17.
function connection(c) {
  return c.names.some(n => n.endsWith("example.com")) && c.hour >= 9 && c.hour < 17;
}
```

Everything a script can ask for is in [RULES.md of
snake-core](https://github.com/irisariuan/snake-core/blob/main/RULES.md#extensions).

## Rules in policies need an experiment

Without [`decide`](EXPERIMENTS.md#let-the-apps-engine-choose-the-tunnel) they do nothing, and
the *Router-side leak audit* says so. An extension is asked last, when no other rule of the
policy decides. Rule lists cannot ask one. The script learns names, address, port, device and
time; a router does not know the app.

## Functions in MITM rules

With version 2.1 of Hiss, MITM rules can use a function that an extension declares:

```
@rules 2.1
games.example

@place mitm {
  use late from extension "Kids"

  games.example
  games.example/play and late(22) -> drop
}
```

It gets the site, port 443 and the device. Without an answer the line does not count, or with
`on_fail: drop` the request is blocked. The rules of a policy on the router
cannot use functions or triggers of extensions yet, and say so: the firewall does not wait for
a script.

Once the page offers version 2.1, a new extension can begin with *Functions for rules*, which has
such a function and the lines for it.

## Permission

Code runs only after you allowed it on this page, and is asked about again when it changes. The
permission stays on the router (`extensions-allowed.json`) and is not a part of the
configuration.

## Only watch

**In the test builds of 2.3.0 only.** With **Only watch** on in the question (later under
**Permissions…**), a script runs on real traffic but changes nothing, and its log says what it
would have done:

```
                  ┌─ allowed ────► the rule does what the script says
 connection, page ┤
                  └─ only watch ─► goes on as if the rule were not there;
                                   log: "would block the request GET https://…"
```

It still keeps its own values, and its downloads and timers go on. What would reach others is
only in the log. A page can come a moment later, as Snake waits for the script. An older version
of Snake, as after a roll back, runs none of the scripts that only watch: there they count as
not allowed, so a rule with `onfail=block` blocks.

## Timers and WebSocket messages

**In the test builds of 2.3.0 only.** `// @timer NAME every 10m` calls the function `timer` that
often, from every 5 minutes to every 30 days, 4 timers at most. It has a switch of its own, as
below. `extension[part=message]:SITE;run:NAME` shows a script the messages of the site's
WebSockets, which it can change or stop.

## Limits

10 ms for a connection, 250 ms for a request, answer or message, bodies up to 256 KB, 4 MB of memory. No
files. It runs in a process of its own without rights. What it writes with `log("text")` is
shown on that page and never saved.

## Storage, network, messages

A script that needs them asks in lines at the top of its code, and each line gets a switch of
its own, off at first:

```js
// @storage                    keeps values of its own
// @shared ads                 a storage that extensions share
// @download list https://example.com/list.txt every 6h
// @timer tidy every 10m       a call of timer(t) every 10 minutes
// @network example.com        requests, to the sites of this rule only
// @network !my.example.com    but never to these
// @message to sorter          and "from sorter": messages to and from another
```

The question also says what the script could send out by then: the sites you visit, the contents
of pages. When that grows later, as when another extension shares more with it, its requests
stop until you look at it again. The functions are listed in *RULES.md* of snake-core. Values
are kept in `extensions-storage` on the router, are not a part of the configuration or a backup,
and can be read and emptied under **Storage**. Each value that changes writes to the router's
flash memory, which wears: do not save something new every few minutes. With `icloud` in the line they stay on the router
all the same.

## Where its requests go

Only `https://`, never to your own network, and only by IPv4. A policy that names the site
decides, whichever devices it is for: its tunnel is taken, and with a kill switch the request
waits for no other way out. A site that any policy blocks for some device, or redirects, is not
reached. That a policy takes all of a device does not count, as no device asks here. No
extension is asked about another's requests: where the answer would depend on one, the more
protected way is taken.

## No answer

When a script gives no answer (an error, too slow, not allowed), the connection takes the more
protected of the two ways it could go: a policy that takes it with a tunnel up or a kill switch
wins over the way without a tunnel. A change of a request is left out.
`extension[onfail=block]:NAME` blocks instead. After three failures in a row a script rests for
a minute.

## Nothing goes around a script

While settings are applied, connections of the devices it is asked for wait (3 seconds at most,
then the program tries again). QUIC and connections to addresses whose names are looked up are
asked about too. A TCP connection that the kernel forgot, as when a policy's tunnel changes, is
reset for these devices, so the program connects again; of such a UDP flow, or one that paused,
a packet is lost before the script is asked. Nobody asks while Snake is stopped or starting, or
when thousands of packets wait.

## Snake Apps that follow the router

They get the code of the scripts that its policies' rules name. Each device asks its own person
before it runs one, and again when the code changes. Apps older than extensions get the policies
without these rules, and so does every app while `decide` is off here: the router does not ask
the scripts then either. There a script runs on the device itself: `c.device` is empty, and
`c.app` is known where the system tells it. A script that goes by the device's name answers
differently there.

## Blocked

When a policy's script blocks a connection, its packets are dropped: the program gets no answer,
where a refusal would tell it at once.

## With a helper device

A list of intercepted sites with an `extension:` line is not handed to a helper device: the
router intercepts these connections itself.
