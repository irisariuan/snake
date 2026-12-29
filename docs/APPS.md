# The Snake Apps and this router

The [Snake Apps](https://github.com/irisariuan/snake-app) can work together with this router:

| I want | Do this |
|---|---|
| A rule for one **app** of a device, by the router's tunnel | [Offer the policy](#offer-a-policy-to-apps) |
| The router's policies on my phone, also away from home | [Follow the policies](#devices-that-follow-the-policies) |
| To come home from outside | [The Snakey server](TUNNELS.md#in-devices-connect-to-this-router) |
| To switch policies from my phone | [Manage the router](#manage-the-router-from-an-app) |

All names are in the [glossary](https://github.com/irisariuan/snake-app/blob/main/GLOSSARY.md).

## Offer a policy to apps

As a Snake Client, the Snake App on a computer or phone can see what the router cannot: which
application opens a connection. At home it leaves routing to the router and only tells it, per
connection, which policy the connection belongs to.

Turn on **Offer to the Snake App on devices** in a policy. The policy gets a tag (a DSCP value,
one of 3, 5, 7, 25, 27, 29, 31, so at most seven policies). A policy can be offered and have no
rules of its own: then only connections an app chose go through it.

- The app puts the tag on the packets of a connection it picked. The router matches the first
  packet, routes the connection by the policy and clears the tag, so it never leaves the router.
- Where a network strips the tag, the app registers the connection instead (its own address and
  port, the destination) just before it connects: `POST /api/client/flows`. From its first
  packet on, the router remembers the connection for as long as it lives, so it stays with the
  policy when the policy changes tunnel, is no longer offered, or the kernel forgets an idle one
  in between. (Silence ends that: 10 minutes once the kernel has forgotten it, an hour after a
  tunnel change.)
- The app finds the router with `GET /api/client/hello`. The answer is signed with a key of the
  router, so the app can tell its home network from another one. It lists the offered policies
  by name. It holds no tunnel settings or keys. It also says which DSCP value the request
  arrived with, so an app that sends the request tagged learns whether tags survive on this
  network (kernels from 4.2 on; older ones answer -1 and the app registers instead).

### Tunnels devices may pick

A policy with more than one tunnel shows this list under the switch (`client_tunnels` in the
config). A device can send its own connections of the policy through a ticked tunnel while the
policy uses another one. The policy and the other devices stay as they are, and the policy's
device list, kill switch and expected country still count. The tunnel in use needs no tick: it
is what a device that picks nothing gets. Any kind of tunnel can be picked; for a connected
Snakey tunnel the app can go straight to its server, unless the policy lists devices. While a
picked tunnel is not usable, the device follows the policy's own tunnel. These connections are
always registered, never tagged, so they take no tag, and they need a router kernel that can
register connections. Without one the list is not offered to the app.

### Several servers in a row

The server of a Snakey tunnel can pass traffic on to another server, and that one to a third
(`snakey next` there):

```
app ──▶ this router ──▶ server B ──▶ server C ──▶ internet
 └──────────── fast hop: straight to C ────┘
```

An app that knows this gets a pass for the furthest server that agrees, and skips the router and
the servers between. Each step needs the pass right at the next one: B must let this router hand
out passes, and C must let B. The app can show the way and what stops it
(`POST /api/client/path`).

This router can also be a step in the middle. A device of its own Snakey server that may hand
out passes can go straight to the server behind an outbound Snakey tunnel, while **one policy
sends everything of that device there**. It does not while a policy that covers the device picks
only some sites, or blocks some, or while DNS over TLS or HTTPS is blocked for everybody,
because the device's connections would go past those rules. The home network stays with this
router.

- What a policy's leak protection does (DNS to the router, DoT, DoH and QUIC blocked) does not
  reach a device that goes straight on, so there it can use DoH, for example. Its connections to
  the internet still all leave at the tunnel's server or one after it, never at this router's
  WAN. To keep a device on this router, do not let it hand out passes.
- A new rule, or taking the pass right away, ends such a pass within about two minutes, not at
  once.
- Whoever may use a policy that lists no devices can also see the names of the servers behind
  it.

### One tunnel for the router and all devices

With **Keep the router and all devices on one Snakey tunnel** (`client_sync`), the policy
switches to one of its Snakey tunnels when a device's app connects straight to that tunnel's
server, and stays there while any device is connected. Five minutes after the last one left it
chooses anew by its normal order. The switch happens only once the server has let the device in,
so a server that refuses moves nothing.

- A tunnel [chosen by hand](TUNNELS.md#choosing-again-and-choosing-by-hand) comes first: while
  it is usable, the policy and all devices stay on it, through the router when it is not a
  Snakey tunnel.
- If that Snakey tunnel fails, the policy moves to its next Snakey tunnel, and to its other
  tunnels when none is left. From those it returns once a Snakey tunnel has been healthy for
  `failback_hold`.
- Devices cannot pick a tunnel of their own in this mode.
- Any device on the network can cause the switch. A policy that lists devices lets no app
  connect to the server itself, so the option does nothing there.

These two endpoints need no token, and "pairing" is nothing more than the app's first request.
What a device gains is limited to its own traffic: any device on the network can send its own
connections through an offered policy. To limit that, list devices in the policy: then only they
can.

## Devices that follow the policies

The Snake App can take over the policies as a profile of its own, use them away from home too,
and keep up with later changes. The device asks, and shows up on the **Overview**, **Policies**
and **Devices → Snake Apps** pages with a code; allow it if the app shows the same one.

- It gets the policies that apply to it: their sites, lists and options, the names of their
  tunnels, and the code of the extensions that their rules name, also when you allowed the
  device before there were extensions. Tunnel settings and keys never leave the router, and
  policies for other devices are only counted. Rules are sent as written, so a `share=` option
  shows the devices or group it names.
- **May change these policies** lets the device change their names, rules, protection and how a
  tunnel is chosen. It is off until you tick it, for each device. Which tunnels and devices a
  policy has, and whether it is on, is changed here only. When such a device changes rules,
  *Intercept sites that need it* goes off in every policy with a `redirect:` rule: turn it on
  here again once you have seen the change.
- A device that is removed keeps what it has and gets no more changes.

Requests are signed with the device's key, answers are signed with the router's and encrypted
(`shared/follow` in snake-core). The list is in `followers.json`.

## Manage the router from an app

This is the experiment `manage`, off at first ([how experiments work](EXPERIMENTS.md)).

The router appears on the **Devices** page of the Snake App, next to the computers it manages.
It is the same code as on a computer (`shared/control` in snake-core).

```
Snake App ── paired once by 5 icons, then known by its key ──► router, TCP 7446
             (TLS 1.3, both sides check each other's key)      main network only
```

| A paired device can | It cannot |
|---|---|
| see the policies and how their connections go now | read or change any other setting |
| see the tunnels, whether they work and their traffic | see visited sites, devices or keys |
| turn a policy on or off, for the whole home | say who else may manage the router |

To add a device, turn the experiment on and save, press *Pair a device* there and enter the five
icons in the Snake App (**Devices**, add a computer). Remove it in the same place: it is refused
from then on, also on an open connection. The list is in `control.json` beside the
configuration, with the router's key.

The port is bound to the main network's bridge, so guest networks, VPN clients and the internet
do not reach it. All pairing on the router uses TCP 7445, so it waits for one device at a time. Turning the experiment off closes the port and keeps the list.

## Sync Windows and Android devices through the router

This is not finished: the page does not offer it, and neither do the apps yet. For a test,
`"experiments": {"sync": {"router": true}}` in the settings file turns it on in a test build.

```
Windows, Android ── each paired by 5 icons ──► router, TCP 7447 ──► /jffs or the USB drive
  at home             policies, encrypted      main network         at most every 5 minutes
  away from home      by a tunnel to the       only the devices of
                      router                   those two servers
```

Away from home a paired device syncs through a tunnel it has to the router's own snakey server or
to the firmware's WireGuard server (`wgs1`, or `wgs2` where that one is off): at the address it
has at home or, where the tunnel does not carry that, at the tunnel's DNS address. It hears at home which tunnel that is, so it must have synced there once.
Pairing stays on the main network. The firmware's OpenVPN server is not a way.

The router only keeps what the devices leave: the newest version and up to 5 earlier ones, each
of 1 MB at most. The key stays with the devices, so the router cannot read it. Its own policies
are not part of it (`shared/synchome` in snake-core).

- To spare the flash, a version that comes within 5 minutes of the last one is first kept in
  memory. If the power fails then, the devices that have it bring it back.
- **Put back** gives all devices an earlier version. **Begin anew** forgets everything here, and
  the next device leaves its policies again.
- Who syncs is in `sync-home.json` with the router's key, what is kept in the folder `sync-home`,
  both beside the configuration. Turning it off keeps both.
