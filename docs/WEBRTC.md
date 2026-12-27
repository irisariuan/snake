# Calls (WebRTC) and learned addresses

WebRTC media goes to peer or TURN addresses that never show up in DNS, so domain matching cannot
catch it. Routing *all* STUN through a tunnel would break every other app's calls. Snake tracks
it per policy instead:

1. **Session window.** When a device opens a connection to a policy destination, its IP enters a
   short-lived `SNK_<id>_s` set (default 120 s). The daemon keeps the window open while the
   device still has live policy-marked connections, by scanning `/proc/net/nf_conntrack`. This
   keeps working even when hardware acceleration offloads the flows.
2. **STUN learning (NFQUEUE).** While the window is open, new UDP flows from that device go to
   the daemon over NFQUEUE (header only, fail-open).
   - If the packet is a STUN message, it is re-injected with the policy mark, so the whole flow,
     including its NAT binding, uses the tunnel from the first packet. Its destination is
     learned:
     - **ICE connectivity checks** (binding requests carrying `USERNAME`, `PRIORITY` or
       `ICE-CONTROLLING/CONTROLLED`) and anything ambiguous start a [device
       session](RULES.md#device-sessions) with the peer: it is routed for that device only,
       until `session_ttl` after its last connection to the peer (an ongoing call keeps it).
       Older versions kept peers in a policy-wide set (`SNK_<id>_r`, `peer_timeout`); that set
       is removed on upgrade and `peer_timeout` is no longer used.
     - **Server requests** (plain binding requests, i.e. server-reflexive candidate gathering,
       and TURN Allocate/Refresh/CreatePermission/ ChannelBind/Send) are learned into a
       **learning group** (see below). A request to a server that is already in a group uses
       that group's routing instead of the session's policy.
   - Anything else passes through untouched.
3. **Learning groups (pre-session coverage).** Browsers often start gathering ICE candidates
   before the page's first connection to a policy destination, and that early binding request
   would reveal the WAN address. Learned STUN/TURN servers are therefore kept in groups that are
   not tied to the policy that found them, and are routed through a policy of your choice **even
   outside a session**. See [Learnings](#learnings).
4. **Fallback.** If the kernel has no NFQUEUE, only STUN/TURN ports
   (`3478,3479,5349,19302:19309`) from devices inside a window are routed. There is no server
   learning in this mode, but learning groups routed via the policy still apply.

WebRTC from other apps, or from the same device outside a session, stays on WAN, except UDP to
STUN/TURN servers of learning groups routed via the policy.

## Learnings

**Activity → Learnings** lists the learning groups. A group is created when a device in a policy
session contacts a STUN/TURN server that no group knows yet. Every other new server the same
device discovers during that session window (kept open while the device has live policy
connections) joins the same group, so a service's STUN and TURN servers usually end up together.
A request to a server that is already known refreshes its group instead.

Each group records the sessions that were active when it was discovered: every policy whose
session window held the device, the tunnel each was using, the device (IP, MAC, name) and up to
five policy destinations the device was connected to, named from the DNS inspector when it has
seen them.

| Setting | Effect |
|---|---|
| Route via | Policy whose tunnel the group's servers use. It starts as the policy whose session discovered the group. *Off* sends them to WAN. Servers are routed for that policy's devices (the whole LAN for destination-only policies), even before a session starts, and UDP to one opens the device's session window so the ICE checks that follow are learned too. If the policy is deleted, disabled or has WebRTC tracking off, the servers are left alone and follow whatever session they show up in. |
| Enabled | Off: the group's servers go to WAN, also inside policy sessions. |
| Idle TTL | Each learned server is dropped once it has had no STUN request and no connection (any conntrack entry, checked every 20 s) for this long. Default: `stun_server_ttl` (1 day). |
| Pin | Nothing in the group expires. |
| Name, notes | Free text. A group you renamed or annotated is kept when its servers expire. |

You can also add addresses by hand (they never expire), remove them, move them between groups,
merge groups and delete groups. An address belongs to one group at most.

### Policy addresses

The page's second view lists the addresses each policy has learned:

- **DNS answers** (`SNK_<id>_d4/6`): for each address, the name that was resolved (and the CNAME
  that matched), the rule that matched and whether it comes from the policy or a rule list, the
  device the answer went to, when it was last answered and how often. These details are recorded
  by the DNS inspector and saved in `dnslearn.json`. Without the inspector (no NFQUEUE), dnsmasq
  still fills the set and the view shows the kernel contents without details. A per-rule summary
  lets you remove everything a rule learned.
- **WebRTC peers** (`SNK_<id>_r4/6`), with the time left before they expire.

Removing an address takes it out of the kernel set; the policy learns it again on the next DNS
answer or ICE check. To stop routing a domain, change the rule.

### On the command line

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

`--ttl` takes seconds, a duration (`12h`) or `default`; `--route` takes a policy name or id, or
`off`. `list`, `show` and `addrs` accept `--json`.

### Storage and API

Groups live in `learnings.json` next to `config.json`, saved on every discovery and edit. The
daemon installs each policy's share into `SNK_<id>_t4/6`. API: `GET/POST /api/learnings`,
`PUT/DELETE /api/learnings/{id}`, `POST /api/learnings/{id}/servers`
(`{"add":[…],"remove":[…]}`), `/move` (`{"servers":[…],"to":id}`) and `/merge` (`{"into":id}`).
Policy addresses: `GET /api/learned/{policy}?kind=dns|peer&q=&limit=` and
`POST /api/learned/{policy}/forget` (`{"kind":…,"addrs":[…]}`, `{"rule":…}` or `{"all":true}`).
