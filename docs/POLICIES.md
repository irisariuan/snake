# Policies and exits

A **policy** says what is meant, and where it goes.

```
 connection ──▶ policy 1 ──▶ policy 2 ──▶ policy 3 ──▶ nobody took it: directly
                   │            │            │
                   └────────────┴────────────┴──▶ the first that fits takes it
```

## What a policy catches

| You fill in | It takes |
|---|---|
| only sites or addresses | these, for every device |
| only devices | the **whole device**. This is the most reliable way for TV apps |
| both | these sites, only for these devices |

- **Sites and addresses** are [rules](RULES.md), one on each line. Several policies can share a
  [rule list](RULES.md#rule-files-and-rule-lists).
- **Devices** are chosen from a list, or given as MAC address, IP address or subnet. Groups of
  devices are made under **Devices → Devices & groups**. A policy whose groups are all empty
  does nothing until one has a device. In 2.2 it counts for **every** device. Deleting its last
  group turns the policy off, if no other device is in it (test builds of 2.3.0 only).
- **Excluded devices** are left out, also when their group or subnet is in. The policy does not
  route them, block for them or protect them. Other policies still can. Only the DNS lookups of
  the policy's sites go the same way for every device, because the router does not know which
  device will connect.

## Where it goes

| Setting | What it does |
|---|---|
| **Tunnels** | In your order. The first that works is used, the others wait. [Other ways to choose](TUNNELS.md#automatic-tunnel-selection) |
| **Kill switch** | When no tunnel works, the policy's traffic is blocked. Without it, it goes out directly |
| **Expected exit country** | A tunnel that comes out in another country counts as failed |
| **Leak protection** | See [its own page](LEAK-PROTECTION.md) |
| **Disconnect when idle** | See [saved tunnels](TUNNELS.md#saved-tunnels) |

## Exits

**In the test builds of 2.3.0 only.** An **exit** is a named way out that policies share:
tunnels in their order, kill switch, idle disconnect, expected country and leak protection.
**Make exits** (**Exits**) makes them of what the policies say, one for all that say the same;
nothing goes another way after it. A policy's **Goes to** picks an exit or its own tunnels. In
`config.json` exits are in `exits`, and a policy names one with `exit`. The policy keeps a copy
of the exit's settings, so an older version of Snake, which knows no exits, routes the same.
When something that knows no exits (a script, a page from before the update) changes the copy of
a running router, the policy leaves the exit and goes by what it says; at a start the exit
counts.

## Connections keep their way

Only new connections are matched. One that began directly stays direct, also when its address
belongs to a policy later: moving it would break it. The next connection follows the policy.
When a policy changes to another tunnel, its connections are ended, so that programs open them
again in the new one (unless `flush_conntrack` is off). The same happens to those that a rule [by
the clock](RULES.md#rules-by-the-clock) is about, when it starts or ends. [How this is
done](HOW-IT-WORKS.md#connections-keep-their-route).

## Limits

- Sites are recognised by the lookups that the router answers. For a policy with sites, keep the
  switches on that lead lookups to the router and block encrypted ones, or turn on [Route HTTPS
  by server name](LEAK-PROTECTION.md#routing-https-by-server-name).
- A TV app with encrypted DNS of its own is best handled by a policy for the whole TV.
- In a policy with sites and no devices, blocking encrypted DNS counts for the whole home
  network, because any device might open these sites.
- Without NAT for IPv6 in the router's kernel, IPv6 traffic of a policy is blocked. It does not
  leak.
