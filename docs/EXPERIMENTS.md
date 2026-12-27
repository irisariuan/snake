# Test builds and experiments

These are two things:

| | What it is |
|---|---|
| **Test build** | A version with unfinished features, `v2.3.0-exp.12` for example. It is made of the branch `experiment` |
| **Experiment** | A feature with a switch, off at first. Releases have some too |

## The experiments

**Settings → Experiments** has the switches.

| Name | What it does | In releases since |
|---|---|---|
| `mitm` | [HTTPS interception](HTTPS.md). On the page: *TLS interception with Encrypted Client Hello upstream* | 2.0.0 |
| `manage` | [Manage the router from an app](APPS.md#manage-the-router-from-an-app) | 2.2.0 |
| `decide` | [Let the apps' engine choose the tunnel](#let-the-apps-engine-choose-the-tunnel). `extension:` rules in policies need it | 2.2.0 |
| `compare` | [Compare the router's decisions with the apps' engine](#compare-decisions-with-the-apps-engine) | 2.2.0 |
| `settings` | [Use the settings file of the Snake Apps](#use-the-settings-file-of-the-snake-apps) | 2.2.0 |

Few routers have run the last four. `mitm` can be on for the whole router, for the devices of
some policies, or for some networks: the bridges that the firmware makes for guest, IoT or VLAN
Wi-Fi (`br52` and so on). A network that shares the main network's bridge and addresses cannot
be switched by itself. Use a policy with its devices. The other four are on for the whole router
or off.

In the settings file:

```json
"experiments": { "mitm": { "policies": [2], "networks": ["br52"] } }
```

A release keeps the switch of an experiment that it does not have, and ignores it.

## Try a test build

1. **Settings → Updates → Install another version…**, group **Experimental builds**. Or
   `snake update --version v2.3.0-exp.12`.
2. **Roll back** brings you to the version before.

- A release never installs a test build by itself.
- A router with a test build follows newer test builds, by itself if **Install updates
  automatically** is on. When the release that they lead to is out, it moves on to that, and
  follows releases from then on.
- To leave earlier, choose a release under **Install another version…**.

## Compare decisions with the apps' engine

The router and the Snake Apps each have code that decides what a policy's rules do with a
connection. This experiment prepares one engine for both: for each new connection the router
also asks the apps' engine (`shared/ruleset` in snake-core) and counts where the two disagree.
It changes nothing about where traffic goes. It is on for the whole router or off.

Settings → Experiments shows how many connections agree and a list of the sites where they do
not, with what each side would do and the rule. The list names visited sites but no devices, is
kept in memory only (up to 200 entries) and is gone when the experiment is turned off or Snake
restarts.

```
new connections ──► kernel table (every 20 s) ──┐
                ──► SNI proxy ──────────────────┴► what the router did ─┐
answers of lookups ──► names per device ──► the apps' engine ───────────┴► same / different
```

The counts start again when the rules change. Connections of a device whose lookup was not seen
(for example with DNS over HTTPS) are not compared, nor are some while very many start at once:
each round may take about a quarter of a second. Where the two differ, but maybe for another
reason than the rules, the connection is counted apart: rules that remember (`session:`, `if:`,
`route:`, `drop[...]:`), calls (WebRTC), Encrypted Client Hello, and connections an app chose a
policy for. Connections the router blocks are not in the kernel's table, so they are only seen
when the SNI proxy refuses them.

For the devices that open connections (up to 4096 addresses), the router also asks the apps'
engine (`shared/decide`) which policies are for it, by hardware address, address, range or
group, and names the policies where the two disagree.

**In the test builds of 2.3.0 only.** For each connection that can be judged, it also lets the
apps' engine choose among the policies (which count for the device, in their order), and counts
where that ends otherwise.

## Let the apps' engine choose the tunnel

With this experiment the apps' engine (`shared/decide` in snake-core) picks the policy of each
new connection: which policies are for the device, in which order, and what each does with it.
The kernel still carries the traffic. It is on for the whole router or off, and needs a kernel
with NFQUEUE, the raw table and ipset over netlink.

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

Nothing goes out directly because the engine said so: that is always left to the router's rules.
These stay with the router too:

- blocking (`drop:`), also of what an earlier policy routes (an [extension](EXTENSIONS.md) can
  block too);
- policies with rules that remember (`session:`, `if:`, `route:`, `drop[...]:`), and the
  policies after them for the same device;
- connections an app chose a policy for, `redirect:` rules, servers and peers of calls, and QUIC
  whose server name is read;
- addresses you removed under *Learned addresses*, until the next lookup.

What those rules remember, and which addresses are servers or peers of calls, is kept by the
apps' engine too: what a new decision does to an earlier one, and how long each lasts. The
router writes that into its firewall rules, as before. Nothing is forgotten when the experiment
is turned on or off. Two differences: a changed *session length* counts from the next lookup of
a site, and a policy with more than 4096 decisions forgets 256 at a time, those that end soonest
first.

Each new connection waits for the answer. A UDP flow asks with every packet until the other side
answers. A changed rule counts at once for sites that were looked up before, where the router's
own rules wait for the next lookup.

The Snake Apps decide some cases by the site's name where the router goes by its address. With
the experiment on, the router's rules keep meaning what they mean without it:

| Case | Router, with and without the experiment | Snake Apps |
|---|---|---|
| Two sites share one address | the tunnel takes both if a rule names one | the site looked up last counts |
| A policy has an address range and leaves out a site in it with `!` | the range still routes the site | the site is left out |
| The same with an address, such as `!203.0.113.1` | the range still routes it | it is left out |
| A policy routes what a later policy blocks | blocked | routed |
| A policy for devices has only `!` rules | it routes nothing | it takes all but those sites |

## Use the settings file of the Snake Apps

`config.json` and `settings.json` hold the same settings in two formats (see [the settings
file](COMMAND.md#the-settings-file)). With this on, the daemon takes them from `settings.json`
when it starts and at `snake reload`, but only if both files hold the same. Otherwise
`config.json` counts, for example after you edited it or used an older version, and the other
file is written again. *Events* says which one was read.

`settings.json` is written ten seconds after a change, so a restart right after one uses
`config.json`. The experiment does nothing while there is no `settings.json`: when it would be
larger than 256 KB, or when some setting cannot be written in the new format yet (*Events* names
it).
