# A helper device for interception

Interception is the heaviest work Snake does, and a router's processor is small. A second
machine on the LAN (a Raspberry Pi 4 or 5, a mini PC) can do it in the router's place. Settings
→ Interception → Helper:

1. Enter the helper's address (a fixed private IPv4 address), press "Generate" for a pairing
   token, and "Save & apply".
2. On the helper, load and start the image that every experimental release carries
   (`snake-helper-arm64.tar.gz` for a 64-bit Raspberry Pi OS, `snake-helper-amd64.tar.gz` for a
   PC); the page shows the commands with your values filled in:

   ```sh
   curl -LO https://github.com/irisariuan/snake/releases/download/<version>/snake-helper-arm64.tar.gz
   docker load -i snake-helper-arm64.tar.gz
   docker run -d --name snake-helper --restart unless-stopped --network host \
     -e SNAKE_ROUTER=<router address>:<api port> \
     -e SNAKE_TOKEN=<pairing token> \
     snake-helper:<version>
   ```

   Without Docker, the router's own binary does the same on any 64-bit ARM Linux:
   `snake-arm64 helper --router <address>:<port> --token <token>`. Use the same Snake version on
   both sides.

How it works: the router keeps one connection to the helper open, on which the helper writes its
state every 300 ms. After ten ready beats in a row (3 s) a firewall set (`SNK_HP4`, entries
expire after 15 s) is filled, and a NAT rule sends TCP 443 of the experiment's networks to the
helper's port (default 5350; the beat stream uses the next one). The set is emptied, and the
next connections go to the router's own proxy again as they do without a helper, the moment that
connection closes (the helper stopped, crashed or restarted) or after 1 second without a beat
(the machine lost power or its link). When the Snake daemon itself is gone, both sets expire and
traffic passes untouched. Connections that were open on the helper when it failed are lost, and
for up to about a second after it falls silent new HTTPS connections of those networks fail. The
helper has to send steady beats for 3 s again before it gets the traffic back, so a shaky Wi-Fi
link does not flip the networks back and forth every moment; if the page shows the state
changing often, the link is too weak for a helper. A helper of an older version without the beat
stream is asked every 3 s instead and dropped after two misses.

The helper keeps nothing on disk. Every 2 seconds it fetches the router's settings (sites,
content rules, which devices are known) and the certificate authority **including its private
key**, and it reports back which devices accepted the certificate (for the join page and
required certificate), addresses matched by "route" content rules, and, while the live viewer is
open, the requests it sees. Router and helper speak plain HTTP on the LAN with every message
sealed (AES-256-GCM, key derived from the pairing token, 10 minutes of clock tolerance): keep
both clocks set. Whoever controls the helper, or learns the token, can read everything that is
intercepted.

The speed test on the same page measures three numbers: interception throughput of one core on
the router and on the helper, and the link between them (16 MB download). **Every intercepted
byte crosses that link twice**, router to helper and back out through the router, so a helper on
Wi-Fi carries at most about half of its Wi-Fi speed in total, however fast its processor is. If
that is less than the router manages alone, the page says so; a cable to the helper is the fix.

Limits:

- Only networks ticked for the experiment are forwarded, not "Whole router" or policy scope, and
  not the network the helper itself is on (its devices would be answered directly, past the
  router's address translation): put the helper on the main network and the intercepted devices
  on another one. Such networks stay with the router's proxy.
- IPv4 only; IPv6 connections of those networks stay with the router.
- The helper opens the sites of *Intercepted sites, no policy* only, also for connections that a
  policy would take. While that list has no site, the helper is not used and the router's proxy
  goes by the policies' lists.
- The original destination is lost on the way, so the helper finds the site by the connection's
  server name, through the router's DNS. A connection without a server name is refused on the
  helper.
- The helper's connections to sites leave the router as the helper's own traffic: policies that
  route by device (a tunnel for the intercepted device) do not apply to them. Give the helper's
  address the policy you want its traffic to follow.
- The 256-connection cap and the 24-hour pass-through list for devices that refused the
  certificate are kept on the helper, and start empty when it restarts.
