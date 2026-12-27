# Install, update, remove

## What you need

- **A router with Asuswrt-Merlin** 386 or newer.
- **A way out:** WireGuard or OpenVPN files, which Snake runs itself, or the VPN clients of the
  router (*VPN → VPN Client*).
- **SSH** on the router: *Administration → System → Enable SSH*.

## Install

1. Download Snake from the [latest
   release](https://github.com/irisariuan/snake/releases/latest):

   | File | For |
   |---|---|
   | `snake-arm64` | 64-bit models, such as RT-AX86U, RT-AX88U, GT-AX6000 and the BE series |
   | `snake-armv7` | 32-bit models |

2. Copy it to the router and install it:

   ```sh
   scp snake-arm64 admin@router:/tmp/snake
   ssh admin@router 'chmod +x /tmp/snake && /tmp/snake install'
   ```

   In place of `admin` and `router`, write your login and the router's address, such as
   `192.168.50.1`. If `scp` is refused, try `scp -O`.

3. Open the router's page, then **Addons → snake** (**Tools → snake** if no other addon has made
   an Addons menu).

This puts Snake in `/jffs/addons/snake`, turns on custom scripts, adds its lines to the scripts
in `/jffs/scripts`, and starts it. A check every minute starts it again if it stops.

## Make a first policy

1. **Add a tunnel:** **Exits → Tunnels → + Add WireGuard tunnel**, and load your file. Then
   **Save & apply**.

   To use the router's own VPN clients instead, let Snake [take them
   over](TUNNELS.md#taking-over-the-firmwares-vpn-clients). Or keep them, set "Redirect Internet
   traffic through tunnel" to **VPN Director** in each, and add no VPN Director rules.

2. **Add a policy:** **Policies → + New policy**. Give it a name, choose the tunnel, and write
   the sites:

   ```
   netflix.com
   nflxvideo.net
   ```

3. Press **Add policy**, then **Save & apply**.
4. **Test it:** **Activity → Diagnostics → Test a domain** says which policy takes a site, and
   whether its addresses are known.

A site that is open already keeps its way. Close and open it again.

## Update

**Settings → Updates** shows the newest version. From a terminal (without Entware on the router,
write `/jffs/addons/snake/snake` in place of `snake`):

| | |
|---|---|
| `snake update` | installs the latest release; with `--check` it only looks |
| `snake update --list` | lists all versions |
| `snake update --version v1.2.3` | installs that version, older or newer |
| `snake rollback` | goes back to the version before |

Snake looks for a new version twice a day. With **Install updates automatically** it also
installs it. If the new version does not start within a minute, Snake goes back by itself.

The page has more:

| Button | What it does |
|---|---|
| **Roll back** | Swaps the version you run and the one before. Pressing it twice brings you back. Your settings stay as they are |
| **Install another version…** | Lists every version ever published. The one you run becomes the one for **Roll back** |
| **Upload a file…** | For a router that cannot reach GitHub: choose `snake-arm64` (or `snake-armv7`) and `SHA256SUMS`, which you downloaded on another device |

### How a new version is checked

- A download is compared with the release's `SHA256SUMS`, and tried once, before it replaces
  anything. The old one stays as `/jffs/addons/snake/snake.prev`.
- An uploaded file is compared with the checksum that GitHub publishes for that version, before
  anything in it runs. If GitHub cannot be asked, it must match the `SHA256SUMS` you chose. That
  shows that the file is not damaged, not that it is genuine, so the page warns and asks again.
  Releases from before this feature cannot be uploaded.

### Going back to an older version

- It ignores settings it does not know. If your settings use a rule or feature that it lacks, it
  does not start, and Snake goes forward again by itself.
- **Install updates automatically** is switched off, or the newest version would come back.

### Release notices

GitHub's release workflow announces each release on a public topic of
[ntfy.sh](https://ntfy.sh), and the router keeps one connection open to hear it. A notice only
starts the usual check, at most every 10 minutes, so a false one does no harm. ntfy.sh sees the
router's address, as any site does. Set **Release notices** to `off` for no connection, or to a
topic of your own.

A version you built yourself is never updated automatically. For releases of a fork, change
**Release repository**.

## Put Snake on a USB drive

**In the test builds of 2.3.0 only.** Snake can live on a USB drive in the router's USB port
instead of the router's own storage: **Settings → General → Where Snake is stored → Move here**,
or over SSH `snake drive` (lists the drives), `snake drive move SSD` and
`snake drive move internal` (back). The program, settings, keys, learned addresses and the
version kept for **Roll back** all move.

```
router's flash (well under 1 MB)      USB drive, folder .__snake.txt
  snake     small start script          snake, snake.prev   programs
  guard/    kill switch rules           config.json, keys, learned data, …
  drive     which drive it is
```

- The router mounts USB drives only after its other services have started. Until then, and for
  as long as the drive is missing, the start script applies the kill switch by itself:
  **policies with a kill switch are blocked; the other policies use the normal connection**.
  Snake takes over once the drive is there.
- What is blocked without the drive: whole-device policies, address ranges, AS numbers and
  sites, by name and by the addresses known at the last save. Not covered: sites that match only
  by a wildcard inside the name, a regular expression or an extension, at addresses that Snake
  has not seen before.
- The drive must be formatted as ext4, ext3 or ext2. On FAT, exFAT and NTFS the router gives
  everybody access to all files, so the keys would be open.
- Snake runs from a copy in memory (about 25 MB). If the drive is pulled out, Snake goes on, but
  changes cannot be saved until it is back. It is found again under any name.
- **The settings are only on the drive.** If it breaks, they are lost. Whoever has the drive can
  read them. The folder has a name that the router hides from guests in network shares, but
  people with a login of their own for the whole drive can read and change it: give such logins
  only to people who may control the router.
- If the drive is lost, copy a downloaded Snake to the router as for a new installation and run
  `/tmp/snake install --internal`. It starts with new settings.
- Versions from before this feature do not find their settings on a drive. The buttons for
  updating and rolling back refuse them; do not run the `install` command of such a version
  either, but move Snake back first.

## Coming from Domain VPN Routing

Use **Import** in the UI, or `snake import-dvr --yes` (without `--yes` it only shows what it
would import). It reads `domain_vpn_routing.conf`, each policy's domain list and `asn.conf`:

- Policies on `wan` are skipped.
- Imported policies get full leak protection with the kill switch **off**. Review them.
- Then uninstall Domain VPN Routing so the two don't compete for the same traffic.

## Turn everything off at once

The red **Emergency disable** button at the top of the web UI (or `snake disable` over SSH)
removes every rule, route, ipset and dnsmasq option Snake installed. The router then behaves as
if Snake were not installed: all traffic goes over the normal WAN connection, and **kill
switches and leak protection stop working**. The daemon keeps running so the UI stays usable;
your configuration and learned addresses are kept. Firewall/tunnel hooks and configuration saves
do not re-apply anything while disabled.

The state is a flag file (`/jffs/addons/snake/disabled`), so Snake stays disabled across
restarts and reboots until you press **Enable Snake** or run `snake enable`.

## Remove Snake

```sh
snake uninstall            # rules, routes, scripts and the page
snake uninstall --purge    # your settings too
```
