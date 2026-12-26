//go:build integration

package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/irisariuan/snake/internal/site"
)

// driveScript is a router's life with snake on a USB drive: installed in
// flash, moved to the drive, started again without it, with it, updated, and
// moved back. In a mount namespace of its own, with an ext4 image as the drive.
const driveScript = `
set -e
fail() { echo "FAIL: $*"; tail -n 40 /tmp/snake-crash.log 2>/dev/null || true; exit 1; }
wait_for() { n=0; until eval "$1"; do n=$((n+1)); [ $n -lt "$2" ] || fail "waited for: $1"; sleep 0.5; done; }
up() { [ -f /var/run/snake.pid ] && kill -0 "$(cat /var/run/snake.pid)" 2>/dev/null; }
api() { curl -sS --unix-socket /var/run/snake.sock "$@"; }
S=/jffs/addons/snake/snake
F=/tmp/mnt/SSD/.__snake.txt
plug() { mkdir -p "/tmp/mnt/$1"; mount -o loop,nodev "$W/drive.img" "/tmp/mnt/$1"; chmod 777 "/tmp/mnt/$1"; }

mkdir -p /jffs
mount -t tmpfs tmpfs /jffs
mount -t tmpfs tmpfs /run
mkdir -p /run/lock /jffs/addons
[ -d /var/run/lock ] || fail "/var/run is not /run here"
truncate -s 300M "$W/drive.img" && mkfs.ext4 -q "$W/drive.img"
mount -t tmpfs tmpfs /tmp/mnt
plug SSD
ip link set lo up

"$W/snake" install >/dev/null || fail install
wait_for up 40
TOKEN=$($S token)
api -X PUT -H 'Content-Type: application/json' -d "$(api http://s/api/config | python3 -c '
import json, sys
c = json.load(sys.stdin)
c["policies"] = [{"name": "p", "enabled": True, "tunnels": ["wgc1"], "kill_switch": True, "cidrs": ["203.0.113.80/32"]}]
json.dump(c, sys.stdout)')" http://s/api/config >/dev/null
grep -q 203.0.113.80 /jffs/addons/snake/config.json || fail "the policy was not saved"

echo "== to the drive"
api -X POST -d '{"path":"/tmp/mnt/none"}' http://s/api/drives | grep -q 'no such USB drive' || fail "a drive that is not there"
api -X POST -d '{"path":"/tmp/mnt/SSD"}' http://s/api/drives | grep -q moving || fail "move"
wait_for '! grep -q running /var/run/snake-move.json' 120
grep -q error /var/run/snake-move.json && fail "$(cat /var/run/snake-move.json)"
[ "$(ls /jffs/addons/snake | tr '\n' ' ')" = "drive guard snake " ] || fail "in flash: $(ls /jffs/addons/snake)"
[ "$(du -sk /jffs/addons/snake | cut -f1)" -lt 200 ] || fail "too much in flash: $(du -sk /jffs/addons/snake)"
[ -f $F/config.json ] && [ -f $F/snake ] && [ -f $F/id ] || fail "on the drive: $(ls -a $F)"
grep -q 'hook mount' /jffs/scripts/post-mount || fail "no mount hook"
[ "$($S token)" = "$TOKEN" ] || fail "another token"
up || fail "not running"
api http://s/api/drives | grep -q '"on_drive":true' || fail "$(api http://s/api/drives)"

echo "== the drive is pulled out while snake runs"
umount /tmp/mnt/SSD || fail "the drive is busy"
rmdir /tmp/mnt/SSD
$S apply >/dev/null || fail "apply from memory"
$S reload >/dev/null 2>&1 && fail "reloaded settings that are not there"
$S restart >/dev/null 2>&1 && fail "restarted without the drive"
up || fail "restart stopped it"
grep -q 203.0.113.80 /jffs/addons/snake/guard/sets || fail "the guard is empty"
api http://s/api/status | grep -q 'changes cannot be saved' || fail "no warning"
api -X PUT -H 'Content-Type: application/json' -d "$(api http://s/api/config)" http://s/api/config | grep -q 'not connected' || fail "saved without the drive"
[ -e /tmp/mnt/SSD ] && fail "made a folder for the missing drive"
ipset list SNK_1_n4 | grep -q 203.0.113.80 || fail "the policy lost its networks"

echo "== it comes back under another name"
P=$(cat /var/run/snake.pid)
plug 'SSD(1)'
$S hook mount '/tmp/mnt/SSD(1)' >/dev/null
wait_for 'up && [ "$(cat /var/run/snake.pid)" != "$P" ]' 60
wait_for 'api http://s/api/status >/dev/null 2>&1' 60
api -X PUT -H 'Content-Type: application/json' -d "$(api http://s/api/config)" http://s/api/config | grep -q '"policies"' || fail "not saved on the drive"

echo "== boot without the drive"
$S stop --flush >/dev/null
umount '/tmp/mnt/SSD(1)' && rmdir '/tmp/mnt/SSD(1)'
rm -rf /var/run/snake.d /var/run/snake-dnsmasq.conf
iptables -t mangle -S SNAKE >/dev/null 2>&1 && fail "rules are left"
$S hook services-start
up && fail "started without the drive"
iptables -t mangle -S PREROUTING | grep -q -- '-j SNAKE$' || fail "no kill switch"
ip rule show | grep -q '^5201:' || fail "no rule: $(ip rule show)"
"$W/snake" install 2>&1 | grep -q 'not connected' || fail "installed next to a missing drive"

echo "== and with it again"
plug SSD
$S hook mount /tmp/mnt/SSD >/dev/null
wait_for 'api http://s/api/status >/dev/null 2>&1' 60
grep -q 203.0.113.80 $F/config.json || fail "another configuration"

echo "== damaged and missing settings"
$S stop --flush >/dev/null
cp $F/config.json "$W/config.json"
for damage in 'head -c 20 "$W/config.json" >$F/config.json' 'rm $F/config.json'; do
  eval "$damage"
  $S start >/dev/null 2>&1 || true
  up && fail "runs with: $damage"
  iptables -t mangle -S PREROUTING | grep -q -- '-j SNAKE$' || fail "no kill switch with: $damage"
  iptables -t mangle -F PREROUTING
  $S hook firewall >/dev/null 2>&1 || true
  iptables -t mangle -S PREROUTING | grep -q -- '-j SNAKE$' || fail "no kill switch after a firewall restart with: $damage"
  ipset list SNK_1_n4 | grep -q 203.0.113.80 || fail "no networks with: $damage"
done
cp "$W/config.json" $F/config.json
$S start >/dev/null
wait_for 'api http://s/api/status >/dev/null 2>&1' 60

echo "== an older version is refused, a new one installed"
cp $F/snake $F/snake.prev
sed -i 's/snake-runs-from:drive-1:end/snake-runs-from:nowhere:end/g' $F/snake.prev
$S rollback --yes 2>&1 | grep -q 'cannot run from a USB drive' || fail "rolled back to a version that would not find its settings"
rm $F/snake.prev
"$W/snake" install >/dev/null || fail "install on the drive"
wait_for 'api http://s/api/status >/dev/null 2>&1' 60
head -c 2 $S | grep -q '#!' || fail "the launcher is gone"

echo "== back to flash"
$S drive move internal --yes || fail "move back"
[ -f /jffs/addons/snake/drive ] && fail "the pointer is left"
[ -e $F ] && fail "the copy on the drive is left"
[ -e /jffs/scripts/post-mount ] && fail "the mount hook is left"
grep -q 203.0.113.80 /jffs/addons/snake/config.json || fail "settings"
umount /tmp/mnt/SSD || fail busy
api http://s/api/drives | grep -q '"on_drive":false' || fail "$(api http://s/api/drives)"

echo "== the drive is lost"
plug SSD
$S drive move SSD --yes >/dev/null || fail "second move"
$S stop --flush >/dev/null
umount /tmp/mnt/SSD
mount -o "remount,size=$(( $(stat -c %s "$W/snake") / 1024 * 3 / 2 ))k" /jffs || fail remount # no room for two programs
"$W/snake" install --internal >/dev/null || fail "install --internal"
wait_for 'api http://s/api/status >/dev/null 2>&1' 60
[ -f /jffs/addons/snake/drive ] && fail "still on the drive"
$S uninstall --purge >/dev/null
[ -e /jffs/addons/snake ] && fail "purge"
echo DONE
`

func TestIntegrationDrive(t *testing.T) {
	if os.Getuid() != 0 || os.Getenv("SNAKE_INTEGRATION") == "" {
		t.Skip("set SNAKE_INTEGRATION=1 and run as root inside `unshare -n`")
	}
	for _, x := range []string{"unshare", "mkfs.ext4", "curl", "python3", "ipset", "iptables"} {
		if _, err := exec.LookPath(x); err != nil {
			t.Skip(x + " needed")
		}
	}
	if _, err := os.Stat(site.Flash); err == nil {
		t.Skip(site.Flash + " exists: this looks like a router")
	}
	dir := t.TempDir()
	if out, err := exec.Command("go", "build", "-o", filepath.Join(dir, "snake"), ".").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	stubs := filepath.Join(dir, "bin")
	if err := os.Mkdir(stubs, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, s := range map[string]string{
		"nvram": `case "$2" in buildno) echo 388;; jffs2_scripts) echo 1;; esac`,
		"cru":   "", "service": "", "modprobe": "", "logger": "",
	} {
		if err := os.WriteFile(filepath.Join(stubs, name), []byte("#!/bin/sh\n"+s+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	made := !exists("/tmp/mnt")
	if err := os.MkdirAll("/tmp/mnt", 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Remove("/jffs") // the empty mount point
		if made {
			_ = os.Remove("/tmp/mnt")
		}
	})
	cmd := exec.Command("unshare", "-m", "sh", "-c", driveScript)
	cmd.Env = append(os.Environ(), "W="+dir, "PATH="+stubs+":"+os.Getenv("PATH"))
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	cmd.WaitDelay = time.Second // the daemon has the output too
	timer := time.AfterFunc(4*time.Minute, func() { _ = cmd.Process.Kill() })
	defer timer.Stop()
	if err := cmd.Run(); !bytes.Contains(out.Bytes(), []byte("DONE")) {
		t.Fatalf("%v\n%s", err, out.String())
	}
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }
