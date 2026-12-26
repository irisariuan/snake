#!/bin/sh
# Snake lives on a USB drive. This script stands in for the program in the
# router's flash. It runs the program when the drive is there. While it is
# not, it applies the kill switch from guard/ next to it, so that nothing
# that must go through a tunnel leaves by the normal connection.
# Written by snake; do not edit.
H=${SNAKE_FLASH:-/jffs/addons/snake}
R=${SNAKE_RUN:-/var/run/snake.d}
M=${SNAKE_MOUNTS:-/proc/mounts}
D=${SNAKE_DRIVES:-/tmp/mnt}
P=${SNAKE_PIDFILE:-/var/run/snake.pid}
C=${SNAKE_DNSMASQ:-/var/run/snake-dnsmasq.conf}
G=$H/guard
F=.__snake.txt
export PATH="$PATH:/usr/sbin:/sbin:/usr/bin:/bin"
umask 077
cmd=$1
sub=$2

say() { logger -t snake "$1" 2>/dev/null; }

alive() {
  p=$(cat "$P" 2>/dev/null) || return 1
  [ -n "$p" ] && [ "$p" -gt 1 ] 2>/dev/null && kill -0 "$p" 2>/dev/null && grep -q snake "/proc/$p/cmdline" 2>/dev/null
}

# find sets B to snake's folder on the drive.
find_drive() {
  id=$(head -n 1 "$H/drive" 2>/dev/null)
  [ -n "$id" ] || return 1
  while read -r dev dir fs opts rest; do
    case "$dir" in "$D"/*) ;; *) continue ;; esac
    case "$fs" in ext*) ;; *) continue ;; esac
    dir=$(printf '%s' "$dir" | sed 's/\\040/ /g')
    [ -f "$dir/$F/id" ] && [ -s "$dir/$F/snake" ] || continue
    [ "$(cat "$dir/$F/id" 2>/dev/null)" = "$id" ] || continue
    B=$dir/$F
    return 0
  done <"$M"
  return 1
}

# fresh makes the copy in memory that runs the same as the one on the drive.
fresh() {
  mkdir -p "$R" && chmod 700 "$R" || return 1
  if [ -x "$R/snake" ] && ! [ "$B/snake" -nt "$R/snake" ] && ! [ "$B/snake" -ot "$R/snake" ]; then
    return 0
  fi
  if cp -p "$B/snake" "$R/snake.$$" && cmp -s "$B/snake" "$R/snake.$$" && chmod 700 "$R/snake.$$" && mv -f "$R/snake.$$" "$R/snake"; then
    return 0
  fi
  rm -f "$R/snake.$$"
  say "the program on the USB drive could not be read"
  return 1
}

# each reads a file's lines as arguments, without the shell looking at them.
each() {
  [ -f "$2" ] || return 0
  set -f
  while read -r l; do
    [ -n "$l" ] && "$1" $l </dev/null
  done <"$2"
  set +f
}

# rule: family priority "fwmark" mark/mask table
rule() {
  ip "-$1" route replace unreachable default table "$5" 2>/dev/null
  ip "-$1" rule show 2>/dev/null | grep -q "^$2:" || ip "-$1" rule add pref "$2" fwmark "$4" lookup "$5" || bad="$bad rule"
}
unrule() {
  ip "-$1" rule del pref "$2" 2>/dev/null
}

# hook: family table chain match...
tables() { if [ "$1" = 6 ]; then echo ip6tables; else echo iptables; fi; }
hook() {
  t=$(tables "$1"); a=$2; c=$3
  shift 3
  $t -t "$a" -C "$c" "$@" 2>/dev/null || $t -t "$a" -I "$c" 1 "$@" || bad="$bad $c"
}

# unhook_all takes snake's jumps out of the built-in chains, whoever put
# them there.
unhook_all() {
  for t in iptables ip6tables; do
    for a in raw mangle nat filter; do
      $t -t $a -S 2>/dev/null | sed -n '/^-A SNAKE/d; s/^-A \(.* -j SNAKE.*\)$/\1/p' | while read -r l; do
        set -f
        $t -t $a -D $l </dev/null
      done
    done
  done
}

sets() {
  [ -f "$G/sets" ] && ipset -exist restore <"$G/sets"
}

guard_on() {
  [ -f "$H/disabled" ] && return 0
  [ -d "$G" ] || return 0
  bad=
  # A daemon that ended while the drive was gone left rules that lead to it,
  # such as those for DNS. Nothing is forwarded while they are replaced.
  left=
  if [ -f "$R/base" ] && ! [ -f "$R/guarded" ]; then
    left=1
    iptables -I FORWARD 1 -j DROP
    ip6tables -I FORWARD 1 -j DROP 2>/dev/null
    unhook_all
  fi
  sets || bad="$bad sets"
  each rule "$G/rules"
  for f in 4.mangle 4.nat 4.filter; do
    [ -f "$G/$f" ] && { iptables-restore --noflush <"$G/$f" || bad="$bad $f"; }
  done
  for f in 6.mangle 6.nat 6.filter; do
    [ -f "$G/$f" ] && { ip6tables-restore --noflush <"$G/$f" || bad="$bad $f"; }
  done
  each hook "$G/hooks"
  if [ -n "$left" ]; then
    iptables -D FORWARD -j DROP
    ip6tables -D FORWARD -j DROP 2>/dev/null
  fi
  mkdir -p "$R" && chmod 700 "$R"
  if [ -n "$bad" ]; then
    say "the USB drive is missing, and the kill switch could not be fully applied:$bad"
  else
    : >"$R/guarded" # tried again in a minute otherwise
    say "the USB drive is missing: policies with a kill switch are blocked until it is back"
  fi
}

# guarded: the rules are there already.
guarded() {
  [ -f "$H/disabled" ] && return 0
  [ -f "$G/hooks" ] || return 0
  [ -f "$R/guarded" ] || return 1
  iptables -t mangle -S SNAKE >/dev/null 2>&1 && iptables -t mangle -S PREROUTING 2>/dev/null | grep -q -- '-j SNAKE$'
}

guard_off() {
  unhook_all
  each unrule "$G/rules"
}

one_at_a_time() {
  mkdir -p /var/lock 2>/dev/null
  [ -d /var/lock ] && exec 9>/var/lock/snake-guard.lock && flock -x 9
}

# The drive can come up while the kill switch is being applied: the daemon's
# own rules go on top then.
overtaken() {
  alive && "$R/snake" apply >/dev/null 2>&1 9>&-
}

missing() {
  case "$cmd $sub" in
  "hook firewall" | "hook services-start")
    [ "$sub" = services-start ] && cru a snake_watchdog "* * * * * $H/snake start >/dev/null 2>&1"
    one_at_a_time
    guard_on
    overtaken
    ;;
  "start " | "hook mount")
    one_at_a_time
    guarded || { guard_on; overtaken; }
    [ "$cmd" = start ] && echo "snake: the USB drive that Snake is on is not connected"
    ;;
  "hook dnsmasq")
    # dnsmasq fills the sets that the kill switch blocks. It does not start
    # when a file it is told to read is missing, so that one is in memory.
    [ -f "$H/disabled" ] && exit 0
    [ -f "$G/dnsmasq.conf" ] && [ -n "$3" ] || exit 0
    sets
    cp "$G/dnsmasq.conf" "$C" && chmod 644 "$C" || exit 1
    grep -qxF "conf-file=$C" "$3" || printf '\nconf-file=%s\n' "$C" >>"$3"
    ;;
  "hook "*) ;;
  "disable ")
    one_at_a_time
    echo "$(date) cli" >"$H/disabled"
    guard_off
    # An empty file: dnsmasq is told to read it until it is started again.
    [ -f "$C" ] && : >"$C" && service restart_dnsmasq >/dev/null 2>&1
    echo "snake DISABLED: the kill switch is off; all traffic uses WAN. Turn back on with: snake enable"
    ;;
  "enable ")
    one_at_a_time
    rm -f "$H/disabled"
    guard_on
    service restart_dnsmasq >/dev/null 2>&1
    echo "snake enabled; the USB drive is not connected, so policies with a kill switch are blocked"
    ;;
  *)
    echo "snake: the USB drive that Snake is on ($(sed -n 2p "$H/drive" 2>/dev/null)) is not connected." >&2
    echo "Policies with a kill switch are blocked until it is back. To let their traffic out: snake disable" >&2
    echo "If the drive is lost, run a downloaded copy of Snake with: install --internal" >&2
    exit 1
    ;;
  esac
  exit 0
}

if [ "$cmd" = start ] && alive; then
  echo "snake daemon already running"
  exit 0
fi
if find_drive && fresh; then
  rm -f "$R/guarded"
  exec "$R/snake" "$@"
fi
# The drive was pulled out while snake runs: the daemon goes on from memory
# and answers itself.
if [ -x "$R/snake" ] && alive; then
  exec "$R/snake" "$@"
fi
missing "$@"
