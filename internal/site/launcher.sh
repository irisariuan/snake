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
L=${SNAKE_MOVELOCK:-/var/lock/snake-move.lock}
C=${SNAKE_DNSMASQ:-/var/run/snake-dnsmasq.conf}
G=$H/guard
F=.__snake.txt
export PATH="$PATH:/usr/sbin:/sbin:/usr/bin:/bin"
umask 077
cmd=$1
sub=$2
why="the USB drive is missing"

say() { logger -t snake "$1" 2>/dev/null; }

alive() {
  p=$(cat "$P" 2>/dev/null) || return 1
  [ -n "$p" ] && [ "$p" -gt 1 ] 2>/dev/null && kill -0 "$p" 2>/dev/null || return 1
  # The program itself: another one may have got the number.
  case "$(readlink "/proc/$p/exe" 2>/dev/null)" in
  */snake | "$R/snake "* | */snake" (deleted)") return 0 ;;
  esac
  return 1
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
      $t -t $a -S 2>/dev/null | sed -n '/^-A SNAKE/d; /SNAKE_HOLD/d; s/^-A \(.* -j SNAKE.*\)$/\1/p' | while read -r l; do
        set -f
        $t -t $a -D $l </dev/null
      done
    done
  done
}

# hold lets nothing be forwarded, release ends that.
hold() {
  for t in iptables ip6tables; do
    $t -N SNAKE_HOLD 2>/dev/null
    $t -F SNAKE_HOLD 2>/dev/null && $t -A SNAKE_HOLD -j DROP && $t -I FORWARD 1 -j SNAKE_HOLD
  done 2>/dev/null
}
release() {
  for t in iptables ip6tables; do
    while $t -D FORWARD -j SNAKE_HOLD 2>/dev/null; do :; done
    $t -F SNAKE_HOLD 2>/dev/null && $t -X SNAKE_HOLD 2>/dev/null
  done
}

# clear takes all of snake's rules and sets away.
clear() {
  unhook_all
  for t in iptables ip6tables; do
    for a in raw mangle nat filter; do
      all=$($t -t $a -S 2>/dev/null | sed -n '/SNAKE_HOLD/d; s/^-N \(SNAKE.*\)$/\1/p')
      for c in $all; do $t -t $a -F "$c"; done
      for c in $all; do $t -t $a -X "$c"; done
    done
  done
  for s in $(ipset list -n 2>/dev/null | grep '^SNK_'); do ipset destroy "$s" 2>/dev/null; done
}

sets() {
  [ -f "$G/sets" ] || return 1
  ipset -exist restore <"$G/sets" && return 0
  # It stops at the first line that is refused: one set at a time then.
  ok=0
  for s in $(sed -n 's/^create \([^ ]*\) .*/\1/p' "$G/sets"); do
    grep "^[a-z]* $s " "$G/sets" | ipset -exist restore || ok=1
  done
  return $ok
}

# conf puts dnsmasq's part where it is read: in memory, because dnsmasq does
# not start when it is missing.
conf() {
  cp "$G/dnsmasq.conf" "$C" && chmod 644 "$C"
}

guard_on() {
  [ -f "$H/disabled" ] && return 0
  [ -d "$G" ] || return 0
  bad=
  dns=
  # A daemon that ended left rules that lead to it, such as those for DNS.
  # Nothing is forwarded while they are replaced.
  if [ -f "$R/base" ] && ! [ -f "$R/guarded" ]; then
    trap release EXIT
    trap 'exit 1' HUP INT TERM
    hold
    clear
    [ -f "$G/dnsmasq.conf" ] && conf && dns=1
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
  release
  [ -n "$dns" ] && service restart_dnsmasq >/dev/null 2>&1
  # What failed is tried again in a minute (see guarded).
  mkdir -p "$R" && chmod 700 "$R" && echo "$bad" >"$R/guarded"
  if [ -n "$bad" ]; then
    say "$why, and the kill switch could not be fully applied:$bad"
  else
    say "$why: policies with a kill switch are blocked until it runs again"
  fi
}

# guarded: the rules are there already, all of them: a restart of the firewall
# can take only some.
hooked() {
  t=$(tables "$1"); a=$2; c=$3
  shift 3
  $t -t "$a" -C "$c" "$@" 2>/dev/null || gone=1
}
ruled() {
  ip "-$1" rule show 2>/dev/null | grep -q "^$2:" || gone=1
  ip "-$1" route show table "$5" 2>/dev/null | grep -q '^unreachable default' || gone=1
}
guarded() {
  [ -f "$H/disabled" ] && return 0
  [ -f "$G/hooks" ] || return 0
  [ -f "$R/guarded" ] && [ -z "$(cat "$R/guarded")" ] || return 1
  gone=
  each hooked "$G/hooks"
  each ruled "$G/rules"
  [ -z "$gone" ]
}

guard_off() {
  release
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
  alive || return 0
  rm -f "$R/guarded"
  "$R/snake" apply >/dev/null 2>&1 9>&-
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
    # dnsmasq fills the sets that the kill switch blocks.
    [ -f "$H/disabled" ] && exit 0
    [ -f "$G/dnsmasq.conf" ] && [ -n "$3" ] || exit 0
    sets
    # A daemon that is only stopped comes back to its own.
    if [ -f "$R/guarded" ] || ! [ -f "$C" ]; then conf || exit 1; fi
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
    rm -f "$C"
    service restart_dnsmasq >/dev/null 2>&1
    if [ -n "$bad" ]; then
      echo "snake enabled, but the kill switch could not be fully applied:$bad. The USB drive is not connected." >&2
      exit 1
    fi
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
# moving: snake is being moved; whoever does that starts it again.
moving() {
  [ -f "$L" ] && ! flock -s -n "$L" true
}

# protect applies the kill switch when the program is there but does not run,
# for example because its settings are damaged.
protect() {
  [ "$cmd $1" != "hook firewall" ] || [ "$2" != 0 ] || return 0
  sleep 4
  if alive || moving; then return 0; fi
  one_at_a_time
  guarded && return 0
  why="Snake does not start"
  guard_on
  overtaken
}

if find_drive && fresh; then
  case "$cmd $sub" in
  "start " | "hook firewall" | "hook mount" | "hook services-start")
    # What an interrupted guard_on left, not what a running one needs.
    one_at_a_time
    release
    exec 9>&-
    "$R/snake" "$@"
    code=$?
    protect "$sub" "$code"
    exit $code
    ;;
  "hook dnsmasq")
    alive || missing "$@"
    ;;
  esac
  exec "$R/snake" "$@"
fi
# The drive was pulled out while snake runs: the daemon goes on from memory
# and answers itself.
if [ -x "$R/snake" ] && alive; then
  exec "$R/snake" "$@"
fi
missing "$@"
