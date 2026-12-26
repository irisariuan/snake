// Exits: named ways out that policies share. An exit has the settings that say
// where a policy's traffic goes, in the same places as a policy has them, so
// one editor serves both. The daemon copies them to the policies too
// (internal/config/exits.go); here it is done for what the page shows.

const WAY = ['tunnels', 'selection', 'kill_switch', 'expected_country', 'leak'];
const copy = (v) => JSON.parse(JSON.stringify(v));

/** What o, a policy or an exit, says about where traffic goes. */
export function wayOf(o) {
  const w = {}, own = o.platform || {};
  WAY.forEach((k) => { if (o[k] !== undefined) w[k] = o[k]; });
  w.platform = { stop_idle: !!own.stop_idle, leak: own.leak || {} };
  return copy(w);
}
/** Gives p, a policy or an exit, the way out w. */
export function giveWay(p, w) {
  const way = wayOf(w);
  WAY.forEach((k) => { if (way[k] === undefined) delete p[k]; else p[k] = way[k]; });
  p.platform.stop_idle = way.platform.stop_idle;
  p.platform.leak = way.platform.leak;
}
// Without what is off or empty, in one order: what is left out means the same.
function plain(v) {
  if (Array.isArray(v) || v === null || typeof v !== 'object') return v;
  const out = {};
  Object.keys(v).sort().forEach((k) => {
    const x = plain(v[k]);
    if (x && !(typeof x === 'object' && !Array.isArray(x) && !Object.keys(x).length)) out[k] = x;
  });
  return out;
}
export function sameWay(a, b) { return JSON.stringify(plain(wayOf(a))) === JSON.stringify(plain(wayOf(b))); }

export function exitOf(exits, p) { return (p.platform.exit && exits.find((x) => x.id === p.platform.exit)) || null; }
/** Has p go through x, or by its own settings from now on (null). */
export function choose(p, x) {
  if (!x) { delete p.platform.exit; return; }
  p.platform.exit = x.id;
  giveWay(p, x);
}
export function usersOf(policies, x) { return policies.filter((p) => p.platform.exit === x.id); }
export function taken(exits, name, but) { return exits.some((x) => x !== but && x.name.trim().toLowerCase() === name.trim().toLowerCase()); }
export function freeID(exits) {
  let n = 1;
  while (exits.some((x) => x.id === 'e' + n)) n++;
  return 'e' + n;
}
// What a name may have is as for a policy.
function freeName(exits, name) {
  const base = name.replace(/[^A-Za-z0-9 _.\-+]/g, ' ').replace(/ +/g, ' ').trim().slice(0, 36).trim() || 'Exit';
  for (let n = 1; ; n++) {
    const s = n > 1 ? base + ' ' + n : base;
    if (!taken(exits, s)) return s;
  }
}
/** Makes exits of what the policies say that have none: one for all that say
 *  the same. Nothing goes another way after it. nameOf names a tunnel. */
export function makeExits(exits, policies, nameOf) {
  policies.filter((p) => !exitOf(exits, p)).forEach((p) => {
    let x = exits.find((e) => sameWay(e, p));
    if (!x) {
      x = Object.assign({ id: freeID(exits), name: freeName(exits, p.tunnels.map(nameOf).join(' + ')) }, wayOf(p));
      exits.push(x);
    }
    p.platform.exit = x.id;
  });
}
