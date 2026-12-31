// The router's settings as the page reads and saves them (/api/settings): in
// the format of the Snake Apps. What only a router has is in "platform" parts,
// one of the network and one of each policy, as the router writes it
// (internal/settings in the daemon).

import { tx } from './i18n.js';

function fill(o, keys) { keys.forEach((k) => { o[k] = o[k] || []; }); }

const another = () => new Error(tx`The router runs another version of Snake now: reload this page`);

/** What to say when reading or saving the settings failed: an older version
 *  does not have the path. */
export function failure(e) { return e.status === 404 || e.status === 405 ? another() : e; }

/** Puts the lists and parts into c that the daemon leaves out when empty. */
export function fix(c) {
  // Another version of the daemon runs since the page was loaded. Saving would
  // lose what it says in its own way.
  if (!c || !c.network) throw another();
  fill(c, ['policies', 'rule_lists', 'extensions', 'mitm_lists', 'tunnels']);
  fill(c.network, ['devices', 'groups']);
  c.network.groups.forEach((g) => fill(g, ['devices']));
  c.rule_lists.forEach((l) => fill(l, ['domains', 'asns', 'cidrs']));
  c.mitm_lists.forEach((l) => fill(l, ['lines']));
  const goes = (o) => {
    fill(o, ['tunnels']);
    o.leak = o.leak || {};
    o.platform = o.platform || {};
    o.platform.leak = o.platform.leak || {};
  };
  c.policies.forEach((p) => {
    goes(p);
    fill(p, ['domains', 'asns', 'cidrs', 'apps', 'exclude_apps', 'lists', 'mitm', 'mitm_lists']);
    fill(p.platform, ['content']);
  });
  c.mitm = c.mitm || {};
  const own = c.network.platform = c.network.platform || {};
  fill(own, ['exits']);
  own.exits.forEach(goes);
  own.settings = own.settings || {};
  own.experiments = own.experiments || {};
  own.mitm = own.mitm || {};
  own.mitm.named_stars = true; // this page knows * from **: see config.CheckQuoted in the daemon
  own.snakey_server = own.snakey_server || { enabled: false };
  fill(own.snakey_server, ['devices', 'dns']);
  return c;
}

/** The devices of a policy as the page's device picker has them: an address,
 *  or group:NAME. */
export function devicesOf(apps) { return apps.map((a) => a.replace(/^device:/, '')); }
export function appsOf(devices) { return devices.map((d) => (d.indexOf('group:') === 0 ? d : 'device:' + d)); }

const DNS = ['dns_server', 'dns_protocol', 'dns_tls_name', 'dns_doh_path'];

/** The DNS server of a policy. In the settings it is part of the policy only
 *  while it is used; the router keeps one that is switched off. */
export function dnsOf(p) {
  const on = !!p.leak.dns_server, from = on ? p.leak : p.platform.leak, d = { dns_via_tunnel: on };
  DNS.forEach((k) => { d[k] = from[k] || ''; });
  return d;
}
export function setDNS(p, d) {
  const to = d.dns_via_tunnel ? p.leak : p.platform.leak;
  DNS.forEach((k) => { delete p.leak[k]; delete p.platform.leak[k]; if (d[k]) to[k] = d[k]; });
}

/** A policy to begin with. */
export function newPolicy() {
  return {
    id: 0, name: '', enabled: true, tunnels: [], kill_switch: true, domains: [], lists: [], asns: [], cidrs: [], apps: [], exclude_apps: [], mitm: [], mitm_lists: [], mitm_auto: true,
    leak: { dns_server: '9.9.9.9', dns_protocol: 'udp', block_dot: true, block_doh: true, block_quic: false, ipv6: 'tunnel', webrtc: true },
    platform: { stop_idle: false, ignore_cname: false, content: [], leak: { hijack_dns: true, sniff_sni: false, ech: 'relay' } },
  };
}
