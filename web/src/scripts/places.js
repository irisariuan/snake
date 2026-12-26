// The places of the page and the pages in them, with the same words and in
// the same order as in the Snake Apps. A page is [tab, sub, label, heading]:
// `tab` and `sub` make its address (#tab or #tab/sub), and pages that follow
// each other under one heading stand together.
import { tx } from './i18n.js';

/** Every place. `live` says whether this build can intercept. */
export function places(live) {
  const mitm = (sub, label) => ['mitm', sub, label, tx`Interception`];
  return [
    { id: 'overview', label: tx`Overview`, pages: [['status']] },
    { id: 'activity', label: tx`Activity`, pages: [
      ...(live ? [['live', '', tx`Live viewer`]] : []),
      ['learn', '', tx`Learnings`], ['diag', '', tx`Diagnostics`]] },
    { id: 'policies', label: tx`Policies`, pages: [['policies']] },
    { id: 'exits', label: tx`Exits`, pages: [['exits', '', tx`Exits`], ['tunnels', '', tx`Tunnels`]] },
    { id: 'library', label: tx`Library`, pages: [['lists', '', tx`Rule lists`], ['extensions', '', tx`Extensions`]] },
    { id: 'devices', label: tx`Devices`, pages: [['devices', '', tx`Devices & groups`], ['apps', '', tx`Snake Apps`], ['server', '', tx`Snakey server`]] },
    { id: 'settings', label: tx`Settings`, pages: [
      ['settings', 'general', tx`General`], ['settings', 'dns', 'DNS'], ['settings', 'updates', tx`Updates`], ['settings', 'experiments', tx`Experiments`],
      ['import', '', tx`Import`],
      ...(live ? [mitm('overview', tx`Overview`), mitm('networks', tx`Networks and certificate`), mitm('sites', tx`Sites`), mitm('helper', tx`Helper`)] : [])] },
  ];
}
/** The place that holds a tab; one that this build lacks leads to the place it would be in. */
export function placeOf(all, tab) {
  const id = { live: 'activity', mitm: 'settings' }[tab];
  return all.find((p) => (id ? p.id === id : p.pages.some((x) => x[0] === tab))) || all[0];
}
/** The page that an address (location.hash) names, as [tab, sub], or null. */
export function pageAt(hash) {
  const m = /^#([a-z]+)(?:\/([a-z]+))?$/.exec(hash || '');
  if (!m) return null;
  if (m[1] === 'mitm' && m[2] === 'live') return ['live', '']; // its place before 2.3
  const of = places(true).flatMap((p) => p.pages).filter((x) => x[0] === m[1]);
  if (!of.length) return null;
  return [m[1], m[2] && of.some((x) => x[1] === m[2]) ? m[2] : ''];
}
