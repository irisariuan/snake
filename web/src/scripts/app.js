/* snake web UI. Vanilla JS, no runtime dependencies; bundled by Astro into
 * the static page (web/src/pages/index.astro). Runs inside the Merlin Addons
 * page (token from custom_settings) or standalone on the API port.
 * Styling: component classes from src/styles/global.css plus Tailwind
 * utilities, prefixed tw: so they never match the router page's classes. */
import { mount, mountState, unmountAll } from './react-bridge.js';
import DeviceSelector from '../components/DeviceSelector.jsx';
import TunnelPicker from '../components/TunnelPicker.jsx';
import ChecklistPicker from '../components/ChecklistPicker.jsx';
import { el, add, unseen } from './dom.js';
import { tx, txn, said, lang } from './i18n.js';
import { deviceCode, deviceName, isDeviceCode, parseDeviceCode } from './snakeycode.js';
import { pageAt, placeOf, places } from './places.js';
import { choose, exitOf, freeID, giveWay, makeExits, taken, usersOf, wayOf } from './exits.js';
import { protoIcon } from './protoicons.js';
import { viewExtensions, shown } from './extensions.js';
import { askColours, codeBox, coloured, typeOf } from './code.js';
import { adding, addedTo, hissOf, askRule, askTry, changesView } from './tryrules.js';
import { mitmRows, mitmBelow, kindRow, draftOf, staysRules, toMITM, editMITMList, siteLines, listLines, choices } from './mitmlists.js';
import { fix, failure, devicesOf, appsOf, dnsOf, setDNS, newPolicy } from './settings.js';
import { HEAD, NEWER, isBlank, isHiss, isNewer, namesLists, numberOf, listsIn, choiceOf, renamedList, withLists, versionOf, partOf, withMITM, toAdd, joined, keptYes, countRules, toSave, fileOf, bodyOf, withName, coloursFor, pieces } from './hiss.js';
import { QUOTED, siteHead, openedSites, opens } from './sitelines.js';
import { checkbox, toggle, select, slider, textInput, textArea, numberInput, passwordInput, ipInput, urlInput, hexInput, searchInput, confirmBox, promptBox, formBox, installTooltips, suggestions, host } from './controls.js';

var CTX = window.SNAKE_CTX || {};
var TUNNELS = ['wgc1', 'wgc2', 'wgc3', 'wgc4', 'wgc5', 'ovpnc1', 'ovpnc2', 'ovpnc3', 'ovpnc4', 'ovpnc5'];
var MAX_WG = 20, MAX_OVPN = 20, MAX_SK = 4; // snake's saved tunnels: wgx1-20, ovx1-20, skx1-4
var state = { sub: { settings: 'general', mitm: 'overview' }, last: {}, open: {}, tab: 'status', cfg: null, dirty: false, status: null, clients: [], edit: null, error: '' };
var root;

// ---------- helpers ----------
// Asks before doing: fn runs when the answer is yes. opt: confirmBox's.
function ask(question, fn, opt) { confirmBox(question, opt).then(function (ok) { if (ok) fn(); }); }
function badge(text, kind) { return el('span', { class: 'badge' + (kind ? ' b-' + kind : '') }, text); }
function btn(text, fn, cls) { return el('button', { type: 'button', class: 'btn ' + (cls || ''), onclick: fn }, text); }
// A button whose work takes a moment: until the promise of fn settles it
// says so and takes no more presses, also when the page is redrawn
// meanwhile. It is not disabled, which would drop the keyboard focus.
var busy = {};
function busyBtn(id, text, during, fn, cls) {
  function show(b) {
    b.textContent = busy[id] ? during : text;
    if (busy[id]) b.setAttribute('aria-busy', 'true'); else b.removeAttribute('aria-busy');
  }
  var b = btn(text, function () {
    if (busy[id]) return;
    busy[id] = true; show(b);
    Promise.resolve().then(fn).catch(function (e) { toast(e.message); }).then(function () {
      delete busy[id];
      var now = document.getElementById(id);
      if (now) show(now);
    });
  }, cls);
  b.id = id;
  show(b);
  return b;
}
// A collapsible card. Closed, it shows a one-line summary of what is
// inside (sum: text, or a function evaluated when drawn and when closed).
// Whether it is open is remembered while the page stays loaded.
function group(id, title, sum, kids, open) {
  var isOpen = id in state.open ? state.open[id] : !!open;
  var sumEl = el('span', { class: 'small muted grp-sum' });
  function summarize() { sumEl.textContent = typeof sum === 'function' ? sum() : (sum || ''); }
  summarize();
  return el('details', { class: 'card grp', 'data-group': id, open: isOpen ? true : null, ontoggle: function (e) { state.open[id] = e.target.open; if (!e.target.open) summarize(); } },
    el('summary', null, el('b', null, title), sumEl), kids);
}
// A long explanation: its first sentence, with the rest behind "more".
function more(text) {
  text = String(text || '');
  if (text.length <= 140) return el('div', { class: 'small muted' }, text);
  var cut = text.indexOf('. '), short;
  if (cut < 40 || cut > 200) { cut = text.lastIndexOf(' ', 120); if (cut < 0) cut = 120; short = text.slice(0, cut).replace(/[\s:;,]+$/, '') + '… '; }
  else short = text.slice(0, cut + 1) + ' ';
  var body = el('span', null, short);
  var open = false;
  var link = el('button', { type: 'button', class: 'more', 'aria-expanded': 'false', onclick: function () {
    open = !open;
    body.textContent = open ? text + ' ' : short;
    link.textContent = open ? tx`less` : tx`more`;
    link.setAttribute('aria-expanded', String(open));
  } }, tx`more`);
  return el('div', { class: 'small muted' }, body, link);
}
// The address remembers the page (#settings/dns), so a
// reload or a link opens the same place.
function navHash() { return '#' + state.tab + (state.sub[state.tab] ? '/' + state.sub[state.tab] : ''); }
function setNav(tab, sub) {
  state.tab = tab;
  if (sub) state.sub[tab] = sub;
  try { history.replaceState(null, '', location.pathname + location.search + navHash()); } catch (e) {}
}
function takeNavFromURL() {
  var at = pageAt(location.hash);
  if (!at) return;
  state.tab = at[0];
  if (at[1]) state.sub[at[0]] = at[1];
}
// Opens a page. An editor that is open closes; what was changed in it and is
// not saved is asked about first.
function openPage(tab, sub) {
  function go() {
    state.edit = null; state.exitEdit = null; state.listEdit = null; state.mitmEdit = null; if (state.ext) state.ext.at = null;
    showPage(tab, sub);
    if (tab === 'learn') loadLearnings();
  }
  if ((state.listEdit && state.listEdit.changed) || (state.mitmEdit && state.mitmEdit.changed)) ask(tx`Discard unsaved changes to the rule list?`, go, { ok: tx`Discard`, danger: true });
  else if (policyChanged()) leavePolicy(go);
  else if (exitChanged()) leaveExit(go);
  else if (state.ext && state.ext.at && state.ext.at.edit && state.ext.at.edit.changed) ask(tx`Discard unsaved changes to this extension?`, go, { ok: tx`Discard`, danger: true });
  else go();
}
function showPage(tab, sub) { setNav(tab, sub); render(); window.scrollTo(0, 0); }
// A link to another page, inside a sentence.
function pageLink(label, tab, sub) {
  return el('button', { type: 'button', class: 'more', onclick: function () { openPage(tab, sub); } }, label);
}
function isOpen(x) { return x[0] === state.tab && (!x[1] || x[1] === state.sub[x[0]]); }
// The pages of one place: a column beside the content on a wide page, a row
// of chips above it on a narrow one (the router's own page).
function withPages(place, body) {
  if (place.pages.length < 2) return body;
  var nav = el('div', { class: 'subnav', role: 'navigation', 'aria-label': place.label }), heading = '';
  place.pages.forEach(function (x) {
    if ((x[3] || '') !== heading) { heading = x[3] || ''; nav.appendChild(el('div', { class: 'subhead' }, heading)); }
    nav.appendChild(el('button', { type: 'button', 'aria-current': isOpen(x) ? 'page' : null, class: 'subtab' + (isOpen(x) ? ' on' : ''), 'data-sub': x[1] || x[0],
      onclick: function () { openPage(x[0], x[1]); } }, x[2]));
  });
  body.className = 'subbody';
  return el('div', { class: 'subouter' }, el('div', { class: 'subwrap' }, nav, body));
}
function toast(msg) {
  // In the layer the page keeps when it redraws: a redraw right after
  // ("Saved and applied", then the reload) used to take the message away.
  var t = el('div', { class: 'toast', role: 'status' }, msg);
  host(root).appendChild(t);
  setTimeout(function () { t.remove(); }, 3500);
}
function fmtBytes(n) {
  if (!n) return '0 B';
  var u = ['B', 'KB', 'MB', 'GB', 'TB'], i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return n.toFixed(i ? 1 : 0) + ' ' + u[i];
}
function ago(ts) {
  if (!ts || ts.indexOf('0001-') === 0) return tx`never`;
  var s = Math.round((Date.now() - new Date(ts).getTime()) / 1000);
  if (s < 0) s = 0;
  if (s < 90) return tx`${s}s ago`;
  if (s < 5400) return tx`${Math.round(s / 60)}m ago`;
  return tx`${Math.round(s / 3600)}h ago`;
}
function until(ts) {
  if (!ts) return tx`never##expires`;
  var s = Math.round((new Date(ts).getTime() - Date.now()) / 1000);
  if (s <= 0) return tx`now`;
  if (s < 90) return tx`in ${s}s`;
  if (s < 5400) return tx`in ${Math.round(s / 60)}m`;
  if (s < 172800) return tx`in ${Math.round(s / 3600)}h`;
  return tx`in ${Math.round(s / 86400)}d`;
}
function fmtDur(s) {
  if (s % 86400 === 0) return (s / 86400) + 'd';
  if (s % 3600 === 0) return (s / 3600) + 'h';
  if (s % 60 === 0) return (s / 60) + 'm';
  return s + 's';
}
function lines(s) { return (s || '').split(/[\n,]+/).map(function (x) { return x.trim(); }).filter(Boolean); }
function clone(o) { return JSON.parse(JSON.stringify(o)); }

function api(method, path, body) {
  var opt = { method: method, headers: {} };
  // Their answers hold the settings: in the page's format (settings.js).
  if (/^\/api\/(lists|extensions|mitm\/lists)\b/.test(path)) path += (path.indexOf('?') < 0 ? '?' : '&') + 'format=apps';
  if (CTX.token) opt.headers['Authorization'] = 'Bearer ' + CTX.token;
  if (body !== undefined) { opt.headers['Content-Type'] = 'application/json'; opt.body = JSON.stringify(body); }
  return fetch((CTX.apiBase || '') + path, opt).then(function (r) {
    return r.json().catch(function () { return {}; }).then(function (j) {
      sayReply(path, j);
      if (r.status === 401 && CTX.mode === 'standalone') { askToken(); }
      if (!r.ok) throw Object.assign(new Error(j.error || ('HTTP ' + r.status)), { status: r.status, body: j });
      return j;
    });
  }, function (e) {
    throw new Error(tx`cannot reach Snake daemon at ${CTX.apiBase || location.origin}${location.protocol === 'https:' ? tx` (open it once in a tab to accept the router certificate)` : ''}: ${e.message}`);
  });
}
// Puts the daemon's own texts in an answer into the page's language: the
// fields below, wherever they are. Never in a configuration, which goes
// back to the daemon, nor in the log.
var SAID = { error: 1, last_error: 1, speed_error: 1, ipv6_error: 1, geo_error: 1, ca_error: 1, asn_errors: 1, warnings: 1, reason: 1, message: 1, msg: 1, ok: 1, warn: 1, notes: 1, what: 1, detail: 1, title: 1, description: 1, risk: 1, scope: 1 };
var NOT_SAID = /^\/api\/(settings|logs|learnings|snakey\/pair\/icons|mitm\/har|mitm\/live\/\d+\/(request|changes|took)|mitm\/(rule|fake|try)|extensions|update\/releases)\b/;
// The names the daemon itself gives (fwnet.go, vpnclients.go).
var NAMED = /^(Main network|Network on [\w.]+|OpenVPN server \d clients)$/;
function sayReply(path, j) {
  if (lang === 'en') return;
  if (NOT_SAID.test(path)) { if (j && typeof j.error === 'string') j.error = said(j.error); return; }
  (function walk(o) {
    if (!o || typeof o !== 'object') return;
    for (var k in o) {
      var v = o[k];
      if (k === 'config' || k === 'file') continue;
      if (typeof v === 'string') { if (SAID[k] || (k === 'name' && NAMED.test(v))) o[k] = said(v); }
      else if (Array.isArray(v) && SAID[k] && typeof v[0] === 'string') o[k] = v.map(function (x) { return said(x); });
      else walk(v);
    }
  })(j);
}
// Several calls are refused at once; they share one dialog.
var askingToken = false;
function askToken() {
  if (askingToken) return;
  askingToken = true;
  promptBox(tx`Snake API token\n\nRun "snake token" on the router to see it.`, { secret: true, ok: tx`Use token` }).then(function (t) {
    askingToken = false;
    if (t && t.trim()) { try { localStorage.setItem('snake_token', t.trim()); } catch (e) {} CTX.token = t.trim(); load(); }
  });
}

// ---------- data ----------
// What only a router has in its settings (settings.js).
function own() { return state.cfg.network.platform; }
function load() {
  state.error = '';
  return Promise.all([api('GET', '/api/settings').catch(function (e) { throw failure(e); }), api('GET', '/api/status'), api('GET', '/api/clients')])
    .then(function (r) {
      if (!state.dirty) state.cfg = fix(r[0]);
      state.status = r[1]; state.clients = r[2] || [];
      if (!bootVersion) bootVersion = r[1].version || '';
      render();
      if (!state.exp && !state.expLoading) loadExperiments();
      askRules();
    }).catch(function (e) { state.error = e.message; render(); });
}
// Whether version 2.2 of the rules is offered, and which MITM rules of rule lists wait
// for a yes: [{ list, policy, name, mark }].
function askRules() {
  return api('GET', '/api/rulefile/state').then(function (r) {
    var was = JSON.stringify(state.rules);
    state.rules = r;
    if (JSON.stringify(r) !== was && (state.tab === 'policies' || state.tab === 'lists') && !state.listEdit && !state.mitmEdit && !(state.edit && policyChanged())) render();
  }).catch(function () {}); // asked again with the next load
}
function offersNewer() { return !!(state.rules && state.rules.offer); }
// Text of the page is marked, to be copied: a redraw would take it away.
function selecting() {
  var sel = window.getSelection();
  return !!sel && !sel.isCollapsed && root.contains(sel.anchorNode);
}
var waited = 0; // rounds left out for marked text, at most a minute
function refreshStatus(timed) {
  if (document.hidden) return;
  api('GET', '/api/status').then(function (s) {
    watchUpdates(s);
    var flipped = !state.status || !!state.status.disabled !== !!s.disabled;
    state.status = s;
    // The next round shows what this one leaves out.
    var wait = timed === true && selecting() && waited < 6;
    waited = wait ? waited + 1 : 0;
    if (flipped || (state.tab === 'status' && !wait)) render();
  }).catch(function () {});
}
// Takes the settings the router has saved; sent: the policies as they went
// out, in the order of the answer. A policy opened meanwhile stays open: the
// list may have been sorted or cut since, so its place is looked up again,
// and one that was new has its number now.
function saved(c, sent) {
  var ed = state.edit, from = ed && ed.idx >= 0 ? sent.indexOf(state.cfg.policies[ed.idx]) : -1;
  state.cfg = fix(c); state.dirty = false; state.exp = null;
  if (!ed || ed.idx < 0) return;
  ed.idx = ed.p.id ? state.cfg.policies.findIndex(function (p) { return p.id === ed.p.id; }) : from;
  var now = state.cfg.policies[ed.idx];
  if (now && !ed.p.id) { var same = !policyChanged(); ed.p.id = now.id; if (same) ed.was = policyDraft(ed); }
}
function save() {
  // An open policy editor holds changes that are not in the configuration
  // yet; saving used to close it and lose them without a word.
  if (state.edit) { toast(state.edit.idx < 0 ? tx`Finish the policy you are editing first ("Add policy" or "Cancel")` : tx`Finish the policy you are editing first ("Update policy" or "Cancel")`); return Promise.resolve(); }
  if (state.exitEdit) { toast(state.exitEdit.id ? tx`Finish the exit you are editing first ("Update exit" or "Cancel")` : tx`Finish the exit you are editing first ("Add exit" or "Cancel")`); return Promise.resolve(); }
  if (state.saving) return Promise.resolve();
  state.saving = true;
  var sent = [];
  return pairBeforeSave().then(function () {
    sent = state.cfg.policies.slice();
    return api('PUT', '/api/settings', state.cfg).catch(function (e) { throw failure(e); });
  }).then(function (c) {
    saved(c, sent);
    // The redraw in load() empties the page, a toast shown before it included.
    return load().then(function () { toast(tx`Saved and applied`); });
  }).catch(function (e) {
    // Saved, but the router could not apply it.
    if (e.body && e.body.config) saved(e.body.config, sent);
    state.error = e.message; render();
  }).then(function () { state.saving = false; });
}
// Redraw only on the first change: a text field's change event fires on
// blur, during the click on "Save & apply", and replacing the button then
// swallowed the click.
function markDirty() { if (state.dirty) return; state.dirty = true; renderBanner(); }

// ---------- layout ----------
var bannerBox, saveBox;
// The control with the keyboard focus, as something to find again after a
// redraw: by its id, else as the nth one of its kind with its name.
var CONTROLS = ['button', 'a[href]', 'input', 'select', 'textarea', 'summary', '[tabindex]'].join(', ');
function sameKind(e) {
  var name = function (x) { return x.getAttribute('aria-label') || (x.tagName === 'INPUT' ? x.type : x.textContent); };
  // Tabs keep their place when others come or go; anything else its card or row.
  var box = e.closest('tr, .card, .tabs, .subnav, .banner'), title = function (b) {
    if (!b || b.dataset.key) return b ? b.dataset.key : '';
    return [].slice.call(b.querySelectorAll('b, td')).map(function (t) { return t.textContent; }).filter(Boolean)[0] || '';
  };
  var tag = e.tagName, n = name(e), of = title(box);
  return function (x) { return x.tagName === tag && name(x) === n && title(x.closest('tr, .card, .tabs, .subnav, .banner')) === of; };
}
function keepFocus() {
  var e = document.activeElement;
  if (!e || !root.contains(e) || e.closest('[data-keep]')) return function () {};
  var id = e.id, same = sameKind(e), from = null, to = null;
  try { from = e.selectionStart; to = e.selectionEnd; } catch (x) {} // not a text field
  function all() { return [].slice.call(root.querySelectorAll(CONTROLS)).filter(function (x) { return !x.closest('[data-keep]') && same(x); }); }
  var at = all().indexOf(e);
  return function () {
    if (document.activeElement && document.activeElement !== document.body) return; // the new page chose
    var now = (id && document.getElementById(id)) || all()[at];
    if (!now) return;
    now.focus({ preventScroll: true });
    if (from != null) try { now.setSelectionRange(from, to); } catch (x) {}
  };
}
function render() {
  var scrollY = window.scrollY, refocus = keepFocus(), oldBar = root.querySelector('.tabs');
  var barAt = oldBar && oldBar.dataset.tab === state.tab ? oldBar.scrollLeft : -1;
  unmountAll();
  // Everything is redrawn but what floats over the page (an open dialog).
  [].slice.call(root.childNodes).forEach(function (n) { if (!(n.hasAttribute && n.hasAttribute('data-keep'))) n.remove(); });
  var off = state.status && state.status.disabled;
  root.appendChild(el('div', { class: 'row tw:justify-between tw:mb-2.5' },
    el('h2', { class: 'tw:m-0' }, tx`Snake: split tunnelling `, el('span', { class: 'muted small' }, state.status ? state.status.version : '')),
    el('span', { class: 'row' }, fullPageLink(tx`Open full page ↗`, 'btn'),
      state.status && !off ? btn(tx`Emergency disable`, emergencyDisable, 'danger kill') : null)));
  // Interception and its live viewer are only in builds that carry them.
  if (!state.expAvail && state.exp && !state.exp.error && (state.tab === 'mitm' || state.tab === 'live')) state.tab = state.tab === 'mitm' ? 'settings' : 'diag';
  if (state.tab !== 'live') liveStop();
  var all = places(state.expAvail), place = placeOf(all, state.tab);
  // A place opens where the person left it.
  state.last[place.id] = [state.tab, state.sub[state.tab]];
  var tabBar = el('div', { class: 'tabs', 'data-tab': state.tab, role: 'navigation', 'aria-label': tx`Sections` }, all.map(function (p) {
    var on = p === place;
    return el('button', { type: 'button', class: 'tab' + (on ? ' on' : ''), 'aria-current': on ? 'page' : null, 'data-place': p.id, onclick: function () {
      var at = state.last[p.id] || p.pages[0];
      openPage(at[0], at[1]);
    } }, p.label);
  }));
  root.appendChild(tabBar);
  add(root, fullPageHint());
  bannerBox = el('div');
  root.appendChild(bannerBox);
  renderBanner();
  if (state.error) root.appendChild(el('div', { class: 'err' }, state.error));
  if (!state.cfg) { root.appendChild(el('p', { class: 'muted' }, tx`Loading...`)); return; }
  var body = el('div');
  root.appendChild(withPages(place, body));
  ({ status: viewStatus, policies: viewPolicies, exits: viewExits, tunnels: viewTunnels, lists: viewLists, extensions: viewExt, devices: viewDevices, learn: viewLearnings, diag: viewDiag, settings: viewSettings, import: viewImport, mitm: viewInterception, live: viewLivePage, apps: viewApps, server: snakeyServerSection })[state.tab](body);
  saveBox = el('div', { class: 'savebar' });
  root.appendChild(saveBox);
  renderBanner();
  // On a narrow page the tabs are one line that scrolls: show the chosen one.
  var on = tabBar.querySelector('.on');
  if (barAt >= 0) tabBar.scrollLeft = barAt;
  else if (on) tabBar.scrollLeft = on.offsetLeft - (tabBar.clientWidth - on.offsetWidth) / 2;
  refocus();
  window.scrollTo(0, scrollY);
}
// ---------- full page ----------
// The router's Addons page is a fixed 760 px column inside the firmware's
// layout, and it shows the UI it was mounted with. The daemon serves the
// same UI on its own page at the API address; this opens it in a new tab.
// The token travels in the URL fragment, which the browser does not send
// to the server; the full page stores it and removes it from the address.
function fullPageURL() {
  return (CTX.apiBase || '') + '/' + (CTX.token ? '#token=' + encodeURIComponent(CTX.token) : '');
}
function fullPageLink(text, cls) {
  if (CTX.mode !== 'asp') return null;
  return el('a', { href: fullPageURL(), target: '_blank', rel: 'noopener', class: cls || '', title: tx`Snake on its own page (${CTX.apiBase}), with room for every control` }, text);
}
function fullPageHint() {
  if (CTX.mode !== 'asp') return null;
  try { if (localStorage.getItem('snake_hide_full_page_hint')) return null; } catch (e) {}
  var box = el('div', { class: 'full-hint' },
    el('span', null, tx`The router's page is narrow and some controls are cramped. `, fullPageLink(tx`Open Snake on its own page ↗`),
      el('span', { class: 'muted' }, tx` (same settings; if it shows a certificate warning over HTTPS, accept the router's certificate once).`)),
    btn('×', function () { try { localStorage.setItem('snake_hide_full_page_hint', '1'); } catch (e) {} box.remove(); }, 'btn-sm'));
  return box;
}
// A token handed over by the router page (#token=...).
function takeTokenFromURL() {
  var m = /(?:^#|&)token=([^&]+)/.exec(location.hash || '');
  if (!m) return;
  CTX.token = decodeURIComponent(m[1]);
  try { localStorage.setItem('snake_token', CTX.token); } catch (e) {}
  try { history.replaceState(null, '', location.pathname + location.search); } catch (e) { location.hash = ''; }
}

// ---------- emergency switch ----------
var switching = false;
function emergencyDisable() {
  if (switching) return;
  ask(tx`Disable Snake now?\n\nEvery rule, route and set Snake installed is removed: ALL traffic goes over the normal WAN connection, kill switches and leak protection stop working.\n\nYour configuration is kept. Use "Enable Snake" (or "snake enable" over SSH) to turn it back on.`, function () {
    switching = true;
    api('POST', '/api/disable').then(function () { toast(tx`Snake disabled: all traffic uses WAN`); })
      .catch(function (e) { toast(tx`Disable failed: ${e.message}`); })
      .then(function () { switching = false; return load(); });
  }, { ok: tx`Disable Snake`, danger: true });
}
function emergencyEnable() {
  if (switching) return;
  switching = true;
  api('POST', '/api/enable').then(function () { toast(tx`Snake enabled: rules applied`); })
    .catch(function (e) { toast(tx`Enabled with errors: ${e.message}`); })
    .then(function () { switching = false; return load(); });
}
function renderBanner() {
  if (!bannerBox) return;
  bannerBox.innerHTML = '';
  var s = state.status;
  if (s && s.disabled) bannerBox.appendChild(el('div', { class: 'banner off' },
    el('span', null, el('b', null, tx`Snake is DISABLED`), s.disabled_at ? tx` (since ${ago(s.disabled_at)})` : '',
      tx`. No rules are installed: all traffic uses the normal WAN connection, kill switches are off. Saved changes are stored but not applied.`),
    btn(tx`Enable Snake`, emergencyEnable, 'pri')));
  // Unsaved changes: pinned to the bottom of the window, so the button is
  // at hand wherever the page is scrolled to.
  var at = saveBox && root.contains(saveBox) ? saveBox : bannerBox;
  if (saveBox) saveBox.innerHTML = '';
  // A running update: what the router is doing, pinned the same way.
  if (state.updRun) at.appendChild(updBar());
  if (state.dirty) at.appendChild(el('div', { class: 'banner save' }, tx`You have unsaved changes.`,
    el('span', { class: 'row' }, btn(tx`Discard`, function () { leavePolicy(function () { leaveExit(function () { state.dirty = false; state.edit = null; state.exitEdit = null; load(); }); }); }), busyBtn('save-all', tx`Save & apply`, tx`Applying…`, save, 'pri'))));
}

// ---------- tunnels ----------
// snake's own tunnels are saved configurations: one runs only while an
// enabled policy lists it (main tunnel or failover backup).
var KINDS = {
  wireguard: { prefix: 'wgx', max: MAX_WG, label: 'WireGuard', file: '.conf', placeholder: '[Interface]\nPrivateKey = …\nAddress = 10.2.0.2/32, fd00::2/128\n\n[Peer]\nPublicKey = …\nEndpoint = vpn.example.com:51820\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25' },
  openvpn: { prefix: 'ovx', max: MAX_OVPN, label: 'OpenVPN', file: '.ovpn', placeholder: 'client\ndev tun\nproto udp\nremote nl1.example.net 1194\nauth-user-pass\n<ca>\n-----BEGIN CERTIFICATE-----\n…\n</ca>' },
  snakey: { prefix: 'skx', max: MAX_SK, label: 'Snakey', placeholder: 'snakey-invite:…' }
};
function savedTunnels() {
  return (state.cfg || {}).tunnels || [];
}
function tunnelsOf(kind) { return savedTunnels().filter(function (w) { return w.type === kind; }); }
// A snakey tunnel's saved configuration (JSON), or null while its conf
// field still holds an invite or nothing.
function snakeyConf(w) {
  try { var c = JSON.parse(w.conf || ''); return c && c.pin ? c : null; } catch (e) { return null; }
}
// The device code of a saved snakey tunnel: what the server's owner adds.
function snakeyCode(sc) {
  return deviceCode(sc.name || 'router', sc.pin, snakeyKey(sc));
}
// This router's Mamba key in a snakey tunnel (Mamba, Krait and Cobra
// share it). A configuration from an app names it "pub".
function snakeyKey(sc) {
  var of = function (b) { return (b && (b.public || b.pub)) || ''; };
  return of(sc.mamba) || of(sc.cobra) || of(sc.krait);
}
// The snakey protocols, by config name, with their snake names.
var SNAKEY_PROTOS = [['mamba', 'Mamba'], ['krait', 'Krait'], ['cobra', 'Cobra'], ['quic', 'Viper'], ['ws', 'Boa']];
function protoName(t) {
  for (var i = 0; i < SNAKEY_PROTOS.length; i++) if (SNAKEY_PROTOS[i][0] === t) return SNAKEY_PROTOS[i][1];
  return t || '?';
}
// Which protocols a snakey tunnel's configuration can use, in the default
// order (Mamba, Krait, Cobra, Viper, Boa).
function snakeyAvail(c) {
  var has = { mamba: !!c.mamba, krait: !!c.krait, cobra: !!c.cobra, quic: !!c.quic, ws: !!c.ws };
  return SNAKEY_PROTOS.map(function (p) { return p[0]; }).filter(function (t) { return has[t]; });
}
function snakeyName(t) {
  t = String(t || '').toLowerCase();
  return t === 'viper' ? 'quic' : t === 'boa' ? 'ws' : t;
}
function copyBtn(text, label) {
  return btn(label || tx`Copy`, function () {
    var done = function () { toast(tx`Copied`); };
    if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(text).then(done, function () { toast(tx`Could not copy: select the text and copy it by hand`); });
    else toast(tx`This browser cannot copy here: select the text and copy it by hand`);
  });
}
function isWG(t) { return t.indexOf('wgc') === 0 || /^wgx\d+$/.test(t); }
function snakeTunnel(t) {
  var c = state.cfg || {};
  return savedTunnels().filter(function (w) { return w.id === t; })[0];
}
function tunLabel(t) { var w = snakeTunnel(t); return w && w.name ? t + ' (' + w.name + ')' : t; }
function allTunnels() {
  var c = state.cfg || {};
  return TUNNELS.concat(savedTunnels().map(function (w) { return w.id; }));
}
function nextId(kind) {
  var k = KINDS[kind], used = {};
  tunnelsOf(kind).forEach(function (w) { used[w.id] = true; });
  for (var n = 1; n <= k.max; n++) if (!used[k.prefix + n]) return k.prefix + n;
  return '';
}
// The exits that have the tunnel: saving would be refused without it.
function exitsWith(id) { return own().exits.filter(function (x) { return x.tunnels.indexOf(id) >= 0; }).map(function (x) { return x.name; }); }
// Its device groups have no device: the router does nothing with it.
function forNobody(p) {
  return p.apps.length > 0 && p.apps.every(function (d) {
    return d.startsWith('group:') && !state.cfg.network.groups.some(function (g) { return 'group:' + g.name === d && g.devices.length; });
  });
}
function tunUsers(id, enabledOnly) {
  return state.cfg.policies.filter(function (p) { return p.tunnels.indexOf(id) >= 0 && (!enabledOnly || p.enabled && !forNobody(p)); }).map(function (p) { return p.name; });
}
function viewTunnels(b) {
  var cfg = state.cfg;
  b.appendChild(el('h3', null, tx`Router VPN clients`));
  b.appendChild(el('p', { class: 'muted small' }, tx`wgc1-5 (WireGuard) and ovpnc1-5 (OpenVPN) are the firmware's VPN clients: set them up in VPN → VPN Client, with "Redirect Internet traffic through tunnel" set to "VPN Director" and no VPN Director rules. The firmware has no more than these ten, and Snake never starts them.`));
  takeoverCard(b);
  b.appendChild(el('h3', null, tx`Saved tunnels`));
  b.appendChild(el('p', { class: 'muted small' }, tx`More VPNs than the firmware allows, from the files your VPN provider gives you for its WireGuard or OpenVPN apps. ${own().settings.always_start_tunnels ? tx`Every enabled saved tunnel is kept running, also those no policy uses. ` : tx`A saved tunnel runs only while an enabled policy uses it (as its main tunnel or a failover backup); the others stay stopped. `}Snake routes traffic itself: the file's routes and DNS settings are ignored (each policy chooses its resolver) and its scripts are not run. Changes take effect on "Save & apply".`));
  b.appendChild(el('div', { class: 'row tw:mb-2.5' },
    el('label', { class: 'chk' }, toggle({ checked: !!own().settings.always_start_tunnels, onchange: function (e) { own().settings.always_start_tunnels = e.target.checked; markDirty(); render(); } }),
      el('span', null, tx`Always start saved tunnels`, el('div', { class: 'small muted' }, tx`Keeps every enabled saved tunnel connected, also when no enabled policy uses it. Those carry no traffic and are not health-checked until a policy uses them.`))),
    btn(tx`Restart saved tunnels`, function () { restartTunnels(); })));
  tunnelSection(b, 'wireguard');
  tunnelSection(b, 'openvpn');
  tunnelSection(b, 'snakey');
}
// Reconnects the running saved tunnels (all, or one).
function restartTunnels(id) {
  ask(id ? tx`Restart ${tunLabel(id)}?\n\nConnections through it drop for a few seconds while it reconnects. The firmware's VPN clients (wgc, ovpnc) are not restarted.`
    : tx`Restart all running saved tunnels?\n\nConnections through them drop for a few seconds while they reconnect. The firmware's VPN clients (wgc, ovpnc) are not restarted.`, function () {
    api('POST', '/api/tunnels/restart' + (id ? '?ids=' + encodeURIComponent(id) : '')).then(function (r) {
      var n = (r.tunnels || []).length;
      toast(r.error ? tx`Restarted with errors: ${r.error}` : n ? tx`Restarting ${r.tunnels.join(', ')}` : tx`No saved tunnel is running`);
      refreshStatus(); setTimeout(refreshStatus, 4000); setTimeout(refreshStatus, 12000);
    }).catch(function (e) { toast(e.message); });
  }, { ok: tx`Restart` });
}
// Firmware VPN clients -> saved tunnels (GET previews, POST does it).
function takeoverCard(b) {
  var out = el('div');
  function show(r) {
    out.innerHTML = '';
    (r.warnings || []).forEach(function (w) { out.appendChild(el('div', { class: 'small tw:text-warn' }, w)); });
    var cl = r.clients || [];
    if (!cl.length) { out.appendChild(el('p', { class: 'small muted' }, tx`The firmware has no VPN client set up.`)); return; }
    var picked = {};
    cl.forEach(function (c) { picked[c.id] = !c.error; });
    out.appendChild(el('table', null, el('tr', null, el('th', null, unseen(tx`Take over`)), el('th', null, tx`Client`), el('th', null, tx`Server`), el('th', null, tx`Used by`), el('th', null, r.applied ? tx`Now` : tx`State`)),
      cl.map(function (c) {
        return el('tr', null,
          el('td', null, r.applied || c.error ? null : checkbox({ checked: true, 'aria-label': tx`Take over ${c.id}`, onchange: function (e) { picked[c.id] = e.target.checked; } })),
          el('td', null, c.id + (c.name ? ' (' + c.name + ')' : '')), el('td', null, c.server || ''), el('td', null, (c.used_by || []).join(', ') || '—'),
          el('td', null, c.into ? tx`runs as ${c.into}` : c.error ? el('span', { class: 'tw:text-warn' }, tx`Cannot be taken over: ${c.error}`) : c.enabled ? tx`on in the firmware` : tx`off in the firmware`));
      })));
    if (r.applied || !cl.some(function (c) { return !c.error; })) return;
    out.appendChild(el('div', { class: 'tw:mt-2' }, btn(tx`Take over selected`, function () {
      var ids = cl.filter(function (c) { return picked[c.id]; }).map(function (c) { return c.id; });
      if (!ids.length) { toast(tx`Select at least one client`); return; }
      if (state.dirty) { toast(tx`Save or discard your unsaved changes first`); return; }
      ask(tx`Take over ${ids.join(', ')}?\n\nEach is copied into a saved tunnel, the policies using it switch to the copy, and the firmware client is stopped and switched off. Their connections drop for a few seconds while the copies connect.\n\nThe firmware keeps the clients' settings: you can turn them back on in VPN → VPN Client.`, function () {
        out.textContent = tx`Taking over...`;
        api('POST', '/api/takeover?ids=' + encodeURIComponent(ids.join(','))).then(function (res) {
          toast(tx`Taken over`); state.dirty = false; state.takeover = res; load();
        }).catch(function (e) {
          out.textContent = e.message;
          // It may be saved, but not applied.
          api('GET', '/api/settings').then(function (c) { if (!state.dirty) state.cfg = fix(c); }).catch(function () {});
        });
      }, { ok: tx`Take over` });
    }, 'pri')));
  }
  b.appendChild(el('div', { class: 'card' }, el('b', null, tx`Take over the firmware's VPN clients`),
    el('p', { class: 'small muted' }, tx`Copies the firmware's VPN clients into saved tunnels that Snake runs itself, points your policies at the copies and stops the firmware's clients. After that the firmware's VPN options (redirect mode, VPN Director, kill switch, DNS) no longer matter for them: only Snake's policies decide what the tunnels carry.`),
    el('div', { class: 'row' }, btn(tx`Show the firmware's clients`, function () {
      out.textContent = tx`Reading...`;
      api('GET', '/api/takeover').then(function (r) { state.takeover = r; show(r); }).catch(function (e) { out.textContent = e.message; });
    })), out));
  if (state.takeover) show(state.takeover);
}
function tunnelSection(b, kind) {
  var k = KINDS[kind], list = tunnelsOf(kind), st = state.status || {};
  b.appendChild(el('h3', null, tx`${k.label} (${list.length} of ${k.max})`));
  if (kind === 'snakey') b.appendChild(el('p', { class: 'muted small' }, tx`Tunnels to a Snakey server (someone else's, or another router of yours): this router connects to it as one of its devices. Pair it by entering the icons the server shows, or paste the server's invite and save; the router then makes its own key and shows its device code, which the server's owner adds before the tunnel connects. These tunnels run inside Snake: they reconnect when Snake restarts or updates. On this router's processor Snakey is slower than WireGuard.`));
  else if (kind === 'wireguard') b.appendChild(el('p', { class: 'muted small' }, tx`Keep AllowedIPs = 0.0.0.0/0, ::/0: it limits what the tunnel accepts. PersistentKeepalive defaults to 25 seconds.`));
  else b.appendChild(el('p', { class: 'muted small' }, tx`Certificates and keys must be inline (<ca>…</ca>, <tls-auth>…</tls-auth>), as in the files most providers hand out; only tun (routed) servers work.`));
  list.forEach(function (w, i) {
    var h = st.tunnels && st.tunnels[w.id];
    var users = tunUsers(w.id), active = tunUsers(w.id, true);
    var always = !!own().settings.always_start_tunnels, runs = w.enabled && (active.length || always);
    var stateBadge = !w.enabled ? badge(tx`disabled`) : !active.length ? badge(always ? tx`kept running: no enabled policy uses it` : tx`stopped: no enabled policy uses it`) : h ? tunnelBadge(h, w.id) : badge(tx`starting`);
    var ta = textArea({ class: kind === 'snakey' ? 'tw:min-h-[70px]' : 'tw:min-h-[170px]', spellcheck: 'false', placeholder: k.placeholder, 'aria-label': tx`${k.label} configuration of ${w.id}`, oninput: function (e) { w.conf = e.target.value; markDirty(); } }, w.conf || '');
    var sc = kind === 'snakey' ? snakeyConf(w) : null, sk = kind === 'snakey' ? ((st.snakey || {}).tunnels || {})[w.id] : null;
    b.appendChild(el('div', { class: 'card' },
      el('div', { class: 'row tw:justify-between' },
        el('span', { class: 'row' }, el('b', null, w.id),
          textInput({ value: w.name, 'aria-label': tx`Name of ${w.id}`, placeholder: tx`Name, e.g. Tokyo`, size: 24, maxlength: 40, onchange: function (e) { w.name = e.target.value.trim(); markDirty(); } }),
          el('label', { class: 'chk' }, toggle({ checked: w.enabled, onchange: function (e) { w.enabled = e.target.checked; markDirty(); render(); } }), el('span', null, tx`Enabled`))),
        stateBadge),
      el('div', { class: 'small muted tw:my-1' }, users.length ? tx`Used by: ${users.join(', ')}${active.length < users.length ? tx` (policies that are off or have no devices do not start it)` : ''}` : always ? tx`Saved, not used: kept running by "Always start saved tunnels".` : tx`Saved, not used: add it to a policy's tunnels to start it.`),
      sk ? el('div', { class: 'small tw:my-1' + (sk.up ? ' muted' : ' tw:text-warn') }, sk.up ? [protoIcon(sk.transport), tx`Connected over ${protoName(sk.transport)} since ${ago(sk.since)}, address ${(sk.addresses || []).join(', ')}`] : tx`Not connected: ${sk.error || tx`connecting`}`) : null,
      h && w.enabled && active.length ? el('div', { class: 'small muted tw:my-1' }, tx`${kind === 'wireguard' ? tx`Handshake ${ago(h.handshake)} · ` : ''}exit ${h.exit_ip || '?'} ${h.country || ''}${h.has_ipv6 ? (h.ipv6_broken ? tx` · IPv6 not working` : tx` · IPv6`) : ''}`) : null,
      kind === 'openvpn' ? el('div', { class: 'row tw:my-1.5' },
        el('span', { class: 'small muted' }, tx`Username`), textInput({ value: w.username || '', 'aria-label': tx`Username`, size: 20, autocomplete: 'off', onchange: function (e) { w.username = e.target.value.trim(); markDirty(); } }),
        el('span', { class: 'small muted' }, tx`Password`), passwordInput({ value: w.password || '', 'aria-label': tx`Password`, size: 20, autocomplete: 'new-password', onchange: function (e) { w.password = e.target.value; markDirty(); } }),
        el('span', { class: 'small muted' }, tx`for servers that ask for them (auth-user-pass)`)) : null,
      sc ? el('div', { class: 'kv tw:my-1.5' },
        el('span', null, tx`Server`), el('span', null, (sc.quic && sc.quic.addr) || (sc.mamba && sc.mamba.addr) || (sc.cobra && sc.cobra.addr) || (sc.ws && sc.ws.url) || (sc.krait && sc.krait.meet) || '?'),
        el('span', null, tx`Protocol`), snakeyProtoSelect(w, sc),
        sc.mamba || sc.krait ? el('span', null, tx`UDP offload`) : null,
        sc.mamba || sc.krait ? el('span', { class: 'row' }, el('label', { class: 'chk' }, checkbox({ checked: !(sc.mamba || sc.krait).no_offload, 'aria-label': tx`UDP offload of ${w.id}`, onchange: function (e) {
          var c = JSON.parse(w.conf);
          [c.mamba, c.krait].forEach(function (b) { if (b && e.target.checked) delete b.no_offload; else if (b) b.no_offload = true; });
          w.conf = JSON.stringify(c, null, 2) + '\n'; markDirty(); render();
        } }), el('span', null, tx`On`)), el('span', { class: 'small muted' }, OFFLOAD_HELP)) : null,
        sc.mamba || sc.krait || sc.cobra ? el('span', null, tx`Passthrough`) : null,
        sc.mamba || sc.krait || sc.cobra ? el('span', { class: 'row' }, el('label', { class: 'chk' }, checkbox({ checked: !!sc.passthrough, 'aria-label': tx`Passthrough of ${w.id}`, onchange: function (e) {
          var c = JSON.parse(w.conf);
          if (e.target.checked) c.passthrough = true; else delete c.passthrough;
          w.conf = JSON.stringify(c, null, 2) + '\n'; markDirty(); render();
        } }), el('span', null, tx`On`)), el('span', { class: 'small muted' }, tx`${PASSTHROUGH_HELP} Applies to what this router sends.`)) : null,
        el('span', null, tx`Device code`), el('span', { class: 'row' }, el('code', { class: 'small tw:break-all', 'data-snakey-code': w.id }, snakeyCode(sc)), copyBtn(snakeyCode(sc), tx`Copy the device code`)),
        el('span', null, ''), el('span', { class: 'small muted' }, (snakeyKey(sc) ? tx`Give this one line to the server's owner. It holds this router's pin and its Mamba key, nothing secret. ` : tx`Give this one line to the server's owner. It holds this router's pin, nothing secret. `) + tx`With the snakey program: run "snakey device add" and paste it when it asks. On another Snake router: paste it into its Snakey server's "+ Add device".${snakeyKey(sc) ? tx` If only the pin is added, Mamba, Krait and Cobra refuse this router and it waits for Mamba to time out (mamba: context deadline exceeded) before trying the next protocol.` : ''}`),
        el('span', null, tx`This router's pin`), el('span', { class: 'row' }, el('code', { 'data-snakey-pin': w.id }, sc.pin), copyBtn(sc.pin)),
        snakeyKey(sc) ? el('span', null, tx`This router's Mamba key`) : null,
        snakeyKey(sc) ? el('span', { class: 'row' }, el('code', { 'data-snakey-mamba': w.id }, snakeyKey(sc)), copyBtn(snakeyKey(sc))) : null) : null,
      sc ? el('details', { class: 'tw:my-1.5' }, el('summary', { class: 'small muted' }, tx`Configuration (holds this router's private key; replace it with a new invite to start over)`), ta)
        : [kind === 'snakey' && !(w.conf || '').trim() ? pairJoinPanel(w) : null,
          kind === 'snakey' ? el('div', { class: 'small muted tw:my-1' }, tx`Other way: paste the server's invite line (snakey-invite:…), then "Save & apply". The router then shows its device code for the server.`) : null, ta],
      el('div', { class: 'row tw:mt-1.5' },
        k.file ? btn(tx`Load ${k.file} file…`, function () { pickFile(function (text, name) {
          w.conf = text; ta.value = text;
          if (!w.name && name) w.name = name.replace(/\.(conf|ovpn)$/i, '').replace(/[^A-Za-z0-9 _.\-+]/g, ' ').trim().slice(0, 40);
          markDirty(); render();
        }); }) : null,
        runs ? btn(tx`Restart`, function () {
          if (state.dirty) { toast(tx`Save or discard your unsaved changes first`); return; }
          restartTunnels(w.id);
        }) : null,
        btn(tx`Delete`, function () {
          var alone = state.cfg.policies.filter(function (p) { return !exitOf(own().exits, p) && p.tunnels.indexOf(w.id) >= 0; }).map(function (p) { return p.name; });
          if (alone.length) { toast(tx`Remove ${w.id} from these policies first: ${alone.join(', ')}`); return; }
          var exits = exitsWith(w.id);
          if (exits.length) { toast(tx`Remove ${w.id} from these exits first: ${exits.join(', ')}`); return; }
          ask(tx`Delete ${k.label} tunnel ${tunLabel(w.id)}?`, function () { state.cfg.tunnels.splice(state.cfg.tunnels.indexOf(w), 1); markDirty(); render(); }, { ok: tx`Delete`, danger: true });
        }, 'danger'))));
  });
  var id = nextId(kind);
  b.appendChild(el('div', { class: 'row tw:mb-2.5' },
    btn(tx`+ Add ${k.label} tunnel`, function () {
      if (!id) return;
      var t = { id: id, name: '', type: kind, enabled: true, conf: '' };
      if (kind === 'openvpn') { t.username = ''; t.password = ''; }
      state.cfg.tunnels.push(t); markDirty(); render();
    }, 'pri'),
    !id ? el('span', { class: 'muted small' }, tx`All ${k.max} slots are in use.`) : null));
}

// Which of the server's protocols an outbound snakey tunnel uses. The
// choice is written into the configuration's "transports".
// Shown next to both Mamba offload switches.
var PASSTHROUGH_HELP = tx`Mamba, Krait and Cobra encrypt only the headers of packets that already carry TLS or QUIC, which saves CPU. Off by default: the tunnel then no longer hides or checks those payloads, and an observer on the path sees the inner TLS records and can tamper with them unnoticed by the tunnel.`;
var OFFLOAD_HELP = tx`Mamba lets the kernel join and split its packets (GSO/GRO): about 20% faster. Turn off only if Mamba misbehaves; the router's kernel may support only part of it.`;

function snakeyProtoSelect(w, sc) {
  var avail = snakeyAvail(sc), tr = (sc.transports || []).map(snakeyName);
  var order = tr.length ? tr.filter(function (t) { return avail.indexOf(t) >= 0; }) : avail;
  // A saved list of several protocols is an order of its own: it may
  // leave out a protocol the server offers since (a tunnel set up before
  // Cobra keeps Mamba, Viper, Boa). It is shown as what it is, beside
  // the real Automatic, which tries everything the server offers.
  var custom = tr.length > 1 && order.join() !== avail.join();
  var cur = tr.length === 1 ? tr[0] : custom ? 'custom' : 'auto';
  var then = function (l) { return l.map(protoName).reduce(function (a, b) { return tx`${a}, then ${b}`; }); };
  var opts = [el('option', { value: 'auto', selected: cur === 'auto' ? true : null }, tx`Automatic: ${then(avail)}`)];
  if (custom) opts.push(el('option', { value: 'custom', selected: true }, tx`Saved order: ${then(order)}`));
  if (avail.length > 1) avail.forEach(function (t) { opts.push(el('option', { value: t, 'data-icon': t, selected: cur === t ? true : null }, tx`${protoName(t)} only`)); });
  var help = { mamba: tx`Mamba: plain UDP, fastest to connect.`, krait: tx`Krait: Mamba to a server that has no open port. A meeting point introduces the two, then they connect directly.`, cobra: tx`Cobra: encrypted bytes over several TCP connections, for networks that block UDP; faster than Boa.`, quic: tx`Viper: HTTP/3 over UDP, looks like web traffic.`, ws: tx`Boa: WebSocket over TCP, for networks that block UDP; slower.` };
  return el('span', { class: 'row' },
    select({ 'aria-label': tx`Protocol of ${w.id}`, icon: protoIcon, onchange: function (e) {
      var c = JSON.parse(w.conf);
      if (e.target.value === 'custom') return;
      if (e.target.value === 'auto') delete c.transports; else c.transports = [e.target.value];
      w.conf = JSON.stringify(c, null, 2) + '\n'; markDirty(); render();
    } }, opts),
    el('span', { class: 'small muted' }, avail.map(function (t) { return help[t]; }).join(' ')));
}

// The inbound snakey server: devices outside connect to this router.
// The home networks whose devices may open connections to the server's
// devices (snakey_server.home_networks): nothing chosen means the main
// network, ['none'] means no network.
function snakeyHomes(sv, nets) {
  var h = sv.home_networks || [];
  if (h.length === 1 && h[0] === 'none') return [];
  if (h.length) return h.slice();
  var main = nets.filter(function (n) { return n.main; })[0];
  return main ? [main.ifname] : [];
}
function snakeyServerSection(b) {
  var sv = own().snakey_server, st = ((state.status || {}).snakey || {}).server;
  var online = {};
  ((st || {}).sessions || []).forEach(function (x) { online[x.device] = x; });
  b.appendChild(el('h3', null, tx`Snakey server`));
  b.appendChild(el('p', { class: 'muted small' }, tx`Lets your devices connect to this router from outside, like the firmware's VPN servers. Connected devices reach the home network, and policies can select them by their address (they are listed in the device picker). The router needs an address that is reachable from the Internet.`));
  var box = el('div', { class: 'card', 'data-snakey-server': '1' });
  b.appendChild(box);
  box.appendChild(el('div', { class: 'row tw:justify-between' },
    el('label', { class: 'chk' }, toggle({ checked: !!sv.enabled, 'aria-label': tx`Snakey server`, onchange: function (e) { sv.enabled = e.target.checked; markDirty(); render(); } }), el('span', null, tx`Run the Snakey server`)),
    !sv.enabled ? badge(tx`off`) : !st ? badge(tx`starts on "Save & apply"`) : st.running ? badge(tx`listening: ${[st.mamba_port ? tx`Mamba on UDP ${st.mamba_port}` : '', st.cobra_port ? tx`Cobra on TCP ${st.cobra_port}` : '', st.viper ? tx`Viper on UDP ${st.port}` : '', st.ws ? tx`Boa on TCP ${st.port}` : ''].filter(Boolean).join(', ')}`, 'ok') : badge(st.error || tx`not running`, 'bad')));
  if (!sv.enabled) return;
  function row(label, control, help) {
    return el('div', { class: 'row tw:my-1.5' }, el('span', { class: 'tw:min-w-[150px]' }, label), control, help ? el('span', { class: 'small muted' }, help) : null);
  }
  box.appendChild(row(tx`Name of this router`, textInput({ value: sv.host || '', size: 30, placeholder: tx`the router's DDNS name`, 'aria-label': tx`Name of this router`, onchange: function (e) { sv.host = e.target.value.trim(); markDirty(); } }),
    tx`The name or public address devices dial. Empty: the router's DDNS name.`));
  box.appendChild(el('div', { class: 'small muted tw:mt-2' }, tx`Protocols: devices try the ones you offer in this order. Snake opens their ports in the router's firewall.`));
  box.appendChild(row([protoIcon('mamba'), 'Mamba'], el('label', { class: 'chk' }, checkbox({ checked: !!sv.mamba, 'aria-label': tx`Offer Mamba`, onchange: function (e) { sv.mamba = e.target.checked; markDirty(); render(); } }), el('span', null, tx`Offer Mamba`)),
    tx`Noise over plain UDP, like WireGuard: the fastest to connect. Each device also needs its Mamba key added below.`));
  if (sv.mamba) box.appendChild(row(tx`UDP offload`, el('label', { class: 'chk' }, checkbox({ checked: !sv.mamba_no_offload, 'aria-label': tx`Mamba UDP offload`, onchange: function (e) { sv.mamba_no_offload = !e.target.checked; markDirty(); } }), el('span', null, tx`On`)),
    OFFLOAD_HELP + (st && st.running && st.mamba_port ? tx` Now: ${st.gso ? tx`sending joined` : tx`sending one by one`}, ${st.gro ? tx`receiving joined` : tx`receiving one by one`}.` : '')));
  if (sv.mamba) box.appendChild(row(tx`Mamba port`, numberInput({ min: 1, max: 65535, value: sv.mamba_port || 7443, 'aria-label': tx`Mamba port`, onchange: function (e) { sv.mamba_port = parseInt(e.target.value, 10) || 0; markDirty(); } }), 'UDP.'));
  box.appendChild(row([protoIcon('cobra'), 'Cobra'], el('label', { class: 'chk' }, checkbox({ checked: !!sv.cobra, 'aria-label': tx`Offer Cobra`, onchange: function (e) { sv.cobra = e.target.checked; markDirty(); render(); } }), el('span', null, tx`Offer Cobra`)),
    tx`Encrypted bytes over several TCP connections, for networks that block UDP. Faster than Boa. Uses the same device Mamba keys.`));
  if (sv.cobra) box.appendChild(row(tx`Cobra port`, numberInput({ min: 1, max: 65535, value: sv.cobra_port || 7443, 'aria-label': tx`Cobra port`, onchange: function (e) { sv.cobra_port = parseInt(e.target.value, 10) || 0; markDirty(); } }), tx`TCP. Must differ from Boa's port.`));
  box.appendChild(row([protoIcon('quic'), 'Viper'], el('label', { class: 'chk' }, checkbox({ checked: !sv.no_viper, 'aria-label': tx`Offer Viper`, onchange: function (e) { sv.no_viper = !e.target.checked; markDirty(); render(); } }), el('span', null, tx`Offer Viper`)),
    tx`HTTP/3 over UDP: looks like ordinary web traffic.`));
  box.appendChild(row([protoIcon('ws'), 'Boa'], el('label', { class: 'chk' }, checkbox({ checked: !!sv.ws, 'aria-label': tx`Offer Boa`, onchange: function (e) { sv.ws = e.target.checked; markDirty(); render(); } }), el('span', null, tx`Offer Boa`)),
    tx`WebSocket over TCP, for networks that block UDP. Slower.`));
  if (!sv.no_viper || sv.ws) box.appendChild(row(tx`Port`, numberInput({ min: 1, max: 65535, value: sv.port || 4443, 'aria-label': tx`Snakey server port`, onchange: function (e) { sv.port = parseInt(e.target.value, 10) || 0; markDirty(); } }),
    [!sv.no_viper ? tx`UDP for Viper` : '', sv.ws ? tx`TCP for Boa` : ''].filter(Boolean).join(', ') + '.'));
  if (sv.no_viper && !sv.ws && !sv.mamba && !sv.cobra) box.appendChild(el('div', { class: 'small tw:text-warn' }, tx`Offer at least one protocol.`));
  if (sv.mamba || sv.cobra) box.appendChild(row(tx`Passthrough`, el('label', { class: 'chk' }, checkbox({ checked: !!sv.passthrough, 'aria-label': tx`Encrypted traffic passthrough`, onchange: function (e) { sv.passthrough = e.target.checked; markDirty(); } }), el('span', null, tx`On`)),
    PASSTHROUGH_HELP));
  box.appendChild(row(tx`Devices send`, select({ 'aria-label': tx`Devices send`, onchange: function (e) { sv.reach = e.target.value; markDirty(); } },
    el('option', { value: 'all', selected: (sv.reach || 'all') === 'all' ? true : null }, tx`Everything through home`),
    el('option', { value: 'lan', selected: sv.reach === 'lan' ? true : null }, tx`Only traffic for the home network`)),
    tx`Everything: on public Wi-Fi the device's Internet traffic leaves from your home connection.`));
  var nets = state.nets || [];
  if (nets.length) {
    var homes = snakeyHomes(sv, nets);
    var mainNet = nets.filter(function (n) { return n.main; })[0];
    var homeBox = function (ifname, label) {
      return el('label', { class: 'chk' }, checkbox({ checked: homes.indexOf(ifname) >= 0, 'aria-label': tx`May connect to devices: ${label}`,
        onchange: function (e) { toggleIn(homes, ifname, e.target.checked); sv.home_networks = homes.length ? homes : ['none']; markDirty(); render(); } }),
        el('span', null, label));
    };
    // A chosen network the router does not have now stays visible, so it
    // can be unticked (it would count again if the network came back).
    var gone = homes.filter(function (h) { return !nets.some(function (n) { return n.ifname === h; }); });
    box.appendChild(row(tx`Home networks`, el('span', { class: 'row', 'data-snakey-homes': '1' }, nets.map(function (n) {
      if (n.shared) return el('label', { class: 'chk', title: tx`This network uses the main network's addresses, so the router cannot tell its devices apart: it follows the main network.` },
        checkbox({ checked: !!mainNet && homes.indexOf(mainNet.ifname) >= 0, disabled: true }), el('span', null, tx`${n.name} (shares the main network)`));
      return homeBox(n.ifname, n.name + ' (' + n.ifname + (n.subnet ? ', ' + n.subnet : tx`, not up`) + ')');
    }), gone.map(function (h) { return homeBox(h, tx`${h} (no such network now)`); })),
      tx`Devices on a ticked network can open connections to connected devices. Connected devices can open connections to every home network either way.`));
  }
  box.appendChild(row(tx`Congestion control`, select({ 'aria-label': tx`Congestion control`, onchange: function (e) { sv.congestion = e.target.value; markDirty(); } },
    el('option', { value: '', selected: !sv.congestion || sv.congestion === 'none' ? true : null }, tx`None (default)`),
    el('option', { value: 'bbr', selected: sv.congestion === 'bbr' ? true : null }, 'BBR')),
    tx`For what the router sends to devices on the fast path. None behaves like WireGuard. A tunnel to another server sets its own with "congestion": "bbr" in its configuration.`));
  box.appendChild(row(tx`Tunnel network`, ipInput({ value: sv.network || '10.99.0.1/24', size: 18, 'aria-label': tx`Tunnel network`, onchange: function (e) { sv.network = e.target.value.trim(); markDirty(); } }, { v4: true, cidr: true }),
    tx`The router's address in the tunnel and the network devices get theirs from. It must not overlap your home network or a VPN's.`));
  var dnsMode = sv.dns_mode || ((sv.dns || []).length ? 'custom' : 'router');
  box.appendChild(row(tx`DNS for devices`, select({ 'aria-label': tx`DNS for devices`, onchange: function (e) { sv.dns_mode = e.target.value; markDirty(); render(); } },
    el('option', { value: 'router', selected: dnsMode === 'router' ? true : null }, tx`Use router DNS`),
    el('option', { value: 'custom', selected: dnsMode === 'custom' ? true : null }, tx`Other DNS servers`),
    el('option', { value: 'none', selected: dnsMode === 'none' ? true : null }, tx`None: devices keep their own`)),
    dnsMode === 'router' ? tx`Devices ask the router, like devices at home: names of home devices work and DNS rules of your policies apply.`
      : dnsMode === 'none' ? tx`Devices keep the DNS server of the network they are on, which can see the names they look up.` : ''));
  if (dnsMode === 'custom') {
    box.appendChild(row(tx`DNS servers`, ipInput({ value: (sv.dns || []).join(', '), size: 30, placeholder: '1.1.1.1, 9.9.9.9', 'aria-label': tx`DNS servers`, onchange: function (e) { sv.dns = e.target.value.split(/[\s,]+/).filter(Boolean); markDirty(); } }, { v4: true, list: true }),
      tx`Resolvers connected devices are told to use.`));
  }

  box.appendChild(el('h4', { class: 'tw:mt-3' }, tx`Devices (${sv.devices.length})`));
  box.appendChild(el('p', { class: 'small muted' }, tx`Each device makes its own key. Easiest: "Pair a device" below, and enter the icons it shows on the device. Other way: 1. give the device the invite ("Show the invite"); 2. it shows its device code (snakey-device:…): paste it here and add the device; 3. Save & apply. "Passes": a device you tick may give other devices short-lived access (another router does this for its Snake Apps); off by default.`));
  if (sv.devices.length) box.appendChild(el('div', { class: 'scroll' }, el('table', null,
    el('tr', null, el('th', null, tx`Name`), el('th', null, tx`Pin`), (sv.mamba || sv.cobra) ? el('th', null, tx`Mamba key`) : null, el('th', null, tx`Address`),
      el('th', { title: tx`Let this device hand out passes: short-lived access to this server for another device, such as another router letting its Snake Apps connect straight here.` }, tx`Passes`), el('th', null, tx`Now`), el('th', null, unseen(tx`Actions`))),
    sv.devices.map(function (d) {
      var on = online[d.name];
      return el('tr', null,
        el('td', null, d.name), el('td', null, el('code', { class: 'small' }, d.pin)),
        (sv.mamba || sv.cobra) ? el('td', null, textInput({ value: d.mamba_key || '', size: 22, spellcheck: 'false', placeholder: tx`none: no Mamba`, 'aria-label': tx`Mamba key of ${d.name}`, onchange: function (e) { d.mamba_key = e.target.value.trim(); markDirty(); } })) : null,
        el('td', null, d.address || tx`assigned on save`),
        el('td', null, el('label', { class: 'small' }, checkbox({ checked: d.passes ? true : null, 'aria-label': tx`Let ${d.name} hand out passes`, onchange: function (e) { d.passes = e.target.checked; if (!d.passes) delete d.passes; markDirty(); } }), tx` May hand out`)),
        el('td', null, on ? el('span', { class: 'badge b-ok' }, protoIcon(on.transport), tx`connected, ${protoName(on.transport)}${on.from ? tx` from ${on.from}` : ''}`) : badge(tx`not connected`)),
        el('td', null, btn(tx`Remove`, function () {
          ask(tx`Remove device ${d.name}?\n\nIt can no longer connect once you save.`, function () { sv.devices.splice(sv.devices.indexOf(d), 1); markDirty(); render(); }, { ok: tx`Remove`, danger: true });
        }, 'danger')));
    }))));
  var nameIn = textInput({ size: 16, maxlength: 40, placeholder: tx`Name, e.g. phone`, 'aria-label': tx`New device name` });
  var pinIn = textInput({ size: 46, placeholder: tx`Device code (or pin) shown by the device`, spellcheck: 'false', 'aria-label': tx`New device pin` });
  var mkIn = (sv.mamba || sv.cobra) ? textInput({ size: 30, placeholder: tx`Mamba key (optional)`, spellcheck: 'false', 'aria-label': tx`New device Mamba key` }) : null;
  box.appendChild(el('div', { class: 'row tw:my-1.5' }, nameIn, pinIn, mkIn, btn(tx`+ Add device`, function () {
    var name = nameIn.value.trim(), pin = pinIn.value.trim(), mk = mkIn ? mkIn.value.trim() : '';
    if (isDeviceCode(pin)) {
      // One paste brings the pin and the Mamba key.
      var code = parseDeviceCode(pin);
      if (code.error) { toast(code.error); return; }
      pin = code.pin; name = name || code.name; mk = code.mamba_key || mk;
    }
    if (!name || !pin) { toast(tx`Enter the device's name and the device code it shows`); return; }
    var taken = function (n) { return sv.devices.some(function (d) { return d.name === n; }); };
    var asked = name, base = deviceName(name);
    name = base;
    // A name the page made up gets a number when it is taken, as in pairing.
    if (base !== asked) for (var i = 2; taken(name); i++) name = base.slice(0, 36) + '-' + i;
    if (taken(name)) { toast(tx`A device named ${name} exists already`); return; }
    var dev = { name: name, pin: pin, address: '' };
    if (mk) dev.mamba_key = mk;
    sv.devices.push(dev); markDirty(); render();
    var notes = [];
    if (name !== asked) notes.push(tx`Added as ${name}: a device's name can have English letters, digits, spaces and _ . - +.`);
    if ((sv.mamba || sv.cobra) && !mk) notes.push(tx`${name} has no Mamba key: Mamba and Cobra refuse it. Add its key, or set the device to Viper or Boa.`);
    if (notes.length) toast(notes.join(' '));
  }, 'pri')));

  pairWaitPanel(box);
  var out = el('div', { class: 'tw:mt-2' });
  box.appendChild(el('div', { class: 'row tw:mt-2' }, btn(tx`Show the invite`, function () {
    if (state.dirty) { toast(tx`Save or discard your unsaved changes first`); return; }
    out.textContent = tx`Reading...`;
    api('GET', '/api/snakey/invite').then(function (r) {
      out.innerHTML = '';
      out.appendChild(el('div', { class: 'small muted' }, tx`For ${r.host}. The same invite is for every device. Keep it private: it tells a device where the server is, but lets nobody in by itself.`));
      out.appendChild(textArea({ readonly: true, class: 'tw:min-h-[90px]', 'aria-label': tx`Invite`, spellcheck: 'false' }, r.invite));
      out.appendChild(el('div', { class: 'row tw:mt-1' }, copyBtn(r.invite, tx`Copy the invite`)));
    }).catch(function (e) { out.textContent = e.message; });
  }), sv.knock_key ? btn(tx`Regenerate the invite`, function () {
    ask(tx`Make a new invite? The old invite stops working. Every device that joined with it, also the ones connected now, stops connecting until you set it up again with the new invite. The devices in the list stay allowed.`, function () {
      delete sv.knock_key; delete sv.ws_path; delete sv.mamba_key; out.innerHTML = '';
      markDirty(); render();
      toast(tx`Save & apply, then show the new invite`);
    }, { ok: tx`Regenerate` });
  }) : null));
  if (sv.enabled && !sv.knock_key) box.appendChild(el('p', { class: 'small muted' }, tx`A new invite is made when you save.`));
  box.appendChild(out);
}

// ---------- pairing by icons ----------
// The server shows 5 coloured icons (snakey/pair) and the person enters them
// on the device. With an older version on the other side both show the same 7
// icons, and the person compares them. pairUI keeps what survives a
// redraw; the panel boxes are refilled in place while a pairing runs.
// all: the 64 icons to choose from, group by group; compare: the wait whose older device
// the person compares icons with; unsure: the wait that may have added a
// device this page does not have yet.
var pairUI = { wait: null, waitBox: null, timer: 0, join: {}, nearby: null, all: null, compare: '', unsure: '' };
function pairIcon(ic, size) {
  var pic = el('span', { style: 'display:inline-block;width:' + size + 'px;height:' + size + 'px' });
  pic.innerHTML = ic.svg; // our own embedded SVG files (snakey/pair/icons)
  var svg = pic.firstElementChild;
  if (svg) { svg.setAttribute('width', size); svg.setAttribute('height', size); svg.setAttribute('aria-hidden', 'true'); }
  return pic;
}
// The colours of icons to enter, in the order of snakey/pair ColorNames,
// each with its mark for people who cannot tell them apart. The names, like
// those of the icons, are for screen readers and stay English.
var PAIR_COLORS = [
  { name: 'Red', mark: 'M5 .8a4.2 4.2 0 1 1 0 8.4 4.2 4.2 0 0 1 0-8.4z' },
  { name: 'Yellow', mark: 'M5 .8 9.6 9H.4z' },
  { name: 'Green', mark: 'M1 1h8v8H1z' },
  { name: 'Blue', mark: 'M5 0l5 5-5 5-5-5z' },
  { name: 'Purple', mark: 'M3.4 0h3.2v3.4H10v3.2H6.6V10H3.4V6.6H0V3.4h3.4z' }
];
var PAIR_COUNT = 5;
function pairMark(c) {
  var m = el('span', { class: 'pi-mark', 'aria-hidden': 'true' });
  m.innerHTML = '<svg viewBox="0 0 10 10"><path fill="currentColor" d="' + PAIR_COLORS[c].mark + '"/></svg>';
  return m;
}
// An icon on its tile, in colour c if it has one.
function pairTile(ic, c) {
  var pic = pairIcon(ic, 32);
  pic.className = 'pi-pic'; pic.removeAttribute('style');
  var has = c >= 0;
  return el('span', { class: 'pi-tile' + (has ? ' pi-tinted pi-c' + c : ''), 'aria-hidden': 'true' }, pic, has ? pairMark(c) : null);
}
// Icons to look at, in order: to enter on the device (with the group it is
// found in there), or to compare. Icons to compare have no colour and show
// their names: snakey's command line writes only the names of those.
function pairIcons(icons, find) {
  function below(ic) { return find ? said(ic.group || '') : ic.color == null ? ic.name : ''; }
  return el('div', { class: 'pi-row', role: 'img', 'aria-label': tx`Icons: ${icons.map(function (i) { return i.name; }).join(', ')}` }, icons.map(function (ic) {
    return el('span', { class: 'pi-show' }, pairTile(ic, ic.color), below(ic) ? el('span', { class: 'small muted', 'aria-hidden': 'true' }, below(ic)) : null);
  }));
}
var PAIR_DIFFER = tx`Someone may be in between; try again, and if it happens again, pair on a network you trust.`;
function pairStop() { if (pairUI.timer) { clearInterval(pairUI.timer); pairUI.timer = 0; } }
function pairRuns() { return !!pairUI.wait && ['waiting', 'other'].indexOf(pairUI.wait.state) >= 0; }
function pairPoll() {
  pairStop();
  pairUI.timer = setInterval(function () {
    if (!pairRuns()) { pairStop(); return; }
    var id = pairUI.wait.id;
    api('GET', '/api/snakey/pair/wait/' + id).then(function (s) {
      var w = pairUI.wait;
      if (!pairRuns() || w.id !== id) return; // stopped here meanwhile
      // Keep an answer given here until the router has it.
      if (w.state === 'other' && s.state === 'waiting') return;
      if (JSON.stringify(w) === JSON.stringify(s)) return;
      pairUI.wait = s; fillWait();
      if (!pairRuns()) { pairStop(); pairOver(s); }
    }).catch(function (e) {
      if (e.status !== 404 || !pairRuns() || pairUI.wait.id !== id) return;
      // Another page started a new wait, or snake restarted: these icons
      // are worth nothing now.
      pairUI.wait = { id: id, state: 'failed', error: tx`this wait is over (it was started again elsewhere, or Snake restarted). Start again.` }; fillWait(); pairLost();
    });
  }, 1000);
}
// A wait is over. The router may have added a device, also when the end
// was not a good one (it went away before it got the invite).
function pairOver(s) {
  if (s.device) toast(s.state === 'done' ? tx`${s.device} was added and has the invite` : s.error);
  if (s.pin) pairSync(s.pin, s.id);
  else if (pairUI.unsure === s.id) pairUI.unsure = '';
}
var PAIR_RELOAD = tx`Reload this page before you save: the router may have added a device that this page does not know.`;
// Puts the device that the router added under this pin into the page's
// configuration: with unsaved changes the page keeps its own, and saving
// that would remove the device again.
function pairTake(pin, id) {
  return api('GET', '/api/settings').then(function (c) {
    fix(c);
    if (pairUI.unsure === id) pairUI.unsure = '';
    if (!state.dirty) { state.cfg = c; render(); return; }
    var has = function (d) { return d.pin === pin; };
    var added = c.network.platform.snakey_server.devices.filter(has), here = own().snakey_server.devices;
    if (added.length && !here.some(has)) { here.push(added[0]); render(); }
  });
}
function pairSync(pin, id, tries) {
  pairTake(pin, id).catch(function () {
    if ((tries || 0) < 30) setTimeout(function () { pairSync(pin, id, (tries || 0) + 1); }, 2000);
    else toast(PAIR_RELOAD);
  });
}
// The router does not know the wait any more, so not what it added either.
function pairLost() {
  pairUI.unsure = '';
  if (state.dirty) toast(PAIR_RELOAD); else load();
}
// Before the page's configuration replaces the router's: takes over a
// device that the router has added since the last look, or adds just now.
function pairBeforeSave(tries) {
  if (!pairUI.unsure) return Promise.resolve();
  return api('GET', '/api/snakey/pair/wait/' + pairUI.unsure).then(function (s) {
    if (!s.pin) return;
    if ((s.state === 'waiting' || s.state === 'other') && (tries || 0) < 20) {
      return new Promise(function (go) { setTimeout(go, 500); }).then(function () { return pairBeforeSave((tries || 0) + 1); });
    }
    return pairTake(s.pin, s.id);
  }, function (e) {
    if (e.status !== 404) throw e;
    pairUI.unsure = ''; // said once
    throw new Error(PAIR_RELOAD);
  });
}
// Stops wait w after call (an answer, if any) and follows it to its end:
// the router may be adding the device just now, and then it is added.
function pairEnd(w, call) {
  var stopped = false, until = w.until + 120000;
  function again() { setTimeout(step, 1000); }
  function step() {
    api(stopped ? 'GET' : 'POST', '/api/snakey/pair/wait/' + w.id + (stopped ? '' : '/cancel')).then(function (s) {
      stopped = true;
      if (pairRuns() && pairUI.wait.id === w.id) return; // followed again by the page
      if (s.state === 'waiting' || s.state === 'other') { again(); return; }
      if (s.device && pairUI.wait && pairUI.wait.id === w.id) { pairUI.wait = s; fillWait(); }
      pairOver(s);
    }, function (e) {
      if (e.status === 404) pairLost();
      else if (Date.now() < until) again();
      else toast(tx`The router did not say how the pairing ended: ${e.message}`);
    });
  }
  (call || Promise.resolve()).catch(function () {}).then(step);
}
function startWait() {
  var first = pairUI.wait = { id: '', state: 'waiting', addresses: [], until: Date.now() + 600000, nearby: true }; fillWait(); // at once
  api('POST', '/api/snakey/pair/wait').then(function (s) {
    pairUI.unsure = s.id;
    if (pairUI.wait !== first) { pairEnd(s); return; } // stopped meanwhile
    pairUI.wait = s; fillWait(); pairPoll();
  })
    .catch(function (e) {
      if (pairUI.wait !== first) return;
      pairUI.wait = { state: 'failed', error: e.message }; fillWait();
    });
}
function fillWait() {
  var box = pairUI.waitBox, w = pairUI.wait;
  if (!box) return;
  box.innerHTML = '';
  if (!w) return;
  var cancel = btn(tx`Stop`, function () {
    pairUI.wait = Object.assign({}, w, { state: 'canceled' }); fillWait(); pairStop(); // at once; the router follows
    if (w.id) pairEnd(w);
  });
  if (w.state === 'waiting' && w.older && pairUI.compare === w.id) {
    box.appendChild(el('div', { class: 'card' },
      el('b', null, tx`Does the device show these 7 icons, in this order?`),
      pairIcons(w.older.icons),
      el('div', { class: 'row' },
        btn(tx`They match`, function () {
          pairUI.wait = Object.assign({}, w, { state: 'other', icons: w.older.icons }); fillWait(); // optimistic
          api('POST', '/api/snakey/pair/wait/' + w.id + '/answer', { match: true }).catch(function (e) {
            if (pairUI.wait && pairUI.wait.id === w.id && pairUI.wait.state === 'other') { pairUI.wait = w; fillWait(); }
            toast(e.message);
          });
        }, 'pri'),
        btn(tx`They differ`, function () {
          pairUI.wait = Object.assign({}, w, { state: 'failed', error: tx`You said the icons differ: nothing was added. ${PAIR_DIFFER}` }); fillWait();
          pairEnd(w, api('POST', '/api/snakey/pair/wait/' + w.id + '/answer', { match: false }));
        }, 'danger'),
        cancel)));
  } else if (w.state === 'waiting') {
    var left = pairUI.compare === w.id; // the device compared with has gone
    box.appendChild(el('div', { class: 'card' },
      el('b', null, tx`Enter these icons on the device, with their colors, in this order`),
      w.enter ? pairIcons(w.enter, true) : el('p', { class: 'small muted' }, tx`Getting ready…`),
      el('div', { class: 'small muted' }, tx`Only a device with the right icons is added. Wrong ones end the wait, and new icons are needed.`),
      !w.older && w.older_again ? el('div', { class: 'banner tw:my-1.5' }, tx`A device with an older version connected, which asks for 7 icons. Update it, or stop there and connect again: then you can compare icons with it.`) : null,
      w.older ? el('div', { class: 'banner tw:my-1.5' }, tx`A device connected from ${w.older.from} that cannot take these icons, most likely an older version. You can compare its own icons instead. `,
        btn(tx`Compare icons instead`, function () { pairUI.compare = w.id; fillWait(); })) : null,
      !w.older && (left || w.older_refused) ? el('div', { class: left ? 'err' : 'banner tw:my-1.5' }, left ? tx`The older device left or said the icons differ. Nothing was shared with it. To compare with it again, start again. ` : tx`A device with an older version tried to connect. To compare icons with it, start again. `,
        btn(tx`Start again`, function () {
          api('POST', '/api/snakey/pair/wait/' + w.id + '/cancel').catch(function () {}).then(startWait);
        })) : null,
      el('p', { class: 'small muted' }, tx`On the device: in the Snake App choose "Pair with a Snakey server", or run "snakey setup client" and press Enter at the invite question. ${w.nearby ? tx`Devices on your home network list this router. ` : tx`Devices cannot list this router here; they type an address. `}Stops ${new Date(w.until).toLocaleTimeString()}.`),
      (w.addresses || []).length ? el('div', { class: 'small' }, tx`Address: `, (w.addresses || []).map(function (a, i) { return [i ? tx` or ` : '', el('code', null, a)]; })) : null,
      w.qr ? (function () { var q = el('div', { style: 'width:168px;margin:8px 0' }); q.innerHTML = w.qr; var s = q.firstElementChild; if (s) { s.setAttribute('width', '168'); s.setAttribute('height', '168'); s.setAttribute('role', 'img'); s.setAttribute('aria-label', tx`QR code with this router's address`); } return q; })() : null,
      w.qr ? el('div', { class: 'small muted' }, tx`Phones can scan this.`) : null,
      el('div', { class: 'small muted' }, tx`From away, TCP port 7445 must reach the router; at home it just works.`),
      el('div', { class: 'row tw:mt-1.5' }, cancel)));
  } else if (w.state === 'other') {
    box.appendChild(el('div', { class: 'card' }, el('b', null, tx`Confirmed here. Waiting for the device to confirm too…`), pairIcons(w.icons || []), el('div', { class: 'row' }, cancel)));
  } else if (w.state === 'done') {
    box.appendChild(el('div', { class: 'card' }, el('b', null, tx`Paired: ${w.device} was added and has the invite.`)));
  } else if (w.state === 'failed') {
    box.appendChild(el('div', { class: 'err' }, tx`Pairing stopped: ${w.error || tx`unknown error`}`));
  }
}
function pairWaitPanel(box) {
  var holder = el('div', { class: 'tw:mt-2' });
  pairUI.waitBox = holder;
  box.appendChild(el('div', { class: 'row tw:mt-2' }, btn(tx`Pair a device (icons)`, function () {
    if (state.dirty) { toast(tx`Save or discard your unsaved changes first`); return; }
    startWait();
  }, 'pri'), el('span', { class: 'small muted' }, tx`The easiest way: nothing to copy. This page shows five icons in color; you enter them on the device.`)));
  box.appendChild(holder);
  fillWait();
  if (pairRuns() && pairUI.wait.id && !pairUI.timer) pairPoll();
}

// A new outbound snakey tunnel joins a server by its icons: the
// result is the tunnel's configuration, put into the tunnel like a
// pasted invite; "Save & apply" then connects it.
function pairJoinPanel(w) {
  var j = pairUI.join[w.id] || (pairUI.join[w.id] = { state: '' });
  var box = el('div', { class: 'card tw:my-1.5' });
  function answer(what) {
    j.state = 'other'; fill(); // at once
    api('POST', '/api/snakey/pair/join/' + j.id + '/answer', what).then(function (r) {
      if (r.error || !r.conf) { j.state = 'failed'; j.error = r.error || tx`the server sent nothing`; j.fill(); return; }
      j.state = 'done'; j.device = r.status && r.status.device;
      w.conf = r.conf; markDirty(); render();
      toast(j.device ? tx`Paired as ${j.device}. Save & apply to connect.` : tx`Paired. Save & apply to connect.`);
    }).catch(function (e) { j.state = 'failed'; j.error = e.message; j.fill(); });
  }
  // The colour comes first and stays, then the icon: all 64, group by
  // group, in that colour. Below, what is picked so far.
  function fillEnter() {
    var slots = el('div', { class: 'pi-slots', 'aria-hidden': 'true' }), told = el('span', { class: 'tw:sr-only', role: 'status' });
    var undo = btn(tx`Undo`, function () { j.picks.pop(); show(); });
    var pair = btn(tx`Pair now`, function () { answer({ entered: j.picks.map(function (p) { return { n: p.ic.n, color: p.color }; }) }); }, 'pri');
    var pad = el('div', { class: 'pi-pad', role: 'group', 'aria-label': tx`Icons to choose from` });
    var named = {}, buttons = [];
    pairUI.all.forEach(function (ic) {
      if (!named[ic.group]) {
        named[ic.group] = el('div', { class: 'pi-grid' });
        pad.appendChild(el('div', { role: 'group', 'aria-label': said(ic.group) }, el('div', { class: 'small muted', 'aria-hidden': 'true' }, said(ic.group)), named[ic.group]));
      }
      var b = el('button', { type: 'button', class: 'pi-key', onclick: function () {
        if (j.picks.length < PAIR_COUNT) { j.picks.push({ ic: ic, color: j.color }); show(); }
      } });
      buttons.push({ b: b, ic: ic });
      named[ic.group].appendChild(b);
    });
    var colors = PAIR_COLORS.map(function (c, k) {
      return el('button', { type: 'button', class: 'pi-color pi-c' + k, 'aria-label': c.name, onclick: function () { j.color = k; paint(); } }, pairMark(k));
    });
    function paint() {
      colors.forEach(function (b, k) { b.setAttribute('aria-pressed', k === j.color ? 'true' : 'false'); });
      buttons.forEach(function (x) {
        x.b.innerHTML = '';
        x.b.appendChild(pairTile(x.ic, j.color));
        x.b.setAttribute('aria-label', PAIR_COLORS[j.color].name + ' ' + x.ic.name);
      });
    }
    function show() {
      slots.innerHTML = '';
      for (var k = 0; k < PAIR_COUNT; k++) {
        var p = j.picks[k];
        slots.appendChild(p ? pairTile(p.ic, p.color) : el('span', { class: 'pi-tile pi-empty' + (k === j.picks.length ? ' pi-next' : ''), 'aria-hidden': 'true' }));
      }
      told.textContent = tx`Entered ${j.picks.length} of ${PAIR_COUNT}: ${j.picks.map(pickName).join(', ')}`;
      undo.disabled = !j.picks.length;
      pair.disabled = j.picks.length < PAIR_COUNT;
      var full = j.picks.length >= PAIR_COUNT;
      if (full && pad.contains(document.activeElement)) pair.focus(); // the icon in focus is switched off now
      buttons.forEach(function (x) { x.b.disabled = full; });
    }
    paint(); show();
    box.appendChild(el('b', null, tx`Enter the 5 icons the server shows, in the same order`));
    box.appendChild(el('p', { class: 'small muted' }, tx`Pick the color, then the icon. The same icon can come more than once.`));
    box.appendChild(el('div', { class: 'pi-colors', role: 'group', 'aria-label': tx`Color` }, colors));
    box.appendChild(pad);
    box.appendChild(slots);
    box.appendChild(told);
    box.appendChild(el('div', { class: 'row' }, pair, undo, btn(tx`Stop`, function () {
      j.state = 'canceled'; j.error = ''; fill();
      api('POST', '/api/snakey/pair/join/' + j.id + '/answer', { match: false }).catch(function () {});
    })));
  }
  function pickName(p) { return PAIR_COLORS[p.color].name + ' ' + p.ic.name; }
  function fill() {
    box.innerHTML = '';
    var name = (w.name || 'router').replace(/[^A-Za-z0-9_-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40) || 'router';
    if (!j.state || j.state === 'failed' || j.state === 'canceled') {
      var where = textInput({ size: 34, value: j.where || '', placeholder: tx`Address, or snakey-pair:… line`, spellcheck: 'false', 'aria-label': tx`Server address for ${w.id}`, oninput: function (e) { j.where = e.target.value; } });
      function connect(to) {
        j.where = to; j.state = 'connecting'; j.error = ''; j.picks = []; j.color = 0; fill(); // at once
        api('POST', '/api/snakey/pair/join', { where: to, name: name }).then(function (s) {
          if (s.state !== 'enter' || pairUI.all) return s;
          return api('GET', '/api/snakey/pair/icons').then(function (all) { pairUI.all = all; return s; });
        }).then(function (s) { Object.assign(j, s); j.fill(); })
          .catch(function (e) { j.state = 'failed'; j.error = e.message; j.fill(); });
      }
      box.appendChild(el('b', null, tx`Pair with a server (icons)`));
      box.appendChild(el('p', { class: 'small muted' }, tx`On the server: "Pair a device" on its router page, or "snakey device pair". Then pick it below or enter its address, and enter the icons it shows. This router asks to be listed as "${name}".`));
      if (j.error) box.appendChild(el('div', { class: 'err' }, j.error));
      var list = el('div', { class: 'row tw:my-1' });
      function showNearby() {
        list.innerHTML = '';
        var n = pairUI.nearby;
        if (n === 'looking') list.appendChild(el('span', { class: 'small muted' }, tx`Looking on your network…`));
        else if (n && !n.length) list.appendChild(el('span', { class: 'small muted' }, tx`No server waits on your network.`));
        else if (n) n.forEach(function (s) { list.appendChild(btn(s.name + ' (' + s.addr + ')', function () { connect(s.addr); })); });
      }
      showNearby();
      box.appendChild(el('div', { class: 'row' }, btn(tx`Look nearby`, function () {
        pairUI.nearby = 'looking'; showNearby();
        api('GET', '/api/snakey/pair/nearby').then(function (r) { pairUI.nearby = r || []; showNearby(); }).catch(function (e) { pairUI.nearby = []; showNearby(); toast(e.message); });
      }), where, btn(tx`Connect`, function () { if (!(j.where || '').trim()) { toast(tx`Enter the server's address`); return; } connect(j.where.trim()); }, 'pri')));
      box.appendChild(list);
    } else if (j.state === 'connecting') {
      box.appendChild(el('b', null, tx`Connecting to ${j.where}…`));
    } else if (j.state === 'enter') {
      fillEnter();
    } else if (j.state === 'icons') {
      box.appendChild(el('b', null, tx`Does the server show these 7 icons, in this order?`));
      box.appendChild(pairIcons(j.icons || []));
      box.appendChild(el('p', { class: 'small muted' }, tx`One side has an older version, or the connection was cut once, so the icons are compared and not entered.`));
      box.appendChild(el('div', { class: 'row' },
        btn(tx`They match`, function () { answer({ match: true }); }, 'pri'),
        btn(tx`They differ`, function () {
          j.state = 'failed'; j.error = tx`You said the icons differ: stopped. ${PAIR_DIFFER}`; fill();
          api('POST', '/api/snakey/pair/join/' + j.id + '/answer', { match: false }).catch(function () {});
        }, 'danger')));
    } else if (j.state === 'other') {
      var entered = (j.picks || []).length > 0;
      box.appendChild(el('b', null, entered ? tx`Pairing…` : tx`Confirmed here. Now confirm on the server…`));
      box.appendChild(pairIcons(entered ? j.picks.map(function (p) { return Object.assign({}, p.ic, { color: p.color, name: pickName(p) }); }) : j.icons || []));
    }
  }
  j.fill = fill; // the panel on screen, for answers that come after a redraw
  fill();
  return box;
}

// ---------- status ----------
function tunnelBadge(t, id) {
  if (id && ((state.status || {}).idle_tunnels || []).indexOf(id) >= 0) return badge(tx`idle: reconnects on traffic`);
  if (!t) return badge(tx`unknown`);
  if (t.healthy) return badge(tx`healthy`, 'ok');
  if (!t.exists) return badge(tx`missing`, 'bad');
  return badge(t.reason || tx`unhealthy`, 'bad');
}
// Choose the tunnels again: one policy's, or every policy's without p.
function reconsider(p) {
  api('POST', '/api/reconsider' + (p ? '?policy=' + p.id : '')).then(function () {
    toast(p ? tx`Checking the tunnels of ${p.name} and choosing again` : tx`Checking the tunnels and choosing again`);
    refreshStatus(); setTimeout(refreshStatus, 4000); setTimeout(refreshStatus, 10000);
  }).catch(function (e) { toast(e.message); });
}
// A policy's manual tunnel choice in the Status table: what is chosen, and
// the buttons to change it.
function tunnelChoice(p, s) {
  if (!p.enabled || s.disabled) return null;
  var o = p.override, note = null;
  if (o) {
    var end = o.until ? new Date(o.until).toLocaleString(lang === 'en' ? [] : lang, { weekday: 'short', hour: '2-digit', minute: '2-digit', second: '2-digit' }) : '';
    var back = (p.candidates || []).some(function (c) { return c.tunnel === o.tunnel && c.ok; });
    note = el('div', { class: 'small' + (p.active === o.tunnel ? '' : ' tw:text-warn'), 'data-override': o.tunnel },
      p.active === o.tunnel ? (end ? tx`Chosen by hand, until ${end}` : tx`Chosen by hand, until you take it back`)
        : [end ? tx`You chose ${tunLabel(o.tunnel)} until ${end}.` : tx`You chose ${tunLabel(o.tunnel)} until you take it back.`, ' ',
          back ? tx`It is healthy again. The policy returns to it once it has been healthy for ${own().settings.failback_hold} seconds.` : tx`But it is not usable now. The policy returns to it once it is healthy again.`]);
  }
  if (p.synced) note = el('div', { class: 'small', 'data-synced': '' }, tx`Kept on this tunnel for the connected devices`);
  return el('div', null, note, el('div', { class: 'row tw:mt-1' },
    btn(tx`Choose tunnel…`, function () { chooseTunnel(p); }, 'btn-sm'),
    o ? btn(tx`Back to automatic`, function () {
      var was = p.override;
      delete p.override; render(); // shown at once; the answer or an error corrects it
      api('DELETE', '/api/policies/' + p.id + '/tunnel').then(function () { toast(tx`${p.name} chooses its tunnel by itself again`); refreshStatus(); })
        .catch(function (e) { p.override = was; render(); toast(e.message); });
    }, 'btn-sm') : btn(tx`Reconsider`, function () { reconsider(p); }, 'btn-sm')));
}
var CHOICE_TIMES = [['3600', tx`For 1 hour`], ['900', tx`For 15 minutes`], ['14400', tx`For 4 hours`], ['28800', tx`For 8 hours`], ['86400', tx`For 1 day`], ['0', tx`Until the next regular check`], ['permanent', tx`Permanently, until I take it back`]];
function chooseTunnel(p) {
  // The tunnels the running policy has, not those of unsaved edits.
  var tuns = (p.candidates || []);
  if (!tuns.length) { toast(tx`The tunnels of this policy have not been checked yet. Try again in a moment.`); return; }
  var cur = p.override ? p.override.tunnel : p.active;
  var tun = select({ 'aria-label': tx`Tunnel`, class: 'tw:w-full' }, tuns.map(function (c) {
    return el('option', { value: c.tunnel, selected: c.tunnel === cur }, c.ok ? tunLabel(c.tunnel) : tx`${tunLabel(c.tunnel)} (not usable now: ${c.reason || tx`unhealthy`})`);
  }));
  var time = select({ 'aria-label': tx`How long`, class: 'tw:w-full' }, CHOICE_TIMES.map(function (t) {
    return el('option', { value: t[0] }, t[0] === '0' ? tx`${t[1]} (${own().settings.health_interval} seconds)` : t[1]);
  }));
  formBox(tx`Choose the tunnel of ${p.name}\n\nThe policy's open connections break when the tunnel changes. If the chosen tunnel goes down, the policy uses its other tunnels until it is healthy again.`, [
    el('label', { class: 'f' }, tx`Tunnel`), tun, el('label', { class: 'f' }, tx`How long`), time], { ok: tx`Use this tunnel` }).then(function (ok) {
    if (!ok) return;
    var perm = time.value === 'permanent';
    api('PUT', '/api/policies/' + p.id + '/tunnel', { tunnel: tun.value, seconds: perm ? 0 : Number(time.value), permanent: perm })
      .then(function () { toast(tx`${tunLabel(tun.value)} chosen for ${p.name}`); refreshStatus(); })
      .catch(function (e) { toast(e.message); refreshStatus(); });
  });
}
function viewStatus(b) {
  var s = state.status;
  if (!s) return;
  if (s.last_error) b.appendChild(el('div', { class: 'err' }, tx`Last apply error: ${s.last_error}`));
  (s.warnings || []).forEach(function (w) { b.appendChild(el('div', { class: 'banner' }, w)); });
  b.appendChild(followersBox(true));
  b.appendChild(el('div', { class: 'row tw:mb-2.5' },
    busyBtn('recheck', tx`Re-check tunnels`, tx`Checking…`, function () { return api('POST', '/api/recheck').then(function () { toast(tx`Health check scheduled`); setTimeout(refreshStatus, 4000); }); }),
    btn(tx`Reconsider tunnels`, function () { reconsider(); }),
    btn(tx`Re-check speed`, function () {
      api('POST', '/api/recheck-speed').then(function (r) {
        if (!r.tunnels) { toast(tx`No tunnels are speed tested: only policies selecting by speed or balanced use speed tests.`); return; }
        toast(r.tunnels === 1 ? tx`Speed test scheduled for 1 tunnel` : tx`Speed test scheduled for ${r.tunnels} tunnels (one at a time)`);
        refreshStatus(); setTimeout(refreshStatus, 4000); setTimeout(refreshStatus, 35000);
      }).catch(function (e) { toast(e.message); });
    }),
    btn(tx`Restart tunnels`, function () { restartTunnels(); }),
    busyBtn('reapply', tx`Re-apply rules`, tx`Applying…`, function () { return api('POST', '/api/apply').then(function () { toast(tx`Applied`); refreshStatus(); }); }),
    el('span', { class: 'muted small' }, tx`WAN ${s.wan_ip || '?'} · uptime ${s.uptime} · applied ${ago(s.last_apply)} · IPv6 ${s.caps.ipv6 ? tx`yes` : tx`no`} · NFQUEUE ${s.caps.nfqueue ? tx`yes` : tx`no`} · ipset netlink ${s.caps.ipset_netlink ? tx`yes` : tx`no`}${s.dns_inspector ? tx` · DNS inspector: ${s.dns_inspector.answers} answers${s.dns_inspector.tcp ? tx` (${s.dns_inspector.tcp} over TCP)` : ''}, ${s.dns_inspector.matched} matched${s.dns_inspector.dropped ? tx` (${s.dns_inspector.dropped} blocked)` : ''}, ${s.dns_inspector.added} IPs added` : ''}${s.sni_proxy ? tx` · SNI proxy ${s.sni_proxy.listen ? s.sni_proxy.listen : tx`not running`}: ${s.sni_proxy.conns} conns${s.sni_proxy.quic_queue ? tx` + ${s.sni_proxy.quic || 0} QUIC` : ''}, ${s.sni_proxy.matched} matched, ${s.sni_proxy.active} open${s.sni_proxy.ech ? tx`, ${s.sni_proxy.ech} ECH${[s.sni_proxy.ech_refused ? tx`${s.sni_proxy.ech_refused} dropped` : '', s.sni_proxy.ech_routed ? tx`${s.sni_proxy.ech_routed} routed` : '', s.sni_proxy.ech_passed ? tx`${s.sni_proxy.ech_passed} passed through` : ''].filter(Boolean).map(function (x) { return ' (' + x + ')'; }).join('')}` : ''}${s.sni_proxy.dropped ? tx`, ${s.sni_proxy.dropped} blocked` : ''}${s.sni_proxy.errors ? tx`, ${s.sni_proxy.errors} failed` : ''}` : ''}`)));
  if (s.drop_sink)
    b.appendChild(el('div', { class: 'small muted tw:mb-2' }, tx`Blocked connections held open (drop mode "pretend"): ${s.drop_sink.open} now, ${s.drop_sink.total} in total${s.drop_sink.evicted ? tx`, ${s.drop_sink.evicted} closed early to make room` : ''}`));
  if (s.sni_proxy && s.sni_proxy.last_error && (!s.sni_proxy.listen || (Date.now() - new Date(s.sni_proxy.last_error_at).getTime()) < 600000))
    b.appendChild(el('div', { class: 'small tw:text-warn tw:mb-2' }, tx`SNI proxy: ${s.sni_proxy.last_error}`));

  var tn = Object.keys(s.tunnels || {}).sort();
  b.appendChild(el('h3', null, tx`Tunnels`));
  if (!tn.length) b.appendChild(el('p', { class: 'muted' }, tx`No tunnels in use. Create a policy first.`));
  b.appendChild(el('div', { class: 'grid' }, tn.map(function (k) {
    var t = s.tunnels[k];
    return el('div', { class: 'card' },
      el('div', { class: 'row tw:justify-between' }, el('b', null, (snakeTunnel(k) ? tunLabel(k) : k + ' (' + t.iface + ')')), tunnelBadge(t, k)),
      el('div', { class: 'kv tw:mt-1.5' },
        el('span', null, tx`Exit`), el('span', null, (t.exit_ip || '?') + ' ' + (t.country || '')),
        el('span', null, tx`Probe`), el('span', null, t.probe_ok ? (tx`ok ${t.probe_rtt || ''}`) : (tx`failing (${t.probe_fails})`)),
        t.rtt_ms ? [el('span', null, tx`Latency`), el('span', null, tx`${t.rtt_ms.toFixed(0)} ms avg${t.loss >= 0.005 ? tx`, ${(t.loss * 100).toFixed(0)}% loss` : ''}`)] : null,
        t.throughput_mbps || t.speed_error || t.speed_testing ? [el('span', null, tx`Speed`), el('span', null, t.throughput_mbps ? tx`${Math.max(t.throughput_mbps, 0.1).toFixed(1)} Mbit/s (${ago(t.speed_checked)})` : '', t.speed_testing ? el('span', { class: 'muted' }, tx`${t.throughput_mbps ? ' · ' : ''}testing…`) : null, t.speed_error ? el('div', { class: 'small tw:text-warn' }, t.speed_error) : null)] : null,
        isWG(k) ? [el('span', null, tx`Handshake`), el('span', null, ago(t.handshake))] : k.indexOf('ovpnc') === 0 ? [el('span', null, tx`State`), el('span', null, t.client_state === '2' ? tx`connected` : (t.client_state || '?'))] : null,
        el('span', null, 'IPv6'), el('span', null, t.has_ipv6 ? (t.ipv6_broken ? tx`has an address, but IPv6 does not work through it: not used${t.ipv6_error ? ' (' + t.ipv6_error + ')' : ''}` : tx`yes`) : tx`no`),
        el('span', null, tx`Geo`), el('span', null, t.geo_error ? t.geo_error : ago(t.geo_checked))));
  })));

  b.appendChild(el('h3', null, tx`Policies`));
  b.appendChild(el('div', { class: 'scroll' }, el('table', null,
    el('tr', null, [tx`Policy`, tx`Scope`, tx`Route`, 'IPv6', 'WebRTC', tx`Learned`, tx`Traffic`].map(function (h) { return el('th', null, h); })),
    (s.policies || []).map(function (p) {
      var route = p.for_nobody ? badge(tx`no devices`, 'warn') : !p.enabled ? badge(tx`disabled`) : s.disabled ? badge(tx`WAN (Snake disabled)`, 'bad') : p.active ? badge(tunLabel(p.active) + (p.country ? ' ' + p.country : ''), 'ok') :
        p.kill_engaged ? badge(tx`kill switch: blocked`, 'warn') : badge(tx`WAN (no tunnel)`, 'bad');
      var sets = Object.keys(p.sets || {}).map(function (k) { return k.replace(/^SNK_\d+_/, '') + ':' + p.sets[k]; }).join(' ');
      var cands = (p.candidates || []).map(function (c) { return el('div', { class: 'small ' + (c.ok ? '' : 'muted') }, (c.ok ? '✓ ' : '✗ ') + c.tunnel + (c.score ? tx` · score ${c.score.toFixed(2)}` : '') + (c.reason ? ' (' + c.reason + ')' : '')); });
      return el('tr', null,
        el('td', null, el('b', null, p.name), p.domain_mode ? el('div', { class: 'small ' + (p.domain_mode.indexOf('degraded') === 0 ? 'tw:text-warn' : 'muted') }, tx`domains: ${said(p.domain_mode)}`) : null,
          (p.asn_errors || []).map(function (e) { return el('div', { class: 'small tw:text-warn' }, e); }),
          p.sni_matched !== undefined ? el('div', { class: 'small muted' }, tx`SNI: ${p.sni_matched} connections routed by server name`) : null,
          p.sessions ? el('div', { class: 'small muted' }, tx`sessions: ${p.sessions} device + address pairs`) : null,
          p.dns_upstream ? el('div', { class: 'small muted' }, tx`DNS: ${p.dns_upstream.upstream} · local ${p.dns_upstream.listen} · ${p.dns_upstream.queries} queries${p.dns_upstream.queries > p.dns_upstream.errors ? tx`, ${p.dns_upstream.avg_ms.toFixed(0)} ms avg` : ''}${p.dns_upstream.errors ? tx`, ${p.dns_upstream.errors} failed` : ''}`) : null,
          p.dns_upstream && p.dns_upstream.last_error && (Date.now() - new Date(p.dns_upstream.last_error_at).getTime()) < 600000 ?
            el('div', { class: 'small tw:text-warn' }, tx`DNS error ${ago(p.dns_upstream.last_error_at)}: ${p.dns_upstream.last_error}`) : null),
        el('td', null, p.scope),
        el('td', null, route, cands, tunnelChoice(p, s)),
        el('td', null, said(p.ipv6_mode || '')),
        el('td', null, said(p.webrtc_mode || ''), p.webrtc ? el('div', { class: 'small muted' }, tx`stun ${p.webrtc.stun} · peers ${p.webrtc.learned} · servers ${p.webrtc.servers || 0}`) : null),
        el('td', { class: 'mono' }, sets),
        el('td', null, fmtBytes(p.bytes), el('div', { class: 'small muted' }, tx`${p.packets} pkts`)));
    }))));

  b.appendChild(el('h3', null, tx`Events`));
  var ev = (s.events || []).slice(-40).reverse();
  b.appendChild(ev.length ? el('table', null, ev.map(function (e) {
    return el('tr', null, el('td', { class: 'small muted' }, new Date(e.time).toLocaleString()), el('td', null, badge(said(e.kind), e.kind === 'failover' ? 'warn' : 'info')), el('td', null, (e.policy ? e.policy + ': ' : '') + e.msg));
  })) : el('p', { class: 'muted' }, tx`No events yet.`));
}

// ---------- rule file editor ----------
var SYNTAX = [
  ['example.com', tx`domain and all subdomains`],
  ['.example.com', tx`subdomains only`],
  ['=example.com', tx`exactly this name`],
  ['*.example.com', tx`* = any text within one label`],
  ['**.example.com', tx`** = any text across labels`],
  ['cdn-?.example.com', tx`? = one character`],
  ['~keyword', tx`name contains keyword`],
  ['/regex/  or  re:regex', tx`RE2 regular expression, case-insensitive`],
  ['!rule', tx`exclusion: vetoes matches of the rules (drop: rules too)`],
  ['drop:rule', tx`block: connections to what any domain rule after drop: matches are rejected; beats include rules`],
  ['drop:or:(X, Y) / drop:and:(X, not:Y)', tx`block what an expression matches: or: = any of the names, and: = everything in it holds, not: = except this. A drop: rule like any other: for every device`],
  ['drop:asn:1234 / drop:cidr:1.2.3.0/24', tx`block an autonomous system or address range`],
  ['drop[type=pretend]:rule / drop[type=reject]:rule', tx`what the device sees of the blocked connection, for this rule: pretend = it opens and is never answered, reject = refused at once. Without type= the policy's "Blocked connections" setting applies. Also for drop:asn:/drop:cidr:, and with the other drop options (drop[ttl=10m;type=pretend]:rule).`],
  ['drop[blockdns=1]:rule', tx`also refuse the lookup of the name: the policy's devices are told that there is no such name, and no DNS server is asked. Without it a blocked name is still looked up. For names only, also in then:/else:/finally: actions; not with ttl, onlookup, share or set. A device that has the address from before can still connect`],
  ['drop[ttl=10m;share=kids]:rule', tx`drop session: blocked only for the device that looked the name up (and share= devices), until the TTL after its last blocked attempt (onlookup=1: after the lookup); plain drop: blocks for every device`],
  ['redirect:old.example.com;to:new.example.com', tx`connect to another server in place of the site's own: the policy's devices get the address of the site after to: when they look up the one before it. The app still says the old name, so a secure site needs a certificate for it there, unless the old name is on this policy's list of intercepted sites: the device then gets the router's certificate`],
  ['session:rule', tx`device session: what any domain rule after session: matches is routed only for the device that looked it up, until the session TTL after its last connection; not added to the policy's sets. Beats include rules; drop: and ! beat it`],
  ['session[ttl=10m;onlookup=1]:rule', tx`options: ttl (seconds or 90s, 10m, 1h) overrides the session TTL; onlookup=1 counts it from the lookup (lookups renew it, connections do not)`],
  ['route[ttl=-1;set=1|0|toggle]:… / drop[ttl=-1;set=…]:…', tx`a negative ttl never expires: each lookup turns the device's session for the addresses on (set=1, default), off (set=0) or flips it (toggle). Route/drop rules matching one lookup apply top to bottom: for an address the last one wins`],
  ['session[share=global,share=kids,share=10.6.0.2]:rule', tx`share the session with other devices (repeatable): global = every device of the policy, a device group, or a device (IP, subnet, MAC); a connection from any of them keeps it alive`],
  ['if:COND;then:ACTION;else:ACTION;finally:ACTION', tx`conditional rule (else: and finally: optional): if: names are routed for everyone. While a device has a live connection to an address of the if: names, its lookups of then: names get then:'s action, otherwise else: names get else:'s; finally: names get finally:'s action either way (the branch wins for a name in both)`],
  ['route[ttl=…]:EXPR / drop[ttl=…]:EXPR', tx`actions of then:/else:/finally:: route sessions through the tunnel, or drop sessions blocking the addresses, for that device (options as for session: ttl, onlookup, share). A plain route:EXPR always starts sessions`],
  ['route[matchreversedns=1]:EXPR', tx`also match addresses that no device looked up, by their reverse DNS name. The name is asked for through the policy's tunnel only and must lead back to the address, while the connection's first packets wait up to 2 seconds. Many addresses have no such name or only a general one, and a late answer counts from the next connection on: for addresses you know, cidr: and asn: are more exact`],
  ['not:X  and:(X, Y)  or:(X, Y)  (X, Y)', tx`expressions in if:, in actions and after route: and drop: (nestable; (X, Y) means and:); a rule may span lines: after a line ending in ;, before one starting with ; then: else: finally:, and inside open ( )`],
  ['extension:NAME / extension:NAME;is:WORD', tx`ask an extension, a script of your own (Library → Extensions), when no other rule of the policy decides: a match when it says yes, or this word. extension[onfail=block]:NAME blocks the connection if it gives no answer. Needs the experiment "Let the apps' engine choose the tunnel"; not in rule lists`],
  ['asn:2906', tx`autonomous system (all its announced prefixes)`],
  ['cidr:23.246.0.0/18', tx`address range or single IP (ip: also works)`],
  ['@name / @description / @source', tx`list metadata (rule lists)`],
  ['# text', 'comment']
];
function syntaxHelp() {
  return el('details', { class: 'small tw:my-1' }, el('summary', { class: 'muted tw:cursor-pointer' }, tx`Rule file syntax`),
    el('table', null, SYNTAX.map(function (r) { return el('tr', null, el('td', { class: 'mono' }, r[0]), el('td', null, r[1])); })),
    el('div', { class: 'muted' }, tx`Importing also converts AdGuard (||example.com^), hosts (0.0.0.0 example.com) and dnsmasq (server=/a/b/...) lines. With CNAME matching on, a rule also matches any name in the answer's CNAME chain.`));
}
var HISS = [
  ['@rules 2', tx`the first line: these rules are in version 2, called Hiss`],
  ['example.com', tx`the site and everything below it. =example.com is only this name, *.example.com and **.example.com, ~word and /regex/ work as in version 1`],
  ['!bank.example', tx`leaves a site out`],
  ['ads.example, ~tracker -> drop', tx`blocks. Before -> stands what a rule is for, behind it what is done; both can be several, with commas`],
  ['example.com -> route(for: 1h)', tx`through the tunnel, and for an hour after the last use`],
  ['connected(a.example) and b.example -> route', tx`only while the device is connected to another site`],
  ['a.example -> redirect(b.example)', tx`leads to another site or address`],
  ['203.0.113.0/24, AS2906', tx`addresses and networks`],
  ['if ~ads { … }', tx`rules that count only when something is so`],
  ['const cdn = (a.example|b.example)', tx`a name for something used more than once: $cdn`],
  ['fn ads_of(name: site) = **.$name and ~ads', tx`a name with parameters: ads_of(a.example) -> drop`],
  ['# text', tx`a comment`]
];
var HISS_SITES = [
  ['@rules 2', tx`the first line: these rules are in version 2, called Hiss`],
  ['example.com', tx`opens the site`],
  ['!bank.example', tx`leaves a site out`],
  ['shop.example/ads -> drop', tx`blocks everything below a path`],
  ['* and method == POST -> record', tx`marks requests in the live viewer`],
  ['example.com -> replace("old", "new")', tx`changes what the site sends`],
  ['example.com -> slow(delay: 1s)', tx`slows a site down`],
  ['var signed_in = false', tx`remembers a value for each device`],
  ['# text', tx`a comment`]
];
// From version 2.1 on both kinds of rules stand in one text.
var HISS_ONE = [['@rules 2.1', tx`the first line: these rules are in version 2.1 of Hiss`]].concat(HISS.slice(1, -1), [
  ['a.example -> route, prioritize(10)', tx`wins where two rules are for the same connection. The order of the lines does not count`],
  ['@place mitm { … }', tx`between the braces stand the MITM rules. They open the HTTPS traffic of their sites, such as these:`]], HISS_SITES.slice(1));
// From version 2.2 on the text names the rule lists too.
var HISS_22 = [['@rules 2.2', tx`the first line: these rules are in version 2.1 of Hiss`.replace('2.1', '2.2')]].concat(HISS_ONE.slice(1).map(function (r) { return [r[0].replace('for: 1h', 'for: idle 1h'), r[1]]; }));
HISS_22.splice(4, 0, ['use list "Ads"', tx`uses the rules of a rule list`], ['ads.example -> drop(cut: false)', tx`blocks new connections only. Without it, open ones end too`]);
// hissHelp is syntaxHelp for version 2 (of: '2', '2.1' or '2.2').
function hissHelp(sites, of) {
  of = of || '2';
  return el('details', { class: 'small tw:my-1' }, el('summary', { class: 'muted tw:cursor-pointer' }, of !== '2' ? tx`Rules in version 2.1`.replace('2.1', of) : tx`Rules in version 2`),
    el('table', null, (of === '2.2' ? HISS_22 : of === '2.1' ? HISS_ONE : sites ? HISS_SITES : HISS).map(function (r) { return el('tr', null, el('td', { class: 'mono' }, r[0]), el('td', null, r[1])); })),
    el('div', { class: 'muted' }, el('a', { href: 'https://github.com/irisariuan/snake-hiss/blob/main/LANGUAGE.md', target: '_blank', rel: 'noreferrer' }, tx`The whole language`),
      ' · ', tx`Ctrl+Space shows what can stand at the cursor. What the router cannot do is an error here.`));
}
// The choice of the version for the rules in an editor. now: what its text says ('1',
// '2', '2.1', '2.2'). how: note, had (the versions that it can go back to), and to(version),
// which changes it and may ask first.
function versionRow(now, how) {
  var is = now(), number = how.number(), names = { 1: tx`Version 1`, 2: tx`Version 2 (Hiss)`, '2.1': tx`Version 2.1 (Hiss)`, '2.2': tx`Version 2.1 (Hiss)`.replace('2.1', '2.2') };
  // The newest version takes the place of 2 once it is offered.
  var next = offersNewer() ? '2.2' : '2';
  var all = ['1', '2', '2.1', '2.2'].filter(function (v) { return v === '1' || v === is || (how.had || []).indexOf(v) >= 0 || v === next && v > is; });
  var box = el('span'), sel;
  function draw() {
    sel = select({ 'aria-label': tx`Version of the rules`, 'data-version': '', onchange: function (e) {
      var to = e.target.value;
      if (to === is) return;
      sel.value = is; // until it is done
      how.to(to).catch(function (e) { toast(e.message); });
    } }, all.map(function (v) { return el('option', { value: v, selected: v === is }, v === is && v === '2.2' ? names[v].replace('2.2', number) : names[v]); }));
    box.replaceChildren(sel);
  }
  draw();
  return { el: el('div', { class: 'tw:mb-1.5' }, el('div', { class: 'row' }, el('span', { class: 'small' }, tx`Version of the rules`), box), el('div', { class: 'small muted' }, how.note)),
    // The first line says it, so typing can change it.
    look: function () {
      var v = now(), n = how.number();
      if (v === is && n === number) return;
      is = v; number = n;
      if (all.indexOf(v) < 0) all = all.concat(v).sort();
      draw();
    } };
}
// What is not as it was in rules that the daemon wrote in version to (r: its answer).
function changedRules(r, to) {
  function part(title, items, cls) {
    if (!items.length) return null;
    return el('div', { class: 'tw:block tw:w-full tw:my-1.5' }, el('b', { class: 'tw:block ' + cls }, title), items.slice(0, 50).map(function (n) {
      return el('div', { class: 'small tw:my-1' }, n.rule || n.text ? el('div', { class: 'mono' }, shown((n.rule || n.text).slice(0, 200))) : null, el('div', { class: 'muted' }, n.message));
    }), items.length > 50 ? el('div', { class: 'small muted' }, tx`and ${items.length - 50} more`) : null);
  }
  var lost = r.notes.filter(function (n) { return n.lost; }), other = r.notes.filter(function (n) { return !n.lost; });
  return [part(to !== '2' ? tx`These no longer do the same` : tx`Not in version 2: only a comment stays`, lost, 'tw:text-bad'),
    part(to !== '2' ? tx`The router refuses these in version 2.1`.replace('2.1', to) : tx`The router refuses these in version 2`, r.errors, 'tw:text-bad'), part(tx`Good to know`, other, '')];
}
// toVersion has the daemon write rules in version 2, 2.1 or 2.2, and shows what is not the
// same. Gives null when the person does not want it, or when it cannot be.
function toVersion(to, q) {
  q.one = to === '2.1'; q.newest = to === '2.2';
  return api('POST', '/api/rulefile/convert', q).then(function (r) {
    if (r.stays) {
      return formBox(tx`These rules stay in their version: in version ${to} they would not do the same.`, r.notes.slice(0, 50).map(function (n) { return el('div', { class: 'small tw:my-1' }, n.message); }), { ok: tx`OK` }).then(function () { return null; });
    }
    if (!r.notes.length && !r.errors.length) return r;
    return formBox(to !== '2' ? tx`Change to version 2.1?\n\nNothing is saved yet. You see the new rules in the editor, and can go back while it is open.`.replace('2.1', to)
      : tx`Change to version 2?\n\nNothing is saved yet. You see the new rules in the editor, and can go back while it is open.`, changedRules(r, to),
      { ok: to !== '2' ? tx`Use version 2.1`.replace('2.1', to) : tx`Use version 2` }).then(function (yes) { return yes ? r : null; });
  });
}
// backTo asks before rules go back to an older version: nothing turns them into that.
// from: the version they are in. old: the rules as they were in the older one. Without them
// it is version 1, and empty.
function backTo(to, from, old, empty, question) {
  if (empty && old == null) return Promise.resolve(true);
  var ok = { ok: to === '2.1' ? tx`Use version 2.1` : to === '2' ? tx`Use version 2` : tx`Use version 1`, danger: true };
  return confirmBox(old == null ? question + '\n\n' + tx`Rules in version 2 cannot be turned into version 1.`
    : to === '1' ? tx`Go back to the rules in version 1?\n\nThey are as they were before you changed the version. What you wrote in version 2 is gone.`
      : tx`Go back to the rules in version ${to}?\n\nThey are as they were before you changed the version. What you wrote in version ${from} is gone.`, ok);
}
function opensText(n) { return n === 1 ? tx`Opens HTTPS: 1 rule` : n ? tx`Opens HTTPS: ${n} rules` : tx`Opens HTTPS: no rules`; }
// inVersion has a file's rules in the version of the editor (to); null: not wanted.
function inVersion(text, to, list) {
  var is = choiceOf(text);
  if (is === to) return Promise.resolve(text);
  if (is > to) { toast(is > '2' && !offersNewer() ? tx`This file is in a newer version of the rules than the rules here.` : tx`This file is in a newer version of the rules than the rules here. Choose a newer version first.`); return Promise.resolve(null); }
  return toVersion(to, { rules: text, sites: '', list: list, lists: [] }).then(function (r) { return r && r.rules; });
}
// before: called before the lines of a file are added.
function appendBtn(ed, list, before) {
  return btn(tx`Append file…`, function () {
    pickFile(function (text) {
      importText(text).then(function (r) { return inVersion(r.text, choiceOf(ed.get()), list); }).then(function (t) {
        if (t != null && before) before();
        if (t != null) ed.set(isNewer(t) ? joined(ed.get(), t) : ed.get().replace(/\n*$/, '\n\n') + (isHiss(t) ? bodyOf(t) : stripMeta(t)));
      }).catch(function (e) { toast(e.message); });
    });
  });
}
// esc makes text safe as HTML content and inside a quoted attribute.
function esc(s) { return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;'); }
function span(cls, text) { return text ? '<span class="t-' + cls + '">' + esc(text) + '</span>' : ''; }
// Highlight one line of the rule-file format.
function hlLine(line) {
  var m, lead = (/^\s*/.exec(line) || [''])[0], t = line.slice(lead.length);
  if (!t) return esc(line);
  if (t[0] === '#') return esc(lead) + span('com', t);
  if (t[0] === '@') { m = /^(@\S*)(.*)$/.exec(t); return esc(lead) + span('dir', m[1]) + span('str', m[2]); }
  if ((m = /^(asn:|cidr:|ip:)(.*)$/i.exec(t))) {
    var c = splitComment(m[2]);
    return esc(lead) + span('kw', m[1]) + span('num', c[0]) + span('com', c[1]);
  }
  var out = esc(lead);
  if (t[0] === '!') { out += span('neg', '!'); t = t.slice(1); }
  if (/(^|[\s(,;:\]])(route(\[[^\]]*\])?:|if:|then:|else:|finally:|and:|or:|not:)/i.test(t) || /^[();,]|^drop(\[[^\]]*\])?:\s*\(/i.test(t)) {
    // if:/route: rules and their continuation lines: keywords and punctuation.
    var rc = splitComment(t);
    return out + rc[0].split(/((?:route|drop)(?:\[[^\]]*\])?:|if:|then:|else:|finally:|and:|or:|not:|[(),;])/i).map(function (part) {
      if (!part) return '';
      if (/^drop(\[[^\]]*\])?:$/i.test(part)) return span('drop', part);
      if (/^(route(\[[^\]]*\])?:|if:|then:|else:|finally:|and:|or:|not:)$/i.test(part)) return span('sess', part);
      if (/^[(),;]$/.test(part)) return span('op', part);
      return /^\s*\//.test(part) ? span('re', part) : span('dom', part);
    }).join('') + span('com', rc[1]);
  }
  if ((m = /^(session(?:\[[^\]]*\])?:)(.*)$/i.exec(t))) { out += span('sess', m[1]); t = m[2]; }
  if ((m = /^(extension(?:\[[^\]]*\])?:)([^;#]*)(;\s*is:)?(.*)$/i.exec(t))) { cm = splitComment(m[4]); return out + span('sess', m[1]) + span('str', m[2]) + span('kw', m[3] || '') + span('str', cm[0]) + span('com', cm[1]); }
  if ((m = /^(drop(?:\[[^\]]*\])?:)(.*)$/i.exec(t))) {
    out += span('drop', m[1]); t = m[2];
    if ((m = /^(asn:|cidr:|ip:)(.*)$/i.exec(t))) { var dc = splitComment(m[2]); return out + span('kw', m[1]) + span('num', dc[0]) + span('com', dc[1]); }
  }
  if (t[0] === '/' || /^re:/i.test(t)) return out + span('re', t);
  var cm = splitComment(t); t = cm[0];
  if (t[0] === '~') out += span('kw', '~') + span('str', t.slice(1));
  else {
    if (t[0] === '=' || t[0] === '.') { out += span('op', t[0]); t = t.slice(1); }
    out += t.split(/(\*\*|\*|\?)/).map(function (part) { return /^(\*\*|\*|\?)$/.test(part) ? span('wild', part) : span('dom', part); }).join('');
  }
  return out + span('com', cm[1]);
}
// hlSite is hlLine for the list of intercepted sites: COMMAND[options]:SITE;key:VALUE.
// A value ends at a semicolon or a comment, but not in quotation marks.
var SITE_VALUE = new RegExp('^\\s*(?:' + QUOTED + ')?(?:\\\\.|(?! #)[^;\\\\])*');
function hlSite(line) {
  var m = /^(\s*)(!\s*)?/.exec(line), rest = line.slice(m[0].length), head = siteHead(rest);
  if (!head) return hlLine(line);
  rest = rest.slice(head.length);
  var site = /^(?:(?! #)[^;])*/.exec(rest)[0], out = '', k, v;
  rest = rest.slice(site.length);
  while ((k = /^;\s*(?:text|to|field|value|body|set|add|delete|run)\s*:/i.exec(rest))) {
    v = SITE_VALUE.exec(rest = rest.slice(k[0].length))[0];
    out += span('kw', k[0]) + span('str', v);
    rest = rest.slice(v.length);
  }
  return esc(m[1]) + span('neg', m[2] || '') + span(/^drop/i.test(head) ? 'drop' : 'sess', head) + hlLine(site) + out +
    (/^ #/.test(rest) ? span('com', rest) : esc(rest));
}
function splitComment(t) { var i = t.indexOf(' #'); return i < 0 ? [t, ''] : [t.slice(0, i), t.slice(i)]; }

// ruleEditor builds a highlighted editor for the rule-file format with
// line numbers, live validation via the API, a name tester and Ctrl+S.
function ruleEditor(opt) {
  var wrap = el('div', { class: 'redit', style: 'height:' + (opt.height || 280) + 'px' });
  var gutter = el('div', { class: 'redit-gut' });
  var hl = el('pre', { class: 'redit-hl', 'aria-hidden': 'true' });
  var ta = textArea({ class: 'redit-ta', spellcheck: 'false', wrap: 'off', autocapitalize: 'off', autocomplete: 'off', placeholder: opt.placeholder || '' });
  ta.value = opt.value || '';
  wrap.appendChild(gutter); wrap.appendChild(hl); wrap.appendChild(ta);
  var status = el('div', { class: 'small redit-status' });
  var issues = el('div', { class: 'small' });
  if (opt.id) ta.id = opt.id;
  var testIn = textInput({ placeholder: tx`test a name against these rules`, 'aria-label': tx`test a name against these rules`, class: 'tw:flex-1 tw:min-w-[180px]' });
  var testOut = el('span', { class: 'small' });
  var errLines = {}, warnLines = {}, last = null, timer = null, seq = 0;
  var read = null; // the text in Hiss that the daemon read last, with its colours
  function paint() {
    var ls = ta.value.split('\n'), colours = isHiss(ls) ? coloursFor(ls, read) : null;
    hl.innerHTML = ls.map(function (l, i) {
      var cls = errLines[i + 1] ? ' class="l-err"' : warnLines[i + 1] ? ' class="l-warn"' : '';
      return '<div' + cls + '>' + ((colours ? pieces(l, colours[i]).map(function (x) { return x[0] ? span(x[0], x[1]) : esc(x[1]); }).join('') : opt.sites ? hlSite(l) : hlLine(l)) || ' ') + '</div>';
    }).join('') + '<div> </div>';
    gutter.innerHTML = ls.map(function (l, i) {
      var n = i + 1, cls = errLines[n] ? 'g-err' : warnLines[n] ? 'g-warn' : '';
      return '<div class="' + cls + '" title="' + esc(errLines[n] || warnLines[n] || '') + '">' + n + '</div>';
    }).join('') + '<div> </div>';
    sync();
  }
  function sync() { hl.scrollTop = ta.scrollTop; hl.scrollLeft = ta.scrollLeft; gutter.scrollTop = ta.scrollTop; }
  function jump(line) {
    var ls = ta.value.split('\n'), pos = 0;
    for (var i = 0; i < line - 1 && i < ls.length; i++) pos += ls[i].length + 1;
    ta.focus(); ta.setSelectionRange(pos, pos + (ls[line - 1] || '').length);
    ta.scrollTop = Math.max(0, (line - 4) * 18);
    sync();
  }
  function check() {
    var my = ++seq, sent = ta.value;
    return api('POST', '/api/rulefile/parse', { text: sent, name: testIn.value.trim(), convert: false, list: !!opt.list, sites: !!opt.sites, old: !!opt.old, lists: opt.lists ? opt.lists() : undefined, of: !opt.of ? undefined : testIn.value.trim() ? opt.of() : {} }).then(function (r) {
      if (my !== seq) return r;
      last = r; errLines = {}; warnLines = {};
      read = r.colours ? { lines: sent.split('\n'), colours: r.colours } : null;
      (r.errors || []).forEach(function (e) { errLines[e.line] = e.message; });
      (r.warnings || []).forEach(function (w) { warnLines[w.line] = w.message; });
      paint();
      var f = r.file || {}, k = r.kinds || {};
      var kinds = Object.keys(k).sort().map(function (x) { return k[x] + ' ' + x; }).join(', ');
      status.innerHTML = '';
      status.appendChild(el('span', null,
        (r.errors || []).length ? badge(r.errors.length === 1 ? tx`1 error` : tx`${r.errors.length} errors`, 'bad') : badge(tx`valid`, 'ok'), ' ',
        el('span', { class: 'muted' }, (opt.sites ? [kinds || tx`no domain rules`] : [kinds || tx`no domain rules`, tx`${(f.asns || []).length} ASNs`, tx`${(f.cidrs || []).length} CIDRs`]).join(' · ') +
          (r.inspector ? tx` · needs DNS inspection` : ''))));
      issues.innerHTML = '';
      (r.errors || []).concat(r.warnings || [], r.notes || []).slice(0, 30).forEach(function (e) {
        var isErr = (r.errors || []).indexOf(e) >= 0, isNote = (r.notes || []).indexOf(e) >= 0;
        issues.appendChild(el('div', { class: 'redit-issue ' + (isErr ? 'tw:text-bad' : isNote ? 'muted' : 'tw:text-warn'), 'data-note': isNote ? '' : null, onclick: function () { if (e.line) jump(e.line); } },
          e.line ? tx`line ${e.line}: ${e.message}` : e.message));
      });
      testOut.innerHTML = '';
      if (r.result) {
        var x = r.result;
        testOut.appendChild(x.matched ? badge(tx`match: ${x.rule}`, 'ok') : x.excluded ? badge(tx`excluded by ${x.excluded}`, 'warn') : badge(tx`no match`));
      }
      if (r.mitm_result && r.mitm) {
        var m = r.mitm_result;
        add(testOut, [' ', m.matched ? badge(tx`HTTPS opened by ${m.rule}`, 'ok') : m.excluded ? badge(tx`HTTPS left alone by ${m.excluded}`, 'warn') : badge(tx`HTTPS not opened`)]);
      }
      if (opt.onCheck) opt.onCheck(r);
      return r;
    }).catch(function (e) { status.textContent = e.message; });
  }
  function schedule() { clearTimeout(timer); timer = setTimeout(check, 300); }
  // Suggestions for the rule at the cursor, from the daemon, which asks the
  // parser of the rules. SG_LINES lines above the cursor are enough for a
  // rule over several lines, so a long list is not sent at every key.
  // One in Hiss is, up to HISS_MAX: names are made further up, and in version 2.1
  // further down too. There the place counts as well, so a part of it is never sent.
  var SG_LINES = 100, SG_MAX = 10000, HISS_MAX = 50000, NEWER_MAX = 200000;
  var sgTimer = null, sgSeq = 0, asking = false, picking = false;
  var sg = suggestions(ta, {
    label: tx`Suggestions`,
    // Where a character of the text is: the coloured copy shows it.
    rect: function (at) {
      var before = ta.value.slice(0, at), line = hl.children[before.split('\n').length - 1];
      if (!line) return null;
      var left = at - (before.lastIndexOf('\n') + 1), walk = document.createTreeWalker(line, NodeFilter.SHOW_TEXT), n, r = document.createRange();
      while ((n = walk.nextNode())) {
        if (left <= n.length) {
          // Of a whole character: not every browser places an empty range.
          var end = left === n.length;
          r.setStart(n, end ? left - 1 : left); r.setEnd(n, end ? left : left + 1);
          var b = r.getBoundingClientRect(), x = end ? b.right : b.left;
          return { left: x, right: x, width: 0, top: b.top, bottom: b.bottom };
        }
        left -= n.length;
      }
      return null;
    },
    choose: function (it) {
      var end = ta.selectionStart;
      ta.setSelectionRange(it.start, end);
      // As typed, so that Undo takes it back; it fires the input event.
      picking = true;
      if (!document.execCommand('insertText', false, it.text)) {
        ta.setRangeText(it.text, it.start, end, 'end');
        ta.dispatchEvent(new Event('input', { bubbles: true }));
      }
      picking = false;
      // A rule word, an option or its value goes on: offer what comes next.
      if (it.kind === 'value' || /[:=([;]$/.test(it.text)) suggest(0); else noSuggest();
    }
  });
  function noSuggest() { clearTimeout(sgTimer); sgSeq++; asking = false; sg.hide(); }
  // Where a rule can go on in the next line, Enter must stay a new line
  // until a word is started: after ( , ; but not among options in [ ].
  function newLineFits(text, at) {
    var line = text.slice(text.lastIndexOf('\n', at - 1) + 1, at);
    return line.lastIndexOf('[') <= line.lastIndexOf(']') && /(^|[(,;\s])$/.test(line);
  }
  function suggest(wait, asked) {
    clearTimeout(sgTimer);
    var my = ++sgSeq;
    asking = true;
    sgTimer = setTimeout(function () {
      var text = ta.value, at = ta.selectionStart;
      if (at !== ta.selectionEnd || document.activeElement !== ta) { sg.hide(); return; }
      var from = at, to = text.indexOf('\n', at);
      for (var i = 0; i <= SG_LINES && from > 0; i++) from = text.lastIndexOf('\n', from - 1);
      from = i > SG_LINES ? from + 1 : 0;
      if (to < 0) to = text.length;
      var hiss = isHiss(text);
      if (isNewer(text)) {
        if (text.length > NEWER_MAX) { sg.hide(); return; }
        from = 0; to = text.length;
      } else if (hiss && to <= HISS_MAX) from = 0;
      else if (to - from > SG_MAX) { // very long lines: this one alone
        from = text.lastIndexOf('\n', at - 1) + 1;
        if (at === 0) from = 0;
        if (to - from > SG_MAX) { sg.hide(); return; }
      }
      api('POST', '/api/rulefile/suggest', { text: text.slice(from, to), cursor: at - from, list: !!opt.list, sites: !!opt.sites, policy: !!opt.of, hiss: hiss }).then(function (r) {
        if (my !== sgSeq || ta.value !== text || ta.selectionStart !== at || document.activeElement !== ta) return;
        asking = false;
        sg.show(r.items.map(function (it) { return Object.assign({ start: from + r.start }, it); }), from + r.start, asked || r.start < r.end || !newLineFits(text, at));
      }).catch(function () { if (my === sgSeq) sg.hide(); });
    }, wait);
  }
  ta.addEventListener('input', function (e) {
    paint(); schedule(); if (opt.onChange) opt.onChange(ta.value);
    if (picking) return;
    // For letters typed, and for a correction while the list is open or on
    // its way.
    var open = sg.open() || asking;
    sg.narrow();
    if (/^insert(Composition)?Text$/.test(e.inputType) && /\S$/.test(e.data || '') || /^delete/.test(e.inputType) && open) suggest(120);
    else noSuggest();
  });
  // Rules with a first line of their own, or one that says where they go: in a text in
  // version 2.1 they go where that says. In place of all of it they are a new text.
  ta.addEventListener('paste', function (e) {
    var t = e.clipboardData && e.clipboardData.getData('text/plain'), from = ta.selectionStart, to = ta.selectionEnd;
    if (!t || !isNewer(ta.value) || versionOf(t) === '1' && !/^\s*@place\b/.test(t) || !(ta.value.slice(0, from) + ta.value.slice(to)).trim()) return;
    e.preventDefault();
    t = toAdd(t.replace(/\r\n?/g, '\n'));
    if (!document.execCommand('insertText', false, t)) {
      ta.setRangeText(t, from, to, 'end');
      ta.dispatchEvent(new Event('input', { bubbles: true }));
    }
  });
  // The cursor went elsewhere.
  ta.addEventListener('pointerdown', noSuggest);
  ta.addEventListener('blur', noSuggest);
  ta.addEventListener('scroll', sync);
  ta.addEventListener('keydown', function (e) {
    if (sg.key(e)) return;
    if (/^(Arrow|Home$|End$|Page|Enter$|Escape$)/.test(e.key)) noSuggest();
    if (e.ctrlKey && !e.metaKey && !e.altKey && e.code === 'Space') { e.preventDefault(); suggest(0, true); return; }
    if ((e.ctrlKey || e.metaKey) && e.key === 's') { e.preventDefault(); if (opt.onSave) opt.onSave(); }
    if (e.key === 'Tab' && !e.shiftKey) {
      e.preventDefault();
      var a = ta.selectionStart; ta.setRangeText('  ', a, ta.selectionEnd, 'end'); paint(); schedule(); if (opt.onChange) opt.onChange(ta.value);
    }
  });
  testIn.addEventListener('input', schedule);
  paint();
  setTimeout(check, 0);
  var root = el('div', null, wrap, status, issues, el('div', { class: 'row tw:mt-1' }, testIn, testOut));
  return {
    el: root,
    get: function () { return ta.value; },
    // keep: lines came behind what someone types, whose cursor stays.
    set: function (v, keep) { var at = [ta.selectionStart, ta.selectionEnd]; noSuggest(); ta.value = v; if (keep) ta.setSelectionRange(at[0], at[1]); paint(); check(); if (opt.onChange) opt.onChange(v); },
    check: check,
    last: function () { return last; },
    // clean: what else to take out of the tidied text.
    tidy: function (clean) {
      var sent = ta.value, self = this;
      return check().then(function (r) {
        if (ta.value !== sent || !root.isConnected) return; // typed on meanwhile, or redrawn: that text stays
        if (r && r.formatted != null) self.set(clean ? clean(r.formatted) : r.formatted);
        else toast(tx`Fix the errors first`);
      });
    }
  };
}
function download(name, text) {
  var a = el('a', { href: URL.createObjectURL(new Blob([text], { type: 'text/plain' })), download: name });
  document.body.appendChild(a); a.click(); setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
}
function fileName(n) { return (n || 'rules').replace(/[^A-Za-z0-9._-]/g, '_') + '.rules'; }
function pickFile(cb, accept) {
  var inp = el('input', { type: 'file', accept: accept || '.rules,.txt,.list,.conf,.ovpn,text/plain', class: 'tw:hidden' });
  inp.addEventListener('change', function () {
    var f = inp.files[0];
    if (!f) return;
    if (f.size > 4 * 1024 * 1024) { toast(tx`File larger than 4 MB`); return; }
    var rd = new FileReader();
    rd.onload = function () { cb(String(rd.result), f.name); inp.remove(); };
    rd.readAsText(f);
  });
  document.body.appendChild(inp); inp.click();
}
// importText converts foreign formats and returns canonical rule-file text.
// quiet: the caller says what was left out, with tell().
function importText(text, quiet) {
  return api('POST', '/api/rulefile/parse', { text: text, convert: true, list: true }).then(function (r) {
    var f = r.file;
    var msg = [];
    if (r.converted) msg.push(tx`converted ${r.converted} line(s) from other formats`);
    // One in version 2 is taken as it is: the editor shows what is wrong.
    if ((r.errors || []).length && r.version !== 2) msg.push(tx`skipped ${r.errors.length} invalid line(s)`);
    function tell() { if (msg.length) toast(msg.join(', ')); }
    if (!quiet) tell();
    return { file: f, text: formatFile(f), left: (r.errors || []).length, tell: tell };
  });
}
// formatFile mirrors rulefile.Format for client-side export.
function formatFile(f) {
  if (isHiss(f.domains || [])) return fileOf(f);
  var out = ['# snake rules v1'];
  if (f.name) out.push('@name ' + f.name);
  if (f.description) out.push('@description ' + f.description);
  if (f.source) out.push('@source ' + f.source);
  if ((f.domains || []).length) { out.push(''); out = out.concat(f.domains); }
  if ((f.asns || []).length) { out.push(''); out = out.concat(f.asns.slice().sort(function (a, b) { return a - b; }).map(function (a) { return 'asn:' + a; })); }
  if ((f.cidrs || []).length) { out.push(''); out = out.concat(f.cidrs.map(function (c) { return 'cidr:' + c; })); }
  return out.join('\n') + '\n';
}
// policyRulesText renders a policy's own rules (no header) for its editor.
function policyRulesText(p) {
  var out = (p.domains || []).slice();
  if ((p.asns || []).length) { if (out.length) out.push(''); out = out.concat(p.asns.map(function (a) { return 'asn:' + a; })); }
  if ((p.cidrs || []).length) { if (out.length) out.push(''); out = out.concat(p.cidrs.map(function (c) { return 'cidr:' + c; })); }
  return out.join('\n');
}

// ---------- rule lists ----------
function listUsers(name) {
  return (state.cfg.policies || []).filter(function (p) { return (p.lists || []).indexOf(name) >= 0; }).map(function (p) { return p.name; });
}
function ruleCount(l) { return countRules(l.domains || []); }
// Has the policies on this page, which may have other lists than the saved ones, follow
// a list that got another name or is gone.
function followLists(was, now) {
  function without(a, b) { return a.map(function (l) { return l.name; }).filter(function (n) { return !b.some(function (l) { return l.name === n; }); }); }
  var gone = without(was, now), come = without(now, was), ed = state.edit, same = ed && !policyChanged();
  if (!gone.length) return;
  function inText(t) { return gone.length === 1 && come.length === 1 ? renamedList(t, gone[0], come[0]) : withLists(t, listsIn(t).filter(function (n) { return gone.indexOf(n) < 0; }), gone.concat(listsIn(t))); }
  state.cfg.policies.concat(ed ? ed.p : []).forEach(function (p) {
    if (gone.length === 1 && come.length === 1) p.lists = p.lists.map(function (n) { return n === gone[0] ? come[0] : n; });
    else p.lists = p.lists.filter(function (n) { return gone.indexOf(n) < 0; });
    if (namesLists(p.domains)) p.domains = inText(p.domains).split('\n');
  });
  if (ed && ed.rules != null && namesLists(ed.rules)) ed.rules = inText(ed.rules);
  Object.values(ed && ed.had || {}).forEach(function (h) { h.lists = h.lists.map(function (n) { return gone.length === 1 && come.length === 1 && n === gone[0] ? come[0] : n; }); });
  if (same && ed.was != null) ed.was = policyDraft(ed);
}
function adoptConfig(r) {
  var c = r.config;
  // Take the server's rule lists (and list references) without dropping
  // unsaved edits elsewhere.
  var lists = fix(c).rule_lists;
  if (state.dirty) {
    // Only the list is new: what this page has may still be saved.
    if (r.before === state.cfg.revision) state.cfg.revision = c.revision;
    followLists(state.cfg.rule_lists, lists);
    state.cfg.rule_lists = lists;
    state.cfg.extensions = c.extensions;
    state.cfg.mitm_lists = c.mitm_lists;
    var byId = {};
    c.policies.forEach(function (p) { byId[p.id] = p; });
    state.cfg.policies.forEach(function (p) {
      var now = byId[p.id];
      if (!now) return;
      keepYes(p, (now.platform.mitm_agreed || []).map(function (m) { return { mark: m }; }));
    });
  } else state.cfg = c;
}
// What the person said yes to of the MITM rules of the policy's rule lists, as marks.
function agreedOf(p) { return p.platform.mitm_agreed || []; }
function setAgreed(p, marks) { if (marks.length) p.platform.mitm_agreed = marks; else delete p.platform.mitm_agreed; }
// now: the marks of those rules as they are now (keptYes).
function keepYes(p, now) { if (agreedOf(p).length) p.platform.mitm_agreed = keptYes(agreedOf(p), now); }
// How the mark of rules begins: the rest is about the connections that they are for.
function marked(mark) { return mark.split('-')[0]; }
// The same for the policy in the editor: a yes stays while the person changes its other
// rules. Not one that was none already when the policy was opened (ed.yes: those that were).
function keepListYes(ed, lists) {
  var p = ed.p, same = !policyChanged();
  ed.yes = ed.yes || {};
  lists.forEach(function (l) { if (agreedOf(p).indexOf(l.mark) >= 0) ed.yes[marked(l.mark)] = true; });
  keepYes(p, lists.filter(function (l) { return ed.yes[marked(l.mark)]; }));
  if (same && ed.was != null) ed.was = policyDraft(ed);
}
// The rule lists of a saved policy whose MITM rules wait for a yes.
function waitingOf(p) {
  return ((state.rules || {}).waiting || []).filter(function (w) { return w.policy === p.id && p.lists.indexOf(w.list) >= 0 && agreedOf(p).indexOf(w.mark) < 0; });
}
// Shows a rule list and asks whether its MITM rules are to be used. waiting: for which
// policies, [{ policy, name, mark }]. Gives those with a yes.
function askMITM(list, waiting) {
  return api('GET', '/api/lists/' + encodeURIComponent(list) + '/mitm').then(function (r) {
    // A yes is for what is shown here.
    var fits = waiting.filter(function (w) { return w.mark.split('-')[0] === r.rules; });
    if (!fits.length) throw new Error(tx`The MITM rules of this rule list changed meanwhile. Look at them again.`);
    var ticks = fits.map(function (w) { return checkbox({ checked: fits.length === 1 }); });
    var code = el('div', { class: 'xt-code', tabindex: '0', style: 'max-height:320px' }, r.lines.length > 3000 ? el('div', null, r.lines.map(shown).join('\n'))
      : r.lines.map(function (l, i) {
        var parts = r.colours && r.colours[i] || [];
        return el('div', null, l ? pieces(l, parts).map(function (x) { return el('span', { class: x[0] ? 't-' + x[0] : null }, shown(x[1])); }) : ' ');
      }));
    return formBox((fits.length === 1 ? tx`Use the MITM rules of “${list}” in the policy “${fits[0].name}”?` : tx`Use the MITM rules of “${list}” in these policies?`) + '\n\n'
      + tx`They stand in @place mitm below. With them the router opens the HTTPS traffic of sites: it can read and change it. Snake asks again when they change.`,
    [fits.length === 1 ? null : el('div', { class: 'tw:w-full tw:mb-1.5' }, fits.map(function (w, i) { return el('label', { class: 'chk' }, ticks[i], ' ' + w.name); })), el('div', { class: 'tw:block tw:w-full' }, code)],
    { ok: tx`Use them`, cancel: tx`Not now` }).then(function (yes) { return yes ? fits.filter(function (w, i) { return ticks[i].checked; }) : []; });
  });
}
// askMITM for saved policies: the router notes the yes at once.
function answerMITM(list, waiting) {
  return askMITM(list, waiting).then(function (yes) {
    return yes.reduce(function (before, w) {
      return before.then(function () {
        return api('POST', '/api/lists/' + encodeURIComponent(list) + '/mitm', { policy: w.policy, mark: w.mark }).then(function (r) {
          adoptConfig(r);
          // Also where the page has the policy with changes that are not saved.
          var ed = state.edit, same = ed && !policyChanged();
          [policyByID(w.policy), ed && ed.p.id === w.policy ? ed.p : null].forEach(function (p) {
            if (p && agreedOf(p).indexOf(w.mark) < 0) setAgreed(p, agreedOf(p).concat(w.mark));
          });
          if (same && ed.was != null) ed.was = policyDraft(ed);
        });
      });
    }, Promise.resolve()).then(function () {
      if (!yes.length) return;
      render();
      toast(tx`The MITM rules of ${list} are used now`);
    });
  }).catch(listFailed).then(askRules);
}
// What waits (text), with the button to look at it.
function waitsFor(list, waiting, text) {
  return el('div', { class: 'small tw:text-warn', 'data-waits': list }, text, ' ', btn(tx`Review…`, function () { answerMITM(list, waiting); }, 'btn-sm'));
}
// A failed change of a list may be saved all the same (it could not be
// applied): the answer then has the new configuration.
function listFailed(e) {
  if (e.body && e.body.config) { adoptConfig(e.body); render(); }
  toast(e.message);
}
function viewExt(b) {
  viewExtensions(b, { state: state, api: api, btn: btn, ask: ask, toast: toast, render: render, adopt: adoptConfig, failed: listFailed, pickFile: pickFile,
    check: function (label, fn, on) { return el('label', { class: 'chk' }, checkbox({ checked: !!on, onchange: function (e) { fn(e.target.checked); } }), ' ' + label); },
    goTo: openPage,
    newer: offersNewer(),
    requests: function () { return live.events; } });
}
function viewLists(b) {
  if (state.listEdit) return viewListEditor(b);
  var h = { state: state, api: api, btn: btn, ask: ask, toast: toast, render: render, adopt: adoptConfig, failed: listFailed, pickFile: pickFile, ruleEditor: ruleEditor };
  if (state.mitmEdit) return editMITMList(b, h);
  viewRuleLists(b, h);
}
function listWaits(l) {
  var w = state.cfg.policies.reduce(function (all, p) { return all.concat(waitingOf(p).filter(function (w) { return w.list === l.name; })); }, []);
  return w.length ? waitsFor(l.name, w, tx`Its MITM rules wait for your yes: ${w.map(function (x) { return x.name; }).join(', ')}`) : null;
}
// Lists for the MITM card of a policy can be made.
function mayListMITM() { return !!state.expAvail || state.cfg.mitm_lists.length > 0; }
// Opens what was read as the kind of list that fits it: one for the MITM card only when
// that leaves fewer lines out. from: what the daemon reads it from, { text } or { url }.
function openRead(text, name, source, from) {
  return importText(text, true).then(function (r) {
    var f = r.file, left = f.domains.concat(f.asns, f.cidrs).length ? r.left : Infinity;
    if (!f.source && source) f.source = source;
    if (!f.name) f.name = name;
    var le = { orig: '', text: formatFile(f) };
    le.read = le.text;
    function rules() { r.tell(); state.listEdit = le; }
    if (isHiss(text) || !mayListMITM()) return rules();
    return api('POST', '/api/mitm/lists/read', from).then(function (m) {
      le.mitm = draftOf(m, name, source);
      if ((m.left_out_count || 0) >= left) return rules();
      state.mitmEdit = left === Infinity ? le.mitm : Object.assign({}, le.mitm, { rules: le });
    }, function (e) { le.refused = e.message; rules(); });
  }).then(function () { render(); window.scrollTo(0, 0); }).catch(function (e) { toast(e.message); });
}
function viewRuleLists(b, h) {
  var lists = state.cfg.rule_lists;
  b.appendChild(el('p', { class: 'muted small' }, tx`Rule lists are rules that several policies can use. Import them from a file or URL, edit them here, and choose them in a policy.`));
  var urlIn = urlInput({ placeholder: 'https://example.com/streaming.rules', size: 40, 'aria-label': tx`Address of a rule file` });
  b.appendChild(el('div', { class: 'row tw:mb-2.5' },
    btn(tx`+ New list`, function () { state.listEdit = { orig: '', text: '# snake rules v1\n@name New list\n@description \n\n' }; render(); }, 'pri'),
    btn(tx`Import file…`, function () {
      pickFile(function (text, fname) {
        openRead(text, fname.replace(/\.[^.]+$/, ''), '', { text: text });
      });
    }),
    urlIn, btn(tx`Import URL`, function () {
      var u = urlIn.value.trim();
      if (!u) return;
      api('POST', '/api/rulefile/fetch', { url: u }).then(function (r) {
        return openRead(r.text, u.replace(/[?#].*/, '').replace(/^.*\//, '').replace(/\.[^.]+$/, '') || 'imported', u, { url: u });
      }).catch(function (e) { toast(e.message); });
    })));
  if (!lists.length && !state.cfg.mitm_lists.length) { b.appendChild(el('p', { class: 'muted' }, tx`No rule lists yet.`)); return; }
  b.appendChild(el('div', { class: 'scroll' }, el('table', null,
    el('tr', null, [tx`List`, tx`Contents`, tx`Used by`, tx`Source`, unseen(tx`Actions`)].map(function (t) { return el('th', null, t); })),
    lists.map(function (l) {
      return el('tr', null,
        el('td', null, el('b', null, l.name), l.description ? el('div', { class: 'small muted' }, l.description) : null),
        el('td', { class: 'small' }, isHiss(l.domains) ? [tx`${ruleCount(l)} rules`, ' ', badge(isNewer(l.domains) ? tx`version 2.1`.replace('2.1', numberOf(l.domains)) : tx`version 2`), listWaits(l)] : tx`${ruleCount(l)} rules · ${l.asns.length} ASNs · ${l.cidrs.length} CIDRs`),
        el('td', { class: 'small' }, listUsers(l.name).join(', ') || el('span', { class: 'muted' }, tx`unused`)),
        el('td', { class: 'small mono' }, l.source || ''),
        el('td', { class: 'row' },
          btn(tx`Edit`, function () { state.listEdit = { orig: l.name, text: formatFile(l) }; render(); }),
          btn(tx`Export`, function () { download(fileName(l.name), formatFile(l)); }),
          l.source ? btn(tx`Refresh`, function () {
            api('POST', '/api/lists/' + encodeURIComponent(l.name) + '/refresh').then(function (r) {
              adoptConfig(r);
              var msg = [tx`Refreshed ${l.name}`], n = (r.warnings || []).length;
              if (r.skipped) msg.push(tx`skipped ${r.skipped} invalid line(s)`);
              if (n) msg.push(tx`${n} line(s) with a warning`);
              toast(msg.join(', ')); render();
              return r.waiting && r.waiting.length ? answerMITM(l.name, r.waiting) : askRules();
            }).catch(listFailed);
          }) : null,
          btn(tx`Delete`, function () {
            ask(tx`Delete rule list ${l.name}?`, function () {
              api('DELETE', '/api/lists/' + encodeURIComponent(l.name)).then(function (r) { adoptConfig(r); render(); }).catch(listFailed);
            }, { ok: tx`Delete`, danger: true });
          }, 'danger')));
    }), mitmRows(h))));
  mitmBelow(b, h);
}
function viewListEditor(b) {
  var le = state.listEdit;
  var v = choiceOf(le.text);
  var mitm = el('div', { class: 'small muted', role: 'status' });
  var ed = ruleEditor({ value: le.text, height: 420, list: true, onChange: function (v) { le.text = v; le.changed = true; version.look(); }, onSave: save,
    onCheck: function (r) { mitm.textContent = !r.mitm ? '' : opensText(r.mitm) + '. ' + tx`Each policy that uses this list asks you once before these rules count.`; } });
  le.had = le.had || {}; // the texts before the version was changed, by their version
  var version = versionRow(function () { return choiceOf(ed.get()); }, {
    number: function () { return numberOf(ed.get()); },
    had: Object.keys(le.had), note: v > '2' || offersNewer() ? tx`A list in version 2 or newer can only be used by policies in version 2 or newer.` : tx`A list in version 2 can only be used by policies in version 2.`,
    to: function (to) {
      var was = ed.get(), from = choiceOf(was);
      if (to > from) return toVersion(to, { rules: was, list: true }).then(function (r) { if (r) { le.had[from] = was; put(r.rules); } });
      var f = (ed.last() && ed.last().file) || {}, old = le.had[to];
      return backTo(to, from, old, isBlank(was), tx`Empty this list and begin again in version 1?`).then(function (yes) {
        if (!yes) return;
        delete le.had[to];
        put(old != null ? old : formatFile({ name: f.name || le.orig || 'New', description: f.description, source: f.source }));
      });
    } });
  function put(text) { le.text = text; le.changed = true; render(); }
  // Lines of a file, as the daemon read them for the rules (staysRules).
  function fromFile() { le.read = ''; le.mitm = le.refused = null; }
  function save() {
    if (le.saving) return; // kept in le: the page may redraw meanwhile
    le.saving = true;
    var name = encodeURIComponent(le.orig || 'new');
    var sent = le.text = ed.get();
    api('PUT', '/api/lists/' + name + (le.orig ? '' : '?new=1'), { text: sent }).then(function (r) {
      adoptConfig(r);
      le.orig = r.list;
      le.changed = le.text !== sent; // typed on meanwhile, maybe in a redrawn editor
      toast(tx`Saved rule list ${le.orig} and applied`);
      le.saving = false;
      if (r.waiting && r.waiting.length) return answerMITM(r.list, r.waiting);
      askRules();
    }).catch(function (e) {
      le.saving = false;
      if (e.body && e.body.config) { le.orig = e.body.list; le.changed = le.text !== sent; }
      listFailed(e);
    });
  }
  b.appendChild(el('h3', null, le.orig ? tx`Edit rule list ${le.orig}` : tx`New rule list`));
  // From version 2.1 on, one list has the rules for both.
  if (!le.orig && v === '1' && mayListMITM()) b.appendChild(kindRow(false, function () { var no = staysRules(le, ed.get()); if (no) toast(no); else if (!le.saving) { state.mitmEdit = toMITM(le, ed.get()); state.listEdit = null; } render(); }));
  b.appendChild(version.el);
  b.appendChild(v === '1' ? syntaxHelp() : hissHelp(false, v));
  b.appendChild(el('div', { class: 'row tw:mb-1.5' },
    btn(tx`Import file…`, function () { pickFile(function (text) { importText(text).then(function (r) { var is = versionOf(r.text), here = versionOf(ed.get()); return inVersion(r.text, is > here ? is : here, true); }).then(function (t) { if (t != null) { fromFile(); put(mergeMeta(ed.last(), t)); } }).catch(function (e) { toast(e.message); }); }); }),
    appendBtn(ed, true, fromFile),
    btn(tx`Tidy`, function () { ed.tidy(); }),
    btn(tx`Export`, function () { var f = ed.last() && ed.last().file; download(fileName((f && f.name) || le.orig), ed.get()); }),
    el('span', { class: 'muted small' }, tx`Ctrl+S saves`)));
  b.appendChild(mitm);
  b.appendChild(ed.el);
  b.appendChild(el('div', { class: 'row tw:mt-2.5' },
    btn(tx`Back`, function () {
      function back() { state.listEdit = null; render(); }
      if (le.changed) ask(tx`Discard unsaved changes to this list?`, back, { ok: tx`Discard`, danger: true }); else back();
    }),
    btn(tx`Save & apply`, save, 'pri'),
    le.orig && listUsers(le.orig).length ? el('span', { class: 'muted small' }, tx`Used by: ${listUsers(le.orig).join(', ')}`) : null));
}
// Keep the current list's name when importing over it.
function mergeMeta(last, text) {
  return withName(text, last && last.file && last.file.name);
}
function stripMeta(text) { return isHiss(text) ? text : text.split('\n').filter(function (l) { return !/^(# snake rules v1|@)/.test(l); }).join('\n').replace(/^\n+/, ''); }

// ---------- policies ----------
// The snake app on a device can copy these policies (their rules and
// options, never devices or keys) after the owner presses the button here:
// the page shows four icons for a few minutes, and the device where they are
// entered gets the policies. The box looks again while they show, so it says
// when a device has copied.
var copyWindow = null; // the last answer, so that a redraw keeps the icons
function copyWindowCtl() {
  var box = el('div', { id: 'copy-window' }), last = '', busy = 0;
  function open() { return !!copyWindow && copyWindow.open; }
  function show(w) {
    copyWindow = w;
    var now = JSON.stringify(w);
    if (now === last) return;
    last = now;
    box.textContent = '';
    if (open()) {
      box.appendChild(el('div', { class: 'card tw:mb-2.5' },
        el('b', null, tx`Enter these icons in the Snake App, in this order`),
        pairIcons(w.icons, true),
        el('div', { class: 'small muted' }, tx`In the app, choose to copy the policies of this router. The device gets their rules and options, never the tunnels' keys. The icons work for one device, until ${new Date(w.until).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}; three wrong tries end them. If the app does not ask for icons, update it.`),
        el('div', { class: 'row tw:mt-2.5' }, btn(tx`Stop copying`, function () { set(0); }))));
      return;
    }
    box.appendChild(el('div', { class: 'row tw:mb-2.5' },
      btn(tx`Let a device copy`, function () { set(10); }),
      el('span', { class: w && w.ended === 'wrong' ? 'small tw:text-warn' : 'small muted' },
        w && w.ended === 'copied' ? tx`A device (${w.from}) copied the policies. For another one, press again.`
          : w && w.ended === 'wrong' ? tx`Copying was closed after three wrong tries. Press again for new icons.`
            : tx`Shows four icons for 10 minutes. Enter them in the Snake App on a device to copy these policies.`)));
  }
  // An answer from before a press here is not shown over the press's own.
  var presses = 0;
  function set(m) {
    presses++; busy++;
    api('POST', '/api/copy-window', { minutes: m }).then(show).catch(function (e) { toast(e.message); }).then(function () { busy--; });
  }
  function look() {
    if (busy || document.hidden) return;
    var mine = presses;
    busy++;
    api('GET', '/api/copy-window').then(function (w) { if (mine === presses) show(w); }).catch(function () {}).then(function () { busy--; });
  }
  show(copyWindow);
  look();
  var timer = setInterval(function () { if (!box.isConnected) clearInterval(timer); else if (open()) look(); }, 3000);
  return box;
}
// The devices whose snake app follows these policies, and those that ask
// to. The box looks again every few seconds while it is on the page, so a
// device that asks shows up by itself. `asking`: only those that ask, for the
// pages where the person is likely to be then.
var followersNow = null; // the last answer, so that a redraw shows it at once
function followersBox(asking) {
  var box = el('div', { id: 'followers' }), last = '';
  function send(device, what) {
    api('POST', '/api/followers', { device: device, do: what }).then(show).catch(function (e) { toast(e.message); last = ''; look(); });
  }
  function show(v) {
    var now = JSON.stringify(v);
    if (now === last) return;
    last = now;
    followersNow = v;
    box.textContent = '';
    v.waiting.forEach(function (d) {
      box.appendChild(el('div', { class: 'card tw:mb-2.5', 'data-asks': d.device },
        el('b', null, tx`“${d.name || d.ip}” asks to follow these policies.`),
        el('div', { class: 'small muted' }, tx`Its Snake App then uses the policies that apply to it as a profile, also away from home. It learns their sites and options, the names of their tunnels and the code of the extensions that they use, never the tunnels' keys. Allow it only if it shows the same code: ${d.code}`),
        el('div', { class: 'row tw:mt-2.5' },
          btn(tx`Allow`, function () { send(d.device, 'allow'); }, 'pri'),
          btn(tx`Refuse`, function () { send(d.device, 'refuse'); }),
          el('span', { class: 'small muted' }, tx`Address: ${d.ip}`))));
    });
    if (asking) return;
    if (!v.followers.length) { box.appendChild(el('p', { class: 'muted' }, tx`No device follows these policies yet. Start it in the Snake App: the device then shows up here, and you allow it.`)); return; }
    box.appendChild(el('div', { class: 'card tw:mb-2.5' }, el('b', null, tx`Devices that follow these policies`),
      v.followers.map(function (d) {
        var name = d.name || d.code;
        return el('div', { class: 'row tw:mt-2.5', 'data-follows': d.device },
          el('span', { title: tx`Code: ${d.code}` }, name),
          d.seen ? el('span', { class: 'small muted' }, tx`last seen ${new Date(d.seen).toLocaleString([], { dateStyle: 'short', timeStyle: 'short' })}`) : null,
          el('label', { class: 'chk' }, checkbox({ checked: d.may_edit, 'aria-label': tx`${name} may change these policies`, onchange: function (e) {
            var c = e.target;
            if (!c.checked) { send(d.device, 'read'); return; }
            c.checked = false;
            ask(tx`Let “${name}” (code: ${d.code}) change these policies? Whoever uses it can then change where the traffic of every device at home goes.`, function () { c.checked = true; send(d.device, 'edit'); }, { ok: tx`Allow changes`, danger: true });
          } }), el('span', null, tx`May change these policies`)),
          btn(tx`Remove`, function () { ask(tx`Remove “${name}”? It keeps the policies it has, but gets no more changes.`, function () { send(d.device, 'remove'); }, { ok: tx`Remove`, danger: true }); }, 'btn-sm danger'));
      })));
  }
  function look() {
    return document.hidden ? Promise.resolve() : api('GET', '/api/followers').then(show).catch(function () {});
  }
  if (followersNow) show(followersNow);
  look();
  var timer = setInterval(function () { if (box.isConnected) look(); else clearInterval(timer); }, 4000);
  return box;
}
// The devices with the Snake App that use this router's policies.
function viewApps(b) {
  b.appendChild(el('h3', null, tx`Snake Apps`));
  b.appendChild(el('p', { class: 'muted small' }, tx`Devices with the Snake App can follow this router's policies: they use them away from home too and get later changes. Or they copy them once.`));
  b.appendChild(copyWindowCtl());
  b.appendChild(followersBox());
}
function viewPolicies(b) {
  if (state.edit) return viewEditor(b);
  var pols = state.cfg.policies || [];
  b.appendChild(el('div', { class: 'row tw:mb-2.5' },
    btn(tx`+ New policy`, function () { state.edit = { idx: -1, p: newPolicy() }; choose(state.edit.p, own().exits.filter(function (x) { return x.kill_switch; })[0]); render(); }, 'pri')));
  // The apps and the daemon send people here for both.
  b.appendChild(copyWindowCtl());
  b.appendChild(followersBox(true));
  b.appendChild(el('p', { class: 'small muted' }, txn`Which devices follow these policies, and which may change them: ${pageLink(tx`Devices → Snake Apps`, 'apps')}`));
  if (!pols.length) b.appendChild(el('p', { class: 'muted' }, tx`No policies yet.`));
  else policyTable(b, pols);
  if (state.expAvail || mitmList(state.cfg.mitm).length) b.appendChild(restSites());
}
function policyTable(b, pols) {
  b.appendChild(el('p', { class: 'muted small' }, tx`Policies are evaluated top to bottom; the first match wins.`));
  var table = el('table', { class: 'stack' },
    el('tr', null, [unseen(tx`On`), tx`Name`, tx`Goes to`, tx`Matches`, tx`Protection`, unseen(tx`Actions`)].map(function (h) { return el('th', null, h); })),
    pols.map(function (p, i) {
      var m = [];
      var nRules = isNewer(p.domains) ? countRules([NEWER].concat(partOf(p.domains, false))) : countRules(p.domains);
      if (nRules) m.push(tx`${nRules} domain rules`);
      if (p.asns.length) m.push(tx`${p.asns.length} ASNs`);
      if (p.cidrs.length) m.push(tx`${p.cidrs.length} CIDRs`);
      if (p.apps.length) m.push(tx`${p.apps.length} devices/groups`);
      if (p.exclude_apps.length) m.push(tx`${p.exclude_apps.length} excluded`);
      if (p.lists.length) m.push(tx`lists: ${p.lists.join(', ')}`);
      if (opensSites(p)) m.push(tx`MITM: ${policySites(p)}`);
      var prot = [];
      if (p.kill_switch) prot.push('kill');
      if (p.platform.stop_idle) prot.push('idle-stop');
      if (p.platform.client_tag) prot.push('app');
      if (p.platform.leak.hijack_dns) prot.push('dns53');
      if (p.leak.dns_server) prot.push(`dns→vpn${p.leak.dns_protocol && p.leak.dns_protocol !== 'udp' ? ' (' + p.leak.dns_protocol + ')' : ''}`);
      if (state.cfg.block_doh === 'always' || (state.cfg.block_doh !== 'never' && p.leak.block_doh)) prot.push('doh');
      if (state.cfg.block_dot === 'always' || (state.cfg.block_dot !== 'never' && p.leak.block_dot)) prot.push('dot');
      if (p.leak.block_quic) prot.push('quic');
      if (p.platform.leak.sniff_sni) prot.push({ drop: tx`sni (ech: drop)`, route: tx`sni (ech: route)`, passthrough: tx`sni (ech: pass)` }[p.platform.leak.ech] || 'sni');
      prot.push('v6:' + (p.leak.ipv6 || 'off'));
      prot.push('rtc:' + (p.leak.webrtc ? 'track' : 'off'));
      return el('tr', { 'data-key': p.id + ' ' + p.name },
        el('td', null, toggle({ checked: p.enabled, 'aria-label': tx`Policy ${p.name} enabled`, title: tx`Enabled`, onchange: function (e) { p.enabled = e.target.checked; markDirty(); } })),
        el('td', null, el('b', null, p.name), p.expected_country ? el('div', { class: 'small muted' }, tx`expects ${p.expected_country}`) : null),
        el('td', { 'data-of': tx`Goes to` }, exitOf(own().exits, p) ? el('div', null, el('b', null, exitOf(own().exits, p).name)) : null, p.tunnels.map(tunLabel).join(p.selection && p.selection !== 'priority' ? ', ' : ' → '),
          p.selection && p.selection !== 'priority' ? el('div', { class: 'small muted' }, { latency: tx`auto: latency`, speed: tx`auto: speed`, balanced: tx`auto: balanced` }[p.selection] || p.selection) : null),
        el('td', { class: 'small', 'data-of': tx`Matches` }, m.join(', '), p.enabled && forNobody(p) ? el('div', null, badge(tx`no devices`, 'warn')) : null,
          waitingOf(p).map(function (w) { return waitsFor(w.list, [w], tx`The MITM rules of the list ${w.list} wait for your yes`); })),
        el('td', { class: 'small muted', 'data-of': tx`Protection` }, prot.join(' · ')),
        el('td', { class: 'row' },
          btn('↑', function () { if (i > 0) { pols.splice(i - 1, 0, pols.splice(i, 1)[0]); markDirty(); render(); } }),
          btn('↓', function () { if (i < pols.length - 1) { pols.splice(i + 1, 0, pols.splice(i, 1)[0]); markDirty(); render(); } }),
          btn(tx`Edit`, function () { state.edit = { idx: i, p: clone(p) }; render(); }),
          btn(tx`Flush learned`, function () { api('POST', '/api/policies/' + p.id + '/flush').then(function () { toast(tx`Flushed ${p.name}`); }).catch(function (e) { toast(e.message); }); }),
          btn(tx`Delete`, function () { ask(tx`Delete policy ${p.name}?`, function () { pols.splice(pols.indexOf(p), 1); markDirty(); render(); }, { ok: tx`Delete`, danger: true }); }, 'danger')));
    }));
  // As cards on a phone it would not be a table any more for a screen reader.
  table.setAttribute('role', 'table');
  [['tr', 'row'], ['th', 'columnheader'], ['td', 'cell']].forEach(function (r) { table.querySelectorAll(r[0]).forEach(function (e) { e.setAttribute('role', r[1]); }); });
  b.appendChild(el('div', { class: 'scroll' }, table));
}

function chk(obj, key, label, help) {
  return el('label', { class: 'chk' }, checkbox({ checked: obj[key], onchange: function (e) { obj[key] = e.target.checked; } }),
    el('span', null, label, help ? el('div', { class: 'small muted' }, help) : null));
}
// Client tags: the values a policy can carry so the snake app on a device
// can choose it per connection (config.ClientTags in the daemon).
var CLIENT_TAGS = [3, 5, 7, 25, 27, 29, 31];
function freeClientTag(p) {
  var used = {};
  state.cfg.policies.forEach(function (q) { if (q.id !== p.id && q.platform.client_tag) used[q.platform.client_tag] = true; });
  for (var i = 0; i < CLIENT_TAGS.length; i++) if (!used[CLIENT_TAGS[i]]) return CLIENT_TAGS[i];
  return 0;
}
// The short form of the key this router signs its answers to the snake
// app with: the first 8 bytes in hex, as the app shows it. The person
// compares the two before choosing this router as home in the app.
var keyPrint = null;
function routerKeyPrint() {
  if (!keyPrint) {
    var nonce = '';
    var rnd = crypto.getRandomValues(new Uint8Array(16));
    for (var i = 0; i < rnd.length; i++) nonce += ('0' + rnd[i].toString(16)).slice(-2);
    keyPrint = api('GET', '/api/client/hello?nonce=' + nonce).then(function (h) {
      var raw = atob(h.key), hex = '';
      for (var j = 0; j < 8; j++) hex += ('0' + raw.charCodeAt(j).toString(16)).slice(-2) + (j % 2 && j < 7 ? ' ' : '');
      return hex;
    });
    keyPrint.catch(function () { keyPrint = null; });
  }
  return keyPrint;
}
// The tunnels a device's app may pick for its own connections while the
// policy uses another. redraw is called when the policy's tunnels change.
function clientTunnels(p) {
  var box = el('div', { id: 'client-tunnels' });
  function redraw() {
    box.textContent = '';
    if (!p.platform.client_tag || p.tunnels.length < 2) return;
    if (p.platform.client_sync || p.tunnels.some(function (t) { return t.indexOf('skx') === 0; })) {
      add(box, el('label', { class: 'chk', id: 'client-sync' }, checkbox({ checked: !!p.platform.client_sync, onchange: function (e) {
        if (e.target.checked) p.platform.client_sync = true; else delete p.platform.client_sync;
        redraw();
      } }), el('span', null, tx`Keep the router and all devices on one Snakey tunnel`, el('div', { class: 'small muted' },
        tx`When a device's app connects straight to the server of one of this policy's Snakey tunnels, the policy switches to that tunnel for everybody, and goes back to its normal order 5 minutes after the last device has left. A tunnel you choose by hand under Overview comes first. Any device on the network can cause the switch. Has no effect while the policy lists devices.`))));
    }
    if (p.platform.client_sync) return;
    add(box, [el('label', { class: 'f' }, tx`Tunnels devices may pick`),
      el('div', { class: 'small muted' }, tx`In the app, a device can send its own connections through one of these instead of the tunnel in use. Nothing changes for the policy or for other devices. The tunnel in use is always allowed. While a picked tunnel is down, the device follows the policy.`)]);
    p.tunnels.forEach(function (t) {
      var on = (p.platform.client_tunnels || []).some(function (c) { return c.tunnel === t; });
      add(box, el('label', { class: 'chk' }, checkbox({ checked: on, onchange: function (e) {
        p.platform.client_tunnels = (p.platform.client_tunnels || []).filter(function (c) { return c.tunnel !== t; });
        if (e.target.checked) p.platform.client_tunnels.push({ tunnel: t });
      } }), el('span', null, tunLabel(t))));
    });
  }
  redraw();
  return { el: box, redraw: redraw };
}
function clientTagRow(p, changed) {
  var note = el('div', { class: 'small muted' });
  var print = el('div', { class: 'small muted', id: 'client-key' });
  function showPrint() {
    print.textContent = '';
    if (!p.platform.client_tag) return;
    routerKeyPrint().then(function (hex) {
      if (p.platform.client_tag) print.textContent = tx`This router's key fingerprint: ${hex}. The app shows the same one when it finds this router.`;
    }, function () {});
  }
  function text() {
    note.textContent = p.platform.client_tag
      ? tx`The Snake App on a device can send connections it picks (by app, for instance) through this policy. With devices listed below, only those devices can. The app never receives the tunnel's keys. Tag ${p.platform.client_tag}.`
      : tx`Lets the Snake App on a device send connections it picks (by app, for instance) through this policy. The app never receives the tunnel's keys.`;
  }
  text();
  showPrint();
  var box = el('input', { type: 'checkbox', checked: !!p.platform.client_tag, onchange: function (e) {
    if (e.target.checked) {
      p.platform.client_tag = freeClientTag(p);
      if (!p.platform.client_tag) {
        e.target.checked = false;
        note.textContent = tx`All ${CLIENT_TAGS.length} tags are in use by other policies. Turn this off in one of them first.`;
        return;
      }
    } else {
      delete p.platform.client_tag;
    }
    changed();
    text();
    showPrint();
  } });
  return el('label', { class: 'chk', id: 'client-tag' }, box, el('span', null, tx`Offer to the Snake App on devices`, note, print));
}
// What the policy editor holds, as text: tells whether something was changed.
function policyDraft(ed) {
  var p = ed.p;
  return JSON.stringify([p, ed.rules != null ? ed.rules : policyRulesText(p), ed.sites != null ? ed.sites : p.mitm.join('\n'), ed.dns || dnsOf(p)]);
}
// Something would be lost if the page went away.
function unsaved() { return state.dirty || policyChanged() || exitChanged() || !!(state.listEdit && state.listEdit.changed) || !!(state.mitmEdit && state.mitmEdit.changed) || !!(state.ext && state.ext.at && state.ext.at.edit && state.ext.at.edit.changed); }
function policyChanged() { return !!state.edit && state.edit.was != null && policyDraft(state.edit) !== state.edit.was; }
// Leaves the open policy editor, if there is one; asks when that loses changes.
function leavePolicy(go) {
  if (policyChanged()) ask(tx`Leave the policy you are editing? Its changes are lost.`, go, { ok: tx`Discard`, danger: true }); else go();
}
// What a policy or an exit (o) says about where its traffic goes, as controls:
// its tunnels, and the card of its leak protection. D is its DNS server
// (dnsOf), which goes back with setDNS.
function wayParts(o, D, id, changed) {
  var tunBox = el('div');
  mountState(tunBox, TunnelPicker, {
    initial: o.tunnels.slice(),
    onChange: function (v) { o.tunnels = v; if (changed) changed(); },
    props: { options: tunnelOptions(), status: (state.status && state.status.tunnels) || {} },
  });
  var L = o.leak, K = o.platform.leak;
  return {
    tunnels: [
      el('label', { class: 'f' }, tx`Tunnels (failover order)`), tunBox,
      selectionMode(o),
      el('div', { class: 'small muted' }, tx`Need more than the router's ten VPN clients? Save WireGuard or OpenVPN configurations under Exits → Tunnels; they run only while a policy uses them, unless "Always start saved tunnels" is on there.`),
      chk(o, 'kill_switch', tx`Kill switch`, tx`When no tunnel is healthy, block this traffic instead of sending it via WAN.`),
      chk(o.platform, 'stop_idle', tx`Disconnect when idle`, tx`After ${own().settings.idle_stop_after || 300} seconds without a connection of this policy (Settings → Idle disconnect), its saved WireGuard tunnels disconnect: no keepalive, no health checks, so the VPN server sees no client. The first packet reconnects them, with no extra delay beyond the handshake. A tunnel shared with other policies disconnects only if they all have this on. Saved OpenVPN tunnels and the firmware's clients stay connected.`),
      el('label', { class: 'f' }, tx`Expected exit country (ISO code, optional)`),
      textInput({ value: o.expected_country || '', 'aria-label': tx`Expected exit country (ISO code, optional)`, maxlength: 2, size: 4, placeholder: 'US', oninput: function (e) { o.expected_country = e.target.value.toUpperCase(); } }),
      el('div', { class: 'small muted' }, tx`A tunnel whose exit country differs is treated as failed for this policy.`)],
    leak: group(id + '-leak', tx`Leak protection`, function () { return leakText(L, K, D); }, [
      chk(D, 'dns_via_tunnel', tx`Resolve policy domains through the tunnel`, tx`CDNs choose servers by resolver location; this makes them pick ones near the VPN exit.`),
      dnsUpstream(D),
      chk(K, 'hijack_dns', tx`Redirect hardcoded DNS (port 53) to the router`, tx`Catches smart TVs / apps that ignore DHCP DNS (e.g. 8.8.8.8).`),
      overridden('block_doh', chk(L, 'block_doh', tx`Block DNS-over-HTTPS resolvers`, tx`Forces browsers/apps back to router DNS so domains are detected.`)),
      overridden('block_dot', chk(L, 'block_dot', tx`Block DNS-over-TLS / QUIC (port 853)`, tx`Android "Private DNS" falls back to normal DNS.`)),
      chk(L, 'block_quic', tx`Block QUIC (UDP 443)`, tx`Optional; forces HTTP/2 over TCP.`),
      chk(K, 'sniff_sni', tx`Route HTTPS by TLS server name (SNI proxy)`, tx`For devices using DoH/DoT, whose lookups the router cannot see. HTTPS connections no set matched pass through a proxy on the router that reads the server name (nothing is decrypted) and sends matches through the tunnel. Costs router CPU. QUIC (HTTP/3) is routed by the server name in its first packets, without a proxy (on kernels that cannot, unclaimed QUIC is rejected so browsers fall back to TCP). Encrypted Client Hello hides the real name: those connections are routed by their public name (add e.g. cloudflare-ech.com to route them).`),
      echMode(K),
      el('label', { class: 'f' }, 'IPv6'),
      select({ 'aria-label': 'IPv6', onchange: function (e) { L.ipv6 = e.target.value === 'off' ? '' : e.target.value; } },
        [['tunnel', tx`Route via tunnel if it has IPv6, otherwise block`], ['block', tx`Always block IPv6 for policy traffic`], ['off', tx`Off (IPv6 may leak)`]].map(function (o) { return el('option', { value: o[0], selected: (L.ipv6 || 'off') === o[0] }, o[1]); })),
      el('label', { class: 'f' }, 'WebRTC'),
      select({ 'aria-label': 'WebRTC', onchange: function (e) { L.webrtc = e.target.value === 'track'; } },
        [['track', tx`Track: route this service's WebRTC peers via the tunnel`], ['off', tx`Off`]].map(function (o) { return el('option', { value: o[0], selected: (L.webrtc ? 'track' : 'off') === o[0] }, o[1]); })),
      el('div', { class: 'small muted' }, tx`While a device talks to this policy's destinations, STUN it sends reveals the peers/relays of its calls; those are routed through the tunnel too. Other apps' WebRTC stays on WAN.`)])
  };
}
function leakText(L, K, D) {
  var on = [D.dns_via_tunnel ? tx`DNS via tunnel` : '', K.hijack_dns ? tx`DNS redirect` : '', L.block_doh ? tx`DoH blocked` : '', L.block_dot ? tx`DoT blocked` : '', L.block_quic ? tx`QUIC blocked` : '', K.sniff_sni ? tx`SNI proxy` : '', 'IPv6: ' + (L.ipv6 === 'block' ? tx`block` : L.ipv6 ? tx`tunnel` : tx`off`), 'WebRTC: ' + (L.webrtc ? tx`track` : tx`off`)].filter(Boolean);
  return on.join(', ');
}
// Whether it can be kept; says what is missing.
function wayReady(o, D) {
  if (!o.tunnels.length) { toast(tx`Add at least one tunnel`); return false; }
  if (D.dns_via_tunnel && !D.dns_server) { toast(tx`Enter the resolver's address, or turn "Resolve policy domains through the tunnel" off`); return false; }
  return true;
}
// An exit or a policy in one line: its tunnels, then how they are protected.
function wayText(o) {
  var protection = leakText(o.leak, o.platform.leak, dnsOf(o));
  return el('div', { class: 'small muted' },
    el('div', null, o.tunnels.map(tunLabel).join(o.selection && o.selection !== 'priority' ? ', ' : ' → ') + (o.kill_switch ? tx`, kill switch` : tx`, no kill switch`) + (o.expected_country ? ' · ' + tx`expects ${o.expected_country}` : '')),
    protection ? el('div', null, protection) : null);
}
// Which exit the policy in the editor has.
function goesTo(ed) {
  var p = ed.p, x = exitOf(own().exits, p);
  return [el('label', { class: 'f' }, tx`Goes to`),
    select({ id: 'pol-exit', 'aria-label': tx`Goes to`, onchange: function (e) {
      if (!x) { setDNS(p, ed.dns); ed.own = wayOf(p); }
      choose(p, own().exits.filter(function (y) { return y.id === e.target.value; })[0]);
      if (!p.platform.exit && ed.own) giveWay(p, ed.own); // what it said before it had an exit
      ed.dns = null; // read again from the policy
      render();
    } }, el('option', { value: '', selected: !x }, tx`Its own tunnels`), own().exits.map(function (y) { return el('option', { value: y.id, selected: x === y }, y.name); })),
    x ? wayText(x) : own().exits.length ? null : el('div', { class: 'small muted' }, txn`Several policies can share tunnels and protection: make an exit of them under ${pageLink(tx`Exits`, 'exits')}.`)];
}

// ---------- exits ----------
function exitDraft(ed) { return JSON.stringify([ed.x, ed.dns]); }
function exitChanged() { return !!state.exitEdit && state.exitEdit.was != null && exitDraft(state.exitEdit) !== state.exitEdit.was; }
function leaveExit(go) {
  if (exitChanged()) ask(tx`Leave the exit you are editing? Its changes are lost.`, go, { ok: tx`Discard`, danger: true }); else go();
}
function viewExits(b) {
  if (state.exitEdit) return viewExitEditor(b);
  var exits = own().exits, pols = state.cfg.policies;
  var alone = pols.filter(function (p) { return !exitOf(exits, p); });
  b.appendChild(el('p', { class: 'muted small' }, tx`An exit is a way out that policies share: tunnels with a kill switch and protection against leaks. Change it once, and every policy that goes to it follows.`));
  b.appendChild(el('div', { class: 'row tw:mb-2.5' }, btn(tx`+ New exit`, function () {
    var x = newPolicy();
    editExit({ id: '', name: '', tunnels: [], kill_switch: x.kill_switch, leak: x.leak, platform: { stop_idle: false, leak: x.platform.leak } });
  }, 'pri')));
  if (alone.length) b.appendChild(el('div', { class: 'card tw:mb-2.5', id: 'make-exits' },
    el('div', { class: 'small muted' }, alone.length === pols.length ? tx`The policies still say themselves where they go. Snake can make exits of that, which policies share. Nothing changes its way.`
      : tx`These policies still say themselves where they go: ${alone.map(function (p) { return p.name; }).join(', ')}. Snake can make exits of that, which policies share. Nothing changes its way.`),
    el('div', { class: 'row tw:mt-1.5' }, btn(tx`Make exits`, function () {
      makeExits(own().exits, state.cfg.policies, function (t) { var w = snakeTunnel(t); return (w && w.name) || t; });
      markDirty(); render();
    }))));
  exits.forEach(function (x) {
    var users = usersOf(pols, x), names = users.map(function (p) { return p.name; }).join(', ');
    b.appendChild(el('div', { class: 'card tw:mb-2', 'data-exit': x.id },
      el('div', { class: 'row tw:justify-between' }, el('b', null, x.name), el('span', { class: 'row' },
        btn(tx`Edit`, function () { editExit(x); }),
        btn(tx`Delete`, function () {
          ask(users.length ? tx`Delete the exit “${x.name}”?\n\nIt is used by: ${names}. They keep going the same way, each with settings of its own.` : tx`Delete the exit “${x.name}”?`, function () {
            // Read again: a save may have ended meanwhile.
            usersOf(state.cfg.policies, x).forEach(function (p) { choose(p, null); });
            own().exits = own().exits.filter(function (y) { return y.id !== x.id; }); markDirty(); render();
          }, { ok: tx`Delete`, danger: true });
        }, 'danger'))),
      wayText(x),
      el('div', { class: 'small muted' }, users.length ? tx`used by ${names}` : tx`No policy goes to it.`)));
  });
}
function editExit(x) {
  state.exitEdit = { id: x.id, x: clone(x), dns: dnsOf(x) };
  render(); window.scrollTo(0, 0);
}
function viewExitEditor(b) {
  var ed = state.exitEdit, x = ed.x;
  if (ed.was == null) ed.was = exitDraft(ed);
  var way = wayParts(x, ed.dns, 'exit');
  b.appendChild(el('h3', null, ed.id ? tx`Edit exit` : tx`New exit`));
  b.appendChild(el('div', { class: 'cols' },
    group('exit-general', tx`Name and tunnels`, function () { return x.tunnels.map(tunLabel).join(' → '); }, [
      el('label', { class: 'f', for: 'exit-name' }, tx`Name`), textInput({ id: 'exit-name', value: x.name, maxlength: 40, oninput: function (e) { x.name = e.target.value; } }),
      way.tunnels], true),
    way.leak));
  b.appendChild(el('div', { class: 'row tw:mt-2.5' },
    btn(tx`Cancel`, function () { leaveExit(function () { state.exitEdit = null; render(); }); }),
    btn(ed.id ? tx`Update exit` : tx`Add exit`, function () {
      var exits = own().exits; // as they are now: a save may have ended meanwhile
      var old = exits.filter(function (y) { return y.id === ed.id; })[0];
      x.name = x.name.trim();
      if (!x.name) { toast(tx`Give the exit a name.`); return; }
      if (!/^[A-Za-z0-9 _.\-+]{1,40}$/.test(x.name)) { toast(tx`A name has 1 to 40 letters (A to Z), digits, spaces and _ . - +`); return; }
      if (taken(exits, x.name, old)) { toast(tx`Another exit is already called that. Choose another name.`); return; }
      if (!wayReady(x, ed.dns)) return;
      setDNS(x, ed.dns);
      if (!old) { x.id = freeID(exits); exits.push(x); }
      else {
        exits[exits.indexOf(old)] = x;
        usersOf(state.cfg.policies, x).forEach(function (p) { giveWay(p, x); });
      }
      state.exitEdit = null; markDirty(); render();
    }, 'pri'),
    el('span', { class: 'muted small' }, tx`Changes are applied when you press "Save & apply".`)));
}
function viewEditor(b) {
  var ed = state.edit, p = ed.p;
  if (ed.was == null) ed.was = policyDraft(ed);
  b.appendChild(el('h3', null, ed.idx < 0 ? tx`New policy` : tx`Edit policy ${p.name}`));
  var picks = clientTunnels(p);
  showAsOne(ed);
  ed.dns = ed.dns || dnsOf(p); // goes into the policy at "Update policy"
  // With an exit, that one says where the traffic goes.
  var way = exitOf(own().exits, p) ? {} : wayParts(p, ed.dns, 'pol', picks.redraw);
  var devBox = el('div');
  mountState(devBox, DeviceSelector, {
    initial: { include: devicesOf(p.apps), exclude: devicesOf(p.exclude_apps) },
    bind: function (v) { return v; },
    onChange: function (v) { p.apps = appsOf(v.include); p.exclude_apps = appsOf(v.exclude); },
    props: { devices: deviceOptions(), groups: groupOptions(), emptyMeaning: tx`every device on the LAN`, noun: tx`This policy` },
  });
  // The rule text reaches the policy only at "Update policy": keep what was
  // typed in the edit state, so a redraw (status refresh, a toggle of
  // snake) does not put the old rules back.
  var rulesNow = ed.rules != null ? ed.rules : policyRulesText(p), sitesNow = ed.sites != null ? ed.sites : p.mitm.join('\n');
  // Both have one version: * in the MITM card is what the rules name. In version 2.1
  // they are one text (one), and there is no MITM card.
  function versionIn(rules, sites) { return isNewer(rules) ? choiceOf(rules) : (isHiss(rules) || isHiss(sites)) && (isHiss(rules) || !rules.trim()) && (isHiss(sites) || !sites.trim()) ? '2' : '1'; }
  var v = versionIn(rulesNow, sitesNow), hiss = v !== '1', one = v > '2' && isBlank(sitesNow) && !p.mitm_lists.length;
  if (hiss && !rulesNow.trim()) rulesNow = HEAD + '\n';
  if (v === '2' && !sitesNow.trim()) sitesNow = HEAD + '\n';
  var needs = neededSites(ed, one), opensLine = el('div', { id: 'pol-opens', class: 'small muted tw:mb-1', role: 'status' }), listAsks = el('div', { id: 'pol-list-mitm' });
  // Also before the editors are there: versionRow asks at once.
  function typed() { return { rules: rulesEd ? rulesEd.get() : rulesNow, sites: sitesEd ? sitesEd.get() : sitesNow }; }
  ed.had = ed.had || {}; // the texts before the version was changed, by their version
  var version = versionRow(function () { return versionIn(typed().rules, typed().sites); }, {
    number: function () { return numberOf(typed().rules); },
    had: Object.keys(ed.had),
    note: one ? tx`In version ${numberOf(rulesNow)} the policy's rules and its MITM rules are one text. A policy in version 2 or newer can use rule lists of every version, one in version 1 only those in version 1.`
      : tx`It is for these rules and for the policy's MITM rules. A policy in version 2 can use rule lists of both versions, one in version 1 only those in version 1.`,
    to: function (to) {
      var was = typed(), from = versionIn(was.rules, was.sites), old = ed.had[to];
      if (to > from) {
        if (p.mitm_lists.length) { toast(tx`Untick this policy's MITM rule lists first: they are in version 1, and a policy in version 2 cannot use them yet.`); return Promise.resolve(); }
        was.lists = p.lists.slice();
        return toVersion(to, { rules: was.rules, sites: was.sites, lists: p.lists }).then(function (r) { if (r) { ed.had[from] = was; put({ rules: r.rules, sites: r.sites }); } });
      }
      return backTo(to, from, old, isBlank(was.rules) && isBlank(was.sites), tx`Empty the rules and the MITM rules of this policy and begin again in version 1?`).then(function (yes) {
        if (!yes) return;
        delete ed.had[to];
        // The lists were those of the text: here they are ticked again as they were.
        if (ed.listsInText && old) p.lists = old.lists.filter(function (n) { return state.cfg.rule_lists.some(function (l) { return l.name === n; }); });
        put(old || { rules: '', sites: '' });
      });
    } });
  // Whether the text names the lists, or did since the version was changed (listsInText).
  if (ed.named == null) ed.named = namesLists(rulesNow);
  function put(r) { ed.named = ed.listsInText = namesLists(r.rules); ed.rules = r.rules; ed.sites = r.sites; p.mitm = siteLinesOf(r.sites); render(); }
  var rulesEd = ruleEditor({ value: rulesNow, height: one ? 340 : 240, lists: function () { return p.lists; }, onChange: function (v) { ed.rules = v; needs.look(); version.look(); },
    onCheck: function (r) {
      // Someone typed the version that names them: the ticked lists go into the text.
      var more = r.lists && !ed.named ? p.lists.filter(function (n) { return r.lists.indexOf(n) < 0; }) : [];
      ed.named = !!r.lists; ed.listsInText = ed.listsInText || ed.named;
      if (more.length) { rulesEd.set(withLists(rulesEd.get(), r.lists.concat(more), r.lists), true); return; }
      if (r.lists && r.lists.join('\n') !== p.lists.join('\n')) { p.lists = r.lists; drawLists(); }
      opensLine.textContent = r.newer ? opensText(r.mitm) : ''; drawListAsks(r.mitm_lists || []);
    },
    placeholder: hiss ? '' : 'netflix.com\n**.nflxvideo.net\n/^ipv4-c\\d+-.*\\.oca\\.nflxvideo\\.net$/\n!=ads.netflix.com\nasn:2906\ncidr:23.246.0.0/18' });
  // The MITM rules of the policy's rule lists count after a yes of the person. What is
  // said here is saved with the policy. lists: [{ list, mark }].
  function drawListAsks(lists) {
    keepListYes(ed, lists);
    listAsks.replaceChildren.apply(listAsks, lists.map(function (l) {
      var yes = agreedOf(p).indexOf(l.mark) >= 0;
      function answer(agreed) { setAgreed(p, agreed); drawListAsks(lists); needs.look(); }
      return el('div', { class: 'small tw:my-1 ' + (yes ? 'muted' : 'tw:text-warn'), 'data-list-mitm': l.list },
        yes ? tx`The MITM rules of the list ${l.list} are used in this policy.` : tx`The MITM rules of the list ${l.list} are not used until you say yes.`, ' ',
        yes ? btn(tx`Do not use them`, function () {
          delete ed.yes[marked(l.mark)];
          answer(agreedOf(p).filter(function (m) { return marked(m) !== marked(l.mark); }));
        }, 'btn-sm') : btn(tx`Review…`, function () {
          askMITM(l.list, [{ policy: p.id, name: p.name || tx`New policy`, mark: l.mark }]).then(function (to) {
            if (to.length) answer(agreedOf(p).concat(l.mark));
          }).catch(function (e) { toast(e.message); });
        }, 'btn-sm'));
    }));
  }
  var listBox = el('div');
  // From version 2.2 on the text names the lists: a tick writes a line there.
  function drawLists() {
   var box = el('div');
   listBox.replaceChildren(box);
   mountState(box, ChecklistPicker, {
    initial: p.lists.slice(),
    onChange: function (v) {
      var had = p.lists, text = rulesEd.get();
      p.lists = v;
      if (namesLists(text)) rulesEd.set(withLists(text, v, had));
      else if (hiss) { rulesEd.check(); needs.look(); }
    },
    props: {
      label: tx`rule lists`,
      empty: tx`No rule lists yet: create or import them under Library → Rule lists.`,
      items: state.cfg.rule_lists.map(function (l) { return { id: l.name, label: l.name, detail: isNewer(l.domains) ? tx`${ruleCount(l)} rules, version 2.1${''}`.replace('2.1', numberOf(l.domains)) + (l.description ? ' · ' + l.description : '') : isHiss(l.domains) ? tx`${ruleCount(l)} rules, version 2${l.description ? ' · ' + l.description : ''}`
        : tx`${ruleCount(l)} rules, ${l.asns.length} ASNs, ${l.cidrs.length} CIDRs${l.description ? ' · ' + l.description : ''}` }; }),
    },
   });
  }
  drawLists();
  var rulesCard = group('pol-rules', tx`Rules`, function () {
    var n = countRules(ed.rules != null ? ed.rules : policyRulesText(p));
    return (n === 1 ? tx`1 rule` : tx`${n} rules`) + (p.lists.length ? ', ' + (p.lists.length === 1 ? tx`1 rule list` : tx`${p.lists.length} rule lists`) : '');
  }, [
    el('div', { class: 'row tw:justify-end' },
      el('span', { class: 'row' },
        btn(tx`Import file…`, function () { pickFile(function (text) { importText(text).then(function (r) { return inVersion(r.text, versionIn(typed().rules, typed().sites), false); }).then(function (t) {
          if (t == null) return;
          t = isHiss(t) ? '@rules ' + numberOf(t) + '\n' + bodyOf(t) : stripMeta(t);
          // The policy keeps its rule lists, as in the older versions.
          rulesEd.set(namesLists(t) ? withLists(t, listsIn(t).concat(p.lists), listsIn(t)) : t);
        }).catch(function (e) { toast(e.message); }); }); }),
        appendBtn(rulesEd, false),
        btn(tx`Tidy`, function () { rulesEd.tidy(stripMeta); }),
        btn(tx`Export`, function () { download(fileName(p.name || 'policy'), isHiss(rulesEd.get()) ? fileOf({ name: p.name, domains: rulesEd.get().split('\n') }) : '# snake rules v1\n' + (p.name ? '@name ' + p.name + '\n' : '') + '\n' + rulesEd.get().replace(/\n*$/, '\n')); }))),
    version.el, hiss ? hissHelp(false, v) : syntaxHelp(), cameText(ed), opensLine, rulesEd.el,
    one ? [needs.el, more(tx`Rules in @place mitm open the HTTPS traffic of their sites, of the connections that this policy takes. Interception has to be on for the devices (Settings → Interception), and they have to trust the router's certificate. It is an experiment.`),
      more(WITH_SITES()), tryRow(tryThis)] : null,
    el('label', { class: 'chk' }, checkbox({ checked: !p.platform.ignore_cname, onchange: function (e) { p.platform.ignore_cname = !e.target.checked; } }),
      el('span', null, tx`Match CNAME chains`, el('div', { class: 'small muted' }, tx`Also match when the queried name is an alias (CNAME) of a matching name.`))),
    dropMode(p),
    el('label', { class: 'f' }, tx`Include rule lists`), listBox, listAsks], true);

  b.appendChild(el('div', { class: 'cols' },
    group('pol-general', tx`Name and exit`, function () {
      var x = exitOf(own().exits, p);
      return (p.enabled ? '' : tx`disabled, `) + (x ? x.name : (p.tunnels.length ? p.tunnels.map(tunLabel).join(' → ') : tx`no tunnel`) + (p.kill_switch ? tx`, kill switch` : ''));
    }, [
      el('label', { class: 'f', for: 'pol-name' }, tx`Name`), textInput({ id: 'pol-name', value: p.name, oninput: function (e) { p.name = e.target.value; } }),
      chk(p, 'enabled', tx`Enabled`),
      goesTo(ed), way.tunnels,
      clientTagRow(p, picks.redraw), picks.el], true),
    way.leak));
  // Full-width cards sit below the grid: inside it, a card spanning every
  // column keeps all columns, and the row above showed an empty slot.
  b.appendChild(group('pol-devices', tx`Devices`, function () {
      return (p.apps.length ? tx`${p.apps.length} included` : tx`every device`) + (p.exclude_apps.length ? tx`, ${p.exclude_apps.length} excluded` : '');
    }, [
      el('div', { class: 'small muted tw:mb-1.5' }, tx`Include nothing to cover every device. Included devices only (no rules) → those whole devices go through the tunnel; with rules → only the matching destinations, only for them. Excluded devices are never handled by this policy: not routed, not blocked by its drop: rules, not under its leak protection.`),
      devBox]));
  b.appendChild(rulesCard);
  var sitesEd = one ? null : siteRules({ id: 'pol-mitm-rules', hiss: v === '2', of: function () { return sitesOf(p, ed); }, text: sitesNow, onChange: function (text, list) { ed.sites = text; p.mitm = list; needs.look(); version.look(); } });
  var siteLists = el('div', { id: 'pol-mitm-lists' });
  if (!one) mountState(siteLists, ChecklistPicker, {
    initial: p.mitm_lists.slice(),
    onChange: function (v) { p.mitm_lists = v; needs.look(); },
    props: { label: tx`MITM rule lists`, empty: tx`No MITM rule lists yet: create or import them under Library → Rule lists.`, items: choices(state.cfg) },
  });
  function tryThis() {
    var of = sitesOf(p, ed);
    return { id: p.id, listRules: agreedOf(p).length > 0 && p.lists.length > 0, lines: isNewer(of.domains) && !p.mitm.length ? of.domains : p.mitm.concat(listLines(state.cfg, p)), of: of, content: p.platform.content };
  }
  if (!one) {
    var sitesCard = group('pol-mitm', tx`MITM (experimental)`, function () { return policySites(p); }, [
      needs.el,
      el('div', { class: 'small muted tw:my-1.5' }, tx`The router opens the HTTPS traffic of the sites below, of the connections that this policy takes. Of the sites in the policy's other rules, only those above can be opened by themselves. The experiment has to be on for the devices (Settings → Interception), and they have to trust the router's certificate.`),
      more(WITH_SITES()),
      sitesEd.el,
      el('label', { class: 'f' }, tx`Include MITM rule lists`), hiss && !p.mitm_lists.length ? el('div', { class: 'small muted' }, tx`MITM rule lists are in version 1. A policy in version 2 cannot use them yet.`) : siteLists,
      hiss ? null : more(tx`Their rules count here like the ones above, and a line with ! in one of them leaves a site alone in all. Edit them under Library → Rule lists.`),
      tryRow(tryThis)]);
    sitesCard.id = 'mitm-card';
    b.appendChild(sitesCard);
  }
  needs.look();
  b.appendChild(contentRulesCard(p));

  b.appendChild(el('div', { class: 'row tw:mt-2.5' },
    btn(tx`Cancel`, function () { leavePolicy(function () { state.edit = null; render(); }); }),
    btn(ed.idx < 0 ? tx`Add policy` : tx`Update policy`, function () {
      if (!p.name) { toast(tx`Name required`); return; }
      if (!wayReady(p, ed.dns)) return;
      ed.asking = false; ed.tried = true; // showAsOne comes too late now
      Promise.all([rulesEd.check(), sitesEd ? sitesEd.check() : {}]).then(function (rs) {
        var r = rs[0], now = typed();
        if (rs.some(function (x) { return !x || (x.errors || []).length; })) { toast(tx`Fix the rule errors first`); return; }
        if (isNewer(now.rules)) {
          if (!isBlank(now.sites)) { toast(tx`In version 2.1 the MITM rules stand with the other rules, in @place mitm. Put them there and empty the MITM rules, or choose the version above the rules.`); return; }
          if (p.mitm_lists.length) { toast(tx`Untick this policy's MITM rule lists first: they are in version 1, and a policy in version 2 cannot use them yet.`); return; }
          p.mitm = [];
        } else if (isHiss(now.rules) !== isHiss(now.sites) && now.rules.trim() && now.sites.trim()) {
          toast(tx`The rules and the MITM rules of a policy are in one version. Choose a newer version above the rules to change the other ones too.`); return;
        } else p.mitm = siteLinesOf(now.sites);
        p.domains = r.version === 2 ? toSave(now.rules, p.lists.length > 0) : r.file.domains; p.asns = r.file.asns; p.cidrs = r.file.cidrs;
        // Only shown in version 2.1, and nothing changed: it stays as it was.
        if (ed.came && ed.came.rules === now.rules) { p.domains = ed.came.domains; p.mitm = ed.came.mitm; }
        setDNS(p, ed.dns);
        if (ed.idx < 0) state.cfg.policies.push(p); else state.cfg.policies[ed.idx] = p;
        state.edit = null; markDirty(); render();
      });
    }, 'pri'),
    el('span', { class: 'muted small' }, tx`Changes are applied when you press "Save & apply".`)));
}
function WITH_SITES() { return tx`With a site here, all HTTPS connections of this policy pass through the router's processor, which reads the site's name. Those to other sites are passed on unread. QUIC (HTTP/3) of this policy is refused, so that programs use the connections the router can open. Both can slow fast downloads down.`; }
// Once version 2.1 is offered, a policy in version 2 is shown as one text too. It is
// saved so only when that was changed (ed.came: the text, and the policy as it is saved).
function showAsOne(ed) {
  var p = ed.p, rules = policyRulesText(p), sites = p.mitm.join('\n');
  if (ed.tried || !offersNewer() || policyChanged() || p.mitm_lists.length || isNewer(rules) || !(isHiss(rules) || !rules && isHiss(sites))) return;
  ed.tried = ed.asking = true;
  Promise.all([api('POST', '/api/rulefile/convert', { rules: rules, sites: sites, lists: p.lists, one: true }),
    // A yes to the MITM rules of a list can be for the policy's rules as they are saved.
    agreedOf(p).length ? api('POST', '/api/rulefile/parse', { text: rules, lists: p.lists }) : {}]).then(function (rs) {
    var r = rs[0];
    // Where it would not do the same, the person chooses version 2.1 by hand, and sees why.
    if (state.edit !== ed || !ed.asking || policyChanged() || r.errors.length || r.notes.some(function (n) { return n.lost; })) return;
    keepListYes(ed, rs[1].mitm_lists || []);
    ed.had = { 2: { rules: rules, sites: sites, lists: p.lists.slice() } };
    ed.came = { rules: r.rules, domains: p.domains, mitm: p.mitm, notes: r.notes };
    ed.rules = r.rules; ed.sites = ''; p.mitm = [];
    ed.was = policyDraft(ed);
    render();
  }).catch(function () {}); // it stays in version 2
}
function cameText(ed) {
  if (!ed.came || ed.rules == null || choiceOf(ed.rules) !== '2.1') return null;
  return el('div', { class: 'small tw:my-1.5', id: 'pol-came' }, tx`This policy is saved in version 2. Here you see it in version 2.1: its rules and its MITM rules are one text. It is saved so once you change a rule.`,
    ed.came.notes.length ? el('details', null, el('summary', { class: 'muted tw:cursor-pointer' }, tx`Good to know`), changedRules({ notes: ed.came.notes, errors: [] }, '2.1')[2]) : null);
}
// Content rules of a policy (experimental builds): matched against what
// the mitm experiment intercepts for the policy's devices.
function contentRulesCard(p) {
  var list = el('div', { id: 'content-rules' });
  function opt(pairs, cur) { return pairs.map(function (o) { return el('option', { value: o[0], selected: cur === o[0] }, o[1]); }); }
  function draw() {
    list.textContent = '';
    if (!p.platform.content.length) list.appendChild(el('div', { class: 'small muted' }, tx`No content rules.`));
    p.platform.content.forEach(function (r, i) {
      var repl = textInput({ placeholder: tx`Replacement ($1 for a group of a regular expression)`, value: r.replace || '', 'aria-label': tx`Replacement`,
        style: r.action === 'replace' ? '' : 'display:none', onchange: function (e) { r.replace = e.target.value; } });
      list.appendChild(el('div', { class: 'card tw:my-1.5', 'data-content-rule': String(i) },
        el('div', { class: 'row' },
          el('label', { class: 'chk' }, toggle({ checked: !r.disabled, onchange: function (e) { r.disabled = !e.target.checked; } }), tx` On`),
          textInput({ placeholder: tx`Name (optional)`, value: r.name || '', 'aria-label': tx`Rule name`, onchange: function (e) { r.name = e.target.value; } }),
          select({ 'aria-label': tx`Direction`, onchange: function (e) { r.direction = e.target.value; if (r.direction === 'download' && r.where === 'url') { r.where = 'body'; draw(); } } },
            opt([['upload', tx`Upload (device to site)`], ['download', tx`Download (site to device)`]], r.direction)),
          select({ 'aria-label': tx`Where`, onchange: function (e) { r.where = e.target.value; if (r.where === 'url') { r.direction = 'upload'; draw(); } } },
            opt([['body', tx`Body`], ['headers', tx`Headers`], ['url', tx`Address (upload only)`]], r.where)),
          select({ 'aria-label': tx`Action`, onchange: function (e) { r.action = e.target.value; repl.style.display = r.action === 'replace' ? '' : 'none'; } },
            opt([['record', tx`Record`], ['block', tx`Block`], ['replace', tx`Replace`], ['route', tx`Route the site via this policy`]], r.action)),
          btn(tx`Remove`, function () { p.platform.content.splice(i, 1); draw(); }, 'btn-sm danger')),
        el('div', { class: 'row' },
          textInput({ class: 'tw:grow', placeholder: tx`Text to find, or a regular expression`, value: r.pattern || '', 'aria-label': tx`Pattern`, onchange: function (e) { r.pattern = e.target.value; } }),
          el('label', { class: 'chk' }, checkbox({ checked: !!r.regex, onchange: function (e) { r.regex = e.target.checked; } }), tx` Regular expression`)),
        repl,
        textInput({ placeholder: tx`Sites and paths: example.com, example.com/shop, */api, !not.example.com (empty = every intercepted site)`, value: (r.sites || []).join(', '), 'aria-label': tx`Sites`, title: tx`example.com covers the site and its subdomains. example.com/shop limits the rule to that path and everything below it, example.com/shop* to every path that starts so, */api to that path on every site. ! in front leaves a site or a path out. Paths are case-sensitive and compared without the query.`,
          onchange: function (e) { r.sites = lines(e.target.value); } })));
    });
  }
  draw();
  var g = group('pol-content', tx`Content rules (experimental)`, function () { return p.platform.content.length ? (p.platform.content.length === 1 ? tx`1 rule` : tx`${p.platform.content.length} rules`) : tx`none`; }, [
    el('div', { class: 'small muted tw:mb-1.5' }, tx`For HTTPS the mitm experiment intercepts (Settings → Interception) from this policy's devices. The policies that apply to a device are tried in order, as for domain rules: the first one with a rule for the site takes the connection, and its rules apply top to bottom. A rule can be limited to sites and to paths on them: example.com/shop is that path and everything below it (not /shopping), example.com/shop* every path that starts so, */api the path on every site, and ! in front leaves a site or path out. Paths are case-sensitive and compared without the query. Upload is what the device sends, download what the site answers. Plain text is matched without regard to case; bodies are matched as text only (pages, JSON, scripts, forms), decompressed, up to the first 1 MB. Block cuts the message at the match (earlier bytes of a download have already arrived). Replace rewrites it, which breaks anything that verifies its content: scripts with integrity hashes, signed downloads, app updates. "Route" adds the site's address to this policy's learned addresses, so later connections take its tunnel.`),
    list,
    el('div', { class: 'row' }, btn(tx`Add content rule`, function () { p.platform.content.push({ direction: 'download', where: 'body', pattern: '', action: 'record' }); draw(); }, 'btn-sm'))]);
  g.id = 'content-card';
  return g;
}
// Data for the React components.
function deviceOptions() {
  return knownDevices().map(function (d) { return { id: d.mac, name: d.name, ip: d.ip }; });
}
function groupOptions() {
  return state.cfg.network.groups.map(function (g) { return { name: g.name, members: g.devices }; });
}
function tunnelOptions() {
  var opts = TUNNELS.map(function (t) {
    return { id: t, label: t + (t.indexOf('ovpnc') === 0 ? ' (tun1' + t.slice(5) + ')' : ''), group: t.indexOf('wgc') === 0 ? tx`Router WireGuard clients` : tx`Router OpenVPN clients` };
  });
  [['wireguard', tx`Saved WireGuard tunnels`], ['openvpn', tx`Saved OpenVPN tunnels`], ['snakey', tx`Snakey tunnels`]].forEach(function (k) {
    tunnelsOf(k[0]).forEach(function (w) {
      opts.push({ id: w.id, label: tunLabel(w.id), group: k[1], disabled: !w.enabled, note: w.enabled ? '' : tx`disabled` });
    });
  });
  return opts;
}
// What a device sees of a connection that a policy's drop: rules block.
var DROP_MODES = [
  ['', tx`Refuse (default)`, tx`The router refuses the connection at once (TCP reset, ICMP error for the rest), so apps fail immediately instead of waiting.`],
  ['pretend', tx`Pretend to connect`, tx`The connection opens and then stays silent: the router accepts it itself, reads what the device sends and never answers. Apps wait until their own timeout instead of seeing a refusal. Other traffic (UDP, QUIC) is discarded without an error. The router holds up to 512 such connections for 10 minutes each; beyond that the oldest are closed. IPv6 needs IPv6 NAT on the router, otherwise its blocked connections get no answer at all.`],
];
function dropMode(p) {
  var help = el('div', { class: 'small muted' });
  function describe() {
    help.textContent = (DROP_MODES.filter(function (m) { return m[0] === (p.drop_mode || ''); })[0] || DROP_MODES[0])[2];
  }
  describe();
  return el('div', null,
    el('label', { class: 'f' }, tx`Blocked connections (drop: rules without type=)`),
    select({ 'aria-label': tx`Blocked connections`, onchange: function (e) { p.drop_mode = e.target.value; describe(); } },
      DROP_MODES.map(function (m) { return el('option', { value: m[0], selected: (p.drop_mode || '') === m[0] }, m[1]); })),
    help);
}
// How a policy picks its active tunnel among the usable ones.
var SELECTION_MODES = [
  ['priority', tx`Priority: list order (default)`, tx`Uses the first usable tunnel in the list above; the others are failover.`],
  ['latency', tx`Auto: lowest latency`, tx`Uses the usable tunnel with the lowest probe round trip (smoothed, counting failed probes against it). Good for games and calls.`],
  ['speed', tx`Auto: fastest download`, tx`Uses the usable tunnel with the highest measured throughput. Each tunnel downloads the speed test file (Settings) about once an hour, which uses some data. Good for streaming and downloads.`],
  ['balanced', tx`Auto: balanced`, tx`Weighs latency, loss and throughput together. Speed tests as above.`],
];
function selectionMode(p) {
  function mode() { return p.selection || 'priority'; }
  var help = el('div', { class: 'small muted' });
  function describe() {
    var m = (SELECTION_MODES.filter(function (m) { return m[0] === mode(); })[0] || SELECTION_MODES[0]);
    help.textContent = m[2] + (mode() === 'priority' ? '' : tx` List order breaks ties and is used until tunnels are measured. A working tunnel is only left for one clearly better (Settings → auto-switch margin and hold), since switching breaks the policy's open connections.`);
  }
  describe();
  return el('div', null,
    el('label', { class: 'f' }, tx`Tunnel selection`),
    select({ 'aria-label': tx`Tunnel selection`, onchange: function (e) { p.selection = e.target.value === 'priority' ? '' : e.target.value; describe(); } },
      SELECTION_MODES.map(function (m) { return el('option', { value: m[0], selected: mode() === m[0] }, m[1]); })),
    help);
}
// What the SNI proxy does with a policy's Encrypted Client Hello connections.
var ECH_MODES = [
  ['relay', tx`Relay: route by the public name (default)`, tx`ECH hides the real server name behind a public one (e.g. cloudflare-ech.com). The connection is routed by that public name like any other: add it to this policy's rules to send ECH traffic through the tunnel, otherwise it goes on to the next policy (via WAN if none takes it). drop: rules for the public name apply.`],
  ['drop', tx`Drop: reset ECH connections`, tx`Resets them, so a hidden name cannot get past this policy's drop: rules. Sites behind ECH-enabled CDNs (much of Cloudflare) then fail to load in browsers using DoH; browsers do not retry without ECH. Policies are tried in order: an earlier policy set to Route or Passthrough, or a Relay policy whose rules match, takes the connection first.`],
  ['route', tx`Route: send all of them through the tunnel`, tx`Sends every ECH connection from this policy's devices through its tunnel, whatever the public name, so ECH sites cannot get around the policy. This includes ECH sites you did not add, so more traffic uses the tunnel. Rules for the public name, drop: rules included, still apply first. Later policies do not get them. The shared CDN address is not learned, so connections to it without ECH are still matched by name.`],
  ['passthrough', tx`Passthrough: leave them alone`, tx`Relays them via WAN untouched: this policy does not route them and its drop: rules do not apply to them. Later policies do not get them; an earlier policy can still take them first.`],
];
function echMode(L) {
  if (!L.ech) L.ech = L.refuse_ech ? 'drop' : 'relay';
  var help = el('div', { class: 'small muted' });
  function describe() { help.textContent = (ECH_MODES.filter(function (m) { return m[0] === L.ech; })[0] || ECH_MODES[0])[2]; }
  describe();
  return el('div', null,
    el('label', { class: 'f' }, tx`Encrypted Client Hello (with the SNI proxy)`),
    select({ 'aria-label': tx`Encrypted Client Hello`, onchange: function (e) { L.ech = e.target.value; L.refuse_ech = L.ech === 'drop'; describe(); } },
      ECH_MODES.map(function (m) { return el('option', { value: m[0], selected: L.ech === m[0] }, m[1]); })),
    help);
}
function knownDevices() {
  var map = {};
  (state.clients || []).forEach(function (c) { map[c.mac] = { mac: c.mac, name: c.name, ip: c.ip }; });
  state.cfg.network.devices.forEach(function (d) { map[d.id] = map[d.id] || { mac: d.id }; map[d.id].name = d.name; });
  return Object.keys(map).sort().map(function (k) { return map[k]; });
}

// ---------- devices ----------
function viewDevices(b) {
  var cfg = state.cfg, net = cfg.network;
  b.appendChild(el('h3', null, tx`Groups`));
  net.groups.forEach(function (g, i) {
    var members = el('div');
    mountState(members, DeviceSelector, {
      initial: { include: g.devices.slice(), exclude: [] },
      bind: function (v) { return v; },
      onChange: function (v) { g.devices = v.include; markDirty(); },
      props: { devices: deviceOptions(), groups: [], allowExclude: false, emptyMeaning: tx`no devices yet`, noun: tx`This group` },
    });
    var why = el('div', { class: 'small tw:text-warn', role: 'alert' });
    var users = cfg.policies.filter(function (p) { return p.apps.concat(p.exclude_apps).indexOf('group:' + g.name) >= 0; }).map(function (p) { return p.name; });
    b.appendChild(el('div', { class: 'card' },
      el('div', { class: 'row' }, textInput({ value: g.name, 'aria-label': tx`Group name`, onchange: function (e) {
        var old = 'group:' + g.name; g.name = e.target.value.trim();
        var swap = function (d) { return d === old ? 'group:' + g.name : d; };
        cfg.policies.forEach(function (p) { p.apps = p.apps.map(swap); p.exclude_apps = p.exclude_apps.map(swap); });
        markDirty();
      } }), btn(tx`Delete group`, function () {
        var ref = 'group:' + g.name;
        var alone = cfg.policies.filter(function (p) { return p.apps.length && p.apps.every(function (d) { return d === ref; }); });
        var names = function (list) { return list.map(function (p) { return p.name; }).join(', '); };
        // The router refuses a policy without devices and rules, also one that is off.
        var bare = alone.filter(function (p) { 
          return !p.platform.client_tag && ![p].concat(cfg.rule_lists.filter(function (l) { return p.lists.indexOf(l.name) >= 0; }))
            .some(function (x) { return ruleCount(x) || x.asns.length || x.cidrs.length; });
        });
        why.textContent = '';
        if (bare.length) { why.textContent = tx`These policies have no rules and are only for this group: ${names(bare)}. Choose other devices for them, or delete them, before you delete the group.`; return; }
        function remove() {
          var drop = function (d) { return d !== ref; };
          // Without any device left a policy would be for every device.
          alone.forEach(function (p) { p.enabled = false; });
          cfg.policies.forEach(function (p) { p.apps = p.apps.filter(drop); p.exclude_apps = p.exclude_apps.filter(drop); });
          net.groups.splice(net.groups.indexOf(g), 1); markDirty(); render();
        }
        if (users.length) ask(tx`Delete group ${g.name}?\n\nIt is used by: ${users.join(', ')}. It is removed from those policies too.` + (alone.length ? '\n\n' + tx`These policies are off then, because no device is left in them: ${names(alone)}. Choose devices before you turn them on again: without any, they are for every device.` : ''), remove, { ok: tx`Delete`, danger: true });
        else remove();
      }, 'danger'), users.length ? el('span', { class: 'small muted' }, tx`used by ${users.join(', ')}`) : null),
      why, members));
  });
  b.appendChild(btn(tx`+ New group`, function () { net.groups.push({ name: 'group' + (net.groups.length + 1), devices: [] }); markDirty(); render(); }));

  b.appendChild(el('h3', null, tx`LAN clients`));
  b.appendChild(el('div', { class: 'scroll' }, el('table', null,
    el('tr', null, [tx`Name`, 'MAC', 'IP', tx`Friendly name`, tx`Add to group`].map(function (h) { return el('th', null, h); })),
    knownDevices().map(function (d) {
      var named = net.devices.filter(function (x) { return x.id === d.mac; })[0];
      var gsel = select({ 'aria-label': tx`Group for ${d.name || d.mac}` }, el('option', { value: '' }, '-'), net.groups.map(function (g) { return el('option', { value: g.name }, g.name); }));
      return el('tr', null, el('td', null, d.name || ''), el('td', { class: 'mono' }, d.mac), el('td', null, d.ip || ''),
        el('td', null, textInput({ value: named ? named.name : '', 'aria-label': tx`Friendly name of ${d.name || d.mac}`, size: 14, onchange: function (e) {
          var v = e.target.value.trim();
          net.devices = net.devices.filter(function (x) { return x.id !== d.mac; });
          if (v) net.devices.push({ name: v, id: d.mac });
          markDirty();
        } })),
        el('td', { class: 'row' }, gsel, btn(tx`Add`, function () {
          var g = net.groups.filter(function (x) { return x.name === gsel.value; })[0];
          if (g && g.devices.indexOf(d.mac) < 0) { g.devices.push(d.mac); markDirty(); render(); }
        })));
    }))));
}

// ---------- diagnostics ----------
function viewDiag(b) {
  // test a domain or an IP address, optionally trying a connection
  var inp = textInput({ placeholder: tx`www.netflix.com or 203.0.113.7`, size: 30, 'aria-label': tx`Domain or IP address` });
  var tryIt = checkbox({ checked: true, 'aria-label': tx`Try connecting from the router` });
  var port = numberInput({ min: 1, max: 65535, value: 443, 'aria-label': tx`Port` });
  var out = el('div', { class: 'tw:mt-2' });
  var PROBE_BADGE = { connected: 'ok', refused: 'bad', timeout: 'bad', unreachable: 'bad', error: 'bad', skipped: 'warn' };
  function probeLabel(x) { return { connected: tx`connected`, refused: tx`refused`, unreachable: tx`unreachable`, skipped: tx`not tried`, error: tx`error`, timeout: tx`timed out` }[x.result] || x.result; }
  function run() {
    var target = inp.value.trim();
    if (!target) { inp.focus(); return; }
    var q = '/api/test?target=' + encodeURIComponent(target);
    var p = parseInt(port.input.value, 10);
    if (tryIt.checked && p >= 1 && p <= 65535) q += '&port=' + p;
    out.textContent = tryIt.checked ? tx`Testing (trying connections takes up to 4 s)...` : tx`Testing...`;
    api('GET', q).then(function (r) {
      out.innerHTML = '';
      var rule = r.ip ? (r.matched ? tx`address in ${r.matched}` : '') : tx`rule ${r.matched}${r.matched_via && r.matched_via !== r.domain ? tx` via ${r.matched_via}` : ''}`;
      out.appendChild(el('div', { class: 'kv', 'data-test-result': '' },
        el('span', null, r.ip ? tx`IP address` : tx`Domain`), el('span', { class: 'mono' }, r.domain),
        r.ip ? null : [el('span', null, tx`CNAME chain`), el('span', { class: 'mono' }, (r.chain || []).length ? r.domain + ' → ' + r.chain.join(' → ') : tx`none`)],
        el('span', null, tx`Policy`), el('span', null, r.policy ? r.policy + (rule ? ' (' + rule + ')' : '') : tx`none`,
          r.blocked ? [' ', badge(tx`blocked`, 'bad')] : null),
        (r.excluded || []).length ? [el('span', null, tx`Excluded by`), el('span', null, r.excluded.join(', '))] : null,
        el('span', null, tx`Tunnel`), el('span', null, r.tunnel ? tunLabel(r.tunnel) + ' ' + (r.country || '') : r.policy ? tx`none` : tx`- (WAN)`),
        r.ip ? null : [el('span', null, tx`Addresses`), el('span', null, (r.addrs || []).length ? r.addrs.map(function (a) { return el('div', { class: 'mono' }, a.ip + (a.blocked_by ? '  ⛔ ' + a.blocked_by : '') + (a.in_set ? '  ✓ ' + a.in_set : (a.blocked_by ? '' : tx`  ✗ not in a set`))); }) : tx`none`)],
        r.error ? [el('span', null, tx`Error`), el('span', null, r.error)] : null));
      (r.notes || []).forEach(function (n) { out.appendChild(el('div', { class: 'small tw:text-warn' }, n)); });
      if ((r.probes || []).length) {
        out.appendChild(el('div', { class: 'small muted tw:mt-2' }, tx`Connection from the router over the same path (TCP port ${r.probes[0].port})`));
        out.appendChild(el('div', { class: 'scroll' }, el('table', { 'data-probes': '' },
          el('tr', null, [tx`Address`, tx`Path`, tx`Result`, tx`Time##duration`, tx`Detail`].map(function (h) { return el('th', null, h); })),
          r.probes.map(function (x) {
            return el('tr', null, el('td', { class: 'mono' }, x.ip),
              el('td', null, !x.path ? '-' : x.path === 'wan' ? 'WAN' : tx`Tunnel ${tunLabel(x.path.slice(7))}`),
              el('td', null, badge(probeLabel(x), PROBE_BADGE[x.result] || 'warn')),
              el('td', null, x.took_ms != null && x.result !== 'skipped' ? fmtMs(x.took_ms) : ''),
              el('td', { class: 'small' }, x.detail || ''));
          }))));
        out.appendChild(el('div', { class: 'small muted' }, tx`Sent by the router itself, so drop rules, device limits and the device's own DNS do not apply to it: a refusal here comes from the far end or the network on the way.`));
      } else if (tryIt.checked && !(r.addrs || []).length) {
        out.appendChild(el('div', { class: 'small muted tw:mt-1.5' }, tx`No addresses to try.`));
      }
    }).catch(function (e) { out.textContent = e.message; });
  }
  inp.addEventListener('keydown', function (e) { if (e.key === 'Enter') run(); });
  b.appendChild(el('div', { class: 'card', id: 'route-test' }, el('b', null, tx`Test a domain or IP address`),
    el('div', { class: 'small muted' }, tx`Shows which policy and tunnel traffic to it takes. A domain is looked up through the router's dnsmasq, as LAN devices do.`),
    el('div', { class: 'row tw:my-1.5' }, inp, btn(tx`Test`, run, 'pri')),
    el('div', { class: 'row small' }, el('label', { class: 'chk' }, tryIt, tx` Try connecting from the router on port`), port),
    out));

  b.appendChild(dnsLookupCard(function (name) { inp.value = name; run(); inp.scrollIntoView({ block: 'center' }); }));

  // browser leak test
  var lt = el('div', { class: 'small' }, tx`Checks what this browser exposes: HTTP exit IP and WebRTC (STUN) public IPs, compared with the WAN and tunnel exits.`);
  b.appendChild(el('div', { class: 'card' }, el('b', null, tx`Leak test for this device`), lt, el('div', { class: 'tw:mt-1.5' }, btn(tx`Run browser leak test`, function () { browserLeakTest(lt); }, 'pri'))));

  // router audit
  var audit = el('div', null, tx`Loading...`);
  b.appendChild(el('div', { class: 'card' }, el('b', null, tx`Router-side leak audit`), audit));
  api('GET', '/api/leaks').then(function (r) {
    audit.innerHTML = '';
    if (!r.length) audit.textContent = tx`No enabled policies.`;
    r.forEach(function (lc) {
      audit.appendChild(el('div', { class: 'tw:my-1.5' }, el('b', null, lc.policy),
        el('ul', null, (lc.ok || []).map(function (x) { return el('li', null, badge(tx`ok`, 'ok'), ' ', x); }), (lc.warn || []).map(function (x) { return el('li', null, badge(tx`warn`, 'warn'), ' ', x); }))));
    });
  }).catch(function (e) { audit.textContent = e.message; });

  b.appendChild(el('p', { class: 'small muted' }, tx`Learned addresses (DNS answers, WebRTC peers, STUN/TURN servers) are under Activity → Learnings.`));

  // logs + plan
  var logOut = el('pre', null, '');
  var planOut = el('pre', null, '');
  b.appendChild(el('div', { class: 'card' }, el('b', null, tx`Logs`), ' ', btn(tx`Refresh`, loadLogs), logOut));
  b.appendChild(el('div', { class: 'card' }, el('b', null, tx`Generated firewall rules`), ' ', btn(tx`Show`, function () {
    api('GET', '/api/plan').then(function (p) { planOut.textContent = Object.keys(p.Restore || {}).sort().map(function (k) { return '### ' + k + '\n' + p.Restore[k]; }).join('\n'); });
  }), planOut));
  function loadLogs() { api('GET', '/api/logs').then(function (l) { logOut.textContent = l.slice(-200).map(function (e) { return new Date(e.time).toLocaleTimeString() + ' ' + e.level + ' ' + e.msg; }).join('\n'); }); }
  loadLogs();
}

// DNS lookup: records from a resolver over a chosen path (the router's
// dnsmasq, WAN or a tunnel), with the route the query took.
function fmtMs(ms) { return ms >= 1000 ? (ms / 1000).toFixed(2) + ' s' : ms >= 10 ? ms.toFixed(0) + ' ms' : ms.toFixed(1) + ' ms'; }
var DNS_TYPES = ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'NS', 'SOA', 'PTR', 'SRV', 'HTTPS', 'CAA'];
function dnsLookupCard(testRouting) {
  var name = textInput({ placeholder: tx`example.com or an IP address`, size: 26, 'aria-label': tx`Name to look up` });
  var type = select({ 'aria-label': tx`Record type` }, DNS_TYPES.map(function (t) { return el('option', { value: t }, t); }));
  var via = select({ 'aria-label': tx`Path` }, el('option', { value: 'router' }, tx`Router's dnsmasq (as LAN devices)`), el('option', { value: 'wan' }, tx`WAN, direct`));
  var server = textInput({ placeholder: '1.1.1.1', size: 16, 'aria-label': tx`Resolver` });
  var serverWrap = el('span', { class: 'row' }, el('span', { class: 'small muted' }, tx`Resolver`), server);
  var out = el('div');
  var wanDNS = null;
  api('GET', '/api/dnslookup/vias').then(function (p) {
    wanDNS = p.wan_dns; sync();
    p.vias.filter(function (v) { return v !== 'router' && v !== 'wan'; }).forEach(function (t) {
      var st = state.status && state.status.tunnels && state.status.tunnels[t];
      via.addOption(t, tx`Tunnel ${tunLabel(t)}${st && st.country ? ' (' + st.country + ')' : ''}${st && !st.healthy ? tx` - unhealthy` : ''}`);
    });
  }).catch(function () {});
  // WAN uses the router's own WAN DNS setting unless a resolver is typed.
  function wanHint() {
    if (!wanDNS || !wanDNS.servers || !wanDNS.servers.length) return '1.1.1.1';
    return wanDNS.dot ? tx`router DNS (DoT)` : tx`router DNS (${wanDNS.servers[0]})`;
  }
  function sync() {
    serverWrap.style.display = via.value === 'router' ? 'none' : '';
    server.placeholder = via.value === 'wan' ? wanHint() : '1.1.1.1';
  }
  via.addEventListener('change', sync); sync();

  function query(v) {
    var q = 'name=' + encodeURIComponent(name.value.trim()) + '&type=' + encodeURIComponent(type.value) + '&via=' + encodeURIComponent(v);
    if (v !== 'router' && server.value.trim()) q += '&server=' + encodeURIComponent(server.value.trim());
    return api('GET', '/api/dnslookup?' + q);
  }
  function viaLabel(v) { return v === 'router' ? tx`Router's dnsmasq` : v === 'wan' ? tx`WAN, direct` : tx`Tunnel ${tunLabel(v)}`; }
  function render(r, title) {
    var box = el('div', { class: 'tw:mt-2' });
    if (title) box.appendChild(el('div', { class: 'row' }, el('b', null, title), r.took_ms != null ? el('span', { class: 'small muted' }, fmtMs(r.took_ms)) : null));
    box.appendChild(el('div', { class: 'row small muted' },
      r.rcode ? badge(r.rcode, r.rcode === 'NOERROR' ? (r.records.some(function (x) { return x.section === 'answer'; }) ? 'ok' : 'warn') : 'bad') : null,
      el('span', { class: 'mono' }, r.name + ' ' + r.type), r.server ? el('span', null, '@ ' + r.server) : null,
      r.took_ms != null ? el('span', null, r.error ? tx`failed after ${fmtMs(r.took_ms)}` : tx`took ${fmtMs(r.took_ms)}`) : null, r.tcp ? el('span', null, tx`truncated over UDP, retried over TCP`) : null));
    if (r.error) box.appendChild(el('div', { class: 'err' }, r.error));
    if (r.records && r.records.length) box.appendChild(el('div', { class: 'scroll' }, el('table', null,
      el('tr', null, [tx`Name`, 'TTL', tx`Type`, tx`Data`].map(function (h) { return el('th', null, h); })),
      r.records.map(function (x) {
        return el('tr', { class: x.section === 'answer' ? '' : 'muted' }, el('td', { class: 'mono' }, x.name), el('td', null, x.ttl + 's'),
          el('td', null, x.type + (x.section === 'answer' ? '' : ' (' + x.section + ')')), el('td', { class: 'mono' }, x.data));
      }))));
    else if (!r.error) box.appendChild(el('div', { class: 'small muted' }, tx`No records.`));
    if (r.cut && !r.error) box.appendChild(el('div', { class: 'small muted' }, tx`The answer has more than this.`));
    if (r.route && r.route.length) {
      box.appendChild(el('div', { class: 'small muted tw:mt-1.5' }, tx`Route the query took`));
      box.appendChild(el('ol', { class: 'route' }, r.route.map(function (h) {
        return el('li', null, h.what, h.detail ? el('span', { class: 'small muted' }, ' - ' + h.detail) : null);
      })));
    }
    return box;
  }
  function run() {
    if (!name.value.trim()) { name.focus(); return; }
    out.textContent = tx`Looking up...`;
    query(via.value).then(function (r) {
      out.innerHTML = '';
      out.appendChild(render(r));
      if (r.type === 'A' || r.type === 'AAAA' || r.type === 'CNAME') out.appendChild(el('div', { class: 'tw:mt-1.5' }, btn(tx`How is this name routed?`, function () { testRouting(r.name); })));
    }).catch(function (e) { out.textContent = e.message; });
  }
  function compare() {
    if (!name.value.trim()) { name.focus(); return; }
    var vs = via.choices.map(function (o) { return o.value; });
    out.innerHTML = '';
    vs.forEach(function (v) {
      var slot = el('div', { class: 'tw:mt-2 small muted' }, tx`${viaLabel(v)}: looking up...`);
      out.appendChild(slot);
      query(v).then(function (r) { slot.replaceWith(render(r, viaLabel(v))); }).catch(function (e) { slot.textContent = viaLabel(v) + ': ' + e.message; });
    });
  }
  name.addEventListener('keydown', function (e) { if (e.key === 'Enter') run(); });
  server.addEventListener('keydown', function (e) { if (e.key === 'Enter') run(); });
  return el('div', { class: 'card' }, el('b', null, tx`DNS lookup`),
    el('div', { class: 'small muted' }, tx`Ask a resolver directly and see the route the query took and how long it took. WAN uses the router's own WAN DNS setting (including DNS-over-TLS) unless you type a resolver. Compare paths to spot answers that differ by country, or DNS that leaves by the WAN.`),
    el('div', { class: 'row tw:my-1.5' }, name, type, via, serverWrap, btn(tx`Look up`, run, 'pri'), btn(tx`Compare all paths`, compare)),
    out);
}

function browserLeakTest(box) {
  box.textContent = tx`Running...`;
  var s = state.status || {};
  var known = {};
  if (s.wan_ip) known[s.wan_ip] = tx`WAN (real IP)`;
  Object.keys(s.tunnels || {}).forEach(function (k) { if (s.tunnels[k].exit_ip) known[s.tunnels[k].exit_ip] = tx`tunnel ${k} ${s.tunnels[k].country || ''}`; });
  function label(ip) { return known[ip] ? known[ip] : tx`unknown (WAN behind CGNAT, or another VPN)`; }
  var res = { http: null, stun: {} };
  var httpP = fetch('https://api.ipify.org?format=json').then(function (r) { return r.json(); }).then(function (j) { res.http = j.ip; }).catch(function (e) { res.http = tx`error: ${e.message}`; });
  var stunP = new Promise(function (resolve) {
    if (!window.RTCPeerConnection) { res.stun.error = tx`WebRTC not available`; return resolve(); }
    var pc = new RTCPeerConnection({ iceServers: (own().settings.stun_test_servers || []).map(function (u) { return { urls: u }; }) });
    pc.createDataChannel('x');
    pc.onicecandidate = function (e) {
      if (!e.candidate) { pc.close(); return resolve(); }
      var m = /candidate:\S+ \d+ \S+ \d+ (\S+) \d+ typ (\S+)/.exec(e.candidate.candidate);
      if (m && m[2] === 'srflx') res.stun[m[1]] = true;
    };
    pc.createOffer().then(function (o) { return pc.setLocalDescription(o); });
    setTimeout(function () { try { pc.close(); } catch (e) {} resolve(); }, 6000);
  });
  Promise.all([httpP, stunP]).then(function () {
    box.innerHTML = '';
    box.appendChild(el('div', { class: 'kv' },
      el('span', null, tx`HTTP exit`), el('span', null, res.http + ' → ' + label(res.http)),
      el('span', null, tx`WebRTC public IPs`), el('span', null, Object.keys(res.stun).filter(function (k) { return k !== 'error'; }).map(function (ip) {
        return el('div', null, ip + ' → ' + label(ip), ip === s.wan_ip ? ' ' : '', ip === s.wan_ip ? badge(tx`real IP visible`, 'warn') : null);
      }), res.stun.error || (Object.keys(res.stun).length ? '' : tx`none (STUN blocked or no public candidates)`))));
    box.appendChild(el('div', { class: 'small muted tw:mt-1.5' },
      tx`The test page itself and the STUN test servers are not policy destinations, so they normally exit via WAN. A WAN IP here is expected unless this device is in a whole-device policy. To test a policy, add api.ipify.org and the STUN server host to it temporarily.`));
  });
}

// ---------- settings ----------
function viewSettings(b) {
  var s = own().settings;
  // A field with its label: for= ties them, so a click on the label
  // goes to the field and screen readers name it.
  function field(key, label, help, control) {
    var input = control.input || control;
    if (input.tagName === 'INPUT' || input.tagName === 'TEXTAREA') { input.id = input.id || 'set-' + key; return el('div', null, el('label', { class: 'f', for: input.id }, label), control, help ? more(help) : null); }
    var id = 'set-' + key + '-l';
    input.setAttribute('aria-labelledby', id);
    return el('div', null, el('label', { class: 'f', id: id }, label), control, help ? more(help) : null);
  }
  function num(key, label, help) {
    return field(key, label, help, numberInput({ value: s[key], onchange: function (e) { s[key] = parseInt(e.target.value, 10) || 0; markDirty(); } }));
  }
  // A number with fixed bounds.
  function range(key, label, help, min, max, unit) {
    return field(key, label, help, slider({ min: min, max: max, value: s[key], unit: unit, onchange: function (e) { s[key] = e.target.value; markDirty(); } }));
  }
  // kind: 'url' checks that an address was typed.
  function txt(key, label, help, kind) {
    return field(key, label, help, (kind === 'url' ? urlInput : textInput)({ value: s[key], size: 36, onchange: function (e) { s[key] = e.target.value.trim(); markDirty(); } }));
  }
  function list(key, label, help) {
    return field(key, label, help, textArea({ class: 'tw:min-h-[50px]', onchange: function (e) { s[key] = lines(e.target.value); markDirty(); } }, (s[key] || []).join('\n')));
  }
  function bool(key, label, help, at) {
    at = at || s;
    return el('label', { class: 'chk' }, toggle({ checked: at[key], onchange: function (e) { at[key] = e.target.checked; markDirty(); } }), el('span', null, label, help ? more(help) : null));
  }
  function general() {
    return [
    group('set-health', tx`Health & failover`, function () { return tx`check every ${s.health_interval} s, failover after ${s.probe_failures} failed probes, fail-back ${s.auto_failback ? tx`on` : tx`off`}`; }, [
      num('health_interval', tx`Health check interval (s)`),
      num('handshake_max_age', tx`Max WireGuard handshake age (s)`),
      list('probe_targets', tx`Probe targets (host:port, TCP through each tunnel)`),
      num('probe_failures', tx`Consecutive probe failures before failover`),
      bool('auto_failback', tx`Auto fail-back to higher-priority tunnel`),
      num('idle_stop_after', tx`Idle disconnect (s)`, tx`Policies with "Disconnect when idle": how long without a connection before their saved WireGuard tunnels disconnect.`),
      num('failback_hold', tx`Fail-back hold-down (s)`, tx`The primary must be healthy this long before traffic moves back. Automatic selection waits this long before moving to a tunnel that came back too.`),
      range('auto_switch_margin', tx`Auto-switch margin`, tx`Automatic tunnel selection leaves a working tunnel only for one at least this much better.`, 1, 90, '%'),
      num('auto_switch_hold', tx`Auto-switch hold (s)`, tx`Automatic tunnel selection stays on a working tunnel at least this long before switching for performance.`),
      txt('speed_test_url', tx`Speed test URL`, tx`Downloaded through each tunnel of policies selecting by speed or balanced (at most 50 MB is read).`, 'url'),
      num('speed_test_interval', tx`Speed test interval (s)`, tx`Also right after a tunnel becomes healthy.`),
      bool('flush_conntrack', tx`Flush connections on failover`, tx`Needs the conntrack tool; makes clients reconnect through the new tunnel immediately.`)]),
    group('set-geo', tx`Exit country check`, function () { return tx`every ${s.geo_interval} s${s.geo_strict ? tx`, strict` : ''}`; }, [
      txt('geo_url', tx`Geo-IP URL (fetched through each tunnel)`, '', 'url'),
      txt('geo_country_field', tx`JSON field with country code`),
      txt('geo_ip_field', tx`JSON field with IP`),
      num('geo_interval', tx`Geo check interval (s)`),
      bool('geo_strict', tx`Strict: unknown country counts as failure`)]),
    group('set-rtc', tx`WebRTC & sets`, function () { return tx`session TTL ${s.session_ttl} s, domain entries ${s.domain_set_timeout ? tx`kept ${s.domain_set_timeout} s` : tx`kept while there is room`}`; }, [
      num('session_timeout', tx`WebRTC session window (s)`, tx`How long after the last policy connection a device's STUN is still attributed to the policy.`),
      num('session_ttl', tx`Session TTL (s)`, tx`How long a device session (session: rules, WebRTC peers) lasts after the device's last connection to the address. A new connection renews it; after it ends, the next lookup starts a new one.`),
      num('stun_server_ttl', tx`Learning group default idle TTL (s)`, tx`How long a learned STUN/TURN server stays in its group (see Activity → Learnings) after its last connection. Groups can override it or be pinned.`),
      txt('stun_ports', tx`STUN/TURN ports (fallback mode)`),
      num('domain_set_timeout', tx`Domain set entry timeout (s, 0 = kept while there is room)`),
      num('save_interval', tx`Persist learned sets every (s)`),
      num('asn_refresh', tx`ASN refresh (hours)`),
      list('stun_test_servers', tx`STUN servers for the browser leak test`)]),
    group('set-storage', tx`Where Snake is stored`, storagePlace, viewStorage()),
    group('set-adv', tx`Advanced`, function () { return tx`API port ${s.api_port}, client interfaces ${s.lan_interfaces}`; }, [
      bool('doh_canary', tx`Answer DoH canary domains with NXDOMAIN`, tx`Firefox and iCloud Private Relay turn themselves off network-wide. The list is under DNS → Canary domains.`, state.cfg),
      bool('pre_resolve', tx`Pre-resolve policy domains at start`),
      txt('lan_interfaces', tx`Client interfaces (iptables -i patterns, space-separated)`, tx`br+ = LAN and guest networks, wgs+ = WireGuard server clients, tun2+ = OpenVPN server clients (tun mode). Remove a pattern to leave those clients alone.`),
      num('api_port', tx`API port (HTTPS uses port + 1)`, tx`Restart the daemon after changing.`),
      num('queue_base', tx`NFQUEUE base number`),
      el('label', { class: 'f', for: 'set-mark-mask' }, tx`Mark mask (hex)`),
      hexInput({ id: 'set-mark-mask', value: '0x' + (s.mark_mask >>> 0).toString(16), onchange: function (e) { s.mark_mask = parseInt(e.target.value, 16) >>> 0; markDirty(); } }),
      el('div', { class: 'small muted' }, tx`Packet mark bits owned by Snake (routing). Default 0xff0000 avoids Merlin VPN Director (0xf000). Do not use bits 24-31: Broadcom routers use them for egress port, IPsec and policy routing.`),
      el('label', { class: 'f', for: 'set-conn-mark-mask' }, tx`Connection mark mask (hex)`),
      hexInput({ id: 'set-conn-mark-mask', value: '0x' + (s.conn_mark_mask >>> 0).toString(16), onchange: function (e) { s.conn_mark_mask = parseInt(e.target.value, 16) >>> 0; markDirty(); } }),
      el('div', { class: 'small muted' }, tx`Where Snake keeps the policy of each connection in conntrack. Default 0x3fc00000 is clear of Adaptive QoS (0xc03fffff), which stores its categories in conntrack marks.`)])];
  }
  var cur = state.sub.settings;
  add(b, cur === 'dns' ? viewDNSSettings(num) : cur === 'updates' ? viewUpdates(bool, txt) : cur === 'experiments' ? viewExperiments() : general());
}

// ---------- DNS ----------
var KNOWN_DNS = { '9.9.9.9': 'dns.quad9.net', '149.112.112.112': 'dns.quad9.net', '9.9.9.11': 'dns11.quad9.net', '1.1.1.1': 'cloudflare-dns.com', '1.0.0.1': 'cloudflare-dns.com',
  '8.8.8.8': 'dns.google', '8.8.4.4': 'dns.google', '94.140.14.14': 'dns.adguard-dns.com', '94.140.15.15': 'dns.adguard-dns.com',
  '208.67.222.222': 'dns.opendns.com', '208.67.220.220': 'dns.opendns.com', '194.242.2.2': 'dns.mullvad.net' };
// Resolver address, protocol and (for DoT/DoH) certificate name / path.
function dnsUpstream(L) {
  L.dns_protocol = L.dns_protocol || 'udp';
  var extra = el('div');
  function draw() {
    extra.innerHTML = '';
    if (L.dns_protocol === 'udp') {
      extra.appendChild(el('div', { class: 'small muted' }, tx`Plain DNS, sent inside the encrypted tunnel. The resolver sees the queries; your ISP does not.`));
      return;
    }
    var known = KNOWN_DNS[L.dns_server];
    extra.appendChild(el('div', { class: 'row' }, el('span', { class: 'small muted' }, tx`Certificate name`),
      textInput({ value: L.dns_tls_name || '', 'aria-label': tx`Certificate name`, size: 22, placeholder: known || tx`e.g. dns.quad9.net`, oninput: function (e) { L.dns_tls_name = e.target.value.trim(); } })));
    if (L.dns_protocol === 'doh') extra.appendChild(el('div', { class: 'row tw:mt-1' }, el('span', { class: 'small muted' }, tx`Path##of an address`),
      textInput({ value: L.dns_doh_path || '/dns-query', 'aria-label': tx`Path##of an address`, size: 16, oninput: function (e) { L.dns_doh_path = e.target.value.trim(); } })));
    extra.appendChild(el('div', { class: 'small muted' }, (L.dns_protocol === 'dot' ? tx`DNS over TLS (port 853) from the router to the resolver, through the tunnel. ` : tx`DNS over HTTPS (port 443) from the router to the resolver, through the tunnel. `) + tx`Leave the name empty for well-known resolvers. If the resolver cannot be reached, lookups for this policy fail instead of falling back to plain DNS.`));
  }
  draw();
  return el('div', { class: 'tw:mt-1 tw:mb-2' },
    el('div', { class: 'row' }, el('span', { class: 'small muted' }, tx`Resolver`),
      ipInput({ value: L.dns_server, size: 16, 'aria-label': tx`Resolver address`, oninput: function (e) { L.dns_server = e.target.value.trim(); if (L.dns_protocol !== 'udp') draw(); } }, { v4: true }),
      select({ 'aria-label': tx`Resolver protocol`, onchange: function (e) { L.dns_protocol = e.target.value; draw(); } },
        [['udp', tx`Plain DNS`], ['dot', tx`DNS over TLS`], ['doh', tx`DNS over HTTPS`]].map(function (o) { return el('option', { value: o[0], selected: L.dns_protocol === o[0] }, o[1]); }))),
    extra);
}
// A per-policy toggle that Settings overrides: grey it out and say why.
function overridden(key, node) {
  var mode = state.cfg[key];
  if (mode !== 'always' && mode !== 'never') return node;
  node.style.opacity = '.55';
  node.querySelector('input').disabled = true;
  node.lastChild.appendChild(el('div', { class: 'small tw:text-warn' }, mode === 'always' ? tx`Overridden in Settings: always blocked for the whole LAN` : tx`Overridden in Settings: never blocked`));
  return node;
}
// ---------- editable block lists (DoH hostnames, addresses, canaries) ----------
// One entry per line; "# Name" lines head a preset group and "# entry"
// is an entry switched off. Each group gets a checkbox that switches all
// of its entries on or off; the text stays editable for anything else.
function blockLines(t) { return (t || '').split('\n').map(function (x) { return x.trim(); }).filter(Boolean); }
function offEntry(line) { var m = /^#\s*(\S+)$/.exec(line); return m && /[.:]/.test(m[1]) ? m[1] : null; }
function blockGroups(list) {
  var groups = [], g = null;
  (list || []).forEach(function (line, i) {
    var off = line.charAt(0) === '#' ? offEntry(line) : null;
    if (line.charAt(0) === '#' && off === null) { g = { name: line.replace(/^#\s*/, ''), on: 0, off: 0, idx: [] }; groups.push(g); return; }
    if (!g) { g = { name: tx`Custom`, on: 0, off: 0, idx: [] }; groups.push(g); }
    g.idx.push(i);
    if (off === null) g.on++; else g.off++;
  });
  return groups.filter(function (x) { return x.idx.length; });
}
function presetList(key, label, help) {
  var s = own().settings;
  var chips = el('div', { class: 'tw:flex tw:flex-wrap tw:gap-x-3' });
  var count = el('span', { class: 'small muted' });
  var ta = textArea({ class: 'tw:min-h-[120px] tw:font-mono tw:text-xs', spellcheck: 'false', autocapitalize: 'off', autocomplete: 'off',
    onchange: function (e) { s[key] = blockLines(e.target.value); markDirty(); draw(false); } });
  function draw(text) {
    var list = s[key] || [];
    if (text !== false) ta.value = list.join('\n');
    chips.innerHTML = '';
    blockGroups(list).forEach(function (g) {
      var cb = checkbox({ checked: g.on > 0, onchange: function (e) {
        var on = e.target.checked;
        g.idx.forEach(function (i) {
          var line = list[i], off = line.charAt(0) === '#' ? offEntry(line) : null;
          if (on && off !== null) list[i] = off;
          if (!on && off === null) list[i] = '# ' + line;
        });
        s[key] = list; markDirty(); draw();
      } });
      cb.indeterminate = g.on > 0 && g.off > 0;
      chips.appendChild(el('label', { class: 'chk', title: tx`${g.on} on, ${g.off} off` }, cb, el('span', null, g.name)));
    });
    var active = list.filter(function (l) { return l.charAt(0) !== '#'; }).length;
    count.textContent = tx`${active} active${active ? '' : tx` (nothing blocked)`}`;
  }
  draw();
  return el('div', { class: 'tw:mt-2' }, el('label', { class: 'f' }, label), chips, ta,
    el('div', { class: 'row' }, count,
      btn(tx`Restore defaults`, function () {
        api('GET', '/api/presets/doh').then(function (p) {
          ask(tx`Replace ${label} with the default list?\n\nYour edits to it are lost.`, function () { s[key] = p[key]; markDirty(); draw(); }, { ok: tx`Replace`, danger: true });
        }).catch(function (e) { toast(e.message); });
      }, 'btn-sm')),
    help ? el('div', { class: 'small muted' }, help) : null);
}
function viewDNSSettings(num) {
  var s = state.cfg;
  function mode(key, label, what) {
    return el('div', null, el('label', { class: 'f' }, label),
      select({ 'aria-label': label, onchange: function (e) { s[key] = e.target.value; markDirty(); } },
        [['policy', tx`Per policy`], ['always', tx`Always (whole LAN)`], ['never', tx`Never (allow ${what})`]].map(function (o) {
          return el('option', { value: o[0], selected: (s[key] || 'policy') === o[0] }, o[1]);
        })));
  }
  return el('div', { class: 'card' }, el('b', null, 'DNS'),
    mode('block_dot', tx`Block DNS over TLS (port 853)`, 'DoT'),
    mode('block_doh', tx`Block DNS over HTTPS (known resolvers)`, 'DoH'),
    el('div', { class: 'small muted' }, tx`"Per policy" uses each policy's leak protection toggle. Blocking makes devices fall back to the router's DNS, which Snake needs to see which domains they use. "Never" lets them keep encrypted DNS, but domain rules then miss those devices' lookups.`),
    num('dns_forward_port', tx`Preferred local port base for DoT/DoH`, tx`Policy id is added. Occupied ports and mDNS port 5353 are skipped automatically; Overview shows the actual port. Only reachable from the router itself.`),
    num('sni_proxy_port', tx`SNI proxy port`, tx`Used by policies with "Route HTTPS by TLS server name". Only connections redirected by Snake are served.`),
    el('div', { class: 'small muted tw:mt-2' }, tx`Block lists: untick a group, or put # in front of a line, to stop blocking it (e.g. if an app or service stops working). Add your own entries on new lines.`),
    presetList('doh_addresses', tx`DoH resolver addresses`, tx`IPs or CIDRs (IPv4 and IPv6). Port 443 to them is rejected for devices with DoH blocked.`),
    presetList('doh_domains', tx`DoH hostnames`, tx`Answered with NXDOMAIN when DoH is blocked for the whole LAN, so browsers fall back to normal DNS.`),
    presetList('canary_domains', tx`Canary domains`, tx`Answered with NXDOMAIN while "Answer DoH canary domains" (Advanced) is on and DoH is blocked anywhere. NXDOMAIN for the iCloud Private Relay names turns Private Relay off on Apple devices.`));
}

// ---------- updates ----------
function loadUpdate(refresh) {
  state.updLoading = true;
  return api('GET', '/api/update' + (refresh ? '?refresh=1' : '')).then(function (r) { state.upd = r; })
    .catch(function (e) { state.upd = { error: e.message }; })
    .then(function () { state.updLoading = false; if (state.tab === 'settings') render(); });
}
// ---------- update progress ----------
// While an update, version change or rollback runs, a bar pinned to the
// bottom of the window says what the router is doing and how far it is.
// state.updRun holds it: { from, step, version, done, total, rollback,
// observed (started elsewhere: automatic update, CLI, another tab) }.
var UPD_STEPS = [['checking', tx`Check`], ['downloading', tx`Download`], ['verifying', tx`Verify`], ['installing', tx`Install`], ['restarting', tx`Restart`]];
var UPD_WAIT = 120000; // ms the restarted daemon gets to answer
var updEl = null;
var bootVersion = ''; // the daemon's version when this page loaded
function updPercent(run) {
  if (run.step === 'downloading') return run.total ? 5 + Math.round(65 * Math.min(1, run.done / run.total)) : 5;
  return ({ checking: 3, verifying: 75, installing: 80, restarting: 90, reloading: 100, failed: 100 })[run.step] || 0;
}
function updText(run) {
  var v = run.version ? tx`Snake ${run.version}` : tx`the new version`;
  switch (run.step) {
    case 'checking': return run.version ? tx`Update: looking up ${v}…` : tx`Update: looking up the release…`;
    case 'downloading': return tx`Downloading ${v}: ${fmtBytes(run.done)}${run.total ? tx` of ${fmtBytes(run.total)} (${Math.floor(100 * Math.min(1, run.done / run.total))}%)` : ''}`;
    case 'verifying': return tx`Verifying ${v}…`;
    case 'installing': return run.rollback ? tx`Rolling back to ${v}…` : tx`Installing ${v}…`;
    case 'restarting': return tx`${v} is installed. Restarting Snake… (${Math.round((Date.now() - run.restartAt) / 1000)} s)`;
    case 'reloading': return run.manual ? tx`${v} is running. You have unsaved changes: reload the page when you are ready, to get its interface.` : tx`${v} is running. Reloading the page…`;
  }
  return run.error || '';
}
function updBar() {
  if (!updEl) updEl = el('div', { class: 'banner upd', id: 'upd-bar', role: 'status' });
  drawUpd();
  return updEl;
}
function drawUpd() {
  var run = state.updRun;
  if (!updEl || !run) return;
  var pct = updPercent(run), at = -1;
  UPD_STEPS.forEach(function (st, i) { if (st[0] === run.step) at = i; });
  if (run.step === 'reloading') at = UPD_STEPS.length;
  // A rollback downloads nothing: it only installs and restarts. An
  // uploaded file is there already.
  var steps = UPD_STEPS.filter(function (st) {
    if (run.upload) return st[0] !== 'checking' && st[0] !== 'downloading';
    return !run.rollback || st[0] === 'installing' || st[0] === 'restarting';
  });
  updEl.className = 'banner upd' + (run.step === 'failed' ? ' failed' : '');
  updEl.innerHTML = '';
  add(updEl, el('div', { class: 'upd-row' },
    el('span', { class: 'upd-text' }, updText(run)),
    run.step === 'failed' ? btn(tx`Dismiss`, function () { updEnd(); }, 'btn-sm') : null,
    run.step === 'reloading' && run.manual ? btn(tx`Reload page`, function () { state.dirty = false; state.edit = state.exitEdit = state.listEdit = state.mitmEdit = null; if (state.ext) state.ext.at = null; location.reload(); }, 'btn-sm pri') : null));
  add(updEl, el('div', { class: 'upd-track' + (run.step === 'restarting' || (run.step === 'downloading' && !run.total) || run.step === 'checking' ? ' busy' : ''),
    role: 'progressbar', 'aria-label': tx`Update progress`, 'aria-valuemin': '0', 'aria-valuemax': '100', 'aria-valuenow': String(pct) },
    el('div', { class: 'upd-fill', style: 'width:' + pct + '%' })));
  if (run.step !== 'failed') add(updEl, el('div', { class: 'upd-steps small' }, steps.map(function (st, i) {
    var n = UPD_STEPS.indexOf(st);
    return el('span', { class: n < at ? 'done' : n === at ? 'on' : '' }, (n < at ? '✓ ' : (i + 1) + ' ') + st[1]);
  })));
}
function updStart(run) {
  run.done = run.done || 0; run.total = run.total || 0;
  state.updRun = run;
  render();
  updTick();
}
// Ends the run without a reload: it failed, or was dismissed.
function updEnd(msg) {
  state.updRun = null; state.upd = null;
  if (msg) toast(msg);
  render();
}
function updFail(msg) {
  var run = state.updRun;
  if (!run) return;
  run.step = 'failed'; run.error = msg;
  drawUpd();
}
function updRestarting(run) {
  if (run.step !== 'restarting') { run.step = 'restarting'; run.restartAt = Date.now(); }
  drawUpd();
}
// One round of asking the router, then the next: the progress twice a
// second while it installs, the status every second while it restarts.
function updTick() {
  var run = state.updRun;
  if (!run || run.step === 'failed' || run.step === 'reloading') return;
  function next(ms) { setTimeout(function () { if (state.updRun === run) updTick(); }, ms); }
  if (run.step === 'restarting') {
    var late = Date.now() - run.restartAt > UPD_WAIT;
    api('GET', '/api/status').then(function (s) {
      if (state.updRun !== run) return;
      // The same version answers after the daemon was away: a reinstall of
      // the running version, or the new one did not start and the router
      // put the previous one back.
      if (s.version !== run.from || (run.away && run.version === run.from)) { updFinish(s.version); return; }
      if (run.away || late) { updFail(run.version ? tx`Snake ${s.version} is still running: Snake ${run.version} did not start. See the log under Activity → Diagnostics.` : tx`Snake ${s.version} is still running: the new version did not start. See the log under Activity → Diagnostics.`); return; }
      drawUpd(); next(1000);
    }, function () {
      if (state.updRun !== run) return;
      run.away = true;
      if (late) { updFail(tx`Snake has not answered since the restart. Check the router.`); return; }
      drawUpd(); next(1000);
    });
    return;
  }
  api('GET', '/api/update/progress').then(function (r) {
    if (state.updRun !== run) return;
    if (run.step === 'restarting') { next(500); return; }
    var p = r.progress;
    if (p) {
      run.rollback = !!p.rollback; run.upload = !!p.upload; run.done = p.done || 0; run.total = p.total || 0;
      if (p.version) run.version = p.version;
      if (p.step === 'restarting') updRestarting(run); else run.step = p.step;
    } else if (run.observed) { updEnd(); return; } // it stopped without installing anything
    drawUpd(); next(500);
  }, function () {
    if (state.updRun !== run) return;
    // An update started elsewhere and the daemon is gone: it restarts.
    if (run.observed) updRestarting(run);
    next(500);
  });
}
// The new version answers: load the page again, so its interface is the
// new version's too.
function updFinish(version) {
  var run = state.updRun;
  run.step = 'reloading'; run.version = version;
  try { sessionStorage.setItem('snake_updated', version); } catch (e) {}
  // A reload would drop unsaved changes (and the browser would ask).
  if (unsaved()) { run.manual = true; state.upd = null; render(); return; }
  drawUpd();
  if (CTX.mode !== 'asp') { setTimeout(function () { location.reload(); }, 800); return; }
  // The router's Addons page carries the interface inside it, and it is
  // written again a moment after the new daemon starts. Reload when the
  // page on the router is the new version's (or after 45 s regardless).
  var until = Date.now() + 45000;
  (function look() {
    fetch(location.href.split('#')[0], { cache: 'no-store', credentials: 'same-origin' }).then(function (r) { return r.text(); }).then(function (t) {
      return pageIsVersion(t, version);
    }, function () { return false; }).then(function (ok) {
      if (ok || Date.now() > until) location.reload(); else setTimeout(look, 1000);
    });
  })();
}
// Whether the Addons page text carries the interface of this version (the
// "ui" entry of its SNAKE_CTX, internal/webui/assets/page.asp).
function pageIsVersion(text, version) { return text.indexOf('ui: ' + JSON.stringify(version)) >= 0; }
// An update that this page did not start (automatic, CLI, another tab):
// show it as well, and notice a version that changed unseen.
function watchUpdates(s) {
  if (state.updRun) return;
  var was = bootVersion;
  if (was && s.version && s.version !== was) {
    state.updRun = { from: was, observed: true, done: 0, total: 0 };
    renderBanner();
    updFinish(s.version);
    return;
  }
  api('GET', '/api/update/progress').then(function (r) {
    if (r.progress && !state.updRun) updStart({ from: s.version, observed: true, step: r.progress.step, version: r.progress.version, rollback: !!r.progress.rollback, upload: !!r.progress.upload });
  }).catch(function () {});
}
function updAction(path, question, rollback, version, upload) {
  ask(question, function () {
    if (state.updRun) return;
    var run = { from: state.status && state.status.version, step: upload ? 'verifying' : rollback ? 'installing' : 'checking', rollback: !!rollback, upload: !!upload, version: version || '' };
    if (upload) state.updFile = null;
    updStart(run);
    api('POST', path).then(function (r) {
      if (state.updRun !== run || run.step === 'reloading' || run.step === 'failed') return;
      if (r.version) run.version = r.version;
      updRestarting(run);
    }, function (e) {
      if (state.updRun === run && run.step !== 'reloading') updEnd(e.message);
    });
  }, { ok: rollback ? tx`Roll back` : tx`Install` });
}
// Install a chosen release: any published version, older or newer.
function loadReleases() {
  state.rels = { loading: true }; render();
  api('GET', '/api/update/releases').then(function (r) {
    state.rels = { list: r || [] };
    // Preselect a release of the running version's channel: an experimental
    // build is never the suggestion on a stable version.
    var onExp = state.upd && state.upd.channel === 'experimental';
    var cands = (r || []).filter(function (x) { return x.installable && !x.running; });
    var pick = cands.filter(function (x) { return !!x.experimental === !!onExp; })[0] || cands.filter(function (x) { return !x.experimental; })[0] || cands[0];
    state.relPick = pick ? pick.version : '';
  }).catch(function (e) { state.rels = { error: e.message }; })
    .then(function () { if (state.tab === 'settings') render(); });
}
function viewVersions(u, busy) {
  var box = el('div', { class: 'tw:my-2.5' });
  var r = state.rels;
  if (!r) {
    box.appendChild(el('div', { class: 'row' }, btn(tx`Install another version…`, loadReleases),
      el('span', { class: 'muted small' }, tx`Pick any published release, for example to go back further than the one version kept for "Roll back".`)));
    return box;
  }
  box.appendChild(el('b', { class: 'small' }, tx`Install another version`));
  if (r.loading) { box.appendChild(el('p', { class: 'muted small' }, tx`Loading releases…`)); return box; }
  if (r.error) { box.appendChild(el('div', { class: 'small tw:text-warn' }, r.error, ' ', btn(tx`Retry`, loadReleases))); return box; }
  if (!r.list.length) { box.appendChild(el('p', { class: 'muted small' }, tx`No releases published.`)); return box; }
  function label(x) {
    var tags = [];
    if (x.running) tags.push(tx`running`);
    if (x.previous) tags.push(tx`kept for rollback`);
    if (x.prerelease && !x.experimental) tags.push(tx`pre-release`);
    if (!x.installable) tags.push(tx`no binary for this router`);
    return x.version + (x.published ? '  ·  ' + new Date(x.published).toLocaleDateString() : '') + (tags.length ? '  (' + tags.join(', ') + ')' : '');
  }
  function opt(x) { return el('option', { value: x.version, selected: x.version === state.relPick, disabled: !x.installable || x.running }, label(x)); }
  var stable = r.list.filter(function (x) { return !x.experimental; }), exps = r.list.filter(function (x) { return x.experimental; });
  var sel = select({ id: 'rel-pick', 'aria-label': tx`Version to install`, onchange: function (e) { state.relPick = e.target.value; render(); } },
    exps.length ? [el('optgroup', { label: tx`Releases` }, stable.map(opt)), el('optgroup', { label: u.channel === 'experimental' ? tx`Experimental builds` : tx`Experimental builds (installed by hand only)` }, exps.map(opt))] : stable.map(opt));
  var pick = r.list.filter(function (x) { return x.version === state.relPick; })[0];
  box.appendChild(el('div', { class: 'row tw:my-1.5' }, sel,
    el('button', { type: 'button', class: 'btn ' + (pick && pick.older ? 'danger' : 'pri'), disabled: busy || !pick, onclick: function () {
      var q = tx`Install Snake ${pick.version} and restart the daemon?\n\nThe running version (${u.current}) is kept for "Roll back"; if ${pick.version} does not start, Snake rolls back by itself.`;
      // Leaving the experimental channel for the latest release keeps
      // automatic updates (Updater.Pins in internal/update).
      var pins = pick.older && !(u.channel === 'experimental' && !pick.experimental && pick.version === u.stable);
      if (pick.older) q += tx`\n\n${pick.version} is older than ${u.current}: it ignores settings it does not know, and refuses a configuration that uses features it lacks (then Snake rolls back).${pins && own().settings.auto_update ? tx` Automatic updates are turned off, or the next check would install the latest release again.` : ''}`;
      if (pick.experimental) q += tx`\n\nEXPERIMENTAL BUILD. It contains unfinished features and may break routing on this router. ${own().settings.auto_update ? tx`While an experimental build runs, automatic updates install newer experimental builds, not releases. ` : ''}To go back, use "Roll back" or pick a release here.`;
      updAction('/api/update?version=' + encodeURIComponent(pick.version), q, false, pick.version);
    } }, pick && pick.experimental ? tx`Install experimental ${pick.version}` : pick && pick.older ? tx`Downgrade to ${pick.version}` : tx`Install ${pick ? pick.version : ''}`),
    btn(tx`Refresh`, loadReleases)));
  if (pick && pick.notes) box.appendChild(el('details', null, el('summary', { class: 'small' }, tx`Release notes for ${pick.version}`), el('pre', null, pick.notes)));
  return box;
}
// ---------- update from a file ----------
// For a router that cannot get a release from GitHub itself: the browser
// sends the release's file, the router checks it (internal/update/upload.go)
// and keeps it until it is installed. state.updFile holds it:
// { sending, done, total, error, info (the router's answer) }.
var MAX_UPLOAD = 100 * 1024 * 1024; // update.MaxUpload
// sendFile posts a file as it is, telling how far it is (fetch cannot).
function sendFile(path, file, progress) {
  return new Promise(function (ok, fail) {
    var x = new XMLHttpRequest();
    x.open('POST', (CTX.apiBase || '') + path);
    if (CTX.token) x.setRequestHeader('Authorization', 'Bearer ' + CTX.token);
    x.setRequestHeader('Content-Type', 'application/octet-stream');
    x.upload.addEventListener('progress', function (e) { progress(e.loaded); });
    x.addEventListener('error', function () { fail(new Error(tx`The connection to the router broke while the file was sent.`)); });
    x.addEventListener('load', function () {
      var j = {};
      try { j = JSON.parse(x.responseText); } catch (e) {}
      sayReply(path, j);
      if (x.status === 401 && CTX.mode === 'standalone') askToken();
      if (x.status !== 200) fail(new Error(j.error || ('HTTP ' + x.status))); else ok(j);
    });
    x.send(file);
  });
}
function pickUpdateFiles() {
  var inp = el('input', { type: 'file', multiple: true, class: 'tw:hidden', id: 'upd-files' });
  inp.addEventListener('change', function () {
    var files = Array.prototype.slice.call(inp.files);
    inp.remove();
    if (files.length) uploadUpdate(files);
  });
  var old = document.getElementById('upd-files');
  if (old) old.remove(); // a choice that was cancelled
  document.body.appendChild(inp); inp.click();
}
function uploadUpdate(files) {
  var isSums = function (f) { return /sha256sums/i.test(f.name); };
  var sums = files.filter(isSums)[0], bins = files.filter(function (f) { return !isSums(f); });
  var waits = state.updFile && state.updFile.info;
  if (!bins.length && !waits) { toast(tx`Choose the Snake file too, not only SHA256SUMS.`); return; }
  if (bins.length > 1) { toast(tx`Choose one Snake file, for this router's processor.`); return; }
  var bin = bins[0];
  if (bin && (!bin.size || bin.size > MAX_UPLOAD)) { toast(tx`${bin.name} is not a Snake release file.`); return; }
  var run = state.updFile = { sending: true, done: 0, total: bin ? bin.size : 0 };
  render();
  (bin ? sendFile('/api/update/upload', bin, function (n) { run.done = n; drawSending(run); }) : Promise.resolve(waits)).then(function (r) {
    return r.confirmed || !sums ? r : sendFile('/api/update/upload/sums', sums, function () {});
  }).then(function (r) {
    if (state.updFile !== run) return;
    state.updFile = { info: r }; render();
    if (r.confirmed || r.whole) installUpload();
  }, function (e) {
    if (state.updFile === run) { state.updFile = { error: e.message }; render(); }
  });
}
function sendingText(run) {
  if (!run.total || run.done >= run.total) return tx`Checking the file…`;
  return tx`Sending the file to the router: ${fmtBytes(run.done)} of ${fmtBytes(run.total)}`;
}
function drawSending(run) {
  var at = document.getElementById('upd-sending');
  if (at && state.updFile === run) at.textContent = sendingText(run);
}
function dropUpload() {
  state.updFile = null; render();
  api('DELETE', '/api/update/upload').catch(function () {}); // the router forgets it by itself later
}
function installUpload() {
  var f = state.updFile && state.updFile.info, u = state.upd || {};
  if (!f) return;
  var q = tx`Install Snake ${f.version} from the uploaded file and restart the daemon?\n\nThe running version (${u.current}) is kept for "Roll back"; if ${f.version} does not start, Snake rolls back by itself.`;
  if (!f.confirmed) q += tx`\n\nNOT CONFIRMED BY GITHUB. The file matches the SHA256SUMS file you added, so it is not damaged, but the router could not check that it is the published one. Install it only if you downloaded both files from the project's releases page yourself. A changed file could take over the router.`;
  if (f.older) q += tx`\n\n${f.version} is older than ${u.current}: it ignores settings it does not know, and refuses a configuration that uses features it lacks (then Snake rolls back).${f.pins && own().settings.auto_update ? tx` Automatic updates are turned off, or the next check would install the latest release again.` : ''}`;
  if (f.experimental && u.channel !== 'experimental') q += tx`\n\nEXPERIMENTAL BUILD. It contains unfinished features and may break routing on this router. ${own().settings.auto_update ? tx`While an experimental build runs, automatic updates install newer experimental builds, not releases. ` : ''}To go back, use "Roll back" or pick a release here.`;
  updAction('/api/update/upload/install?sha256=' + encodeURIComponent(f.sha256) + (f.confirmed ? '' : '&unconfirmed=1'), q, false, f.version, true);
}
function viewUpload(u, busy) {
  var box = el('div', { class: 'tw:my-2.5', id: 'upd-file' });
  var f = state.updFile || {}, info = f.info;
  if (f.sending) {
    box.appendChild(el('div', { class: 'small', id: 'upd-sending', role: 'status' }, sendingText(f)));
    return box;
  }
  if (info) {
    box.appendChild(el('div', { class: 'small tw:my-1.5' }, el('b', null, tx`Uploaded: Snake ${info.version}`), ' ',
      info.confirmed ? badge(tx`confirmed by GitHub`, 'ok') : badge(tx`not confirmed by GitHub`, 'warn')));
    if (!info.confirmed) box.appendChild(el('div', { class: 'small tw:text-warn tw:my-1.5' }, info.whole
      ? tx`The file is not damaged, but the router could not ask GitHub whether it is the published one (${info.reason}).`
      : tx`The router could not ask GitHub about this file (${info.reason}). Add the SHA256SUMS file of the same release, to check that the file is not damaged.`));
    var ready = info.confirmed || info.whole;
    box.appendChild(el('div', { class: 'row' },
      ready ? el('button', { type: 'button', class: 'btn ' + (info.confirmed && !info.older ? 'pri' : 'danger'), disabled: busy, onclick: installUpload }, tx`Install ${info.version}`)
        : btn(tx`Add SHA256SUMS…`, pickUpdateFiles, 'pri'),
      btn(tx`Discard`, dropUpload)));
    return box;
  }
  var repo = own().settings.update_repo || 'irisariuan/snake';
  box.appendChild(el('div', { class: 'row' },
    el('button', { type: 'button', class: 'btn', disabled: busy, onclick: pickUpdateFiles }, tx`Upload a file…`),
    el('span', { class: 'muted small' }, txn`For when this router cannot download from GitHub: get ${el('b', null, u.asset || 'snake-arm64')} and ${el('b', null, 'SHA256SUMS')} from the ${el('a', { href: 'https://github.com/' + encodeURI(repo) + '/releases', target: '_blank', rel: 'noopener', class: 'tw:text-info' }, tx`releases page`)} on this device, then choose both files here.`)));
  if (f.error) box.appendChild(el('div', { class: 'small tw:text-warn tw:my-1.5', role: 'alert' }, f.error));
  return box;
}
// Where Snake is: the router's own storage or a USB drive (internal/site).
function loadStorage() {
  state.storageLoading = true;
  return api('GET', '/api/drives').then(function (r) { state.storage = r; state.storageError = ''; })
    .catch(function (e) { state.storageError = e.message; })
    .then(function () {
      state.storageLoading = false;
      if (state.storage && state.storage.move.running) setTimeout(loadStorage, 2000); // no answer while Snake restarts
      if (state.tab === 'settings') render();
    });
}
function storagePlace() {
  var st = state.storage;
  if (!st) return '';
  if (st.move.running) return tx`moving…`;
  return st.on_drive ? tx`on the USB drive ${st.name}` : tx`in the router's own storage`;
}
function moveStorage(path, question, label) {
  ask(question, function () {
    api('POST', '/api/drives', { path: path }).then(function () {
      state.storage.move = { to: path, running: true };
      render();
      setTimeout(loadStorage, 2000);
    }, function (e) { state.storage.move = { to: path, error: e.message }; render(); });
  }, { ok: label });
}
function viewStorage() {
  var st = state.storage;
  if (!st) {
    if (!state.storageLoading && !state.storageError) loadStorage();
    return [el('p', { class: 'muted' }, state.storageError || tx`Checking…`)];
  }
  var running = st.move.running;
  var out = [el('p', { class: 'small', id: 'storage-place' }, running ? tx`Snake is being moved. This takes about a minute, and this page may not answer meanwhile. Your policies and kill switches stay in force.`
    : st.missing ? tx`Snake is on the USB drive ${st.name}, which is not connected. Snake goes on from memory, but changes cannot be saved.`
    : st.on_drive ? tx`Snake is on the USB drive ${st.name}. The router itself keeps only a small kill switch.`
    : tx`Snake is in the router's own storage. You can move it to a USB drive, with its settings, keys and the version kept for rolling back.`)];
  if (st.move.error && !running) out.push(el('p', { class: 'small tw:text-warn', id: 'storage-error' }, tx`Not moved: ${st.move.error}`));
  st.drives.forEach(function (d) {
    if (d.current) return;
    var why = st.on_drive ? tx`Move Snake back to the router first.` : d.problem ? said(d.problem) : '';
    out.push(el('div', { class: 'row tw:my-1.5', 'data-drive': d.name },
      el('span', null, el('b', null, d.name), ' ', el('span', { class: 'muted small' }, d.fs + ', ' + tx`${fmtBytes(d.free)} free`)),
      el('button', { type: 'button', class: 'btn', disabled: running || !!why, onclick: function () {
        moveStorage(d.path, tx`Move Snake to the USB drive ${d.name} and restart it?\n\nIts settings and keys will be only on this drive: if it breaks, they are lost. Anyone who has the drive, or may open all of it over the network, can read and change them.\n\nAfter each start of the router, policies with a kill switch are blocked until the drive is ready. The other policies use the normal connection until then.`, tx`Move`);
      } }, tx`Move here`),
      why ? el('span', { class: 'muted small' }, why) : null));
  });
  if (!st.drives.length) out.push(el('p', { class: 'muted small' }, tx`No USB drive is connected to the router.`));
  out.push(el('div', { class: 'row tw:my-1.5' },
    st.on_drive ? el('button', { type: 'button', class: 'btn', disabled: running || st.missing, onclick: function () {
      moveStorage('', tx`Move Snake back to the router's own storage and restart it?\n\nIts copy on the USB drive is deleted.`, tx`Move`);
    } }, tx`Move back to the router`) : null,
    running ? null : btn(tx`Look again`, function () { state.storageError = ''; loadStorage(); })));
  return out;
}
function viewUpdates(bool, txt) {
  var u = state.upd;
  if (!u && !state.updLoading) loadUpdate(false);
  var card = el('div', { class: 'card' }, el('b', null, tx`Updates`));
  if (!u) { card.appendChild(el('p', { class: 'muted' }, tx`Checking…`)); return card; }
  var kv = el('div', { class: 'kv tw:my-1.5' },
    el('span', null, tx`Running`), el('span', null, u.current || '?', u.comparable === false ? el('span', { class: 'muted small' }, tx` (development build)`) : null,
      u.channel === 'experimental' ? [' ', badge(tx`experimental build`, 'warn')] : null),
    el('span', null, u.channel === 'experimental' ? tx`Latest experimental build` : tx`Latest release`), el('span', null, u.latest ? (u.url ? el('a', { href: u.url, target: '_blank', rel: 'noopener', class: 'tw:text-info' }, u.latest) : u.latest) : '–',
      ' ', u.available ? badge(tx`update available`, 'info') : u.latest && u.comparable ? badge(tx`up to date`, 'ok') : null),
    el('span', null, tx`Checked`), el('span', null, ago(u.checked_at)),
    el('span', null, tx`Previous`), el('span', null, u.previous || tx`none kept`),
    u.notices ? el('span', null, tx`Release notices`) : null,
    u.notices ? el('span', null, u.notices === 'connected' ? badge(tx`listening`, 'ok') : u.notices === 'off' ? tx`off` : badge(tx`connecting…`, 'warn')) : null);
  card.appendChild(kv);
  if (u.channel === 'experimental') card.appendChild(el('div', { class: 'small muted', id: 'exp-channel-note' },
    tx`This router runs an experimental build and follows newer experimental builds. ${u.stable ? tx`The latest release is ${u.stable}. ` : ''}To leave the experimental channel, pick a release under "Install another version".`));
  if (u.error) card.appendChild(el('div', { class: 'small tw:text-warn' }, u.error));
  var busy = !!state.updRun || u.busy;
  var canInstall = u.latest && (u.available || !u.comparable);
  card.appendChild(el('div', { class: 'row tw:my-1.5' },
    btn(state.updLoading ? tx`Checking…` : tx`Check now`, function () { loadUpdate(true); render(); }),
    canInstall ? el('button', { type: 'button', class: 'btn pri', disabled: busy, onclick: function () {
      updAction('/api/update', tx`Install Snake ${u.latest} and restart the daemon?\n\nThe current version is kept; if the new one does not start it is rolled back automatically.`, false, u.latest);
    } }, tx`Install ${u.latest}`) : null,
    u.previous ? el('button', { type: 'button', class: 'btn danger', disabled: busy, onclick: function () {
      updAction('/api/rollback', tx`Roll back to Snake ${u.previous} and restart the daemon?\n\nRolling back again returns to ${u.current}.`, true, u.previous);
    } }, tx`Roll back to ${u.previous}`) : null));
  if (u.available && u.notes) card.appendChild(el('details', null, el('summary', { class: 'small' }, tx`Release notes`), el('pre', null, u.notes)));
  card.appendChild(viewVersions(u, busy));
  card.appendChild(viewUpload(u, busy));
  card.appendChild(bool('auto_update', tx`Install updates automatically`, tx`${u.channel === 'experimental' ? tx`On an experimental build: newer experimental builds. ` : tx`Releases only, never experimental builds. `}Checked twice a day. The daemon restarts after an update and rolls back by itself if the new version does not start.`));
  card.appendChild(txt('update_repo', tx`Release repository (GitHub owner/name)`));
  card.appendChild(txt('update_notices', tx`Release notices (ntfy topic URL)`, tx`The daemon keeps a connection to this ntfy topic and checks for an update as soon as a release is announced there, instead of at the next twice-daily check. A notice only starts the normal check. Empty = the project's topic; "off" = no connection.`, 'url'));
  return card;
}

// ---------- experiments ----------
// Feature flags of experimental builds (config.experiments) and the
// settings of the mitm experiment (config.mitm).
function loadExperiments() {
  state.expLoading = true;
  // The networks are kept apart (state.nets): a save drops state.exp, and
  // the Snakey server's page lists them too.
  var firstNets = !state.nets;
  api('GET', '/api/experiments').then(function (r) { state.exp = r; state.nets = r.networks || []; })
    .catch(function (e) { state.exp = { error: e.message, flags: [], networks: [] }; })
    .then(function () {
      state.expLoading = false;
      var had = !!state.expAvail;
      if (!state.exp.error) state.expAvail = !!state.exp.available;
      // Elsewhere the page is left alone (a redraw would take a field
      // being typed in), unless interception just became known.
      // The Snakey server's page gets its list of home networks with the first
      // answer after the page opened, unless a field has the focus.
      var typing = document.activeElement && /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement.tagName);
      if (state.tab === 'settings' || state.tab === 'mitm' || state.tab === 'live' || had !== !!state.expAvail || (firstNets && state.nets && state.tab === 'server' && !typing)) render();
    });
}
function flagScope(name) {
  var x = own().experiments[name] = own().experiments[name] || {};
  x.policies = x.policies || []; x.networks = x.networks || [];
  return x;
}
function toggleIn(list, v, on) {
  var i = list.indexOf(v);
  if (on && i < 0) list.push(v);
  if (!on && i >= 0) list.splice(i, 1);
}
function viewFlag(f, x) {
  var sc = flagScope(f.name);
  var on = sc.router || sc.policies.length || sc.networks.length;
  var box = el('div', { class: 'tw:my-2.5', 'data-flag': f.name },
    el('div', null, el('b', { class: 'small' }, f.title), ' ', on ? badge(tx`on`, 'warn') : badge(tx`off`)),
    el('div', { class: 'small muted' }, f.description),
    el('div', { class: 'small tw:text-warn' }, tx`Risk: ${f.risk}`));
  function cb(checked, label, fn, disabled, title) {
    return el('label', { class: 'chk', title: title || '' }, checkbox({ checked: !!checked, disabled: !!disabled, onchange: function (e) { fn(e.target.checked); markDirty(); render(); } }), el('span', null, label));
  }
  box.appendChild(cb(sc.router, tx`Whole router`, function (v) { sc.router = v; }));
  if (f.router_only) return box;
  var pols = state.cfg.policies || [];
  if (pols.length) box.appendChild(el('div', { class: 'small' }, el('div', { class: 'muted' }, tx`Clients of these policies:`),
    el('div', { class: 'row' }, pols.map(function (p) {
      return cb(sc.router || sc.policies.indexOf(p.id) >= 0, p.name, function (v) { toggleIn(sc.policies, p.id, v); }, sc.router);
    }))));
  var nets = (x.networks || []);
  if (nets.length) box.appendChild(el('div', { class: 'small' }, el('div', { class: 'muted' }, tx`Clients of these networks:`),
    el('div', { class: 'row' }, nets.map(function (n) {
      if (n.shared) return cb(false, tx`${n.name} (shares the main network)`, function () {}, true, tx`This network uses the main network's addresses, so the router cannot tell its clients apart. Use a policy with its devices instead.`);
      return cb(sc.router || sc.networks.indexOf(n.ifname) >= 0, n.name + ' (' + n.ifname + (n.subnet ? ', ' + n.subnet : tx`, not up`) + ')', function (v) {
        toggleIn(sc.networks, n.ifname, v);
        // A network that leaves the experiment cannot go on requiring its certificate.
        var sn = f.name === 'mitm' && own().mitm.strict_networks;
        if (!v && sn && sn.indexOf(n.ifname) >= 0) toggleIn(sn, n.ifname, false);
      }, sc.router);
    }))));
  return box;
}
function mitmAction(path, msg, question) {
  function run() { api('POST', path).then(function () { toast(msg); loadExperiments(); }).catch(function (e) { toast(e.message); }); }
  if (question) ask(question, run, { danger: true }); else run();
}
function mitmFlag(x) { return (x.flags || []).filter(function (f) { return f.name === 'mitm'; })[0]; }
function mitmOn() {
  var sc = own().experiments.mitm || {};
  return !!(sc.router || (sc.policies || []).length || (sc.networks || []).length);
}
// Overview: whether interception is on, and what it did.
function mitmOverview(x) {
  var m = state.cfg.mitm, st = x.mitm || {}, po = x.portal || {};
  var sc = flagScope('mitm');
  var where = [sc.router ? tx`the whole router` : '', sc.policies.length ? sc.policies.length + (sc.policies.length === 1 ? ' policy' : ' policies') : '', sc.networks.length ? sc.networks.length + (sc.networks.length === 1 ? ' network' : ' networks') : ''].filter(Boolean).join(', ');
  var withSites = state.cfg.policies.filter(function (p) { return p.enabled && opensSites(p); });
  var nowhere = openedSites(mitmList(m)).length ? '' : withSites.length ? tx`none` : tx`none listed (nothing is intercepted)`;
  var box = el('div', { class: 'card', id: 'mitm-overview' },
    el('div', null, el('b', null, tx`TLS interception`), ' ', mitmOn() ? badge(tx`on`, 'warn') : badge(tx`off`)),
    el('div', { class: 'kv tw:my-1.5' },
      el('span', null, tx`On for`), el('span', null, where || tx`nothing yet (tick a network or policy under Networks and certificate)`),
      withSites.map(function (p) { return [el('span', null, tx`Sites of policy ${p.name}`), el('span', null, policySites(p))]; }),
      el('span', null, tx`Sites, no policy`), el('span', null, nowhere || sitesSummary(mitmList(m))),
      el('span', null, tx`Certificate required on`), el('span', null, (own().mitm.strict_networks || []).length ? own().mitm.strict_networks.join(', ') : tx`no network`),
      el('span', null, tx`Devices that trust the certificate`), el('span', null, String(po.enrolled || 0))));
  if (st.enabled || st.intercepted) {
    box.appendChild(el('div', { class: 'kv tw:my-1.5' },
      el('span', null, tx`Intercepted`), el('span', null, String(st.intercepted || 0), st.active ? tx` (${st.active} open)` : ''),
      el('span', null, tx`Of those: ECH upstream / ordinary TLS`), el('span', null, String((st.intercepted || 0) - (st.plain || 0) - (st.alone || 0)) + ' / ' + String(st.plain || 0)),
      st.alone ? el('span', null, tx`Of those: answered by fake: lines, without the site`) : null, st.alone ? el('span', null, String(st.alone)) : null,
      el('span', null, tx`Passed through: no ECH at the site`), el('span', null, String(st.no_ech || 0)),
      el('span', null, tx`Passed through: site handshake failed`), el('span', null, String(st.upstream_err || 0)),
      el('span', null, tx`Passed through: device refused or site failed earlier`), el('span', null, String(st.bypassed || 0)),
      (m.block_refused || st.blocked) ? el('span', null, tx`Dropped: device refused earlier`) : null, (m.block_refused || st.blocked) ? el('span', { id: 'mitm-blocked' }, String(st.blocked || 0)) : null,
      el('span', null, tx`Passed through: connection cap`), el('span', null, String(st.busy || 0)),
      el('span', null, tx`Devices that refused the certificate`), el('span', null, String(st.client_err || 0)),
      el('span', null, tx`QUIC dropped (falls back to TCP)`), el('span', null, String(st.quic_dropped || 0))));
    if (st.last_error) box.appendChild(el('div', { class: 'small muted' }, tx`Last problem (${ago(st.last_error_at)}): ${st.last_error}`));
  }
  var pairs = function (title, list) {
    return list.length ? el('details', null, el('summary', { class: 'small' }, title),
      el('ul', { class: 'small' }, list.map(function (y) { return el('li', null, tx`${y.client} → ${y.name}: ${y.reason} (until ${new Date(y.until).toLocaleString()})`); }))) : null;
  };
  var dropped = (st.bypass || []).filter(function (y) { return y.dropped; }), passed = (st.bypass || []).filter(function (y) { return !y.dropped; });
  if (dropped.length || passed.length) {
    box.appendChild(el('div', null,
      pairs(tx`${dropped.length} device and site pairs dropped (the device refused the certificate)`, dropped),
      pairs(tx`${passed.length} device and site pairs passed through untouched`, passed),
      btn(tx`Try them again`, function () { mitmAction('/api/mitm/bypass/clear', tx`Cleared`); }, 'btn-sm')));
  }
  box.appendChild(el('div', { class: 'row' }, btn(tx`Refresh`, loadExperiments, 'btn-sm')));
  return box;
}
// The list of sites is in one of two places: see config.MITM.SiteRules.
function mitmList(m) { return (m.domains || []).concat(m.site_rules || []); }
function sitesSummary(list, ofPolicy) {
  var o = opens(list, ofPolicy);
  return (o.every ? tx`every site` : o.named ? tx`the sites of its rules` + (o.count > 1 ? tx`, ${o.count - 1} more` : '') : o.count ? tx`${o.count} listed` : tx`none`) + (o.out ? tx`, ${o.out} excluded` : '');
}
// Whether the policy opens sites because its redirect: rules lead them elsewhere.
// One from or to an address opens none.
function opensByItself(p) {
  function name(s) { return !/^((\d+\.){3}\d+|[0-9a-f:.]*:[0-9a-f:.]*)(\/\d+)?$/i.test(s); }
  return !!p.mitm_auto && (isNewer(p.domains) ? partOf(p.domains, false) : p.domains).some(function (d) {
    if (isHiss(p.domains)) return /^[^#]*->.*\bredirect\s*\(/.test(d);
    var m = /^\s*redirect\s*(?:\[[^\]]*\])?\s*:\s*([^;\s]+)\s*;\s*to\s*:\s*([^;\s]+)/i.exec(d);
    return !!m && !/mode\s*=\s*browser/i.test(d) && name(m[1]) && name(m[2]);
  });
}
function sitesIn(p) { return siteLines(state.cfg, p, (state.rules || {}).waiting); }
function opensSites(p) { return openedSites(sitesIn(p)).length > 0 || opensByItself(p); }
// Which sites of a policy are opened, in a few words.
function policySites(p) {
  var lines = sitesIn(p), s = sitesSummary(lines, true);
  if (!opensByItself(p)) return s;
  if (isHiss(p.domains)) return lines.length ? tx`${s}, and those that redirect rules need` : tx`those that redirect rules need`;
  return lines.length ? tx`${s}, and those that redirect: rules need` : tx`those that redirect: rules need`;
}
// The switch that opens the sites that need it, and the list of them, for the
// policy as it is in the editor (ed). look() asks again.
function neededSites(ed, one) {
  var p = ed.p, asked = 0, timer, most = 20;
  var list = el('div', { id: 'pol-mitm-needs', class: 'small', role: 'status' });
  function words(s) {
    return { listed: tx`Intercepted: a MITM rule names it`, auto: tx`Intercepted by itself`,
      needed: tx`Not intercepted: the browser will warn that the page is not secure`, left_out: tx`Not intercepted: a MITM rule leaves it out`,
      address: tx`Not intercepted: this is an address, and Snake intercepts sites by name`,
      off: tx`Not intercepted: interception is off for this policy (Settings → Interception)` }[s] || s;
  }
  function draw() {
    list.textContent = '';
    if (!ed.needs) return;
    if (ed.needs.error) { list.appendChild(el('div', { class: 'muted' }, ed.needs.error)); return; }
    if (!ed.needs.length) { list.appendChild(el('div', { class: 'muted' }, tx`No site of this policy needs it now.`)); return; }
    ed.needs.slice(0, most).forEach(function (n) {
      var on = n.state === 'listed' || n.state === 'auto';
      list.appendChild(el('div', { class: 'tw:my-1', 'data-need': n.state }, el('b', null, shown((n.site || n.rule).slice(0, 200))),
        el('div', { class: on ? 'muted' : 'tw:text-warn' }, words(n.state))));
    });
    if (ed.needs.length > most) list.appendChild(el('div', { class: 'muted' }, tx`and ${ed.needs.length - most} more`));
  }
  function ask() {
    var mine = ++asked, sc = own().experiments.mitm || {};
    var on = !!state.expAvail && !!(sc.router || (sc.networks || []).length || (sc.policies || []).indexOf(p.id) >= 0);
    var domains = (ed.rules != null ? ed.rules : policyRulesText(p)).split('\n');
    api('POST', '/api/mitm/needs', { on: on, policy: { domains: domains, mitm: p.mitm, mitm_lists: p.mitm_lists, mitm_auto: !!p.mitm_auto,
      lists: isHiss(domains) ? p.lists : undefined, mitm_agreed: isHiss(domains) ? agreedOf(p) : undefined } })
      .then(function (r) { return r; }, function (e) { return { error: e.message }; })
      .then(function (r) { if (mine === asked) { ed.needs = r; draw(); } });
  }
  draw();
  return { look: function () { clearTimeout(timer); timer = setTimeout(ask, ed.needs ? 400 : 0); },
    el: el('div', null,
      el('label', { class: 'chk' }, checkbox({ id: 'pol-mitm-auto', checked: !!p.mitm_auto, onchange: function (e) { p.mitm_auto = e.target.checked; ask(); } }),
        el('span', null, tx`Intercept sites that need it`)),
      one ? more(tx`A rule with redirect shows another site under the old name. The browser warns that such a page is not secure, unless Snake intercepts the old site and gives its own certificate.`) : more(tx`A redirect: rule shows another site under the old name. The browser warns that such a page is not secure, unless Snake intercepts the old site and gives its own certificate.`),
      one ? more(tx`With the switch on, Snake does that by itself for the sites of this policy that need it, while interception is on for the devices. It can read everything sent to them. !name in @place mitm still leaves a site alone.`) : more(tx`With the switch on, Snake does that by itself for the sites of this policy that need it, while interception is on for the devices. It can read everything sent to them. !name in the rules below still leaves a site alone.`),
      el('label', { class: 'f' }, tx`Sites that need interception`), list) };
}
// The rules that say which sites * is in the MITM list of p, as they stand in the
// editor (ed) if it is open there.
function sitesOf(p, ed) {
  var typed = ed && ed.p === p && ed.rules != null ? ed.rules : policyRulesText(p);
  return { domains: typed.split('\n'), lists: p.lists || [] };
}
// The lines to save of a list of sites.
function siteLinesOf(text) { return isHiss(text) ? toSave(text) : text.split('\n').map(function (l) { return l.trim(); }).filter(Boolean); }
// An editor for a list of sites to intercept, with its explanations.
function siteRules(opt) {
  var ed = ruleEditor({ sites: true, of: opt.of, id: opt.id, height: 200, placeholder: opt.hiss ? '' : 'example.com\n!~bank\ndrop:shop.example/ads', value: opt.text,
    onChange: function (v) { opt.onChange(v, siteLinesOf(v)); } });
  if (opt.hiss) return { check: ed.check, get: ed.get, el: el('div', null, el('div', { class: 'row tw:justify-between' }, el('label', { class: 'f', for: opt.id }, tx`MITM rules, in version 2`), btn(tx`Tidy`, function () { ed.tidy(); })),
    hissHelp(true), ed.el,
    more(tx`A site here is opened, and what stands behind -> is done with its traffic. * is every site that the policy's rules or these name, ** is every site there is. A line starting with ! is never intercepted: exclude banking and other sensitive sites.`)) };
  return { check: ed.check, get: ed.get, el: el('div', null, el('label', { class: 'f', for: opt.id }, tx`Intercepted sites (one rule per line, as in a policy; ! in front = never)`),
    ed.el,
    more(opt.of ? tx`(a.com|b.com) stands for both names. * alone on a line is every site that the other rules of this policy name, and ** is every site there is.`
      : tx`(a.com|b.com) stands for both names. * alone on a line is every site.`),
    more(tx`The rules for names work as in a policy: example.com with its subdomains, =example.com alone, *.example.com, ~word, a regular expression. Addresses, network numbers and rules that redirect or remember cannot be used: a site is opened by its name.`),
    more(tx`A command in front says what to do with the site's traffic: drop:example.com/ads blocks everything below a path, drop:example.com;text:secret what contains a text. record: marks requests in the live viewer, replace:example.com;text:old;to:new and remove:example.com;text:old change what the site sends. * behind a command is every site that other lines open, and opens none itself. Options go in brackets, as in drop[in=upload;part=headers]:example.com;text:secret: in= upload or download, part= url, headers, body or message (of a WebSocket), regex=true. These come after the content rules of the policies.`),
    more(tx`In a path, * is any text up to the next / and ** is any text: drop:example.com/a/*/b. ** behind a command is every site there is.`),
    more(tx`More commands: append:example.com;body:text adds to the end of what the site sends, header:example.com;set:"User-Agent: Test" changes a header of what a device sends (add: and delete: work too), and slow[delay=2s;speed=50KB]:example.com slows a site down. In JSON, replace:example.com;field:user.name;to:Bob changes one field. method=POST or status=404 in the brackets limits a line to such requests or answers.`),
    more(tx`The brackets also limit a line to some requests: param="id=1" to those with this in the address, reqheader="X-Test: 1" to those with this header, and respheader="Content-Type: text/html*" to answers with this header (not with fake:). * is any text, and a line with several needs all of them.`),
    more(tx`rewrite:example.com/v1;to:/v2 asks the same site for another path: /v1/a becomes /v2/a, and the device keeps the old address.`),
    more(tx`rewrite:example.com/v1;to:example.net/v2 asks another site instead. Cookies and sign-in headers of the first site are left out. Lead only to sites you trust: to the device, the answer comes from the first site.`),
    more(tx`Answer requests yourself: fake:example.com/api;body:'{"ok":true}' gives everything below that path your own answer, and the site gets nothing of it. In the brackets go status=404, type=text/html, header="X-Test: 1", method=POST, delay=2s, vars=true ({path} and others in the body stand for the request's own) and as=base64 (for pictures and other files). With ;text: in front of ;body: it is only for requests that contain the text. drop: lines and the content rules that block come first, then the first fake: line that fits.`),
    more(tx`The site itself still needs an address, or the device never connects. When the site is down, a browser that sends the Encrypted Client Hello extension (Chrome and Firefox do) gets your answers only if the site worked within the last hour. If only sites that publish Encrypted Client Hello are intercepted, a site without it, or one that is down, is left alone, unless your lines answer every request to it.`),
    more(tx`A value with a space, a colon, a semicolon or a quotation mark in it goes in quotation marks, as in replace:example.com;text:old;to:"new text". A backslash takes away the meaning of the character behind it: write \\" for a quotation mark and \\\\ for a backslash.`),
    more(tx`A line starting with ! (for example !mybank.example) is never intercepted and wins over everything else. When every site is intercepted, every app that pins certificates and every device without the authority fails one connection per site before it is passed through, and everything intercepted can be read on the router: exclude banking and other sensitive sites.`)) };
}
// The lists of sites as they are on the page, saved or not; 0: that of no policy.
function listsOfSites() {
  var ed = state.edit && state.edit.p;
  return state.cfg.policies.map(function (p) { return ed && ed.id === p.id ? ed : p; })
    .map(function (p) {
      var of = sitesOf(p, state.edit), one = isNewer(of.domains) && !p.mitm.length; // one: all of it is one text
      return { id: p.id, name: p.name, listRules: agreedOf(p).length > 0 && p.lists.length > 0, lines: one ? of.domains : p.mitm, of: of, hiss: isHiss(p.mitm) || isHiss(of.domains), more: one ? [] : listLines(state.cfg, p), content: p.platform.content };
    })
    .concat({ id: 0, name: tx`No policy`, lines: mitmList(state.cfg.mitm), more: [], content: [] });
}
// Tries a list, saved or not, on a request of the live viewer.
function tryRow(own) {
  return el('div', { class: 'row tw:mt-1.5' }, btn(tx`Test on a request`, function () { askTry(api, live.events, own(), listsOfSites()); }, 'btn-sm'),
    el('span', { class: 'small muted' }, tx`See what these rules would have done with a request that the live viewer kept. Nothing is sent.`));
}
var restTyped = { text: '', list: '' }; // the editor's text, and the list it gave: a redraw keeps blank lines and spaces
// The sites to intercept of connections that no policy takes.
function restSites() {
  var m = state.cfg.mitm, list = mitmList(m).join('\n');
  var box = group('mitm-rest', tx`Intercepted sites, no policy (experimental)`, function () { return sitesSummary(mitmList(m)); }, [
    el('div', { class: 'small muted tw:mb-1.5' }, tx`The router opens the HTTPS traffic of these sites, of the connections that no policy takes. Each policy has a list of its own: Edit → MITM.`),
    siteRules({ id: 'mitm-domains', text: restTyped.list === list ? restTyped.text : list, onChange: function (text, lines) {
      m.domains = []; m.site_rules = lines;
      own().mitm.quoted_sites = true; // else the daemon takes them for lines of an older page
      restTyped = { text: text, list: lines.join('\n') };
      markDirty();
    } }).el, tryRow(function () { return { id: 0, lines: mitmList(m), content: [] }; })]);
  box.id = 'mitm-rest';
  return box;
}
// Settings of the interception; the sites are with the policies.
function mitmSites(x) {
  var m = state.cfg.mitm;
  function row(name, sites, go) { return el('tr', null, el('td', null, name), el('td', { class: 'small' }, sites), el('td', null, btn(tx`Edit`, go))); }
  function toPolicies(open, edit) {
    function go() { state.open[open] = true; state.edit = edit; setNav('policies'); render(); }
    leavePolicy(go);
  }
  var box = el('div', { class: 'card', id: 'mitm-settings' }, el('b', null, tx`Intercepted sites`),
    el('div', { class: 'small muted' }, tx`Each policy has its own list, for the connections it takes.`),
    el('div', { class: 'scroll' }, el('table', { id: 'mitm-lists' },
      el('tr', null, el('th', null, tx`Policy`), el('th', null, tx`Sites`), el('th', null, unseen(tx`Actions`))),
      state.cfg.policies.map(function (p, i) { return row(p.enabled ? p.name : tx`${p.name} (off)`, policySites(p), function () { if (isHiss(p.domains)) state.open['pol-rules'] = true; toPolicies('pol-mitm', { idx: i, p: clone(p) }); }); }),
      row(tx`No policy`, sitesSummary(mitmList(m)), function () { toPolicies('mitm-rest', null); }))),
    more(tx`For a network ticked under Networks and certificate, its devices' HTTPS passes through the router's proxy (no policy needed); other networks are not touched. For "Whole router" or a policy, the connections of a policy with sites on its list pass through it. Connections that no policy takes do so only if the device belongs to a policy with "Route HTTPS by TLS server name (SNI proxy)" on. A connection is taken only if the device is not already using ECH itself.`));
  box.appendChild(el('div', null, el('label', { class: 'f', for: 'mitm-max-conns' }, tx`Intercepted connections at once (0 = 256)`),
    numberInput({ id: 'mitm-max-conns', min: 0, max: 4096, value: own().mitm.max_conns || 0, onchange: function (e) { own().mitm.max_conns = parseInt(e.target.value, 10) || 0; markDirty(); } })));
  if (m.ech_only) box.appendChild(el('div', { class: 'row', id: 'mitm-ech-only' },
    el('span', { class: 'small' }, tx`Only sites whose name can be hidden are intercepted, because of an earlier setting. All listed sites can be intercepted now.`),
    btn(tx`Intercept all listed sites`, function () { delete m.ech_only; delete m.ech_as_sent; markDirty(); render(); }, 'btn-sm')));
  box.appendChild(el('label', { class: 'chk' },
    checkbox({ id: 'mitm-ech', checked: !m.ech_as_sent || m.ech_only, disabled: m.ech_only, onchange: function (e) { m.ech_as_sent = !e.target.checked; markDirty(); } }),
    tx` Upgrade connections to ECH`));
  box.appendChild(el('div', { class: 'small muted' }, tx`The router hides the site's name from the network (ECH) where the site can do that, also when the device does not. Unticked, the name goes on as the device sent it. The list of sites to intercept stays the same.`));
  box.appendChild(el('label', { class: 'chk' },
    checkbox({ id: 'mitm-block-refused', checked: !!m.block_refused, onchange: function (e) { m.block_refused = e.target.checked; markDirty(); } }),
    tx` Drop the connections of apps that refuse the certificate`));
  box.appendChild(more(tx`Unticked (the default), a device that refuses the router's certificate for a site fails once and then reaches that site untouched for 24 hours, unseen by content rules and the live viewer. Ticked, its connections to that site are dropped for those 24 hours instead (QUIC too), so nothing on the listed sites leaves a device unread. This breaks every app that pins its certificates or ignores installed authorities, and every device without the authority: banking apps, most Android apps, app stores and system updates, many parts of Apple's and Google's own services, TVs and consoles. Exclude the sites you still need with !name. "Try them again" on the Overview lifts the block until the next refusal. Connections in which the device itself uses ECH, and anything not on TCP port 443, are not covered.`));
  box.appendChild(el('label', { class: 'chk' },
    checkbox({ id: 'mitm-relay', checked: !own().mitm.keep_private_relay, onchange: function (e) { own().mitm.keep_private_relay = !e.target.checked; markDirty(); } }),
    tx` Turn iCloud Private Relay off while interception is in use`));
  box.appendChild(more(tx`With Private Relay on, Safari sends its traffic through Apple's relay inside one encrypted tunnel, which the router cannot open: nothing Safari loads is intercepted, matched or shown in the live viewer. Ticked (the default), the router's DNS answers the relay's names (mask.icloud.com, mask-h2.icloud.com) with "no such name", which is how Apple lets a network switch the relay off; the device then says Private Relay is unavailable on this network. The router's DNS serves every network, so this reaches every Apple device behind the router, not only those being intercepted.`));
  return box;
}
// Helper: a second machine that intercepts in the router's place.
var helperTest = { running: false, error: '' };
function helperToken() {
  var a = new Uint8Array(24), out = '';
  (window.crypto || window.msCrypto).getRandomValues(a);
  for (var i = 0; i < a.length; i++) out += ('0' + a[i].toString(16)).slice(-2);
  return out;
}
function mitmHelper(x) {
  var m = state.cfg.mitm, hi = x.helper || {};
  own().mitm.helper = own().mitm.helper || {};
  var hc = own().mitm.helper, hl = hi.health || null;
  var box = el('div', { class: 'card', id: 'mitm-helper' },
    el('div', null, el('b', null, tx`Helper device`), ' ', !hi.configured ? badge(tx`not in use`) : hi.alive ? badge(tx`intercepting`, 'ok') : badge(tx`router intercepts`, 'warn')));
  box.appendChild(more(tx`Interception is the heaviest work Snake does. A second machine on the LAN (for example a Raspberry Pi) can do it instead: the router keeps one connection to the helper open and, while the helper sends its beat on it, forwards the HTTPS of the networks ticked under Networks and certificate there. When that connection closes, or stays silent for a second, the router's own proxy takes the next connections again, and the helper gets them back after 3 seconds of steady beats. Only networks are forwarded, not "Whole router" or policies, and not the network the helper itself is on (put the helper on the main network and the intercepted devices on another one). IPv4 only. Connections without a server name cannot be forwarded to a site by the helper and are refused there. The helper receives the certificate authority's private key from the router, sealed with the pairing token, and keeps it in memory only: whoever controls the helper can read everything that is intercepted.`));
  box.appendChild(el('div', { class: 'small muted' }, tx`The helper opens only the sites under Policies → Intercepted sites, no policy, for every connection it gets. It does not know the lists of the policies, nor their lines with !.`));
  function set(k, v) { if (v === '' || v === 0) delete hc[k]; else hc[k] = v; markDirty(); }
  box.appendChild(el('div', { class: 'cols' },
    el('div', null, el('label', { class: 'f', for: 'helper-addr' }, tx`Helper's address (private IPv4, fixed)`),
      ipInput({ id: 'helper-addr', placeholder: '192.168.50.9', value: hc.addr || '', onchange: function (e) { set('addr', e.target.value.trim()); render(); } }, { v4: true })),
    el('div', null, el('label', { class: 'f', for: 'helper-port' }, tx`Port (0 = 5350; the next one is used too)`),
      numberInput({ id: 'helper-port', value: hc.port || 0, onchange: function (e) { set('port', parseInt(e.target.value, 10) || 0); render(); } }))));
  box.appendChild(el('div', null, el('label', { class: 'f', for: 'helper-token' }, tx`Pairing token (at least 32 characters; the same on the helper)`),
    el('div', { class: 'row' },
      textInput({ id: 'helper-token', class: 'tw:flex-1 tw:min-w-0', autocomplete: 'off', spellcheck: 'false', value: hc.token || '', onchange: function (e) { set('token', e.target.value.trim()); render(); } }),
      btn(tx`Generate`, function () { set('token', helperToken()); render(); }, 'btn-sm'))));
  if (hc.addr || hc.token) {
    var ver = x.version || '', arch = hl && hl.arch ? hl.arch.replace('linux/', '') : 'arm64';
    var file = 'snake-helper-' + arch + '.tar.gz';
    var cmd = 'curl -LO https://github.com/irisariuan/snake/releases/download/' + ver + '/' + file + '\n' +
      'docker load -i ' + file + '\n' +
      'docker run -d --name snake-helper --restart unless-stopped --network host \\\n' +
      '  -e SNAKE_ROUTER=' + (hi.router_api || '<router address>:<snake port>') + ' \\\n' +
      '  -e SNAKE_TOKEN=' + (hc.token || '<pairing token>') + (hc.port ? ' \\\n  -e SNAKE_PORT=' + hc.port : '') + ' \\\n' +
      '  snake-helper:' + ver;
    box.appendChild(el('details', { id: 'helper-run' }, el('summary', { class: 'small' }, tx`Start the helper with Docker`),
      el('div', { class: 'small muted' }, tx`On the helper (64-bit Raspberry Pi OS or any Linux with Docker; for an Intel or AMD machine take snake-helper-amd64.tar.gz). Save the settings here first. Use the same Snake version on both sides.`),
      el('pre', { class: 'small tw:overflow-x-auto', id: 'helper-cmd' }, cmd)));
  }
  if (hi.configured || hi.error || (hi.skipped || []).length) {
    box.appendChild(el('div', { class: 'kv tw:my-1.5', id: 'helper-state' },
      el('span', null, tx`State`), el('span', null, hi.alive ? tx`the helper intercepts` : tx`the router intercepts itself`, hi.since ? tx` (since ${ago(hi.since)})` : ''),
      el('span', null, tx`Networks forwarded to it`), el('span', null, (hi.networks || []).join(', ') || tx`none`),
      (hi.skipped || []).length ? el('span', null, tx`Not forwarded (the helper is on it)`) : null, (hi.skipped || []).length ? el('span', null, hi.skipped.join(', ')) : null,
      hl ? el('span', null, tx`Helper`) : null, hl ? el('span', null, tx`${hl.version || '?'}, ${hl.arch || '?'}, ${hl.cpus || '?'} cores`) : null,
      hl ? el('span', null, tx`Connections taken / open`) : null, hl ? el('span', null, String(hl.conns || 0) + ' / ' + String(hl.active || 0)) : null,
      hl ? el('span', null, tx`Intercepted there`) : null, hl ? el('span', null, String((hl.mitm || {}).intercepted || 0)) : null,
      hl ? el('span', null, tx`Refused: no server name / other`) : null, hl ? el('span', null, String(hl.no_name || 0) + ' / ' + String(hl.refused || 0)) : null));
    if (hi.error) box.appendChild(el('div', { class: 'small tw:text-warn', id: 'helper-error' }, tx`Last check: ${hi.error}`));
    if (hl && hl.version && x.version && hl.version !== x.version) box.appendChild(el('div', { class: 'small tw:text-warn' }, tx`The helper runs ${hl.version}, the router ${x.version}: use the same version on both.`));
  } else if (hc.addr && hc.token) {
    box.appendChild(el('div', { class: 'small muted' }, tx`Not in use yet: save the settings, and tick at least one network under Networks and certificate that the helper is not on.`));
  }
  // Speed: what the helper can do, what the router can do, and the link between them.
  var sp = el('div', { class: 'card', id: 'helper-speed' }, el('b', null, tx`Speed test`));
  var hm = hl && hl.bench_mbps ? hl.bench_mbps : 0, rm = hi.router_mbps || 0, lk = hi.link_mbps || 0;
  sp.appendChild(el('div', { class: 'kv tw:my-1.5' },
    el('span', null, tx`Router, one core`), el('span', { id: 'speed-router' }, rm ? tx`${Math.round(rm * 8)} Mbit/s intercepted (${Math.round(rm)} MB/s)` : tx`not measured`),
    el('span', null, tx`Helper, one core`), el('span', { id: 'speed-helper' }, hm ? tx`${Math.round(hm * 8)} Mbit/s intercepted (${Math.round(hm)} MB/s)` : tx`not measured`),
    el('span', null, tx`Link router to helper`), el('span', { id: 'speed-link' }, lk ? tx`${Math.round(lk)} Mbit/s` : tx`not measured`)));
  if (lk) {
    var eff = lk / 2, verdict = tx`Every intercepted byte crosses this link twice (router to helper, and back out through the router), so the helper can carry about ${Math.round(eff)} Mbit/s in total, however fast its processor is.`;
    if (rm && eff < rm * 8) verdict += tx` That is less than the router manages by itself on one core (${Math.round(rm * 8)} Mbit/s): over this link the helper is the slower choice. A cable to the helper changes that.`;
    else if (hm && hm * 8 < eff) verdict += tx` The helper's processor (${Math.round(hm * 8)} Mbit/s per core) is the limit, not the link.`;
    sp.appendChild(el('div', { class: 'small', id: 'speed-verdict' }, verdict));
  } else {
    sp.appendChild(el('div', { class: 'small muted' }, tx`On Wi-Fi, every intercepted byte crosses the air twice (router to helper, and back out through the router): the helper can carry about half the link's speed. Measure it before relying on it.`));
  }
  if (helperTest.error) sp.appendChild(el('div', { class: 'small tw:text-warn', id: 'speed-error' }, helperTest.error));
  sp.appendChild(el('div', { class: 'row' }, el('button', { type: 'button', class: 'btn btn-sm', id: 'helper-test', disabled: helperTest.running ? true : null, onclick: function () {
    helperTest.running = true; helperTest.error = ''; render();
    api('POST', '/api/mitm/helper/test').then(function (r) {
      helperTest.running = false; helperTest.error = r.error ? tx`Test: ${r.error}` : '';
      if (state.exp && r.helper) state.exp.helper = r.helper;
      render();
    }).catch(function (e) { helperTest.running = false; helperTest.error = e.message; render(); });
  } }, helperTest.running ? tx`Measuring… (about 10 seconds)` : tx`Test speed`), btn(tx`Refresh`, loadExperiments, 'btn-sm')));
  sp.appendChild(more(tx`The test encrypts and decrypts through a local interception for 3 seconds on the router and on the helper (one core each; several connections use several cores), then downloads 16 MB from the helper to measure the link. It runs on the settings that are saved, and the router's number is measured without a helper too. It loads both machines while it runs.`));
  return [box, sp];
}
// Networks and certificate: where it is on, the join page, the authority.
function mitmNetworks(x) {
  var m = state.cfg.mitm, st = x.mitm || {};
  var base = CTX.apiBase || location.origin;
  var f = mitmFlag(x);
  var scope = el('div', { class: 'card', id: 'mitm-scope' }, el('b', null, tx`Where interception is on`), f ? viewFlag(f, x) : null);
  var box = el('div', { class: 'card', id: 'mitm-join' }, el('b', null, tx`Join page and required certificate`));
  var po = x.portal || {};
  box.appendChild(el('label', { class: 'chk' },
    checkbox({ id: 'mitm-portal', checked: !own().mitm.portal_off, onchange: function (e) { own().mitm.portal_off = !e.target.checked; if (own().mitm.portal_off) own().mitm.strict_networks = []; markDirty(); render(); } }),
    tx` Show a sign-in window offering the certificate when a device joins a network ticked above`));
  box.appendChild(more(tx`A device that does not trust the authority yet gets its system's "sign in to network" window with the certificate and the steps for that system; plain HTTP (port 80) of such a device is sent to that page, HTTPS is not touched. The window stops once the device's browser trusts the certificate, or for 24 hours after "Not now". It only appears on networks, not for "Whole router" or policies. No system lets a page install a certificate by itself: the window hands over the file and the steps. TVs show no such window.`));
  var strictNets = (x.networks || []).filter(function (n) { return !n.shared && flagScope('mitm').networks.indexOf(n.ifname) >= 0; });
  if (strictNets.length) {
    own().mitm.strict_networks = own().mitm.strict_networks || [];
    box.appendChild(el('div', { class: 'small', id: 'mitm-strict' }, el('div', { class: 'muted' }, tx`Require the certificate on these networks:`),
      el('div', { class: 'row' }, strictNets.map(function (n) {
        return el('label', { class: 'chk', title: own().mitm.portal_off ? tx`Needs the sign-in window above: without it a device could never pass.` : '' },
          checkbox({ 'data-strict': n.ifname, checked: !own().mitm.portal_off && own().mitm.strict_networks.indexOf(n.ifname) >= 0, disabled: !!own().mitm.portal_off,
            onchange: function (e) { toggleIn(own().mitm.strict_networks, n.ifname, e.target.checked); markDirty(); render(); } }),
          el('span', null, n.name + ' (' + n.ifname + ')'));
      }))));
    box.appendChild(more(tx`On a ticked network, a device has no internet access until its browser has passed the check on the sign-in page: it reaches only that page, the router, local addresses and DNS, over IPv4 and IPv6. There is no "Not now" there. A device is recognised by its MAC address, so one that copies the MAC address of a device that passed gets through as well. Devices that cannot install a certificate (most TVs, consoles, smart-home devices) stay offline on such a network. If Snake stops, the block stops with it.`));
  }
  if (po.running || po.enrolled || po.skipped || po.error) {
    box.appendChild(el('div', { class: 'kv tw:my-1.5', id: 'mitm-portal-state' },
      el('span', null, tx`Join page`), el('span', null, po.running ? tx`on` : tx`off`, po.error ? ' (' + po.error + ')' : ''),
      el('span', null, tx`Devices that trust the certificate`), el('span', null, String(po.enrolled || 0)),
      el('span', null, tx`Devices that chose "Not now"`), el('span', null, String(po.skipped || 0)),
      el('span', null, tx`Times the page was offered`), el('span', null, String(po.shown || 0))));
    (po.urls || []).forEach(function (u) {
      box.appendChild(el('div', { class: 'small muted' }, txn`On ${u.network}, the page is at ${el('code', null, u.url)} (reachable from that network only).`));
    });
    if (po.enrolled || po.skipped) box.appendChild(el('div', { class: 'row' }, btn(tx`Forget these devices`, function () {
      mitmAction('/api/mitm/portal/forget', tx`Forgotten`, tx`Forget the devices that passed the join page?\n\nEach of them gets the sign-in window again the next time it joins.`);
    }, 'btn-sm')));
  }
  var join = box;
  box = el('div', { class: 'card', id: 'mitm-ca' }, el('b', null, tx`Certificate authority`));
  if (st.ca) {
    box.appendChild(el('div', { class: 'kv tw:my-1.5' },
      el('span', null, tx`Authority`), el('span', null, st.ca.subject),
      el('span', null, tx`SHA-256 fingerprint`), el('span', { class: 'small tw:break-all', id: 'mitm-fp' }, st.ca.fingerprint),
      el('span', null, tx`Valid until`), el('span', null, new Date(st.ca.not_after).toLocaleDateString())));
    if (st.ca_error) box.appendChild(el('div', { class: 'small tw:text-warn' }, tx`Nothing is intercepted: ${st.ca_error}.`));
    box.appendChild(el('div', { class: 'row tw:my-1.5' },
      el('a', { class: 'btn', href: base + '/mitm/ca.crt' }, tx`Certificate (.crt)`),
      el('a', { class: 'btn', href: base + '/mitm/ca.cer' }, tx`Certificate (.cer)`),
      el('a', { class: 'btn', href: base + '/mitm/ca.mobileconfig' }, tx`Apple profile`),
      btn(tx`New authority…`, function () {
        mitmAction('/api/mitm/regenerate', tx`New certificate authority created`, tx`Create a new certificate authority?\n\nEvery device has to install the new certificate; until then its connections to the listed domains fail once and then pass through untouched. Remove the old certificate from your devices.`);
      }, 'danger')));
    box.appendChild(el('div', { class: 'small muted' }, txn`On the device, open ${el('code', null, base + '/mitm/ca.crt')} (Apple: ${el('code', null, base + '/mitm/ca.mobileconfig')}) in its browser while it is on the main network, and compare the fingerprint above with the one the device shows. `,
      (own().mitm.helper || {}).addr ? tx`The private key is kept on the router and, sealed with the pairing token, sent to the helper, which holds it in memory only.` : tx`The private key never leaves the router.`));
    box.appendChild(el('details', null, el('summary', { class: 'small' }, tx`How to install it on each kind of device`), el('ul', { class: 'small' },
      el('li', null, el('b', null, tx`iPhone, iPad: `), tx`open the Apple profile in Safari, then Settings → Profile Downloaded → Install. Then Settings → General → About → Certificate Trust Settings, and turn on full trust for it.`),
      el('li', null, el('b', null, tx`Mac: `), tx`open the .crt (Keychain Access), add it to the System keychain, open it there and set "When using this certificate" to Always Trust. For Firefox, see below.`),
      el('li', null, el('b', null, tx`Android: `), tx`Settings → Security → Encryption & credentials → Install a certificate → CA certificate (the path differs by maker). Chrome then accepts it. Most other apps do not: apps built for Android 7 or later trust only the built-in authorities unless their developer opted in, so they fail once and are then passed through.`),
      el('li', null, el('b', null, tx`Windows: `), tx`open the .cer → Install Certificate → Local Machine → "Trusted Root Certification Authorities".`),
      el('li', null, el('b', null, tx`Linux: `), tx`Debian/Ubuntu: copy the .crt to /usr/local/share/ca-certificates/ and run update-ca-certificates. Fedora: copy it to /etc/pki/ca-trust/source/anchors/ and run update-ca-trust. Browsers keep their own lists.`),
      el('li', null, el('b', null, tx`Firefox (any system): `), tx`on a Mac and on Windows it takes the certificate from the system, but only when it starts: install it there as above, then quit Firefox and open it again. On Linux, search its settings for "certificates", open the list, import the file under Authorities and tick "Trust this CA to identify websites". On Android, install it as above. Then, in Firefox, open Settings → About Firefox, tap the logo five times, go back, open Secret Settings, turn on "Use third party CA certificates" and restart Firefox. If Overview lists Firefox as passed through, press "Try them again" there.`),
      el('li', null, el('b', null, tx`TVs and streaming boxes: `), tx`most offer no way to add an authority, and their apps would not use it. Leave them out: do not turn the experiment on for a policy or network they belong to. If one is covered anyway, its connection fails once and is then passed through for 24 hours.`))));
  } else {
    box.appendChild(el('div', { class: 'small muted' }, st.ca_error ? tx`No certificate authority: ${st.ca_error}.` : tx`The router creates its certificate authority when the experiment is turned on and saved.`));
  }
  return [scope, join, box];
}
// What the router says about interception, once it is here.
function interceptionNow(b) {
  var x = state.exp;
  if (!x && !state.expLoading) loadExperiments();
  if (!x) b.appendChild(el('p', { class: 'muted' }, tx`Loading…`));
  else if (x.error) b.appendChild(el('div', { class: 'small tw:text-warn' }, x.error, ' ', btn(tx`Retry`, loadExperiments)));
  else return x;
  return null;
}
function viewInterception(b) {
  var x = interceptionNow(b), cur = state.sub.mitm;
  if (x) add(b, cur === 'networks' ? mitmNetworks(x) : cur === 'sites' ? mitmSites(x) : cur === 'helper' ? mitmHelper(x) : mitmOverview(x));
}
function viewLivePage(b) {
  var x = interceptionNow(b);
  if (x) add(b, x.mitm && x.mitm.ca ? viewLive(x) : el('div', { class: 'card', id: 'live' }, el('b', null, tx`Live viewer`),
    el('div', { class: 'small muted' }, txn`Nothing to watch yet: turn interception on under ${pageLink(tx`Networks and certificate`, 'mitm', 'networks')} and save, so the router creates its certificate authority.`)));
}
// The compare experiment: how often the apps' engine agrees with the router,
// and where it does not.
function viewCompare(c) {
  var all = c.same + c.differ;
  function way(policy, drop) { return drop ? tx`blocked by ${policy}` : policy || tx`no tunnel`; }
  function row(label, n) { return [el('span', null, label), el('span', null, String(n))]; }
  var skipped = [[tx`the device's lookup was not seen`, c.no_name], [tx`a rule that remembers may have decided (session:, if:, route:, drop[...]:)`, c.sessions],
    [tx`it may belong to a call`, c.calls], [tx`its site name may be hidden (ECH)`, c.ech], [tx`an app chose the policy`, c.apps], [tx`not enough time to compare`, c.skipped]].filter(function (s) { return s[1]; });
  var diffs = c.diffs || [];
  return el('div', { class: 'small tw:my-1.5', id: 'compare' },
    el('div', null, el('b', null, !all ? tx`No connections compared yet` : tx`Both agree: ${c.same} of ${all}`), ' ',
      el('span', { class: 'muted' }, tx`since ${new Date(c.since).toLocaleString()}`)),
    el('div', { class: 'muted' }, tx`New connections are looked at every 20 seconds. Those the router blocks are mostly not seen.`),
    c.devices ? el('div', { class: (c.devices_differ || []).length ? 'tw:text-warn' : 'muted', id: 'compare-devices' }, (c.devices_differ || []).length
      ? tx`Both sides disagree about which devices these policies are for: ${c.devices_differ.join(', ')}` : tx`Which policies are for which devices: both agree (device addresses compared: ${c.devices})`) : null,
    c.order ? el('div', { class: c.order_differ ? 'tw:text-warn' : 'muted', id: 'compare-order' }, c.order_differ
      ? tx`Choice among the policies: both sides disagree for ${c.order_differ} of ${c.order} connections` : tx`Choice among the policies: both agree (connections compared: ${c.order})`) : null,
    skipped.length ? el('details', null, el('summary', null, tx`Not compared`), el('div', { class: 'kv' }, skipped.map(function (s) { return row(s[0], s[1]); }))) : null,
    diffs.length ? el('div', { class: 'scroll' }, el('table', null,
      el('tr', null, el('th', null, tx`Site`), el('th', null, tx`Router`), el('th', null, tx`Apps' engine`), el('th', null, tx`Connections`), el('th', null, tx`Last seen`)),
      diffs.map(function (d) {
        return el('tr', null, el('td', { class: 'mono' }, d.site), el('td', null, way(d.router, d.router_drop)),
          el('td', null, way(d.core, d.core_drop), d.rule ? el('div', { class: 'mono muted' }, d.rule) : null,
            d.shared ? el('div', { class: 'muted' }, tx`This address was also looked up under another name, and the router went by that one.`) : null),
          el('td', null, String(d.count)), el('td', null, ago(d.last)));
      }))) : null);
}
// The decide experiment: how many connections the apps' engine gave a policy.
function viewDecide(d) {
  return el('div', { class: 'small tw:my-1.5', id: 'decide' },
    el('div', null, el('b', null, tx`Tunnel chosen by the apps' engine: ${d.routed} of ${d.routed + d.left}`), ' ',
      el('span', { class: 'muted' }, tx`since ${new Date(d.since).toLocaleString()}`)),
    el('div', { class: 'muted' }, tx`The others went by the router's own rules, most of them without a tunnel.`),
    d.blocked ? el('div', { class: 'muted' }, tx`Blocked by an extension: ${d.blocked}`) : null);
}
// The devices that manage the router (the experiment manage) or sync through it
// (sync), and pairing one (the icons of the snakey server's pairing, see
// pairUI). u is one of these two.
var manageUI = { kind: 'manage', wait: null, box: null, timer: 0 };
var syncUI = { kind: 'sync', wait: null, box: null, timer: 0 };
function deviceRuns(u) { return !!u.wait && ['waiting', 'icons', 'other'].indexOf(u.wait.state) >= 0; }
function deviceStop(u) { if (u.timer) { clearInterval(u.timer); u.timer = 0; } }
function deviceShow(u, w) { u.wait = w; fillDevice(u); }
function devicePoll(u) {
  deviceStop(u);
  u.timer = setInterval(function () {
    if (!deviceRuns(u)) { deviceStop(u); return; }
    var id = u.wait.id;
    api('GET', '/api/' + u.kind + '/pair/' + id).then(function (s) {
      if (!deviceRuns(u) || u.wait.id !== id) return; // stopped here meanwhile
      if (u.wait.state === 'other' && s.state === 'waiting') return; // answered here just now
      if (JSON.stringify(u.wait) !== JSON.stringify(s)) deviceShow(u, s);
      if (!deviceRuns(u)) { deviceStop(u); loadExperiments(); }
    }).catch(function (e) {
      if (e.status !== 404 || !deviceRuns(u) || u.wait.id !== id) return;
      deviceShow(u, { id: id, state: 'failed', error: tx`this wait is over (it was started again elsewhere, or Snake restarted). Start again.` });
    });
  }, 1000);
}
function deviceStart(u) {
  var first = { id: '', state: 'waiting', addresses: [], until: Date.now() + 600000, nearby: true };
  deviceStop(u); deviceShow(u, first); // at once
  api('POST', '/api/' + u.kind + '/pair').then(function (s) {
    if (u.wait !== first) { deviceEnd(u, s.id); return; } // stopped meanwhile
    deviceShow(u, s); devicePoll(u);
  }).catch(function (e) { if (u.wait === first) deviceShow(u, { state: 'failed', error: e.message }); });
}
// Stops wait id. A device that is being added just now stays on the list.
function deviceEnd(u, id, tries) {
  api('POST', '/api/' + u.kind + '/pair/' + id + '/cancel').then(loadExperiments, function (e) {
    if (e.status === 404) loadExperiments(); // over already
    else if ((tries || 0) < 10) setTimeout(function () { deviceEnd(u, id, (tries || 0) + 1); }, 2000);
    else toast(e.message);
  });
}
function deviceSay(u, w, match) {
  deviceShow(u, match ? Object.assign({}, w, { state: 'other', icons: w.older.icons })
    : { id: w.id, state: 'failed', error: tx`You said the icons differ: nothing was added. ${PAIR_DIFFER}` });
  api('POST', '/api/' + u.kind + '/pair/' + w.id + '/answer', { match: match }).catch(function (e) {
    if (match && u.wait && u.wait.id === w.id && u.wait.state === 'other') deviceShow(u, w);
    toast(e.message);
  }).then(function () { if (!match) deviceEnd(u, w.id); }); // also when the no was not heard
}
function fillDevice(u) {
  var box = u.box, w = u.wait;
  if (!box) return;
  box.innerHTML = '';
  if (!deviceRuns(u)) box.appendChild(el('div', { class: 'row tw:my-1.5' }, btn(tx`Pair a device`, function () { deviceStart(u); }, 'pri')));
  if (!w) return;
  var stop = btn(tx`Stop`, function () { deviceStop(u); deviceShow(u, null); if (w.id) deviceEnd(u, w.id); });
  if (w.state === 'waiting') {
    var svg = null;
    if (w.qr) {
      svg = el('div', { style: 'width:168px;margin:8px 0', role: 'img', 'aria-label': tx`QR code with this router's address` });
      svg.innerHTML = w.qr; // made by the router
      svg.firstElementChild.setAttribute('width', '168'); svg.firstElementChild.setAttribute('height', '168');
    }
    box.appendChild(el('div', { class: 'card' },
      el('b', null, tx`Enter these icons on the device, with their colors, in this order`),
      w.enter ? pairIcons(w.enter, true) : el('p', { class: 'small muted' }, tx`Getting ready…`),
      el('div', { class: 'small muted' }, tx`Only a device with the right icons is added. Wrong ones end the wait, and new icons are needed.`),
      w.older ? el('div', { class: 'banner tw:my-1.5' }, tx`A device with an older version connected. Does it show these icons, in this order?`, pairIcons(w.older.icons),
        el('div', { class: 'row' }, btn(tx`They match`, function () { deviceSay(u, w, true); }), btn(tx`They differ`, function () { deviceSay(u, w, false); }, 'danger'))) : null,
      !w.older && w.older_again ? el('div', { class: 'banner tw:my-1.5' }, tx`A device with an older version connected, which asks for 7 icons. Update it, or stop there and connect again: then you can compare icons with it.`) : null,
      !w.older && w.older_refused ? el('div', { class: 'banner tw:my-1.5' }, tx`A device with an older version tried to connect. To compare icons with it, start again. `, btn(tx`Start again`, function () { deviceStart(u); })) : null,
      el('p', { class: 'small muted' }, u.kind === 'sync' ? tx`On the device: open the Snake App on the main home network, go to Settings, Sync, and choose this router. Stops ${new Date(w.until).toLocaleTimeString()}.`
        : tx`On the device: open the Snake App on the main home network, go to Computers and add a computer. Stops ${new Date(w.until).toLocaleTimeString()}.`),
      (w.addresses || []).length ? el('div', { class: 'small' }, tx`Address: `, el('code', null, w.addresses.join(', '))) : null,
      svg,
      el('div', { class: 'row tw:mt-1.5' }, stop)));
  } else if (w.state === 'other') {
    box.appendChild(el('div', { class: 'card' }, el('b', null, tx`Confirmed here. Waiting for the device to confirm too…`), pairIcons(w.icons || []), el('div', { class: 'row' }, stop)));
  } else if (w.state === 'done') {
    box.appendChild(el('div', { class: 'card' }, el('b', null, u.kind === 'sync' ? tx`Paired: ${w.device} can sync through this router now.` : tx`Paired: ${w.device} can manage this router now.`)));
  } else if (w.state === 'failed') {
    box.appendChild(el('div', { class: 'err' }, tx`Pairing stopped: ${w.error || tx`unknown error`}`));
  }
}
function viewManage(m) {
  var box = el('div', { class: 'small tw:my-1.5', id: 'manage' }, el('b', null, tx`Devices that manage this router`));
  viewPaired(manageUI, box, m, m.controllers);
  return box;
}
// The devices of u with their button, and pairing another one.
function viewPaired(u, box, m, devices) {
  var seen = (m.status || {}).seen || [];
  devices = devices || [];
  if (m.file_error) { box.appendChild(el('div', { class: 'err' }, tx`The list of these devices could not be read, so none gets in: ${m.file_error}`)); return; }
  if (m.status && m.status.error) box.appendChild(el('div', { class: 'tw:text-warn' }, tx`Devices cannot connect now: ${m.status.error}`));
  if (!devices.length) box.appendChild(el('div', { class: 'muted' }, tx`None yet.`));
  devices.forEach(function (d) {
    var last = seen.filter(function (s) { return s.name === d.name; })[0];
    box.appendChild(el('div', { class: 'row' }, el('span', null, d.name),
      el('span', { class: 'muted' }, last ? tx`last here ${ago(last.at)}` : tx`paired ${new Date(d.added).toLocaleDateString()}`),
      btn(tx`Remove`, function () {
        ask(u.kind === 'sync' ? tx`Remove ${d.name}? It keeps its policies, but does not sync through this router until you pair it again.`
          : tx`Remove ${d.name}? It cannot manage this router until you pair it again.`, function () {
          devices.splice(devices.indexOf(d), 1);
          if (!deviceRuns(u)) u.wait = null; // "Paired" would no longer be true
          render(); // at once
          api('DELETE', '/api/' + u.kind + '/devices/' + encodeURIComponent(d.name)).catch(function (e) { toast(e.message); }).then(loadExperiments);
        }, { danger: true });
      }, 'btn-sm')));
  });
  // A wait begun before the page was opened again.
  if (!deviceRuns(u) && m.pairing && m.pairing.state === 'waiting' && !(u.wait && u.wait.id === m.pairing.id)) u.wait = m.pairing;
  u.box = el('div', { class: 'tw:mt-2' });
  box.appendChild(u.box);
  fillDevice(u);
  if (deviceRuns(u) && u.wait.id && !u.timer) devicePoll(u);
}
// The sync experiment: the devices that sync through the router, and what they
// keep there.
function viewSync(m) {
  var box = el('div', { class: 'small tw:my-1.5', id: 'sync' }, el('b', null, tx`Devices that sync through this router`));
  // show changes m as it will be, at once; loadExperiments has the truth.
  function change(path, body, show) {
    return function () { show(); render(); api('POST', path, body).catch(function (e) { toast(e.message); }).then(loadExperiments); };
  }
  viewPaired(syncUI, box, m, m.devices);
  if (m.file_error) return box;
  var doc = m.doc || {}, copies = m.copies || [];
  if (m.trouble) box.appendChild(el('div', { class: 'err' }, tx`What the devices keep here has a problem: ${said(m.trouble)}`));
  if (doc.tag) box.appendChild(el('div', { class: 'tw:mt-2' }, tx`Kept here, encrypted: the version of ${doc.by || '?'}, ${ago(doc.at)} (${fmtBytes(doc.size)})`));
  if (m.link) box.appendChild(el('div', { class: 'muted' }, tx`${m.link} keeps these devices and iCloud the same.`));
  copies.forEach(function (c) {
    box.appendChild(el('div', { class: 'row' }, el('span', { class: 'muted' }, tx`Copy: the version of ${c.by || '?'}, ${ago(c.at)} (${fmtBytes(c.size)})`),
      btn(tx`Put back`, function () {
        ask(tx`Put back this copy? All devices get its policies. What was added since then stays on the devices that have it.`, change('/api/sync/restore', { tag: c.tag }, function () {
          m.copies = (doc.tag && !m.damaged ? [doc] : []).concat(copies);
          m.doc = Object.assign({}, c, { at: new Date().toISOString() }); m.trouble = ''; m.damaged = false;
        }), { danger: true });
      }, 'btn-sm')));
  });
  if (doc.tag || m.damaged || copies.length) box.appendChild(el('div', { class: 'row' }, btn(tx`Begin anew`, function () {
    ask(tx`Forget what is kept here, with its copies? The devices keep their policies, and the next one that syncs leaves them here again.`, change('/api/sync/clear', null, function () { m.doc = {}; m.copies = []; m.trouble = ''; m.damaged = false; m.link = ''; }), { danger: true });
  }, 'btn-sm danger')));
  return box;
}
function viewExperiments() {
  var x = state.exp;
  if (!x && !state.expLoading) loadExperiments();
  var card = el('div', { class: 'card', id: 'experiments' }, el('b', null, tx`Experiments`));
  if (!x) { card.appendChild(el('p', { class: 'muted' }, tx`Loading…`)); return card; }
  if (x.error) { card.appendChild(el('div', { class: 'small tw:text-warn' }, x.error, ' ', btn(tx`Retry`, loadExperiments))); return card; }
  if (!x.available) {
    card.appendChild(el('p', { class: 'small muted' }, tx`Experiments are unfinished features that only experimental builds contain. This router runs the release ${x.version}, which has none. To try them, pick an experimental build under Updates → "Install another version". Experimental builds are never installed automatically on a release.`));
    return card;
  }
  card.appendChild(el('p', { class: 'small muted' }, tx`${x.experimental ? tx`Features of this experimental build (${x.version}), some of them unfinished. ` : tx`Features that change how traffic is handled more deeply than the rest of Snake. `}Each is off until you turn it on here: for the whole router, for the clients of chosen policies, or for chosen networks. Changes apply with "Save & apply".`));
  (x.flags || []).forEach(function (f) {
    var box = viewFlag(f, x);
    if (f.name === 'compare' && x.compare) box.appendChild(viewCompare(x.compare));
    if (f.name === 'decide' && x.decide) box.appendChild(viewDecide(x.decide));
    if (f.name === 'manage' && x.manage) box.appendChild(viewManage(x.manage));
    if (f.name === 'sync' && x.sync) box.appendChild(viewSync(x.sync));
    if (f.name === 'decide' && x.can_decide === false) box.appendChild(el('div', { class: 'small tw:text-warn' }, tx`This router's system lacks what this needs, so turning it on changes nothing.`));
    card.appendChild(box);
  });
  card.appendChild(el('div', { class: 'small', id: 'exp-to-mitm' }, txn`The sites, networks and certificate of TLS interception are under ${pageLink(tx`Interception`, 'mitm', 'overview')}, its live viewer is under ${pageLink(tx`Activity → Live viewer`, 'live')}.`));
  card.appendChild(el('div', { class: 'row' }, btn(tx`Refresh`, loadExperiments, 'btn-sm')));
  return card;
}

// ---------- live viewer ----------
// The viewer keeps its own state and updates its own table: events can
// arrive many times a second, and the page must not be redrawn for each.
var live = { on: false, ctl: null, events: [], byID: {}, open: {}, filter: { device: '', site: '', matched: false }, content: false, body: null, note: null, rows: {}, soon: 0,
  hold: [], what: '', sites: '', pauseWhat: '', pause: null, said: {}, busy: {} };
function liveStop() {
  if (live.ctl) { try { live.ctl.abort(); } catch (e) {} }
  live.ctl = null; live.on = false; live.hold = [];
}
function liveStart() {
  if (live.on || typeof AbortController === 'undefined') return;
  live.on = true; live.hold = []; live.ctl = new AbortController();
  var headers = {};
  if (CTX.token) headers['Authorization'] = 'Bearer ' + CTX.token;
  fetch((CTX.apiBase || '') + '/api/mitm/live', { headers: headers, signal: live.ctl.signal }).then(function (r) {
    if (!r.ok || !r.body) throw new Error('HTTP ' + r.status);
    var rd = r.body.getReader(), dec = new TextDecoder(), buf = '';
    function pump() {
      return rd.read().then(function (x) {
        if (x.done) throw new Error(tx`the stream ended`);
        buf += dec.decode(x.value, { stream: true });
        var i;
        while ((i = buf.indexOf('\n\n')) >= 0) {
          var chunk = buf.slice(0, i); buf = buf.slice(i + 2);
          chunk.split('\n').forEach(function (ln) {
            if (ln.indexOf('data: ') !== 0) return;
            try { liveAdd(JSON.parse(ln.slice(6))); } catch (e) {}
          });
        }
        liveSoon();
        return pump();
      });
    }
    return pump();
  }).catch(function (e) {
    var was = live.on; live.on = false; live.ctl = null; live.hold = [];
    if (was && live.note) live.note.textContent = tx`Stopped: ${e.message}`;
    liveButtons(); liveDraw();
  });
}
// Of a WebSocket only the messages that are new come: they join the ones here.
function liveMessages(old, news) {
  var last = old.length ? old[old.length - 1].n : 0, size = 0;
  var all = old.concat(news.filter(function (m) { return m.n > last; })), i = all.length;
  while (i > 0 && all.length - i < 500 && size < 1 << 20) size += liveSize(all[--i]);
  return all.slice(i);
}
function liveSize(m) { return (m.text || '').length + (m.data || '').length; }
// All together they get 8 MB of the page. The oldest connections lose theirs,
// those that are still open last, and never the one that just got more.
function liveRoom(ev) {
  var size = 0, of = live.events.filter(function (e) { return e.messages; }).map(function (e) {
    var n = e.messages.reduce(function (n, m) { return n + liveSize(m); }, 0);
    size += n;
    return { e: e, size: n };
  });
  if (size <= 8 << 20) return;
  of.sort(function (x, y) { return liveTalks(x.e) - liveTalks(y.e); }).forEach(function (o) {
    if (size <= 8 << 20 || o.e === ev) return;
    size -= o.size;
    liveWithout(o.e, ['messages']);
  });
}
// A copy, so that an opened row is drawn again.
function liveWithout(e, keys) {
  var out = Object.assign({}, e);
  keys.forEach(function (k) { delete out[k]; });
  live.events[live.events.indexOf(e)] = live.byID[e.id] = out;
}
function liveHex(data) {
  var s = atob(data), out = [];
  for (var i = 0; i < s.length && i < 64; i++) out.push(('0' + s.charCodeAt(i).toString(16)).slice(-2));
  return out.join(' ') + (s.length > 64 ? ' …' : '');
}
// The newest first: what comes shows without scrolling.
var TALK = 100;
function liveTalk(e) {
  return e.messages.slice(-TALK).reverse().map(function (m) {
    var head = [new Date(m.time).toLocaleTimeString() + ' ' + (m.sent ? '↑' : '↓'), fmtBytes(m.size)];
    if (m.blocked) head.push(tx`Blocked`);
    if (m.edited) head.push(tx`changed by a rule`);
    if (m.cut) head.push(tx`only the start`);
    if (m.kind === 'close') head = [head[0], tx`Closed the connection`, m.code ? String(m.code) : ''].filter(Boolean);
    if (m.kind === 'binary') head.push(tx`Binary data`);
    var text = m.kind === 'binary' ? liveHex(m.data || '') : m.text || '';
    return head.join(' · ') + (text ? '\n' + text : '');
  }).join('\n\n');
}
function liveAdd(ev) {
  if (ev.hold) { live.hold = ev.hold; live.what = ev.hold_what || ''; return; } // which sites are paused, not a request
  var old = live.byID[ev.id];
  // The same ID with another time is another request: the router started again.
  if (ev.websocket) ev.messages = liveMessages(old && old.time === ev.time && old.messages || [], ev.messages || []);
  if (old && old.time !== ev.time) { delete live.said[ev.id]; delete live.busy[ev.id]; }
  if (old) { var i = live.events.indexOf(old); if (i >= 0) live.events[i] = ev; }
  else {
    live.events.push(ev);
    if (live.events.length > 200) {
      // Not a WebSocket that is open: its messages do not come again. Nor a
      // stream that goes on. The router does the same, while those are at most half of the list. Nor
      // one that waits: the person has to find it.
      var open = live.events.filter(liveTalks).length;
      var gone = open > 100 ? live.events.findIndex(liveTalks) : live.events.findIndex(function (e) { return !liveTalks(e) && !liveWaits(e); });
      if (gone < 0) gone = live.events.findIndex(function (e) { return !liveWaits(e); });
      if (gone >= 0) { gone = live.events.splice(gone, 1)[0]; liveForget(gone.id); }
      if (gone === ev) return;
    }
  }
  live.byID[ev.id] = ev;
  if (ev.websocket) liveRoom(ev);
}
function liveForget(id) { ['byID', 'open', 'said', 'busy'].forEach(function (k) { delete live[k][id]; }); }
function liveTalks(e) { return !!(e.websocket || e.stream) && !e.done; }
function liveStreams(e) { return !!e.stream && !e.done && !liveWaits(e); }
// Tests feed the viewer an event without a stream.
window.addEventListener('snake-live-test', function (e) { liveAdd(e.detail); liveDraw(); });
function liveShown() {
  var f = live.filter, dev = f.device.toLowerCase(), site = f.site.toLowerCase();
  return live.events.filter(function (e) {
    return (!dev || e.client.toLowerCase().indexOf(dev) >= 0) && (!site || e.host.toLowerCase().indexOf(site) >= 0) && (!f.matched || (e.matches || []).length);
  });
}
// What the stream brings is drawn a few times a second: a WebSocket can have
// many messages in one.
function liveSoon() {
  if (!live.soon) live.soon = setTimeout(function () { liveDraw(); }, 250);
}
// Rows that stay are not built or moved again: a click on one and selected
// text would be lost.
function liveDraw(fresh) {
  clearTimeout(live.soon); live.soon = 0;
  if (!live.body || !fresh && !document.body.contains(live.body)) return;
  livePause();
  var rows = liveShown().slice().reverse(), want = [], keep = {};
  if (!rows.length) want.push(el('tr', null, el('td', { colspan: '7', class: 'muted small' }, live.on ? tx`Waiting for intercepted requests…` : tx`Not watching.`)));
  rows.forEach(function (e) {
    var w = keep[e.id] = live.rows[e.id] || { tr: liveRow(e.id) };
    if (w.ev !== e) liveCells(w.tr, e);
    want.push(w.tr);
    if (live.open[e.id]) { liveMore(w, e); want.push(w.more); } else w.more = w.pre = w.shown = null;
    w.ev = e;
  });
  live.rows = keep;
  var stay = new Set(want), at;
  [].slice.call(live.body.childNodes).forEach(function (n) { if (!stay.has(n)) n.remove(); });
  at = live.body.firstChild;
  want.forEach(function (n) { if (n === at) at = at.nextSibling; else live.body.insertBefore(n, at); });
}
function liveMatches(e) {
  return (e.matches || []).map(function (y) { return (y.direction === 'upload' ? '↑ ' : '↓ ') + y.rule + ' (' + y.action + (y.count > 1 ? ' ×' + y.count : '') + ')' + (y.problem ? ': ' + shown(said(y.problem)) : ''); }).join(', ');
}
// What of it waits for the person: 'request', 'answer' or nothing ('').
function liveWaits(e) { return e.done ? '' : e.held_answer === 'waiting' ? 'answer' : e.held === 'waiting' ? 'request' : ''; }
function liveRow(id) {
  return el('tr', { 'data-live': String(id), class: 'tw:cursor-pointer', onclick: function () { live.open[id] = !live.open[id]; liveDraw(); } },
    ['', '', ' live-cut', ' live-cut', '', '', ' live-cut'].map(function (c) { return el('td', { class: 'small' + c }); }));
}
function liveCells(tr, e) {
  var m = liveMatches(e);
  [[new Date(e.time).toLocaleTimeString()], [e.client], [e.host, e.host], [(e.again ? '↻ ' : '') + e.method + ' ' + e.path, e.method + ' ' + (e.scheme || 'https') + '://' + e.host + e.path],
    [liveWaits(e) ? tx`waits for you` : e.held === 'stopped' || e.held_answer === 'stopped' ? tx`stopped by you` : e.blocked ? tx`blocked (${e.blocked})` : e.error ? tx`failed` : liveStreams(e) ? tx`${e.status}, streaming` : e.status ? String(e.status) : '…'],
    ['↑' + fmtBytes(e.sent || 0) + ' ↓' + fmtBytes(e.received || 0), tx`sent ${e.sent || 0} bytes, received ${e.received || 0} bytes`], [m, m],
  ].forEach(function (c, i) {
    var td = tr.children[i];
    if (td.textContent !== c[0]) td.textContent = c[0];
    if (c[1] !== undefined && td.title !== c[1]) td.title = c[1];
  });
  tr.children[4].classList.toggle('tw:text-warn', !!liveWaits(e));
}
// liveMore fills the opened row of a request: what can be done with it, and
// what it held.
function liveMore(w, e) {
  var m = liveMatches(e), was = w.more;
  if (!was) {
    w.acts = el('div', { class: 'tw:mb-1.5' });
    w.key = '';
    w.pre = el('pre', { class: 'small tw:whitespace-pre-wrap tw:break-all tw:max-h-[320px] tw:overflow-auto', 'data-of': String(e.id) });
    w.diff = el('div');
    w.diffKey = '';
    w.more = el('tr', null, el('td', { colspan: '7' }, w.acts, w.diff, w.pre));
  }
  liveActs(w, e);
  if (was && w.shown === e) return;
  if (was && (liveSelected(w.pre) || liveSelected(w.diff))) { liveSoon(); return; } // what is being copied stays
  w.shown = e;
  liveChanges(w, e);
  var parts = [e.method + ' ' + (e.scheme || 'https') + '://' + e.host + e.path];
  if (e.again) parts.push(tx`You sent this request.`);
  if (e.held === 'changed') parts.push(tx`You changed this request before it was sent.`);
  if (e.held_answer === 'changed') parts.push(tx`You changed this answer before the app got it.`);
  if (e.held_answer === 'stopped') parts.push(tx`You stopped this answer, so the app did not get it.`);
  if (m) parts.push(tx`Matches: ${m}`);
  if (e.error) parts.push(tx`Error: ${said(e.error)}`);
  if (e.websocket) parts.push(tx`Messages: ${e.msgs_sent || 0} sent, ${e.msgs_received || 0} received, ${e.msgs_blocked || 0} blocked`);
  parts.push(e.proto + ', ' + (e.done ? e.ms + ' ms' : liveStreams(e) ? tx`streaming` : tx`in progress`) + (e.edited ? tx`, rewritten` : ''));
  if ((e.messages || []).length) parts.push(tx`— Messages, the newest first —\n${liveTalk(e)}`);
  if ((e.messages || []).length > TALK) parts.push(tx`Only the newest ${TALK} messages are shown.`);
  if ((e.req_headers || []).length) parts.push(tx`— Request headers —\n${e.req_headers.join('\n')}`);
  if (e.req_body) parts.push(tx`— Request body —\n${e.req_body}`);
  if ((e.resp_headers || []).length) parts.push(tx`— Response headers —\n${e.resp_headers.join('\n')}`);
  if (e.resp_body) parts.push(tx`— Response body (first 64 KB, only text and Protobuf) —\n${e.resp_body}`);
  if (!e.req_headers && !e.resp_headers) parts.push(tx`No headers and bodies are kept for this request. Tick "Show content" to keep them for new requests. Above 4 MB in all, the oldest go first.`);
  var text = parts.join('\n\n'), at = w.pre.scrollTop;
  if (w.pre.textContent !== text) { w.pre.textContent = text; w.pre.scrollTop = at; w.painted = ''; }
  if ((e.done || liveWaits(e)) && w.painted !== text) liveColour(w, e, text, parts);
}
// The bodies in the colours of their type, once they are whole. The text stays as it is.
function liveColour(w, e, text, parts) {
  w.painted = text;
  var at = 0, asks = [];
  parts.forEach(function (p) {
    [[tx`— Request body —\n${e.req_body}`, e.req_body, e.req_headers], [tx`— Response body (first 64 KB, only text and Protobuf) —\n${e.resp_body}`, e.resp_body, e.resp_headers]].forEach(function (b) {
      if (!b[1] || p !== b[0]) return;
      var from = at + p.lastIndexOf(b[1]);
      asks.push(askColours(api, b[1], typeOf(b[2])).then(function (got) { return (got || []).map(function (c) { return [from + c[0], c[1], c[2]]; }); }));
    });
    at += p.length + 2;
  });
  Promise.all(asks).then(function (lists) {
    var all = lists.flat(), top = w.pre.scrollTop;
    if (!all.length || w.painted !== text || w.pre.textContent !== text) return;
    if (liveSelected(w.pre)) { w.painted = ''; w.shown = null; liveSoon(); return; } // what is being copied stays
    w.pre.replaceChildren.apply(w.pre, coloured(text, all));
    w.pre.scrollTop = top;
  });
}
// What rules changed of it, above what it held. Asked again only when that can
// be something else: not for each message of a WebSocket, nor while a body comes.
function liveChanges(w, e) {
  var size = function (s) { return (s || '').length; };
  var key = !e.compares ? '' : JSON.stringify([e.method, e.path, e.status, e.held, e.held_answer, e.req_headers, e.resp_headers, size(e.req_body), e.done || liveWaits(e) ? size(e.resp_body) : 0, !!e.websocket || e.done]);
  if (key === w.diffKey) return;
  w.diffKey = key;
  if (!key) { w.diff.replaceChildren(); return; }
  var failed = false, fail = function (err) { failed = true; return [el('div', { class: 'small tw:text-warn' }, shown(err.message))]; };
  api('GET', '/api/mitm/live/' + e.id + '/changes').then(function (r) { return changesView(r.changes); }, fail)
    .then(function (list) { if (w.diffKey === key) w.diff.replaceChildren.apply(w.diff, list); if (failed && w.diffKey === key) w.diffKey = null; }); // the next event asks again
}
function liveSelected(node) {
  var s = window.getSelection();
  return !!s && !s.isCollapsed && s.rangeCount > 0 && s.getRangeAt(0).intersectsNode(node);
}
function liveDropContent() {
  live.events.slice().forEach(function (e) { liveWithout(e, ['messages', 'req_headers', 'req_body', 'resp_headers', 'resp_body', 'compares']); });
}
// Its buttons are not built again while they stay the same.
function liveActs(w, e) {
  var note = live.said[e.id], waits = liveWaits(e);
  if (waits && live.busy[e.id] === waits) waits = ''; // answered: the router does not say so yet
  var key = JSON.stringify([waits, live.content, note, !!e.websocket, !!e.req_headers]);
  if (key === w.key) return;
  w.key = key;
  w.acts.textContent = '';
  if (!live.content || !e.req_headers && !waits) return;
  var id = e.id, can = [];
  if (waits === 'answer') {
    can.push(btn(tx`Pass on as it is`, function () { liveAnswer(id, waits, { stop: false }); }, 'btn-sm pri'));
    can.push(btn(tx`Change and pass on`, function () { liveEditAnswer(id); }, 'btn-sm'));
    can.push(btn(tx`Stop it`, function () { liveAnswer(id, waits, { stop: true }); }, 'btn-sm danger'));
  } else if (waits) {
    can.push(btn(tx`Send as it is`, function () { liveAnswer(id, waits, { stop: false }); }, 'btn-sm pri'));
    can.push(btn(tx`Change and send`, function () { liveEdit(id, true); }, 'btn-sm'));
    can.push(btn(tx`Stop it`, function () { liveAnswer(id, waits, { stop: true }); }, 'btn-sm danger'));
  } else if (!e.websocket) can.push(btn(tx`Send again`, function () { liveEdit(id, false); }, 'btn-sm'));
  can.push(btn(tx`New rule`, function () { liveRule(id); }, 'btn-sm'));
  can.push(btn(tx`Copy as cURL`, function () { liveCurl(id); }, 'btn-sm'));
  can.push(btn(tx`Save as HAR`, function () { liveHAR(id); }, 'btn-sm'));
  w.acts.appendChild(el('div', { class: 'row' }, can));
  if (note) w.acts.appendChild(el('div', { class: 'small ' + (note.bad ? 'tw:text-warn' : 'muted'), role: 'status' }, note.text));
}
function liveSay(id, text, bad) {
  if (!live.byID[id]) return;
  live.said[id] = text ? { text: text, bad: bad } : undefined;
  liveDraw();
}
// Lets a paused request or its answer (what) go as it is, or stops it. The
// buttons go at once and come back when that fails.
function liveAnswer(id, what, answer) {
  var was = live.busy[id];
  live.busy[id] = what; liveSay(id, '');
  api('POST', '/api/mitm/live/' + id + (what === 'answer' ? '/answer' : '/go'), answer).catch(function (e) { if (live.busy[id] === what) live.busy[id] = was; liveSay(id, e.message, true); });
}
function liveBodyNote(state, format) {
  return { cut: tx`Only the start of the body was kept. What you send is what is written here.`,
    missing: tx`The body is not text, or was not kept. What you send is what is written here.`,
    other: tx`The body is not plain text, so some of it may not be as it was.`,
    fixed: tx`The body goes as it is. It cannot be changed because it is long, compressed or not plain text.` }[state] ||
    (!state && format === 'protobuf' ? tx`This is Protobuf, written with the numbers of its fields. Snake turns it back into bytes.` : '');
}
// The box for a body, in the colours of the type that the headers say.
function liveBodyBox(d, headers, height) {
  var box = codeBox(d.body || '', { api: api, label: tx`Body`, height: height, type: function () { return typeOf(headers.value.split('\n'), d.body_format); } });
  headers.addEventListener('input', box.recolour);
  return box;
}
// Shows a request to be changed and sent: a paused one (held), or a copy of
// one that went before.
function liveEdit(id, held) {
  liveSay(id, '');
  api('GET', '/api/mitm/live/' + id + '/request').then(function (d) {
    var wide = 'tw:w-full tw:font-mono';
    var method = textInput({ value: d.method, 'aria-label': tx`Method`, class: wide });
    var url = textInput({ value: d.url, 'aria-label': tx`Address`, class: wide });
    var headers = textArea({ rows: 6, 'aria-label': tx`Headers`, class: wide, spellcheck: 'false' }, (d.headers || []).join('\n'));
    var body = liveBodyBox(d, headers, 130);
    var fixed = d.body_state === 'fixed', note = liveBodyNote(d.body_state, d.body_format);
    var wrong = el('div', { class: 'small tw:text-warn', role: 'alert' });
    var kids = [wrong,
      el('label', { class: 'small tw:block tw:mt-1.5' }, tx`Method`, method), el('label', { class: 'small tw:block tw:mt-1.5' }, tx`Address`, url),
      el('label', { class: 'small tw:block tw:mt-1.5' }, tx`Headers`, headers),
      el('div', { class: 'small muted' }, tx`One per line, as Name: value. Snake adds the site and the length of the body.`),
      fixed ? null : el('div', { class: 'small tw:block tw:mt-1.5' }, tx`Body`, body.el),
      note ? el('div', { class: 'small muted' }, note) : null];
    var text = held ? tx`Change the request\n\nA paused request can only go to the site it was made for.`
      : tx`Send again\n\nThe router sends it to the same site, the way the device's own requests go now, by your policies. Content rules do not change it.`;
    (function ask() {
      formBox(text, kids, { ok: tx`Send` }).then(function (ok) {
        if (!ok) return;
        var out = { method: method.value.trim(), url: url.value.trim(), headers: headers.value.split('\n').filter(function (l) { return l.trim(); }),
          body: body.get(), body_state: d.body_state, body_format: d.body_format, from: d.from };
        api('POST', held ? '/api/mitm/live/' + id + '/go' : '/api/mitm/send', held ? { draft: out } : out).then(function () {
          if (held) { live.busy[id] = 'request'; liveSay(id, ''); }
          else liveSay(id, tx`It was sent. The answer is at the top of the list.`);
        }, function (e) { wrong.textContent = e.message; ask(); }); // with what was typed
      });
    })();
  }).catch(function (e) { liveSay(id, e.message, true); });
}
// Shows an answer that waits, to be changed and passed on.
function liveEditAnswer(id) {
  liveSay(id, '');
  api('GET', '/api/mitm/live/' + id + '/answer').then(function (d) {
    var wide = 'tw:w-full tw:font-mono', label = 'small tw:block tw:mt-1.5';
    var status = textInput({ value: String(d.status), inputmode: 'numeric', 'aria-label': tx`Status`, class: wide });
    var headers = textArea({ rows: 6, 'aria-label': tx`Headers`, class: wide, spellcheck: 'false' }, (d.headers || []).join('\n'));
    var body = liveBodyBox(d, headers, 170);
    var fixed = d.body_state === 'fixed', note = fixed ? '' : liveBodyNote(d.body_state, d.body_format), wrong = el('div', { class: 'small tw:text-warn', role: 'alert' });
    var kids = [wrong, el('label', { class: label }, tx`Status`, status), el('label', { class: label }, tx`Headers`, headers),
      el('div', { class: 'small muted' }, tx`One per line, as Name: value. Snake adds the length of the body.`),
      fixed ? el('div', { class: 'small muted' }, tx`The body goes as it is. It cannot be changed because it is long, still on its way or not plain text. Such an answer waits for 2 minutes at most.`)
        : el('div', { class: label }, tx`Body`, body.el),
      note ? el('div', { class: 'small muted' }, note) : null];
    (function ask() {
      formBox(tx`Change the answer\n\nThe app gets what is written here, not what the site sent.`, kids, { ok: tx`Pass on` }).then(function (ok) {
        if (!ok) return;
        var code = status.value.trim();
        if (!/^\d{1,3}$/.test(code)) { wrong.textContent = tx`The status has to be a number, such as 200.`; ask(); return; }
        api('POST', '/api/mitm/live/' + id + '/answer', { answer: { status: Number(code), headers: headers.value.split('\n').filter(function (l) { return l.trim(); }),
          body: body.get(), body_state: d.body_state, body_format: d.body_format } })
          .then(function () { live.busy[id] = 'answer'; liveSay(id, ''); }, function (e) { wrong.textContent = e.message; ask(); }); // with what was typed
      });
    })();
  }).catch(function (e) { liveSay(id, e.message, true); });
}
// A rule made from a request goes into a list of sites, saved or not as the
// rest of the settings.
function liveRule(id) {
  liveSay(id, '');
  if (!live.byID[id]) return;
  askRule(api, live.byID[id], listsOfSites()).then(function (r) {
    if (!r) return;
    var m = state.cfg.mitm, p = policyByID(r.id);
    if (r.id && !p) { liveSay(id, tx`This policy is no longer there.`, true); return; }
    var hiss = p && listsOfSites().some(function (l) { return l.id === p.id && l.hiss; });
    // The settings can be others when the daemon has answered: a rule in version 2 is
    // the same for all lists, so it goes into what there is then.
    return Promise.resolve(hiss ? hissOf(api, r.line) : r.line).then(function (rule) {
      var put = function (lines) { return hiss ? addedTo(rule, lines).lines : adding(rule, lines); };
      m = state.cfg.mitm; p = policyByID(r.id);
      if (r.id && !p) { liveSay(id, tx`This policy is no longer there.`, true); return; }
      var ed = p && state.edit && state.edit.p.id === p.id ? state.edit : null, one = false;
      if (ed) {
        var text = ed.rules != null ? ed.rules : policyRulesText(ed.p);
        if (isNewer(text) && !ed.p.mitm.length) ed.rules = put(text.split('\n')).join('\n') + '\n';
        else { ed.p.mitm = put(ed.p.mitm); ed.sites = null; }
      }
      if (p && isNewer(p.domains) && !p.mitm.length) { p.domains = put(p.domains); one = true; }
      else if (p) p.mitm = put(p.mitm);
      else { m.site_rules = put(mitmList(m)); m.domains = []; own().mitm.quoted_sites = true; }
      markDirty();
      liveSay(id, one ? tx`The rule is in @place mitm in the rules of ${p.name}. It counts when you press "Save & apply".` : p ? tx`The rule is in the MITM list of ${p.name}. It counts when you press "Save & apply".` : tx`The rule is in the list for no policy. It counts when you press "Save & apply".`);
    });
  }).catch(function (e) { liveSay(id, e.message, true); });
}
function liveCurl(id) {
  var cmd = /win/i.test(navigator.platform || '') ? '?shell=cmd' : '';
  api('GET', '/api/mitm/live/' + id + '/curl' + cmd).then(function (r) {
    var fine = r.loses ? tx`Copied, but the command does not hold all of the request. It can hold passwords and what keeps you logged in.`
      : tx`Copied. The command can hold passwords and what keeps you logged in.`;
    var byHand = function () {
      var t = textArea({ rows: 8, readonly: 'readonly', 'aria-label': tx`Copy as cURL`, class: 'tw:w-full tw:font-mono' }, r.text);
      t.addEventListener('focus', function () { t.select(); });
      formBox(tx`Copy as cURL\n\nThis browser cannot copy here: select the text and copy it by hand. The command can hold passwords and what keeps you logged in.`, [t], { ok: tx`Close` });
    };
    // Browsers copy for a page only over HTTPS.
    if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(r.text).then(function () { liveSay(id, fine); }, byHand);
    else byHand();
  }).catch(function (e) { liveSay(id, e.message, true); });
}
// id: one request (without: all).
function liveHAR(id) {
  var logins = checkbox({ checked: false });
  formBox(tx`Save as a HAR file?\n\nBrowsers and other tools can open the file. Without logins, Snake leaves out cookies, login headers and what looks like a login in addresses. Bodies stay as they are, and can hold passwords.`,
    [el('label', { class: 'chk' }, logins, ' ', tx`With cookies and logins`)], { ok: tx`Save` }).then(function (ok) {
    if (!ok) return;
    var q = [id ? 'id=' + id : '', logins.checked ? 'logins=1' : ''].filter(Boolean).join('&');
    api('GET', '/api/mitm/har' + (q ? '?' + q : '')).then(function (har) { download('Snake.har', JSON.stringify(har, null, 1)); })
      .catch(function (e) { toast(e.message); });
  });
}
// Pausing: what these sites are asked, their answers or both (what: '',
// 'answers', 'both') wait until the person lets them go.
function liveHold(sites, what) {
  var was = live.hold, wasWhat = live.what;
  live.hold = sites; live.what = what; liveDraw();
  api('PUT', '/api/mitm/live/hold', { sites: sites, what: what }).then(function (r) { live.hold = r.hold || []; live.what = r.hold_what || ''; liveDraw(); })
    .catch(function (e) { live.hold = was; live.what = wasWhat; liveDraw(); toast(e.message); });
}
// What waits, or what would, in words.
function livePaused(asked, answers) {
  if (asked + answers === 0) {
    var all = live.hold.length === 1 && live.hold[0] === '*', sites = live.hold.join(', ');
    if (live.what === 'answers') return all ? tx`Answers of all sites are paused.` : tx`Answers of ${sites} are paused.`;
    if (live.what === 'both') return all ? tx`Requests to all sites and their answers are paused.` : tx`Requests to ${sites} and their answers are paused.`;
    return all ? tx`Requests to all sites are paused.` : tx`Requests to ${sites} are paused.`;
  }
  if (!answers) return asked === 1 ? tx`1 request waits for you.` : tx`${asked} requests wait for you.`;
  if (!asked) return answers === 1 ? tx`1 answer waits for you.` : tx`${answers} answers wait for you.`;
  return tx`${asked + answers} requests and answers wait for you.`;
}
function livePause() {
  var box = live.pause;
  if (!box) return;
  var n = live.events.filter(liveWaits).length, answers = live.events.filter(function (e) { return liveWaits(e) === 'answer'; }).length, on = live.hold.length > 0, can = live.on && live.content;
  live.har.disabled = !live.content || !live.events.length;
  var key = JSON.stringify([can, live.hold, live.what, n, answers]);
  if (box.dataset.key === key) return;
  box.dataset.key = key;
  box.textContent = '';
  if (!can) { box.appendChild(el('div', { class: 'small muted' }, tx`While you watch with "Show content" on, you can pause requests and answers to change them, and send, copy and save requests.`)); return; }
  if (on) {
    box.appendChild(el('div', { class: 'row' },
      el('span', { class: n ? 'tw:text-warn' : '', role: 'status' }, livePaused(n - answers, answers)),
      btn(tx`Stop pausing`, function () { liveHold([], ''); }, 'btn-sm')));
    box.appendChild(el('div', { class: 'small muted' }, tx`They go on by themselves after 5 minutes, or soon after you leave this page.`));
    return;
  }
  var go = function () { var list = lines(live.sites); if (list.length) liveHold(list, live.pauseWhat); };
  var sites = textInput({ value: live.sites, placeholder: tx`example.com, or * for all`, 'aria-label': tx`Sites to pause`, oninput: function (e) { live.sites = e.target.value; b.disabled = !lines(live.sites).length; } });
  sites.addEventListener('keydown', function (e) { if (e.key === 'Enter') { e.preventDefault(); go(); } });
  var what = select({ 'aria-label': tx`What to pause`, onchange: function (e) { live.pauseWhat = e.target.value; note.textContent = noteText(); } },
    [['', tx`Requests`], ['answers', tx`Answers`], ['both', tx`Requests and answers`]].map(function (o) { return el('option', { value: o[0], selected: live.pauseWhat === o[0] ? true : null }, o[1]); }));
  var noteText = function () {
    return live.pauseWhat === 'answers' ? tx`What these sites answer waits until you pass it on, change it or stop it. Answers that a helper device handles cannot be paused.`
      : live.pauseWhat === 'both' ? tx`New requests to these sites, and then their answers, wait until you let them go, change them or stop them. What a helper device handles cannot be paused.`
      : tx`New requests to these sites wait until you send, change or stop them. Requests that a helper device handles cannot be paused or sent again.`;
  };
  var note = el('div', { class: 'small muted' }, noteText());
  var b = btn(tx`Pause`, go, 'btn-sm');
  b.disabled = !lines(live.sites).length;
  box.appendChild(el('div', { class: 'row' }, sites, what, b));
  box.appendChild(note);
}
function liveButtons() {
  var b = document.getElementById('live-toggle');
  if (b) b.textContent = live.on ? tx`Stop watching` : tx`Watch`;
}
function viewLive(x) {
  var c = x.content || {};
  live.content = !!c.content || live.content;
  live.body = el('tbody', { id: 'live-rows' });
  live.rows = {}; // the table is a new one
  live.har = btn(tx`Save all as HAR`, function () { liveHAR(); }, 'btn-sm');
  live.pause = el('div', { class: 'tw:my-1.5', id: 'live-pause' });
  live.note = el('div', { class: 'small muted' });
  var box = el('div', { class: 'card tw:my-2', id: 'live' }, el('b', null, tx`Live viewer`),
    el('div', { class: 'small muted' }, tx`Requests the mitm experiment intercepts, as they happen, with the content rules that matched. While you watch, every intercepted connection is relayed as HTTP (HTTP/1.1 and HTTP/2), also for sites without rules. Nothing is written to disk; the last 200 requests are kept in memory.`),
    el('div', { class: 'kv tw:my-1.5' },
      el('span', null, tx`Matches since start`), el('span', null, tx`recorded ${c.recorded || 0}, blocked ${c.blocked || 0}, replaced ${c.replaced || 0}, routed ${c.routed || 0}`)),
    el('div', { class: 'row' },
      el('button', { type: 'button', class: 'btn btn-sm', id: 'live-toggle', onclick: function () { if (live.on) liveStop(); else liveStart(); liveButtons(); liveDraw(); } }, live.on ? tx`Stop watching` : tx`Watch`),
      searchInput({ placeholder: tx`Device`, 'aria-label': tx`Filter by device`, value: live.filter.device, oninput: function (e) { live.filter.device = e.target.value; liveDraw(); } }),
      searchInput({ placeholder: tx`Site`, 'aria-label': tx`Filter by site`, value: live.filter.site, oninput: function (e) { live.filter.site = e.target.value; liveDraw(); } }),
      el('label', { class: 'chk' }, checkbox({ checked: live.filter.matched, onchange: function (e) { live.filter.matched = e.target.checked; liveDraw(); } }), tx` Matches only`),
      el('label', { class: 'chk' }, checkbox({ id: 'live-content', checked: live.content, onchange: function (e) {
        var box = e.target, on = box.checked;
        function send() { api('POST', '/api/mitm/live/content', { on: on }).then(function () {
          live.content = on;
          if (!on) liveDropContent();
          liveDraw();
        }).catch(function (err) { toast(err.message); box.checked = !on; }); }
        if (!on) { send(); return; }
        confirmBox(tx`Keep headers and bodies of intercepted requests for the viewer?\n\nThey can hold passwords and messages. They stay in the router's memory only (first 64 KB of text and Protobuf bodies, last 200 requests, at most 4 MB in all) and are dropped when you untick this.`, { ok: tx`Show content` })
          .then(function (ok) { if (ok) send(); else box.checked = false; });
      } }), tx` Show content`),
      btn(tx`Clear`, function () { api('POST', '/api/mitm/live/clear').catch(function () {}); live.events = []; live.byID = {}; live.open = {}; live.said = {}; live.busy = {}; liveDraw(); }, 'btn-sm'),
      live.har),
    live.pause,
    live.note,
    el('div', { class: 'tw:overflow-x-auto' }, el('table', { class: 'tw:w-full live-table' },
      el('colgroup', null, ['78px', '118px', '22%', '', '84px', '136px', '18%'].map(function (w) { return el('col', w ? { style: 'width:' + w } : null); })),
      el('thead', null, el('tr', null, [tx`Time`, tx`Device`, tx`Site`, tx`Request`, tx`Status`, tx`Size`, tx`Matches`].map(function (h) { return el('th', { class: 'small tw:text-left' }, h); }))),
      live.body)));
  liveDraw(true); // the page is not there yet
  return box;
}

// ---------- learnings ----------
function loadLearnings() {
  return api('GET', '/api/learnings').then(function (r) { state.learn = r; if (state.tab === 'learn') render(); })
    .catch(function (e) { state.error = e.message; render(); });
}
function learnCall(method, path, body, msg) {
  return api(method, path, body).then(function (r) { state.learn = r; if (msg) toast(msg); render(); })
    .catch(function (e) { toast(e.message); });
}
function policyByID(id) { return (state.cfg.policies || []).filter(function (p) { return p.id === id; })[0]; }
function tracks(p) {
  return p && p.enabled && !forNobody(p) && p.leak.webrtc && (p.domains.length || p.lists.length || p.asns.length || p.cidrs.length);
}
function lastActivity(g) {
  var t = 0;
  g.servers.forEach(function (x) { [x.last_seen, x.last_active].forEach(function (v) { var n = v ? new Date(v).getTime() : 0; if (n > t) t = n; }); });
  return t ? new Date(t).toISOString() : '';
}
function viewLearnings(b) {
  state.learnView = state.learnView || 'groups';
  b.appendChild(el('div', { class: 'row tw:mb-2.5' },
    [['groups', tx`STUN/TURN server groups`], ['addrs', tx`Policy addresses (DNS, WebRTC peers)`]].map(function (v) {
      return btn(v[1], function () { state.learnView = v[0]; render(); }, state.learnView === v[0] ? 'pri' : '');
    })));
  if (state.learnView === 'addrs') return viewLearnedAddrs(b);
  viewLearnGroups(b);
}
function viewLearnedAddrs(b) {
  var pols = (state.cfg.policies || []).filter(function (p) { return p.enabled; });
  var la = state.la = state.la || { policy: pols.length ? pols[0].id : 0, kind: 'dns', q: '' };
  b.appendChild(el('p', { class: 'small muted' },
    tx`Addresses each policy has learned: answers to its domain rules (from the DNS inspector, or dnsmasq when the inspector is off), and its device sessions (session: rules and WebRTC peers: each routed for one device only, until the session TTL after its last connection). Removing an address only lasts until the policy learns it again: the next DNS answer or ICE check adds it back. To stop routing a domain, change the rule.`));
  var polSel = select({ 'aria-label': tx`Policy`, onchange: function (e) { la.policy = +e.target.value; la.data = null; loadLA(); } },
    pols.map(function (p) { return el('option', { value: p.id, selected: p.id === la.policy ? 'selected' : null }, p.name); }));
  var kindSel = select({ 'aria-label': tx`What was learned`, onchange: function (e) { la.kind = e.target.value; la.data = null; loadLA(); } },
    el('option', { value: 'dns', selected: la.kind === 'dns' ? 'selected' : null }, tx`DNS answers`),
    el('option', { value: 'drop', selected: la.kind === 'drop' ? 'selected' : null }, tx`Blocked (drop: rules)`),
    el('option', { value: 'hold', selected: la.kind === 'hold' ? 'selected' : null }, tx`Blocked, pretending to connect (drop: rules)`),
    el('option', { value: 'session', selected: la.kind === 'session' ? 'selected' : null }, tx`Sessions (session: rules)`),
    el('option', { value: 'peer', selected: la.kind === 'peer' ? 'selected' : null }, tx`WebRTC peers (sessions)`));
  var qIn = textInput({ placeholder: tx`filter: address, name, rule, device`, size: 30, value: la.q,
    onkeydown: function (e) { if (e.key === 'Enter') { la.q = qIn.value; loadLA(); } } });
  b.appendChild(el('div', { class: 'row tw:mb-2' }, polSel, kindSel, qIn,
    btn(tx`Search`, function () { la.q = qIn.value; loadLA(); }), btn(tx`Refresh`, loadLA)));
  var out = el('div');
  b.appendChild(out);
  if (!pols.length) { out.appendChild(el('p', { class: 'muted' }, tx`No enabled policies.`)); return; }
  function forget(body, msg) {
    body.kind = la.kind;
    api('POST', '/api/learned/' + la.policy + '/forget', body).then(function (r) { toast((msg || tx`Removed`) + ': ' + r.removed); loadLA(); }).catch(function (e) { toast(e.message); });
  }
  function loadLA() {
    api('GET', '/api/learned/' + la.policy + '?kind=' + la.kind + '&limit=1000&q=' + encodeURIComponent(la.q || ''))
      .then(function (v) { la.data = v; if (state.tab === 'learn' && state.learnView === 'addrs') render(); })
      .catch(function (e) { toast(e.message); });
  }
  var v = la.data;
  if (!v || v.policy_id !== la.policy || v.kind !== la.kind) { out.appendChild(el('p', { class: 'muted' }, tx`Loading...`)); if (!la.loading) { la.loading = true; setTimeout(function () { la.loading = false; loadLA(); }, 0); } return; }
  var info = tx`${v.total} in the kernel set${v.matching !== v.total ? tx` · ${v.matching} match the filter` : ''}`;
  var dnsKind = v.kind === 'dns' || v.kind === 'drop' || v.kind === 'hold';
  var kind = { dns: 'DNS', session: tx`session`, peer: tx`peer` }[v.kind] || v.kind;
  if (dnsKind) {
    if (v.unknown) info += tx` · ${v.unknown} without DNS details (added by dnsmasq, or before details were recorded)`;
    if (!v.inspector) info += tx` · DNS inspector off: new answers are added by dnsmasq without details`;
  }
  out.appendChild(el('div', { class: 'row tw:mb-2' }, el('span', { class: 'small muted' }, info),
    v.total ? btn(tx`Remove all`, function () { ask(v.kind === 'drop' ? tx`Remove all ${v.total} learned blocked addresses of ${v.policy}?` : tx`Remove all ${v.total} learned ${kind} addresses of ${v.policy}?`, function () { forget({ all: true }, tx`Removed`); }, { ok: tx`Remove`, danger: true }); }, 'danger') : null));
  if (dnsKind && (v.rules || []).length) {
    out.appendChild(el('details', { class: 'card', open: la.rulesOpen ? true : null, ontoggle: function (e) { la.rulesOpen = e.target.open; } },
      el('summary', { class: 'tw:cursor-pointer' }, el('b', null, tx`By rule`), el('span', { class: 'small muted' }, ' (' + v.rules.length + ')')),
      el('table', null, el('tr', null, [tx`Rule`, tx`From`, tx`Addresses`, unseen(tx`Actions`)].map(function (h) { return el('th', null, h); })),
        v.rules.map(function (r) {
          return el('tr', null,
            el('td', { class: 'mono' }, r.rule || el('span', { class: 'muted' }, tx`(no details)`)),
            el('td', { class: 'small' }, r.source || ''),
            el('td', null, r.count),
            el('td', null, btn(tx`Remove these`, function () { ask(r.rule ? tx`Remove the ${r.count} addresses learned by ${r.rule}?` : tx`Remove the ${r.count} addresses learned by unknown rules?`, function () { forget({ rule: r.rule }, tx`Removed`); }, { ok: tx`Remove`, danger: true }); }, 'danger')));
        }))));
  }
  if (!v.addrs.length) { out.appendChild(el('p', { class: 'muted' }, v.total ? tx`Nothing matches the filter.` : tx`Nothing learned yet.`)); return; }
  var head = dnsKind ? [tx`Address`, tx`Name`, tx`Rule`, tx`Device`, tx`Last answer`, tx`Expires`, ''] : [tx`Address`, tx`Expires`, ''];
  out.appendChild(el('div', { class: 'scroll' }, el('table', null,
    el('tr', null, head.map(function (h) { return el('th', null, h); })),
    v.addrs.map(function (a) {
      var exp = a.expires ? fmtDur(a.expires) : tx`never##expires`;
      var rm = btn(tx`Remove`, function () { forget({ addrs: [a.addr] }, tx`Removed`); }, 'danger');
      if (!dnsKind) return el('tr', null, el('td', { class: 'mono' }, a.addr), el('td', { class: 'small' }, exp), el('td', null, rm));
      return el('tr', null,
        el('td', { class: 'mono' }, a.addr),
        el('td', { class: 'small' }, a.name || el('span', { class: 'muted' }, tx`unknown`), a.matched ? el('div', { class: 'muted' }, tx`via ${a.matched}`) : null),
        el('td', { class: 'small' }, el('span', { class: 'mono' }, a.rule || ''), a.source ? el('div', { class: 'muted' }, a.source) : null),
        el('td', { class: 'small' }, a.device || '', el('div', { class: 'muted mono' }, a.client || '')),
        el('td', { class: 'small' }, a.last_seen ? ago(a.last_seen) : '', a.hits ? el('div', { class: 'muted' }, tx`${a.hits} answers`) : null),
        el('td', { class: 'small' }, exp),
        el('td', null, rm));
    }))));
  if (v.addrs.length < v.matching) out.appendChild(el('p', { class: 'small muted' }, tx`Showing ${v.addrs.length} of ${v.matching}. Use the filter to narrow it down.`));
}
function viewLearnGroups(b) {
  var L = state.learn;
  state.learnOpen = state.learnOpen || {};
  b.appendChild(el('p', { class: 'small muted' },
    tx`When a device inside a policy session sends a STUN/TURN server request, the server is learned into a group. Servers a device discovers during one session window share a group. A group routes its servers through the policy you choose, for that policy's devices, even before a session starts. Each server expires once it has had no connection for the group's TTL; pinned groups and servers you add by hand never expire.`));
  var filter = searchInput({ placeholder: tx`filter: name, address, device, policy`, size: 34, 'aria-label': tx`Filter groups`, value: state.learnFilter || '',
    oninput: function (e) { state.learnFilter = e.target.value; drawList(); } });
  b.appendChild(el('div', { class: 'row tw:mb-2.5' },
    btn(tx`+ New group`, function () {
      promptBox(tx`Name of the new learning group`, { ok: tx`Create group` }).then(function (name) {
        if (name && name.trim()) learnCall('POST', '/api/learnings', { name: name.trim(), route_via: 0 }, tx`Group created`);
      });
    }, 'pri'),
    btn(tx`Refresh`, loadLearnings), filter,
    L ? el('span', { class: 'small muted' }, tx`${L.groups.length} groups · default TTL ${fmtDur(L.default_ttl)} (set under Settings)`) : null));
  var list = el('div');
  b.appendChild(list);
  function drawList() {
    list.innerHTML = '';
    if (!L) { list.appendChild(el('p', { class: 'muted' }, tx`Loading...`)); return; }
    var q = (state.learnFilter || '').toLowerCase().trim();
    var gs = L.groups.filter(function (g) { return !q || JSON.stringify([g.name, g.notes, g.servers, g.origins, (policyByID(g.route_via) || {}).name]).toLowerCase().indexOf(q) >= 0; });
    if (!L.groups.length) list.appendChild(el('p', { class: 'muted' }, tx`Nothing learned yet. Groups appear when a device in a policy session (WebRTC tracking on) contacts a STUN/TURN server.`));
    else if (!gs.length) list.appendChild(el('p', { class: 'muted' }, tx`No group matches the filter.`));
    gs.forEach(function (g) { list.appendChild(groupCard(g)); });
  }
  drawList();
}
function groupCard(g) {
  var path = '/api/learnings/' + g.id;
  var others = state.learn.groups.filter(function (x) { return x.id !== g.id; });
  var pol = policyByID(g.route_via);
  var routeSel = select({ 'aria-label': tx`Route via`, onchange: function (e) { learnCall('PUT', path, { route_via: +e.target.value }, tx`Route updated`); } },
    el('option', { value: 0 }, tx`Off (WAN)`),
    (state.cfg.policies || []).map(function (p) {
      return el('option', { value: p.id, selected: p.id === g.route_via ? 'selected' : null }, p.name + (tracks(p) ? '' : tx` (WebRTC tracking off: inactive)`));
    }));
  routeSel.value = String(g.route_via);
  var routeNote = !g.enabled ? badge(tx`disabled: WAN`, 'bad') : g.route_via === 0 ? badge('WAN', 'bad') :
    !pol ? badge(tx`policy deleted: follows sessions`, 'warn') : !tracks(pol) ? badge(tx`inactive: follows sessions`, 'warn') : badge(tx`via ${pol.name}`, 'ok');
  var nameIn = textInput({ value: g.name, 'aria-label': tx`Group name`, size: 30, onchange: function (e) { learnCall('PUT', path, { name: e.target.value }, tx`Renamed`); } });
  var ttlIn = numberInput({ min: 0, value: g.ttl || '', placeholder: tx`default ${fmtDur(state.learn.default_ttl)}`, 'aria-label': tx`Idle TTL in seconds`, class: 'tw:w-[170px]',
    onchange: function (e) { learnCall('PUT', path, { ttl: +e.target.value || 0 }, tx`TTL updated`); } });
  var open = !!state.learnOpen[g.id];
  var body = el('div', { class: open ? '' : 'tw:hidden' });
  var la = lastActivity(g);
  var head = el('div', { class: 'row tw:justify-between' },
    el('span', { class: 'row' },
      toggle({ checked: g.enabled, 'aria-label': tx`Group ${g.name} enabled`, title: tx`Enabled`, onchange: function (e) { learnCall('PUT', path, { enabled: e.target.checked }); } }),
      nameIn, routeNote, g.pinned ? badge(tx`pinned`, 'info') : null,
      el('span', { class: 'small muted' }, g.servers.length === 1 ? tx`#${g.id} · 1 server · active ${ago(la)}` : tx`#${g.id} · ${g.servers.length} servers · active ${ago(la)}`)),
    btn(open ? tx`Hide` : tx`Details`, function () { state.learnOpen[g.id] = !open; render(); }));

  body.appendChild(el('div', { class: 'row tw:my-2' },
    el('span', { class: 'small muted' }, tx`Route via`), routeSel,
    el('label', { class: 'row small' }, checkbox({ checked: g.pinned, onchange: function (e) { learnCall('PUT', path, { pinned: e.target.checked }, e.target.checked ? tx`Pinned: never expires` : tx`Unpinned`); } }), tx`Pin (never expire)`),
    el('span', { class: 'small muted' }, tx`Idle TTL (s)`), ttlIn));
  body.appendChild(textArea({ placeholder: tx`notes`, 'aria-label': tx`notes`, class: 'tw:min-h-[40px]', onchange: function (e) { learnCall('PUT', path, { notes: e.target.value }, tx`Notes saved`); } }, g.notes || ''));

  // servers
  var addIn = ipInput({ placeholder: tx`add address(es), comma separated`, size: 34, 'aria-label': tx`Addresses to add` }, { list: true });
  body.appendChild(el('h3', null, tx`Servers`));
  body.appendChild(el('div', { class: 'scroll' }, el('table', null,
    el('tr', null, [tx`Address`, tx`First seen`, tx`Last request`, tx`Last connection`, tx`Expires`, unseen(tx`Actions`)].map(function (h) { return el('th', null, h); })),
    g.servers.map(function (x) {
      var mv = select({ 'aria-label': tx`Move ${x.addr} to a group`, onchange: function (e) { if (e.target.value) learnCall('POST', path + '/move', { servers: [x.addr], to: +e.target.value }, tx`Moved ${x.addr}`); } },
        el('option', { value: '' }, tx`Move to...`), others.map(function (o) { return el('option', { value: o.id }, '#' + o.id + ' ' + o.name); }));
      return el('tr', null,
        el('td', { class: 'mono' }, x.addr, x.manual ? el('div', null, badge(tx`added by hand`, 'info')) : null),
        el('td', { class: 'small' }, ago(x.first_seen)),
        el('td', { class: 'small' }, ago(x.last_seen)),
        el('td', { class: 'small' }, x.last_active && x.last_active.indexOf('0001-') !== 0 ? ago(x.last_active) : tx`none seen`),
        el('td', { class: 'small' }, x.expires_at ? until(x.expires_at) : (g.pinned ? tx`pinned` : tx`never##expires`)),
        el('td', { class: 'row' }, others.length ? mv : null,
          btn(tx`Remove`, function () { learnCall('POST', path + '/servers', { remove: [x.addr] }, tx`Removed ${x.addr}`); }, 'danger')));
    }))));
  body.appendChild(el('div', { class: 'row tw:my-1.5' }, addIn,
    btn(tx`Add`, function () { var a = lines(addIn.value); if (a.length) learnCall('POST', path + '/servers', { add: a }, tx`Added`); })));

  // provenance
  body.appendChild(el('h3', null, tx`Discovered during`));
  if (!g.origins.length) body.appendChild(el('p', { class: 'small muted' }, tx`Created by hand or imported: no session information.`));
  else body.appendChild(el('div', { class: 'scroll' }, el('table', null,
    el('tr', null, [tx`When`, tx`Policy session`, tx`Tunnel`, tx`Device`, tx`Connected to`].map(function (h) { return el('th', null, h); })),
    g.origins.map(function (o) {
      return el('tr', null,
        el('td', { class: 'small' }, new Date(o.time).toLocaleString()),
        el('td', null, o.policy, o.trigger ? el('div', { class: 'small muted' }, tx`STUN request seen here`) : null),
        el('td', null, o.tunnel || el('span', { class: 'muted' }, tx`none`)),
        el('td', null, o.device || '', el('div', { class: 'small mono muted' }, [o.client_ip, o.mac].filter(Boolean).join(' · '))),
        el('td', { class: 'small mono' }, (o.destinations || []).length ? o.destinations.map(function (d) { return el('div', null, d); }) : el('span', { class: 'muted' }, tx`no live connections found`)));
    }))));
  body.appendChild(el('div', { class: 'small muted tw:mt-1' }, tx`Created ${new Date(g.created).toLocaleString()}`));

  // group actions
  var mergeSel = select({ 'aria-label': tx`Merge into` }, el('option', { value: '' }, tx`Merge into...`), others.map(function (o) { return el('option', { value: o.id }, '#' + o.id + ' ' + o.name); }));
  body.appendChild(el('div', { class: 'row tw:mt-2' },
    others.length ? [mergeSel, btn(tx`Merge`, function () {
      var into = +mergeSel.value;
      if (into) ask(tx`Merge "${g.name}" into #${into}?\n\nIts servers and session history move there and this group is deleted.`, function () {
        state.learnOpen[into] = true;
        learnCall('POST', path + '/merge', { into: into }, tx`Merged`);
      }, { ok: tx`Merge`, danger: true });
    })] : null,
    btn(tx`Delete group`, function () { ask(tx`Delete group "${g.name}"?\n\nIts servers go back to WAN until learned again.`, function () { learnCall('DELETE', path, undefined, tx`Deleted`); }, { ok: tx`Delete`, danger: true }); }, 'danger')));
  return el('div', { class: 'card', 'data-group': g.id }, head, body);
}

// ---------- import ----------
function viewImport(b) {
  var dir = textInput({ 'aria-label': tx`Folder to import from`, value: '/jffs/configs/domain_vpn_routing', size: 40 });
  var out = el('div');
  function go(apply) {
    // Importing reloads the configuration, which would drop unsaved edits.
    if (apply && state.dirty) { toast(tx`Save or discard your unsaved changes before importing`); return; }
    out.textContent = tx`Reading...`;
    api('POST', '/api/import-dvr?dir=' + encodeURIComponent(dir.value) + (apply ? '&apply=1' : '')).then(function (r) {
      out.innerHTML = '';
      (r.warnings || []).forEach(function (w) { out.appendChild(el('div', { class: 'small tw:text-warn' }, w)); });
      out.appendChild(el('table', null, el('tr', null, el('th', null, tx`Policy`), el('th', null, tx`Tunnel`), el('th', null, tx`Domains`), el('th', null, 'ASNs')),
        (r.policies || []).map(function (p) { return el('tr', null, el('td', null, p.name), el('td', null, p.tunnels.join(',')), el('td', null, p.domains.length), el('td', null, p.asns.length)); })));
      if (apply) { toast(tx`Imported`); state.dirty = false; load(); }
      else if ((r.policies || []).length) out.appendChild(el('div', { class: 'tw:mt-2' }, btn(tx`Import these policies`, function () { go(true); }, 'pri'),
        el('span', { class: 'small muted' }, tx` Imported policies get full leak protection with kill switch off; review them afterwards.`)));
    }).catch(function (e) { out.textContent = e.message; });
  }
  b.appendChild(el('div', { class: 'card' }, el('b', null, tx`Import from Domain VPN Routing`),
    el('p', { class: 'small muted' }, tx`Reads domain_vpn_routing.conf, the per-policy domain lists and asn.conf. WAN policies are skipped. Uninstall domain_vpn_routing afterwards so both do not fight over the same traffic.`),
    el('div', { class: 'row' }, dir, btn(tx`Preview`, function () { go(false); })), out));
  if (state.dirty) b.appendChild(el('p', { class: 'small tw:text-warn' }, tx`Save or discard your unsaved changes before importing.`));
}

// ---------- boot ----------
function boot() {
  root = document.getElementById('snake');
  if (!root) return;
  root.lang = lang;
  if (CTX.mode === 'standalone') takeTokenFromURL();
  if (CTX.mode === 'standalone' && !CTX.token) {
    try { CTX.token = localStorage.getItem('snake_token') || ''; } catch (e) {}
    if (!CTX.token) askToken();
  }
  if (CTX.mode === 'asp' && !CTX.token) state.error = tx`snake_token missing from custom_settings: is the Snake daemon running? (snake start)`;
  installTooltips(root);
  takeNavFromURL();
  render();
  var updated = '';
  try { updated = sessionStorage.getItem('snake_updated') || ''; sessionStorage.removeItem('snake_updated'); } catch (e) {}
  load().then(function () {
    // This load followed an update the page watched.
    if (updated && state.status) toast(state.status.version === updated ? tx`Snake ${updated} is running` : tx`Snake ${state.status.version} is running (expected ${updated})`);
  });
  setInterval(function () { refreshStatus(true); }, 10000);
  window.addEventListener('beforeunload', function (e) { if (unsaved()) { e.preventDefault(); e.returnValue = ''; } });
}
if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot); else boot();
