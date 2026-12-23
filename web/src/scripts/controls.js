/* snake's own form controls. Plain DOM, no library: the page is inlined
 * into the binary that ships to routers, and it also runs inside the
 * router's Addons page, so every control is drawn by src/styles/global.css
 * under #snake and never relies on how a browser or the router's page
 * draws a native one.
 *
 *   checkbox, toggle          a tick box, an on/off switch
 *   select                    a dropdown (listbox popup)
 *   slider                    a bounded number
 *   textInput, numberInput,   one field per kind of value; each returns
 *   passwordInput, ipInput,   its <input>, or a wrapper with the input in
 *   urlInput, hexInput,       .input when it has buttons of its own
 *   searchInput, textArea
 *   suggestions               a list of suggestions at the cursor of a textArea
 *   confirmBox, promptBox, formBox  modal dialogs (promises) for confirm/prompt
 *   installTooltips           one tooltip for every title in the page
 *
 * Controls keep the native element where one exists (input, textarea), so
 * forms, labels, screen readers and the tests see ordinary fields. */
import { el, add, withClass } from './dom.js';
import { tx } from './i18n.js';

var seq = 0;
function uid(p) { seq++; return 'snk-' + p + '-' + seq; }
// Where popups and dialogs go: the app's root, because the styles are
// scoped to it. They sit in a layer the app keeps when it redraws.
export function host(near) {
  var root = (near && near.closest && near.closest('#snake')) || document.getElementById('snake') || document.body;
  var layer = root.querySelector(':scope > .layer');
  if (!layer) { layer = el('div', { class: 'layer', 'data-keep': '' }); root.appendChild(layer); }
  return layer;
}
function fire(node, type) { node.dispatchEvent(new Event(type, { bubbles: true })); }
// Places a fixed popup under (or, without room, above) its anchor.
function place(pop, anchor, opt) {
  var r = anchor.getBoundingClientRect(), vw = document.documentElement.clientWidth, vh = window.innerHeight;
  if (opt && opt.matchWidth) pop.style.minWidth = Math.max(r.width, opt.min || 0) + 'px';
  pop.style.maxHeight = '';
  var h = pop.offsetHeight, w = pop.offsetWidth, gap = 3;
  var below = vh - r.bottom - gap - 6, above = r.top - gap - 6;
  var up = h > below && above > below;
  var room = Math.max(80, up ? above : below);
  if (h > room) { pop.style.maxHeight = room + 'px'; h = room; }
  pop.style.top = Math.round(up ? r.top - gap - h : r.bottom + gap) + 'px';
  var left = opt && opt.center ? r.left + r.width / 2 - w / 2 : r.left;
  pop.style.left = Math.round(Math.max(4, Math.min(left, vw - w - 4))) + 'px';
}

// ---------- tick box, switch ----------
/** A tick box: <input type=checkbox> drawn by the stylesheet. */
export function checkbox(attrs) { return el('input', withClass(Object.assign({ type: 'checkbox' }, attrs), 'cb')); }
/** An on/off switch for a setting that is either on or off. */
export function toggle(attrs) { return el('input', withClass(Object.assign({ type: 'checkbox', role: 'switch' }, attrs), 'sw')); }

// ---------- dropdown ----------
var openDD = null; // the dropdown whose list is showing
/**
 * A dropdown. Takes what a <select> takes: attributes (onchange, id,
 * aria-label, disabled, ...) and <option> / <optgroup> elements, which are
 * read and not shown. Returns a button with .value (get and set),
 * .addOption(value, label) and a 'change' event whose target is the
 * button, so handlers written for a <select> (e.target.value) work.
 *
 * A long list (SEARCH_FROM choices or more) opens with a search field
 * that narrows it as you type; search: true / false in attrs forces it.
 */
var SEARCH_FROM = 8;
export function select(attrs) {
  var items = []; // { value, label, disabled, group, node }
  var value = '', open = false, active = -1, pop = null, list = null, q = null, none = null, typed = '', typedAt = 0;
  var id = (attrs && attrs.id) || uid('dd');
  var text = el('span', { class: 'dd-val' });
  var a = withClass(attrs, 'dd');
  a.type = 'button'; a.id = id; a.role = 'combobox'; a['aria-haspopup'] = 'listbox'; a['aria-expanded'] = 'false';
  var wanted = a.value; delete a.value;
  var search = a.search; delete a.search;
  var iconOf = typeof a.icon === 'function' ? a.icon : null; delete a.icon;
  function iconFor(it) { return iconOf && it && it.icon ? iconOf(it.icon) : null; }
  var b = el('button', a, text, el('span', { class: 'dd-caret', 'aria-hidden': 'true' }));

  function read(node, group) {
    if (node == null || node === false) return;
    if (Array.isArray(node)) { node.forEach(function (n) { read(n, group); }); return; }
    if (node.tagName === 'OPTGROUP') { [].slice.call(node.children).forEach(function (n) { read(n, node.label); }); return; }
    if (node.tagName !== 'OPTION') return;
    // An option's value is its text when it has no value attribute.
    // data-icon: a key for attrs.icon(key), which returns a node to show before the label.
    items.push({ value: node.value, label: node.textContent, disabled: node.disabled, group: group || '', icon: node.getAttribute('data-icon') || '' });
    if (node.hasAttribute('selected')) value = node.value;
  }
  for (var i = 1; i < arguments.length; i++) read(arguments[i]);
  if (wanted != null) value = String(wanted);
  else if (!items.some(function (it) { return it.value === value; })) value = (items.filter(function (it) { return !it.disabled; })[0] || items[0] || { value: '' }).value;

  function index(v) { for (var i = 0; i < items.length; i++) if (items[i].value === v) return i; return -1; }
  function show() {
    var it = items[index(value)];
    text.textContent = it ? it.label : '';
    var ic = iconFor(it);
    if (ic) text.insertBefore(ic, text.firstChild);
    b.setAttribute('data-value', value);
  }
  function setActive(i) {
    if (!pop) return;
    if (active >= 0 && items[active].node) items[active].node.classList.remove('act');
    active = i;
    if (i < 0) { b.removeAttribute('aria-activedescendant'); if (q) q.removeAttribute('aria-activedescendant'); return; }
    var n = items[i].node;
    n.classList.add('act');
    b.setAttribute('aria-activedescendant', n.id);
    if (q) q.setAttribute('aria-activedescendant', n.id);
    if (n.scrollIntoView) n.scrollIntoView({ block: 'nearest' });
  }
  // The next choice that can be picked from i in direction d (no wrap).
  function step(i, d) {
    for (var j = i + d; j >= 0 && j < items.length; j += d) if (!items[j].disabled && !items[j].hidden) return j;
    return i;
  }
  function edge(d) { return step(d > 0 ? -1 : items.length, d); }
  function choose(i) {
    var it = items[i];
    if (!it || it.disabled) return;
    close();
    if (it.value === value) return;
    value = it.value; show();
    fire(b, 'input'); fire(b, 'change');
  }
  function outside(e) {
    if (!b.isConnected) { close(); return; }
    if (e.type === 'resize') { close(); return; }
    if (pop && (pop.contains(e.target) || (e.type === 'pointerdown' && b.contains(e.target)))) return;
    if (e.type === 'scroll') { fit(); return; }
    close();
  }
  function close() {
    if (!open) return;
    open = false; active = -1;
    if (openDD === b) openDD = null;
    // The focus was in the search field: it goes back to the button.
    var back = q && document.activeElement === q;
    var old = pop;
    pop = list = q = none = null;
    if (old) old.remove();
    if (back && b.isConnected) b.focus();
    items.forEach(function (it) { it.node = null; it.hidden = false; });
    b.setAttribute('aria-expanded', 'false');
    b.removeAttribute('aria-activedescendant'); b.removeAttribute('aria-controls');
    document.removeEventListener('pointerdown', outside, true);
    window.removeEventListener('scroll', outside, true);
    window.removeEventListener('resize', outside);
  }
  function fit() { if (pop) place(pop, b, { matchWidth: true, min: q ? 200 : 0 }); }
  // Narrows the list to the choices that hold every word typed.
  function filter() {
    var words = q.value.toLowerCase().split(/\s+/).filter(Boolean), shown = 0;
    items.forEach(function (it) {
      var hay = (it.label + ' ' + it.value + ' ' + it.group).toLowerCase();
      it.hidden = !words.every(function (w) { return hay.indexOf(w) >= 0; });
      it.node.hidden = it.hidden;
      if (!it.hidden) shown++;
    });
    [].forEach.call(list.querySelectorAll('[role=group]'), function (g) { g.hidden = !g.querySelector('.dd-opt:not([hidden])'); });
    none.hidden = shown > 0;
    var at = index(value);
    setActive(-1);
    setActive(!words.length && at >= 0 && !items[at].disabled ? at : edge(1) >= 0 && edge(1) < items.length ? edge(1) : -1);
    fit();
  }
  function doOpen() {
    if (open || b.disabled || !items.length) return;
    if (openDD) openDD.closeList();
    open = true; openDD = b;
    list = el('div', { class: 'dd-list', role: 'listbox', id: id + '-list', tabindex: '-1' });
    pop = el('div', { class: 'dd-pop' });
    if (search === true || (search !== false && items.length >= SEARCH_FROM)) {
      q = el('input', { type: 'text', class: 'in dd-q', placeholder: tx`Search`, 'aria-label': tx`Filter choices`, role: 'combobox', 'aria-expanded': 'true',
        'aria-controls': list.id, 'aria-autocomplete': 'list', autocomplete: 'off', spellcheck: 'false', autocapitalize: 'off', oninput: filter,
        onkeydown: function (e) { keys(e, true); },
        // Leaving for anything but the dropdown's own button closes the list.
        onblur: function (e) { if (e.relatedTarget !== b) close(); } });
      none = el('div', { class: 'dd-none', hidden: true }, tx`Nothing matches`);
      pop.appendChild(el('div', { class: 'dd-qbox' }, q));
    }
    pop.appendChild(list);
    if (none) pop.appendChild(none);
    var box = list, cur = '';
    items.forEach(function (it, i) {
      it.hidden = false;
      if (it.group !== cur) {
        cur = it.group; box = list;
        if (cur) { box = el('div', { role: 'group', 'aria-label': cur }, el('div', { class: 'dd-grp', 'aria-hidden': 'true' }, cur)); list.appendChild(box); }
      }
      it.node = el('div', { class: 'dd-opt' + (it.value === value ? ' sel' : ''), role: 'option', id: id + '-o' + i, 'data-value': it.value,
        'aria-selected': String(it.value === value), 'aria-disabled': it.disabled ? 'true' : null,
        onpointermove: function () { if (!it.disabled && active !== i) setActive(i); },
        onclick: function () { choose(i); b.focus(); } }, iconFor(it), it.label || '\u00a0');
      box.appendChild(it.node);
    });
    // The focus stays where it is (the button or the search field): a
    // press on the list must not take it.
    pop.addEventListener('pointerdown', function (e) { if (e.target !== q) e.preventDefault(); });
    // An open dialog covers everything outside itself, the layer too.
    (b.closest('dialog') || host(b)).appendChild(pop);
    fit();
    b.setAttribute('aria-expanded', 'true'); b.setAttribute('aria-controls', list.id);
    var at = index(value);
    setActive(at >= 0 && !items[at].disabled ? at : edge(1));
    document.addEventListener('pointerdown', outside, true);
    window.addEventListener('scroll', outside, true);
    window.addEventListener('resize', outside);
    if (q) q.focus();
  }
  // Typing letters goes to the next choice that starts with them.
  function type(ch) {
    var now = Date.now();
    typed = now - typedAt > 700 ? ch : typed + ch; typedAt = now;
    var from = open ? active : index(value), n = items.length, q = typed.toLowerCase();
    var same = q.split('').every(function (c) { return c === q[0]; });
    for (var k = 0; k < n; k++) {
      // A repeated letter cycles through the choices that start with it.
      var j = (from + k + (same || typed.length === 1 ? 1 : 0)) % n;
      if (j < 0) j += n;
      var it = items[j];
      if (it.disabled || it.label.toLowerCase().indexOf(same ? q[0] : q) !== 0) continue;
      if (open) setActive(j); else choose(j);
      return;
    }
  }
  b.addEventListener('click', function () { if (open) close(); else doOpen(); });
  b.addEventListener('blur', function (e) { if (pop && e.relatedTarget && pop.contains(e.relatedTarget)) return; close(); });
  b.addEventListener('keydown', function (e) { keys(e, false); });
  // inSearch: typed in the search field, where letters, Space, Home and
  // End belong to the text.
  function keys(e, inSearch) {
    var k = e.key;
    if (k === 'ArrowDown' || k === 'ArrowUp') {
      e.preventDefault();
      if (!open) { doOpen(); return; }
      setActive(active < 0 ? edge(k === 'ArrowDown' ? 1 : -1) : step(active, k === 'ArrowDown' ? 1 : -1));
    } else if (k === 'PageUp' || k === 'PageDown' || (!inSearch && (k === 'Home' || k === 'End'))) {
      if (!open) return;
      e.preventDefault();
      setActive(edge(k === 'Home' || k === 'PageUp' ? 1 : -1));
    } else if (k === 'Enter' || (k === ' ' && !inSearch)) {
      // Closed: the click that follows opens the list.
      if (!open) { if (k === 'Enter') { e.preventDefault(); doOpen(); } return; }
      e.preventDefault();
      if (active >= 0) choose(active); else if (!inSearch) close();
    } else if (k === 'Escape') {
      if (open) { e.preventDefault(); e.stopPropagation(); close(); }
    } else if (k === 'Tab') {
      if (open && active >= 0) choose(active);
    } else if (!inSearch && k.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey) {
      e.preventDefault();
      type(k);
    }
  }
  // Space is a key that types in the list and a key that clicks a button.
  b.addEventListener('keyup', function (e) { if (e.key === ' ' && open) e.preventDefault(); });

  Object.defineProperty(b, 'value', {
    get: function () { return value; },
    set: function (v) { v = String(v); if (index(v) < 0) return; value = v; show(); },
  });
  Object.defineProperty(b, 'choices', { get: function () { return items.map(function (it) { return { value: it.value, label: it.label, disabled: !!it.disabled, group: it.group }; }); } });
  b.addOption = function (v, label, o) {
    close();
    items.push({ value: String(v), label: label == null ? String(v) : String(label), disabled: !!(o && o.disabled), group: (o && o.group) || '' });
    if (items.length === 1) { value = items[0].value; }
    show();
  };
  b.closeList = close;
  show();
  return b;
}

// ---------- slider ----------
/**
 * A slider for a number between min and max: { min, max, step, value,
 * unit, 'aria-label', oninput, onchange }. Returns the wrapper; .value
 * reads and sets it. oninput fires while dragging, onchange when the
 * value settles, both with the slider as target.
 */
export function slider(attrs) {
  var o = attrs || {};
  var min = +o.min || 0, max = o.max == null ? 100 : +o.max, stepBy = +o.step || 1, unit = o.unit || '';
  var value = min, before = min, dragging = false;
  var fill = el('span', { class: 'sl-fill' }), thumb = el('span', { class: 'sl-thumb' });
  var track = el('span', { class: 'sl-track' }, fill, thumb);
  var out = el('span', { class: 'sl-out', 'aria-hidden': 'true' });
  var w = el('span', { class: 'sl' + (o.class ? ' ' + o.class : ''), id: o.id, role: 'slider', tabindex: o.disabled ? null : '0', 'aria-label': o['aria-label'], 'aria-labelledby': o['aria-labelledby'],
    'aria-valuemin': min, 'aria-valuemax': max, 'aria-orientation': 'horizontal', 'aria-disabled': o.disabled ? 'true' : null }, track, out);
  if (o.oninput) w.addEventListener('input', o.oninput);
  if (o.onchange) w.addEventListener('change', o.onchange);
  function snap(v) {
    v = Math.round((v - min) / stepBy) * stepBy + min;
    return Math.min(max, Math.max(min, +v.toFixed(6)));
  }
  function show() {
    var pct = max > min ? (value - min) / (max - min) * 100 : 0;
    fill.style.width = pct + '%'; thumb.style.left = pct + '%';
    out.textContent = value + unit;
    w.setAttribute('aria-valuenow', value);
    w.setAttribute('aria-valuetext', value + unit);
  }
  function set(v, settle) {
    v = snap(v);
    if (v !== value) { value = v; show(); fire(w, 'input'); }
    if (settle && value !== before) { before = value; fire(w, 'change'); }
  }
  function at(e) {
    var r = track.getBoundingClientRect();
    return min + (max - min) * Math.min(1, Math.max(0, (e.clientX - r.left) / (r.width || 1)));
  }
  track.addEventListener('pointerdown', function (e) {
    if (o.disabled || e.button > 0) return;
    e.preventDefault();
    dragging = true; w.focus();
    try { track.setPointerCapture(e.pointerId); } catch (err) {}
    set(at(e));
  });
  track.addEventListener('pointermove', function (e) { if (dragging) set(at(e)); });
  function end(e) { if (!dragging) return; dragging = false; set(e.type === 'pointerup' ? at(e) : value, true); }
  track.addEventListener('pointerup', end);
  track.addEventListener('pointercancel', end);
  w.addEventListener('keydown', function (e) {
    if (o.disabled) return;
    var big = Math.max(stepBy, Math.round((max - min) / 10 / stepBy) * stepBy);
    var d = { ArrowRight: stepBy, ArrowUp: stepBy, ArrowLeft: -stepBy, ArrowDown: -stepBy, PageUp: big, PageDown: -big }[e.key];
    if (d) set(value + d, true);
    else if (e.key === 'Home') set(min, true);
    else if (e.key === 'End') set(max, true);
    else return;
    e.preventDefault();
  });
  Object.defineProperty(w, 'value', { get: function () { return value; }, set: function (v) { value = before = snap(+v || 0); show(); } });
  w.value = o.value == null ? min : o.value;
  return w;
}

// ---------- fields ----------
/** A one-line text field. */
export function textInput(attrs) { return el('input', withClass(Object.assign({ type: 'text' }, attrs), 'in')); }
/** A multi-line text field; text is its content. */
export function textArea(attrs, text) { return el('textarea', withClass(attrs, 'in'), text == null ? '' : text); }

// ---------- suggestions while typing ----------
/**
 * A list of suggestions at the cursor of a textarea, which keeps the
 * focus. { label, rect(start), choose(item) }: rect gives the place of a
 * character of the text, choose is told the item that was picked.
 * Returns { show(items, start, pick), open(), narrow(), hide(), key(event) }:
 * items are { text, detail }; without pick none is picked yet, so that
 * Enter stays a new line. narrow() keeps what goes on from the word as it
 * is now, until newer items come: Enter must not pick for an older text.
 * key() goes first in the textarea's keydown handler and is true when the
 * list used the key.
 */
export function suggestions(ta, o) {
  var pop = null, nodes = [], items = [], active = -1, start = 0;
  var id = uid('sg');
  ta.setAttribute('aria-autocomplete', 'list');
  function setActive(i) {
    if (nodes[active]) { nodes[active].classList.remove('act'); nodes[active].setAttribute('aria-selected', 'false'); }
    active = i;
    nodes[i].classList.add('act'); nodes[i].setAttribute('aria-selected', 'true');
    ta.setAttribute('aria-activedescendant', nodes[i].id);
    nodes[i].scrollIntoView({ block: 'nearest' });
  }
  function hide() {
    if (!pop) return;
    pop.remove(); pop = null; nodes = []; items = []; active = -1;
    ta.removeAttribute('aria-activedescendant'); ta.removeAttribute('aria-controls');
    window.removeEventListener('scroll', moved, true);
    window.removeEventListener('resize', hide);
  }
  // The page or the text scrolls under the list.
  function moved(e) { if (pop && !pop.contains(e.target)) { if (ta.isConnected) fit(); else hide(); } }
  function fit() {
    var r = o.rect(start), box = ta.getBoundingClientRect();
    // The word is scrolled out of the box.
    if (!r || r.bottom <= box.top || r.top >= box.bottom || r.left < box.left - 1 || r.left > box.right + 8) { hide(); return; }
    place(pop, { getBoundingClientRect: function () { return r; } });
  }
  function choose(i) { var it = items[i]; hide(); if (it) o.choose(it); }
  function show(list, at, pick) {
    hide();
    if (!list.length || !ta.isConnected) return;
    items = list; start = at;
    var box = el('div', { class: 'dd-list', role: 'listbox', id: id, 'aria-label': o.label });
    nodes = items.map(function (it, i) {
      return el('div', { class: 'dd-opt sg-opt', role: 'option', id: id + '-' + i, 'aria-selected': 'false', 'data-value': it.text,
        onpointermove: function () { if (active !== i) setActive(i); }, onclick: function () { choose(i); } },
      el('span', { class: 'sg-text' }, it.text), it.detail ? el('span', { class: 'sg-detail' }, it.detail) : null);
    });
    box.appendChild(el('div', { class: 'sg-in' }, nodes));
    pop = el('div', { class: 'dd-pop sg-pop' }, box);
    // The focus stays in the text.
    pop.addEventListener('mousedown', function (e) { e.preventDefault(); });
    (ta.closest('dialog') || host(ta)).appendChild(pop);
    ta.setAttribute('aria-controls', id);
    window.addEventListener('scroll', moved, true);
    window.addEventListener('resize', hide);
    fit();
    if (pop && pick) setActive(0);
  }
  function narrow() {
    if (!pop) return;
    var word = ta.selectionStart < start ? null : ta.value.slice(start, ta.selectionStart).toLowerCase();
    show(word == null ? [] : items.filter(function (it) { var t = it.text.toLowerCase(); return t !== word && t.indexOf(word) === 0; }), start, !!word);
  }
  function key(e) {
    if (!pop || e.isComposing || e.keyCode === 229 || e.ctrlKey || e.metaKey || e.altKey) return false;
    if (ta.selectionStart !== ta.selectionEnd) { hide(); return false; }
    var n = items.length;
    if (e.key === 'ArrowDown') setActive((active + 1) % n);
    else if (e.key === 'ArrowUp') setActive(active > 0 ? active - 1 : n - 1);
    else if (!e.shiftKey && (e.key === 'Tab' || (e.key === 'Enter' && active >= 0))) choose(Math.max(active, 0));
    else if (e.key === 'Escape') { e.stopPropagation(); hide(); }
    else return false;
    e.preventDefault();
    return true;
  }
  ta.addEventListener('blur', hide);
  return { show: show, open: function () { return !!pop; }, narrow: narrow, hide: hide, key: key };
}

// A field that checks what is typed: check(value) returns '' or what is
// wrong. A wrong value is marked (aria-invalid, red edge, the reason as
// its tooltip) and still stored: the daemon decides when saving.
function checked(attrs, check) {
  var inp = textInput(Object.assign({ spellcheck: 'false', autocapitalize: 'off', autocomplete: 'off' }, attrs));
  var own = inp.getAttribute('title');
  function run() {
    var why = inp.value.trim() ? check(inp.value.trim()) : '';
    if (why) { inp.setAttribute('aria-invalid', 'true'); inp.setAttribute('data-tip', why); }
    else { inp.removeAttribute('aria-invalid'); if (own) inp.setAttribute('data-tip', own); else inp.removeAttribute('data-tip'); }
    inp.removeAttribute('title');
  }
  inp.addEventListener('input', run);
  inp.addEventListener('change', run);
  inp.check = run;
  run();
  return inp;
}
function isIPv4(s) {
  var m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
  return !!m && m.slice(1).every(function (x) { return +x <= 255; });
}
function isIPv6(s) {
  if (!/^[0-9a-fA-F:.]+$/.test(s) || s.indexOf(':') < 0 || s.indexOf(':::') >= 0) return false;
  var halves = s.split('::');
  if (halves.length > 2) return false;
  var n = 0, ok = true;
  halves.forEach(function (h, hi) {
    if (!h) return;
    var parts = h.split(':');
    parts.forEach(function (p, pi) {
      if (p.indexOf('.') >= 0) { if (hi !== halves.length - 1 || pi !== parts.length - 1 || !isIPv4(p)) ok = false; n += 2; }
      else { if (!/^[0-9a-fA-F]{1,4}$/.test(p)) ok = false; n++; }
    });
  });
  return ok && (halves.length === 2 ? n < 8 : n === 8);
}
/** '' when s is an address (or, with o.cidr, a range like 10.0.0.0/8); o.v4: IPv4 only. */
export function ipProblem(s, o) {
  o = o || {};
  var addr = s, bits = null, slash = s.indexOf('/');
  if (slash >= 0) {
    if (!o.cidr) return tx`An address without /prefix`;
    addr = s.slice(0, slash); bits = s.slice(slash + 1);
  }
  var v4 = isIPv4(addr), v6 = !o.v4 && isIPv6(addr);
  if (!v4 && !v6) return o.v4 ? tx`Not an IPv4 address (like 192.168.50.9)` : tx`Not an IP address`;
  if (bits !== null && (!/^\d{1,3}$/.test(bits) || +bits > (v4 ? 32 : 128))) return tx`The prefix must be 0-${v4 ? 32 : 128}`;
  return '';
}
/**
 * A field for an IP address. opt: { v4: IPv4 only, cidr: ranges allowed,
 * list: several, separated by commas or spaces }.
 */
export function ipInput(attrs, opt) {
  opt = opt || {};
  return checked(Object.assign({ inputmode: opt.v4 && !opt.cidr && !opt.list ? 'decimal' : null }, attrs), function (v) {
    var parts = opt.list ? v.split(/[\s,]+/).filter(Boolean) : [v];
    for (var i = 0; i < parts.length; i++) { var why = ipProblem(parts[i], opt); if (why) return opt.list ? parts[i] + ': ' + why.charAt(0).toLowerCase() + why.slice(1) : why; }
    return '';
  });
}
/** A field for an http(s) address. */
export function urlInput(attrs) {
  return checked(Object.assign({ inputmode: 'url' }, attrs), function (v) {
    var u;
    try { u = new URL(v); } catch (e) { return tx`Not an address (like https://example.com/path)`; }
    return u.protocol === 'http:' || u.protocol === 'https:' ? '' : tx`The address must start with http:// or https://`;
  });
}
/** A field for a hexadecimal number (0xff0000). */
export function hexInput(attrs) {
  return checked(attrs, function (v) { return /^(0x)?[0-9a-fA-F]{1,8}$/.test(v) ? '' : tx`A hexadecimal number, like 0xff0000`; });
}
/**
 * A number field with its own − and + buttons. Returns the wrapper;
 * .input is the <input type=number> (events come from it, so handlers
 * read e.target.value as before).
 */
export function numberInput(attrs) {
  var inp = el('input', withClass(Object.assign({ type: 'number', inputmode: 'numeric' }, attrs, { class: null }), 'in'));
  function bump(d) {
    return function () {
      if (inp.disabled || inp.readOnly) return;
      var was = inp.value;
      try { if (d > 0) inp.stepUp(); else inp.stepDown(); } catch (e) { inp.value = String((parseFloat(inp.value) || 0) + d); }
      if (inp.value !== was) { fire(inp, 'input'); fire(inp, 'change'); }
    };
  }
  var name = (attrs && attrs['aria-label']) || '';
  var w = el('span', { class: 'num' + (attrs && attrs.class ? ' ' + attrs.class : '') },
    el('button', { type: 'button', class: 'num-b', tabindex: '-1', 'aria-label': (tx`Decrease ${name}`).trim(), onclick: bump(-1) }, '−'),
    inp,
    el('button', { type: 'button', class: 'num-b', tabindex: '-1', 'aria-label': (tx`Increase ${name}`).trim(), onclick: bump(1) }, '+'));
  w.input = inp;
  return w;
}
/** A password field with a button that shows what was typed. Returns the wrapper; .input is the field. */
export function passwordInput(attrs) {
  var inp = el('input', withClass(Object.assign({ type: 'password', spellcheck: 'false', autocapitalize: 'off' }, attrs, { class: null }), 'in'));
  var eye = el('button', { type: 'button', class: 'pw-b', 'aria-pressed': 'false', 'aria-label': tx`Show password`, onclick: function () {
    var show = inp.type === 'password';
    inp.type = show ? 'text' : 'password';
    eye.textContent = show ? tx`Hide` : tx`Show`;
    eye.setAttribute('aria-pressed', String(show));
  } }, tx`Show`);
  var w = el('span', { class: 'pw' + (attrs && attrs.class ? ' ' + attrs.class : '') }, inp, eye);
  w.input = inp;
  return w;
}
/** A filter field with a clear button (Escape clears too). Returns the wrapper; .input is the field. */
export function searchInput(attrs) {
  var inp = el('input', withClass(Object.assign({ type: 'text', spellcheck: 'false', autocomplete: 'off' }, attrs, { class: null }), 'in'));
  function clear() { if (!inp.value) return; inp.value = ''; fire(inp, 'input'); fire(inp, 'change'); sync(); inp.focus(); }
  var x = el('button', { type: 'button', class: 'clear-x', 'aria-label': tx`Clear`, title: tx`Clear (Esc)`, onclick: clear }, '×');
  function sync() { x.style.display = inp.value ? '' : 'none'; }
  inp.addEventListener('input', sync);
  inp.addEventListener('keydown', function (e) { if (e.key === 'Escape' && inp.value) { e.preventDefault(); clear(); } });
  var w = el('span', { class: 'srch' + (attrs && attrs.class ? ' ' + attrs.class : '') }, inp, x);
  w.input = inp;
  sync();
  return w;
}

// ---------- dialogs ----------
var dialogs = 0;
// A modal dialog. build(box, done) fills it and returns the element to
// focus; done(result) closes it. Escape and a click outside give cancel.
function dialog(cancel, build) {
  return new Promise(function (resolve) {
    var titleId = uid('dlg');
    var box = el('div', { class: 'dlg-box' });
    var d = el('dialog', { class: 'dlg', 'aria-labelledby': titleId }, box);
    var settled = false, back = document.activeElement;
    function done(v) {
      if (settled) return;
      settled = true; dialogs--;
      try { d.close(); } catch (e) {}
      d.remove();
      if (back && back.isConnected && back.focus) back.focus();
      resolve(v);
    }
    var focus = build(box, done, titleId);
    d.addEventListener('cancel', function (e) { e.preventDefault(); done(cancel); });
    d.addEventListener('pointerdown', function (e) { if (e.target === d) done(cancel); });
    host().appendChild(d);
    dialogs++;
    if (d.showModal) d.showModal(); else d.setAttribute('open', '');
    if (focus) focus.focus();
  });
}
/** True while a dialog is open. */
export function dialogOpen() { return dialogs > 0; }
// The first paragraph of a message is its heading.
function message(box, text, titleId) {
  String(text).split(/\n\n+/).forEach(function (p, i) { box.appendChild(el(i ? 'p' : 'div', i ? { class: 'dlg-p' } : { class: 'dlg-h', id: titleId }, p)); });
}
/**
 * Asks a yes/no question. opt: { ok: the confirm button's text,
 * cancel, danger: the action destroys something }. Resolves to true or false.
 */
export function confirmBox(text, opt) {
  opt = opt || {};
  return dialog(false, function (box, done, titleId) {
    box.parentNode.setAttribute('role', 'alertdialog');
    message(box, text, titleId);
    var no = el('button', { type: 'button', class: 'btn', onclick: function () { done(false); } }, opt.cancel || tx`Cancel`);
    var yes = el('button', { type: 'button', class: 'btn ' + (opt.danger ? 'danger' : 'pri'), onclick: function () { done(true); } }, opt.ok || tx`OK`);
    box.appendChild(el('div', { class: 'dlg-btns' }, no, yes));
    // What cannot be undone must not happen by a stray Enter.
    return opt.danger ? no : yes;
  });
}
/**
 * Asks for a line of text. opt: { value, placeholder, ok, secret: typed
 * as a password }. Resolves to the text, or null when cancelled.
 */
export function promptBox(text, opt) {
  opt = opt || {};
  return dialog(null, function (box, done, titleId) {
    message(box, text, titleId);
    var a = { value: opt.value || '', placeholder: opt.placeholder, 'aria-labelledby': titleId, class: 'tw:w-full' };
    var field = opt.secret ? passwordInput(a) : textInput(a);
    var inp = field.input || field;
    // Enter must not submit a form the page is inside of (the router's).
    inp.addEventListener('keydown', function (e) { if (e.key === 'Enter') { e.preventDefault(); done(inp.value); } });
    box.appendChild(el('div', { class: 'dlg-field' }, field));
    box.appendChild(el('div', { class: 'dlg-btns' },
      el('button', { type: 'button', class: 'btn', onclick: function () { done(null); } }, opt.cancel || tx`Cancel`),
      el('button', { type: 'button', class: 'btn pri', onclick: function () { done(inp.value); } }, opt.ok || tx`OK`)));
    return inp;
  });
}
/**
 * Asks with fields of the caller's: kids are the elements shown under the
 * text. opt: confirmBox's. Resolves to true or false; the caller reads its
 * fields.
 */
export function formBox(text, kids, opt) {
  opt = opt || {};
  return dialog(false, function (box, done, titleId) {
    message(box, text, titleId);
    box.appendChild(el('div', { class: 'dlg-field' }, kids));
    var yes = el('button', { type: 'button', class: 'btn pri', onclick: function () { done(true); } }, opt.ok || tx`OK`);
    box.appendChild(el('div', { class: 'dlg-btns' },
      el('button', { type: 'button', class: 'btn', onclick: function () { done(false); } }, opt.cancel || tx`Cancel`), yes));
    return yes;
  });
}

// ---------- tooltips ----------
/**
 * Shows the app's own tooltip for every element under root that has a
 * title (or data-tip): on hover after a moment, on keyboard focus at
 * once. The title moves to data-tip so the browser's tooltip stays away;
 * a control named only by its title keeps the name as aria-label.
 */
export function installTooltips(root) {
  var tip = null, target = null, timer = 0;
  function hide() {
    clearTimeout(timer);
    if (tip) tip.remove();
    if (target) target.removeAttribute('aria-describedby');
    tip = target = null;
  }
  function adopt(n) {
    var t = n.getAttribute('title');
    if (!t) return;
    n.setAttribute('data-tip', t);
    n.removeAttribute('title');
    var named = n.getAttribute('aria-label') || n.getAttribute('aria-labelledby') || (n.labels && n.labels.length) || (!/^(INPUT|TEXTAREA)$/.test(n.tagName) && n.textContent.trim());
    if (!named) n.setAttribute('aria-label', t);
  }
  function find(n) {
    for (; n && n !== root && n.nodeType === 1; n = n.parentNode) {
      adopt(n);
      if (n.getAttribute('data-tip')) return n;
    }
    return null;
  }
  function show(n) {
    hide();
    var text = n.getAttribute('data-tip');
    if (!text || !n.isConnected) return;
    target = n;
    tip = el('div', { class: 'tip', role: 'tooltip', id: uid('tip') }, text);
    host(root).appendChild(tip);
    place(tip, n, { center: true });
    if (!n.getAttribute('aria-describedby') && n.getAttribute('aria-label') !== text) n.setAttribute('aria-describedby', tip.id);
  }
  root.addEventListener('pointerover', function (e) {
    if (e.pointerType === 'touch') return;
    var n = find(e.target);
    if (n === target) return;
    hide();
    if (n) timer = setTimeout(function () { show(n); }, 350);
  });
  root.addEventListener('pointerout', function (e) {
    if (target && e.relatedTarget && target.contains(e.relatedTarget)) return;
    hide();
  });
  root.addEventListener('focusin', function (e) {
    var n = find(e.target);
    var byKeys = false;
    try { byKeys = e.target.matches(':focus-visible'); } catch (err) {}
    if (n && byKeys) show(n); else hide();
  });
  root.addEventListener('focusout', hide);
  root.addEventListener('pointerdown', hide, true);
  document.addEventListener('keydown', function (e) { if (e.key === 'Escape') hide(); });
  // A scroll moves what a showing tooltip points at; one still to come is kept.
  window.addEventListener('scroll', function () { if (tip) hide(); }, true);
  // Names for screen readers do not wait for a hover.
  new MutationObserver(function () { [].forEach.call(root.querySelectorAll('[title]'), adopt); }).observe(root, { childList: true, subtree: true, attributes: true, attributeFilter: ['title'] });
  [].forEach.call(root.querySelectorAll('[title]'), adopt);
}
