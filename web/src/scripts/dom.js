// DOM helpers shared by the app (app.js) and its controls (controls.js).

/**
 * Creates an element. attrs: class, on<event> handlers, value / checked
 * (set as properties), anything else as an attribute (true = present,
 * null / false = left out). Further arguments are children: nodes, text,
 * or arrays of them.
 */
export function el(tag, attrs) {
  var e = document.createElement(tag);
  if (attrs) for (var k in attrs) {
    var v = attrs[k];
    if (v == null || v === false) continue;
    if (k === 'class') e.className = v;
    else if (k.slice(0, 2) === 'on') e.addEventListener(k.slice(2), v);
    else if (k === 'value') e.value = v;
    else if (k === 'checked') e.checked = !!v;
    else e.setAttribute(k, v === true ? '' : v);
  }
  for (var i = 2; i < arguments.length; i++) add(e, arguments[i]);
  return e;
}

export function add(e, c) {
  if (c == null || c === false) return;
  if (Array.isArray(c)) { c.forEach(function (x) { add(e, x); }); return; }
  e.appendChild(c.nodeType ? c : document.createTextNode(String(c)));
}

/** attrs with cls added to its class. */
export function withClass(attrs, cls) {
  var a = {};
  for (var k in attrs || {}) a[k] = attrs[k];
  a.class = cls + (a.class ? ' ' + a.class : '');
  return a;
}

/** Words for screen readers only, such as the head of a column of buttons. */
export function unseen(text) { return el('span', { class: 'tw:sr-only' }, text); }
