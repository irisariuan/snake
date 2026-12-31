// The Extensions page: scripts of the owner's that rules ask (snake-core,
// shared/extension). The code is saved with the configuration; whether it may
// run is asked on this page, for each version of it.
import { isHiss } from './hiss.js';
import { el } from './dom.js';
import { tx, said } from './i18n.js';
import { textInput, textArea, numberInput, select, searchInput } from './controls.js';

const START = `// Rule: extension:NAME
function connection(c) {
  // c.names, c.address, c.port, c.device, c.hour, c.weekday
  return c.names.some(n => n.endsWith("example.com"));
}
`;
const START_MESSAGES = `// Interception rule: extension:example.com;run:NAME
function request(r) {
  // r.url, r.method, r.headers, r.body
  delete r.headers["x-tracking"];
}

function answer(a) {
  // a.url, a.status, a.headers, a.body (null: not text, or too long)
  if (a.body !== null) a.body = a.body.replace("old", "new");
}
`;
const START_SOCKET = `// Interception rule: extension[part=message]:example.com;run:NAME
function websocket(m) {
  // m.url, m.sent (true: by the app), m.text (null: not text, or too long)
  if (m.text !== null && !m.sent) m.text = m.text.replace("old", "new");
}
`;
const START_TIMER = `// Runs by itself: no rule is needed.
// @timer tidy every 10m
function timer(t) {
  // t.name, t.hour, t.minute, t.weekday
  log(t.name + " at " + t.hour + ":" + t.minute);
}
`;
const STARTS = [START, START_MESSAGES, START_SOCKET, START_TIMER];
const MOST = 256 << 10; // bytes of code

/** Names with the same key are the same extension. */
export function keyOf(name) { return name.toLowerCase(); }

/** What a text from a script or a site holds, with nothing hidden in it. */
export function shown(text) {
  return String(text).replace(/[^\S \n\t]|[\p{Cc}\p{Cf}\p{Co}\p{Cn}\p{Cs}\u2028\u2029\u034f\u115f\u1160\u3164\uffa0]/gu,
    (c) => (c === '\n' || c === '\t' ? c : '\\u{' + c.codePointAt(0).toString(16) + '}'));
}

/** The policies whose rules name an extension; '' is the list for connections that no policy takes. */
export function usersOf(cfg, name) {
  const n = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), end = '(?![\\p{L}\\p{M}\\p{N}_.-])';
  const asks = new RegExp('^\\s*extension\\s*(?:\\[[^\\]]*\\]\\s*)?:\\s*' + n + end, 'iu');
  const runs = new RegExp('^\\s*extension.*;\\s*run:\\s*["\']?' + n + end, 'iu');
  // In Hiss the name can stand anywhere, as in a const: in doubt it is used.
  const quoted = new RegExp('["\']' + n + '["\']', 'iu');
  const any = (rules, asked) => (isHiss(rules) ? /\b(extension|run)\s*\(/.test(rules.join('\n')) && quoted.test(rules.join('\n')) : rules.some((r) => asked.test(r)));
  const out = cfg.policies.filter((p) => any(p.domains, asks) || any(p.mitm || [], runs)).map((p) => p.name);
  if (((cfg.mitm || {}).site_rules || []).some((r) => runs.test(r))) out.push('');
  return out;
}

function path(name) { return '/api/extensions/' + encodeURIComponent(name); }
function sentence(t) { t = said(t || ''); return t && !/[.!?。]$/.test(t) ? t[0].toUpperCase() + t.slice(1) + (/[\u3040-\u30ff\u4e00-\u9fff]$/.test(t) ? '。' : '.') : t; }
function failure(e) { const what = shown(sentence(e.message)); return e.line > 0 ? tx`Line ${e.line}: ${what}` : what; }

// Lines to read, with what changed. As text: nothing in it is HTML.
function codeLines(lines, height) {
  const box = el('div', { class: 'xt-code', tabindex: '0', style: 'max-height:' + height + 'px' });
  for (const l of lines) {
    box.appendChild(el('div', { class: l.kind === '+' ? 'xt-new' : l.kind === '-' ? 'xt-gone' : l.odd ? 'xt-odd' : null },
      el('span', { class: 'xt-no' }, l.number ? String(l.number) : ''), el('span', { class: 'xt-no' }, l.kind || ' '), l.text || ' '));
  }
  return box;
}

// A box to write code in, with line numbers and the line of an error marked.
function codeBox(value, onChange, onSave) {
  const gutter = el('div', { class: 'redit-gut' }), marks = el('pre', { class: 'redit-hl', 'aria-hidden': 'true' });
  const ta = textArea({ class: 'redit-ta', spellcheck: 'false', wrap: 'off', autocapitalize: 'off', autocomplete: 'off', 'aria-label': tx`The code` });
  let bad = 0, given = value;
  // A text box writes every line end as \n: code that nobody changed stays as it was.
  const get = () => (ta.value === given.replace(/\r\n?/g, '\n') ? given : ta.value);
  const scroll = () => { marks.scrollTop = ta.scrollTop; marks.scrollLeft = ta.scrollLeft; gutter.scrollTop = ta.scrollTop; };
  function paint() {
    const lines = ta.value.split('\n');
    marks.replaceChildren(...lines.map((l, i) => el('div', { class: i + 1 === bad ? 'l-err' : null }, l || ' ')), el('div', null, ' '));
    gutter.replaceChildren(...lines.map((l, i) => el('div', { class: i + 1 === bad ? 'g-err' : null }, String(i + 1))), el('div', null, ' '));
    scroll();
  }
  ta.value = value;
  ta.addEventListener('input', () => { bad = 0; paint(); onChange(); });
  ta.addEventListener('scroll', scroll);
  ta.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key === 's') { e.preventDefault(); onSave(); }
    if (e.key === 'Tab' && !e.shiftKey && !e.ctrlKey && !e.altKey) { e.preventDefault(); ta.setRangeText('  ', ta.selectionStart, ta.selectionEnd, 'end'); paint(); onChange(); }
  });
  paint();
  return { el: el('div', { class: 'redit', style: 'height:340px' }, gutter, marks, ta), get, set: (v) => { given = ta.value = v; bad = 0; paint(); onChange(); }, bad: (n) => { if (n !== bad) { bad = n; paint(); } } };
}

/**
 * The page. h is what it needs of app.js: { state, api, btn, badge, ask,
 * toast, render, adopt (a changed configuration), failed (a change that did
 * not work), goTo, requests: the kept requests }.
 * What the page shows is in h.state.ext, so that it outlives a redraw.
 */
export function viewExtensions(b, h) {
  const { state, btn } = h;
  const x = state.ext = state.ext || { infos: [], turn: 0, problem: '', at: null };
  if (x.at && x.at.edit) return editor(b, h, x);
  if (x.at && x.at.allow) return permission(b, h, x);
  if (x.at && x.at.log) return log(b, h, x);
  if (x.at && x.at.storage) return storage(b, h, x);

  b.appendChild(el('p', { class: 'muted small' }, tx`An extension is a small script in JavaScript that you write. A rule asks it whether a policy takes a connection, or lets it change the requests, answers and WebSocket messages of a site. It can also run by itself every few minutes.`));
  b.appendChild(el('div', { class: 'row tw:mb-2.5' }, btn(tx`+ New extension`, () => open(h, { edit: { old: '', name: '', code: START, before: null } }), 'pri')));
  const list = el('div');
  b.appendChild(list);
  b.appendChild(el('p', { class: 'muted small' }, tx`Use one with the rule extension:NAME in a policy, or with extension:example.com;run:NAME in a list of intercepted sites. An extension has no access to files. What else it needs, such as a storage or the network, its code asks for, and you switch each on by itself. It runs only after you have allowed its code on this router, and again after each change.`));

  let drawn = '';
  function draw() {
    const all = state.cfg.extensions, off = asksInVain(state);
    const now = JSON.stringify([all, x.infos, x.problem, off, all.map((e) => usersOf(state.cfg, e.name))]);
    if (now === drawn) return;
    drawn = now;
    list.replaceChildren();
    if (x.problem) list.appendChild(el('div', { class: 'err' }, x.problem));
    if (off) list.appendChild(el('div', { class: 'small tw:text-warn tw:mb-2' }, off, ' ', btn(tx`Open the experiments`, () => h.goTo('settings', 'experiments'), 'btn-sm')));
    if (!all.length) list.appendChild(el('p', { class: 'muted' }, tx`No extensions yet.`));
    for (const e of all) {
      const info = x.infos.find((i) => keyOf(i.name) === keyOf(e.name) && i.code === e.code);
      list.appendChild(el('div', { class: 'card tw:mb-2', 'data-extension': e.name },
        el('div', { class: 'row tw:justify-between' }, el('b', null, e.name), el('span', { class: 'row' },
          info && !info.allowed ? btn(tx`Allow…`, () => open(h, { allow: e.name }), 'pri') : null,
          btn(tx`Edit`, () => open(h, { edit: { old: e.name, name: e.name, code: e.code, before: e.code } })),
          info && info.allowed ? btn(tx`Permissions…`, () => open(h, { allow: e.name })) : null,
          info && (info.wishes || []).some((w) => w.kind === 'storage' || w.kind === 'shared') ? btn(tx`Storage`, () => open(h, { storage: e.name })) : null,
          btn(tx`Log`, () => open(h, { log: e.name })),
          info && info.allowed ? btn(tx`Do not allow any more`, () => stop(e.name)) : null,
          btn(tx`Delete`, () => remove(e.name), 'danger'))),
        el('div', { class: 'small ' + (info && (!info.allowed || info.paused) ? 'tw:text-warn' : 'muted') }, [info ? status(info) : '', users(usersOf(state.cfg, e.name))].filter(Boolean).join(' · ')),
        info && info.closed ? el('div', { class: 'small tw:text-warn' }, tx`It could know more by now than you were told, so it reaches no site and changes no page. Look at its permissions again.`) : null,
        info && info.allowed && info.problem ? el('div', { class: 'small tw:text-warn' }, shown(sentence(info.problem))) : null));
    }
  }
  // At once; it is allowed again when the router refuses.
  function stop(name) {
    const was = x.infos;
    x.turn++;
    x.infos = was.map((i) => (keyOf(i.name) === keyOf(name) ? { name: i.name, code: i.code, before: i.code, allowed: false } : i));
    draw();
    h.api('DELETE', path(name) + '/allow').then((r) => { x.infos = r; }, (e) => { x.infos = was; h.toast(e.message); }).then(() => { x.turn++; draw(); });
  }
  function remove(name) {
    const by = usersOf(state.cfg, name);
    h.ask(tx`Delete the extension ${name}?` + (by.length ? '\n\n' + (by[0] ? tx`The policy ${by[0]} asks it. Its rule then gets no answer.` : tx`The list of intercepted sites asks it. Its rule then gets no answer.`) : ''), () => {
      const cfg = state.cfg, was = cfg.extensions;
      cfg.extensions = was.filter((e) => keyOf(e.name) !== keyOf(name));
      draw();
      h.api('DELETE', path(name)).then((r) => { h.adopt(r); h.render(); }).catch((e) => { if (state.cfg === cfg) cfg.extensions = was; draw(); h.failed(e); });
    }, { ok: tx`Delete`, danger: true });
  }
  draw();
  follow(list, 2000, () => {
    const mine = x.turn;
    return h.api('GET', '/api/extensions').then((r) => { if (mine === x.turn) { x.infos = r; x.problem = ''; } }, (e) => { if (mine === x.turn) x.problem = e.message; }).then(draw);
  });
}

// Why the policies' rules are not asked ('': they are, or there are none).
function asksInVain(state) {
  const x = state.exp;
  if (!x || x.error || !state.cfg.policies.some((p) => p.enabled && p.domains.some((r) => (isHiss(p.domains) ? /^[^#]*\bextension\s*\(/ : /^\s*extension\s*[:[]/i).test(r)))) return '';
  if (x.can_decide === false) return tx`This router's system lacks what extension: rules in policies need, so they do nothing. Those in lists of intercepted sites work.`;
  return x.decide ? '' : tx`The extension: rules in your policies do nothing yet: they need the experiment "Let the apps' engine choose the tunnel".`;
}

// What an extension asks for that has a switch.
function switches(i) { return (i.wishes || []).filter((w) => w.kind !== 'except'); }

function status(i) {
  if (!i.allowed) return i.before == null ? tx`Does not run: you have not allowed it here yet` : tx`Does not run: its code changed since you allowed it`;
  if (i.paused) return tx`Paused: it failed several times`;
  return i.watch ? tx`Only watches: its log says what it would do` : tx`Allowed`;
}
function users(by) {
  if (!by.length) return tx`no policy uses it`;
  if (by.length > 1) return tx`used by ${by.length} policies`;
  return by[0] ? tx`used by ${by[0]}` : tx`used by the list of intercepted sites`;
}

function open(h, at) { h.state.ext.at = at; h.render(); window.scrollTo(0, 0); }

// Calls ask now and then for as long as node is on the page.
function follow(node, every, ask) {
  let seen = false;
  (function next() {
    seen = seen || node.isConnected;
    if (seen && !node.isConnected) return;
    (document.hidden ? Promise.resolve() : ask()).then(() => setTimeout(next, every));
  })();
}

// The switches for what the code asks for, all off unless they were on for this
// very code, and what could go out through them. doors() are those that are on.
function wishes(h, s) {
  const on = new Set(switches(s).filter((w) => w.open).map((w) => w.door)), out = el('div');
  if (!switches(s).length) return { el: out, doors: () => [] };
  const net = switches(s).some((w) => w.kind === 'network'), say = (s.say || []).map((t) => el('li', null, shown(said(t))));
  out.append(el('p', { class: 'tw:mt-2' }, el('b', null, tx`It also asks for this. It runs without it too, so switch on only what you want:`)),
    el('div', { class: 'tw:flex tw:flex-col tw:gap-1' }, (s.wishes || []).map((w) => (w.kind === 'except' ? el('div', { class: 'muted' }, shown(said(w.text)))
      : h.check(shown(said(w.text)), (yes) => { if (yes) on.add(w.door); else on.delete(w.door); }, w.open)))));
  if (say.length) {
    out.append(el('p', { class: 'tw:mt-2 tw:text-warn' }, net && s.pages ? tx`With all of it on, it could know this, and send it to the sites named above or to those whose pages it changes:`
      : net ? tx`With all of it on, it could know this, and send it to the sites named above:` : tx`With all of it on, it could know this, and send it to the sites whose pages it changes:`),
    el('ul', { class: 'tw:my-1 tw:pl-5' }, say));
  }
  return { el: out, doors: () => [...on] };
}

function storage(b, h, x) {
  const name = x.at.storage, list = el('div');
  let turn = 0, all = [];
  const load = (r) => { all = r; draw(); };
  function draw() {
    list.replaceChildren(...all.map((s) => el('div', { class: 'card tw:mb-2', 'data-area': s.area },
      el('div', { class: 'row tw:justify-between' }, el('b', null, s.name ? tx`Shared storage ${s.name}` : tx`Its own storage`),
        h.btn(tx`Empty`, () => h.ask(tx`Delete everything in this storage?`, () => {
          const mine = ++turn;
          all = all.map((o) => (o.area === s.area ? { area: s.area, name: s.name, size: 0, count: 0, values: [], holds: [], was: s.was || s } : o));
          draw();
          h.api('DELETE', path(name) + '/storage?area=' + encodeURIComponent(s.area)).then((r) => {
            if (mine === turn) load(r);
            else all.forEach((o) => { if (o.area === s.area) delete o.was; }); // it is empty now
          }, (e) => {
            h.toast(e.message);
            all = all.map((o) => (o.area === s.area && o.was || o)); // as it was
            draw();
          });
        }, { ok: tx`Empty`, danger: true }), 'danger')),
      el('div', { class: 'small muted' }, s.count ? (s.count === 1 ? tx`1 value` : tx`${s.count} values`) + ' · ' + Math.ceil(s.size / 1024) + ' KB' : tx`Nothing in it`),
      s.holds && s.holds.length ? el('div', { class: 'small' }, tx`It can hold:`, el('ul', { class: 'tw:my-1 tw:pl-5' }, s.holds.map((t) => el('li', null, shown(said(t)))))) : null,
      s.values.length ? el('div', { class: 'xt-log' }, s.values.map((v) => el('div', null, el('b', null, shown(v.name)), '  ' + shown(v.value) + (v.cut ? '…' : '')))) : null,
      s.count > s.values.length ? el('div', { class: 'small muted' }, tx`Only the first ${s.values.length} are shown.`) : null)));
  }
  b.appendChild(el('h3', null, tx`Storage of ${name}`));
  b.appendChild(el('div', { class: 'row tw:mb-2' }, h.btn(tx`Back`, () => open(h, null))));
  b.appendChild(list);
  list.appendChild(el('p', { class: 'muted' }, tx`Reading…`));
  h.api('GET', path(name) + '/storage').then((r) => { if (!turn) load(r); }, (e) => { list.replaceChildren(el('div', { class: 'err' }, e.message)); });
}

function permission(b, h, x) {
  const name = x.at.allow, box = el('div'), foot = el('div'), info = x.infos.find((i) => keyOf(i.name) === keyOf(name)), again = info && info.allowed;
  b.appendChild(el('h3', null, again ? tx`Permissions of ${name}` : tx`Allow ${name}?`));
  b.appendChild(foot);
  b.appendChild(box);
  const back = h.btn(again ? tx`Back` : tx`Not now`, () => open(h, null));
  let turn = 0, watch = null; // null: as the router has it. It outlives a failure
  function read(why) {
    const mine = ++turn;
    // Allow counts for what is shown, so it is there only with that.
    foot.replaceChildren(why ? el('div', { class: 'err' }, why) : '', el('div', { class: 'row tw:mb-2' }, back));
    box.replaceChildren(el('p', { class: 'muted' }, tx`Reading the code…`));
    h.api('GET', path(name) + '/lines').then((s) => {
      if (mine !== turn) return;
      const changed = s.lines.some((l) => l.kind), check = el('div');
      const code = el('div', null, codeLines(s.lines, 420));
      const asks = wishes(h, s);
      const watches = h.check(tx`Only watch: it runs, but changes nothing. Its log says what it would have done.`, (on) => { watch = on; }, watch ?? s.watch);
      const allow = h.btn(again ? tx`Save` : tx`Allow`, () => {
        allow.disabled = true;
        x.turn++;
        h.api('POST', path(name) + '/allow', { code: s.code, open: asks.doors(), told: s.knows || [], watch: watch ?? Boolean(s.watch) }).then((r) => { x.turn++; x.infos = r; open(h, null); }, (e) => { x.turn++; read(e.message); });
      }, 'pri');
      box.replaceChildren(
        el('p', null, changed ? tx`Its code changed since you allowed it on this router. Read what is new before you allow it again.` : tx`Read the code before you allow it. It runs on this router only, and Snake asks again when the code changes.`),
        // Always all that it may see: which functions the code has is known
        // only from running it, and it can have others the next time.
        el('ul', { class: 'tw:my-1 tw:pl-5' },
          el('li', null, tx`It learns the site, address and device of each connection that a rule asks it about.`),
          el('li', null, tx`It can read and change all of the requests, answers and WebSocket messages that an interception rule gives it, also passwords and what keeps you logged in.`),
          el('li', null, switches(s).length ? tx`It has no access to files, nor to anything it does not ask for here.` : tx`It has no access to files or the network.`)),
        asks.el,
        s.lines.some((l) => l.odd) ? el('p', { class: 'tw:text-warn' }, tx`The code has characters that cannot be seen, or that change how others look. They are written as \\u{…} below. Allow it only if you know why they are there.`) : '',
        check, code);
      const only = !changed ? null : h.check(tx`Show only what changed`, (on) => code.replaceChildren(codeLines(on ? s.lines.filter((l) => l.kind) : s.lines, 420)));
      foot.replaceChildren(why ? el('div', { class: 'err' }, why) : '', el('div', { class: 'row tw:mb-2' }, allow, back, only), el('div', { class: 'tw:mb-2' }, watches));
      h.api('POST', '/api/extensions/check', { code: s.code }).then((t) => {
        if (t.error) check.replaceChildren(el('p', { class: 'tw:text-warn' }, tx`The code does not run yet. ${failure(t.error)}`));
      }).catch(() => {});
    }).catch((e) => { if (mine === turn) box.replaceChildren(el('div', { class: 'err' }, e.message)); });
  }
  read('');
}

function log(b, h, x) {
  const name = x.at.log, list = el('div', { class: 'xt-log' }), problem = el('div');
  let turn = 0, lines = [], drawn = '';
  const clear = h.btn(tx`Clear`, () => {
    const was = lines;
    turn++;
    draw([]);
    h.api('DELETE', path(name) + '/log').catch((e) => { draw(was); h.toast(e.message); }).then(() => { turn++; });
  });
  function draw(now) {
    lines = now;
    clear.disabled = !now.length;
    const key = JSON.stringify(now);
    if (key === drawn) return;
    drawn = key;
    list.replaceChildren(...(now.length ? now.slice().reverse().map((l) => el('div', { class: l.problem ? 'tw:text-bad' : null }, new Date(l.time).toLocaleTimeString() + '  ' + shown(l.problem ? sentence(l.text) : l.would ? said(l.text) : l.text)))
      : [el('p', { class: 'muted' }, tx`Nothing yet. A script writes here with log("text"). What it writes is not saved.`)]));
  }
  b.appendChild(el('h3', null, tx`Log of ${name}`));
  b.appendChild(el('div', { class: 'row tw:mb-2' }, h.btn(tx`Back`, () => open(h, null)), clear));
  b.appendChild(problem);
  b.appendChild(list);
  follow(list, 2000, () => {
    const mine = turn;
    return h.api('GET', path(name) + '/log').then((r) => { if (mine === turn) { draw(r || []); problem.replaceChildren(); } }, (e) => { if (mine === turn) problem.replaceChildren(el('div', { class: 'err' }, e.message)); });
  });
}

function editor(b, h, x) {
  const e = x.at.edit, said = el('div', { class: 'small tw:my-1', role: 'status' }), tries = el('div');
  let timer = 0, turn = 0, functions = [];
  const name = textInput({ value: e.name, placeholder: 'work-hours', 'aria-label': tx`Name`, oninput: () => { e.name = name.value; e.changed = true; } });
  const code = codeBox(e.code, () => { e.code = code.get(); e.changed = e.changed || e.code !== e.before; tryIt.disabled = true; check(600); }, save);
  const tryIt = h.btn(tx`Try it`, () => { tries.replaceChildren(trial(h, e, functions)); tries.scrollIntoView({ block: 'nearest' }); });
  tryIt.disabled = true;

  function check(wait) {
    const mine = ++turn;
    clearTimeout(timer);
    timer = setTimeout(() => {
      h.api('POST', '/api/extensions/check', { code: code.get() }).then((t) => {
        if (mine !== turn) return;
        functions = (t.info && t.info.functions) || [];
        code.bad(t.error ? t.error.line || 0 : 0);
        said.className = 'small tw:my-1 ' + (t.error ? 'tw:text-bad' : functions.length ? 'muted' : 'tw:text-warn');
        said.textContent = t.error ? failure(t.error) : functions.length ? tx`The code runs. It has: ${functions.join(', ')}.` : tx`The code runs, but it has none of the functions that Snake calls.`;
        tryIt.disabled = !['connection', 'request', 'answer'].some((f) => functions.includes(f));
      }).catch((err) => { if (mine === turn) { said.className = 'small tw:my-1 tw:text-bad'; said.textContent = err.message; } });
    }, wait);
  }
  function save() {
    if (e.saving) return;
    const to = name.value.trim().normalize('NFC'), sent = code.get();
    if (!to) { h.toast(tx`Give the extension a name.`); name.focus(); return; }
    if (new TextEncoder().encode(sent).length > MOST) { h.toast(tx`The code is too long: 256 KB are the most.`); return; }
    e.saving = true;
    const saved = (r) => {
      h.adopt(r);
      Object.assign(e, { old: to, before: sent, changed: e.code !== sent || e.name !== to && e.name.trim().normalize('NFC') !== to });
      // To the list, where it can be allowed; not if typing went on.
      if (!e.changed && h.state.ext.at && h.state.ext.at.edit === e) h.state.ext.at = null;
      h.render();
    };
    h.api('PUT', path(e.old || to) + (e.old ? '' : '?new=1'), { name: to, code: sent, before: e.before }).then((r) => { e.saving = false; saved(r); h.toast(tx`Saved the extension ${to}`); })
      .catch((err) => { e.saving = false; if (err.body && err.body.config) saved(err.body); h.toast(err.message); });
  }
  b.appendChild(el('h3', null, e.old ? tx`Edit extension ${e.old}` : tx`New extension`));
  b.appendChild(el('div', { class: 'row tw:mb-1.5' }, name,
    e.old ? null : select({ 'aria-label': tx`Begin with`, onchange: (ev) => {
      const start = STARTS[+ev.target.value], put = () => code.set(start);
      if ([...STARTS, ''].includes(code.get())) put(); // else the person wrote it
      else h.ask(tx`Replace the code you wrote?`, put, { ok: tx`Replace`, danger: true });
    } }, [tx`Choosing connections`, tx`Changing requests and answers`, tx`Changing the messages of a WebSocket`, tx`Running every few minutes`].map((t, i) => el('option', { value: String(i), selected: i === Math.max(0, STARTS.indexOf(e.code)) }, t))),
    h.btn(tx`Open a file…`, () => h.pickFile((text, file) => {
      code.set(text.replace(/^\ufeff/, ''));
      if (!name.value.trim()) { e.name = name.value = file.split('.').find(Boolean).normalize('NFC').replace(/[^\p{L}\p{M}\p{N}_.-]/gu, '-').replace(/^[^\p{L}\p{N}]+/u, '').slice(0, 20); }
    }, '.js,.txt,text/javascript,text/plain')),
    el('span', { class: 'muted small' }, tx`Ctrl+S saves`)));
  b.appendChild(code.el);
  b.appendChild(said);
  b.appendChild(el('div', { class: 'row tw:my-2' },
    h.btn(tx`Back`, () => { if (e.changed) h.ask(tx`Discard unsaved changes to this extension?`, () => open(h, null), { ok: tx`Discard`, danger: true }); else open(h, null); }),
    h.btn(tx`Save & apply`, save, 'pri'), tryIt));
  b.appendChild(el('p', { class: 'muted small' }, tx`"Try it" asks the code about a connection that you describe, or a request that was there. That changes no real traffic.`));
  b.appendChild(tries);
  check(0);
}

// Asks the code, saved or not, about something. It has no effect.
function trial(h, e, functions) {
  const box = el('div', { class: 'card tw:my-2', id: 'try' }, el('b', null, tx`Try it`)), out = el('div', { role: 'status' });
  const s = h.state.ext.sample = h.state.ext.sample || { site: 'www.example.com', address: '203.0.113.10', port: 443, protocol: 'tcp', device: '' };
  let turn = 0;
  function ask(what, told) {
    const mine = ++turn;
    out.replaceChildren(el('p', { class: 'muted' }, tx`Asking the code…`));
    h.api('POST', '/api/extensions/try', Object.assign({ code: e.code }, what)).then((t) => { if (mine === turn) out.replaceChildren(...result(t, told)); })
      .catch((err) => { if (mine === turn) out.replaceChildren(el('div', { class: 'err' }, err.message)); });
    if (out.scrollIntoView) out.scrollIntoView({ block: 'nearest' });
  }
  const field = (key, label, input) => { input.addEventListener('input', () => { s[key] = input.value; }); return el('label', { class: 'tw:flex tw:flex-col tw:gap-0.5 small' }, label, input); };
  if (functions.includes('connection')) {
    const protocol = select({ 'aria-label': tx`Protocol`, onchange: (ev) => { s.protocol = ev.target.value; } }, ['tcp', 'udp'].map((p) => el('option', { value: p, selected: p === s.protocol }, p.toUpperCase())));
    box.appendChild(el('div', { class: 'row tw:my-2 tw:items-end' },
      field('site', tx`Site`, textInput({ value: s.site })), field('address', tx`Address`, textInput({ value: s.address, size: 16 })), field('port', tx`Port`, textInput({ value: s.port, size: 6, inputmode: 'numeric' })),
      protocol, field('device', tx`Device`, textInput({ value: s.device, size: 14 })),
      h.btn(tx`Ask about this connection`, () => ask({ connection: { names: s.site.trim() ? [s.site.trim()] : [], address: s.address.trim(), port: +s.port || 0, protocol: s.protocol, device: s.device.trim() } }, tx`What it was told`), 'pri')));
  }
  const ofRequest = functions.includes('request'), ofAnswer = functions.includes('answer');
  if (ofRequest || ofAnswer) {
    const kept = h.requests().filter((r) => r.has_content && !r.websocket).slice(-50).reverse();
    box.appendChild(el('div', { class: 'tw:mt-2' }, el('b', null, tx`Requests`)));
    if (!kept.length) box.appendChild(el('p', { class: 'small muted' }, tx`No requests are kept. Watch with "Show content" under Activity → Live viewer and open an intercepted site, then come back.`));
    else {
      const rows = el('div', { class: 'tw:max-h-[240px] tw:overflow-auto' });
      const fill = (q) => rows.replaceChildren(...kept.filter((r) => (r.host + r.path).toLowerCase().includes(q.toLowerCase())).map((r) => el('div', { class: 'row tw:my-1' },
        el('span', { class: 'mono tw:flex-1 tw:min-w-[180px] tw:break-all' }, shown((r.host + r.path).slice(0, 200)), el('div', { class: 'small muted' }, shown(r.method) + ' · ' + (r.status ? r.status + ' · ' : '') + new Date(r.time).toLocaleTimeString())),
        ofRequest ? h.btn(tx`Try the request`, () => ask({ function: 'request', live: r.id }), 'btn-sm') : null,
        ofAnswer && r.status ? h.btn(tx`Try the answer`, () => ask({ function: 'answer', live: r.id }), 'btn-sm') : null)));
      if (kept.length > 5) box.appendChild(searchInput({ placeholder: tx`Site`, 'aria-label': tx`Filter by site`, oninput: (ev) => fill(ev.target.value) }));
      fill('');
      box.appendChild(rows);
    }
  }
  box.appendChild(out);
  return box;
}

function outcome(t) {
  const v = t.verdict, c = t.change;
  if (v) {
    if (v.block) return tx`It says "block": the connection is stopped.`;
    if (v.yes) return tx`It says yes: a rule with this extension takes the connection.`;
    if (v.word) return tx`It says "${shown(v.word)}": a rule that asks for this word takes the connection.`;
    return tx`It says no: a rule with this extension does not take the connection.`;
  }
  if (!c) return '';
  if (c.block) return tx`It stops this message.`;
  if (c.reply) return tx`It answers in the site's place. The site gets nothing.`;
  return (t.lines || []).some((l) => l.kind) ? tx`It changes this message:` : tx`It changes nothing.`;
}
function result(t, told) {
  if (t.error) return [el('p', { class: 'tw:text-bad' }, failure(t.error)), ...logOf(t)];
  const note = { cut: tx`Only the start of the body was kept, so it was tried with that.`, missing: tx`The body is not text, or was not kept, so it was tried without one.`, other: tx`The body is not text. An extension does not get it.`, long: tx`The body is too long. An extension does not get it.` }[t.body_state];
  const title = told || (t.change && t.change.reply ? tx`Its answer` : tx`The message`);
  return [el('p', null, el('b', null, outcome(t))), note ? el('p', { class: 'small muted' }, note) : '',
    t.edited ? el('p', { class: 'small muted' }, tx`Snake had already changed this message before it was kept, maybe with this extension.`) : '',
    ...logOf(t), ...((t.lines || []).length ? [el('div', { class: 'small muted' }, title), codeLines(t.lines, 320)] : [])];
}
function logOf(t) { return (t.log || []).length ? [el('div', { class: 'small muted' }, tx`Log`), el('div', { class: 'xt-log' }, t.log.map((l) => el('div', null, shown(l))))] : []; }
