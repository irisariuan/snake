// Rules made from a request that the live viewer kept, rules tried on one, and
// what rules changed. The router does all three (snake-core, shared/tryrule);
// nothing is sent, and nothing is saved here.
import { codeBox } from './code.js';
import { HEAD, bodyOf, isHiss, isNewer, withMITM } from './hiss.js';
import { el } from './dom.js';
import { tx, said } from './i18n.js';
import { checkbox, select, textInput, textArea, formBox } from './controls.js';
import { shown } from './extensions.js';

/** The lines with a new one. The first fake: line that fits answers, so a new one goes before the others. */
export function adding(line, lines) { return /^fake\s*[[:]/i.test(line) ? [line].concat(lines) : lines.concat(line); }

/** A rule of version 1 in Hiss: { lines, first: it goes above the others }. */
export async function hissOf(api, line) {
  const c = await api('POST', '/api/rulefile/convert', { rules: HEAD, sites: line });
  if (c.lost) throw new Error(c.notes[0].message);
  return { lines: bodyOf(c.sites).trimEnd().split('\n'), first: adding(line, [''])[0] === line };
}

/** A list in Hiss with such a rule: { lines, at: where the rule is }. In version 2.1, where
 *  lines are all of a policy's rules, it goes with the MITM rules, and no order counts. */
export function addedTo(rule, lines) {
  if (isNewer(lines)) return withMITM(lines, rule.lines);
  const rest = lines.some((l) => l.trim()) ? bodyOf(lines.join('\n')).split('\n') : [];
  return { lines: [HEAD].concat(rule.first ? rule.lines : rest, rule.first ? rest : rule.lines), at: rule.first ? 1 : 1 + rest.length };
}

/** A list with a rule of version 1 added, as adding does, also when the list is in Hiss (hiss): { lines, at }. */
export async function added(api, line, lines, hiss) {
  if (hiss) return addedTo(await hissOf(api, line), lines);
  const all = adding(line, lines);
  return { lines: all, at: all[0] === line ? 0 : all.length - 1 };
}

/** A fake answer as the form has it, for the site and methods that from is for; a string: what is wrong. */
export function typedFake(from, typed) {
  const status = typed.status.trim(), headers = [];
  if (!/^\d{1,3}$/.test(status)) return tx`The status has to be a number, such as 200.`;
  for (const l of typed.headers.split('\n').filter((h) => h.trim())) {
    const at = l.indexOf(':');
    if (at < 1) return tx`Write each header as Name: value, one per line.`;
    headers.push({ name: l.slice(0, at).trim(), value: l.slice(at + 1).trim() });
  }
  return { site: from.site, methods: from.methods, status: Number(status), type: typed.type.trim(), headers, body: typed.body };
}

function partName(c) {
  if (c.part === 'address') return tx`Address`;
  if (c.part === 'method') return tx`Method`;
  if (c.part === 'status') return tx`Status`;
  if (c.of === 'request') return c.part === 'headers' ? tx`Request headers` : tx`Request body`;
  return c.part === 'headers' ? tx`Answer headers` : tx`Answer body`;
}

/** What was changed of a message, part by part: red is what came, green what was passed on. */
export function changesView(changes) {
  return (changes || []).map((c) => el('div', { class: 'tw:my-1.5' }, el('div', { class: 'small' }, tx`Changed: ${partName(c)}`),
    el('div', { class: 'xt-code tr-code', tabindex: '0' }, c.lines.map((l) => {
      if (l.kind === 'skip') return el('div', { class: 'muted' }, l.n === 1 ? tx`1 line is the same` : tx`${l.n} lines are the same`);
      if (l.kind === 'more') return el('div', { class: 'muted' }, tx`There are more changes than can be shown.`);
      const old = l.kind === 'old', changed = old || l.kind === 'new';
      return el('div', { class: old ? 'xt-gone' : changed ? 'xt-new' : null },
        el('span', { class: 'xt-no', role: changed ? 'img' : null, 'aria-label': old ? tx`Before` : changed ? tx`After` : null }, old ? '−' : changed ? '+' : ' '),
        (l.pieces || []).map((p) => (p.changed && changed ? el('b', { class: 'tr-mark' }, shown(p.text)) : shown(p.text))));
    })), c.cut ? el('div', { class: 'small muted' }, tx`Only the start of the body is known, so more of it may have changed.`) : null));
}

function stateWords(l) {
  switch (l.state) {
    case 'matched': return l.count > 1 ? tx`Matches ${l.count} times` : tx`Matches##rule`;
    case 'none': return tx`Is for this request, but does not find its text`;
    case 'unreached': return tx`Not reached: another rule came first`;
    case 'other': return tx`Is for other requests`;
    case 'other_app': return tx`Is for apps, which the router does not know`;
    case 'opens': return tx`Has Snake open this site`;
    case 'leaves': return tx`Leaves this site alone`;
    case 'untried': return tx`Cannot be tested here`;
    case 'wrong': return l.error ? shown(said(l.error)) : tx`Cannot be read`;
    default: return l.state;
  }
}
function counts(l) { return !['other', 'other_app', 'blank'].includes(l.state); }

function outcome(t) {
  if (!t.opened) return tx`Snake would not open this site: no rule here lists it.`;
  if (t.blocked === 'upload') return tx`The request would be blocked.`;
  if (t.blocked) return tx`The answer would be blocked.`;
  if (t.faked) return tx`Snake would answer in place of the site.`;
  return (t.changes || []).length ? tx`This would change:` : tx`Nothing would change.`;
}

/**
 * What rules would have done with a request. texts are the lines they were
 * tried as, content the content rules. only: this line alone is spoken of
 * (null: all that are about the request).
 */
export function trialView(t, texts, content, only) {
  const rows = [];
  const say = (text, l) => rows.push(el('div', { class: 'tw:my-1' }, el('div', { class: 'mono tw:break-all' }, shown(text.slice(0, 200))),
    el('div', { class: 'small ' + (l.state === 'wrong' ? 'tw:text-bad' : 'muted') }, stateWords(l))));
  (t.lines || []).forEach((l, i) => { if (only == null ? counts(l) : i === only) say(texts[i], l); });
  if (only == null) (t.content || []).forEach((l, i) => { if (counts(l)) say(content[i].name || content[i].pattern, l); });
  const notes = [
    t.no_answer && t.blocked !== 'upload' && !t.faked ? tx`There is no answer from the site, so only the request was tested.` : '',
    t.request === 'missing' || t.answer === 'missing' ? tx`A body was not kept, so rules that look into it find nothing here.` : '',
    t.request === 'cut' || t.answer === 'cut' ? tx`Only the start of a body was kept, so only that was tested.` : '',
    t.long ? tx`These rules make the body much longer. Only a part of that was tested.` : '',
    (t.lines || []).concat(t.content || []).some((l) => l.state === 'untried') ? tx`Extensions and rules for WebSocket messages are not tested.` : '',
    tx`This is worked out here from what was kept. Nothing is sent.`,
  ].filter(Boolean);
  return [t.limit ? el('div', { class: 'tw:text-bad' }, tx`This list cannot be saved: ${said(t.limit)}`) : null, el('b', { class: t.blocked ? 'tw:text-bad' : null }, outcome(t)), rows, changesView(t.changes), notes.map((n) => el('div', { class: 'small muted' }, n))].filter(Boolean);
}

// The content rules that acted on the request: the router picks them by device
// and site, so they can be another policy's than the list of sites. took: what
// the router says of the request; own: those of the list.
function contentOf(took, lists, id, own) {
  const l = took && took.content && took.content !== id && lists.find((x) => x.id === took.content);
  return l ? { rules: l.content, note: [el('div', { class: 'small muted' }, tx`The content rules of ${l.name} apply to this request, so they are tested with it.`)] } : { rules: own, note: [] };
}
// Rule lists have their MITM rules in texts of their own, which the router does not try here.
function untested(list) { return list && list.listRules ? [el('div', { class: 'small tw:text-warn' }, tx`The policy also uses MITM rules of rule lists. They are not tested here, and can open the site or change the result.`)] : []; }
function tookOf(api, id) { return api('GET', '/api/mitm/live/' + id + '/took'); }

function options(pairs, cur) { return pairs.map(([v, text]) => el('option', { value: v, selected: v === cur }, text)); }
function block(...kids) { return el('div', { class: 'tw:block' }, kids); }
function labelled(text, control) { return el('label', { class: 'small tw:block tw:mt-1.5' }, text, control); }
const WIDE = 'tw:w-full tw:font-mono';

/**
 * Asks for a rule made from the request e of the live viewer. lists are the
 * lists of sites it can go in, [{ id, name, lines, more, content }]; more:
 * lines that count after them (shared lists); id 0 is that of no policy. Resolves to { id, line }, or null.
 */
export function askRule(api, e, lists) {
  const method = shown(e.method);
  let id = null, took = null, fake = null, round = 0, timer = 0, open = true, filling = false;
  const wrong = el('div', { class: 'small tw:text-warn', role: 'alert' });
  const kind = select({ 'aria-label': tx`What it does`, onchange: changed }, options([['block', tx`Block`], ['change', tx`Change##rule`], ['fake', tx`Fake##rule`]], 'block'));
  const about = el('div', { class: 'small muted' });
  const whole = select({ 'aria-label': tx`Which requests`, onchange: changed }, options([['', tx`This address`], ['whole', tx`The whole site`]], ''));
  const wide = el('div', { class: 'small muted' });
  const only = checkbox({ onchange: changed });
  const direction = select({ 'aria-label': tx`Look at`, onchange: changed }, options([['download', tx`What the site answers`], ['upload', tx`What the device sends`]], 'download'));
  const what = select({ 'aria-label': tx`Change##rule`, onchange: changed }, options([['text', tx`A text`], ['header', tx`A header`], ['field', tx`A JSON field`]], 'text'));
  const find = textInput({ class: WIDE, spellcheck: 'false', autocapitalize: 'off', oninput: changed }), findName = el('span');
  const remove = checkbox({ onchange: changed });
  const to = textInput({ class: WIDE, spellcheck: 'false', autocapitalize: 'off', oninput: changed }), toName = el('span');
  const toRow = labelled(toName, to), dotted = el('div', { class: 'small muted' }, tx`Name a field in a field with a dot, as in user.name.`);
  const change = block(el('div', { class: 'row tw:mt-1.5' }, direction, what), labelled(findName, find), dotted,
    el('label', { class: 'chk tw:mt-1.5' }, remove, ' ' + tx`Take it out`), toRow);
  const status = textInput({ inputmode: 'numeric', class: WIDE, oninput: changed }), type = textInput({ class: WIDE, placeholder: 'text/html', oninput: changed });
  const headers = textArea({ rows: 2, class: WIDE, spellcheck: 'false', placeholder: 'X-Test: 1', oninput: changed });
  const body = codeBox('', { api, label: tx`Body`, height: 130, type: () => (fake && fake.binary ? null : type.value), onChange: () => { if (!filling) changed(); } });
  type.addEventListener('input', body.recolour);
  const answer = block(labelled(tx`Status`, status), labelled(tx`Content type (empty: automatic)`, type), labelled(tx`Headers`, headers),
    el('div', { class: 'small muted' }, tx`One per line, as in X-Test: 1.`), el('div', { class: 'small tw:block tw:mt-1.5' }, tx`Body`, body.el));
  const intoBox = el('div', { class: 'tw:block tw:mt-2' }), result = el('div', { class: 'tw:block tw:mt-2', 'aria-live': 'polite' });

  // The classes of the page are !important, so this is too.
  function show(node, on) { if (on) node.style.removeProperty('display'); else node.style.setProperty('display', 'none', 'important'); }
  const intoNote = el('div', { class: 'small muted' }, tx`Another policy, or none, took the connection of this request. A rule counts only for the connections that its policy takes.`);
  function pickInto() {
    intoBox.replaceChildren(el('div', { class: 'small' }, tx`Save in`),
      select({ 'aria-label': tx`Save in`, onchange: (ev) => { id = ev.target.value === '' ? null : Number(ev.target.value); changed(); } },
        // Until the router says which policy took the connection.
        (id === null ? [el('option', { value: '', selected: true }, tx`Choose a policy`)] : []).concat(options(lists.map((l) => [String(l.id), l.name]), String(id)))), intoNote);
  }
  function form() {
    const header = what.value === 'header';
    return { do: kind.value, whole: whole.value !== '', method: only.checked ? e.method : '', what: what.value, in: direction.value,
      find: header ? '' : find.value, name: header ? find.value : '', to: remove.checked ? '' : to.value, remove: remove.checked };
  }
  function noteInto() { show(intoNote, id !== null && !!took && took.policy !== undefined && id !== took.policy); }
  // What the router says of the request, once: its policy is the one to begin with.
  async function learn() {
    if (took) return;
    const known = await tookOf(api, e.id);
    if (took) return;
    took = known;
    if (id === null && lists.some((l) => l.id === took.policy)) { id = took.policy; pickInto(); }
    noteInto();
  }
  // The rule that the form says now: { line, warning }. Throws what is wrong.
  async function make(now) {
    const f = form();
    if (f.do === 'change' && !(f.find || f.name)) return {};
    const r = await api('POST', '/api/mitm/rule', { id: e.id, make: f });
    if (now && !now()) return {};
    wide.textContent = f.whole ? '' : r.wider ? tx`A rule cannot name this address exactly, so it is also for others that begin the same.`
      : tx`Also for the addresses below it, and whatever stands after the ? in it.`;
    if (r.error) throw new Error(said(r.error));
    if (!r.fake) return r;
    if (!fake) {
      // The site's own answer goes into the boxes, once.
      status.value = String(r.fake.status || 200); type.value = r.fake.type || '';
      headers.value = (r.fake.headers || []).map((h) => h.name + ': ' + h.value).join('\n');
      fake = { binary: !!r.fake.binary };
      filling = true; body.set(r.fake.body || ''); filling = false;
      show(answer, true);
    }
    const typed = typedFake(r.fake, { status: status.value, type: type.value, headers: headers.value, body: body.get() });
    if (typeof typed === 'string') throw new Error(typed);
    const w = await api('POST', '/api/mitm/fake', typed);
    if (w.error) throw new Error(said(w.error));
    return w;
  }
  function changed() {
    const k = kind.value, w = what.value;
    about.textContent = k === 'block' ? tx`The device gets an answer from Snake that says so, and the site gets nothing.`
      : k === 'change' ? tx`Something in what the device sends or the site answers becomes something else.`
        : tx`Snake answers in place of the site. You begin with the site's own answer, if it was kept.`;
    show(change, k === 'change'); show(answer, k === 'fake' && !!fake);
    findName.textContent = w === 'header' ? tx`Name of the header` : w === 'field' ? tx`Field##JSON` : tx`Text to look for`;
    find.placeholder = w === 'header' ? 'User-Agent' : w === 'field' ? 'user.name' : '';
    toName.textContent = w === 'header' ? tx`New value` : tx`Replace with`;
    show(toRow, !remove.checked); show(dotted, w === 'field'); show(wide, whole.value === '');
    noteInto();
    wrong.textContent = '';
    clearTimeout(timer);
    const mine = ++round, now = () => mine === round && open;
    timer = setTimeout(() => preview(now), 250); // while the person types nothing is asked
  }
  async function preview(now) {
    try {
      await learn();
      if (!now()) return;
      const r = await make(now);
      if (!now()) return;
      if (!r.line) { result.replaceChildren(); return; }
      const into = lists.find((l) => l.id === id), own = await added(api, r.line, into ? into.lines : [], into && into.hiss), all = own.lines.concat(into ? into.more : []);
      const c = contentOf(took, lists, id, into ? into.content : []);
      const t = await api('POST', '/api/mitm/try', { id: e.id, lines: all, content: c.rules, of: starsOf(all, into) });
      if (!now()) return;
      result.replaceChildren(el('div', { class: 'small' }, tx`The rule`), el('div', { class: 'mono tw:break-all', 'data-rule': '' }, shown(r.line.slice(0, 500))),
        ...(r.warning ? [el('div', { class: 'small tw:text-warn' }, shown(said(r.warning)))] : []),
        el('div', { class: 'small tw:mt-2' }, tx`Test##result`), el('div', null, trialView(t, all, c.rules, own.at)), ...c.note, ...untested(into));
    } catch (x) {
      if (now()) result.replaceChildren(el('div', { class: 'small tw:text-warn' }, shown(x.message)));
    }
  }
  const kids = [wrong, block(kind, about), el('div', { class: 'mono tw:block tw:break-all tw:mt-2' }, shown((e.method + ' ' + (e.scheme || 'https') + '://' + e.host + e.path).slice(0, 500))),
    block(whole, wide), el('label', { class: 'chk tw:mt-1.5' }, only, ' ' + tx`Only ${method} requests`), change, answer, intoBox, result];
  pickInto();
  changed();
  const ask = async () => {
    if (!await formBox(tx`New rule`, kids, { ok: tx`Save` })) { open = false; return null; }
    // Made again: what is shown may still be the one before the last letter.
    clearTimeout(timer); round++;
    try {
      await learn();
      const r = await make();
      if (r.line && id !== null) { open = false; return { id, line: r.line }; }
      wrong.textContent = r.line ? tx`Choose a policy` : tx`Fill in what the rule is to change.`;
    } catch (x) { wrong.textContent = shown(x.message); }
    return ask(); // with what was typed
  };
  return ask();
}

/** The rules of the policy that a list is of, where a line is "*": it stands for their sites. */
const starsOf = (lines, list) => list && list.of && lines.some((l) => isHiss(lines) ? l.includes('*') : /^\s*\*(\s+#.*)?\s*$/.test(l)) ? list.of : undefined;

/** Tries a list of sites and content rules, as they stand in the form, on one of the requests that the live viewer kept (events). own: its { id, lines, content }, lists: as in askRule. */
export function askTry(api, events, own, lists) {
  const kept = events.filter((e) => (e.req_headers || []).length && !e.again).reverse();
  const result = el('div', { class: 'tw:block tw:mt-2', 'aria-live': 'polite' });
  let round = 0;
  async function run(id) {
    const mine = ++round;
    try {
      const c = contentOf(await tookOf(api, id), lists, own.id, own.content);
      if (mine !== round) return;
      const t = await api('POST', '/api/mitm/try', { id, lines: own.lines, content: c.rules, of: starsOf(own.lines, own) });
      if (mine === round) result.replaceChildren(el('div', null, trialView(t, own.lines, c.rules)), ...c.note, ...untested(own));
    } catch (x) { if (mine === round) result.replaceChildren(el('div', { class: 'small tw:text-warn' }, shown(x.message))); }
  }
  if (kept.length) run(kept[0].id);
  const pick = kept.length ? select({ 'aria-label': tx`Request`, onchange: (ev) => run(Number(ev.target.value)) },
    options(kept.map((e) => [String(e.id), shown((e.method + ' ' + e.host + e.path).slice(0, 80))]), String(kept[0].id)))
    : el('div', null, tx`There is no request to test with. In the live viewer (Activity → Live viewer), press Watch, tick "Show content" and open a page of the site.`);
  return formBox(tx`Test rules`, [pick, result], { ok: tx`Done`, cancel: tx`Close` });
}
