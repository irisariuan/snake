// MITM rule lists, on the Rule lists page: lines as in a policy's MITM card
// that several policies can use. A list can follow an address. What that has
// later waits here for the person's yes.
import { el, unseen } from './dom.js';
import { tx, said } from './i18n.js';
import { select, textInput, urlInput } from './controls.js';
import { shown } from './extensions.js';
import { NEWER, isHiss, isNewer, partOf } from './hiss.js';

const NAME = 100; // characters of a name that show
const LINES = 300; // lines of a new version that show at first

export function nameShown(name) { return shown(name.slice(0, NAME)); }

/** The policies that use a list. */
export function listUsers(cfg, name) { return cfg.policies.filter((p) => p.mitm_lists.includes(name)); }

/** The lines of a policy's MITM rule lists. */
export function listLines(cfg, p) { return p.mitm_lists.flatMap((n) => (cfg.mitm_lists.find((l) => l.name === n) || { lines: [] }).lines); }

/** The MITM lines that count for a policy: its own, then those of its lists. In version 2.1
 *  its own stand in its text. Rule lists in that version can have some too, which count for a
 *  policy in version 2 or 2.1 after a yes; waiting has those without one: [{ list, policy }]. */
export function siteLines(cfg, p, waiting = []) {
  const agreed = ((p.platform || {}).mitm_agreed || []).length > 0;
  const more = !agreed ? [] : cfg.rule_lists.filter((l) => p.lists.includes(l.name) && isNewer(l.domains) && !waiting.some((w) => w.list === l.name && w.policy === p.id)).flatMap((l) => partOf(l.domains, true));
  const own = isNewer(p.domains) && !p.mitm.length ? partOf(p.domains, true) : p.mitm.concat(listLines(cfg, p));
  const all = own.concat(more);
  return all.length && isHiss(p.domains) && !isHiss(all) ? [NEWER].concat(all) : all;
}

/** What a new version changes. opened: it no longer leaves all alone that the other does. */
export function changes(from, to) {
  const was = new Set(from), now = new Set(to);
  const removed = from.filter((l) => !now.has(l));
  // The first line that fits counts, so the order of what stays matters too.
  const stays = from.filter((l) => now.has(l)), still = to.filter((l) => was.has(l));
  return { added: to.filter((l) => !was.has(l)), removed, opened: removed.some((l) => l.startsWith('!')),
    reordered: stays.length !== still.length || stays.some((l, i) => l !== still[i]) };
}

/** Has the policies of cfg use a list by its new name. */
export function renamed(policies, old, name) {
  policies.forEach((p) => { p.mitm_lists = p.mitm_lists.map((n) => (n === old ? name : n)); });
}

function rules(lines) { return lines.filter((l) => l[0] !== '#').length; }
function rulesOf(l) { const n = rules(l.lines); return n === 1 ? tx`1 rule` : tx`${n} rules`; }

/** The lists to choose from, for the policy editor. */
export function choices(cfg) {
  return cfg.mitm_lists.map((l) => ({ id: l.name, label: nameShown(l.name),
    detail: rulesOf(l) + (l.description ? ' · ' + shown(l.description) : '') + (l.waiting ? ' · ' + tx`a new version waits for your yes under Library → Rule lists` : '') }));
}

/** What the editor of a MITM rule list starts with: r is the daemon's answer to a text. */
export function draftOf(r, name, source) {
  const l = r.file;
  return { old: '', name: l.name || name, description: l.description || '', source: /^https:/i.test(source || '') ? source : '', text: (l.lines || []).join('\n'), left: r };
}

const HEADER = '# snake rules v1';
const META = /^(?:#\s*)?@(name|description|source)\b(.*)$/;
/** A version 1 rule file as { name, description, source, body }. */
function apart(text) {
  const d = { name: '', description: '', source: '' }, body = [];
  text.split('\n').forEach((l) => {
    const m = META.exec(l.trim());
    if (m) d[m[1]] = m[2].trim(); else if (l.trim() !== HEADER) body.push(l);
  });
  d.body = body.join('\n').replace(/^\n+|\s+$/g, '');
  return d;
}
function fileText(d, body) {
  return [HEADER, '@name ' + d.name, '@description ' + d.description].concat(d.source.trim() ? '@source ' + d.source.trim() : []).join('\n') + '\n\n' + body.replace(/\n*$/, '') + '\n';
}

/* A new list can change its kind in the editor, with what was typed so far. What the daemon
 * read from a file as rules (le.read) has lost lines that mean something in the MITM card,
 * such as "!bank.example # never": only the daemon's own reading for that card (le.mitm, or
 * le.refused: why there is none) may become a list for it, and only while the rules are
 * as they were read (le.read: their text). */

/** Why the rule list le cannot become one for the MITM card; '': it can. */
export function staysRules(le, text) {
  if (le.read == null) return '';
  const now = apart(text).body, was = apart(le.read).body;
  if (!now && was) return ''; // begun again: nothing is left to lose
  if (now !== was || !(le.mitm || le.refused)) return tx`This list was read as rules for sites, and then changed. Import it again to use it in the MITM card.`;
  return le.refused ? tx`This cannot be a list for the MITM card: ${said(le.refused)}` : '';
}
export function toMITM(le, text) {
  const { body, ...meta } = apart(text), changed = le.changed || false;
  if (le.read != null && body === apart(le.read).body) {
    // An address that the file names by itself does not take the place of its own.
    if (meta.source === apart(le.read).source) meta.source = le.mitm.source;
    return { ...le.mitm, ...meta, changed, rules: { ...le, text } };
  }
  return { old: '', ...meta, text: body.split('\n').map((l) => l.trim()).filter(Boolean).join('\n'), changed };
}
export function toRules(d, text) {
  const le = d.rules;
  if (le && text === le.mitm.text) return { ...le, text: fileText(d, apart(le.text).body), changed: d.changed };
  return { orig: '', text: fileText(d, text), changed: d.changed };
}

/** In the editor of a new list: the card of a policy that it is for. */
export function kindRow(mitm, change) {
  const sel = select({ id: 'list-kind', 'aria-label': tx`Used in`, onchange: () => change() },
    [['', tx`the rules of a policy`], ['mitm', tx`the MITM card of a policy`]].map(([v, t]) => el('option', { value: v, selected: !!v === mitm }, t)));
  return el('div', { class: 'row tw:mb-1.5' }, el('span', { class: 'small' }, tx`Used in`), sel);
}

/** The MITM rule lists as rows of the table of all lists. */
export function mitmRows(h) {
  const { state, btn } = h, cfg = state.cfg;
  return cfg.mitm_lists.map((l) => {
    const users = listUsers(cfg, l.name), n = rules(l.lines);
    return el('tr', { 'data-list': l.name },
      el('td', null, el('b', null, nameShown(l.name)), l.description ? el('div', { class: 'small muted' }, shown(l.description)) : null,
        l.waiting ? el('div', { class: 'small tw:text-warn' }, tx`A new version waits for your yes.`, ' ',
          btn(tx`Review…`, () => { state.mitmReview = l.name; h.render(); }, 'btn-sm')) : null),
      el('td', { class: 'small' }, n === 1 ? tx`1 MITM rule` : tx`${n} MITM rules`),
      el('td', { class: 'small' }, users.map((p) => p.name).join(', ') || el('span', { class: 'muted' }, tx`unused`)),
      el('td', { class: 'small mono' }, shown(l.source || '')),
      el('td', { class: 'row' },
        btn(tx`Edit`, () => { state.mitmEdit = { old: l.name, name: l.name, description: l.description || '', source: l.source || '', text: l.lines.join('\n') }; h.render(); window.scrollTo(0, 0); }),
        l.source ? btn(tx`Refresh`, () => look(l.name)) : null,
        btn(tx`Delete`, () => {
          if (users.length) { h.toast(tx`A policy uses this list: take it out there first.`); return; }
          h.ask(tx`Delete rule list ${nameShown(l.name)}?`, () => {
            h.api('DELETE', '/api/mitm/lists?name=' + encodeURIComponent(l.name)).then((r) => { h.adopt(r); h.render(); }).catch(h.failed);
          }, { ok: tx`Delete`, danger: true });
        }, 'danger')));
  });

  function look(name) {
    h.api('POST', '/api/mitm/lists/look', { name }).then((r) => {
      h.adopt(r);
      const now = state.cfg.mitm_lists.find((x) => x.name === name);
      h.toast([now && now.waiting ? tx`A new version waits for your yes.` : tx`Nothing new.`, leftOut(r)].filter(Boolean).join(' '));
      h.render();
    }).catch(h.failed);
  }
}

/** Below the table: what there is to know about MITM rule lists, and the new version that is looked at. */
export function mitmBelow(b, h) {
  const { state } = h, lists = state.cfg.mitm_lists;
  if (!lists.length) return;
  b.appendChild(el('p', { class: 'muted small' }, tx`A list for the MITM card with a web address is looked at about once a day while interception is on. A new version is not used until you say so.`));
  const l = lists.find((x) => x.name === state.mitmReview && x.waiting);
  if (l) b.appendChild(review(l, h));
}

function leftOut(r) {
  const n = r.left_out_count;
  return !n ? '' : n === 1 ? tx`1 line could not be used and was left out.` : tx`${n} lines could not be used and were left out.`;
}

// What a new version changes, for the person's yes.
function review(l, h) {
  const { state, btn } = h, d = changes(l.lines, l.waiting.lines);
  const box = el('div', { class: 'card tw:mt-2.5', id: 'mitm-review' }, el('b', null, tx`New version of ${nameShown(l.name)}`),
    el('p', { class: 'small muted' }, tx`Snake uses the version you have until you choose. The rules decide whose secure traffic Snake can read and change.`),
    d.opened ? el('p', { class: 'small tw:text-warn' }, tx`It no longer leaves everything alone that your version does: see the removed lines with !.`) : null,
    d.reordered ? el('p', { class: 'small' }, tx`The order of the rules is different, or how often one is there: see the whole new version below.`) : null);
  function part(title, mark, lines) {
    if (!lines.length) return;
    // Whole, however long: this is what the person says yes to.
    const list = el('div', { class: 'xt-code', tabindex: '0', role: 'group', 'aria-label': title, style: 'max-height:260px' });
    const row = (t) => el('div', { class: mark === '+' ? 'xt-new' : mark ? 'xt-gone' : null }, el('span', { class: 'xt-no' }, mark), shown(t));
    lines.slice(0, LINES).forEach((t) => list.appendChild(row(t)));
    box.append(el('div', { class: 'f' }, title), list);
    if (lines.length > LINES) {
      const all = btn(tx`Show all ${lines.length}`, () => { lines.slice(LINES).forEach((t) => list.appendChild(row(t))); all.remove(); }, 'btn-sm');
      box.appendChild(all);
    }
  }
  part(tx`Added lines`, '+', d.added);
  part(tx`Removed lines`, '-', d.removed);
  if (d.reordered) part(tx`Rules`, '', l.waiting.lines);
  // Only to what is on the screen: another version may wait by now.
  const answer = (yes) => h.api('POST', '/api/mitm/lists/answer', { name: l.name, mark: l.waiting.mark, yes })
    .then((r) => { state.mitmReview = ''; h.adopt(r); h.render(); }).catch(h.failed);
  box.appendChild(el('div', { class: 'row tw:mt-2.5' }, btn(tx`Use new version`, () => answer(true), 'pri'), btn(tx`Keep mine`, () => answer(false)),
    btn(tx`Cancel`, () => { state.mitmReview = ''; h.render(); })));
  return box;
}

/** The editor of state.mitmEdit, in the place of the page. */
export function editMITMList(b, h) {
  const { state, btn } = h, d = state.mitmEdit;
  const field = (key, label, input) => { input.oninput = () => { d[key] = input.value; d.changed = true; }; return [el('label', { class: 'f', for: input.id }, label), input]; };
  const ed = h.ruleEditor({ sites: true, old: true, of: () => ({}), id: 'mitm-list-rules', height: 360, value: d.text, placeholder: 'example.com\n!~bank', onChange: (v) => { d.text = v; d.changed = true; } });
  function save() {
    if (d.saving) return;
    if (!d.name.trim()) { h.toast(tx`Name required`); return; }
    d.saving = true;
    const text = d.text = ed.get(), old = d.old, name = d.name.trim();
    // Also the policies on this page, saved or not, follow the new name.
    const follow = () => { if (old && old !== name) renamed(state.cfg.policies.concat(state.edit ? [state.edit.p] : []), old, name); };
    h.api('PUT', '/api/mitm/lists', { old, name, description: d.description, source: d.source.trim(), text }).then((r) => {
      follow();
      h.adopt(r);
      if (state.mitmEdit === d) state.mitmEdit = null;
      h.toast(tx`Saved rule list ${nameShown(name)} and applied`);
      h.render();
    }).catch((e) => {
      d.saving = false;
      if (e.body && e.body.config) { follow(); d.old = name; } // saved, but not applied
      h.failed(e);
    });
  }
  const back = () => { state.mitmEdit = null; h.render(); };
  const left = d.left && d.left.left_out_count ? el('div', { class: 'small tw:text-warn', id: 'mitm-left-out' }, leftOut(d.left),
    d.left.left_out.slice(0, 20).map((x) => el('div', null, tx`line ${x.line}: ${shown(said(x.error))}`, ' ', el('span', { class: 'mono muted' }, shown(x.text))))) : null;
  b.append(el('h3', null, d.old ? tx`Edit rule list ${nameShown(d.old)}` : tx`New rule list`),
    d.old ? '' : kindRow(true, () => { if (!d.saving) { state.listEdit = toRules(d, ed.get()); state.mitmEdit = null; } h.render(); }),
    ...field('name', tx`Name`, textInput({ id: 'mitm-list-name', value: d.name })),
    ...field('source', tx`Web address (optional)`, urlInput({ id: 'mitm-list-source', value: d.source, size: 50, placeholder: 'https://example.com/list.txt' })),
    el('div', { class: 'small muted' }, tx`With a web address, Snake looks for a new version about once a day. It is not used until you say so.`),
    el('label', { class: 'f', for: 'mitm-list-rules' }, tx`Rules`),
    el('div', { class: 'small muted tw:mb-1.5' }, tx`One rule per line, as in the MITM card of a policy. !name leaves a site alone in every policy that uses this list. Read a list from the web before you save it: its rules decide whose secure traffic Snake can read and change.`));
  if (left) b.appendChild(left);
  if (shown(d.text) !== d.text) b.appendChild(el('div', { class: 'small tw:text-warn' }, tx`There are characters in it that do not show. A line may do something else than it seems to.`));
  b.append(ed.el, el('div', { class: 'row tw:mt-2.5' },
    btn(tx`Back`, () => { if (d.changed || (!d.old && d.text)) h.ask(tx`Discard unsaved changes to this list?`, back, { ok: tx`Discard`, danger: true }); else back(); }),
    el('span', { id: 'mitm-list-save' }, btn(tx`Save & apply`, save, 'pri'))));
}
