// MITM rule lists, on the Rule lists page: lines as in a policy's MITM card
// that several policies can use. A list can follow an address. What that has
// later waits here for the person's yes.
import { el, unseen } from './dom.js';
import { tx, said } from './i18n.js';
import { textInput, urlInput } from './controls.js';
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

/** The section below the rule lists. */
export function viewMITMLists(b, h) {
  const { state, btn } = h, cfg = state.cfg;
  const box = el('div', { id: 'mitm-rule-lists' }, el('h3', null, tx`MITM rule lists (experimental)`),
    el('p', { class: 'muted small' }, tx`Rules for the MITM card that several policies can use: choose them in that card. A list with a web address is looked at about once a day while interception is on. A new version is not used until you say so.`));
  b.appendChild(box);
  const address = urlInput({ placeholder: 'https://example.com/list.txt', size: 40, 'aria-label': tx`Address of a list of MITM rules` });
  function read(from, name, source) {
    h.api('POST', '/api/mitm/lists/read', from).then((r) => {
      const l = r.file;
      edit({ old: '', name: l.name || name, description: l.description || '', source: source || '', text: (l.lines || []).join('\n'), left: r });
    }).catch((e) => h.toast(e.message));
  }
  box.appendChild(el('div', { class: 'row tw:mb-2.5' },
    btn(tx`+ New MITM rule list`, () => edit({ old: '', name: '', description: '', source: '', text: '' }), 'pri'),
    btn(tx`Import file…`, () => h.pickFile((text, file) => read({ text }, file.replace(/\.[^.]+$/, '')))),
    address, btn(tx`Import URL`, () => {
      const url = address.value.trim();
      if (url) read({ url }, url.replace(/[?#].*/, '').replace(/^.*\//, '').replace(/\.[^.]+$/, ''), url);
    })));
  function edit(draft) { state.mitmEdit = draft; h.render(); window.scrollTo(0, 0); }

  if (!cfg.mitm_lists.length) { box.appendChild(el('p', { class: 'muted' }, tx`No MITM rule lists yet.`)); return; }
  box.appendChild(el('div', { class: 'scroll' }, el('table', null,
    el('tr', null, [tx`List`, tx`Contents`, tx`Used by`, tx`Source`, unseen(tx`Actions`)].map((t) => el('th', null, t))),
    cfg.mitm_lists.map((l) => {
      const users = listUsers(cfg, l.name);
      return el('tr', { 'data-list': l.name },
        el('td', null, el('b', null, nameShown(l.name)), l.description ? el('div', { class: 'small muted' }, shown(l.description)) : null,
          l.waiting ? el('div', { class: 'small tw:text-warn' }, tx`A new version waits for your yes.`, ' ',
            btn(tx`Review…`, () => { state.mitmReview = l.name; h.render(); }, 'btn-sm')) : null),
        el('td', { class: 'small' }, rulesOf(l)),
        el('td', { class: 'small' }, users.map((p) => p.name).join(', ') || el('span', { class: 'muted' }, tx`unused`)),
        el('td', { class: 'small mono' }, shown(l.source || '')),
        el('td', { class: 'row' },
          btn(tx`Edit`, () => edit({ old: l.name, name: l.name, description: l.description || '', source: l.source || '', text: l.lines.join('\n') })),
          l.source ? btn(tx`Refresh`, () => look(l.name)) : null,
          btn(tx`Delete`, () => {
            if (users.length) { h.toast(tx`A policy uses this list: take it out there first.`); return; }
            h.ask(tx`Delete the MITM rule list ${nameShown(l.name)}?`, () => {
              h.api('DELETE', '/api/mitm/lists?name=' + encodeURIComponent(l.name)).then((r) => { h.adopt(r); h.render(); }).catch(h.failed);
            }, { ok: tx`Delete`, danger: true });
          }, 'danger')));
    }))));
  const l = cfg.mitm_lists.find((x) => x.name === state.mitmReview && x.waiting);
  if (l) box.appendChild(review(l, h));

  function look(name) {
    h.api('POST', '/api/mitm/lists/look', { name }).then((r) => {
      h.adopt(r);
      const now = state.cfg.mitm_lists.find((x) => x.name === name);
      h.toast([now && now.waiting ? tx`A new version waits for your yes.` : tx`Nothing new.`, leftOut(r)].filter(Boolean).join(' '));
      h.render();
    }).catch(h.failed);
  }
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
      h.toast(tx`Saved the MITM rule list ${nameShown(name)}`);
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
  b.append(el('h3', null, d.old ? tx`MITM rule list ${nameShown(d.old)}` : tx`New MITM rule list`),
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
