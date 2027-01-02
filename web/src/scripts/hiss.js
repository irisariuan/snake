// Rules in version 2, called Hiss, as the editors show them. What a rule means,
// its colours and its suggestions come from the daemon (snake-hiss): here is only
// what has to be there between two of its answers.

export const HEAD = '@rules 2';
/** From this version on a policy has one text: its MITM rules stand in "@place mitm { }". */
export const NEWER = '@rules 2.1';

const lines = (rules) => (Array.isArray(rules) ? rules.join('\n') : String(rules)).replace(/^\ufeff/, '').split('\n');

/** Whether rules, a text or its lines, are in Hiss (hiss.Headed). */
export function isHiss(rules) {
  const first = lines(rules).find((l) => l.trim());
  return !!first && first.trim().startsWith('@rules');
}

/** The version of rules: '1', '2' or '2.1', which also stands for a later one (config.IsNewer). */
export function versionOf(rules) {
  const first = (lines(rules).find((l) => l.trim()) || '').trim();
  return !first.startsWith('@rules') ? '1' : first.split(/\s+/).join(' ') === HEAD ? '2' : '2.1';
}
/** The number of the version as the text says it: '2.2' where versionOf says '2.1'. */
export function numberOf(rules) { return isNewer(rules) ? (lines(rules).find((l) => l.trim()) || '').trim().split(/\s+/)[1] || '2.1' : versionOf(rules); }
/** The version as an editor's choice has it: versionOf, with '2.2' for that and later ones. */
export function choiceOf(rules) { return namesLists(rules) ? '2.2' : versionOf(rules); }
export function isNewer(rules) { return versionOf(rules) === '2.1'; }

/** Whether rules are in version 2.2 or a later one: their text then names its rule lists. */
export function namesLists(rules) {
  const first = (lines(rules).find((l) => l.trim()) || '').trim().split(/\s+/);
  return first[0] === '@rules' && first.length > 1 && first[1] !== '2' && first[1] !== '2.1';
}

const quoted = (n) => '"' + n.replace(/["\\]/g, '\\$&') + '"';
const named = (q) => (q[0] === "'" ? q.slice(1, -1) : q.slice(1, -1).replace(/\\(.)/g, '$1'));
// A line with another text for each use list "Name" in it: to(name, what is before it, its text).
const eachUse = (l, to) => l.replace(USE, (all, before, name) => (name ? to(named(name), before, all) : all));

/** The rule lists that a text in version 2.2 names, each once. */
export function listsIn(rules) {
  const out = [];
  lines(rules).forEach((l) => eachUse(l, (n, before, all) => { if (!out.includes(n)) out.push(n); return all; }));
  return out;
}

/** A text in version 2.2 that names these rule lists: new ones stand at its end, for
 *  everything; the lines of those that it has stay where they are. had: what it names now. */
export function withLists(rules, names, had) {
  const out = lines(rules).flatMap((l) => {
    const left = eachUse(l, (n, before, all) => (names.includes(n) ? all : ''));
    return left === l || left.trim() && left.trim()[0] !== '#' ? left.trimEnd() : [];
  });
  const more = names.filter((n) => !had.includes(n)).map((n) => ['use', 'list', quoted(n)].join(' '));
  if (!more.length) return out.join('\n');
  const ls = asBlocks(out);
  while (ls.length && !ls[ls.length - 1].trim()) ls.pop();
  return ls.concat(more).join('\n') + '\n';
}

/** A text in version 2.2 with another name for a rule list. */
export function renamedList(rules, from, to) {
  return lines(rules).map((l) => eachUse(l, (n, before, all) => (n === from ? before + quoted(to) : all))).join('\n');
}

// A line with spaces in place of comments and something else for texts and regular
// expressions, whose braces are none: each character keeps its place.
const HIDES = /"(?:\\.|[^"\\])*"|'[^']*'|(^|[\s(|,!=:{])\/(?:\\.|\[(?:\\.|[^\]\\])*\]|[^/\\[])+\/|(?:^|\s)#.*/g;
// use list "Name" [, its beginning, the name], or what it could only seem to stand in.
const USE = new RegExp(/(\buse\s+list\s+)("(?:\\.|[^"\\])*"|'[^']*')/.source + '|' + HIDES.source, 'g');
const mask = (l) => l.replace(HIDES, (t, before) => (before !== undefined ? before + "'".repeat(t.length - before.length) : /^\s*#/.test(t) ? ' '.repeat(t.length) : "'".repeat(t.length)));
// What a line with @place says: [, place, '{' if it begins a block].
const placeIn = (l) => /^@place\s+(mitm|policy|app)\s*(\{?)$/.exec(mask(l).trim());

// Where each part of a text goes. lines: for each line its parts { mitm, from, to }, without
// what begins and ends a block; ends: where each MITM block ends, { line, at }.
function placed(ls) {
  let place = '', whole = false, depth = 0;
  const ends = [];
  return { ends, lines: ls.map((l, i) => {
    const m = mask(l), parts = [];
    const add = (from, to) => { if (!(from || to < l.length) || m.slice(from, to).trim()) parts.push({ mitm: place === 'mitm', from, to }); };
    for (let at = 0; ;) {
      const p = place && !whole ? null : /^\s*@place\s+(mitm|policy|app)\s*(\{|$)/.exec(m.slice(at));
      if (p) {
        place = p[1]; whole = !p[2]; depth = 0; at += p[0].length;
        if (whole || !m.slice(at).trim()) break;
        continue;
      }
      let to = at;
      if (place && !whole) for (; to < m.length; to++) { if (m[to] === '{') depth++; else if (m[to] === '}' && --depth < 0) break; }
      else to = m.length;
      add(at, to);
      if (to === m.length) break;
      if (place === 'mitm') ends.push({ line: i, at: to });
      place = ''; at = to + 1;
      if (!m.slice(at).trim()) break;
    }
    return parts;
  }) };
}

/** Which lines of a text have MITM rules: those in "@place mitm". */
export function inMITM(ls) { return placed(ls).lines.map((parts) => parts.some((p) => p.mitm)); }

/** The lines of a text in version 2.1 that are MITM rules, or (mitm false) that are not. */
export function partOf(rules, mitm) {
  const ls = lines(rules);
  return placed(ls).lines.flatMap((parts, i) => parts.filter((p) => p.mitm === mitm).map((p) => ls[i].slice(p.from, p.to))).filter((l) => !mitm || l.trim());
}

// A text whose first line says where all of it goes, with a block for that: only so can
// rules for the other place stand beside it.
function asBlocks(ls) {
  const at = ls.findIndex((l) => { const p = placeIn(l); return p && !p[2]; });
  if (at < 0) return ls;
  const rest = ls.slice(at + 1);
  while (rest.length && !rest[rest.length - 1].trim()) rest.pop();
  return ls.slice(0, at).concat('@place ' + placeIn(ls[at])[1] + ' {', rest, '}');
}

/** A text in version 2.1 with more MITM rules, behind those of its last block: { lines, at: where they are }. */
export function withMITM(rules, add) {
  const ls = asBlocks(lines(rules)), end = placed(ls).ends.pop(), more = add.map((l) => (l ? '  ' + l : l));
  while (ls.length && !ls[ls.length - 1].trim()) ls.pop();
  if (!ls.length) ls.push(NEWER);
  if (!end) return { lines: ls.concat('', '@place mitm {', more, '}'), at: ls.length + 2 };
  const line = ls[end.line], before = line.slice(0, end.at);
  return before.trim() ? { lines: ls.slice(0, end.line).concat(before.trimEnd(), more, line.slice(end.at), ls.slice(end.line + 1)), at: end.line + 1 }
    : { lines: ls.slice(0, end.line).concat(more, ls.slice(end.line)), at: end.line };
}

/** What to add to a text in version 2.1 for another one in version 2 or 2.1: without its
 *  first line, and with a block where that says where the rules go. */
export function toAdd(text) { return asBlocks(bodyOf(text).split('\n')).join('\n'); }

/** A text in version 2.1 with another one behind it. */
export function joined(text, more) { return asBlocks(text.replace(/\n*$/, '').split('\n')).join('\n') + '\n\n' + toAdd(more); }

/** The marks of what a person said yes to (agreed), for the MITM rules that rule lists have
 *  now ([{ list, mark }]): a yes stays while only the policy's own sites change, as on the
 *  router (config.KeepYes). A mark is that of the rules, then "-" and that of the sites. */
export function keptYes(agreed, now) {
  const rulesOf = (m) => m.split('-')[0];
  return agreed.concat(now.map((l) => l.mark).filter((m) => !agreed.includes(m) && agreed.some((a) => rulesOf(a) === rulesOf(m))));
}

/** How many lines say something: not the version, comments or a closing }. */
export function countRules(rules) {
  const v2 = isHiss(rules);
  return lines(rules).filter((l) => { l = l.trim(); return l && l[0] !== '#' && !(v2 && (l[0] === '@' || l === '}')); }).length;
}

/** The lines of an editor's text to save: none when it only says the version, which stays
 *  with lists: a policy that has only rule lists says with it which ones it can use. */
export function toSave(text, lists) {
  const out = text.split('\n').map((l) => l.trimEnd());
  if (!out.some((l) => l && (lists || !/^@rules \S+$/.test(l)))) return [];
  while (!out[0]) out.shift();
  while (!out[out.length - 1]) out.pop();
  return out;
}

const about = /^\s*#\s*@(name|description|source)\b/;

/** A rule file in Hiss (formatHiss in the daemon): what is told about it are comments below the first line. */
export function fileOf(f) {
  const rules = f.domains.slice();
  while (rules.length && !rules[0].trim()) rules.shift();
  const told = ['name', 'description', 'source'].filter((k) => (f[k] || '').trim()).map((k) => '# @' + k + ' ' + f[k].trim().split(/\s+/).join(' '));
  return [rules[0] || HEAD].concat(told, rules.slice(1)).join('\n').replace(/\n*$/, '\n');
}

/** The rules of a file in Hiss without its first line and what is told about it: to go on another text with. */
export function bodyOf(text) {
  const ls = lines(text);
  while (ls.length && !ls[0].trim()) ls.shift();
  if (isHiss(ls)) ls.shift();
  while (ls.length && about.test(ls[0])) ls.shift();
  return ls.join('\n').replace(/^\n+/, '');
}

/** A rule file, in either version, with this name if it has none. */
export function withName(text, name) {
  if (!name) return text;
  if (isHiss(text)) return /^\s*#\s*@name\s+\S/m.test(text) ? text : text.replace(/^(\ufeff?\s*@rules.*)(\n|$)/, (_, first) => first + '\n# @name ' + name + '\n');
  return /^@name /m.test(text) ? text : text.replace('# snake rules v1\n', () => '# snake rules v1\n@name ' + name + '\n');
}

// The parts [start, length, kind] of a line that was old and is now.
function moved(parts, old, now) {
  let a = 0, b = 0;
  const most = Math.min(old.length, now.length);
  while (a < most && old[a] === now[a]) a++;
  while (b < most - a && old[old.length - 1 - b] === now[now.length - 1 - b]) b++;
  const by = now.length - old.length, tail = old.length - b, out = [];
  for (const [at, len, kind] of parts) {
    const end = at + len;
    if (end <= a && !(end === a && a === tail && by > 0 && kind !== 'sign')) out.push([at, len, kind]);
    else if (at >= tail) out.push([at + by, len, kind]);
    else if (at <= a) { // it goes on through what was typed
      const stop = end >= tail ? end + by : a;
      if (stop > at) out.push([at, stop - at, kind]);
    } else if (end > tail) out.push([tail + by, end - tail, kind]);
  }
  return out;
}

/** The colours of a text while the daemon has not read it yet: those that it gave
 *  for another one (was: { lines, colours }), as far as they are alike. */
export function coloursFor(now, was) {
  if (!was || !was.colours) return now.map(() => []);
  const old = was.lines, most = Math.min(old.length, now.length);
  let a = 0, b = 0;
  while (a < most && old[a] === now[a]) a++;
  while (b < most - a && old[old.length - 1 - b] === now[now.length - 1 - b]) b++;
  return now.map((l, i) => {
    if (i < a) return was.colours[i];
    if (i >= now.length - b) return was.colours[i - now.length + old.length];
    return i < old.length - b ? moved(was.colours[i], old[i], l) : [];
  });
}

const CLASS = { comment: 'com', keyword: 'kw', sign: 'op', site: 'dom', address: 'num', regex: 're', value: 'num', text: 'str', escape: 'op',
  name: 'dir', function: 'dir', type: 'kw', trigger: 'sess', fact: 'kw', action: 'sess', argument: 'dir', mistake: 'neg' };

/** A line in pieces [class, text]; '' is plain. */
export function pieces(line, parts) {
  const out = [], add = (cls, t) => { if (t) out.push([cls, t]); };
  let at = 0;
  for (const [from, len, kind] of parts) {
    if (from < at) continue;
    add('', line.slice(at, from));
    const t = line.slice(from, at = from + len);
    if (kind === 'site') t.split(/(\*+)/).forEach((p) => add(p[0] === '*' ? 'wild' : 'dom', p));
    else add(kind === 'action' && t === 'drop' || kind === 'sign' && t === '!' ? 'drop' : CLASS[kind] || '', t);
  }
  add('', line.slice(at));
  return out;
}

/** Whether a text says nothing, not even in a comment, but its version and what it is called. */
export function isBlank(text) { return lines(text).every((l) => { l = l.trim(); return !l || l.startsWith('@rules') || l === '# snake rules v1' || /^(#\s*)?@(name|description|source)\b/.test(l); }); }

// The rules of a text, without texts and comments, each by itself also when blocks are on one line.
const cut = (rules) => lines(rules).flatMap((l) => l.replace(/"(\\.|[^"\\])*"|'[^']*'/g, "''").replace(/(^|\s)#.*/, '').split(/[{}]/)).map((l) => l.trim()).filter(Boolean);

/** The rules of a MITM tab in Hiss that open sites, roughly: not const, if and the like. */
export function openedByHiss(rules) { return cut(rules).filter((l) => !/^([#@!]|(const|var|fn|if|else|use|global|local|sequence)\b)/.test(l)); }

/** What a MITM tab in Hiss opens, as opens() of sitelines.js says it. In doubt more
 *  than it does, not less; only a regular expression counts as one line, whatever it fits. */
export function opensInHiss(rules) {
  const all = cut(rules), asks = all.filter((l) => l[0] !== '!').map((l) => l.split('->')[0]), has = (re) => asks.some((l) => re.test(l));
  return { every: has(/(^|[\s(|,=:])\*\*(?=$|[\s),|/])/) || has(/\bnot\b/), named: has(/(^|[\s(|,=:])\*(?=$|[\s),|/])/),
    count: openedByHiss(rules).length, out: all.filter((l) => l[0] === '!').length };
}
