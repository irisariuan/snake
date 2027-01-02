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
export function isNewer(rules) { return versionOf(rules) === '2.1'; }

// A line without texts and comments.
const bare = (l) => l.replace(/"(\\.|[^"\\])*"|'[^']*'/g, "''").replace(/(^|\s)#.*/, '').trim();
// What a line with @place says: [, place, '{' if it begins a block].
const placeIn = (l) => /^@place\s+(mitm|policy)\s*(\{?)$/.exec(bare(l));

/** Which lines of a text stand for MITM rules: true for those in "@place mitm", without the
 *  lines that begin and end a block. */
export function inMITM(ls) {
  let place = '', depth = 0, whole = false;
  return ls.map((l) => {
    const p = placeIn(l), b = bare(l);
    if (p) {
      place = p[1]; whole = !p[2]; depth = 0;
      return false;
    }
    if (place && !whole) {
      if (b[0] === '}' && --depth < 0) { place = ''; return false; }
      if (b.endsWith('{')) depth++;
    }
    return place === 'mitm';
  });
}

/** The lines of a text in version 2.1 that are MITM rules, or (mitm false) that are not. */
export function partOf(rules, mitm) {
  const ls = lines(rules), is = inMITM(ls);
  return ls.filter((l, i) => is[i] === mitm && !(mitm && !l.trim()));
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
  const ls = asBlocks(lines(rules)), is = inMITM(ls);
  while (ls.length && !ls[ls.length - 1].trim()) ls.pop();
  if (!ls.length) ls.push(NEWER);
  let begin = -1, end = -1;
  ls.forEach((l, i) => { const p = placeIn(l); if (p && p[1] === 'mitm') begin = i; });
  if (begin >= 0) for (end = begin + 1; end < ls.length && is[end];) end++;
  const more = add.map((l) => (l ? '  ' + l : l));
  if (begin >= 0 && bare(ls[end] || '')[0] === '}') return { lines: ls.slice(0, end).concat(more, ls.slice(end)), at: end };
  return { lines: ls.concat('', '@place mitm {', more, '}'), at: ls.length + 2 };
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

/** The lines of an editor's text to save: none when it only says the version. */
export function toSave(text) {
  const out = text.split('\n').map((l) => l.trimEnd());
  if (!out.some((l) => l && l !== HEAD && l !== NEWER)) return [];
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
