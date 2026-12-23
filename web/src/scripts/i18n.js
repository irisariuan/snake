// The page's languages. The code holds the English texts; they are the
// keys of their translations (web/i18n). The daemon serves the texts of
// the browser's language as window.SNAKE_LANG before this script runs
// (GET /lang.js); without it, or without a translation, a text stays
// English.
const LANG = (typeof window !== 'undefined' && window.SNAKE_LANG) || {};
const APP = LANG.app || {};
const DAEMON = LANG.daemon || {};

/** The language of the texts, for <html lang> and for dates: "en", "ja", ... */
export const lang = LANG.lang || 'en';

// A text's outer spaces join it to its neighbours and are no part of the
// key. Next to Chinese and Japanese punctuation there is no space.
const WIDE = /^zh|^ja/.test(lang);
function look(key) {
  const m = /^(\s*)([\s\S]*?)(\s*)$/.exec(key);
  const t = APP[m[2]];
  // "never##expires": the part behind ## tells two meanings of a text apart.
  if (t === undefined) return key.replace(/##[^{}]*$/, '');
  return (WIDE && /^[（，。、：；]/.test(t) ? m[1].replace(/^ $/, '') : m[1]) + t +
    (WIDE && /[）。，、：；]$/.test(t) ? m[3].replace(/^ $/, '') : m[3]);
}
function keyOf(strings) { return strings.reduce((k, s, i) => k + '{' + (i - 1) + '}' + s); }

/** tx`Delete ${name}?` is that text in the page's language. */
export function tx(strings, ...values) {
  if (!values.length) return look(strings[0]);
  return look(keyOf(strings)).replace(/\{(\d)\}/g, (_, n) => String(values[n]));
}

/** Like tx, for a sentence with elements in it: gives a list for el(). */
export function txn(strings, ...values) {
  return look(keyOf(strings)).split(/(\{\d\})/).filter(Boolean)
    .map((p) => (/^\{\d\}$/.test(p) ? values[p[1]] : p));
}

// The daemon always answers in English. Its texts are listed in
// web/i18n/daemon.txt, with {0}, {1}, ... where values go.
let patterns = null;
function compile() {
  patterns = Object.keys(DAEMON).filter((k) => /\{\d\}/.test(k)).map((k) => {
    const order = [];
    const re = k.split(/(\{\d\})/).map((p) => {
      if (/^\{\d\}$/.test(p)) { order.push(p[1]); return '([\\s\\S]*?)'; }
      return p.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');
    }).join('');
    return { re: new RegExp('^' + re + '$'), order, to: DAEMON[k], size: k.replace(/\{\d\}/g, '').length,
      // The longest fixed piece: quicker to look for than the pattern.
      has: k.split(/\{\d\}/).reduce((a, b) => (b.length > a.length ? b : a)) };
  }).sort((a, b) => b.size - a.size); // the most exact one first
}

// The status is asked for again every few seconds, mostly with the same texts.
const done = new Map();

/**
 * A text from the daemon in the page's language. A value in it can be a
 * text of its own ("tunnel wgx1: connection refused"); names and what is
 * not in the list stay as they are.
 */
export function said(text) {
  if (!text || typeof text !== 'string' || lang === 'en') return text;
  let t = done.get(text);
  if (t === undefined) {
    if (done.size >= 1000) done.clear();
    done.set(text, t = find(text, 0));
  }
  return t;
}

function find(text, depth) {
  // Below the top, one word is more likely a name than a text.
  if (DAEMON[text] !== undefined && (!depth || / /.test(text))) return DAEMON[text];
  if (depth > 5 || !/ /.test(text)) return text;
  // Several texts at once.
  const all = (sep) => {
    const parts = text.split(sep);
    if (parts.length < 2) return null;
    const out = parts.map((p) => find(p, depth + 1));
    return out.every((o, i) => o !== parts[i]) ? out.join(sep) : null;
  };
  const list = all(' | ') || all('; ');
  if (list) return list;
  if (!patterns) compile();
  for (const p of patterns) {
    if (!text.includes(p.has)) continue;
    const m = p.re.exec(text);
    if (!m) continue;
    const v = [];
    p.order.forEach((n, i) => { v[n] = find(m[i + 1], depth + 1); });
    return p.to.replace(/\{(\d)\}/g, (_, n) => v[n]);
  }
  // Wrapped errors: "reading the file: no such file".
  const i = text.indexOf(': ');
  if (i > 0) {
    const a = text.slice(0, i), b = text.slice(i + 2);
    const ta = find(a, depth + 1), tb = find(b, depth + 1);
    if (ta !== a || tb !== b) return ta + (WIDE ? '：' : ': ') + tb;
  }
  return text;
}
