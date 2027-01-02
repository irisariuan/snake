// The texts of the web UI and their translations (README.md here).
//
//   node i18n/phrases.mjs            write the language files again: sorted,
//                                    without texts that are gone
//   node i18n/phrases.mjs --missing  print the texts without a translation
//
// check() is what src/scripts/i18n.test.js runs.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseAst } from 'vite';

const WEB = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SRC = path.join(WEB, 'src');
const LANG_DIR = path.join(WEB, '../internal/webui/lang');
export const LANGS = ['zh-Hans', 'zh-Hant', 'ja', 'ko'];

// Strings with words in them that nobody reads as a sentence, or that are
// the same in every language: code, commands and examples of files.
const NOT_TEXTS = [
  /^(tw:|btn|danger |small|badge|row|b-|muted|card|mono|t-|banner|sr-only|kind|pick|tun-|dd-|in |chk|redit)/, // classes
  /^(display|width|font|height|gap|max-width):/, // styles
  /^\[Interface\]\n/, /^client\ndev tun/, /^# snake rules/, /^curl /, /^docker /, /^</,
  /^(route|drop|not:|@name|\/regex|const \w+ =|(fn|var) \w+( =|\()|\* and method|@place |a\.example -> )/, // rule syntax
  /^\/\/ (Rule|Interception rule): extension[:[]/, /^\/\/ Runs by itself: no rule/, /^\/\/ In the rules of a policy/, // code to begin with
  /^use list "Ads"$/, /^for: idle 1h$/, /drop\(cut: false\)$/, // examples of rules
];

function files(dir) {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((d) => {
    const p = path.join(dir, d.name);
    return d.isDirectory() ? files(p) : /\.jsx?$/.test(d.name) && !/\.test\.js$/.test(d.name) ? [p] : [];
  });
}

const trim = (s) => s.replace(/^\s+|\s+$/g, '');

/** The English texts marked in the code, and strings that look unmarked. */
export function collect() {
  const texts = new Set(), unmarked = [];
  for (const file of files(SRC)) {
    const src = fs.readFileSync(file, 'utf8');
    const seen = (value, at) => {
      if (!/[A-Za-z]{2,}[,:;.]? [A-Za-z]{2,}/.test(value) || NOT_TEXTS.some((r) => r.test(value))) return;
      unmarked.push(`${path.relative(WEB, file)}:${src.slice(0, at).split('\n').length}: ${value.slice(0, 80)}`);
    };
    const walk = (n) => {
      if (!n || typeof n !== 'object') return;
      if (Array.isArray(n)) { n.forEach(walk); return; }
      if (n.type === 'ImportDeclaration') return;
      if (n.type === 'TaggedTemplateExpression' && /^txn?$/.test(n.tag.name)) {
        texts.add(trim(n.quasi.quasis.map((q) => q.value.cooked).reduce((k, s, i) => `${k}{${i - 1}}${s}`)));
        walk(n.quasi.expressions);
        return;
      }
      if (n.type === 'JSXAttribute' && /^(className|style)$/.test(n.name.name)) return;
      if (n.type === 'Property' && /^(class|style)$/.test(n.key.name || n.key.value)) return;
      if (n.type === 'Literal' && typeof n.value === 'string') seen(n.value, n.start);
      if (n.type === 'JSXText') seen(trim(n.value), n.start);
      if (n.type === 'TemplateElement') seen(n.value.cooked, n.start);
      for (const k in n) if (k !== 'type' && k !== 'start' && k !== 'end') walk(n[k]);
    };
    walk(parseAst(src, { lang: file.endsWith('x') ? 'jsx' : 'js' }));
  }
  const daemon = fs.readFileSync(path.join(WEB, 'i18n/daemon.txt'), 'utf8').split('\n').filter(Boolean);
  return { app: [...texts].sort(), daemon: [...new Set(daemon)].sort(), unmarked };
}

const fileOf = (l) => path.join(LANG_DIR, l + '.json');
const read = (l) => (fs.existsSync(fileOf(l)) ? JSON.parse(fs.readFileSync(fileOf(l), 'utf8')) : {});
const values = (s) => [...new Set(s.match(/\{\d\}/g) || [])].sort().join();
const render = (now, d) => JSON.stringify(Object.fromEntries(['app', 'daemon'].map((part) => [
  part, Object.fromEntries(now[part].filter((k) => (d[part] || {})[k] !== undefined).map((k) => [k, d[part][k]])),
])), null, 1) + '\n';

/** What is wrong, one line each. */
export function check() {
  const now = collect(), bad = now.unmarked.map((u) => 'not marked with tx: ' + u);
  for (const l of LANGS) {
    const d = read(l);
    for (const part of ['app', 'daemon']) {
      for (const k of now[part]) {
        const t = (d[part] || {})[k];
        if (!t) bad.push(`${l}: no translation of ${JSON.stringify(k)}`);
        else if (values(t) !== values(k)) bad.push(`${l}: other values than in ${JSON.stringify(k)}`);
      }
    }
    if (fs.readFileSync(fileOf(l), 'utf8') !== render(now, d)) bad.push(`${l}: run node i18n/phrases.mjs in web/`);
  }
  return bad;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const now = collect();
  if (process.argv[2] === '--missing') {
    for (const part of ['app', 'daemon']) {
      for (const k of now[part]) {
        const l = LANGS.filter((x) => !(read(x)[part] || {})[k]);
        if (l.length) console.log(`${part} [${l}] ${JSON.stringify(k)}`);
      }
    }
  } else {
    fs.mkdirSync(LANG_DIR, { recursive: true });
    for (const l of LANGS) fs.writeFileSync(fileOf(l), render(now, read(l)));
  }
}
