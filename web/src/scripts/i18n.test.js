import assert from 'node:assert/strict';
import fs from 'node:fs';
import { test } from 'node:test';
import { LANGS, check } from '../../i18n/phrases.mjs';

test('every text is marked and translated into every language', () => {
  assert.deepEqual(check().slice(0, 20), []);
});

let n = 0;
/** The module as it is in a page that got this from GET /lang.js. */
async function page(texts) {
  if (texts) globalThis.window = { SNAKE_LANG: texts };
  try { return await import('./i18n.js?' + ++n); } finally { delete globalThis.window; }
}

test('without the script, or a translation, texts stay English', async () => {
  for (const t of [undefined, { lang: 'ja', app: {}, daemon: {} }]) {
    const { tx, txn, said } = await page(t);
    assert.equal(tx`Delete ${'a'}?`, 'Delete a?');
    assert.equal(tx` · up`, ' · up');
    assert.deepEqual(txn`See ${1} or ${2}.`, ['See ', 1, ' or ', 2, '.']);
    assert.equal(said('no such: thing | b'), 'no such: thing | b');
  }
  assert.equal((await page()).lang, 'en');
});

test('values keep their place in the sentence', async () => {
  const { tx, txn, lang } = await page({ lang: 'ko', daemon: {}, app: {
    '{0} of {1}': '{1} 중 {0}', 'See {0} or {1}.': '{1}, {0} 참조.', up: '작동',
  } });
  assert.equal(lang, 'ko');
  assert.equal(tx`${1} of ${2}`, '2 중 1');
  // A value is never read as a place for another one, or as a pattern.
  assert.equal(tx`${'{1}'} of ${'$&'}`, '$& 중 {1}');
  const a = { el: 1 }, b = { el: 2 };
  assert.deepEqual(txn`See ${a} or ${b}.`, [b, ', ', a, ' 참조.']);
  assert.equal(tx` up `, ' 작동 ');
});

test('no space next to Chinese and Japanese punctuation', async () => {
  const { tx } = await page({ lang: 'ja', daemon: {}, app: { '(up)': '（起動中）', up: '起動中' } });
  assert.equal('a' + tx` (up) `, 'a（起動中）');
  assert.equal('a' + tx` up`, 'a 起動中');
});

test("the daemon's answers are found with their values", async () => {
  const { said } = await page({ lang: 'ja', app: {}, daemon: {
    'policy {0}: {1}': 'ポリシー {0}：{1}', 'policy {0}: no {1}': 'ポリシー {0}：{1} なし',
    'connection refused': '接続が拒否されました', 'line {0}: {1}': '{0} 行目：{1}', missing: '見つかりません', 'bad (a.b)': 'ダメ',
  } });
  const real = JSON.parse(fs.readFileSync(new URL('../../../internal/webui/lang/ja.json', import.meta.url)));
  assert.match((await page({ lang: 'ja', ...real })).said('ip rule add: exit status 2: File exists'), /exit status 2/); // not one of Snake's exits
  assert.equal(said('connection refused'), '接続が拒否されました');
  assert.equal(said('policy tv: connection refused'), 'ポリシー tv：接続が拒否されました');
  assert.equal(said('policy tv: no x'), 'ポリシー tv：x なし'); // the most exact text
  assert.equal(said('policy missing: x y'), 'ポリシー missing：x y'); // a name, not a text
  assert.equal(said('line 1: x y | connection refused'), '1 行目：x y | 接続が拒否されました');
  assert.equal(said('dial tcp: connection refused'), 'dial tcp：接続が拒否されました');
  assert.equal(said('bad (a.b)'), 'ダメ');
  assert.equal(said('something else'), 'something else');
  assert.equal(said(''), '');
  assert.equal(said(null), null);
});

test('a translation of the daemon does not lose a value', async () => {
  for (const lang of LANGS) {
    const d = JSON.parse(fs.readFileSync(new URL(`../../../internal/webui/lang/${lang}.json`, import.meta.url), 'utf8'));
    const { said } = await page({ lang, ...d });
    for (const k of Object.keys(d.daemon)) {
      const out = said(k.replace(/\{(\d)\}/g, 'v$1x'));
      for (const v of new Set(k.match(/\{\d\}/g))) assert.ok(out.includes('v' + v[1] + 'x'), `${lang}: ${k} -> ${out}`);
    }
  }
});
