import assert from 'node:assert/strict';
import test from 'node:test';

import { bodyOf, coloursFor, countRules, fileOf, isBlank, isHiss, opensInHiss, pieces, toSave, withName } from './hiss.js';

test('which version a text is in, and what it has', () => {
  assert.equal(isHiss('\ufeff\n @rules 2\na.com'), true);
  assert.equal(isHiss(['a.com', '@rules 2']), false);
  assert.equal(isHiss([]), false);
  assert.equal(countRules('@rules 2\n# x\nif a.com {\n  b.com -> drop\n}\n'), 2);
  assert.equal(countRules(['a.com', '# x', '']), 1);
  assert.deepEqual(toSave('@rules 2\n\n'), []);
  assert.deepEqual(toSave('\n@rules 2\n\n  a.com  \n\n'), ['@rules 2', '', '  a.com']);
});

test('rule files in Hiss', () => {
  const text = '@rules 2\n# @name A b\n# @source https://a.com\n# why\na.com\n';
  assert.equal(fileOf({ name: 'A  b', description: '', source: 'https://a.com', domains: ['', '@rules 2', '# why', 'a.com', ''] }), text);
  assert.equal(bodyOf(text), '# why\na.com\n');
  assert.equal(withName(text, 'x'), text);
  assert.equal(withName('@rules 2\na.com\n', '$& x'), '@rules 2\n# @name $& x\na.com\n');
  assert.equal(withName('# snake rules v1\na.com\n', 'x'), '# snake rules v1\n@name x\na.com\n');
});

test('colours stay in place while someone types', () => {
  const was = { lines: ['a.com -> drop', '', 'b.com'], colours: [[[0, 5, 'site'], [6, 2, 'sign'], [9, 4, 'action']], [], [[0, 5, 'site']]] };
  const now = (text) => coloursFor(text.split('\n'), was);
  assert.deepEqual(now('a.com -> drop\n\nb.com'), was.colours);
  assert.deepEqual(now('ab.com -> drop\n\nb.com')[0], [[0, 6, 'site'], [7, 2, 'sign'], [10, 4, 'action']]);
  assert.deepEqual(now('a.com -> dr\n\nb.com')[0], [[0, 5, 'site'], [6, 2, 'sign'], [9, 2, 'action']]);
  assert.deepEqual(now('a.com -> drop\n\n\nb.com')[3], [[0, 5, 'site']]);
  assert.deepEqual(now('a.com -> drop\n\nb.com.au')[2], [[0, 8, 'site']]);
  assert.deepEqual(coloursFor(['x'], null), [[]]);
  for (const text of ['', 'drop', '-> drop\nx', 'a.com -> drop -> drop\nb.com', 'b.com']) {
    text.split('\n').forEach((l, i) => assert.equal(pieces(l, now(text)[i]).map((p) => p[1]).join(''), l));
  }
});

test('the pieces of a line', () => {
  assert.deepEqual(pieces('!**.a.com # x', [[0, 1, 'sign'], [1, 8, 'site'], [10, 3, 'comment']]), [['drop', '!'], ['wild', '**'], ['dom', '.a.com'], ['', ' '], ['com', '# x']]);
  assert.deepEqual(pieces('new', [[0, 3, 'later']]), [['', 'new']]);
});

test('what a MITM tab in Hiss opens', () => {
  const tab = (l) => opensInHiss(['@rules 2', 'const x = a.com', l, '!b.com']);
  for (const l of ['**', '** -> record', '**, b.com -> record', 'b.com, ** -> record', '(**) -> record', '**/ads -> drop', 'not a.com -> record', 'const all = **', 'if method == GET { b.com -> record } else { ** -> record }', 'f(s:**)']) assert.equal(tab(l).every, true, l);
  for (const l of ['*', '* # all', '* -> record', '* and method == POST -> record', 'b.com or * -> record', '*/ads -> drop']) assert.deepEqual([tab(l).every, tab(l).named, tab(l).count, tab(l).out], [false, true, 1, 1], l);
  for (const l of ['**.a.com', '*.a.com # **', 'a.com and param("x") == "* ** not" -> record', 'a.com -> replace("**", "*")']) assert.deepEqual(tab(l), { every: false, named: false, count: 1, out: 1 }, l);
});

test('what can go without a question', () => {
  assert.equal(isBlank('@rules 2\n# @name x\n\n'), true);
  assert.equal(isBlank('@rules 2\n# my notes'), false);
  assert.equal(isBlank(''), true);
});
