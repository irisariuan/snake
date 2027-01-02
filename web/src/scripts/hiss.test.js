import assert from 'node:assert/strict';
import test from 'node:test';

import { bodyOf, coloursFor, countRules, fileOf, isBlank, isHiss, namesLists, numberOf, listsIn, renamedList, withLists, isNewer, joined, keptYes, partOf, versionOf, withMITM, opensInHiss, pieces, toSave, withName } from './hiss.js';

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

test('the version of rules', () => {
  assert.deepEqual(['a.com', '', '@rules 2', '\n @rules  2 \na', '@rules 2.1', '@rules 3', '@rules'].map(versionOf), ['1', '1', '2', '2', '2.1', '2.1', '2.1']);
  assert.equal(isNewer(['@rules 2.1', 'a.com']), true);
  assert.deepEqual(toSave('@rules 2.1\n'), []);
});

const ONE = ['@rules 2.1', 'const s = "@place mitm {"', 'a.com', '@place mitm { # mine', '  if a.com {', '    a.com/x -> drop', '  } else {', '    a.com/y -> drop', '  }', '  # }', '', '  a.com/z -> record', '}', 'b.com -> drop'];

test('the MITM rules of a text in version 2.1', () => {
  assert.deepEqual(partOf(ONE, true), ONE.slice(4, 10).concat(ONE[11]));
  assert.deepEqual(partOf(ONE, false).filter((l) => l.includes('com')), ['a.com', 'b.com -> drop']);
  assert.deepEqual(partOf('@rules 2.1\n@place mitm\na.com', true), ['a.com']);
  assert.deepEqual(partOf('@rules 2.1\n@place policy\na.com', true), []);
});

test('MITM rules added to a text in version 2.1', () => {
  const add = (text) => { const r = withMITM(text, ['x.com/a -> drop']); assert.equal(r.lines[r.at], '  x.com/a -> drop'); return r.lines; };
  assert.deepEqual(add(ONE), ONE.slice(0, 12).concat('  x.com/a -> drop', ONE.slice(12)));
  assert.deepEqual(add('@rules 2.1\na.com\n\n'), ['@rules 2.1', 'a.com', '', '@place mitm {', '  x.com/a -> drop', '}']);
  assert.deepEqual(add('@rules 2.1\n@place mitm\na.com\n'), ['@rules 2.1', '@place mitm {', 'a.com', '  x.com/a -> drop', '}']);
  assert.deepEqual(add(['@rules 2.1', '@place mitm {', '}']), ['@rules 2.1', '@place mitm {', '  x.com/a -> drop', '}']);
  assert.deepEqual(add([]), ['@rules 2.1', '', '@place mitm {', '  x.com/a -> drop', '}']);
  assert.equal(joined('@rules 2.1\n@place policy\na.com\n', '@rules 2.1\n# @name N\n@place mitm\nb.com\n'), '@rules 2.1\n@place policy {\na.com\n}\n\n@place mitm {\nb.com\n}');
});

test('a yes stays for the same MITM rules', () => {
  assert.deepEqual(keptYes(['a-1', 'b'], [{ mark: 'a-2' }, { mark: 'b' }, { mark: 'c-1' }]), ['a-1', 'b', 'a-2']);
});

test('MITM rules are found wherever the braces stand', () => {
  assert.deepEqual(partOf('@rules 2.1\na.example\n@place mitm { ** -> record } # all\nb.example', true).map((l) => l.trim()), ['** -> record']);
  assert.deepEqual(partOf('@rules 2.1\na.example\n@place mitm { ** -> record }\nb.example', false), ['@rules 2.1', 'a.example', 'b.example']);
  const nested = ['@rules 2.1', '@place mitm {', '  if a.example { a.example/x -> drop', '  }', '  b.example -> replace("}", "{") # }', '}', 'c.example'];
  assert.deepEqual(partOf(nested, true), nested.slice(2, 5));
  assert.deepEqual(withMITM(nested, ['n.example']).lines, [...nested.slice(0, 5), '  n.example', ...nested.slice(5)]);
  const re = ['@rules 2.1', '@place mitm {/^a\\}b$/ -> drop', '  /[/}]c/ or (/d\\{/|e.example) -> drop # {', '  a.example/x -> drop', '}', 'z.example'];
  assert.deepEqual(partOf(re, true), ['/^a\\}b$/ -> drop', re[2], re[3]]);
  assert.deepEqual(withMITM(re, ['n.example']).lines, [...re.slice(0, 4), '  n.example', ...re.slice(4)]);
  const one = withMITM('@rules 2.1\n@place mitm { a.example }', ['n.example']);
  assert.deepEqual(one, { lines: ['@rules 2.1', '@place mitm { a.example', '  n.example', '}'], at: 2 });
});

test('a policy of rule lists alone keeps its version', () => {
  assert.deepEqual(toSave('@rules 2.1\n', true), ['@rules 2.1']);
  assert.deepEqual(toSave('@rules 2.1\n', false), []);
  assert.deepEqual(toSave('\n', true), []);
});

test('rule lists in a text in version 2.2', () => {
  assert.equal(namesLists('\n@rules  2.2\na.com'), true);
  for (const t of ['@rules 2.1\na.com', '@rules 2', 'a.com', '']) assert.equal(namesLists(t), false);
  const text = "@rules 2.2\nif device(\"tv\") {\n  use list 'A'  # mine\n}\nuse list \"B\"\n";
  assert.equal(withLists(text, ['A', 'B', 'C d'], ['A', 'B']), text + 'use list "C d"\n');
  assert.equal(withLists(text, ['B'], ['A', 'B']), '@rules 2.2\nif device("tv") {\n}\nuse list "B"\n');
  assert.equal(withLists('@rules 2.2\n@place mitm\na.com', ['A'], []), '@rules 2.2\n@place mitm {\na.com\n}\nuse list "A"\n');
  assert.equal(renamedList(text, 'A', 'Z'), text.replace("'A'", '"Z"'));
  // Blocks on one line, and what only looks like one.
  const one = '@rules 2.2\nif $w { use list "A" }\nlet x = "use list \'A\'" # use list "A"\nif $w {\n  b.com\n  use list "B" }\n';
  assert.deepEqual(listsIn(one), ['A', 'B']);
  assert.equal(withLists(one, [], ['A', 'B']), one.replace('{ use list "A" }', '{  }').replace('  use list "B" }', '   }'));
  assert.equal(renamedList(one, 'A', 'Z'), one.replace('{ use list "A" }', '{ use list "Z" }'));
  assert.equal(numberOf(one), '2.2');
  assert.equal(numberOf('@rules 2.1'), '2.1');
  assert.deepEqual(partOf('@rules 2.2\n@place app {\n  app("x")\n}\n@place mitm {\n  a.com\n}', true), ['  a.com']);
});
