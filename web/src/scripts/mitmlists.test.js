import test from 'node:test';
import assert from 'node:assert/strict';
import { changes, draftOf, listUsers, renamed, siteLines, staysRules, toMITM, toRules } from './mitmlists.js';

const cfg = () => ({
  mitm_lists: [{ name: 'A', lines: ['a.example', '!bank.example'] }, { name: 'B', lines: ['b.example'] }],
  policies: [{ name: 'One', mitm: ['own.example'], mitm_lists: ['B', 'A', 'Gone'] }, { name: 'Two', mitm: [], mitm_lists: [] }],
});

test('the lines of a policy are its own and those of its lists', () => {
  const c = cfg();
  assert.deepEqual(siteLines(c, c.policies[0]), ['own.example', 'b.example', 'a.example', '!bank.example']);
  assert.deepEqual(siteLines(c, c.policies[1]), []);
  renamed(c.policies, 'A', 'C');
  assert.deepEqual(c.policies[0].mitm_lists, ['B', 'C', 'Gone']);
  assert.deepEqual(listUsers(c, 'C').map((p) => p.name), ['One']);
});

test('what a new version changes', () => {
  assert.deepEqual(changes(['a', '!b', 'c'], ['c', 'a', 'd']), { added: ['d'], removed: ['!b'], opened: true, reordered: true });
  assert.equal(changes(['a', '!b', 'c'], ['a', 'd', 'c']).reordered, false);
  assert.equal(changes(['a', 'b'], ['a', 'b', 'a', 'c']).reordered, true);
  assert.deepEqual(changes(['a', 'b'], ['b', 'a']), { added: [], removed: [], opened: false, reordered: true });
});

test('the MITM lines of a policy in version 2.1, and of rule lists that have a yes', () => {
  const block = (site) => ['@rules 2.1', 'x.example', '@place mitm {', site, '}'];
  const p = { id: 1, domains: block('a.example'), mitm: [], mitm_lists: [], lists: ['M', 'N'], platform: {} };
  const c = { mitm_lists: [], rule_lists: [{ name: 'M', domains: block('m.example') }, { name: 'N', domains: block('n.example') }, { name: 'O', domains: block('o.example') }] };
  assert.deepEqual(siteLines(c, p), ['@rules 2.1', 'a.example']);
  p.platform.mitm_agreed = ['1'];
  assert.deepEqual(siteLines(c, p, [{ list: 'N', policy: 1 }]), ['@rules 2.1', 'a.example', 'm.example']);
  assert.deepEqual(siteLines(c, { ...p, domains: ['@rules 2', 'x.example'], mitm: ['@rules 2', 'b.example'], lists: ['M'] }), ['@rules 2', 'b.example', 'm.example']);
  assert.deepEqual(siteLines(c, { ...p, domains: ['@rules 2.1'], lists: [] }), []);
});

test('a new list changes its kind with what was typed', () => {
  const le = { orig: '', text: '', changed: true };
  const typed = '# snake rules v1\n@name Ads\n@description \n@source https://a.example/x\n\na.example\n\n# y\nreplace:a.example;text:a;to:b\n';
  assert.equal(staysRules(le, typed), '');
  const d = toMITM(le, typed);
  assert.deepEqual(d, { old: '', name: 'Ads', description: '', source: 'https://a.example/x', text: 'a.example\n# y\nreplace:a.example;text:a;to:b', changed: true });
  assert.deepEqual(toRules(d, d.text), { orig: '', text: '# snake rules v1\n@name Ads\n@description \n@source https://a.example/x\n\na.example\n# y\nreplace:a.example;text:a;to:b\n', changed: true });
});

test('a list that was read keeps what each kind makes of it', () => {
  const text = '# snake rules v1\n@name x\n\n*\n';
  const mitm = draftOf({ file: { lines: ['*', '!bank.example # never'] }, left_out_count: 3 }, 'x', 'http://a.example/x');
  assert.equal(mitm.source, ''); // not followed without https
  const le = { orig: '', text, read: text, mitm };
  // Another name is no other rule, and the site to leave alone is not lost.
  const renamedText = text.replace('@name x', '@name Mine');
  assert.equal(staysRules(le, renamedText), '');
  const d = toMITM(le, renamedText);
  assert.deepEqual([d.name, d.text, d.left.left_out_count], ['Mine', '*\n!bank.example # never', 3]);
  // The address it was read from counts, not one that the file names.
  const named = text.replace('\n\n', '\n@source https://other.example/x\n\n');
  assert.equal(toMITM({ ...le, text: named, read: named, mitm: { ...mitm, source: 'https://a.example/x' } }, named).source, 'https://a.example/x');
  const back = toRules({ ...d, name: 'Ads' }, d.text);
  assert.match(back.text, /@name Ads\n[^]*\n\n\*\n$/);
  assert.equal(staysRules(back, back.text), '');
  // Changed as MITM rules: those lines are all there.
  assert.equal(staysRules(toRules(d, d.text + '\nb.example'), 'b.example'), '');
});

test('what was read as rules and lost lines never becomes a MITM list', () => {
  const text = '# snake rules v1\n@name x\n\na.example\n';
  assert.match(staysRules({ text, read: text, mitm: { text: 'a.example' } }, text + 'b.example\n'), /Import it again/);
  assert.match(staysRules({ text, read: text, refused: 'line 2 cannot be read' }, text), /line 2 cannot be read/);
  assert.match(staysRules({ text, read: '', mitm: null }, text), /Import it again/);
  // All taken out by hand: it begins again.
  const empty = text.replace('a.example', '');
  assert.equal(staysRules({ text, read: text, refused: 'no' }, empty), '');
  assert.equal(toMITM({ text, read: text, refused: 'no' }, empty).text, '');
});
