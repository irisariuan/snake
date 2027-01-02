import test from 'node:test';
import assert from 'node:assert/strict';
import { changes, draftOf, listUsers, renamed, siteLines, toMITM, toRules } from './mitmlists.js';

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
  const d = toMITM({ orig: '', text: '' }, '# snake rules v1\n@name Ads\n@description \n@source https://a.example/x\n\na.example\n# y\nreplace:a.example;text:a;to:b\n');
  assert.deepEqual(d, { old: '', name: 'Ads', description: '', source: 'https://a.example/x', text: 'a.example\n# y\nreplace:a.example;text:a;to:b', changed: true });
  assert.deepEqual(toRules(d, d.text), { orig: '', text: '# snake rules v1\n@name Ads\n@description \n@source https://a.example/x\n\na.example\n# y\nreplace:a.example;text:a;to:b\n', changed: true });
});

test('a list that was read keeps what each kind makes of it', () => {
  const draft = draftOf({ file: { lines: ['a.example'] }, left_out_count: 3 }, 'x', 'http://a.example/x');
  assert.equal(draft.source, ''); // not followed without https
  const le = { orig: '', text: 'rules', other: { was: 'rules', draft } };
  const d = toMITM(le, 'rules');
  assert.equal(d.left.left_out_count, 3);
  assert.equal(toRules(d, 'a.example').text, 'rules');
  assert.match(toRules(d, 'b.example').text, /b\.example/);
  assert.equal(toMITM(le, 'other').text, 'other');
});
