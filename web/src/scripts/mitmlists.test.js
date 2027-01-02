import test from 'node:test';
import assert from 'node:assert/strict';
import { changes, listUsers, renamed, siteLines } from './mitmlists.js';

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
