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
