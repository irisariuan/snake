import test from 'node:test';
import assert from 'node:assert/strict';
import { declared, usersOf } from './extensions.js';

test('the functions for rules that a code declares', () => {
  assert.deepEqual(declared('// Rules\n\n// @function is_late(hour: number): boolean\r\n//@function b(): text\nfunction is_late() {}\n// @function c(): text'), ['is_late', 'b']);
  assert.deepEqual(declared('function connection(c) {}'), []);
});

test('the policies that ask an extension', () => {
  const uses = ['@rules 2.1', '@place mitm {', 'use is_late from extension "Late"', 'a.example and is_late(22) -> drop', '}'];
  const cfg = { rule_lists: [{ name: 'L', domains: uses }], policies: [
    { name: 'own', domains: uses }, { name: 'by a list', domains: ['@rules 2.1', 'a.example'], lists: ['L'] },
    { name: 'old', domains: ['extension:Late'] }, { name: 'none', domains: ['a.example'], lists: [] }] };
  assert.deepEqual(usersOf(cfg, 'late'), ['own', 'by a list', 'old']);
});
