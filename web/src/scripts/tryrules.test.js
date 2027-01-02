import test from 'node:test';
import assert from 'node:assert/strict';
import { addedTo, adding, typedFake } from './tryrules.js';

test('a new fake: line goes before the others, which would answer first', () => {
  assert.deepEqual(adding('fake[status=404]:a.example', ['fake:a.example', 'b.example']), ['fake[status=404]:a.example', 'fake:a.example', 'b.example']);
  assert.deepEqual(adding('drop:a.example', ['b.example']), ['b.example', 'drop:a.example']);
});

test('a fake answer is read from the form', () => {
  const from = { site: 'a.example/x', methods: ['GET'], status: 200 };
  const typed = { status: ' 404 ', type: ' text/plain', headers: 'X-A: 1:2\n\n X-B:', body: ' as it is\n' };
  assert.deepEqual(typedFake(from, typed), { site: 'a.example/x', methods: ['GET'], status: 404, type: 'text/plain',
    headers: [{ name: 'X-A', value: '1:2' }, { name: 'X-B', value: '' }], body: ' as it is\n' });
  assert.equal(typeof typedFake(from, { ...typed, status: 'x' }), 'string');
  assert.equal(typeof typedFake(from, { ...typed, headers: 'none' }), 'string');
});

test('a rule for a policy in version 2.1 goes with its MITM rules', () => {
  const rule = { lines: ['b.example/x -> fake(status: 404)'], first: true };
  assert.deepEqual(addedTo(rule, ['@rules 2', 'a.example']).lines, ['@rules 2', ...rule.lines, 'a.example']);
  const one = addedTo(rule, ['@rules 2.1', 'a.example', '@place mitm {', '  a.example', '}', 'c.example']);
  assert.deepEqual(one.lines, ['@rules 2.1', 'a.example', '@place mitm {', '  a.example', '  ' + rule.lines[0], '}', 'c.example']);
  assert.equal(one.lines[one.at], '  ' + rule.lines[0]);
});
