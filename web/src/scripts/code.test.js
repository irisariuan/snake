import assert from 'node:assert/strict';
import test from 'node:test';

import { byLine, fitting, typeOf } from './code.js';

test('parts that do not fit are left out', () => {
  const p = (start, len, kind) => ({ start, len, kind });
  assert.deepEqual(fitting([p(-1, 1, 'a'), p(1, 1, 'a'), p(1, 2, 'b'), p(2, 5, 'c'), p(2, 0, 'd')], 3), [[1, 1, 'a']]);
  assert.deepEqual(fitting(null, 3), []);
  assert.deepEqual(fitting([p(0, 1, 'a'), p(1, 2, 'b')], 3), [[0, 1, 'a'], [1, 2, 'b']]);
});

test('a comment over several lines is in all of them', () => {
  const lines = ['a /* b', '', '  c */ 12', 'd'];
  assert.deepEqual(byLine(lines, [[2, 12, 'comment'], [15, 2, 'number']]), [[[2, 4, 'comment']], [], [[0, 6, 'comment'], [7, 2, 'number']], []]);
  assert.deepEqual(byLine([''], []), [[]]);
});

test('the type of a body', () => {
  assert.equal(typeOf(['Accept: */*', 'content-TYPE : text/css; charset=utf-8']), 'text/css; charset=utf-8');
  assert.equal(typeOf(['Content-Type: application/grpc']), 'application/json');
  assert.equal(typeOf([], 'protobuf'), 'application/json');
  assert.equal(typeOf(null), '');
});
