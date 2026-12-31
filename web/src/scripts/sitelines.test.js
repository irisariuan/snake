import assert from 'node:assert/strict';
import test from 'node:test';

import { opens } from './sitelines.js';

test('what a list of intercepted sites opens', () => {
  const every = ['**', '** # all', 'drop:**', 'drop:**/ads', 'record:** # x', 'drop[in=answer]:**;text:x', 'remove: **;text:x'];
  for (const l of every) {
    for (const ofPolicy of [true, false]) assert.equal(opens(['a.com', l], ofPolicy).every, true, l);
  }
  for (const l of ['drop:*', 'drop:*/ads', 'record:* # x', '# **', '!a.com']) {
    assert.deepEqual({ ...opens([l], true), out: 0 }, { every: false, named: false, count: 0, out: 0 }, l);
  }
  for (const l of ['*', '* # x']) {
    assert.deepEqual(opens([l, 'b.com', '!c.com'], true), { every: false, named: true, count: 2, out: 1 });
    assert.equal(opens([l], false).every, true);
  }
  for (const l of ['a.com', '*.a.com', '**.a.com', 'drop:a.com/**', '(a.com|b.com)']) {
    assert.deepEqual(opens([l], true), { every: false, named: false, count: 1, out: 0 }, l);
  }
});
