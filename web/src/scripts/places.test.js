import test from 'node:test';
import assert from 'node:assert/strict';
import { pageAt, placeOf, places } from './places.js';

test('addresses lead to their page, older ones too', () => {
  assert.deepEqual(pageAt('#status'), ['status', '']);
  assert.deepEqual(pageAt('#settings/dns'), ['settings', 'dns']);
  assert.deepEqual(pageAt('#settings/nothing'), ['settings', '']);
  assert.deepEqual(pageAt('#mitm/live'), ['live', '']);
  assert.deepEqual(pageAt('#mitm/sites'), ['mitm', 'sites']);
  for (const h of ['', '#', '#token=x', '#nothing']) assert.equal(pageAt(h), null);
});

test('each page is in one place, whether or not the build can intercept', () => {
  for (const live of [true, false]) {
    const all = places(live), keys = all.flatMap((p) => p.pages.map((x) => x[0] + '/' + (x[1] || '')));
    assert.equal(new Set(keys).size, keys.length);
    for (const p of all) for (const x of p.pages) assert.equal(placeOf(all, x[0]), p);
    assert.equal(placeOf(all, 'live').id, 'activity');
    assert.equal(placeOf(all, 'mitm').id, 'settings');
  }
});
