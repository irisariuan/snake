import test from 'node:test';
import assert from 'node:assert/strict';
import { appsOf, devicesOf, dnsOf, failure, fix, newPolicy, setDNS } from './settings.js';

test('the answer of another version is refused', () => {
  assert.throws(() => fix({ policies: [{ name: 'p', devices: ['02:00:00:00:00:01'] }] }));
  assert.throws(() => fix(null));
  const lost = Object.assign(new Error('HTTP 404'), { status: 404 }), other = Object.assign(new Error('x'), { status: 400 });
  assert.match(failure(lost).message, /reload this page/);
  assert.equal(failure(other), other);
  const c = fix({ network: {}, policies: [{ name: 'p' }] });
  assert.equal(c.network.platform.mitm.named_stars, true);
  assert.deepEqual([c.network.groups, c.tunnels, c.policies[0].apps, c.policies[0].platform.content], [[], [], [], []]);
});

test('devices', () => {
  const apps = ['device:02:00:00:00:00:01', 'group:Kids', 'device:10.8.0.0/24'];
  assert.deepEqual(devicesOf(apps), ['02:00:00:00:00:01', 'group:Kids', '10.8.0.0/24']);
  assert.deepEqual(appsOf(devicesOf(apps)), apps);
});

test('a DNS server that is switched off is kept, and not used', () => {
  const p = newPolicy();
  const d = dnsOf(p);
  assert.deepEqual([d.dns_via_tunnel, d.dns_server], [true, '9.9.9.9']);
  setDNS(p, { ...d, dns_via_tunnel: false });
  assert.equal(p.leak.dns_server, undefined);
  assert.equal(p.platform.leak.dns_server, '9.9.9.9');
  const off = dnsOf(p);
  assert.deepEqual([off.dns_via_tunnel, off.dns_server, off.dns_protocol], [false, '9.9.9.9', 'udp']);
  setDNS(p, { ...off, dns_via_tunnel: true });
  assert.equal(p.leak.dns_server, '9.9.9.9');
  assert.equal(p.platform.leak.dns_server, undefined);
});
