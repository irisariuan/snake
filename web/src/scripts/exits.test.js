import test from 'node:test';
import assert from 'node:assert/strict';
import { choose, exitOf, makeExits, sameWay, usersOf } from './exits.js';
import { newPolicy } from './settings.js';

const policy = (name, tunnels, more) => Object.assign(newPolicy(), { name, tunnels }, more);

test('policies that say the same get one exit, and keep their way', () => {
  const ps = [policy('A', ['wgc1', 'ovpnc2']), policy('B', ['wgc1', 'ovpnc2'], { selection: '', expected_country: '' }), policy('C', ['wgc1', 'ovpnc2'], { kill_switch: false }), policy('D', ['wgx1'])];
  const before = JSON.stringify(ps.map((p) => p.leak)), exits = [];
  makeExits(exits, ps, (t) => (t === 'wgx1' ? 'Tōkyō (home)' : t));
  assert.deepEqual(exits.map((x) => [x.id, x.name]), [['e1', 'wgc1 + ovpnc2'], ['e2', 'wgc1 + ovpnc2 2'], ['e3', 'T ky home']]);
  assert.deepEqual(ps.map((p) => p.platform.exit), ['e1', 'e1', 'e2', 'e3']);
  assert.equal(JSON.stringify(ps.map((p) => p.leak)), before);
  ps.forEach((p) => assert.ok(sameWay(p, exitOf(exits, p))));
  assert.deepEqual(usersOf(ps, exits[0]).map((p) => p.name), ['A', 'B']);
  makeExits(exits, ps, String);
  assert.equal(exits.length, 3);
});

test('a policy takes the way of the exit that is chosen, as a copy', () => {
  const p = policy('A', ['wgc1'], { selection: 'speed' }), x = { id: 'e1', name: 'X', tunnels: ['wgc2'], kill_switch: false, leak: { block_dot: true }, platform: { stop_idle: true, leak: { ech: 'drop' } } };
  choose(p, x);
  assert.ok(sameWay(p, x));
  assert.equal(p.selection, undefined);
  assert.equal(p.platform.ignore_cname, false); // not the exit's to say
  p.tunnels.push('wgc3'); p.leak.block_dot = false;
  assert.deepEqual([x.tunnels, x.leak.block_dot], [['wgc2'], true]);
  choose(p, null);
  assert.equal(p.platform.exit, undefined);
  assert.deepEqual(p.tunnels, ['wgc2', 'wgc3']);
});
