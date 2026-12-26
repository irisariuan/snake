import assert from 'node:assert/strict';
import { test } from 'node:test';
import { deviceCode, deviceName, parseDeviceCode, isDeviceCode } from './snakeycode.js';

const pin = 'sha256:A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0+/w';
const mk = 'Zm9vYmFyYmF6cXV4Zm9vYmFyYmF6cXV4Zm9vYmFyYmE=';
// Made by the snakey program (deviceCode.String in cmd/snakey).
const fromGo = 'snakey-device:eyJ2IjoxLCJuYW1lIjoicGhvbmUiLCJwaW4iOiJzaGEyNTY6QTFiMkMzZDRFNWY2RzdoOEk5ajBLMWwyTTNuNE81cDZRN3I4Uzl0MCsvdyIsIm1hbWJhX2tleSI6IlptOXZZbUZ5WW1GNmNYVjRabTl2WW1GeVltRjZjWFY0Wm05dlltRnlZbUU9In0';

test('device codes match the snakey program', () => {
  assert.equal(deviceCode('phone', pin, mk), fromGo);
  assert.deepEqual(parseDeviceCode(' ' + fromGo + '\n'), { name: 'phone', pin, mamba_key: mk });
  assert.deepEqual(parseDeviceCode(deviceCode('', pin, '')), { name: '', pin, mamba_key: '' });
  assert.deepEqual(parseDeviceCode(deviceCode('Büro', pin, '')).name, 'Büro');
});

// The same cases as TestSnakeyDeviceName in internal/config.
test('device names keep to what the router takes', () => {
  for (const [name, want] of [['phone', 'phone'], [' My_phone-2.0+ ', 'My_phone-2.0+'], ["Ann's MacBook", 'Anns MacBook'], ['Ann’s  Büro/Mac', 'Anns Buro Mac'],
    ['我的手机', 'device'], ['', 'device'], ['a'.repeat(39) + ' bc', 'a'.repeat(39)], ['ｉＰａｄ 我', 'iPad']]) {
    assert.equal(deviceName(name), want, name);
  }
});

test('broken device codes are refused', () => {
  assert.ok(isDeviceCode('snakey-device:x'));
  assert.ok(!isDeviceCode(pin));
  for (const bad of ['', pin, 'snakey-device:', 'snakey-device:!!!', 'snakey-device:' + btoa('{"v":2,"pin":"' + pin + '"}'),
    deviceCode('x', 'sha256:short', ''), deviceCode('x', pin, 'short')]) {
    assert.ok(parseDeviceCode(bad).error, bad);
  }
});
