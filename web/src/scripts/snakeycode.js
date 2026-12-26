/* snakey device codes: the line a device that made its own key hands to
 * the server's owner (the reverse of an invite). Same format as the snakey
 * program's (cmd/snakey/devicecode.go in snakey-protocol):
 * "snakey-device:" + base64url, no padding, of JSON
 * {"v":1,"name":…,"pin":…,"mamba_key":…}. It holds public keys only. */
import { tx } from './i18n.js';

export var DEVICE_CODE_PREFIX = 'snakey-device:';

var PIN_RE = /^sha256:[A-Za-z0-9+/]{43}$/;
var MAMBA_RE = /^[A-Za-z0-9+/]{43}=$/;

function b64url(s) {
  var bytes = new TextEncoder().encode(s), bin = '';
  for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function unb64url(s) {
  var bin = atob(s.replace(/-/g, '+').replace(/_/g, '/'));
  var bytes = new Uint8Array(bin.length);
  for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
}

// The device code of a device: its name, pin and Mamba public key (optional).
export function deviceCode(name, pin, mambaKey) {
  var c = { v: 1 };
  if (name) c.name = name;
  c.pin = pin;
  if (mambaKey) c.mamba_key = mambaKey;
  return DEVICE_CODE_PREFIX + b64url(JSON.stringify(c));
}

// A device's name in the characters the router takes: "Ann's Büro-Mac"
// becomes "Anns Buro-Mac", and "device" when nothing is left of it. The
// router does the same when a device pairs (SnakeyDeviceName).
export function deviceName(s) {
  return String(s || '').normalize('NFKD').replace(/['’\p{Mn}]/gu, '').replace(/[^A-Za-z0-9_.\-+]+/g, ' ').trim().slice(0, 40).trim() || 'device';
}

export function isDeviceCode(s) {
  return String(s || '').trim().indexOf(DEVICE_CODE_PREFIX) === 0;
}

// Reads a device code: { name, pin, mamba_key } or { error }.
export function parseDeviceCode(s) {
  s = String(s || '').trim();
  if (!isDeviceCode(s)) return { error: tx`A device code starts with ${DEVICE_CODE_PREFIX}` };
  var c;
  try { c = JSON.parse(unb64url(s.slice(DEVICE_CODE_PREFIX.length))); } catch (e) { return { error: tx`The device code is damaged: copy the whole line` }; }
  if (!c || typeof c !== 'object') return { error: tx`The device code is damaged: copy the whole line` };
  if (c.v !== 1) return { error: tx`This device code is version ${c.v}; Snake understands version 1` };
  if (typeof c.pin !== 'string' || !PIN_RE.test(c.pin)) return { error: tx`The device code has no valid pin` };
  if (c.mamba_key != null && (typeof c.mamba_key !== 'string' || !MAMBA_RE.test(c.mamba_key))) return { error: tx`The device code has no valid Mamba key` };
  return { name: typeof c.name === 'string' ? c.name : '', pin: c.pin, mamba_key: c.mamba_key || '' };
}
