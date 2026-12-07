// Unit tests for the dashboard's pure client logic (dashboard/static/js/core.js).
// Run with: node --test tests/js/
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { test } from 'node:test';

const require = createRequire(import.meta.url);
const LAM = require('../../dashboard/static/js/core.js');

test('eventKey prefers the server id and falls back to the legacy key', () => {
  assert.equal(LAM.eventKey({ id: 'abc123', timestamp: 't' }), 'abc123');
  assert.equal(
    LAM.eventKey({ timestamp: 't', src_ip: '1.2.3.4', src_port: 22, username: 'root' }),
    't|1.2.3.4|22|root',
  );
  assert.equal(LAM.eventKey(null), '|||');
});

test('BoundedSet forgets the oldest keys beyond its limit', () => {
  const set = new LAM.BoundedSet(2);
  set.add('a');
  set.add('b');
  set.add('c');
  assert.equal(set.size, 2);
  assert.equal(set.has('a'), false);
  assert.equal(set.has('c'), true);
  set.clear();
  assert.equal(set.size, 0);
});

test('pressureLevel maps attempts per minute to five levels', () => {
  const levels = [0, 1, 9, 10, 24, 25, 49, 50, 500].map(LAM.pressureLevel);
  assert.deepEqual(levels, [0, 1, 1, 2, 2, 3, 3, 4, 4]);
  assert.equal(LAM.pressureLevel(undefined), 0);
  assert.equal(LAM.PRESSURE_LEVELS[4], 'CRITICAL');
});

test('shortestLongitude takes the short way across the antimeridian', () => {
  assert.equal(LAM.shortestLongitude(170, -170), -190);
  assert.equal(LAM.shortestLongitude(-170, 170), 190);
  assert.equal(LAM.shortestLongitude(10, 20), 10);
  assert.equal(LAM.shortestLongitude(900, 0), 180);
});

test('arcPoints starts and ends on the endpoints', () => {
  const points = LAM.arcPoints([0, 0], [10, 20], 0.16, 120);
  assert.equal(points.length, 121);
  assert.deepEqual(points[0], [0, 0]);
  assert.deepEqual(points[120], [10, 20]);
  const middle = points[60];
  assert.notDeepEqual(middle, [5, 10]); // bulges off the straight line
});

test('coordinates rejects records that cannot be plotted', () => {
  assert.deepEqual(LAM.coordinates({ lat: '48.8', lon: 2.35 }), [48.8, 2.35]);
  assert.equal(LAM.coordinates({ lat: null, lon: 1 }), null);
  assert.equal(LAM.coordinates({ lat: 'abc', lon: 1 }), null);
  assert.equal(LAM.coordinates({ lat: 91, lon: 1 }), null);
  assert.equal(LAM.coordinates({}), null);
});

test('utcTime renders the event time in UTC, matching the header clock', () => {
  assert.equal(LAM.utcTime('2026-12-06T21:53:06.500+03:30'), '18:23:06');
  assert.equal(LAM.utcTime('not a date'), '--:--:--');
});

test('countryCode prefers the ISO code and falls back to the name', () => {
  assert.equal(LAM.countryCode({ country_code: 'ru' }), 'RU');
  assert.equal(LAM.countryCode({ country: 'Private / reserved' }), 'PR');
  assert.equal(LAM.countryCode({}), '?');
});

test('passwordText distinguishes empty from withheld passwords', () => {
  assert.equal(LAM.passwordText({ password: 'toor' }), 'toor');
  assert.equal(LAM.passwordText({ password: '' }), '(empty)');
  assert.equal(LAM.passwordText({ username: 'root' }), null); // CREDENTIAL_DISPLAY=hidden
});

test('labels for aggregated keys and SSH client banners', () => {
  assert.equal(LAM.keyLabel(''), '(empty)');
  assert.equal(LAM.keyLabel('root'), 'root');
  assert.equal(LAM.clientLabel('SSH-2.0-OpenSSH_8.9p1 Ubuntu-3'), 'OpenSSH_8.9p1 Ubuntu-3');
  assert.equal(LAM.clientLabel('SSH-1.99-Cisco-1.25'), 'Cisco-1.25');
  assert.equal(LAM.clientLabel(''), '(unknown)');
});

test('meters, shares and counts', () => {
  assert.equal(LAM.meterWidth(1, 100), 4);
  assert.equal(LAM.meterWidth(50, 100), 50);
  assert.equal(LAM.sharePercent(1, 3), 33);
  assert.equal(LAM.sharePercent(5, 0), 500);
  assert.equal(LAM.formatCount(1234567), '1,234,567');
  assert.equal(LAM.formatCount(100000, true), '100,000+');
});

test('hotBars highlights bars at 75% of the peak or more', () => {
  assert.deepEqual(LAM.hotBars([0, 3, 4, 2]), [false, true, true, false]);
  assert.deepEqual(LAM.hotBars([0, 0]), [false, false]);
});

test('offline basemap only replaces tiles that never loaded', () => {
  assert.equal(LAM.shouldUseOfflineBasemap(0, 6, 6), true);
  assert.equal(LAM.shouldUseOfflineBasemap(0, 5, 6), false);
  assert.equal(LAM.shouldUseOfflineBasemap(3, 50, 6), false);
});

test('animation progress never goes negative (rAF timestamps precede performance.now)', () => {
  // Regression: a frame timestamp earlier than the flight's start produced a
  // negative index, points[-1] was undefined and Leaflet threw on `.lat`.
  assert.equal(LAM.animationProgress(999.5, 1000, 1440), 0);
  assert.equal(LAM.animationProgress(1720, 1000, 1440), 0.5);
  assert.equal(LAM.animationProgress(9999, 1000, 1440), 1);
  assert.equal(LAM.animationProgress(5, 1, 0), 1);
  assert.equal(LAM.pathIndex(-0.01, 121), 0);
  assert.equal(LAM.pathIndex(0.5, 121), 60);
  assert.equal(LAM.pathIndex(1.5, 121), 120);
  assert.equal(LAM.pathIndex(Number.NaN, 121), 0);
});

const jumpsIn = (ring) =>
  ring.slice(1).filter((point, i) => Math.abs(point[0] - ring[i][0]) > 180).length;

test('flattenRing unwraps a ring that crosses the antimeridian and comes back', () => {
  // Fiji-like: 178°E -> 179°W -> back
  const fiji = [[178, -17], [-179, -17], [-179, -16], [178, -16], [178, -17]];
  const flat = LAM.flattenRing(fiji);
  assert.deepEqual(flat, [[178, -17], [181, -17], [181, -16], [178, -16], [178, -17]]);
  assert.equal(jumpsIn(flat), 0);
});

test('flattenRing closes a pole-encircling ring along the pole', () => {
  // Antarctica-like: one crossing, starts mid-ring
  const cap = [[0, -70], [90, -70], [180, -80], [-180, -80], [-90, -70], [0, -70]];
  const flat = LAM.flattenRing(cap);
  assert.deepEqual(flat[0], [-180, -80]); // starts right after the crossing
  // The only edge spanning more than 180° runs along the pole itself.
  const longEdges = flat
    .slice(1)
    .map((point, i) => [flat[i], point])
    .filter(([a, b]) => Math.abs(b[0] - a[0]) > 180);
  assert.deepEqual(longEdges, [[[180, -90], [-180, -90]]]);
  assert.deepEqual(flat.slice(-3), [[180, -90], [-180, -90], [-180, -80]]);
});

test('flattenGeometry leaves ordinary geometry untouched', () => {
  const square = { type: 'Polygon', coordinates: [[[0, 0], [1, 0], [1, 1], [0, 0]]] };
  assert.deepEqual(LAM.flattenGeometry(square), square);
  const multi = { type: 'MultiPolygon', coordinates: [[[[170, 0], [-170, 0], [-170, 1], [170, 0]]]] };
  assert.equal(jumpsIn(LAM.flattenGeometry(multi).coordinates[0][0]), 0);
  assert.equal(LAM.flattenGeometry(null), null);
});

test('keyTypeLabel shortens OpenSSH key type names', () => {
  assert.equal(LAM.keyTypeLabel('ssh-ed25519'), 'ED25519');
  assert.equal(LAM.keyTypeLabel('ssh-rsa'), 'RSA');
  assert.equal(LAM.keyTypeLabel('ecdsa-sha2-nistp256'), 'ECDSA');
  assert.equal(LAM.keyTypeLabel('sk-ssh-ed25519@openssh.com'), 'SK-ED25519');
  assert.equal(LAM.keyTypeLabel(''), 'KEY');
});

test('shortFingerprint keeps the scheme and a readable prefix', () => {
  const full = 'SHA256:' + 'A'.repeat(43);
  assert.equal(LAM.shortFingerprint(full), 'SHA256:AAAAAAAAAA…');
  assert.equal(LAM.shortFingerprint('SHA256:abc'), 'SHA256:abc');
  assert.equal(LAM.shortFingerprint('x'.repeat(20)), 'x'.repeat(16) + '…');
  assert.equal(LAM.shortFingerprint(null), '');
});

test('fingerprintLabel pairs a short HASSH with its client', () => {
  const hassh = '0123456789abcdef0123456789abcdef';
  assert.equal(LAM.fingerprintLabel(hassh, 'SSH-2.0-Go'), '01234567… · Go');
  assert.equal(LAM.fingerprintLabel(hassh, ''), '01234567…');
  assert.equal(LAM.fingerprintLabel('', ''), '(none)');
});

test('secretText shows the offered key for public-key attempts', () => {
  const key = { auth_method: 'publickey', key_type: 'ssh-rsa', key_fingerprint: 'SHA256:' + 'b'.repeat(43) };
  assert.equal(LAM.secretText(key), 'RSA SHA256:bbbbbbbbbb…');
  assert.equal(LAM.secretText({ auth_method: 'password', password: 'toor' }), 'toor');
  assert.equal(LAM.secretText({ password: '' }), '(empty)');
  assert.equal(LAM.secretText({ username: 'root' }), null); // withheld (CREDENTIAL_DISPLAY=hidden)
});

test('hotspots merge nearby events and grow sub-linearly', () => {
  assert.equal(LAM.hotspotKey([55.7558, 37.6173]), '55.8,37.6');
  assert.equal(LAM.hotspotKey([55.7801, 37.6299]), '55.8,37.6');
  assert.notEqual(LAM.hotspotKey([55.7558, 37.6173]), LAM.hotspotKey([59.93, 30.33]));
  assert.ok(LAM.hotspotRadius(4) > LAM.hotspotRadius(1));
  assert.ok(LAM.hotspotRadius(100) - LAM.hotspotRadius(25) < LAM.hotspotRadius(25));
  assert.equal(LAM.hotspotRadius(1e9), 18);
  assert.equal(LAM.hotspotRadius(0), LAM.hotspotRadius(1));
});

test('placeLabel names the origin as precisely as the data allows', () => {
  assert.equal(LAM.placeLabel({ city: 'Lagos', country: 'Nigeria' }), 'Lagos, Nigeria');
  assert.equal(LAM.placeLabel({ city: '-', country: 'Simulated' }), 'Simulated');
  assert.equal(LAM.placeLabel({}), 'Unknown origin');
});

test('latestTimestamp tracks the newest event for incremental polling', () => {
  const a = '2026-12-07T10:00:00+00:00';
  const b = '2026-12-07T10:00:05.250000+00:00';
  assert.equal(LAM.latestTimestamp([{ timestamp: a }, { timestamp: b }], null), b);
  assert.equal(LAM.latestTimestamp([{ timestamp: a }], b), b); // never goes backwards
  assert.equal(LAM.latestTimestamp([{ timestamp: 'garbage' }, {}], null), null);
  assert.equal(LAM.latestTimestamp([], a), a);
});
