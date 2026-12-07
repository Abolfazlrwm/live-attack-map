/* Live Attack Map — pure client logic (no DOM, no Leaflet).
 *
 * Loaded before app.js in the browser (exposed as window.LAM) and imported by
 * the Node test-suite (tests/js), so every rule that decides what the
 * dashboard shows is unit-tested without a browser.
 */
(function (root, factory) {
  'use strict';
  const api = factory();
  if (typeof module === 'object' && module.exports) {
    module.exports = api;
  } else {
    root.LAM = api;
  }
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  const PRESSURE_LEVELS = ['IDLE', 'LOW', 'ELEVATED', 'HIGH', 'CRITICAL'];
  const NUMBER_FORMAT = new Intl.NumberFormat('en-US');

  /** Stable identity for de-duplication: the server id, else the legacy key. */
  function eventKey(record) {
    if (record && record.id) return String(record.id);
    const r = record || {};
    return [r.timestamp, r.src_ip, r.src_port, r.username].join('|');
  }

  /** A Set that forgets its oldest entries beyond `limit`. */
  class BoundedSet {
    constructor(limit) {
      this.limit = limit;
      this.items = new Set();
    }
    has(key) {
      return this.items.has(key);
    }
    add(key) {
      this.items.add(key);
      while (this.items.size > this.limit) {
        this.items.delete(this.items.values().next().value);
      }
    }
    clear() {
      this.items.clear();
    }
    get size() {
      return this.items.size;
    }
  }

  /** 0..4 from attempts in the last minute (IDLE, LOW, ELEVATED, HIGH, CRITICAL). */
  function pressureLevel(perMinute) {
    const n = Number(perMinute) || 0;
    if (n <= 0) return 0;
    if (n < 10) return 1;
    if (n < 25) return 2;
    if (n < 50) return 3;
    return 4;
  }

  /** Shift `lon` by whole turns so the arc to `targetLon` takes the short way. */
  function shortestLongitude(lon, targetLon) {
    let shifted = Number(lon);
    while (shifted - targetLon > 180) shifted -= 360;
    while (targetLon - shifted > 180) shifted += 360;
    return shifted;
  }

  /** Quadratic Bézier from `from` to `to`, bulging perpendicular by `bend`. */
  function arcPoints(from, to, bend, steps) {
    const dLat = to[0] - from[0];
    const dLng = to[1] - from[1];
    const control = [(from[0] + to[0]) / 2 - dLng * bend, (from[1] + to[1]) / 2 + dLat * bend];
    const points = [];
    for (let i = 0; i <= steps; i++) {
      const t = i / steps;
      const a = (1 - t) * (1 - t);
      const b = 2 * (1 - t) * t;
      const c = t * t;
      points.push([
        a * from[0] + b * control[0] + c * to[0],
        a * from[1] + b * control[1] + c * to[1],
      ]);
    }
    return points;
  }

  /** Valid [lat, lon] for a record, or null when it cannot be plotted. */
  function coordinates(record) {
    if (!record || record.lat == null || record.lon == null) return null;
    const lat = Number(record.lat);
    const lon = Number(record.lon);
    if (!Number.isFinite(lat) || !Number.isFinite(lon)) return null;
    if (Math.abs(lat) > 90 || Math.abs(lon) > 180) return null;
    return [lat, lon];
  }

  /** HH:MM:SS in UTC — the same clock as the header and the timeline axis. */
  function utcTime(timestamp) {
    const parsed = new Date(timestamp);
    return Number.isNaN(parsed.getTime()) ? '--:--:--' : parsed.toISOString().slice(11, 19);
  }

  function countryCode(record) {
    const code = record && record.country_code ? String(record.country_code) : '';
    if (code) return code.slice(0, 3).toUpperCase();
    const country = record && record.country ? String(record.country) : '?';
    return country.slice(0, 2).toUpperCase();
  }

  /** Displayed password, '(empty)' for blank attempts, null when withheld. */
  function passwordText(record) {
    if (!record || !Object.prototype.hasOwnProperty.call(record, 'password')) return null;
    return record.password ? String(record.password) : '(empty)';
  }

  /** Label for an aggregated key; blank attempts are a real pattern, not noise. */
  function keyLabel(key) {
    return key === '' || key == null ? '(empty)' : String(key);
  }

  /** "SSH-2.0-OpenSSH_8.9p1" -> "OpenSSH_8.9p1". */
  function clientLabel(version) {
    return String(version || '').replace(/^SSH-[\d.]+-/, '') || '(unknown)';
  }

  /** "ssh-ed25519" -> "ED25519", "ssh-rsa" -> "RSA", "ecdsa-sha2-nistp256" -> "ECDSA". */
  function keyTypeLabel(type) {
    const text = String(type || '');
    if (!text) return 'KEY';
    if (text.startsWith('ecdsa-')) return 'ECDSA';
    if (text.startsWith('sk-')) return 'SK-' + keyTypeLabel(text.slice(3).replace(/@.*$/, ''));
    return text.replace(/^ssh-/, '').replace(/@.*$/, '').toUpperCase();
  }

  /** "SHA256:<43 chars>" -> "SHA256:<first 10>…"; anything else is cut to 16 characters. */
  function shortFingerprint(fingerprint) {
    const text = String(fingerprint || '');
    const match = /^SHA256:(.+)$/.exec(text);
    if (match) return 'SHA256:' + match[1].slice(0, 10) + (match[1].length > 10 ? '…' : '');
    return text.length > 16 ? text.slice(0, 16) + '…' : text;
  }

  /** HASSH list label: first 8 hex digits, plus the client seen with it. */
  function fingerprintLabel(hassh, client) {
    const text = String(hassh || '');
    const short = text.length > 8 ? text.slice(0, 8) + '…' : text || '(none)';
    return client ? short + ' · ' + clientLabel(client) : short;
  }

  /** Offered-key list label: "ED25519 SHA256:AbCdEfGhIj…". */
  function offeredKeyLabel(fingerprint, type) {
    return keyTypeLabel(type) + ' ' + shortFingerprint(fingerprint);
  }

  /** What the feed shows after "user:": the password, the offered key, or null (withheld). */
  function secretText(record) {
    if (record && record.auth_method === 'publickey') {
      return offeredKeyLabel(record.key_fingerprint, record.key_type);
    }
    return passwordText(record);
  }

  /** Map hotspots merge events within about 0.1° (≈ 11 km), i.e. the same city. */
  function hotspotKey(point) {
    return point[0].toFixed(1) + ',' + point[1].toFixed(1);
  }

  /** Marker radius in pixels: grows with the square root of the count, capped. */
  function hotspotRadius(count) {
    const n = Math.max(1, Number(count) || 1);
    return Math.min(18, 2.5 + 2 * Math.sqrt(n));
  }

  /** The newest parseable timestamp among `records` and `current` (kept as sent). */
  function latestTimestamp(records, current) {
    let best = current || null;
    let bestTime = best ? Date.parse(best) : -Infinity;
    (records || []).forEach((record) => {
      const value = record && record.timestamp;
      const time = typeof value === 'string' ? Date.parse(value) : NaN;
      if (Number.isFinite(time) && time > bestTime) {
        best = value;
        bestTime = time;
      }
    });
    return best;
  }

  /** "Moscow, Russia", "Russia" or "Unknown origin". */
  function placeLabel(record) {
    const city = record && record.city && record.city !== '-' ? String(record.city) : '';
    const country = record && record.country ? String(record.country) : '';
    if (city && country) return city + ', ' + country;
    return city || country || 'Unknown origin';
  }

  function meterWidth(value, peak) {
    return Math.max(4, Math.round((value / Math.max(1, peak)) * 100));
  }

  function sharePercent(value, total) {
    return Math.round((value / (total || 1)) * 100);
  }

  function formatCount(value, capped) {
    const text = NUMBER_FORMAT.format(Number(value) || 0);
    return capped ? text + '+' : text;
  }

  /** Bars at or above 75% of the peak are highlighted. */
  function hotBars(counts) {
    const peak = Math.max(1, ...counts);
    return counts.map((count) => count > 0 && count >= peak * 0.75);
  }

  /** Should the client stop waiting for tiles and draw the offline map? */
  function shouldUseOfflineBasemap(loaded, failed, threshold) {
    return loaded === 0 && failed >= threshold;
  }

  /** Animation progress in [0, 1].
   *
   * A requestAnimationFrame timestamp marks the *start* of the frame, so it
   * can be earlier than a performance.now() taken while that frame was being
   * prepared: elapsed time must be clamped at zero, never negative.
   */
  function animationProgress(now, started, duration) {
    if (!(duration > 0)) return 1;
    return Math.min(1, Math.max(0, (now - started) / duration));
  }

  /** Index of the point to show at `progress` along a path of `count` points. */
  function pathIndex(progress, count) {
    if (count <= 0) return 0;
    const clamped = Math.min(1, Math.max(0, Number(progress) || 0));
    return Math.round(clamped * (count - 1));
  }

  function crossesAntimeridian(a, b) {
    return Math.abs(b[0] - a[0]) > 180;
  }

  /** Make one GeoJSON ring drawable on a flat (Web Mercator) map.
   *
   * Natural Earth/world-atlas rings are made for spherical projections: a ring
   * that crosses the 180° meridian jumps from +180 to -180, which a flat map
   * draws as a band across the whole world.
   * - Crossing and coming back (Russia, Fiji): unwrap the longitudes so the
   *   ring stays continuous (the far tip lands just past ±180).
   * - Crossing once (Antarctica encircles the pole): start right after the
   *   crossing, so the ring runs -180..180, and close it along the pole.
   */
  function flattenRing(ring) {
    let jumps = 0;
    for (let i = 1; i < ring.length; i++) {
      if (crossesAntimeridian(ring[i - 1], ring[i])) jumps++;
    }
    if (jumps === 0) return ring;

    if (jumps % 2 === 1) {
      const closed = ring.length > 1 && ring[0][0] === ring[ring.length - 1][0] &&
        ring[0][1] === ring[ring.length - 1][1];
      const points = closed ? ring.slice(0, -1) : ring.slice();
      const n = points.length;
      let start = 0;
      for (let i = 0; i < n; i++) {
        if (crossesAntimeridian(points[(i - 1 + n) % n], points[i])) {
          start = i;
          break;
        }
      }
      const rotated = points.slice(start).concat(points.slice(0, start));
      const meanLat = rotated.reduce((sum, point) => sum + point[1], 0) / n;
      const pole = meanLat < 0 ? -90 : 90;
      const first = rotated[0];
      const last = rotated[rotated.length - 1];
      return rotated.concat([[last[0], pole], [first[0], pole], [first[0], first[1]]]);
    }

    const unwrapped = [[ring[0][0], ring[0][1]]];
    let offset = 0;
    for (let i = 1; i < ring.length; i++) {
      const delta = ring[i][0] + offset - unwrapped[i - 1][0];
      if (delta > 180) offset -= 360;
      else if (delta < -180) offset += 360;
      unwrapped.push([ring[i][0] + offset, ring[i][1]]);
    }
    return unwrapped;
  }

  /** Apply flattenRing to every ring of a Polygon or MultiPolygon. */
  function flattenGeometry(geometry) {
    if (!geometry) return geometry;
    if (geometry.type === 'Polygon') {
      return { type: 'Polygon', coordinates: geometry.coordinates.map(flattenRing) };
    }
    if (geometry.type === 'MultiPolygon') {
      return {
        type: 'MultiPolygon',
        coordinates: geometry.coordinates.map((polygon) => polygon.map(flattenRing)),
      };
    }
    return geometry;
  }

  return {
    PRESSURE_LEVELS,
    BoundedSet,
    animationProgress,
    arcPoints,
    clientLabel,
    coordinates,
    countryCode,
    eventKey,
    fingerprintLabel,
    flattenGeometry,
    flattenRing,
    formatCount,
    hotBars,
    hotspotKey,
    hotspotRadius,
    keyLabel,
    keyTypeLabel,
    latestTimestamp,
    meterWidth,
    offeredKeyLabel,
    passwordText,
    pathIndex,
    placeLabel,
    pressureLevel,
    secretText,
    sharePercent,
    shortFingerprint,
    shortestLongitude,
    shouldUseOfflineBasemap,
    utcTime,
  };
});
