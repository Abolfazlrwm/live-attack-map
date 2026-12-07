/* Live Attack Map — browser client.
 *
 * Socket.IO protocol 2: on every (re)connect the server sends one `history`
 * batch and a `stats` snapshot, then streams `attack` events and throttled
 * `stats` pushes. With STREAM_MODE=poll (serverless hosts, where requests of
 * one session reach different instances) the same handlers are fed by REST
 * polling of /api/attacks?since=... and /api/stats instead.
 * Counters, top lists and the timeline come from the server's
 * aggregates (exact totals, not this tab's buffer); the map and the live feed
 * show individual events. Attacker-controlled text is only ever inserted with
 * textContent. Pure rules live in core.js (window.LAM) and are unit-tested.
 */
(function () {
  'use strict';

  const LAM = window.LAM;
  const ACCENT = '#f0a63f';
  const EMBER = '#ff5c45';
  const MUTED = '#7a8599';
  const FEED_LIMIT = 40;
  const MAX_BEAMS = 40;
  const MAX_FLIGHTS = 24;
  const MAX_HOTSPOTS = 400;
  const HISTORY_ANIMATIONS = 6;
  const FLIGHT_MS = 1440;
  const BEAM_LINGER_MS = 4000;
  const RING_STEP_MS = 40;
  const TILE_FAILURES_BEFORE_FALLBACK = 6;
  const LINK_LOSS_NOTICE_MS = 4000;
  const TILE_BASE =
    'https://server.arcgisonline.com/ArcGIS/rest/services/Canvas/World_Dark_Gray_Base/MapServer/tile/{z}/{y}/{x}';
  const TILE_LABELS =
    'https://server.arcgisonline.com/ArcGIS/rest/services/Canvas/World_Dark_Gray_Reference/MapServer/tile/{z}/{y}/{x}';
  const GEO_SOURCES = { ipwhois: 'ipwho.is', maxmind: 'maxmind (offline)', none: 'disabled' };

  const $ = (id) => document.getElementById(id);
  const reducedMotion =
    typeof window.matchMedia === 'function' &&
    window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  /* ── map, target marker, basemap ───────────────────────────────────── */

  const map = L.map('map', { zoomControl: true }).setView([25, 20], 2);
  let target = [25, 20];

  const XHAIR_SVG = `
<svg width="30" height="30" viewBox="0 0 30 30" fill="none" aria-hidden="true">
  <circle cx="15" cy="15" r="9" stroke="#f0a63f" stroke-width="1.4" opacity="0.9"/>
  <circle cx="15" cy="15" r="4" stroke="#f0a63f" stroke-width="1" opacity="0.55"/>
  <path d="M15 0v6M15 24v6M0 15h6M24 15h6" stroke="#f0a63f" stroke-width="1.6"/>
  <circle cx="15" cy="15" r="1.8" fill="#ff5c45"/>
</svg>`;
  const targetMarker = L.marker(target, {
    icon: L.divIcon({ className: 'xhair', html: XHAIR_SVG, iconSize: [30, 30], iconAnchor: [15, 15] }),
    interactive: false,
    keyboard: false,
  }).addTo(map);

  function setTarget(config) {
    const point = LAM.coordinates(config);
    if (!point) return;
    target = point;
    targetMarker.setLatLng(target);
    const label = document.createElement('span');
    label.textContent = String(config.label || 'Honeypot');
    targetMarker.bindTooltip(label, { permanent: false, direction: 'top' });
  }

  const basemap = { layers: [], offline: null, loaded: 0, failed: 0 };

  function useTileBasemap() {
    const base = L.tileLayer(TILE_BASE, {
      attribution: 'Tiles &copy; Esri &mdash; Esri, DeLorme, NAVTEQ',
      maxZoom: 16,
    });
    const labels = L.tileLayer(TILE_LABELS, { maxZoom: 16, opacity: 0.8 });
    base.on('tileload', () => {
      basemap.loaded += 1;
    });
    base.on('tileerror', () => {
      basemap.failed += 1;
      if (LAM.shouldUseOfflineBasemap(basemap.loaded, basemap.failed, TILE_FAILURES_BEFORE_FALLBACK)) {
        useOfflineBasemap('Map tiles unreachable — showing the built-in offline map');
      }
    });
    basemap.layers = [base.addTo(map), labels.addTo(map)];
  }

  async function useOfflineBasemap(notice) {
    if (basemap.offline) return;
    basemap.offline = 'loading';
    basemap.layers.forEach((layer) => map.removeLayer(layer));
    basemap.layers = [];
    document.body.classList.add('offline-basemap');
    setText('tile-source', 'natural earth (offline)');
    try {
      const response = await fetch(document.body.dataset.worldAtlas);
      const topology = await response.json();
      const countries = topojson.feature(topology, topology.objects.countries);
      // Spherical data on a flat map: undo antimeridian wrap-around bands.
      countries.features.forEach((feature) => {
        feature.geometry = LAM.flattenGeometry(feature.geometry);
      });
      basemap.offline = L.geoJSON(countries, {
        interactive: false,
        attribution: 'Natural Earth',
        style: { color: '#2b3342', weight: 0.7, fillColor: '#161b24', fillOpacity: 1 },
      }).addTo(map);
      basemap.offline.bringToBack();
      if (notice) toast(notice);
    } catch (error) {
      basemap.offline = null; // events are still plotted on the plain background
    }
  }

  /* ── animation: one requestAnimationFrame loop for every beam and ring ─ */

  const flights = [];
  const rings = [];
  const beams = [];
  let frameRequested = false;
  let hold = false;

  function requestFrame() {
    if (!frameRequested) {
      frameRequested = true;
      requestAnimationFrame(tick);
    }
  }

  function startRing(latLng, color, grow, fade) {
    const marker = L.circleMarker(latLng, {
      radius: 3,
      color,
      weight: 1.3,
      fill: false,
      opacity: 0.85,
      interactive: false,
    }).addTo(map);
    rings.push({ marker, grow, fade, started: performance.now() });
    requestFrame();
  }

  function tick(now) {
    frameRequested = false;
    for (let i = flights.length - 1; i >= 0; i--) {
      const flight = flights[i];
      const progress = LAM.animationProgress(now, flight.started, FLIGHT_MS);
      flight.dot.setLatLng(flight.points[LAM.pathIndex(progress, flight.points.length)]);
      if (progress >= 1) {
        map.removeLayer(flight.dot);
        flights.splice(i, 1);
        flight.beam.expires = now + BEAM_LINGER_MS;
        startRing(target, ACCENT, 1.4, 18);
      }
    }
    for (let i = rings.length - 1; i >= 0; i--) {
      const ring = rings[i];
      const radius = 3 + ring.grow * (Math.max(0, now - ring.started) / RING_STEP_MS);
      if (radius >= ring.fade * 0.85) {
        map.removeLayer(ring.marker);
        rings.splice(i, 1);
      } else {
        ring.marker.setRadius(radius);
        ring.marker.setStyle({ opacity: Math.max(0, 0.85 - radius / ring.fade) });
      }
    }
    for (let i = beams.length - 1; i >= 0; i--) {
      if (beams[i].expires && now >= beams[i].expires) {
        map.removeLayer(beams[i].layer);
        beams.splice(i, 1);
      }
    }
    if (flights.length || rings.length || beams.some((beam) => beam.expires)) requestFrame();
  }

  function animateAttack(record) {
    const origin = LAM.coordinates(record);
    // Hidden tabs and HOLD start nothing, so no backlog piles up while away;
    // past the flight cap, extra events still reach the feed and counters.
    if (!origin || hold || document.hidden || flights.length >= MAX_FLIGHTS) return;
    const from = [origin[0], LAM.shortestLongitude(origin[1], target[1])];
    const points = LAM.arcPoints(from, target, 0.16, 120);
    const layer = L.layerGroup([
      L.polyline(points, { color: EMBER, weight: 3.5, opacity: 0.1, interactive: false }),
      L.polyline(points, {
        color: EMBER,
        weight: 1.5,
        opacity: 0.55,
        dashArray: '3 7',
        interactive: false,
      }),
    ]).addTo(map);
    const beam = { layer, expires: 0 };
    beams.push(beam);
    while (beams.length > MAX_BEAMS) map.removeLayer(beams.shift().layer);
    if (reducedMotion) {
      beam.expires = performance.now() + BEAM_LINGER_MS;
      requestFrame();
      return;
    }
    startRing(from, EMBER, 1.0, 12);
    const dot = L.circleMarker(from, {
      radius: 3,
      color: EMBER,
      fillColor: EMBER,
      fillOpacity: 0.95,
      weight: 0,
      interactive: false,
    }).addTo(map);
    flights.push({ points, started: performance.now(), dot, beam });
    requestFrame();
  }

  /* ── origin hotspots: where attacks came from, not only the last 4 seconds ─ */

  // One marker per origin (≈ city), sized by its attempt count. The newest
  // MAX_HOTSPOTS origins are kept; a reconnect rebuilds them from history.
  const hotspots = new Map();
  const hotspotLayer = L.layerGroup().addTo(map);

  function addHotspot(record) {
    const point = LAM.coordinates(record);
    if (!point) return;
    const key = LAM.hotspotKey(point);
    let spot = hotspots.get(key);
    if (spot) {
      hotspots.delete(key); // re-insert: Map order doubles as recency
    } else {
      const label = document.createElement('span');
      const marker = L.circleMarker(point, {
        radius: LAM.hotspotRadius(1),
        color: EMBER,
        weight: 1,
        opacity: 0.7,
        fillColor: EMBER,
        fillOpacity: 0.28,
        className: 'hotspot',
      });
      marker.bindTooltip(label, { direction: 'top', offset: [0, -4] });
      spot = { marker, label, count: 0, place: LAM.placeLabel(record) };
      hotspotLayer.addLayer(marker);
    }
    spot.count += 1;
    spot.marker.setRadius(LAM.hotspotRadius(spot.count));
    spot.label.textContent = `${spot.place} · ${LAM.formatCount(spot.count)} attempt${spot.count === 1 ? '' : 's'}`;
    hotspots.set(key, spot);
    while (hotspots.size > MAX_HOTSPOTS) {
      const [oldest, stale] = hotspots.entries().next().value;
      hotspotLayer.removeLayer(stale.marker);
      hotspots.delete(oldest);
    }
  }

  function resetHotspots(records) {
    hotspotLayer.clearLayers();
    hotspots.clear();
    records.forEach(addHotspot);
  }

  /* ── live feed ──────────────────────────────────────────────────────── */

  const feed = $('feed');

  function setText(id, text) {
    const element = $(id);
    if (element) element.textContent = text;
  }

  function feedRow(record) {
    const row = document.createElement('div');
    row.className = 'row';
    if (record.demo === true) {
      row.classList.add('demo');
      row.title = 'Synthetic demo event';
    }
    const time = document.createElement('span');
    time.className = 't';
    time.textContent = LAM.utcTime(record.timestamp);
    const ip = document.createElement('span');
    ip.className = 'ip';
    ip.textContent = String(record.src_ip || 'unknown');
    const cc = document.createElement('span');
    cc.className = 'cc';
    cc.textContent = LAM.countryCode(record);
    if (record.country) cc.title = String(record.country);
    const cred = document.createElement('span');
    cred.className = 'cred';
    const user = document.createElement('b');
    user.textContent = String(record.username || 'unknown');
    cred.append(user);
    const secret = LAM.secretText(record);
    if (secret !== null) {
      const value = document.createElement('i');
      value.textContent = secret;
      if (record.auth_method === 'publickey') {
        value.className = 'key';
        value.title = String(record.key_fingerprint || '');
      }
      cred.append(document.createTextNode(':'), value);
    }
    const client = [record.client_version, record.hassh && 'HASSH ' + record.hassh];
    if (client.some(Boolean)) cred.title = client.filter(Boolean).map(String).join('\n');
    row.append(time, ip, cc, cred);
    return row;
  }

  function showFeedPlaceholder() {
    const empty = document.createElement('div');
    empty.className = 'empty';
    empty.textContent = '— waiting for the first attempt —';
    feed.replaceChildren(empty);
  }

  /** Prepend records (oldest first in the array) so the newest ends on top. */
  function prependRows(records) {
    const placeholder = feed.querySelector('.empty');
    if (placeholder) placeholder.remove();
    const fragment = document.createDocumentFragment();
    const newest = records.slice(-FEED_LIMIT);
    for (let i = newest.length - 1; i >= 0; i--) fragment.append(feedRow(newest[i]));
    feed.prepend(fragment);
    while (feed.children.length > FEED_LIMIT) feed.lastChild.remove();
  }

  /* ── stats panels (server aggregates) ──────────────────────────────── */

  const tweens = new Map();

  function setNum(id, value, capped) {
    const element = $(id);
    const next = Number(value) || 0;
    const previous = tweens.has(id) ? tweens.get(id) : 0;
    tweens.set(id, next);
    element.classList.toggle('zero', next === 0);
    if (previous === next || reducedMotion || document.hidden) {
      element.textContent = LAM.formatCount(next, capped);
      return;
    }
    const started = performance.now();
    const step = (now) => {
      const t = Math.min(1, (now - started) / 350);
      const eased = 1 - Math.pow(1 - t, 3);
      element.textContent = LAM.formatCount(Math.round(previous + (next - previous) * eased), capped);
      if (t < 1 && tweens.get(id) === next) requestAnimationFrame(step);
    };
    requestAnimationFrame(step);
  }

  function fillList(id, rows, total, options) {
    const list = $(id);
    const settings = options || {};
    list.replaceChildren();
    if (!rows || !rows.length) {
      const item = document.createElement('li');
      const none = document.createElement('span');
      none.className = 'k none';
      none.textContent = '— no data yet';
      item.append(none);
      list.append(item);
      return;
    }
    const peak = rows[0].count;
    rows.forEach((row, index) => {
      const item = document.createElement('li');
      if (settings.hot && index === 0 && rows.length > 1 && rows[0].count > rows[1].count) {
        item.className = 'hot';
      }
      const label = settings.label ? settings.label(row.key, row) : LAM.keyLabel(row.key);
      const name = document.createElement('span');
      name.className = 'k';
      name.textContent = label;
      name.title = `${String(row.key || label)} · ${LAM.sharePercent(row.count, total)}% of events`;
      const meter = document.createElement('span');
      meter.className = 'meter';
      const bar = document.createElement('i');
      bar.style.width = LAM.meterWidth(row.count, peak) + '%';
      meter.append(bar);
      const count = document.createElement('span');
      count.className = 'v';
      count.textContent = LAM.formatCount(row.count);
      item.append(name, meter, count);
      list.append(item);
    });
  }

  const pressureSegments = document.querySelectorAll('.pressure .pseg i');
  const pressureWord = $('plevel');

  function setPressure(perMinute) {
    const level = LAM.pressureLevel(perMinute);
    const lit = level === 4 ? pressureSegments.length : level;
    pressureSegments.forEach((segment, index) => {
      segment.className = index < lit ? 'on-' + (index + 1) : '';
    });
    pressureWord.textContent = LAM.PRESSURE_LEVELS[level];
    pressureWord.setAttribute('data-l', String(level));
  }

  Chart.defaults.font.family = "'IBM Plex Mono', monospace";
  Chart.defaults.font.size = 9;
  const timeline = new Chart($('timeline-chart').getContext('2d'), {
    type: 'bar',
    data: {
      labels: [],
      datasets: [{ data: [], backgroundColor: ACCENT, borderWidth: 0, borderRadius: 2, barPercentage: 0.65 }],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      animation: { duration: reducedMotion ? 0 : 300 },
      plugins: {
        legend: { display: false },
        tooltip: {
          displayColors: false,
          backgroundColor: '#151a22',
          borderColor: '#232935',
          borderWidth: 1,
          titleColor: '#8b95a7',
          bodyColor: '#d6dce4',
          titleFont: { family: "'IBM Plex Mono', monospace", size: 9 },
          bodyFont: { family: "'IBM Plex Mono', monospace", size: 11, weight: '600' },
          padding: 8,
          cornerRadius: 6,
          callbacks: { title: (items) => (items.length ? items[0].label + ' UTC' : '') },
        },
      },
      scales: {
        x: {
          ticks: { color: MUTED, maxTicksLimit: 6, maxRotation: 0 },
          grid: { display: false },
          border: { color: '#232935' },
        },
        y: {
          beginAtZero: true,
          ticks: { color: MUTED, precision: 0, maxTicksLimit: 4 },
          grid: { color: '#1b202a' },
          border: { display: false },
        },
      },
    },
  });

  function updateTimeline(series) {
    if (!Array.isArray(series)) return;
    const counts = series.map((point) => point.count);
    const hot = LAM.hotBars(counts);
    timeline.data.labels = series.map((point) => point.time);
    timeline.data.datasets[0].data = counts;
    timeline.data.datasets[0].backgroundColor = hot.map((isHot) => (isHot ? EMBER : ACCENT));
    timeline.update();
  }

  let showPasswords = true;
  let pendingStats = null;

  function renderStats(snapshot) {
    if (!snapshot || !snapshot.top) return;
    setNum('total', snapshot.total);
    setNum('unique', snapshot.unique_sources, snapshot.unique_sources_capped);
    setNum('last60', snapshot.last_60s);
    setNum('countries', snapshot.countries);
    setPressure(snapshot.last_60s);
    fillList('top-countries', snapshot.top.countries, snapshot.total, { hot: true });
    fillList('top-users', snapshot.top.usernames, snapshot.total);
    if (showPasswords) fillList('top-passwords', snapshot.top.passwords, snapshot.total);
    fillList('top-clients', snapshot.top.clients, snapshot.total, { label: LAM.clientLabel });
    fillList('top-fingerprints', snapshot.top.fingerprints, snapshot.total, {
      label: (key, row) => LAM.fingerprintLabel(key, row.client),
    });
    const keys = snapshot.top.keys || [];
    $('keys-panel').hidden = keys.length === 0;
    if (keys.length) {
      fillList('top-keys', keys, snapshot.total, {
        label: (key, row) => LAM.offeredKeyLabel(key, row.type),
      });
    }
    updateTimeline(snapshot.timeline);
  }

  /** At most one render per frame; hidden tabs render once when shown again. */
  function scheduleStats(snapshot) {
    const first = pendingStats === null;
    pendingStats = snapshot;
    if (first) {
      requestAnimationFrame(() => {
        const latest = pendingStats;
        pendingStats = null;
        renderStats(latest);
      });
    }
  }

  /* ── header: link status, hold, toasts, clock ──────────────────────── */

  function setLink(state) {
    $('link').classList.toggle('down', state !== 'live');
    setText('link-label', { live: 'LINK LIVE', auth: 'AUTH REQUIRED' }[state] || 'LINK DOWN');
  }

  const holdButton = $('hold');
  // While on HOLD the stream keeps arriving: the newest FEED_LIMIT events are
  // parked here (a reconnect's history replaces them) and shown on RESUME.
  const held = { records: [], history: null, missed: 0 };

  function setHold(next) {
    hold = next;
    holdButton.classList.toggle('active', hold);
    holdButton.setAttribute('aria-pressed', String(hold));
    if (!hold) releaseHeld();
    showHeldCount();
  }

  /** "RESUME" while held, with the number of events waiting once any arrive. */
  function showHeldCount() {
    if (!hold) {
      holdButton.textContent = 'HOLD';
      return;
    }
    holdButton.textContent = held.missed ? `RESUME · ${LAM.formatCount(held.missed)}` : 'RESUME';
  }

  function holdRecord(record) {
    held.records.push(record);
    if (held.records.length > FEED_LIMIT) held.records.shift();
    held.missed += 1;
    showHeldCount();
  }

  function holdHistory(records) {
    held.history = records;
    held.records = [];
    held.missed = records.length;
    showHeldCount();
  }

  function releaseHeld() {
    const { history, records, missed } = held;
    held.history = null;
    held.records = [];
    held.missed = 0;
    if (history) {
      feed.replaceChildren();
      if (history.length) prependRows(history);
      else showFeedPlaceholder();
      resetHotspots(history);
    }
    if (records.length) {
      prependRows(records);
      records.forEach(addHotspot);
    }
    if (missed && !history) toast(`Resumed · ${LAM.formatCount(missed)} new event${missed === 1 ? '' : 's'}`);
  }

  holdButton.addEventListener('click', () => setHold(!hold));
  document.addEventListener('keydown', (event) => {
    if (event.repeat || event.metaKey || event.ctrlKey || event.altKey) return;
    if (event.key !== 'h' && event.key !== 'H') return;
    const element = event.target;
    if (element && (element.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(element.tagName))) {
      return;
    }
    setHold(!hold);
  });

  function toast(message) {
    const box = $('toasts');
    const element = document.createElement('div');
    element.className = 'toast';
    element.textContent = message;
    box.append(element);
    while (box.children.length > 3) box.firstChild.remove();
    setTimeout(() => {
      element.classList.add('bye');
      setTimeout(() => element.remove(), 550);
    }, 2600);
  }

  function tickClock() {
    setText('clock', new Date().toISOString().slice(11, 19));
  }
  tickClock();
  setInterval(tickClock, 1000);

  /* ── boot ───────────────────────────────────────────────────────────── */

  async function loadConfig() {
    try {
      const response = await fetch('/api/config', { credentials: 'same-origin' });
      return response.ok ? await response.json() : {};
    } catch (error) {
      return {}; // keep the defaults; the stream still works
    }
  }

  function applyConfig(config) {
    if (config.target) setTarget(config.target);
    if (config.version) setText('ver', 'v' + config.version);
    $('demo-badge').hidden = !config.demo;
    showPasswords = config.credentials !== 'hidden';
    $('passwords-panel').hidden = !showPasswords;
    if (config.credentials === 'masked') setText('passwords-title', 'Passwords attempted · masked');
    setText('geo-source', GEO_SOURCES[config.geo_provider] || 'ipwho.is');
    if (config.basemap === 'offline') {
      useOfflineBasemap(null);
    } else {
      useTileBasemap();
    }
  }

  /* ── streams: Socket.IO push, or stateless polling on serverless hosts ── */

  const POLL_MS = 2000;
  const POLL_HIDDEN_MS = 15000;

  /** Socket.IO protocol 2: `history` + `stats` on connect, then pushes. */
  function socketStream(handlers) {
    const socket = io({ auth: { protocol: 2 } });
    socket.on('connect', handlers.live);
    socket.on('disconnect', () => handlers.down('down'));
    socket.on('connect_error', (error) =>
      handlers.down(error && error.message === 'authentication required' ? 'auth' : 'down'),
    );
    socket.on('history', handlers.history);
    socket.on('attack', handlers.attack);
    socket.on('stats', handlers.stats);
    return {
      simulate(lat, lon) {
        socket.emit('simulate', { lat, lon });
      },
    };
  }

  /** STREAM_MODE=poll: REST polling, for hosts that route each request to any instance. */
  function pollStream(handlers) {
    let since = null;
    let first = true;
    let polls = 0;
    let running = false;
    let timer = null;

    async function getJson(url) {
      const response = await fetch(url, { credentials: 'same-origin', cache: 'no-store' });
      if (response.status === 401) throw new Error('authentication required');
      if (!response.ok) throw new Error('HTTP ' + response.status);
      return response.json();
    }

    async function poll() {
      running = true;
      try {
        const url = since ? '/api/attacks?since=' + encodeURIComponent(since) : '/api/attacks';
        const records = await getJson(url);
        if (first) {
          handlers.history(records);
          first = false;
        } else {
          records.forEach(handlers.attack);
        }
        since = LAM.latestTimestamp(records, since);
        if (polls % 2 === 0) handlers.stats(await getJson('/api/stats'));
        polls += 1;
        handlers.live();
      } catch (error) {
        handlers.down(error && error.message === 'authentication required' ? 'auth' : 'down');
      } finally {
        running = false;
        timer = setTimeout(poll, document.hidden ? POLL_HIDDEN_MS : POLL_MS);
      }
    }

    document.addEventListener('visibilitychange', () => {
      if (!document.hidden && !running) {
        clearTimeout(timer);
        poll();
      }
    });
    poll();
    return {
      async simulate(lat, lon) {
        try {
          const response = await fetch('/api/simulate', {
            method: 'POST',
            credentials: 'same-origin',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ lat, lon }),
          });
          // The next poll may reach another instance: show the event right away.
          if (response.ok) handlers.attack(await response.json());
        } catch (error) {
          // a failed launch is not worth an error toast; the next click retries
        }
      },
    };
  }

  async function boot() {
    const config = await loadConfig();
    applyConfig(config);
    setPressure(0);

    const seen = new LAM.BoundedSet(4000);
    const bootSplash = $('boot');
    let lostTimer = null;
    let announcedLoss = false;
    let linkState = 'connecting';
    const dismissBoot = () => {
      if (!bootSplash || bootSplash.classList.contains('gone')) return;
      bootSplash.classList.add('gone');
      setTimeout(() => bootSplash.remove(), 700);
    };
    setTimeout(dismissBoot, 5000); // never let the splash outlive the link status

    const handlers = {
      live() {
        if (linkState === 'live') return;
        linkState = 'live';
        setLink('live');
        dismissBoot();
        clearTimeout(lostTimer);
        if (announcedLoss) toast('Link restored');
        announcedLoss = false;
      },
      down(state) {
        dismissBoot();
        if (linkState === state) return; // polling reports every failed attempt
        const wasLive = linkState === 'live';
        linkState = state;
        setLink(state);
        if (!wasLive) return;
        clearTimeout(lostTimer);
        lostTimer = setTimeout(() => {
          announcedLoss = true;
          toast('Link lost — reconnecting…');
        }, LINK_LOSS_NOTICE_MS);
      },
      history(records) {
        if (!Array.isArray(records)) return;
        seen.clear();
        records.forEach((record) => seen.add(LAM.eventKey(record)));
        if (hold) {
          holdHistory(records);
          return;
        }
        if (records.length) {
          feed.replaceChildren();
          prependRows(records);
        } else {
          showFeedPlaceholder();
        }
        resetHotspots(records);
        records.slice(-HISTORY_ANIMATIONS).forEach((record, index) => {
          setTimeout(() => animateAttack(record), index * 250);
        });
      },
      attack(record) {
        const key = LAM.eventKey(record);
        if (seen.has(key)) return;
        seen.add(key);
        if (hold) {
          holdRecord(record);
          return;
        }
        animateAttack(record);
        addHotspot(record);
        prependRows([record]);
      },
      stats: scheduleStats,
    };

    const stream = config.stream === 'poll' ? pollStream(handlers) : socketStream(handlers);
    document.body.dataset.stream = config.stream === 'poll' ? 'poll' : 'socketio';
    setText('stream-source', config.stream === 'poll' ? 'polling' : 'socket.io');

    if (config.interactive) {
      document.body.classList.add('interactive');
      map.on('click', (event) => {
        const hint = $('simhint');
        if (hint) hint.classList.add('used');
        stream.simulate(event.latlng.lat, event.latlng.lng);
        toast(
          'SIMULATED LAUNCH · ' +
            event.latlng.lat.toFixed(1) +
            '°, ' +
            event.latlng.lng.toFixed(1) +
            '°',
        );
      });
    }
  }

  boot();
})();
