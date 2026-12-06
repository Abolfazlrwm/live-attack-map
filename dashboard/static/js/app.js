/* ────────────────────────────────────────────────────────────
   Live Attack Map — client. The server replays its recent-history
   buffer on every (re)connect, so events are keyed and de-duplicated
   before they reach the counters, the map or the feed. In demo mode
   the map is interactive: a click launches a simulated attack from
   that spot (server generates every field but the coordinates).
   ──────────────────────────────────────────────────────────── */

const map = L.map('map', { zoomControl: true }).setView([25, 20], 2);
/* Esri dark gray canvas — a no-API-key basemap; CARTO started rejecting
   unauthenticated tile requests, which blanked the demo map. */
L.tileLayer('https://server.arcgisonline.com/ArcGIS/rest/services/Canvas/World_Dark_Gray_Base/MapServer/tile/{z}/{y}/{x}', {
  attribution: 'Tiles &copy; Esri &mdash; Esri, DeLorme, NAVTEQ', maxZoom: 16
}).addTo(map);
L.tileLayer('https://server.arcgisonline.com/ArcGIS/rest/services/Canvas/World_Dark_Gray_Reference/MapServer/tile/{z}/{y}/{x}', {
  maxZoom: 16, opacity: 0.8
}).addTo(map);

const ACCENT = '#f0a63f', EMBER = '#ff5c45';

let TARGET = [25, 20];
const events = [];
const activeLines = [];
const MAX_LINES = 40;

const seen = new Set();
function eventKey(rec) {
  return [rec.timestamp, rec.src_ip, rec.src_port, rec.username].join('|');
}
function remember(key) {
  seen.add(key);
  if (seen.size > 2000) seen.delete(seen.values().next().value);
}

/* crosshair target marker */
const XHAIR_SVG = `
<svg width="30" height="30" viewBox="0 0 30 30" fill="none">
  <circle cx="15" cy="15" r="9" stroke="#f0a63f" stroke-width="1.4" opacity="0.9"/>
  <circle cx="15" cy="15" r="4" stroke="#f0a63f" stroke-width="1" opacity="0.55"/>
  <path d="M15 0v6M15 24v6M0 15h6M24 15h6" stroke="#f0a63f" stroke-width="1.6"/>
  <circle cx="15" cy="15" r="1.8" fill="#ff5c45"/>
</svg>`;
const targetMarker = L.marker(TARGET, {
  icon: L.divIcon({ className: 'xhair', html: XHAIR_SVG, iconSize: [30, 30], iconAnchor: [15, 15] }),
  interactive: false,
}).addTo(map);

function setTargetMarker(target) {
  TARGET = [Number(target.lat), Number(target.lon)];
  targetMarker.setLatLng(TARGET);
  const label = document.createElement('span');
  label.textContent = String(target.label || 'Honeypot');
  targetMarker.bindTooltip(label, { permanent: false, direction: 'top' });
}

async function loadConfig() {
  try {
    const res = await fetch('/api/config');
    if (!res.ok) return null;
    const data = await res.json();
    if (data && data.target) setTargetMarker(data.target);
    if (data && data.version) document.getElementById('ver').textContent = 'v' + data.version;
    return data || null;
  } catch (error) {
    // Keep the safe default marker when config is temporarily unavailable.
    return null;
  }
}

/* expanding ring — at the target when a trace lands, at the origin
   when an attempt sets off */
function ripple(latLng, color, grow, fade) {
  const ring = L.circleMarker(latLng, {
    radius: 3, color, weight: 1.3, fill: false, opacity: 0.85,
  }).addTo(map);
  let r = 3;
  const timer = setInterval(() => {
    r += grow;
    ring.setRadius(r);
    ring.setStyle({ opacity: Math.max(0, 0.85 - r / fade) });
    if (r >= fade * 0.85) { clearInterval(timer); map.removeLayer(ring); }
  }, 40);
}

function impactRing() {
  ripple(TARGET, ACCENT, 1.4, 18);
}

/* curved attack beams — a quadratic bezier bulging perpendicular to the
   origin/target axis, drawn as a faint halo plus a crisp dashed line */
function arcPoints(from, to, bend, steps) {
  const dLat = to[0] - from[0], dLng = to[1] - from[1];
  const ctrl = [
    (from[0] + to[0]) / 2 - dLng * bend,
    (from[1] + to[1]) / 2 + dLat * bend,
  ];
  const pts = [];
  for (let i = 0; i <= steps; i++) {
    const t = i / steps;
    const a = (1 - t) * (1 - t), b = 2 * (1 - t) * t, c = t * t;
    pts.push([
      a * from[0] + b * ctrl[0] + c * to[0],
      a * from[1] + b * ctrl[1] + c * to[1],
    ]);
  }
  return pts;
}

function animateAttack(rec) {
  if (rec.lat == null || rec.lon == null) return;
  // take the short way across the antimeridian instead of the long wrap
  let lon = rec.lon;
  if (Math.abs(lon - TARGET[1]) > 180) lon += lon > TARGET[1] ? -360 : 360;
  const origin = [rec.lat, lon];
  ripple(origin, EMBER, 1.0, 12);
  const pts = arcPoints(origin, TARGET, 0.16, 120);
  const beam = L.layerGroup([
    L.polyline(pts, { color: EMBER, weight: 3.5, opacity: 0.1 }),
    L.polyline(pts, { color: EMBER, weight: 1.5, opacity: 0.55, dashArray: '3 7' }),
  ]).addTo(map);
  activeLines.push(beam);
  if (activeLines.length > MAX_LINES) map.removeLayer(activeLines.shift());
  const dot = L.circleMarker(origin, { radius: 3, color: EMBER, fillColor: EMBER, fillOpacity: 0.95, weight: 0 }).addTo(map);
  const steps = 120, delay = 12;
  let i = 0;
  const timer = setInterval(() => {
    i++;
    dot.setLatLng(pts[Math.min(i, pts.length - 1)]);
    if (i >= steps) {
      clearInterval(timer);
      map.removeLayer(dot);
      impactRing();
      setTimeout(() => map.removeLayer(beam), 4000);
    }
  }, delay);
}

function bump(mapObj, key, max = 500) {
  mapObj[key] = (mapObj[key] || 0) + 1;
  if (mapObj[key] > max) mapObj[key] = max;
}

function topList(mapObj, n = 6) {
  return Object.entries(mapObj).sort((a, b) => b[1] - a[1]).slice(0, n);
}

/* tween the readouts so counters roll instead of snapping */
const numCache = new Map();
function setNum(id, value) {
  const el = document.getElementById(id);
  const prev = numCache.has(id) ? numCache.get(id) : 0;
  numCache.set(id, value);
  el.classList.toggle('zero', value === 0);
  if (prev === value) { el.textContent = String(value); return; }
  const start = performance.now(), duration = 350, from = prev;
  const tick = now => {
    const t = Math.min(1, (now - start) / duration);
    const eased = 1 - Math.pow(1 - t, 3);
    el.textContent = String(Math.round(from + (value - from) * eased));
    if (t < 1) requestAnimationFrame(tick);
  };
  requestAnimationFrame(tick);
}

function renderLists() {
  const countries = {}, users = {}, passwords = {};
  events.forEach(e => {
    bump(countries, e.country || 'Unknown');
    bump(users, e.username || 'unknown');
    // blank credentials are a real brute-force pattern — label them, don't hide them
    bump(passwords, e.password ? e.password : '(empty)');
  });
  const fill = (id, obj, hotTop) => {
    const el = document.getElementById(id);
    const rows = topList(obj);
    const peak = rows.length ? rows[0][1] : 1;
    el.replaceChildren();
    if (!rows.length) {
      const empty = document.createElement('li');
      const dash = document.createElement('span');
      dash.className = 'k';
      dash.style.color = 'var(--faint)';
      dash.textContent = '— no data yet';
      empty.append(dash);
      el.append(empty);
      return;
    }
    rows.forEach(([key, value], idx) => {
      const item = document.createElement('li');
      if (hotTop && idx === 0 && rows.length > 1 && rows[0][1] > rows[1][1]) item.className = 'hot';
      const name = document.createElement('span');
      const meter = document.createElement('span');
      const bar = document.createElement('i');
      const count = document.createElement('span');
      name.className = 'k';
      meter.className = 'meter';
      bar.style.width = Math.max(4, Math.round((value / peak) * 100)) + '%';
      meter.append(bar);
      count.className = 'v';
      count.textContent = String(value);
      name.textContent = key;
      name.title = key + ' · ' + Math.round((value / (events.length || 1)) * 100) + '% of recent events';
      item.append(name, meter, count);
      el.append(item);
    });
  };
  fill('top-countries', countries, true);
  fill('top-users', users, false);
  fill('top-passwords', passwords, false);
  setNum('total', events.length);
  setNum('unique', new Set(events.map(e => e.src_ip)).size);
  setNum('countries', Object.keys(countries).length);
}

function updateFeed(rec) {
  const feed = document.getElementById('feed');
  const empty = feed.querySelector('.empty');
  if (empty) empty.remove();
  const row = document.createElement('div');
  row.className = 'row';
  const time = document.createElement('span');
  const ip = document.createElement('span');
  const cc = document.createElement('span');
  const cred = document.createElement('span');
  const parsed = new Date(rec.timestamp);
  time.className = 't';
  time.textContent = Number.isNaN(parsed.getTime()) ? '--:--:--' : parsed.toLocaleTimeString([], { hour12: false });
  ip.className = 'ip';
  ip.textContent = String(rec.src_ip || 'unknown');
  cc.className = 'cc';
  cc.textContent = String(rec.country_code || (rec.country || '?').slice(0, 2).toUpperCase());
  cred.className = 'cred';
  const user = document.createElement('b');
  user.textContent = String(rec.username || 'unknown');
  const sep = document.createTextNode(':');
  const pass = document.createElement('i');
  pass.textContent = String(rec.password ? rec.password : '(empty)');
  cred.append(user, sep, pass);
  row.append(time, ip, cc, cred);
  feed.prepend(row);
  while (feed.children.length > 40) feed.lastChild.remove();
}

function setLink(up) {
  const el = document.getElementById('link');
  el.classList.toggle('down', !up);
  document.getElementById('link-label').textContent = up ? 'LINK LIVE' : 'LINK DOWN';
}

/* stream hold — freezes map animation and the feed; counters keep running */
let hold = false;
const holdBtn = document.getElementById('hold');
function setHold(next) {
  hold = next;
  holdBtn.classList.toggle('active', hold);
  holdBtn.setAttribute('aria-pressed', String(hold));
  holdBtn.textContent = hold ? 'RESUME' : 'HOLD';
}
holdBtn.addEventListener('click', () => setHold(!hold));
document.addEventListener('keydown', event => {
  if ((event.key === 'h' || event.key === 'H') && !event.metaKey && !event.ctrlKey && !event.altKey) setHold(!hold);
});

/* transient toast — feedback for simulated launches */
function toast(msg) {
  const box = document.getElementById('toasts');
  const el = document.createElement('div');
  el.className = 'toast';
  el.textContent = msg;
  box.append(el);
  while (box.children.length > 3) box.firstChild.remove();
  setTimeout(() => {
    el.classList.add('bye');
    setTimeout(() => el.remove(), 550);
  }, 2600);
}

/* threat pressure — a plain-language read on the current attempt rate */
const LEVELS = ['IDLE', 'LOW', 'ELEVATED', 'HIGH', 'CRITICAL'];
const pressureSegs = document.querySelectorAll('.pressure .pseg i');
const pressureWord = document.getElementById('plevel');
function setPressure(n) {
  const level = n === 0 ? 0 : n < 10 ? 1 : n < 25 ? 2 : n < 50 ? 3 : 4;
  // CRITICAL lights the whole strip, lower levels light the first `level` cells
  const lit = level === 4 ? pressureSegs.length : level;
  pressureSegs.forEach((seg, idx) => { seg.className = idx < lit ? 'on-' + (idx + 1) : ''; });
  pressureWord.textContent = LEVELS[level];
  pressureWord.setAttribute('data-l', String(level));
}
setPressure(0);

async function boot() {
  const config = await loadConfig();
  const socket = io();
  const bootEl = document.getElementById('boot');
  const dismissBoot = () => {
    if (!bootEl || bootEl.classList.contains('gone')) return;
    bootEl.classList.add('gone');
    setTimeout(() => bootEl.remove(), 700);
  };
  socket.on('connect', () => { setLink(true); dismissBoot(); });
  socket.on('disconnect', () => setLink(false));
  socket.on('connect_error', () => setLink(false));
  // never let the splash outlive the link status
  setTimeout(dismissBoot, 5000);
  socket.on('attack', rec => {
    const key = eventKey(rec);
    if (seen.has(key)) return;
    remember(key);
    events.push(rec);
    if (events.length > 500) events.shift();
    if (!hold) {
      animateAttack(rec);
      updateFeed(rec);
    }
    renderLists();
  });

  // Interactive demo: a click anywhere becomes an attack from that spot.
  if (config && config.interactive) {
    document.body.classList.add('interactive');
    map.on('click', event => {
      const hint = document.getElementById('simhint');
      if (hint) hint.classList.add('used');
      socket.emit('simulate', { lat: event.latlng.lat, lon: event.latlng.lng });
      toast('SIMULATED LAUNCH · ' + event.latlng.lat.toFixed(1) + '°, ' + event.latlng.lng.toFixed(1) + '°');
    });
  }
}
boot();

/* UTC wall clock */
setInterval(() => {
  document.getElementById('clock').textContent = new Date().toISOString().slice(11, 19);
}, 1000);
document.getElementById('clock').textContent = new Date().toISOString().slice(11, 19);

/* refresh the "last 60s" counter and the pressure read every second */
setInterval(() => {
  const cutoff = Date.now() - 60000;
  const n = events.filter(e => new Date(e.timestamp).getTime() >= cutoff).length;
  setNum('last60', n);
  setPressure(n);
}, 1000);

/* attacks-per-minute timeline chart */
Chart.defaults.font.family = "'IBM Plex Mono', monospace";
Chart.defaults.font.size = 9;
const timelineCtx = document.getElementById('timeline-chart').getContext('2d');
const timelineChart = new Chart(timelineCtx, {
  type: 'bar',
  data: { labels: [], datasets: [{ data: [], backgroundColor: ACCENT, borderWidth: 0, borderRadius: 2, barPercentage: 0.65 }] },
  options: {
    responsive: true,
    maintainAspectRatio: false,
    animation: { duration: 300 },
    plugins: {
      legend: { display: false },
      tooltip: {
        enabled: true,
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
      },
    },
    scales: {
      x: {
        ticks: { color: '#545e70', maxTicksLimit: 6, maxRotation: 0 },
        grid: { display: false },
        border: { color: '#232935' },
      },
      y: {
        beginAtZero: true,
        ticks: { color: '#545e70', precision: 0, maxTicksLimit: 4 },
        grid: { color: '#1b202a' },
        border: { display: false },
      },
    },
  },
});

async function refreshTimeline() {
  try {
    const res = await fetch('/api/timeline?minutes=30');
    const data = await res.json();
    const counts = data.map(d => d.count);
    const peak = Math.max(1, ...counts);
    timelineChart.data.labels = data.map(d => d.time);
    timelineChart.data.datasets[0].data = counts;
    timelineChart.data.datasets[0].backgroundColor = counts.map(c =>
      c >= peak * 0.75 && c > 0 ? EMBER : ACCENT);
    timelineChart.update();
  } catch (e) { /* dashboard still works without the chart */ }
}
refreshTimeline();
setInterval(refreshTimeline, 15000);
