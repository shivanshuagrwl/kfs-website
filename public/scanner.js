// ── KFS Scanner JS v2.0 ──────────────────────────────────────────────────────
// Full rewrite: Apple-style UI, comprehensive logging, all bugs fixed.

// ── State ─────────────────────────────────────────────────────────────────────
let _token       = null;
let _adminName   = '';
let _adminRole   = '';
let _events      = [];
let _scanner     = null;
let _scanning    = false;
let _lastScanned = null;
let _pendingReg  = null;   // { registration_id, name } awaiting confirm
let _csrfToken   = null;
let _regsCache   = {};     // eventId → registrations array
let _allRegs     = [];
let _audioCtx    = null;   // lazily created on first user gesture
let _searchQuery = '';
let _autoRefreshTimer = null;
let _scanCooldown = false;

// ── Logging helper ────────────────────────────────────────────────────────────
function log(tag, ...args) {
  console.log(`[scanner][${tag}]`, ...args);
}
function warn(tag, ...args) {
  console.warn(`[scanner][${tag}]`, ...args);
}
function err(tag, ...args) {
  console.error(`[scanner][${tag}]`, ...args);
}

// ── CSRF ──────────────────────────────────────────────────────────────────────
async function fetchCsrf() {
  try {
    const r = await fetch('/api/csrf-token');
    if (!r.ok) { warn('csrf', 'fetch failed', r.status); return; }
    const d = await r.json();
    if (d.csrf_token) {
      _csrfToken = d.csrf_token;
      log('csrf', 'token refreshed');
    }
  } catch (e) {
    warn('csrf', 'exception:', e.message);
  }
}

// Fetch CSRF on load — disable login until ready (5s max)
document.getElementById('login-btn').disabled = true;
Promise.race([fetchCsrf(), new Promise(r => setTimeout(r, 5000))]).then(() => {
  document.getElementById('login-btn').disabled = false;
});
// Auto-refresh every 3.5 hours
setInterval(fetchCsrf, 3.5 * 60 * 60 * 1000);

// ── CSRF cookie helper ────────────────────────────────────────────────────────
// Always read the CURRENT cookie value at request time. The in-memory
// _csrfToken can drift from the cookie (cookie rewritten, tab restored after
// the phone slept) → "CSRF token mismatch" 403s on valid scans.
function getCookie(name) {
  const m = document.cookie.split(';').map(c => c.trim()).find(c => c.startsWith(name + '='));
  return m ? decodeURIComponent(m.slice(name.length + 1)) : null;
}
function currentCsrf() { return getCookie('kfs_csrf') || _csrfToken || ''; }
const sleep = ms => new Promise(r => setTimeout(r, ms));

// ── Token handling ────────────────────────────────────────────────────────────
let _tokenExp = 0;          // ms epoch when access token expires
let _lastRefreshData = null;

function decodeExp(t) {
  try {
    const p = JSON.parse(atob(t.split('.')[1].replace(/-/g, '+').replace(/_/g, '/')));
    return (p.exp || 0) * 1000;
  } catch { return 0; }
}
function setToken(t) { _token = t; _tokenExp = t ? decodeExp(t) : 0; }

// One refresh attempt → 'ok' | 'expired' (server said 401/403: session really
// dead) | 'network' (offline / 5xx / 429 — NOT a reason to log out).
async function refreshOnce() {
  try {
    const r = await fetch('/api/admin/refresh', {
      method: 'POST', credentials: 'include',
      headers: { 'x-csrf-token': currentCsrf() },
    });
    if (r.ok) {
      const d = await r.json().catch(() => ({}));
      if (!d.token) return 'network';
      setToken(d.token);
      _lastRefreshData = d;
      if (d.name) _adminName = d.name;
      if (d.role) _adminRole = d.role;
      return 'ok';
    }
    if (r.status === 401 || r.status === 403) { log('auth', `refresh rejected: ${r.status}`); return 'expired'; }
    log('auth', `refresh transient error: ${r.status}`);
    return 'network';
  } catch (e) {
    warn('auth', 'refresh network error:', e.message);
    return 'network';
  }
}

// Coalesced + retried refresh. Phone just woke up → network is often not ready
// for a second or two, so we retry with backoff instead of giving up (the old
// code logged you out on the first failed attempt).
let _refreshInFlight = null;
async function refreshToken() {
  if (_refreshInFlight) return _refreshInFlight;
  _refreshInFlight = (async () => {
    const delays = [0, 1000, 2000, 4000, 8000];
    for (let i = 0; i < delays.length; i++) {
      if (delays[i]) await sleep(delays[i]);
      const res = await refreshOnce();
      if (res === 'ok') { log('auth', 'token refreshed'); return 'ok'; }
      if (res === 'expired') return 'expired';
    }
    return 'network';
  })();
  try { return await _refreshInFlight; }
  finally { _refreshInFlight = null; }
}

// ── API helper ────────────────────────────────────────────────────────────────
// - refreshes the token BEFORE it expires (no failed first request)
// - 401  → refresh + retry once; logout ONLY if the server says the session is dead
// - 403 CSRF → re-fetch CSRF + retry once
// - 429 / network error → short wait + retry (GET and scan lookup only)
async function api(method, url, body, _try = 0) {
  if (_token && url !== '/api/admin/refresh' && _tokenExp && _tokenExp - Date.now() < 45000) {
    await refreshToken();
  }
  const opts = {
    method,
    headers: {
      'Content-Type': 'application/json',
      ..._token ? { 'Authorization': `Bearer ${_token}` } : {},
      ...method !== 'GET' ? { 'x-csrf-token': currentCsrf() } : {},
    },
    credentials: 'include',
  };
  if (body !== undefined) opts.body = JSON.stringify(body);
  const idempotent = method === 'GET' || url.endsWith('/scan-qr/lookup');

  try {
    const r    = await fetch(url, opts);
    const data = await r.json().catch(() => ({}));

    if (r.status === 401 && _token && !(_try & 1) && url !== '/api/admin/refresh') {
      log('api', `${method} ${url} → 401, refreshing + retrying`);
      const st = await refreshToken();
      if (st === 'ok') return api(method, url, body, _try | 1);
      if (st === 'expired') {
        warn('api', 'session truly expired → logout');
        await doLogout();
        showLoginError('Your session expired — please sign in again.');
        return { ok: false, status: 401, data };
      }
      return { ok: false, status: 0, data: { error: 'Connection problem — check network and try again.' } };
    }
    if (r.status === 403 && /csrf/i.test(data?.error || '') && !(_try & 2)) {
      log('api', 'CSRF problem → re-fetching token and retrying');
      await fetchCsrf();
      return api(method, url, body, _try | 2);
    }
    if (r.status === 429 && idempotent && !(_try & 4)) {
      warn('api', `${method} ${url} → 429, retrying shortly`);
      await sleep(1500);
      return api(method, url, body, _try | 4);
    }
    if (!r.ok) warn('api', `${method} ${url} → ${r.status}`, data);
    return { ok: r.ok, status: r.status, data };
  } catch (e) {
    err('api', `${method} ${url} FAILED:`, e.message);
    if (idempotent && !(_try & 8)) {
      await sleep(800);
      return api(method, url, body, _try | 8);
    }
    return { ok: false, status: 0, data: { error: e.message } };
  }
}

// Proactive refresh: check every 30 s, refresh when <3 min of life left.
// (A fixed 12-min interval is useless on phones — timers freeze when the
// screen is off, so the token was often already dead on wake-up.)
setInterval(() => {
  if (_token && _tokenExp && _tokenExp - Date.now() < 3 * 60 * 1000) refreshToken();
}, 30 * 1000);

// ── Wake lock: keep the screen on while scanning ──────────────────────────────
let _wakeLock = null;
async function acquireWakeLock() {
  try {
    if ('wakeLock' in navigator && !_wakeLock && document.visibilityState === 'visible') {
      _wakeLock = await navigator.wakeLock.request('screen');
      _wakeLock.addEventListener('release', () => { _wakeLock = null; });
      log('wake', 'screen wake lock acquired');
    }
  } catch (e) { warn('wake', 'wake lock failed:', e.message); }
}
async function releaseWakeLock() {
  try { if (_wakeLock) await _wakeLock.release(); } catch {}
  _wakeLock = null;
}

// ── Camera recovery after the phone slept ─────────────────────────────────────
let _cameraRestarting = false;
async function ensureCamera() {
  if (!_scanning || !_scanner || _cameraRestarting) return;
  let alive = false;
  try {
    const v = document.querySelector('#qr-reader video');
    alive = !!(v && v.srcObject && v.srcObject.getTracks().some(t => t.readyState === 'live'));
  } catch {}
  if (alive) return;
  warn('camera', 'stream dead after resume — restarting');
  _cameraRestarting = true;
  try { await _scanner.stop(); } catch {}
  try { _scanner.clear(); } catch {}
  _scanner = null; _scanning = false;
  try { await startCamera(); } finally { _cameraRestarting = false; }
}

// Phone unlocked / tab visible again: refresh token, re-grab wake lock,
// restart camera if the OS killed it, make sure CSRF cookie still exists.
document.addEventListener('visibilitychange', () => {
  if (document.visibilityState !== 'visible') return;
  log('lifecycle', 'tab visible again');
  if (_token) refreshToken();
  if (!getCookie('kfs_csrf')) fetchCsrf();
  if (_audioCtx) _audioCtx.resume().catch(() => {});
  if (_scanning) { acquireWakeLock(); setTimeout(ensureCamera, 400); }
});
window.addEventListener('online', () => {
  log('lifecycle', 'back online');
  if (_token) refreshToken();
  if (!getCookie('kfs_csrf')) fetchCsrf();
});

// ── LOGIN ─────────────────────────────────────────────────────────────────────
document.getElementById('l-pass').addEventListener('keydown', e => { if (e.key === 'Enter') doLogin(); });
document.getElementById('l-totp')?.addEventListener('keydown', e => { if (e.key === 'Enter') doLogin(); });

async function doLogin() {
  const btn   = document.getElementById('login-btn');
  const errEl = document.getElementById('login-error');

  errEl.style.display = 'none';
  btn.disabled = true;
  btn.innerHTML = '<div class="spinner"></div>';

  const username  = document.getElementById('l-user').value.trim();
  const password  = document.getElementById('l-pass').value;
  const totp_code = document.getElementById('l-totp').value.trim();

  log('login', `attempt username="${username}"`);

  try {
    const res = await fetch('/api/admin/login', {
      method: 'POST',
      credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password, ...(totp_code ? { totp_code } : {}) }),
    });

    let data = {};
    try { data = await res.json(); } catch (_) {}

    log('login', `response status=${res.status}`, data);

    if (!res.ok) {
      const msg = data.error || `Login failed (HTTP ${res.status})`;
      showLoginError(msg);
      btn.disabled = false;
      btn.textContent = 'Sign in';
      return;
    }

    if (data.require_totp) {
      document.getElementById('totp-field').style.display = 'block';
      document.getElementById('l-totp').focus();
      btn.disabled = false;
      btn.textContent = 'Verify';
      return;
    }

    // Permission check
    const perms = data.permissions || [];
    if (data.role !== 'master' && !perms.includes('events')) {
      showLoginError('Access denied — no events permission.');
      btn.disabled = false;
      btn.textContent = 'Sign in';
      return;
    }

    setToken(data.token);
    _adminName = data.name;
    _adminRole = data.role;
    log('login', `✓ logged in as ${_adminName} (${_adminRole})`);

    await fetchCsrf();
    await bootApp();

  } catch (e) {
    err('login', 'exception:', e.message);
    showLoginError('Network error — ' + (e.message || 'check connection.'));
    btn.disabled = false;
    btn.textContent = 'Sign in';
  }
}

function showLoginError(msg) {
  const el = document.getElementById('login-error');
  el.textContent = msg;
  el.style.display = 'block';
}

async function doLogout() {
  // Clear the token BEFORE calling the endpoint, and hit it with a bare
  // fetch (not the 401-retrying api() helper) — otherwise an already-dead
  // token here would trigger another failed refresh -> doLogout() -> loop.
  const staleToken = _token;
  setToken(null);
  releaseWakeLock();
  try {
    await fetch('/api/admin/logout', {
      method: 'POST',
      credentials: 'include',
      headers: {
        'Content-Type': 'application/json',
        ...staleToken  ? { 'Authorization': `Bearer ${staleToken}` } : {},
        'x-csrf-token': currentCsrf(),
      },
    });
  } catch {}
  if (_scanner) { try { await _scanner.stop(); } catch {} _scanner = null; }
  _scanning = false;
  dlvStop();
  document.getElementById('app').style.display = 'none';
  document.getElementById('login-screen').style.display = 'flex';
  document.getElementById('l-pass').value = '';
  document.getElementById('l-totp').value = '';
  document.getElementById('totp-field').style.display = 'none';
  document.getElementById('login-btn').textContent = 'Sign in';
  document.getElementById('login-error').style.display = 'none';
  log('auth', 'logged out');
}

// ── BOOT APP ──────────────────────────────────────────────────────────────────
async function bootApp() {
  document.getElementById('login-screen').style.display = 'none';
  document.getElementById('app').style.display = 'flex';
  document.getElementById('topbar-admin').textContent = _adminName;
  log('boot', 'app started, loading events...');
  await loadEvents();
}

async function loadEvents() {
  log('events', 'fetching from /api/admin/scanner/events');
  const { ok, data, status } = await api('GET', '/api/admin/scanner/events');
  if (!ok) {
    err('events', `fetch failed status=${status}`, data);
    toast('Failed to load events');
    return;
  }

  _events = (data || []).sort((a, b) => {
    if (a.is_upcoming !== b.is_upcoming) return a.is_upcoming ? -1 : 1;
    return new Date(b.event_date || 0) - new Date(a.event_date || 0);
  });

  log('events', `loaded ${_events.length} events`);

  const opts = _events.map(e =>
    `<option value="${e.id}">${e.is_upcoming ? '●' : '○'} ${esc(e.title)}${e.event_date ? '  ·  ' + new Date(e.event_date).toLocaleDateString('en-IN', { day:'numeric', month:'short' }) : ''}</option>`
  ).join('');

  const emptyOpt = '<option value="">— Select event —</option>';
  document.getElementById('event-select').innerHTML = emptyOpt + opts;
  document.getElementById('data-event-select').innerHTML = emptyOpt + opts;

  // Auto-select first upcoming event
  const def = _events.find(e => e.is_upcoming) || _events[0];
  if (def) {
    const id = String(def.id);
    document.getElementById('event-select').value = id;
    document.getElementById('data-event-select').value = id;
    onEventChange();
    loadRegistrations();
  }
}

// ── TAB SWITCHING ─────────────────────────────────────────────────────────────
function switchTab(tab) {
  ['scan', 'data', 'delivery'].forEach(t => {
    document.getElementById(`tab-${t}`).classList.toggle('visible', t === tab);
    document.getElementById(`tab-btn-${t}`).classList.toggle('active', t === tab);
  });
  if (tab === 'delivery') { dlvEnter(); } else { dlvStop(); }
  if (tab === 'data') {
    const scanEv = document.getElementById('event-select').value;
    const dataEl = document.getElementById('data-event-select');
    if (scanEv) dataEl.value = scanEv;
    if (dataEl.value) loadRegistrations();
  } else {
    if (_autoRefreshTimer) { clearInterval(_autoRefreshTimer); _autoRefreshTimer = null; }
  }
}

// ── EVENT SELECT ──────────────────────────────────────────────────────────────
function onEventChange() {
  const sel = document.getElementById('event-select');
  const ev  = _events.find(e => String(e.id) === String(sel.value));
  document.getElementById('topbar-event').textContent = ev ? ev.title : 'Select event';
  hideResult();
  _scanCooldown = false;
  _lastScanned  = null;
  log('event-select', `selected event_id=${sel.value} "${ev?.title || 'none'}"`);
  // reset + preload the list used by the manual search box
  _scanRegs = []; _scanRegsEvent = null;
  const ms = document.getElementById('manual-search'); if (ms) ms.value = '';
  if (document.getElementById('manual-results')) renderManual('');
  if (sel.value && _token) loadScanRegs(true);
}

// ── SCANNER ───────────────────────────────────────────────────────────────────
async function startCamera() {
  const eventId = document.getElementById('event-select').value;
  if (!eventId) { toast('Select an event first'); return; }

  // Unlock/resume the audio context now, while we have a user gesture —
  // browsers block AudioContext until one occurs.
  ensureAudioCtx();

  document.getElementById('start-scan-btn').style.display = 'none';
  document.getElementById('qr-reader-wrap').style.display = 'block';

  _scanner = new Html5Qrcode('qr-reader');
  const boxSize = Math.min(Math.floor(Math.min(window.innerWidth, window.innerHeight) * 0.6), 260);
  log('camera', `starting, boxSize=${boxSize}`);

  try {
    await _scanner.start(
      { facingMode: 'environment' },
      { fps: 12, qrbox: { width: boxSize, height: boxSize } },
      onQrScanned,
      () => {}
    );
    _scanning = true;
    log('camera', 'started ✓');
    acquireWakeLock();
  } catch (e) {
    err('camera', 'start failed:', e.message);
    toast('Camera not accessible — check permissions');
    _scanner = null;
    document.getElementById('start-scan-btn').style.display = 'flex';
    document.getElementById('qr-reader-wrap').style.display = 'none';
  }
}

async function onQrScanned(rawText) {
  if (_scanCooldown) return;

  // Normalise: trim + lowercase — QR tokens are UUIDs stored lowercase
  const text = String(rawText).trim().toLowerCase();
  if (!text) return;

  log('scan', `raw="${rawText.trim().slice(0, 40)}" normalised="${text.slice(0, 40)}"`);

  if (text === _lastScanned) {
    log('scan', 'skipping duplicate scan');
    return;
  }

  _lastScanned  = text;
  _scanCooldown = true;
  setTimeout(() => {
    _scanCooldown = false;
    log('scan', 'cooldown cleared');
  }, 2500);

  showResult({ status: 'loading' });

  const eventId = document.getElementById('event-select').value;
  log('scan', `calling lookup qr_token="${text.slice(0,8)}..." event_id=${eventId}`);

  const { ok, status, data } = await api('POST', '/api/admin/scan-qr/lookup', {
    qr_token: text,
    event_id: eventId,
  });

  log('scan', `lookup response ok=${ok} status=${status} data.status=${data?.status}`);

  if (!ok) {
    flashBody('red');
    vibrateDevice([100, 50, 100]);
    playError();
    if (status === 404 || data?.status === 'invalid') {
      showResult({ status: 'invalid', error: data?.error || 'Invalid QR code — not a KFS ticket.' });
    } else {
      // Network / server hiccup — NOT the ticket's fault. Allow the same QR to be
      // scanned again straight away instead of getting stuck on it.
      _lastScanned = null;
      showResult({ status: 'invalid', error: status === 0
        ? 'No connection — hold the QR again in a moment.'
        : `Server error (HTTP ${status}) — hold the QR again.` });
    }
    return;
  }

  if (data.status === 'invalid') {
    flashBody('red');
    vibrateDevice([100, 50, 100]);
    playError();
    showResult({ status: 'invalid', error: data.error || 'Invalid QR code.' });
    return;
  }

  if (data.status === 'already_used') {
    flashBody('red');
    vibrateDevice([200, 100, 200]);
    playError();
    showResult({ status: 'already_used', ...data });
    return;
  }

  if (data.status === 'valid') {
    flashBody('green');
    vibrateDevice([50]);
    playSuccess();
    _pendingReg = { registration_id: data.registration_id, name: data.name };
    log('scan', `valid — reg_id=${data.registration_id} name="${data.name}"`);
    showResult({ status: 'valid', ...data });
  }
}

function showResult(d) {
  const card      = document.getElementById('result-card');
  const icon      = document.getElementById('res-icon');
  const label     = document.getElementById('res-label');
  const sublabel  = document.getElementById('res-sublabel');
  const fields    = document.getElementById('res-fields');
  const actions   = document.getElementById('res-actions');

  card.style.display = 'block';
  card.className     = '';
  icon.textContent   = '';
  label.textContent  = '';
  sublabel.textContent = '';
  fields.innerHTML   = '';
  actions.innerHTML  = '';
  document.getElementById('confirm-success').style.display = 'none';
  document.getElementById('scan-next-hint').style.display  = 'none';

  if (d.status === 'loading') {
    card.classList.add('loading');
    icon.innerHTML  = '<div class="spinner spinner-dark"></div>';
    label.textContent = 'Checking…';
    sublabel.style.display = 'none';
    return;
  }

  sublabel.style.display = '';

  if (d.status === 'invalid') {
    card.classList.add('invalid');
    icon.textContent    = '✕';
    label.textContent   = 'Invalid QR code';
    sublabel.textContent = d.error || 'Not a valid KFS ticket.';
    actions.innerHTML   = `<button class="btn btn-ghost" style="width:auto" onclick="resumeScanner()">Scan again</button>`;
    return;
  }

  if (d.status === 'already_used') {
    card.classList.add('used');
    icon.textContent    = '⊘';
    label.textContent   = 'Already checked in';
    const when = d.checked_in_at
      ? new Date(d.checked_in_at).toLocaleTimeString('en-IN', { hour: '2-digit', minute: '2-digit' })
      : '';
    sublabel.textContent = when ? `Scanned at ${when}` : 'This ticket was already used.';
    fields.innerHTML = buildFields([
      { label: 'Name',   value: d.name,    big: true },
      { label: 'Email',  value: d.email },
      { label: 'Roll',   value: d.roll_no },
      { label: 'Scanned by', value: d.checked_in_by },
    ]);
    actions.innerHTML = `<button class="btn btn-ghost" style="width:auto" onclick="resumeScanner()">Scan again</button>`;
    return;
  }

  if (d.status === 'valid') {
    card.classList.add('valid');
    icon.textContent     = '✓';
    label.textContent    = 'Valid ticket';
    sublabel.textContent = d.event || '';
    fields.innerHTML = buildFields([
      { label: 'Name',  value: d.name,    big: true },
      { label: 'Email', value: d.email },
      { label: 'Roll',  value: d.roll_no },
    ]);
    actions.innerHTML = `
      <button class="btn btn-green" id="confirm-btn" onclick="confirmEntry()">✓ Allow Entry</button>
      <button class="btn btn-ghost" style="width:auto" onclick="resumeScanner()">Skip</button>
    `;
  }
}

function buildFields(items) {
  return items.filter(i => i.value).map(i => `
    <div class="rfield">
      <span class="rfield-label">${esc(i.label)}</span>
      <span class="rfield-value${i.big ? ' name-value' : ''}">${esc(i.value)}</span>
    </div>
  `).join('');
}

function hideResult() {
  document.getElementById('result-card').style.display = 'none';
  document.getElementById('confirm-success').style.display = 'none';
  document.getElementById('scan-next-hint').style.display  = 'none';
  _pendingReg  = null;
  _lastScanned = null;
  _scanCooldown = false;
}

async function confirmEntry() {
  if (!_pendingReg) return;

  const btn = document.getElementById('confirm-btn');
  if (btn) { btn.disabled = true; btn.innerHTML = '<div class="spinner"></div>'; }

  const eventId = document.getElementById('event-select').value;
  log('confirm', `reg_id=${_pendingReg.registration_id} event_id=${eventId}`);

  const { ok, data } = await api('POST', '/api/admin/scan-qr/confirm', {
    registration_id: _pendingReg.registration_id,
    event_id: eventId,
  });

  log('confirm', `response ok=${ok}`, data);

  if (!ok) {
    err('confirm', 'confirm failed:', data?.error);
    toast(data?.error || 'Confirm failed — try again.');
    if (btn) { btn.disabled = false; btn.textContent = '✓ Allow Entry'; }
    return;
  }

  // Success UI
  const name = _pendingReg.name;
  document.getElementById('confirm-name-sub').textContent = `${name} has been admitted`;
  document.getElementById('confirm-success').style.display = 'block';
  document.getElementById('result-card').style.display = 'none';
  document.getElementById('scan-next-hint').style.display = 'block';

  vibrateDevice([60, 40, 60, 40, 100]);
  log('confirm', `✓ ${name} checked in`);

  // Invalidate data cache for this event
  if (eventId) delete _regsCache[eventId];
  const _sr = _scanRegs.find(x => String(x.id) === String(_pendingReg.registration_id));
  if (_sr) { _sr.checked_in = true; _sr.checked_in_at = new Date().toISOString(); _sr.checked_in_by = _adminName; }

  // Auto-resume after 3s
  setTimeout(() => {
    _pendingReg   = null;
    _lastScanned  = null;
    _scanCooldown = false;
    resumeScanner();
  }, 3000);
}

function resumeScanner() {
  hideResult();
  _lastScanned  = null;
  _scanCooldown = false;
}

// ── DATA TAB ──────────────────────────────────────────────────────────────────
async function loadRegistrations() {
  const sel     = document.getElementById('data-event-select');
  const eventId = sel.value;
  if (!eventId) return;

  const content = document.getElementById('data-content');
  content.innerHTML = `
    <div class="state-box">
      <div class="spinner spinner-dark" style="width:28px;height:28px;border-width:3px"></div>
      <div class="state-sub" style="margin-top:8px">Loading registrations…</div>
    </div>`;

  log('data', `fetching registrations for event_id=${eventId}`);
  const { ok, data, status } = await api('GET', `/api/admin/events/${eventId}/registrations`);

  if (!ok) {
    err('data', `fetch failed status=${status}`, data);
    content.innerHTML = `
      <div class="state-box">
        <div class="state-icon">⚠</div>
        <div class="state-title">Failed to load</div>
        <div class="state-sub">${esc(data?.error || `HTTP ${status}`)}</div>
      </div>`;
    return;
  }

  _allRegs = data || [];
  _regsCache[eventId] = _allRegs;
  log('data', `loaded ${_allRegs.length} registrations for event_id=${eventId}`);

  if (_allRegs.length === 0) {
    // Try debug endpoint to diagnose
    const dbg = await api('GET', `/api/admin/events/${eventId}/registrations/debug`);
    log('data', 'debug info:', dbg.data);
  }

  renderDataTab(eventId);
  // Only poll while the Data tab is actually open — polling the full list from
  // every phone while scanning was hammering the server.
  if (document.getElementById('tab-data').classList.contains('visible')) startAutoRefresh(eventId);
}

function startAutoRefresh(eventId) {
  if (_autoRefreshTimer) clearInterval(_autoRefreshTimer);
  _autoRefreshTimer = setInterval(() => silentRefresh(eventId), 30000);
}

async function silentRefresh(eventId) {
  if (document.hidden || !_token) return;
  if (!document.getElementById('tab-data').classList.contains('visible')) return;
  const sel = document.getElementById('data-event-select');
  if (!sel || String(sel.value) !== String(eventId)) {
    clearInterval(_autoRefreshTimer);
    return;
  }
  const { ok, data } = await api('GET', `/api/admin/events/${eventId}/registrations`);
  if (!ok) return;

  _allRegs = data || [];
  _regsCache[eventId] = _allRegs;

  // Update stats
  const total   = _allRegs.length;
  const checked = _allRegs.filter(r => r.checked_in).length;
  const tEl = document.querySelector('.stat-card:nth-child(1) .stat-num');
  const cEl = document.querySelector('.stat-card.present .stat-num');
  const pEl = document.querySelector('.stat-card.pending .stat-num');
  if (tEl) tEl.textContent = total;
  if (cEl) cEl.textContent = checked;
  if (pEl) pEl.textContent = total - checked;

  loadSyncHealth(eventId);

  const lastEl = document.getElementById('last-updated');
  if (lastEl) lastEl.textContent = 'Updated ' + new Date().toLocaleTimeString('en-IN', { hour: '2-digit', minute: '2-digit', second: '2-digit' });

  const q = document.getElementById('regs-search')?.value || '';
  renderRegsList(q ? filterRegsBy(q) : _allRegs);
}

async function refreshRegistrations() {
  const sel     = document.getElementById('data-event-select');
  const eventId = sel?.value;
  if (!eventId) return;
  const btn = document.getElementById('refresh-btn');
  if (btn) { btn.disabled = true; }
  await loadRegistrations();
  if (btn) { btn.disabled = false; }
}

function renderDataTab(eventId) {
  const total   = _allRegs.length;
  const checked = _allRegs.filter(r => r.checked_in).length;
  const ev      = _events.find(e => String(e.id) === String(eventId));

  document.getElementById('data-content').innerHTML = `
    <div class="data-header">
      <div>
        <div class="data-title">${ev ? esc(ev.title) : 'Registrations'}</div>
        <div class="data-title-sub" id="last-updated">Updated just now</div>
      </div>
      <div class="data-actions">
        <button class="btn btn-icon" id="refresh-btn" onclick="refreshRegistrations()" title="Refresh" aria-label="Refresh">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round">
            <polyline points="23 4 23 10 17 10"/><polyline points="1 20 1 14 7 14"/>
            <path d="M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15"/>
          </svg>
        </button>
        <button class="btn btn-ghost" onclick="exportData('${eventId}')" style="font-size:13px">Export</button>
      </div>
    </div>

    <div class="stats-row">
      <div class="stat-card">
        <div class="stat-num">${total}</div>
        <div class="stat-label">Total</div>
      </div>
      <div class="stat-card present">
        <div class="stat-num">${checked}</div>
        <div class="stat-label">Present</div>
      </div>
      <div class="stat-card pending">
        <div class="stat-num">${total - checked}</div>
        <div class="stat-label">Pending</div>
      </div>
    </div>

    <div id="sync-health"></div>

    <div class="search-wrap">
      <svg class="search-icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
        <circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/>
      </svg>
      <input type="text" id="regs-search" placeholder="Search name, email, roll no…" oninput="onSearch(this.value)">
    </div>

    <div id="regs-list"></div>
  `;

  renderRegsList(_allRegs);
  loadSyncHealth(eventId);
}

// Compares form responses with scanner tickets (counts only) and explains any gap.
async function loadSyncHealth(eventId) {
  const box = document.getElementById('sync-health');
  if (!box) return;
  const { ok, data } = await api('GET', `/api/admin/events/${eventId}/registrations/health`);
  if (!ok || !data || !document.getElementById('sync-health')) return;
  const { responses, tickets, gap, issues_ticket } = data;
  let html = '';
  if (issues_ticket === false) {
    html = `<div class="sync-note">This form is <b>Responses Only</b> (no tickets), so the scanner list is empty by design.</div>`;
  } else if (gap > 0) {
    html = `<div class="sync-note warn"><b>${responses}</b> form responses vs <b>${tickets}</b> scanner tickets — <b>${gap}</b> difference.<br>
      Usually repeat submissions by the same email (one person = one ticket) or tickets that failed to generate.
      A site admin can fix it in <b>Admin → Form → Responses → Tickets &amp; Scanner</b>.</div>`;
  } else if (gap < 0) {
    html = `<div class="sync-note">${tickets} tickets, ${responses} form responses — extra tickets were added manually/imported.</div>`;
  } else {
    html = `<div class="sync-note ok">✓ In sync — ${responses} responses, ${tickets} tickets.</div>`;
  }
  box.innerHTML = html;
}

function onSearch(q) {
  _searchQuery = q;
  renderRegsList(filterRegsBy(q));
}

function filterRegsBy(q) {
  if (!q) return _allRegs;
  const ql = q.toLowerCase();
  return _allRegs.filter(r =>
    (r.name    || '').toLowerCase().includes(ql) ||
    (r.email   || '').toLowerCase().includes(ql) ||
    (r.roll_no || '').toLowerCase().includes(ql)
  );
}

function renderRegsList(regs) {
  const list = document.getElementById('regs-list');
  if (!list) return;

  if (!regs.length) {
    list.innerHTML = `
      <div class="state-box" style="padding:40px 20px">
        <div class="state-icon">${_searchQuery ? '🔍' : '📭'}</div>
        <div class="state-title">${_searchQuery ? 'No matches' : 'No registrations yet'}</div>
        <div class="state-sub">${_searchQuery ? 'Try a different search' : 'Registrations will appear here once people sign up'}</div>
      </div>`;
    return;
  }

  // Group: checked-in first (sorted by check-in time desc), then pending (sorted by created_at desc)
  const present = regs.filter(r => r.checked_in).sort((a, b) => new Date(b.checked_in_at) - new Date(a.checked_in_at));
  const pending = regs.filter(r => !r.checked_in).sort((a, b) => new Date(b.created_at) - new Date(a.created_at));
  const grouped = [...present, ...pending];

  list.innerHTML = grouped.map((r, i) => {
    const isFirst = i === 0;
    const isLast  = i === grouped.length - 1;
    const borderRadius = isFirst && isLast ? 'var(--radius-md)'
      : isFirst ? 'var(--radius-md) var(--radius-md) 0 0'
      : isLast  ? '0 0 var(--radius-md) var(--radius-md)'
      : '0';
    return `
    <div class="reg-item" style="border-radius:${borderRadius}" onclick="openRegDetail(${r.id})">
      <div class="reg-status-dot ${r.checked_in ? 'present' : ''}"></div>
      <div class="reg-info">
        <div class="reg-name">${esc(r.name)}</div>
        <div class="reg-email">${esc(r.email)}${r.roll_no ? ' · ' + esc(r.roll_no) : ''}</div>
      </div>
      <div class="reg-time ${r.checked_in ? 'present' : ''}">
        ${r.checked_in
          ? (r.checked_in_at ? new Date(r.checked_in_at).toLocaleTimeString('en-IN', { hour:'2-digit', minute:'2-digit' }) : '✓')
          : (r.created_at ? new Date(r.created_at).toLocaleDateString('en-IN', { day:'numeric', month:'short' }) : '')
        }
      </div>
    </div>`;
  }).join('');
}

function openRegDetail(id) {
  const r     = _allRegs.find(x => x.id === id);
  if (!r) return;
  const evId  = document.getElementById('data-event-select').value;

  const fields = [
    r.roll_no ? `<div class="sfield"><span class="sfield-label">Roll No</span><span class="sfield-value">${esc(r.roll_no)}</span></div>` : '',
    r.phone   ? `<div class="sfield"><span class="sfield-label">Phone</span><span class="sfield-value">${esc(r.phone)}</span></div>` : '',
    `<div class="sfield">
      <span class="sfield-label">Status</span>
      <span class="sfield-value">
        ${r.checked_in
          ? `<span class="badge badge-green">✓ Checked in</span>`
          : `<span class="badge badge-grey">Pending</span>`}
      </span>
    </div>`,
    r.checked_in && r.checked_in_at ? `<div class="sfield"><span class="sfield-label">Check-in</span><span class="sfield-value">${new Date(r.checked_in_at).toLocaleString('en-IN', { timeZone:'Asia/Kolkata' })}</span></div>` : '',
    r.checked_in && r.checked_in_by ? `<div class="sfield"><span class="sfield-label">Scanned by</span><span class="sfield-value" style="color:var(--label-secondary)">${esc(r.checked_in_by)}</span></div>` : '',
    `<div class="sfield"><span class="sfield-label">Registered</span><span class="sfield-value">${new Date(r.created_at).toLocaleString('en-IN', { timeZone:'Asia/Kolkata' })}</span></div>`,
  ].filter(Boolean).join('');

  document.getElementById('modal-content').innerHTML = `
    <div class="sheet-name">${esc(r.name)}</div>
    <div class="sheet-email">${esc(r.email)}</div>
    <div class="sheet-fields">${fields}</div>
    <div class="sheet-actions">
      <button class="btn btn-danger" style="width:auto" onclick="deleteReg(${r.id}, '${evId}')">Delete</button>
      <button class="btn btn-ghost" onclick="closeModal()">Close</button>
    </div>
  `;
  document.getElementById('modal-overlay').classList.add('visible');
}

async function deleteReg(id, eventId) {
  if (!confirm('Delete this registration? This cannot be undone.')) return;
  const { ok } = await api('DELETE', `/api/admin/events/${eventId}/registrations/${id}`);
  if (!ok) { toast('Delete failed'); return; }
  closeModal();
  toast('Registration deleted');
  _allRegs = _allRegs.filter(r => r.id !== id);
  renderDataTab(eventId);
}

function closeModal() {
  document.getElementById('modal-overlay').classList.remove('visible');
}

async function exportData(eventId) {
  if (!eventId) return;
  try {
    const r = await fetch(`/api/admin/events/${eventId}/registrations/export`, {
      headers: {
        'Authorization': `Bearer ${_token}`,
        'x-csrf-token': currentCsrf(),
      },
    });
    if (!r.ok) { toast('Export failed'); return; }
    const blob = await r.blob();
    const url  = URL.createObjectURL(blob);
    const a    = document.createElement('a');
    a.href = url;
    a.download = `kfs-registrations-event-${eventId}.xlsx`;
    a.click();
    URL.revokeObjectURL(url);
    log('export', `event_id=${eventId} downloaded`);
  } catch (e) {
    err('export', e.message);
    toast('Export failed — check connection');
  }
}

// ── UTILS ─────────────────────────────────────────────────────────────────────
function esc(s) {
  return String(s || '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

let _toastTimer;
function toast(msg, duration = 2500) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.classList.add('show');
  clearTimeout(_toastTimer);
  _toastTimer = setTimeout(() => el.classList.remove('show'), duration);
}

function flashBody(color) {
  document.body.classList.remove('flash-green', 'flash-red');
  void document.body.offsetWidth;
  document.body.classList.add(`flash-${color}`);
  setTimeout(() => document.body.classList.remove(`flash-${color}`), 600);
}

function vibrateDevice(pattern) {
  if (navigator.vibrate) navigator.vibrate(pattern);
}

// ── AUDIO FEEDBACK (Web Audio API — works on iOS where navigator.vibrate doesn't) ──
function ensureAudioCtx() {
  if (!_audioCtx) {
    const Ctx = window.AudioContext || window.webkitAudioContext;
    if (!Ctx) return null;
    _audioCtx = new Ctx();
  }
  if (_audioCtx.state === 'suspended') _audioCtx.resume().catch(() => {});
  return _audioCtx;
}

function playTone(freq, duration, type = 'sine') {
  try {
    const ctx = ensureAudioCtx();
    if (!ctx) return;
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();
    osc.connect(gain);
    gain.connect(ctx.destination);
    osc.type = type;
    osc.frequency.value = freq;
    gain.gain.setValueAtTime(0.4, ctx.currentTime);
    gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + duration);
    osc.start(ctx.currentTime);
    osc.stop(ctx.currentTime + duration);
  } catch (e) { /* non-fatal */ }
}

// Success — pleasant ascending two-tone chime
function playSuccess() {
  playTone(880, 0.12);
  setTimeout(() => playTone(1320, 0.18), 100);
}

// Fail / duplicate — low harsh buzz
function playError() {
  playTone(220, 0.3, 'sawtooth');
}

// ── AUTO-LOGIN (cookie session) ───────────────────────────────────────────────
(async function autoLogin() {
  if (!document.cookie.split(';').some(c => c.trim().startsWith('kfs_session='))) return;
  log('autologin', 'session cookie found, refreshing token...');
  try {
    const st = await refreshToken();          // retries on flaky network
    if (st !== 'ok') { log('autologin', `refresh result: ${st}`); return; }
    const d = _lastRefreshData || {};
    const perms = d.permissions || [];
    if (d.role !== 'master' && !perms.includes('events')) {
      log('autologin', 'insufficient permissions');
      return;
    }
    _adminName = d.name; _adminRole = d.role;
    log('autologin', `✓ auto-logged in as ${_adminName}`);
    await fetchCsrf();
    await bootApp();
  } catch (e) {
    warn('autologin', 'exception:', e.message);
  }
})();

// ── MANUAL CHECK-IN (search when a QR can't be scanned) ───────────────────────
let _scanRegs      = [];
let _scanRegsEvent = null;
let _scanRegsAt    = 0;
let _scanRegsBusy  = false;
let _manualTimer   = null;

async function loadScanRegs(force) {
  const eventId = document.getElementById('event-select').value;
  if (!eventId || !_token) return false;
  if (!force && _scanRegsEvent === eventId && Date.now() - _scanRegsAt < 20000) return true;
  if (_scanRegsBusy) return false;
  _scanRegsBusy = true;
  const { ok, data, status } = await api('GET', `/api/admin/events/${eventId}/registrations`);
  _scanRegsBusy = false;
  // user switched event while we were loading → drop this result
  if (document.getElementById('event-select').value !== eventId) return false;
  if (!ok) { warn('manual', `load failed status=${status}`); return false; }
  _scanRegs = data || [];
  _scanRegsEvent = eventId;
  _scanRegsAt = Date.now();
  log('manual', `loaded ${_scanRegs.length} registrations for search`);
  return true;
}

async function onManualFocus() {
  // refresh in the background so results are current, then re-render
  const had = _scanRegsEvent === document.getElementById('event-select').value;
  const fresh = await loadScanRegs(false);
  if (fresh || had) renderManual(document.getElementById('manual-search').value);
}

function onManualSearch(q) {
  clearTimeout(_manualTimer);
  _manualTimer = setTimeout(async () => {
    if (_scanRegsEvent !== document.getElementById('event-select').value) await loadScanRegs(true);
    renderManual(q);
  }, 150);
}

function renderManual(q) {
  const box  = document.getElementById('manual-results');
  const hint = document.getElementById('manual-hint');
  if (!box) return;
  const query = String(q || '').trim().toLowerCase();
  if (query.length < 2) { box.innerHTML = ''; hint.textContent = query ? 'Type at least 2 characters' : ''; return; }

  if (_scanRegsEvent !== document.getElementById('event-select').value) {
    box.innerHTML = '<div class="manual-empty">Loading list…</div>'; hint.textContent = ''; return;
  }

  const words = query.split(/\s+/);
  const matches = _scanRegs.filter(r => {
    const hay = `${r.name || ''} ${r.email || ''} ${r.roll_no || ''} ${r.phone || ''}`.toLowerCase();
    return words.every(w => hay.includes(w));
  });
  // not-yet-present first
  matches.sort((a, b) => (a.checked_in ? 1 : 0) - (b.checked_in ? 1 : 0));

  if (!matches.length) {
    box.innerHTML = '<div class="manual-empty">No match. Check spelling or try email / roll no.</div>';
    hint.textContent = '';
    return;
  }

  const shown = matches.slice(0, 20);
  box.innerHTML = shown.map(r => {
    const sub = [r.email, r.roll_no].filter(Boolean).map(esc).join(' · ');
    const right = r.checked_in
      ? `<div class="manual-done">✓ Present${r.checked_in_at ? '<br>' + new Date(r.checked_in_at).toLocaleTimeString('en-IN', { hour:'2-digit', minute:'2-digit' }) : ''}</div>`
      : `<button class="manual-btn" onclick="manualCheckIn('${esc(String(r.id))}', this)">Mark present</button>`;
    return `<div class="manual-item">
      <div class="reg-info">
        <div class="reg-name">${esc(r.name)}</div>
        <div class="reg-email">${sub}</div>
      </div>${right}</div>`;
  }).join('');
  hint.textContent = matches.length > shown.length ? `Showing ${shown.length} of ${matches.length} — type more to narrow down` : '';
}

async function manualCheckIn(id, btn) {
  const r = _scanRegs.find(x => String(x.id) === String(id));
  if (!r) return;
  const eventId = document.getElementById('event-select').value;
  if (!confirm(`Mark ${r.name} as present?`)) return;

  if (btn) { btn.disabled = true; btn.innerHTML = '<div class="spinner"></div>'; }
  log('manual', `confirm reg_id=${r.id} event_id=${eventId}`);
  const { ok, status, data } = await api('POST', '/api/admin/scan-qr/confirm', {
    registration_id: r.id,
    event_id: eventId,
  });

  if (ok || status === 409) {
    r.checked_in = true;
    r.checked_in_at = r.checked_in_at || new Date().toISOString();
    if (ok) { r.checked_in_by = _adminName; vibrateDevice([60, 40, 100]); playSuccess(); flashBody('green'); }
    toast(ok ? `${r.name} marked present` : `${r.name} was already checked in`);
    delete _regsCache[eventId];
    renderManual(document.getElementById('manual-search').value);
    return;
  }
  err('manual', 'confirm failed:', status, data?.error);
  toast(data?.error || 'Could not mark present — try again');
  if (btn) { btn.disabled = false; btn.textContent = 'Mark present'; }
}


// ── DELIVERY TAB ──────────────────────────────────────────────────────────────
let _dlvItems = [], _dlvCam = null, _dlvBusy = false, _dlvLast = '', _dlvLastAt = 0;
const dlvId = () => document.getElementById('dlv-form').value;

async function dlvEnter() {
  // Only one camera can run at a time: release the ticket scanner.
  if (_scanner) {
    try { await _scanner.stop(); _scanner.clear(); } catch {}
    _scanner = null; _scanning = false;
    document.getElementById('start-scan-btn').style.display = 'flex';
    document.getElementById('qr-reader-wrap').style.display = 'none';
  }
  const sel = document.getElementById('dlv-form'), keep = sel.value;
  const { ok, data } = await api('GET', '/api/admin/delivery/forms');
  if (!ok) { toast(data?.error || 'Could not load forms (needs Forms permission)'); return; }
  sel.innerHTML = '<option value="">— Select form —</option>' + data.map(f => `<option value="${esc(f.id)}">${esc(f.title)}</option>`).join('');
  sel.value = keep;
  if (sel.value) dlvLoadForm();
}

async function dlvLoadForm() {
  const id = dlvId();
  _dlvItems = []; _dlvLast = '';
  document.getElementById('dlv-result').innerHTML = '';
  dlvRender();
  if (!id) return;
  const { ok, data } = await api('GET', `/api/admin/delivery/${id}`);
  if (id !== dlvId()) return;
  if (!ok) { toast(data?.error || 'Could not load entries'); return; }
  _dlvItems = data.items;
  dlvRender();
}

function dlvCard(i, heading) {
  const color = heading === 'Delivered ✓' ? '#34c759' : heading ? '#ff9500' : 'transparent';
  return `<div style="border:2px solid ${color};border-radius:12px;padding:12px;margin:10px 0">
    ${heading ? `<strong style="color:${color}">${heading}</strong>` : ''}
    <div style="font-size:18px;font-weight:700">${esc(i.name)}</div>
    ${i.fields.map(f => `<div>${esc(f.label)}: <b>${esc(f.value)}</b></div>`).join('')}
    ${i.delivered ? `<div style="font-size:12px;opacity:.7">${esc(i.at)} · ${esc(i.by)}</div>` : ''}
    <button class="btn ${i.delivered ? 'btn-ghost' : 'btn-green'}" data-key="${esc(i.key)}" onclick="${i.delivered ? 'dlvUndo' : 'dlvMarkKey'}(this.dataset.key)">${i.delivered ? 'Undo delivery' : 'Mark delivered'}</button>
  </div>`;
}

function dlvRender() {
  const q = document.getElementById('dlv-search').value.trim().toLowerCase();
  const hits = _dlvItems.filter(i => [i.name, ...i.fields.map(f => f.value)].join(' ').toLowerCase().includes(q));
  const done = _dlvItems.filter(i => i.delivered).length;
  document.getElementById('dlv-list').innerHTML = !_dlvItems.length ? '' :
    `<div style="margin-top:8px">${done} of ${_dlvItems.length} delivered</div>` + (q ? hits.slice(0, 20).map(i => dlvCard(i)).join('') : '');
}

async function dlvSend(action, body) {
  const id = dlvId();
  if (!id) { toast('Select a form first'); return; }
  if (_dlvBusy) return;
  _dlvBusy = true;
  const { ok, data } = await api('POST', `/api/admin/delivery/${id}/${action}`, body);
  _dlvBusy = false;
  if (!ok) {
    _dlvLast = '';
    playError();
    document.getElementById('dlv-result').innerHTML = `<div style="color:#ff3b30;padding:12px">${esc(data?.error || 'Request failed, try again')}</div>`;
    return;
  }
  const at = _dlvItems.findIndex(i => i.key === data.item.key);
  if (at >= 0) _dlvItems[at] = data.item;
  if (data.status === 'delivered') { playSuccess(); vibrateDevice(100); }
  if (data.status === 'already') { playError(); vibrateDevice([100, 50, 100]); }
  const heading = { delivered: 'Delivered ✓', already: 'Already delivered', undone: 'Delivery undone' }[data.status];
  document.getElementById('dlv-result').innerHTML = dlvCard(data.item, heading);
  dlvRender();
}
const dlvMarkKey = key => dlvSend('mark', { key });
const dlvUndo = key => { if (confirm('Undo this delivery?')) dlvSend('undo', { key }); };

function dlvScanned(code) {
  // The camera reads the same label many times a second.
  if (_dlvBusy || (code === _dlvLast && Date.now() - _dlvLastAt < 4000)) { if (code === _dlvLast) _dlvLastAt = Date.now(); return; }
  _dlvLast = code; _dlvLastAt = Date.now();
  dlvSend('mark', { code });
}

async function dlvStop() {
  const cam = _dlvCam;
  _dlvCam = null;
  document.getElementById('dlv-cam-btn').textContent = 'Start camera';
  if (cam) { try { await cam.stop(); cam.clear(); } catch {} }
}

async function dlvToggleCamera() {
  if (_dlvCam) return dlvStop();
  if (!dlvId()) { toast('Select a form first'); return; }
  ensureAudioCtx();
  _dlvCam = new Html5Qrcode('dlv-reader');
  try {
    await _dlvCam.start({ facingMode: 'environment' }, { fps: 12, qrbox: { width: 220, height: 220 } }, dlvScanned, () => {});
    document.getElementById('dlv-cam-btn').textContent = 'Stop camera';
    acquireWakeLock();
  } catch {
    _dlvCam = null;
    toast('Camera not accessible — check permissions');
  }
}
