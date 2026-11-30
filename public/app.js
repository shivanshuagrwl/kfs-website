// app.js — KFS Frontend (extracted from inline scripts)
// Blocks: theme-applier, main-app, search, member-import, form-builder, collab, donations

// Apply banner / logo / hero overrides from the event theme loaded in <head>.
// kfsApplyThemeOverrides is global so the admin panel can apply or undo a theme live.
var _kfsThemeOrig = {};
function _kfsThemeSet(el, key, val) {
  if (!el) return;
  if (!(key in _kfsThemeOrig)) _kfsThemeOrig[key] = { el: el, prop: key.split(':')[0], v: key.split(':')[0] === 'src' ? el.src : el.textContent };
  if (_kfsThemeOrig[key].prop === 'src') el.src = val; else el.textContent = val;
}
function kfsApplyThemeOverrides(t) {
  if (!t) return;
  var b = document.getElementById('event-banner');
  if (b && t.banner_message) {
    b.textContent = t.banner_message;
    b.style.background = t.banner_bg || 'var(--accent)';
    b.style.color = t.banner_text_color || 'var(--black)';
    b.classList.add('visible');
  }
  if (t.logo_url) _kfsThemeSet(document.querySelector('.nav-logo-img'), 'src:logo', t.logo_url);
  // Hero: the tagline is three <span class="glow-word"> lines (ids are used by the hero animation, so keep them).
  if (t.hero_tagline) {
    var parts = String(t.hero_tagline).match(/[^.!?\n]+[.!?]?/g) || [];
    parts = parts.map(function (p) { return p.trim(); }).filter(Boolean);
    if (parts.length > 3) parts = parts.slice(0, 2).concat(parts.slice(2).join(' '));
    ['glow-lights', 'glow-camera', 'glow-kfs'].forEach(function (id, i) {
      var el = document.getElementById(id);
      if (!el) return;
      _kfsThemeSet(el, 'text:' + id, parts[i] || '');
      el.style.display = parts[i] ? '' : 'none';
    });
  }
  // Hero title: the big ghost word behind the hero (and the crawler-only heading).
  if (t.hero_title) {
    _kfsThemeSet(document.querySelector('.hx-ghost'), 'text:ghost', String(t.hero_title));
    _kfsThemeSet(document.querySelector('#hero-intro .seo-only'), 'text:seo', String(t.hero_title));
  }
}
function kfsRemoveThemeOverrides() {
  var b = document.getElementById('event-banner');
  if (b) { b.classList.remove('visible'); b.textContent = ''; b.style.background = ''; b.style.color = ''; }
  Object.keys(_kfsThemeOrig).forEach(function (k) {
    var o = _kfsThemeOrig[k];
    if (o.prop === 'src') o.el.src = o.v; else o.el.textContent = o.v;
    if (o.el.style) o.el.style.display = '';
  });
  _kfsThemeOrig = {};
}
(function () {
  var t = window.__kfsEventTheme;
  if (!t) return;
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', function () { kfsApplyThemeOverrides(t); });
  else kfsApplyThemeOverrides(t);
})();


// ── SEO: give the top-nav links real hrefs so Google can follow them ──────────
// The nav <a data-page="..."> elements navigate via JS only. Without an href Google
// treats them as plain text and never discovers /movies, /events, /blog ... from the
// homepage. Setting href is safe: we only cancel the browser's default full-page load
// on a plain click (the existing handler still performs the in-app navigation), and
// ctrl/cmd/middle-click open the real URL in a new tab.
(function kfsNavHrefs() {
  const MAP = { home:'/', movies:'/movies', events:'/events', blog:'/blog', members:'/members',
                aboutus:'/aboutus', collaborate:'/collaborate', strand:'/social-strand', wrapped:'/wrapped' };
  function apply() {
    document.querySelectorAll('a[data-page]').forEach(a => {
      const p = MAP[a.dataset.page];
      if (p && !a.getAttribute('href')) a.setAttribute('href', p);
    });
  }
  document.addEventListener('click', e => {
    // Nav links now carry real hrefs in index.html; cancel only the browser's full-page load.
    const a = e.target.closest && e.target.closest('a[href][data-nav-page], a[href][data-page]');
    if (!a) return;
    if (e.metaKey || e.ctrlKey || e.shiftKey || e.button) return;
    e.preventDefault(); // the app's own click delegation still performs the in-app navigation
  });
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', apply);
  else apply();
})();

let currentPage = 'home';
// ── SECURITY: adminToken lives in memory only — never written to localStorage.
// XSS cannot steal it. Session persistence is handled by the httpOnly refresh
// cookie (kfs_refresh) which the server issues on login and rotates on every
// /api/admin/refresh call. On a hard reload the token is re-hydrated from the
// cookie via the immediate refresh call in autoRefreshToken() below.
let adminToken = null;
let _csrfToken = null;

// Fetch CSRF token once on page load
(async function initCsrf() {
  try {
    const r = await fetch('/api/csrf-token');
    const d = await r.json();
    _csrfToken = d.csrf_token;
  } catch(e) {}
})();

// role/name/permissions: safe to keep in localStorage — not secrets, not tokens
let currentAdminRole = localStorage.getItem('kfs_role') || 'admin';
let currentAdminName = localStorage.getItem('kfs_admin_name') || '';
let currentAdminPermissions = (() => { try { return JSON.parse(localStorage.getItem('kfs_permissions') || '[]'); } catch { return []; } })();
const ALL_SECTIONS = ['dashboard','blogs','events','forms','members','movies','chitra-vichitra','testimonials','achievements','settings','analytics','review-analytics','reg-analytics','payment-analytics','wrapped','comments','broadcast','themes','change-password','easter-eggs','scanner','grievances'];
function hasPermission(section) {
  if (currentAdminRole === 'master') return true;
  // change-password and two-factor are always accessible (not section-gated)
  if (['change-password','two-factor'].includes(section)) return true;
  // Empty permissions = no access (mirrors server-side requireSection fix)
  if (!currentAdminPermissions || currentAdminPermissions.length === 0) return false;
  // 'scanner' is gated by 'events' permission — same role, different UI section
  const effectiveSection = section === 'scanner' ? 'events' : section;
  // 'grievances' is accessible with either the dedicated 'grievances' permission
  // or the broader 'members' permission (mirrors server-side requireGrievanceAccess)
  if (effectiveSection === 'grievances') {
    return currentAdminPermissions.includes('grievances') || currentAdminPermissions.includes('members');
  }
  return currentAdminPermissions.includes(effectiveSection);
}
let allEvents = [];

// ── AUTO-REFRESH TOKEN — every 12 min (token is 15-min short-lived) ──────────
// On every page load this fires immediately to re-hydrate adminToken from the
// httpOnly refresh cookie — no localStorage read needed.
//
// refreshAdminToken() is also called reactively by the fetch interceptor
// below (on any 401) and on visibilitychange. That reactive path is what
// actually matters in practice: a laptop going to sleep or a backgrounded/
// throttled tab pauses the 12-min interval, so without a reactive refresh
// the token can go stale while the admin is away and the next click would
// otherwise just fail with "session expired" for no obvious reason.
let _refreshInFlight = null;
async function refreshAdminToken() {
  if (_refreshInFlight) return _refreshInFlight; // coalesce concurrent callers
  _refreshInFlight = (async () => {
    try {
      const r = await fetch('/api/admin/refresh', { method: 'POST', credentials: 'include' });
      if (!r.ok) return false;
      const d = await r.json();
      if (!d.token) return false;
      adminToken = d.token; // memory only — never localStorage
      currentAdminRole = d.role || 'admin';
      currentAdminName = d.name || '';
      currentAdminPermissions = d.permissions || [];
      localStorage.setItem('kfs_role', d.role);
      localStorage.setItem('kfs_admin_name', d.name || '');
      localStorage.setItem('kfs_permissions', JSON.stringify(currentAdminPermissions));
      // Refresh CSRF token alongside JWT so it never expires mid-session
      try {
        const cr = await fetch('/api/csrf-token');
        if (cr.ok) { const cd = await cr.json(); _csrfToken = cd.csrf_token; }
      } catch (ce) {}
      return true;
    } catch (e) {
      return false;
    }
  })();
  try {
    return await _refreshInFlight;
  } finally {
    _refreshInFlight = null;
  }
}

// ── Global fetch interceptor: silent 401 refresh + retry for admin requests ─
// The admin panel has dozens of call sites across this file that build raw
// fetch() calls with an explicit 'Authorization: Bearer <adminToken>' header
// rather than going through a single shared helper. Rather than hunting down
// every one of them individually (and risking missing some, or missing new
// ones added later), we wrap fetch itself: if a request carried the CURRENT
// admin bearer token and the server responds 401 (token went stale), we
// silently refresh and retry that exact request once with the fresh token
// before handing the response back — completely invisible to the caller.
// Requests that aren't admin-authenticated (no matching Authorization header)
// pass straight through untouched, so this can't interfere with public or
// member-facing requests.
(function installAdminFetchInterceptor() {
  const nativeFetch = window.fetch.bind(window);

  function getAuthHeader(init) {
    const h = init && init.headers;
    if (!h) return null;
    if (typeof Headers !== 'undefined' && h instanceof Headers) {
      return h.get('Authorization') || h.get('authorization');
    }
    return h['Authorization'] || h['authorization'] || null;
  }

  window.fetch = async function(input, init) {
    const res = await nativeFetch(input, init);
    if (res.status !== 401 || !adminToken) return res;
    if (getAuthHeader(init) !== 'Bearer ' + adminToken) return res; // not this admin token — leave alone

    const refreshed = await refreshAdminToken();
    if (!refreshed) {
      // Refresh token itself is dead (expired / revoked / logged out
      // elsewhere) — this is the only case that should actually end the
      // session and ask the admin to sign in again.
      adminToken = null;
      ['kfs_role', 'kfs_admin_name', 'kfs_permissions'].forEach(k => localStorage.removeItem(k));
      showAdminError('Session expired — please log out and log back in.');
      return res;
    }

    // Retry the original request once with the freshly-issued token.
    const retryInit = { ...(init || {}) };
    const retryHeaders = (typeof Headers !== 'undefined' && init && init.headers instanceof Headers)
      ? Object.fromEntries(init.headers.entries())
      : { ...(init && init.headers) };
    retryHeaders['Authorization'] = 'Bearer ' + adminToken;
    retryInit.headers = retryHeaders;
    return nativeFetch(input, retryInit);
  };
})();

(function autoRefreshToken() {
  // Immediate refresh on page load — always attempt, cookie presence determines success
  refreshAdminToken().then(function(ok) {
    if (!ok) return;
    var panel = document.getElementById('admin-panel');
    if (panel && panel.classList.contains('active')) { showAdminPanel(); }
    // If moderation section was already open when token hydrated, reload reports now
    var modSection = document.getElementById('section-moderation');
    if (modSection && modSection.classList.contains('active')) { loadModReports(); loadModerationBadge(); }
    document.dispatchEvent(new Event('adminTokenReady'));
  });
  // Then every 12 minutes proactively
  setInterval(function() {
    if (adminToken) refreshAdminToken();
  }, 12 * 60 * 1000);
  // And immediately whenever the tab regains focus — covers the laptop-sleep /
  // backgrounded-tab case where the interval above was paused.
  document.addEventListener('visibilitychange', function() {
    if (document.visibilityState === 'visible' && adminToken) refreshAdminToken();
  });
})();


// ── HERO WORD GLOW ON SCROLL — locks once lit per visit, resets on re-navigation ──
(function(){
  var ids=['glow-lights','glow-camera','glow-kfs'];
  var thresh=[0.06,0.18,0.32];
  var locked=[false,false,false];
  function update(){
    var sy=window.scrollY, vh=window.innerHeight;
    ids.forEach(function(id,i){
      if(locked[i])return;
      var el=document.getElementById(id);
      if(!el)return;
      if(sy>=thresh[i]*vh){el.classList.add('lit');locked[i]=true;}
    });
    if(locked[0]&&locked[1]&&locked[2])window.removeEventListener('scroll',update);
  }
  window.addEventListener('scroll',update,{passive:true});
  // Called by theme re-render and by navigation back to home
  window.glowUpdate=function(){
    locked=[false,false,false];
    // Remove 'lit' from all glow words so animation re-fires
    ids.forEach(function(id){
      var el=document.getElementById(id);
      if(el) el.classList.remove('lit');
    });
    // Re-attach scroll listener (safe to add multiple times — deduplicated by identity)
    window.removeEventListener('scroll',update);
    window.addEventListener('scroll',update,{passive:true});
    update(); // fire once in case already scrolled
  };
})();

// ── NAVIGATION ──
// Per-section title/description. Keep in sync with SEO_PAGES in server.js.
const KFS_PAGE_META = {
  home:     { title: 'KIIT Film Society (KFS) — Official Website', description: 'KIIT Film Society (KFS) is the official student-run film society of KIIT University, Bhubaneswar. Short films, screenings, events, blogs and creative collaboration.' },
  movies:   { title: 'Films — KIIT Film Society (KFS)', description: 'Watch films and student productions made by KIIT Film Society (KFS), KIIT University, Bhubaneswar — with cast and crew credits.' },
  events:   { title: 'Events, Screenings & Workshops — KIIT Film Society (KFS)', description: 'Upcoming and past events and screenings by KIIT Film Society (KFS) at KIIT University, Bhubaneswar — with registration and event summaries.' },
  blog:     { title: 'Blog — KIIT Film Society (KFS)', description: 'Film reviews, event summaries and stories from KIIT Film Society (KFS), KIIT University, Bhubaneswar.' },
  members:  { title: 'Members & Team — KIIT Film Society (KFS)', description: 'Meet the current members and alumni of KIIT Film Society (KFS), the student film society of KIIT University, Bhubaneswar.' },
  aboutus:  { title: 'About KIIT Film Society (KFS)', description: 'About KIIT Film Society (KFS): the student-run cinema collective of KIIT University, Bhubaneswar.' },
};

function _doNavigate(page, pushState=true) {
  document.querySelectorAll('.page').forEach(p=>p.classList.remove('active'));
  document.getElementById('blog-detail').classList.remove('active');
  document.getElementById('movie-detail').classList.remove('active');
  document.getElementById('admin-login').classList.remove('active');
  document.getElementById('admin-panel').classList.remove('active');
  const pswOverlay = document.getElementById('psw-detail-overlay');
  if (pswOverlay) { pswOverlay.style.display = 'none'; document.body.style.overflow = ''; }
  hideScrollProgress();
  if (page !== 'wrapped' && typeof wrappedMusicStop === 'function') wrappedMusicStop();
  if (page === 'admin') {
    if (adminToken) { showAdminPanel(); return; }
    document.getElementById('admin-login').classList.add('active');
    if (pushState) history.pushState({page}, '', '/admin');
    return;
  }
  if (page === 'wrapped' && _wrappedConfig && _wrappedConfig.enabled === false) {
    // Wrapped is disabled — redirect to home
    page = 'home';
  }
  const pageEl = document.getElementById('page-'+page);
  if (pageEl) {
    // Clear any inline display style (e.g. page-wrapped starts with display:none)
    pageEl.style.display = '';
    pageEl.classList.add('active');
    currentPage = page;
    // Fire once per real page render — covers first load, every in-app nav
    // click, and browser back/forward, since all of them funnel through here.
    trackPageView(page);
    // When landing on wrapped always restore the hero so refresh/nav starts cleanly
    if (page === 'wrapped') {
      const hero = document.getElementById('wrapped-hero');
      const deck = document.getElementById('wrapped-deck-wrap');
      const restartRow = document.getElementById('wrapped-restart-row');
      if (restartRow) restartRow.remove();
      if (hero) { hero.style.opacity = '1'; hero.style.transform = ''; hero.style.display = ''; hero.style.transition = ''; }
      if (deck)  { deck.classList.remove('visible'); deck.style.display = 'none'; }
    }
  }
  else {
    // Unknown route — show 404
    const p404 = document.getElementById('page-404');
    if (p404) { p404.classList.add('active'); currentPage = '404'; }
    if (pushState) history.pushState({page:'404'}, '', window.location.pathname);
    return;
  }
  document.querySelectorAll('.nav-links a').forEach(a=>{
    a.classList.toggle('active', a.dataset.page === page);
  });
  window.scrollTo({top:0,behavior:'instant'});
  if (pushState) history.pushState({page}, '', '/'+page);
  // Reset meta tags to site defaults on section navigation.
  // SEO FIX: when the server already rendered this URL (<html data-kfs-ssr>), the FIRST
  // render must keep the server's title / canonical / description. Without this, a deep
  // link such as /events/my-event-12 loads the events list and this block rewrote the
  // canonical to /events — so Google saw every event page as a duplicate of the list.
  const _keepSsrMeta = document.documentElement.hasAttribute('data-kfs-ssr') && !window._kfsSsrDone;
  window._kfsSsrDone = true;
  if (!_keepSsrMeta && (page === 'home' || page === 'movies' || page === 'events' || page === 'blog' || page === 'about' || page === 'aboutus' || page === 'team' || page === 'members' || page === 'strand')) {
    const _m = KFS_PAGE_META[page];
    updateMetaTags({
      title: _m ? _m.title : 'KIIT Film Society',
      fullTitle: !!_m,
      description: _m ? _m.description : 'Official KIIT Film Society — a student-run collective passionate about cinema, filmmaking, storytelling, screenings, and creative collaboration.',
      image: '/images/og-banner.png',
      url: page === 'home' ? '/' : '/' + page,
    });
    removePageSchema(); // clear any film/blog schema from previous detail view
  }
  loadPageData(page);
}

let _wipeInProgress = false;
function navigate(page, pushState=true) {
  // No wipe for first load or same page
  if (!_wipeInProgress && document.body.classList.contains('loaded')) {
    _wipeInProgress = true;
    const wipe = document.getElementById('page-wipe');
    wipe.className = 'wipe-in';
    setTimeout(() => {
      _doNavigate(page, pushState);
      wipe.className = 'wipe-out';
      setTimeout(() => { wipe.className = ''; _wipeInProgress = false; }, 400);
    }, 380);
  } else {
    _doNavigate(page, pushState);
  }
}

window.addEventListener('popstate', e => {
  const state = e.state;
  if (!state) { navigate('home', false); return; }
  if (state.page === 'blog-detail') { openBlog(state.id); return; }
  if (state.page === 'movie-detail') { openMovie(state.id); return; }
  if (state.page === 'strand-detail') { navigate('strand', false); pswOpenDetail(state.id); return; }
  navigate(state.page || 'home', false);
});

// init from URL path - handled inside checkRoute below

function loadPageData(page) {
  if (page==='home') { loadHomeData(); if(window.glowUpdate) window.glowUpdate(); }
  else if (page==='events') loadEvents();
  else if (page==='blog') loadBlog();
  else if (page==='members') loadMembers();
  else if (page==='movies') loadMovies();
  else if (page==='wrapped') loadWrapped();
  else if (page==='collaborate') loadCollaborate();
  else if (page==='strand') loadStudio();
  else if (page==='donations') loadDonationsPage();
  else if (page==='credits') loadCreditsPage();
  else if (page==='aboutus') loadAboutUsPage();
}

// ── ABOUT US PAGE (KSAC / KIIT affiliation, deans & FIC) ────────────────────
function _aboutUsTeamCardHTML(m, isFounder) {
  const photoClass = isFounder ? 'aboutus-team-photo aboutus-founder-photo' : 'aboutus-team-photo';
  const placeholderClass = isFounder ? 'aboutus-team-photo-placeholder aboutus-founder-photo' : 'aboutus-team-photo-placeholder';
  const iconSize = isFounder ? 56 : 32;
  const photo = m.photo
    ? `<img class="${photoClass}" src="${m.photo}" alt="${m.name}">`
    : `<div class="${placeholderClass}"><svg width="${iconSize}" height="${iconSize}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="8" r="4"/><path d="M4 20c0-4 3.6-7 8-7s8 3 8 7"/></svg></div>`;
  const cardClass = isFounder ? 'aboutus-team-card aboutus-founder-card' : 'aboutus-team-card';
  return `<div class="${cardClass}">
    ${photo}
    <div class="aboutus-team-name">${m.name}</div>
    <div class="aboutus-team-role">${m.role_label || m.role || ''}</div>
  </div>`;
}

async function loadAboutUsPage() {
  const [settings, team, gallery] = await Promise.all([
    apiFetch('/api/settings').catch(() => null),
    apiFetch('/api/aboutus-team').catch(() => []),
    apiFetch('/api/aboutus-gallery').catch(() => []),
  ]);

  const videoBlock = document.getElementById('aboutus-video-block');
  const videoEl = document.getElementById('aboutus-video-el');
  if (videoBlock && videoEl) {
    const videoUrl = settings && settings.aboutus_video_url;
    if (videoUrl) {
      videoEl.src = videoUrl;
      // Cloudinary can hand back a frame of the video at the same path with a
      // .jpg extension — no separate poster upload needed.
      videoEl.poster = videoUrl.replace(/\.[a-zA-Z0-9]+$/, '.jpg');
      videoBlock.classList.remove('playing');
      videoBlock.style.display = 'block';
    } else {
      videoBlock.style.display = 'none';
      videoEl.removeAttribute('src');
    }
  }

  const scroller = document.getElementById('aboutus-scroller');
  const track = document.getElementById('aboutus-scroller-track');
  if (scroller && track) {
    if (gallery && gallery.length) {
      // Duplicate the list so the CSS animation (translateX -50%) loops seamlessly.
      const imgs = gallery.map(g => `<img src="${g.photo}" alt="" loading="lazy">`).join('');
      track.innerHTML = imgs + imgs;
      scroller.style.display = 'block';
    } else {
      scroller.style.display = 'none';
    }
  }

  const textEl = document.getElementById('aboutus-text');
  if (textEl) {
    textEl.textContent = (settings && settings.aboutus_text) ||
      'KFS — KIIT Film Society operates under the KIIT Student Activity Centre (KSAC) and KIIT University, drawing on their guidance, resources, and support to bring cinema to campus.';
  }

  const founderGrid = document.getElementById('aboutus-founder-grid');
  const founderSection = document.getElementById('aboutus-founder-section');
  const founderDivider = document.getElementById('aboutus-founder-divider');
  const deansSection = document.getElementById('aboutus-deans-section');
  const deansGrid = document.getElementById('aboutus-deans-grid');
  const deputyGrid = document.getElementById('aboutus-deputy-grid');
  const deputyWrap = document.getElementById('aboutus-deputy-wrap');
  const deputyDivider = document.getElementById('aboutus-deputy-divider');
  const associateGrid = document.getElementById('aboutus-associate-grid');
  const associateWrap = document.getElementById('aboutus-associate-wrap');
  const associateDivider = document.getElementById('aboutus-associate-divider');
  const ficGrid = document.getElementById('aboutus-fic-grid');

  const list = team || [];
  const founder = list.filter(m => m.role === 'founder');
  const deans = list.filter(m => m.role === 'dean');
  const deputy = list.filter(m => m.role === 'deputy_director');
  const associate = list.filter(m => m.role === 'assistant_dean');
  const fic = list.filter(m => m.role === 'fic');

  const withLabel = m => Object.assign({}, m, { role_label: ABOUTUS_ROLE_LABELS[m.role] || m.role });

  // Founder — special larger card, section + divider hidden entirely if none set.
  if (founderGrid) {
    founderGrid.innerHTML = founder.map(m => _aboutUsTeamCardHTML(withLabel(m), true)).join('');
  }
  if (founderSection) founderSection.style.display = founder.length ? '' : 'none';


  // KSAC Deans — section + divider hidden entirely if none are set.
  if (deansGrid) {
    deansGrid.innerHTML = deans.map(m => _aboutUsTeamCardHTML(withLabel(m))).join('');
  }
  if (deansSection) deansSection.style.display = deans.length ? '' : 'none';
  if (founderDivider) founderDivider.style.display = (founder.length && deans.length) ? '' : 'none';

  // Deputy Director — section + divider hidden entirely if none are set.
  if (deputyGrid) {
    deputyGrid.innerHTML = deputy.map(m => _aboutUsTeamCardHTML(withLabel(m))).join('');
  }
  if (deputyWrap) deputyWrap.style.display = deputy.length ? '' : 'none';
  if (deputyDivider) deputyDivider.style.display = deputy.length ? '' : 'none';

  // Associate Deans — section + divider hidden entirely if none are set.
  if (associateGrid) {
    associateGrid.innerHTML = associate.map(m => _aboutUsTeamCardHTML(withLabel(m))).join('');
  }
  if (associateWrap) associateWrap.style.display = associate.length ? '' : 'none';
  if (associateDivider) associateDivider.style.display = associate.length ? '' : 'none';

  if (ficGrid) {
    ficGrid.innerHTML = fic.length
      ? fic.map(m => _aboutUsTeamCardHTML(withLabel(m))).join('')
      : '<div style="color:var(--grey)">No faculty in charge listed yet.</div>';
  }
}

// Click-to-play with sound — no autoplay/mute trick, this is meant to be watched.
function playAboutUsVideo() {
  const wrap = document.getElementById('aboutus-video-block');
  const video = document.getElementById('aboutus-video-el');
  if (!wrap || !video || !video.src) return;
  if (wrap.classList.contains('playing')) return; // already playing, ignore further clicks on the wrapper
  wrap.classList.add('playing');
  video.controls = true;
  video.muted = false;
  video.play().catch(() => {
    // Autoplay-with-sound can still be blocked in rare cases even on a
    // user gesture (e.g. iOS quirks) — fall back to a muted play so the
    // click isn't a dead end, the visitor can unmute via native controls.
    video.muted = true;
    video.play().catch(() => {});
  });
}

function toggleMenu() {
  const open = document.getElementById('nav-links').classList.toggle('open');
  const hb = document.getElementById('hamburger');
  const bd = document.getElementById('nav-backdrop');
  if (hb) hb.classList.toggle('open', open);
  if (bd) bd.classList.toggle('open', open);
}
function closeMenu() {
  document.getElementById('nav-links').classList.remove('open');
  const hb = document.getElementById('hamburger');
  const bd = document.getElementById('nav-backdrop');
  if (hb) hb.classList.remove('open');
  if (bd) bd.classList.remove('open');
}

function _setThemeUI(isLight) {
  const moon = document.getElementById('nav-icon-moon');
  const sun  = document.getElementById('nav-icon-sun');
  const lbl  = document.getElementById('admin-theme-label');
  if (moon) moon.style.display = isLight ? 'none'  : 'block';
  if (sun)  sun.style.display  = isLight ? 'block' : 'none';
  if (lbl)  lbl.textContent    = isLight ? 'ON' : 'OFF';
}
function toggleTheme() {
  const isLight = document.body.classList.toggle('light-mode');
  localStorage.setItem('kfs_theme', isLight ? 'light' : 'dark');
  _setThemeUI(isLight);
}
(function initTheme(){
  const isLight = localStorage.getItem('kfs_theme') === 'light';
  if (isLight) document.body.classList.add('light-mode');
  setTimeout(function(){ _setThemeUI(isLight); }, 0);
})();

// Pre-load members so linked member lookups work on any page.
// Deferred 2s so it doesn't compete with loadHomeData's parallel fetch burst on first paint.
setTimeout(async function prefetchMembers(){
  if (allMembers && allMembers.length) return; // already loaded by a page section
  const data = await apiFetch('/api/members').catch(() => null);
  if (data) {
    allMembers = data;
    if (!window._memberRegistry) window._memberRegistry = [];
    data.forEach(m => {
      if (!window._memberRegistry.find(r => r.id === m.id))
        window._memberRegistry.push(m);
    });
  }
}, 2000);

function animateCounters() {
  document.querySelectorAll('.counter').forEach(el=>{
    const target = parseInt(el.dataset.target);
    if (!target) return;
    // Don't re-animate if already showing the correct value
    if (el.textContent === target + '+') return;
    el.textContent = '0+';
    let current = 0;
    const step = target / 60;
    const timer = setInterval(()=>{
      current = Math.min(current+step, target);
      el.textContent = Math.floor(current) + '+';
      if (current >= target) clearInterval(timer);
    }, 20);
  });
}

// ── Homepage About visual — Apple-style auto-advancing crossfade slideshow ──
let _aboutFadeTimer = null;
function initAboutFadeSlideshow(images) {
  const vb = document.getElementById('about-visual-box');
  const stack = document.getElementById('about-fade-stack');
  const dotsWrap = document.getElementById('about-fade-dots');
  const lb = document.getElementById('about-logo-fallback');
  const tp = document.getElementById('about-team-photo');
  if (!vb || !stack || !images || !images.length) return;

  if (_aboutFadeTimer) { clearInterval(_aboutFadeTimer); _aboutFadeTimer = null; }
  if (tp) tp.style.display = 'none';
  if (lb) lb.style.display = 'none';
  vb.classList.add('has-photo');

  stack.innerHTML = images.map((g, i) =>
    `<img class="about-fade-img${i === 0 ? ' active' : ''}" src="${g.photo}" alt="KFS" loading="${i === 0 ? 'eager' : 'lazy'}">`
  ).join('');

  if (images.length > 1) {
    dotsWrap.style.display = 'flex';
    dotsWrap.innerHTML = images.map((_, i) =>
      `<span class="about-fade-dot${i === 0 ? ' active' : ''}"></span>`
    ).join('');
  } else {
    dotsWrap.style.display = 'none';
  }

  let idx = 0;
  const imgEls = stack.querySelectorAll('.about-fade-img');
  const dotEls = dotsWrap.querySelectorAll('.about-fade-dot');
  if (images.length <= 1) return;

  _aboutFadeTimer = setInterval(() => {
    imgEls[idx].classList.remove('active');
    if (dotEls[idx]) dotEls[idx].classList.remove('active');
    idx = (idx + 1) % imgEls.length;
    imgEls[idx].classList.add('active');
    if (dotEls[idx]) dotEls[idx].classList.add('active');
  }, 4200);
}

async function loadHomeData() {
  // Fetch everything in parallel — no more sequential awaits causing content
  // to pop in one section at a time (the "numbers/links coming and going" bug).
  const [settings, achievements, events, blogs, testimonials, movies, allReviews, aboutGallery] = await Promise.all([
    apiFetch('/api/settings').catch(() => null),
    apiFetch('/api/achievements').catch(() => []),
    apiFetch('/api/events').catch(() => []),
    apiFetch('/api/blogs').catch(() => []),
    apiFetch('/api/testimonials').catch(() => []),
    apiFetch('/api/movies').catch(() => []),
    fetch('/api/reviews/all').then(r => r.ok ? r.json() : []).catch(() => []),
    apiFetch('/api/home-about-gallery').catch(() => [])
  ]);

  // ── Settings / hero / footer ──────────────────────────────────────────────
  if (settings) {
    const tagEl = document.getElementById('hero-tagline');
    if (settings.site_tagline) {
      const _esc = s => s.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
      var parts = settings.site_tagline.match(/([^.]+\.)[\s]*([^.]+\.)[\s]*(.+)/);
      if (parts) {
        tagEl.innerHTML =
          '<span class="glow-word" id="glow-lights">'+_esc(parts[1].trim())+'<\/span><br>'+
          '<em><span class="glow-word" id="glow-camera">'+_esc(parts[2].trim())+'<\/span><\/em><br>'+
          '<span class="glow-word" id="glow-kfs">'+_esc(parts[3].trim())+'<\/span>';
      } else {
        tagEl.innerHTML = '<span class="glow-word" id="glow-lights">'+_esc(settings.site_tagline)+'<\/span>';
      }
      if(window.glowUpdate) window.glowUpdate();
    }
    document.getElementById('about-text').textContent = settings.about_text || '';
    if (aboutGallery && aboutGallery.length) {
      initAboutFadeSlideshow(aboutGallery);
    } else if (settings.team_photo) {
      const tp = document.getElementById('about-team-photo');
      const lb = document.getElementById('about-logo-fallback');
      if (tp) { tp.src = settings.team_photo; tp.style.display = 'block'; }
      if (lb) lb.style.display = 'none';
      const vb = document.getElementById('about-visual-box');
      if (vb) vb.classList.add('has-photo');
    }
    const ig = document.getElementById('footer-instagram');
    const yt = document.getElementById('footer-youtube');
    const em = document.getElementById('footer-email');
    if (settings.instagram) { ig.href=settings.instagram; ig.style.display='block'; }
    if (settings.youtube) { yt.href=settings.youtube; yt.style.display='block'; }
    if (settings.email) em.href='mailto:'+settings.email;
    // update stat counters from settings — set data-target BEFORE animateCounters runs
    if (settings.stat_members) document.querySelector('[data-target="500"]')?.setAttribute('data-target', settings.stat_members);
    if (settings.stat_events) document.querySelector('[data-target="50"]')?.setAttribute('data-target', settings.stat_events);
    if (settings.stat_films) document.querySelector('[data-target="30"]')?.setAttribute('data-target', settings.stat_films);
    if (settings.stat_years) document.querySelector('[data-target="5"]')?.setAttribute('data-target', settings.stat_years);

    // Update structured data sameAs links from settings
    try {
      const ldEl = document.querySelector('script[type="application/ld+json"]');
      if (ldEl) {
        const ld = JSON.parse(ldEl.textContent);
        const sameAs = [];
        if (settings.instagram) sameAs.push(settings.instagram);
        if (settings.youtube) sameAs.push(settings.youtube);
        ld.sameAs = sameAs;
        if (settings.email) ld.email = settings.email;
        ldEl.textContent = JSON.stringify(ld);
      }
    } catch(e) {}

    // Member Spotlight
    if (settings.spotlight_name) {
      const sec = document.getElementById('spotlight-section');
      const div = document.getElementById('spotlight-divider');
      const wrap = document.getElementById('spotlight-wrap');
      sec.style.display = 'block';
      div.style.display = 'block';
      wrap.innerHTML = `
        <div>
          ${settings.spotlight_photo
            ? `<img class="spotlight-photo" src="${settings.spotlight_photo}" alt="${settings.spotlight_name}">`
            : `<div class="spotlight-photo-placeholder"><svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="8" r="4"/><path d="M4 20c0-4 3.6-7 8-7s8 3 8 7"/><\/svg><\/div>`}
        <\/div>
        <div>
          <div class="spotlight-label">Member Spotlight<\/div>
          <p class="spotlight-quote">${settings.spotlight_quote || ''}<\/p>
          <div class="spotlight-name">${settings.spotlight_name}<\/div>
          <div class="spotlight-role">${settings.spotlight_role || ''}<\/div>
        <\/div>`;
    }
  }
  document.getElementById('footer-year').textContent = new Date().getFullYear();

  // ── Achievements ──────────────────────────────────────────────────────────
  const ag = document.getElementById('achievements-grid');
  if (achievements && achievements.length) {
    ag.innerHTML = achievements.map(a=>{ const aJson=JSON.stringify(a).replace(/"/g,'&quot;'); return `
      <div class="achievement-card">
        <div class="achievement-icon">${a.image ? `<img src="${a.image}" alt="" style="width:56px;height:56px;object-fit:cover;border-radius:8px">` : (a.icon||`<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><polyline points="8 17 12 21 16 17"/><line x1="12" y1="6" x2="12" y2="21"/><path d="M20 4H4l2 10h12z"/><path d="M5 4V2h14v2"/></svg>`)}<\/div>
        <div class="achievement-title">${a.title}<\/div>
        <div class="achievement-year">${a.year||''}<\/div>
        <div class="achievement-desc">${a.description||''}<\/div>
      <\/div>`; }).join('');
  } else {
    ag.innerHTML = `<div class="empty-state" style="grid-column:1/-1"><p>No achievements yet.<\/p><\/div>`;
  }

  // ── Events ────────────────────────────────────────────────────────────────
  const homeEvents = document.getElementById('home-events');
  const upcoming = (events||[]).filter(e=>e.is_upcoming).slice(0,3);
  if (upcoming.length) {
    homeEvents.innerHTML = upcoming.map(e=>renderEventItem(e,true)).join('');
  } else {
    homeEvents.innerHTML = `<div class="empty-state"><p>No upcoming events. Check back soon.<\/p><\/div>`;
  }

  // ── Blog ──────────────────────────────────────────────────────────────────
  const hbg = document.getElementById('home-blog-grid');
  if (blogs && blogs.length) {
    window._allBlogs = blogs;
    const _hrs = getBlogReadState();
    const _hsorted = [...blogs].sort((a,b)=>{
      const av=!!_hrs[a.id], bv=!!_hrs[b.id];
      if(av!==bv) return av?1:-1; return 0;
    });
    hbg.innerHTML = _hsorted.slice(0,6).map(b=>{
      const isViewed = !!_hrs[b.id];
      const badge = isViewed ? `<span class="hc-read-badge"><svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/><\/svg> Viewed<\/span>` : `<span class="hc-read-badge">New<\/span>`;
      const imgHtml = b.cover_image
        ? `<div class="hc-blog-img-wrap">${badge}<img class="hc-blog-img" src="${b.cover_image}" alt="" loading="lazy"><\/div>`
        : `<div class="hc-blog-placeholder" style="position:relative">${badge}<\/div>`;
      const hcSpoilerPill = b.has_spoilers ? `<span class="spoiler-badge" style="margin-bottom:6px">⚠ Spoilers<\/span>` : '';
      return `<div class="hc-blog-card ${isViewed?'hc-viewed':'hc-unread'}" onclick="openBlog('${b.id}')">
        ${imgHtml}
        <div class="hc-blog-body">
          <div class="hc-blog-date">${new Date(b.created_at).toLocaleDateString('en-US',{month:'short',day:'numeric',year:'numeric'})}<\/div>
          ${hcSpoilerPill}
          <div class="hc-blog-title">${kfsCrawlLink('/blog/'+kfsSlug(b.title, b.id), b.title)}<\/div>
          <div class="hc-blog-excerpt">${b.excerpt||''}<\/div>
        <\/div>
      <\/div>`;
    }).join('');
  } else {
    hbg.innerHTML = `<div class="empty-state" style="grid-column:1/-1"><p>No posts yet.<\/p><\/div>`;
  }

  // ── Testimonials ──────────────────────────────────────────────────────────
  renderTestimonials(testimonials||[]);

  // ── Movies + Reviews ──────────────────────────────────────────────────────
  window._allMoviesCache = movies || [];
  window._movieRatings = {};
  if (Array.isArray(allReviews)) {
    const grouped = {};
    allReviews.forEach(r => {
      if (!grouped[r.movie_id]) grouped[r.movie_id] = [];
      grouped[r.movie_id].push(r.overall);
    });
    Object.keys(grouped).forEach(id => {
      const vals = grouped[id].filter(Boolean);
      window._movieRatings[id] = { avg: vals.reduce((a,b)=>a+b,0)/vals.length, count: vals.length };
    });
  }
  const hmg = document.getElementById('home-movies-grid');
  if (movies && movies.length) {
    _allHomeMovies = movies;
    hmg.innerHTML = movies.slice(0,8).map(m=>{
      const rt = window._movieRatings && window._movieRatings[m.id];
      const ratingHtml = rt
        ? `<div class="hc-film-rating"><svg width="10" height="10" viewBox="0 0 24 24" fill="#f59e0b"><polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/><\/svg>${rt.avg.toFixed(1)}<span class="hc-film-rating-count">(${rt.count})<\/span><\/div>`
        : '';
      const posterHtml = m.poster_image
        ? `<div class="hc-film-poster-wrap"><img class="hc-film-poster" src="${m.poster_image}" alt="" loading="lazy"><\/div>`
        : `<div class="hc-film-placeholder"><svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1" opacity=".3"><rect x="2" y="2" width="20" height="20" rx="2"><\/rect><path d="M7 2v20M17 2v20M2 12h20M2 7h5M17 7h5M2 17h5M17 17h5"><\/path><\/svg><\/div>`;
      return `<div class="hc-film-card" onclick="openMovie('${m.id}')">
        ${posterHtml}
        <div class="hc-film-info">
          <div class="hc-film-title">${kfsCrawlLink('/films/'+kfsSlug(m.title, m.id), m.title)}<\/div>
          <div class="hc-film-meta">${[m.release_year, (Array.isArray(m.genre)?m.genre:(m.genre?[m.genre]:[])).join(', ')].filter(Boolean).join(' · ')}<\/div>
          ${ratingHtml}
        <\/div>
      <\/div>`;
    }).join('');
  } else {
    hmg.innerHTML = `<div class="empty-state" style="grid-column:1/-1"><p>No films yet.<\/p><\/div>`;
  }

  // Counters animate after all data-target values are set
  animateCounters();
}

async function loadEvents() {
  const list = document.getElementById('events-timeline');
  if (list) list.innerHTML = '<div class="empty-state"><p>Loading events…</p></div>';
  const [events] = await Promise.all([
    apiFetch('/api/events'),
    loadCVCards(), // fetches into _cvData AND renders the flagship strip above
  ]);
  allEvents = events || [];
  renderTimeline();
}

// CV editions only store a `year`, not an exact date — so we place them at
// mid-year for sorting purposes among that year's regular events. Whether
// a CV edition is upcoming or past is an explicit admin-set field though
// (not guessed from the year), same as regular events.
function cvSortDate(year) { return `${year}-06-15`; }

// Unified timeline: upcoming events first (soonest first), then past events
// in reverse-chronological order — a single continuous scroll with a year
// divider whenever the year changes. Chitra Vichitra editions are merged in
// alongside regular events (they also still get their own flagship strip
// above, since CV is the flagship — this is just so they show up in the
// full chronological record too).
function renderTimeline() {
  const wrap = document.getElementById('events-timeline');
  if (!wrap) return;

  const cvItems = (_cvData || []).map(cv => ({
    _type: 'cv',
    id: cv.id,
    year: cv.year,
    title: `Chitra Vichitra ${cv.year}`,
    description: cv.recap
      ? cv.recap
      : `Our annual film festival — ${cv.movie_count || 0} film${(cv.movie_count||0)!==1?'s':''} screened.`,
    cover_image: cv.cover_image,
    event_date: cv.event_date || cvSortDate(cv.year),
    is_upcoming: !!cv.is_upcoming,
  }));
  const combined = [...allEvents, ...cvItems];

  if (!combined.length) {
    wrap.innerHTML = `<div class="empty-state"><p>No events yet.<\/p><\/div>`;
    return;
  }
  const upcoming = combined.filter(e=>e.is_upcoming)
    .sort((a,b)=> new Date(a.event_date) - new Date(b.event_date));
  const past = combined.filter(e=>!e.is_upcoming)
    .sort((a,b)=> new Date(b.event_date) - new Date(a.event_date));
  const ordered = [...upcoming, ...past];

  let html = '';
  let lastYear = null;
  ordered.forEach(e => {
    const y = e.event_date ? new Date(e.event_date+'T00:00:00+05:30').getFullYear() : null;
    if (y && y !== lastYear) {
      html += `<div class="et-year-divider">${y}<\/div>`;
      lastYear = y;
    }
    html += e._type === 'cv' ? renderTimelineCVNode(e) : renderTimelineNode(e);
  });
  wrap.innerHTML = html;
}

function renderTimelineCVNode(cv) {
  const pill = cv.is_upcoming
    ? `<span class="et-pill et-pill-upcoming">Upcoming<\/span>`
    : `<span class="et-pill et-pill-past">Past<\/span>`;
  let dateStr = '';
  if (cv.event_date) {
    const d = new Date(cv.event_date + 'T00:00:00+05:30');
    dateStr = d.toLocaleDateString('en-US',{month:'short',day:'numeric',year:'numeric'});
  }
  const coverHtml = cv.cover_image
    ? `<div class="et-cover"><img src="${cv.cover_image}" alt="${cv.title}" loading="lazy"><\/div>`
    : '';
  return `<div class="et-item ${cv.is_upcoming?'et-upcoming':'et-past'} et-clickable" data-cv-id="${cv.id}"
      onclick="openCVDetail('${cv.id}','${cv.year}')">
    <div class="et-dot"><\/div>
    <div class="et-card">
      <div class="et-card-body">
        <div class="et-badges">${pill}<span class="et-pill et-pill-cd">🎬 Chitra Vichitra<\/span>${dateStr?`<span class="et-date">${dateStr}<\/span>`:''}<\/div>
        <div class="et-title">${cv.title}<\/div>
        <div class="et-desc">${cv.description}<\/div>
        <div class="et-recap-hint">View festival & photos →<\/div>
      <\/div>
      ${coverHtml}
    <\/div>
  <\/div>`;
}

function renderTimelineNode(e) {
  if (!window._eventRegistry) window._eventRegistry = {};
  window._eventRegistry[e.id] = e;

  const d = e.event_date ? new Date(e.event_date + 'T00:00:00+05:30') : null;
  const dateStr = d ? d.toLocaleDateString('en-US',{month:'short',day:'numeric',year:'numeric'}) : '';
  const clickable = !e.is_upcoming;

  const pill = e.is_upcoming
    ? `<span class="et-pill et-pill-upcoming">Upcoming<\/span>`
    : `<span class="et-pill et-pill-past">Past<\/span>`;

  let countdownPill = '';
  if (e.is_upcoming && d) {
    const diff = d.getTime() - Date.now();
    if (diff > 0) {
      const days = Math.floor(diff/(1000*60*60*24));
      countdownPill = `<span class="et-pill et-pill-cd">⏱ ${days>0?days+'d left':'today'}<\/span>`;
    }
  }

  const coverHtml = e.cover_image
    ? `<div class="et-cover"><img src="${e.cover_image}" alt="${(e.title||'').replace(/"/g,'&quot;')}" loading="lazy"><\/div>`
    : '';

  const actionRow = e.is_upcoming
    ? `<div class="et-action-row">
        <button class="event-register-btn" onclick="event.stopPropagation();openEventFormById('${e.id}')">Register →<\/button>
        <button class="event-edit-reg-btn" title="Edit Registration" onclick="event.stopPropagation();openEditRegModal('${e.id}','${(e.title||'').replace(/'/g,"\\'")}')"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M17 3a2.85 2.83 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5Z"/><path d="M15 5l4 4"/><\/svg><\/button>
        <button class="event-share-btn" onclick="event.stopPropagation();shareEventById('${e.id}')">Share<\/button>
      <\/div>`
    : `<div class="et-action-row">
        <button class="event-share-btn" onclick="event.stopPropagation();shareEventById('${e.id}')">Share<\/button>
      <\/div>`;

  const recapHint = clickable
    ? `<div class="et-recap-hint">${e.recap ? 'Read recap & see photos' : 'View memories'} →<\/div>`
    : '';

  return `<div class="et-item ${e.is_upcoming?'et-upcoming':'et-past'}${clickable?' et-clickable':''}" data-event-id="${e.id}"
      ${clickable ? `onclick="openEventDetail('${e.id}')"` : ''}>
    <div class="et-dot"><\/div>
    <div class="et-card">
      <div class="et-card-body">
        <div class="et-badges">${pill}${countdownPill}<span class="et-date">${dateStr}<\/span><\/div>
        <div class="et-title">${kfsCrawlLink('/events/'+kfsSlug(e.title, e.id), e.title||'')}<\/div>
        <div class="et-desc">${e.description||''}<\/div>
        <div class="et-meta-row">${e.location?`<span>📍 ${e.location}<\/span>`:''}${e.event_time?`<span>🕐 ${e.event_time}<\/span>`:''}<\/div>
        ${actionRow}
        ${recapHint}
      <\/div>
      ${coverHtml}
    <\/div>
  <\/div>`;
}

// Opens the shared detail view for a PAST regular event (recap + gallery,
// no film grid — that's the CV-only branch of openCVDetail below).
async function openEventDetail(id) {
  const e = (window._eventRegistry && window._eventRegistry[id]) || allEvents.find(x=>x.id===id);
  if (!e) return;
  const mainView = document.getElementById('events-main-view');
  const detailView = document.getElementById('cv-detail-view');
  mainView.style.display = 'none';
  detailView.style.display = 'block';
  document.getElementById('ed-detail-label').textContent = 'Past Event';
  document.getElementById('cv-detail-year-title').textContent = e.title || '';
  document.getElementById('cv-movies-grid').style.display = 'none';
  document.getElementById('cv-movies-grid').innerHTML = '';

  const recapWrap = document.getElementById('ed-recap-wrap');
  const recapText = document.getElementById('ed-recap-text');
  if (e.recap) {
    recapText.textContent = e.recap;
    recapWrap.style.display = 'block';
  } else {
    recapWrap.style.display = 'none';
  }

  await loadEntityGallery('event', id);
}

function renderEventItem(e, full=false) {
  // Parse date as IST (UTC+5:30)
  const d = e.event_date ? new Date(e.event_date + 'T00:00:00+05:30') : null;
  const day = d ? d.getDate() : '--';
  const month = d ? d.toLocaleString('default',{month:'short'}).toUpperCase() : '';
  // Format time with AM/PM
  const fmtTime = (t) => {
    if (!t) return '';
    const m = t.trim().match(/^(\d{1,2}):(\d{2})(?::(\d{2}))?(\s*[AP]M)?$/i);
    if (!m) return t;
    let h = parseInt(m[1]), mn = m[2], ap = m[4] ? m[4].trim().toUpperCase() : null;
    if (!ap) { ap = h < 12 ? 'AM' : 'PM'; if (h === 0) h = 12; else if (h > 12) h -= 12; }
    return h + ':' + mn + ' ' + ap;
  };
  // Countdown — count down to exact event time (IST)
  let countdownHtml = '';
  if (e.is_upcoming && d) {
    let eventMs = d.getTime();
    if (e.event_time) {
      const tm = e.event_time.trim().match(/^(\d{1,2}):(\d{2})(?::(\d{2}))?(\s*[AP]M)?$/i);
      if (tm) {
        let h = parseInt(tm[1]), mn = parseInt(tm[2]), ap = tm[4] ? tm[4].trim().toUpperCase() : null;
        if (ap === 'PM' && h !== 12) h += 12;
        else if (ap === 'AM' && h === 12) h = 0;
        const pad = n => String(n).padStart(2,'0');
        eventMs = new Date(e.event_date + `T${pad(h)}:${pad(mn)}:00+05:30`).getTime();
      }
    }
    const diff = eventMs - Date.now();
    if (diff > 0) {
      const days = Math.floor(diff / (1000*60*60*24));
      const hrs  = Math.floor((diff % (1000*60*60*24)) / (1000*60*60));
      const mins = Math.floor((diff % (1000*60*60)) / (1000*60));
      const label = days > 0 ? `${days}d ${hrs}h left` : hrs > 0 ? `${hrs}h ${mins}m left` : `${mins}m left`;
      countdownHtml = `<div class="event-countdown"><svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>${label}<\/div>`;
    }
  }
  // Store event in registry so onclick handlers don't break on apostrophes/special chars
  if (!window._eventRegistry) window._eventRegistry = {};
  window._eventRegistry[e.id] = e;
  // Share
  const shareHtml = `<button class="event-share-btn" onclick="event.stopPropagation();shareEventById('${e.id}')"><svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><circle cx="18" cy="5" r="3"/><circle cx="6" cy="12" r="3"/><circle cx="18" cy="19" r="3"/><line x1="8.59" y1="13.51" x2="15.42" y2="17.49"/><line x1="15.41" y1="6.51" x2="8.59" y2="10.49"/><\/svg>Share<\/button>`;
  // Image column — always show if cover_image exists
  const imgCol = e.cover_image
    ? `<div class="event-cover-col"><img src="${e.cover_image}" alt="${e.title}"><\/div>`
    : `<div class="event-cover-col" style="display:none"><\/div>`;
  return `<div class="event-item${e.cover_image ? '' : ' event-item-no-img'}" data-event-id="${e.id}">
    <div class="event-date-block">
      <span class="event-day">${day}<\/span>
      <span class="event-month">${month}<\/span>
    <\/div>
    <div class="event-info">
      <span class="tag ${e.is_upcoming?'upcoming':''}">${e.is_upcoming?'Upcoming':'Past'}<\/span>
      <h3>${e.title}<\/h3>
      <p>${e.description||''}<\/p>
      ${countdownHtml}
    <\/div>
    ${imgCol}
    <div class="event-action-row">
      ${e.is_upcoming ? `<button class="event-register-btn" onclick="openEventFormById('${e.id}')">Register →<\/button>` : ''}
      ${e.is_upcoming ? `<button class="event-edit-reg-btn" title="Edit Registration" aria-label="Edit Registration" onclick="openEditRegModal('${e.id}','${(e.title||'').replace(/'/g,"\\'")}')"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M17 3a2.85 2.83 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5Z"/><path d="M15 5l4 4"/><\/svg><\/button>` : ''}
      ${shareHtml}
    <\/div>
    <div class="event-location">${e.location||''}<br><span class="event-time-display">${fmtTime(e.event_time||'')}<\/span><\/div>
  <\/div>`;
}

async function loadBlog() {
  const wrap = document.getElementById('blog-sections-wrap');
  if (wrap) wrap.innerHTML = '<div style="padding:60px 80px"><div class="empty-state"><p>Loading posts…</p></div></div>';
  const blogs = await apiFetch('/api/blogs');
  const filterWrap = document.getElementById('blog-filter-wrap');
  if (!blogs || !blogs.length) {
    if (filterWrap) filterWrap.style.display = 'none';
    wrap.innerHTML = `<div style="padding:60px 80px"><div class="empty-state"><p>No posts yet.<\/p><\/div><\/div>`;
    return;
  }
  window._allBlogs = blogs;

  // Collect unique section types
  const sectionTypes = [];
  blogs.forEach(b => {
    let secs = [];
    try { secs = b.sections ? JSON.parse(b.sections) : []; } catch(e){}
    secs.forEach(s => {
      if (s && s.id && s.label && !sectionTypes.find(t=>t.id===s.id))
        sectionTypes.push({id:s.id, label:s.label});
    });
  });
  window._blogSectionTypes = sectionTypes;

  // Show/hide filter button
  if (sectionTypes.length && filterWrap) {
    filterWrap.style.display = 'inline-block';
    _buildBlogFilterDropdown(sectionTypes);
    // Reset to "All" state
    const btn = document.getElementById('blog-filter-btn');
    if (btn) {
      const textNode = Array.from(btn.childNodes).find(n=>n.nodeType===3 && n.textContent.trim());
      if (textNode) textNode.textContent = ' Filter ';
    }
    const badge = document.getElementById('blog-filter-badge');
    if (badge) badge.style.display = 'none';
  } else if (filterWrap) {
    filterWrap.style.display = 'none';
  }

  _renderBlogSections(blogs, sectionTypes, null);
}

function _buildBlogFilterDropdown(sectionTypes) {
  const dd = document.getElementById('blog-filter-dropdown');
  if (!dd) return;
  const allItem = `<button class="blog-filter-item active" id="bfi-all" onclick="applyBlogFilter(null,this)">
    <span class="blog-filter-item-dot"></span>All Posts
  <\/button>`;
  const secItems = sectionTypes.map(st =>
    `<button class="blog-filter-item" id="bfi-${st.id}" onclick="applyBlogFilter('${st.id}',this)">
      <span class="blog-filter-item-dot"></span>${st.label}
    <\/button>`
  ).join('');
  dd.innerHTML = allItem + (sectionTypes.length ? '<div class="blog-filter-divider-line"><\/div>' + secItems : '');
}

function toggleBlogFilter(btn) {
  const dd = document.getElementById('blog-filter-dropdown');
  const isOpen = dd.classList.contains('open');
  dd.classList.toggle('open', !isOpen);
  btn.classList.toggle('open', !isOpen);
  if (!isOpen) {
    const close = e => {
      if (!btn.closest('.blog-filter-wrap').contains(e.target)) {
        dd.classList.remove('open'); btn.classList.remove('open');
        document.removeEventListener('click', close);
      }
    };
    setTimeout(() => document.addEventListener('click', close), 0);
  }
}

function applyBlogFilter(sectionId, btn) {
  document.querySelectorAll('.blog-filter-item').forEach(b=>b.classList.remove('active'));
  if (btn) btn.classList.add('active');
  document.getElementById('blog-filter-dropdown').classList.remove('open');
  document.getElementById('blog-filter-btn')?.classList.remove('open');
  // Update button label text
  const filterBtn = document.getElementById('blog-filter-btn');
  if (filterBtn) {
    const st = (window._blogSectionTypes||[]).find(s=>s.id===sectionId);
    const textNode = Array.from(filterBtn.childNodes).find(n=>n.nodeType===3 && n.textContent.trim());
    if (textNode) textNode.textContent = st ? ` ${st.label} ` : ' Filter ';
  }
  _renderBlogSections(window._allBlogs || [], window._blogSectionTypes || [], sectionId);
}

function _renderBlogSections(blogs, sectionTypes, activeSection) {
  const wrap = document.getElementById('blog-sections-wrap');
  const _rs = getBlogReadState();
  const sorted = [...blogs].sort((a,b) => { const av=!!_rs[a.id],bv=!!_rs[b.id]; return av===bv?0:av?1:-1; });

  let html = '';
  if (!activeSection) {
    html += `<div class="blog-page-section" id="blog-all">
      <div class="blog-grid">${sorted.map(b=>renderBlogCard(b)).join('')}<\/div>
    <\/div>`;
    sectionTypes.forEach(st => {
      const tagged = sorted.filter(b => {
        let secs=[]; try{secs=b.sections?JSON.parse(b.sections):[]}catch(e){}
        return secs.some(s=>s.id===st.id);
      });
      if (!tagged.length) return;
      html += `<div class="blog-page-divider"><\/div>
      <div class="blog-page-section" id="blog-sec-${st.id}">
        <div class="blog-page-section-header">
          <p class="blog-page-section-label">Category<\/p>
          <h3 class="blog-page-section-title">${st.label}<\/h3>
        <\/div>
        <div class="blog-grid">${tagged.map(b=>renderBlogCard(b)).join('')}<\/div>
      <\/div>`;
    });
  } else {
    const st = sectionTypes.find(s=>s.id===activeSection);
    const tagged = sorted.filter(b => {
      let secs=[]; try{secs=b.sections?JSON.parse(b.sections):[]}catch(e){}
      return secs.some(s=>s.id===activeSection);
    });
    html += `<div class="blog-page-section" id="blog-sec-${activeSection}">
      <div class="blog-page-section-header">
        <p class="blog-page-section-label">Category<\/p>
        <h3 class="blog-page-section-title">${st ? st.label : activeSection}<\/h3>
      <\/div>
      ${tagged.length
        ? `<div class="blog-grid">${tagged.map(b=>renderBlogCard(b)).join('')}<\/div>`
        : `<div class="empty-state"><p>No posts in this category yet.<\/p><\/div>`}
    <\/div>`;
  }
  wrap.innerHTML = html;
}

function getBlogReadState() {
  try { return JSON.parse(localStorage.getItem('kfs_read_blogs') || '{}'); } catch { return {}; }
}
function markBlogRead(id) {
  const state = getBlogReadState();
  state[id] = Date.now();
  localStorage.setItem('kfs_read_blogs', JSON.stringify(state));
}
function getBlogHistory() {
  const state = getBlogReadState();
  return Object.entries(state).map(([id,ts])=>({id,ts})).sort((a,b)=>b.ts-a.ts);
}

function renderBlogCard(b) {
  const readState = getBlogReadState();
  const isViewed = !!readState[b.id];
  const cls = isViewed ? 'viewed' : 'unread';
  const badge = isViewed ? 'Viewed' : 'Unread';
  // Parse section tags to show as pills on card
  let secs = [];
  try { secs = b.sections ? JSON.parse(b.sections) : []; } catch(e){}
  const tagPills = secs.length
    ? `<div style="display:flex;flex-wrap:wrap;gap:4px;margin-bottom:8px">${secs.map(s=>`<span style="font-size:9px;font-weight:700;letter-spacing:.12em;text-transform:uppercase;padding:3px 9px;border-radius:20px;border:1px solid var(--border);color:var(--grey)">${s.label}<\/span>`).join('')}<\/div>`
    : '';
  const spoilerPill = b.has_spoilers
    ? `<div style="margin-bottom:8px"><span class="spoiler-badge">⚠ Spoilers<\/span><\/div>`
    : '';
  return `<div class="blog-card ${cls}" onclick="openBlog('${b.id}')" data-blog-id="${b.id}">
    <div class="blog-card-img-wrap">
      <span class="blog-read-badge">${badge}<\/span>
      ${b.cover_image
        ? `<img class="blog-card-img" src="${b.cover_image}" alt="${b.title}">`
        : `<div class="blog-card-img-placeholder"><svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="2" width="20" height="20" rx="2.18"/><line x1="7" y1="2" x2="7" y2="22"/><line x1="17" y1="2" x2="17" y2="22"/><line x1="2" y1="12" x2="22" y2="12"/><line x1="2" y1="7" x2="7" y2="7"/><line x1="2" y1="17" x2="7" y2="17"/><line x1="17" y1="17" x2="22" y2="17"/><line x1="17" y1="7" x2="22" y2="7"/><\/svg><\/div>`}
    <\/div>
    <div class="blog-card-body">
      <p class="blog-card-date">${b.created_at ? new Date(b.created_at).toLocaleDateString('en-GB',{day:'numeric',month:'long',year:'numeric'}) : ''}<\/p>
      ${spoilerPill}
      ${tagPills}
      <h3 class="blog-card-title">${kfsCrawlLink('/blog/'+kfsSlug(b.title, b.id), b.title)}<\/h3>
      ${b.author ? `<p class="blog-card-author" style="font-size:11px;color:var(--grey);margin:4px 0 6px;letter-spacing:.04em">${b.author.split(';;').map(a=>{const p=a.indexOf('||');return p!==-1?a.slice(0,p).trim():a.trim();}).join(', ')}<\/p>` : ''}
      <p class="blog-card-excerpt">${b.excerpt||''}<\/p>
    <\/div>
  <\/div>`;
}

async function openBlog(id) {
  const blog = await apiFetch('/api/blogs/'+id);
  if (!blog) return;
  // Spoiler gate — ask before rendering anything, so nothing about the post
  // (page switch, URL, meta tags, read-state) changes until the reader opts in.
  if (blog.has_spoilers && !sessionStorage.getItem('kfs_spoiler_ok_'+id)) {
    openSpoilerGate(blog, id);
    return;
  }
  renderBlogDetail(blog, id);
}

function openSpoilerGate(blog, id) {
  const modal = document.getElementById('spoiler-modal');
  document.getElementById('spoiler-modal-title').textContent = 'This post contains spoilers';
  document.getElementById('spoiler-modal-subtitle').textContent =
    blog.title ? `"${blog.title}" has been flagged as spoiler-heavy. Read on only if you're caught up.`
                : `This post has been flagged as spoiler-heavy. Read on only if you're caught up.`;
  modal.classList.add('open');
  document.body.style.overflow = 'hidden';

  const proceedBtn = document.getElementById('spoiler-proceed-btn');
  const backBtn = document.getElementById('spoiler-goback-btn');

  const closeGate = () => {
    modal.classList.remove('open');
    document.body.style.overflow = '';
    proceedBtn.onclick = null;
    backBtn.onclick = null;
  };

  proceedBtn.onclick = () => {
    sessionStorage.setItem('kfs_spoiler_ok_'+id, '1');
    closeGate();
    renderBlogDetail(blog, id);
  };
  backBtn.onclick = () => { closeGate(); };
}

async function renderBlogDetail(blog, id) {
  // Ensure members are loaded for author linking
  if (!allMembers || !allMembers.length) {
    const mdata = await apiFetch('/api/members');
    if (mdata) allMembers = mdata;
  }
  // Mark as viewed and update card live
  markBlogRead(id);
  // Update all blog page cards (post may appear in All + section block)
  document.querySelectorAll('[data-blog-id="'+id+'"]').forEach(card => {
    card.classList.remove('unread'); card.classList.add('viewed');
    const badge = card.querySelector('.blog-read-badge');
    if (badge) badge.textContent = 'Viewed';
  });
  // Update home carousel card
  const hcCard = document.querySelector('.hc-blog-card[onclick*="\''+id+'\'"]');
  if (hcCard) {
    hcCard.classList.remove('hc-unread'); hcCard.classList.add('hc-viewed');
    const hcBadge = hcCard.querySelector('.hc-read-badge');
    if (hcBadge) hcBadge.innerHTML = '<svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg> Viewed';
  }
  document.querySelectorAll('.page').forEach(p=>p.classList.remove('active'));
  document.getElementById('blog-detail').classList.add('active');
  const img = document.getElementById('blog-detail-img');
  if (blog.cover_image) { img.src=blog.cover_image; img.style.display='block'; }
  else img.style.display='none';
  document.getElementById('blog-detail-date').textContent = blog.created_at
    ? new Date(blog.created_at).toLocaleDateString('en-GB',{day:'numeric',month:'long',year:'numeric'}) : '';
  document.getElementById('blog-detail-title').textContent = blog.title;
  // Author(s) — supports multiple authors separated by ;;
  const authorEl = document.getElementById('blog-detail-author');
  if (blog.author) {
    const _authorParts = blog.author.split(';;').map(s => s.trim()).filter(Boolean);
    window._blogAuthorMembers = [];
    const _resolvedSpans = _authorParts.map((_authorRaw, _idx) => {
      const _pipeIdx = _authorRaw.indexOf('||');
      let _displayName = _authorRaw;
      let _linkedMember = null;
      if (_pipeIdx !== -1) {
        _displayName = _authorRaw.slice(0, _pipeIdx).trim();
        const _memberId = _authorRaw.slice(_pipeIdx + 2).trim();
        _linkedMember = allMembers && allMembers.find(m => String(m.id) === _memberId);
      }
      if (!_linkedMember) {
        _linkedMember = allMembers && allMembers.find(
          m => m.name && m.name.trim().toLowerCase() === _displayName.toLowerCase()
        );
      }
      window._blogAuthorMembers[_idx] = _linkedMember || null;
      if (_linkedMember) {
        window._blogAuthorMember = _linkedMember; // legacy single-author compat
        return `<span class="blog-author-link" style="cursor:pointer;border-bottom:1px solid rgba(245,245,245,.3);padding-bottom:1px" onclick="openMemberProfile(window._blogAuthorMembers[${_idx}])">${_displayName}</span>`;
      }
      return `<span>${_displayName}</span>`;
    });
    const _joined = _resolvedSpans.length > 1
      ? _resolvedSpans.slice(0,-1).join(', ') + ' &amp; ' + _resolvedSpans[_resolvedSpans.length-1]
      : _resolvedSpans[0];
    authorEl.innerHTML = `By ${_joined}`;
    authorEl.style.display = 'block';
  } else {
    authorEl.style.display = 'none';
  }
  // Render content: clean up contenteditable editor artifacts into proper paragraphs
  // while PRESERVING inline formatting (links, bold, italic, etc.) — the previous
  // version of this flattened everything to plain text via textContent, which
  // silently deleted every <a href> in blog posts.
  let content = blog.content || '';
  const tmp = document.createElement('div');
  tmp.innerHTML = content;
  // Normalize <br> to a simple space; it doesn't start a new paragraph on its own.
  tmp.querySelectorAll('br').forEach(el => el.replaceWith(' '));
  const plainOf = (html) => { const d = document.createElement('div'); d.innerHTML = html; return (d.textContent || d.innerText || '').trim(); };
  // Step 1: gather top-level block elements as paragraph candidates, keeping
  // their inner HTML (so <a>, <strong>, <em>, etc. survive) instead of flattening to text.
  const blockTags = ['P','DIV','H1','H2','H3','H4','H5','H6','LI','BLOCKQUOTE'];
  const topBlocks = Array.from(tmp.children).filter(el => blockTags.includes(el.tagName));
  const rawBlocks = (topBlocks.length ? topBlocks.map(el => el.innerHTML.trim()) : [tmp.innerHTML.trim()])
    .filter(html => plainOf(html).length > 0);
  // Step 2: rejoin fragments that don't end a sentence (no . ! ? at end) with the
  // next fragment — judged on the plain-text version, but the HTML (with links
  // and formatting intact) is what actually gets kept.
  const paragraphs = [];
  let current = '';
  for (const block of rawBlocks) {
    current = current ? current + ' ' + block : block;
    if (/[.!?'"\u2019\u201d]\s*$/.test(plainOf(current))) {
      paragraphs.push(current);
      current = '';
    }
  }
  if (current) paragraphs.push(current); // flush remainder
  content = paragraphs.map(p => `<p>${p}</p>`).join('');
  document.getElementById('blog-detail-body').innerHTML = (typeof DOMPurify !== 'undefined')
    ? DOMPurify.sanitize(content, { ADD_ATTR: ['target', 'rel'] })
    : content;
  // Make sure any links inside the post open safely in a new tab.
  document.querySelectorAll('#blog-detail-body a[href]').forEach(a => {
    a.setAttribute('target', '_blank');
    a.setAttribute('rel', 'noopener noreferrer');
  });
  // Show section tags as pills below the title (tags only, no content switching)
  const navWrap = document.getElementById('blog-section-nav-wrap');
  let parsedSections = [];
  try { parsedSections = blog.sections ? JSON.parse(blog.sections) : []; } catch(e){}
  if (parsedSections && parsedSections.length) {
    const sanitize = (s) => (typeof DOMPurify !== 'undefined') ? DOMPurify.sanitize(s, { ALLOWED_TAGS: [] }) : s.replace(/[<>"'&]/g, '');
    navWrap.innerHTML = `<div style="display:flex;flex-wrap:wrap;gap:6px;margin-bottom:28px">`
      + parsedSections.map(s=>`<span style="font-size:10px;font-weight:700;letter-spacing:.12em;text-transform:uppercase;
          padding:4px 12px;border-radius:20px;border:1px solid var(--border);color:var(--grey)">${sanitize(s.label)}</span>`).join('')
      + `</div>`;
  } else {
    navWrap.innerHTML = '';
  }
  // Inject Recently Viewed below content
  renderRecentlyViewed(id);
  renderRelatedPosts(id);
  window.scrollTo({top:0,behavior:'instant'});
  // Use slug URL — no UUID exposed
  const slug = (blog.title ? blog.title.toLowerCase().replace(/[^a-z0-9]+/g,'-').replace(/^-|-$/g,'') : '') + '-' + id;
  history.pushState({page:'blog-detail', id}, '', '/blog/'+slug);
  window._currentBlogId = id;
  window._currentBlogExcerpt = blog.excerpt || '';
  window._currentBlogCover = blog.cover_image || '';
  const blogDesc = blog.excerpt
    ? blog.excerpt.slice(0, 155)
    : (blog.content ? blog.content.replace(/<[^>]+>/g,'').slice(0,155) : `Read "${blog.title}" on KFS — KIIT Film Society.`);
  updateMetaTags({
    title: blog.title,
    description: blogDesc,
    image: `/og/blog/${id}`,
    url: '/blog/' + slug,
  });

  // BlogPosting schema — helps Google show rich results (author, date, image)
  injectPageSchema({
    "@context": "https://schema.org",
    "@type": "BlogPosting",
    "headline": blog.title,
    "description": blogDesc,
    "image": `https://kiitfilmsociety.in/og/blog/${id}`,
    "url": `https://kiitfilmsociety.in/blog/${slug}`,
    "datePublished": blog.created_at || undefined,
    "dateModified": blog.updated_at || blog.created_at || undefined,
    "author": {
      "@type": "Organization",
      "name": "KFS — KIIT Film Society",
      "url": "https://kiitfilmsociety.in"
    },
    "publisher": {
      "@type": "Organization",
      "name": "KFS — KIIT Film Society",
      "logo": {
        "@type": "ImageObject",
        "url": "https://kiitfilmsociety.in/images/kfs-logo.png"
      }
    },
    "mainEntityOfPage": {
      "@type": "WebPage",
      "@id": `https://kiitfilmsociety.in/blog/${slug}`
    }
  });
  hideScrollProgress();
  setTimeout(updateScrollProgress, 100);
}

function switchBlogSection(btn, sectionId) {
  const navWrap = document.getElementById('blog-section-nav-wrap');
  navWrap.querySelectorAll('.blog-section-btn').forEach(b=>b.classList.remove('active'));
  navWrap.querySelectorAll('.blog-content-section').forEach(s=>s.classList.remove('active'));
  btn.classList.add('active');
  const sec = document.getElementById(sectionId);
  if (sec) sec.classList.add('active');
}

// "More from KFS" — internal links to other posts + key sections. Unlike Recently Viewed
// (which needs browsing history), this shows for every visitor, including people who
// land straight from Google, so each post links onward to others.
async function renderRelatedPosts(currentId) {
  const old = document.getElementById('related-posts-section');
  if (old) old.remove();
  let all = window._allBlogs;
  if (!all || !all.length) {
    try { all = await apiFetch('/api/blogs'); } catch (e) { all = []; }
    if (all && all.length) window._allBlogs = all;
  }
  if (window._currentBlogId !== currentId) return; // reader already moved on
  const esc = (t) => String(t == null ? '' : t).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const items = (all || [])
    .filter(b => String(b.id) !== String(currentId) && b.title)
    .sort((x, y) => new Date(y.created_at || 0) - new Date(x.created_at || 0))
    .slice(0, 4);
  if (!items.length) return;
  const section = document.createElement('div');
  section.id = 'related-posts-section';
  section.className = 'recently-viewed';
  section.innerHTML = '<div class="recently-viewed-label">More from the KFS Blog</div>'
    + '<div class="recently-viewed-list">'
    + items.map(b => `
      <div class="rv-item" onclick="openBlog('${esc(b.id)}')">
        <div class="rv-item-info">
          <div class="rv-item-title">${kfsCrawlLink('/blog/' + kfsSlug(b.title, b.id), esc(b.title))}</div>
          <div class="rv-item-date">${b.created_at ? new Date(b.created_at).toLocaleDateString('en-GB',{day:'numeric',month:'short',year:'numeric'}) : ''}</div>
        </div>
      </div>`).join('')
    + '</div>'
    + '<div style="margin-top:18px;font-size:12px;color:var(--grey);display:flex;flex-wrap:wrap;gap:6px 18px">'
    + '<a href="/blog" style="color:inherit">All posts</a>'
    + '<a href="/movies" style="color:inherit">KFS Films</a>'
    + '<a href="/events" style="color:inherit">Events &amp; Screenings</a>'
    + '<a href="/aboutus" style="color:inherit">About KFS</a>'
    + '</div>';
  document.getElementById('blog-detail-body').after(section);
}

function renderRecentlyViewed(currentId) {
  // Remove any existing section
  const existing = document.getElementById('recently-viewed-section');
  if (existing) existing.remove();
  const history = getBlogHistory().filter(h => String(h.id) !== String(currentId)).slice(0, 5);
  if (!history.length) return;
  const allBlogs = window._allBlogs || [];
  const items = history.map(h => allBlogs.find(b => String(b.id) === String(h.id))).filter(Boolean);
  if (!items.length) return;
  const section = document.createElement('div');
  section.id = 'recently-viewed-section';
  section.className = 'recently-viewed';
  section.innerHTML = '<div class="recently-viewed-label">Recently Viewed<\/div>'
    + '<div class="recently-viewed-list">'
    + items.map(b => `
      <div class="rv-item" onclick="openBlog('${b.id}')">
        <div class="rv-thumb-wrap">
          ${b.cover_image
            ? `<img src="${b.cover_image}" alt="${b.title}">`
            : `<div class="rv-thumb-placeholder"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="2" width="20" height="20" rx="2.18"/><line x1="7" y1="2" x2="7" y2="22"/><line x1="17" y1="2" x2="17" y2="22"/><line x1="2" y1="12" x2="22" y2="12"/><line x1="2" y1="7" x2="7" y2="7"/><line x1="2" y1="17" x2="7" y2="17"/><line x1="17" y1="17" x2="22" y2="17"/><line x1="17" y1="7" x2="22" y2="7"/><\/svg><\/div>`}
        <\/div>
        <div class="rv-item-info">
          <div class="rv-item-title">${kfsCrawlLink('/blog/'+kfsSlug(b.title, b.id), b.title)}<\/div>
          <div class="rv-item-date">${b.created_at ? new Date(b.created_at).toLocaleDateString('en-GB',{day:'numeric',month:'short',year:'numeric'}) : ''}<\/div>
        <\/div>
      <\/div>`).join('')
    + '<\/div>';
  document.getElementById('blog-detail-body').after(section);
}

let allMembers = [];

async function loadMembers() {
  const container = document.getElementById('members-content');
  container.innerHTML = '<div class="loading">Loading members...<\/div>';
  const data = await apiFetch('/api/members');
  allMembers = data || [];
  // reset tabs
  document.querySelectorAll('#page-members .events-tab').forEach((t,i)=>{
    t.classList.toggle('active', i===0);
  });
  renderMemberSections('current');
}

function filterMembers(type, tabEl) {
  document.querySelectorAll('#page-members .events-tab').forEach(t=>t.classList.remove('active'));
  if (tabEl) tabEl.classList.add('active');
  renderMemberSections(type);
}

function renderMemberSections(type) {
  const container = document.getElementById('members-content');

  if (type === 'hof') {
    renderHallOfFameSection();
    return;
  }

  const members = allMembers.filter(m => type === 'past' ? m.is_past === true : m.is_past !== true);

  if (!members.length) {
    container.innerHTML = `<div class="empty-state"><p>No ${type === 'past' ? 'alumni' : 'current members'} yet.<\/p><\/div>`;
    return;
  }

  const roleOrder = ['President','Vice President','Lead','Core Member','Member'];
  const sections = {};
  roleOrder.forEach(r => sections[r] = []);
  members.forEach(m => {
    const key = roleOrder.includes(m.role) ? m.role : 'Member';
    sections[key].push(m);
  });

  // Photo groups: square cards with image
  const photoGroups = [
    { label: 'President',       roles: ['President'] },
    { label: 'Vice Presidents', roles: ['Vice President'] },
    { label: 'Core & Leads',    roles: ['Lead', 'Core Member'] },
  ];
  // Members: split by whether they have a photo
  const membersWithPhoto = (sections['Member']||[]).filter(m=>m.photo);
  const membersNoPhoto   = (sections['Member']||[]).filter(m=>!m.photo);
  if (membersWithPhoto.length) sections['MemberPhoto'] = membersWithPhoto;
  if (membersNoPhoto.length)   sections['MemberPlain'] = membersNoPhoto;
  if (membersWithPhoto.length) photoGroups.push({ label: 'Members', roles: ['MemberPhoto'] });
  const plainGroups = membersNoPhoto.length ? [{ label: 'General Members', roles: ['MemberPlain'] }] : [];

  function photoCard(m) {
    const subtitle = m.domain ? m.domain : (m.role === 'Member' ? '' : (m.role||''));
    const idx = _memberIdx(m);
    return `<div class="member-card-photo${m.hall_of_fame ? ' member-card-hof' : ''}" data-member-idx="${idx}" style="cursor:pointer">
      ${m.photo
        ? `<img class="member-photo-sq" src="${m.photo}" alt="${m.name}">`
        : `<div class="member-photo-sq-placeholder"><svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="8" r="4"/><path d="M4 20c0-4 3.6-7 8-7s8 3 8 7"/><\/svg><\/div>`}
      <div class="member-info-sq">
        <div class="member-name-sq">${m.name}${m.hall_of_fame ? ' <span class="hof-badge" title="Hall of Fame">\u2605<\/span>' : ''}<\/div>
        ${m.special_tag ? `<div class="member-special-tag tag-${m.special_tag}">${m.special_tag === 'admin-developer' ? '</> Admin-Dev' : '</> Developer'}<\/div>` : ''}
        ${subtitle ? `<div class="member-role-sq">${subtitle}<\/div>` : ''}
        ${m.batch ? `<div class="member-batch-sq">${m.batch}<\/div>` : ''}
      <\/div>
    <\/div>`;
  }

  function plainRow(m) {
    return `<div class="member-row" data-member-idx="${_memberIdx(m)}">
      <div class="member-row-name">${m.name}<\/div>
      ${m.batch ? `<div class="member-row-batch">${m.batch}<\/div>` : ''}
    <\/div>`;
  }

  let html = '';
  function tagRank(m){return m.special_tag==='admin-developer'?0:m.special_tag==='developer'?1:2;}
  function sortByTag(arr){return [...arr].sort((a,b)=>tagRank(a)-tagRank(b));}

  // Dev-badge members (admin-dev, then dev) come first overall; within each
  // of those tiers — and within the remaining normal members — cluster by
  // domain so people from the same domain sit together. Domains keep their
  // first-appearance order within each tier.
  function sortByDomainAndTag(arr) {
    function clusterByDomain(list) {
      const domainOrder = [];
      const groups = {};
      list.forEach(m => {
        const key = m.domain || '';
        if (!groups[key]) { groups[key] = []; domainOrder.push(key); }
        groups[key].push(m);
      });
      return domainOrder.flatMap(key => groups[key]);
    }
    const tiers = [[], [], []]; // admin-developer, developer, everyone else
    arr.forEach(m => tiers[tagRank(m)].push(m));
    return tiers.flatMap(clusterByDomain);
  }

  photoGroups.forEach(group => {
    const flat = group.roles.flatMap(r => sections[r] || []);
    const combined = group.label === 'Core & Leads' ? sortByDomainAndTag(flat) : sortByTag(flat);
    if (!combined.length) return;
    html += `<div class="members-section">
      <div class="members-section-title">${group.label}<\/div>
      <div class="members-grid-photo">${combined.map(photoCard).join('')}<\/div>
    <\/div>`;
  });
  plainGroups.forEach(group => {
    const combined = sortByTag(group.roles.flatMap(r => sections[r] || []));
    if (!combined.length) return;
    html += `<div class="members-section">
      <div class="members-section-title">${group.label}<\/div>
      <div class="members-list-plain">${combined.map(plainRow).join('')}<\/div>
    <\/div>`;
  });

  container.innerHTML = html || `<div class="empty-state"><p>No members yet.<\/p><\/div>`;
}

function renderHallOfFameSection() {
  const container = document.getElementById('members-content');
  const members = [...allMembers.filter(m => m.hall_of_fame === true)]
    .sort((a,b) => (a.sort_order||99) - (b.sort_order||99));

  if (!members.length) {
    container.innerHTML = `<div class="empty-state"><p>No Hall of Fame members yet.<\/p><\/div>`;
    return;
  }

  function hofCard(m) {
    const subtitle = m.domain ? m.domain : (m.role||'');
    const idx = _memberIdx(m);
    return `<div class="member-card-photo member-card-hof" data-member-idx="${idx}" style="cursor:pointer">
      ${m.photo
        ? `<img class="member-photo-sq" src="${m.photo}" alt="${m.name}">`
        : `<div class="member-photo-sq-placeholder"><svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="8" r="4"/><path d="M4 20c0-4 3.6-7 8-7s8 3 8 7"/><\/svg><\/div>`}
      <div class="member-info-sq">
        <div class="member-name-sq">${m.name} <span class="hof-badge" title="Hall of Fame">\u2605<\/span><\/div>
        ${subtitle ? `<div class="member-role-sq">${subtitle}<\/div>` : ''}
        ${m.batch ? `<div class="member-batch-sq">${m.batch}<\/div>` : ''}
        ${m.is_past ? `<div class="member-batch-sq" style="opacity:.75">Alumni<\/div>` : ''}
      <\/div>
    <\/div>`;
  }

  container.innerHTML = `<div class="members-section">
      <div class="members-section-title members-section-title-hof">\u2605 Hall of Fame<\/div>
      <p style="color:var(--grey);font-size:13.5px;margin:-10px 0 24px;max-width:580px;line-height:1.6">Some people become a part of KFS. Others become a part of its story — remembered for the moments they created, the people they inspired, and the legacy they left behind.<\/p>
      <div class="members-grid-photo">${members.map(hofCard).join('')}<\/div>
    <\/div>`;
}

function autoMemberSort() {
  const role = document.getElementById('member-role').value;
  const map = {'President':1,'Vice President':2,'Lead':3,'Core Member':3,'Member':5};
  document.getElementById('member-sort').value = map[role] || 5;
}
function toggleDomainField() {
  const role = document.getElementById('member-role').value;
  const group = document.getElementById('domain-group');
  const label = document.getElementById('domain-label');
  if (!group) return;
  const show = role === 'Lead' || role === 'Member';
  group.style.display = show ? 'block' : 'none';
  if (label) label.textContent = role === 'Member' ? 'Domain (optional)' : 'Domain';
}

async function loadMovies() {
  const grid = document.getElementById('movies-grid');
  if (grid) grid.innerHTML = '<div class="empty-state" style="grid-column:1/-1"><p>Loading films…</p></div>';
  const [movies, allReviews] = await Promise.all([
    apiFetch('/api/movies'),
    fetch('/api/reviews/all').then(r=>r.ok?r.json():[]).catch(()=>[])
  ]);
  window._allMoviesCache = movies || [];
  // Build rating averages keyed by movie id
  window._movieRatings = {};
  if (Array.isArray(allReviews)) {
    const grouped = {};
    allReviews.forEach(r => {
      if (!grouped[r.movie_id]) grouped[r.movie_id] = [];
      grouped[r.movie_id].push(r.overall);
    });
    Object.keys(grouped).forEach(id => {
      const vals = grouped[id].filter(Boolean);
      window._movieRatings[id] = { avg: vals.reduce((a,b)=>a+b,0)/vals.length, count: vals.length };
    });
  }

  // Build genre filter dropdown (matching blog filter style)
  window._activeGenreFilter = null;
  // Deduplicate genres case-insensitively, preserving the first-seen casing
  const genreMap = new Map(); // lowercase key → original casing
  (movies||[]).flatMap(m => Array.isArray(m.genre) ? m.genre : []).filter(Boolean).forEach(g => {
    const key = g.toLowerCase().trim();
    if (!genreMap.has(key)) genreMap.set(key, g.trim());
  });
  const allGenres = [...genreMap.values()].sort((a,b) => a.localeCompare(b));
  const filterBar = document.getElementById('movie-genre-filter-bar');
  const dd = document.getElementById('movie-genre-dropdown');
  if (allGenres.length > 1 && filterBar && dd) {
    filterBar.style.display = 'inline-block';
    const allItem = `<button class="blog-filter-item active" id="mgfi-all" onclick="applyMovieGenreFilter(null,this)"><span class="blog-filter-item-dot"></span>All Films</button>`;
    const genreItems = allGenres.map(g => `<button class="blog-filter-item" id="mgfi-${g.replace(/\s+/g,'-')}" onclick="applyMovieGenreFilter('${g}',this)"><span class="blog-filter-item-dot"></span>${g}</button>`).join('');
    dd.innerHTML = allItem + '<div class="blog-filter-divider-line"></div>' + genreItems;
  } else if (filterBar) { filterBar.style.display = 'none'; }

  renderMoviesGrid(movies || []);
}

function toggleMovieGenreFilter(btn) {
  const dd = document.getElementById('movie-genre-dropdown');
  const isOpen = dd.classList.contains('open');
  dd.classList.toggle('open', !isOpen);
  btn.classList.toggle('open', !isOpen);
  if (!isOpen) {
    setTimeout(() => {
      document.addEventListener('click', function _close(e) {
        if (!btn.closest('.blog-filter-wrap').contains(e.target)) {
          dd.classList.remove('open');
          btn.classList.remove('open');
          document.removeEventListener('click', _close);
        }
      });
    }, 0);
  }
}

function applyMovieGenreFilter(genre, btn) {
  document.querySelectorAll('#movie-genre-dropdown .blog-filter-item').forEach(b => b.classList.remove('active'));
  if (btn) btn.classList.add('active');
  document.getElementById('movie-genre-dropdown').classList.remove('open');
  document.getElementById('movie-filter-btn')?.classList.remove('open');
  window._activeGenreFilter = genre;
  const badge = document.getElementById('movie-filter-badge');
  if (genre) {
    if (badge) { badge.textContent = genre; badge.style.display = 'inline'; }
  } else {
    if (badge) badge.style.display = 'none';
  }
  const movies = window._allMoviesCache || [];
  const filtered = genre
    ? movies.filter(m => (Array.isArray(m.genre) ? m.genre : []).map(g=>g.toLowerCase()).includes(genre.toLowerCase()))
    : movies;
  renderMoviesGrid(filtered);
}

function renderMoviesGrid(movies) {
  const grid = document.getElementById('movies-grid');
  if (movies && movies.length) {
    grid.innerHTML = movies.map(m=>renderMovieCard(m,true)).join('');
  } else {
    grid.innerHTML = `<div class="empty-state" style="grid-column:1/-1"><p>No films yet.<\/p><\/div>`;
  }
}


// SEO: real, crawlable links. Cards are click-handler <div>s, which Googlebot does not
// follow, so each card title also carries a genuine <a href>. Plain clicks still open
// the in-app view (the click bubbles to the card's onclick); ctrl/cmd/middle-click open
// the real URL in a new tab.
function kfsSlug(title, id) {
  return (title ? String(title).toLowerCase().replace(/[^a-z0-9]+/g,'-').replace(/^-|-$/g,'') : '') + '-' + id;
}
function kfsCrawlLink(href, innerHtml) {
  return `<a href="${href}" style="color:inherit;text-decoration:none" onclick="if(event.metaKey||event.ctrlKey||event.shiftKey||event.button){event.stopPropagation()}else{event.preventDefault()}">${innerHtml}</a>`;
}

function renderMovieCard(m, clickable=false) {
  const watched = isMovieWatched(m.id);
  const rating = window._movieRatings && window._movieRatings[m.id];
  const ratingBadge = rating
    ? `<div class="movie-rating-badge"><span class="rb-star">★<\/span>${rating.avg.toFixed(1)}<span class="rb-count">(${rating.count})<\/span><\/div>`
    : '';
  return `<div class="movie-card${watched?' watched':''}" ${clickable?`onclick="openMovie('${m.id}')"`:''}> 
    <div style="position:relative">
      ${m.poster_image
        ? `<img class="movie-poster" src="${m.poster_image}" alt="${m.title}">`
        : `<div class="movie-poster-placeholder"><svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="2" width="20" height="20" rx="2.18"/><line x1="7" y1="2" x2="7" y2="22"/><line x1="17" y1="2" x2="17" y2="22"/><line x1="2" y1="12" x2="22" y2="12"/><line x1="2" y1="7" x2="7" y2="7"/><line x1="2" y1="17" x2="7" y2="17"/><line x1="17" y1="17" x2="22" y2="17"/><line x1="17" y1="7" x2="22" y2="7"/><\/svg><\/div>`}
      ${ratingBadge}
      ${clickable ? `<div class="movie-watch-badge${watched?' movie-watch-badge--done':''}" onclick="event.stopPropagation();toggleWatchStatusCard('${m.id}',this.closest('.movie-card'))" title="${watched?'Watched':'Mark as Watched'}">
        ${watched ? '<svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/><\/svg> Watched' : '<svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/><\/svg> Watchlist'}
      <\/div>` : ''}
    <\/div>
    <div class="movie-info">
      <div class="movie-title">${clickable ? kfsCrawlLink('/films/'+kfsSlug(m.title, m.id), m.title) : m.title}<\/div>
      <div class="movie-year">${m.release_year||''}<\/div>
      ${(Array.isArray(m.genre)?m.genre:(m.genre?[m.genre]:[])).length ? `<div style="display:flex;flex-wrap:wrap;gap:4px;margin-top:5px">${(Array.isArray(m.genre)?m.genre:[m.genre]).map(g=>`<span style="font-size:9px;font-weight:700;letter-spacing:.1em;text-transform:uppercase;padding:2px 8px;border-radius:20px;border:1px solid var(--border);color:var(--grey)">${g}<\/span>`).join('')}<\/div>` : ''}
      <div class="movie-director">${m.director ? 'Dir. '+splitCrew(m.director).map(p=>p.split('||')[0].trim()).join(', ') : ''}<\/div>
      ${m.description ? `<div class="movie-desc-snip">${m.description}<\/div>` : ''}
    <\/div>
  <\/div>`;
}

async function openMovie(id) {
  // Ensure members are loaded before rendering crew links
  if (!allMembers || !allMembers.length) {
    const data = await apiFetch('/api/members');
    if (data) allMembers = data;
  }
  const m = await apiFetch('/api/movies/'+id);
  if (!m) return;
  document.querySelectorAll('.page').forEach(p=>p.classList.remove('active'));
  document.getElementById('movie-detail').classList.add('active');
  const img = document.getElementById('movie-detail-poster-img');
  const ph = document.getElementById('movie-detail-poster-placeholder');
  if (m.poster_image) {
    img.src=m.poster_image;
    img.style.display='block';
    img.style.filter='grayscale(0%)'; // vivid in detail view
    ph.style.display='none';
  } else { img.style.display='none'; ph.style.display='flex'; }
  document.getElementById('movie-detail-title').textContent = m.title;
  document.getElementById('movie-detail-year').textContent = m.release_year||'';

  // Runtime & Language
  const runtimeEl = document.getElementById('movie-detail-runtime');
  const languageEl = document.getElementById('movie-detail-language');
  const metaRowEl = document.getElementById('movie-detail-meta-row');
  if (m.runtime) {
    const mins = parseInt(m.runtime, 10);
    const dur = mins >= 60 ? Math.floor(mins/60)+'h '+(mins%60)+'m' : mins+'m';
    runtimeEl.innerHTML = '<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" style="flex-shrink:0"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>' + dur;
    runtimeEl.style.display = 'inline-flex';
  } else { runtimeEl.style.display = 'none'; }
  if (m.language) {
    languageEl.innerHTML = '<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" style="flex-shrink:0"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg>' + m.language;
    languageEl.style.display = 'inline-flex';
  } else { languageEl.style.display = 'none'; }
  metaRowEl.style.display = (m.runtime || m.language) ? 'flex' : 'none';

  // Genre
  const genreWrap = document.getElementById('movie-detail-genre-wrap');
  const genres = Array.isArray(m.genre) ? m.genre : (m.genre ? [m.genre] : []);
  if (genres.length) {
    genreWrap.style.display = 'flex';
    genreWrap.innerHTML = genres.map(g =>
      `<span class="genre-tag" onclick="filterMoviesByGenre('${g}');navigate('movies')" title="Filter by ${g}">${g}<\/span>`
    ).join('');
  } else { genreWrap.style.display = 'none'; genreWrap.innerHTML = ''; }

  // Description
  const descWrap = document.getElementById('movie-detail-description-wrap');
  const descEl = document.getElementById('movie-detail-description');
  if (m.description) { descEl.textContent = m.description; descWrap.style.display = 'block'; }
  else descWrap.style.display = 'none';

  // Watch status
  window._currentMovieId = id;
  updateDetailWatchBtn(id);

  // Trailer / Watch Now buttons
  window._currentTrailerUrl = m.trailer_url || null;
  const actionBtns = document.getElementById('movie-action-btns');
  const posterOverlay = document.getElementById('poster-play-overlay');
  if (m.trailer_url || m.watch_url) {
    actionBtns.style.display = 'flex';
    actionBtns.innerHTML = [
      m.watch_url && /^https:\/\//i.test(m.watch_url) ? `<a class="movie-watch-btn" href="${m.watch_url}" target="_blank" rel="noopener">▶ Watch Now<\/a>` : '',
      m.trailer_url ? `<button class="movie-trailer-btn" onclick="openTrailer()"><svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points='5 3 19 12 5 21 5 3'/><\/svg> Trailer<\/button>` : '',
    ].join('');
  } else {
    actionBtns.style.display = 'none';
    actionBtns.innerHTML = '';
  }
  if (posterOverlay) posterOverlay.style.display = m.trailer_url ? 'flex' : 'none';
  const crewFields = [
    {label:'Director', val:m.director},
    {label:'Producer', val:m.producer},
    {label:'DOP', val:m.dop},
    {label:'Script Writer', val:m.screenwriter},
    {label:'Video Editor', val:m.video_editor},
    {label:'Sound Design', val:m.sound_design},
    {label:'Management', val:m.management},
    {label:'Graphic Design', val:m.graphic_design},
  ].filter(f=>f.val);
  document.getElementById('movie-detail-crew').innerHTML = crewFields.map(f=>`
    <div class="movie-crew-item">
      <div class="movie-crew-label">${f.label}<\/div>
      <div class="movie-crew-value">${renderCrewNames(f.val)}<\/div>
    <\/div>`).join('');
  const actorsSec = document.getElementById('movie-detail-actors-section');
  const actorsEl = document.getElementById('movie-detail-actors');
  if (m.actors) {
    actorsSec.style.display='block';
    actorsEl.innerHTML = splitCrew(m.actors).map(a=>crewNameTag(a.trim())).join('');
  } else actorsSec.style.display='none';
  const supportSec = document.getElementById('movie-detail-support-section');
  const supportEl = document.getElementById('movie-detail-support');
  if (m.support_crew) {
    supportSec.style.display='block';
    supportEl.innerHTML = splitCrew(m.support_crew).map(s=>crewNameTag(s.trim())).join('');
  } else supportSec.style.display='none';
  const spotifySec = document.getElementById('movie-detail-spotify-section');
  const spotifyEmbed = document.getElementById('movie-detail-spotify-embed');
  const soundtrackToggle = document.getElementById('soundtrack-toggle');
  const toggleSpotifyBtn = document.getElementById('toggle-spotify');
  const toggleAppleBtn = document.getElementById('toggle-apple');

  // Store current movie soundtrack URLs for toggle switching
  window._currentSoundtrack = { spotify: m.spotify_url || null, apple: m.apple_music_url || null };

  const hasSpotify = !!m.spotify_url;
  const hasApple = !!m.apple_music_url;

  if (hasSpotify || hasApple) {
    spotifySec.style.display = 'block';

    // Show/hide toggle based on whether both platforms available
    if (hasSpotify && hasApple) {
      soundtrackToggle.style.display = 'flex';
    } else {
      soundtrackToggle.style.display = 'none';
    }

    // Determine default platform: detect OS/platform
    function detectDefaultPlatform() {
      const saved = localStorage.getItem('kfs_music_platform');
      if (saved === 'spotify' || saved === 'apple') return saved;
      const ua = navigator.userAgent || '';
      const platform = navigator.platform || '';
      // Apple platforms: Mac, iPhone, iPad, iPod
      if (/iPhone|iPad|iPod/i.test(ua) || /Mac/i.test(platform)) return 'apple';
      return 'spotify';
    }

    const defaultPlatform = detectDefaultPlatform();
    // If preferred platform not available, fall back
    let activePlatform = defaultPlatform;
    if (activePlatform === 'apple' && !hasApple) activePlatform = 'spotify';
    if (activePlatform === 'spotify' && !hasSpotify) activePlatform = 'apple';

    window.setSoundtrackPlatform = function(platform) {
      activePlatform = platform;
      localStorage.setItem('kfs_music_platform', platform);
      renderSoundtrackEmbed();
      // Re-derive color from the newly active platform's artwork
      fetchAlbumColorAndApply();
    };

    // -- Dynamic color extraction from album art --
    function extractColorFromImg(src, callback) {
      const tmp = new Image();
      tmp.crossOrigin = 'anonymous';
      tmp.onload = () => {
        try {
          const SIZE = 80;
          const canvas = document.createElement('canvas');
          canvas.width = SIZE; canvas.height = SIZE;
          const ctx = canvas.getContext('2d');
          ctx.drawImage(tmp, 0, 0, SIZE, SIZE);
          const data = ctx.getImageData(0, 0, SIZE, SIZE).data;
          const buckets = {};
          for (let i = 0; i < data.length; i += 4) {
            const r = data[i], g = data[i+1], b = data[i+2], a = data[i+3];
            if (a < 128) continue;
            const rf = r/255, gf = g/255, bf = b/255;
            const max = Math.max(rf,gf,bf), min = Math.min(rf,gf,bf);
            const l = (max+min)/2;
            if (l < 0.08 || l > 0.92) continue;
            const d = max - min;
            if (d < 0.1) continue;
            const s = l > 0.5 ? d/(2-max-min) : d/(max+min);
            if (s < 0.2) continue;
            let h;
            if (max===rf) h = ((gf-bf)/d + (gf<bf?6:0))/6;
            else if (max===gf) h = ((bf-rf)/d + 2)/6;
            else h = ((rf-gf)/d + 4)/6;
            const bucket = Math.floor(h * 24);
            if (!buckets[bucket]) buckets[bucket] = {count:0, r:0, g:0, b:0, s:0};
            const bk = buckets[bucket];
            bk.count++; bk.r+=r; bk.g+=g; bk.b+=b; bk.s+=s;
          }
          let topBucket = null, topScore = -1;
          for (const key in buckets) {
            const bk = buckets[key];
            const score = bk.count * (bk.s / bk.count);
            if (score > topScore) { topScore = score; topBucket = bk; }
          }
          if (topBucket) {
            const c = topBucket.count;
            callback({ r: Math.round(topBucket.r/c), g: Math.round(topBucket.g/c), b: Math.round(topBucket.b/c) });
          } else { callback(null); }
        } catch(e) { callback(null); }
      };
      tmp.onerror = () => callback(null);
      tmp.src = src;
    }

    async function fetchAlbumColorAndApply() {
      // 1. Try Spotify oEmbed thumbnail (most reliable — album art exact match)
      if (hasSpotify && m.spotify_url) {
        try {
          const oembedUrl = 'https://open.spotify.com/oembed?url=' + encodeURIComponent(m.spotify_url.trim());
          const res = await fetch(oembedUrl);
          if (res.ok) {
            const json = await res.json();
            if (json.thumbnail_url) {
              extractColorFromImg(json.thumbnail_url, rgb => {
                if (rgb) { applySoundtrackColor(rgb); return; }
                _tryAppleArtwork();
              });
              return;
            }
          }
        } catch(e) {}
      }
      // 2. Try Apple Music oEmbed artwork
      _tryAppleArtwork();
    }

    async function _tryAppleArtwork() {
      // Apple Music exposes artwork via their oEmbed endpoint — no API key needed.
      // The returned thumbnail_url is the album cover at a usable resolution.
      if (hasApple && m.apple_music_url) {
        try {
          const oembedUrl = 'https://music.apple.com/oembed?url=' + encodeURIComponent(m.apple_music_url.trim());
          const res = await fetch(oembedUrl);
          if (res.ok) {
            const json = await res.json();
            // Apple returns artwork_url_100 or thumbnail_url
            const artUrl = json.artwork_url_100 || json.thumbnail_url;
            if (artUrl) {
              // Scale up for better color sample (100px → 300px)
              const largerArt = artUrl.replace('/100x100bb', '/300x300bb');
              extractColorFromImg(largerArt, rgb => {
                if (rgb) { applySoundtrackColor(rgb); return; }
                _fallbackColor();
              });
              return;
            }
          }
        } catch(e) {}
      }
      _fallbackColor();
    }

    function _fallbackColor() {
      // Fall back to movie poster color
      const posterImg = document.getElementById('movie-detail-poster-img');
      if (!posterImg || !posterImg.src || posterImg.style.display === 'none') {
        applySoundtrackColor(null); return;
      }
      const src = posterImg.src + (posterImg.src.includes('?') ? '&' : '?') + '_cb=' + Date.now();
      extractColorFromImg(src, applySoundtrackColor);
    }

    function applySoundtrackColor(rgb) {
      const sec = document.getElementById('movie-detail-spotify-section');
      const titleEl = sec ? sec.querySelector('.movie-detail-section-title') : null;
      if (!sec) return;
      if (!rgb) {
        sec.style.background = 'transparent';
        sec.style.border = '';
        sec.style.boxShadow = 'none';
        if (titleEl) { titleEl.style.color = ''; titleEl.style.borderBottomColor = ''; }
        if (soundtrackToggle) { soundtrackToggle.style.borderColor = ''; soundtrackToggle.style.background = ''; }
        return;
      }
      const {r,g,b} = rgb;
      // Stronger opacity in light mode so color is visible against white bg
      const isLight = document.body.classList.contains('light-mode');
      const bgA1    = isLight ? 0.22 : 0.20;
      const bgA2    = isLight ? 0.10 : 0.08;
      const borderA = isLight ? 0.50 : 0.35;
      const glowA   = isLight ? 0.10 : 0.22;
      const labelA  = isLight ? 0.85 : 0.90;
      sec.style.background  = `linear-gradient(135deg, rgba(${r},${g},${b},${bgA1}) 0%, rgba(${r},${g},${b},${bgA2}) 100%)`;
      sec.style.border      = `1px solid rgba(${r},${g},${b},${borderA})`;
      sec.style.boxShadow   = `0 4px 28px rgba(${r},${g},${b},${glowA}), inset 0 1px 0 rgba(255,255,255,0.06)`;
      if (titleEl) {
        titleEl.style.color = `rgba(${r},${g},${b},${labelA})`;
        titleEl.style.borderBottomColor = `rgba(${r},${g},${b},${borderA})`;
      }
      if (soundtrackToggle) {
        soundtrackToggle.style.borderColor = `rgba(${r},${g},${b},${borderA})`;
        soundtrackToggle.style.background  = `rgba(${r},${g},${b},0.12)`;
      }
    }

    // Kick off color extraction from album art (async)
    fetchAlbumColorAndApply();

    function renderSoundtrackEmbed() {
      // Icon-only toggle: active = platform brand color background, inactive = ghost
      if (toggleSpotifyBtn && toggleAppleBtn) {
        if (activePlatform === 'spotify') {
          toggleSpotifyBtn.style.background = '#1DB954';
          toggleSpotifyBtn.style.color = '#fff';
          toggleSpotifyBtn.style.boxShadow = '0 1px 6px rgba(29,185,84,.35)';
          toggleAppleBtn.style.background = 'transparent';
          toggleAppleBtn.style.color = 'rgba(245,245,245,.4)';
          toggleAppleBtn.style.boxShadow = 'none';
        } else {
          toggleAppleBtn.style.background = '#FC3C44';
          toggleAppleBtn.style.color = '#fff';
          toggleAppleBtn.style.boxShadow = '0 1px 6px rgba(252,60,68,.35)';
          toggleSpotifyBtn.style.background = 'transparent';
          toggleSpotifyBtn.style.color = 'rgba(245,245,245,.4)';
          toggleSpotifyBtn.style.boxShadow = 'none';
        }
      }

      // Clear embed before re-rendering so switching works cleanly
      spotifyEmbed.innerHTML = '';

      if (activePlatform === 'spotify' && hasSpotify) {
        const url = m.spotify_url.trim();
        const spotifyMatch = url.match(/spotify\.com\/(track|album|playlist|episode)\/([a-zA-Z0-9]+)/);
        if (spotifyMatch) {
          const [, type, sid] = spotifyMatch;
          const embedUrl = `https://open.spotify.com/embed/${type}/${sid}?utm_source=generator`;
          const height = type === 'track' ? '152' : '352';
          spotifyEmbed.innerHTML = `<iframe src="${embedUrl}" width="100%" height="${height}" frameborder="0" allowtransparency="true" allow="autoplay; clipboard-write; encrypted-media; fullscreen; picture-in-picture" loading="lazy" style="border-radius:12px;display:block"></iframe>`;
        } else {
          spotifyEmbed.innerHTML = `<a href="${url}" target="_blank" rel="noopener" style="display:inline-flex;align-items:center;gap:8px;padding:10px 18px;border:1px solid rgba(29,185,84,.3);border-radius:24px;font-size:13px;color:#1DB954;text-decoration:none;transition:border-color .2s">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="currentColor"><path d="M12 0C5.4 0 0 5.4 0 12s5.4 12 12 12 12-5.4 12-12S18.66 0 12 0zm5.521 17.34c-.24.359-.66.48-1.021.24-2.82-1.74-6.36-2.101-10.561-1.141-.418.122-.779-.179-.899-.539-.12-.421.18-.78.54-.9 4.56-1.021 8.52-.6 11.64 1.32.42.18.479.659.301 1.02zm1.44-3.3c-.301.42-.841.6-1.262.3-3.239-1.98-8.159-2.58-11.939-1.38-.479.12-1.02-.12-1.14-.6-.12-.48.12-1.021.6-1.141C9.6 9.9 15 10.561 18.72 12.84c.361.181.54.78.241 1.2zm.12-3.36C15.24 8.4 8.82 8.16 5.16 9.301c-.6.179-1.2-.181-1.38-.721-.18-.601.18-1.2.72-1.381 4.26-1.26 11.28-1.02 15.721 1.621.539.3.719 1.02.419 1.56-.299.421-1.02.599-1.559.3z"/></svg>
            Listen on Spotify →</a>`;
        }
      } else if (activePlatform === 'apple' && hasApple) {
        const url = m.apple_music_url.trim();
        const embedUrl = url.replace('music.apple.com', 'embed.music.apple.com');
        spotifyEmbed.innerHTML = `<iframe src="${embedUrl}" width="100%" height="450" frameborder="0" allow="autoplay *; encrypted-media *; fullscreen *; clipboard-write" loading="lazy" style="border-radius:12px;display:block;overflow:hidden"></iframe>`;
      } else if (!hasSpotify && !hasApple) {
        spotifyEmbed.innerHTML = '';
      }
    }

    renderSoundtrackEmbed();
  } else {
    spotifySec.style.display = 'none';
    spotifyEmbed.innerHTML = '';
    if (soundtrackToggle) soundtrackToggle.style.display = 'none';
    // Reset dynamic color
    spotifySec.style.background = 'transparent';
    spotifySec.style.border = '';
    spotifySec.style.boxShadow = 'none';
    const _stTitle = spotifySec.querySelector('.movie-detail-section-title');
    if (_stTitle) { _stTitle.style.color = ''; _stTitle.style.borderBottomColor = ''; }
  }
  window.scrollTo({top:0,behavior:'smooth'});
  const mslug = (m.title ? m.title.toLowerCase().replace(/[^a-z0-9]+/g,'-').replace(/^-|-$/g,'') : '') + '-' + id;
  history.pushState({page:'movie-detail', id}, '', '/films/'+mslug);
  window._currentMovieId = id;
  const filmDesc = m.description
    ? m.description.slice(0, 155)
    : `Watch "${m.title}"${m.release_year ? ' ('+m.release_year+')' : ''} — a film by KIIT Film Society.`;
  updateMetaTags({
    title: m.title,
    description: filmDesc,
    image: `/og/film/${id}`,
    url: '/films/' + mslug,
  });

  // VideoObject schema — helps Google show the film in video rich results
  const filmGenres = Array.isArray(m.genre) ? m.genre : (m.genre ? [m.genre] : []);
  const filmSchema = {
    "@context": "https://schema.org",
    "@type": "Movie",
    "name": m.title,
    "description": filmDesc,
    "image": `https://kiitfilmsociety.in/og/film/${id}`,
    "url": `https://kiitfilmsociety.in/films/${mslug}`,
    "dateCreated": m.release_year ? String(m.release_year) : undefined,
    "director": m.director ? {
      "@type": "Person",
      "name": m.director
    } : undefined,
    "productionCompany": {
      "@type": "Organization",
      "name": "KFS — KIIT Film Society",
      "url": "https://kiitfilmsociety.in"
    },
    "genre": filmGenres,
    "inLanguage": "hi-IN"
  };
  if (m.trailer_url) {
    filmSchema.trailer = {
      "@type": "VideoObject",
      "name": `${m.title} — Trailer`,
      "embedUrl": m.trailer_url,
      "thumbnailUrl": `https://kiitfilmsociety.in/og/film/${id}`,
      "uploadDate": m.release_year ? `${m.release_year}-01-01` : undefined
    };
  }
  // Remove undefined keys before injecting
  injectPageSchema(JSON.parse(JSON.stringify(filmSchema)));
  loadReviews(id);
  loadFilmComments(id);
  resetReviewForm();
}

// ── STAR PICKERS ──
const starRatings = {};
function initStarPickers() {
  ['overall','direction','sound','cinematography','script'].forEach(cat => {
    starRatings[cat] = 0;
    const el = document.getElementById('star-'+cat);
    if (!el) return;
    el.innerHTML = '';
    for (let i = 1; i <= 5; i++) {
      const s = document.createElement('span');
      s.textContent = '★';
      s.dataset.val = i;
      s.addEventListener('mouseover', () => highlightStars(el, i));
      s.addEventListener('mouseout', () => highlightStars(el, starRatings[cat]));
      s.addEventListener('click', () => {
        starRatings[cat] = i;
        highlightStars(el, i);
      });
      el.appendChild(s);
    }
  });
}
function highlightStars(el, val) {
  el.querySelectorAll('span').forEach((s,i) => {
    s.classList.toggle('active', i < val);
  });
}
function resetReviewForm() {
  initStarPickers();
  const nameEl = document.getElementById('review-name');
  const msgEl = document.getElementById('review-submit-msg');
  if (nameEl) nameEl.value = '';
  if (msgEl) msgEl.textContent = '';
}

let currentMovieId = null;
async function loadReviews(movieId) {
  currentMovieId = movieId;
  try {
    const res = await fetch('/api/reviews/'+movieId);
    const reviews = await res.json();
    renderReviews(reviews || []);
  } catch(e) { renderReviews([]); }
}

function renderReviews(reviews) {
  const summaryEl = document.getElementById('review-summary');
  const listEl = document.getElementById('reviews-list');
  const catBarsEl = document.getElementById('review-cat-bars');
  if (!listEl) return;

  if (!reviews.length) {
    summaryEl.style.display = 'none';
    listEl.innerHTML = '<p style="color:var(--grey);font-size:13px;padding:16px 0">No reviews yet. Be the first!<\/p>';
    return;
  }

  // Summary
  const avg = reviews.reduce((s,r)=>s+r.overall,0)/reviews.length;
  document.getElementById('review-avg-score').textContent = avg.toFixed(1);
  document.getElementById('review-count').textContent = reviews.length;
  summaryEl.style.display = 'grid';

  // Category bars
  const cats = ['direction','sound','cinematography','script'];
  const catLabels = {direction:'Direction',sound:'Sound',cinematography:'Cinemato.',script:'Script'};
  catBarsEl.innerHTML = cats.map(c => {
    const vals = reviews.map(r=>r[c]).filter(Boolean);
    const avg = vals.length ? vals.reduce((a,b)=>a+b,0)/vals.length : null;
    return `<div class="review-cat-row">
      <div class="review-cat-name">${catLabels[c]}<\/div>
      <div class="review-cat-bar"><div class="review-cat-fill" style="width:${avg ? avg/5*100 : 0}%"><\/div><\/div>
      <div class="review-cat-val">${avg ? avg.toFixed(1) : '—'}<\/div>
    <\/div>`;
  }).join('');

  // Review cards
  listEl.innerHTML = reviews.map(r => {
    const stars = '★'.repeat(r.overall) + '☆'.repeat(5-r.overall);
    const subs = ['direction','sound','cinematography','script']
      .filter(c => r[c])
      .map(c => `<span class="review-sub-score">${catLabels[c]}: <span>${r[c]}/5<\/span><\/span>`).join('');
    const date = r.created_at ? new Date(r.created_at).toLocaleDateString('en-GB',{day:'numeric',month:'short',year:'numeric'}) : '';
    return `<div class="review-card">
      <div class="review-card-header">
        <div class="review-card-name">${r.reviewer_name||'Anonymous'}<\/div>
        <div class="review-card-date">${date}<\/div>
      <\/div>
      <div class="review-stars-display">${stars}<\/div>
      ${subs ? `<div class="review-sub-scores">${subs}<\/div>` : ''}
      ${r.review_text ? `<div class="review-card-text">${r.review_text}<\/div>` : ''}
    <\/div>`;
  }).join('');
}

async function submitReview() {
  if (!currentMovieId) return;
  if (!starRatings.overall) {
    document.getElementById('review-submit-msg').textContent = 'Please give an overall star rating.';
    return;
  }
  const body = {
    movie_id: currentMovieId,
    reviewer_name: document.getElementById('review-name').value.trim() || 'Anonymous',
    overall: starRatings.overall,
    direction: starRatings.direction || null,
    sound: starRatings.sound || null,
    cinematography: starRatings.cinematography || null,
    script: starRatings.script || null,
  };
  try {
    const res = await fetch('/api/reviews', {
      method: 'POST',
      credentials: 'include',
      headers: {'Content-Type':'application/json','X-CSRF-Token':_csrfToken||''},
      body: JSON.stringify(body)
    });
    if (res.ok) {
      document.getElementById('review-submit-msg').textContent = 'Thanks for your review!';
      resetReviewForm();
      loadReviews(currentMovieId);
      launchKonfetti();
      // Refresh ratings cache so poster badge updates instantly
      fetch('/api/reviews/all').then(r=>r.ok?r.json():[]).then(allReviews => {
        window._movieRatings = {};
        const grouped = {};
        allReviews.forEach(r => { if (!grouped[r.movie_id]) grouped[r.movie_id]=[]; grouped[r.movie_id].push(r.overall); });
        Object.keys(grouped).forEach(id => {
          const vals = grouped[id].filter(Boolean);
          window._movieRatings[id] = { avg: vals.reduce((a,b)=>a+b,0)/vals.length, count: vals.length };
        });
      }).catch(()=>{});
    } else {
      document.getElementById('review-submit-msg').textContent = 'Error submitting review. Try again.';
    }
  } catch(e) {
    document.getElementById('review-submit-msg').textContent = 'Network error. Try again.';
  }
}

// Init star pickers on page load
initStarPickers();


function renderTestimonials(testimonials) {
  const track = document.getElementById('testimonials-track');
  const inner = document.getElementById('testimonials-inner');
  if (!testimonials || !testimonials.length) {
    inner.innerHTML = `<div class="testimonial-card"><p style="color:var(--grey)">No testimonials yet.<\/p><\/div>`;
    return;
  }
  function cardHTML(t) {
    return `<div class="testimonial-card">
      <p class="testimonial-quote">"${t.quote}"<\/p>
      <div class="testimonial-author">
        ${t.photo ? `<img class="testimonial-avatar" src="${t.photo}" alt="${t.name}">` : `<div class="testimonial-avatar-placeholder"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="8" r="4"/><path d="M4 20c0-4 3.6-7 8-7s8 3 8 7"/><\/svg><\/div>`}
        <div>
          <div class="testimonial-name">${t.name}<\/div>
          <div class="testimonial-role">${t.role||''} ${t.batch?'· '+t.batch:''}<\/div>
        <\/div>
      <\/div>
    <\/div>`;
  }
  inner.innerHTML = testimonials.map(cardHTML).join('') + testimonials.map(cardHTML).join('');
  let pos=0, autoSpeed=0.8, paused=false, isDragging=false;
  let dragStartX=0, dragStartPos=0, momentum=0;
  function loopW(){ return inner.scrollWidth/2; }
  function wrap(v){ var lw=loopW(); if(lw<=0)return v; if(v>=lw)v-=lw; if(v<0)v+=lw; return v; }
  function frame(){
    if(!isDragging){
      if(!paused) pos+=autoSpeed;
      if(Math.abs(momentum)>0.05){pos+=momentum;momentum*=0.9;}
      pos=wrap(pos);
    }
    inner.style.transform=`translateX(${-pos}px)`;
    requestAnimationFrame(frame);
  }
  requestAnimationFrame(frame);
  track.addEventListener('mouseenter',()=>paused=true);
  track.addEventListener('mouseleave',()=>{paused=false;momentum=0;});
  track.addEventListener('wheel',e=>{
    e.preventDefault(); paused=true;
    pos=wrap(pos+e.deltaY*0.7+e.deltaX*0.7);
    clearTimeout(track._wt); track._wt=setTimeout(()=>paused=false,900);
  },{passive:false});
  track.addEventListener('mousedown',e=>{isDragging=true;paused=true;dragStartX=e.clientX;dragStartPos=pos;momentum=0;e.preventDefault();});
  window.addEventListener('mousemove',e=>{if(!isDragging)return;var dx=dragStartX-e.clientX;momentum=(pos-(dragStartPos+dx))*0.3;pos=wrap(dragStartPos+dx);});
  window.addEventListener('mouseup',()=>{if(!isDragging)return;isDragging=false;setTimeout(()=>paused=false,700);});
  track.addEventListener('touchstart',e=>{isDragging=true;paused=true;dragStartX=e.touches[0].clientX;dragStartPos=pos;momentum=0;},{passive:true});
  track.addEventListener('touchmove',e=>{if(!isDragging)return;var dx=dragStartX-e.touches[0].clientX;momentum=(pos-(dragStartPos+dx))*0.2;pos=wrap(dragStartPos+dx);},{passive:true});
  track.addEventListener('touchend',()=>{isDragging=false;setTimeout(()=>paused=false,700);});
}

// ── Live lockout countdown ───────────────────────────────────────────────────
// Generic helper for any "locked out, try again in X" UI. Ticks every second,
// updates the error text + a depleting progress bar, disables the action
// button while locked, and auto re-enables everything the instant it expires
// (no page refresh needed). Used by admin login, member login, and both
// forgot-password username-lockout screens.
const _activeLockoutTimers = {}; // keyed by errEl id, so concurrent screens don't collide

function startLockoutCountdown({ errId, barTrackId, barFillId, btn, btnIdleText, lockedUntil, baseMessage }) {
  const errEl = document.getElementById(errId);
  const barTrack = barTrackId ? document.getElementById(barTrackId) : null;
  const barFill = barFillId ? document.getElementById(barFillId) : null;

  // Clear any existing timer for this element so re-triggering doesn't stack intervals
  if (_activeLockoutTimers[errId]) clearInterval(_activeLockoutTimers[errId]);

  const totalMs = Math.max(lockedUntil - Date.now(), 0);
  if (totalMs <= 0) return; // already expired, nothing to animate

  function formatRemaining(ms) {
    const totalSecs = Math.max(Math.ceil(ms / 1000), 0);
    if (totalSecs < 3600) {
      const m = Math.floor(totalSecs / 60);
      const s = totalSecs % 60;
      return `${m}:${String(s).padStart(2, '0')}`;
    }
    if (totalSecs < 86400) {
      const h = Math.floor(totalSecs / 3600);
      const m = Math.floor((totalSecs % 3600) / 60);
      return `${h}h ${m}m`;
    }
    const d = Math.floor(totalSecs / 86400);
    const h = Math.floor((totalSecs % 86400) / 3600);
    return `${d}d ${h}h`;
  }

  function tick() {
    const msLeft = lockedUntil - Date.now();
    if (msLeft <= 0) {
      clearInterval(_activeLockoutTimers[errId]);
      delete _activeLockoutTimers[errId];
      if (errEl) errEl.textContent = '';
      if (barTrack) barTrack.classList.remove('show');
      if (btn) { btn.disabled = false; if (btnIdleText) btn.textContent = btnIdleText; }
      return;
    }
    if (errEl) errEl.textContent = `${baseMessage} ${formatRemaining(msLeft)}`;
    if (barTrack && barFill) {
      barTrack.classList.add('show');
      barFill.style.width = `${Math.max((msLeft / totalMs) * 100, 0)}%`;
    }
  }

  if (btn) btn.disabled = true;
  tick(); // paint immediately, don't wait a full second for the first frame
  _activeLockoutTimers[errId] = setInterval(tick, 1000);
}

// ── ADMIN ──
async function adminLogin() {
  const username = document.getElementById('admin-username').value.trim();
  const password = document.getElementById('admin-password').value;
  const err = document.getElementById('login-error');
  const totpStep = document.getElementById('totp-step');
  const totpVal = document.getElementById('admin-totp')?.value?.replace(/\s/g,'');
  const signInBtn = document.querySelector('[data-action="adminLogin"]');
  if (!username || !password) { err.textContent = 'Enter username and password.'; return; }
  const body = { username, password };
  if (totpVal) body.totp_code = totpVal;
  const res = await fetch('/api/admin/login',{
    method:'POST', credentials:'include', headers:{'Content-Type':'application/json'},
    body: JSON.stringify(body)
  });
  const data = await res.json();
  if (res.status === 429 && data.locked_until) {
    startLockoutCountdown({
      errId: 'login-error',
      barTrackId: 'login-lockout-bar-track',
      barFillId: 'login-lockout-bar-fill',
      btn: signInBtn,
      btnIdleText: 'Sign In',
      lockedUntil: data.locked_until,
      baseMessage: 'Account locked. Try again in',
    });
    return;
  }
  if (data.require_totp) {
    // Password OK but 2FA needed — show TOTP input
    if (totpStep) totpStep.style.display = 'block';
    err.textContent = 'Enter your 6-digit authenticator code.';
    document.getElementById('admin-totp')?.focus();
    return;
  }
  if (data.token) {
    adminToken = data.token; // memory only — never localStorage, not XSS-stealable
    currentAdminRole = data.role || 'admin';
    currentAdminName = data.name || username;
    currentAdminPermissions = data.permissions || [];
    // role/name/permissions are non-sensitive — safe in localStorage for UI state
    localStorage.setItem('kfs_role', currentAdminRole);
    localStorage.setItem('kfs_admin_name', currentAdminName);
    localStorage.setItem('kfs_permissions', JSON.stringify(currentAdminPermissions));
    localStorage.setItem('kfs_last_login', new Date().toISOString());
    // Store full admin info for 2FA section
    window._currentAdmin = { totp_enabled: !!data.totp_enabled, role: data.role };
    window._adminHasRecoveryContact = !!data.has_recovery_contact;
    window._adminRecoveryPromptDismissed = !!data.recovery_prompt_dismissed;
    err.textContent = '';
    if (totpStep) { totpStep.style.display = 'none'; }
    if (document.getElementById('admin-totp')) document.getElementById('admin-totp').value = '';
    // Refresh CSRF token after login
    try { const r = await fetch('/api/csrf-token'); const d = await r.json(); _csrfToken = d.csrf_token; } catch(e) {}
    showAdminPanel();
  } else {
    err.textContent = data.error || 'Invalid credentials.';
  }
}

function adminLogout() {
  // Tell server to revoke current JTI and refresh cookie
  if (adminToken) {
    fetch('/api/admin/logout', {
      method: 'POST',
      credentials: 'include',
      headers: { 'Authorization': 'Bearer ' + adminToken, 'X-CSRF-Token': _csrfToken || '' }
    }).catch(()=>{});
  }
  adminToken = null;
  currentAdminRole = 'admin';
  currentAdminName = '';
  currentAdminPermissions = [];
  window._adminHasRecoveryContact = false;
  window._adminRecoveryPromptDismissed = false;
  // kfs_token was never in localStorage — only clear UI state keys
  ['kfs_role','kfs_admin_name','kfs_permissions'].forEach(k => localStorage.removeItem(k));
  document.body.classList.remove('kfs-admin-view');
  navigate('home');
}

// ── Admin Forgot Password ───────────────────────────────────────────────────
// Three steps: username -> OTP (email) -> new password.

let _adminFpUsername = null, _adminFpResetToken = null, _adminFpResendTimer = null;

function _adminFpShowBox(id) {
  ['admin-login-box','admin-fp-username-box','admin-fp-otp-box','admin-fp-reset-box','admin-fp-success-box'].forEach(b => {
    const el = document.getElementById(b);
    if (el) el.style.display = b === id ? 'block' : 'none';
  });
}

function adminForgotPasswordStart() {
  _adminFpUsername = null; _adminFpResetToken = null;
  const u = document.getElementById('admin-fp-username'); if (u) u.value = '';
  const o = document.getElementById('admin-fp-otp'); if (o) o.value = '';
  const errEl = document.getElementById('admin-fp-username-error'); if (errEl) errEl.textContent = '';
  _adminFpShowBox('admin-fp-username-box');
  setTimeout(() => document.getElementById('admin-fp-username')?.focus(), 50);
}
function adminFpStart() { adminForgotPasswordStart(); }
function adminFpBackToLogin() { _adminFpShowBox('admin-login-box'); }

async function adminFpSubmitUsername() {
  const username = document.getElementById('admin-fp-username').value.trim();
  const errEl = document.getElementById('admin-fp-username-error');
  const sendBtn = document.querySelector('[data-action="adminFpSubmitUsername"]');
  if (!username) { errEl.textContent = 'Please enter your username'; return; }
  errEl.textContent = '';
  try {
    const r = await fetch('/api/admin/forgot-password/start', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username }), credentials: 'include',
    });
    const d = await r.json().catch(() => null);
    if (!d) { errEl.textContent = 'Server error — please try again'; return; }
    if (r.status === 429 && d.locked_until) {
      startLockoutCountdown({
        errId: 'admin-fp-username-error',
        barTrackId: 'admin-fp-username-lockout-bar-track',
        barFillId: 'admin-fp-username-lockout-bar-fill',
        btn: sendBtn,
        btnIdleText: 'Send code',
        lockedUntil: d.locked_until,
        baseMessage: 'Too many attempts. Try again in',
      });
      return;
    }
    if (!r.ok) { errEl.textContent = d.error || 'Something went wrong'; return; }
    if (d.reason === 'no_contact') {
      errEl.textContent = d.error || 'Your email is not on file yet. Please contact your site admin for assistance.';
      return;
    }

    _adminFpUsername = username;
    _adminFpSetChannelUI(d.channel, d.masked_destination);
    _adminFpShowBox('admin-fp-otp-box');
    _adminFpStartResendCooldown();
    setTimeout(() => document.getElementById('admin-fp-otp')?.focus(), 50);
  } catch (e) {
    errEl.textContent = e.message || 'Could not connect to server';
  }
}

function _adminFpSetChannelUI(channel, maskedDestination) {
  const badge = document.getElementById('admin-fp-channel-badge');
  const text  = document.getElementById('admin-fp-channel-text');
  const sub   = document.getElementById('admin-fp-otp-sub');
  if (!channel) {
    if (badge) badge.style.display = 'none';
    if (sub) sub.textContent = "If we found an email on file, a 6-digit code is on its way.";
    return;
  }
  if (sub) sub.textContent = `We've sent a 6-digit code to ${maskedDestination || 'your email on file'}.`;
  if (badge && text) { text.textContent = 'Sent via email'; badge.style.display = 'inline-flex'; }
}

async function adminFpSubmitOtp() {
  const code = document.getElementById('admin-fp-otp').value.trim();
  const errEl = document.getElementById('admin-fp-otp-error');
  if (!code || code.length !== 6) { errEl.textContent = 'Enter the 6-digit code'; return; }
  errEl.textContent = '';
  try {
    const r = await fetch('/api/admin/forgot-password/verify', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: _adminFpUsername, code }), credentials: 'include',
    });
    const d = await r.json().catch(() => null);
    if (!d) { errEl.textContent = 'Server error — please try again'; return; }
    if (!r.ok) { errEl.textContent = d.error || 'Incorrect code'; return; }

    _adminFpResetToken = d.reset_token;
    const np = document.getElementById('admin-fp-new-password'); if (np) np.value = '';
    const cp = document.getElementById('admin-fp-confirm-password'); if (cp) cp.value = '';
    _adminFpUpdateStrength('');
    _adminFpShowBox('admin-fp-reset-box');
    setTimeout(() => document.getElementById('admin-fp-new-password')?.focus(), 50);
  } catch (e) {
    errEl.textContent = e.message || 'Could not connect to server';
  }
}

function _adminFpStartResendCooldown() {
  const btn = document.getElementById('admin-fp-resend-btn');
  if (!btn) return;
  let seconds = 30;
  btn.disabled = true;
  btn.textContent = `Resend code (${seconds}s)`;
  clearInterval(_adminFpResendTimer);
  _adminFpResendTimer = setInterval(() => {
    seconds -= 1;
    if (seconds <= 0) {
      clearInterval(_adminFpResendTimer);
      btn.disabled = false;
      btn.textContent = 'Resend code';
    } else {
      btn.textContent = `Resend code (${seconds}s)`;
    }
  }, 1000);
}

async function adminFpResendOtp() {
  if (!_adminFpUsername) return;
  const btn = document.getElementById('admin-fp-resend-btn');
  if (btn.disabled) return;
  const errEl = document.getElementById('admin-fp-otp-error');
  errEl.textContent = '';
  try {
    const r = await fetch('/api/admin/forgot-password/start', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: _adminFpUsername }), credentials: 'include',
    });
    const d = await r.json().catch(() => null);
    if (d && r.ok && d.reason === 'no_contact') {
      errEl.style.color = '';
      errEl.textContent = d.error || 'Your email is not on file yet. Please contact your site admin for assistance.';
    } else if (d && r.ok) {
      _adminFpSetChannelUI(d.channel, d.masked_destination);
      errEl.style.color = '#22c55e';
      errEl.textContent = 'A new code has been sent.';
      _adminFpStartResendCooldown();
    } else {
      errEl.style.color = '';
      errEl.textContent = d?.error || 'Could not resend code';
    }
  } catch (e) {
    errEl.textContent = e.message || 'Could not connect to server';
  }
}

function _adminFpUpdateStrength(pw) {
  const bars = document.querySelectorAll('#admin-fp-pw-strength .pw-strength-admin-bar');
  if (!bars.length) return;
  let score = 0;
  if (pw.length >= 8) score++;
  if (/[A-Z]/.test(pw)) score++;
  if (/[0-9]/.test(pw)) score++;
  if (/[^A-Za-z0-9]/.test(pw)) score++;
  const level = score <= 1 ? 'weak' : score <= 3 ? 'medium' : 'strong';
  const litCount = score <= 1 ? 1 : score <= 3 ? 2 : 3;
  bars.forEach((bar, i) => { bar.className = 'pw-strength-admin-bar' + (i < litCount && pw.length ? ` ${level}` : ''); });
}

async function adminFpSubmitReset() {
  const newPw = document.getElementById('admin-fp-new-password').value;
  const confirmPw = document.getElementById('admin-fp-confirm-password').value;
  const errEl = document.getElementById('admin-fp-reset-error');
  errEl.textContent = '';
  if (newPw !== confirmPw) { errEl.textContent = 'Passwords do not match'; return; }
  const isStrong = newPw.length >= 8 && /[A-Z]/.test(newPw) && /[0-9]/.test(newPw) && /[^A-Za-z0-9]/.test(newPw);
  if (!isStrong) { errEl.textContent = 'Password must be ≥8 chars, with 1 uppercase, 1 number, 1 special character'; return; }

  try {
    const r = await fetch('/api/admin/forgot-password/reset', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: _adminFpUsername, reset_token: _adminFpResetToken, newPassword: newPw }),
      credentials: 'include',
    });
    const d = await r.json().catch(() => null);
    if (!d) { errEl.textContent = 'Server error — please try again'; return; }
    if (!r.ok) { errEl.textContent = d.error || 'Could not update password'; return; }

    _adminFpUsername = null; _adminFpResetToken = null;
    _adminFpShowBox('admin-fp-success-box');
  } catch (e) {
    errEl.textContent = e.message || 'Could not connect to server';
  }
}

// ── Admin recovery contact info (banner + modal) ────────────────────────────

function dismissAdminRecoveryBanner() {
  const banner = document.getElementById('admin-recovery-banner');
  if (banner) banner.classList.remove('show');
  window._adminRecoveryPromptDismissed = true;
  fetch('/api/admin/contact-info/dismiss-prompt', {
    method: 'POST',
    headers: { 'Authorization': 'Bearer ' + adminToken, 'X-CSRF-Token': _csrfToken || '' },
    credentials: 'include',
  }).catch(() => {});
}

async function openAdminContactInfoModal() {
  const modal = document.getElementById('admin-contact-info-modal');
  const errEl = document.getElementById('admin-ci-error');
  const okEl  = document.getElementById('admin-ci-ok');
  if (errEl) errEl.textContent = '';
  if (okEl) okEl.style.display = 'none';
  try {
    const r = await fetch('/api/admin/contact-info', {
      headers: { 'Authorization': 'Bearer ' + adminToken }, credentials: 'include',
    });
    const d = await r.json().catch(() => ({}));
    document.getElementById('admin-ci-email').value = d.email || '';
    document.getElementById('admin-ci-phone').value = d.phone || '';
  } catch (e) { /* non-fatal — leave fields blank */ }
  if (modal) modal.classList.add('open');
}
function closeAdminContactInfoModal() {
  document.getElementById('admin-contact-info-modal')?.classList.remove('open');
}

async function saveAdminContactInfo() {
  const email = document.getElementById('admin-ci-email').value.trim();
  const phone = document.getElementById('admin-ci-phone').value.trim();
  const errEl = document.getElementById('admin-ci-error');
  const okEl  = document.getElementById('admin-ci-ok');
  errEl.textContent = ''; okEl.style.display = 'none';
  if (!email) { errEl.textContent = 'Please provide an email for account recovery'; return; }
  try {
    const r = await fetch('/api/admin/contact-info', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + adminToken, 'X-CSRF-Token': _csrfToken || '' },
      body: JSON.stringify({ email, phone }),
      credentials: 'include',
    });
    const d = await r.json().catch(() => null);
    if (!r.ok) { errEl.textContent = (d && d.error) || 'Could not save contact info'; return; }
    okEl.style.display = 'block';
    okEl.textContent = 'Saved! Your recovery email is now up to date.';
    window._adminHasRecoveryContact = !!email;
    const banner = document.getElementById('admin-recovery-banner');
    if (banner) banner.classList.remove('show');
    setTimeout(closeAdminContactInfoModal, 900);
  } catch (e) {
    errEl.textContent = e.message || 'Could not connect to server';
  }
}


// ── DASHBOARD ─────────────────────────────────────────────────────────────────
async function loadDashboard() {
  const loading = document.getElementById('dashboard-loading');
  if (loading) loading.style.display = 'block';

  // Greeting
  const hour = new Date().getHours();
  const greet = hour < 12 ? 'Good morning' : hour < 17 ? 'Good afternoon' : 'Good evening';
  const greetEl = document.getElementById('dashboard-greeting');
  const subEl   = document.getElementById('dashboard-subtitle');
  if (greetEl) greetEl.textContent = greet + (currentAdminName ? ', ' + currentAdminName.split(' ')[0] : '');
  if (subEl)   subEl.textContent   = "Here's what's happening at KFS";

  // Recovery contact banner — show only if admin has no email on file
  // and hasn't dismissed the prompt.
  const recoveryBanner = document.getElementById('admin-recovery-banner');
  if (recoveryBanner) {
    const shouldShow = !window._adminHasRecoveryContact && !window._adminRecoveryPromptDismissed;
    recoveryBanner.classList.toggle('show', shouldShow);
  }

  // Hide cards the sub-admin can't access
  const cardMap = { blogs:'db-stat-blogs', events:'db-stat-events', members:'db-stat-members', movies:'db-stat-films', analytics:'db-stat-traffic', collaborate:'db-stat-collabs' };
  Object.entries(cardMap).forEach(([sec, cardId]) => {
    const el = document.getElementById(cardId);
    if (el) el.style.display = hasPermission(sec) ? '' : 'none';
  });

  const setVal = (id, v) => { const el = document.getElementById(id); if (el) el.textContent = v; };

  try {
    const results = await Promise.allSettled([
      hasPermission('blogs')       ? apiFetch('/api/admin/blogs')            : Promise.resolve(null),
      hasPermission('events')      ? apiFetch('/api/events')                 : Promise.resolve(null),
      hasPermission('members')     ? apiFetch('/api/members')                : Promise.resolve(null),
      hasPermission('movies')      ? apiFetch('/api/admin/movies')           : Promise.resolve(null),
      hasPermission('analytics')   ? apiFetch('/api/admin/analytics/traffic?range=7d') : Promise.resolve(null),
      hasPermission('collaborate') ? fetch('/api/collaborate').then(r=>r.json()).catch(()=>null) : Promise.resolve(null),
    ]);
    const [blogsR, eventsR, membersR, filmsR, trafficR, collabsR] = results.map(r => r.status === 'fulfilled' ? r.value : null);

    if (blogsR)   setVal('db-val-blogs',   blogsR.length   ?? '—');
    if (eventsR)  setVal('db-val-events',  eventsR.length  ?? '—');
    if (membersR) setVal('db-val-members', membersR.length ?? '—');
    if (filmsR)   setVal('db-val-films',   filmsR.length   ?? '—');
    if (trafficR) setVal('db-val-traffic', (trafficR.today ?? 0).toLocaleString());
    if (collabsR) {
      const collabCard = document.getElementById('db-stat-collabs');
      if (collabCard && hasPermission('collaborate')) {
        collabCard.style.display = '';
        setVal('db-val-collabs', (Array.isArray(collabsR) ? collabsR.length : 0));
      }
    }
  } catch(e) {
    if (subEl) subEl.textContent = 'Some stats could not be loaded.';
  }
  if (loading) loading.style.display = 'none';
}
window.loadDashboard = loadDashboard;

// ── STYLED CONFIRMATION MODAL (replaces browser confirm()) ────────────────────
// Usage: const ok = await kfsConfirm({ title, msg, okLabel? })
function kfsConfirm({ title='Delete item?', msg='', okLabel='Delete' } = {}) {
  return new Promise(resolve => {
    const modal  = document.getElementById('kfs-confirm-modal');
    const titleEl = document.getElementById('kfs-confirm-title');
    const msgEl  = document.getElementById('kfs-confirm-msg');
    const okBtn  = document.getElementById('kfs-confirm-ok');
    const cancelBtn = document.getElementById('kfs-confirm-cancel');
    if (!modal) { resolve(window.confirm(msg || title)); return; }
    if (titleEl) titleEl.textContent = title;
    if (msgEl)   msgEl.innerHTML     = msg;
    if (okBtn)   okBtn.textContent   = okLabel;
    modal.classList.add('open');
    function cleanup(result) {
      modal.classList.remove('open');
      okBtn.removeEventListener('click', onOk);
      cancelBtn.removeEventListener('click', onCancel);
      resolve(result);
    }
    const onOk     = () => cleanup(true);
    const onCancel = () => cleanup(false);
    okBtn.addEventListener('click', onOk);
    cancelBtn.addEventListener('click', onCancel);
  });
}
window.kfsConfirm = kfsConfirm;

// ── CONFIRM MODAL (member portal actions) ─────────────────────────────────────
// showConfirmModal(msg, onConfirm, onCancel?, okLabel?, cancelLabel?)
// Reuses kfs-confirm-modal DOM with a neutral OK button for non-destructive confirms.
// showConfirmModal(msg, onConfirm, onCancel?, okLabel?, cancelLabel?, okStyle?)
// okStyle: 'danger' for red destructive actions, default is indigo accent
function showConfirmModal(msg, onConfirm, onCancel, okLabel = 'Confirm', cancelLabel = 'Cancel', okStyle = 'accent') {
  return new Promise(resolve => {
    const modal     = document.getElementById('kfs-confirm-modal');
    const titleEl   = document.getElementById('kfs-confirm-title');
    const msgEl     = document.getElementById('kfs-confirm-msg');
    const okBtn     = document.getElementById('kfs-confirm-ok');
    const cancelBtn = document.getElementById('kfs-confirm-cancel');
    const iconEl    = document.getElementById('kfs-confirm-icon');
    if (!modal) {
      const confirmed = window.confirm(msg);
      if (confirmed && onConfirm) onConfirm();
      else if (!confirmed && onCancel) onCancel();
      resolve(confirmed);
      return;
    }
    const isDanger = okStyle === 'danger';
    const btnBg    = isDanger ? '#f85149' : 'var(--accent,#6366f1)';
    const iconBg   = isDanger ? 'rgba(248,81,73,.12)' : 'rgba(99,102,241,.15)';
    const iconClr  = isDanger ? '#f85149' : '#818cf8';
    const iconSvg  = isDanger
      ? `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="${iconClr}" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14H6L5 6"/><path d="M10 11v6M14 11v6"/><path d="M9 6V4h6v2"/></svg>`
      : `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="${iconClr}" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>`;

    if (titleEl) titleEl.textContent = '';
    if (msgEl)   msgEl.innerHTML = msg;
    if (okBtn)   { okBtn.textContent = okLabel; okBtn.style.background = btnBg; okBtn.style.color = '#fff'; }
    if (cancelBtn) cancelBtn.textContent = cancelLabel;
    if (iconEl)  { iconEl.style.background = iconBg; iconEl.innerHTML = iconSvg; }
    modal.classList.add('open');
    function cleanup(confirmed) {
      modal.classList.remove('open');
      // Reset to default (indigo/info) state
      if (okBtn)   { okBtn.textContent = 'Confirm'; okBtn.style.background = '#6366f1'; okBtn.style.color = '#fff'; }
      if (cancelBtn) cancelBtn.textContent = 'Cancel';
      if (titleEl)  titleEl.textContent = 'Are you sure?';
      if (iconEl)  {
        iconEl.style.background = 'rgba(99,102,241,.15)';
        iconEl.innerHTML = `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#818cf8" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>`;
      }
      okBtn.removeEventListener('click', onOk);
      cancelBtn.removeEventListener('click', onNo);
      if (confirmed && onConfirm) onConfirm();
      else if (!confirmed && onCancel) onCancel();
      resolve(confirmed);
    }
    const onOk = () => cleanup(true);
    const onNo = () => cleanup(false);
    okBtn.addEventListener('click', onOk);
    cancelBtn.addEventListener('click', onNo);
  });
}
window.showConfirmModal = showConfirmModal;

// ── UNSAVED CHANGES GUARD ─────────────────────────────────────────────────────
// Usage: const discard = await kfsUnsavedGuard()
function kfsUnsavedGuard() {
  return new Promise(resolve => {
    const modal   = document.getElementById('kfs-unsaved-modal');
    const stay    = document.getElementById('kfs-unsaved-stay');
    const discard = document.getElementById('kfs-unsaved-discard');
    if (!modal) { resolve(true); return; }
    modal.classList.add('open');
    function cleanup(result) {
      modal.classList.remove('open');
      stay.removeEventListener('click', onStay);
      discard.removeEventListener('click', onDiscard);
      resolve(result);
    }
    const onStay    = () => cleanup(false);
    const onDiscard = () => cleanup(true);
    stay.addEventListener('click', onStay);
    discard.addEventListener('click', onDiscard);
  });
}
window.kfsUnsavedGuard = kfsUnsavedGuard;

// ── INLINE EDIT HELPER ────────────────────────────────────────────────────────
// makeInlineEditable(cell, { onSave(newVal) })
// Call from the row-render helpers — just wrap the display cell.
function makeInlineEditable(cell, { onSave, type='text', validate } = {}) {
  cell.classList.add('inline-editable');
  cell.title = 'Click to edit';
  cell.addEventListener('click', function startEdit(e) {
    if (cell.querySelector('.inline-edit-input')) return; // already editing
    const originalText = cell.textContent.trim();
    cell.removeEventListener('click', startEdit);
    const input = document.createElement('input');
    input.className = 'inline-edit-input';
    input.type  = type;
    input.value = originalText;
    cell.textContent = '';
    cell.appendChild(input);
    input.focus();
    input.select();
    async function commit() {
      const newVal = input.value.trim();
      if (newVal === originalText) { cell.textContent = originalText; cell.addEventListener('click', startEdit); return; }
      if (validate && !validate(newVal)) { input.classList.add('error'); input.focus(); return; }
      cell.textContent = newVal + ' …';
      try {
        await onSave(newVal);
        cell.textContent = newVal;
      } catch(err) {
        cell.textContent = originalText;
        console.error('[inline-edit] save failed', err);
      }
      cell.addEventListener('click', startEdit);
    }
    input.addEventListener('blur',  commit);
    input.addEventListener('keydown', e => {
      if (e.key === 'Enter') { e.preventDefault(); commit(); }
      if (e.key === 'Escape') { cell.textContent = originalText; cell.addEventListener('click', startEdit); }
    });
  });
}
window.makeInlineEditable = makeInlineEditable;

// Attaches inline-edit to the relevant cells in a rendered tbody
function _attachInlineEdits(section, tbody) {
  if (!tbody) return;
  if (section === 'blogs') {
    tbody.querySelectorAll('tr[data-id]').forEach(row => {
      const id = row.dataset.id;
      // Col index 2 = title (0=checkbox, 1=cover, 2=title)
      const titleCell = row.cells[2];
      if (titleCell) {
        makeInlineEditable(titleCell, {
          onSave: async (val) => {
            const fd = new FormData();
            fd.append('title', val);
            const res = await fetch('/api/admin/blogs/'+id, { method:'PUT', credentials:'include', headers:{'Authorization':'Bearer '+adminToken,'X-CSRF-Token':_csrfToken||''}, body:fd });
            if (!res.ok) throw new Error('save failed');
            window._allBlogsCache = null;
          }
        });
      }
    });
  }
  if (section === 'events') {
    tbody.querySelectorAll('tr[data-id]').forEach(row => {
      const id = row.dataset.id;
      // Col 0=title, col 1=date, col 3=location
      const titleCell = row.cells[0];
      const dateCell  = row.cells[1];
      if (titleCell) {
        makeInlineEditable(titleCell, {
          onSave: async (val) => {
            const fd = new FormData(); fd.append('title', val);
            const res = await fetch('/api/admin/events/'+id, { method:'PUT', credentials:'include', headers:{'Authorization':'Bearer '+adminToken,'X-CSRF-Token':_csrfToken||''}, body:fd });
            if (!res.ok) throw new Error('save failed');
          }
        });
      }
      if (dateCell) {
        makeInlineEditable(dateCell, {
          type: 'date',
          onSave: async (val) => {
            const fd = new FormData(); fd.append('event_date', val);
            const res = await fetch('/api/admin/events/'+id, { method:'PUT', credentials:'include', headers:{'Authorization':'Bearer '+adminToken,'X-CSRF-Token':_csrfToken||''}, body:fd });
            if (!res.ok) throw new Error('save failed');
          }
        });
      }
    });
  }
}

function showAdminPanel() {
  currentAdminRole = localStorage.getItem('kfs_role') || 'admin';
  currentAdminName = localStorage.getItem('kfs_admin_name') || '';
  try { currentAdminPermissions = JSON.parse(localStorage.getItem('kfs_permissions') || '[]'); } catch { currentAdminPermissions = []; }
  document.body.classList.add('kfs-admin-view');

  document.querySelectorAll('.page').forEach(p=>p.classList.remove('active'));
  document.getElementById('admin-login').classList.remove('active');
  document.getElementById('admin-panel').classList.add('active');

  // Update URL to /admin so the address bar reflects the admin panel
  if (window.location.pathname !== '/admin') {
    history.pushState({ page: 'admin' }, '', '/admin');
  }

  const nameEl = document.getElementById('sidebar-admin-name');
  const roleEl = document.getElementById('sidebar-admin-role');
  const lastEl = document.getElementById('sidebar-last-login');
  if (nameEl) nameEl.textContent = currentAdminName || 'Admin';
  if (roleEl) roleEl.textContent = currentAdminRole === 'master' ? 'Master' : 'Admin';
  if (lastEl) {
    const raw = localStorage.getItem('kfs_last_login');
    if (raw) {
      try {
        const d = new Date(raw);
        const fmt = d.toLocaleString('en-IN', { day:'numeric', month:'short', hour:'2-digit', minute:'2-digit', hour12:true });
        lastEl.textContent = 'Last login: ' + fmt;
      } catch { lastEl.textContent = ''; }
    } else {
      lastEl.textContent = '';
    }
  }

  // Show/hide each sidebar item based on permissions
  document.querySelectorAll('.admin-sidebar-item[data-section]').forEach(el => {
    const sec = el.dataset.section;
    const masterOnly = ['admins','activity'].includes(sec);
    const alwaysVisible = ['change-password','two-factor'].includes(sec);
    if (masterOnly) {
      el.style.display = currentAdminRole === 'master' ? 'flex' : 'none';
    } else if (alwaysVisible) {
      el.style.display = 'flex'; // always show, regardless of permissions
    } else {
      el.style.display = hasPermission(sec) ? 'flex' : 'none';
    }
  });

  // Navigate to dashboard (if permitted) or first allowed section
  const firstAllowed = hasPermission('dashboard') ? 'dashboard' : (ALL_SECTIONS.filter(s => s !== 'change-password').find(s => hasPermission(s)) || 'blogs');
  loadAdminData(firstAllowed);
  document.querySelectorAll('.admin-section').forEach(s=>s.classList.remove('active'));
  const secEl = document.getElementById('section-'+firstAllowed);
  if (secEl) secEl.classList.add('active');
  document.querySelectorAll('.admin-sidebar-item').forEach(i=>i.classList.remove('active'));
  const sideEl = document.querySelector(`[data-section="${firstAllowed}"]`);
  if (sideEl) sideEl.classList.add('active');
}

// ══════════════════════════════════════════════════════════
// GLOBAL ADMIN SEARCH
// ══════════════════════════════════════════════════════════
let _searchDebounce = null;
let _searchActiveIndex = -1;
let _searchFlatItems = [];
let _searchDidYouMean = [];

const ADMIN_SEARCH_ICONS = {
  section: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/></svg>',
  member: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg>',
  event: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="18" rx="2"/><line x1="16" y1="2" x2="16" y2="6"/><line x1="8" y1="2" x2="8" y2="6"/><line x1="3" y1="10" x2="21" y2="10"/></svg>',
  blog: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 20h9"/><path d="M16.5 3.5a2.121 2.121 0 0 1 3 3L7 19l-4 1 1-4L16.5 3.5z"/></svg>',
  movie: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="2" width="20" height="20" rx="2.18"/><line x1="7" y1="2" x2="7" y2="22"/><line x1="17" y1="2" x2="17" y2="22"/><line x1="2" y1="12" x2="22" y2="12"/></svg>',
  donor: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20.84 4.61a5.5 5.5 0 0 0-7.78 0L12 5.67l-1.06-1.06a5.5 5.5 0 0 0-7.78 7.78l1.06 1.06L12 21.23l7.78-7.78 1.06-1.06a5.5 5.5 0 0 0 0-7.78z"/></svg>',
  admin: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>',
};

// Accent colors per result type for the icon background
const ADMIN_SEARCH_ICON_BG = {
  section: 'rgba(139,92,246,.15)',
  member:  'rgba(59,130,246,.15)',
  event:   'rgba(234,179,8,.12)',
  blog:    'rgba(34,197,94,.12)',
  movie:   'rgba(239,68,68,.12)',
  donor:   'rgba(236,72,153,.12)',
  admin:   'rgba(255,255,255,.06)',
};
const ADMIN_SEARCH_ICON_COLOR = {
  section: '#a78bfa',
  member:  '#60a5fa',
  event:   '#facc15',
  blog:    '#4ade80',
  movie:   '#f87171',
  donor:   '#f472b6',
  admin:   '#9ca3af',
};

const ADMIN_SEARCH_TYPE_LABELS = {
  section: 'Go to',
  member: 'Members',
  event: 'Events',
  blog: 'Blog Posts',
  movie: 'Films',
  donor: 'Donors',
  admin: 'Admin Accounts',
};

function openAdminSearch() {
  const modal = document.getElementById('admin-search-modal');
  modal.classList.add('open');
  const input = document.getElementById('admin-search-input');
  input.value = '';
  document.getElementById('admin-search-results').innerHTML = `
    <div style="padding:36px 16px;text-align:center;color:#444;font-size:13px">Start typing to search across the admin panel</div>`;
  _searchActiveIndex = -1;
  _searchFlatItems = [];
  _searchDidYouMean = [];
  setTimeout(() => input.focus(), 50);
}

function closeAdminSearch() {
  document.getElementById('admin-search-modal').classList.remove('open');
}

function _adminSearchInputHandler(e) {
  const q = e.target.value.trim();
  clearTimeout(_searchDebounce);
  if (q.length < 2) {
    document.getElementById('admin-search-results').innerHTML = `
      <div style="padding:36px 16px;text-align:center;color:#444;font-size:13px">Start typing to search</div>`;
    _searchFlatItems = [];
    _searchActiveIndex = -1;
    _searchDidYouMean = [];
    return;
  }
  _searchDebounce = setTimeout(() => _runAdminSearch(q), 200);
}

async function _runAdminSearch(q) {
  const resultsEl = document.getElementById('admin-search-results');
  resultsEl.innerHTML = `<div style="padding:36px 16px;text-align:center;color:#444;font-size:13px">Searching…</div>`;
  let data;
  try {
    data = await apiFetch('/api/admin/search?q=' + encodeURIComponent(q));
  } catch (e) {
    resultsEl.innerHTML = `<div style="padding:36px 16px;text-align:center;color:#444;font-size:13px">Search failed — try again.</div>`;
    return;
  }

  // Helper: build a colored icon box for a result type
  function _searchIconBox(type, image) {
    const bg = ADMIN_SEARCH_ICON_BG[type] || 'rgba(255,255,255,.05)';
    const color = ADMIN_SEARCH_ICON_COLOR[type] || '#666';
    const svg = ADMIN_SEARCH_ICONS[type] || ADMIN_SEARCH_ICONS.section;
    if (image) {
      return `<img src="${image}" alt="" style="width:34px;height:34px;border-radius:8px;object-fit:cover;flex-shrink:0">`;
    }
    return `<div style="width:34px;height:34px;border-radius:8px;background:${bg};display:flex;align-items:center;justify-content:center;color:${color};flex-shrink:0">${svg}</div>`;
  }

  if (!data || (!data.sections.length && !data.results.length)) {
    const dym = (data && data.didYouMean) || [];
    if (dym.length) {
      _searchDidYouMean = dym;
      const chips = dym.map((item, i) => {
        const bg = ADMIN_SEARCH_ICON_BG[item.type] || 'rgba(255,255,255,.05)';
        const color = ADMIN_SEARCH_ICON_COLOR[item.type] || '#888';
        const svg = ADMIN_SEARCH_ICONS[item.type] || ADMIN_SEARCH_ICONS.section;
        const typeLabel = ADMIN_SEARCH_TYPE_LABELS[item.type] || '';
        return `<div class="admin-search-dym-chip" onclick="_adminSearchDidYouMean(${i})">
          <div style="width:26px;height:26px;border-radius:7px;background:${bg};display:flex;align-items:center;justify-content:center;color:${color};flex-shrink:0">${svg}</div>
          <div style="flex:1;min-width:0">
            <div style="font-size:13px;font-weight:500;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${subtitle_escape(item.text)}</div>
            ${typeLabel ? `<div style="font-size:11px;color:#555;margin-top:1px">${subtitle_escape(typeLabel)}</div>` : ''}
          </div>
          <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" style="color:#444;flex-shrink:0"><polyline points="9 18 15 12 9 6"/></svg>
        </div>`;
      }).join('');
      resultsEl.innerHTML = `<div style="padding:18px 10px 10px">
        <div style="font-size:11.5px;color:#555;padding:0 4px 10px;letter-spacing:.02em">No matches for <span style="color:#777">“${subtitle_escape(q)}”</span> — did you mean:</div>
        <div style="display:flex;flex-direction:column;gap:5px">${chips}</div>
      </div>`;
    } else {
      resultsEl.innerHTML = `<div style="padding:36px 16px;text-align:center">
        <div style="font-size:13px;color:#555">No results for <span style="color:#777">“${subtitle_escape(q)}”</span></div>
        <div style="font-size:11.5px;color:#444;margin-top:6px">Try different keywords or check spelling</div>
      </div>`;
    }
    _searchFlatItems = [];
    _searchActiveIndex = -1;
    return;
  }

  const groups = {};
  data.sections.forEach(s => { (groups['section'] = groups['section'] || []).push(s); });
  data.results.forEach(r => { (groups[r.type] = groups[r.type] || []).push(r); });

  const order = ['section', 'member', 'event', 'blog', 'movie', 'donor', 'admin'];
  _searchFlatItems = [];
  let html = '';
  order.forEach(type => {
    const items = groups[type];
    if (!items || !items.length) return;
    const label = ADMIN_SEARCH_TYPE_LABELS[type] || type;
    const color = ADMIN_SEARCH_ICON_COLOR[type] || '#555';
    html += `<div style="font-size:9.5px;letter-spacing:.13em;text-transform:uppercase;color:${color};padding:12px 12px 4px;font-weight:700;opacity:.7">${label}</div>`;
    items.forEach(item => {
      const idx = _searchFlatItems.length;
      _searchFlatItems.push(item);
      const iconBox = _searchIconBox(item.type, item.image);
      const title = subtitle_escape((item.title || item.label || '').toString());
      const subtitle = item.subtitle
        ? `<div style="font-size:11.5px;color:#555;margin-top:1px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${subtitle_escape(item.subtitle)}</div>`
        : '';
      html += `<div class="admin-search-row" data-idx="${idx}" onclick="_adminSearchSelect(${idx})" style="display:flex;align-items:center;gap:10px;padding:7px 10px;margin:0 2px;cursor:pointer">
        ${iconBox}
        <div style="flex:1;min-width:0">
          <div style="font-size:13.5px;font-weight:500;color:var(--white);white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${title}</div>
          ${subtitle}
        </div>
        <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" style="color:#444;flex-shrink:0"><polyline points="9 18 15 12 9 6"/></svg>
      </div>`;
    });
  });

  resultsEl.innerHTML = html;
  _searchActiveIndex = -1;
}

function subtitle_escape(s) {
  return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
}

function _adminSearchKeyHandler(e) {
  if (e.key === 'Escape') { closeAdminSearch(); return; }
  if (!_searchFlatItems.length) return;
  if (e.key === 'ArrowDown') {
    e.preventDefault();
    _searchActiveIndex = Math.min(_searchActiveIndex + 1, _searchFlatItems.length - 1);
    _highlightSearchRow();
  } else if (e.key === 'ArrowUp') {
    e.preventDefault();
    _searchActiveIndex = Math.max(_searchActiveIndex - 1, 0);
    _highlightSearchRow();
  } else if (e.key === 'Enter') {
    e.preventDefault();
    if (_searchActiveIndex >= 0) _adminSearchSelect(_searchActiveIndex);
    else if (_searchFlatItems.length) _adminSearchSelect(0);
  }
}

function _highlightSearchRow() {
  document.querySelectorAll('.admin-search-row').forEach(el => {
    const isActive = Number(el.dataset.idx) === _searchActiveIndex;
    el.classList.toggle('kbd-active', isActive);
    if (isActive) el.scrollIntoView({ block: 'nearest' });
  });
}

function _adminSearchSelect(idx) {
  const item = _searchFlatItems[idx];
  if (!item) return;
  closeAdminSearch();
  if (item.type === 'section') {
    showAdminSection(item.id);
    return;
  }
  goToAdminRecord(item.type, item.id);
}

// Handles a "Did you mean" suggestion click on a zero-result search.
function _adminSearchDidYouMean(idx) {
  const dym = _searchDidYouMean && _searchDidYouMean[idx];
  if (!dym) return;
  closeAdminSearch();
  if (dym.type === 'section') {
    showAdminSection(dym.id);
    return;
  }
  goToAdminRecord(dym.type, dym.id);
}

// Navigates to the right section and scrolls/highlights the matching row.
const ADMIN_RECORD_MAP = {
  member: { section: 'members', tbody: 'admin-members-tbody' },
  event:  { section: 'events',  tbody: 'admin-events-tbody' },
  blog:   { section: 'blogs',   tbody: 'admin-blogs-tbody' },
  movie:  { section: 'movies',  tbody: 'admin-movies-tbody' },
  donor:  { section: 'payment-analytics', tbody: null },
  admin:  { section: 'admins',  tbody: 'admins-tbody' },
};

function goToAdminRecord(type, id) {
  const map = ADMIN_RECORD_MAP[type];
  if (!map) return;
  showAdminSection(map.section);
  if (!map.tbody) return;
  setTimeout(() => {
    const row = document.querySelector(`#${map.tbody} tr[data-id="${id}"]`);
    if (row) {
      row.scrollIntoView({ behavior: 'smooth', block: 'center' });
      row.style.outline = '2px solid #4ade80';
      row.style.outlineOffset = '-1px';
      setTimeout(() => { row.style.outline = ''; }, 2000);
    }
  }, 400);
}

document.addEventListener('keydown', (e) => {
  const isK = e.key === 'k' || e.key === 'K';
  if (!(e.metaKey || e.ctrlKey) || !isK) return;
  // Only take over Cmd/Ctrl+K while the admin panel is open — otherwise let
  // the public-site search shortcut (openSearch) handle it as before.
  const adminPanel = document.getElementById('admin-panel');
  if (!adminPanel || !adminPanel.classList.contains('active')) return;
  e.preventDefault();
  e.stopImmediatePropagation();
  const modal = document.getElementById('admin-search-modal');
  if (modal) {
    if (modal.classList.contains('open')) closeAdminSearch();
    else openAdminSearch();
  }
});

function showAdminSection(name) {
  // Camera stays running (and the browser's camera indicator stays lit) if
  // the admin switches tabs mid-scan without hitting "← Back" first — stop
  // it explicitly whenever we're navigating to any section other than
  // Attendance.
  if (name !== 'attendance' && typeof stopAttendanceCamera === 'function') stopAttendanceCamera();
  document.querySelectorAll('.admin-section').forEach(s=>s.classList.remove('active'));
  document.getElementById('section-'+name).classList.add('active');
  document.querySelectorAll('.admin-sidebar-item').forEach(i=>i.classList.remove('active'));
  document.querySelector(`[data-section="${name}"]`)?.classList.add('active');
  loadAdminData(name);
}

async function loadAdminData(name) {
  if (name==='themes') { loadThemes(); return; }
  if (name==='scanner') { loadScannerSection(); return; }
  if (name==='attendance') { loadAttendanceSection(); return; }
  if (name==='two-factor') { tfa_initSection(); return; }
  if (name==='dashboard') { loadDashboard(); return; }
  if (name==='blogs') {
    const [blogs, analytics] = await Promise.all([
      apiFetch('/api/admin/blogs'),
      apiFetch('/api/admin/blogs/analytics'),
    ]);

    // ── Populate analytics strip ──
    if (analytics) {
      const el = (id, val) => { const e = document.getElementById(id); if (e) e.textContent = val; };
      el('stat-total-views',   analytics.total_views ?? 0);
      el('stat-published',     analytics.published_count ?? 0);
      el('stat-drafts',        analytics.draft_count ?? 0);
      el('stat-top-post',      analytics.top_post ? analytics.top_post.title : '—');
      el('stat-top-post-views', analytics.top_post ? `${analytics.top_post.view_count || 0} views` : '');
    }

    const tbody = document.getElementById('admin-blogs-tbody');
    if (blogs === null) { tbody.innerHTML = `<tr><td colspan="6" style="text-align:center;padding:40px;color:#e74c3c">Failed to load — check the error bar above.<\/td><\/tr>`; return; }
    if (!blogs.length) { tbody.innerHTML = `<tr><td colspan="6" style="text-align:center;padding:40px;color:var(--grey)">No posts yet. Create your first post!<\/td><\/tr>`; return; }

    // Build a view_count map from analytics (more up-to-date, sorted by views)
    const viewMap = {};
    if (analytics && analytics.blogs) analytics.blogs.forEach(b => { viewMap[b.id] = b.view_count || 0; });

    tbody.innerHTML = blogs.map(b=>{ const bJson=JSON.stringify(b).replace(/"/g,'&quot;'); return `<tr data-id="${b.id}">
      <td><input type="checkbox" class="bulk-cb" data-id="${b.id}" onchange="updateBulkBar('blogs')"><\/td>
      <td>${b.cover_image?`<img src="${b.cover_image}" alt="">`:'—'}<\/td>
      <td style="font-weight:500">${b.title}<\/td>
      <td><span class="tag ${b.published?'upcoming':''}">${b.published?'Published':'Draft'}<\/span><\/td>
      <td style="color:var(--grey);font-variant-numeric:tabular-nums">${(viewMap[b.id] ?? b.view_count ?? 0).toLocaleString()}<\/td>
      <td style="color:var(--grey)">${b.created_at?new Date(b.created_at).toLocaleDateString():''}<\/td>
      <td><div class="action-btns">
        <button class="btn-sm" onclick="editBlog(${bJson})">Edit<\/button>
        <button class="btn-sm" onclick="toggleBlogPublished('${b.id}',${b.published})" title="${b.published?'Unpublish':'Publish'}" style="${b.published?'background:rgba(245,158,11,.12);color:#f59e0b;border-color:rgba(245,158,11,.25)':'background:rgba(34,197,94,.1);color:#22c55e;border-color:rgba(34,197,94,.25)'}">${b.published?'Unpublish':'Publish'}<\/button>
        <button class="btn-sm danger" onclick="deleteBlog('${b.id}')">Delete<\/button>
      <\/div><\/td>
    <\/tr>`; }).join('');
    _attachInlineEdits('blogs', tbody);
  }
  else if (name==='events') {
    loadEventsWithRegs();
  }
  else if (name==='forms') {
    loadStandaloneFormsList();
  }
  else if (name==='members') {
    const members = await apiFetch('/api/admin/members');
    const tbody = document.getElementById('admin-members-tbody');
    // Reset search + filters
    const searchEl = document.getElementById('member-admin-search');
    if (searchEl) searchEl.value = '';
    const clearBtn = document.getElementById('member-search-clear-btn');
    if (clearBtn) clearBtn.classList.remove('visible');
    ['mf-batch','mf-role','mf-status','mf-portal'].forEach(id => {
      const el = document.getElementById(id); if (el) el.value = '';
      if (el) el.classList.remove('active');
    });
    const resetBtn = document.getElementById('mf-reset-btn');
    if (resetBtn) resetBtn.classList.remove('visible');
    if (!members || !members.length) { tbody.innerHTML = `<tr><td colspan="7" style="text-align:center;padding:40px;color:var(--grey)">No members yet.<\/td><\/tr>`; return; }
    // Cache for client-side filtering
    window._allAdminMembers = members;
    // Populate batch dropdown with unique non-empty batches
    const batchSel = document.getElementById('mf-batch');
    if (batchSel) {
      const batches = [...new Set(members.map(m => m.batch).filter(Boolean))].sort();
      batchSel.innerHTML = `<option value="">All Batches<\/option>` + batches.map(b => `<option value="${b}">${b}<\/option>`).join('');
    }
    renderAdminMembersTable(members);
  }
  else if (name==='testimonials') {
    const testimonials = await apiFetch('/api/testimonials');
    const tbody = document.getElementById('admin-testimonials-tbody');
    if (!testimonials || !testimonials.length) { tbody.innerHTML = `<tr><td colspan="4" style="text-align:center;padding:40px;color:var(--grey)">No testimonials yet.<\/td><\/tr>`; return; }
    tbody.innerHTML = testimonials.map(t=>{ const tJson=JSON.stringify(t).replace(/"/g,'&quot;'); return `<tr>
      <td>${t.photo?`<img src="${t.photo}" alt="" style="border-radius:50%">`:svgPerson(16)}<\/td>
      <td style="font-weight:500">${t.name}<\/td>
      <td style="max-width:300px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--grey)">"${t.quote}"<\/td>
      <td><div class="action-btns">
        <button class="btn-sm" onclick="editTestimonial(${tJson})">Edit<\/button>
        <button class="btn-sm danger" onclick="deleteTestimonial('${t.id}')">Delete<\/button>
      <\/div><\/td>
    <\/tr>`; }).join('');
  }
  else if (name==='achievements') {
    const achievements = await apiFetch('/api/achievements');
    const tbody = document.getElementById('admin-achievements-tbody');
    if (!achievements || !achievements.length) { tbody.innerHTML = `<tr><td colspan="4" style="text-align:center;padding:40px;color:var(--grey)">No achievements yet.<\/td><\/tr>`; return; }
    tbody.innerHTML = achievements.map(a=>{ const aJson=JSON.stringify(a).replace(/"/g,'&quot;'); return `<tr>
      
      <td style="font-weight:500">${a.title}<\/td>
      <td style="color:var(--grey)">${a.year||'—'}<\/td>
      <td><div class="action-btns">
        <button class="btn-sm" onclick="editAchievement(${aJson})">Edit<\/button>
        <button class="btn-sm danger" onclick="deleteAchievement('${a.id}')">Delete<\/button>
      <\/div><\/td>
    <\/tr>`; }).join('');
  }
  else if (name==='movies') {
    const movies = await apiFetch('/api/movies');
    const tbody = document.getElementById('admin-movies-tbody');
    if (movies === null) { tbody.innerHTML = `<tr><td colspan="5" style="text-align:center;padding:40px;color:#e74c3c">Failed to load — check the error bar above.<\/td><\/tr>`; return; }
    if (!movies.length) { tbody.innerHTML = `<tr><td colspan="5" style="text-align:center;padding:40px;color:var(--grey)">No films yet.<\/td><\/tr>`; return; }
    tbody.innerHTML = movies.map(m=>{ const mJson=JSON.stringify(m).replace(/"/g,'&quot;'); return `<tr data-id="${m.id}">
      <td><input type="checkbox" class="bulk-cb" data-id="${m.id}" onchange="updateBulkBar('movies')"><\/td>
      <td>${m.poster_image?`<img src="${m.poster_image}" alt="" style="aspect-ratio:2/3;width:36px;object-fit:cover">`:svgFilm(18)}<\/td>
      <td style="font-weight:500">${m.title}<\/td>
      <td style="color:var(--grey)">${m.release_year||'—'}<\/td>
      <td style="color:var(--grey)">${m.director ? splitCrew(m.director).map(p=>p.split('||')[0].trim()).join(', ') : '—'}<\/td>
      <td><div class="action-btns">
        <button class="btn-sm" onclick="editMovie(${mJson})">Edit<\/button>
        <button class="btn-sm danger" onclick="deleteMovie('${m.id}')">Delete<\/button>
      <\/div><\/td>
    <\/tr>`; }).join('');
  }
  else if (name==='chitra-vichitra') {
    loadAdminCV();
  }
  else if (name==='analytics') {
    loadTrafficAnalytics(currentAnalyticsRange);
    // Engagement & Network Analytics / Trust & Safety — folded into this same
    // page, master-only (not a separate sidebar item, not permission-gated).
    const tsBlock = document.getElementById('section-trust-safety');
    if (tsBlock) {
      if (currentAdminRole === 'master') {
        tsBlock.style.display = '';
        loadTrustSafetyOverview();
        loadTrustSafetyViral();
        loadTrustSafetyCreators('followers');
        loadTrustSafetyDetections();
        loadTrustSafetyInvestigations();
      } else {
        tsBlock.style.display = 'none';
      }
    }
  }
  else if (name==='review-analytics') {
    loadReviewAnalytics();
  }
  else if (name==='reg-analytics') {
    loadRegAnalytics();
  }
  else if (name==='payment-analytics') {
    loadPaymentAnalytics();
  }
  else if (name==='notifications') {
    renderNotifTable();
  }
  else if (name==='easter-eggs') {
    const settings = await apiFetch('/api/settings');
    if (settings) {
      if (settings.easter_egg_img) {
        document.getElementById('set-egg-img-url').value = settings.easter_egg_img;
        document.getElementById('egg-img-thumb').src = settings.easter_egg_img;
        document.getElementById('egg-img-preview').style.display = 'block';
        document.getElementById('egg-img-clear-btn').style.display = 'inline-flex';
        document.getElementById('egg-img-filename').textContent = 'Current image';
        window._easterEggImg = settings.easter_egg_img;
      }
      document.getElementById('set-egg-shorts-heading').value = settings.easter_egg_shorts_heading || '';
      document.getElementById('set-egg-shorts-sub').value = settings.easter_egg_shorts_sub || '';
      document.getElementById('set-egg-noshorts-fallback').value = settings.easter_egg_noshorts_fallback || '';
      loadCustomEggsUI();
    }
  }
  else if (name==='credits') {
    loadAdminCredits();
  }
  else if (name==='settings') {
    const settings = await apiFetch('/api/settings');
    if (settings) {
      document.getElementById('set-tagline').value = settings.site_tagline||'';
      document.getElementById('set-about').value = settings.about_text||'';
      document.getElementById('set-aboutus-text').value = settings.aboutus_text||'';
      renderAboutUsVideoAdmin(settings.aboutus_video_url||null);
      loadAboutTeamAdmin();
      loadAboutGalleryAdmin();
      loadHomeAboutGalleryAdmin();
      if (settings.team_photo) {
        document.getElementById('set-team-photo-url').value = settings.team_photo;
        document.getElementById('team-photo-img').src = settings.team_photo;
        document.getElementById('team-photo-preview').style.display = 'block';
        document.getElementById('team-photo-clear-btn').style.display = 'inline-flex';
        document.getElementById('team-photo-filename').textContent = 'Current photo';
      }
      document.getElementById('set-stat-members').value = settings.stat_members||'';
      document.getElementById('set-stat-events').value = settings.stat_events||'';
      document.getElementById('set-stat-films').value = settings.stat_films||'';
      document.getElementById('set-stat-years').value = settings.stat_years||'';
      document.getElementById('set-spotlight-name').value = settings.spotlight_name||'';
      document.getElementById('set-spotlight-role').value = settings.spotlight_role||'';
      document.getElementById('set-spotlight-quote').value = settings.spotlight_quote||'';
      document.getElementById('set-spotlight-photo').value = settings.spotlight_photo||'';
      document.getElementById('set-instagram').value = settings.instagram||'';
      document.getElementById('set-youtube').value = settings.youtube||'';
      document.getElementById('set-email').value = settings.email||'';
      // Email confirmation
      if (settings.brevo_api_key) document.getElementById('set-brevo-api-key').placeholder = '(saved — enter new to change)';
      document.getElementById('set-smtp-from-name').value = settings.smtp_from_name || '';
      document.getElementById('set-email-body').value     = settings.email_confirmation_body || '';
      updateEmailPreview();
      // Load custom tags
      loadTagsUI(settings);
      loadPaymentGatewayAdmin();
    }
  }
  else if (name==='admins') {
    if (currentAdminRole !== 'master') return;
    const admins = await apiFetch('/api/master/admins');
    const tbody = document.getElementById('admins-tbody');
    if (!admins || !admins.length) { tbody.innerHTML = `<tr><td colspan="8" style="text-align:center;padding:40px;color:var(--grey)">No admins found.<\/td><\/tr>`; return; }
    const SECTION_LABELS = {'blogs':'Blogs','events':'Events','forms':'Forms','members':'Members','movies':'Films','chitra-vichitra':'CV','testimonials':'Testimonials','achievements':'Achievements','settings':'Settings','analytics':'Analytics','review-analytics':'Rev. Analytics','wrapped':'Wrapped','collaborate':'Collaborate','easter-eggs':'Easter Eggs','grievances':'Grievances'};
    window._adminPermsMap = {};
    admins.forEach(a => { window._adminPermsMap[a.id] = Array.isArray(a.permissions) ? a.permissions : []; });
    tbody.innerHTML = admins.map(a => {
      const perms = window._adminPermsMap[a.id];
      const isFullAccess = perms.length === 0;
      const permsDisplay = a.role === 'master'
        ? '<span class="perm-badge master-badge">All Sections<\/span>'
        : isFullAccess
          ? '<span class="perm-badge full-badge">Full Access<\/span>'
          : perms.map(p => `<span class="perm-badge">${SECTION_LABELS[p]||p}<\/span>`).join('');
      const twoFaBadge = a.totp_enabled
        ? `<span style="display:inline-flex;align-items:center;gap:5px;padding:3px 10px;border-radius:20px;font-size:11px;font-weight:600;letter-spacing:.04em;background:rgba(80,200,120,.1);border:1px solid rgba(80,200,120,.25);color:#50c878"><svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"\/><\/svg>On<\/span>`
        : `<span style="display:inline-flex;align-items:center;gap:5px;padding:3px 10px;border-radius:20px;font-size:11px;font-weight:600;letter-spacing:.04em;background:rgba(245,245,245,.05);border:1px solid var(--border);color:var(--grey)">Off<\/span>`;
      // 2FA deadline cell — only for non-master admins who haven't enabled 2FA
      let deadlineCell = '<span style="color:var(--grey);font-size:12px">—<\/span>';
      if (a.role !== 'master' && !a.totp_enabled && a.created_at) {
        const deadline = new Date(new Date(a.created_at).getTime() + 48 * 60 * 60 * 1000);
        const msLeft   = deadline - Date.now();
        if (msLeft <= 0) {
          deadlineCell = `<span style="display:inline-flex;align-items:center;gap:5px;padding:3px 10px;border-radius:20px;font-size:11px;font-weight:600;background:rgba(255,60,60,.12);border:1px solid rgba(255,60,60,.3);color:#ff6060">Overdue<\/span>`;
        } else {
          const hLeft = Math.floor(msLeft / 3600000);
          const mLeft = Math.floor((msLeft % 3600000) / 60000);
          const urgent = msLeft < 6 * 3600000; // less than 6h
          const color  = urgent ? '#f59e0b' : 'var(--grey)';
          const bg     = urgent ? 'rgba(245,158,11,.1)'  : 'rgba(245,245,245,.05)';
          const border = urgent ? 'rgba(245,158,11,.3)'  : 'var(--border)';
          deadlineCell = `<span style="display:inline-flex;align-items:center;gap:5px;padding:3px 10px;border-radius:20px;font-size:11px;font-weight:600;background:${bg};border:1px solid ${border};color:${color};white-space:nowrap">
            <svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"\/><polyline points="12 6 12 12 16 14"\/><\/svg>
            ${hLeft}h ${mLeft}m left<\/span>`;
        }
      } else if (a.role !== 'master' && a.totp_enabled) {
        deadlineCell = `<span style="color:#50c878;font-size:12px;font-weight:600">Secured<\/span>`;
      }
      const isSelf = a.name === currentAdminName;
      const twoFaDisableBtn = (a.totp_enabled && !isSelf)
        ? `<button class="admin-action-btn" onclick="masterDisable2FA('${a.id}','${a.name.replace(/'/g,"\\'")}')" style="color:#ff8080;border-color:rgba(255,80,80,.2)"><svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"\/><line x1="4.93" y1="4.93" x2="19.07" y2="19.07"\/><\/svg> Disable 2FA<\/button>`
        : '';
      const actions = a.role === 'master'
        ? (isSelf
            ? `<span style="color:var(--grey);font-size:12px">This is you<\/span>`
            : (twoFaDisableBtn || `<span style="color:var(--grey);font-size:12px">Protected<\/span>`))
        : `<button class="admin-action-btn perm-btn" onclick="openEditPermsModal('${a.id}')"><svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"\/><path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"\/><\/svg> Permissions<\/button>${twoFaDisableBtn}<button class="admin-action-btn" onclick="openResetPasswordModal('${a.id}','${a.name.replace(/'/g,"\\'")}')"><svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"\/><path d="M7 11V7a5 5 0 0 1 10 0v4"\/><\/svg> Reset PW<\/button><button class="admin-action-btn del-btn" onclick="deleteAdmin('${a.id}','${a.name.replace(/'/g,"\\'")}')">Remove<\/button>`;
      return `<tr>
        <td style="font-weight:500">${a.name}<\/td>
        <td style="color:var(--grey);font-family:monospace;font-size:13px">${a.username}<\/td>
        <td><span class="tag ${a.role==='master'?'upcoming':''}">${a.role==='master'?'Master':'Admin'}<\/span><\/td>
        <td style="max-width:220px">${permsDisplay}<\/td>
        <td>${twoFaBadge}<\/td>
        <td>${deadlineCell}<\/td>
        <td style="color:var(--grey);font-size:12px">${a.created_at ? new Date(a.created_at).toLocaleDateString() : '—'}<\/td>
        <td>${actions}<\/td>
      <\/tr>`;
    }).join('');
  }
  else if (name==='activity') {
    if (currentAdminRole !== 'master') return;
    const logs = await apiFetch('/api/master/activity');
    const tbody = document.getElementById('activity-tbody');
    if (!logs || !logs.length) { tbody.innerHTML = `<tr><td colspan="6" style="text-align:center;padding:40px;color:var(--grey)">No activity yet.<\/td><\/tr>`; return; }
    const actionColors = { create:'#22c55e', update:'#f59e0b', delete:'#ef4444' };
    const UNDOABLE = { member:1, event:1, blog:1, movie:1 };
    tbody.innerHTML = logs.map(l => {
      let undoCell = '<span style="color:var(--grey);font-size:12px">—<\/span>';
      if (l.action === 'delete' && UNDOABLE[l.entity] && l.entity_id) {
        const createdMs = l.created_at ? new Date(l.created_at).getTime() : 0;
        const ageMs = Date.now() - createdMs;
        const remainingMs = (30*60*1000) - ageMs;
        if (l.undone_at) {
          undoCell = `<span style="color:var(--grey);font-size:12px">Restored<\/span>`;
        } else if (remainingMs > 0) {
          const mins = Math.max(1, Math.ceil(remainingMs / 60000));
          undoCell = `<button class="admin-action-btn" onclick="undoActivity('${l.id}')">&#8617; Undo (${mins} min left)<\/button>`;
        } else {
          undoCell = `<span style="color:var(--grey);font-size:12px">Expired<\/span>`;
        }
      }
      return `<tr>
      <td style="font-weight:500">${l.admin_name||'—'}<\/td>
      <td><span style="color:${actionColors[l.action]||'#888'};font-size:12px;font-weight:600;text-transform:uppercase;letter-spacing:.06em">${l.action}<\/span><\/td>
      <td style="color:var(--grey);text-transform:capitalize">${l.entity||'—'}<\/td>
      <td style="color:var(--white)">${l.entity_name||'—'}<\/td>
      <td style="color:var(--grey);font-size:12px">${l.created_at ? new Date(l.created_at).toLocaleString() : '—'}<\/td>
      <td>${undoCell}<\/td>
    <\/tr>`;
    }).join('');
  }
  else if (name==='wrapped') { loadWrappedAdminSection(); }
  else if (name==='collaborate') { loadAdminCollaborate(); }
  else if (name==='comments') { loadAdminComments(); }
  else if (name==='broadcast') { loadBroadcastHistory(); loadBcEvents(); previewBroadcastRecipients(); }
  else if (name==='member-portal') { loadMemberAccounts(); }
  else if (name==='member-profile-changes') { loadMemberProfileChanges('pending'); }
  else if (name==='member-movie-submissions') { loadMemberMovieSubmissions('pending'); }
  else if (name==='work-edit-requests') { loadWorkEditRequests('pending'); }
  else if (name==='grievances') { loadAdminGrievances(); }
  else if (name==='moderation') {
    if (adminToken) { loadModReports(); loadModerationBadge(); }
    else document.addEventListener('adminTokenReady', function() { loadModReports(); loadModerationBadge(); }, { once: true });
  }
  else if (name==='dm-messaging') {
    dmMsgTab('broadcast');
    if (adminToken) loadDmMemberCache();
    else document.addEventListener('adminTokenReady', loadDmMemberCache, { once: true });
  }
}

function openBlogModal(blog=null) {
  window._blogModalDirty = false;
  document.getElementById('blog-modal').classList.add('open');
  // Mark dirty when user edits any field
  setTimeout(() => {
    const modal = document.getElementById('blog-modal');
    if (modal && !modal._dirtyListenerAdded) {
      modal._dirtyListenerAdded = true;
      modal.addEventListener('input', () => { window._blogModalDirty = true; });
      modal.addEventListener('change', () => { window._blogModalDirty = true; });
    }
  }, 50);
  document.getElementById('blog-modal-title').textContent = blog ? 'Edit Post' : 'New Blog Post';
  document.getElementById('blog-edit-id').value = blog?.id||'';
  document.getElementById('blog-title').value = blog?.title||'';
  document.getElementById('blog-excerpt').value = blog?.excerpt||'';
  document.getElementById('blog-editor-content').innerHTML = blog?.content||'';
  document.getElementById('blog-published').value = blog?.published ? 'true':'false';
  document.getElementById('blog-has-spoilers').checked = !!blog?.has_spoilers;
  document.getElementById('blog-cover').value='';
  // Init author picker (multi-select member picker — supports multiple authors)
  if (!window._blogAuthorPicker) {
    window._blogAuthorPicker = new MemberPicker('blog-author-picker', true);
  } else {
    window._blogAuthorPicker.selected = [];
    window._blogAuthorPicker._renderTags();
  }
  if (blog?.author) window._blogAuthorPicker.setValue(blog.author);
  // Clear inline new-tag field
  const inlineEl = document.getElementById('blog-new-tag-inline');
  if (inlineEl) inlineEl.value = '';
  // Populate sections (tags only — id + label)
  let secs = [];
  try { secs = blog?.sections ? JSON.parse(blog.sections) : []; } catch(e){}
  window._blogSections = secs.map(s=>({id:s.id, label:s.label}));
  renderBlogSectionsList();
  // Populate tag dropdown from custom tags
  _populateBlogTagDropdown();
}
function editBlog(blog) { openBlogModal(blog); }
async function closeBlogModal() {
  if (window._blogModalDirty) {
    const discard = await kfsUnsavedGuard();
    if (!discard) return;
  }
  window._blogModalDirty = false;
  document.getElementById('blog-modal').classList.remove('open');
}

function _populateBlogTagDropdown() {
  const sel = document.getElementById('blog-section-type');
  if (!sel) return;
  const tags = window._customBlogTags || [];
  sel.innerHTML = '<option value="">— Select a tag —<\/option>'
    + tags.map(t => `<option value="${t.label}">${t.label}<\/option>`).join('');
}

function renderBlogSectionsList() {
  const wrap = document.getElementById('blog-sections-list');
  if (!wrap) return;
  const secs = window._blogSections || [];
  if (!secs.length) {
    wrap.innerHTML = '<p style="font-size:12px;color:var(--grey);margin:0">No tags added yet.</p>';
    return;
  }
  wrap.innerHTML = `<div style="display:flex;flex-wrap:wrap;gap:8px;margin-top:4px">`
    + secs.map((s,i) => `
      <span style="display:inline-flex;align-items:center;gap:6px;background:var(--card);
        border:1px solid var(--border);border-radius:20px;padding:5px 12px;font-size:12px;font-weight:600;
        letter-spacing:.05em">
        ${s.label}
        <button onclick="removeBlogSection(${i})" style="background:none;border:none;color:var(--grey);
          cursor:pointer;font-size:14px;line-height:1;padding:0;display:flex;align-items:center"
          title="Remove">×<\/button>
      <\/span>`).join('')
    + `<\/div>`;
}

function addBlogSection() {
  const sel = document.getElementById('blog-section-type');
  if (!sel || !sel.value) return;
  const label = sel.value;
  const id = label.toLowerCase().replace(/\s+/g,'-').replace(/[^a-z0-9-]/g,'');
  if (!window._blogSections) window._blogSections = [];
  if (window._blogSections.find(s=>s.id===id)) { sel.value=''; return; }
  window._blogSections.push({id, label});
  renderBlogSectionsList();
  sel.value = '';
}

function addBlogSectionInline() {
  const input = document.getElementById('blog-new-tag-inline');
  if (!input || !input.value.trim()) return;
  const label = input.value.trim();
  const id = label.toLowerCase().replace(/\s+/g,'-').replace(/[^a-z0-9-]/g,'');
  if (!window._blogSections) window._blogSections = [];
  if (window._blogSections.find(s=>s.id===id)) { input.value=''; return; }
  window._blogSections.push({id, label});
  renderBlogSectionsList();
  input.value = '';
  // Also save this as a custom tag globally so others can reuse it
  if (!window._customBlogTags) window._customBlogTags = [];
  if (!window._customBlogTags.find(t=>t.id===id)) {
    window._customBlogTags.push({id, label});
    saveCustomTagsToServer();
    _populateBlogTagDropdown();
  }
}

function removeBlogSection(i) {
  window._blogSections.splice(i,1);
  renderBlogSectionsList();
}

// ── CUSTOM TAG MANAGEMENT ────────────────────────────────────────────────────
async function loadCustomTags() {
  try {
    const settings = await apiFetch('/api/settings');
    const raw = settings && settings.blog_tags;
    window._customBlogTags = raw ? JSON.parse(raw) : _defaultTags();
  } catch(e) {
    window._customBlogTags = _defaultTags();
  }
}
function _defaultTags() {
  return [
    {id:'review', label:'Review'},
    {id:'our-take', label:'Our Take'},
    {id:'industry-insider', label:'Industry Insider'},
    {id:'behind-the-scenes', label:'Behind the Scenes'},
    {id:'interview', label:'Interview'},
    {id:'analysis', label:'Analysis'},
  ];
}
async function saveCustomTagsToServer() {
  await fetch('/api/admin/settings', {
    method:'POST', credentials:'include',
    headers:{'Content-Type':'application/json','Authorization':'Bearer '+(adminToken||''),'X-CSRF-Token':_csrfToken||''},
    body: JSON.stringify({ blog_tags: JSON.stringify(window._customBlogTags||[]) })
  }).catch(()=>{});
}
function loadTagsUI(settings) {
  const raw = settings && settings.blog_tags;
  window._customBlogTags = raw ? JSON.parse(raw) : _defaultTags();
  renderTagsAdminList();
}
function renderTagsAdminList() {
  const list = document.getElementById('tags-list');
  if (!list) return;
  const tags = window._customBlogTags || [];
  if (!tags.length) {
    list.innerHTML = '<span style="font-size:12px;color:var(--grey)">No tags yet. Add one above.</span>';
    return;
  }
  list.innerHTML = tags.map((t,i) => `
    <span style="display:inline-flex;align-items:center;gap:6px;background:var(--card);
      border:1px solid var(--border);border-radius:20px;padding:6px 14px;font-size:12px;font-weight:600;letter-spacing:.05em">
      ${t.label}
      <button onclick="deleteCustomTag(${i})" title="Delete tag"
        style="background:none;border:none;cursor:pointer;color:#888;font-size:14px;line-height:1;padding:0;
        display:flex;align-items:center;margin-left:2px;transition:color .15s"
        onmouseover="this.style.color='#e74c3c'" onmouseout="this.style.color='#888'">×<\/button>
    <\/span>`).join('');
}
async function saveNewTag() {
  const input = document.getElementById('new-tag-input');
  const msg = document.getElementById('tags-msg');
  if (!input || !input.value.trim()) return;
  const label = input.value.trim();
  const id = label.toLowerCase().replace(/\s+/g,'-').replace(/[^a-z0-9-]/g,'');
  if (!window._customBlogTags) window._customBlogTags = _defaultTags();
  if (window._customBlogTags.find(t=>t.id===id)) {
    msg.textContent = `"${label}" already exists.`; setTimeout(()=>msg.textContent='',2000); input.value=''; return;
  }
  window._customBlogTags.push({id, label});
  await saveCustomTagsToServer();
  renderTagsAdminList();
  input.value='';
  msg.style.color = 'var(--grey)';
  msg.textContent = `Tag "${label}" added.`;
  setTimeout(()=>msg.textContent='',2500);
}
async function deleteCustomTag(i) {
  const tag = window._customBlogTags[i];
  if (!tag) return;
  if (!confirm(`Delete the tag "${tag.label}"?\n\nThis removes it from the tag manager but does NOT remove it from posts that already use it.`)) return;
  window._customBlogTags.splice(i,1);
  await saveCustomTagsToServer();
  renderTagsAdminList();
  const msg = document.getElementById('tags-msg');
  if (msg) { msg.textContent = `Tag "${tag.label}" deleted.`; setTimeout(()=>msg.textContent='',2500); }
}
// Load tags on init so they're ready when blog modal opens
loadCustomTags();

async function saveBlog() {
  const id = document.getElementById('blog-edit-id').value;
  const btn = document.querySelector('button[data-action="saveBlog"]');
  if (btn) { btn.disabled = true; btn.textContent = 'Saving…'; }
  const fd = new FormData();
  fd.append('title', document.getElementById('blog-title').value);
  const authorVal = window._blogAuthorPicker ? window._blogAuthorPicker.getValue() : '';
  fd.append('author', authorVal);
  fd.append('excerpt', document.getElementById('blog-excerpt').value);
  fd.append('content', document.getElementById('blog-editor-content').innerHTML);
  fd.append('published', document.getElementById('blog-published').value);
  fd.append('has_spoilers', document.getElementById('blog-has-spoilers').checked ? 'true' : 'false');
  fd.append('sections', JSON.stringify(window._blogSections||[]));
  const cover = document.getElementById('blog-cover').files[0];
  if (cover) fd.append('cover', cover);
  const url = id ? '/api/admin/blogs/'+id : '/api/admin/blogs';
  try {
    const res = await fetch(url,{method:id?'PUT':'POST', credentials:'include', headers:{'Authorization':'Bearer '+adminToken,'X-CSRF-Token':_csrfToken||''}, body:fd});
    if (!res.ok) { alert('Error saving post'); return; }
    const saved = await res.json();
    window._allBlogsCache = null;
    window._blogModalDirty = false;
    closeBlogModal();
    // Instant DOM update
    const tbody = document.getElementById('admin-blogs-tbody');
    const bJson = JSON.stringify(saved).replace(/"/g,'&quot;');
    const viewCount = saved.view_count || 0;
    const newRow = `<tr data-id="${saved.id}">
      <td><input type="checkbox" class="bulk-cb" data-id="${saved.id}" onchange="updateBulkBar('blogs')"></td>
      <td>${saved.cover_image?`<img src="${saved.cover_image}" alt="">`:'—'}</td>
      <td style="font-weight:500">${saved.title}</td>
      <td><span class="tag ${saved.published?'upcoming':''}">${saved.published?'Published':'Draft'}</span></td>
      <td style="color:var(--grey);font-variant-numeric:tabular-nums">${viewCount.toLocaleString()}</td>
      <td style="color:var(--grey)">${saved.created_at?new Date(saved.created_at).toLocaleDateString():''}</td>
      <td><div class="action-btns">
        <button class="btn-sm" onclick="editBlog(${bJson})">Edit</button>
        <button class="btn-sm danger" onclick="deleteBlog('${saved.id}')">Delete</button>
      </div></td>
    </tr>`;
    if (id) {
      const existing = tbody.querySelector(`tr[data-id="${id}"]`);
      if (existing) { existing.outerHTML = newRow; } else { loadAdminData('blogs'); }
    } else {
      tbody.insertAdjacentHTML('afterbegin', newRow);
      tbody.querySelectorAll('tr td[colspan]').forEach(td => td.closest('tr').remove());
    }
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = 'Save Post'; }
  }
}

async function toggleBlogPublished(id, currentlyPublished) {
  const newState = !currentlyPublished;
  const row = document.querySelector(`#admin-blogs-tbody tr[data-id="${id}"]`);
  // Optimistic UI — flip badge and button immediately
  const badge = row?.querySelector('td:nth-child(4) .tag');
  const toggleBtn = row?.querySelectorAll('.action-btns .btn-sm')?.[1];
  if (badge) {
    badge.className = `tag ${newState ? 'upcoming' : ''}`;
    badge.textContent = newState ? 'Published' : 'Draft';
  }
  if (toggleBtn) {
    toggleBtn.textContent = newState ? 'Unpublish' : 'Publish';
    toggleBtn.style.cssText = newState
      ? 'background:rgba(245,158,11,.12);color:#f59e0b;border-color:rgba(245,158,11,.25)'
      : 'background:rgba(34,197,94,.1);color:#22c55e;border-color:rgba(34,197,94,.25)';
    toggleBtn.setAttribute('onclick', `toggleBlogPublished('${id}',${newState})`);
  }
  // The blog PUT route uses multer, so send as FormData even for just the published field
  const fd = new FormData();
  fd.append('published', String(newState));
  const result = await apiFetch(`/api/admin/blogs/${id}`, 'PUT', fd);
  if (!result) {
    // Revert on failure
    if (badge) {
      badge.className = `tag ${currentlyPublished ? 'upcoming' : ''}`;
      badge.textContent = currentlyPublished ? 'Published' : 'Draft';
    }
    if (toggleBtn) {
      toggleBtn.textContent = currentlyPublished ? 'Unpublish' : 'Publish';
      toggleBtn.style.cssText = currentlyPublished
        ? 'background:rgba(245,158,11,.12);color:#f59e0b;border-color:rgba(245,158,11,.25)'
        : 'background:rgba(34,197,94,.1);color:#22c55e;border-color:rgba(34,197,94,.25)';
      toggleBtn.setAttribute('onclick', `toggleBlogPublished('${id}',${currentlyPublished})`);
    }
    showError('Failed to update publish status.');
  }
  window._allBlogsCache = null;
}

async function deleteBlog(id) {
  let row = document.querySelector(`#admin-blogs-tbody tr[data-id="${id}"]`);
  const title = row ? row.querySelector('td:nth-child(3)')?.textContent?.trim() : 'this post';
  const ok = await kfsConfirm({ title: `Delete post?`, msg: `<strong style="color:var(--white)">"${title}"</strong> will be permanently removed. This can't be undone.`, okLabel: 'Delete Post' });
  if (!ok) return;
  await apiFetch('/api/admin/blogs/'+id,'DELETE');
  window._allBlogsCache = null;
  row = document.querySelector(`#admin-blogs-tbody tr[data-id="${id}"]`);
  if (row) {
    row.style.transition = 'opacity .2s'; row.style.opacity = '0';
    setTimeout(() => {
      row.remove();
      const tbody = document.getElementById('admin-blogs-tbody');
      if (!tbody.querySelector('tr[data-id]')) tbody.innerHTML = `<tr><td colspan="6" style="text-align:center;padding:40px;color:var(--grey)">No posts yet. Create your first post!</td></tr>`;
    }, 200);
  }
}

function openEventModal(ev=null) {
  document.getElementById('event-modal').classList.add('open');
  document.getElementById('event-modal-title').textContent = ev ? 'Edit Event' : 'New Event';
  document.getElementById('event-edit-id').value = ev?.id||'';
  document.getElementById('event-title').value = ev?.title||'';
  document.getElementById('event-description').value = ev?.description||'';
  document.getElementById('event-date').value = ev?.event_date||'';
  document.getElementById('event-time').value = ev?.event_time||'';
  document.getElementById('event-location').value = ev?.location||'';
  const locLinkEl = document.getElementById('event-location-link');
  if (locLinkEl) locLinkEl.value = ev?.location_link||'';
  const waCheckEl = document.getElementById('event-show-whatsapp');
  const waLinkEl = document.getElementById('event-whatsapp-link');
  if (waCheckEl) waCheckEl.checked = !!(ev && ev.whatsapp_group_link);
  if (waLinkEl) waLinkEl.value = ev?.whatsapp_group_link || '';
  toggleEventWhatsappField();
  document.getElementById('event-upcoming').value = ev?.is_upcoming ? 'true':'false';
  document.getElementById('event-cover').value='';
  document.getElementById('event-recap').value = ev?.recap || '';
  window._eventModalCurrent = ev; // so togglePastFields knows the id even after dropdown changes
  toggleEventPastFields();
}
function toggleEventWhatsappField() {
  const cb = document.getElementById('event-show-whatsapp');
  const wrap = document.getElementById('event-whatsapp-link-wrap');
  if (wrap) wrap.style.display = (cb && cb.checked) ? 'block' : 'none';
}
// Recap + Gallery both only make sense once the event is marked Past.
// Runs on modal open AND every time the Status dropdown changes.
function toggleEventPastFields() {
  const isPast = document.getElementById('event-upcoming').value === 'false';
  const ev = window._eventModalCurrent;
  const recapWrap = document.getElementById('event-recap-wrap');
  if (recapWrap) recapWrap.style.display = isPast ? 'block' : 'none';

  const galleryWrap = document.getElementById('event-gallery-wrap');
  const galleryInputWrap = document.getElementById('event-gallery-input-wrap');
  const gallerySaveFirstMsg = document.getElementById('event-gallery-savefirst');
  if (isPast) {
    galleryWrap.style.display = 'block';
    if (ev && ev.id) {
      galleryInputWrap.style.display = 'block';
      gallerySaveFirstMsg.style.display = 'none';
      loadAdminGalleryThumbs('event', ev.id, 'event-gallery-grid');
    } else {
      galleryInputWrap.style.display = 'none';
      gallerySaveFirstMsg.style.display = 'block';
      document.getElementById('event-gallery-grid').innerHTML = '';
    }
  } else {
    galleryWrap.style.display = 'none';
    document.getElementById('event-gallery-grid').innerHTML = '';
  }
}
function editEvent(ev) { openEventModal(ev); }
function closeEventModal() { document.getElementById('event-modal').classList.remove('open'); }

async function saveEvent() {
  const id = document.getElementById('event-edit-id').value;
  const btn = document.querySelector('#event-modal .btn-success') || document.querySelector('#event-modal button[data-action="saveEvent"]');
  if (btn) { btn.disabled = true; btn.textContent = 'Saving…'; }
  const fd = new FormData();
  fd.append('title', document.getElementById('event-title').value);
  fd.append('description', document.getElementById('event-description').value);
  fd.append('event_date', document.getElementById('event-date').value);
  fd.append('event_time', document.getElementById('event-time').value);
  fd.append('location', document.getElementById('event-location').value);
  const locLinkInput = document.getElementById('event-location-link');
  if (locLinkInput) fd.append('location_link', locLinkInput.value);
  const waChecked = document.getElementById('event-show-whatsapp')?.checked;
  const waLinkInput = document.getElementById('event-whatsapp-link');
  fd.append('whatsapp_group_link', (waChecked && waLinkInput) ? waLinkInput.value.trim() : '');
  fd.append('is_upcoming', document.getElementById('event-upcoming').value);
  fd.append('recap', document.getElementById('event-recap').value);
  const cover = document.getElementById('event-cover').files[0];
  if (cover) fd.append('cover', cover);
  const url = id ? '/api/admin/events/'+id : '/api/admin/events';
  try {
    const res = await fetch(url,{method:id?'PUT':'POST', credentials:'include', headers:{'Authorization':'Bearer '+adminToken,'X-CSRF-Token':_csrfToken||''}, body:fd});
    if (!res.ok) { let msg='Error saving event'; try{const e=await res.json();msg=e.error||msg;}catch(_){} alert(msg); return; }
    const saved = await res.json();
    // New event — reopen the same modal now populated with its id, so the
    // gallery uploader unlocks immediately instead of forcing a re-open.
    if (!id) { openEventModal(saved); }
    else { closeEventModal(); }
    // Instant DOM update — no re-fetch needed
    const tbody = document.getElementById('admin-events-tbody');
    const eJson = JSON.stringify(saved).replace(/"/g,'&quot;');
    const newRow = `<tr data-id="${saved.id}">
      <td style="font-weight:500">${saved.title}</td>
      <td style="color:var(--grey)">${saved.event_date||'—'}</td>
      <td><span class="tag ${saved.is_upcoming?'upcoming':''}">${saved.is_upcoming?'Upcoming':'Past'}</span></td>
      <td style="color:var(--grey)">${saved.location||'—'}</td>
      <td></td>
      <td><div class="action-btns">
        <button class="btn-sm" onclick="editEvent(${eJson})">Edit</button>
        <button class="btn-sm" style="background:rgba(88,166,255,.12);color:#58a6ff;border-color:rgba(88,166,255,.25)" onclick="openFormBuilder('${saved.id}','${saved.title.replace(/'/g,'\\x27')}')">Form</button>
        <button class="btn-sm" style="background:rgba(34,197,94,.1);color:#22c55e;border-color:rgba(34,197,94,.25)" onclick="openEventRegistrations('${saved.id}')">Regs</button>
        <button class="btn-sm danger" onclick="deleteEvent('${saved.id}')">Delete</button>
      </div></td>
    </tr>`;
    if (id) {
      const existing = tbody.querySelector(`tr[data-id="${id}"]`);
      if (existing) { existing.outerHTML = newRow; } else { loadAdminData('events'); }
    } else {
      // New event — prepend to top
      tbody.insertAdjacentHTML('afterbegin', newRow);
      // Remove "no events" placeholder if present
      tbody.querySelectorAll('tr td[colspan]').forEach(td => td.closest('tr').remove());
    }
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = 'Save Event'; }
  }
}

async function deleteEvent(id) {
  let row = document.querySelector(`#admin-events-tbody tr[data-id="${id}"]`);
  const title = row ? row.querySelector('td:nth-child(1)')?.textContent?.trim() : 'this event';
  const ok = await kfsConfirm({ title: `Delete event?`, msg: `<strong style="color:var(--white)">"${title}"</strong> will be permanently removed. This can't be undone.`, okLabel: 'Delete Event' });
  if (!ok) return;
  await apiFetch('/api/admin/events/'+id,'DELETE');
  // Instant DOM removal
  row = document.querySelector(`#admin-events-tbody tr[data-id="${id}"]`);
  if (row) {
    row.style.transition = 'opacity .2s';
    row.style.opacity = '0';
    setTimeout(() => {
      row.remove();
      const tbody = document.getElementById('admin-events-tbody');
      if (!tbody.querySelector('tr[data-id]')) {
        tbody.innerHTML = `<tr><td colspan="5" style="text-align:center;padding:40px;color:var(--grey)">No events yet.</td></tr>`;
      }
    }, 200);
  }
}

function openMemberModal(m=null) {
  document.getElementById('member-modal').classList.add('open');
  document.getElementById('member-modal-title').textContent = m ? 'Edit Member' : 'Add Member';
  document.getElementById('member-edit-id').value = m?.id||'';
  document.getElementById('member-name').value = m?.name||'';
  document.getElementById('member-email').value = m?.email||'';
  document.getElementById('member-mobile').value = m?.mobile||'';
  document.getElementById('member-role').value = m?.role||'President';
  document.getElementById('member-batch').value = m?.batch||'';
  document.getElementById('member-bio').value = m?.bio||'';
  document.getElementById('member-special-tag').value = m?.special_tag||'';
  document.getElementById('member-is-past').checked = m?.is_past||false;
  document.getElementById('member-hall-of-fame').checked = m?.hall_of_fame||false;
  document.getElementById('member-domain').value = m?.domain||'';
  // Email is REQUIRED for brand-new members (used for account recovery),
  // but optional when editing an existing member — we don't force older records to backfill.
  // Mobile is still collected but no longer satisfies the recovery requirement.
  const hint = document.getElementById('member-contact-hint');
  if (hint) hint.style.display = m ? 'none' : 'block';
  autoMemberSort();
  toggleDomainField();
  document.getElementById('member-photo').value='';
}
function editMember(m) { openMemberModal(m); }
function closeMemberModal() { document.getElementById('member-modal').classList.remove('open'); }

async function saveMember() {
  const id = document.getElementById('member-edit-id').value;
  const btn = document.querySelector('#member-modal button[data-action="saveMember"]');
  const email = document.getElementById('member-email').value.trim();
  const mobile = document.getElementById('member-mobile').value.trim();
  if (!id && !email) {
    alert('Please provide an email for this member — it\'s required for account recovery.');
    return;
  }
  if (btn) { btn.disabled = true; btn.textContent = 'Saving…'; }
  const fd = new FormData();
  fd.append('name', document.getElementById('member-name').value);
  fd.append('email', email);
  fd.append('mobile', mobile);
  fd.append('role', document.getElementById('member-role').value);
  const _role = document.getElementById('member-role').value;
  fd.append('domain', (_role === 'Lead' || _role === 'Member') ? (document.getElementById('member-domain').value||'') : '');
  fd.append('batch', document.getElementById('member-batch').value);
  fd.append('bio', document.getElementById('member-bio').value);
  fd.append('special_tag', document.getElementById('member-special-tag').value);
  fd.append('sort_order', document.getElementById('member-sort').value);
  fd.append('is_past', document.getElementById('member-is-past').checked ? 'true' : 'false');
  fd.append('hall_of_fame', document.getElementById('member-hall-of-fame').checked ? 'true' : 'false');
  const photo = document.getElementById('member-photo').files[0];
  if (photo) fd.append('photo', photo);
  const url = id ? '/api/admin/members/'+id : '/api/admin/members';
  try {
    const res = await fetch(url,{method:id?'PUT':'POST', credentials:'include', headers:{'Authorization':'Bearer '+adminToken,'X-CSRF-Token':_csrfToken||''}, body:fd});
    if (!res.ok) { let msg='Error saving member'; try{const e=await res.json();msg=e.error||msg;}catch(_){} alert(msg); return; }
    const saved = await res.json();
    closeMemberModal();
    localStorage.setItem('kfs_admin_data_change', Date.now().toString()); // signal portal
    // Update cache
    if (window._allAdminMembers) {
      const idx = window._allAdminMembers.findIndex(m => m.id === saved.id);
      if (idx >= 0) window._allAdminMembers[idx] = { ...window._allAdminMembers[idx], ...saved };
      else window._allAdminMembers.unshift(saved);
      // Refresh batch dropdown
      const batchSel = document.getElementById('mf-batch');
      if (batchSel) {
        const batches = [...new Set(window._allAdminMembers.map(m => m.batch).filter(Boolean))].sort();
        const cur = batchSel.value;
        batchSel.innerHTML = `<option value="">All Batches<\/option>` + batches.map(b=>`<option value="${b}" ${b===cur?'selected':''}>${b}<\/option>`).join('');
      }
      filterAdminMembers(); // re-render with active filters
    } else {
      loadAdminData('members');
    }
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = 'Save Member'; }
  }
}

async function deleteMember(id) {
  let row = document.querySelector(`#admin-members-tbody tr[data-id="${id}"]`);
  const name = row ? row.querySelector('td:nth-child(3)')?.textContent?.trim() : 'this member';
  const ok = await kfsConfirm({ title: `Remove member?`, msg: `<strong style="color:var(--white)">"${name}"</strong> will be permanently removed. This can't be undone.`, okLabel: 'Remove Member' });
  if (!ok) return;
  await apiFetch('/api/admin/members/'+id,'DELETE');
  localStorage.setItem('kfs_admin_data_change', Date.now().toString());
  // Remove from cache and re-render
  if (window._allAdminMembers) window._allAdminMembers = window._allAdminMembers.filter(m => m.id !== id);
  row = document.querySelector(`#admin-members-tbody tr[data-id="${id}"]`);
  if (row) { row.style.transition='opacity .2s'; row.style.opacity='0'; setTimeout(()=>{ row.remove(); filterAdminMembers(); }, 200); }
}

// ── GENRE TAG-PILL INPUT ──────────────────────────────────────────────────────
function initGenreTagInput(initialTags = []) {
  const wrap = document.getElementById('movie-genre-wrap');
  const hidden = document.getElementById('movie-genre');
  const input = document.getElementById('movie-genre-input');
  if (!wrap || !hidden || !input) return;

  let tags = [...initialTags.map(t => t.trim()).filter(Boolean)];

  function syncHidden() { hidden.value = JSON.stringify(tags); }
  function renderPills() {
    wrap.querySelectorAll('.tag-pill').forEach(p => p.remove());
    tags.forEach((tag, i) => {
      const pill = document.createElement('span');
      pill.className = 'tag-pill';
      pill.innerHTML = `${tag} <button type="button" onclick="removeGenreTag(${i})" title="Remove">×</button>`;
      wrap.insertBefore(pill, input);
    });
    syncHidden();
  }

  window._genreTags = tags;
  window.removeGenreTag = function(i) { tags.splice(i, 1); renderPills(); };

  input.value = '';
  input.onkeydown = function(e) {
    if ((e.key === 'Enter' || e.key === ',') && input.value.trim()) {
      e.preventDefault();
      const val = input.value.replace(/,/g,'').trim();
      if (val && !tags.map(t=>t.toLowerCase()).includes(val.toLowerCase())) { tags.push(val); renderPills(); }
      input.value = '';
    } else if (e.key === 'Backspace' && !input.value && tags.length) {
      tags.pop(); renderPills();
    }
  };
  input.onblur = function() {
    const val = input.value.replace(/,/g,'').trim();
    if (val && !tags.map(t=>t.toLowerCase()).includes(val.toLowerCase())) { tags.push(val); renderPills(); }
    input.value = '';
  };
  renderPills();
}

function openMovieModal(m=null) {
  window._movieModalDirty = false;
  document.getElementById('movie-modal').classList.add('open');
  setTimeout(() => {
    const modal = document.getElementById('movie-modal');
    if (modal && !modal._dirtyListenerAdded) {
      modal._dirtyListenerAdded = true;
      modal.addEventListener('input',  () => { window._movieModalDirty = true; });
      modal.addEventListener('change', () => { window._movieModalDirty = true; });
    }
  }, 50);
  document.getElementById('movie-modal-title').textContent = m ? 'Edit Film' : 'Add Film';
  document.getElementById('movie-edit-id').value = m?.id||'';
  document.getElementById('movie-title').value = m?.title||'';
  document.getElementById('movie-year').value = m?.release_year||'';
  document.getElementById('movie-runtime').value = m?.runtime||'';
  document.getElementById('movie-language').value = m?.language||'';
  // Init genre tag-pill input
  const existingGenres = Array.isArray(m?.genre) ? m.genre : (m?.genre ? [m.genre] : []);
  initGenreTagInput(existingGenres);
  document.getElementById('movie-description').value = m?.description||'';
  document.getElementById('movie-trailer').value = m?.trailer_url||'';
  document.getElementById('movie-watch').value = m?.watch_url||'';
  document.getElementById('movie-spotify').value = m?.spotify_url||'';
  document.getElementById('movie-apple-music').value = m?.apple_music_url||'';
  document.getElementById('movie-poster').value='';
  // init pickers (always re-init to reset state)
  initMoviePickers();
  if (m) {
    _moviePickers['director'].setValue(m.director||'');
    _moviePickers['producer'].setValue(m.producer||'');
    _moviePickers['dop'].setValue(m.dop||'');
    _moviePickers['screenwriter'].setValue(m.screenwriter||'');
    _moviePickers['editor'].setValue(m.video_editor||'');
    _moviePickers['sound'].setValue(m.sound_design||'');
    _moviePickers['management'].setValue(m.management||'');
    _moviePickers['gd'].setValue(m.graphic_design||'');
    _moviePickers['actors'].setValue(m.actors||'');
    _moviePickers['support'].setValue(m.support_crew||'');
  }
}
function editMovie(m) { openMovieModal(m); }
async function closeMovieModal() {
  if (window._movieModalDirty) {
    const discard = await kfsUnsavedGuard();
    if (!discard) return;
  }
  window._movieModalDirty = false;
  document.getElementById('movie-modal').classList.remove('open');
}

// Auto-fetch YouTube video duration when Watch URL is pasted
var _ytRuntimeFetchTimer = null;
async function fetchYTRuntime(videoId, force) {
  const runtimeEl = document.getElementById('movie-runtime');
  const btn = document.getElementById('yt-fetch-btn');
  if (!runtimeEl) return;
  if (runtimeEl.value && !force) return; // don't overwrite unless forced
  if (btn) { btn.textContent = '⏳'; btn.disabled = true; }
  try {
    const r = await fetch('/api/yt-duration?v=' + videoId);
    if (!r.ok) { if (btn) { btn.textContent = '✗'; btn.disabled = false; } return; }
    const d = await r.json();
    if (d.minutes) {
      runtimeEl.value = d.minutes;
      runtimeEl.style.outline = '2px solid rgba(52,199,89,.6)';
      setTimeout(() => { runtimeEl.style.outline = ''; }, 2000);
      if (btn) { btn.textContent = '✓'; setTimeout(() => { btn.textContent = '↺ Fetch'; btn.disabled = false; }, 1500); }
    } else {
      if (btn) { btn.textContent = '✗ Not found'; setTimeout(() => { btn.textContent = '↺ Fetch'; btn.disabled = false; }, 2000); }
    }
  } catch(e) {
    if (btn) { btn.textContent = '✗ Error'; setTimeout(() => { btn.textContent = '↺ Fetch'; btn.disabled = false; }, 2000); }
  }
}

function tryAutoFetchYTRuntime(url) {
  clearTimeout(_ytRuntimeFetchTimer);
  const btn = document.getElementById('yt-fetch-btn');
  if (!url) { if (btn) btn.style.display = 'none'; return; }
  const match = url.match(/(?:youtube\.com\/(?:watch\?v=|shorts\/|embed\/)|youtu\.be\/)([a-zA-Z0-9_-]{11})/);
  if (!match) { if (btn) btn.style.display = 'none'; return; }
  const videoId = match[1];
  if (btn) { btn.style.display = 'inline-flex'; btn.onclick = () => fetchYTRuntime(videoId, true); }
  _ytRuntimeFetchTimer = setTimeout(() => fetchYTRuntime(videoId, false), 700);
}

async function saveMovie() {
  const id = document.getElementById('movie-edit-id').value;
  const btn = document.querySelector('#movie-modal button[data-action="saveMovie"]');
  if (btn) { btn.disabled = true; btn.textContent = 'Saving…'; }
  const fd = new FormData();
  fd.append('title', document.getElementById('movie-title').value);
  fd.append('release_year', document.getElementById('movie-year').value);
  fd.append('runtime', document.getElementById('movie-runtime').value.trim());
  fd.append('language', document.getElementById('movie-language').value.trim());
  fd.append('genre', document.getElementById('movie-genre').value);
  fd.append('description', document.getElementById('movie-description').value);
  fd.append('director', _moviePickers['director'].getValue());
  fd.append('producer', _moviePickers['producer'].getValue());
  fd.append('dop', _moviePickers['dop'].getValue());
  fd.append('screenwriter', _moviePickers['screenwriter'].getValue());
  fd.append('video_editor', _moviePickers['editor'].getValue());
  fd.append('sound_design', _moviePickers['sound'].getValue());
  fd.append('management', _moviePickers['management'].getValue());
  fd.append('graphic_design', _moviePickers['gd'].getValue());
  fd.append('actors', _moviePickers['actors'].getValue());
  fd.append('support_crew', _moviePickers['support'].getValue());
  fd.append('trailer_url', document.getElementById('movie-trailer').value.trim());
  fd.append('watch_url', document.getElementById('movie-watch').value.trim());
  // Client-side URL validation — mirrors the server rule (https:// only)
  const trailerVal = document.getElementById('movie-trailer').value.trim();
  const watchVal   = document.getElementById('movie-watch').value.trim();
  if (trailerVal && !/^https:\/\//i.test(trailerVal)) {
    alert('Trailer URL must start with https://');
    return;
  }
  if (watchVal && !/^https:\/\//i.test(watchVal)) {
    alert('Watch Now URL must start with https://');
    return;
  }
  fd.append('spotify_url', document.getElementById('movie-spotify').value.trim());
  fd.append('apple_music_url', document.getElementById('movie-apple-music').value.trim());
  const poster = document.getElementById('movie-poster').files[0];
  if (poster) fd.append('poster', poster);
  const url = id ? '/api/admin/movies/'+id : '/api/admin/movies';
  try {
    const res = await fetch(url,{method:id?'PUT':'POST', credentials:'include', headers:{'Authorization':'Bearer '+adminToken,'X-CSRF-Token':_csrfToken||''}, body:fd});
    if (!res.ok) { let msg='Error saving film'; try{const e=await res.json();msg=e.error||msg;}catch(_){} alert(msg); return; }
    const saved = await res.json();
    window._movieModalDirty = false;
    closeMovieModal();
    localStorage.setItem('kfs_admin_data_change', Date.now().toString()); // signal portal
    // Instant DOM update
    const tbody = document.getElementById('admin-movies-tbody');
    const mJson = JSON.stringify(saved).replace(/"/g,'&quot;');
    const dirDisplay = saved.director ? splitCrew(saved.director).map(p=>p.split('||')[0].trim()).join(', ') : '—';
    const newRow = `<tr data-id="${saved.id}">
      <td><input type="checkbox" class="bulk-cb" data-id="${saved.id}" onchange="updateBulkBar('movies')"></td>
      <td>${saved.poster_image?`<img src="${saved.poster_image}" alt="" style="aspect-ratio:2/3;width:36px;object-fit:cover">`:svgFilm(18)}</td>
      <td style="font-weight:500">${saved.title}</td>
      <td style="color:var(--grey)">${saved.release_year||'—'}</td>
      <td style="color:var(--grey)">${dirDisplay}</td>
      <td><div class="action-btns">
        <button class="btn-sm" onclick="editMovie(${mJson})">Edit</button>
        <button class="btn-sm danger" onclick="deleteMovie('${saved.id}')">Delete</button>
      </div></td>
    </tr>`;
    if (id) {
      const existing = tbody.querySelector(`tr[data-id="${id}"]`);
      if (existing) { existing.outerHTML = newRow; } else { loadAdminData('movies'); }
    } else {
      tbody.insertAdjacentHTML('afterbegin', newRow);
      tbody.querySelectorAll('tr td[colspan]').forEach(td => td.closest('tr').remove());
    }
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = 'Save Film'; }
  }
}

async function deleteMovie(id) {
  let row = document.querySelector(`#admin-movies-tbody tr[data-id="${id}"]`);
  const title = row ? row.querySelector('td:nth-child(2)')?.textContent?.trim() : 'this film';
  const ok = await kfsConfirm({ title: `Delete film?`, msg: `<strong style="color:var(--white)">"${title}"</strong> will be permanently removed. This can't be undone.`, okLabel: 'Delete Film' });
  if (!ok) return;
  await apiFetch('/api/admin/movies/'+id,'DELETE');
  localStorage.setItem('kfs_admin_data_change', Date.now().toString()); // signal portal
  row = document.querySelector(`#admin-movies-tbody tr[data-id="${id}"]`);
  if (row) {
    row.style.transition = 'opacity .2s'; row.style.opacity = '0';
    setTimeout(() => {
      row.remove();
      const tbody = document.getElementById('admin-movies-tbody');
      if (!tbody.querySelector('tr[data-id]')) tbody.innerHTML = `<tr><td colspan="5" style="text-align:center;padding:40px;color:var(--grey)">No films yet.</td></tr>`;
    }, 200);
  }
}

function openTestimonialModal(t=null) {
  document.getElementById('testimonial-modal').classList.add('open');
  document.getElementById('testimonial-modal-title').textContent = t ? 'Edit Testimonial' : 'Add Testimonial';
  document.getElementById('testimonial-edit-id').value = t?.id||'';
  document.getElementById('testimonial-name').value = t?.name||'';
  document.getElementById('testimonial-role').value = t?.role||'';
  document.getElementById('testimonial-batch').value = t?.batch||'';
  document.getElementById('testimonial-quote').value = t?.quote||'';
  document.getElementById('testimonial-photo').value='';
}
function editTestimonial(t) { openTestimonialModal(t); }
function closeTestimonialModal() { document.getElementById('testimonial-modal').classList.remove('open'); }

async function saveTestimonial() {
  const id = document.getElementById('testimonial-edit-id').value;
  const btn = document.querySelector('button[data-action="saveTestimonial"]');
  if (btn) { btn.disabled = true; btn.textContent = 'Saving…'; }
  const fd = new FormData();
  fd.append('name', document.getElementById('testimonial-name').value);
  fd.append('role', document.getElementById('testimonial-role').value);
  fd.append('batch', document.getElementById('testimonial-batch').value);
  fd.append('quote', document.getElementById('testimonial-quote').value);
  const photo = document.getElementById('testimonial-photo').files[0];
  if (photo) fd.append('photo', photo);
  const url = id ? '/api/admin/testimonials/'+id : '/api/admin/testimonials';
  try {
    const res = await fetch(url,{method:id?'PUT':'POST', credentials:'include', headers:{'Authorization':'Bearer '+adminToken,'X-CSRF-Token':_csrfToken||''}, body:fd});
    if (!res.ok) { alert('Error saving testimonial'); return; }
    const saved = await res.json();
    closeTestimonialModal();
    const tbody = document.getElementById('admin-testimonials-tbody');
    const tJson = JSON.stringify(saved).replace(/"/g,'&quot;');
    const newRow = `<tr data-id="${saved.id}">
      <td>${saved.photo?`<img src="${saved.photo}" alt="" style="border-radius:50%">`:svgPerson(16)}</td>
      <td style="font-weight:500">${saved.name}</td>
      <td style="max-width:300px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--grey)">"${saved.quote}"</td>
      <td><div class="action-btns">
        <button class="btn-sm" onclick="editTestimonial(${tJson})">Edit</button>
        <button class="btn-sm danger" onclick="deleteTestimonial('${saved.id}')">Delete</button>
      </div></td>
    </tr>`;
    if (id) {
      const existing = tbody.querySelector(`tr[data-id="${id}"]`);
      if (existing) { existing.outerHTML = newRow; } else { loadAdminData('testimonials'); }
    } else {
      tbody.insertAdjacentHTML('afterbegin', newRow);
      tbody.querySelectorAll('tr td[colspan]').forEach(td => td.closest('tr').remove());
    }
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = 'Save Testimonial'; }
  }
}

async function deleteTestimonial(id) {
  if (!confirm('Delete this testimonial?')) return;
  await apiFetch('/api/admin/testimonials/'+id,'DELETE');
  const row = document.querySelector(`#admin-testimonials-tbody tr[data-id="${id}"]`);
  if (row) {
    row.style.transition = 'opacity .2s'; row.style.opacity = '0';
    setTimeout(() => { row.remove(); }, 200);
  }
}

// ── ABOUT US TEAM (Founder / Deans / Deputy Director / Associate Deans / FIC) — admin CRUD ─
const ABOUTUS_ROLE_LABELS = {
  founder: 'Founder',
  dean: 'Dean',
  deputy_director: 'Deputy Director',
  assistant_dean: 'Associate Dean',
  fic: 'Faculty in Charge',
};
// Display order for the /aboutus page and any role-ordered admin view.
const ABOUTUS_ROLE_ORDER = ['founder', 'dean', 'deputy_director', 'assistant_dean', 'fic'];

function _aboutTeamAdminRowHTML(m) {
  const mJson = JSON.stringify(m).replace(/"/g,'&quot;');
  return `<tr data-id="${m.id}">
      <td>${m.photo?`<img src="${m.photo}" alt="" style="width:32px;height:32px;object-fit:cover;border-radius:50%">`:svgPerson(16)}</td>
      <td style="font-weight:500">${m.name}</td>
      <td style="color:var(--grey)">${ABOUTUS_ROLE_LABELS[m.role]||m.role}</td>
      <td><div class="action-btns">
        <button class="btn-sm" onclick="editAboutTeamMember(${mJson})">Edit</button>
        <button class="btn-sm danger" onclick="deleteAboutTeamMember('${m.id}')">Delete</button>
      </div></td>
    </tr>`;
}

async function loadAboutTeamAdmin() {
  const tbody = document.getElementById('admin-aboutus-team-tbody');
  if (!tbody) return;
  const list = await apiFetch('/api/aboutus-team').catch(() => []);
  if (!list || !list.length) {
    tbody.innerHTML = `<tr><td colspan="4" style="text-align:center;padding:24px;color:var(--grey)">No one added yet.</td></tr>`;
    return;
  }
  const sorted = [...list].sort((a, b) => {
    const ra = ABOUTUS_ROLE_ORDER.indexOf(a.role), rb = ABOUTUS_ROLE_ORDER.indexOf(b.role);
    if (ra !== rb) return ra - rb;
    return (a.sort_order ?? 99) - (b.sort_order ?? 99);
  });
  tbody.innerHTML = sorted.map(_aboutTeamAdminRowHTML).join('');
}

function openAboutTeamModal(m=null) {
  document.getElementById('aboutus-team-modal').classList.add('open');
  document.getElementById('aboutus-team-modal-title').textContent = m ? 'Edit Person' : 'Add Person';
  document.getElementById('aboutus-team-edit-id').value = m?.id||'';
  document.getElementById('aboutus-team-name').value = m?.name||'';
  document.getElementById('aboutus-team-role').value = m?.role||'dean';
  document.getElementById('aboutus-team-sort').value = (m && m.sort_order!=null) ? m.sort_order : '';
  document.getElementById('aboutus-team-photo').value='';
}
function editAboutTeamMember(m) { openAboutTeamModal(m); }
function closeAboutTeamModal() { document.getElementById('aboutus-team-modal').classList.remove('open'); }

async function saveAboutTeamMember() {
  const id = document.getElementById('aboutus-team-edit-id').value;
  const btn = document.querySelector('button[data-action="saveAboutTeamMember"]');
  if (btn) { btn.disabled = true; btn.textContent = 'Saving…'; }
  const fd = new FormData();
  fd.append('name', document.getElementById('aboutus-team-name').value);
  fd.append('role', document.getElementById('aboutus-team-role').value);
  fd.append('sort_order', document.getElementById('aboutus-team-sort').value);
  const photo = document.getElementById('aboutus-team-photo').files[0];
  if (photo) fd.append('photo', photo);
  const url = id ? '/api/admin/aboutus-team/'+id : '/api/admin/aboutus-team';
  try {
    const res = await fetch(url,{method:id?'PUT':'POST', credentials:'include', headers:{'Authorization':'Bearer '+adminToken,'X-CSRF-Token':_csrfToken||''}, body:fd});
    if (!res.ok) { alert('Error saving — check name and photo (a photo is required when first adding someone).'); return; }
    closeAboutTeamModal();
    loadAboutTeamAdmin();
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = 'Save'; }
  }
}

async function deleteAboutTeamMember(id) {
  if (!confirm('Remove this person?')) return;
  await apiFetch('/api/admin/aboutus-team/'+id,'DELETE');
  const row = document.querySelector(`#admin-aboutus-team-tbody tr[data-id="${id}"]`);
  if (row) {
    row.style.transition = 'opacity .2s'; row.style.opacity = '0';
    setTimeout(() => { row.remove(); }, 200);
  }
}

// ── ABOUT US IMAGE SCROLLER — admin-managed gallery, top of /aboutus page ───
async function loadAboutGalleryAdmin() {
  const grid = document.getElementById('admin-aboutus-gallery-grid');
  if (!grid) return;
  const list = await apiFetch('/api/aboutus-gallery').catch(() => []);
  if (!list || !list.length) {
    grid.innerHTML = `<span style="color:var(--grey);font-size:13px">No images yet — add a few to start the scroller.</span>`;
    return;
  }
  grid.innerHTML = list.map(g => `
    <div style="position:relative;width:110px;height:80px" data-gid="${g.id}">
      <img src="${g.photo}" alt="" style="width:100%;height:100%;object-fit:cover;border-radius:6px;border:1px solid var(--border)">
      <button type="button" onclick="deleteAboutGalleryImage('${g.id}')" title="Remove"
        style="position:absolute;top:-6px;right:-6px;width:22px;height:22px;border-radius:50%;background:#e53935;color:#fff;border:none;cursor:pointer;font-size:14px;line-height:1;display:flex;align-items:center;justify-content:center">×</button>
    </div>`).join('');
}

async function uploadAboutGalleryImage(inputEl) {
  const file = inputEl.files[0];
  if (!file) return;
  const fd = new FormData();
  fd.append('photo', file);
  try {
    const res = await fetch('/api/admin/aboutus-gallery', {
      method: 'POST', credentials: 'include',
      headers: { 'Authorization': 'Bearer '+adminToken, 'X-CSRF-Token': _csrfToken||'' },
      body: fd,
    });
    if (!res.ok) { alert('Error uploading image'); return; }
    inputEl.value = '';
    loadAboutGalleryAdmin();
  } catch (e) { alert('Error uploading image'); }
}

async function deleteAboutGalleryImage(id) {
  if (!confirm('Remove this image from the scroller?')) return;
  await apiFetch('/api/admin/aboutus-gallery/'+id, 'DELETE');
  loadAboutGalleryAdmin();
}

// ── ABOUT US VIDEO — single admin-managed clip, About Us page ───────────────
function renderAboutUsVideoAdmin(videoUrl) {
  const filenameEl = document.getElementById('aboutus-video-filename');
  const removeBtn = document.getElementById('aboutus-video-remove-btn');
  const preview = document.getElementById('aboutus-video-admin-preview');
  if (!filenameEl || !removeBtn || !preview) return;
  if (videoUrl) {
    filenameEl.textContent = 'Current video uploaded';
    removeBtn.style.display = 'inline-flex';
    preview.src = videoUrl;
    preview.style.display = 'block';
  } else {
    filenameEl.textContent = 'No video uploaded';
    removeBtn.style.display = 'none';
    preview.removeAttribute('src');
    preview.style.display = 'none';
  }
}

async function uploadAboutUsVideo(inputEl) {
  const file = inputEl.files[0];
  if (!file) return;
  if (file.size > 180 * 1024 * 1024) { alert('Video too large — please use a file under 180MB'); inputEl.value=''; return; }
  const filenameEl = document.getElementById('aboutus-video-filename');
  const uploadBtn = document.getElementById('aboutus-video-upload-btn');
  if (uploadBtn) uploadBtn.disabled = true;
  const authHeaders = { 'Authorization': 'Bearer '+adminToken, 'X-CSRF-Token': _csrfToken||'' };
  try {
    // 1. Get a signature from our server
    const sres = await fetch('/api/admin/aboutus-video/sign', { credentials: 'include', headers: authHeaders });
    const sig = await sres.json().catch(() => null);
    if (!sres.ok || !sig) throw new Error((sig && sig.error) || 'Could not start upload');

    // 2. Upload in 20MB chunks straight to Cloudinary
    const endpoint = `https://api.cloudinary.com/v1_1/${sig.cloud_name}/video/upload`;
    const uploadId = Date.now() + '-' + Math.random().toString(36).slice(2);
    const CHUNK = 20 * 1024 * 1024;
    let result = null;
    for (let start = 0; start < file.size; start += CHUNK) {
      const end = Math.min(start + CHUNK, file.size);
      const fd = new FormData();
      fd.append('file', file.slice(start, end), file.name);
      fd.append('api_key', sig.api_key);
      fd.append('timestamp', sig.timestamp);
      fd.append('folder', sig.folder);
      fd.append('signature', sig.signature);
      const r = await fetch(endpoint, {
        method: 'POST',
        headers: { 'X-Unique-Upload-Id': uploadId, 'Content-Range': `bytes ${start}-${end-1}/${file.size}` },
        body: fd,
      });
      const j = await r.json().catch(() => null);
      if (!r.ok) throw new Error((j && j.error && j.error.message) || 'Cloudinary upload failed');
      if (filenameEl) filenameEl.textContent = `Uploading… ${Math.round(end / file.size * 100)}%`;
      result = j;
    }
    if (!result || !result.secure_url) throw new Error('Upload did not finish');

    // 3. Tell our server to save the URL
    const res = await fetch('/api/admin/aboutus-video/save', {
      method: 'POST', credentials: 'include',
      headers: { ...authHeaders, 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: result.secure_url }),
    });
    const data = await res.json().catch(() => null);
    if (!res.ok) throw new Error((data && data.error) || 'Could not save video');
    inputEl.value = '';
    renderAboutUsVideoAdmin(data.url);
  } catch (e) {
    alert(e.message || 'Error uploading video');
    renderAboutUsVideoAdmin(null);
  } finally {
    if (uploadBtn) uploadBtn.disabled = false;
  }
}

async function removeAboutUsVideo() {
  if (!confirm('Remove the About Us video?')) return;
  await apiFetch('/api/admin/aboutus-video', 'DELETE');
  renderAboutUsVideoAdmin(null);
}

function triggerClick_aboutus_video_file(){ document.getElementById('aboutus-video-file')?.click(); }

// ── HOMEPAGE ABOUT FADE SLIDESHOW — admin-managed, homepage About visual box ──
async function loadHomeAboutGalleryAdmin() {
  const grid = document.getElementById('admin-home-about-gallery-grid');
  if (!grid) return;
  // Cache-bust — the public GET route is browser-cacheable (Cache-Control:
  // max-age=120) so the homepage stays fast, but that means without a
  // cache-busting param the admin panel can show a stale list right after
  // an upload/delete. Timestamp param forces a fresh network request.
  const list = await apiFetch('/api/home-about-gallery?_=' + Date.now());
  if (!list || !list.length) {
    grid.innerHTML = `<span style="color:var(--grey);font-size:13px">No photos yet — add at least 2 for the auto-fade slideshow to appear on the homepage.</span>`;
    return;
  }
  grid.innerHTML = list.map(g => `
    <div style="position:relative;width:110px;height:80px" data-gid="${g.id}">
      <img src="${g.photo}" alt="" style="width:100%;height:100%;object-fit:cover;border-radius:6px;border:1px solid var(--border)">
      <button type="button" onclick="deleteHomeAboutGalleryImage('${g.id}')" title="Remove"
        style="position:absolute;top:-6px;right:-6px;width:22px;height:22px;border-radius:50%;background:#e53935;color:#fff;border:none;cursor:pointer;font-size:14px;line-height:1;display:flex;align-items:center;justify-content:center">×</button>
    </div>`).join('');
}

async function uploadHomeAboutGalleryImage(inputEl) {
  const file = inputEl.files[0];
  if (!file) return;
  const fd = new FormData();
  fd.append('photo', file);
  try {
    const res = await fetch('/api/admin/home-about-gallery', {
      method: 'POST', credentials: 'include',
      headers: { 'Authorization': 'Bearer '+adminToken, 'X-CSRF-Token': _csrfToken||'' },
      body: fd,
    });
    if (!res.ok) { alert('Error uploading image'); return; }
    const saved = await res.json().catch(() => null);
    inputEl.value = '';
    // Optimistically drop the new photo straight into the grid so it shows
    // up instantly, instead of waiting on a re-fetch that might still hit
    // a cached response.
    if (saved && saved.id && saved.photo) {
      const grid = document.getElementById('admin-home-about-gallery-grid');
      if (grid) {
        if (grid.querySelector('span')) grid.innerHTML = ''; // clear "no photos yet" placeholder
        grid.insertAdjacentHTML('beforeend', `
          <div style="position:relative;width:110px;height:80px" data-gid="${saved.id}">
            <img src="${saved.photo}" alt="" style="width:100%;height:100%;object-fit:cover;border-radius:6px;border:1px solid var(--border)">
            <button type="button" onclick="deleteHomeAboutGalleryImage('${saved.id}')" title="Remove"
              style="position:absolute;top:-6px;right:-6px;width:22px;height:22px;border-radius:50%;background:#e53935;color:#fff;border:none;cursor:pointer;font-size:14px;line-height:1;display:flex;align-items:center;justify-content:center">×</button>
          </div>`);
      }
    } else {
      loadHomeAboutGalleryAdmin();
    }
  } catch (e) { alert('Error uploading image'); }
}

async function deleteHomeAboutGalleryImage(id) {
  if (!confirm('Remove this photo from the homepage slideshow?')) return;
  await apiFetch('/api/admin/home-about-gallery/'+id, 'DELETE');
  // Remove it from the DOM directly rather than re-fetching (same cache issue).
  const grid = document.getElementById('admin-home-about-gallery-grid');
  const card = grid?.querySelector(`[data-gid="${id}"]`);
  if (card) card.remove();
  if (grid && !grid.children.length) {
    grid.innerHTML = `<span style="color:var(--grey);font-size:13px">No photos yet — add at least 2 for the auto-fade slideshow to appear on the homepage.</span>`;
  }
}


function openAchievementModal(a=null) {
  document.getElementById('achievement-modal').classList.add('open');
  document.getElementById('achievement-modal-title').textContent = a ? 'Edit Achievement' : 'Add Achievement';
  document.getElementById('achievement-edit-id').value = a?.id||'';
  
  document.getElementById('achievement-title').value = a?.title||'';
  document.getElementById('achievement-year').value = a?.year||'';
  document.getElementById('achievement-description').value = a?.description||'';
  document.getElementById('achievement-sort').value = a?.sort_order||99;
}
function editAchievement(a) { openAchievementModal(a); }
function closeAchievementModal() { document.getElementById('achievement-modal').classList.remove('open'); }

async function saveAchievement() {
  const id = document.getElementById('achievement-edit-id').value;
  const btn = document.querySelector('button[data-action="saveAchievement"]');
  if (btn) { btn.disabled = true; btn.textContent = 'Saving…'; }
  const body = {
    title: document.getElementById('achievement-title').value,
    year: document.getElementById('achievement-year').value,
    description: document.getElementById('achievement-description').value,
    sort_order: document.getElementById('achievement-sort').value,
  };
  const url = id ? '/api/admin/achievements/'+id : '/api/admin/achievements';
  try {
    const res = await fetch(url,{method:id?'PUT':'POST', credentials:'include',
      headers:{'Authorization':'Bearer '+adminToken,'Content-Type':'application/json','X-CSRF-Token':_csrfToken||''},
      body:JSON.stringify(body)});
    if (!res.ok) { alert('Error saving achievement'); return; }
    const saved = await res.json();
    closeAchievementModal();
    const tbody = document.getElementById('admin-achievements-tbody');
    const aJson = JSON.stringify(saved).replace(/"/g,'&quot;');
    const newRow = `<tr data-id="${saved.id}">
      <td style="font-weight:500">${saved.title}</td>
      <td style="color:var(--grey)">${saved.year||'—'}</td>
      <td><div class="action-btns">
        <button class="btn-sm" onclick="editAchievement(${aJson})">Edit</button>
        <button class="btn-sm danger" onclick="deleteAchievement('${saved.id}')">Delete</button>
      </div></td>
    </tr>`;
    if (id) {
      const existing = tbody.querySelector(`tr[data-id="${id}"]`);
      if (existing) { existing.outerHTML = newRow; } else { loadAdminData('achievements'); }
    } else {
      tbody.insertAdjacentHTML('afterbegin', newRow);
      tbody.querySelectorAll('tr td[colspan]').forEach(td => td.closest('tr').remove());
    }
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = 'Save'; }
  }
}

async function deleteAchievement(id) {
  if (!confirm('Delete this achievement?')) return;
  await apiFetch('/api/admin/achievements/'+id,'DELETE');
  const row = document.querySelector(`#admin-achievements-tbody tr[data-id="${id}"]`);
  if (row) {
    row.style.transition = 'opacity .2s'; row.style.opacity = '0';
    setTimeout(() => { row.remove(); }, 200);
  }
}

async function saveSettings() {
  const saveBtn = document.getElementById('save-settings-btn');
  if (saveBtn) { saveBtn.disabled = true; saveBtn.textContent = 'Saving...'; }
  try {
    const fd = new FormData();
    // Text fields
    fd.append('site_tagline', document.getElementById('set-tagline').value);
    fd.append('about_text', document.getElementById('set-about').value);
    fd.append('aboutus_text', document.getElementById('set-aboutus-text').value);
    fd.append('stat_members', document.getElementById('set-stat-members').value);
    fd.append('stat_events', document.getElementById('set-stat-events').value);
    fd.append('stat_films', document.getElementById('set-stat-films').value);
    fd.append('stat_years', document.getElementById('set-stat-years').value);
    fd.append('spotlight_name', document.getElementById('set-spotlight-name').value);
    fd.append('spotlight_role', document.getElementById('set-spotlight-role').value);
    fd.append('spotlight_quote', document.getElementById('set-spotlight-quote').value);
    fd.append('spotlight_photo', document.getElementById('set-spotlight-photo').value);
    fd.append('instagram', document.getElementById('set-instagram').value);
    fd.append('youtube', document.getElementById('set-youtube').value);
    fd.append('email', document.getElementById('set-email').value);
    // Team photo file (if a new one was chosen)
    const photoFile = document.getElementById('set-team-photo-file').files[0];
    if (photoFile) fd.append('team_photo', photoFile);
    const res = await fetch('/api/admin/settings', {
      method: 'POST', credentials: 'include',
      headers: { 'Authorization': 'Bearer ' + adminToken, 'X-CSRF-Token': _csrfToken || '' },
      body: fd
    });
    if (res.ok) {
      alert('Settings saved!');
      // Refresh preview if photo was uploaded
      if (photoFile) {
        const d = await res.json().catch(() => ({}));
        // Reload settings to get the new photo URL
        const fresh = await apiFetch('/api/settings');
        if (fresh && fresh.team_photo) {
          document.getElementById('set-team-photo-url').value = fresh.team_photo;
          document.getElementById('team-photo-img').src = fresh.team_photo;
          document.getElementById('team-photo-preview').style.display = 'block';
        }
      }
    } else {
      const err = await res.json().catch(() => ({}));
      alert('Save failed: ' + (err.error || res.status));
    }
  } catch(e) {
    alert('Save failed: ' + e.message);
  } finally {
    if (saveBtn) { saveBtn.disabled = false; saveBtn.textContent = 'Save Settings'; }
  }
}

function insertEmailVar(variable) {
  const ta = document.getElementById('set-email-body');
  if (!ta) return;
  const start = ta.selectionStart ?? ta.value.length;
  const end = ta.selectionEnd ?? ta.value.length;
  ta.value = ta.value.slice(0, start) + variable + ta.value.slice(end);
  ta.focus();
  ta.selectionStart = ta.selectionEnd = start + variable.length;
  updateEmailPreview();
}

let _emailPreviewDebounce = null;
async function updateEmailPreview() {
  clearTimeout(_emailPreviewDebounce);
  _emailPreviewDebounce = setTimeout(async () => {
    const ta = document.getElementById('set-email-body');
    const frame = document.getElementById('email-preview-frame');
    if (!ta || !frame) return;
    try {
      const res = await apiFetch('/api/admin/settings/email-preview', 'POST', { body: ta.value });
      if (res && res.html) frame.srcdoc = res.html;
    } catch (e) { /* non-fatal */ }
  }, 250);
}

async function saveEmailSettings() {
  const btn = document.querySelector('[data-action="saveEmailSettings"]');
  const msg = document.getElementById('email-settings-msg');
  if (btn) { btn.disabled = true; btn.textContent = 'Saving...'; }
  try {
    const fd = new FormData();
    const apiKey = document.getElementById('set-brevo-api-key').value.trim();
    if (apiKey) fd.append('brevo_api_key', apiKey);
    fd.append('smtp_from_name', document.getElementById('set-smtp-from-name').value.trim());
    fd.append('email_confirmation_body', document.getElementById('set-email-body').value);
    const res = await fetch('/api/admin/settings', {
      method: 'POST', credentials: 'include', headers: { 'Authorization': 'Bearer ' + adminToken, 'x-csrf-token': _csrfToken || '' }, body: fd
    });
    if (res.ok) {
      if (msg) { msg.style.color='#4caf50'; msg.textContent = '✓ Email settings saved!'; setTimeout(()=>{ msg.textContent=''; }, 4000); }
      document.getElementById('set-brevo-api-key').value = '';
      document.getElementById('set-brevo-api-key').placeholder = '(saved — enter new to change)';
    } else {
      const err = await res.json().catch(()=>({}));
      if (msg) { msg.style.color='#ff453a'; msg.textContent = 'Save failed: ' + (err.error || res.status); }
    }
  } catch(e) {
    if (msg) { msg.style.color='#ff453a'; msg.textContent = 'Error: ' + e.message; }
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = 'Save Email Settings'; }
  }
}

async function sendTestEmail() {
  const btn = document.querySelector('[data-action="sendTestEmail"]');
  const msg = document.getElementById('email-settings-msg');
  const to = prompt('Send test confirmation email to which address?');
  if (!to || !to.includes('@')) return;
  if (btn) { btn.disabled = true; btn.textContent = 'Sending...'; }
  try {
    const res = await fetch('/api/admin/email/test', {
      method: 'POST', credentials: 'include',
      headers: { 'Authorization': 'Bearer ' + adminToken, 'Content-Type': 'application/json', 'x-csrf-token': _csrfToken || '' },
      body: JSON.stringify({ to })
    });
    const d = await res.json().catch(()=>({}));
    if (res.ok) {
      if (msg) { msg.style.color='#4caf50'; msg.textContent = '✓ Test email sent to ' + to; setTimeout(()=>{ msg.textContent=''; }, 6000); }
    } else {
      if (msg) { msg.style.color='#ff453a'; msg.textContent = 'Failed: ' + (d.error || res.status); }
    }
  } catch(e) {
    if (msg) { msg.style.color='#ff453a'; msg.textContent = 'Error: ' + e.message; }
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = 'Send Test Email'; }
  }
}

async function saveNoShortsEgg() {
  const btn = document.querySelector('[data-action="saveNoShortsEgg"]');
  const msg = document.getElementById('noshorts-egg-msg');
  if (btn) { btn.disabled = true; btn.textContent = 'Saving...'; }
  try {
    const fd = new FormData();
    const eggFile = document.getElementById('set-egg-img-file').files[0];
    if (eggFile) fd.append('easter_egg_img', eggFile);
    if (!eggFile && !document.getElementById('set-egg-img-url').value)
      fd.append('easter_egg_img_clear', '1');
    fd.append('easter_egg_shorts_heading', document.getElementById('set-egg-shorts-heading').value);
    fd.append('easter_egg_shorts_sub', document.getElementById('set-egg-shorts-sub').value);
    fd.append('easter_egg_noshorts_fallback', document.getElementById('set-egg-noshorts-fallback').value);
    const res = await fetch('/api/admin/settings', {
      method: 'POST', credentials: 'include',
      headers: { 'Authorization': 'Bearer ' + adminToken, 'X-CSRF-Token': _csrfToken || '' },
      body: fd
    });
    if (res.ok) {
      if (msg) { msg.style.color='#4caf50'; msg.textContent = '✓ No Shorts Easter Egg saved!'; setTimeout(()=>{ msg.textContent=''; msg.style.color=''; }, 4000); }
      else alert('Easter Egg saved!');
      // Refresh egg image preview if a new one was uploaded
      if (eggFile) {
        const fresh = await apiFetch('/api/settings');
        if (fresh && fresh.easter_egg_img) {
          document.getElementById('set-egg-img-url').value = fresh.easter_egg_img;
          document.getElementById('egg-img-thumb').src = fresh.easter_egg_img;
          document.getElementById('egg-img-preview').style.display = 'block';
          window._easterEggImg = fresh.easter_egg_img;
        }
      }
    } else {
      const err = await res.json().catch(() => ({}));
      if (msg) { msg.style.color='#e74c3c'; msg.textContent = 'Save failed: ' + (err.error || res.status); }
      else alert('Save failed: ' + (err.error || res.status));
    }
  } catch(e) {
    if (msg) { msg.style.color='#e74c3c'; msg.textContent = 'Save failed: ' + e.message; }
    else alert('Save failed: ' + e.message);
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = 'Save No Shorts Easter Egg'; }
  }
}

async function changePassword() {
  const curr = document.getElementById('current-password').value;
  const np   = document.getElementById('new-password').value;
  const cp   = document.getElementById('confirm-password').value;
  const msg  = document.getElementById('change-pw-msg');
  if (!curr) { if(msg) msg.textContent = 'Please enter your current password'; else alert('Please enter your current password'); return; }
  if (np !== cp) { if(msg) msg.textContent = 'Passwords do not match'; else alert('Passwords do not match'); return; }
  if (np.length < 8) { if(msg) msg.textContent = 'Password must be at least 8 characters'; else alert('Password must be at least 8 characters'); return; }
  const res = await fetch('/api/admin/change-password',{method:'POST', credentials:'include',
    headers:{'Authorization':'Bearer '+adminToken,'Content-Type':'application/json','x-csrf-token': _csrfToken || ''},
    body:JSON.stringify({currentPassword:curr, newPassword:np})});
  if (res.ok) {
    document.getElementById('current-password').value='';
    document.getElementById('new-password').value='';
    document.getElementById('confirm-password').value='';
    if(msg) { msg.style.color='#4caf50'; msg.textContent = '✓ Password changed successfully!'; setTimeout(()=>{ msg.textContent=''; msg.style.color=''; }, 4000); }
    else alert('Password changed!');
  } else {
    const err = await res.json().catch(()=>({}));
    if(msg) { msg.style.color='#e74c3c'; msg.textContent = (err.error || 'Failed to change password'); }
    else alert('Failed: ' + (err.error || 'Unknown error'));
  }
}

// ── TWO-FACTOR AUTH ────────────────────────────────────────────────────────────
function tfa_updateStatusCard(enabled) {
  const label = document.getElementById('tfa-status-label');
  const desc  = document.getElementById('tfa-status-desc');
  const badge = document.getElementById('tfa-status-badge');
  const iconWrap = document.getElementById('tfa-status-icon');
  if (enabled) {
    label.textContent = '2FA is enabled';
    desc.textContent  = 'Your account is protected with a second factor.';
    badge.textContent = 'ON';
    badge.style.background = 'rgba(80,200,120,.12)';
    badge.style.borderColor = 'rgba(80,200,120,.3)';
    badge.style.color = '#50c878';
    iconWrap.style.background = 'rgba(80,200,120,.1)';
    iconWrap.style.borderColor = 'rgba(80,200,120,.25)';
  } else {
    label.textContent = '2FA is disabled';
    desc.textContent  = 'Add a second layer of security to your account.';
    badge.textContent = 'OFF';
    badge.style.background = 'rgba(245,245,245,.07)';
    badge.style.borderColor = 'var(--border)';
    badge.style.color = 'var(--grey)';
    iconWrap.style.background = 'rgba(245,245,245,.06)';
    iconWrap.style.borderColor = 'var(--border)';
  }
}

function tfa_showBlocks(state) {
  // state: 'setup' | 'qr' | 'enabled'
  document.getElementById('tfa-setup-block').style.display   = state === 'setup'   ? '' : 'none';
  document.getElementById('tfa-qr-block').style.display      = state === 'qr'      ? '' : 'none';
  document.getElementById('tfa-enabled-block').style.display = state === 'enabled' ? '' : 'none';
}

function tfa_initSection() {
  // Read current 2FA status from login response stored in window
  const enabled = !!(window._currentAdmin && window._currentAdmin.totp_enabled);
  tfa_updateStatusCard(enabled);
  tfa_showBlocks(enabled ? 'enabled' : 'setup');
  document.getElementById('tfa-verify-msg').textContent = '';
  document.getElementById('tfa-disable-msg') && (document.getElementById('tfa-disable-msg').textContent = '');
  tfa_loadRecoveryEmail();
}

async function tfa_loadRecoveryEmail() {
  const input = document.getElementById('tfa-recovery-email-input');
  const msgEl = document.getElementById('tfa-recovery-email-msg');
  if (!input) return;
  if (msgEl) msgEl.textContent = '';
  try {
    const r = await fetch('/api/admin/contact-info', {
      headers: { 'Authorization': 'Bearer ' + adminToken }, credentials: 'include',
    });
    const d = await r.json().catch(() => ({}));
    input.value = d.email || '';
  } catch (e) { /* non-fatal — leave field blank */ }
}

async function tfa_saveRecoveryEmail() {
  const input = document.getElementById('tfa-recovery-email-input');
  const btn = document.getElementById('tfa-recovery-email-save-btn');
  const msgEl = document.getElementById('tfa-recovery-email-msg');
  const email = input.value.trim();
  if (msgEl) { msgEl.style.color = '#ff6060'; msgEl.textContent = ''; }
  if (!email) { if (msgEl) msgEl.textContent = 'Please provide an email for account recovery'; return; }
  btn.disabled = true; btn.textContent = 'Saving…';
  try {
    const r = await fetch('/api/admin/contact-info', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + adminToken, 'X-CSRF-Token': _csrfToken || '' },
      body: JSON.stringify({ email }),
      credentials: 'include',
    });
    const d = await r.json().catch(() => null);
    if (!r.ok) { if (msgEl) msgEl.textContent = (d && d.error) || 'Could not save'; return; }
    window._adminHasRecoveryContact = true;
    const banner = document.getElementById('admin-recovery-banner');
    if (banner) banner.classList.remove('show');
    if (msgEl) { msgEl.style.color = '#22c55e'; msgEl.textContent = 'Saved!'; }
  } catch (e) {
    if (msgEl) msgEl.textContent = e.message || 'Could not connect to server';
  } finally {
    btn.disabled = false;
    btn.textContent = 'Save';
  }
}

async function tfa_startSetup() {
  const btn = document.getElementById('tfa-start-btn');
  btn.disabled = true;
  btn.textContent = 'Loading…';
  try {
    const data = await apiFetch('/api/admin/2fa/setup');
    if (!data || !data.qr_code) throw new Error('Setup failed');
    document.getElementById('tfa-qr-img').src = data.qr_code;
    document.getElementById('tfa-secret-text').textContent = data.secret || '';
    document.getElementById('tfa-verify-input').value = '';
    document.getElementById('tfa-verify-msg').textContent = '';
    tfa_showBlocks('qr');
    setTimeout(() => document.getElementById('tfa-verify-input').focus(), 200);
  } catch(e) {
    alert('Could not start 2FA setup. Please try again.');
  } finally {
    btn.disabled = false;
    btn.innerHTML = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" style="display:inline;vertical-align:middle;margin-right:6px"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>Enable Two-Factor Auth';
  }
}

function tfa_cancelSetup() {
  tfa_showBlocks('setup');
  document.getElementById('tfa-verify-input').value = '';
  document.getElementById('tfa-verify-msg').textContent = '';
}

async function tfa_verifyCode() {
  const code = (document.getElementById('tfa-verify-input').value || '').replace(/\s/g,'');
  const msg  = document.getElementById('tfa-verify-msg');
  const btn  = document.getElementById('tfa-verify-btn');
  if (!code || code.length < 6) { msg.style.color='#e74c3c'; msg.textContent='Enter the 6-digit code from your authenticator app.'; return; }
  btn.disabled = true; btn.textContent = 'Verifying…';
  msg.style.color = 'var(--grey)'; msg.textContent = '';
  try {
    const res = await apiFetch('/api/admin/2fa/verify','POST',{ code });
    if (res && res.success) {
      if (window._currentAdmin) window._currentAdmin.totp_enabled = true;
      tfa_updateStatusCard(true);
      tfa_showBlocks('enabled');
    } else {
      msg.style.color = '#e74c3c';
      msg.textContent = (res && res.error) || 'Invalid code. Try again.';
    }
  } catch(e) {
    msg.style.color = '#e74c3c';
    msg.textContent = 'Verification failed. Check your connection.';
  } finally {
    btn.disabled = false; btn.textContent = 'Verify & Activate';
  }
}

async function tfa_disableSelf() {
  const msg = document.getElementById('tfa-disable-msg');
  if (!confirm('Disable Two-Factor Authentication?\n\nYou will no longer need a code to log in. This reduces your account security.')) return;
  msg.style.color = 'var(--grey)'; msg.textContent = 'Disabling…';
  try {
    const res = await apiFetch('/api/admin/2fa/disable','POST',{});
    if (res && res.success) {
      if (window._currentAdmin) window._currentAdmin.totp_enabled = false;
      tfa_updateStatusCard(false);
      tfa_showBlocks('setup');
      msg.textContent = '';
    } else {
      msg.style.color = '#e74c3c'; msg.textContent = (res && res.error) || 'Failed to disable 2FA.';
    }
  } catch(e) {
    msg.style.color = '#e74c3c'; msg.textContent = 'Network error. Please try again.';
  }
}

async function masterDisable2FA(adminId, adminName) {
  if (!confirm(`Disable 2FA for "${adminName}"?\n\nThey will be able to log in without an authenticator code until they re-enable it.`)) return;
  try {
    const res = await apiFetch('/api/admin/2fa/disable','POST',{ admin_id: adminId });
    if (res && res.success) {
      loadAdminData('admins');
    } else {
      alert((res && res.error) || 'Failed to disable 2FA.');
    }
  } catch(e) {
    alert('Network error. Please try again.');
  }
}

function execCmd(cmd, val=null) {
  document.getElementById('blog-editor-content').focus();
  document.execCommand(cmd, false, val);
}
function insertLink() {
  let url = prompt('Enter URL:');
  if (!url) return;
  url = url.trim();
  // Auto-prepend https:// if no protocol was given, so "example.com" doesn't
  // resolve as a relative link on this site (e.g. kiitfilmsociety.in/example.com).
  if (!/^([a-z][a-z0-9+.-]*:|\/|#)/i.test(url)) url = 'https://' + url;
  execCmd('createLink', url);
}

function previewTeamPhoto(input) {
  if (!input.files || !input.files[0]) return;
  const file = input.files[0];
  if (file.size > 20 * 1024 * 1024) {
    alert('Photo is too large (' + (file.size/1024/1024).toFixed(1) + 'MB). Please use an image under 20MB.');
    input.value = '';
    return;
  }
  document.getElementById('team-photo-filename').textContent = file.name;
  const reader = new FileReader();
  reader.onload = function(e) {
    document.getElementById('team-photo-img').src = e.target.result;
    document.getElementById('team-photo-preview').style.display = 'block';
    document.getElementById('team-photo-clear-btn').style.display = 'inline-flex';
  };
  reader.readAsDataURL(file);
}

function clearTeamPhoto() {
  document.getElementById('set-team-photo-file').value = '';
  document.getElementById('set-team-photo-url').value = '';
  document.getElementById('team-photo-img').src = '';
  document.getElementById('team-photo-preview').style.display = 'none';
  document.getElementById('team-photo-clear-btn').style.display = 'none';
  document.getElementById('team-photo-filename').textContent = 'No file chosen';
}

function previewEggImg(input) {
  if (!input.files || !input.files[0]) return;
  const file = input.files[0];
  document.getElementById('egg-img-filename').textContent = file.name;
  const reader = new FileReader();
  reader.onload = e => {
    document.getElementById('egg-img-thumb').src = e.target.result;
    document.getElementById('egg-img-preview').style.display = 'block';
    document.getElementById('egg-img-clear-btn').style.display = 'inline-flex';
  };
  reader.readAsDataURL(file);
}
function clearEggImg() {
  document.getElementById('set-egg-img-file').value = '';
  document.getElementById('set-egg-img-url').value = '';
  document.getElementById('egg-img-thumb').src = '';
  document.getElementById('egg-img-preview').style.display = 'none';
  document.getElementById('egg-img-clear-btn').style.display = 'none';
  document.getElementById('egg-img-filename').textContent = 'No file chosen';
  window._easterEggImg = '';
}

// ── CUSTOM SEARCH EASTER EGGS ────────────────────────────────────────────────
window._customSearchEggs = [];

async function loadCustomEggsUI() {
  const list = document.getElementById('cegg-list');
  if (!list) return;
  try {
    const eggs = await apiFetch('/api/settings/custom-eggs');
    window._customSearchEggs = Array.isArray(eggs) ? eggs : [];
  } catch(e) { window._customSearchEggs = []; }
  renderCustomEggsUI();
}

function renderCustomEggsUI() {
  const list = document.getElementById('cegg-list');
  if (!list) return;
  const eggs = window._customSearchEggs || [];
  if (!eggs.length) {
    list.innerHTML = '<span style="font-size:12px;color:var(--grey)">No custom easter eggs yet.</span>';
    return;
  }
  list.innerHTML = eggs.map((e, i) => `
    <div class="cegg-item">
      <span class="cegg-kw">"${e.keyword}"</span>
      <span class="cegg-text">${e.heading||''}${e.subtext ? ' — '+e.subtext : ''}${e.image_url ? '<span class="cegg-has-img" style="margin-left:4px"><svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="18" height="18" rx="2"/><circle cx="8.5" cy="8.5" r="1.5"/><polyline points="21 15 16 10 5 21"/></svg></span>' : ''}</span>
      <button class="cegg-del" onclick="deleteCustomEgg(${i})" title="Delete">×</button>
    </div>
  `).join('');
}

async function addCustomEgg() {
  const kw = document.getElementById('cegg-kw').value.trim().toLowerCase();
  const head = document.getElementById('cegg-head').value.trim();
  const sub = document.getElementById('cegg-sub').value.trim();
  const imgFile = document.getElementById('cegg-img-file').files[0];
  const msg = document.getElementById('cegg-msg');

  if (!kw) { msg.textContent = 'Keyword is required.'; return; }
  if (!head && !imgFile) { msg.textContent = 'Heading or an image is required.'; return; }
  if (window._customSearchEggs.some(e => e.keyword === kw)) {
    msg.textContent = `Keyword "${kw}" already exists. Delete the old one first.`; return;
  }

  msg.textContent = 'Saving…';
  let image_url = null;
  if (imgFile) {
    // Upload via a dedicated endpoint that does NOT touch the No Shorts easter_egg_img setting
    const fd = new FormData();
    fd.append('image', imgFile);
    try {
      const r = await apiFetch('/api/admin/settings/custom-egg-upload', 'POST', fd);
      if (!r || !r.url) { msg.textContent = 'Image upload failed.'; return; }
      image_url = r.url;
    } catch(e) { msg.textContent = 'Image upload failed: ' + e.message; return; }
  }

  const newEgg = { keyword: kw, heading: head, subtext: sub, image_url };
  const eggs = [...(window._customSearchEggs || []), newEgg];
  try {
    await apiFetch('/api/admin/settings/custom-eggs', 'POST', { eggs });
    window._customSearchEggs = eggs;
    renderCustomEggsUI();
    document.getElementById('cegg-kw').value = '';
    document.getElementById('cegg-head').value = '';
    document.getElementById('cegg-sub').value = '';
    document.getElementById('cegg-img-file').value = '';
    document.getElementById('cegg-img-name').textContent = 'No file';
    msg.textContent = 'Easter egg added!';
    setTimeout(() => { msg.textContent = ''; }, 2000);
  } catch(e) { msg.textContent = 'Save failed: ' + e.message; }
}

async function deleteCustomEgg(idx) {
  const eggs = (window._customSearchEggs || []).filter((_, i) => i !== idx);
  try {
    await apiFetch('/api/admin/settings/custom-eggs', 'POST', { eggs });
    window._customSearchEggs = eggs;
    renderCustomEggsUI();
  } catch(e) { alert('Delete failed: ' + e.message); }
}
// ─────────────────────────────────────────────────────────────────────────────



async function apiFetch(url, method='GET', body=null) {
  const opts = { method, headers:{}, credentials: 'include' };
  if (adminToken) opts.headers['Authorization'] = 'Bearer '+adminToken;
  // Include CSRF token on all write requests
  if (_csrfToken && !['GET','HEAD'].includes(method)) {
    opts.headers['X-CSRF-Token'] = _csrfToken;
  }
  if (body) {
    if (body instanceof FormData) {
      opts.body = body;
    } else if (typeof body === 'string') {
      opts.headers['Content-Type'] = 'application/json';
      opts.body = body;
    } else {
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
  }
  try {
    const res = await fetch(url, opts);
    const ct = res.headers.get('content-type') || '';
    if (!ct.includes('application/json')) {
      const msg = 'Server returned non-JSON for ' + url + ' (status ' + res.status + '). Redeploy may be needed.';
      console.error('apiFetch:', msg);
      showAdminError(msg);
      return null;
    }
    const data = await res.json().catch(() => null);
    if (!res.ok) {
      console.warn('apiFetch error:', method, url, res.status, data?.error || data);
      // A 401 here means the interceptor already tried a silent refresh and
      // it genuinely failed (and already showed its own message) — no need
      // to duplicate that. 403/5xx are shown here as before.
      if (res.status === 403) showAdminError('Access denied: ' + (data?.error || 'insufficient permissions'));
      else if (res.status >= 500) showAdminError('Server error on ' + url + ': ' + (data?.error || res.status));
    }
    return data;
  } catch(e) {
    console.error('apiFetch network error:', url, e);
    showAdminError('Network error: could not reach ' + url);
    return null;
  }
}

function showAdminError(msg) {
  const isAdmin = document.getElementById('admin-panel')?.classList.contains('active');
  // Public visitors and crawlers (Googlebot's screenshot showed this red bar) must never
  // see raw API errors — log them for debugging, only show the bar to logged-in admins.
  if (!isAdmin && !adminToken) { console.warn('[api]', msg); return; }
  let bar = document.getElementById('admin-error-bar');
  if (!bar) {
    bar = document.createElement('div');
    bar.id = 'admin-error-bar';
    document.body.appendChild(bar);
  }
  if (isAdmin) {
    bar.style.cssText = 'position:fixed;top:0;left:220px;right:0;z-index:9999;background:#c0392b;color:#fff;padding:10px 20px;font-size:13px;display:flex;align-items:center;justify-content:space-between;gap:16px;font-family:inherit';
  } else {
    bar.style.cssText = 'position:fixed;top:70px;left:50%;transform:translateX(-50%);z-index:9999;background:#c0392b;color:#fff;padding:10px 20px;border-radius:8px;font-size:13px;display:flex;align-items:center;gap:16px;font-family:inherit;box-shadow:0 4px 20px rgba(0,0,0,.4);max-width:90vw';
  }
  const close = document.createElement('button');
  close.textContent = '×';
  close.style.cssText = 'background:none;border:none;color:#fff;cursor:pointer;font-size:16px;opacity:.8;font-family:inherit;flex-shrink:0';
  close.onclick = () => bar.remove();
  bar.innerHTML = '';
  bar.appendChild(document.createTextNode(msg));
  bar.appendChild(close);
  clearTimeout(bar._t);
  bar._t = setTimeout(() => bar?.remove(), 8000);
}

async function checkRoute() {
  // Wait for wrapped config to resolve before routing, so we never
  // briefly flash the wrapped page if it is disabled.
  await Promise.race([_wrappedNavReady, new Promise(function (r) { setTimeout(r, 2500); })]);
  // Now safe to restore the wrapped page element — only if config says it is enabled.
  // Guarding here (in addition to the CSS rule below) prevents any JS-timing flash.
  const wp = document.getElementById('page-wrapped');
  if (wp && _wrappedConfig?.enabled !== false) wp.style.display = '';

  // Emailed "Edit your registration" links carry ?editReg=<eventId> and can
  // land on any path (root, /events, a slugged event link, etc.) — handle it
  // first, independent of path routing, then fall through to normal routing.
  const editRegId = new URLSearchParams(window.location.search).get('editReg');
  if (editRegId) {
    navigate('events', false);
    setTimeout(() => openEditRegModalById(editRegId), 400);
    return;
  }

  const path = window.location.pathname.replace(/^\//, '');
  if (!path || path === 'home') { navigate('home', false); return; }
  if (path === 'admin') { navigate('admin', false); return; }
  if (path === 'credits') { navigate('credits', false); return; }

  const blogMatch  = path.match(/^blog\/(.+)/);
  const filmMatch  = path.match(/^films\/(.+)/);
  const studioMatch = path.match(/^studio\/(.+)/);
  const strandMatch = path.match(/^(?:strand|social-strand)\/[^/]+\/([^/]+)/) ||
                      path.match(/^strand\/([^/]+)/);
  const eventMatch = path.match(/^events\/(.+)/);
  const formMatch = path.match(/^forms\/([^/]+)/);
  // legacy /movies/ URLs redirect to films
  const movieLegacy = path.match(/^movies\/(.+)/);
  // collaborate edit link
  const collabEditMatch = path.match(/^collaborate\/edit\/(.+)/);
  if (collabEditMatch) {
    loadCollabEditToken(collabEditMatch[1]);
    return;
  }

  // bare /social-strand → public Strand feed page (same as /strand)
  if (path === 'social-strand') { navigate('strand', false); return; }

  // Extract ID from the tail of a slug: "my-post-title-42" → "42"
  // Works for both numeric IDs and UUIDs.
  function idFromSlug(slug) {
    if (!slug) return null;
    const uuidM = slug.match(/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/i);
    if (uuidM) return uuidM[1];
    const numM = slug.match(/-([^-]+)$/);
    if (numM) return numM[1];
    return slug;
  }

  if (filmMatch || movieLegacy) {
    const slug = (filmMatch || movieLegacy)[1];
    const id   = idFromSlug(slug);
    if (id) {
      try {
        const movie = await apiFetch('/api/movies/' + id);
        if (movie && movie.id) { openMovie(movie.id); return; }
      } catch(e) {}
    }
    navigate('movies', false);
    return;
  }

  if (blogMatch) {
    const slug = blogMatch[1];
    const id   = idFromSlug(slug);
    if (id) {
      try {
        const blog = await apiFetch('/api/blogs/' + id);
        if (blog && blog.id) { openBlog(blog.id); return; }
      } catch(e) {}
    }
    navigate('blog', false);
    return;
  }

  if (studioMatch) {
    const slug = studioMatch[1];
    const id   = idFromSlug(slug);
    if (id) {
      try {
        const project = await apiFetch('/api/studio/projects/' + id);
        if (project && project.id) { navigate('strand', false); pswOpenDetail(project.id); return; }
      } catch(e) {}
    }
    navigate('strand', false);
    return;
  }

  // /social-strand/:username/:postid  OR  /strand/:slug  (legacy)
  if (strandMatch) {
    const id = idFromSlug(strandMatch[1]);
    if (id) {
      try {
        const project = await apiFetch('/api/studio/projects/' + id);
        if (project && project.id) { navigate('strand', false); pswOpenDetail(project.id); return; }
      } catch(e) {}
    }
    navigate('strand', false);
    return;
  }

  if (formMatch) {
    navigate('form-fill', false);
    loadStandaloneFormPage(formMatch[1]);
    return;
  }

  if (eventMatch) {
    // Events have no dedicated detail page — navigate to the events list.
    const slug = eventMatch[1];
    const id   = idFromSlug(slug);
    // Shareable form links carry ?register=1 — open the registration form directly
    // instead of just landing on the events page.
    const wantsForm = new URLSearchParams(window.location.search).get('register') === '1';
    navigate('events', false);
    if (id && wantsForm) {
      (async () => {
        try {
          const events = await apiFetch('/api/events');
          const ev = (events || []).find(x => String(x.id) === String(id));
          if (ev) {
            // Give the events page a moment to finish its own navigation/render first.
            setTimeout(() => {
              openEventForm(ev.id, ev.title, ev.event_date || '', ev.event_time || '', ev.location || '', ev.location_link || '', ev.whatsapp_group_link || '');
            }, 500);
            return;
          }
        } catch (e) {}
        // Fall back to highlighting the card if the form/event couldn't be loaded.
        _highlightEventCard(id);
      })();
      return;
    }
    if (id) {
      // Plain event link (no ?register=1) — scroll to & highlight the matching card.
      _highlightEventCard(id);
    }
    return;
  }

  navigate(path, false);
}

function _highlightEventCard(id) {
  setTimeout(() => {
    const card = document.querySelector(`[data-event-id="${id}"]`);
    if (card) {
      card.scrollIntoView({ behavior: 'smooth', block: 'center' });
      card.classList.add('event-highlight');
      setTimeout(() => card.classList.remove('event-highlight'), 2000);
    }
  }, 800);
}

document.querySelectorAll('.modal-overlay').forEach(overlay=>{
  overlay.addEventListener('click', e=>{
    if (e.target === overlay) overlay.classList.remove('open');
  });
});

// ── DELEGATED CLICK HANDLER — no UUIDs in HTML ───────────────────────────
document.addEventListener('click', function(e) {
  // Member profile open (crew names, cast tags, member cards, member rows)
  const memberEl = e.target.closest('[data-member-idx]');
  if (memberEl) {
    const idx = parseInt(memberEl.dataset.memberIdx, 10);
    const member = window._memberRegistry && window._memberRegistry[idx];
    if (member) openMemberProfile(member);
    return;
  }
  // Movie open from member profile film grid
  const filmEl = e.target.closest('[data-open-movie]');
  if (filmEl) {
    const id = filmEl.dataset.openMovie;
    closeMemberProfile();
    openMovie(id);
    return;
  }
  // Movie card click (films grid)
  const movieCard = e.target.closest('[data-movie-id]');
  if (movieCard && !e.target.closest('[data-watch-id]')) {
    openMovie(movieCard.dataset.movieId);
    return;
  }
  // Watchlist badge click
  const watchEl = e.target.closest('[data-watch-id]');
  if (watchEl) {
    e.stopPropagation();
    const id = watchEl.dataset.watchId;
    const card = watchEl.closest('.movie-card');
    toggleWatchStatusCard(id, card);
    return;
  }
});

// Fetch wrapped config early so the nav link is hidden/shown on every page,
// not just when the user visits the Wrapped section.
// Store the promise so checkRoute can await it before deciding whether to show wrapped.
const _wrappedNavReady = (async function initWrappedNav() {
  try {
    const config = await apiFetch('/api/wrapped/config').catch(() => null);
    if (config) _wrappedConfig = config;
    const wrappedNavLink = document.querySelector('[data-page="wrapped"]')?.parentElement;
    if (wrappedNavLink) {
      wrappedNavLink.style.display = (_wrappedConfig.enabled === false) ? 'none' : '';
    }
  } catch(e) { /* silently ignore — nav defaults to visible */ }
})();

// The wrapped page is hidden via display:none in HTML and revealed by checkRoute after config loads.

checkRoute();
setTimeout(() => document.body.classList.add('loaded'), 600);

// ── EVENT COUNTDOWN POPUP ──


// ── NOTIFICATIONS ──────────────────────────────────────────────────────
let allNotifications = [];

async function loadNotifications() {
  try {
    const res = await fetch('/api/settings');
    const data = await res.json();
    // /api/settings returns a plain object {key: value, ...}
    const raw = data && data.notifications;
    allNotifications = raw ? JSON.parse(raw) : [];
  } catch(e) { allNotifications = []; }
  renderNotifTable();

}

function renderNotifTable() {
  const tbody = document.getElementById('notif-tbody');
  if (!tbody) return;
  if (!allNotifications.length) {
    tbody.innerHTML = '<tr><td colspan="5" style="text-align:center;color:var(--grey);padding:40px">No notifications yet.<\/td><\/tr>';
    return;
  }
  const typeLabels = {announcement:'Announcement',achievement:'Achievement',film:'Film',event:'Event'};
  tbody.innerHTML = allNotifications.map((n,i) => `
    <tr>
      <td style="font-weight:600">${n.title}<\/td>
      <td>${typeLabels[n.type]||n.type}<\/td>
      <td style="color:var(--grey);max-width:180px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${n.message||''}<\/td>
      <td><span style="padding:3px 10px;border-radius:20px;font-size:11px;font-weight:600;letter-spacing:.06em;background:${n.active?'rgba(255,255,255,.12)':'rgba(255,255,255,.04)'};color:${n.active?'#f5f5f5':'#888'}">${n.active?'ACTIVE':'OFF'}<\/span><\/td>
      <td><div class="action-btns">
        <button class="btn-edit" onclick="openNotifModal(${i})">Edit<\/button>
        <button class="btn-delete" onclick="deleteNotif(${i})">Delete<\/button>
      <\/div><\/td>
    <\/tr>`).join('');
}

function openNotifModal(idx) {
  const modal = document.getElementById('notif-modal-overlay');
  modal.classList.add('open');
  if (idx !== undefined) {
    const n = allNotifications[idx];
    document.getElementById('notif-modal-title').textContent = 'Edit Notification';
    document.getElementById('notif-id').value = idx;
    document.getElementById('notif-title').value = n.title||'';
    document.getElementById('notif-type').value = n.type||'announcement';
    document.getElementById('notif-message').value = n.message||'';
    document.getElementById('notif-btn-text').value = n.btnText||'';
    document.getElementById('notif-btn-page').value = n.btnPage||'';
    document.getElementById('notif-active').checked = !!n.active;
  } else {
    document.getElementById('notif-modal-title').textContent = 'New Notification';
    document.getElementById('notif-id').value = '';
    document.getElementById('notif-title').value = '';
    document.getElementById('notif-type').value = 'announcement';
    document.getElementById('notif-message').value = '';
    document.getElementById('notif-btn-text').value = '';
    document.getElementById('notif-btn-page').value = '';
    document.getElementById('notif-active').checked = true;
  }
}
function closeNotifModal() {
  document.getElementById('notif-modal-overlay').classList.remove('open');
}
async function saveNotif() {
  const idx = document.getElementById('notif-id').value;
  const notif = {
    title: document.getElementById('notif-title').value.trim(),
    type: document.getElementById('notif-type').value,
    message: document.getElementById('notif-message').value.trim(),
    btnText: document.getElementById('notif-btn-text').value.trim(),
    btnPage: document.getElementById('notif-btn-page').value,
    active: document.getElementById('notif-active').checked,
  };
  if (!notif.title) { alert('Title is required'); return; }
  if (idx !== '') allNotifications[parseInt(idx)] = notif;
  else allNotifications.push(notif);
  await saveNotifToServer();
  closeNotifModal();
  renderNotifTable();
  // Show a live preview popup so admin can see it immediately
  if (notif.active) {
    const typeIcons = {announcement:'',achievement:'',film:'',event:''};
    const overlay = document.createElement('div');
    overlay.className = 'notif-popup-overlay';
    overlay.innerHTML = `
      <div class="notif-popup-box">
        <div style="font-size:10px;letter-spacing:.15em;text-transform:uppercase;color:#666;margin-bottom:8px">PREVIEW<\/div>
        <div class="ep-label">${(notif.type||'').charAt(0).toUpperCase()+(notif.type||'').slice(1)}<\/div>
        <div class="ep-title" style="font-size:20px;margin-bottom:10px;line-height:1.3">${notif.title}<\/div>
        ${notif.message ? `<div style="font-size:13px;color:#888;line-height:1.6;margin-bottom:20px">${notif.message}<\/div>` : ''}
        <div class="ep-actions">
          ${notif.btnText ? `<button class="ep-btn-primary">${notif.btnText}<\/button>` : ''}
          <button class="ep-btn-close" onclick="this.closest('.notif-popup-overlay').classList.remove('visible');setTimeout(()=>this.closest('.notif-popup-overlay').remove(),400)">Dismiss<\/button>
        <\/div>
        <button class="ep-x" onclick="this.closest('.notif-popup-overlay').classList.remove('visible');setTimeout(()=>this.closest('.notif-popup-overlay').remove(),400)">✕<\/button>
      <\/div>`;
    overlay.addEventListener('click', e => { if(e.target===overlay){overlay.classList.remove('visible');setTimeout(()=>overlay.remove(),400);} });
    document.body.appendChild(overlay);
    setTimeout(() => overlay.classList.add('visible'), 100);
  }
}
async function deleteNotif(idx) {
  if (!confirm('Delete this notification?')) return;
  allNotifications.splice(idx, 1);
  await saveNotifToServer();
  renderNotifTable();
}
async function saveNotifToServer() {
  await fetch('/api/admin/settings', {
    method:'POST', credentials:'include',
    headers:{'Content-Type':'application/json','Authorization':'Bearer ' + (adminToken||''),'X-CSRF-Token':_csrfToken||''},
    body: JSON.stringify({ notifications: JSON.stringify(allNotifications) })
  });
}

loadNotifications();

// ── SCROLL PROGRESS BAR ──────────────────────────────────────────────
let _currentBlogId = null;
let _currentMovieShareId = null;

function updateScrollProgress() {
  const el = document.getElementById('scroll-progress');
  const blogDetail = document.getElementById('blog-detail');
  if (!blogDetail.classList.contains('active')) { hideScrollProgress(); return; }
  const scrollTop = window.scrollY;
  const docHeight = document.documentElement.scrollHeight - window.innerHeight;
  const pct = docHeight > 0 ? (scrollTop / docHeight) * 100 : 0;
  el.style.width = pct + '%';
  el.classList.add('visible');
}
function hideScrollProgress() {
  const el = document.getElementById('scroll-progress');
  el.classList.remove('visible');
  el.style.width = '0%';
}
window.addEventListener('scroll', updateScrollProgress, { passive: true });

// ── SHARE BUTTON ─────────────────────────────────────────────────────
// ── DYNAMIC META TAGS (SEO + share) ─────────────────────────────────────────
// Call whenever the URL changes so og: / twitter: tags reflect the current page.
// ── Dynamic JSON-LD schema injection ─────────────────────────────────────────
// Injects/replaces a page-level schema block so Google sees the right structured
// data for each film, blog post, or section — not just the static Organization schema.
function injectPageSchema(schemaObj) {
  const SCHEMA_ID = 'kfs-page-schema';
  let el = document.getElementById(SCHEMA_ID);
  if (!el) {
    el = document.createElement('script');
    el.type = 'application/ld+json';
    el.id = SCHEMA_ID;
    document.head.appendChild(el);
  }
  el.textContent = JSON.stringify(schemaObj);
}

function removePageSchema() {
  const el = document.getElementById('kfs-page-schema');
  if (el) el.remove();
}

function updateMetaTags({ title, description, image, url, fullTitle }) {
  window._kfsSsrDone = true; // client now owns the meta tags (detail pages call this directly)
  const BASE = 'https://kiitfilmsociety.in';
  const fullUrl = url.startsWith('http') ? url : BASE + url;
  const fullImg = image ? (image.startsWith('http') ? image : BASE + image) : BASE + '/images/og-banner.png';

  // <title>
  document.title = fullTitle ? title : title + ' — KFS | KIIT Film Society';

  // canonical
  let canon = document.querySelector('link[rel="canonical"]');
  if (!canon) { canon = document.createElement('link'); canon.rel = 'canonical'; document.head.appendChild(canon); }
  canon.href = fullUrl;

  // og tags — also update og:type (article for blogs/films, website for sections)
  const ogType = (url.includes('/blog/') || url.includes('/films/') || url.includes('/studio/')) ? 'article' : 'website';
  const ogMeta = {
    'og:title': title,
    'og:description': description,
    'og:image': fullImg,
    'og:image:width': '1200',
    'og:image:height': '630',
    'og:url': fullUrl,
    'og:type': ogType,
  };
  for (const [prop, content] of Object.entries(ogMeta)) {
    let el = document.querySelector(`meta[property="${prop}"]`);
    if (!el) { el = document.createElement('meta'); el.setAttribute('property', prop); document.head.appendChild(el); }
    el.setAttribute('content', content);
  }

  // twitter tags
  const twMeta = { 'twitter:title': title, 'twitter:description': description, 'twitter:image': fullImg, 'twitter:url': fullUrl };
  for (const [name, content] of Object.entries(twMeta)) {
    let el = document.querySelector(`meta[name="${name}"]`);
    if (!el) { el = document.createElement('meta'); el.setAttribute('name', name); document.head.appendChild(el); }
    el.setAttribute('content', content);
  }

  // description
  let desc = document.querySelector('meta[name="description"]');
  if (!desc) { desc = document.createElement('meta'); desc.setAttribute('name', 'description'); document.head.appendChild(desc); }
  desc.setAttribute('content', description);
}

async function shareContent(type) {
  if (type === 'blog') {
    const id      = window._currentBlogId;
    const title   = document.getElementById('blog-detail-title')?.textContent || 'KFS Blog';
    const excerpt = window._currentBlogExcerpt || '';
    const cover   = window._currentBlogCover || document.getElementById('blog-detail-img')?.src || '';
    if (id) { shareBlogCard(id, title, excerpt, cover); return; }
    _copyShareFallback(window.location.href);
  } else {
    const id    = window._currentMovieId;
    const title = document.getElementById('movie-detail-title')?.textContent || 'KFS Film';
    const desc  = document.getElementById('movie-detail-description')?.textContent || '';
    if (!id) { _copyShareFallback(window.location.href); return; }

    const movieData = _gatherCurrentMovieData();
    const pageUrl   = movieData.pageUrl;
    const shareText = desc
      ? `"${title}" — a film by KFS | KIIT Film Society\n${desc.slice(0,120)}${desc.length>120?'…':''}`
      : `"${title}" — a film by KFS | KIIT Film Society`;

    // Try to share with the story card image (so the recipient sees a rich preview)
    if (navigator.share && navigator.canShare) {
      try {
        const blob = await _renderStoryCardBlob(movieData);
        const slug = title.toLowerCase().replace(/[^a-z0-9]+/g,'-').replace(/^-|-$/g,'');
        const file = new File([blob], `kfs-${slug}.png`, { type: 'image/png' });
        if (navigator.canShare({ files: [file] })) {
          await navigator.share({ title: title + ' — KFS', text: shareText, url: pageUrl, files: [file] });
          return;
        }
      } catch(e) { /* fall through to text-only share */ }
    }
    // Text-only share (desktop or unsupported)
    if (navigator.share) {
      navigator.share({ title: title + ' — KFS', text: shareText, url: pageUrl }).catch(()=>{});
    } else {
      _copyShareFallback(pageUrl);
    }
  }
}

// ── KONFETTI ─────────────────────────────────────────────────────────
function launchKonfetti() {
  const colors = ['#ffffff','#cccccc','#888888','#f5f5f5','#444444','#aaaaaa'];
  const count = 80;
  for (let i = 0; i < count; i++) {
    const el = document.createElement('div');
    el.className = 'konfetti-particle';
    const size = 6 + Math.random() * 8;
    el.style.cssText = [
      'left:' + (Math.random() * 100) + 'vw',
      'top:-20px',
      'width:' + size + 'px',
      'height:' + (size * (Math.random() < 0.5 ? 1 : 2.5)) + 'px',
      'background:' + colors[Math.floor(Math.random() * colors.length)],
      'border-radius:' + (Math.random() < 0.4 ? '50%' : '1px'),
      'animation-duration:' + (1.2 + Math.random() * 1.8) + 's',
      'animation-delay:' + (Math.random() * 0.5) + 's',
    ].join(';');
    document.body.appendChild(el);
    setTimeout(() => el.remove(), 3000);
  }
}

// ── TRAILER FUNCTIONS ────────────────────────────────────────────────
function openTrailer() {
  const url = window._currentTrailerUrl;
  if (!url) return;
  let embedUrl = url;
  const ytMatch = url.match(/(?:youtube\.com\/watch\?v=|youtu\.be\/)([a-zA-Z0-9_-]{11})/);
  if (ytMatch) embedUrl = 'https://www.youtube.com/embed/' + ytMatch[1] + '?autoplay=1&rel=0';
  document.getElementById('trailer-iframe').src = embedUrl;
  document.getElementById('trailer-modal-overlay').classList.add('open');
  document.body.style.overflow = 'hidden';
}
function closeTrailer() {
  document.getElementById('trailer-modal-overlay').classList.remove('open');
  document.getElementById('trailer-iframe').src = '';
  document.body.style.overflow = '';
}
document.addEventListener('keydown', e => {
  if (e.key === 'Escape' && document.getElementById('trailer-modal-overlay').classList.contains('open')) closeTrailer();
});

// ── ADMIN MEMBER SEARCH ──────────────────────────────────────────────

// ── MEMBER FILTER + SEARCH ────────────────────────────────────────────────────

function renderAdminMembersTable(members) {
  const tbody = document.getElementById('admin-members-tbody');
  if (!tbody) return;
  if (!members || !members.length) {
    tbody.innerHTML = `<tr id="member-search-empty"><td colspan="7" style="text-align:center;padding:40px;color:var(--grey)">No members match your filters<\/td><\/tr>`;
    document.getElementById('mf-result-count').textContent = '';
    return;
  }
  tbody.innerHTML = members.map(m => {
    const mJson = JSON.stringify(m).replace(/"/g,'&quot;');
    const portalStatus = m.portal_status || 'none'; // 'active' | 'disabled' | 'none'
    return `<tr data-id="${m.id}" data-batch="${(m.batch||'').toLowerCase()}" data-role="${(m.role||'').toLowerCase()}" data-status="${m.is_past?'alumni':'current'}" data-portal="${portalStatus}">
      <td><input type="checkbox" class="bulk-cb" data-id="${m.id}" onchange="updateBulkBar('members')"><\/td>
      <td>${m.photo?`<img src="${m.photo}" alt="" style="border-radius:50%">`:svgPerson(16)}<\/td>
      <td style="font-weight:500">${m.name}<\/td>
      <td style="color:var(--grey)">${m.role||'—'}<\/td>
      <td style="color:var(--grey)">${m.batch||'—'}<\/td>
      <td><span class="tag ${m.is_past?'':'upcoming'}">${m.is_past?'Alumni':'Current'}<\/span>${m.hall_of_fame?' <span class="hof-badge" title="Hall of Fame">\u2605<\/span>':''}<\/td>
      <td><div class="action-btns">
        <button class="btn-sm" onclick="editMember(${mJson})">Edit<\/button>
        <button class="btn-sm" onclick="openMemberPortalModal(${mJson})" style="background:rgba(99,102,241,.15);color:#818cf8;border-color:#4f46e533">Portal<\/button>
        <button class="btn-sm danger" onclick="deleteMember('${m.id}')">Delete<\/button>
      <\/div><\/td>
    <\/tr>`;
  }).join('');
  clearBulkSelect('members');
}

function filterAdminMembers() {
  const q        = (document.getElementById('member-admin-search')?.value || '').trim().toLowerCase();
  const batch    = (document.getElementById('mf-batch')?.value || '').toLowerCase();
  const role     = (document.getElementById('mf-role')?.value || '').toLowerCase();
  const status   = document.getElementById('mf-status')?.value || '';
  const portal   = document.getElementById('mf-portal')?.value || '';

  // Update clear button visibility
  const clearBtn = document.getElementById('member-search-clear-btn');
  if (clearBtn) clearBtn.classList.toggle('visible', q.length > 0);

  // Mark dropdowns as active
  ['mf-batch','mf-role','mf-status','mf-portal'].forEach(id => {
    const el = document.getElementById(id);
    if (el) el.classList.toggle('active', !!el.value);
  });

  // Show/hide reset button
  const hasFilters = q || batch || role || status || portal;
  const resetBtn = document.getElementById('mf-reset-btn');
  if (resetBtn) resetBtn.classList.toggle('visible', !!hasFilters);

  const all = window._allAdminMembers || [];
  if (!all.length) return;

  const filtered = all.filter(m => {
    if (q) {
      const haystack = [m.name, m.role, m.batch, m.domain, m.bio, m.special_tag].filter(Boolean).join(' ').toLowerCase();
      if (!haystack.includes(q)) return false;
    }
    if (batch && (m.batch||'').toLowerCase() !== batch) return false;
    if (role  && (m.role||'').toLowerCase()  !== role)  return false;
    if (status === 'current' &&  m.is_past) return false;
    if (status === 'alumni'  && !m.is_past) return false;
    if (portal) {
      const ps = m.portal_status || 'none';
      if (ps !== portal) return false;
    }
    return true;
  });

  renderAdminMembersTable(filtered);

  // Update result count
  const countEl = document.getElementById('mf-result-count');
  if (countEl) {
    countEl.textContent = hasFilters ? `${filtered.length} of ${all.length}` : '';
  }
}

function clearMemberSearch() {
  const searchEl = document.getElementById('member-admin-search');
  if (searchEl) searchEl.value = '';
  filterAdminMembers();
  searchEl?.focus();
}

function resetMemberFilters() {
  const searchEl = document.getElementById('member-admin-search');
  if (searchEl) searchEl.value = '';
  ['mf-batch','mf-role','mf-status','mf-portal'].forEach(id => {
    const el = document.getElementById(id);
    if (el) { el.value = ''; el.classList.remove('active'); }
  });
  const resetBtn = document.getElementById('mf-reset-btn');
  if (resetBtn) resetBtn.classList.remove('visible');
  const clearBtn = document.getElementById('member-search-clear-btn');
  if (clearBtn) clearBtn.classList.remove('visible');
  const countEl = document.getElementById('mf-result-count');
  if (countEl) countEl.textContent = '';
  renderAdminMembersTable(window._allAdminMembers || []);
}

// ── BULK MEMBER ACTIONS ───────────────────────────────────────────────────────

async function bulkMemberPortalAction(action) {
  const checked = [...document.querySelectorAll('#section-members .bulk-cb:checked')];
  if (!checked.length) return;
  const ids = checked.map(cb => cb.dataset.id);
  const label = action === 'enable' ? 'Enable' : 'Disable';
  const confirmed = await showConfirmModal(
    `${label} portal access for ${ids.length} member${ids.length>1?'s':''}?`,
    null, null, label, 'Cancel', action === 'disable' ? 'danger' : 'accent'
  );
  if (!confirmed) return;
  let done = 0, failed = 0;
  await Promise.all(ids.map(async id => {
    try {
      // Fetch current status then toggle only if needed
      const acc = await apiFetch(`/api/admin/members/${id}/account`);
      const currentStatus = acc?.account_status;
      const needsToggle = (action === 'enable' && currentStatus !== 'active') ||
                          (action === 'disable' && currentStatus === 'active');
      if (acc && needsToggle) {
        await apiFetch(`/api/admin/members/${id}/account/toggle-status`, 'POST');
      }
      // Update the cached portal_status
      const m = window._allAdminMembers?.find(x => x.id === id);
      if (m) m.portal_status = acc ? (action === 'enable' ? 'active' : 'disabled') : 'none';
      done++;
    } catch { failed++; }
  }));
  clearBulkSelect('members');
  filterAdminMembers();
  localStorage.setItem('kfs_admin_data_change', Date.now().toString());
  if (typeof showToast === 'function') showToast(`${done} portal${done>1?'s':''} ${action}d${failed?' ('+failed+' failed)':''}`, done > 0 ? 'success' : 'error');
}

async function bulkAssignBatch() {
  const checked = [...document.querySelectorAll('#section-members .bulk-cb:checked')];
  if (!checked.length) return;
  const ids = checked.map(cb => cb.dataset.id);

  // Build a small inline prompt modal for the batch value
  const existing = document.getElementById('kfs-batch-assign-modal');
  if (existing) existing.remove();
  const overlay = document.createElement('div');
  overlay.id = 'kfs-batch-assign-modal';
  overlay.style.cssText = 'position:fixed;inset:0;background:rgba(0,0,0,.7);backdrop-filter:blur(4px);display:flex;align-items:center;justify-content:center;z-index:10000';
  overlay.innerHTML = `
    <div style="background:#111;border:1px solid #222;border-radius:16px;padding:28px;width:340px;box-shadow:0 24px 60px rgba(0,0,0,.5)">
      <div style="font-size:16px;font-weight:700;color:#f5f5f5;margin-bottom:6px">Assign Batch</div>
      <div style="font-size:13px;color:#666;margin-bottom:20px">Assign a batch to ${ids.length} selected member${ids.length>1?'s':''}</div>
      <input id="batch-assign-input" type="text" placeholder="e.g. 2024–28" style="width:100%;background:#0d0d0d;border:1px solid #2a2a2a;color:#f5f5f5;padding:10px 13px;border-radius:10px;font-size:14px;font-family:inherit;outline:none;box-sizing:border-box;margin-bottom:16px" />
      <div style="display:flex;gap:8px">
        <button onclick="document.getElementById('kfs-batch-assign-modal').remove()" style="flex:1;background:transparent;border:1px solid #222;color:#888;border-radius:10px;padding:10px;font-size:13px;font-family:inherit;cursor:pointer">Cancel</button>
        <button id="batch-assign-confirm-btn" style="flex:1;background:#f5f5f5;color:#0a0a0a;border:none;border-radius:10px;padding:10px;font-size:13px;font-weight:700;font-family:inherit;cursor:pointer">Assign</button>
      </div>
      <div id="batch-assign-err" style="font-size:12px;color:#ef4444;margin-top:10px;display:none"></div>
    </div>`;
  document.body.appendChild(overlay);
  const input = document.getElementById('batch-assign-input');
  input.focus();

  document.getElementById('batch-assign-confirm-btn').onclick = async () => {
    const batch = input.value.trim();
    if (!batch) { const e=document.getElementById('batch-assign-err'); e.textContent='Please enter a batch'; e.style.display='block'; return; }
    overlay.remove();
    let done = 0;
    await Promise.all(ids.map(async id => {
      try {
        const fd = new FormData();
        const m = window._allAdminMembers?.find(x => x.id === id);
        if (m) { Object.entries(m).forEach(([k,v]) => { if (v !== null && v !== undefined && k !== 'id') fd.append(k, v); }); }
        fd.set('batch', batch);
        await fetch(`/api/admin/members/${id}`, { method:'PUT', credentials:'include',
          headers:{ 'Authorization':'Bearer '+adminToken, 'X-CSRF-Token':_csrfToken||'' }, body:fd });
        // Update cache
        const cached = window._allAdminMembers?.find(x => x.id === id);
        if (cached) cached.batch = batch;
        done++;
      } catch {}
    }));
    clearBulkSelect('members');
    filterAdminMembers();
    if (typeof showToast === 'function') showToast(`Batch assigned to ${done} member${done>1?'s':''}`, 'success');
  };
  overlay.addEventListener('click', e => { if (e.target === overlay) overlay.remove(); });
  input.addEventListener('keydown', e => { if (e.key === 'Enter') document.getElementById('batch-assign-confirm-btn').click(); if (e.key === 'Escape') overlay.remove(); });
}

// ── ADMIN MANAGEMENT (master only) ───────────────────────────────────
function openAddAdminModal() {
  document.getElementById('new-admin-name').value = '';
  document.getElementById('new-admin-username').value = '';
  document.getElementById('new-admin-password').value = '';
  document.getElementById('new-admin-email').value = '';
  document.getElementById('new-admin-phone').value = '';
  document.getElementById('add-admin-error').textContent = '';
  document.querySelectorAll('.new-admin-perm').forEach(cb => cb.checked = true);
  document.getElementById('add-admin-modal').classList.add('open');
}

function closeAddAdminModal() {
  document.getElementById('add-admin-modal').classList.remove('open');
}

async function saveNewAdmin() {
  const name = document.getElementById('new-admin-name').value.trim();
  const username = document.getElementById('new-admin-username').value.trim().toLowerCase();
  const password = document.getElementById('new-admin-password').value;
  const email = document.getElementById('new-admin-email').value.trim();
  const phone = document.getElementById('new-admin-phone').value.trim();
  const permissions = Array.from(document.querySelectorAll('.new-admin-perm:checked')).map(cb => cb.value);
  const errEl = document.getElementById('add-admin-error');
  const btn = document.querySelector('#add-admin-modal .btn-primary');
  if (!name || !username || !password) { errEl.textContent = 'All fields are required.'; return; }
  if (password.length < 6) { errEl.textContent = 'Password must be at least 6 characters.'; return; }
  if (!email) { errEl.textContent = 'Email is required (used for password recovery).'; return; }
  errEl.textContent = '';
  if (btn) { btn.disabled = true; btn.textContent = 'Creating...'; }
  try {
    // Use a direct fetch so we always get the response body even on 4xx
    const rawRes = await fetch('/api/master/admins', {
      method: 'POST', credentials: 'include',
      headers: { 'Authorization': 'Bearer ' + adminToken, 'Content-Type': 'application/json', 'X-CSRF-Token': _csrfToken || '' },
      body: JSON.stringify({ name, username, password, email, phone, permissions })
    });
    const data = await rawRes.json().catch(() => ({}));
    if (rawRes.ok && data.id) {
      closeAddAdminModal();
      loadAdminData('admins');
    } else if (rawRes.status === 401) {
      // Access token expired — refresh and retry once
      const refreshRes = await fetch('/api/admin/refresh', {
        method: 'POST', credentials: 'same-origin', headers: { 'X-CSRF-Token': _csrfToken || '' }
      });
      const refreshData = await refreshRes.json().catch(() => ({}));
      if (refreshData.token && refreshData.role === 'master') {
        adminToken = refreshData.token; // memory only
        currentAdminRole = 'master';
        localStorage.setItem('kfs_role', 'master');
        // Retry with fresh token
        const retry = await fetch('/api/master/admins', {
          method: 'POST', credentials: 'include',
          headers: { 'Authorization': 'Bearer ' + adminToken, 'Content-Type': 'application/json', 'X-CSRF-Token': _csrfToken || '' },
          body: JSON.stringify({ name, username, password, email, phone, permissions })
        });
        const retryData = await retry.json().catch(() => ({}));
        if (retry.ok && retryData.id) {
          closeAddAdminModal();
          loadAdminData('admins');
        } else {
          errEl.textContent = retryData.error || 'Failed to create admin after token refresh.';
        }
      } else {
        errEl.textContent = 'Session expired. Please log out and log back in.';
      }
    } else {
      errEl.textContent = data.error || 'Failed to create admin.';
    }
  } catch(e) {
    errEl.textContent = 'Network error: ' + e.message;
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = 'Create Admin'; }
  }
}

function openEditPermsModal(id) {
  const allAdminRows = document.querySelectorAll('#admins-tbody tr');
  // Get admin name from the table row
  let adminName = '';
  allAdminRows.forEach(row => {
    const btn = row.querySelector('.perm-btn');
    if (btn && btn.getAttribute('onclick').includes("'" + id + "'")) {
      adminName = row.cells[0].textContent;
    }
  });
  document.getElementById('edit-perms-admin-id').value = id;
  document.getElementById('edit-perms-admin-name').textContent = adminName;
  document.getElementById('edit-perms-error').textContent = '';
  const permsArr = (window._adminPermsMap && window._adminPermsMap[id]) || [];
  document.querySelectorAll('.edit-perm-cb').forEach(cb => {
    cb.checked = permsArr.length === 0 || permsArr.includes(cb.value);
  });
  document.getElementById('edit-perms-modal').classList.add('open');
}

function closeEditPermsModal() {
  document.getElementById('edit-perms-modal').classList.remove('open');
}

async function savePermissions() {
  const id = document.getElementById('edit-perms-admin-id').value;
  const permissions = Array.from(document.querySelectorAll('.edit-perm-cb:checked')).map(cb => cb.value);
  const errEl = document.getElementById('edit-perms-error');
  const btn = document.getElementById('save-perms-btn');
  errEl.textContent = '';
  btn.disabled = true; btn.textContent = 'Saving...';
  try {
    const res = await fetch('/api/master/admins/' + id + '/permissions', {
      method: 'PUT', credentials: 'include',
      headers: { 'Authorization': 'Bearer ' + adminToken, 'Content-Type': 'application/json', 'X-CSRF-Token': _csrfToken || '' },
      body: JSON.stringify({ permissions })
    });
    const data = await res.json().catch(() => ({}));
    if (res.ok) {
      closeEditPermsModal();
      loadAdminData('admins');
      if (typeof showToast === 'function') showToast('Permissions updated', 'success');
    } else {
      errEl.textContent = data.error || 'Failed to update permissions.';
    }
  } catch(e) {
    errEl.textContent = 'Network error: ' + e.message;
  } finally {
    btn.disabled = false; btn.textContent = 'Save Permissions';
  }
}

async function deleteAdmin(id, name) {
  if (!confirm(`Remove admin "${name}"? They will no longer be able to log in.`)) return;
  const res = await apiFetch('/api/master/admins/' + id, 'DELETE');
  if (res && res.success) {
    loadAdminData('admins');
    if (typeof showToast === 'function') showToast(`Admin "${name}" removed`, 'success');
  } else {
    if (typeof showToast === 'function') showToast('Failed to remove admin', 'error');
  }
}

async function undoActivity(activityId) {
  const res = await apiFetch(`/api/master/activity/${activityId}/undo`, 'POST');
  if (res && res.success) {
    if (typeof showToast === 'function') showToast('Restored successfully', 'success');
    loadAdminData('activity');
  } else {
    if (typeof showToast === 'function') showToast(res?.error || 'Could not undo', 'error');
  }
}

function openResetPasswordModal(adminId, adminName) {
  document.getElementById('reset-pw-admin-id').value = adminId;
  document.getElementById('reset-pw-admin-name').textContent = adminName;
  document.getElementById('reset-pw-input').value = '';
  document.getElementById('reset-pw-error').textContent = '';
  document.getElementById('reset-password-modal').classList.add('open');
  setTimeout(() => document.getElementById('reset-pw-input').focus(), 80);
}

async function submitResetPassword() {
  const id = document.getElementById('reset-pw-admin-id').value;
  const pw = document.getElementById('reset-pw-input').value;
  const errEl = document.getElementById('reset-pw-error');
  errEl.textContent = '';
  if (!pw) { errEl.textContent = 'Enter a new password.'; return; }
  const res = await apiFetch(`/api/master/admins/${id}/reset-password`, 'PUT', { password: pw });
  if (res && res.success) {
    document.getElementById('reset-password-modal').classList.remove('open');
    if (typeof showToast === 'function') showToast('Password reset — admin will need to log in again.', 'success');
  } else {
    errEl.textContent = res?.error || 'Failed to reset password.';
  }
}

// ── BULK DELETE ──────────────────────────────────────────────────────
function updateBulkBar(section) {
  const checked = document.querySelectorAll(`#section-${section} .bulk-cb:checked`);
  const bar = document.getElementById(`bulk-bar-${section}`);
  const countEl = document.getElementById(`bulk-count-${section}`);
  if (!bar) return;
  if (checked.length > 0) {
    bar.style.display = 'flex';
    countEl.textContent = checked.length + ' selected';
  } else {
    bar.style.display = 'none';
  }
}

function selectAllBulk(section, checked) {
  document.querySelectorAll(`#section-${section} .bulk-cb`).forEach(cb => cb.checked = checked);
  updateBulkBar(section);
}

function clearBulkSelect(section) {
  document.querySelectorAll(`#section-${section} .bulk-cb`).forEach(cb => cb.checked = false);
  const masterCb = document.getElementById(`bulk-select-all-${section}`);
  if (masterCb) masterCb.checked = false;
  updateBulkBar(section);
}

async function bulkDelete(section) {
  const checked = [...document.querySelectorAll(`#section-${section} .bulk-cb:checked`)];
  if (!checked.length) return;
  if (!confirm(`Delete ${checked.length} item(s)? This cannot be undone.`)) return;
  const apiMap = { blogs: '/api/admin/blogs/', movies: '/api/admin/movies/', members: '/api/admin/members/' };
  const base = apiMap[section];
  if (!base) return;
  const ids = checked.map(cb => cb.dataset.id);
  await Promise.all(ids.map(id => apiFetch(base + id, 'DELETE')));
  clearBulkSelect(section);
  loadAdminData(section);
  // Show toast if available
  if (typeof showToast === 'function') showToast(`${ids.length} item(s) deleted`, 'success');
}
// ── EVENT THEMES ADMIN ───────────────────────────────────────────────

function _thEsc(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}
function _thColor(c) { return /^#[0-9a-fA-F]{3,8}$/.test(c || '') ? c : ''; }
function _isoToLocalInput(iso) {
  if (!iso) return '';
  const d = new Date(iso);
  if (isNaN(d)) return '';
  const p = n => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`;
}
function _localInputToIso(v) {
  if (!v) return null;
  const d = new Date(v);
  return isNaN(d) ? null : d.toISOString();
}
// live = switched on AND inside its date window
function _themeIsLive(t) {
  if (!t || !t.is_active) return false;
  const now = Date.now();
  if (t.active_from && new Date(t.active_from).getTime() > now) return false;
  if (t.active_until && new Date(t.active_until).getTime() <= now) return false;
  return true;
}

async function loadThemes() {
  const themes = await apiFetch('/api/admin/themes');
  const grid = document.getElementById('themes-list-grid');
  if (!grid) return;
  if (!themes || !themes.length) {
    grid.innerHTML = '<p style="color:var(--grey);padding:40px 0;text-align:center">No themes yet. Create your first event theme.</p>';
    return;
  }
  const now = Date.now();
  grid.innerHTML = themes.map(t => {
    const isLive = _themeIsLive(t);
    const isScheduled = !!t.is_active && !!t.active_from && new Date(t.active_from).getTime() > now;
    const isExpired = !!t.is_active && !!t.active_until && new Date(t.active_until).getTime() <= now;
    const badge = isLive
      ? `<span style="display:inline-flex;align-items:center;gap:5px;padding:3px 10px;border-radius:20px;background:rgba(34,197,94,.15);border:1px solid rgba(34,197,94,.3);color:#22c55e;font-size:10px;font-weight:700;letter-spacing:.08em"><span style="width:6px;height:6px;border-radius:50%;background:#22c55e;box-shadow:0 0 6px #22c55e"></span>LIVE</span>`
      : isScheduled
      ? `<span style="padding:3px 10px;border-radius:20px;background:rgba(251,191,36,.1);border:1px solid rgba(251,191,36,.3);color:#fbbf24;font-size:10px;font-weight:700;letter-spacing:.08em">SCHEDULED</span>`
      : isExpired
      ? `<span style="padding:3px 10px;border-radius:20px;background:rgba(255,255,255,.05);border:1px solid var(--border);color:var(--grey);font-size:10px;font-weight:700;letter-spacing:.08em">ENDED</span>`
      : `<span style="padding:3px 10px;border-radius:20px;background:rgba(255,255,255,.05);border:1px solid var(--border);color:var(--grey);font-size:10px;font-weight:700;letter-spacing:.08em">INACTIVE</span>`;
    const swatches = [t.bg_color, t.accent_color, t.card_color, t.border_color, t.text_color].map(c =>
      `<span title="${_thEsc(c || 'default')}" style="display:inline-block;width:18px;height:18px;border-radius:50%;background:${_thColor(c) || 'var(--border)'};border:1px solid rgba(255,255,255,.15);flex-shrink:0"></span>`
    ).join('');
    const fmt = v => new Date(v).toLocaleString('en-IN', { day: 'numeric', month: 'short', hour: 'numeric', minute: '2-digit' });
    const dates = (t.active_from || t.active_until)
      ? `<div style="font-size:11px;color:var(--grey);margin-top:6px">${t.active_from ? 'From ' + fmt(t.active_from) : ''} ${t.active_until ? '→ Until ' + fmt(t.active_until) : ''}</div>`
      : '';
    const a = (name, args) => `data-action="${name}" data-args="${_thEsc(JSON.stringify(args))}"`;
    const isOn = !!t.is_active;
    return `<div style="background:var(--card);border:1px solid ${isLive ? 'rgba(34,197,94,.3)' : 'var(--border)'};border-radius:14px;padding:18px 20px;display:flex;align-items:center;gap:16px;flex-wrap:wrap">
      <div style="flex:1;min-width:180px">
        <div style="display:flex;align-items:center;gap:10px;margin-bottom:6px">
          <span style="font-size:15px;font-weight:700">${_thEsc(t.name)}</span>
          ${badge}
        </div>
        <div style="display:flex;gap:5px;align-items:center;margin-bottom:4px">${swatches}</div>
        ${t.font_family ? `<div style="font-size:11px;color:var(--grey)">Font: ${_thEsc(t.font_family)}</div>` : ''}
        ${dates}
      </div>
      <div style="display:flex;gap:8px;flex-shrink:0;flex-wrap:wrap">
        <button class="btn-sm" ${a('toggleThemeActive', [t.id, !isOn])} style="${isOn ? 'background:rgba(231,76,60,.1);border-color:#e74c3c;color:#e74c3c' : ''}">${isOn ? 'Deactivate' : 'Activate'}</button>
        <button class="btn-sm" ${a('openThemeEditor', [t])}>Edit</button>
        <button class="btn-sm btn-danger" ${a('deleteTheme', [t.id, t.name || ''])}>Delete</button>
      </div>
    </div>`;
  }).join('');
}

// Show the saved theme on this page straight away (colours, font, banner), or take it off.
function applyEventThemeToPage(t) {
  removeActiveThemeFromPage();
  if (!_themeIsLive(t)) return;
  const map = [['--black', 'bg_color'], ['--white', 'text_color'], ['--accent', 'accent_color'], ['--card', 'card_color'], ['--border', 'border_color'], ['--grey', 'grey_color']];
  const css = map.map(m => _thColor(t[m[1]]) ? `${m[0]}:${t[m[1]]};` : '').join('');
  if (css) {
    const s = document.createElement('style');
    s.id = 'event-theme-vars';
    s.textContent = 'html:root{' + css + '}';
    document.head.appendChild(s);
  }
  const font = String(t.font_family || '').replace(/[^A-Za-z0-9 \-]/g, '').trim();
  if (font) {
    const l = document.createElement('link');
    l.id = 'event-theme-font-link'; l.rel = 'stylesheet';
    l.href = 'https://fonts.googleapis.com/css2?family=' + encodeURIComponent(font).replace(/%20/g, '+') + ':wght@400;700&display=swap';
    document.head.appendChild(l);
    const fs = document.createElement('style');
    fs.id = 'event-theme-font';
    fs.textContent = 'body{font-family:"' + font + '",sans-serif !important}';
    document.head.appendChild(fs);
  }
  window.__kfsEventTheme = t;
  kfsApplyThemeOverrides(t);
}

async function toggleThemeActive(id, activate) {
  const res = await apiFetch(`/api/admin/themes/${id}`, 'PUT', { is_active: !!activate });
  if (res && !res.error) {
    applyEventThemeToPage(activate ? res : null);
    loadThemes();
  }
}

async function deleteTheme(id, name) {
  if (!confirm(`Delete theme "${name}"?`)) return;
  const res = await apiFetch(`/api/admin/themes/${id}`, 'DELETE');
  if (res && res.success) loadThemes();
}

// Only ever touches nodes the theme loader created (matched by id). The old version removed every
// <style> in <head> containing "font-family" + "!important", which also deleted the site's main stylesheet.
function removeActiveThemeFromPage() {
  ['event-theme-vars', 'event-theme-font', 'event-theme-font-link'].forEach(id => {
    const el = document.getElementById(id);
    if (el) el.remove();
  });
  kfsRemoveThemeOverrides();
  window.__kfsEventTheme = null;
}

function openThemeEditor(theme) {
  document.getElementById('themes-list-view').style.display = 'none';
  document.getElementById('themes-editor-view').style.display = 'block';
  document.getElementById('theme-editor-title').textContent = theme ? 'Edit Theme' : 'New Theme';
  document.getElementById('te-id').value = theme ? theme.id : '';
  document.getElementById('te-name').value = theme ? theme.name : '';
  setColorField('te-bg', theme ? theme.bg_color : '#0a0a0a');
  setColorField('te-text', theme ? theme.text_color : '#f5f5f5');
  setColorField('te-accent', theme ? theme.accent_color : '#f5f5f5');
  setColorField('te-card', theme ? theme.card_color : '#111111');
  setColorField('te-border', theme ? theme.border_color : '#1e1e1e');
  setColorField('te-grey', theme ? theme.grey_color : '#888888');
  setColorField('te-banner-bg', theme ? theme.banner_bg : '#e63946');
  setColorField('te-banner-text', theme ? theme.banner_text_color : '#ffffff');
  document.getElementById('te-font').value = theme ? (theme.font_family || '') : '';
  document.getElementById('te-hero-title').value = theme ? (theme.hero_title || '') : '';
  document.getElementById('te-hero-tagline').value = theme ? (theme.hero_tagline || '') : '';
  document.getElementById('te-banner-msg').value = theme ? (theme.banner_message || '') : '';
  document.getElementById('te-logo-url').value = theme ? (theme.logo_url || '') : '';
  document.getElementById('te-from').value = theme ? _isoToLocalInput(theme.active_from) : '';
  document.getElementById('te-until').value = theme ? _isoToLocalInput(theme.active_until) : '';
  document.getElementById('te-activate-now').checked = theme ? !!theme.is_active : false;
  const err = document.getElementById('te-error');
  if (err) { err.textContent = ''; err.style.display = 'none'; }
  updateThemePreview();
}

function setColorField(id, value) {
  const picker = document.getElementById(id);
  const hex = document.getElementById(id + '-hex');
  if (picker) picker.value = value || '#000000';
  if (hex) hex.value = value || '';
}

function syncColorFromHex(pickerId, hexId) {
  const hex = document.getElementById(hexId).value.trim();
  if (/^#[0-9a-fA-F]{6}$/.test(hex)) {
    document.getElementById(pickerId).value = hex;
    updateThemePreview();
  }
}

function updateThemePreview() {
  const g = id => document.getElementById(id)?.value || '';
  const bg = g('te-bg') || '#0a0a0a';
  const text = g('te-text') || '#f5f5f5';
  const accent = g('te-accent') || '#f5f5f5';
  const card = g('te-card') || '#111111';
  const border = g('te-border') || '#1e1e1e';
  const grey = g('te-grey') || '#888888';
  const bannerMsg = g('te-banner-msg');
  const bannerBg = g('te-banner-bg') || '#e63946';
  const bannerText = g('te-banner-text') || '#ffffff';
  // Also sync hex inputs from pickers
  ['te-bg','te-text','te-accent','te-card','te-border','te-grey','te-banner-bg','te-banner-text'].forEach(id => {
    const picker = document.getElementById(id);
    const hexEl = document.getElementById(id + '-hex');
    if (picker && hexEl && document.activeElement !== hexEl) hexEl.value = picker.value;
  });
  const box = document.getElementById('theme-preview-box');
  if (!box) return;
  box.style.background = bg;
  box.style.borderColor = border;
  const nav = document.getElementById('tp-nav');
  if (nav) { nav.style.background = bg; nav.style.borderColor = border; nav.style.color = text; nav.querySelector('div').style.color = text; }
  ['tp-nav-link1','tp-nav-link2','tp-nav-link3'].forEach(id => { const el = document.getElementById(id); if (el) el.style.color = grey; });
  const heroTitle = document.getElementById('tp-hero-title');
  if (heroTitle) { heroTitle.style.color = text; heroTitle.textContent = g('te-hero-title') || 'KIIT Film Society'; }
  const heroSub = document.getElementById('tp-hero-sub');
  if (heroSub) { heroSub.style.color = grey; heroSub.textContent = g('te-hero-tagline') || 'Lights. Camera. KFS.'; }
  const cardEl = document.getElementById('tp-card');
  if (cardEl) { cardEl.style.background = card; cardEl.style.borderColor = border; cardEl.style.color = text; }
  const cardSub = document.getElementById('tp-card-sub');
  if (cardSub) cardSub.style.color = grey;
  const btn = document.getElementById('tp-btn');
  if (btn) { btn.style.background = accent; btn.style.borderColor = accent; btn.style.color = bg; }
  const btn2 = document.getElementById('tp-btn2');
  if (btn2) { btn2.style.background = 'transparent'; btn2.style.borderColor = border; btn2.style.color = text; }
  const banner = document.getElementById('tp-banner');
  if (banner) { banner.style.display = bannerMsg ? 'block' : 'none'; banner.style.background = bannerBg; banner.style.color = bannerText; banner.textContent = bannerMsg || ''; }
}

function closeThemeEditor() {
  document.getElementById('themes-list-view').style.display = 'block';
  document.getElementById('themes-editor-view').style.display = 'none';
}

async function saveTheme(activate) {
  const id = document.getElementById('te-id').value;
  const name = document.getElementById('te-name').value.trim();
  const errEl = document.getElementById('te-error');
  if (!name) { errEl.textContent = 'Theme name is required.'; errEl.style.display = 'block'; return; }
  errEl.style.display = 'none';
  const forceActivate = activate || document.getElementById('te-activate-now').checked;
  const payload = {
    name,
    is_active: forceActivate,
    bg_color: document.getElementById('te-bg').value || null,
    text_color: document.getElementById('te-text').value || null,
    accent_color: document.getElementById('te-accent').value || null,
    card_color: document.getElementById('te-card').value || null,
    border_color: document.getElementById('te-border').value || null,
    grey_color: document.getElementById('te-grey').value || null,
    font_family: document.getElementById('te-font').value.trim() || null,
    hero_title: document.getElementById('te-hero-title').value.trim() || null,
    hero_tagline: document.getElementById('te-hero-tagline').value.trim() || null,
    banner_message: document.getElementById('te-banner-msg').value.trim() || null,
    banner_bg: document.getElementById('te-banner-bg').value || null,
    banner_text_color: document.getElementById('te-banner-text').value || null,
    logo_url: document.getElementById('te-logo-url').value.trim() || null,
    active_from: _localInputToIso(document.getElementById('te-from').value),
    active_until: _localInputToIso(document.getElementById('te-until').value),
  };
  const method = id ? 'PUT' : 'POST';
  const url = id ? `/api/admin/themes/${id}` : '/api/admin/themes';
  const res = await apiFetch(url, method, payload);
  if (res && !res.error) {
    applyEventThemeToPage(res);
    closeThemeEditor();
    loadThemes();
  } else {
    errEl.textContent = (res && res.error) || 'Save failed.';
    errEl.style.display = 'block';
  }
}

// ══════════════════════════════════════════════════════════
// GLOBAL SEARCH
// ══════════════════════════════════════════════════════════
let searchData = { movies:[], blogs:[], events:[], members:[] };
let searchLoaded = false;

async function loadSearchData() {
  if (searchLoaded) return;
  const [movies, blogs, events, members, settings] = await Promise.all([
    apiFetch('/api/movies'), apiFetch('/api/blogs'),
    apiFetch('/api/events'), apiFetch('/api/members'),
    apiFetch('/api/settings')
  ]);
  searchData = { movies: movies||[], blogs: blogs||[], events: events||[], members: members||[] };
  if (settings && settings.easter_egg_img) window._easterEggImg = settings.easter_egg_img;
  if (settings) {
    window._eggShortsHeading  = settings.easter_egg_shorts_heading  || 'No Shorts.';
    window._eggShortsSub      = settings.easter_egg_shorts_sub      || 'we only make films that last';
    window._eggNoShortsFallback = settings.easter_egg_noshorts_fallback || "that's the spirit";
  }
  // Load custom search easter eggs
  try {
    const eggs = await apiFetch('/api/settings/custom-eggs');
    window._customSearchEggs = Array.isArray(eggs) ? eggs : [];
  } catch(e) { window._customSearchEggs = []; }
  searchLoaded = true;
}

function openSearch() {
  document.getElementById('search-overlay').classList.add('open');
  document.getElementById('search-input').value = '';
  document.getElementById('search-results').innerHTML = '';
  document.getElementById('search-input').focus();
  loadSearchData();
}

function closeSearch() {
  document.getElementById('search-overlay').classList.remove('open');
}

// ══════════════════════════════════════════════════════════
// CREW NAME HELPERS — parse "Name||memberId" format
// ══════════════════════════════════════════════════════════
function splitCrew(val) {
  // Support both new separator (;;) and legacy comma-separated data
  if (!val) return [];
  return val.includes(';;') ? val.split(';;').map(s=>s.trim()).filter(Boolean)
                             : val.split(',').map(s=>s.trim()).filter(Boolean);
}
function _memberIdx(member) {
  // Store member in a global registry and return a clean integer index
  if (!window._memberRegistry) window._memberRegistry = [];
  let idx = window._memberRegistry.findIndex(m => m.id === member.id);
  if (idx === -1) { idx = window._memberRegistry.length; window._memberRegistry.push(member); }
  return idx;
}
function renderCrewNames(val) {
  if (!val) return '';
  return splitCrew(val).map(p => {
    const [name, id] = p.trim().split('||');
    const member = id && allMembers ? allMembers.find(m=>String(m.id)===id.trim()) : null;
    if (member) {
      const idx = _memberIdx(member);
      return `<span data-member-idx="${idx}" style="cursor:pointer;text-decoration:underline;text-underline-offset:3px;text-decoration-color:#555">${name.trim()}<\/span>`;
    }
    return name.trim();
  }).join(', ');
}
function crewNameTag(part) {
  const [name, id] = part.split('||');
  const member = id && allMembers ? allMembers.find(m=>String(m.id)===id.trim()) : null;
  if (member) {
    const idx = _memberIdx(member);
    return `<span class="movie-cast-tag" data-member-idx="${idx}" style="cursor:pointer">${name.trim()}<\/span>`;
  }
  return `<span class="movie-cast-tag">${name.trim()}<\/span>`;
}

// ══════════════════════════════════════════════════════════
// MEMBER PICKER
// ══════════════════════════════════════════════════════════
class MemberPicker {
  constructor(containerId, multi=false) {
    this.container = document.getElementById(containerId);
    this.multi = multi;
    this.selected = []; // [{id, name, photo, role}]  id=null for free text
    this.render();
  }
  render() {
    this.container.innerHTML = `
      <input class="mpicker-input" placeholder="Type a name or search members…" autocomplete="off">
      <div class="mpicker-dropdown" style="display:none"><\/div>
      <div class="mpicker-tags"><\/div>`;
    this.input = this.container.querySelector('.mpicker-input');
    this.dropdown = this.container.querySelector('.mpicker-dropdown');
    this.tagsEl = this.container.querySelector('.mpicker-tags');
    this.input.addEventListener('input', ()=>this._onInput());
    this.input.addEventListener('keydown', e=>{
      if (e.key==='Enter'){ e.preventDefault(); this._addFreeText(); }
      if (e.key==='Escape') this._hideDropdown();
    });
    this.input.addEventListener('blur', ()=>setTimeout(()=>this._hideDropdown(),150));
    this._renderTags();
  }
  _onInput() {
    const q = this.input.value.trim().toLowerCase();
    if (!q) { this._hideDropdown(); return; }
    const members = allMembers || [];
    const matches = members.filter(m=>m.name.toLowerCase().includes(q)).slice(0,8);
    if (!matches.length) { this._hideDropdown(); return; }
    this.dropdown.innerHTML = matches.map(m=>`
      <div class="mpicker-opt" data-id="${m.id}">
        ${m.photo ? `<img src="${m.photo}" alt="">` : '<div class="mpicker-opt-placeholder"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="8" r="4"/><path d="M4 20c0-4 3.6-7 8-7s8 3 8 7"/><\/svg><\/div>'}
        <span class="mpicker-opt-name">${m.name}<\/span>
        <span class="mpicker-opt-role">${m.role||''}<\/span>
      <\/div>`).join('');
    this.dropdown.querySelectorAll('.mpicker-opt').forEach(el=>{
      el.addEventListener('mousedown', e=>{ e.preventDefault(); const m=members.find(x=>x.id==el.dataset.id); if(m) this._select({id:m.id,name:m.name,photo:m.photo,role:m.role}); });
    });
    this.dropdown.style.display='block';
  }
  _addFreeText() {
    const v = this.input.value.trim();
    if (!v) return;
    this._select({id:null,name:v,photo:null,role:''});
  }
  _select(item) {
    if (!this.multi) this.selected = [];
    if (!this.selected.find(s=>s.name===item.name)) this.selected.push(item);
    this.input.value='';
    this._hideDropdown();
    this._renderTags();
  }
  _remove(name) {
    this.selected = this.selected.filter(s=>s.name!==name);
    this._renderTags();
  }
  _renderTags() {
    this.tagsEl.innerHTML = this.selected.map(s=>`
      <span class="mpicker-tag">
        ${s.photo ? `<img src="${s.photo}" alt="">` : '<span class="mpicker-tag-placeholder"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="8" r="4"/><path d="M4 20c0-4 3.6-7 8-7s8 3 8 7"/><\/svg><\/span>'}
        <span class="mpicker-tag-name">${s.name}<\/span>
        <span class="mpicker-tag-remove" data-name="${s.name}">×<\/span>
      <\/span>`).join('');
    this.tagsEl.querySelectorAll('.mpicker-tag-remove').forEach(el=>{
      el.addEventListener('click',()=>this._remove(el.dataset.name));
    });
  }
  _hideDropdown() { this.dropdown.style.display='none'; }
  getValue() {
    // returns comma-separated names (with id suffix for linked members)
    return this.selected.map(s=>s.id ? `${s.name}||${s.id}` : s.name).join(';;');
  }
  setValue(str) {
    this.selected = [];
    if (!str) return;
    splitCrew(str).forEach(part=>{
      const [name, id] = part.split('||');
      const member = id && allMembers ? allMembers.find(m=>m.id==id) : null;
      this.selected.push(member ? {id:member.id,name:member.name,photo:member.photo,role:member.role} : {id:null,name:name.trim(),photo:null,role:''});
    });
    this._renderTags();
  }
}

// ── Collab Member Picker — members-only, no free text ─────────────────────────
class CollabMemberPicker {
  constructor(containerId) {
    this.container = document.getElementById(containerId);
    this.selected = null; // { id, name, photo, role }
    this._render();
  }
  _render() {
    this.container.innerHTML = `
      <div style="position:relative">
        <input class="mpicker-input" placeholder="Search KFS members…" autocomplete="off"
          style="width:100%;box-sizing:border-box">
        <div class="mpicker-dropdown" style="display:none"></div>
      </div>
      <div class="mpicker-tags" style="margin-top:6px"></div>`;
    this._input = this.container.querySelector('.mpicker-input');
    this._dd    = this.container.querySelector('.mpicker-dropdown');
    this._tags  = this.container.querySelector('.mpicker-tags');
    this._input.addEventListener('input', () => this._onInput());
    this._input.addEventListener('keydown', e => { if (e.key === 'Escape') this._hideDd(); });
    this._input.addEventListener('blur', () => setTimeout(() => this._hideDd(), 150));
    this._renderTag();
  }
  reset() { this.selected = null; this._render(); }
  _onInput() {
    const q = this._input.value.trim().toLowerCase();
    if (!q) { this._hideDd(); return; }
    const members = (allMembers || []).filter(m => !m.is_past);
    const matches = members.filter(m => m.name.toLowerCase().includes(q)).slice(0, 8);
    if (!matches.length) { this._hideDd(); return; }
    this._dd.innerHTML = matches.map(m => `
      <div class="mpicker-opt" data-id="${m.id}">
        ${m.photo ? `<img src="${m.photo}" alt="">` : '<div class="mpicker-opt-placeholder"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="8" r="4"/><path d="M4 20c0-4 3.6-7 8-7s8 3 8 7"/></svg></div>'}
        <span class="mpicker-opt-name">${m.name}</span>
        <span class="mpicker-opt-role">${m.role || ''}</span>
      </div>`).join('');
    this._dd.querySelectorAll('.mpicker-opt').forEach(el => {
      el.addEventListener('mousedown', e => {
        e.preventDefault();
        const m = members.find(x => x.id == el.dataset.id);
        if (m) { this.selected = { id: m.id, name: m.name, photo: m.photo, role: m.role }; this._input.value = ''; this._hideDd(); this._renderTag(); }
      });
    });
    this._dd.style.display = 'block';
  }
  _hideDd() { this._dd.style.display = 'none'; }
  _renderTag() {
    if (!this.selected) { this._tags.innerHTML = ''; return; }
    const s = this.selected;
    this._tags.innerHTML = `<span class="mpicker-tag">
      ${s.photo ? `<img src="${s.photo}" alt="">` : '<span class="mpicker-tag-placeholder"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="8" r="4"/><path d="M4 20c0-4 3.6-7 8-7s8 3 8 7"/></svg></span>'}
      <span class="mpicker-tag-name">${s.name}</span>
      <span class="mpicker-tag-remove" style="cursor:pointer">×</span>
    </span>`;
    this._tags.querySelector('.mpicker-tag-remove').addEventListener('click', () => {
      this.selected = null; this._renderTag();
    });
    // Show domain auto-fill hint
    if (s.role) {
      const domainSel = document.getElementById('collab-domain');
      if (domainSel && !domainSel.value && s.domain) domainSel.value = s.domain;
    }
  }
  getValue() {
    if (!this.selected) return '';
    return this.selected.id ? `${this.selected.name}||${this.selected.id}` : this.selected.name;
  }
  isValid() { return !!this.selected; }
}

let _moviePickers = {};
function initMoviePickers() {
  const fields = ['director','producer','dop','screenwriter','editor','sound','management','gd','actors','support'];
  const multi = ['director','producer','dop','screenwriter','editor','sound','management','gd','actors','support'];
  fields.forEach(f=>{
    _moviePickers[f] = new MemberPicker('mpick-'+f, multi.includes(f));
  });
}

// ══════════════════════════════════════════════════════════
// MEMBER PROFILE MODAL
// ══════════════════════════════════════════════════════════
async function openMemberProfile(member) {
  window._currentProfileMember = member;  // store for passport download
  const modal = document.getElementById('member-profile-modal');
  document.getElementById('mprofile-name').textContent = member.name;
  document.getElementById('mprofile-role').textContent = [member.role, member.domain].filter(Boolean).join(' · ');
  document.getElementById('mprofile-batch').textContent = member.batch ? 'Batch of '+member.batch : '';
  document.getElementById('mprofile-bio').textContent = member.bio || '';

  // ── Social Links ──────────────────────────────────────────────────────────
  const socialsEl = document.getElementById('mprofile-socials');
  if (socialsEl) {
    // Platform-specific SVG icons — 15×15, consistent weight
    const icons = {
      github:    `<svg width="15" height="15" viewBox="0 0 24 24" fill="currentColor" stroke="none"><path d="M12 2C6.477 2 2 6.484 2 12.021c0 4.428 2.865 8.184 6.839 9.504.5.092.682-.217.682-.482 0-.237-.008-.868-.013-1.703-2.782.605-3.369-1.342-3.369-1.342-.454-1.155-1.11-1.463-1.11-1.463-.908-.62.069-.608.069-.608 1.003.07 1.531 1.032 1.531 1.032.892 1.53 2.341 1.088 2.91.832.092-.647.35-1.088.636-1.338-2.22-.253-4.555-1.113-4.555-4.951 0-1.093.39-1.988 1.029-2.688-.103-.253-.446-1.272.098-2.65 0 0 .84-.27 2.75 1.026A9.564 9.564 0 0 1 12 6.844a9.59 9.59 0 0 1 2.504.337c1.909-1.296 2.747-1.027 2.747-1.027.546 1.379.202 2.398.1 2.651.64.7 1.028 1.595 1.028 2.688 0 3.848-2.339 4.695-4.566 4.943.359.309.678.92.678 1.855 0 1.338-.012 2.419-.012 2.747 0 .268.18.58.688.482A10.02 10.02 0 0 0 22 12.021C22 6.484 17.522 2 12 2z"/></svg>`,
      linkedin:  `<svg width="15" height="15" viewBox="0 0 24 24" fill="currentColor" stroke="none"><path d="M20.447 20.452h-3.554v-5.569c0-1.328-.027-3.037-1.852-3.037-1.853 0-2.136 1.445-2.136 2.939v5.667H9.351V9h3.414v1.561h.046c.477-.9 1.637-1.85 3.37-1.85 3.601 0 4.267 2.37 4.267 5.455v6.286zM5.337 7.433a2.062 2.062 0 0 1-2.063-2.065 2.064 2.064 0 1 1 2.063 2.065zm1.782 13.019H3.555V9h3.564v11.452zM22.225 0H1.771C.792 0 0 .774 0 1.729v20.542C0 23.227.792 24 1.771 24h20.451C23.2 24 24 23.227 24 22.271V1.729C24 .774 23.2 0 22.222 0h.003z"/></svg>`,
      instagram: `<svg width="15" height="15" viewBox="0 0 24 24" fill="currentColor" stroke="none"><path d="M12 2.163c3.204 0 3.584.012 4.85.07 3.252.148 4.771 1.691 4.919 4.919.058 1.265.069 1.645.069 4.849 0 3.205-.012 3.584-.069 4.849-.149 3.225-1.664 4.771-4.919 4.919-1.266.058-1.644.07-4.85.07-3.204 0-3.584-.012-4.849-.07-3.26-.149-4.771-1.699-4.919-4.92-.058-1.265-.07-1.644-.07-4.849 0-3.204.013-3.583.07-4.849.149-3.227 1.664-4.771 4.919-4.919 1.266-.057 1.645-.069 4.849-.069zM12 0C8.741 0 8.333.014 7.053.072 2.695.272.273 2.69.073 7.052.014 8.333 0 8.741 0 12c0 3.259.014 3.668.072 4.948.2 4.358 2.618 6.78 6.98 6.98C8.333 23.986 8.741 24 12 24c3.259 0 3.668-.014 4.948-.072 4.354-.2 6.782-2.618 6.979-6.98.059-1.28.073-1.689.073-4.948 0-3.259-.014-3.667-.072-4.947-.196-4.354-2.617-6.78-6.979-6.98C15.668.014 15.259 0 12 0zm0 5.838a6.162 6.162 0 1 0 0 12.324 6.162 6.162 0 0 0 0-12.324zM12 16a4 4 0 1 1 0-8 4 4 0 0 1 0 8zm6.406-11.845a1.44 1.44 0 1 0 0 2.881 1.44 1.44 0 0 0 0-2.881z"/></svg>`,
      twitter:   `<svg width="15" height="15" viewBox="0 0 24 24" fill="currentColor" stroke="none"><path d="M18.244 2.25h3.308l-7.227 8.26 8.502 11.24H16.17l-4.714-6.231-5.401 6.231H2.734l7.73-8.835L2.054 2.25H8.08l4.253 5.622 5.911-5.622zm-1.161 17.52h1.833L7.084 4.126H5.117z"/></svg>`,
      youtube:   `<svg width="15" height="15" viewBox="0 0 24 24" fill="currentColor" stroke="none"><path d="M23.498 6.186a3.016 3.016 0 0 0-2.122-2.136C19.505 3.545 12 3.545 12 3.545s-7.505 0-9.377.505A3.017 3.017 0 0 0 .502 6.186C0 8.07 0 12 0 12s0 3.93.502 5.814a3.016 3.016 0 0 0 2.122 2.136c1.871.505 9.376.505 9.376.505s7.505 0 9.377-.505a3.015 3.015 0 0 0 2.122-2.136C24 15.93 24 12 24 12s0-3.93-.502-5.814zM9.545 15.568V8.432L15.818 12l-6.273 3.568z"/></svg>`,
      website:   `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M2 12h20M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10A15.3 15.3 0 0 1 12 2z"/></svg>`,
    };
    const labels  = { github:'GitHub', linkedin:'LinkedIn', instagram:'Instagram', twitter:'X', youtube:'YouTube', website:'Portfolio' };
    const classes = { github:'btn-github', linkedin:'btn-linkedin', instagram:'btn-instagram', twitter:'btn-twitter', youtube:'btn-youtube', website:'btn-website' };
    const links = [];

    // Helper: only allow http/https URLs (strip dangerous schemes)
    function _safeSocialUrl(url) {
      if (!url) return '';
      try {
        const u = new URL(url);
        return (u.protocol === 'https:' || u.protocol === 'http:') ? u.href : '';
      } catch { return ''; }
    }

    ['github','linkedin','instagram','twitter','youtube','website'].forEach(key => {
      let val = member[key];
      if (!val) return;
      val = val.trim();
      if (!val) return;
      // Normalise bare usernames to full URLs
      if (key === 'instagram' && !val.startsWith('http')) val = `https://instagram.com/${val.replace(/^@+/,'')}`;
      if (key === 'github'    && !val.startsWith('http')) val = `https://github.com/${val.replace(/^@+/,'')}`;
      if (key === 'twitter'   && !val.startsWith('http')) val = `https://x.com/${val.replace(/^@+/,'')}`;
      const safeUrl = _safeSocialUrl(val);
      if (!safeUrl) return;
      links.push(`<a class="mprofile-social-btn ${classes[key]}" href="${safeUrl}" target="_blank" rel="noopener noreferrer">${icons[key]} ${labels[key]}</a>`);
    });
    // Custom links
    if (member.custom_links) {
      try {
        const cl = typeof member.custom_links === 'string' ? JSON.parse(member.custom_links) : member.custom_links;
        (Array.isArray(cl) ? cl : []).forEach(l => {
          if (l.url && l.label) links.push(`<a class="mprofile-social-btn btn-website" href="${_safeSocialUrl(l.url)}" target="_blank" rel="noopener noreferrer">${icons.website} ${l.label}</a>`);
        });
      } catch {}
    }
    if (links.length) {
      socialsEl.innerHTML = links.join('');
      socialsEl.style.display = 'flex';
    } else {
      socialsEl.style.display = 'none';
    }
  }
  const photoWrap = document.getElementById('mprofile-photo-wrap');
  photoWrap.innerHTML = member.photo
    ? `<img class="member-profile-photo" src="${member.photo}" alt="${member.name}">`
    : `<div class="member-profile-photo-placeholder"><svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="8" r="4"/><path d="M4 20c0-4 3.6-7 8-7s8 3 8 7"/><\/svg><\/div>`;

  // find films this member is linked to — fetch if cache empty (e.g. direct /members visit)
  if (!window._allMoviesCache || !window._allMoviesCache.length) {
    const [mv, allReviews] = await Promise.all([
      apiFetch('/api/movies'),
      fetch('/api/reviews/all').then(r=>r.ok?r.json():[]).catch(()=>[])
    ]);
    window._allMoviesCache = mv || [];
    window._movieRatings = window._movieRatings || {};
  }
  const allMovies = window._allMoviesCache || [];
  const crewFields = ['director','producer','dop','screenwriter','video_editor','sound_design','management','graphic_design','actors','support_crew'];
  const memberFilms = [];
  allMovies.forEach(m=>{
    let roleLabel = '';
    crewFields.forEach(f=>{
      const val = m[f]||'';
      const parts = splitCrew(val);
      parts.forEach(p=>{
        const [name, id] = p.split('||');
        if ((id && id.trim()==String(member.id)) || name.trim().toLowerCase()===member.name.toLowerCase()) {
          const labels = {director:'Director',producer:'Producer',dop:'DOP',screenwriter:'Script Writer',video_editor:'Editor',sound_design:'Sound',management:'Management',graphic_design:'Graphic Design',actors:'Actor',support_crew:'Crew'};
          if (!roleLabel) roleLabel = labels[f]||f;
        }
      });
    });
    if (roleLabel) memberFilms.push({movie:m, role:roleLabel});
  });
  // Sort by release year (newest first); films with no year go to the end
  memberFilms.sort((a,b) => {
    const ya = parseInt(a.movie.release_year)||0;
    const yb = parseInt(b.movie.release_year)||0;
    return yb - ya;
  });

  const filmsWrap = document.getElementById('mprofile-films-wrap');
  const filmsGrid = document.getElementById('mprofile-films-grid');
  if (memberFilms.length) {
    filmsWrap.style.display='block';
    filmsGrid.innerHTML = memberFilms.map(({movie:mv, role})=>`
      <div class="member-film-card" data-open-movie="${mv.id}" style="cursor:pointer">
        ${mv.poster_image ? `<img class="member-film-poster" src="${mv.poster_image}" alt="${mv.title}">` : `<div class="member-film-poster-ph"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="2" width="20" height="20" rx="2.18"/><line x1="7" y1="2" x2="7" y2="22"/><line x1="17" y1="2" x2="17" y2="22"/><line x1="2" y1="12" x2="22" y2="12"/><line x1="2" y1="7" x2="7" y2="7"/><line x1="2" y1="17" x2="7" y2="17"/><line x1="17" y1="17" x2="22" y2="17"/><line x1="17" y1="7" x2="22" y2="7"/><\/svg><\/div>`}
        <div class="member-film-info">
          <div class="member-film-title">${mv.title}<\/div>
          <div class="member-film-role-label">${role}${mv.release_year ? ' · '+mv.release_year : ''}<\/div>
        <\/div>
      <\/div>`).join('');
  } else {
    filmsWrap.style.display='none';
  }

  // ── Blogs authored by this member ──────────────────────────────────────────
  const blogsWrap = document.getElementById('mprofile-blogs-wrap');
  const blogsList = document.getElementById('mprofile-blogs-list');
  // Use cached blogs if available; fetch otherwise
  const getBlogs = async () => {
    if (window._allBlogsCache) return window._allBlogsCache;
    const data = await apiFetch('/api/blogs').catch(()=>[]);
    window._allBlogsCache = data || [];
    return window._allBlogsCache;
  };
  getBlogs().then(allBlogs => {
    const memberId = String(member.id);
    const memberName = member.name.trim().toLowerCase();
    const authored = allBlogs.filter(b => {
      if (!b.author) return false;
      // Support multiple authors separated by ;;
      return b.author.split(';;').some(part => {
        const raw = part.trim();
        const pipeIdx = raw.indexOf('||');
        if (pipeIdx !== -1) {
          const id = raw.slice(pipeIdx + 2).trim();
          const name = raw.slice(0, pipeIdx).trim().toLowerCase();
          return id === memberId || name === memberName;
        }
        return raw.toLowerCase() === memberName;
      });
    });
    if (authored.length) {
      blogsWrap.style.display = 'block';
      blogsList.innerHTML = authored.map(b => `
        <div class="mprofile-blog-item" onclick="closeMemberProfile();openBlog(${b.id})">
          ${b.cover_image
            ? `<img class="mprofile-blog-thumb" src="${b.cover_image}" alt="">`
            : `<div class="mprofile-blog-thumb-ph"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M12 20h9"/><path d="M16.5 3.5a2.121 2.121 0 0 1 3 3L7 19l-4 1 1-4L16.5 3.5z"/><\/svg><\/div>`}
          <span class="mprofile-blog-title">${b.title}<\/span>
        <\/div>`).join('');
    } else {
      blogsWrap.style.display = 'none';
    }
  });

  modal.classList.add('open');
}
function closeMemberProfile() {
  document.getElementById('member-profile-modal').classList.remove('open');
}
document.getElementById('member-profile-modal').addEventListener('click', function(e){
  if (e.target===this) closeMemberProfile();
});

function doSearch(q) {
  q = q.trim().toLowerCase();
  const out = document.getElementById('search-results');
  if (!q) { out.innerHTML = ''; return; }

  // ── CUSTOM EASTER EGGS (admin-configurable) ───────────────────────────
  const customEggs = window._customSearchEggs || [];
  const matched = customEggs.find(e => e.keyword && e.keyword.toLowerCase() === q);
  if (matched) {
    if (matched.image_url) {
      out.innerHTML = `${matched.heading||matched.subtext ? `<div class="search-egg-noshorts"><strong>${matched.heading||''}</strong>${matched.subtext||''}</div>` : ''}<div style="padding:12px"><img class="search-egg-img" src="${matched.image_url}" alt="${matched.heading||''}"></div>`;
    } else {
      out.innerHTML = `<div class="search-egg-noshorts"><strong>${matched.heading||''}</strong>${matched.subtext||''}</div>`;
    }
    return;
  }

  // ── EASTER EGG: "shorts" → "No Shorts." ──────────────────────────────
  if (q === 'shorts') {
    const h = window._eggShortsHeading || 'No Shorts.';
    const s = window._eggShortsSub || 'we only make films that last';
    out.innerHTML = `<div class="search-egg-noshorts"><strong>${h}</strong>${s}</div>`;
    return;
  }

  // ── EASTER EGG: "no shorts" → reveal the image ───────────────────────
  if (q === 'no shorts') {
    const imgUrl = window._easterEggImg || '';
    const fallback = window._eggNoShortsFallback || "that's the spirit";
    const h = window._eggShortsHeading || 'No Shorts.';
    const s = window._eggShortsSub || 'we only make films that last';
    out.innerHTML = imgUrl
      ? `<div style="padding:12px"><img class="search-egg-img" src="${imgUrl}" alt="No Shorts"></div>`
      : `<div class="search-egg-noshorts"><strong>${h}</strong>${fallback}</div>`;
    return;
  }

  const results = [];
  const crewFields = ['director','producer','dop','screenwriter','video_editor','sound_design','management','graphic_design','actors','support_crew'];

  searchData.movies.filter(m => {
    if (m.title?.toLowerCase().includes(q)) return true;
    // Genre tag search
    const genres = Array.isArray(m.genre) ? m.genre : (m.genre ? [m.genre] : []);
    if (genres.some(g => g.toLowerCase().includes(q))) return true;
    return crewFields.some(f => {
      const val = m[f]||'';
      return splitCrew(val).some(p=>p.split('||')[0].trim().toLowerCase().includes(q));
    });
  }).forEach(m => {
    const matchedCrew = [];
    const genres = Array.isArray(m.genre) ? m.genre : (m.genre ? [m.genre] : []);
    const matchedGenres = genres.filter(g => g.toLowerCase().includes(q));
    crewFields.forEach(f=>{
      splitCrew(m[f]||'').forEach(p=>{
        const name = p.split('||')[0].trim();
        if (name.toLowerCase().includes(q) && !m.title?.toLowerCase().includes(q)) matchedCrew.push(name);
      });
    });
    const sub = matchedGenres.length && !m.title?.toLowerCase().includes(q)
      ? 'Genre: '+matchedGenres.join(', ')+(m.director ? ' · Dir. '+m.director.split('||')[0].trim() : '')
      : matchedCrew.length ? 'Crew: '+matchedCrew.slice(0,3).join(', ') : (m.director ? 'Dir. '+m.director.split('||')[0].trim() : m.release_year||'');
    results.push({ type:'film', icon:`<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="2" width="20" height="20" rx="2.18"/><line x1="7" y1="2" x2="7" y2="22"/><line x1="17" y1="2" x2="17" y2="22"/><line x1="2" y1="12" x2="22" y2="12"/><line x1="2" y1="7" x2="7" y2="7"/><line x1="2" y1="17" x2="7" y2="17"/><line x1="17" y1="17" x2="22" y2="17"/><line x1="17" y1="7" x2="22" y2="7"/><\/svg>`, title: m.title, sub, action: ()=>{ closeSearch(); openMovie(m.id); } });
  });
  searchData.blogs.filter(b => {
    if (b.title?.toLowerCase().includes(q) || b.excerpt?.toLowerCase().includes(q)) return true;
    let secs = [];
    try { secs = b.sections ? JSON.parse(b.sections) : []; } catch(e){}
    return secs.some(s => s.label.toLowerCase().includes(q));
  }).forEach(b => {
    let secs = [];
    try { secs = b.sections ? JSON.parse(b.sections) : []; } catch(e){}
    const matchedSecs = secs.filter(s => s.label.toLowerCase().includes(q));
    let sub = '';
    if (matchedSecs.length) {
      // Tag match — show tags prominently then excerpt
      sub = matchedSecs.map(s=>s.label).join(' · ') + (b.excerpt ? '  —  ' + b.excerpt : '');
    } else {
      // Title/excerpt match — show all tags as context
      const allTags = secs.map(s=>s.label).join(' · ');
      sub = (allTags ? allTags + '  —  ' : '') + (b.excerpt || '');
    }
    results.push({ type:'blog', icon:`<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 20h9"/><path d="M16.5 3.5a2.121 2.121 0 0 1 3 3L7 19l-4 1 1-4L16.5 3.5z"/><\/svg>`, title: b.title, sub, action: ()=>{ closeSearch(); openBlog(b.id); } });
  });
  searchData.events.filter(e => e.title?.toLowerCase().includes(q) || e.description?.toLowerCase().includes(q)).forEach(e =>
    results.push({ type:'event', icon:`<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="18" rx="2"/><line x1="16" y1="2" x2="16" y2="6"/><line x1="8" y1="2" x2="8" y2="6"/><line x1="3" y1="10" x2="21" y2="10"/><\/svg>`, title: e.title, sub: e.event_date ? new Date(e.event_date).toLocaleDateString('en-IN',{day:'numeric',month:'short',year:'numeric'}) : '', action: ()=>{ closeSearch(); navigate('events'); } })
  );
  searchData.members.filter(m => m.name?.toLowerCase().includes(q) || m.role?.toLowerCase().includes(q) || m.domain?.toLowerCase().includes(q)).forEach(m => {
    const allMovies = window._allMoviesCache || [];
    const filmCount = allMovies.filter(mv=>crewFields.some(f=>splitCrew(mv[f]||'').some(p=>{ const [nm,id]=p.split('||'); return (id&&id.trim()==String(m.id))||nm.trim().toLowerCase()===m.name.toLowerCase(); }))).length;
    const sub = [m.role, m.domain, filmCount ? filmCount+' film'+(filmCount>1?'s':'') : ''].filter(Boolean).join(' · ');
    results.push({ type:'member', icon:`<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="8" r="4"/><path d="M4 20c0-4 3.6-7 8-7s8 3 8 7"/><\/svg>`, title: m.name, sub, action: ()=>{ closeSearch(); navigate('members'); setTimeout(()=>openMemberProfile(m),300); } });
  });

  if (!results.length) { out.innerHTML = '<div class="search-empty">No results for "'+q+'"<\/div>'; return; }

  const groups = ['film','blog','event','member'];
  const labels = { film:'Films', blog:'Blog', event:'Events', member:'Members' };
  let html = '';
  groups.forEach(g => {
    const items = results.filter(r=>r.type===g);
    if (!items.length) return;
    html += `<div class="search-result-group">${labels[g]}<\/div>`;
    items.slice(0,5).forEach(item => {
      html += `<div class="search-result-item" data-idx="${results.indexOf(item)}">
        <span class="search-result-icon">${item.icon}<\/span>
        <div><div class="search-result-title">${item.title}<\/div>${item.sub?`<div class="search-result-sub">${item.sub}<\/div>`:''}<\/div>
      <\/div>`;
    });
  });
  out.innerHTML = html;
  out.querySelectorAll('.search-result-item').forEach(el => {
    const idx = parseInt(el.dataset.idx);
    el.addEventListener('click', () => results[idx].action());
  });
}

// ══════════════════════════════════════════════════════════
// CHITRA VICHITRA — PUBLIC
// ══════════════════════════════════════════════════════════
let _cvData = [];

async function loadCVCards() {
  _cvData = await apiFetch('/api/chitra-vichitra') || [];
  const row = document.getElementById('cv-cards-row');
  if (!row) return;
  if (!_cvData.length) {
    row.innerHTML = `<div style="grid-column:1/-1;padding:40px;text-align:center;background:var(--card);color:var(--grey);font-size:13px">No editions yet.<\/div>`;
    return;
  }
  row.innerHTML = _cvData.map(cv => {
    const movieCount = cv.movie_count || 0;
    return `<div class="cv-year-card" onclick="openCVDetail('${cv.id}','${cv.year}')">
      ${cv.cover_image
        ? `<img class="cv-year-card-img" src="${cv.cover_image}" alt="CV ${cv.year}">`
        : `<div class="cv-year-card-placeholder"><svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M19.82 2H4.18A2.18 2.18 0 0 0 2 4.18v15.64A2.18 2.18 0 0 0 4.18 22h15.64A2.18 2.18 0 0 0 22 19.82V4.18A2.18 2.18 0 0 0 19.82 2z"/><circle cx="7" cy="7" r="1.5"/><circle cx="12" cy="7" r="1.5"/><circle cx="17" cy="7" r="1.5"/><circle cx="7" cy="12" r="1.5"/><circle cx="12" cy="12" r="1.5"/><circle cx="17" cy="12" r="1.5"/><circle cx="7" cy="17" r="1.5"/><circle cx="12" cy="17" r="1.5"/><circle cx="17" cy="17" r="1.5"/><\/svg><\/div>`}
      <div class="cv-year-card-overlay"><\/div>
      <div class="cv-year-card-info">
        <div class="cv-year-badge">Chitra Vichitra ${cv.is_upcoming ? '<span style="color:#34c759">• Upcoming<\/span>' : ''}<\/div>
        <div class="cv-year-num">${cv.year}<\/div>
        <div class="cv-year-meta">${movieCount} film${movieCount!==1?'s':''} screened<\/div>
        <div class="cv-year-arrow">View Films →<\/div>
      <\/div>
    <\/div>`;
  }).join('');
}

async function openCVDetail(cvId, year) {
  const mainView = document.getElementById('events-main-view');
  const detailView = document.getElementById('cv-detail-view');
  mainView.style.display = 'none';
  detailView.style.display = 'block';
  document.getElementById('ed-detail-label').textContent = 'Chitra Vichitra';
  document.getElementById('cv-detail-year-title').textContent = `Chitra Vichitra ${year}`;
  const grid = document.getElementById('cv-movies-grid');
  grid.style.display = 'grid';
  grid.innerHTML = `<div class="loading" style="grid-column:1/-1;padding:40px;text-align:center">Loading...<\/div>`;

  const cv = (_cvData||[]).find(c=>c.id===cvId);
  const recapWrap = document.getElementById('ed-recap-wrap');
  const recapText = document.getElementById('ed-recap-text');
  if (cv && cv.recap) {
    recapText.textContent = cv.recap;
    recapWrap.style.display = 'block';
  } else {
    recapWrap.style.display = 'none';
  }

  const data = await apiFetch(`/api/chitra-vichitra/${cvId}/movies`);
  if (!data || !data.length) {
    grid.innerHTML = `<div class="empty-state" style="grid-column:1/-1"><p>No films added to CV ${year} yet.<\/p><\/div>`;
  } else {
    grid.innerHTML = data.map(m => renderMovieCard(m, true)).join('');
  }

  await loadEntityGallery('chitra-vichitra', cvId);
}

function closeCVDetail() {
  document.getElementById('events-main-view').style.display = 'block';
  document.getElementById('cv-detail-view').style.display = 'none';
}

// ══════════════════════════════════════════════════════════
// SHARED GALLERY — works for both past events and CV editions
// ══════════════════════════════════════════════════════════
let _galleryImages = [];
let _galleryLightboxIdx = 0;

async function loadEntityGallery(type, entityId) {
  const wrap = document.getElementById('ed-gallery-wrap');
  const grid = document.getElementById('ed-gallery-grid');
  grid.innerHTML = `<div class="loading" style="grid-column:1/-1;padding:20px;text-align:center">Loading photos...<\/div>`;
  wrap.style.display = 'block';
  const images = await apiFetch(`/api/gallery/${type}/${entityId}`) || [];
  _galleryImages = images;
  if (!images.length) {
    wrap.style.display = 'none';
    return;
  }
  grid.innerHTML = images.map((img,i) =>
    `<img src="${img.image_url}" alt="${(img.caption||'').replace(/"/g,'&quot;')}" loading="lazy" onclick="openGalleryLightbox(${i})">`
  ).join('');
}

function openGalleryLightbox(idx) {
  _galleryLightboxIdx = idx;
  document.getElementById('ed-lightbox-img').src = _galleryImages[idx].image_url;
  document.getElementById('ed-lightbox').classList.add('open');
}
function closeGalleryLightbox(evt) {
  if (evt && evt.target.closest('.ed-lightbox-img')) return;
  document.getElementById('ed-lightbox').classList.remove('open');
}
function navGalleryLightbox(evt, dir) {
  evt.stopPropagation();
  if (!_galleryImages.length) return;
  _galleryLightboxIdx = (_galleryLightboxIdx + dir + _galleryImages.length) % _galleryImages.length;
  document.getElementById('ed-lightbox-img').src = _galleryImages[_galleryLightboxIdx].image_url;
}
document.addEventListener('keydown', (e) => {
  const lb = document.getElementById('ed-lightbox');
  if (!lb || !lb.classList.contains('open')) return;
  if (e.key === 'Escape') closeGalleryLightbox();
  if (e.key === 'ArrowLeft') navGalleryLightbox({stopPropagation(){}}, -1);
  if (e.key === 'ArrowRight') navGalleryLightbox({stopPropagation(){}}, 1);
});

// ══════════════════════════════════════════════════════════
// CHITRA VICHITRA — ADMIN
// ══════════════════════════════════════════════════════════
let _cvEditId = null;
let _cvMoviesEditId = null;
let _cvMoviesEditYear = null;
let _allMoviesForDropdown = [];

async function loadAdminCV() {
  const list = document.getElementById('cv-admin-list');
  const editions = await apiFetch('/api/chitra-vichitra') || [];
  if (!editions.length) {
    list.innerHTML = `<div class="empty-state" style="padding:40px;text-align:center"><p>No CV editions yet. Add one to get started.<\/p><\/div>`;
    return;
  }
  list.innerHTML = editions.map(cv => { const cvJson=JSON.stringify(cv).replace(/"/g,'&quot;'); return `
    <div class="admin-card" style="margin-bottom:12px;display:grid;grid-template-columns:auto 1fr auto;gap:20px;align-items:center;padding:16px 20px">
      <div>
        ${cv.cover_image
          ? `<img src="${cv.cover_image}" alt="${cv.year}" style="width:80px;height:52px;object-fit:cover;border-radius:3px;border:1px solid var(--border)">`
          : `<div style="width:80px;height:52px;background:var(--border);border-radius:3px;display:flex;align-items:center;justify-content:center"><svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M19.82 2H4.18A2.18 2.18 0 0 0 2 4.18v15.64A2.18 2.18 0 0 0 4.18 22h15.64A2.18 2.18 0 0 0 22 19.82V4.18A2.18 2.18 0 0 0 19.82 2z"/><circle cx="7" cy="7" r="1.5"/><circle cx="12" cy="7" r="1.5"/><circle cx="17" cy="7" r="1.5"/><circle cx="7" cy="12" r="1.5"/><circle cx="12" cy="12" r="1.5"/><circle cx="17" cy="12" r="1.5"/><circle cx="7" cy="17" r="1.5"/><circle cx="12" cy="17" r="1.5"/><circle cx="17" cy="17" r="1.5"/><\/svg><\/div>`}
      <\/div>
      <div>
        <div style="font-weight:700;font-size:16px">Chitra Vichitra ${cv.year}<\/div>
        <div style="font-size:12px;color:var(--grey);margin-top:3px">${cv.movie_count || 0} film${(cv.movie_count||0)!==1?'s':''} screened<\/div>
      <\/div>
      <div style="display:flex;gap:8px;flex-wrap:wrap;justify-content:flex-end">
        <button class="btn-sm" onclick="openCVMoviesModal('${cv.id}','${cv.year}')"><svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="2" width="20" height="20" rx="2.18"/><line x1="7" y1="2" x2="7" y2="22"/><line x1="17" y1="2" x2="17" y2="22"/><line x1="2" y1="12" x2="22" y2="12"/><line x1="2" y1="7" x2="7" y2="7"/><line x1="2" y1="17" x2="7" y2="17"/><line x1="17" y1="17" x2="22" y2="17"/><line x1="17" y1="7" x2="22" y2="7"/><\/svg> Manage Films<\/button>
        <button class="btn-sm" onclick="editCV(${cvJson})">Edit<\/button>
        <button class="btn-sm danger" onclick="deleteCV('${cv.id}','${cv.year}')">Delete<\/button>
      <\/div>
    <\/div>`; }).join('');
}

function openCVModal(cv=null) {
  _cvEditId = cv ? cv.id : null;
  document.getElementById('cv-modal-title').textContent = cv ? `Edit CV ${cv.year}` : 'Add CV Edition';
  document.getElementById('cv-edit-id').value = cv ? cv.id : '';
  document.getElementById('cv-year').value = cv ? cv.year : '';
  document.getElementById('cv-sort').value = cv ? cv.sort_order : 99;
  document.getElementById('cv-date').value = cv?.event_date || '';
  document.getElementById('cv-upcoming').value = cv?.is_upcoming ? 'true' : 'false';
  document.getElementById('cv-recap').value = cv?.recap || '';
  const prev = document.getElementById('cv-cover-preview');
  const wrap = document.getElementById('cv-cover-preview-wrap');
  if (cv && cv.cover_image) { prev.src=cv.cover_image; wrap.style.display='block'; }
  else { prev.src=''; wrap.style.display='none'; }
  document.getElementById('cv-cover').value = '';
  const galleryWrap = document.getElementById('cv-gallery-wrap');
  const galleryInputWrap = document.getElementById('cv-gallery-input-wrap');
  const gallerySaveFirstMsg = document.getElementById('cv-gallery-savefirst');
  galleryWrap.style.display = 'block';
  if (cv && cv.id) {
    galleryInputWrap.style.display = 'block';
    gallerySaveFirstMsg.style.display = 'none';
    loadAdminGalleryThumbs('chitra-vichitra', cv.id, 'cv-gallery-grid');
  } else {
    galleryInputWrap.style.display = 'none';
    gallerySaveFirstMsg.style.display = 'block';
    document.getElementById('cv-gallery-grid').innerHTML = '';
  }
  document.getElementById('cv-modal').style.display = 'flex';
}

function editCV(cv) { openCVModal(cv); }
function closeCVModal() { document.getElementById('cv-modal').style.display = 'none'; }

async function saveCV() {
  const year = document.getElementById('cv-year').value.trim();
  const sort = document.getElementById('cv-sort').value;
  const recap = document.getElementById('cv-recap').value;
  const file = document.getElementById('cv-cover').files[0];
  if (!year) { alert('Year is required'); return; }

  const fd = new FormData();
  fd.append('year', year);
  fd.append('sort_order', sort);
  fd.append('recap', recap);
  fd.append('is_upcoming', document.getElementById('cv-upcoming').value);
  fd.append('event_date', document.getElementById('cv-date').value);
  if (file) fd.append('cover', file);

  const method = _cvEditId ? 'PUT' : 'POST';
  const url = _cvEditId ? `/api/admin/chitra-vichitra/${_cvEditId}` : '/api/admin/chitra-vichitra';
  const res = await fetch(url, { method, credentials:'include', headers:{'Authorization':'Bearer '+adminToken,'X-CSRF-Token':_csrfToken||''}, body:fd });
  if (!res.ok) { const e=await res.json(); alert(e.error||'Error'); return; }
  const saved = await res.json();
  if (!_cvEditId) { openCVModal(saved); } // reopen so gallery uploader unlocks immediately
  else { closeCVModal(); }
  loadAdminCV();
}

async function deleteCV(id, year) {
  if (!confirm(`Delete Chitra Vichitra ${year}? This will also remove all film associations.`)) return;
  await apiFetch(`/api/admin/chitra-vichitra/${id}`, 'DELETE');
  loadAdminCV();
}

// ══════════════════════════════════════════════════════════
// SHARED ADMIN GALLERY UPLOADER — used by both the Event modal
// and the CV edition modal. type is 'event' or 'chitra-vichitra'.
// ══════════════════════════════════════════════════════════
async function loadAdminGalleryThumbs(type, entityId, gridId) {
  const grid = document.getElementById(gridId);
  if (!grid) return;
  grid.innerHTML = `<div style="grid-column:1/-1;font-size:12px;color:var(--grey);padding:8px">Loading…<\/div>`;
  const images = await apiFetch(`/api/gallery/${type}/${entityId}`);
  if (images === null) {
    // apiFetch already surfaced the real error via the red admin error bar
    grid.innerHTML = `<div style="grid-column:1/-1;font-size:12px;color:#e5484d;padding:8px">Couldn't load gallery — see error banner above.<\/div>`;
    return;
  }
  console.log(`[gallery] ${type}/${entityId}:`, images.length, 'photo(s)');
  renderAdminGalleryThumbs(images, type, gridId);
}

function renderAdminGalleryThumbs(images, type, gridId) {
  const grid = document.getElementById(gridId);
  if (!grid) return;
  if (!images.length) { grid.innerHTML = ''; return; }
  grid.innerHTML = images.map(img => `
    <div class="ed-admin-thumb" data-img-id="${img.id}">
      <img src="${img.image_url}" alt="">
      <button class="ed-admin-thumb-del" title="Remove photo" onclick="deleteGalleryPhoto('${type}','${img.id}','${gridId}')">✕<\/button>
    <\/div>`).join('');
}

async function uploadGalleryPhotos(type, entityId, inputEl, gridId) {
  if (!entityId) { alert('Save it first, then you can add photos.'); inputEl.value=''; return; }
  const files = Array.from(inputEl.files || []);
  if (!files.length) return;
  const fd = new FormData();
  files.forEach(f => fd.append('images', f));
  const grid = document.getElementById(gridId);
  const prevHtml = grid.innerHTML;
  grid.innerHTML += `<div style="grid-column:1/-1;font-size:12px;color:var(--grey);padding:8px">Uploading ${files.length} photo(s)…<\/div>`;
  try {
    const res = await fetch(`/api/admin/gallery/${type}/${entityId}`, {
      method: 'POST', credentials: 'include',
      headers: { 'Authorization': 'Bearer '+adminToken, 'X-CSRF-Token': _csrfToken||'' },
      body: fd,
    });
    const ct = res.headers.get('content-type') || '';
    if (!res.ok) {
      let detail = '';
      if (ct.includes('application/json')) {
        const e = await res.json().catch(()=>({}));
        detail = e.error || '';
      } else {
        detail = (await res.text().catch(()=>'')).slice(0, 200);
      }
      console.error('[gallery upload]', res.status, detail);
      alert(`Upload failed (HTTP ${res.status})${detail ? ': '+detail : ''}\n\nOpen DevTools → Console for the full detail.`);
      grid.innerHTML = prevHtml;
      return;
    }
    if (!ct.includes('application/json')) {
      console.error('[gallery upload] non-JSON success response — server likely not redeployed with the gallery routes yet.');
      alert('Upload seemed to succeed but the server response looked wrong. The server may need to be redeployed with the latest server.js.');
      grid.innerHTML = prevHtml;
      return;
    }
    const inserted = await res.json().catch(()=>[]);
    inputEl.value = '';
    if (!Array.isArray(inserted) || inserted.length !== files.length) {
      console.warn('[gallery upload] expected', files.length, 'rows back, got', inserted);
      alert(`Uploaded, but the server only confirmed ${Array.isArray(inserted)?inserted.length:0} of ${files.length} photo(s) saved. Check the gallery below — if some are missing, try re-uploading just those.`);
    }
    loadAdminGalleryThumbs(type, entityId, gridId);
  } catch (err) {
    console.error('[gallery upload] network/fetch error:', err);
    alert('Upload failed — network error: ' + (err?.message || err));
    grid.innerHTML = prevHtml;
  }
}

async function deleteGalleryPhoto(type, imageId, gridId) {
  if (!confirm('Remove this photo?')) return;
  const thumb = document.querySelector(`#${gridId} [data-img-id="${imageId}"]`);
  if (thumb) thumb.style.opacity = '.4';
  await apiFetch(`/api/admin/gallery/${type}/${imageId}`, 'DELETE');
  if (thumb) thumb.remove();
}

async function openCVMoviesModal(cvId, year) {
  _cvMoviesEditId = cvId;
  _cvMoviesEditYear = year;
  document.getElementById('cv-movies-modal-year').textContent = year;
  document.getElementById('cv-movies-modal').style.display = 'flex';

  // Load all movies for dropdown
  _allMoviesForDropdown = await apiFetch('/api/movies') || [];
  const sel = document.getElementById('cv-movie-dropdown');
  sel.innerHTML = '<option value="">— Select a film —<\/option>' +
    _allMoviesForDropdown.map(m=>`<option value="${m.id}">${m.title}${m.release_year?' ('+m.release_year+')':''}<\/option>`).join('');

  await refreshCVMoviesList();
}

async function refreshCVMoviesList() {
  const container = document.getElementById('cv-current-movies-list');
  const data = await apiFetch(`/api/chitra-vichitra/${_cvMoviesEditId}/movies`);
  if (!data || !data.length) {
    container.innerHTML = `<div style="font-size:13px;color:var(--grey);padding:16px">No films added yet.<\/div>`;
    return;
  }
  container.innerHTML = data.map(m => `
    <div style="display:grid;grid-template-columns:44px 1fr auto;align-items:center;gap:12px;padding:10px 12px;background:var(--card);border:1px solid var(--border)">
      ${m.poster_image
        ? `<img src="${m.poster_image}" alt="${m.title}" style="width:44px;height:60px;object-fit:cover;border-radius:2px">`
        : `<div style="width:44px;height:60px;background:var(--border);border-radius:2px;display:flex;align-items:center;justify-content:center;><svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="2" width="20" height="20" rx="2.18"/><line x1="7" y1="2" x2="7" y2="22"/><line x1="17" y1="2" x2="17" y2="22"/><line x1="2" y1="12" x2="22" y2="12"/><line x1="2" y1="7" x2="7" y2="7"/><line x1="2" y1="17" x2="7" y2="17"/><line x1="17" y1="17" x2="22" y2="17"/><line x1="17" y1="7" x2="22" y2="7"/><\/svg><\/div>`}
      <div>
        <div style="font-size:13px;font-weight:600">${m.title}<\/div>
        <div style="font-size:11px;color:var(--grey)">${m.release_year||''}<\/div>
      <\/div>
      <button class="btn-sm danger" style="font-size:11px;padding:4px 10px" onclick="removeMovieFromCV('${m.cv_movie_id}')">Remove<\/button>
    <\/div>`).join('');
}

async function addMovieToCV() {
  const movieId = document.getElementById('cv-movie-dropdown').value;
  if (!movieId) { alert('Select a film first'); return; }
  const res = await apiFetch(`/api/admin/chitra-vichitra/${_cvMoviesEditId}/movies`, 'POST', { movie_id: movieId });
  if (res && res.error) { alert(res.error); return; }
  await refreshCVMoviesList();
  loadAdminCV();
}

async function removeMovieFromCV(cvMovieId) {
  await apiFetch(`/api/admin/chitra-vichitra/movies/${cvMovieId}`, 'DELETE');
  await refreshCVMoviesList();
  loadAdminCV();
}

function closeCVMoviesModal() { document.getElementById('cv-movies-modal').style.display = 'none'; }

// Hook cv cover preview
document.getElementById('cv-cover').addEventListener('change', function() {
  const f = this.files[0]; if (!f) return;
  const url = URL.createObjectURL(f);
  document.getElementById('cv-cover-preview').src = url;
  document.getElementById('cv-cover-preview-wrap').style.display = 'block';
});

// ══════════════════════════════════════════════════════════
// Keyboard shortcuts
// ══════════════════════════════════════════════════════════
document.addEventListener('keydown', e => {
  if ((e.metaKey || e.ctrlKey) && e.key === 'k') { e.preventDefault(); openSearch(); }
  // Press / to open search (skip if typing in an input)
  if (e.key === '/' && !['INPUT','TEXTAREA'].includes(document.activeElement.tagName)) {
    e.preventDefault();
    openSearch();
  }
  if (e.key === 'Escape') closeSearch();
});
document.getElementById('search-overlay').addEventListener('click', e => {
  if (e.target === document.getElementById('search-overlay')) closeSearch();
});
// Show ⌘K hint on desktop
if (!navigator.maxTouchPoints) document.getElementById('search-kbd').style.display = 'inline';


// ══════════════════════════════════════════════════════════
// TRAFFIC TRACKING — called from _doNavigate on every real page render
// ══════════════════════════════════════════════════════════
function trackPageView(page) {
  fetch('/api/track', {
    method: 'POST',
    headers: {'Content-Type':'application/json'},
    body: JSON.stringify({ page, hour: new Date().getHours() })
  }).catch(()=>{});
}


// ══════════════════════════════════════════════════════════
// ANALYTICS — TRAFFIC
// ══════════════════════════════════════════════════════════
let currentAnalyticsRange = '7d';

function switchAnalyticsTab(type, range, el) {
  document.querySelectorAll('.analytics-tab').forEach(t=>t.classList.remove('active'));
  el.classList.add('active');
  currentAnalyticsRange = range;
  loadTrafficAnalytics(range);
}

async function loadTrafficAnalytics(range='7d') {
  const data = await apiFetch('/api/admin/analytics/traffic?range='+range);
  if (!data) return;

  document.getElementById('stat-traffic-total-views').textContent = fmtNum(data.total);
  document.getElementById('stat-today-views').textContent = fmtNum(data.today);
  document.getElementById('stat-peak-day').textContent = data.peak_day || '—';

  const topPage = data.by_page?.[0];
  document.getElementById('stat-top-page').textContent = topPage ? '/'+topPage.page : '—';
  document.getElementById('stat-top-page-views').textContent = topPage ? fmtNum(topPage.views)+' views' : '';

  // Line chart
  renderLineChart('traffic-line-chart', 'traffic-line-labels', data.by_date || []);

  // Page leaderboard
  const maxViews = Math.max(...(data.by_page||[]).map(p=>p.views), 1);
  document.getElementById('page-leaderboard').innerHTML = (data.by_page||[]).slice(0,8).map((p,i)=>`
    <div class="leaderboard-row">
      <span class="leaderboard-rank">${i+1}<\/span>
      <span style="font-size:13px;flex:1">/${p.page||'home'}<\/span>
      <div class="leaderboard-bar-wrap"><div class="leaderboard-bar-fill" style="width:${p.views/maxViews*100}%"><\/div><\/div>
      <span class="leaderboard-score">${fmtNum(p.views)}<\/span>
    <\/div>`).join('');

  // Hours bar chart
  const hoursEl = document.getElementById('hours-bar-chart');
  const maxHour = Math.max(...(data.by_hour||Array(24).fill(0)), 1);
  hoursEl.innerHTML = (data.by_hour||Array(24).fill(0)).map((v,h)=>`
    <div class="bar-chart-col" style="flex:1">
      <div class="bar-chart-bar" style="height:${Math.max(v/maxHour*90,2)}px;opacity:${h===new Date().getHours()?1:.5}"><\/div>
    <\/div>`).join('');
}

function renderLineChart(svgId, labelsId, byDate) {
  const svg = document.getElementById(svgId);
  const labelsEl = document.getElementById(labelsId);
  if (!byDate.length) { svg.innerHTML = ''; return; }
  const W=600, H=160, pad=10;
  const vals = byDate.map(d=>d.views);
  const maxV = Math.max(...vals, 1);
  const pts = byDate.map((d,i)=>{
    const x = pad + (i/(byDate.length-1||1))*(W-pad*2);
    const y = H - pad - (d.views/maxV)*(H-pad*2);
    return `${x},${y}`;
  });
  svg.innerHTML = `
    <style>
      .chart-line { stroke: var(--white); }
      .chart-dot  { fill:   var(--white); }
      .chart-grad-stop { stop-color: var(--white); }
    <\/style>
    <polyline class="chart-line" points="${pts.join(' ')}" fill="none" stroke-width="1.5" stroke-linejoin="round"/>
    ${byDate.map((d,i)=>{
      const x=pad+(i/(byDate.length-1||1))*(W-pad*2);
      const y=H-pad-(d.views/maxV)*(H-pad*2);
      return `<circle class="chart-dot" cx="${x}" cy="${y}" r="3"/>`;
    }).join('')}
    <defs><linearGradient id="fadeG" x1="0" y1="0" x2="0" y2="1"><stop class="chart-grad-stop" offset="0%" stop-opacity=".15"/><stop class="chart-grad-stop" offset="100%" stop-opacity="0"/><\/linearGradient><\/defs>
    <polygon points="${pts.join(' ')} ${W-pad},${H} ${pad},${H}" fill="url(#fadeG)"/>`;
  // Labels — show first, middle, last
  const show = [0, Math.floor(byDate.length/2), byDate.length-1].filter((v,i,a)=>a.indexOf(v)===i);
  labelsEl.innerHTML = byDate.map((d,i)=> show.includes(i)
    ? `<span style="font-size:10px;color:var(--grey)">${new Date(d.date).toLocaleDateString('en-IN',{day:'numeric',month:'short'})}<\/span>`
    : `<span><\/span>`).join('');
}

function fmtNum(n) { return n >= 1000 ? (n/1000).toFixed(1)+'k' : (n||0).toString(); }


// ══════════════════════════════════════════════════════════
// ANALYTICS — REVIEWS
// ══════════════════════════════════════════════════════════
async function loadReviewAnalytics() {
  const data = await apiFetch('/api/admin/analytics/reviews');
  if (!data) return;

  document.getElementById('ra-total').textContent = data.total || '0';
  document.getElementById('ra-avg').textContent = data.overall_avg ? data.overall_avg.toFixed(1) : '—';
  document.getElementById('ra-top-film').textContent = data.top_rated?.title || '—';
  document.getElementById('ra-most-reviewed').textContent = data.most_reviewed?.title || '—';

  // Film scores bar chart
  const films = data.by_film || [];
  const maxScore = 5;
  const chartEl = document.getElementById('film-scores-chart');
  const labelsEl = document.getElementById('film-scores-labels');
  chartEl.style.height = '120px';
  chartEl.innerHTML = films.map(f=>`
    <div class="bar-chart-col">
      <div class="bar-chart-val">${f.avg.toFixed(1)}<\/div>
      <div class="bar-chart-bar" style="height:${f.avg/maxScore*100}px"><\/div>
    <\/div>`).join('');
  labelsEl.innerHTML = films.map(f=>`<span style="flex:1;font-size:9px;color:var(--grey);text-align:center;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${f.title}<\/span>`).join('');

  // Category breakdown
  const cats = ['direction','sound','cinematography','script'];
  const catLabels = { direction:'Direction', sound:'Sound', cinematography:'Cinemato.', script:'Script' };
  document.getElementById('category-breakdown').innerHTML = cats.map(c=>`
    <div class="leaderboard-row">
      <span style="font-size:12px;flex:1;color:var(--grey);text-transform:uppercase;letter-spacing:.08em;font-size:10px">${catLabels[c]}<\/span>
      <div class="leaderboard-bar-wrap"><div class="leaderboard-bar-fill" style="width:${(data.cat_avgs?.[c]||0)/5*100}%"><\/div><\/div>
      <span class="leaderboard-score">${data.cat_avgs?.[c]?.toFixed(1)||'—'}<\/span>
    <\/div>`).join('');

  // Film leaderboard
  const maxR = Math.max(...films.map(f=>f.count),1);
  document.getElementById('film-leaderboard').innerHTML = films.map((f,i)=>`
    <div class="leaderboard-row">
      <span class="leaderboard-rank">${i+1}<\/span>
      <span style="font-size:13px;flex:1">${f.title}<\/span>
      <span style="font-size:11px;color:var(--grey);margin-right:8px">${f.count} review${f.count!==1?'s':''}<\/span>
      <div class="leaderboard-bar-wrap"><div class="leaderboard-bar-fill" style="width:${f.avg/5*100}%"><\/div><\/div>
      <span class="leaderboard-score">${f.avg.toFixed(1)}<\/span>
    <\/div>`).join('');
}

// ══════════════════════════════════════════════════════════
// ENGAGEMENT & NETWORK ANALYTICS / TRUST & SAFETY
// ══════════════════════════════════════════════════════════

function tsEsc(s) { return String(s ?? '').replace(/</g,'&lt;').replace(/>/g,'&gt;'); }
function tsSeverityColor(sev) {
  return { LOW:'#3fb950', MEDIUM:'#d2a22a', HIGH:'#f59e0b', CRITICAL:'#f85149' }[sev] || 'var(--grey)';
}
function tsStatusColor(st) {
  return { OPEN:'#f85149', INVESTIGATING:'#d2a22a', CONFIRMED:'#f59e0b', DISMISSED:'var(--grey)',
            RESOLVED:'#3fb950', ESCALATED:'#f85149', CLOSED:'var(--grey)' }[st] || 'var(--grey)';
}

async function loadTrustSafetyOverview() {
  const d = await apiFetch('/api/admin/analytics/overview');
  if (!d) return;
  const set = (id, v) => { const el = document.getElementById(id); if (el) el.textContent = v ?? '—'; };
  set('ts-kpi-active-members', d.activeMembers?.toLocaleString());
  set('ts-kpi-posts-today', d.postsToday?.toLocaleString());
  set('ts-kpi-open-detections', d.openDetections?.toLocaleString());
  set('ts-kpi-open-investigations', d.openInvestigations?.toLocaleString());
}

async function loadTrustSafetyViral() {
  const tbody = document.getElementById('ts-viral-tbody');
  if (!tbody) return;
  tbody.innerHTML = '<tr><td colspan="7" style="text-align:center;color:var(--grey);padding:40px">Loading…</td></tr>';
  const d = await apiFetch('/api/admin/analytics/viral-content?sort=viral_score');
  if (!d) { tbody.innerHTML = '<tr><td colspan="7" style="text-align:center;padding:40px;color:#e74c3c">Failed to load.</td></tr>'; return; }
  if (!d.items || !d.items.length) { tbody.innerHTML = '<tr><td colspan="7" style="text-align:center;color:var(--grey);padding:40px">No trending posts in the current window.</td></tr>'; return; }
  tbody.innerHTML = d.items.map(p => `<tr>
    <td style="max-width:220px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${tsEsc(p.title)}">${tsEsc(p.title || p.caption_preview || '—')}</td>
    <td>${p.author ? `<span style="display:flex;align-items:center;gap:6px">${p.author.photo?`<img src="${p.author.photo}" style="width:20px;height:20px;border-radius:50%;object-fit:cover">`:''}${tsEsc(p.author.name)}</span>` : '—'}</td>
    <td style="font-variant-numeric:tabular-nums">${(p.reactions_24h||0)+(p.comments_24h||0)}</td>
    <td style="font-variant-numeric:tabular-nums">${(p.velocity||0).toFixed(1)}</td>
    <td style="color:${(p.velocity_change_pct||0) >= 0 ? '#3fb950' : '#f85149'}">${(p.velocity_change_pct||0) >= 0 ? '+' : ''}${p.velocity_change_pct||0}%</td>
    <td><span class="tag" style="background:rgba(88,166,255,.12);color:#58a6ff">${(p.viral_score||0).toFixed(0)}</span></td>
    <td>${p.anomaly_score > 0 ? `<span class="tag" style="background:rgba(248,81,73,.12);color:#f85149">${p.anomaly_score.toFixed(0)}</span>` : '<span style="color:var(--grey)">—</span>'}</td>
  </tr>`).join('');
}

async function loadTrustSafetyCreators(by) {
  const tbody = document.getElementById('ts-creators-tbody');
  if (!tbody) return;
  tbody.innerHTML = '<tr><td colspan="4" style="text-align:center;color:var(--grey);padding:40px">Loading…</td></tr>';
  const d = await apiFetch(`/api/admin/analytics/top-creators?by=${by || 'followers'}`);
  if (!d) { tbody.innerHTML = '<tr><td colspan="4" style="text-align:center;padding:40px;color:#e74c3c">Failed to load.</td></tr>'; return; }
  const items = d.items || [];
  if (!items.length) { tbody.innerHTML = '<tr><td colspan="4" style="text-align:center;color:var(--grey);padding:40px">No data yet.</td></tr>'; return; }
  tbody.innerHTML = items.map((row, i) => {
    const m = row.member || row; // 'growth' shape wraps {member, growth}; 'followers' shape is the member row itself
    return `<tr>
      <td style="color:var(--grey)">${i+1}</td>
      <td><span style="display:flex;align-items:center;gap:8px">${m.photo?`<img src="${m.photo}" style="width:24px;height:24px;border-radius:50%;object-fit:cover">`:''}${tsEsc(m.name)}</span></td>
      <td style="font-variant-numeric:tabular-nums">${(m.followers_count ?? 0).toLocaleString()}${row.growth !== undefined ? ` <span style="color:#3fb950;font-size:11px">(+${row.growth}/7d)</span>` : ''}</td>
      <td style="font-variant-numeric:tabular-nums">${(m.following_count ?? 0).toLocaleString()}</td>
    </tr>`;
  }).join('');
}

async function loadTrustSafetyDetections() {
  const tbody = document.getElementById('ts-detections-tbody');
  if (!tbody) return;
  tbody.innerHTML = '<tr><td colspan="8" style="text-align:center;color:var(--grey);padding:40px">Loading…</td></tr>';
  const status = document.getElementById('ts-det-status')?.value || '';
  const qs = status ? `?status=${encodeURIComponent(status)}` : '';
  const d = await apiFetch(`/api/admin/trust-safety/detections${qs}`);
  if (!d) { tbody.innerHTML = '<tr><td colspan="8" style="text-align:center;padding:40px;color:#e74c3c">Failed to load — check permissions.</td></tr>'; return; }
  if (!d.items || !d.items.length) { tbody.innerHTML = '<tr><td colspan="8" style="text-align:center;color:var(--grey);padding:40px">No detections.</td></tr>'; return; }
  tbody.innerHTML = d.items.map(row => `<tr data-id="${row.id}">
    <td>${row.members ? tsEsc(row.members.name) : row.member_id}</td>
    <td>${tsEsc(row.rule_id)}</td>
    <td><span class="tag" style="background:${tsSeverityColor(row.severity)}22;color:${tsSeverityColor(row.severity)}">${row.severity}</span></td>
    <td style="font-variant-numeric:tabular-nums">${row.risk_score}</td>
    <td style="max-width:260px;white-space:normal;font-size:12px;color:var(--grey)">${tsEsc(row.reason)}</td>
    <td style="color:var(--grey);font-size:12px">${row.detected_at ? new Date(row.detected_at).toLocaleString() : ''}</td>
    <td><span class="tag" style="background:${tsStatusColor(row.status)}22;color:${tsStatusColor(row.status)}">${row.status}</span></td>
    <td><div class="action-btns">
      <button class="btn-sm" onclick="tsResolveDetection('${row.id}','INVESTIGATING')" title="Mark investigating">Investigate</button>
      <button class="btn-sm" onclick="tsResolveDetection('${row.id}','DISMISSED')" title="Dismiss">Dismiss</button>
    </div></td>
  </tr>`).join('');
}

async function tsResolveDetection(id, status) {
  const resolution = status === 'DISMISSED' ? prompt('Optional note for dismissing this detection:') : null;
  const d = await apiFetch(`/api/admin/trust-safety/detections/${id}`, 'PATCH', { status, resolution });
  if (d) loadTrustSafetyDetections();
}

async function loadTrustSafetyInvestigations() {
  const card = document.getElementById('ts-investigations-card');
  const tbody = document.getElementById('ts-investigations-tbody');
  if (!tbody) return;
  tbody.innerHTML = '<tr><td colspan="6" style="text-align:center;color:var(--grey);padding:40px">Loading…</td></tr>';
  const d = await apiFetch('/api/admin/investigations');
  // Master-only endpoint — a non-master admin will get a clean 403 here and
  // we just hide the whole card rather than showing an error.
  if (!d) { if (card) card.style.display = 'none'; return; }
  if (card) card.style.display = '';
  if (!d.items || !d.items.length) { tbody.innerHTML = '<tr><td colspan="6" style="text-align:center;color:var(--grey);padding:40px">No open cases.</td></tr>'; return; }
  tbody.innerHTML = d.items.map(row => `<tr data-id="${row.id}">
    <td style="font-family:monospace;font-size:11px;color:var(--grey)">${row.id.slice(0,8)}</td>
    <td><span class="tag" style="background:${tsStatusColor(row.status)}22;color:${tsStatusColor(row.status)}">${row.status}</span></td>
    <td>${row.priority}</td>
    <td>${tsEsc(row.assigned_to || '—')}</td>
    <td style="color:var(--grey);font-size:12px">${row.created_at ? new Date(row.created_at).toLocaleDateString() : ''}</td>
    <td><button class="btn-sm" onclick="tsOpenInvestigation('${row.id}')">Open case</button></td>
  </tr>`).join('');
}

// Opening a case always goes through /access with a required reason — this is
// the ONLY path in the whole admin UI that can surface a DM's decrypted
// content, and every call is written to investigation_access_log server-side
// before the response returns.
async function tsOpenInvestigation(caseId) {
  const reason = prompt('Access reason (required, logged against this case):');
  if (!reason || reason.trim().length < 5) { alert('A specific reason (5+ characters) is required to view case content.'); return; }
  const d = await apiFetch(`/api/admin/investigations/${caseId}/access`, 'POST', { reason: reason.trim() });
  if (!d) return;
  const notes = (d.notes || []).map(n => `${tsEsc(n.author)} (${new Date(n.at).toLocaleString()}): ${tsEsc(n.text)}`).join('\n') || '(no notes yet)';
  alert(
    `Case ${d.case_id}\nStatus: ${d.status} · Priority: ${d.priority}\n\n` +
    `Report reason: ${tsEsc(d.report_context?.reason || '—')}\n` +
    `Reported message content:\n${tsEsc(d.message_content || '(no decrypted snapshot available — the reporter did not submit a plaintext copy)')}\n\n` +
    `Notes:\n${notes}`
  );
  const note = prompt('Add an investigator note (optional, leave blank to skip):');
  if (note && note.trim()) await apiFetch(`/api/admin/investigations/${caseId}/notes`, 'POST', { text: note.trim() });
}

// ══════════════════════════════════════════════════════════
// ANALYTICS — REGISTRATIONS
// ══════════════════════════════════════════════════════════
async function loadRegAnalytics() {
  const tbody = document.getElementById('reg-analytics-tbody');
  tbody.innerHTML = '<tr><td colspan="5" style="text-align:center;color:var(--grey);padding:40px">Loading…</td></tr>';

  // Fetch all events
  const events = await apiFetch('/api/events');
  if (!events || !events.length) {
    tbody.innerHTML = '<tr><td colspan="5" style="text-align:center;color:var(--grey);padding:40px">No events found.</td></tr>';
    return;
  }

  // Fetch registration counts for each event in parallel
  const results = await Promise.all(events.map(async ev => {
    const responses = await apiFetch('/api/admin/events/' + ev.id + '/form/responses').catch(() => null);
    const count = Array.isArray(responses) ? responses.length : 0;
    // Check if form exists
    const form = await apiFetch('/api/events/' + ev.id + '/form').catch(() => null);
    return { ...ev, count, hasForm: !!form, formOpen: form?.is_open };
  }));

  // Only show events that have forms
  const withForms = results.filter(r => r.hasForm);
  if (!withForms.length) {
    tbody.innerHTML = '<tr><td colspan="5" style="text-align:center;color:var(--grey);padding:40px">No registration forms found.</td></tr>';
    document.getElementById('reg-total').textContent = '0';
    document.getElementById('reg-events-count').textContent = '0';
    document.getElementById('reg-top-event-count').textContent = '—';
    document.getElementById('reg-avg').textContent = '—';
    document.getElementById('reg-bar-chart').innerHTML = '';
    return;
  }

  // Sort by count desc for chart
  const sorted = [...withForms].sort((a,b) => b.count - a.count);
  const totalRegs = withForms.reduce((s,r) => s + r.count, 0);
  const topEvent = sorted[0];

  document.getElementById('reg-total').textContent = totalRegs;
  document.getElementById('reg-events-count').textContent = withForms.length;
  document.getElementById('reg-top-event-count').textContent = topEvent?.count ?? '—';
  document.getElementById('reg-top-event-name').textContent = topEvent?.title ?? '';
  document.getElementById('reg-avg').textContent = withForms.length ? Math.round(totalRegs / withForms.length) : '—';

  // Bar chart
  const maxCount = Math.max(...sorted.map(r => r.count), 1);
  const chartEl = document.getElementById('reg-bar-chart');
  const labelsEl = document.getElementById('reg-bar-labels');
  const barH = 180;
  chartEl.innerHTML = sorted.map(r => {
    const pct = r.count / maxCount;
    const h = Math.max(Math.round(pct * (barH - 30)), 4);
    return `<div style="flex:1;min-width:32px;max-width:80px;display:flex;flex-direction:column;align-items:center;gap:4px">
      <span style="font-size:11px;font-weight:700;color:var(--white)">${r.count}</span>
      <div style="width:100%;height:${h}px;background:var(--white);border-radius:3px 3px 0 0;opacity:${0.4 + pct * 0.6};transition:height .6s"></div>
    </div>`;
  }).join('');
  labelsEl.innerHTML = sorted.map(r =>
    `<span style="flex:1;min-width:32px;max-width:80px;font-size:9px;color:var(--grey);text-align:center;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${r.title}">${r.title}</span>`
  ).join('');

  // Table
  tbody.innerHTML = withForms.map((r, i) => `<tr>
    <td style="color:var(--grey)">${i + 1}</td>
    <td style="font-weight:500">${r.title}</td>
    <td style="color:var(--grey)">${r.event_date || '—'}</td>
    <td><span class="tag ${r.formOpen ? 'upcoming' : ''}">${r.formOpen ? 'Open' : 'Closed'}</span></td>
    <td style="font-weight:700;font-size:16px">${r.count}</td>
  </tr>`).join('');
}

// ══════════════════════════════════════════════════════════
// ANALYTICS — PAYMENTS / DONATIONS
// ══════════════════════════════════════════════════════════
async function loadPaymentAnalytics() {
  // Reset to loading state
  ['pa-total-collected','pa-total-donors','pa-avg-donation','pa-top-donor'].forEach(id => {
    const el = document.getElementById(id); if (el) el.textContent = '…';
  });
  const tbodyEl = document.getElementById('pa-top-donors-tbody');
  if (tbodyEl) tbodyEl.innerHTML = '<tr><td colspan="8" style="text-align:center;color:var(--grey);padding:40px">Loading…</td></tr>';

  const data = await apiFetch('/api/admin/donation/analytics');
  if (!data) {
    if (tbodyEl) tbodyEl.innerHTML = '<tr><td colspan="8" style="text-align:center;color:var(--grey);padding:40px">Could not load analytics.</td></tr>';
    return;
  }

  const { totals, bySemester, dailyTrend, buckets, topDonors } = data;

  // ── KPI Cards ──────────────────────────────────────────────────────────────
  const fmt = paise => '₹' + Math.round(paise / 100).toLocaleString('en-IN');
  document.getElementById('pa-total-collected').textContent = fmt(totals.totalCollected || 0);
  document.getElementById('pa-total-donors').textContent   = totals.totalDonors || 0;
  document.getElementById('pa-avg-donation').textContent   = fmt(totals.avgDonation || 0);
  document.getElementById('pa-top-donor').textContent      = totals.maxDonor?.name || '—';
  const subEl = document.getElementById('pa-top-donor-sub');
  if (subEl) subEl.textContent = totals.maxDonor ? fmt(totals.maxDonor.amount_paise) : '';

  // ── Daily Trend Line Chart ─────────────────────────────────────────────────
  const chartSvg  = document.getElementById('pa-daily-chart');
  const labelsDiv = document.getElementById('pa-daily-labels');
  if (chartSvg && dailyTrend && dailyTrend.length) {
    const W = 600, H = 160, pad = 20;
    const maxAmt = Math.max(...dailyTrend.map(d => d.total_paise), 1);
    const xs = dailyTrend.map((d, i) => pad + i * (W - 2 * pad) / Math.max(dailyTrend.length - 1, 1));
    const ys = dailyTrend.map(d => H - pad - (d.total_paise / maxAmt) * (H - 2 * pad));
    const pts = xs.map((x, i) => `${x},${ys[i]}`);
    const pathD = pts.reduce((acc, p, i) => acc + (i === 0 ? `M${p}` : ` L${p}`), '');
    chartSvg.innerHTML = `<defs>
      <linearGradient id="paFade" x1="0" y1="0" x2="0" y2="1">
        <stop offset="0%" stop-color="var(--white)" stop-opacity="0.25"/>
        <stop offset="100%" stop-color="var(--white)" stop-opacity="0"/>
      </linearGradient></defs>
      <path d="${pathD}" fill="none" stroke="var(--white)" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
      <polygon points="${pts.join(' ')} ${W-pad},${H} ${pad},${H}" fill="url(#paFade)"/>`;
    const show = [0, Math.floor(dailyTrend.length / 2), dailyTrend.length - 1].filter((v, i, a) => a.indexOf(v) === i);
    labelsDiv.innerHTML = dailyTrend.map((d, i) => show.includes(i)
      ? `<span style="font-size:10px;color:var(--grey)">${new Date(d.date).toLocaleDateString('en-IN',{day:'numeric',month:'short'})}<\/span>`
      : `<span><\/span>`).join('');
  } else if (chartSvg) {
    chartSvg.innerHTML = `<text x="300" y="90" text-anchor="middle" fill="var(--grey)" font-size="13">No data in last 60 days</text>`;
    if (labelsDiv) labelsDiv.innerHTML = '';
  }

  // ── Revenue by Semester Bar Chart ─────────────────────────────────────────
  const semChartEl  = document.getElementById('pa-semester-chart');
  const semLabelsEl = document.getElementById('pa-semester-labels');
  if (semChartEl && bySemester && bySemester.length) {
    const maxSem = Math.max(...bySemester.map(s => s.total_paise), 1);
    semChartEl.innerHTML = bySemester.map(s => {
      const pct = s.total_paise / maxSem;
      const h   = Math.max(Math.round(pct * 90), 4);
      return `<div style="flex:1;min-width:40px;display:flex;flex-direction:column;align-items:center;gap:4px">
        <span style="font-size:10px;font-weight:700;color:var(--white)">${fmt(s.total_paise)}<\/span>
        <div style="width:100%;height:${h}px;background:var(--white);border-radius:3px 3px 0 0;opacity:${0.35 + pct * 0.65}"><\/div>
      <\/div>`;
    }).join('');
    semLabelsEl.innerHTML = bySemester.map(s =>
      `<span style="flex:1;min-width:40px;font-size:9px;color:var(--grey);text-align:center;white-space:nowrap;overflow:hidden;text-overflow:ellipsis" title="${s.label}">${s.label} (${s.count})<\/span>`
    ).join('');
  }

  // ── Donation Size Breakdown ────────────────────────────────────────────────
  const bucketEl = document.getElementById('pa-bucket-breakdown');
  if (bucketEl && buckets) {
    const total = Object.values(buckets).reduce((a, b) => a + b, 0) || 1;
    bucketEl.innerHTML = Object.entries(buckets).map(([label, count]) => {
      const pct = count / total;
      return `<div class="leaderboard-row">
        <span style="font-size:12px;flex:1;color:var(--grey)">${label}<\/span>
        <div class="leaderboard-bar-wrap"><div class="leaderboard-bar-fill" style="width:${Math.round(pct*100)}%"><\/div><\/div>
        <span class="leaderboard-score">${count}<\/span>
      <\/div>`;
    }).join('');
  }

  // ── Top Donors Table ───────────────────────────────────────────────────────
  if (tbodyEl) {
    if (!topDonors || !topDonors.length) {
      tbodyEl.innerHTML = '<tr><td colspan="9" style="text-align:center;color:var(--grey);padding:40px">No donation data yet.</td></tr>';
    } else {
      tbodyEl.innerHTML = topDonors.map((d, i) => {
        const safeName   = escHtml(d.name   || '—');
        const safeEmail  = escHtml(d.email  || '—');
        const safeRoll   = escHtml(d.roll_no|| '—');
        const safeSem    = escHtml(d.semester|| '—');
        const safeDate   = escHtml(d.date   || '—');
        const safePid    = escHtml(d.payment_id || '—');
        const safeId     = escHtml(String(d.id || ''));
        const nameForBtn = escHtml((d.name || 'this donor').replace(/'/g, ''));
        return `<tr data-donor-id="${safeId}">
          <td style="color:var(--grey);font-weight:600">${i + 1}<\/td>
          <td style="font-weight:500">${safeName}<\/td>
          <td style="color:var(--grey);font-size:12px">${safeEmail}<\/td>
          <td style="color:var(--grey);font-size:12px">${safeRoll}<\/td>
          <td style="font-weight:700;font-size:15px;color:var(--accent)">${fmt(d.amount_paise)}<\/td>
          <td style="font-size:12px;color:var(--grey)">${safeSem}<\/td>
          <td style="font-size:12px;color:var(--grey)">${safeDate}<\/td>
          <td style="font-size:11px;color:var(--grey);font-family:monospace">${safePid}<\/td>
          <td><div class="action-btns">${safeId ? `
            <button class="admin-action-btn" title="Download receipt as PDF" onclick="adminDownloadReceipt(${JSON.stringify({id:d.id,name:d.name,email:d.email,amount_paise:d.amount_paise,payment_id:d.payment_id,order_id:d.order_id||'',date:d.date,is_anonymous:d.is_anonymous}).replace(/"/g,'&quot;')})">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 01-2 2H5a2 2 0 01-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/><\/svg>
              Receipt<\/button>
            <button class="admin-action-btn admin-action-btn--danger" title="Delete this record" onclick="adminDeleteDonor('${safeId}','${nameForBtn}',this)">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14H6L5 6"/><path d="M10 11v6"/><path d="M14 11v6"/><path d="M9 6V4h6v2"/><\/svg>
            Delete<\/button>` : '<span style="color:var(--grey);font-size:11px">—<\/span>'}<\/div><\/td>
        <\/tr>`;
      }).join('');
    }
  }
}

// ── Admin: Delete a donor/payment record ──────────────────────────────────────
async function adminDeleteDonor(donorId, donorName, btn) {
  if (!donorId) return;
  const displayName = donorName || 'this donor';
  if (!confirm(`Delete payment record for "${displayName}"?\n\nThis permanently removes them from the donors list and cannot be undone.`)) return;

  if (btn) { btn.disabled = true; btn.textContent = 'Deleting…'; }

  try {
    const res = await apiFetch(`/api/admin/donation/donors/${encodeURIComponent(donorId)}`, 'DELETE');
    if (res && res.success) {
      // Remove the row from the table
      const row = document.querySelector(`tr[data-donor-id="${donorId}"]`);
      if (row) row.remove();
      // Reload analytics to refresh counts
      loadPaymentAnalytics();
    } else {
      alert(res?.error || 'Failed to delete. Please try again.');
      if (btn) { btn.disabled = false; btn.textContent = 'Delete'; }
    }
  } catch (e) {
    alert('Network error. Please try again.');
    if (btn) { btn.disabled = false; btn.textContent = 'Delete'; }
  }
}

// ── Admin: Download receipt as printable HTML (opens in new tab → Save as PDF) ─
function adminDownloadReceipt(donor) {
  if (!donor) return;

  const amountRs    = Math.round((donor.amount_paise || 0) / 100);
  const displayName = donor.is_anonymous ? 'Anonymous' : (donor.name || '—');
  const displayEmail = donor.email || '—';
  const paymentId   = donor.payment_id || '—';
  const orderId     = donor.order_id   || '—';
  const year        = donor.date ? new Date(donor.date).getFullYear() : new Date().getFullYear();
  const rand        = String(Math.floor(Math.random() * 90000) + 10000);
  const invoiceNo   = `KFS-${year}-${rand}`;

  // Format date nicely
  let dtStr = '—';
  if (donor.date) {
    try {
      dtStr = new Date(donor.date).toLocaleDateString('en-IN', {
        day: '2-digit', month: 'short', year: 'numeric', timeZone: 'Asia/Kolkata'
      }) + ' IST';
    } catch(e) { dtStr = donor.date; }
  }

  const html = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>KFS Receipt — ${invoiceNo}</title>
<style>
  *{margin:0;padding:0;box-sizing:border-box}
  @page{size:A4;margin:20mm}
  body{background:#0d0d0d;font-family:'Helvetica Neue',Helvetica,Arial,sans-serif;color:#e8e8e8;padding:40px 20px;min-height:100vh}
  .wrap{max-width:640px;margin:0 auto;background:#111;border:1px solid #222;border-radius:8px;overflow:hidden}
  .header{background:#111;border-bottom:1px solid #1f1f1f;padding:28px 36px;display:flex;align-items:center;gap:16px}
  .logo-text{font-size:22px;font-weight:800;color:#fff;letter-spacing:-.02em}
  .header-title{font-size:16px;font-weight:300;letter-spacing:1.5px;color:#aaa}
  .meta-bar{display:flex;justify-content:space-between;padding:16px 36px;border-bottom:1px solid #1a1a1a}
  .meta-item{font-size:10px;letter-spacing:.8px;color:#666;text-transform:uppercase}
  .meta-val{font-size:13px;font-weight:600;color:#e8e8e8;margin-top:3px}
  .badge{display:inline-block;padding:3px 10px;border-radius:3px;font-size:11px;letter-spacing:1px;background:#1a2a3a;color:#4ea8de;border:1px solid #2a5a8a}
  .info-card{margin:24px 36px;background:#161616;border:1px solid #1f1f1f;border-radius:6px;padding:20px 24px}
  .info-row{display:flex;gap:32px;flex-wrap:wrap}
  .field-label{font-size:9px;letter-spacing:1.2px;color:#555;text-transform:uppercase;margin-bottom:4px}
  .field-val{font-size:14px;font-weight:600;color:#e8e8e8}
  .section-title{font-size:9px;letter-spacing:2px;color:#444;text-transform:uppercase;padding:0 36px;margin:24px 0 12px}
  .details-table{margin:0 36px;border:1px solid #1a1a1a;border-radius:6px;overflow:hidden}
  .dt-row{display:flex;justify-content:space-between;align-items:center;padding:12px 18px;border-bottom:1px solid #161616}
  .dt-row:last-child{border-bottom:none}
  .dt-label{font-size:12px;color:#666}
  .dt-val{font-size:12px;font-weight:500;color:#e0e0e0;text-align:right;font-family:monospace}
  .dt-val.status{color:#4ade80;font-weight:700;font-family:inherit;font-size:13px}
  .amount-bar{margin:24px 36px;background:#1a1a1a;border:1px solid #252525;border-radius:6px;padding:18px 24px;display:flex;justify-content:space-between;align-items:center}
  .amount-label{font-size:13px;font-weight:600;letter-spacing:1px;color:#e8e8e8;text-transform:uppercase}
  .amount-value{font-size:28px;font-weight:700;color:#fff}
  .footer{padding:18px 36px;border-top:1px solid #191919;text-align:center}
  .footer-note{font-size:10px;color:#3a3a3a}
  .footer-links{font-size:11px;color:#444;margin-top:4px}
  .print-btn{position:fixed;bottom:24px;right:24px;background:#fff;color:#000;border:none;padding:10px 20px;border-radius:6px;font-size:13px;font-weight:600;cursor:pointer;box-shadow:0 4px 20px rgba(0,0,0,.4);z-index:999}
  .print-btn:hover{background:#eee}
  @media print{.print-btn{display:none}body{background:#0d0d0d!important;-webkit-print-color-adjust:exact;print-color-adjust:exact}}
</style>
</head>
<body>
<button class="print-btn" onclick="window.print()">⬇ Save as PDF</button>
<div class="wrap">
  <div class="header">
    <div style="width:44px;height:44px;border-radius:50%;overflow:hidden;flex-shrink:0">
      <img src="https://kiitfilmsociety.in/images/kfs-logo.png" alt="KFS" width="44" height="44" style="display:block;width:44px;height:44px;object-fit:cover" onerror="this.style.display='none';this.nextElementSibling.style.display='flex'" />
      <div style="display:none;width:44px;height:44px;border-radius:50%;background:#fff;align-items:center;justify-content:center"><span style="font-size:13px;font-weight:800;color:#000;letter-spacing:-.02em">KFS</span></div>
    </div>
    <div>
      <div class="logo-text">KIIT Film Society</div>
      <div class="header-title">PAYMENT RECEIPT</div>
    </div>
  </div>

  <div class="meta-bar">
    <div class="meta-item">Invoice No.<div class="meta-val">${invoiceNo}</div></div>
    <div class="meta-item" style="text-align:right">Type<div class="meta-val"><span class="badge">DONATION</span></div></div>
  </div>

  <div class="info-card">
    <div class="info-row">
      <div style="min-width:140px">
        <div class="field-label">Name</div>
        <div class="field-val">${displayName}</div>
      </div>
      <div style="min-width:140px">
        <div class="field-label">Email</div>
        <div class="field-val" style="font-size:13px">${displayEmail}</div>
      </div>
    </div>
    <div style="margin-top:16px">
      <div class="field-label">Cause</div>
      <div class="field-val">KIIT Film Society</div>
    </div>
  </div>

  <div class="section-title">Payment Details</div>
  <div class="details-table">
    <div class="dt-row"><span class="dt-label">Payment ID</span><span class="dt-val">${paymentId}</span></div>
    <div class="dt-row"><span class="dt-label">Order ID</span><span class="dt-val">${orderId}</span></div>
    <div class="dt-row"><span class="dt-label">Date</span><span class="dt-val" style="font-family:inherit">${dtStr}</span></div>
    <div class="dt-row"><span class="dt-label">Method</span><span class="dt-val" style="font-family:inherit">${String(orderId||'').startsWith('kfs_') ? 'KFS Pay (UPI)' : 'Razorpay (UPI / Card / Net Banking)'}</span></div>
    <div class="dt-row"><span class="dt-label">Status</span><span class="dt-val status">PAID <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round" style="vertical-align:middle"><polyline points="20 6 9 17 4 12"/></svg></span></div>
  </div>

  <div class="amount-bar">
    <div class="amount-label">Total Amount Paid</div>
    <div class="amount-value">Rs. ${amountRs}</div>
  </div>

  <div class="footer">
    <div class="footer-note">Computer-generated receipt — no signature required. &nbsp;|&nbsp; ${donor._isDonorCopy ? 'Donor copy.' : 'Admin copy.'}</div>
    <div class="footer-links">kiitfilmsociety.in &nbsp;·&nbsp; filmsocietykiit@gmail.com &nbsp;·&nbsp; KIIT University, Bhubaneswar</div>
  </div>
</div>
</body>
</html>`;

  const blob = new Blob([html], { type: 'text/html' });
  const url  = URL.createObjectURL(blob);
  const win  = window.open(url, '_blank');
  if (!win) {
    // Fallback: direct download
    const a = document.createElement('a');
    a.href = url;
    a.download = `KFS-Receipt-${invoiceNo}.html`;
    a.click();
  }
  setTimeout(() => URL.revokeObjectURL(url), 60000);
}

// ── Donor-facing: Download receipt from the success card ──────────────────────
// Called via data-action="donorDownloadReceipt" on #don-rec-dl-btn.
// Receipt data is stored on the button element as _receiptData by submitDonation().
function donorDownloadReceipt() {
  const btn = document.getElementById('don-rec-dl-btn');
  if (!btn || !btn._receiptData) return;
  // Reuse the admin receipt renderer — same format, donor copy label is swapped inside.
  const data = { ...btn._receiptData, _isDonorCopy: true };
  adminDownloadReceipt(data);
}

// ── Admin: Backfill all existing payments to Google Sheet ─────────────────────
async function sheetBackfill(btn) {
  if (!confirm('This will sync ALL existing payment records to Google Sheet.\n\nOnly run this once — it will add duplicate rows if run again.\n\nProceed?')) return;
  if (btn) { btn.disabled = true; btn.textContent = 'Syncing…'; }
  try {
    const res = await apiFetch('/api/admin/donation/sheet-backfill', 'POST');
    if (res && res.success) {
      alert(`Sync complete!\n\nSynced: ${res.synced}\nFailed: ${res.failed}\nTotal: ${res.total}\n\nOpen Google Sheet to see all records.`);
    } else {
      alert('Sync failed: ' + (res?.error || 'Unknown error'));
    }
  } catch (e) {
    alert('Network error during sync. Check server logs.');
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = 'Sync Old Payments'; }
  }
}

// ── Admin: Send a test donation thank-you email ────────────────────────────────
async function testDonationEmail(btn) {
  const email = prompt('Enter email address to send the test to:');
  if (!email || !email.includes('@')) return;
  if (btn) { btn.disabled = true; btn.textContent = 'Sending…'; }
  try {
    const res = await apiFetch('/api/admin/donation/test-email', 'POST', { email });
    if (res && res.success) {
      alert(`Test email sent to ${email}!\nCheck your inbox (and spam folder).\nMessageId: ${res.messageId || '—'}`);
    } else {
      alert('Failed: ' + (res?.error || 'Unknown error — check server logs for [bill] lines'));
    }
  } catch (e) {
    alert('Network error. Check server logs.');
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = 'Test Email'; }
  }
}

// ── WATCH STATUS (localStorage) ──────────────────────────────────────
function getWatchedMovies() {
  try { return JSON.parse(localStorage.getItem('kfs_watched_movies') || '{}'); } catch { return {}; }
}
function svgFilm(size=18){return '<svg width="'+size+'" height="'+size+'" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="2" width="20" height="20" rx="2.18"/><line x1="7" y1="2" x2="7" y2="22"/><line x1="17" y1="2" x2="17" y2="22"/><line x1="2" y1="12" x2="22" y2="12"/><line x1="2" y1="7" x2="7" y2="7"/><line x1="2" y1="17" x2="7" y2="17"/><line x1="17" y1="17" x2="22" y2="17"/><line x1="17" y1="7" x2="22" y2="7"/></svg>';}
function svgPerson(size=16){return '<svg width="'+size+'" height="'+size+'" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="8" r="4"/><path d="M4 20c0-4 3.6-7 8-7s8 3 8 7"/><\/svg>';}
function isMovieWatched(id) { return !!getWatchedMovies()[id]; }
function setMovieWatched(id, val) {
  const w = getWatchedMovies();
  if (val) w[id] = Date.now(); else delete w[id];
  localStorage.setItem('kfs_watched_movies', JSON.stringify(w));
}

function toggleWatchStatus() {
  const id = window._currentMovieId;
  if (!id) return;
  const nowWatched = !isMovieWatched(id);
  setMovieWatched(id, nowWatched);
  updateDetailWatchBtn(id);
  // Also update any card in the grid
  document.querySelectorAll('.movie-card').forEach(card => {
    const badge = card.querySelector('.movie-watch-badge');
    if (!badge) return;
    const onclick = card.getAttribute('onclick') || '';
    if (!onclick.includes(id)) return;
    badge.innerHTML = nowWatched ? '<svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg> Watched' : '<svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg> Watchlist';
    badge.classList.toggle('movie-watch-badge--done', nowWatched);
    card.classList.toggle('watched', nowWatched);
  });
}

function updateDetailWatchBtn(id) {
  const btn = document.getElementById('movie-watch-status-btn');
  if (!btn) return;
  const watched = isMovieWatched(id);
  btn.innerHTML = watched
    ? '<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round" style="vertical-align:middle"><polyline points="20 6 9 17 4 12"/><\/svg> Watched'
    : '<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="vertical-align:middle"><rect x="3" y="3" width="18" height="18" rx="2"/><\/svg> Mark as Watched';
  btn.classList.toggle('is-watched', watched);
  btn.style.cssText = ''; // clear any previously set inline styles
}

function toggleWatchStatusCard(id, cardEl) {
  const nowWatched = !isMovieWatched(id);
  setMovieWatched(id, nowWatched);
  const badge = cardEl.querySelector('.movie-watch-badge');
  if (badge) {
    badge.innerHTML = nowWatched ? '<svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg> Watched' : '<svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg> Watchlist';
    badge.classList.toggle('movie-watch-badge--done', nowWatched);
  }
  cardEl.classList.toggle('watched', nowWatched);
  // Sync detail btn if same film is open
  if (window._currentMovieId === id) updateDetailWatchBtn(id);
}

// Analytics auto-load is handled inside loadAdminData()

// ── Hero Camera Parallax — removed for performance ──

// ── Member Excel Import ──────────────────────────────────────
let _memberImportNames = [];

function previewMemberImport(input) {
  const file = input.files[0];
  if (!file) return;
  input.value = '';
  const reader = new FileReader();
  reader.onload = e => {
    let names = [];
    if (file.name.endsWith('.csv')) {
      // CSV: one name per line
      names = e.target.result.split(/\r?\n/).map(l => l.split(',')[0].trim()).filter(Boolean);
    } else {
      const wb = XLSX.read(e.target.result, { type: 'array' });
      const ws = wb.Sheets[wb.SheetNames[0]];
      const rows = XLSX.utils.sheet_to_json(ws, { header: 1 });
      // Use first column, skip header row if it looks like a label
      rows.forEach((row, i) => {
        const val = row[0] ? String(row[0]).trim() : '';
        if (!val) return;
        // Skip obvious header row
        if (i === 0 && /name|member|sl\.?|no\.|s\.no/i.test(val)) return;
        names.push(val);
      });
    }
    _memberImportNames = names;
    const tbody = document.getElementById('member-import-tbody');
    tbody.innerHTML = names.map((n, i) => `
      <tr style="border-bottom:1px solid var(--border)">
        <td style="padding:9px 14px;color:var(--grey)">${i + 1}</td>
        <td style="padding:9px 14px;font-weight:500">${n}</td>
        <td id="import-status-${i}" style="padding:9px 14px;color:var(--grey)">—</td>
      </tr>`).join('');
    document.getElementById('member-import-summary').textContent = `${names.length} name${names.length !== 1 ? 's' : ''} found — review and click Import All.`;
    document.getElementById('member-import-btn').textContent = `Import ${names.length}`;
    document.getElementById('member-import-modal').style.display = 'flex';
  };
  file.name.endsWith('.csv') ? reader.readAsText(file) : reader.readAsArrayBuffer(file);
}

function closeMemberImport() {
  document.getElementById('member-import-modal').style.display = 'none';
  _memberImportNames = [];
}

async function runMemberImport() {
  if (!_memberImportNames.length) return;
  const btn = document.getElementById('member-import-btn');
  btn.disabled = true;
  btn.textContent = 'Checking…';

  // Fetch all existing member names upfront to detect duplicates before sending
  let existingNames = new Set();
  try {
    const chkRes = await fetch('/api/members', { headers: { Authorization: 'Bearer ' + adminToken } });
    const existing = await chkRes.json();
    existingNames = new Set((existing || []).map(m => m.name.trim().toLowerCase()));
  } catch { /* if fetch fails, fall through — server-side guard still protects */ }

  btn.textContent = 'Importing…';
  let ok = 0, skipped = 0, fail = 0;
  for (let i = 0; i < _memberImportNames.length; i++) {
    const name = _memberImportNames[i];
    const statusEl = document.getElementById(`import-status-${i}`);

    // ── Client-side duplicate check (also catches dupes within the same sheet) ──
    if (existingNames.has(name.trim().toLowerCase())) {
      skipped++;
      statusEl.innerHTML = '<span style="color:#ff9800">Duplicate</span>';
      continue;
    }

    try {
      const fd = new FormData();
      fd.append('name', name);
      fd.append('role', 'Member');
      fd.append('batch', '');
      fd.append('domain', '');
      fd.append('bio', '');
      fd.append('sort_order', '99');
      fd.append('is_past', 'false');
      const res = await fetch('/api/admin/members', {
        method: 'POST', credentials: 'include',
        headers: { Authorization: 'Bearer ' + adminToken, 'X-CSRF-Token': _csrfToken || '' },
        body: fd
      });
      if (res.ok) {
        ok++;
        existingNames.add(name.trim().toLowerCase()); // prevent within-sheet dupes
        statusEl.innerHTML = '<span style="color:#4caf50">✓ Added</span>';
      } else {
        const json = await res.json().catch(() => ({}));
        if (res.status === 409) {
          skipped++;
          statusEl.innerHTML = '<span style="color:#ff9800">Duplicate</span>';
        } else {
          fail++;
          statusEl.innerHTML = `<span style="color:#f44" title="${json.error || ''}">Error</span>`;
        }
      }
    } catch {
      fail++;
      statusEl.innerHTML = '<span style="color:#f44">Error</span>';
    }
  }

  let summary = `Done — ${ok} imported`;
  if (skipped) summary += `, ${skipped} skipped (already exists)`;
  if (fail) summary += `, ${fail} failed`;
  document.getElementById('member-import-summary').textContent = summary + '.';
  btn.textContent = 'Done';
  if (ok > 0) loadAdminSection('members');
}


// ════════════════════════════════════════════════════════════════════════════
// FORM BUILDER (Admin)
// ════════════════════════════════════════════════════════════════════════════
let _fbEventId = null;
let _fbEventTitle = '';
let _fbSections = [];
let _fbQuestions = []; // kept as a flattened mirror of _fbSections for the response viewer/export below
let _fbResponseCount = 0;
// 'event' (tied to an event, original behavior) or 'standalone' (its own
// shareable form, not attached to any event).
let _fbMode = 'event';
let _fbFormId = null;   // standalone_forms.id — only set in standalone mode
let _fbSlug = null;     // shareable slug — only set in standalone mode
let _fbTargetEmailQId = null; // chosen "send confirmation to" question id

const FB_SUBMIT_END = '__submit__';

// Mirrors server's parseFormSchema() — normalizes legacy flat question arrays
// and new sections-based forms into one uniform {version, sections} shape.
function clientParseFormSchema(rawQuestions) {
  let parsed;
  try {
    // rawQuestions may already be a parsed object (Supabase returns TEXT as string, but guard anyway)
    if (typeof rawQuestions === 'object' && rawQuestions !== null) {
      parsed = rawQuestions;
    } else {
      parsed = JSON.parse(rawQuestions || '[]');
    }
  } catch (e) { parsed = []; }
  if (parsed && !Array.isArray(parsed) && Array.isArray(parsed.sections)) {
    return { version: 2, sections: parsed.sections, targetEmailQuestionId: parsed.target_email_question_id || null };
  }
  const flat = Array.isArray(parsed) ? parsed : [];
  return {
    version: 1,
    sections: [{ id: '_legacy', title: '', description: '', questions: flat, next_section: FB_SUBMIT_END, is_paid: false, amount_paise: null }],
    targetEmailQuestionId: null,
  };
}

// Every email-type question across every section, with a label that includes
// its section title for disambiguation in the picker.
function fbCollectEmailQuestions() {
  const out = [];
  _fbSections.forEach((s, si) => {
    (s.questions || []).forEach(q => {
      if (q.type === 'email') out.push({ id: q.id, label: (q.label || 'Email') + (s.title ? ' — ' + s.title : ' — Section ' + (si + 1)) });
    });
  });
  return out;
}

function syncFBTargetEmail(val) { _fbTargetEmailQId = val || null; }

// ── Drag & drop reordering (sections + questions) ───────────────────────────
let _fbDragSection = null;          // index of section being dragged, or null
let _fbDragQuestion = null;         // { sIdx, qIdx } of question being dragged, or null

function fbSectionDragStart(e, sIdx) {
  e.stopPropagation();
  syncFBState();
  _fbDragSection = sIdx;
  e.dataTransfer.effectAllowed = 'move';
  try { e.dataTransfer.setData('text/plain', 'section:' + sIdx); } catch (err) {}
  const card = e.target.closest('.fb-section-card');
  if (card) setTimeout(() => card.classList.add('fb-dragging'), 0);
}
function fbSectionDragOver(e, sIdx) {
  if (_fbDragSection === null) return;
  e.preventDefault();
  e.stopPropagation();
  e.dataTransfer.dropEffect = 'move';
  document.querySelectorAll('.fb-section-card.fb-drag-over').forEach(el => el.classList.remove('fb-drag-over'));
  if (sIdx !== _fbDragSection) {
    const card = document.querySelector(`.fb-section-card[data-sidx="${sIdx}"]`);
    if (card) card.classList.add('fb-drag-over');
  }
}
function fbSectionDrop(e, sIdx) {
  if (_fbDragSection === null) return;
  e.preventDefault();
  e.stopPropagation();
  const from = _fbDragSection;
  document.querySelectorAll('.fb-section-card.fb-drag-over').forEach(el => el.classList.remove('fb-drag-over'));
  _fbDragSection = null;
  if (from === sIdx) return;
  syncFBState();
  const [moved] = _fbSections.splice(from, 1);
  let insertAt = sIdx;
  if (from < insertAt) insertAt -= 1;
  _fbSections.splice(insertAt, 0, moved);
  renderFBSections();
}
function fbSectionDragEnd() {
  _fbDragSection = null;
  document.querySelectorAll('.fb-section-card.fb-dragging,.fb-section-card.fb-drag-over').forEach(el => el.classList.remove('fb-dragging', 'fb-drag-over'));
}

function fbQuestionDragStart(e, sIdx, qIdx) {
  e.stopPropagation();
  syncFBState();
  _fbDragQuestion = { sIdx, qIdx };
  e.dataTransfer.effectAllowed = 'move';
  try { e.dataTransfer.setData('text/plain', 'question:' + sIdx + ':' + qIdx); } catch (err) {}
  const card = e.target.closest('.fb-question-card');
  if (card) setTimeout(() => card.classList.add('fb-dragging'), 0);
}
function fbQuestionDragOver(e, sIdx, qIdx) {
  if (!_fbDragQuestion) return;
  e.preventDefault();
  e.stopPropagation();
  e.dataTransfer.dropEffect = 'move';
  document.querySelectorAll('.fb-question-card.fb-drag-over').forEach(el => el.classList.remove('fb-drag-over'));
  const card = e.currentTarget;
  if (card && !(_fbDragQuestion.sIdx === sIdx && _fbDragQuestion.qIdx === qIdx)) card.classList.add('fb-drag-over');
}
function fbQuestionDrop(e, sIdx, qIdx) {
  if (!_fbDragQuestion) return;
  e.preventDefault();
  e.stopPropagation();
  document.querySelectorAll('.fb-question-card.fb-drag-over').forEach(el => el.classList.remove('fb-drag-over'));
  const { sIdx: fromS, qIdx: fromQ } = _fbDragQuestion;
  _fbDragQuestion = null;
  if (fromS === sIdx && fromQ === qIdx) return;
  syncFBState();
  const [moved] = _fbSections[fromS].questions.splice(fromQ, 1);
  let insertAt = qIdx;
  if (fromS === sIdx && fromQ < insertAt) insertAt -= 1;
  _fbSections[sIdx].questions.splice(insertAt, 0, moved);
  renderFBSections();
}
function fbQuestionDragEnd() {
  _fbDragQuestion = null;
  document.querySelectorAll('.fb-question-card.fb-dragging,.fb-question-card.fb-drag-over').forEach(el => el.classList.remove('fb-dragging', 'fb-drag-over'));
}
// Lets a question be dropped into empty space in a section (including an
// empty section with no questions yet) — appends it to the end of that section.
function fbSectionQuestionsDragOver(e) {
  if (!_fbDragQuestion) return;
  e.preventDefault();
  e.stopPropagation();
}
function fbSectionQuestionsDrop(e, sIdx) {
  if (!_fbDragQuestion) return;
  e.preventDefault();
  e.stopPropagation();
  document.querySelectorAll('.fb-question-card.fb-drag-over').forEach(el => el.classList.remove('fb-drag-over'));
  const { sIdx: fromS, qIdx: fromQ } = _fbDragQuestion;
  _fbDragQuestion = null;
  syncFBState();
  const [moved] = _fbSections[fromS].questions.splice(fromQ, 1);
  _fbSections[sIdx].questions.push(moved);
  renderFBSections();
}
const FB_DRAG_HANDLE_SVG = '<svg width="12" height="12" viewBox="0 0 24 24" fill="currentColor"><circle cx="8" cy="5" r="1.6"/><circle cx="16" cy="5" r="1.6"/><circle cx="8" cy="12" r="1.6"/><circle cx="16" cy="12" r="1.6"/><circle cx="8" cy="19" r="1.6"/><circle cx="16" cy="19" r="1.6"/></svg>';

// Renders/hides the "send confirmation to" picker based on how many email
// questions currently exist in the form.
function renderFBTargetEmailPicker() {
  const row = document.getElementById('fb-target-email-row');
  const sel = document.getElementById('fb-target-email-select');
  if (!row || !sel) return;
  const emailQs = fbCollectEmailQuestions();
  if (emailQs.length < 2) { row.style.display = 'none'; return; }
  row.style.display = 'flex';
  row.style.flexDirection = 'column';
  row.style.gap = '6px';
  if (!emailQs.some(q => q.id === _fbTargetEmailQId)) _fbTargetEmailQId = null;
  sel.innerHTML = '<option value="">Auto-detect (first email question)</option>' +
    emailQs.map(q => `<option value="${q.id}" ${q.id === _fbTargetEmailQId ? 'selected' : ''}>${q.label}</option>`).join('');
}

// Flattens every question across every section, regardless of branch —
// used for the response viewer/export where any individual response may
// have taken a different path through the form.
function clientFlattenAllQuestions(rawQuestions) {
  const { sections } = clientParseFormSchema(rawQuestions);
  const out = [];
  for (const s of sections) for (const q of (s.questions || [])) out.push(q);
  return out;
}

// Mirrors server's computeSectionPath() — used by the public form renderer
// to decide, live, which section the registrant goes to next.
function clientComputeSectionPath(sections, answers) {
  answers = answers || {};
  const byId = new Map((sections || []).map(s => [s.id, s]));
  const visitedSectionIds = [];
  const questions = [];
  let requiredAmountPaise = 0;
  let current = (sections || [])[0] || null;
  const seen = new Set();
  let guard = 0;
  while (current && guard <= sections.length + 1) {
    guard++;
    if (seen.has(current.id)) break;
    seen.add(current.id);
    visitedSectionIds.push(current.id);
    for (const q of current.questions || []) questions.push(q);
    if (current.is_paid && Number(current.amount_paise) > 0) requiredAmountPaise += Number(current.amount_paise);
    let nextId = null;
    for (const q of current.questions || []) {
      if (q.branch && q.branch.enabled && q.type === 'radio') {
        const ans = (answers[q.id] || '').toString();
        const target = ans && q.branch.map ? q.branch.map[ans] : null;
        if (target === FB_SUBMIT_END) nextId = FB_SUBMIT_END;
        else if (target && byId.has(target)) nextId = target;
        if (nextId) break;
      }
    }
    if (nextId === null) {
      if (current.next_section === FB_SUBMIT_END) nextId = FB_SUBMIT_END;
      else if (current.next_section && byId.has(current.next_section)) nextId = current.next_section;
      else {
        const idx = sections.findIndex(s => s.id === current.id);
        nextId = (idx >= 0 && idx + 1 < sections.length) ? sections[idx + 1].id : FB_SUBMIT_END;
      }
    }
    current = (nextId === FB_SUBMIT_END || !nextId) ? null : (byId.get(nextId) || null);
  }
  return { visitedSectionIds, questions, requiredAmountPaise };
}

async function openFormBuilder(eventId, eventTitle) {
  _fbMode = 'event';
  _fbEventId = eventId;
  _fbEventTitle = eventTitle;
  _fbFormId = null;
  _fbSlug = null;
  _fbTargetEmailQId = null;
  _fbSections = [];
  document.getElementById('fb-event-label').textContent = eventTitle;
  document.getElementById('fb-title').textContent = 'Registration Form';
  document.getElementById('fb-share-link-row').style.display = 'none';
  const ticketRow = document.getElementById('fb-ticket-row');
  if (ticketRow) ticketRow.style.display = 'flex';
  const waRow = document.getElementById('fb-whatsapp-row');
  if (waRow) waRow.style.display = 'none'; // event forms already have their own WhatsApp link on the event itself
  document.getElementById('fb-form-title').value = '';
  document.getElementById('fb-form-desc').value = '';
  document.getElementById('fb-is-open').checked = true;
  document.getElementById('fb-open-label').textContent = 'Form is Open';
  document.getElementById('fb-issues-ticket').checked = true;
  document.getElementById('fb-ticket-label').textContent = 'Issues QR Ticket';
  document.getElementById('fb-response-count').textContent = '0 responses';
  document.getElementById('fb-sections').innerHTML = '';

  // Try to load existing form
  try {
    const res = await fetch('/api/events/' + eventId + '/form');
    if (res.ok) {
      const form = await res.json();
      document.getElementById('fb-form-title').value = form.title || '';
      document.getElementById('fb-form-desc').value = form.description || '';
      document.getElementById('fb-is-open').checked = form.is_open !== false;
      document.getElementById('fb-open-label').textContent = form.is_open !== false ? 'Form is Open' : 'Form is Closed';
      // Default true (existing forms keep issuing tickets like before) unless
      // the admin explicitly turned it off.
      document.getElementById('fb-issues-ticket').checked = form.issues_ticket !== false;
      document.getElementById('fb-ticket-label').textContent = form.issues_ticket !== false ? 'Issues QR Ticket' : 'Responses Only (No Ticket)';

      const { sections, targetEmailQuestionId } = clientParseFormSchema(form.questions);
      _fbTargetEmailQId = targetEmailQuestionId || null;
      // amount_paise -> amount_rupees for editing; every section/question
      // gets the new fields so an older saved form upgrades cleanly the
      // first time it's opened in this builder.
      _fbSections = sections.map(s => ({
        id: s.id || ('sec_' + Date.now() + '_' + Math.random().toString(36).slice(2, 6)),
        title: s.title || '',
        description: s.description || '',
        questions: (s.questions || []).map(q => ({ ...q, branch: q.branch || { enabled: false, map: {} } })),
        next_section: s.next_section === FB_SUBMIT_END ? FB_SUBMIT_END : (s.next_section || ''),
        is_paid: !!s.is_paid,
        amount_rupees: s.amount_paise ? Math.round(s.amount_paise / 100) : '',
      }));

      // Load response count
      try {
        const rRes = await fetch('/api/admin/events/' + eventId + '/form/responses', {
          headers: { 'Authorization': 'Bearer ' + adminToken }
        });
        if (rRes.ok) {
          const rs = await rRes.json();
          _fbResponseCount = rs.length;
          document.getElementById('fb-response-count').textContent = rs.length + (rs.length === 1 ? ' response' : ' responses');
        }
      } catch (e) {}
    }
  } catch (e) {}

  if (!_fbSections.length) {
    _fbSections = [{ id: 'sec_' + Date.now(), title: '', description: '', questions: [], next_section: '', is_paid: false, amount_rupees: '' }];
  }

  renderFBSections();
  const isOpenEl = document.getElementById('fb-is-open');
  isOpenEl.onchange = function() {
    document.getElementById('fb-open-label').textContent = this.checked ? 'Form is Open' : 'Form is Closed';
  };
  const issuesTicketEl = document.getElementById('fb-issues-ticket');
  issuesTicketEl.onchange = function() {
    document.getElementById('fb-ticket-label').textContent = this.checked ? 'Issues QR Ticket' : 'Responses Only (No Ticket)';
  };
  document.getElementById('form-builder-overlay').classList.add('open');
}

// Opens the same builder UI for a standalone (non-event) form. `form` is the
// row from /api/admin/forms/:id — { id, slug, title, description, questions,
// is_open, issues_ticket }.
async function openStandaloneFormBuilder(form) {
  _fbMode = 'standalone';
  _fbEventId = null;
  _fbFormId = form.id;
  _fbSlug = form.slug;
  _fbTargetEmailQId = null;
  _fbEventTitle = form.title || 'Untitled Form';
  document.getElementById('fb-event-label').textContent = 'Standalone Form';
  document.getElementById('fb-title').textContent = form.title || 'Untitled Form';
  const linkRow = document.getElementById('fb-share-link-row');
  const linkEl = document.getElementById('fb-share-link');
  const shareUrl = window.location.origin + '/forms/' + form.slug;
  linkEl.href = shareUrl;
  linkEl.textContent = shareUrl;
  linkRow.style.display = 'flex';
  const ticketRow = document.getElementById('fb-ticket-row');
  if (ticketRow) ticketRow.style.display = 'none'; // no event to check into — tickets don't apply
  const waRow = document.getElementById('fb-whatsapp-row');
  if (waRow) waRow.style.display = 'flex';
  document.getElementById('fb-whatsapp-link').value = form.whatsapp_group_link || '';
  document.getElementById('fb-form-title').value = form.title || '';
  document.getElementById('fb-form-desc').value = form.description || '';
  document.getElementById('fb-is-open').checked = form.is_open !== false;
  document.getElementById('fb-open-label').textContent = form.is_open !== false ? 'Form is Open' : 'Form is Closed';
  document.getElementById('fb-issues-ticket').checked = false;
  document.getElementById('fb-response-count').textContent = '0 responses';
  document.getElementById('fb-sections').innerHTML = '';

  const { sections, targetEmailQuestionId } = clientParseFormSchema(form.questions);
  _fbTargetEmailQId = targetEmailQuestionId || null;
  _fbSections = sections.map(s => ({
    id: s.id || ('sec_' + Date.now() + '_' + Math.random().toString(36).slice(2, 6)),
    title: s.title || '',
    description: s.description || '',
    questions: (s.questions || []).map(q => ({ ...q, branch: q.branch || { enabled: false, map: {} } })),
    next_section: s.next_section === FB_SUBMIT_END ? FB_SUBMIT_END : (s.next_section || ''),
    is_paid: !!s.is_paid,
    amount_rupees: s.amount_paise ? Math.round(s.amount_paise / 100) : '',
  }));
  if (!_fbSections.length) {
    _fbSections = [{ id: 'sec_' + Date.now(), title: '', description: '', questions: [], next_section: '', is_paid: false, amount_rupees: '' }];
  }

  try {
    const rRes = await fetch('/api/admin/forms/' + form.id + '/responses', {
      headers: { 'Authorization': 'Bearer ' + adminToken }
    });
    if (rRes.ok) {
      const rs = await rRes.json();
      _fbResponseCount = rs.length;
      document.getElementById('fb-response-count').textContent = rs.length + (rs.length === 1 ? ' response' : ' responses');
    }
  } catch (e) {}

  renderFBSections();
  const isOpenEl = document.getElementById('fb-is-open');
  isOpenEl.onchange = function() {
    document.getElementById('fb-open-label').textContent = this.checked ? 'Form is Open' : 'Form is Closed';
  };
  document.getElementById('form-builder-overlay').classList.add('open');
}

function copyFBShareLink() {
  const linkEl = document.getElementById('fb-share-link');
  if (!linkEl || !linkEl.href) return;
  navigator.clipboard.writeText(linkEl.href).then(() => {
    const btn = event?.target;
    if (btn) { const orig = btn.textContent; btn.textContent = 'Copied!'; setTimeout(() => btn.textContent = orig, 1500); }
  }).catch(() => alert('Could not copy link. Long-press to copy manually: ' + linkEl.href));
}

function closeFormBuilder() {
  document.getElementById('form-builder-overlay').classList.remove('open');
}

// ── STANDALONE FORMS — admin list (Forms tab) ────────────────────────────────
async function loadStandaloneFormsList() {
  const forms = await apiFetch('/api/admin/forms');
  const tbody = document.getElementById('admin-forms-tbody');
  if (!tbody) return;
  if (forms === null) { tbody.innerHTML = `<tr><td colspan="5" style="text-align:center;padding:40px;color:#e74c3c">Failed to load — check the error bar above.<\/td><\/tr>`; return; }
  if (!forms.length) { tbody.innerHTML = `<tr><td colspan="5" style="text-align:center;padding:40px;color:var(--grey)">No standalone forms yet. Create one to get a shareable link that works without an event.<\/td><\/tr>`; return; }
  tbody.innerHTML = forms.map(f => {
    const link = window.location.origin + '/forms/' + f.slug;
    const fJson = JSON.stringify(f).replace(/"/g, '&quot;');
    return `<tr data-id="${f.id}">
      <td style="font-weight:500">${f.title || 'Untitled Form'}<\/td>
      <td><span class="tag ${f.is_open ? 'upcoming' : ''}">${f.is_open ? 'Open' : 'Closed'}<\/span><\/td>
      <td style="color:var(--grey);font-variant-numeric:tabular-nums">${f.response_count || 0}<\/td>
      <td><a href="${link}" target="_blank" rel="noopener" style="color:#58a6ff;font-size:12px;text-decoration:none">${link}<\/a><\/td>
      <td><div class="action-btns">
        <button class="btn-sm" onclick='openStandaloneFormBuilder(${fJson})'>Edit<\/button>
        <button class="btn-sm" onclick="copyStandaloneFormLink('${f.slug}', this)">Copy Link<\/button>
        <button class="btn-sm danger" onclick="deleteStandaloneFormFromList('${f.id}', ${JSON.stringify(f.title || 'Untitled Form')})">Delete<\/button>
      <\/div><\/td>
    <\/tr>`;
  }).join('');
}

function copyStandaloneFormLink(slug, btnEl) {
  const link = window.location.origin + '/forms/' + slug;
  navigator.clipboard.writeText(link).then(() => {
    if (btnEl) { const orig = btnEl.textContent; btnEl.textContent = 'Copied!'; setTimeout(() => btnEl.textContent = orig, 1500); }
  }).catch(() => alert('Could not copy automatically. Here\'s the link:\n' + link));
}

async function createStandaloneForm() {
  const form = await apiFetch('/api/admin/forms', 'POST', { title: 'Untitled Form' });
  if (!form) return;
  loadStandaloneFormsList();
  openStandaloneFormBuilder(form);
}

async function deleteStandaloneFormFromList(id, title) {
  if (!confirm(`Delete "${title}"? This deletes the shareable link too — it will stop working, along with all its responses. This can't be undone.`)) return;
  const res = await apiFetch('/api/admin/forms/' + id, 'DELETE');
  if (res !== null) loadStandaloneFormsList();
}

function addFBSection() {
  syncFBState();
  const id = 'sec_' + Date.now() + '_' + Math.random().toString(36).slice(2, 6);
  _fbSections.push({ id, title: '', description: '', questions: [], next_section: '', is_paid: false, amount_rupees: '' });
  renderFBSections();
  setTimeout(() => {
    const cards = document.querySelectorAll('.fb-section-card');
    if (cards.length) cards[cards.length - 1].scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  }, 60);
}

function removeFBSection(idx) {
  syncFBState();
  if (_fbSections.length <= 1) { alert('A form needs at least one section.'); return; }
  const removedId = _fbSections[idx].id;
  _fbSections.splice(idx, 1);
  // Clear any "leads to" / branch targets that pointed at the removed section
  _fbSections.forEach(s => {
    if (s.next_section === removedId) s.next_section = '';
    (s.questions || []).forEach(q => {
      if (q.branch && q.branch.map) {
        for (const k of Object.keys(q.branch.map)) {
          if (q.branch.map[k] === removedId) delete q.branch.map[k];
        }
      }
    });
  });
  renderFBSections();
}

function moveFBSection(idx, dir) {
  syncFBState();
  const newIdx = idx + dir;
  if (newIdx < 0 || newIdx >= _fbSections.length) return;
  const [s] = _fbSections.splice(idx, 1);
  _fbSections.splice(newIdx, 0, s);
  renderFBSections();
}

function addFBQuestion(sIdx, q = null) {
  syncFBState();
  const id = 'q_' + Date.now() + '_' + Math.random().toString(36).slice(2, 6);
  _fbSections[sIdx].questions.push(q || { id, label: '', type: 'text', required: false, options: [], branch: { enabled: false, map: {} } });
  renderFBSections();
  setTimeout(() => {
    const cards = document.querySelectorAll(`.fb-section-card[data-sidx="${sIdx}"] .fb-question-card`);
    if (cards.length) cards[cards.length - 1].scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  }, 60);
}

function removeFBQuestion(sIdx, qIdx) {
  syncFBState();
  _fbSections[sIdx].questions.splice(qIdx, 1);
  renderFBSections();
}

function fbQuestionTypeChange(sIdx, qIdx, val) {
  syncFBState();
  const q = _fbSections[sIdx].questions[qIdx];
  q.type = val;
  if ((val === 'radio' || val === 'checkbox') && !(q.options || []).length) q.options = ['Option 1', 'Option 2'];
  if (val !== 'radio' && q.branch) q.branch.enabled = false; // only multiple-choice can branch
  renderFBSections();
}

function addFBOption(sIdx, qIdx) {
  syncFBState();
  _fbSections[sIdx].questions[qIdx].options.push('');
  renderFBSections();
}

function removeFBOption(sIdx, qIdx, oIdx) {
  syncFBState();
  _fbSections[sIdx].questions[qIdx].options.splice(oIdx, 1);
  renderFBSections();
}

// ── Direct-sync setters (fire on every keystroke/toggle, no re-render needed
//    unless noted) ─────────────────────────────────────────────────────────
function syncFBSectionTitle(sIdx, val) { _fbSections[sIdx].title = val; }
function syncFBSectionDesc(sIdx, val) { _fbSections[sIdx].description = val; }
function syncFBSectionNext(sIdx, val) { _fbSections[sIdx].next_section = val; }
function syncFBSectionPaidToggle(sIdx, val) { _fbSections[sIdx].is_paid = val; renderFBSections(); }
function syncFBSectionAmount(sIdx, val) { _fbSections[sIdx].amount_rupees = val; }
function syncFBQuestionLabel(sIdx, qIdx, val) { _fbSections[sIdx].questions[qIdx].label = val; }
function syncFBQuestionReq(sIdx, qIdx, val) { _fbSections[sIdx].questions[qIdx].required = val; }
function syncFBOptionVal(sIdx, qIdx, oIdx, val) {
  const q = _fbSections[sIdx].questions[qIdx];
  if (q.options) q.options[oIdx] = val;
}
function syncFBBranchToggle(sIdx, qIdx, val) {
  const q = _fbSections[sIdx].questions[qIdx];
  if (!q.branch) q.branch = { enabled: false, map: {} };
  q.branch.enabled = val;
  if (val) q.required = true; // a branching question must always be answered
  renderFBSections();
}
function syncFBBranchTarget(sIdx, qIdx, optionKey, val) {
  const q = _fbSections[sIdx].questions[qIdx];
  if (!q.branch) q.branch = { enabled: true, map: {} };
  if (!q.branch.map) q.branch.map = {};
  if (val) q.branch.map[optionKey] = val; else delete q.branch.map[optionKey];
}

// Full DOM re-scan — a safety net called before every structural change
// (add/remove/move/save) in case any field's direct-sync handler was missed.
function syncFBState() {
  document.querySelectorAll('.fb-section-card').forEach(card => {
    const sIdx = parseInt(card.dataset.sidx, 10);
    if (!_fbSections[sIdx]) return;
    const titleEl = card.querySelector('.fb-section-title');
    const descEl = card.querySelector('.fb-section-desc');
    const nextEl = card.querySelector('.fb-next-select');
    const payToggleEl = card.querySelector('.fb-pay-toggle-row input[type=checkbox]');
    const amtEl = card.querySelector('.fb-pay-amount input');
    if (titleEl) _fbSections[sIdx].title = titleEl.value;
    if (descEl) _fbSections[sIdx].description = descEl.value;
    if (nextEl) _fbSections[sIdx].next_section = nextEl.value;
    if (payToggleEl) _fbSections[sIdx].is_paid = payToggleEl.checked;
    if (amtEl) _fbSections[sIdx].amount_rupees = amtEl.value;

    card.querySelectorAll('.fb-question-card').forEach(qCard => {
      const qIdx = parseInt(qCard.dataset.qidx, 10);
      const q = _fbSections[sIdx].questions[qIdx];
      if (!q) return;
      const labelEl = qCard.querySelector('.fb-q-label');
      const typeEl = qCard.querySelector('.fb-q-type');
      const reqEl = qCard.querySelector('.fb-q-req');
      const branchToggleEl = qCard.querySelector('.fb-branch-toggle-row input[type=checkbox]');
      if (labelEl) q.label = labelEl.value;
      if (typeEl) q.type = typeEl.value;
      if (reqEl) q.required = reqEl.checked;
      if (branchToggleEl) {
        if (!q.branch) q.branch = { enabled: false, map: {} };
        q.branch.enabled = branchToggleEl.checked;
      }
      qCard.querySelectorAll('.fb-option-input').forEach((inp, j) => {
        if (q.options && q.options[j] !== undefined) q.options[j] = inp.value;
      });
      qCard.querySelectorAll('.fb-branch-select').forEach(sel => {
        const optKey = sel.dataset.optkey;
        if (optKey === undefined) return;
        if (!q.branch) q.branch = { enabled: false, map: {} };
        if (!q.branch.map) q.branch.map = {};
        if (sel.value) q.branch.map[optKey] = sel.value; else delete q.branch.map[optKey];
      });
    });
  });
}

function renderFBSections() {
  const wrap = document.getElementById('fb-sections');
  _fbQuestions = clientFlattenAllQuestions(JSON.stringify({ sections: _fbSections })); // keep response-viewer fallback in sync
  const TYPE_LABELS = { text: 'Short Text', email: 'Email', phone: 'Phone Number', textarea: 'Long Text', radio: 'Multiple Choice', checkbox: 'Checkboxes', image: 'Image Upload' };
  const esc = s => (s || '').toString().replace(/"/g, '&quot;').replace(/</g, '&lt;');
  const escJs = s => esc(s).replace(/'/g, "\\'");

  wrap.innerHTML = _fbSections.map((section, sIdx) => {
    const otherSections = _fbSections.map((s, si) => ({ s, si })).filter(x => x.si !== sIdx);
    const nextOptions = `<option value="">Next section (in order)</option>` +
      otherSections.map(({ s, si }) => `<option value="${s.id}" ${section.next_section === s.id ? 'selected' : ''}>${esc(s.title) || 'Section ' + (si + 1)}</option>`).join('') +
      `<option value="${FB_SUBMIT_END}" ${section.next_section === FB_SUBMIT_END ? 'selected' : ''}>End form (Submit)</option>`;
    // If any question in this section has branching enabled, the section-level
    // "Leads to" is overridden per-answer — disable it to avoid confusion.
    const hasBranchQuestion = (section.questions || []).some(q => q.type === 'radio' && q.branch && q.branch.enabled);

    const questionsHtml = (section.questions || []).map((q, qIdx) => {
      const branchEnabled = q.type === 'radio' && q.branch && q.branch.enabled;
      const branchOptionsHtml = branchEnabled ? `
        <div class="fb-branch-options">
          ${(q.options || []).map(opt => `
            <div class="fb-branch-option-row">
              <span class="fb-branch-option-label">${esc(opt) || '(empty option)'}</span>
              <span class="fb-branch-arrow">→</span>
              <select class="fb-branch-select" data-optkey="${esc(opt)}" onchange="syncFBBranchTarget(${sIdx},${qIdx},'${escJs(opt)}',this.value)">
                <option value="">(use section default)</option>
                ${otherSections.map(({ s, si }) => `<option value="${s.id}" ${q.branch.map && q.branch.map[opt] === s.id ? 'selected' : ''}>${esc(s.title) || 'Section ' + (si + 1)}</option>`).join('')}
                <option value="${FB_SUBMIT_END}" ${q.branch.map && q.branch.map[opt] === FB_SUBMIT_END ? 'selected' : ''}>End form (Submit)</option>
              </select>
            </div>
          `).join('')}
        </div>` : '';

      return `
      <div class="fb-question-card" data-sidx="${sIdx}" data-qidx="${qIdx}" ondragover="fbQuestionDragOver(event,${sIdx},${qIdx})" ondrop="fbQuestionDrop(event,${sIdx},${qIdx})">
        <div class="fb-q-row">
          <span class="fb-drag-handle" draggable="true" title="Drag to reorder" ondragstart="fbQuestionDragStart(event,${sIdx},${qIdx})" ondragend="fbQuestionDragEnd()">${FB_DRAG_HANDLE_SVG}</span>
          <div class="fb-q-num">${qIdx + 1}</div>
          <input class="fb-q-label" placeholder="Question label..." value="${esc(q.label)}"
            oninput="syncFBQuestionLabel(${sIdx},${qIdx},this.value)">
          <select class="fb-q-type" onchange="fbQuestionTypeChange(${sIdx},${qIdx},this.value)">
            ${Object.entries(TYPE_LABELS).map(([v, l]) => `<option value="${v}" ${q.type === v ? 'selected' : ''}>${l}</option>`).join('')}
          </select>
          <label class="fb-q-required"><input type="checkbox" class="fb-q-req" ${q.required ? 'checked' : ''} ${branchEnabled ? 'disabled title="Required automatically — this question branches the form"' : ''} onchange="syncFBQuestionReq(${sIdx},${qIdx},this.checked)"> Required</label>
          <button class="fb-q-delete" onclick="syncFBState();removeFBQuestion(${sIdx},${qIdx})" title="Remove">✕</button>
        </div>
        ${(q.type === 'radio' || q.type === 'checkbox') ? `
          <div class="fb-options-wrap">
            ${(q.options || []).map((opt, oIdx) => `
              <div class="fb-option-row">
                <span style="color:var(--grey);font-size:12px;width:16px;text-align:center">${q.type === 'radio' ? '◯' : '☐'}</span>
                <input class="fb-option-input" placeholder="Option ${oIdx + 1}" value="${esc(opt)}"
                  oninput="syncFBOptionVal(${sIdx},${qIdx},${oIdx},this.value)">
                <button class="fb-option-del" onclick="syncFBState();removeFBOption(${sIdx},${qIdx},${oIdx})">✕</button>
              </div>
            `).join('')}
            <button class="fb-add-option" onclick="syncFBState();addFBOption(${sIdx},${qIdx})">+ Add option</button>
          </div>` : ''}
        ${q.type === 'image' ? `<div class="fb-image-hint">Respondents will upload an image file (JPEG, PNG, max 10MB)</div>` : ''}
        ${q.type === 'radio' ? `
          <label class="fb-branch-toggle-row">
            <span class="fb-q-req-toggle">
              <input type="checkbox" ${q.branch && q.branch.enabled ? 'checked' : ''} onchange="syncFBBranchToggle(${sIdx},${qIdx},this.checked)">
              <span class="fb-q-req-track"></span><span class="fb-q-req-thumb"></span>
            </span>
            Branch to a different section based on the answer
          </label>
          ${branchOptionsHtml}
        ` : ''}
      </div>`;
    }).join('') || '<div style="font-size:12.5px;color:rgba(245,245,245,.3);padding:2px 0 6px">No questions yet — add one below.</div>';

    return `
    <div class="fb-section-card" data-sidx="${sIdx}" ondragover="fbSectionDragOver(event,${sIdx})" ondrop="fbSectionDrop(event,${sIdx})">
      <div class="fb-section-header">
        <span class="fb-drag-handle" draggable="true" title="Drag to reorder section" ondragstart="fbSectionDragStart(event,${sIdx})" ondragend="fbSectionDragEnd()">${FB_DRAG_HANDLE_SVG}</span>
        <div class="fb-section-num">${sIdx + 1}</div>
        <div class="fb-section-meta">
          <input class="fb-section-title" placeholder="Section title (e.g. Participant Details)" value="${esc(section.title)}" oninput="syncFBSectionTitle(${sIdx},this.value)">
          <textarea class="fb-section-desc" placeholder="Shown to registrants (optional)" rows="1" oninput="syncFBSectionDesc(${sIdx},this.value)">${esc(section.description)}</textarea>
        </div>
        <div class="fb-section-actions">
          <button class="fb-section-move" onclick="syncFBState();moveFBSection(${sIdx},-1)" title="Move up" ${sIdx === 0 ? 'style="opacity:.25;pointer-events:none"' : ''}>
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><polyline points="18 15 12 9 6 15"/></svg>
          </button>
          <button class="fb-section-move" onclick="syncFBState();moveFBSection(${sIdx},1)" title="Move down" ${sIdx === _fbSections.length - 1 ? 'style="opacity:.25;pointer-events:none"' : ''}>
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><polyline points="6 9 12 15 18 9"/></svg>
          </button>
          <button class="fb-section-del" onclick="syncFBState();removeFBSection(${sIdx})" title="Delete section">✕</button>
        </div>
      </div>
      <div class="fb-section-questions" ondragover="fbSectionQuestionsDragOver(event)" ondrop="fbSectionQuestionsDrop(event,${sIdx})">${questionsHtml}</div>
      <button class="fb-add-q-btn-sm" onclick="syncFBState();addFBQuestion(${sIdx})">+ Add Question</button>
      <div class="fb-section-footer">
        <label class="fb-pay-toggle-row">
          <span class="fb-toggle">
            <input type="checkbox" ${section.is_paid ? 'checked' : ''} onchange="syncFBSectionPaidToggle(${sIdx},this.checked)">
            <span class="fb-toggle-track"></span><span class="fb-toggle-thumb"></span>
          </span>
          Require payment for this section
        </label>
        ${section.is_paid ? `
          <div class="fb-pay-amount">
            <span>₹</span>
            <input type="number" min="1" step="1" value="${esc(section.amount_rupees)}" placeholder="Amount" oninput="syncFBSectionAmount(${sIdx},this.value)">
          </div>` : ''}
        <div class="fb-next-row" ${hasBranchQuestion ? 'title="Controlled per-answer by the branch question above"' : ''}>
          Leads to
          <select class="fb-next-select" onchange="syncFBSectionNext(${sIdx},this.value)" ${hasBranchQuestion ? 'disabled style="opacity:.4;cursor:not-allowed"' : ''}>${nextOptions}</select>
          ${hasBranchQuestion ? '<span class="fb-next-branch-hint">Set per answer ↑</span>' : ''}
        </div>
      </div>
    </div>`;
  }).join('');
  renderFBTargetEmailPicker();
}

async function saveFormBuilder() {
  syncFBState();
  const title = document.getElementById('fb-form-title').value.trim() || _fbEventTitle + ' Registration';
  const desc = document.getElementById('fb-form-desc').value.trim();
  const is_open = document.getElementById('fb-is-open').checked;
  const issues_ticket = document.getElementById('fb-issues-ticket').checked;
  const btn = document.getElementById('fb-save-btn');

  // Basic client-side guardrails before hitting the server
  for (const s of _fbSections) {
    if (s.is_paid && (!s.amount_rupees || Number(s.amount_rupees) <= 0)) {
      alert(`Section "${s.title || 'Untitled'}" has payment enabled but no amount set.`);
      return;
    }
    for (const q of s.questions || []) {
      if ((q.type === 'radio' || q.type === 'checkbox') && (!q.options || !q.options.filter(o => o.trim()).length)) {
        alert(`Question "${q.label || 'Untitled question'}" needs at least one option.`);
        return;
      }
    }
  }

  const cleanedSections = _fbSections.map(s => ({
    id: s.id,
    title: s.title || '',
    description: s.description || '',
    questions: (s.questions || []).map(q => ({
      id: q.id, label: q.label, type: q.type, required: !!q.required,
      options: q.options || [],
      ...(q.type === 'radio' && q.branch && q.branch.enabled ? { branch: { enabled: true, map: q.branch.map || {} } } : {}),
    })),
    next_section: s.next_section || '',
    is_paid: !!s.is_paid,
    amount_paise: s.is_paid ? Math.round(Number(s.amount_rupees || 0) * 100) : null,
  }));

  const payload = { title, description: desc, sections: cleanedSections, is_open, target_email_question_id: _fbTargetEmailQId || null };
  const url = _fbMode === 'standalone'
    ? '/api/admin/forms/' + _fbFormId
    : '/api/admin/events/' + _fbEventId + '/form';
  if (_fbMode === 'event') payload.issues_ticket = issues_ticket;
  if (_fbMode === 'standalone') {
    const waEl = document.getElementById('fb-whatsapp-link');
    payload.whatsapp_group_link = waEl && waEl.value.trim() ? waEl.value.trim() : null;
  }

  btn.textContent = 'Saving…'; btn.disabled = true;
  try {
    const token = adminToken;
    const res = await fetch(url, {
      method: 'POST', credentials: 'include',
      headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token, 'X-CSRF-Token': _csrfToken || '' },
      body: JSON.stringify(payload)
    });
    if (res.ok) {
      btn.textContent = '✓ Saved'; btn.disabled = false;
      setTimeout(() => btn.textContent = 'Save Form', 2000);
      if (_fbMode === 'standalone') {
        document.getElementById('fb-title').textContent = title;
        if (typeof loadStandaloneFormsList === 'function') loadStandaloneFormsList();
      }
    } else {
      const err = await res.json().catch(() => ({}));
      alert('Error saving form: ' + (err.error || res.status));
      btn.textContent = 'Save Form'; btn.disabled = false;
    }
  } catch (e) {
    alert('Error saving form: ' + e.message);
    btn.textContent = 'Save Form'; btn.disabled = false;
  }
}

async function clearFormResponses() {
  if (_fbMode === 'event' && !_fbEventId) return;
  if (_fbMode === 'standalone' && !_fbFormId) return;
  if (!confirm(`Clear ALL responses for "${_fbEventTitle}"?\n\nThis frees up Supabase storage but cannot be undone. The form schema will be kept.`)) return;
  const btn = document.getElementById('fb-clear-btn');
  const origHtml = btn.innerHTML;
  btn.textContent = 'Clearing…'; btn.disabled = true;
  try {
    const token = adminToken;
    const url = _fbMode === 'standalone'
      ? '/api/admin/forms/' + _fbFormId + '/responses'
      : '/api/admin/events/' + _fbEventId + '/form/responses';
    const res = await fetch(url, {
      method: 'DELETE', credentials: 'include',
      headers: { 'Authorization': 'Bearer ' + token, 'X-CSRF-Token': _csrfToken || '' }
    });
    if (res.ok) {
      _fbResponseCount = 0;
      document.getElementById('fb-response-count').textContent = '0 responses';
      btn.textContent = '✓ Cleared';
      setTimeout(() => { btn.innerHTML = origHtml; btn.disabled = false; }, 2000);
    } else {
      const err = await res.json().catch(() => ({}));
      alert('Failed to clear responses: ' + (err.error || res.status));
      btn.innerHTML = origHtml; btn.disabled = false;
    }
  } catch(e) {
    alert('Error: ' + e.message);
    btn.innerHTML = origHtml; btn.disabled = false;
  }
}

async function deleteEntireForm() {
  if (_fbMode === 'event' && !_fbEventId) return;
  if (_fbMode === 'standalone' && !_fbFormId) return;
  const warnWhat = _fbMode === 'standalone' ? 'This deletes the shareable link too — it will stop working.' : 'This removes the form schema AND all responses permanently.';
  if (!confirm(`Delete the ENTIRE form for "${_fbEventTitle}"?\n\n${warnWhat} This frees up Supabase space and cannot be undone.`)) return;
  const btn = document.getElementById('fb-del-form-btn');
  const origHtml = btn.innerHTML;
  btn.textContent = 'Deleting…'; btn.disabled = true;
  try {
    const token = adminToken;
    const url = _fbMode === 'standalone'
      ? '/api/admin/forms/' + _fbFormId
      : '/api/admin/events/' + _fbEventId + '/form';
    const res = await fetch(url, {
      method: 'DELETE', credentials: 'include',
      headers: { 'Authorization': 'Bearer ' + token, 'X-CSRF-Token': _csrfToken || '' }
    });
    if (res.ok) {
      btn.textContent = '✓ Deleted';
      setTimeout(() => {
        closeFormBuilder();
        // Reset form builder state
        _fbSections = [];
        _fbQuestions = [];
        _fbResponseCount = 0;
        if (_fbMode === 'standalone' && typeof loadStandaloneFormsList === 'function') loadStandaloneFormsList();
      }, 1200);
    } else {
      const err = await res.json().catch(() => ({}));
      alert('Failed to delete form: ' + (err.error || res.status));
      btn.innerHTML = origHtml; btn.disabled = false;
    }
  } catch(e) {
    alert('Error: ' + e.message);
    btn.innerHTML = origHtml; btn.disabled = false;
  }
}

// ════════════════════════════════════════════════════════════════════════════
// RESPONSE VIEWER
// ════════════════════════════════════════════════════════════════════════════
let _fbResponsesCache = null; // cache fetched responses for download

async function openResponseViewer() {
  const viewer = document.getElementById('fb-resp-viewer');
  const body = document.getElementById('fb-rv-body');
  const countEl = document.getElementById('fb-rv-count');
  viewer.classList.add('open');
  // Responses Pro: always start on the Cards tab; Tickets tab is event-only
  _rpDs = null; rvTab('cards');
  const _tt = document.querySelector('#fb-rv-tabs [data-tab="tickets"]');
  if (_tt) _tt.style.display = _fbMode === 'standalone' ? 'none' : '';
  body.innerHTML = '<div class="fb-rv-loading">Loading responses…</div>';
  countEl.textContent = '';

  try {
    const token = adminToken;
    const formUrl = _fbMode === 'standalone' ? '/api/forms/' + _fbSlug : '/api/events/' + _fbEventId + '/form';
    const respUrl = _fbMode === 'standalone'
      ? '/api/admin/forms/' + _fbFormId + '/responses'
      : '/api/admin/events/' + _fbEventId + '/form/responses';
    const [formRes, respRes] = await Promise.all([
      fetch(formUrl),
      fetch(respUrl, { headers: { 'Authorization': 'Bearer ' + token } })
    ]);

    if (!respRes.ok) {
      body.innerHTML = '<div class="fb-rv-empty"><svg width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg><span>Failed to load responses.</span></div>';
      return;
    }

    const responses = await respRes.json();
    _fbResponsesCache = responses;

    let questions = _fbQuestions;
    if (formRes.ok) {
      const form = await formRes.json();
      questions = clientFlattenAllQuestions(form.questions);
    }

    countEl.textContent = responses.length + ' response' + (responses.length !== 1 ? 's' : '');

    if (!responses.length) {
      body.innerHTML = `<div class="fb-rv-empty">
        <svg width="36" height="36" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="18" height="18" rx="3"/><line x1="8" y1="9" x2="16" y2="9"/><line x1="8" y1="13" x2="13" y2="13"/></svg>
        <span>No responses yet</span>
      </div>`;
      return;
    }

    body.innerHTML = responses.map((r, i) => {
      let answers = {};
      try { answers = JSON.parse(r.answers || '{}'); } catch(e) {}
      const time = r.submitted_at ? new Date(r.submitted_at).toLocaleString('en-GB', { day:'numeric', month:'short', year:'numeric', hour:'2-digit', minute:'2-digit' }) : '';
      const isKfsPending = r.payment_status === 'pending' && String(r.razorpay_order_id || '').startsWith('kfs_');
      const pendingBadge = isKfsPending
        ? `<span style="display:inline-flex;align-items:center;gap:4px;padding:3px 9px;background:rgba(240,180,41,.1);border:1px solid rgba(240,180,41,.3);color:#f0b429;border-radius:20px;font-size:10.5px;font-weight:700" title="UTR ${String(r.razorpay_payment_id || '').replace('kfs_utr_', '')}">Pending verification · ₹${Math.round(r.amount_paise / 100).toLocaleString('en-IN')}</span>`
        : '';
      const pendingActions = isKfsPending
        ? `<button class="btn-sm" style="padding:2px 8px;font-size:10.5px" onclick="kfsPendingAct('${r.razorpay_order_id}','verify',this)">Verify</button><button class="btn-sm" style="padding:2px 8px;font-size:10.5px" onclick="kfsPendingAct('${r.razorpay_order_id}','reject',this)">Reject</button>`
        : '';
      const paidBadge = isKfsPending ? '' : r.amount_paise > 0
        ? `<span style="display:inline-flex;align-items:center;gap:4px;padding:3px 9px;background:rgba(52,199,89,.1);border:1px solid rgba(52,199,89,.25);color:#34c759;border-radius:20px;font-size:10.5px;font-weight:700" title="${r.razorpay_payment_id || ''}">₹${Math.round(r.amount_paise / 100).toLocaleString('en-IN')} paid</span>`
        : '';
      const editBadge = (r.edit_locked && _fbMode === 'event')
        ? `<span style="display:inline-flex;align-items:center;gap:4px;padding:3px 9px;background:rgba(240,180,41,.1);border:1px solid rgba(240,180,41,.3);color:#f0b429;border-radius:20px;font-size:10.5px;font-weight:700" title="${r.edited_at ? 'Edited ' + new Date(r.edited_at).toLocaleString('en-GB',{day:'numeric',month:'short',year:'numeric',hour:'2-digit',minute:'2-digit'}) : ''}">Edited — locked</span>
           <button class="btn-sm" style="padding:2px 8px;font-size:10.5px" onclick="adminResetEditLock('${r.id}', this)">Unlock</button>`
        : '';
      const answerRows = questions.map(q => {
        const val = answers[q.id] || answers[q.label] || '';
        const display = Array.isArray(val) ? val.join(', ') : String(val);
        if (!display) return '';
        return `<div class="fb-rv-answer">
          <div class="fb-rv-q">${q.label || q.id}</div>
          <div class="fb-rv-a">${display.replace(/</g,'&lt;').replace(/>/g,'&gt;')}</div>
        </div>`;
      }).filter(Boolean).join('');

      return `<div class="fb-rv-row">
        <div class="fb-rv-row-header">
          <div class="fb-rv-num">${i + 1}</div>
          <div style="display:flex;align-items:center;gap:8px">
            ${pendingBadge}
            ${pendingActions}
            ${paidBadge}
            ${editBadge}
            <div class="fb-rv-time">${time}</div>
          </div>
        </div>
        <div class="fb-rv-answers">${answerRows || '<div class="fb-rv-a" style="opacity:.4">No text answers</div>'}</div>
      </div>`;
    }).join('');

  } catch(e) {
    body.innerHTML = '<div class="fb-rv-empty"><span>Error: ' + e.message + '</span></div>';
  }
}

// KFS Pay pending entries: verify or reject from the response list (same endpoints as the Pending verification box).
async function kfsPendingAct(orderId, action, btn) {
  if (!orderId) return;
  if (action === 'reject' && !confirm('Reject this payment? The buyer gets a "payment could not be verified" mail and this entry is deleted.')) return;
  const label = action === 'verify' ? 'Verify' : 'Reject';
  if (btn) { btn.disabled = true; btn.textContent = action === 'verify' ? 'Verifying…' : 'Rejecting…'; }
  try {
    const out = await apiFetch('/api/admin/kfs-holds/' + encodeURIComponent(orderId) + '/' + action, 'POST', {});
    if (!out || out.error) throw new Error((out && out.error) || 'Could not update this payment');
    await new Promise(r => setTimeout(r, 1200)); // the gateway hook confirms the entry in the background
    openResponseViewer();
  } catch (e) {
    alert(e.message);
    if (btn) { btn.disabled = false; btn.textContent = label; }
  }
}

// Clears a response's one-time edit lock so the registrant can submit the
// "Edit My Registration" flow again. Requires the "events" admin section.
async function adminResetEditLock(responseId, btnEl) {
  if (!_fbEventId) return;
  if (btnEl) { btnEl.disabled = true; btnEl.textContent = '…'; }
  try {
    const res = await fetch('/api/admin/events/' + _fbEventId + '/form/responses/' + responseId + '/reset-edit-lock', {
      method: 'POST',
      headers: { 'Authorization': 'Bearer ' + adminToken },
    });
    if (!res.ok) { alert('Could not reset the edit lock. Please try again.'); if (btnEl) { btnEl.disabled = false; btnEl.textContent = 'Unlock'; } return; }
    openResponseViewer(); // refresh the list so the badge disappears
  } catch (e) {
    alert('Network error. Please try again.');
    if (btnEl) { btnEl.disabled = false; btnEl.textContent = 'Unlock'; }
  }
}

function closeResponseViewer() {
  _rpStop(); _rpSeq++;
  document.getElementById('fb-resp-viewer').classList.remove('open');
}

// ════════════════════════════════════════════════════════════════════════════
// RESPONSES PRO (admin) — tabs for the response viewer: Cards | Sheet | Summary
// | Tickets | Share.  Works for BOTH event forms and standalone forms.
// Server API: /api/admin/rp/:kind/:id/...   (kind = 'event' | 'form')
// ════════════════════════════════════════════════════════════════════════════
let _rpTab = 'cards', _rpDs = null, _rpGrid = null, _rpTimer = null, _rpLive = true, _rpBusy = false, _rpSeq = 0;

function _rpKind() { return _fbMode === 'standalone' ? 'form' : 'event'; }
function _rpId()   { return _fbMode === 'standalone' ? _fbFormId : _fbEventId; }
function _rpEsc(s) { return String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;' }[c])); }
function _rpLight() { return document.body.classList.contains('light-mode'); }
async function _rpFetch(path, opt) {
  opt = opt || {};
  const h = { 'Authorization': 'Bearer ' + adminToken };
  if (opt.body) h['Content-Type'] = 'application/json';
  if (opt.method && opt.method !== 'GET') h['X-CSRF-Token'] = _csrfToken || '';
  const r = await fetch('/api/admin/rp/' + path, { method: opt.method || 'GET', credentials: 'include', headers: h, body: opt.body ? JSON.stringify(opt.body) : undefined, cache: 'no-store' });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) throw Object.assign(new Error(d.error || ('HTTP ' + r.status)), { detail: d.detail });
  return d;
}
let _rpKS = null;   // live (editable) sheet instance — see /live-sheet.js
function _rpStop() { if (_rpTimer) { clearInterval(_rpTimer); _rpTimer = null; } if (_rpKS) { try { _rpKS.destroy(); } catch (e) {} _rpKS = null; } }
function _rpPane(name) { return document.getElementById('rp-pane-' + name); }

function rvTab(name) {
  _rpTab = name; _rpStop();
  document.querySelectorAll('#fb-rv-tabs .rp-tab').forEach(b => b.classList.toggle('on', b.dataset.tab === name));
  const cards = name === 'cards';
  document.getElementById('fb-rv-body').style.display = cards ? '' : 'none';
  document.getElementById('fb-rv-pro').style.display = cards ? 'none' : 'flex';
  ['sheet', 'summary', 'tickets', 'share'].forEach(n => { const p = _rpPane(n); if (p) p.style.display = (n === name) ? 'flex' : 'none'; });
  if (name === 'sheet') _rpOpenSheet();
  else if (name === 'summary') _rpOpenSummary();
  else if (name === 'tickets') _rpOpenTickets();
  else if (name === 'share') _rpOpenShare();
}
function rvTabClick(name) { rvTab(name); }

async function _rpLoadDs(force) {
  const k = _rpKind(), id = _rpId();
  const since = (!force && _rpDs && _rpDs.kind === k && String(_rpDs.id) === String(id)) ? _rpDs.version : '';
  const d = await _rpFetch(k + '/' + encodeURIComponent(id) + '/dataset' + (since ? '?since=' + encodeURIComponent(since) : ''));
  if (d.unchanged) return { ds: _rpDs, changed: false };
  _rpDs = d;
  const c = document.getElementById('fb-rv-count');
  if (c) c.textContent = d.rows.length + ' response' + (d.rows.length !== 1 ? 's' : '');
  return { ds: d, changed: true };
}

// ── SHEET ───────────────────────────────────────────────────────────────────
function _rpLoadLive() {
  if (window.KFSLive) return Promise.resolve();
  return new Promise((res, rej) => {
    const s = document.createElement('script');
    s.src = '/live-sheet.js?t=' + Math.floor(Date.now() / 300000);
    s.onload = res; s.onerror = () => rej(new Error('live-sheet.js failed to load'));
    document.head.appendChild(s);
  });
}
// Editable, real-time, Google-Sheets-style sheet. Admins always edit; viewers/editors use the share link.
async function _rpOpenSheet() {
  const pane = _rpPane('sheet'), seq = ++_rpSeq;
  pane.innerHTML = '<div class="fb-rv-loading">Opening live sheet…</div>';
  try { await _rpLoadLive(); } catch (e) { return _rpOpenSheetLegacy(); }
  if (seq !== _rpSeq || _rpTab !== 'sheet') return;
  pane.innerHTML = '<div id="rp-ks" class="rp-grid" style="padding:0"></div>';
  _rpKS = KFSLive.mount(document.getElementById('rp-ks'), {
    kind: _rpKind(), id: _rpId(), light: _rpLight(),
    admin: { headers: () => ({ 'Authorization': 'Bearer ' + adminToken, 'X-CSRF-Token': _csrfToken || '' }) },
    onShare: () => rvTab('share'),
  });
}

// Previous read-only grid — only used if /live-sheet.js can't be loaded.
async function _rpOpenSheetLegacy() {
  const pane = _rpPane('sheet');
  if (!window.KFSSheetGrid) { pane.innerHTML = '<div class="fb-rv-empty"><span>Sheet engine not loaded (sheet-view.js). Hard-refresh the page.</span></div>'; return; }
  pane.innerHTML =
    '<div class="rp-bar">' +
      '<input class="rp-in" id="rp-q" placeholder="Search all columns…" autocomplete="off">' +
      '<label class="rp-chk"><input type="checkbox" id="rp-live" ' + (_rpLive ? 'checked' : '') + '> <span class="rp-dot"></span> Live</label>' +
      '<span class="rp-mut" id="rp-stamp"></span><span style="flex:1"></span>' +
      '<button class="rp-btn" id="rp-refresh">Refresh</button>' +
      '<button class="rp-btn" id="rp-csv">CSV</button>' +
      '<button class="rp-btn" id="rp-xlsx">Excel</button>' +
    '</div><div id="rp-grid" class="rp-grid"></div>';
  _rpGrid = KFSSheetGrid.mount(document.getElementById('rp-grid'), { light: _rpLight() });
  const stamp = document.getElementById('rp-stamp');
  const seq = ++_rpSeq;
  const load = async (force) => {
    if (_rpBusy || seq !== _rpSeq) return; _rpBusy = true;
    try {
      const r = await _rpLoadDs(force);
      if (seq !== _rpSeq) return;
      if (r.changed) _rpGrid.setData(KFSSheetGrid.prepare(r.ds, { admin: true }));
      stamp.textContent = r.ds.rows.length + ' rows · updated ' + new Date().toLocaleTimeString('en-GB');
    } catch (e) { stamp.textContent = 'Error: ' + e.message; }
    finally { _rpBusy = false; }
  };
  await load(true);
  const setTimer = () => { _rpStop(); if (_rpLive) _rpTimer = setInterval(() => { if (!document.hidden && _rpTab === 'sheet') load(false); }, 5000); };
  setTimer();
  document.getElementById('rp-live').addEventListener('change', e => { _rpLive = e.target.checked; setTimer(); });
  document.getElementById('rp-q').addEventListener('input', e => _rpGrid.setQuery(e.target.value));
  document.getElementById('rp-refresh').addEventListener('click', () => load(true));
  const exp = (kind) => {
    const v = _rpGrid.getView(); if (!v.rows.length) return;
    const name = (_rpDs.title || 'responses').replace(/[^\w\- ]+/g, '').trim().replace(/\s+/g, '_') + '_' + new Date().toISOString().slice(0, 10);
    if (kind === 'csv') { KFSSheetGrid.download(name + '.csv', KFSSheetGrid.toCSV(v.columns, v.rows)); return; }
    if (typeof XLSX === 'undefined') { KFSSheetGrid.download(name + '.csv', KFSSheetGrid.toCSV(v.columns, v.rows)); return; }
    const head = ['#'].concat(v.columns.map(c => c.label));
    const aoa = [head].concat(v.rows.map(r => [r.n].concat(v.columns.map(c => { const x = r.values[c.id]; return x == null ? '' : x; }))));
    const ws = XLSX.utils.aoa_to_sheet(aoa);
    ws['!cols'] = head.map((h, i) => ({ wch: Math.min(40, Math.max(8, String(h).length + 2, ...v.rows.slice(0, 100).map(r => String(i ? (r.values[v.columns[i - 1].id] || '') : r.n).length + 1))) }));
    const wb = XLSX.utils.book_new(); XLSX.utils.book_append_sheet(wb, ws, 'Responses'); XLSX.writeFile(wb, name + '.xlsx');
  };
  document.getElementById('rp-csv').addEventListener('click', () => exp('csv'));
  document.getElementById('rp-xlsx').addEventListener('click', () => exp('xlsx'));
}

// ── SUMMARY (Google-Forms style) ────────────────────────────────────────────
async function _rpOpenSummary() {
  const pane = _rpPane('summary');
  pane.innerHTML = '<div class="fb-rv-loading">Building summary…</div>';
  let ds;
  try { ds = (await _rpLoadDs(true)).ds; } catch (e) { pane.innerHTML = '<div class="fb-rv-empty"><span>' + _rpEsc(e.message) + '</span></div>'; return; }
  const rows = ds.rows, n = rows.length;
  if (!n) { pane.innerHTML = '<div class="fb-rv-empty"><span>No responses yet</span></div>'; return; }
  const now = Date.now(), day = 86400000;
  const last24 = rows.filter(r => r.submitted_at && now - new Date(r.submitted_at) < day).length;
  const paid = rows.reduce((a, r) => a + (r.paid || 0), 0);
  const emailCols = ds.columns.filter(c => c.type === 'email' || /e[\s-]?mail/i.test(c.label));
  const seen = new Map(); let dupes = 0;
  if (emailCols.length) rows.forEach(r => {
    const e = String(r.values[emailCols[0].id] || '').trim().toLowerCase(); if (!e) return;
    if (seen.has(e)) dupes++; else seen.set(e, 1);
  });
  // per-day timeline
  const byDay = {};
  rows.forEach(r => { if (!r.submitted_at) return; const k = new Date(r.submitted_at).toLocaleDateString('en-CA'); byDay[k] = (byDay[k] || 0) + 1; });
  const days = Object.keys(byDay).sort(), maxD = Math.max(1, ...days.map(k => byDay[k]));
  const tl = days.slice(-30).map(k => '<div class="rp-tl" title="' + _rpEsc(k) + ': ' + byDay[k] + '"><i style="height:' + Math.max(4, Math.round(byDay[k] / maxD * 56)) + 'px"></i><span>' + k.slice(5) + '</span></div>').join('');
  let html =
    '<div class="rp-stats">' +
      '<div class="rp-stat"><b>' + n + '</b><span>Total</span></div>' +
      '<div class="rp-stat"><b>' + last24 + '</b><span>Last 24h</span></div>' +
      (emailCols.length ? '<div class="rp-stat"><b>' + seen.size + '</b><span>Unique emails</span></div><div class="rp-stat ' + (dupes ? 'warn' : '') + '"><b>' + dupes + '</b><span>Repeat submissions</span></div>' : '') +
      (paid ? '<div class="rp-stat"><b>₹' + paid.toLocaleString('en-IN') + '</b><span>Collected</span></div>' : '') +
    '</div>' +
    '<div class="rp-card"><div class="rp-q">Responses over time</div><div class="rp-tls">' + tl + '</div></div>';
  ds.columns.forEach(c => {
    const vals = rows.map(r => r.values[c.id]).filter(v => v !== undefined && v !== null && String(v).trim() !== '');
    const opts = (c.options || []);
    if (opts.length && opts.length <= 30) {
      const counts = {}; opts.forEach(o => counts[o] = 0); let other = 0;
      vals.forEach(v => {
        const s = String(v); let hit = false;
        if (counts[s] !== undefined) { counts[s]++; hit = true; }
        else s.split(/\s*,\s*/).forEach(t => { if (counts[t] !== undefined) { counts[t]++; hit = true; } });
        if (!hit) other++;
      });
      const entries = Object.entries(counts); if (other) entries.push(['Other', other]);
      const mx = Math.max(1, ...entries.map(e => e[1]));
      html += '<div class="rp-card"><div class="rp-q">' + _rpEsc(c.label) + '</div><div class="rp-mut">' + vals.length + ' response' + (vals.length !== 1 ? 's' : '') + '</div>' +
        entries.map(([k, v]) => '<div class="rp-bar-row"><div class="rp-bl" title="' + _rpEsc(k) + '">' + _rpEsc(k) + '</div><div class="rp-bt"><i style="width:' + (v / mx * 100) + '%"></i></div><div class="rp-bv">' + v + ' <small>' + Math.round(v / (vals.length || 1) * 100) + '%</small></div></div>').join('') + '</div>';
    } else {
      const freq = {}; vals.forEach(v => { const k = String(v).trim().toLowerCase(); freq[k] = (freq[k] || 0) + 1; });
      const uniq = Object.keys(freq).length;
      const top = Object.entries(freq).sort((a, b) => b[1] - a[1]).slice(0, 5);
      const recent = vals.slice(-4).reverse();
      html += '<div class="rp-card"><div class="rp-q">' + _rpEsc(c.label) + '</div><div class="rp-mut">' + vals.length + ' response' + (vals.length !== 1 ? 's' : '') + ' · ' + uniq + ' unique</div>' +
        (uniq < vals.length && top[0][1] > 1 ? '<div class="rp-mut" style="margin-top:6px">Most common</div>' + top.filter(t => t[1] > 1).map(([k, v]) => '<div class="rp-txt">' + _rpEsc(k.length > 90 ? k.slice(0, 90) + '…' : k) + ' <small>×' + v + '</small></div>').join('') : recent.map(v => '<div class="rp-txt">' + _rpEsc(String(v).length > 120 ? String(v).slice(0, 120) + '…' : v) + '</div>').join('')) + '</div>';
    }
  });
  pane.innerHTML = '<div class="rp-scroll">' + html + '</div>';
}

// ── TICKETS (form responses vs scanner) ─────────────────────────────────────
async function _rpOpenTickets() {
  const pane = _rpPane('tickets');
  if (_fbMode === 'standalone') { pane.innerHTML = '<div class="fb-rv-empty"><span>Tickets/scanner apply to event forms only.</span></div>'; return; }
  pane.innerHTML = '<div class="fb-rv-loading">Comparing responses with scanner tickets…</div>';
  try {
    const d = await _rpFetch('event/' + encodeURIComponent(_fbEventId) + '/reconcile');
    const c = d.counts;
    const list = (title, arr, cols, tone) => !arr.length ? '' :
      '<details class="rp-card"><summary class="rp-q ' + (tone || '') + '">' + title + ' <small>(' + arr.length + ')</small></summary><div class="rp-tbl-w"><table class="rp-tbl"><thead><tr>' +
      cols.map(x => '<th>' + x[1] + '</th>').join('') + '</tr></thead><tbody>' +
      arr.slice(0, 300).map(r => '<tr>' + cols.map(x => '<td>' + _rpEsc(r[x[0]] == null ? '' : r[x[0]]) + '</td>').join('') + '</tr>').join('') +
      '</tbody></table>' + (arr.length > 300 ? '<div class="rp-mut">Showing first 300</div>' : '') + '</div></details>';
    const fixable = c.missing_ticket + c.bad_names;
    pane.innerHTML = '<div class="rp-scroll">' +
      '<div class="rp-stats">' +
        '<div class="rp-stat"><b>' + c.responses + '</b><span>Form responses</span></div>' +
        '<div class="rp-stat"><b>' + c.registrations + '</b><span>Scanner tickets</span></div>' +
        '<div class="rp-stat ' + (c.missing_ticket ? 'bad' : '') + '"><b>' + c.missing_ticket + '</b><span>Missing tickets</span></div>' +
        '<div class="rp-stat ' + (c.duplicates ? 'warn' : '') + '"><b>' + c.duplicates + '</b><span>Repeat submits</span></div>' +
        '<div class="rp-stat ' + (c.no_email ? 'warn' : '') + '"><b>' + c.no_email + '</b><span>No email</span></div>' +
        '<div class="rp-stat"><b>' + c.orphans + '</b><span>Tickets w/o response</span></div>' +
      '</div>' +
      '<div class="rp-card"><div class="rp-q">Why the numbers differ</div>' + d.explain.map(x => '<div class="rp-txt">• ' + _rpEsc(x) + '</div>').join('') + '</div>' +
      '<div class="rp-card"><div class="rp-q">Fix it</div><div class="rp-mut" style="margin-bottom:10px">Creates a scanner ticket for every real person who submitted but has none yet' + (c.bad_names ? ', and repairs ' + c.bad_names + ' ticket name(s) that show an email instead of a name' : '') + '. Existing tickets are never touched or duplicated.</div>' +
        '<div style="display:flex;gap:8px;flex-wrap:wrap"><button class="rp-btn pri" id="rp-sync" ' + (fixable ? '' : 'disabled') + '>Create missing tickets</button>' +
        '<button class="rp-btn" id="rp-sync-mail" ' + (c.missing_ticket ? '' : 'disabled') + '>Create + email QR tickets</button>' +
        '<button class="rp-btn" id="rp-recheck">Re-check</button></div><div class="rp-mut" id="rp-sync-out" style="margin-top:8px"></div></div>' +
      list('Submitted but NO ticket', d.missing, [['name','Name'],['email','Email'],['phone','Phone'],['roll_no','Roll'],['submitted_at','Submitted']], 'bad') +
      list('Repeat submissions (same email)', d.duplicates, [['name','Name'],['email','Email'],['submitted_at','Submitted']], 'warn') +
      list('Responses without a usable email', d.no_email, [['name','Name'],['phone','Phone'],['submitted_at','Submitted']], 'warn') +
      list('Tickets with no form response', d.orphans, [['name','Name'],['email','Email'],['checked_in','Checked in'],['created_at','Created']]) +
      '</div>';
    const out = document.getElementById('rp-sync-out');
    const run = async (send) => {
      if (!confirm(send ? 'Create missing tickets AND email each person their QR ticket?' : 'Create missing scanner tickets (no emails sent)?')) return;
      out.textContent = 'Working…';
      try {
        const r = await _rpFetch('event/' + encodeURIComponent(_fbEventId) + '/reconcile/sync', { method: 'POST', body: { send_tickets: !!send } });
        out.textContent = 'Done — created ' + r.created + ', already existed ' + r.already_existed + ', emailed ' + r.emailed + ', names fixed ' + r.names_fixed + (r.failed.length ? ', FAILED ' + r.failed.length : '') + '.';
        setTimeout(_rpOpenTickets, 1800);
      } catch (e) { out.textContent = 'Error: ' + e.message; }
    };
    const a = document.getElementById('rp-sync'), b = document.getElementById('rp-sync-mail');
    if (a) a.addEventListener('click', () => run(false));
    if (b) b.addEventListener('click', () => run(true));
    document.getElementById('rp-recheck').addEventListener('click', _rpOpenTickets);
  } catch (e) { pane.innerHTML = '<div class="fb-rv-empty"><span>' + _rpEsc(e.message) + '</span></div>'; }
}

// ── SHARE (secure read-only live links) ─────────────────────────────────────
async function _rpOpenShare() {
  const pane = _rpPane('share');
  pane.innerHTML = '<div class="fb-rv-loading">Loading…</div>';
  let ds;
  try { ds = (await _rpLoadDs(false)).ds; } catch (e) { pane.innerHTML = '<div class="fb-rv-empty"><span>' + _rpEsc(e.message) + '</span></div>'; return; }
  pane.innerHTML = '<div class="rp-scroll">' +
    '<div class="rp-card"><div class="rp-q">Create a live sheet link</div>' +
    '<div class="rp-mut" style="margin-bottom:10px">Anyone with the link sees the sheet update live (view only). To let specific people edit, open the Live Sheet tab, choose Access and add their name and password. They unlock editing on this same link. The link is random, stored hashed, expires automatically, and can be revoked any time.</div>' +
    '<div class="rp-form">' +
      '<label>Label<input class="rp-in" id="rp-sh-label" maxlength="80" placeholder="e.g. Volunteers view"></label>' +
      '<label>Expires in<select class="rp-in" id="rp-sh-exp"><option value="24">24 hours</option><option value="72" selected>3 days</option><option value="168">7 days</option><option value="720">30 days</option><option value="2160">90 days</option></select></label>' +
      '<label>PIN (optional, 4–8 digits)<input class="rp-in" id="rp-sh-pin" inputmode="numeric" maxlength="8" placeholder="none"></label>' +
    '</div>' +
    '<label class="rp-chk"><input type="checkbox" id="rp-sh-mask" checked> Mask emails &amp; phones (ab***@gmail.com, 98****21)</label>' +
    '<label class="rp-chk"><input type="checkbox" id="rp-sh-dl" checked> Allow Excel download</label>' +
    '<div class="rp-mut" style="margin:8px 0 4px">Columns visible to viewers (untick to hide):</div>' +
    '<div class="rp-cols">' + ds.columns.map(c => '<label class="rp-chk"><input type="checkbox" class="rp-sh-col" value="' + _rpEsc(c.id) + '" checked> ' + _rpEsc(c.label) + '</label>').join('') + '</div>' +
    '<div style="margin-top:12px"><button class="rp-btn pri" id="rp-sh-make">Create link</button> <span class="rp-mut" id="rp-sh-out"></span></div>' +
    '<div id="rp-sh-new"></div></div>' +
    '<div class="rp-card"><div class="rp-q">Existing links</div><div id="rp-sh-list" class="rp-mut">Loading…</div></div>' +
    '<div class="rp-card" id="rp-sh-views" style="display:none"></div></div>';
  const listEl = document.getElementById('rp-sh-list');
  const refresh = async () => {
    try {
      const rows = await _rpFetch(_rpKind() + '/' + encodeURIComponent(_rpId()) + '/shares');
      if (!rows.length) { listEl.textContent = 'No links yet.'; return; }
      listEl.innerHTML = '<div class="rp-tbl-w"><table class="rp-tbl"><thead><tr><th>Label</th><th>By</th><th>Expires</th><th>Views</th><th>Status</th><th></th></tr></thead><tbody>' +
        rows.map(r => {
          const dead = r.revoked_at ? 'Revoked' : (new Date(r.expires_at) < new Date() ? 'Expired' : 'Active');
          return '<tr><td>' + _rpEsc(r.title || '—') + (r.has_pin ? ' <span class="rp-mut">(PIN)</span>' : '') + (r.mask_pii ? ' · masked' : '') + '</td><td>' + _rpEsc(r.created_by_name || '') + '</td><td>' + _rpEsc(new Date(r.expires_at).toLocaleString('en-GB', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' })) + '</td><td>' + (r.view_count || 0) + '</td><td>' + dead + '</td><td>' +
            '<button class="rp-btn" data-vw="' + _rpEsc(r.id) + '" data-vt="' + _rpEsc(r.title || 'link') + '">Viewers</button> ' +
            (dead === 'Active' ? '<button class="rp-btn" data-rev="' + _rpEsc(r.id) + '">Revoke</button>' : '') + '</td></tr>';
        }).join('') + '</tbody></table></div><div class="rp-mut" style="margin-top:6px">The full URL is shown only once, at creation. Lost it? Revoke and create a new one.</div>';
      listEl.querySelectorAll('[data-vw]').forEach(b => b.addEventListener('click', async () => {
        const box = document.getElementById('rp-sh-views');
        box.style.display = 'block'; box.innerHTML = '<div class="rp-mut">Loading viewers…</div>';
        try {
          const v = await _rpFetch(_rpKind() + '/shares/' + b.dataset.vw + '/views');
          box.innerHTML = '<div class="rp-q">Who opened “' + _rpEsc(b.dataset.vt) + '”</div>' + (!v.length ? '<div class="rp-mut">Nobody has opened this link yet.</div>' :
            '<div class="rp-tbl-w"><table class="rp-tbl"><thead><tr><th>When</th><th>IP address</th><th>Browser</th><th>Device</th><th>OS</th></tr></thead><tbody>' +
            v.map(x => '<tr title="' + _rpEsc(x.user_agent || '') + '"><td>' + _rpEsc(new Date(x.viewed_at).toLocaleString('en-GB', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' })) + '</td><td>' + _rpEsc(x.ip) + '</td><td>' + _rpEsc(x.browser) + '</td><td>' + _rpEsc(x.device) + '</td><td>' + _rpEsc(x.os) + '</td></tr>').join('') +
            '</tbody></table></div><div class="rp-mut" style="margin-top:6px">Same person re-opening within 10 minutes counts once. Latest 200 shown.</div>');
        } catch (e) { box.innerHTML = '<div class="rp-mut">' + _rpEsc(e.message) + (e.detail ? ' — ' + _rpEsc(e.detail) : '') + '</div>'; }
      }));
      listEl.querySelectorAll('[data-rev]').forEach(b => b.addEventListener('click', async () => {
        if (!confirm('Revoke this link? Viewers lose access immediately.')) return;
        try { await _rpFetch(_rpKind() + '/shares/' + b.dataset.rev, { method: 'DELETE' }); refresh(); } catch (e) { alert(e.message); }
      }));
    } catch (e) { listEl.textContent = e.message + (e.detail ? ' — ' + e.detail : ''); }
  };
  refresh();
  document.getElementById('rp-sh-make').addEventListener('click', async () => {
    const out = document.getElementById('rp-sh-out'), nw = document.getElementById('rp-sh-new');
    out.textContent = 'Creating…'; nw.innerHTML = '';
    try {
      const hidden = [...pane.querySelectorAll('.rp-sh-col')].filter(x => !x.checked).map(x => x.value);
      const r = await _rpFetch(_rpKind() + '/' + encodeURIComponent(_rpId()) + '/shares', { method: 'POST', body: {
        label: document.getElementById('rp-sh-label').value.trim(), expires_in_hours: +document.getElementById('rp-sh-exp').value,
        pin: document.getElementById('rp-sh-pin').value.trim() || undefined, mask_pii: document.getElementById('rp-sh-mask').checked,
        allow_download: document.getElementById('rp-sh-dl').checked, hidden_columns: hidden } });
      out.textContent = '';
      nw.innerHTML = '<div class="rp-linkbox"><input class="rp-in" readonly value="' + _rpEsc(r.url) + '" id="rp-sh-url"><button class="rp-btn pri" id="rp-sh-copy">Copy</button><a class="rp-btn" href="' + _rpEsc(r.url) + '" target="_blank" rel="noopener">Open</a></div><div class="rp-mut">Copy it now — it will not be shown again.' + (r.has_pin ? ' Share the PIN separately.' : '') + '</div>';
      document.getElementById('rp-sh-copy').addEventListener('click', () => { const i = document.getElementById('rp-sh-url'); i.select(); (navigator.clipboard ? navigator.clipboard.writeText(i.value) : Promise.reject()).catch(() => document.execCommand('copy')); document.getElementById('rp-sh-copy').textContent = 'Copied'; });
      refresh();
    } catch (e) { out.textContent = e.message + (e.detail ? ' — ' + e.detail : ''); }
  });
}


async function downloadFormResponsesFromViewer() {
  const btn = document.getElementById('fb-rv-dl-btn');
  const origHtml = btn.innerHTML;
  btn.textContent = 'Loading…'; btn.disabled = true;
  try {
    await downloadFormResponses();
  } finally {
    btn.innerHTML = origHtml; btn.disabled = false;
  }
}

async function downloadFormResponses() {
  if (_fbMode === 'event' && !_fbEventId) return;
  if (_fbMode === 'standalone' && !_fbFormId) return;
  const btn = document.getElementById('fb-dl-btn');
  btn.textContent = 'Loading…'; btn.disabled = true;

  try {
    const formUrl = _fbMode === 'standalone' ? '/api/forms/' + _fbSlug : '/api/events/' + _fbEventId + '/form';
    const respUrl = _fbMode === 'standalone'
      ? '/api/admin/forms/' + _fbFormId + '/responses'
      : '/api/admin/events/' + _fbEventId + '/form/responses';
    const [formRes, respRes] = await Promise.all([
      fetch(formUrl),
      fetch(respUrl, { headers: { 'Authorization': 'Bearer ' + adminToken } })
    ]);

    if (!respRes.ok) { alert('Failed to load responses'); return; }
    const responses = await respRes.json();

    if (!responses.length) { alert('No responses yet.'); return; }

    // Parse form questions for headers
    let questions = _fbQuestions;
    if (formRes.ok) {
      const form = await formRes.json();
      questions = clientFlattenAllQuestions(form.questions);
    }

    // Build CSV
    const headers = ['#', 'Submitted At', ...questions.map(q => q.label || q.id), 'Amount Paid (₹)', 'Payment ID', 'Paid At'];
    const rows = responses.map((r, i) => {
      let answers = {};
      try { answers = JSON.parse(r.answers || '{}'); } catch(e){}
      return [
        i + 1,
        new Date(r.submitted_at).toLocaleString(),
        ...questions.map(q => {
          const val = answers[q.id] || answers[q.label] || '';
          if (Array.isArray(val)) return val.join(', ');
          return String(val);
        }),
        r.amount_paise > 0 ? Math.round(r.amount_paise / 100) : '',
        r.razorpay_payment_id || '',
        r.payment_verified_at ? new Date(r.payment_verified_at).toLocaleString() : '',
      ];
    });

    // Generate XLSX using SheetJS if available, otherwise CSV
    if (window.XLSX) {
      const wsData = [headers, ...rows];
      const ws = XLSX.utils.aoa_to_sheet(wsData);
      // Column widths
      ws['!cols'] = headers.map((h,i) => ({ wch: i===0?5:i===1?20:Math.max(h.length+4, 16) }));
      const wb = XLSX.utils.book_new();
      XLSX.utils.book_append_sheet(wb, ws, 'Responses');
      XLSX.writeFile(wb, (_fbEventTitle||'event').replace(/[^a-z0-9]/gi,'_') + '_responses.xlsx');
    } else {
      // Fallback to CSV
      const escape = v => `"${String(v).replace(/"/g,'""')}"`;
      const csv = [headers, ...rows].map(row => row.map(escape).join(',')).join('\n');
      const blob = new Blob([csv], { type: 'text/csv' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url; a.download = (_fbEventTitle||'event').replace(/[^a-z0-9]/gi,'_') + '_responses.csv';
      a.click(); URL.revokeObjectURL(url);
    }
  } catch(e) {
    alert('Download failed: ' + e.message);
  } finally {
    btn.innerHTML = `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg> Responses`;
    btn.disabled = false;
  }
}

// ════════════════════════════════════════════════════════════════════════════
// REGISTRATION FORM (Public)
// ════════════════════════════════════════════════════════════════════════════
// Which public form-filling flow is currently active — 'event' (the modal
// overlay, tied to an event) or 'standalone' (the full-page /forms/:slug
// filler). Shared field renderers (buildRegField/previewRegImage) check this
// to route image uploads and error-clearing to the right flow's own state.
let _activeRegFormMode = 'event';
let _rfEventId = null;
let _rfEventTitle = '';
let _rfEventDate = '';
let _rfEventTime = '';
let _rfEventLocation = '';
let _rfForm = null;
let _rfImageFiles = {};
let _rfSections = [];
let _rfCurrentSectionId = null;
let _rfAnswers = {};   // persists across Back/Next so re-visited sections keep prior input
let _rfHistory = [];   // stack of previously visited section ids, for the Back button
let _rfPaymentInfo = null; // razorpay order/payment/signature, once paid — carried forward in
                            // case a paid section is followed by further (free) sections

// Safe wrappers — look up event from registry to avoid apostrophe/quote issues in onclick
function openEventFormById(eventId) {
  const e = (window._eventRegistry || {})[eventId];
  if (!e) return;
  openEventForm(e.id, e.title, e.event_date || '', e.event_time || '', e.location || '', e.location_link || '', e.whatsapp_group_link || '');
}
function shareEventById(eventId) {
  const e = (window._eventRegistry || {})[eventId];
  if (!e) return;
  const dateStr = e.event_date
    ? new Date(e.event_date).toLocaleDateString('en-IN', { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric' })
    : '';
  // If this event has an open registration form (Register button showing), share a
  // direct link straight to that form — like a Google Forms link — instead of just
  // a link to the events page.
  shareEventCard(e.id, e.title, dateStr, e.venue || e.location || '', !!e.is_upcoming);
}

// Share button living inside the registration form modal itself — always links
// straight to the form currently being filled out (Google Forms-style share link).
function shareCurrentRegForm() {
  if (!_rfEventId) return;
  const dateStr = _rfEventDate
    ? new Date(_rfEventDate).toLocaleDateString('en-IN', { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric' })
    : '';
  shareEventCard(_rfEventId, _rfEventTitle, dateStr, _rfEventLocation, true);
}

async function openEventForm(eventId, eventTitle, eventDate='', eventTime='', eventLocation='', eventLocationLink='', eventWhatsappLink='') {
  _activeRegFormMode = 'event';
  _rfEventId = eventId;
  _rfEventTitle = eventTitle;
  _rfEventDate = eventDate;
  _rfEventTime = eventTime;
  _rfEventLocation = eventLocation;
  window._rfEventLocationLink = eventLocationLink;
  window._rfEventWhatsappLink = eventWhatsappLink;
  _rfForm = null;
  _rfImageFiles = {};
  _rfSections = [];
  _rfCurrentSectionId = null;
  _rfAnswers = {};
  _rfHistory = [];
  _rfPaymentInfo = null;
  _rfPaidSectionId = null;

  document.getElementById('rf-event-label').textContent = eventTitle;
  document.getElementById('rf-title').textContent = 'Registration';
  document.getElementById('rf-desc').textContent = '';
  document.getElementById('rf-body').innerHTML = '<div style="padding:40px;text-align:center;color:var(--grey);font-size:14px">Loading form…</div>';
  document.getElementById('rf-submit-row').style.display = 'flex';
  document.getElementById('rf-progress').style.display = 'none';
  document.getElementById('rf-fee-note').style.display = 'none';
  document.getElementById('rf-back-btn').style.display = 'none';
  document.getElementById('reg-form-overlay').classList.add('open');
  // Fresh registration session — T&C must be re-accepted.
  const tcCb = document.getElementById('rf-tc-checkbox');
  if (tcCb) { tcCb.checked = false; tcCb.classList.remove('shake'); }
  const tcErr = document.getElementById('rf-tc-error');
  if (tcErr) tcErr.classList.remove('visible');
  const tcRow = document.getElementById('rf-tc-row');
  if (tcRow) tcRow.classList.remove('visible');
  const banner0 = document.getElementById('rf-test-mode-banner');
  if (banner0) banner0.remove();

  const res = await fetch('/api/events/' + eventId + '/form');
  if (!res.ok) {
    document.getElementById('rf-body').innerHTML = '<div style="padding:40px;text-align:center;color:var(--grey)">No registration form available for this event.</div>';
    document.getElementById('rf-submit-row').style.display = 'none';
    return;
  }
  const form = await res.json();
  if (!form.is_open) {
    document.getElementById('rf-body').innerHTML = '<div style="padding:40px;text-align:center;color:var(--grey)">Registrations are currently closed.</div>';
    document.getElementById('rf-submit-row').style.display = 'none';
    return;
  }

  _rfForm = form;
  const { sections } = clientParseFormSchema(form.questions);
  _rfSections = sections;
  _rfCurrentSectionId = sections[0] ? sections[0].id : null;

  document.getElementById('rf-title').textContent = form.title || eventTitle + ' Registration';
  document.getElementById('rf-desc').textContent = form.description || '';

  renderRFCurrentSection();
}

function rfGetCurrentSection() {
  return _rfSections.find(s => s.id === _rfCurrentSectionId) || null;
}

// True only when we can be CERTAIN the section leads straight to submission
// without needing an answer first (i.e. it has no branching question). Used
// only to choose the button's label ahead of time — the actual outcome is
// always recomputed for real once the section is answered and submitted.
function rfPeekIsTerminal(section) {
  const hasBranch = (section.questions || []).some(q => q.type === 'radio' && q.branch && q.branch.enabled);
  if (hasBranch) return false;
  if (section.next_section === '__submit__') return true;
  if (section.next_section) return false;
  const idx = _rfSections.findIndex(s => s.id === section.id);
  return !(idx >= 0 && idx + 1 < _rfSections.length);
}

function updateRFPrimaryButton() {
  const section = rfGetCurrentSection();
  const btn = document.getElementById('rf-submit-btn');
  const feeNote = document.getElementById('rf-fee-note');
  const tcRow = document.getElementById('rf-tc-row');
  if (!section || !btn) return;
  btn.disabled = false;
  const isPaidSection = section.is_paid && Number(section.amount_paise) > 0;
  // T&C consent row + compulsory checkbox only ever appears on a paid step —
  // free sections don't need it.
  if (tcRow) tcRow.classList.toggle('visible', !!isPaidSection);
  if (isPaidSection) {
    const rupees = Math.round(Number(section.amount_paise) / 100);
    btn.innerHTML = `Pay ₹${rupees.toLocaleString('en-IN')} &amp; Continue <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><line x1="5" y1="12" x2="19" y2="12"/><polyline points="12 5 19 12 12 19"/></svg>`;
    feeNote.style.display = 'block';
    feeNote.innerHTML = `A payment of <strong>₹${rupees.toLocaleString('en-IN')}</strong> is required to complete this step.`;
  } else {
    feeNote.style.display = 'none';
    const isTerminal = rfPeekIsTerminal(section);
    btn.innerHTML = isTerminal
      ? 'Submit <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><line x1="5" y1="12" x2="19" y2="12"/><polyline points="12 5 19 12 12 19"/></svg>'
      : 'Next <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><line x1="5" y1="12" x2="19" y2="12"/><polyline points="12 5 19 12 12 19"/></svg>';
  }
}

function renderRFCurrentSection() {
  const section = rfGetCurrentSection();
  if (!section) return;
  document.getElementById('rf-body').innerHTML = (section.questions || []).map(q => buildRegField(q)).join('');
  restoreRFAnswersIntoDom(section.questions || []);

  const descEl = document.getElementById('rf-desc');
  if (descEl) descEl.textContent = section.description || (_rfHistory.length ? '' : (_rfForm?.description || ''));

  // Progress dots — shows progress along the path taken so far. Branching
  // means the total section count can vary, so this reflects steps-so-far
  // rather than a fixed denominator.
  const progressEl = document.getElementById('rf-progress');
  const stepsSoFar = [..._rfHistory, _rfCurrentSectionId];
  if (_rfSections.length > 1) {
    progressEl.style.display = 'flex';
    progressEl.innerHTML = stepsSoFar.map((id, i) =>
      `<div class="reg-progress-dot ${i < stepsSoFar.length - 1 ? 'done' : 'current'}"></div>`
    ).join('');
  } else {
    progressEl.style.display = 'none';
  }

  document.getElementById('rf-back-btn').style.display = _rfHistory.length ? 'inline-flex' : 'none';
  updateRFPrimaryButton();

  const errEl = document.getElementById('rf-submit-error');
  if (errEl) errEl.style.display = 'none';

  // Clear any stale T&C validation state from a previous step.
  const tcErrEl = document.getElementById('rf-tc-error');
  if (tcErrEl) tcErrEl.classList.remove('visible');
  const tcCbEl = document.getElementById('rf-tc-checkbox');
  if (tcCbEl) tcCbEl.classList.remove('shake');
}

function restoreRFAnswersIntoDom(questions) {
  for (const q of questions) {
    const saved = _rfAnswers[q.id];
    if (saved === undefined) continue;
    if (q.type === 'text' || q.type === 'email' || q.type === 'phone' || q.type === 'textarea') {
      const el = document.querySelector(`input[data-qid="${q.id}"], textarea[data-qid="${q.id}"]`);
      if (el) el.value = saved;
    } else if (q.type === 'radio') {
      document.querySelectorAll(`input[name="q_${q.id}"]`).forEach(inp => {
        if (inp.value === saved) { inp.checked = true; inp.closest('.reg-radio-item')?.classList.add('selected'); }
      });
    } else if (q.type === 'checkbox') {
      const vals = Array.isArray(saved) ? saved : [];
      document.querySelectorAll(`input[data-qid="${q.id}"]`).forEach(inp => {
        if (vals.includes(inp.value)) { inp.checked = true; inp.closest('.reg-check-item')?.classList.add('selected'); }
      });
    } else if (q.type === 'image') {
      const file = _rfImageFiles[q.id];
      if (file) {
        const prev = document.getElementById('img-preview-' + q.id);
        if (prev) { prev.src = URL.createObjectURL(file); prev.style.display = 'block'; }
        const hint = document.querySelector(`#img-upload-${q.id} .reg-image-upload-text`);
        if (hint) hint.textContent = file.name;
      }
    }
  }
}

function rfShowTransientError(msg) {
  const btn = document.getElementById('rf-submit-btn');
  const orig = btn.innerHTML;
  btn.innerHTML = msg;
  btn.style.background = '#ff453a';
  setTimeout(() => { btn.innerHTML = orig; btn.style.background = ''; updateRFPrimaryButton(); }, 2500);
}

function collectRFCurrentAnswers(section) {
  let valid = true;
  let firstInvalid = null;
  const collected = {};
  for (const q of section.questions || []) {
    if (q.type === 'text' || q.type === 'email' || q.type === 'phone' || q.type === 'textarea') {
      const el = document.querySelector(`input[data-qid="${q.id}"], textarea[data-qid="${q.id}"]`);
      const val = el ? el.value.trim() : '';
      if (q.required && !val) { firstInvalid = firstInvalid || el; valid = false; }
      collected[q.id] = val;
    } else if (q.type === 'radio') {
      const checked = document.querySelector(`input[name="q_${q.id}"]:checked`);
      if (q.required && !checked) valid = false;
      collected[q.id] = checked ? checked.value : '';
    } else if (q.type === 'checkbox') {
      const checked = [...document.querySelectorAll(`input[data-qid="${q.id}"]:checked`)].map(i => i.value);
      if (q.required && !checked.length) valid = false;
      collected[q.id] = checked;
    } else if (q.type === 'image') {
      if (q.required && !_rfImageFiles[q.id]) valid = false;
    }
  }
  return { valid, firstInvalid, collected };
}

async function rfPrimaryAction() {
  const section = rfGetCurrentSection();
  if (!section) return;
  const { valid, firstInvalid, collected } = collectRFCurrentAnswers(section);
  if (!valid) {
    if (firstInvalid) firstInvalid.focus();
    rfShowTransientError('Please fill all required fields');
    return;
  }

  const isPaidSection = section.is_paid && Number(section.amount_paise) > 0;

  // COMPULSORY T&C GATE — a paid section can never proceed to Razorpay unless
  // the participant has explicitly checked the consent box. This is enforced
  // here (not just visually) so it can't be bypassed by skipping the checkbox.
  if (isPaidSection) {
    const tcCheckbox = document.getElementById('rf-tc-checkbox');
    if (!tcCheckbox || !tcCheckbox.checked) {
      const tcErr = document.getElementById('rf-tc-error');
      if (tcErr) tcErr.classList.add('visible');
      if (tcCheckbox) {
        tcCheckbox.classList.remove('shake');
        void tcCheckbox.offsetWidth; // restart animation if triggered twice in a row
        tcCheckbox.classList.add('shake');
        tcCheckbox.focus();
      }
      return;
    }
  }

  Object.assign(_rfAnswers, collected);

  if (isPaidSection) {
    await rfStartPayment(section);
    return;
  }
  rfAdvance();
}

function rfAdvance() {
  const result = clientComputeSectionPath(_rfSections, _rfAnswers);
  const idx = result.visitedSectionIds.indexOf(_rfCurrentSectionId);
  const nextId = idx >= 0 ? result.visitedSectionIds[idx + 1] : undefined;
  if (!nextId) {
    rfFinalSubmit(_rfPaymentInfo);
    return;
  }
  _rfHistory.push(_rfCurrentSectionId);
  _rfCurrentSectionId = nextId;
  renderRFCurrentSection();
  const bodyEl = document.getElementById('rf-body');
  if (bodyEl) bodyEl.scrollTop = 0;
}

let _rfPaidSectionId = null; // which section's "Pay & Continue" produced _rfPaymentInfo

function rfGoBack() {
  if (!_rfHistory.length) return;
  _rfCurrentSectionId = _rfHistory.pop();
  // Stepping back INTO the section that was just paid for invalidates that
  // payment proof — if the registrant changes an earlier answer and the
  // required path/amount shifts, re-confirming will trigger a fresh order
  // rather than resubmitting stale signature data the server would reject.
  if (_rfCurrentSectionId === _rfPaidSectionId) {
    _rfPaymentInfo = null;
    _rfPaidSectionId = null;
  }
  renderRFCurrentSection();
}

function rfShowPaymentError(msg) {
  // Show persistent error that doesn't auto-dismiss (unlike rfShowTransientError)
  let errEl = document.getElementById('rf-payment-error');
  if (!errEl) {
    errEl = document.createElement('div');
    errEl.id = 'rf-payment-error';
    errEl.style.cssText = 'color:#ff453a;font-size:13px;text-align:center;margin:0 24px 12px;padding:10px 14px;background:rgba(255,69,58,.1);border:1px solid rgba(255,69,58,.25);border-radius:8px;font-weight:600';
    const feeNote = document.getElementById('rf-fee-note');
    if (feeNote && feeNote.parentNode) feeNote.parentNode.insertBefore(errEl, feeNote.nextSibling);
  }
  errEl.textContent = msg;
  errEl.style.display = 'block';
}

// Picks the checkout constructor from the server's order. A KFS Pay order must never open Razorpay:
// if the KFS checkout script failed to load, say so instead of silently falling back.
function kfsCheckoutCtor(orderData) {
  if (orderData && orderData.gateway === 'kfspay') {
    if (typeof window.kfsGatewayCtor !== 'function')
      throw new Error('KFS Pay checkout did not load. Please refresh the page and try again.');
    return window.kfsGatewayCtor(orderData);
  }
  return Razorpay;
}

async function rfStartPayment(section) {
  const btn = document.getElementById('rf-submit-btn');
  const origHtml = btn.innerHTML;
  btn.disabled = true;
  btn.innerHTML = 'Opening payment…';
  // Clear any previous payment error
  const prevPayErr = document.getElementById('rf-payment-error');
  if (prevPayErr) prevPayErr.style.display = 'none';

  // Ensure Razorpay SDK is loaded before trying to instantiate it.
  // The <script> tag in index.html has no defer/async so it executes
  // synchronously at parse time — by the time any user clicks a button
  // the script has long since run and addEventListener('load') on it
  // will NEVER fire (the load event already happened). We must therefore
  // distinguish three states:
  //   1. Already executed → typeof Razorpay !== 'undefined' → skip
  //   2. Tag present but still fetching (slow network) → await its events
  //   3. Tag absent entirely → inject a new one and await it
  if (typeof Razorpay === 'undefined' && !(window.KfsPay && await window.KfsPay.isActive())) {
    await new Promise((resolve, reject) => {
      const existing = document.querySelector('script[src*="checkout.razorpay.com"]');
      if (existing) {
        // Tag is in the DOM. If readyState is 'complete' the script already
        // ran but Razorpay is still undefined — that means it errored out.
        if (existing.readyState === 'complete' || existing.readyState === 'loaded') {
          reject(new Error('Razorpay SDK failed to load — check network / CSP'));
          return;
        }
        // Tag is still in-flight; wait for it to finish.
        existing.addEventListener('load', () => {
          typeof Razorpay !== 'undefined'
            ? resolve()
            : reject(new Error('Razorpay SDK loaded but Razorpay constructor not found'));
        });
        existing.addEventListener('error', () => reject(new Error('Razorpay SDK network error')));
      } else {
        // No tag at all — inject one dynamically.
        const s = document.createElement('script');
        s.src = 'https://checkout.razorpay.com/v1/checkout.js';
        s.onload = () => {
          typeof Razorpay !== 'undefined'
            ? resolve()
            : reject(new Error('Razorpay SDK loaded but Razorpay constructor not found'));
        };
        s.onerror = () => reject(new Error('Razorpay SDK failed to load'));
        document.head.appendChild(s);
      }
    }).catch(err => { throw err; });
  }

  try {
    const orderRes = await fetch('/api/events/' + _rfEventId + '/form/create-order', {
      method: 'POST', credentials: 'include',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': _csrfToken || '' },
      body: JSON.stringify({ answers: _rfAnswers }),
    });
    const orderData = await orderRes.json();
    if (!orderRes.ok) {
      const errMsg = orderData.error || 'Could not start payment';
      rfShowPaymentError(errMsg);
      rfShowTransientError(errMsg);
      btn.disabled = false; btn.innerHTML = origHtml;
      return;
    }
    const { order_id, key_id, amount_paise } = orderData;

    // TEST MODE banner — same convention as the donation flow
    const existingBanner = document.getElementById('rf-test-mode-banner');
    if (existingBanner) existingBanner.remove();
    if (key_id && key_id.startsWith('rzp_test_')) {
      const banner = document.createElement('div');
      banner.id = 'rf-test-mode-banner';
      banner.style.cssText = 'background:rgba(255,193,7,.15);border:1px solid rgba(255,193,7,.4);color:#ffc107;border-radius:8px;padding:10px 14px;font-size:12px;font-weight:600;margin:0 24px 12px;text-align:center;letter-spacing:.04em';
      banner.innerHTML = '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" style="vertical-align:middle;margin-right:6px"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg> TEST MODE — No real money will be charged. Use Razorpay test card: 4111 1111 1111 1111';
      const feeNote = document.getElementById('rf-fee-note');
      if (feeNote && feeNote.parentNode) feeNote.parentNode.insertBefore(banner, feeNote);
    }

    // Prefill from whatever looks like an email in answers collected so far
    let prefillEmail = '';
    for (const val of Object.values(_rfAnswers)) {
      if (typeof val === 'string' && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(val.trim())) { prefillEmail = val.trim(); break; }
    }

    const rzp = new (kfsCheckoutCtor(orderData))({
      key: key_id,
      amount: amount_paise,
      currency: 'INR',
      name: 'KFS — KIIT Film Society',
      description: _rfEventTitle + ' Registration',
      order_id: order_id,
      prefill: { email: prefillEmail },
      theme: { color: '#f5f5f5' },
      modal: {
        ondismiss: () => { btn.disabled = false; btn.innerHTML = origHtml; },
      },
      handler: async (response) => {
        _rfPaymentInfo = {
          razorpay_order_id:   response.razorpay_order_id,
          razorpay_payment_id: response.razorpay_payment_id,
          razorpay_signature:  response.razorpay_signature,
        };
        _rfPaidSectionId = section.id;
        btn.innerHTML = 'Payment received…';
        rfAdvance();
      },
    });
    rzp.open();
  } catch (e) {
    console.error('Payment init error:', e);
    rfShowTransientError(/KFS Pay checkout/.test(e.message) ? e.message : 'Network error — please try again');
    btn.disabled = false; btn.innerHTML = origHtml;
  }
}

function buildRegField(q, errId='rf-submit-error') {
  const req = q.required ? `<span class="req-dot">*</span>` : '';
  const label = `<div class="reg-field-label">${q.label || 'Question'}${req}</div>`;

  if (q.type === 'text' || q.type === 'email' || q.type === 'phone') {
    const t = q.type === 'email' ? 'email' : q.type === 'phone' ? 'tel' : 'text';
    const ph = q.type === 'email' ? 'you@example.com' : q.type === 'phone' ? '+91 XXXXX XXXXX' : 'Your answer';
    return `<div class="reg-field" data-qid="${q.id}">
      ${label}
      <input class="reg-input" type="${t}" placeholder="${ph}" data-qid="${q.id}" ${q.required?'required':''} oninput="(function(){var e=document.getElementById('${errId}');if(e)e.style.display='none';})()">
    </div>`;
  }
  if (q.type === 'textarea') {
    return `<div class="reg-field" data-qid="${q.id}">
      ${label}
      <textarea class="reg-textarea" placeholder="Your answer…" data-qid="${q.id}" ${q.required?'required':''}></textarea>
    </div>`;
  }
  if (q.type === 'radio') {
    const opts = (q.options || []).map((opt, i) => `
      <label class="reg-radio-item" onclick="selectRadioItem(this)">
        <input type="radio" name="q_${q.id}" value="${(opt||'').replace(/"/g,'&quot;')}" data-qid="${q.id}">
        ${opt}
      </label>`).join('');
    return `<div class="reg-field" data-qid="${q.id}">${label}<div class="reg-radio-group">${opts}</div></div>`;
  }
  if (q.type === 'checkbox') {
    const opts = (q.options || []).map((opt, i) => `
      <label class="reg-check-item" onclick="toggleCheckItem(this)">
        <input type="checkbox" value="${(opt||'').replace(/"/g,'&quot;')}" data-qid="${q.id}">
        ${opt}
      </label>`).join('');
    return `<div class="reg-field" data-qid="${q.id}">${label}<div class="reg-check-group">${opts}</div></div>`;
  }
  if (q.type === 'image') {
    return `<div class="reg-field" data-qid="${q.id}">
      ${label}
      <div class="reg-image-upload" id="img-upload-${q.id}">
        <input type="file" accept="image/*" data-qid="${q.id}" onchange="previewRegImage(this,'${q.id}')">
        <div class="reg-image-upload-icon"><svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="18" height="18" rx="3"/><circle cx="8.5" cy="8.5" r="1.5"/><polyline points="21 15 16 10 5 21"/></svg></div>
        <div class="reg-image-upload-text">Click to upload image<br><span style="font-size:11px;opacity:.6">JPEG, PNG — max 10MB</span></div>
        <img class="reg-image-preview" id="img-preview-${q.id}" src="" alt="">
      </div>
    </div>`;
  }
  return `<div class="reg-field" data-qid="${q.id}">${label}<input class="reg-input" type="text" placeholder="Your answer" data-qid="${q.id}"></div>`;
}

function selectRadioItem(label) {
  const name = label.querySelector('input').name;
  document.querySelectorAll(`input[name="${name}"]`).forEach(inp => {
    inp.closest('.reg-radio-item').classList.remove('selected');
  });
  label.classList.add('selected');
}

function toggleCheckItem(label) {
  const inp = label.querySelector('input[type=checkbox]');
  // toggled after click, so check current state
  setTimeout(() => label.classList.toggle('selected', inp.checked), 0);
}

function previewRegImage(input, qid) {
  const file = input.files[0];
  if (!file) return;
  const store = _activeRegFormMode === 'standalone' ? _sfImageFiles : _rfImageFiles;
  store[qid] = file;
  const prev = document.getElementById('img-preview-' + qid);
  if (prev) {
    prev.src = URL.createObjectURL(file);
    prev.style.display = 'block';
  }
  const hint = input.closest('.reg-image-upload').querySelector('.reg-image-upload-text');
  if (hint) hint.textContent = file.name;
}

// Called once the section path is fully walked (rfAdvance found no next
// section). `paymentPayload` is whatever rfStartPayment's Razorpay handler
// stashed in _rfPaymentInfo if a paid section was crossed along the way —
// null for an entirely free path. Answers/files were already accumulated
// into _rfAnswers/_rfImageFiles section-by-section as the user moved through
// the form, so there's nothing left to collect here.
// Shown when a KFS Pay UTR was sent but the bank credit isn't confirmed yet. The seat is held;
// the ticket and receipt follow by email once the payment is confirmed.
function rfVerifyingHtml(amountPaise) {
  const amt = Math.round(Number(amountPaise || 0) / 100).toLocaleString('en-IN');
  return `
    <div class="reg-success" role="status" aria-live="polite">
      <div class="reg-success-icon" style="color:#ffb340" aria-hidden="true">
        <svg width="52" height="52" viewBox="0 0 52 52" fill="none" xmlns="http://www.w3.org/2000/svg">
          <circle cx="26" cy="26" r="25" stroke="rgba(255,179,64,0.28)" stroke-width="1.5"/>
          <path d="M26 15v12l7 4" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>
        </svg>
      </div>
      <div class="reg-success-title">Thank you</div>
      <div class="reg-success-sub">We have recorded your payment${amt !== '0' ? ` of ₹${amt}` : ''} and will check it. We will email you the confirmation soon.</div>
      <div style="display:flex;justify-content:center;margin-top:24px">
        <button data-action="closeRegForm" style="padding:11px 28px;background:var(--white);color:var(--black);border:none;border-radius:50px;font:inherit;font-size:13px;font-weight:600;cursor:pointer">Close</button>
      </div>
    </div>`;
}

async function rfFinalSubmit(paymentPayload) {
  if (!_rfForm || !_rfEventId) return;

  const btn = document.getElementById('rf-submit-btn');
  btn.disabled = true;
  btn.innerHTML = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="animation:spin 1s linear infinite"><path d="M21 12a9 9 0 1 1-6.2-8.6"/></svg> Submitting…';
  const backBtn = document.getElementById('rf-back-btn');
  if (backBtn) backBtn.style.display = 'none';

  // Clear any previous duplicate/error message before each attempt
  const prevErr = document.getElementById('rf-submit-error');
  if (prevErr) prevErr.style.display = 'none';

  try {
    const fd = new FormData();
    fd.append('answers', JSON.stringify(_rfAnswers));
    if (paymentPayload) fd.append('payment', JSON.stringify(paymentPayload));
    for (const [qid, file] of Object.entries(_rfImageFiles)) {
      fd.append(qid, file);
    }

    const res = await fetch('/api/events/' + _rfEventId + '/form/submit', { method: 'POST', credentials: 'include', body: fd });

    if (res.ok) {
      const data = await res.json().catch(() => ({}));

      document.querySelector('.reg-form-header').style.display = 'none';
      document.getElementById('rf-submit-row').style.display = 'none';
      document.getElementById('rf-progress').style.display = 'none';
      document.getElementById('rf-fee-note').style.display = 'none';
      const errEl2 = document.getElementById('rf-submit-error');
      if (errEl2) errEl2.style.display = 'none';
      const banner = document.getElementById('rf-test-mode-banner');
      if (banner) banner.remove();

      // KFS Pay: UTR sent, bank credit not confirmed yet. Hold the seat, don't mark as registered.
      if (res.status === 202 || data.pending) {
        ['rf-progress', 'rf-fee-note', 'rf-tc-row', 'rf-tc-error', 'rf-submit-row'].forEach(id => { const n = document.getElementById(id); if (n) n.style.display = 'none'; });
        document.getElementById('rf-body').innerHTML = rfVerifyingHtml(data.amount_paise);
        return;
      }

      // ── Track event registration in localStorage for Wrapped ──
      try {
        const evts = JSON.parse(localStorage.getItem('kfs_registered_events') || '{}');
        evts[_rfEventId] = { title: _rfEventTitle, ts: Date.now() };
        localStorage.setItem('kfs_registered_events', JSON.stringify(evts));
      } catch(e) {}

      // Build Google Calendar URL from stored event variables
      const _gcTitle = encodeURIComponent(_rfEventTitle);
      const _gcLoc   = encodeURIComponent(_rfEventLocation || '');
      let _gcDates = '';
      if (_rfEventDate) {
        const base = _rfEventDate.replace(/-/g, '');
        if (_rfEventTime) {
          const t = _rfEventTime.trim();
          let h = 0, m = 0;
          const ampm = t.match(/(\d{1,2}):(\d{2})\s*(AM|PM)/i);
          const h24  = t.match(/^(\d{1,2}):(\d{2})$/);
          if (ampm) {
            h = parseInt(ampm[1]); m = parseInt(ampm[2]);
            if (/PM/i.test(ampm[3]) && h !== 12) h += 12;
            if (/AM/i.test(ampm[3]) && h === 12) h = 0;
          } else if (h24) { h = parseInt(h24[1]); m = parseInt(h24[2]); }
          const pad = n => String(n).padStart(2,'0');
          const eh = Math.min(h + 2, 23);
          _gcDates = base + 'T' + pad(h) + pad(m) + '00/' + base + 'T' + pad(eh) + pad(m) + '00';
        } else {
          _gcDates = base + '/' + base;
        }
      }
      const _gcUrl = 'https://calendar.google.com/calendar/render?action=TEMPLATE&text=' + _gcTitle + '&dates=' + _gcDates + '&location=' + _gcLoc + '&details=' + encodeURIComponent('Registered via KFS — KIIT Film Society');

      const paidNote = data.amount_paise > 0
        ? `<div class="reg-success-sub" style="margin-top:-10px">Payment of <strong>₹${Math.round(data.amount_paise / 100).toLocaleString('en-IN')}</strong> received.</div>`
        : '';

      document.getElementById('rf-body').innerHTML = `
        <div class="reg-success">
          <div class="reg-success-icon">
            <svg width="52" height="52" viewBox="0 0 52 52" fill="none" xmlns="http://www.w3.org/2000/svg">
              <circle cx="26" cy="26" r="25" stroke="rgba(245,245,245,0.15)" stroke-width="1.5"/>
              <rect x="12" y="17" width="28" height="20" rx="3" stroke="currentColor" stroke-width="1.8" fill="none"/>
              <path d="M12 21h28M12 29h28M20 17v20M32 17v20" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/>
              <circle cx="38" cy="14" r="6" fill="#34c759"/>
              <path d="M35.5 14l1.8 1.8 3-3" stroke="#fff" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/>
            </svg>
          </div>
          <div class="reg-success-title">You\'re registered!</div>
          <div class="reg-success-sub">We\'ll see you at <strong>${_rfEventTitle}</strong>. Stay tuned for updates.</div>
          ${paidNote}
          <div style="display:flex;gap:10px;margin-top:24px;flex-wrap:wrap;justify-content:center">
            ${_rfEventDate ? `<a href="${_gcUrl}" target="_blank" rel="noopener" style="display:inline-flex;align-items:center;gap:8px;padding:11px 22px;background:rgba(255,255,255,.1);color:var(--white);border:1px solid rgba(255,255,255,.2);border-radius:50px;font:inherit;font-size:13px;font-weight:600;cursor:pointer;text-decoration:none" onmouseover="this.style.background=\'rgba(255,255,255,.18)\'" onmouseout="this.style.background=\'rgba(255,255,255,.1)\'"><svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="18" rx="2"/><line x1="16" y1="2" x2="16" y2="6"/><line x1="8" y1="2" x2="8" y2="6"/><line x1="3" y1="10" x2="21" y2="10"/><path d="M8 14h.01M12 14h.01M16 14h.01M8 18h.01M12 18h.01"/></svg>Add to Calendar</a>` : ''}
            ${window._rfEventLocationLink ? `<a href="${window._rfEventLocationLink}" target="_blank" rel="noopener" style="display:inline-flex;align-items:center;gap:8px;padding:11px 22px;background:rgba(255,255,255,.08);color:var(--white);border:1px solid rgba(255,255,255,.2);border-radius:50px;font:inherit;font-size:13px;font-weight:600;cursor:pointer;text-decoration:none" onmouseover="this.style.background=\'rgba(255,255,255,.16)\'" onmouseout="this.style.background=\'rgba(255,255,255,.08)\'"><svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 10c0 7-9 13-9 13s-9-6-9-13a9 9 0 0 1 18 0z"/><circle cx="12" cy="10" r="3"/></svg>View Location</a>` : ''}
            ${window._rfEventWhatsappLink ? `<a href="${window._rfEventWhatsappLink}" target="_blank" rel="noopener" style="display:inline-flex;align-items:center;gap:8px;padding:11px 22px;background:rgba(37,211,102,.12);color:#25d366;border:1px solid rgba(37,211,102,.3);border-radius:50px;font:inherit;font-size:13px;font-weight:600;cursor:pointer;text-decoration:none" onmouseover="this.style.background=\'rgba(37,211,102,.2)\'" onmouseout="this.style.background=\'rgba(37,211,102,.12)\'"><svg width="15" height="15" viewBox="0 0 24 24" fill="currentColor"><path d="M17.472 14.382c-.297-.149-1.758-.867-2.03-.967-.273-.099-.471-.148-.67.15-.197.297-.767.966-.94 1.164-.173.199-.347.223-.644.075-.297-.15-1.255-.463-2.39-1.475-.883-.788-1.48-1.761-1.653-2.059-.173-.297-.018-.458.13-.606.134-.133.298-.347.446-.52.149-.174.198-.298.298-.497.099-.198.05-.371-.025-.52-.075-.149-.669-1.612-.916-2.207-.242-.579-.487-.5-.669-.51-.173-.008-.371-.01-.57-.01-.198 0-.52.074-.792.372-.272.297-1.04 1.016-1.04 2.479 0 1.462 1.065 2.875 1.213 3.074.149.198 2.096 3.2 5.077 4.487.709.306 1.262.489 1.694.625.712.227 1.36.195 1.871.118.571-.085 1.758-.719 2.006-1.413.248-.694.248-1.289.173-1.413-.074-.124-.272-.198-.57-.347m-5.421 7.403h-.004a9.87 9.87 0 01-5.031-1.378l-.361-.214-3.741.982.998-3.648-.235-.374a9.86 9.86 0 01-1.51-5.26c.001-5.45 4.436-9.884 9.888-9.884 2.64 0 5.122 1.03 6.988 2.898a9.825 9.825 0 012.893 6.994c-.003 5.45-4.437 9.884-9.885 9.884m8.413-18.297A11.815 11.815 0 0012.05 0C5.495 0 .16 5.335.157 11.892c0 2.096.547 4.142 1.588 5.945L.057 24l6.305-1.654a11.882 11.882 0 005.683 1.448h.005c6.554 0 11.89-5.335 11.893-11.893a11.821 11.821 0 00-3.48-8.413z"/></svg>Join WhatsApp Group</a>` : ''}
            <a href="https://wa.me/?text=${encodeURIComponent('I just registered for ' + _rfEventTitle + ' by KFS — KIIT Film Society! Join me: https://kiitfilmsociety.in/events')}" target="_blank" rel="noopener" style="display:inline-flex;align-items:center;gap:8px;padding:11px 22px;background:rgba(37,211,102,.12);color:#25d366;border:1px solid rgba(37,211,102,.3);border-radius:50px;font:inherit;font-size:13px;font-weight:600;cursor:pointer;text-decoration:none" onmouseover="this.style.background=\'rgba(37,211,102,.2)\'" onmouseout="this.style.background=\'rgba(37,211,102,.12)\'"><svg width="15" height="15" viewBox="0 0 24 24" fill="currentColor"><path d="M17.472 14.382c-.297-.149-1.758-.867-2.03-.967-.273-.099-.471-.148-.67.15-.197.297-.767.966-.94 1.164-.173.199-.347.223-.644.075-.297-.15-1.255-.463-2.39-1.475-.883-.788-1.48-1.761-1.653-2.059-.173-.297-.018-.458.13-.606.134-.133.298-.347.446-.52.149-.174.198-.298.298-.497.099-.198.05-.371-.025-.52-.075-.149-.669-1.612-.916-2.207-.242-.579-.487-.5-.669-.51-.173-.008-.371-.01-.57-.01-.198 0-.52.074-.792.372-.272.297-1.04 1.016-1.04 2.479 0 1.462 1.065 2.875 1.213 3.074.149.198 2.096 3.2 5.077 4.487.709.306 1.262.489 1.694.625.712.227 1.36.195 1.871.118.571-.085 1.758-.719 2.006-1.413.248-.694.248-1.289.173-1.413-.074-.124-.272-.198-.57-.347m-5.421 7.403h-.004a9.87 9.87 0 01-5.031-1.378l-.361-.214-3.741.982.998-3.648-.235-.374a9.86 9.86 0 01-1.51-5.26c.001-5.45 4.436-9.884 9.888-9.884 2.64 0 5.122 1.03 6.988 2.898a9.825 9.825 0 012.893 6.994c-.003 5.45-4.437 9.884-9.885 9.884m8.413-18.297A11.815 11.815 0 0012.05 0C5.495 0 .16 5.335.157 11.892c0 2.096.547 4.142 1.588 5.945L.057 24l6.305-1.654a11.882 11.882 0 005.683 1.448h.005c6.554 0 11.89-5.335 11.893-11.893a11.821 11.821 0 00-3.48-8.413z"/></svg>Share on WhatsApp</a>
            <button data-action="closeRegForm" style="padding:11px 28px;background:var(--white);color:var(--black);border:none;border-radius:50px;font:inherit;font-size:13px;font-weight:600;cursor:pointer">Close</button>
          </div>
        </div>`;
    } else {
      const err = await res.json().catch(() => ({}));
      console.error('Form submit failed:', res.status, err);
      const errMsg = err.error || `Submission failed (${res.status}). Please try again.`;
      let errEl = document.getElementById('rf-submit-error');
      if (!errEl) {
        errEl = document.createElement('div');
        errEl.id = 'rf-submit-error';
        errEl.style.cssText = 'color:#ff453a;font-size:13px;text-align:center;margin-top:10px;padding:10px 16px;background:rgba(255,69,58,.1);border-radius:10px;border:1px solid rgba(255,69,58,.25)';
        document.getElementById('rf-submit-row').after(errEl);
      }
      errEl.textContent = errMsg;
      errEl.style.display = 'block';
      btn.disabled = false;
      // Restore whatever label correctly reflects the current section
      // (Pay/Next/Submit) rather than freezing on the "Submitting…" spinner.
      updateRFPrimaryButton();
      if (backBtn) backBtn.style.display = _rfHistory.length ? 'inline-flex' : 'none';
    }
  } catch(err) {
    console.error('Form submit error:', err);
    btn.disabled = false;
    rfShowTransientError(/KFS Pay checkout/.test(err.message) ? err.message : 'Network error — please try again');
    if (backBtn) backBtn.style.display = _rfHistory.length ? 'inline-flex' : 'none';
  }
}

// ════════════════════════════════════════════════════════════════════════════
// STANDALONE FORM FILLER (Public) — the full page served at /forms/:slug.
// Mirrors the event registration flow above (same clientParseFormSchema /
// clientComputeSectionPath / buildRegField helpers) but renders in-page
// instead of a modal overlay, and talks to /api/forms/:slug/* instead of
// /api/events/:id/form/*. No QR ticket / calendar / WhatsApp-group concept
// applies here since there's no event to check into.
// ════════════════════════════════════════════════════════════════════════════
let _sfSlug = null;
let _sfForm = null;
let _sfImageFiles = {};
let _sfSections = [];
let _sfCurrentSectionId = null;
let _sfAnswers = {};
let _sfHistory = [];
let _sfPaymentInfo = null;
let _sfPaidSectionId = null;

async function loadStandaloneFormPage(slug) {
  _activeRegFormMode = 'standalone';
  _sfSlug = slug;
  _sfForm = null;
  _sfImageFiles = {};
  _sfSections = [];
  _sfCurrentSectionId = null;
  _sfAnswers = {};
  _sfHistory = [];
  _sfPaymentInfo = null;
  _sfPaidSectionId = null;

  document.getElementById('sf-title').textContent = 'Loading…';
  document.getElementById('sf-desc').textContent = '';
  document.getElementById('sf-body').innerHTML = '<div style="padding:40px;text-align:center;color:var(--grey);font-size:14px">Loading form…</div>';
  document.getElementById('sf-submit-row').style.display = 'flex';
  document.getElementById('sf-progress').style.display = 'none';
  document.getElementById('sf-fee-note').style.display = 'none';
  document.getElementById('sf-back-btn').style.display = 'none';
  const tcCb = document.getElementById('sf-tc-checkbox');
  if (tcCb) { tcCb.checked = false; tcCb.classList.remove('shake'); }
  const tcErr = document.getElementById('sf-tc-error');
  if (tcErr) tcErr.classList.remove('visible');
  const tcRow = document.getElementById('sf-tc-row');
  if (tcRow) tcRow.classList.remove('visible');
  const banner0 = document.getElementById('sf-test-mode-banner');
  if (banner0) banner0.remove();
  const oldErr = document.getElementById('sf-submit-error');
  if (oldErr) oldErr.remove();
  const oldPayErr = document.getElementById('sf-payment-error');
  if (oldPayErr) oldPayErr.remove();

  let res;
  try {
    res = await fetch('/api/forms/' + encodeURIComponent(slug));
  } catch (e) {
    document.getElementById('sf-title').textContent = 'Something went wrong';
    document.getElementById('sf-body').innerHTML = '<div style="padding:40px;text-align:center;color:var(--grey)">Couldn\'t reach the server. Please check your connection and reload.</div>';
    document.getElementById('sf-submit-row').style.display = 'none';
    return;
  }
  if (!res.ok) {
    document.getElementById('sf-title').textContent = 'Form not found';
    document.getElementById('sf-body').innerHTML = '<div style="padding:40px;text-align:center;color:var(--grey)">This form link is invalid or has been removed.</div>';
    document.getElementById('sf-submit-row').style.display = 'none';
    return;
  }
  const form = await res.json();
  if (!form.is_open) {
    document.getElementById('sf-title').textContent = form.title || 'Form Closed';
    document.getElementById('sf-body').innerHTML = '<div style="padding:40px;text-align:center;color:var(--grey)">This form is currently closed for responses.</div>';
    document.getElementById('sf-submit-row').style.display = 'none';
    return;
  }

  _sfForm = form;
  const { sections } = clientParseFormSchema(form.questions);
  _sfSections = sections;
  _sfCurrentSectionId = sections[0] ? sections[0].id : null;

  document.getElementById('sf-title').textContent = form.title || 'Form';
  document.getElementById('sf-desc').textContent = form.description || '';
  if (typeof updateMetaTags === 'function') {
    updateMetaTags({
      title: (form.title || 'Form') + ' — KFS',
      description: form.description || 'Fill this form for KIIT Film Society.',
      image: '/images/og-banner.png',
      url: '/forms/' + slug,
    });
  }

  renderSFCurrentSection();
}

function sfGetCurrentSection() {
  return _sfSections.find(s => s.id === _sfCurrentSectionId) || null;
}

function sfPeekIsTerminal(section) {
  const hasBranch = (section.questions || []).some(q => q.type === 'radio' && q.branch && q.branch.enabled);
  if (hasBranch) return false;
  if (section.next_section === '__submit__') return true;
  if (section.next_section) return false;
  const idx = _sfSections.findIndex(s => s.id === section.id);
  return !(idx >= 0 && idx + 1 < _sfSections.length);
}

function updateSFPrimaryButton() {
  const section = sfGetCurrentSection();
  const btn = document.getElementById('sf-submit-btn');
  const feeNote = document.getElementById('sf-fee-note');
  const tcRow = document.getElementById('sf-tc-row');
  if (!section || !btn) return;
  btn.disabled = false;
  const isPaidSection = section.is_paid && Number(section.amount_paise) > 0;
  if (tcRow) tcRow.classList.toggle('visible', !!isPaidSection);
  if (isPaidSection) {
    const rupees = Math.round(Number(section.amount_paise) / 100);
    btn.innerHTML = `Pay ₹${rupees.toLocaleString('en-IN')} &amp; Continue <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><line x1="5" y1="12" x2="19" y2="12"/><polyline points="12 5 19 12 12 19"/></svg>`;
    feeNote.style.display = 'block';
    feeNote.innerHTML = `A payment of <strong>₹${rupees.toLocaleString('en-IN')}</strong> is required to complete this step.`;
  } else {
    feeNote.style.display = 'none';
    const isTerminal = sfPeekIsTerminal(section);
    btn.innerHTML = isTerminal
      ? 'Submit <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><line x1="5" y1="12" x2="19" y2="12"/><polyline points="12 5 19 12 12 19"/></svg>'
      : 'Next <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><line x1="5" y1="12" x2="19" y2="12"/><polyline points="12 5 19 12 12 19"/></svg>';
  }
}

function renderSFCurrentSection() {
  const section = sfGetCurrentSection();
  if (!section) return;
  document.getElementById('sf-body').innerHTML = (section.questions || []).map(q => buildRegField(q, 'sf-submit-error')).join('');
  restoreSFAnswersIntoDom(section.questions || []);

  const descEl = document.getElementById('sf-desc');
  if (descEl) descEl.textContent = section.description || (_sfHistory.length ? '' : (_sfForm?.description || ''));

  const progressEl = document.getElementById('sf-progress');
  const stepsSoFar = [..._sfHistory, _sfCurrentSectionId];
  if (_sfSections.length > 1) {
    progressEl.style.display = 'flex';
    progressEl.innerHTML = stepsSoFar.map((id, i) =>
      `<div class="reg-progress-dot ${i < stepsSoFar.length - 1 ? 'done' : 'current'}"></div>`
    ).join('');
  } else {
    progressEl.style.display = 'none';
  }

  document.getElementById('sf-back-btn').style.display = _sfHistory.length ? 'inline-flex' : 'none';
  updateSFPrimaryButton();

  const errEl = document.getElementById('sf-submit-error');
  if (errEl) errEl.style.display = 'none';
  const tcErrEl = document.getElementById('sf-tc-error');
  if (tcErrEl) tcErrEl.classList.remove('visible');
  const tcCbEl = document.getElementById('sf-tc-checkbox');
  if (tcCbEl) tcCbEl.classList.remove('shake');

  window.scrollTo({ top: 0, behavior: 'instant' });
}

function restoreSFAnswersIntoDom(questions) {
  for (const q of questions) {
    const saved = _sfAnswers[q.id];
    if (saved === undefined) continue;
    if (q.type === 'text' || q.type === 'email' || q.type === 'phone' || q.type === 'textarea') {
      const el = document.querySelector(`input[data-qid="${q.id}"], textarea[data-qid="${q.id}"]`);
      if (el) el.value = saved;
    } else if (q.type === 'radio') {
      document.querySelectorAll(`input[name="q_${q.id}"]`).forEach(inp => {
        if (inp.value === saved) { inp.checked = true; inp.closest('.reg-radio-item')?.classList.add('selected'); }
      });
    } else if (q.type === 'checkbox') {
      const vals = Array.isArray(saved) ? saved : [];
      document.querySelectorAll(`input[data-qid="${q.id}"]`).forEach(inp => {
        if (vals.includes(inp.value)) { inp.checked = true; inp.closest('.reg-check-item')?.classList.add('selected'); }
      });
    } else if (q.type === 'image') {
      const file = _sfImageFiles[q.id];
      if (file) {
        const prev = document.getElementById('img-preview-' + q.id);
        if (prev) { prev.src = URL.createObjectURL(file); prev.style.display = 'block'; }
        const hint = document.querySelector(`#img-upload-${q.id} .reg-image-upload-text`);
        if (hint) hint.textContent = file.name;
      }
    }
  }
}

function sfShowTransientError(msg) {
  const btn = document.getElementById('sf-submit-btn');
  const orig = btn.innerHTML;
  btn.innerHTML = msg;
  btn.style.background = '#ff453a';
  setTimeout(() => { btn.innerHTML = orig; btn.style.background = ''; updateSFPrimaryButton(); }, 2500);
}

function collectSFCurrentAnswers(section) {
  let valid = true;
  let firstInvalid = null;
  const collected = {};
  for (const q of section.questions || []) {
    if (q.type === 'text' || q.type === 'email' || q.type === 'phone' || q.type === 'textarea') {
      const el = document.querySelector(`input[data-qid="${q.id}"], textarea[data-qid="${q.id}"]`);
      const val = el ? el.value.trim() : '';
      if (q.required && !val) { firstInvalid = firstInvalid || el; valid = false; }
      collected[q.id] = val;
    } else if (q.type === 'radio') {
      const checked = document.querySelector(`input[name="q_${q.id}"]:checked`);
      if (q.required && !checked) valid = false;
      collected[q.id] = checked ? checked.value : '';
    } else if (q.type === 'checkbox') {
      const checked = [...document.querySelectorAll(`input[data-qid="${q.id}"]:checked`)].map(i => i.value);
      if (q.required && !checked.length) valid = false;
      collected[q.id] = checked;
    } else if (q.type === 'image') {
      if (q.required && !_sfImageFiles[q.id]) valid = false;
    }
  }
  return { valid, firstInvalid, collected };
}

async function sfPrimaryAction() {
  const section = sfGetCurrentSection();
  if (!section) return;
  const { valid, firstInvalid, collected } = collectSFCurrentAnswers(section);
  if (!valid) {
    if (firstInvalid) firstInvalid.focus();
    sfShowTransientError('Please fill all required fields');
    return;
  }

  const isPaidSection = section.is_paid && Number(section.amount_paise) > 0;

  if (isPaidSection) {
    const tcCheckbox = document.getElementById('sf-tc-checkbox');
    if (!tcCheckbox || !tcCheckbox.checked) {
      const tcErr = document.getElementById('sf-tc-error');
      if (tcErr) tcErr.classList.add('visible');
      if (tcCheckbox) {
        tcCheckbox.classList.remove('shake');
        void tcCheckbox.offsetWidth;
        tcCheckbox.classList.add('shake');
        tcCheckbox.focus();
      }
      return;
    }
  }

  Object.assign(_sfAnswers, collected);

  if (isPaidSection) {
    await sfStartPayment(section);
    return;
  }
  sfAdvance();
}

function sfAdvance() {
  const result = clientComputeSectionPath(_sfSections, _sfAnswers);
  const idx = result.visitedSectionIds.indexOf(_sfCurrentSectionId);
  const nextId = idx >= 0 ? result.visitedSectionIds[idx + 1] : undefined;
  if (!nextId) {
    sfFinalSubmit(_sfPaymentInfo);
    return;
  }
  _sfHistory.push(_sfCurrentSectionId);
  _sfCurrentSectionId = nextId;
  renderSFCurrentSection();
}

function sfGoBack() {
  if (!_sfHistory.length) return;
  _sfCurrentSectionId = _sfHistory.pop();
  if (_sfCurrentSectionId === _sfPaidSectionId) {
    _sfPaymentInfo = null;
    _sfPaidSectionId = null;
  }
  renderSFCurrentSection();
}

function sfShowPaymentError(msg) {
  let errEl = document.getElementById('sf-payment-error');
  if (!errEl) {
    errEl = document.createElement('div');
    errEl.id = 'sf-payment-error';
    errEl.style.cssText = 'color:#ff453a;font-size:13px;text-align:center;margin:0 0 12px;padding:10px 14px;background:rgba(255,69,58,.1);border:1px solid rgba(255,69,58,.25);border-radius:8px;font-weight:600';
    const feeNote = document.getElementById('sf-fee-note');
    if (feeNote && feeNote.parentNode) feeNote.parentNode.insertBefore(errEl, feeNote.nextSibling);
  }
  errEl.textContent = msg;
  errEl.style.display = 'block';
}

async function sfStartPayment(section) {
  const btn = document.getElementById('sf-submit-btn');
  const origHtml = btn.innerHTML;
  btn.disabled = true;
  btn.innerHTML = 'Opening payment…';
  const prevPayErr = document.getElementById('sf-payment-error');
  if (prevPayErr) prevPayErr.style.display = 'none';

  if (typeof Razorpay === 'undefined' && !(window.KfsPay && await window.KfsPay.isActive())) {
    try {
      await new Promise((resolve, reject) => {
        const existing = document.querySelector('script[src*="checkout.razorpay.com"]');
        if (existing) {
          if (existing.readyState === 'complete' || existing.readyState === 'loaded') {
            reject(new Error('Razorpay SDK failed to load — check network / CSP'));
            return;
          }
          existing.addEventListener('load', () => {
            typeof Razorpay !== 'undefined' ? resolve() : reject(new Error('Razorpay SDK loaded but Razorpay constructor not found'));
          });
          existing.addEventListener('error', () => reject(new Error('Razorpay SDK network error')));
        } else {
          const s = document.createElement('script');
          s.src = 'https://checkout.razorpay.com/v1/checkout.js';
          s.onload = () => {
            typeof Razorpay !== 'undefined' ? resolve() : reject(new Error('Razorpay SDK loaded but Razorpay constructor not found'));
          };
          s.onerror = () => reject(new Error('Razorpay SDK failed to load'));
          document.head.appendChild(s);
        }
      });
    } catch (e) {
      sfShowPaymentError(e.message || 'Could not load payment gateway');
      btn.disabled = false; btn.innerHTML = origHtml;
      return;
    }
  }

  try {
    const orderRes = await fetch('/api/forms/' + encodeURIComponent(_sfSlug) + '/create-order', {
      method: 'POST', credentials: 'include',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': _csrfToken || '' },
      body: JSON.stringify({ answers: _sfAnswers }),
    });
    const orderData = await orderRes.json();
    if (!orderRes.ok) {
      const errMsg = orderData.error || 'Could not start payment';
      sfShowPaymentError(errMsg);
      sfShowTransientError(errMsg);
      btn.disabled = false; btn.innerHTML = origHtml;
      return;
    }
    const { order_id, key_id, amount_paise } = orderData;

    const existingBanner = document.getElementById('sf-test-mode-banner');
    if (existingBanner) existingBanner.remove();
    if (key_id && key_id.startsWith('rzp_test_')) {
      const banner = document.createElement('div');
      banner.id = 'sf-test-mode-banner';
      banner.style.cssText = 'background:rgba(255,193,7,.15);border:1px solid rgba(255,193,7,.4);color:#ffc107;border-radius:8px;padding:10px 14px;font-size:12px;font-weight:600;margin:0 0 12px;text-align:center;letter-spacing:.04em';
      banner.innerHTML = '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" style="vertical-align:middle;margin-right:6px"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg> TEST MODE — No real money will be charged. Use Razorpay test card: 4111 1111 1111 1111';
      const feeNote = document.getElementById('sf-fee-note');
      if (feeNote && feeNote.parentNode) feeNote.parentNode.insertBefore(banner, feeNote);
    }

    let prefillEmail = '';
    for (const val of Object.values(_sfAnswers)) {
      if (typeof val === 'string' && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(val.trim())) { prefillEmail = val.trim(); break; }
    }

    const rzp = new (kfsCheckoutCtor(orderData))({
      key: key_id,
      amount: amount_paise,
      currency: 'INR',
      name: 'KFS — KIIT Film Society',
      description: (_sfForm?.title || 'Form') + ' Submission',
      order_id: order_id,
      prefill: { email: prefillEmail },
      theme: { color: '#f5f5f5' },
      modal: {
        ondismiss: () => { btn.disabled = false; btn.innerHTML = origHtml; },
      },
      handler: async (response) => {
        _sfPaymentInfo = {
          razorpay_order_id: response.razorpay_order_id,
          razorpay_payment_id: response.razorpay_payment_id,
          razorpay_signature: response.razorpay_signature,
        };
        _sfPaidSectionId = section.id;
        btn.innerHTML = 'Payment received…';
        sfAdvance();
      },
    });
    rzp.open();
  } catch (e) {
    console.error('Payment init error:', e);
    sfShowTransientError(/KFS Pay checkout/.test(e.message) ? e.message : 'Network error — please try again');
    btn.disabled = false; btn.innerHTML = origHtml;
  }
}

// Called once the section path is fully walked. `paymentPayload` is whatever
// sfStartPayment's Razorpay handler stashed in _sfPaymentInfo if a paid
// section was crossed along the way — null for an entirely free form.
// Standalone form: thank-you state after a UTR is sent (admin verifies later)
function sfThanksHtml() {
  return `
    <div class="reg-success" role="status" aria-live="polite">
      <div class="reg-success-icon" style="color:#ffb340" aria-hidden="true">
        <svg width="52" height="52" viewBox="0 0 52 52" fill="none" xmlns="http://www.w3.org/2000/svg">
          <circle cx="26" cy="26" r="25" stroke="rgba(255,179,64,0.28)" stroke-width="1.5"/>
          <path d="M26 15v12l7 4" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>
        </svg>
      </div>
      <div class="reg-success-title">Thank you</div>
      <div class="reg-success-sub">We have recorded your submission and payment reference. We will check it and email you the confirmation soon.</div>
    </div>`;
}

async function sfFinalSubmit(paymentPayload) {
  const btn = document.getElementById('sf-submit-btn');
  const backBtn = document.getElementById('sf-back-btn');
  btn.disabled = true;
  btn.innerHTML = 'Submitting…';

  const fd = new FormData();
  fd.append('answers', JSON.stringify(_sfAnswers));
  if (paymentPayload) {
    fd.append('razorpay_order_id', paymentPayload.razorpay_order_id);
    fd.append('razorpay_payment_id', paymentPayload.razorpay_payment_id);
    fd.append('razorpay_signature', paymentPayload.razorpay_signature);
  }
  Object.entries(_sfImageFiles).forEach(([qid, file]) => fd.append(qid, file));

  try {
    const res = await fetch('/api/forms/' + encodeURIComponent(_sfSlug) + '/submit', {
      method: 'POST', credentials: 'include',
      headers: { 'X-CSRF-Token': _csrfToken || '' },
      body: fd,
    });
    if (res.status === 202) {
      document.getElementById('sf-progress').style.display = 'none';
      document.getElementById('sf-fee-note').style.display = 'none';
      document.getElementById('sf-submit-row').style.display = 'none';
      ['sf-tc-row', 'sf-tc-error'].forEach(id => { const n = document.getElementById(id); if (n) n.style.display = 'none'; });
      document.getElementById('sf-body').innerHTML = sfThanksHtml();
      return;
    }
    if (res.ok) {
      document.getElementById('sf-progress').style.display = 'none';
      document.getElementById('sf-fee-note').style.display = 'none';
      document.getElementById('sf-tc-row').classList.remove('visible');
      document.getElementById('sf-tc-error').classList.remove('visible');
      document.getElementById('sf-submit-row').style.display = 'none';
      document.getElementById('sf-body').innerHTML = `
        <div class="reg-success">
          <div class="reg-success-icon">
            <svg width="52" height="52" viewBox="0 0 52 52" fill="none" xmlns="http://www.w3.org/2000/svg">
              <circle cx="26" cy="26" r="25" stroke="rgba(245,245,245,0.15)" stroke-width="1.5"/>
              <rect x="12" y="17" width="28" height="20" rx="3" stroke="currentColor" stroke-width="1.8" fill="none"/>
              <path d="M12 21h28M12 29h28M20 17v20M32 17v20" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/>
              <circle cx="38" cy="14" r="6" fill="#34c759"/>
              <path d="M35.5 14l1.8 1.8 3-3" stroke="#fff" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/>
            </svg>
          </div>
          <div class="reg-success-title">Thank you!</div>
          <div class="reg-success-sub">Your response to <strong>${_sfForm?.title || 'this form'}</strong> has been recorded${paymentPayload ? ', and a payment receipt has been emailed to you' : ''}${' — check your inbox for a confirmation, if you gave an email address.'}</div>
          ${_sfForm?.whatsapp_group_link ? `
          <a href="${_sfForm.whatsapp_group_link.replace(/"/g, '&quot;')}" target="_blank" rel="noopener" style="display:inline-flex;align-items:center;gap:8px;margin-top:18px;padding:11px 24px;background:rgba(37,211,102,.12);border:1px solid rgba(37,211,102,.3);border-radius:50px;font:inherit;font-size:13px;font-weight:600;color:#25d366;text-decoration:none">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor"><path d="M17.472 14.382c-.297-.149-1.758-.867-2.03-.967-.273-.099-.471-.148-.67.15-.197.297-.767.966-.94 1.164-.173.199-.347.223-.644.075-.297-.15-1.255-.463-2.39-1.475-.883-.788-1.48-1.761-1.653-2.059-.173-.297-.018-.458.13-.606.134-.133.298-.347.446-.52.149-.174.198-.298.298-.497.099-.198.05-.371-.025-.52-.075-.149-.669-1.612-.916-2.207-.242-.579-.487-.5-.669-.51-.173-.008-.371-.01-.57-.01-.198 0-.52.074-.792.372-.272.297-1.04 1.016-1.04 2.479 0 1.462 1.065 2.875 1.213 3.074.149.198 2.096 3.2 5.077 4.487.709.306 1.262.489 1.694.625.712.227 1.36.195 1.871.118.571-.085 1.758-.719 2.006-1.413.248-.694.248-1.289.173-1.413-.074-.124-.272-.198-.57-.347z"/><path d="M12.001 2C6.478 2 2 6.478 2 12c0 1.75.454 3.481 1.317 5.005L2 22l5.117-1.291A9.958 9.958 0 0 0 12 22c5.523 0 10-4.477 10-10S17.523 2 12.001 2zm0 18.062a8.03 8.03 0 0 1-4.11-1.125l-.294-.174-3.037.766.81-2.96-.192-.304A8.03 8.03 0 0 1 3.938 12c0-4.454 3.61-8.062 8.063-8.062 4.454 0 8.062 3.608 8.062 8.062 0 4.454-3.608 8.062-8.062 8.062z"/></svg>
            Join our WhatsApp Group
          </a>` : ''}
          <div style="display:flex;gap:10px;margin-top:16px;flex-wrap:wrap;justify-content:center">
            <a href="/" style="display:inline-flex;align-items:center;gap:8px;padding:11px 28px;background:var(--white);color:var(--black);border:none;border-radius:50px;font:inherit;font-size:13px;font-weight:600;cursor:pointer;text-decoration:none">Back to Home</a>
          </div>
        </div>`;
    } else {
      const err = await res.json().catch(() => ({}));
      console.error('Form submit failed:', res.status, err);
      const errMsg = err.error || `Submission failed (${res.status}). Please try again.`;
      let errEl = document.getElementById('sf-submit-error');
      if (!errEl) {
        errEl = document.createElement('div');
        errEl.id = 'sf-submit-error';
        errEl.style.cssText = 'color:#ff453a;font-size:13px;text-align:center;margin-top:10px;padding:10px 16px;background:rgba(255,69,58,.1);border-radius:10px;border:1px solid rgba(255,69,58,.25)';
        document.getElementById('sf-submit-row').after(errEl);
      }
      errEl.textContent = errMsg;
      errEl.style.display = 'block';
      btn.disabled = false;
      updateSFPrimaryButton();
      if (backBtn) backBtn.style.display = _sfHistory.length ? 'inline-flex' : 'none';
    }
  } catch (err) {
    console.error('Form submit error:', err);
    btn.disabled = false;
    sfShowTransientError(/KFS Pay checkout/.test(err.message) ? err.message : 'Network error — please try again');
    if (backBtn) backBtn.style.display = _sfHistory.length ? 'inline-flex' : 'none';
  }
}

// ── SHARE EVENT ──────────────────────────────────────────────────────────────
function shareEvent(id, title) {
  const url = 'https://kiitfilmsociety.in/events';
  const text = `Check out "${title}" by KFS — KIIT Film Society!`;
  if (navigator.share) {
    navigator.share({ title, text, url }).catch(()=>{});
  } else {
    const waUrl = `https://wa.me/?text=${encodeURIComponent(text + '\n' + url)}`;
    window.open(waUrl, '_blank');
  }
}

// ── SHARE WITH DYNAMIC OG ─────────────────────────────────────────────────────
// Updates OG/twitter meta tags to the dynamic image before sharing so that
// WhatsApp / Telegram / iMessage previews show the right card.
function _setOGImage(imageUrl, width=1200, height=630) {
  const set = (attr, prop, val) => {
    let el = document.querySelector(`meta[${attr}="${prop}"]`);
    if (!el) { el = document.createElement('meta'); el.setAttribute(attr, prop); document.head.appendChild(el); }
    el.setAttribute('content', val);
  };
  set('property', 'og:image',        imageUrl);
  set('property', 'og:image:width',  String(width));
  set('property', 'og:image:height', String(height));
  set('name',     'twitter:image',   imageUrl);
}

function shareFilmCard(id, title, description, posterUrl) {
  const slug    = (title || '').toLowerCase().replace(/[^a-z0-9]+/g,'-').replace(/^-|-$/g,'');
  const pageUrl = `https://kiitfilmsociety.in/films/${slug}-${id}`;
  // Server injects real OG tags at /films/:slug for crawlers — no JS meta mutation needed.
  // NOTE: do NOT include pageUrl in `text` — navigator.share appends `url` automatically.
  const text = description ? `"${title}" — a film by KFS | KIIT Film Society\n${description}` : `"${title}" — a film by KFS | KIIT Film Society`;
  if (navigator.share) {
    navigator.share({ title: title + ' — KFS', text, url: pageUrl }).catch(()=>{});
  } else {
    _copyShareFallback(pageUrl);
  }
}

function shareBlogCard(id, title, excerpt, coverUrl) {
  const slug    = (title || '').toLowerCase().replace(/[^a-z0-9]+/g,'-').replace(/^-|-$/g,'');
  const pageUrl = `https://kiitfilmsociety.in/blog/${slug}-${id}`;
  // Server injects real OG tags at /blog/:slug for crawlers — no JS meta mutation needed.
  // NOTE: do NOT include pageUrl in `text` — navigator.share appends `url` automatically,
  // which would cause the link to appear twice in the share sheet.
  const text = excerpt ? `"${title}" — KFS Blog\n${excerpt}` : `"${title}" — KFS Blog`;
  if (navigator.share) {
    navigator.share({ title: title + ' — KFS Blog', text, url: pageUrl }).catch(()=>{});
  } else {
    _copyShareFallback(pageUrl);
  }
}

function shareEventCard(id, title, date, venue, directRegister=false) {
  const slug    = (title || '').toLowerCase().replace(/[^a-z0-9]+/g,'-').replace(/^-|-$/g,'');
  // ?register=1 tells checkRoute() to open the registration form directly on load,
  // instead of just landing on (and highlighting a card on) the events page —
  // a shareable, Google-Forms-style link straight to the form.
  const pageUrl = `https://kiitfilmsociety.in/events/${slug}-${id}` + (directRegister ? '?register=1' : '');
  // Server injects real OG tags at /events/:slug for crawlers — no JS meta mutation needed.
  // NOTE: do NOT include pageUrl in `text` — navigator.share appends `url` automatically.
  const lines = [directRegister ? `Register for "${title}" — KFS Event` : `"${title}" — KFS Event`];
  if (date)  lines.push('\u{1F4C5} ' + date);
  if (venue) lines.push('\u{1F4CD} ' + venue);
  const text = lines.join('\n');
  if (navigator.share) {
    navigator.share({ title: title + ' — KFS', text, url: pageUrl }).catch(()=>{});
  } else {
    _copyShareFallback(pageUrl);
  }
}

function _copyShareFallback(url) {
  // Show a brief "Copied!" toast instead of a WhatsApp fallback
  navigator.clipboard?.writeText(url).then(() => {
    _showShareToast('Link copied!');
  }).catch(() => {
    const waUrl = `https://wa.me/?text=${encodeURIComponent(url)}`;
    window.open(waUrl, '_blank');
  });
}

function _showShareToast(msg) {
  let t = document.getElementById('_share_toast');
  if (!t) {
    t = document.createElement('div');
    t.id = '_share_toast';
    t.style.cssText = [
      'position:fixed','bottom:28px','left:50%','transform:translateX(-50%) translateY(20px)',
      'background:#f5f5f5','color:#0a0a0a','font-size:13px','font-weight:600',
      'padding:10px 22px','border-radius:999px','pointer-events:none',
      'opacity:0','transition:opacity .2s,transform .2s','z-index:9999',
    ].join(';');
    document.body.appendChild(t);
  }
  t.textContent = msg;
  t.style.opacity = '1';
  t.style.transform = 'translateX(-50%) translateY(0)';
  clearTimeout(t._tid);
  t._tid = setTimeout(() => {
    t.style.opacity = '0';
    t.style.transform = 'translateX(-50%) translateY(20px)';
  }, 2200);
}

// ── SORT HOME FILMS ───────────────────────────────────────────────────────────
let _allHomeMovies = [];
function sortHomeFilms(type, btn) {
  document.querySelectorAll('.film-sort-pill').forEach(p=>p.classList.remove('active'));
  if (btn) btn.classList.add('active');
  if (!_allHomeMovies.length) return;
  let sorted = [..._allHomeMovies];
  if (type === 'top') {
    sorted.sort((a,b) => {
      const ra = window._movieRatings?.[a.id]?.avg || 0;
      const rb = window._movieRatings?.[b.id]?.avg || 0;
      return rb - ra;
    });
  } else if (type === 'loved') {
    sorted.sort((a,b) => {
      const ca = window._movieRatings?.[a.id]?.count || 0;
      const cb = window._movieRatings?.[b.id]?.count || 0;
      return cb - ca;
    });
  } else {
    sorted.sort((a,b) => (b.release_year||0) - (a.release_year||0));
  }
  const hmg = document.getElementById('home-movies-grid');
  if (!hmg) return;
  hmg.innerHTML = sorted.slice(0,8).map(m => {
    const rt = window._movieRatings && window._movieRatings[m.id];
    const ratingHtml = rt
      ? `<div class="hc-film-rating"><svg width="10" height="10" viewBox="0 0 24 24" fill="#f59e0b"><polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/></svg>${rt.avg.toFixed(1)}<span class="hc-film-rating-count">(${rt.count})</span></div>`
      : '';
    const posterHtml = m.poster_image
      ? `<div class="hc-film-poster-wrap"><img class="hc-film-poster" src="${m.poster_image}" alt="${m.title}" loading="lazy"></div>`
      : `<div class="hc-film-placeholder"><svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1" opacity=".3"><rect x="2" y="2" width="20" height="20" rx="2"></rect><path d="M7 2v20M17 2v20M2 12h20M2 7h5M17 7h5M2 17h5M17 17h5"></path></svg></div>`;
    return `<div class="hc-film-card" onclick="openMovie('${m.id}')">
      ${posterHtml}
      <div class="hc-film-info">
        <div class="hc-film-title">${kfsCrawlLink('/films/'+kfsSlug(m.title, m.id), m.title)}</div>
        <div class="hc-film-meta">${[m.release_year,(Array.isArray(m.genre)?m.genre:(m.genre?[m.genre]:[])).join(', ')].filter(Boolean).join(' · ')}</div>
        ${ratingHtml}
      </div>
    </div>`;
  }).join('');
}

function closeRegForm() {
  document.getElementById('reg-form-overlay').classList.remove('open');
  // Reset header visibility for next open
  const hdr = document.querySelector('.reg-form-header');
  if (hdr) hdr.style.display = '';
}

// ── T&C modal (full Terms & Conditions, opened from the registration form) ──
function openTCModal() {
  const overlay = document.getElementById('tc-modal-overlay');
  if (!overlay) return;
  overlay.classList.add('open');
  document.body.style.overflow = 'hidden';
}
function closeTCModal() {
  const overlay = document.getElementById('tc-modal-overlay');
  if (!overlay) return;
  overlay.classList.remove('open');
  document.body.style.overflow = '';
}
// "I Understand & Accept" — ticks the consent checkbox for the participant
// and clears any pending validation error, then dismisses the modal.
function acceptTCAndClose() {
  const cb = document.getElementById('rf-tc-checkbox');
  if (cb) {
    cb.checked = true;
    cb.classList.remove('shake');
  }
  const err = document.getElementById('rf-tc-error');
  if (err) err.classList.remove('visible');
  closeTCModal();
}
// Escape key closes the T&C modal (mirrors the donation T&C modal behaviour)
document.addEventListener('keydown', function(e) {
  if (e.key === 'Escape') {
    const overlay = document.getElementById('tc-modal-overlay');
    if (overlay && overlay.classList.contains('open')) closeTCModal();
  }
});
// Clear the "please accept" error the moment the participant ticks the box
// themselves (rather than via the modal's Accept button).
document.getElementById('rf-tc-checkbox')?.addEventListener('change', function() {
  if (this.checked) {
    document.getElementById('rf-tc-error')?.classList.remove('visible');
    this.classList.remove('shake');
  }
});

// Load SheetJS for Excel export
(function() {
  const s = document.createElement('script');
  s.src = 'https://cdnjs.cloudflare.com/ajax/libs/xlsx/0.18.5/xlsx.full.min.js';
  document.head.appendChild(s);
})();

// ════════════════════════════════════════════════════════════════════════════
// EDIT MY REGISTRATION (Public, OTP-gated, once per person)
// name+email lookup → OTP → pre-filled form (name/email locked) → one-time save
// ════════════════════════════════════════════════════════════════════════════
let _erfEventId = null;
let _erfEventTitle = '';
let _erfQuestions = [];       // flattened questions across all sections, in order
let _erfPrevAnswers = {};     // answers as they were before this edit
let _erfUneditableIds = [];   // question ids the server will always force back to their old value
let _erfEditToken = null;
let _erfImageFiles = {};      // qid -> File, for any re-uploaded images during edit

function openEditRegModal(eventId, eventTitle) {
  _erfEventId = eventId;
  _erfEventTitle = eventTitle || '';
  _erfEditToken = null;
  _erfImageFiles = {};
  document.getElementById('erf-event-label').textContent = _erfEventTitle;
  document.getElementById('erf-name').value = '';
  document.getElementById('erf-email').value = '';
  document.getElementById('erf-otp').value = '';
  ['erf-lookup-error', 'erf-otp-error', 'erf-edit-error'].forEach(id => {
    const el = document.getElementById(id); if (el) { el.style.display = 'none'; el.textContent = ''; }
  });
  _erfShowStep('lookup');
  document.getElementById('edit-reg-modal').style.display = 'flex';
}

// Entry point from emailed links: /?editReg=<eventId> — fetch the event first
// so we can show its title, then open the modal at step 1.
async function openEditRegModalById(eventId) {
  try {
    const events = await apiFetch('/api/events');
    const ev = (events || []).find(x => String(x.id) === String(eventId));
    openEditRegModal(eventId, ev ? ev.title : '');
  } catch (e) {
    openEditRegModal(eventId, '');
  }
}

function closeEditRegModal() {
  document.getElementById('edit-reg-modal').style.display = 'none';
}

function _erfShowStep(step) {
  ['lookup', 'otp', 'edit', 'success'].forEach(s => {
    const el = document.getElementById('erf-step-' + s);
    if (el) el.style.display = (s === step) ? 'block' : 'none';
  });
}

function erfBackToLookup() {
  _erfShowStep('lookup');
}

async function erfRequestOtp(isResend) {
  const name = document.getElementById('erf-name').value.trim();
  const email = document.getElementById('erf-email').value.trim();
  const errEl = document.getElementById('erf-lookup-error');
  if (errEl) errEl.style.display = 'none';

  if (!name || !email) {
    if (errEl) { errEl.textContent = 'Please enter both your name and email.'; errEl.style.display = 'block'; }
    return;
  }

  const btn = document.getElementById('erf-lookup-btn');
  const origHtml = btn ? btn.innerHTML : '';
  if (btn) { btn.disabled = true; btn.innerHTML = 'Sending…'; }

  try {
    const res = await fetch('/api/events/' + _erfEventId + '/form/edit/request-otp', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'include',
      body: JSON.stringify({ name, email }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      if (errEl) { errEl.textContent = data.error || 'Something went wrong. Please try again.'; errEl.style.display = 'block'; }
      return;
    }
    _erfShowStep('otp');
    document.getElementById('erf-otp').value = '';
    document.getElementById('erf-otp').focus();
  } catch (e) {
    if (errEl) { errEl.textContent = 'Network error. Please try again.'; errEl.style.display = 'block'; }
  } finally {
    if (btn) { btn.disabled = false; btn.innerHTML = origHtml; }
  }
}

async function erfVerifyOtp() {
  const email = document.getElementById('erf-email').value.trim();
  const otp = document.getElementById('erf-otp').value.trim();
  const errEl = document.getElementById('erf-otp-error');
  if (errEl) errEl.style.display = 'none';

  if (!otp || otp.length !== 6) {
    if (errEl) { errEl.textContent = 'Enter the 6-digit code.'; errEl.style.display = 'block'; }
    return;
  }

  const btn = document.getElementById('erf-otp-btn');
  const origHtml = btn ? btn.innerHTML : '';
  if (btn) { btn.disabled = true; btn.innerHTML = 'Verifying…'; }

  try {
    const res = await fetch('/api/events/' + _erfEventId + '/form/edit/verify-otp', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'include',
      body: JSON.stringify({ email, otp }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      if (errEl) { errEl.textContent = data.error || 'Incorrect or expired code.'; errEl.style.display = 'block'; }
      return;
    }

    if (data.locked) {
      _erfShowStep('edit');
      document.getElementById('erf-edit-fields').innerHTML = '';
      document.getElementById('erf-edit-btn').style.display = 'none';
      const lockedMsg = document.getElementById('erf-locked-msg');
      lockedMsg.textContent = data.message || 'This registration has already been edited once. Please contact the organisers if you need further changes.';
      lockedMsg.style.display = 'block';
      return;
    }

    _erfEditToken = data.edit_token;
    _erfPrevAnswers = data.answers || {};
    _erfUneditableIds = data.uneditable_question_ids || [];
    _erfImageFiles = {};

    // Fetch the form schema fresh so field types/labels/branching are current.
    const formRes = await fetch('/api/events/' + _erfEventId + '/form');
    const form = await formRes.json();
    const { sections } = clientParseFormSchema(form.questions);
    // Resolve the same branch path the registrant originally took, using
    // their previous answers — so we show exactly the fields relevant to them.
    const path = clientComputeSectionPath(sections, _erfPrevAnswers);
    _erfQuestions = path.questions;

    erfRenderEditForm();
    document.getElementById('erf-edit-btn').style.display = '';
    document.getElementById('erf-locked-msg').style.display = 'none';
    _erfShowStep('edit');
  } catch (e) {
    if (errEl) { errEl.textContent = 'Network error. Please try again.'; errEl.style.display = 'block'; }
  } finally {
    if (btn) { btn.disabled = false; btn.innerHTML = origHtml; }
  }
}

function erfRenderEditForm() {
  const container = document.getElementById('erf-edit-fields');
  container.innerHTML = _erfQuestions.map(q => erfBuildField(q)).join('');
  // Pre-fill + lock name/email fields, pre-fill everything else editable.
  for (const q of _erfQuestions) {
    const isLocked = _erfUneditableIds.includes(q.id);
    const val = _erfPrevAnswers[q.id];
    if (q.type === 'text' || q.type === 'email' || q.type === 'phone' || q.type === 'textarea') {
      const el = container.querySelector(`[data-eqid="${q.id}"] input, [data-eqid="${q.id}"] textarea`);
      if (el) {
        el.value = val || '';
        if (isLocked) { el.disabled = true; el.classList.add('erf-locked-field'); }
      }
    } else if (q.type === 'radio') {
      container.querySelectorAll(`input[name="eq_${q.id}"]`).forEach(inp => {
        if (inp.value === val) inp.checked = true;
        if (isLocked) inp.disabled = true;
      });
    } else if (q.type === 'checkbox') {
      const vals = Array.isArray(val) ? val : [];
      container.querySelectorAll(`input[data-eqid="${q.id}"]`).forEach(inp => {
        if (vals.includes(inp.value)) inp.checked = true;
        if (isLocked) inp.disabled = true;
      });
    } else if (q.type === 'image' && val) {
      const prev = document.getElementById('erf-img-preview-' + q.id);
      if (prev) { prev.src = val; prev.style.display = 'block'; }
    }
  }
}

function erfBuildField(q) {
  const isLocked = _erfUneditableIds.includes(q.id);
  const req = q.required ? `<span class="req-dot">*</span>` : '';
  const lockNote = isLocked ? `<span style="font-size:11px;color:var(--grey);font-weight:400"> (locked)</span>` : '';
  const label = `<div class="reg-field-label">${q.label || 'Question'}${req}${lockNote}</div>`;

  if (q.type === 'text' || q.type === 'email' || q.type === 'phone') {
    const t = q.type === 'email' ? 'email' : q.type === 'phone' ? 'tel' : 'text';
    return `<div class="reg-field" data-eqid="${q.id}">${label}
      <input class="reg-input" type="${t}" data-eqid-input ${q.required ? 'required' : ''}>
    </div>`;
  }
  if (q.type === 'textarea') {
    return `<div class="reg-field" data-eqid="${q.id}">${label}
      <textarea class="reg-textarea" data-eqid-input ${q.required ? 'required' : ''}></textarea>
    </div>`;
  }
  if (q.type === 'radio') {
    const opts = (q.options || []).map(opt => `
      <label class="reg-radio-item" onclick="if(!this.querySelector('input').disabled) this.parentNode.querySelectorAll('.reg-radio-item').forEach(l=>l.classList.remove('selected')), this.classList.add('selected')">
        <input type="radio" name="eq_${q.id}" value="${(opt||'').replace(/"/g,'&quot;')}" data-eqid="${q.id}"> ${opt}
      </label>`).join('');
    return `<div class="reg-field" data-eqid="${q.id}">${label}<div class="reg-radio-group">${opts}</div></div>`;
  }
  if (q.type === 'checkbox') {
    const opts = (q.options || []).map(opt => `
      <label class="reg-check-item" onclick="setTimeout(()=>this.classList.toggle('selected', this.querySelector('input').checked),0)">
        <input type="checkbox" value="${(opt||'').replace(/"/g,'&quot;')}" data-eqid="${q.id}"> ${opt}
      </label>`).join('');
    return `<div class="reg-field" data-eqid="${q.id}">${label}<div class="reg-check-group">${opts}</div></div>`;
  }
  if (q.type === 'image') {
    return `<div class="reg-field" data-eqid="${q.id}">${label}
      <div class="reg-image-upload" id="erf-img-upload-${q.id}">
        <input type="file" accept="image/*" onchange="erfPreviewImage(this,'${q.id}')">
        <div class="reg-image-upload-text">Click to replace image (optional)<br><span style="font-size:11px;opacity:.6">Leave blank to keep the current one</span></div>
        <img class="reg-image-preview" id="erf-img-preview-${q.id}" src="" alt="" style="display:none">
      </div>
    </div>`;
  }
  return `<div class="reg-field" data-eqid="${q.id}">${label}<input class="reg-input" type="text" data-eqid-input></div>`;
}

function erfPreviewImage(input, qid) {
  const file = input.files[0];
  if (!file) return;
  _erfImageFiles[qid] = file;
  const prev = document.getElementById('erf-img-preview-' + qid);
  if (prev) { prev.src = URL.createObjectURL(file); prev.style.display = 'block'; }
}

function erfCollectAnswers() {
  const container = document.getElementById('erf-edit-fields');
  const answers = {};
  for (const q of _erfQuestions) {
    if (_erfUneditableIds.includes(q.id)) { answers[q.id] = _erfPrevAnswers[q.id]; continue; }
    if (q.type === 'text' || q.type === 'email' || q.type === 'phone' || q.type === 'textarea') {
      const el = container.querySelector(`[data-eqid="${q.id}"] [data-eqid-input]`);
      answers[q.id] = el ? el.value.trim() : (_erfPrevAnswers[q.id] || '');
    } else if (q.type === 'radio') {
      const checked = container.querySelector(`input[name="eq_${q.id}"]:checked`);
      answers[q.id] = checked ? checked.value : (_erfPrevAnswers[q.id] || '');
    } else if (q.type === 'checkbox') {
      const checked = [...container.querySelectorAll(`input[data-eqid="${q.id}"]:checked`)].map(i => i.value);
      answers[q.id] = checked.length ? checked : (_erfPrevAnswers[q.id] || []);
    }
    // image: only included via _erfImageFiles (multipart) when re-uploaded; otherwise server keeps the old URL.
  }
  return answers;
}

async function erfSubmitEdit() {
  const errEl = document.getElementById('erf-edit-error');
  if (errEl) errEl.style.display = 'none';
  if (!_erfEditToken) return;

  const btn = document.getElementById('erf-edit-btn');
  const origHtml = btn ? btn.innerHTML : '';
  if (btn) { btn.disabled = true; btn.innerHTML = 'Saving…'; }

  try {
    const answers = erfCollectAnswers();
    const fd = new FormData();
    fd.append('edit_token', _erfEditToken);
    fd.append('answers', JSON.stringify(answers));
    for (const [qid, file] of Object.entries(_erfImageFiles)) fd.append(qid, file);

    const res = await fetch('/api/events/' + _erfEventId + '/form/edit/submit', {
      method: 'POST', credentials: 'include', body: fd,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      if (errEl) { errEl.textContent = data.error || 'Could not save changes. Please try again.'; errEl.style.display = 'block'; }
      return;
    }
    _erfShowStep('success');
  } catch (e) {
    if (errEl) { errEl.textContent = 'Network error. Please try again.'; errEl.style.display = 'block'; }
  } finally {
    if (btn) { btn.disabled = false; btn.innerHTML = origHtml; }
  }
}

// ══════════════════════════════════════════════════════════════════════════════
// SMART RECOMMENDATIONS — tag/genre/director-based engine
// Injected into movie-detail after every film page view.
// ══════════════════════════════════════════════════════════════════════════════

const _recsFilmIcon = `<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="2" width="20" height="20" rx="2.18"/><line x1="7" y1="2" x2="7" y2="22"/><line x1="17" y1="2" x2="17" y2="22"/><line x1="2" y1="12" x2="22" y2="12"/><line x1="2" y1="7" x2="7" y2="7"/><line x1="17" y1="7" x2="22" y2="7"/><line x1="2" y1="17" x2="7" y2="17"/><line x1="17" y1="17" x2="22" y2="17"/></svg>`;
const _recsDirIcon  = `<svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg>`;
const _recsGenreIcon = `<svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg>`;

async function loadFilmRecommendations(movieId, movieTitle) {
  const sec   = document.getElementById('film-recs-section');
  const grid  = document.getElementById('film-recs-grid');
  const titleRef = document.getElementById('film-recs-title-ref');
  if (!sec || !grid) return;
  sec.style.display = 'none';
  grid.innerHTML = '';
  try {
    const recs = await apiFetch('/api/recommendations/' + movieId);
    if (!recs || !recs.length) return;
    if (titleRef) titleRef.textContent = movieTitle || 'this film';
    grid.innerHTML = recs.map(m => {
      const genres = Array.isArray(m.genre) ? m.genre : [];
      // Determine the match reason
      const isDir = m._reason === 'director';
      const reasonHtml = isDir
        ? `<div class="film-rec-reason">${_recsDirIcon} Same director</div>`
        : genres.length
          ? `<div class="film-rec-reason">${_recsGenreIcon} ${genres.slice(0,2).join(' · ')}</div>`
          : '';
      return `<div class="film-rec-card" onclick="openMovie('${m.id}')">
        ${m.poster_image
          ? `<img class="film-rec-poster" src="${m.poster_image}" alt="${m.title}" loading="lazy">`
          : `<div class="film-rec-poster-ph">${_recsFilmIcon}</div>`}
        <div class="film-rec-info">
          <div class="film-rec-title">${kfsCrawlLink('/films/'+kfsSlug(m.title, m.id), m.title)}</div>
          <div class="film-rec-meta">${m.release_year || ''}</div>
          ${reasonHtml}
        </div>
      </div>`;
    }).join('');
    sec.style.display = 'block';
  } catch(e) { /* silent */ }
}

// Patch openMovie once on load to always inject recommendations
let _recsPatchApplied = false;
function _ensureRecsPatch() {
  if (_recsPatchApplied || typeof openMovie !== 'function') return;
  _recsPatchApplied = true;
  const _orig = openMovie;
  openMovie = async function(id) {
    await _orig(id);
    const m = window._allMoviesCache ? window._allMoviesCache.find(x => String(x.id) === String(id)) : null;
    setTimeout(() => loadFilmRecommendations(id, m ? m.title : ''), 100);
  };
}
window.addEventListener('load', _ensureRecsPatch);


// ══════════════════════════════════════════════════════════════════════════════
// KFS WRAPPED — Spotify-style annual recap
// Data sources: localStorage (watched films, read blogs) + /api/wrapped/stats
// ══════════════════════════════════════════════════════════════════════════════

// ══════════════════════════════════════════════════════════════════════════════
// KFS WRAPPED — Spotify-style annual recap
// Data sources: localStorage (watched films, events registered, read blogs) + /api/wrapped/stats
// No emojis — all icons are inline SVG themed to match the UI.
// ══════════════════════════════════════════════════════════════════════════════

let _wrappedCards = [];
let _wrappedIndex = 0;
let _wrappedStats = null;
let _wrappedConfig = {};

// ── SVG icon library for cards ────────────────────────────────────────────────
const W_ICONS = {
  film:   `<svg class="wrapped-card-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="2" width="20" height="20" rx="2.18"/><line x1="7" y1="2" x2="7" y2="22"/><line x1="17" y1="2" x2="17" y2="22"/><line x1="2" y1="12" x2="22" y2="12"/><line x1="2" y1="7" x2="7" y2="7"/><line x1="17" y1="7" x2="22" y2="7"/><line x1="2" y1="17" x2="7" y2="17"/><line x1="17" y1="17" x2="22" y2="17"/></svg>`,
  play:   `<svg class="wrapped-card-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><polygon points="10 8 16 12 10 16 10 8" fill="currentColor" stroke="none" opacity=".7"/></svg>`,
  star:   `<svg class="wrapped-card-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/></svg>`,
  book:   `<svg class="wrapped-card-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20"/><path d="M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z"/></svg>`,
  event:  `<svg class="wrapped-card-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="18" rx="2"/><line x1="16" y1="2" x2="16" y2="6"/><line x1="8" y1="2" x2="8" y2="6"/><line x1="3" y1="10" x2="21" y2="10"/></svg>`,
  chart:  `<svg class="wrapped-card-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="20" x2="18" y2="10"/><line x1="12" y1="20" x2="12" y2="4"/><line x1="6" y1="20" x2="6" y2="14"/><line x1="2" y1="20" x2="22" y2="20"/></svg>`,
  globe:  `<svg class="wrapped-card-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg>`,
  heart:  `<svg class="wrapped-card-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M20.84 4.61a5.5 5.5 0 0 0-7.78 0L12 5.67l-1.06-1.06a5.5 5.5 0 0 0-7.78 7.78l1.06 1.06L12 21.23l7.78-7.78 1.06-1.06a5.5 5.5 0 0 0 0-7.78z"/></svg>`,
  lens:   `<svg class="wrapped-card-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>`,
  sun:    `<svg class="wrapped-card-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="5"/><line x1="12" y1="1" x2="12" y2="3"/><line x1="12" y1="21" x2="12" y2="23"/><line x1="4.22" y1="4.22" x2="5.64" y2="5.64"/><line x1="18.36" y1="18.36" x2="19.78" y2="19.78"/><line x1="1" y1="12" x2="3" y2="12"/><line x1="21" y1="12" x2="23" y2="12"/><line x1="4.22" y1="19.78" x2="5.64" y2="18.36"/><line x1="18.36" y1="5.64" x2="19.78" y2="4.22"/></svg>`,
  tape:   `<svg class="wrapped-card-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M15.5 2H8.5A6.5 6.5 0 0 0 2 8.5v7A6.5 6.5 0 0 0 8.5 22h7A6.5 6.5 0 0 0 22 15.5v-7A6.5 6.5 0 0 0 15.5 2z"/><circle cx="12" cy="12" r="3"/><circle cx="6.5" cy="6.5" r="1.2" fill="currentColor" stroke="none"/><circle cx="17.5" cy="6.5" r="1.2" fill="currentColor" stroke="none"/><circle cx="17.5" cy="17.5" r="1.2" fill="currentColor" stroke="none"/><circle cx="6.5" cy="17.5" r="1.2" fill="currentColor" stroke="none"/></svg>`,
  award:  `<svg class="wrapped-card-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="8" r="6"/><path d="M15.477 12.89L17 22l-5-3-5 3 1.523-9.11"/></svg>`,
  broadcast:`<svg class="wrapped-card-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M3 11l19-9-9 19-2-8-8-2z"/></svg>`,
};

// Fun-card icon options for admin picker
const W_FUN_ICONS = ['film','play','star','book','event','chart','globe','heart','lens','sun','tape','award'];

// Card colour themes. Every card is a dark frame with ONE accent colour.
// c1/c2 = background gradient stops, fg = text colour, ac = accent (icons, light leak).
const WRAPPED_THEMES = [
  { c1: '#101010', c2: '#1b1b1a', fg: '#f2f2ef', ac: '#d8d8d2' },
  { c1: '#0d0f1f', c2: '#1a1f45', fg: '#e2e5ff', ac: '#8a95ff' },
  { c1: '#0b130e', c2: '#13261b', fg: '#d9f5e2', ac: '#5fd08c' },
  { c1: '#170b0c', c2: '#2b1315', fg: '#ffdede', ac: '#ff7070' },
  { c1: '#15110a', c2: '#2b2109', fg: '#fcf0cc', ac: '#f3c24f' },
  { c1: '#0a0e17', c2: '#10203a', fg: '#d6e7ff', ac: '#5aaaff' },
  { c1: '#140e0a', c2: '#2b1b12', fg: '#f7ddc6', ac: '#ea9760' },
  { c1: '#0a1215', c2: '#102429', fg: '#cff3ff', ac: '#4fcbea' },
];

// Admin picks a broadcast theme by name (config.broadcast_theme); names kept for backwards compatibility.
const BROADCAST_THEMES = {
  dark:    WRAPPED_THEMES[0],
  slate:   WRAPPED_THEMES[5],
  forest:  WRAPPED_THEMES[2],
  crimson: WRAPPED_THEMES[3],
  gold:    WRAPPED_THEMES[4],
};

function _wrappedTheme(i) { return WRAPPED_THEMES[i % WRAPPED_THEMES.length]; }

// ── Small helpers ─────────────────────────────────────────────────────────────
// Everything that ends up inside card HTML is escaped (titles, admin text, URLs).
function _wEsc(s) {
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}
function _wUrl(u) {
  u = String(u || '').trim();
  return (/^(https?:)?\/\//i.test(u) || u.charAt(0) === '/' || /^data:image\//i.test(u)) ? _wEsc(u) : '';
}
function _wFirstName(d) { return d ? String(d).split(/[,|]+/)[0].trim() : ''; }
function _wReduceMotion() {
  return !!(window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);
}
const _W_TICK = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="20 6 9 17 4 12"/></svg>';

// Credits-style list: hairline rows instead of nested cards.
const _W_LOCK = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/></svg>';
function _wList(items, total) {
  if (!items.length) return '';
  return `<div class="wrapped-card-events-row">${items.map(t =>
    `<div class="wrapped-card-event-item">${_W_TICK}<span>${_wEsc(t)}</span></div>`).join('')}</div>` +
    (total > items.length ? `<div class="wrapped-card-more">+${total - items.length} more</div>` : '');
}
function _wStat(n) {
  return `<div class="wrapped-card-stat${String(n).length > 3 ? ' is-long' : ''}" data-count="${n}">${n}</div>`;
}

// ── Get registered events from localStorage ───────────────────────────────────
function getRegisteredEvents() {
  try { return JSON.parse(localStorage.getItem('kfs_registered_events') || '{}'); } catch { return {}; }
}


// ── Personalisation helpers (all local: nothing leaves the device) ────────────
const W_NAME_KEY = 'kfs_wrapped_name';
const W_MUTE_KEY = 'kfs_wrapped_muted';
const W_RESOLVE_KEY = 'kfs_wrapped_resolution';
const W_MONTHS = ['January','February','March','April','May','June','July','August','September','October','November','December'];

function _wName() {
  try { return (localStorage.getItem(W_NAME_KEY) || '').replace(/\s+/g, ' ').trim().slice(0, 24); } catch (e) { return ''; }
}
function _wSetName(v) {
  v = String(v || '').replace(/[<>]/g, '').replace(/\s+/g, ' ').trim().slice(0, 24);
  try { if (v) localStorage.setItem(W_NAME_KEY, v); else localStorage.removeItem(W_NAME_KEY); } catch (e) {}
  return v;
}
function _wGreeting() {
  const h = new Date().getHours();
  return h < 5 ? 'Burning the midnight oil' : h < 12 ? 'Good morning' : h < 17 ? 'Good afternoon' : h < 21 ? 'Good evening' : 'Good night';
}
// Long copy should not be set in 60px condensed capitals; pick a calmer style by length.
function _wHeadCls(text) {
  const n = String(text || '').trim().length;
  return n > 70 ? 'is-message' : n > 34 ? 'is-small' : '';
}
function _wTitleCls(text) {
  return String(text || '').trim().length > 26 ? 'is-small' : 'is-title';
}

// Every dated action this device remembers, oldest first.
function _wTimeline(watched, read, events) {
  const items = [];
  const ok = ts => typeof ts === 'number' && ts > 1e11 && ts < 4e12;
  Object.keys(watched).forEach(id => { const ts = Number(watched[id]); if (ok(ts)) items.push({ ts, kind: 'film', id }); });
  Object.keys(read).forEach(id => { const ts = Number(read[id]); if (ok(ts)) items.push({ ts, kind: 'read', id }); });
  Object.keys(events).forEach(id => { const ts = Number(events[id] && events[id].ts); if (ok(ts)) items.push({ ts, kind: 'event', id }); });
  return items.sort((a, b) => a.ts - b.ts);
}
function _wDaypart(items) {
  const b = { owl: 0, dawn: 0, day: 0, golden: 0 };
  items.forEach(it => {
    const h = new Date(it.ts).getHours();
    if (h >= 22 || h < 5) b.owl++; else if (h < 10) b.dawn++; else if (h < 17) b.day++; else b.golden++;
  });
  const top = Object.keys(b).sort((x, y) => b[y] - b[x])[0];
  const copy = {
    owl:    { title: 'The Night Owl',           sub: 'Most of your KFS moments happen after dark. Hope the chai was strong.' },
    dawn:   { title: 'The Early Bird',          sub: 'You catch the story before the rest of campus wakes up.' },
    day:    { title: 'The Matinee Soul',        sub: 'Afternoons, a good film, no notes. Perfect.' },
    golden: { title: 'The Golden-Hour Regular', sub: 'You show up when the evening light does. Smart.' },
  };
  return Object.assign({ key: top, n: b[top] }, copy[top]);
}

// ── Fit engine ────────────────────────────────────────────────────────────────
// CSS sizes text in card-width units, then multiplies by --fit. This lowers --fit
// until the content really fits the card (height and width). Only if even the
// minimum is not enough does the body become softly scrollable. Nothing is clipped.
const W_FIT_MIN = 0.52;
function _wFitCard(card) {
  if (!card) return;
  const body = card.querySelector('.wrapped-card-body');
  const fit = card.querySelector('.wrapped-card-fit');
  if (!body || !fit) return;
  body.classList.remove('is-scroll');
  const wide = fit.querySelectorAll('.wrapped-card-headline,.wrapped-card-stat,.wrapped-card-blog-title,.wrapped-card-note-text');
  const over = () => {
    if (fit.offsetHeight > body.clientHeight + 1) return true;
    for (let i = 0; i < wide.length; i++) if (wide[i].scrollWidth > wide[i].clientWidth + 1) return true;
    return false;
  };
  let f = 1, guard = 0;
  card.style.setProperty('--fit', '1');
  while (over() && f > W_FIT_MIN && guard++ < 24) {
    f = Math.max(W_FIT_MIN, +(f - 0.04).toFixed(2));
    card.style.setProperty('--fit', String(f));
  }
  if (over()) body.classList.add('is-scroll');
}
function _wFitAll() {
  const deck = document.getElementById('wrapped-deck');
  if (!deck) return;
  const cards = Array.prototype.slice.call(deck.children);
  const active = deck.querySelector('.wrapped-card[data-state="active"]');
  if (active) _wFitCard(active);
  let i = 0;
  (function next() {
    if (i >= cards.length) return;
    if (cards[i] !== active) _wFitCard(cards[i]);
    i++;
    setTimeout(next, 0);
  })();
}
let _wFitTimer = 0;
function _wFitSoon() { clearTimeout(_wFitTimer); _wFitTimer = setTimeout(_wFitAll, 120); }

// ── Background music ──────────────────────────────────────────────────────────
// Default: "Dreamy Flashback" by Kevin MacLeod (incompetech.com), CC BY 4.0: free with credit.
// Admin can replace it in Wrapped settings (music_url / music_title). The host of a custom
// URL must also be listed in mediaSrc in server.js.
const W_MUSIC_DEFAULT = {
  urls: [
    'https://incompetech.com/music/royalty-free/mp3-royaltyfree/Dreamy%20Flashback.mp3',
    'https://aux.incompetech.com/music/royalty-free/mp3-royaltyfree/Dreamy%20Flashback.mp3',
  ],
  credit: 'Music: \u201CDreamy Flashback\u201D by Kevin MacLeod (incompetech.com), CC BY 4.0',
  title: 'Dreamy Flashback', artist: 'Kevin MacLeod',
};
const _wMusic = { el: null, idx: 0, dead: false, playing: false, resume: false, raf: 0, vol: 0.3 };

function _wMusicCfg() {
  const c = _wrappedConfig || {};
  if (c.music_enabled === false) return null;
  const custom = String(c.music_url || '').trim();
  if (custom && /^https:\/\//i.test(custom)) {
    return { urls: [custom], credit: c.music_title ? 'Music: ' + String(c.music_title) : '', title: c.music_title || 'KFS Wrapped', artist: 'KFS' };
  }
  return W_MUSIC_DEFAULT;
}
function _wMusicUi() {
  const btn = document.getElementById('wrapped-music-btn');
  const cr = document.getElementById('wrapped-music-credit');
  const cfg = _wMusicCfg();
  const show = !!cfg && !_wMusic.dead;
  if (btn) {
    btn.hidden = !show;
    btn.setAttribute('data-on', _wMusic.playing ? 'true' : 'false');
    btn.setAttribute('aria-pressed', _wMusic.playing ? 'true' : 'false');
    btn.setAttribute('aria-label', _wMusic.playing ? 'Mute background music' : 'Play background music');
  }
  if (cr) { cr.textContent = show && cfg.credit ? cfg.credit : ''; cr.hidden = !(show && cfg.credit); }
}
function _wMusicEnsure() {
  if (_wMusic.el || _wMusic.dead) return _wMusic.el;
  const cfg = _wMusicCfg();
  if (!cfg) return null;
  const a = new Audio();
  a.loop = true; a.preload = 'auto'; a.volume = 0;
  a.setAttribute('playsinline', '');
  a.addEventListener('error', () => {
    // try the next mirror; if all fail, quietly hide the player (the page works fine without sound)
    if (_wMusic.idx < cfg.urls.length - 1) {
      _wMusic.idx++;
      a.src = cfg.urls[_wMusic.idx];
      if (_wMusic.playing) a.play().catch(() => {});
    } else {
      _wMusic.dead = true; _wMusic.playing = false; _wMusicUi();
    }
  });
  a.src = cfg.urls[0];
  _wMusic.el = a;
  try {
    if ('mediaSession' in navigator && window.MediaMetadata) {
      navigator.mediaSession.metadata = new MediaMetadata({ title: cfg.title, artist: cfg.artist, album: 'KFS Wrapped' });
    }
  } catch (e) {}
  return a;
}
function _wMusicFade(to, ms, done) {
  const a = _wMusic.el;
  if (!a) { if (done) done(); return; }
  cancelAnimationFrame(_wMusic.raf);
  const from = a.volume, t0 = performance.now();
  (function step(now) {
    const p = Math.min(1, (now - t0) / ms);
    try { a.volume = Math.max(0, Math.min(1, from + (to - from) * (1 - Math.pow(1 - p, 3)))); } catch (e) {}
    if (p < 1) _wMusic.raf = requestAnimationFrame(step); else if (done) done();
  })(t0);
}
// Must be called straight from a tap/click (browsers block sound otherwise).
function wrappedMusicStart() {
  let muted = false;
  try { muted = localStorage.getItem(W_MUTE_KEY) === '1'; } catch (e) {}
  _wMusicUi();
  if (muted) return;
  const a = _wMusicEnsure();
  if (!a) return;
  const p = a.play();
  _wMusic.playing = true; _wMusicUi();
  const ok = () => _wMusicFade(_wMusic.vol, 2200);
  if (p && p.then) {
    p.then(ok).catch(() => { _wMusic.playing = false; _wMusicUi(); }); // blocked: the button lets people start it
  } else ok();
}
function wrappedMusicStop() {
  const a = _wMusic.el;
  if (!a || !_wMusic.playing) { _wMusic.playing = false; _wMusicUi(); return; }
  _wMusic.playing = false; _wMusicUi();
  _wMusicFade(0, 500, () => { try { a.pause(); } catch (e) {} });
}
function toggleWrappedMusic() {
  if (_wMusic.dead) return;
  if (_wMusic.playing) {
    try { localStorage.setItem(W_MUTE_KEY, '1'); } catch (e) {}
    wrappedMusicStop();
  } else {
    try { localStorage.setItem(W_MUTE_KEY, '0'); } catch (e) {}
    wrappedMusicStart();
  }
}
document.addEventListener('visibilitychange', () => {
  const a = _wMusic.el;
  if (!a) return;
  if (document.hidden) {
    _wMusic.resume = _wMusic.playing;
    if (_wMusic.playing) { cancelAnimationFrame(_wMusic.raf); try { a.pause(); } catch (e) {} }
  } else if (_wMusic.resume && _wMusic.playing) {
    _wMusic.resume = false;
    a.play().then(() => _wMusicFade(_wMusic.vol, 900)).catch(() => { _wMusic.playing = false; _wMusicUi(); });
  }
});
window.addEventListener('pagehide', () => { try { if (_wMusic.el) _wMusic.el.pause(); } catch (e) {} });

// ── Build the set of cards based on user data + server stats ──────────────────
function buildWrappedCards(stats, config) {
  stats = stats || {};
  config = config || {};
  const cards = [];
  const watchedMovies    = getWatchedMovies();    // {id: timestamp}
  const readBlogs        = getBlogReadState();    // {id: timestamp}
  const registeredEvents = getRegisteredEvents(); // {id: {title,ts}}

  const watchedIds   = Object.keys(watchedMovies);
  const readIds      = Object.keys(readBlogs);
  const eventIds     = Object.keys(registeredEvents);
  const watchedCount = watchedIds.length;
  const readCount    = readIds.length;
  const eventCount   = eventIds.length;

  const allMovies = Array.isArray(stats.allMovies) ? stats.allMovies : [];
  const myMovies  = watchedIds.map(id => allMovies.find(m => String(m.id) === String(id))).filter(Boolean);

  // My genre breakdown
  const myGenreCount = {};
  myMovies.forEach(m => {
    const genres = Array.isArray(m.genre) ? m.genre : [];
    genres.forEach(g => { if (g) myGenreCount[g] = (myGenreCount[g] || 0) + 1; });
  });
  const myTopGenres = Object.entries(myGenreCount).sort((a, b) => b[1] - a[1]).slice(0, 3).map(([g]) => g);
  const genreTotal = Object.keys(myGenreCount).reduce((t, g) => t + myGenreCount[g], 0) || 1;

  // Most-liked movie: highest community average rating among watched movies,
  // falling back to the most recently watched one when there is no rating data.
  const ratings = stats.movieRatings || {}; // {id: {avg, count}}
  let myFavouriteMovie = null;
  if (myMovies.length > 0) {
    let bestAvg = -1;
    myMovies.forEach(m => {
      const r = ratings[String(m.id)];
      if (r && r.avg > bestAvg) { bestAvg = r.avg; myFavouriteMovie = m; }
    });
    if (!myFavouriteMovie) {
      myFavouriteMovie = [...myMovies].sort((a, b) => (watchedMovies[b.id] || 0) - (watchedMovies[a.id] || 0))[0];
    }
  }

  // Most recently watched films (up to 3 for the poster fan), excluding the favourite
  const recentMovies = [...myMovies]
    .sort((a, b) => (watchedMovies[b.id] || 0) - (watchedMovies[a.id] || 0))
    .filter(m => !myFavouriteMovie || String(m.id) !== String(myFavouriteMovie.id))
    .slice(0, 3);

  const myEventTitles = eventIds.map(id => registeredEvents[id] && registeredEvents[id].title).filter(Boolean).slice(0, 4);
  const year = String(config.year || new Date().getFullYear());
  const y = _wEsc(year);
  const myName = _wName();
  const nmH = _wEsc(myName);
  const timeline = _wTimeline(watchedMovies, readBlogs, registeredEvents);

  // ── Broadcast (admin message) ─────────────────────────────────────────────
  if (config.broadcast && String(config.broadcast).trim()) {
    cards.push({
      id: 'broadcast', theme: BROADCAST_THEMES[config.broadcast_theme] || BROADCAST_THEMES.dark,
      label: 'A message from KFS',
      share: { big: 'FROM KFS', label: '', sub: String(config.broadcast).trim() },
      render: () => `
        ${W_ICONS.broadcast}
        <div class="wrapped-card-eyebrow">From KFS</div>
        <div class="wrapped-card-headline ${String(config.broadcast).trim().length > 70 ? 'is-message' : 'is-small'}">${_wEsc(config.broadcast)}</div>`,
    });
  }

  // ── Intro ─────────────────────────────────────────────────────────────────
  cards.push({
    id: 'intro', theme: _wrappedTheme(0), label: 'Your year in cinema',
    share: { big: myName ? (myName.toUpperCase() + '\u2019S YEAR\nIN CINEMA') : 'YOUR YEAR\nIN CINEMA', label: 'KFS ' + year, sub: '' },
    render: () => `
      ${W_ICONS.tape}
      <div class="wrapped-card-eyebrow">KFS · ${y}</div>
      <div class="wrapped-card-headline">${myName ? nmH + '\u2019s Year<br>in Cinema' : 'Your Year<br>in Cinema'}</div>
      <div class="wrapped-card-sub">${_wEsc(_wGreeting())}${myName ? ', ' + nmH : ''}. Grab a chai. Here is your year at KFS, one card at a time.</div>`,
  });

  // ── Where it began: first film marked as watched ───────────────────────────
  const firstFilm = timeline.find(it => it.kind === 'film');
  const firstMovie = firstFilm ? allMovies.find(m => String(m.id) === String(firstFilm.id)) : null;
  if (firstFilm && firstMovie) {
    const when = new Date(firstFilm.ts).toLocaleDateString('en-IN', { day: 'numeric', month: 'long' });
    cards.push({
      id: 'first-frame', theme: _wrappedTheme(5), label: 'Where it began: ' + firstMovie.title,
      share: { big: String(firstMovie.title).toUpperCase(), label: 'where my KFS year began', sub: when },
      render: () => `
        ${_wUrl(firstMovie.poster_image)
          ? `<img class="wrapped-card-film-poster is-hero" src="${_wUrl(firstMovie.poster_image)}" alt="Poster of ${_wEsc(firstMovie.title)}" loading="lazy" decoding="async">`
          : W_ICONS.play}
        <div class="wrapped-card-eyebrow">Where it began</div>
        <div class="wrapped-card-headline ${_wTitleCls(firstMovie.title)}">${_wEsc(firstMovie.title)}</div>
        <div class="wrapped-card-sub">${_wEsc(when)}. The first film you marked as watched. Everything after that was a bonus.</div>`,
    });
  }

  // ── Your most-loved film ──────────────────────────────────────────────────
  if (myFavouriteMovie) {
    const fav = myFavouriteMovie;
    const favRating = ratings[String(fav.id)];
    const meta = [fav.release_year, _wFirstName(fav.director)].filter(Boolean).join(' · ');
    cards.push({
      id: 'my-fav-movie', theme: _wrappedTheme(1), label: 'Your most-loved film: ' + fav.title,
      share: { big: String(fav.title).toUpperCase(), label: 'my most-loved film', sub: favRating ? `${Number(favRating.avg).toFixed(1)} / 5 from the community` : '' },
      render: () => `
        ${_wUrl(fav.poster_image)
          ? `<img class="wrapped-card-film-poster is-hero" src="${_wUrl(fav.poster_image)}" alt="Poster of ${_wEsc(fav.title)}" loading="lazy" decoding="async">`
          : W_ICONS.award}
        <div class="wrapped-card-eyebrow">Your most-loved film</div>
        <div class="wrapped-card-headline ${_wTitleCls(fav.title)}">${_wEsc(fav.title)}</div>
        ${meta ? `<div class="wrapped-card-sub">${_wEsc(meta)}</div>` : ''}
        ${favRating
          ? `<div class="wrapped-card-rating">
               <svg viewBox="0 0 24 24" fill="currentColor" stroke="none" aria-hidden="true"><polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/></svg>
               <span data-count="${Number(favRating.avg).toFixed(1)}" data-dec="1">${Number(favRating.avg).toFixed(1)}</span>
               <small>/5 · ${favRating.count} ${favRating.count === 1 ? 'review' : 'reviews'}</small>
             </div>`
          : `<div class="wrapped-card-sub">The one that stayed with you.</div>`}`,
    });
  }

  // ── Films watched count ───────────────────────────────────────────────────
  cards.push({
    id: 'films-watched', theme: _wrappedTheme(2), label: `${watchedCount} ${watchedCount === 1 ? 'film' : 'films'} watched`,
    share: { big: String(watchedCount), label: watchedCount === 1 ? 'film watched' : 'films watched', sub: 'on my KFS list' },
    render: () => {
      const msg = watchedCount === 0 ? 'Start exploring the KFS library. Mark films as watched to track your journey.'
        : watchedCount >= 20 ? 'Seriously cinematic. You live here.'
        : watchedCount >= 10 ? 'Incredible dedication to the craft.'
        : watchedCount >= 5  ? "You're building a real filmography."
        : 'Every film is a new perspective.';
      return `
        ${W_ICONS.film}
        <div class="wrapped-card-eyebrow">Films on your list</div>
        ${_wStat(watchedCount)}
        <div class="wrapped-card-stat-label">${watchedCount === 1 ? 'film' : 'films'} watched</div>
        <div class="wrapped-card-sub">${_wEsc(msg)}</div>
        ${_wList(myMovies.slice(0, 4).map(m => m.title + (m.release_year ? ' · ' + m.release_year : '')), myMovies.length)}`;
    },
  });

  // ── More from the watchlist (poster fan) ──────────────────────────────────
  if (recentMovies.length > 0) {
    const posters = recentMovies.filter(m => _wUrl(m.poster_image));
    cards.push({
      id: 'my-films', theme: _wrappedTheme(3), label: 'More from your watchlist',
      share: { big: String(recentMovies[0].title).toUpperCase(), label: 'also on my watchlist', sub: recentMovies.length > 1 ? `+${recentMovies.length - 1} more` : '' },
      render: () => `
        ${posters.length ? `<div class="wrapped-card-film-row">${posters.map(m =>
          `<img class="wrapped-card-film-poster" src="${_wUrl(m.poster_image)}" alt="Poster of ${_wEsc(m.title)}" loading="lazy" decoding="async">`).join('')}</div>` : W_ICONS.film}
        <div class="wrapped-card-eyebrow">More from your watchlist</div>
        <div class="wrapped-card-headline ${_wTitleCls(recentMovies[0].title)}">${_wEsc(recentMovies[0].title)}</div>
        <div class="wrapped-card-sub">${_wEsc([recentMovies[0].release_year, _wFirstName(recentMovies[0].director)].filter(Boolean).join(' · '))}</div>
        ${recentMovies.length > 1 ? `<div class="wrapped-card-more">+${recentMovies.length - 1} more on your list</div>` : ''}`,
    });
  }

  // ── Top genre ─────────────────────────────────────────────────────────────
  if (myTopGenres.length > 0) {
    cards.push({
      id: 'top-genre', theme: _wrappedTheme(4), label: 'Your top genre: ' + myTopGenres[0],
      share: { big: myTopGenres[0].toUpperCase(), label: 'my top genre', sub: '' },
      render: () => `
        ${W_ICONS.chart}
        <div class="wrapped-card-eyebrow">Your top genre</div>
        <div class="wrapped-card-headline">${_wEsc(myTopGenres[0])}</div>
        <div class="wrapped-card-sub">You gravitate towards ${_wEsc(myTopGenres[0].toLowerCase())} films.</div>
        ${myTopGenres.length > 1 ? `<div class="wrapped-taste">${myTopGenres.map((g, gi) => {
          const pc = Math.round((myGenreCount[g] / genreTotal) * 100);
          return `<div class="wrapped-taste-row"><span>${_wEsc(g)}</span><b>${pc}%</b><i style="--p:${(pc / 100).toFixed(2)};--k:${gi}"></i></div>`;
        }).join('')}</div>` : ''}`,
    });
  } else if (Array.isArray(stats.topGenres) && stats.topGenres.length) {
    const tg = stats.topGenres;
    cards.push({
      id: 'top-genre-kfs', theme: _wrappedTheme(4), label: "KFS's most made genre: " + tg[0].genre,
      share: { big: String(tg[0].genre).toUpperCase(), label: "KFS's most made genre", sub: '' },
      render: () => `
        ${W_ICONS.chart}
        <div class="wrapped-card-eyebrow">KFS's most made genre</div>
        <div class="wrapped-card-headline">${_wEsc(tg[0].genre)}</div>
        <div class="wrapped-card-sub">KFS has made <strong>${_wEsc(tg[0].count)}</strong> ${_wEsc(String(tg[0].genre).toLowerCase())} films.</div>
        <div class="wrapped-card-genres">${tg.slice(0, 4).map(g => `<span class="wrapped-card-genre-pill">${_wEsc(g.genre)}</span>`).join('')}</div>`,
    });
  }

  // ── Events attended ───────────────────────────────────────────────────────
  cards.push({
    id: 'events-attended', theme: _wrappedTheme(5), label: `${eventCount} ${eventCount === 1 ? 'event' : 'events'} this year`,
    share: { big: String(eventCount), label: eventCount === 1 ? 'event attended' : 'events attended', sub: 'at KIIT Film Society' },
    render: () => `
      ${W_ICONS.event}
      <div class="wrapped-card-eyebrow">Events attended</div>
      ${_wStat(eventCount)}
      <div class="wrapped-card-stat-label">${eventCount === 1 ? 'event' : 'events'} this year</div>
      ${eventCount === 0 ? '<div class="wrapped-card-sub">Register for KFS events to see them here.</div>' : ''}
      ${_wList(myEventTitles, eventCount)}`,
  });

  // ── Blogs read ────────────────────────────────────────────────────────────
  const allBlogs = Array.isArray(stats.allBlogs) ? stats.allBlogs : [];
  const myBlogs = readIds.map(id => allBlogs.find(b => String(b.id) === String(id))).filter(Boolean);
  cards.push({
    id: 'blogs-read', theme: _wrappedTheme(6), label: `${readCount} ${readCount === 1 ? 'article' : 'articles'} explored`,
    share: { big: String(readCount), label: readCount === 1 ? 'article read' : 'articles read', sub: 'on the KFS blog' },
    render: () => `
      ${W_ICONS.book}
      <div class="wrapped-card-eyebrow">Blog posts read</div>
      ${_wStat(readCount)}
      <div class="wrapped-card-stat-label">${readCount === 1 ? 'article' : 'articles'} explored</div>
      <div class="wrapped-card-sub">${readCount === 0 ? 'The KFS blog is full of film essays and behind-the-scenes stories.' : 'Curiosity looks good on you.'}</div>
      ${_wList(myBlogs.slice(0, 4).map(b => b.title), myBlogs.length)}`,
  });

  // ── Your busiest month + when you show up (needs dated activity) ──────────
  if (timeline.length >= 2) {
    const mc = new Array(12).fill(0);
    timeline.forEach(it => { mc[new Date(it.ts).getMonth()]++; });
    const maxC = Math.max.apply(null, mc);
    const topM = mc.indexOf(maxC);
    const monthName = W_MONTHS[topM];
    cards.push({
      id: 'busiest-month', theme: _wrappedTheme(3), label: 'Your busiest month: ' + monthName,
      share: { big: monthName.toUpperCase(), label: 'my busiest KFS month', sub: `${maxC} ${maxC === 1 ? 'moment' : 'moments'} with KFS` },
      render: () => `
        ${W_ICONS.event}
        <div class="wrapped-card-eyebrow">Your busiest month</div>
        <div class="wrapped-card-headline">${_wEsc(monthName)}</div>
        <div class="wrapped-card-sub">${maxC} ${maxC === 1 ? 'moment' : 'moments'} across films, events and reads. That is when KFS felt most like home.</div>
        <div class="wrapped-months" aria-hidden="true">${mc.map((c, i) =>
          `<i class="${i === topM ? 'is-top' : ''}" style="--h:${Math.max(0.07, c / maxC).toFixed(2)};--k:${i}"></i>`).join('')}</div>
        <div class="wrapped-months-axis" aria-hidden="true">${'JFMAMJJASOND'.split('').map(l => `<span>${l}</span>`).join('')}</div>`,
    });

    const dp = _wDaypart(timeline);
    cards.push({
      id: 'daypart', theme: _wrappedTheme(7), label: 'You are ' + dp.title,
      share: { big: dp.title.toUpperCase(), label: 'my KFS style', sub: dp.sub },
      render: () => `
        ${dp.key === 'owl' || dp.key === 'dawn' ? W_ICONS.lens : W_ICONS.sun}
        <div class="wrapped-card-eyebrow">When you show up</div>
        <div class="wrapped-card-headline">${_wEsc(dp.title)}</div>
        <div class="wrapped-card-sub">${_wEsc(dp.sub)}</div>`,
    });
  }

  // ── Year highlight cards (admin curated) ──────────────────────────────────
  if (Array.isArray(config.blog_highlights)) {
    config.blog_highlights.forEach((bh, i) => {
      if (!bh || !bh.headline) return;
      cards.push({
        id: 'year-highlight-' + i, theme: _wrappedTheme(i + 2), label: bh.headline,
        share: { big: String(bh.headline).toUpperCase(), label: 'KFS ' + year, sub: bh.sub ? String(bh.sub) : '' },
        render: () => `
          <div class="wrapped-card-blog-highlight">
            ${_wUrl(bh.image_url)
              ? `<img class="wrapped-card-blog-img" src="${_wUrl(bh.image_url)}" alt="${_wEsc(bh.headline)}" loading="lazy" decoding="async">`
              : W_ICONS.film}
            <div class="wrapped-card-blog-title">${_wEsc(bh.headline)}</div>
            ${bh.sub ? `<div class="wrapped-card-blog-sub">${_wEsc(bh.sub)}</div>` : ''}
          </div>`,
      });
    });
  }

  // ── KFS by the numbers (only when the server really sent numbers) ─────────
  if (typeof stats.totalMovies === 'number') {
    const rows = [
      [stats.totalMovies,  'films in the library'],
      [stats.totalEvents,  'events hosted'],
      [stats.totalBlogs,   'blog posts published'],
      [stats.totalReviews, 'community reviews'],
    ].filter(r => typeof r[0] === 'number');
    cards.push({
      id: 'kfs-numbers', theme: _wrappedTheme(7), label: 'KFS by the numbers',
      share: { big: String(stats.totalMovies), label: 'films in the KFS library', sub: `${stats.totalEvents || 0} events hosted` },
      render: () => `
        ${W_ICONS.globe}
        <div class="wrapped-card-eyebrow">KFS · All time</div>
        <div class="wrapped-card-headline">By the<br>Numbers</div>
        <div class="wrapped-numbers">${rows.map(r =>
          `<div class="wrapped-numbers-row"><b data-count="${r[0]}">${r[0]}</b><span>${_wEsc(r[1])}</span></div>`).join('')}</div>`,
    });
  }

  // ── Community top-rated / admin-featured film ─────────────────────────────
  let featuredMovie = null;
  if (config.featured_movie_id && allMovies.length) {
    featuredMovie = allMovies.find(m => String(m.id) === String(config.featured_movie_id));
  }
  if (!featuredMovie && stats.topRatedMovie) featuredMovie = stats.topRatedMovie;
  if (featuredMovie) {
    const t = featuredMovie;
    const isAdminPicked = !!config.featured_movie_id;
    const meta = [t.release_year, _wFirstName(t.director)].filter(Boolean).join(' · ');
    cards.push({
      id: 'top-rated', theme: _wrappedTheme(1), label: (isAdminPicked ? 'KFS Film of the Year: ' : "Community's top-rated film: ") + t.title,
      share: { big: String(t.title).toUpperCase(), label: isAdminPicked ? 'KFS film of the year' : "the community's top-rated film", sub: t.score ? `${t.score} / 5` : '' },
      render: () => `
        ${_wUrl(t.poster_image)
          ? `<img class="wrapped-card-film-poster is-hero" src="${_wUrl(t.poster_image)}" alt="Poster of ${_wEsc(t.title)}" loading="lazy" decoding="async">`
          : W_ICONS.award}
        <div class="wrapped-card-eyebrow">${isAdminPicked ? 'KFS Film of the Year' : "Community's top-rated film"}</div>
        <div class="wrapped-card-headline ${_wTitleCls(t.title)}">${_wEsc(t.title)}</div>
        ${t.score ? `<div class="wrapped-card-rating">
          <svg viewBox="0 0 24 24" fill="currentColor" stroke="none" aria-hidden="true"><polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/></svg>
          <span data-count="${Number(t.score).toFixed(1)}" data-dec="1">${Number(t.score).toFixed(1)}</span><small>/5</small></div>` : ''}
        ${meta ? `<div class="wrapped-card-sub">${_wEsc(meta)}</div>` : ''}`,
    });
  }

  // ── Genre personality ─────────────────────────────────────────────────────
  const personalities = {
    'Drama':       { title: 'The Empath',       sub: 'You feel every scene.', icon: W_ICONS.heart },
    'Comedy':      { title: 'The Laughtrack',   sub: "Life's too short to be serious.", icon: W_ICONS.sun },
    'Horror':      { title: 'The Brave Soul',   sub: 'You watch what others fear.', icon: W_ICONS.lens },
    'Thriller':    { title: 'The Edge-Sitter',  sub: 'You never blink.', icon: W_ICONS.play },
    'Documentary': { title: 'The Truth-Seeker', sub: 'Facts hit harder than fiction.', icon: W_ICONS.globe },
    'Romance':     { title: 'The Hopeful',      sub: 'You believe in the happy ending.', icon: W_ICONS.heart },
    'Action':      { title: 'The Adrenaline',   sub: 'Still counting the explosions.', icon: W_ICONS.star },
  };
  if (myTopGenres.length > 0 && personalities[myTopGenres[0]]) {
    const p = personalities[myTopGenres[0]];
    cards.push({
      id: 'personality', theme: _wrappedTheme(2), label: 'Your film personality: ' + p.title,
      share: { big: p.title.toUpperCase(), label: 'my film personality', sub: p.sub },
      render: () => `
        ${p.icon}
        <div class="wrapped-card-eyebrow">Your film personality</div>
        <div class="wrapped-card-headline">${_wEsc(p.title)}</div>
        <div class="wrapped-card-sub">${_wEsc(p.sub)}</div>`,
    });
  }

  if (!(myTopGenres.length > 0 && personalities[myTopGenres[0]])) {
    const top = Math.max(watchedCount, eventCount, readCount);
    const fp = top === 0
      ? { title: 'The Curious Newcomer', sub: 'Every film society story starts at the door. Come on in.', icon: W_ICONS.lens }
      : top === watchedCount
        ? { title: 'The Screen Wanderer', sub: 'You roam the library, one film at a time.', icon: W_ICONS.film }
        : top === eventCount
          ? { title: 'The Front-Row Regular', sub: 'If there is a screening, you are already in your seat.', icon: W_ICONS.event }
          : { title: 'The Margin Scribbler', sub: 'You read the essays behind the films.', icon: W_ICONS.book };
    cards.push({
      id: 'personality', theme: _wrappedTheme(2), label: 'Your film personality: ' + fp.title,
      share: { big: fp.title.toUpperCase(), label: 'my film personality', sub: fp.sub },
      render: () => `
        ${fp.icon}
        <div class="wrapped-card-eyebrow">Your film personality</div>
        <div class="wrapped-card-headline">${_wEsc(fp.title)}</div>
        <div class="wrapped-card-sub">${_wEsc(fp.sub)}</div>`,
    });
  }

  // ── Badges earned this year ───────────────────────────────────────────────
  const badgeDefs = [
    { n: 'First Frame', c: 'Watched your first film',      ok: watchedCount >= 1 },
    { n: 'Regular',     c: '5 films watched',              ok: watchedCount >= 5 },
    { n: 'Cinephile',   c: '10 films watched',             ok: watchedCount >= 10 },
    { n: 'Front Row',   c: 'Registered for an event',      ok: eventCount >= 1 },
    { n: 'Page Turner', c: 'Read 3 blog posts',            ok: readCount >= 3 },
    { n: 'Full Reel',   c: 'A film, an event and a read',  ok: watchedCount >= 1 && eventCount >= 1 && readCount >= 1 },
  ];
  const earned = badgeDefs.filter(b => b.ok).length;
  cards.push({
    id: 'badges', theme: _wrappedTheme(4), label: `${earned} of ${badgeDefs.length} badges earned`,
    share: { big: String(earned), label: `of ${badgeDefs.length} KFS badges earned`, sub: badgeDefs.filter(b => b.ok).map(b => b.n).join(' · ') },
    render: () => `
      ${W_ICONS.award}
      <div class="wrapped-card-eyebrow">Your KFS badges</div>
      <div class="wrapped-card-headline">${earned} of ${badgeDefs.length}</div>
      <div class="wrapped-card-sub">badges earned this year</div>
      <div class="wrapped-badges">${badgeDefs.map(b =>
        `<div class="wrapped-badge${b.ok ? ' is-on' : ''}">${b.ok ? _W_TICK : _W_LOCK}<div><b>${_wEsc(b.n)}</b><span>${_wEsc(b.c)}</span></div></div>`).join('')}</div>`,
  });

  // ── Admin fun cards ───────────────────────────────────────────────────────
  if (Array.isArray(config.fun_cards)) {
    config.fun_cards.forEach((fc, i) => {
      if (!fc || !fc.text) return;
      const iconKey = fc.icon && W_ICONS[fc.icon] ? fc.icon : 'film';
      cards.push({
        id: 'fun-' + i, theme: _wrappedTheme(i + 2), label: fc.text,
        share: { big: String(fc.text).toUpperCase(), label: 'KFS ' + year, sub: fc.sub ? String(fc.sub) : '' },
        render: () => `
          ${W_ICONS[iconKey]}
          <div class="wrapped-card-headline ${String(fc.text).trim().length > 70 ? 'is-message' : 'is-small'}">${_wEsc(fc.text)}</div>
          ${fc.sub ? `<div class="wrapped-card-sub">${_wEsc(fc.sub)}</div>` : ''}`,
      });
    });
  }

  // ── A note from the KFS family ────────────────────────────────────────────
  const noteBody = (config.family_note && String(config.family_note).trim())
    || 'Thank you for making our little film family feel like home this year. Whether you came for the screenings, stayed for the adda, or just wandered in, we are glad you did. Come sit with us again soon.';
  cards.push({
    id: 'family-note', theme: WRAPPED_THEMES[6], label: 'A note from the KFS family',
    share: { big: myName ? 'DEAR ' + myName.toUpperCase() : 'DEAR FRIEND', label: 'a note from the KFS family', sub: noteBody },
    render: () => `
      ${W_ICONS.heart}
      <div class="wrapped-card-eyebrow">A note from the KFS family</div>
      <div class="wrapped-card-note-text"><span class="wrapped-card-note-to">Dear ${myName ? nmH : 'friend'},</span> ${_wEsc(noteBody)}</div>
      <div class="wrapped-card-note-sign">With love, Team KFS</div>`,
  });

  // ── One thing for next year (the only interactive card) ───────────────────
  const nextYear = (parseInt(year, 10) || new Date().getFullYear()) + 1;
  const picks = ['Watch ten more films', 'Make a short film', 'Join a crew', 'Bring a friend along'];
  let savedPick = '';
  try { savedPick = localStorage.getItem(W_RESOLVE_KEY) || ''; } catch (e) {}
  if (picks.indexOf(savedPick) < 0) savedPick = '';
  cards.push({
    id: 'resolution', theme: _wrappedTheme(5), label: 'One thing for ' + nextYear,
    share: { big: 'NEXT YEAR,\nI\u2019LL\u2026', label: 'KFS ' + nextYear, sub: savedPick },
    render: () => `
      ${W_ICONS.star}
      <div class="wrapped-card-eyebrow">One for ${nextYear}</div>
      <div class="wrapped-card-headline">Next year,<br>I\u2019ll\u2026</div>
      <div class="wrapped-chips" role="group" aria-label="Pick one thing for next year">${picks.map(pk =>
        `<button type="button" class="wrapped-chip" data-w-resolve="${_wEsc(pk)}" aria-pressed="${pk === savedPick}">${_wEsc(pk)}</button>`).join('')}</div>`,
  });

  // ── Outro ─────────────────────────────────────────────────────────────────
  const outroText = config.outro || `Thanks for being part of KFS ${year}${myName ? ', ' + myName : ''}.\nSee you at the next screening.`;
  cards.push({
    id: 'outro', theme: _wrappedTheme(0), label: "That's a wrap",
    share: { big: "THAT'S A\nWRAP.", label: 'KFS ' + year, sub: String(outroText) },
    render: () => `
      ${W_ICONS.award}
      <div class="wrapped-card-eyebrow">KFS · ${y}</div>
      <div class="wrapped-card-headline">That's a<br>Wrap.</div>
      <div class="wrapped-card-sub">${_wEsc(outroText)}</div>
      <div class="wrapped-card-actions">
        <button type="button" class="wrapped-card-btn" data-w-share>
          <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="18" cy="5" r="3"/><circle cx="6" cy="12" r="3"/><circle cx="18" cy="19" r="3"/><line x1="8.59" y1="13.51" x2="15.42" y2="17.49"/><line x1="15.41" y1="6.51" x2="8.59" y2="10.49"/></svg>
          Share your Wrapped
        </button>
      </div>`,
  });

  return cards;
}

// ── Deck engine ───────────────────────────────────────────────────────────────
// Each card is one persistent DOM node. Navigation only flips data-state
// (gone / active / next1 / next2 / far) so the CSS transitions really play.
// (The old version rebuilt the whole deck 40ms after adding the exit class, which
// removed the card before its exit animation could be seen.)
let _wJustDragged = false;

function renderWrappedDeck() {
  const deck = document.getElementById('wrapped-deck');
  if (!deck) return;
  deck.innerHTML = '';
  const n = _wrappedCards.length;

  _wrappedCards.forEach((card, i) => {
    const t = card.theme;
    const el = document.createElement('div');
    el.className = 'wrapped-card';
    el.setAttribute('role', 'group');
    el.setAttribute('aria-roledescription', 'slide');
    el.setAttribute('aria-label', `${i + 1} of ${n}: ${card.label || card.id}`);
    el.style.cssText = `--c1:${t.c1};--c2:${t.c2};--fg:${t.fg};--ac:${t.ac}`;

    const bars = Array.from({ length: n }, (_, j) =>
      `<i class="wrapped-progress-bar ${j < i ? 'done' : j === i ? 'active' : ''}"></i>`).join('');
    el.innerHTML = `
      <div class="wrapped-card-bg"><div class="wrapped-card-leak"></div><div class="wrapped-card-leak is-2"></div></div>
      <div class="wrapped-card-grain"></div>
      <div class="wrapped-card-inner">
        <div class="wrapped-progress" aria-hidden="true">${bars}</div>
        <div class="wrapped-card-body"><div class="wrapped-card-fit">${card.render()}</div></div>
      </div>`;

    // staggered reveal: every direct child of the card content gets an order index
    el.querySelectorAll('.wrapped-card-fit > *').forEach((c, k) => {
      c.setAttribute('data-r', '');
      c.style.setProperty('--i', k);
    });
    // a broken poster should vanish instead of leaving a grey box
    el.querySelectorAll('img').forEach(img => img.addEventListener('error', () => img.remove(), { once: true }));
    el.querySelectorAll('[data-w-share]').forEach(b => b.addEventListener('click', ev => { ev.stopPropagation(); shareWrappedCard(); }));
    // "one thing for next year" chips: remembered on this device and added to the share image
    el.querySelectorAll('[data-w-resolve]').forEach(b => b.addEventListener('click', ev => {
      ev.stopPropagation();
      const val = b.getAttribute('data-w-resolve');
      const was = b.getAttribute('aria-pressed') === 'true';
      el.querySelectorAll('[data-w-resolve]').forEach(x => x.setAttribute('aria-pressed', 'false'));
      if (!was) b.setAttribute('aria-pressed', 'true');
      try { if (was) localStorage.removeItem(W_RESOLVE_KEY); else localStorage.setItem(W_RESOLVE_KEY, val); } catch (e) {}
      card.share.sub = was ? '' : val;
      try { if (!was && navigator.vibrate) navigator.vibrate(10); } catch (e) {}
    }));

    // right side advances, left 30% goes back (story-style tap zones)
    el.addEventListener('click', e => {
      if (_wJustDragged) return;
      if (el.getAttribute('data-state') !== 'active') return;
      if (e.target.closest('button, a')) return;
      const rect = el.getBoundingClientRect();
      if (e.clientX - rect.left < rect.width * 0.3) wrappedPrev(); else wrappedNext();
    });

    deck.appendChild(el);
  });

  _wrappedBindDeck(deck);
  _wrappedApplyStates();
  // size every card's text to its card once layout, fonts and posters have settled
  requestAnimationFrame(() => { _wFitAll(); });
  if (document.fonts && document.fonts.ready) document.fonts.ready.then(_wFitSoon);
  if (!window._wFitBound) {
    window._wFitBound = true;
    window.addEventListener('resize', _wFitSoon);
    window.addEventListener('orientationchange', _wFitSoon);
  }
}

function _wrappedApplyStates() {
  const deck = document.getElementById('wrapped-deck');
  if (!deck) return;
  const last = _wrappedCards.length - 1;
  Array.prototype.forEach.call(deck.children, (el, i) => {
    const d = i - _wrappedIndex;
    const st = d < 0 ? 'gone' : d === 0 ? 'active' : d === 1 ? 'next1' : d === 2 ? 'next2' : 'far';
    if (el.getAttribute('data-state') !== st) el.setAttribute('data-state', st);
    el.toggleAttribute('inert', st !== 'active');
    el.setAttribute('aria-hidden', st === 'active' ? 'false' : 'true');
  });

  const prev = document.querySelector('.wrapped-arrow-prev');
  const next = document.querySelector('.wrapped-arrow-next');
  if (prev) prev.disabled = _wrappedIndex <= 0;
  if (next) next.disabled = _wrappedIndex >= last;

  const cnt = document.getElementById('wrapped-count');
  if (cnt) cnt.textContent = String(_wrappedIndex + 1).padStart(2, '0') + ' / ' + String(_wrappedCards.length).padStart(2, '0');
  const live = document.getElementById('wrapped-live');
  const cur = _wrappedCards[_wrappedIndex];
  if (live && cur) live.textContent = `Card ${_wrappedIndex + 1} of ${_wrappedCards.length}: ${cur.label || ''}`;

  // Replay button appears by itself once the last card is showing
  const wrap = document.getElementById('wrapped-deck-wrap');
  let row = document.getElementById('wrapped-restart-row');
  if (_wrappedIndex >= last && last >= 0) {
    if (!row && wrap) {
      row = document.createElement('div');
      row.id = 'wrapped-restart-row';
      row.className = 'wrapped-restart-row';
      row.innerHTML = `<button type="button" class="wrapped-start-btn" data-action="restartWrapped">
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="1 4 1 10 7 10"/><path d="M3.51 15a9 9 0 1 0 .49-3.5"/></svg>
        Replay
      </button>`;
      wrap.appendChild(row);
    }
  } else if (row) {
    row.remove();
  }

  const _activeCard = deck.querySelector('.wrapped-card[data-state="active"]');
  if (_activeCard) _wFitCard(_activeCard);
  _wrappedCountUp(_activeCard);
}

// Numbers count up when their card arrives (skipped for reduced-motion users).
function _wrappedCountUp(root) {
  if (!root || _wReduceMotion()) return;
  root.querySelectorAll('[data-count]').forEach(el => {
    const end = parseFloat(el.getAttribute('data-count'));
    if (!isFinite(end) || end <= 0) return;
    const dec = parseInt(el.getAttribute('data-dec') || '0', 10);
    const dur = Math.min(1400, 520 + end * 16);
    const tok = (el._wTok = (el._wTok || 0) + 1);
    const t0 = performance.now() + 220;
    el.textContent = (0).toFixed(dec);
    (function tick(now) {
      if (el._wTok !== tok) return;
      if (now < t0) { requestAnimationFrame(tick); return; }
      const p = Math.min(1, (now - t0) / dur);
      el.textContent = (end * (1 - Math.pow(1 - p, 4))).toFixed(dec);
      if (p < 1) requestAnimationFrame(tick); else el.textContent = end.toFixed(dec);
    })(performance.now());
  });
}

// Drag-to-swipe + mouse tilt. Bound once per deck element.
function _wrappedBindDeck(deck) {
  if (deck._wBound) return;
  deck._wBound = true;
  let sx = 0, sy = 0, dragging = false, moved = false, pid = null, card = null, raf = 0;

  deck.addEventListener('pointerdown', e => {
    if (e.pointerType === 'mouse' && e.button !== 0) return;
    card = deck.querySelector('.wrapped-card[data-state="active"]');
    if (!card || !card.contains(e.target) || e.target.closest('button, a')) return;
    sx = e.clientX; sy = e.clientY; pid = e.pointerId;
    dragging = true; moved = false; _wJustDragged = false;
  });

  deck.addEventListener('pointermove', e => {
    if (e.pointerType !== 'touch' && !_wReduceMotion() && !dragging) {
      const c = deck.querySelector('.wrapped-card[data-state="active"]');
      if (c && !raf) {
        const r = c.getBoundingClientRect(), cx = e.clientX, cy = e.clientY;
        raf = requestAnimationFrame(() => {
          raf = 0;
          c.style.setProperty('--px', Math.max(-1, Math.min(1, ((cx - r.left) / r.width - .5) * 2)).toFixed(3));
          c.style.setProperty('--py', Math.max(-1, Math.min(1, ((cy - r.top) / r.height - .5) * 2)).toFixed(3));
        });
      }
    }
    if (!dragging || e.pointerId !== pid) return;
    const dx = e.clientX - sx, dy = e.clientY - sy;
    if (!moved) {
      if (Math.abs(dx) < 8 && Math.abs(dy) < 8) return;
      if (Math.abs(dy) > Math.abs(dx)) { dragging = false; return; } // vertical scroll wins
      moved = true;
      card.classList.add('is-dragging');
      try { deck.setPointerCapture(pid); } catch (x) {}
    }
    const shown = (dx > 0 && _wrappedIndex === 0) ? dx * 0.25 : dx; // rubber-band at the first card
    card.style.setProperty('--dx', shown + 'px');
    card.style.setProperty('--rot', (shown / 22) + 'deg');
  });

  const finish = e => {
    if (!dragging || e.pointerId !== pid) return;
    dragging = false;
    if (!moved) return;
    card.classList.remove('is-dragging');
    const dx = e.clientX - sx;
    _wJustDragged = true; setTimeout(() => { _wJustDragged = false; }, 60);
    if (dx < -60) wrappedNext(); else if (dx > 60) wrappedPrev();
    card.style.removeProperty('--dx'); card.style.removeProperty('--rot'); // spring back if we did not navigate
    try { deck.releasePointerCapture(pid); } catch (x) {}
  };
  deck.addEventListener('pointerup', finish);
  deck.addEventListener('pointercancel', finish);
  deck.addEventListener('pointerleave', () => {
    const c = deck.querySelector('.wrapped-card[data-state="active"]');
    if (c) { c.style.removeProperty('--px'); c.style.removeProperty('--py'); }
  });

  // Keyboard (document-level, registered once for the whole page)
  if (!window._wrappedKeysBound) {
    window._wrappedKeysBound = true;
    document.addEventListener('keydown', e => {
      if (e.defaultPrevented || e.metaKey || e.ctrlKey || e.altKey) return;
      const page = document.getElementById('page-wrapped');
      const wrap = document.getElementById('wrapped-deck-wrap');
      if (!page || !page.classList.contains('active') || !wrap || wrap.style.display === 'none' || !_wrappedCards.length) return;
      const tgt = e.target;
      if (tgt && (/^(INPUT|TEXTAREA|SELECT)$/.test(tgt.tagName) || tgt.isContentEditable)) return;
      if (e.key === 'ArrowRight') { e.preventDefault(); wrappedNext(); }
      else if (e.key === 'ArrowLeft') { e.preventDefault(); wrappedPrev(); }
      else if ((e.key === ' ' || e.key === 'Spacebar') && !(tgt && tgt.closest && tgt.closest('button, a'))) { e.preventDefault(); wrappedNext(); }
    });
  }
}

// ── Loading + navigation ──────────────────────────────────────────────────────
function _wrappedStatsOk() { return !!(_wrappedStats && typeof _wrappedStats.totalMovies === 'number'); }

// Greeting + optional first name on the hero (stored only in this browser).
function _wUpdateHello() {
  const el = document.getElementById('wrapped-hello');
  if (!el) return;
  const n = _wName();
  el.textContent = n ? `${_wGreeting()}, ${n}. Your year is ready.` : `${_wGreeting()}. Take a seat, your year is ready.`;
}
function _wInitHero() {
  const input = document.getElementById('wrapped-name-input');
  _wUpdateHello();
  if (!input || input._wBound) return;
  input._wBound = true;
  input.value = _wName();
  input.addEventListener('input', () => { _wSetName(input.value); _wUpdateHello(); });
  input.addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); startWrapped(); } });
}

async function loadWrapped() {
  // Avoid double-loading
  if (_wrappedStats !== null) return;
  try {
    const [stats, config] = await Promise.all([
      apiFetch('/api/wrapped/stats').catch(() => null),
      apiFetch('/api/wrapped/config').catch(() => null),
    ]);
    _wrappedStats  = stats  || {};
    _wrappedConfig = config || {};

    // Show/hide wrapped nav link based on enabled flag (default true)
    const wrappedNavLink = document.querySelector('[data-page="wrapped"]')?.parentElement;
    if (wrappedNavLink) {
      wrappedNavLink.style.display = (_wrappedConfig.enabled === false) ? 'none' : '';
    }

    _wInitHero();
    _wMusicUi();
    const yearEl = document.getElementById('wrapped-year-label');
    const subEl  = document.getElementById('wrapped-hero-sub');
    const statsEl = document.getElementById('wrapped-hero-stats');
    if (yearEl && _wrappedConfig.year) yearEl.textContent = `KFS · ${_wrappedConfig.year}`;
    if (subEl  && _wrappedConfig.sub)  subEl.textContent  = _wrappedConfig.sub;

    // Hero tallies come from this device's localStorage
    const watchedCount = Object.keys(getWatchedMovies()).length;
    const readCount    = Object.keys(getBlogReadState()).length;
    const eventCount   = Object.keys(getRegisteredEvents()).length;
    if (statsEl && (watchedCount + readCount + eventCount) > 0) {
      document.getElementById('whero-films').textContent  = watchedCount;
      document.getElementById('whero-events').textContent = eventCount;
      document.getElementById('whero-blogs').textContent  = readCount;
      statsEl.style.display = 'flex';
    }
  } catch (e) {
    _wrappedStats = {}; _wrappedConfig = {};
  }
}

async function startWrapped() {
  // music has to begin inside this tap, before any awaiting, or browsers refuse to play it
  try { wrappedMusicStart(); } catch (e) {}
  const nameInput = document.getElementById('wrapped-name-input');
  if (nameInput) _wSetName(nameInput.value);
  const btn = document.getElementById('wrapped-start-btn');
  const lbl = document.getElementById('wrapped-start-label');
  if (btn && btn.getAttribute('aria-busy') === 'true') return; // ignore double taps
  if (btn) btn.setAttribute('aria-busy', 'true');
  if (lbl) lbl.textContent = 'Loading your year…';
  try {
    // Reuse the stats from page load; retry if that request had failed.
    if (!_wrappedStatsOk()) { _wrappedStats = null; await loadWrapped(); }
    _wrappedCards = buildWrappedCards(_wrappedStats, _wrappedConfig);
    _wrappedIndex = 0;

    const hero = document.getElementById('wrapped-hero');
    const deck = document.getElementById('wrapped-deck-wrap');
    const restartRow = document.getElementById('wrapped-restart-row');
    if (restartRow) restartRow.remove();
    if (hero) {
      hero.style.transition = 'opacity .35s ease, transform .35s ease';
      hero.style.opacity = '0'; hero.style.transform = 'translateY(-16px)';
      setTimeout(() => { hero.style.display = 'none'; }, 360);
    }
    deck.style.display = 'flex';
    deck.classList.remove('visible');
    renderWrappedDeck();
    requestAnimationFrame(() => requestAnimationFrame(() => {
      deck.classList.add('visible');
      const d = document.getElementById('wrapped-deck');
      if (d) d.focus({ preventScroll: true });
    }));
  } finally {
    if (btn) btn.removeAttribute('aria-busy');
    if (lbl) lbl.textContent = 'See Your Wrapped';
  }
}

function wrappedNext() {
  if (!_wrappedCards.length || _wrappedIndex >= _wrappedCards.length - 1) return;
  _wrappedIndex++;
  _wrappedApplyStates();
}

function wrappedPrev() {
  if (!_wrappedCards.length || _wrappedIndex <= 0) return;
  _wrappedIndex--;
  _wrappedApplyStates();
}

function restartWrapped() {
  if (!_wrappedCards.length) return;
  _wrappedIndex = 0;
  // hard cut back to the title card (the reveal animation still plays on it)
  const deck = document.getElementById('wrapped-deck');
  if (deck) deck.classList.add('no-anim');
  _wrappedApplyStates();
  if (deck) { void deck.offsetWidth; requestAnimationFrame(() => deck.classList.remove('no-anim')); }
}

function showWrappedHero() {
  const hero = document.getElementById('wrapped-hero');
  const deck = document.getElementById('wrapped-deck-wrap');
  deck.classList.remove('visible');
  setTimeout(() => { deck.style.display = 'none'; }, 400);
  if (hero) {
    hero.style.display = '';
    hero.style.opacity = '0';
    hero.style.transform = 'translateY(-16px)';
    setTimeout(() => { hero.style.opacity = '1'; hero.style.transform = 'translateY(0)'; }, 20);
  }
}

// ── Share: draws a 1080x1920 story image of the current card ──────────────────
function _wHexA(hex, a) {
  const m = /^#?([0-9a-f]{6})$/i.exec(hex || '');
  if (!m) return `rgba(255,255,255,${a})`;
  const n = parseInt(m[1], 16);
  return `rgba(${n >> 16 & 255},${n >> 8 & 255},${n & 255},${a})`;
}
function _wWrapText(ctx, text, maxW) {
  const out = [];
  String(text).split('\n').forEach(par => {
    let line = '';
    par.split(/\s+/).filter(Boolean).forEach(w => {
      const test = line ? line + ' ' + w : w;
      if (ctx.measureText(test).width > maxW && line) { out.push(line); line = w; } else line = test;
    });
    if (line) out.push(line);
  });
  return out;
}

async function shareWrappedCard() {
  if (!_wrappedCards.length) return;
  const card = _wrappedCards[_wrappedIndex];
  if (!card) return;
  const t = card.theme;
  const yearStr = String(_wrappedConfig.year || new Date().getFullYear());
  const pageUrl = 'https://kiitfilmsociety.in/wrapped';
  const canvas = document.getElementById('wrapped-share-canvas');
  if (!canvas) { _copyShareFallback(pageUrl); return; }

  // make sure the brand fonts are ready before we paint them into the canvas
  try {
    await Promise.all([document.fonts.load('400 120px Anton'), document.fonts.load('500 30px "DM Mono"')]);
  } catch (e) {}
  const DISPLAY = 'Anton, Impact, "Arial Narrow Bold", sans-serif';
  const MONO = '"DM Mono", ui-monospace, Menlo, monospace';
  const BODY = '"Helvetica Neue", Helvetica, Arial, sans-serif';

  const W = 1080, H = 1920, PAD = 84;
  canvas.width = W; canvas.height = H;
  const ctx = canvas.getContext('2d');

  // background + light leaks
  const bg = ctx.createLinearGradient(0, 0, W * .6, H);
  bg.addColorStop(0, t.c1); bg.addColorStop(1, t.c2);
  ctx.fillStyle = bg; ctx.fillRect(0, 0, W, H);
  let g = ctx.createRadialGradient(W * .85, H * .9, 0, W * .85, H * .9, W * 1.0);
  g.addColorStop(0, _wHexA(t.ac, .34)); g.addColorStop(1, _wHexA(t.ac, 0));
  ctx.fillStyle = g; ctx.fillRect(0, 0, W, H);
  g = ctx.createRadialGradient(W * .1, H * .08, 0, W * .1, H * .08, W * .6);
  g.addColorStop(0, _wHexA(t.ac, .12)); g.addColorStop(1, _wHexA(t.ac, 0));
  ctx.fillStyle = g; ctx.fillRect(0, 0, W, H);

  // wordmark + progress
  ctx.textBaseline = 'alphabetic';
  ctx.fillStyle = t.fg; ctx.globalAlpha = .7;
  ctx.font = `500 30px ${MONO}`;
  ctx.fillText('KIIT FILM SOCIETY', PAD, 118);
  ctx.globalAlpha = 1;
  const n = _wrappedCards.length, gap = 8, barW = (W - PAD * 2 - gap * (n - 1)) / n;
  _wrappedCards.forEach((_, i) => {
    ctx.globalAlpha = i === _wrappedIndex ? 1 : i < _wrappedIndex ? .55 : .18;
    ctx.fillStyle = t.fg;
    ctx.fillRect(PAD + i * (barW + gap), 150, barW, 6);
  });
  ctx.globalAlpha = 1;

  // main content, anchored to the lower part of the frame
  const s = card.share || { big: 'KFS', label: String(yearStr), sub: '' };
  const maxW = W - PAD * 2;
  let size = 300;
  const bigLines = String(s.big).split('\n');
  const fit = () => { ctx.font = `400 ${size}px ${DISPLAY}`; return Math.max.apply(null, bigLines.map(l => ctx.measureText(l).width)); };
  while (size > 96 && fit() > maxW) size -= 6;
  // very long titles: wrap instead of shrinking to nothing
  let lines = bigLines;
  if (fit() > maxW) { ctx.font = `400 ${size}px ${DISPLAY}`; lines = _wWrapText(ctx, s.big, maxW); }
  lines = lines.slice(0, 4);

  const subSize = 40;
  ctx.font = `400 ${subSize}px ${BODY}`;
  const subLines = s.sub ? _wWrapText(ctx, s.sub, maxW * .86).slice(0, 4) : [];
  const blockH = lines.length * size * .98 + (s.label ? 70 : 0) + (subLines.length ? subLines.length * 56 + 34 : 0);
  let y = Math.max(560, H * .72 - blockH);

  if (s.label) {
    ctx.fillStyle = t.ac; ctx.font = `500 36px ${MONO}`;
    ctx.fillText(s.label, PAD, y); y += 40;
  }
  ctx.fillStyle = t.fg; ctx.font = `400 ${size}px ${DISPLAY}`;
  lines.forEach(l => { y += size * .98; ctx.fillText(l, PAD, y); });
  if (subLines.length) {
    y += 34;
    ctx.globalAlpha = .85; ctx.font = `400 ${subSize}px ${BODY}`;
    subLines.forEach(l => { y += 56; ctx.fillText(l, PAD, y); });
    ctx.globalAlpha = 1;
  }

  // footer
  ctx.fillStyle = t.fg; ctx.globalAlpha = .65; ctx.font = `500 30px ${MONO}`;
  ctx.fillText(`${_wName() ? _wName() + ' \u00B7 ' : ''}KFS Wrapped ${yearStr}`, PAD, H - 118);
  ctx.fillText('kiitfilmsociety.in/wrapped', PAD, H - 72);
  ctx.globalAlpha = 1;

  canvas.toBlob(async blob => {
    if (!blob) { _copyShareFallback(pageUrl); return; }
    const title = `My KFS Wrapped ${yearStr}`;
    const text = `${title}. ${pageUrl}`;
    const file = new File([blob], `kfs-wrapped-${yearStr}.png`, { type: 'image/png' });
    try {
      if (navigator.canShare && navigator.canShare({ files: [file] })) {
        await navigator.share({ files: [file], title, text });
        return;
      }
      if (navigator.share) { await navigator.share({ title, text, url: pageUrl }); return; }
    } catch (e) {
      if (e && e.name === 'AbortError') return; // the person closed the share sheet on purpose
    }
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `kfs-wrapped-${yearStr}.png`;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 4000);
    _showShareToast('Card downloaded!');
  }, 'image/png');
}

// ══════════════════════════════════════════════════════════════════════════════
// ADMIN — Wrapped Config Editor
// ══════════════════════════════════════════════════════════════════════════════

let _wrappedAdminFunCards = [];
let _wrappedAdminBlogHighlights = [];
let _wrappedAdminAllMovies = [];

async function loadWrappedAdminSection() {
  try {
    const [config, movies] = await Promise.all([
      apiFetch('/api/wrapped/config'),
      apiFetch('/api/movies'),
    ]);
    if (!config) return;
    _wrappedConfig = config;
    _wrappedAdminAllMovies = movies || [];

    const yearEl    = document.getElementById('wrapped-cfg-year');
    const subEl     = document.getElementById('wrapped-cfg-sub');
    const outroEl   = document.getElementById('wrapped-cfg-outro');
    const bcEl      = document.getElementById('wrapped-cfg-broadcast');
    const bcThemeEl = document.getElementById('wrapped-cfg-broadcast-theme');
    if (yearEl)    yearEl.value    = config.year  || '';
    if (subEl)     subEl.value     = config.sub   || '';
    if (outroEl)   outroEl.value   = config.outro || '';
    if (bcEl)      bcEl.value      = config.broadcast || '';
    if (bcThemeEl) bcThemeEl.value = config.broadcast_theme || 'dark';
    const mOn = document.getElementById('wrapped-cfg-music-enabled');
    const mUrl = document.getElementById('wrapped-cfg-music-url');
    const mTitle = document.getElementById('wrapped-cfg-music-title');
    const noteEl = document.getElementById('wrapped-cfg-note');
    if (mOn) mOn.checked = config.music_enabled !== false;
    if (mUrl) mUrl.value = config.music_url || '';
    if (mTitle) mTitle.value = config.music_title || '';
    if (noteEl) noteEl.value = config.family_note || '';

    // Enabled toggle (default true if not set)
    const toggleEl = document.getElementById('wrapped-enabled-toggle');
    if (toggleEl) {
      toggleEl.checked = config.enabled !== false;
      updateWrappedToggleLabel(toggleEl);
    }

    _wrappedAdminFunCards = Array.isArray(config.fun_cards) ? [...config.fun_cards] : [];
    _wrappedAdminBlogHighlights = Array.isArray(config.blog_highlights) ? [...config.blog_highlights] : [];
    renderWrappedFunCardsList();
    renderWrappedBlogHighlightsList();

    // Populate movie dropdown
    const sel = document.getElementById('wrapped-cfg-featured-movie');
    if (sel && _wrappedAdminAllMovies.length) {
      sel.innerHTML = '<option value="">— Auto (highest-rated by community) —</option>'
        + _wrappedAdminAllMovies.map(m => `<option value="${m.id}" data-poster="${m.poster_image||''}" data-year="${m.release_year||''}" data-dir="${(m.director||'').split(/[,|]+/)[0].trim()}">${m.title}${m.release_year?' ('+m.release_year+')':''}</option>`).join('');
      if (config.featured_movie_id) {
        sel.value = config.featured_movie_id;
        wrappedFeaturedMoviePreview();
      }
    }
  } catch(e) { console.error('[wrapped admin load]', e); }
}

function updateWrappedToggleLabel(el) {
  const label = document.getElementById('wrapped-toggle-label');
  const notice = document.getElementById('wrapped-disabled-notice');
  if (label) {
    label.textContent = el.checked ? 'On' : 'Off';
    label.style.color = el.checked ? '#34c759' : 'var(--grey)';
  }
  if (notice) notice.style.display = el.checked ? 'none' : 'block';
}

function wrappedFeaturedMoviePreview() {
  const sel = document.getElementById('wrapped-cfg-featured-movie');
  const preview = document.getElementById('wrapped-featured-movie-preview');
  const thumb = document.getElementById('wrapped-featured-movie-thumb');
  const titleEl = document.getElementById('wrapped-featured-movie-title');
  const metaEl = document.getElementById('wrapped-featured-movie-meta');
  if (!sel || !preview) return;
  const opt = sel.options[sel.selectedIndex];
  if (!sel.value || !opt) { preview.style.display = 'none'; return; }
  const poster = opt.dataset.poster;
  const year = opt.dataset.year;
  const dir = opt.dataset.dir;
  thumb.src = poster || '';
  thumb.style.display = poster ? 'block' : 'none';
  titleEl.textContent = opt.text.replace(/ \(\d{4}\)$/, '');
  metaEl.textContent = [year, dir].filter(Boolean).join(' · ');
  preview.style.display = 'flex';
}

function _iconPickerHtml(selectedIcon, rowIndex) {
  return W_FUN_ICONS.map(key => {
    const svg = W_ICONS[key].replace('class="wrapped-card-icon"', 'width="16" height="16"');
    return `<span class="wrapped-admin-fun-icon-opt${selectedIcon===key?' sel':''}" title="${key}" onclick="wrappedFunCardUpdateIcon(${rowIndex},'${key}',this)">${svg}</span>`;
  }).join('');
}

function renderWrappedBlogHighlightsList() {
  const list = document.getElementById('wrapped-blog-highlights-list');
  if (!list) return;
  if (!_wrappedAdminBlogHighlights.length) {
    list.innerHTML = '<p style="font-size:12px;color:var(--grey);margin:0">No highlight cards yet. Add one below to showcase what KFS did this year.</p>';
    return;
  }
  list.innerHTML = _wrappedAdminBlogHighlights.map((bh, i) => `
    <div class="wrapped-admin-highlight-row" style="flex-direction:column;align-items:stretch;gap:12px;padding:16px;border-radius:12px;border:1px solid var(--border);background:rgba(255,255,255,.02);margin-bottom:10px">
      <div style="display:flex;align-items:center;gap:12px">
        ${bh.image_url
          ? `<img class="wrapped-admin-highlight-thumb" src="${bh.image_url.replace(/"/g,'&quot;')}" alt="" onerror="this.style.display='none'" style="width:64px;height:64px;object-fit:cover;border-radius:8px;flex-shrink:0">`
          : `<div style="width:64px;height:64px;border-radius:8px;background:var(--card);border:1px dashed var(--border);display:flex;align-items:center;justify-content:center;color:var(--grey);flex-shrink:0"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="8" r="4"/><path d="M4 20c0-4 3.6-7 8-7s8 3 8 7"/></svg></div>`}
        <div style="flex:1;min-width:0">
          <div style="font-size:10px;letter-spacing:.1em;text-transform:uppercase;color:var(--grey);margin-bottom:4px">Card ${i+1}</div>
          <div style="font-size:13px;font-weight:600;color:var(--white);white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${bh.headline || '(no headline yet)'}</div>
        </div>
        <button class="btn-sm danger" style="flex-shrink:0" onclick="wrappedBlogHighlightRemove(${i})">Remove</button>
      </div>
      <div style="display:flex;flex-direction:column;gap:8px">
        <div>
          <div style="font-size:10px;letter-spacing:.08em;text-transform:uppercase;color:var(--grey);margin-bottom:5px">Headline *</div>
          <input type="text" value="${(bh.headline||'').replace(/"/g,'&quot;')}" placeholder="e.g. Chitra Vichitra 2025 was a hit!" style="width:100%;border-radius:8px" oninput="wrappedBlogHighlightUpdate(${i},'headline',this.value)">
        </div>
        <div>
          <div style="font-size:10px;letter-spacing:.08em;text-transform:uppercase;color:var(--grey);margin-bottom:5px">Description (optional)</div>
          <textarea placeholder="Add more context — what happened, why it was special…" style="width:100%;border-radius:8px;min-height:64px;resize:vertical;font-family:inherit;font-size:13px;padding:10px 12px;background:var(--black);border:1px solid var(--border);color:var(--white);outline:none" oninput="wrappedBlogHighlightUpdate(${i},'sub',this.value)">${(bh.sub||'').replace(/</g,'&lt;')}</textarea>
        </div>
        <div>
          <div style="font-size:10px;letter-spacing:.08em;text-transform:uppercase;color:var(--grey);margin-bottom:5px">Image URL</div>
          <input type="text" value="${(bh.image_url||'').replace(/"/g,'&quot;')}" placeholder="Paste Supabase / CDN image URL…" style="width:100%;border-radius:8px" oninput="wrappedBlogHighlightUpdate(${i},'image_url',this.value)">
          <div style="font-size:11px;color:var(--grey);margin-top:4px;opacity:.7">Upload to Supabase Storage first, then paste the public URL here</div>
        </div>
      </div>
    </div>`).join('');
}

function wrappedBlogHighlightUpdate(i, key, val) {
  if (!_wrappedAdminBlogHighlights[i]) return;
  _wrappedAdminBlogHighlights[i][key] = val;
  if (key === 'image_url' || key === 'headline') renderWrappedBlogHighlightsList();
}
function wrappedBlogHighlightRemove(i) {
  _wrappedAdminBlogHighlights.splice(i, 1);
  renderWrappedBlogHighlightsList();
}
function addWrappedBlogHighlight() {
  _wrappedAdminBlogHighlights.push({ headline: '', sub: '', image_url: '' });
  renderWrappedBlogHighlightsList();
}

function renderWrappedFunCardsList() {
  const list = document.getElementById('wrapped-fun-cards-list');
  if (!list) return;
  if (!_wrappedAdminFunCards.length) {
    list.innerHTML = '<p style="font-size:12px;color:var(--grey);margin:0">No fun cards yet. Add one below.</p>';
    return;
  }
  list.innerHTML = _wrappedAdminFunCards.map((fc, i) => `
    <div class="wrapped-admin-fun-row">
      <div style="flex:1">
        <div style="display:flex;gap:8px;align-items:center;margin-bottom:8px">
          <input type="text" value="${(fc.text||'').replace(/"/g,'&quot;')}" placeholder="Card headline…" style="flex:1" oninput="wrappedFunCardUpdate(${i},'text',this.value)">
          <button class="btn-sm danger" style="flex-shrink:0" onclick="wrappedFunCardRemove(${i})">Remove</button>
        </div>
        <input type="text" value="${(fc.sub||'').replace(/"/g,'&quot;')}" placeholder="Subtext (optional)…" style="width:100%;margin-bottom:8px" oninput="wrappedFunCardUpdate(${i},'sub',this.value)">
        <div style="font-size:10px;color:var(--grey);margin-bottom:5px;letter-spacing:.1em;text-transform:uppercase">Icon</div>
        <div class="wrapped-admin-fun-icon-picker" id="icon-picker-${i}">${_iconPickerHtml(fc.icon||'film', i)}</div>
      </div>
    </div>`).join('');
}

function wrappedFunCardUpdate(i, key, val) {
  if (!_wrappedAdminFunCards[i]) return;
  _wrappedAdminFunCards[i][key] = val;
}
function wrappedFunCardUpdateIcon(i, iconKey, el) {
  if (!_wrappedAdminFunCards[i]) return;
  _wrappedAdminFunCards[i].icon = iconKey;
  // Update selected state visually
  const picker = document.getElementById('icon-picker-' + i);
  if (picker) picker.querySelectorAll('.wrapped-admin-fun-icon-opt').forEach(opt => opt.classList.remove('sel'));
  if (el) el.classList.add('sel');
}
function wrappedFunCardRemove(i) {
  _wrappedAdminFunCards.splice(i, 1);
  renderWrappedFunCardsList();
}
function addWrappedFunCard() {
  _wrappedAdminFunCards.push({ icon: 'film', text: '', sub: '' });
  renderWrappedFunCardsList();
}

async function saveWrappedConfig() {
  const saveBtn = document.querySelector('#section-wrapped .btn-primary');
  const origText = saveBtn ? saveBtn.textContent : '';
  if (saveBtn) { saveBtn.textContent = 'Saving…'; saveBtn.disabled = true; }

  const config = {
    enabled:          document.getElementById('wrapped-enabled-toggle')?.checked !== false,
    year:             (document.getElementById('wrapped-cfg-year')?.value     || '').trim(),
    sub:              (document.getElementById('wrapped-cfg-sub')?.value      || '').trim(),
    outro:            (document.getElementById('wrapped-cfg-outro')?.value    || '').trim(),
    broadcast:        (document.getElementById('wrapped-cfg-broadcast')?.value || '').trim(),
    broadcast_theme:  (document.getElementById('wrapped-cfg-broadcast-theme')?.value || 'dark').trim(),
    music_enabled:    document.getElementById('wrapped-cfg-music-enabled')?.checked !== false,
    music_url:        (document.getElementById('wrapped-cfg-music-url')?.value || '').trim(),
    music_title:      (document.getElementById('wrapped-cfg-music-title')?.value || '').trim(),
    family_note:      (document.getElementById('wrapped-cfg-note')?.value || '').trim(),
    featured_movie_id: (document.getElementById('wrapped-cfg-featured-movie')?.value || '').trim() || null,
    fun_cards:        _wrappedAdminFunCards.filter(fc => fc.text),
    blog_highlights:  _wrappedAdminBlogHighlights.filter(bh => bh.headline),
  };
  const token = adminToken;
  try {
    const res = await fetch('/api/admin/wrapped/config', {
      method: 'POST', credentials: 'include',
      headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token, 'X-CSRF-Token': _csrfToken || '' },
      body: JSON.stringify(config),
    });
    if (!res.ok) {
      const err = await res.json().catch(()=>({}));
      throw new Error(err.error || 'Save failed (' + res.status + ')');
    }
    _wrappedConfig = config;
    // Immediately reflect enabled/disabled in the public nav
    const _wNavLink = document.querySelector('[data-page="wrapped"]')?.parentElement;
    if (_wNavLink) _wNavLink.style.display = (config.enabled === false) ? 'none' : '';
    _showShareToast('Wrapped config saved!');
  } catch(e) {
    showAdminError('Wrapped save failed: ' + e.message);
  } finally {
    if (saveBtn) { saveBtn.textContent = origText; saveBtn.disabled = false; }
  }
}

function _kfsRoundRect(ctx, x, y, w, h, r) {
  ctx.beginPath();
  ctx.moveTo(x+r,y); ctx.lineTo(x+w-r,y);
  ctx.arcTo(x+w,y,x+w,y+r,r); ctx.lineTo(x+w,y+h-r);
  ctx.arcTo(x+w,y+h,x+w-r,y+h,r); ctx.lineTo(x+r,y+h);
  ctx.arcTo(x,y+h,x,y+h-r,r); ctx.lineTo(x,y+r);
  ctx.arcTo(x,y,x+r,y,r); ctx.closePath();
}

// ── PASSPORT CARD ─────────────────────────────────────────────────────────────
// data = { name, role, domain, batch, bio, photo, special_tag, filmPosters[] }
async function downloadPassportCard(data) {
  data = data || {};
  var W = 1080, H = 1620;
  var PAD = 64;
  var name       = data.name       || 'Your Name';
  var role       = data.role       || '';
  var domain     = data.domain     || '';
  var batch      = data.batch      || '';
  var bio        = data.bio        || '';
  var specialTag = data.special_tag|| '';   // 'admin-developer' | 'developer' | ''
  var filmPosters= data.filmPosters|| [];    // array of poster URLs (up to 3)
  var photoUrl   = data.photo      || '';
  var yr         = new Date().getFullYear();

  var cv = document.createElement('canvas');
  cv.width = W; cv.height = H;
  var ctx = cv.getContext('2d');

  // ── Background ──────────────────────────────────────────────
  ctx.fillStyle = '#0d0d0d';
  ctx.fillRect(0, 0, W, H);

  // Subtle top gradient wash
  var topGrad = ctx.createLinearGradient(0, 0, 0, 500);
  topGrad.addColorStop(0, 'rgba(255,255,255,0.04)');
  topGrad.addColorStop(1, 'rgba(255,255,255,0)');
  ctx.fillStyle = topGrad;
  ctx.fillRect(0, 0, W, 500);

  // ── Header row: KFS left, badge right ──────────────────────
  ctx.font = '600 28px monospace';
  ctx.fillStyle = '#4a4a4a';
  ctx.fillText('K F S', PAD, 88);

  // MEMBER badge
  var badgeLabel = 'MEMBER';
  ctx.font = '600 20px monospace';
  var bw = ctx.measureText(badgeLabel).width + 48;
  var bh = 40, bx = W - PAD - bw, by = 62;
  ctx.strokeStyle = '#2e2e2e'; ctx.lineWidth = 1.5;
  _kfsRoundRect(ctx, bx, by, bw, bh, 6); ctx.stroke();
  ctx.fillStyle = '#3a3a3a';
  ctx.fillText(badgeLabel, bx + 24, by + 26);

  // Special tag (if any) — right of header, below badge
  if (specialTag) {
    var tagLabel = specialTag === 'admin-developer' ? '</> ADMIN-DEV' : '</> DEV';
    ctx.font = '600 18px monospace';
    var tw2 = ctx.measureText(tagLabel).width + 40;
    var ty2 = by + bh + 10;
    if (specialTag === 'admin-developer') {
      ctx.strokeStyle = '#8b5cf640'; ctx.fillStyle = '#8b5cf6';
    } else {
      ctx.strokeStyle = '#3b82f640'; ctx.fillStyle = '#60a5fa';
    }
    _kfsRoundRect(ctx, W - PAD - tw2, ty2, tw2, 36, 6);
    ctx.globalAlpha = 0.18; ctx.fill(); ctx.globalAlpha = 1;
    ctx.lineWidth = 1.2; ctx.stroke();
    ctx.fillStyle = specialTag === 'admin-developer' ? '#c4b5fd' : '#93c5fd';
    ctx.fillText(tagLabel, W - PAD - tw2 + 20, ty2 + 24);
  }

  // ── Photo circle ────────────────────────────────────────────
  var photoSize = 200, photoX = PAD, photoY = 136;
  // Draw placeholder circle first
  ctx.save();
  ctx.beginPath(); ctx.arc(photoX + photoSize/2, photoY + photoSize/2, photoSize/2, 0, Math.PI*2);
  ctx.fillStyle = '#1e1e1e'; ctx.fill();
  ctx.strokeStyle = '#2a2a2a'; ctx.lineWidth = 2; ctx.stroke();
  ctx.restore();

  // Load and clip photo if available
  var photoLoaded = false;
  if (photoUrl) {
    try {
      var photoImg = await _kfsLoadImage(photoUrl);
      ctx.save();
      ctx.beginPath();
      ctx.arc(photoX + photoSize/2, photoY + photoSize/2, photoSize/2 - 2, 0, Math.PI*2);
      ctx.clip();
      // cover-fit: draw centered square crop
      var ps = photoSize - 4;
      var iw = photoImg.naturalWidth, ih = photoImg.naturalHeight;
      var scale = Math.max(ps/iw, ps/ih);
      var dw = iw*scale, dh = ih*scale;
      ctx.drawImage(photoImg, photoX+2 + (ps-dw)/2, photoY+2 + (ps-dh)/2, dw, dh);
      ctx.restore();
      photoLoaded = true;
    } catch(e) { /* keep placeholder */ }
  }
  if (!photoLoaded) {
    // Silhouette icon
    ctx.save();
    ctx.fillStyle = '#333';
    ctx.beginPath(); ctx.arc(photoX+photoSize/2, photoY+68, 36, 0, Math.PI*2); ctx.fill();
    ctx.beginPath();
    ctx.ellipse(photoX+photoSize/2, photoY+photoSize/2+30, 56, 44, 0, Math.PI, 0);
    ctx.fill();
    ctx.restore();
  }

  // ── Name block ──────────────────────────────────────────────
  var nameX = photoX + photoSize + 40;
  var nameMaxW = W - nameX - PAD;

  // Name — auto-shrink font to fit
  var nameFontSize = 72;
  ctx.font = `bold ${nameFontSize}px serif`;
  while (ctx.measureText(name).width > nameMaxW && nameFontSize > 36) {
    nameFontSize -= 4;
    ctx.font = `bold ${nameFontSize}px serif`;
  }
  ctx.fillStyle = '#e8e8e2';
  ctx.fillText(name, nameX, photoY + 74);

  // Role
  ctx.font = '600 26px monospace';
  ctx.fillStyle = '#606060';
  ctx.fillText(role.toUpperCase(), nameX, photoY + 74 + 46);

  // Domain (if different from role)
  if (domain && domain.toLowerCase() !== role.toLowerCase()) {
    ctx.font = '500 22px monospace';
    ctx.fillStyle = '#424242';
    ctx.fillText(domain.toUpperCase(), nameX, photoY + 74 + 46 + 34);
  }

  // Batch pill
  if (batch) {
    ctx.font = '500 20px monospace';
    ctx.fillStyle = '#3a3a3a';
    var batchText = 'BATCH ' + batch;
    var bpw = ctx.measureText(batchText).width + 32;
    var bpy = photoY + photoSize - 38;
    _kfsRoundRect(ctx, nameX, bpy, bpw, 32, 16);
    ctx.strokeStyle = '#2a2a2a'; ctx.lineWidth = 1; ctx.stroke();
    ctx.fillStyle = '#505050';
    ctx.fillText(batchText, nameX + 16, bpy + 21);
  }

  // ── Divider line ────────────────────────────────────────────
  var divY = photoY + photoSize + 48;
  ctx.strokeStyle = '#1e1e1e'; ctx.lineWidth = 1;
  ctx.beginPath(); ctx.moveTo(PAD, divY); ctx.lineTo(W-PAD, divY); ctx.stroke();

  // ── Bio ─────────────────────────────────────────────────────
  var bioY = divY + 48;
  if (bio) {
    ctx.font = 'italic 400 30px serif';
    ctx.fillStyle = '#4a4a4a';
    // wrap bio
    var bioMaxW = W - PAD*2;
    var bioLines = _kfsWrapTextLines(ctx, bio, bioMaxW, 3); // max 3 lines
    bioLines.forEach(function(line, i) {
      ctx.fillText(line, PAD, bioY + i * 44);
    });
    bioY += bioLines.length * 44 + 32;
  }

  // ── Data fields ─────────────────────────────────────────────
  var numFilms = filmPosters.length || data.filmCount || 0;
  var fieldRows = [];
  if (numFilms) fieldRows.push(['FILMS',   String(numFilms) + (numFilms === 1 ? ' film' : ' films')]);
  if (batch)    fieldRows.push(['BATCH',   batch]);
  if (domain)   fieldRows.push(['DOMAIN',  domain]);

  var fy = bioY;
  fieldRows.forEach(function(pair) {
    ctx.font = '600 20px monospace'; ctx.fillStyle = '#383838';
    ctx.fillText(pair[0], PAD, fy);
    ctx.font = '400 28px sans-serif'; ctx.fillStyle = '#888880';
    ctx.fillText(pair[1], PAD, fy + 38);
    fy += 96;
  });

  // ── Film posters strip ──────────────────────────────────────
  var postersY = Math.max(fy + 16, H - 380);
  if (filmPosters.length) {
    // Section label
    ctx.font = '600 20px monospace'; ctx.fillStyle = '#2e2e2e';
    ctx.fillText('FILMS', PAD, postersY);
    postersY += 28;

    var maxPosters = Math.min(filmPosters.length, 4);
    var posterH = 200, posterW = Math.round(posterH * 2/3); // 2:3 ratio
    var posterGap = 20;
    var totalW = maxPosters * posterW + (maxPosters-1) * posterGap;
    var startX = PAD;

    for (var pi = 0; pi < maxPosters; pi++) {
      var px = startX + pi * (posterW + posterGap);
      var py = postersY;
      // Placeholder
      ctx.fillStyle = '#191919';
      _kfsRoundRect(ctx, px, py, posterW, posterH, 8);
      ctx.fill();
      try {
        var pImg = await _kfsLoadImage(filmPosters[pi]);
        ctx.save();
        _kfsRoundRect(ctx, px, py, posterW, posterH, 8);
        ctx.clip();
        var sc = Math.max(posterW/pImg.naturalWidth, posterH/pImg.naturalHeight);
        var dw2 = pImg.naturalWidth*sc, dh2 = pImg.naturalHeight*sc;
        ctx.drawImage(pImg, px+(posterW-dw2)/2, py+(posterH-dh2)/2, dw2, dh2);
        ctx.restore();
      } catch(e) {
        // film icon fallback
        ctx.fillStyle = '#2a2a2a';
        ctx.font = '32px monospace';
        ctx.fillText('▶', px + posterW/2 - 12, py + posterH/2 + 10);
      }
    }
  }

  // ── Footer band ─────────────────────────────────────────────
  ctx.fillStyle = '#090909';
  ctx.fillRect(0, H-100, W, 100);
  ctx.strokeStyle = '#1a1a1a'; ctx.lineWidth = 1;
  ctx.beginPath(); ctx.moveTo(0, H-100); ctx.lineTo(W, H-100); ctx.stroke();

  ctx.font = '500 22px monospace'; ctx.fillStyle = '#2e2e2e';
  ctx.fillText('kiitfilmsociety.in', PAD, H-38);
  ctx.fillText('KFS · ' + yr, W-PAD - ctx.measureText('KFS · '+yr).width, H-38);

  // ── Download ─────────────────────────────────────────────────
  var lnk = document.createElement('a');
  lnk.download = 'kfs-passport-' + name.toLowerCase().replace(/\s+/g,'-') + '.png';
  lnk.href = cv.toDataURL('image/png');
  lnk.click();
}

// Load an image cross-origin, returning a promise<HTMLImageElement>
function _kfsLoadImage(url) {
  return new Promise(function(resolve, reject) {
    var img = new Image();
    img.crossOrigin = 'anonymous';
    img.onload  = function() { resolve(img); };
    img.onerror = function() { reject(new Error('img load failed: ' + url)); };
    img.src = url;
  });
}

// Wrap text and return array of line strings (max maxLines)
function _kfsWrapTextLines(ctx, text, maxW, maxLines) {
  var words = text.split(' '), lines = [], line = '';
  for (var n = 0; n < words.length; n++) {
    var test = line + (line ? ' ' : '') + words[n];
    if (ctx.measureText(test).width > maxW && line) {
      lines.push(line);
      if (lines.length >= maxLines) {
        // Truncate last line with ellipsis
        var last = lines[lines.length-1];
        while (ctx.measureText(last + '…').width > maxW && last.length > 0) last = last.slice(0,-1);
        lines[lines.length-1] = last + '…';
        return lines;
      }
      line = words[n];
    } else { line = test; }
  }
  if (line) lines.push(line);
  return lines;
}

// Download passport pre-filled from the currently open member profile
async function downloadPassportFromProfile() {
  var name     = document.getElementById('mprofile-name')?.textContent?.trim() || '';
  var roleEl   = document.getElementById('mprofile-role')?.textContent || '';
  // role text is "Role · Domain"
  var parts    = roleEl.split('·');
  var role     = parts[0]?.trim() || '';
  var domain   = parts[1]?.trim() || '';
  var batchEl  = document.getElementById('mprofile-batch')?.textContent || '';
  var batch    = batchEl.replace(/^Batch of\s*/i,'').trim();
  var bio      = document.getElementById('mprofile-bio')?.textContent?.trim() || '';

  // Photo from the img tag inside mprofile-photo-wrap
  var photoImg = document.querySelector('#mprofile-photo-wrap img');
  var photo    = photoImg ? photoImg.src : '';

  // Special tag — read from window._currentProfileMember set by openMemberProfile
  var special_tag = window._currentProfileMember?.special_tag || '';

  // Film posters from the films grid
  var filmPosters = [];
  document.querySelectorAll('#mprofile-films-grid .member-film-card').forEach(function(card) {
    var img = card.querySelector('img.member-film-poster');
    if (img && img.src) filmPosters.push(img.src);
  });

  await downloadPassportCard({ name, role, domain, batch, bio, photo, special_tag, filmPosters });
}

function _kfsWrapText(ctx, text, x, y, maxW, lineH) {
  var words = text.split(' '), line = '';
  for(var n=0;n<words.length;n++){
    var tl = line + words[n] + ' ';
    if(ctx.measureText(tl).width > maxW && n > 0){ ctx.fillText(line, x, y); line = words[n] + ' '; y += lineH; }
    else { line = tl; }
  }
  ctx.fillText(line, x, y);
}

// ── STORY CARD ─────────────────────────────────────────────────────────────────
// data = { type, title, year, description, genres[], crew[], posterUrl, pageUrl }
async function downloadStoryCard(data) {
  var blob = await _renderStoryCardBlob(data);
  if (!blob) return;
  var url = URL.createObjectURL(blob);
  var lnk = document.createElement('a');
  var slug = (data.title||'film').toLowerCase().replace(/[^a-z0-9]+/g,'-').replace(/^-|-$/g,'');
  lnk.download = 'kfs-story-' + slug + '.png';
  lnk.href = url;
  lnk.click();
  setTimeout(function(){ URL.revokeObjectURL(url); }, 3000);
}

// Download story card for the currently open movie
async function downloadMovieStoryCard() {
  var data = _gatherCurrentMovieData();
  await downloadStoryCard(data);
}

// Gather all current movie data from the DOM + window state
function _gatherCurrentMovieData() {
  var title   = document.getElementById('movie-detail-title')?.textContent?.trim() || '';
  var year    = document.getElementById('movie-detail-year')?.textContent?.trim()  || '';
  var desc    = document.getElementById('movie-detail-description')?.textContent?.trim() || '';
  var posterEl= document.getElementById('movie-detail-poster-img');
  var posterUrl = (posterEl && posterEl.style.display !== 'none') ? posterEl.src : '';
  var id      = window._currentMovieId || '';
  var slug    = title.toLowerCase().replace(/[^a-z0-9]+/g,'-').replace(/^-|-$/g,'');
  var pageUrl = id ? ('https://kiitfilmsociety.in/films/' + slug + '-' + id) : 'https://kiitfilmsociety.in';

  // Genre tags
  var genreTags = [];
  document.querySelectorAll('#movie-detail-genre-wrap .genre-tag').forEach(function(el){
    genreTags.push(el.textContent.trim());
  });

  // Crew — read from the rendered crew items
  var crew = [];
  document.querySelectorAll('#movie-detail-crew .movie-crew-item').forEach(function(item){
    var label = item.querySelector('.movie-crew-label')?.textContent?.trim() || '';
    var value = item.querySelector('.movie-crew-value')?.textContent?.replace(/\s+/g,' ')?.trim() || '';
    if (label && value) crew.push({ label: label, value: value });
  });

  return { type: 'FILM', title: title, year: year, description: desc,
           genres: genreTags, crew: crew, posterUrl: posterUrl, pageUrl: pageUrl };
}

// Render story card to a Blob (PNG). Returns null on failure.
async function _renderStoryCardBlob(data) {
  data = data || {};
  var W = 1080, H = 1920, PAD = 64;
  var type   = (data.type  || 'FILM').toUpperCase();
  var title  = data.title  || 'Untitled';
  var year   = data.year   || '';
  var desc   = data.description || '';
  var genres = data.genres || [];
  var crew   = (data.crew  || []).slice(0, 4); // max 4 crew rows
  var poster = data.posterUrl || '';
  var pageUrl= data.pageUrl || 'kiitfilmsociety.in';
  var displayUrl = pageUrl.replace(/^https?:\/\//,'');

  var cv  = document.createElement('canvas');
  cv.width = W; cv.height = H;
  var ctx = cv.getContext('2d');

  // ── Background ──────────────────────────────────────────────
  ctx.fillStyle = '#0a0a0a';
  ctx.fillRect(0, 0, W, H);

  // ── Poster image (top ~55% of card) ─────────────────────────
  var imgZoneH = 1060;
  if (poster) {
    try {
      var pImg = await _kfsLoadImage(poster);
      // Cover-fill the image zone
      var sc = Math.max(W / pImg.naturalWidth, imgZoneH / pImg.naturalHeight);
      var dw = pImg.naturalWidth * sc, dh = pImg.naturalHeight * sc;
      ctx.drawImage(pImg, (W - dw) / 2, (imgZoneH - dh) / 2, dw, dh);
    } catch(e) { /* no poster — leave dark bg */ }
  }

  // Gradient overlay on poster — dark vignette bottom
  var grad = ctx.createLinearGradient(0, imgZoneH * 0.3, 0, imgZoneH);
  grad.addColorStop(0, 'rgba(10,10,10,0)');
  grad.addColorStop(0.6, 'rgba(10,10,10,0.55)');
  grad.addColorStop(1,   'rgba(10,10,10,0.95)');
  ctx.fillStyle = grad;
  ctx.fillRect(0, 0, W, imgZoneH);

  // Top gradient (for KFS label legibility)
  var topGrad = ctx.createLinearGradient(0, 0, 0, 180);
  topGrad.addColorStop(0, 'rgba(10,10,10,0.7)');
  topGrad.addColorStop(1, 'rgba(10,10,10,0)');
  ctx.fillStyle = topGrad;
  ctx.fillRect(0, 0, W, 180);

  // ── KFS wordmark top-left ────────────────────────────────────
  ctx.font = '600 28px monospace';
  ctx.fillStyle = 'rgba(255,255,255,0.55)';
  ctx.fillText('K F S', PAD, 80);

  // ── Type badge top-right ─────────────────────────────────────
  ctx.font = '600 22px monospace';
  var bw = ctx.measureText(type).width + 44;
  _kfsRoundRect(ctx, W - PAD - bw, 48, bw, 42, 6);
  ctx.strokeStyle = 'rgba(255,255,255,0.25)'; ctx.lineWidth = 1.5; ctx.stroke();
  ctx.fillStyle = 'rgba(255,255,255,0.5)';
  ctx.fillText(type, W - PAD - bw + 22, 76);

  // ── Content panel (bottom of card) ──────────────────────────
  var panelY = imgZoneH;  // where text panel starts
  ctx.fillStyle = '#0a0a0a';
  ctx.fillRect(0, panelY, W, H - panelY);

  var cy = panelY + 64;

  // Year + genres row
  var metaParts = [];
  if (year) metaParts.push(year);
  genres.slice(0, 3).forEach(function(g){ metaParts.push(g); });
  if (metaParts.length) {
    ctx.font = '500 26px monospace';
    ctx.fillStyle = '#505050';
    ctx.fillText(metaParts.join('  ·  '), PAD, cy);
    cy += 52;
  }

  // Title — large, auto-wraps at 2 lines max
  var titleFontSize = 96;
  ctx.font = 'bold ' + titleFontSize + 'px serif';
  while (ctx.measureText(title).width > W - PAD*2 - 20 && titleFontSize > 52) {
    titleFontSize -= 4;
    ctx.font = 'bold ' + titleFontSize + 'px serif';
  }
  // Wrap to 2 lines if still needed
  var titleLines = _kfsWrapTextLines(ctx, title, W - PAD*2, 2);
  ctx.fillStyle = '#ebebE5';
  titleLines.forEach(function(line, i){ ctx.fillText(line, PAD, cy + i * (titleFontSize + 12)); });
  cy += titleLines.length * (titleFontSize + 12) + 32;

  // Thin divider
  ctx.strokeStyle = '#1e1e1e'; ctx.lineWidth = 1;
  ctx.beginPath(); ctx.moveTo(PAD, cy); ctx.lineTo(W - PAD, cy); ctx.stroke();
  cy += 36;

  // Crew rows
  if (crew.length) {
    crew.forEach(function(c) {
      ctx.font = '600 22px monospace'; ctx.fillStyle = '#383838';
      ctx.fillText(c.label.toUpperCase(), PAD, cy);
      ctx.font = '400 28px sans-serif'; ctx.fillStyle = '#787870';
      // truncate long crew strings
      var crewVal = c.value;
      ctx.font = '400 28px sans-serif';
      while (ctx.measureText(crewVal).width > W - PAD*2 - 10 && crewVal.length > 4) {
        crewVal = crewVal.slice(0, -4) + '…';
      }
      ctx.fillText(crewVal, PAD, cy + 36);
      cy += 84;
    });
    cy += 8;
  }

  // Description (italic, capped to 3 lines)
  if (desc) {
    ctx.font = 'italic 400 32px serif'; ctx.fillStyle = '#3e3e3a';
    // quote bar
    ctx.fillStyle = '#222'; ctx.fillRect(PAD, cy, 3, 100);
    ctx.font = 'italic 400 32px serif'; ctx.fillStyle = '#484844';
    var descLines = _kfsWrapTextLines(ctx, desc, W - PAD*2 - 20, 3);
    descLines.forEach(function(line, i){ ctx.fillText(line, PAD + 20, cy + 36 + i * 46); });
    cy += 100 + descLines.length * 4;
  }

  // ── Footer ───────────────────────────────────────────────────
  var footerY = H - 80;
  ctx.fillStyle = '#141414';
  ctx.fillRect(0, footerY - 1, W, H - footerY + 1);

  // URL with subtle arrow — acts as the deep link hint
  ctx.font = '500 24px monospace'; ctx.fillStyle = '#303030';
  ctx.fillText(displayUrl, PAD, H - 32);

  // Small arrow indicator
  ctx.font = '500 24px monospace'; ctx.fillStyle = '#282828';
  ctx.fillText('↗', W - PAD - ctx.measureText('↗').width, H - 32);

  return new Promise(function(resolve) {
    cv.toBlob(function(blob){ resolve(blob); }, 'image/png');
  });
}

// ── SCREENSAVER ────────────────────────────────────────────────────────────
var _ssFilms = [];
var _ssIdx = 0, _ssTimer = null, _ssActive = false, _ssIdleTimer = null, _ssRun = 0;
var _ssReviewCache = {};
var _SS_IDLE_MS = 3 * 60 * 1000; // 3 minutes
var _SS_CYCLE_MS = 7000;         // time each film stays on screen

// Director/crew fields are stored as "Name||userId;;Name||userId" — show names only.
function _ssNames(val) {
  var list = Array.isArray(val) ? val : String(val || '').split(';;');
  return list.map(function(p) {
    p = String(p || '');
    var i = p.indexOf('||');
    return (i !== -1 ? p.slice(0, i) : p).trim();
  }).filter(Boolean).join(', ');
}

function _ssGetFilms() {
  var movies = window._allMoviesCache || [];
  if (movies.length > 0) {
    // Shuffle so order varies each screensaver session
    var shuffled = movies.slice().sort(function() { return Math.random() - 0.5; });
    return shuffled.map(function(m) {
      return {
        id: m.id,
        title: m.title,
        year: m.release_year ? String(m.release_year) : '',
        director: _ssNames(m.director),
        poster: m.poster_image || '',
        watch: (m.watch_url && /^https:\/\//i.test(m.watch_url)) ? m.watch_url : ''
      };
    });
  }
  return [{ id: null, title: 'KFS', year: '', director: '', poster: '', watch: '' }];
}

// Reviews for one film (cached). Resolves to [] if the request fails or takes too long.
function _ssReviews(id) {
  if (!id) return Promise.resolve([]);
  if (!_ssReviewCache[id]) {
    _ssReviewCache[id] = fetch('/api/reviews/' + encodeURIComponent(id))
      .then(function(r){ return r.ok ? r.json() : []; })
      .then(function(d){ return Array.isArray(d) ? d : []; })
      .catch(function(){ return []; });
  }
  return Promise.race([_ssReviewCache[id], new Promise(function(res){ setTimeout(function(){ res([]); }, 1500); })]);
}

function _resetIdleTimer() {
  clearTimeout(_ssIdleTimer);
  if (_ssActive) return;
  _ssIdleTimer = setTimeout(function() {
    // Don't trigger on admin panel or admin login
    var ap = document.getElementById('admin-panel');
    var al = document.getElementById('admin-login');
    if ((ap && ap.classList.contains('active')) || (al && al.classList.contains('active'))) return;
    launchKFSScreensaver();
  }, _SS_IDLE_MS);
}

(function initIdleWatcher() {
  ['mousemove','keydown','scroll','click','touchstart'].forEach(function(ev) {
    document.addEventListener(ev, _resetIdleTimer, { passive: true });
  });
  _resetIdleTimer();
})();

function launchKFSScreensaver() {
  var el = document.getElementById('kfs-screensaver');
  if (!el || _ssActive) return;
  _ssActive = true;
  _ssRun++;
  el.style.display = 'flex';
  el.classList.add('is-out');
  requestAnimationFrame(function(){ requestAnimationFrame(function(){ el.style.opacity = '1'; }); });

  var doLaunch = function() {
    if (!_ssActive) return;
    _ssFilms = _ssGetFilms();
    _ssIdx = 0;
    _ssCycleFilm();
    _ssTimer = setInterval(_ssCycleFilm, _SS_CYCLE_MS);
  };

  // Load real films — fetch from API if cache is empty
  if (!window._allMoviesCache || !window._allMoviesCache.length) {
    fetch('/api/movies').then(function(r){ return r.ok ? r.json() : []; })
      .then(function(movies){ window._allMoviesCache = movies || []; doLaunch(); })
      .catch(function(){ doLaunch(); });
  } else {
    doLaunch();
  }

  document.addEventListener('keydown', exitKFSScreensaver, { once: true });
}

function _ssSet(id, text) { var n = document.getElementById(id); if (n) n.textContent = text; }

function _ssFillFilm(f, reviews, pos, total) {
  _ssSet('kfs-ss-title', f.title || '');
  _ssSet('kfs-ss-year', f.year || '');
  _ssSet('kfs-ss-director', f.director || '');

  // Poster (plain rectangle; letter placeholder if no image)
  var img = document.getElementById('kfs-ss-poster');
  var ph = document.getElementById('kfs-ss-ph');
  if (ph) ph.textContent = (f.title || 'K').trim().charAt(0).toUpperCase();
  if (img) {
    img.style.display = 'none';
    img.onload = null; img.onerror = null;
    if (f.poster) {
      img.onload = function(){ img.style.display = 'block'; if (ph) ph.style.display = 'none'; };
      img.onerror = function(){ img.style.display = 'none'; if (ph) ph.style.display = 'flex'; };
      img.style.animation = 'none'; void img.offsetWidth; img.style.animation = '';
      img.src = f.poster;
    } else if (ph) { ph.style.display = 'flex'; }
  }

  // Ratings
  var box = document.getElementById('kfs-ss-rating');
  var cats = [['direction','Direction'],['sound','Sound'],['cinematography','Cinemato.'],['script','Script']];
  var overall = reviews.map(function(r){ return r.overall; }).filter(Boolean);
  if (box) {
    if (!overall.length) {
      box.hidden = true;
    } else {
      var avg = overall.reduce(function(a, b){ return a + b; }, 0) / overall.length;
      var full = Math.round(avg);
      _ssSet('kfs-ss-avg', avg.toFixed(1));
      var stars = document.getElementById('kfs-ss-stars');
      if (stars) stars.innerHTML = '<i>' + '\u2605'.repeat(full) + '</i>' + '\u2605'.repeat(5 - full);
      _ssSet('kfs-ss-count', overall.length + (overall.length === 1 ? ' review' : ' reviews'));
      var bars = document.getElementById('kfs-ss-bars');
      if (bars) {
        bars.innerHTML = cats.map(function(c) {
          var v = reviews.map(function(r){ return r[c[0]]; }).filter(Boolean);
          var a = v.length ? v.reduce(function(x, y){ return x + y; }, 0) / v.length : null;
          return '<div class="kfs-ss-row"><span>' + c[1] + '</span>'
            + '<span class="kfs-ss-track"><span class="kfs-ss-fill" style="width:' + (a ? (a / 5 * 100) : 0) + '%"></span></span>'
            + '<b>' + (a ? a.toFixed(1) : '\u2014') + '</b></div>';
        }).join('');
      }
      box.hidden = false;
    }
  }

  // Watch Now (only when the film has a link)
  var w = document.getElementById('kfs-ss-watch');
  if (w) {
    if (f.watch) { w.href = f.watch; w.style.display = 'inline-flex'; }
    else { w.removeAttribute('href'); w.style.display = 'none'; }
  }

  // Restart the thin progress line along the bottom edge
  var prog = document.getElementById('kfs-ss-prog');
  if (prog) {
    prog.style.animation = 'none'; void prog.offsetWidth;
    prog.style.animation = 'kfsSsProg ' + _SS_CYCLE_MS + 'ms linear forwards';
  }
}

async function _ssCycleFilm() {
  if (!_ssFilms.length) _ssFilms = _ssGetFilms();
  var el = document.getElementById('kfs-screensaver');
  if (!el || !_ssActive) return;
  var run = _ssRun;
  var f = _ssFilms[_ssIdx % _ssFilms.length];
  var pos = (_ssIdx % _ssFilms.length) + 1;
  _ssIdx++;
  el.classList.add('is-out');
  var reviews = await _ssReviews(f.id);
  setTimeout(function() {
    if (!_ssActive || run !== _ssRun) return;
    _ssFillFilm(f, reviews, pos, _ssFilms.length);
    el.classList.remove('is-out');
  }, 450);
}

function exitKFSScreensaver() {
  var el = document.getElementById('kfs-screensaver');
  if (!el) return;
  _ssActive = false;
  _ssRun++;
  el.style.opacity = '0';
  clearInterval(_ssTimer);
  setTimeout(function(){ if (!_ssActive) el.style.display = 'none'; }, 1200);
  _resetIdleTimer();
}
// Allow clicking inside screensaver to not double-fire via bubbled events
document.getElementById('kfs-screensaver') && document.getElementById('kfs-screensaver').addEventListener('click', function(e){ e.stopPropagation(); exitKFSScreensaver(); });

// ── COLLABORATE ────────────────────────────────────────────────────────────────

function escapeHtml(str) {
  return String(str || '').replace(/[&<>"']/g, s => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[s]));
}

function openMemberProfileById(uuid) {
  const allMembers = window._memberRegistry || [];
  const member = allMembers.find(m => String(m.id) === String(uuid));
  if (member) openMemberProfile(member);
}

async function loadCollaborate() {
  const list = document.getElementById('collab-list');
  if (!list) return;
  list.innerHTML = '<div class="loading">Loading open calls…</div>';

  let posts;
  try {
    const res = await fetch('/api/collaborate');
    posts = await res.json();
  } catch(e) {
    list.innerHTML = '<div class="admin-empty"><p>Could not load listings.</p></div>';
    return;
  }

  window._allCollabPosts = posts || [];

  // Build domain filter
  const filterWrap = document.getElementById('collab-filter-wrap');
  const domains = [...new Set((posts || []).map(p => p.domain).filter(Boolean))].sort();
  if (domains.length && filterWrap) {
    filterWrap.style.display = 'inline-block';
    _buildCollabFilterDropdown(domains);
    const btn = document.getElementById('collab-filter-btn');
    if (btn) {
      const textNode = Array.from(btn.childNodes).find(n=>n.nodeType===3 && n.textContent.trim());
      if (textNode) textNode.textContent = ' Filter ';
    }
  } else if (filterWrap) {
    filterWrap.style.display = 'none';
  }

  _renderCollabPosts(posts || [], null);
}

function _buildCollabFilterDropdown(domains) {
  const dd = document.getElementById('collab-filter-dropdown');
  if (!dd) return;
  const allItem = `<button class="blog-filter-item active" id="cfi-all" onclick="applyCollabFilter(null,this)"><span class="blog-filter-item-dot"></span>All Domains<\/button>`;
  const items = domains.map(d =>
    `<button class="blog-filter-item" id="cfi-${d.replace(/\s+/g,'-')}" onclick="applyCollabFilter('${d}',this)"><span class="blog-filter-item-dot"></span>${d}<\/button>`
  ).join('');
  dd.innerHTML = allItem + '<div class="blog-filter-divider-line"><\/div>' + items;
}

function toggleCollabFilter(btn) {
  const dd = document.getElementById('collab-filter-dropdown');
  const isOpen = dd.classList.contains('open');
  dd.classList.toggle('open', !isOpen);
  btn.classList.toggle('open', !isOpen);
  if (!isOpen) {
    const close = e => {
      if (!btn.closest('.blog-filter-wrap').contains(e.target)) {
        dd.classList.remove('open'); btn.classList.remove('open');
        document.removeEventListener('click', close);
      }
    };
    setTimeout(() => document.addEventListener('click', close), 0);
  }
}

function applyCollabFilter(domain, btn) {
  document.querySelectorAll('#collab-filter-dropdown .blog-filter-item').forEach(b=>b.classList.remove('active'));
  if (btn) btn.classList.add('active');
  document.getElementById('collab-filter-dropdown').classList.remove('open');
  document.getElementById('collab-filter-btn')?.classList.remove('open');
  const filterBtn = document.getElementById('collab-filter-btn');
  if (filterBtn) {
    const textNode = Array.from(filterBtn.childNodes).find(n=>n.nodeType===3 && n.textContent.trim());
    if (textNode) textNode.textContent = domain ? ` ${domain} ` : ' Filter ';
  }
  _renderCollabPosts(window._allCollabPosts || [], domain);
}

function _renderCollabPosts(posts, activeDomain) {
  const list = document.getElementById('collab-list');
  if (!list) return;
  const filtered = activeDomain ? posts.filter(p => p.domain === activeDomain) : posts;

  if (!filtered.length) {
    list.innerHTML = '<div class="admin-empty" style="text-align:center;padding:48px 24px"><p style="color:var(--grey);font-size:15px">' +
      (activeDomain ? `No open calls for "${activeDomain}" right now.` : 'No open calls right now. Be the first to post one!') +
      '</p></div>';
    return;
  }

  list.innerHTML = filtered.map(p => {
    const rawName = p.contact_name || '';
    const nameParts = rawName.split('||');
    const displayName = nameParts[0].trim();
    const memberUuid  = nameParts[1] ? nameParts[1].trim() : null;

    const memberBadge = memberUuid
      ? `<span onclick="openMemberProfileById('${memberUuid}')" style="color:var(--accent);cursor:pointer;text-decoration:underline;text-underline-offset:3px"><svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round" style="vertical-align:middle;margin-right:3px"><polyline points="20 6 9 17 4 12"/></svg>KFS Member</span>`
      : `<span style="color:var(--accent)"><svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round" style="vertical-align:middle;margin-right:3px"><polyline points="20 6 9 17 4 12"/></svg>KFS Member</span>`;

    const domainFlair = p.domain
      ? `<span style="display:inline-flex;align-items:center;padding:3px 10px;background:rgba(255,255,255,.07);border:1px solid var(--border);border-radius:20px;font-size:11px;font-weight:600;color:var(--grey);letter-spacing:.04em">${escapeHtml(p.domain)}</span>`
      : '';

    const contactParts = [];
    if (displayName)     contactParts.push(`<span>${escapeHtml(displayName)}</span>`);
    if (p.contact_email) contactParts.push(`<a href="mailto:${escapeHtml(p.contact_email)}" style="color:var(--white);text-decoration:underline;text-underline-offset:3px">${escapeHtml(p.contact_email)}</a>`);
    if (p.contact_phone) contactParts.push(`<a href="tel:${escapeHtml(p.contact_phone)}" style="color:var(--white);text-decoration:underline;text-underline-offset:3px">${escapeHtml(p.contact_phone)}</a>`);

    return `
    <div style="background:var(--card);border:1px solid var(--border);border-radius:14px;padding:24px 26px;margin-bottom:14px;transition:border-color .2s">
      <div style="display:flex;justify-content:space-between;gap:16px;align-items:flex-start;flex-wrap:wrap;margin-bottom:10px">
        <div style="flex:1;min-width:0">
          <h3 style="font-size:18px;font-weight:700;margin-bottom:5px;color:var(--white);letter-spacing:-.02em">${escapeHtml(p.title)}</h3>
          <p style="color:var(--grey);font-size:13px;margin:0;display:flex;align-items:center;gap:6px;flex-wrap:wrap">
            <span>${escapeHtml(p.role)}</span>
            <span style="opacity:.35">·</span>
            ${memberBadge}
            ${p.domain ? `<span style="opacity:.35">·</span>${domainFlair}` : ''}
          </p>
        </div>
        <span class="tag upcoming" style="flex-shrink:0;font-size:11px">Until ${new Date(p.fulfillment_date + 'T00:00:00').toLocaleDateString('en-IN',{day:'numeric',month:'short',year:'numeric'})}</span>
      </div>
      <p style="color:var(--white);line-height:1.7;margin-bottom:14px;font-size:14.5px">${escapeHtml(p.description)}</p>
      ${p.skills   ? `<p style="color:var(--grey);font-size:13px;margin-bottom:5px"><strong style="color:var(--white);font-weight:600">Skills needed:</strong> ${escapeHtml(p.skills)}</p>` : ''}
      ${p.timeline ? `<p style="color:var(--grey);font-size:13px;margin-bottom:5px"><strong style="color:var(--white);font-weight:600">Timeline:</strong> ${escapeHtml(p.timeline)}</p>` : ''}
      ${contactParts.length ? `
      <p style="color:var(--grey);font-size:13px;margin-top:14px;padding-top:14px;border-top:1px solid var(--border);display:flex;align-items:center;gap:8px;flex-wrap:wrap">
        <strong style="color:var(--white);font-weight:600">Contact:</strong>
        ${contactParts.join('<span style="opacity:.3">·</span>')}
      </p>` : ''}
    </div>`;
  }).join('');
}

// ── COLLAB: KIIT email gate ────────────────────────────────────────────────────
let _collabVerifiedMember = null; // { id, name, role, domain, email }

function collabGateEmailInput() {
  const err = document.getElementById('collab-gate-error');
  if (err) { err.style.display = 'none'; err.textContent = ''; }
}

function _isKiitEmail(email) {
  const e = email.toLowerCase();
  return e.endsWith('@kiit.ac.in') ||
         e.includes('.kiit.ac.in') ||
         e.endsWith('@ksom.ac.in') ||
         e.endsWith('@kiitbiotech.ac.in') ||
         e.endsWith('@kims.ac.in') ||
         e.endsWith('@kls.ac.in');
}

async function verifyCollabMember() {
  const emailInput = document.getElementById('collab-kiit-email');
  const errEl = document.getElementById('collab-gate-error');
  const btn = document.getElementById('collab-gate-btn');
  const email = (emailInput?.value || '').trim();

  errEl.style.display = 'none'; errEl.textContent = '';

  if (!email) {
    errEl.textContent = 'Please enter your KIIT email.';
    errEl.style.display = 'block'; return;
  }
  if (!_isKiitEmail(email)) {
    errEl.textContent = 'This feature is exclusive to KFS members only. Contact us at filmsocietykiit@gmail.com for external support.';
    errEl.style.display = 'block'; return;
  }

  // Valid KIIT domain — unlock form, no server call needed
  _collabVerifiedMember = { email };
  document.getElementById('collab-gate').style.display = 'none';
  document.getElementById('collab-form-body').style.display = 'block';
  document.getElementById('collab-verified-name').textContent = '✓ ' + email + ' — KIIT verified';
  document.getElementById('collab-email').value = email;

  // Init member-only name picker (no free text)
  if (!window._collabNamePicker) {
    window._collabNamePicker = new CollabMemberPicker('collab-name-picker');
  } else {
    window._collabNamePicker.reset();
  }
}

function resetCollabGate() {
  _collabVerifiedMember = null;
  document.getElementById('collab-gate').style.display = 'block';
  document.getElementById('collab-form-body').style.display = 'none';
  document.getElementById('collab-gate-error').style.display = 'none';
  document.getElementById('collab-kiit-email').value = '';
}

function openCollabForm(post) {
  document.getElementById('collab-modal').classList.add('open');
  document.getElementById('collab-modal-title').textContent = post ? 'Edit Open Call' : 'Post Open Call';
  document.getElementById('collab-token').value = post?.edit_token || '';
  document.getElementById('collab-error').textContent = '';
  document.getElementById('collab-delete-own').style.display = post ? 'inline-flex' : 'none';

  if (post) {
    // Editing — skip the gate, show form directly
    document.getElementById('collab-gate').style.display = 'none';
    document.getElementById('collab-form-body').style.display = 'block';
    document.getElementById('collab-verified-badge').style.display = 'none';

    document.getElementById('collab-title').value = post.title || '';
    document.getElementById('collab-role').value = post.role || '';
    document.getElementById('collab-skills').value = post.skills || '';
    document.getElementById('collab-timeline').value = post.timeline || '';
    document.getElementById('collab-description').value = post.description || '';
    document.getElementById('collab-domain').value = post.domain || '';
    document.getElementById('collab-email').value = post.contact_email || '';
    document.getElementById('collab-email').readOnly = false;
    document.getElementById('collab-email').style.opacity = '1';
    document.getElementById('collab-email').style.cursor = 'auto';
    document.getElementById('collab-phone').value = post.contact_phone || '';
    document.getElementById('collab-date').value = post.fulfillment_date || '';

    if (!window._collabNamePicker) {
      window._collabNamePicker = new MemberPicker('collab-name-picker', false);
    } else {
      window._collabNamePicker.render();
    }
    window._collabNamePicker.setValue(post.contact_name || '');
  } else {
    // Check for portal member token — bypass gate entirely
    const memberToken = localStorage.getItem('kfs-member-token');
    // Profile (with email/mobile) stored by membersaccess.js on loadProfile()
    const memberProfileLS = (() => { try { return JSON.parse(localStorage.getItem('kfs-member-profile') || 'null'); } catch { return null; } })();
    const memberDataLS    = (() => { try { return JSON.parse(localStorage.getItem('kfs-member-data')    || 'null'); } catch { return null; } })();
    // Prefer in-memory (same-tab), fall back to localStorage (cross-tab)
    const memberProfile   = window._memberProfile || memberProfileLS;
    const memberData      = window._member        || memberDataLS;

    if (memberToken && (memberProfile || memberData)) {
      // Portal member — send them to the portal collab panel instead of showing the form here
      closeCollabForm();
      window.location.href = '/Social-Strand#collab';
      return;
    }

    // Non-member — show gate as normal
    document.getElementById('collab-gate').style.display = 'block';
    document.getElementById('collab-form-body').style.display = 'none';
    document.getElementById('collab-gate-error').style.display = 'none';
    document.getElementById('collab-kiit-email').value = '';
    document.getElementById('collab-gate-btn').disabled = false;
    document.getElementById('collab-gate-btn').textContent = 'Verify & Continue';
    // Restore default labels and badge icons
    const checkIcon = document.getElementById('collab-badge-check-icon');
    const lockIcon  = document.getElementById('collab-badge-lock-icon');
    if (checkIcon) checkIcon.style.display = '';
    if (lockIcon)  lockIcon.style.display  = 'none';
    const nameLabelEl = document.getElementById('collab-name-label');
    if (nameLabelEl) nameLabelEl.textContent = 'Your Name';
    const phoneLabelEl = document.getElementById('collab-phone-label');
    if (phoneLabelEl) phoneLabelEl.textContent = 'Phone (optional)';
    const phoneEl = document.getElementById('collab-phone');
    if (phoneEl) { phoneEl.readOnly = false; phoneEl.style.opacity = ''; phoneEl.style.cursor = ''; }

    // Reset form fields
    ['collab-title','collab-role','collab-skills','collab-timeline','collab-description','collab-phone','collab-date'].forEach(id => {
      const el = document.getElementById(id); if (el) el.value = '';
    });
    document.getElementById('collab-domain').value = '';
    document.getElementById('collab-email').value = '';
    _collabVerifiedMember = null;
  }
}

function closeCollabForm() {
  document.getElementById('collab-modal').classList.remove('open');
  // Restore default labels on close
  const checkIcon = document.getElementById('collab-badge-check-icon');
  const lockIcon  = document.getElementById('collab-badge-lock-icon');
  if (checkIcon) checkIcon.style.display = '';
  if (lockIcon)  lockIcon.style.display  = 'none';
  const nameLabelEl = document.getElementById('collab-name-label');
  if (nameLabelEl) nameLabelEl.textContent = 'Your Name';
  const phoneLabelEl = document.getElementById('collab-phone-label');
  if (phoneLabelEl) phoneLabelEl.textContent = 'Phone (optional)';
  const phoneEl = document.getElementById('collab-phone');
  if (phoneEl) { phoneEl.readOnly = false; phoneEl.style.opacity = ''; phoneEl.style.cursor = ''; }
}

function collabPayload() {
  const nameVal = window._collabNamePicker ? window._collabNamePicker.getValue() : (document.getElementById('collab-contact-name')?.value || '');
  return {
    title:            document.getElementById('collab-title').value,
    role:             document.getElementById('collab-role').value,
    domain:           document.getElementById('collab-domain').value,
    skills:           document.getElementById('collab-skills').value,
    timeline:         document.getElementById('collab-timeline').value,
    description:      document.getElementById('collab-description').value,
    contact_name:     nameVal,
    is_kfs_member:    true,
    contact_email:    document.getElementById('collab-email').value,
    contact_phone:    document.getElementById('collab-phone').value,
    fulfillment_date: document.getElementById('collab-date').value,
  };
}

async function saveCollabPost() {
  const token = document.getElementById('collab-token').value;
  const isPortalMember = !!(localStorage.getItem('kfs-member-token') && _collabVerifiedMember?.fromPortal);

  // Validate member picker — must select an existing KFS member (skip for portal members: name is locked)
  if (!token && !isPortalMember && window._collabNamePicker && !window._collabNamePicker.isValid()) {
    document.getElementById('collab-error').textContent = 'Please select your name from the KFS members list.';
    return;
  }
  let res, data;
  try {
    // Portal members use the authenticated endpoint — server overwrites name/email/phone from DB
    const url    = token ? '/api/collaborate/' + token
                  : isPortalMember ? '/api/collaborate/member'
                  : '/api/collaborate';
    const method = token ? 'PUT' : 'POST';
    const headers = { 'Content-Type': 'application/json', 'x-csrf-token': _csrfToken || '' };
    if (isPortalMember && !token) {
      // Authenticated portal request — send Bearer token, no CSRF needed (JWT is the auth)
      headers['Authorization'] = `Bearer ${localStorage.getItem('kfs-member-token')}`;
      delete headers['x-csrf-token'];
    }
    res = await fetch(url, {
      method,
      credentials: 'include',
      headers,
      body: JSON.stringify(collabPayload()),
    });
    data = await res.json();
  } catch(e) {
    document.getElementById('collab-error').textContent = 'Network error — please try again.';
    return;
  }

  if (!res.ok) {
    document.getElementById('collab-error').textContent = data.error || 'Could not save listing.';
    return;
  }

  closeCollabForm();
  loadCollaborate();
}

async function loadCollabEditToken(token) {
  try {
    navigate('collaborate', false);
    const res = await fetch('/api/collaborate/edit/' + token);
    const post = await res.json();
    if (!res.ok) {
      alert(post.error || 'Invalid or expired edit link.');
      return;
    }
    // Wait for page to render then open modal
    await loadCollaborate();
    openCollabForm(post);
  } catch(e) {
    alert('Could not load listing.');
  }
}

async function deleteOwnCollabPost() {
  const token = document.getElementById('collab-token').value;
  if (!token || !confirm('Delete this listing? This cannot be undone.')) return;
  try {
    await fetch('/api/collaborate/' + token, { method: 'DELETE', credentials: 'include', headers: { 'X-CSRF-Token': _csrfToken || '' } });
  } catch(e) {}
  closeCollabForm();
  loadCollaborate();
}

// ── ADMIN: Collaboration Board ─────────────────────────────────────────────────

async function loadAdminCollaborate() {
  let posts;
  try {
    const res = await fetch('/api/collaborate', { headers: { 'Authorization': 'Bearer ' + (adminToken || '') } });
    posts = await res.json();
  } catch(e) { posts = []; }

  const tbody = document.getElementById('admin-collab-tbody');
  if (!tbody) return;

  if (!posts || !posts.length) {
    tbody.innerHTML = '<tr><td colspan="6" style="text-align:center;padding:40px;color:var(--grey)">No active listings.</td></tr>';
    return;
  }

  tbody.innerHTML = posts.map(p => `
    <tr>
      <td style="font-weight:500">${escapeHtml(p.title)}</td>
      <td style="color:var(--grey)">${escapeHtml(p.role)}</td>
      <td style="color:var(--grey)">${escapeHtml(p.domain || '—')}</td>
      <td><span class="tag upcoming">KFS Member</span></td>
      <td style="color:var(--grey)">${p.fulfillment_date || '—'}</td>
      <td style="color:var(--grey)">${escapeHtml(p.contact_email || p.contact_phone || '—')}</td>
      <td><button class="btn-sm danger" onclick="deleteAdminCollab('${p.id}')">Delete</button></td>
    </tr>
  `).join('');
}

async function deleteAdminCollab(id) {
  if (!confirm('Delete this collaboration listing?')) return;
  await apiFetch('/api/admin/collaborate/' + id, 'DELETE');
  loadAdminCollaborate();
}


function openCollabMailModal(){document.getElementById('collab-mail-modal').classList.add('open');}
function closeCollabMailModal(){document.getElementById('collab-mail-modal').classList.remove('open');}
function copyCollabEmail(){
  navigator.clipboard.writeText('filmsocietykiit@gmail.com').then(()=>{
    const btn=document.getElementById('collab-copy-btn');
    btn.textContent='Copied!';btn.style.color='#34c759';btn.style.borderColor='#34c759';
    setTimeout(()=>{btn.textContent='Copy';btn.style.color='';btn.style.borderColor='';},2000);
  });
}
function openGmailCompose(e){
  e.preventDefault();
  const subject=encodeURIComponent('Collaboration Enquiry — External Collaborator');
  const body=encodeURIComponent('Hi KFS Team,\n\nI am interested in collaborating with KIIT Film Society.\n\n--- My Details ---\n\nName: \nInstitution / Organisation: \nRole / Skill I can offer: \nProject idea: \nTimeline / Availability: \nContact number: \nWhat I Require: \n\nAdditional details:\n\n---');
  window.open('https://mail.google.com/mail/?view=cm&to=filmsocietykiit@gmail.com&su='+subject+'&body='+body,'_blank');
}

// ══════════════════════════════════════════════════════════
// FILM COMMENTS — PUBLIC
// ══════════════════════════════════════════════════════════
let _fcMovieId = null;
let _fcAllComments = [];
let _fcShowing = 10;
const FC_PAGE = 10;

function timeAgo(dateStr) {
  const d = new Date(dateStr);
  const s = Math.floor((Date.now() - d) / 1000);
  if (s < 60) return 'just now';
  if (s < 3600) return Math.floor(s/60) + 'm ago';
  if (s < 86400) return Math.floor(s/3600) + 'h ago';
  if (s < 604800) return Math.floor(s/86400) + 'd ago';
  return d.toLocaleDateString('en-IN', { day:'numeric', month:'short' });
}

function initials(name) {
  const parts = (name || '?').trim().split(/\s+/);
  return (parts[0][0] + (parts[1]?.[0] || '')).toUpperCase();
}

async function loadFilmComments(movieId) {
  _fcMovieId = movieId;
  _fcAllComments = [];
  _fcShowing = FC_PAGE;
  document.getElementById('fc-list').innerHTML = '<div class="fc-empty">Loading…</div>';
  document.getElementById('fc-form-msg').textContent = '';
  try {
    const data = await fetch('/api/films/' + movieId + '/comments').then(r => r.json());
    _fcAllComments = Array.isArray(data) ? data : [];
    renderFilmComments();
  } catch(e) {
    document.getElementById('fc-list').innerHTML = '<div class="fc-empty">Could not load comments.</div>';
  }
}

function renderFilmComments() {
  const list = document.getElementById('fc-list');
  const countEl = document.getElementById('fc-count');
  const moreBtn = document.getElementById('fc-load-more');
  const total = _fcAllComments.length;
  countEl.textContent = total;
  if (!total) {
    list.innerHTML = '<div class="fc-empty">Be the first to share your thoughts.</div>';
    moreBtn.style.display = 'none';
    return;
  }
  const slice = _fcAllComments.slice(0, _fcShowing);
  list.innerHTML = slice.map(c => renderComment(c)).join('');
  moreBtn.style.display = _fcShowing < total ? 'block' : 'none';
}

function renderComment(c) {
  const av = c.is_kfs_reply
    ? `<div class="fc-avatar is-kfs">K</div>`
    : `<div class="fc-avatar">${initials(c.author_name)}</div>`;

  const badges = [];
  if (c.is_kfs_reply) badges.push('<span class="fc-badge kfs">KFS Team</span>');
  if (c.is_pinned && !c.is_kfs_reply) badges.push('<span class="fc-badge pinned">Pinned</span>');

  const bodyClass = c.is_spoiler ? 'fc-body is-blurred' : 'fc-body';
  const spoilerLabel = c.is_spoiler
    ? '<div class="fc-spoiler-label"><svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24"/><line x1="1" y1="1" x2="23" y2="23"/></svg> Spoiler</div>'
    : '';

  return `<div class="fc-item${c.is_pinned?' is-pinned':''}" data-id="${c.id}">
    <div class="fc-item-top">
      ${av}
      <div class="fc-meta">
        <div class="fc-meta-row">
          <span class="fc-author">${escHtml(c.author_name)}</span>
          ${badges.join('')}
          <span class="fc-time">${timeAgo(c.created_at)}</span>
        </div>
        <div class="${bodyClass}" id="fc-body-${c.id}">
          ${spoilerLabel}
          <div class="fc-body-text">${escHtml(c.body)}</div>
          ${c.is_spoiler ? `<button class="fc-spoiler-reveal" onclick="revealSpoiler('${c.id}')"><svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg> Reveal spoiler</button>` : ''}
        </div>
      </div>
    </div>
  </div>`;
}

function escHtml(s) {
  return (s||'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

function revealSpoiler(id) {
  const el = document.getElementById('fc-body-' + id);
  if (el) el.classList.remove('is-blurred');
}

function loadMoreComments() {
  _fcShowing += FC_PAGE;
  renderFilmComments();
}

async function submitFilmComment() {
  const nameEl = document.getElementById('fc-name');
  const bodyEl = document.getElementById('fc-body');
  const spoilerEl = document.getElementById('fc-spoiler');
  const msgEl = document.getElementById('fc-form-msg');
  const btn = document.getElementById('fc-submit-btn');

  const name = (nameEl.value || '').trim();
  const body = (bodyEl.value || '').trim();
  const is_spoiler = spoilerEl.checked;

  msgEl.className = 'fc-form-msg';
  if (!name) { msgEl.textContent = 'Please enter your name.'; msgEl.classList.add('error'); return; }
  if (!body) { msgEl.textContent = 'Comment cannot be empty.'; msgEl.classList.add('error'); return; }
  if (!_fcMovieId) return;

  btn.disabled = true;
  btn.innerHTML = '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg> Posting…';
  msgEl.textContent = '';

  try {
    const res = await fetch('/api/films/' + _fcMovieId + '/comments', {
      method: 'POST', credentials: 'include',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': _csrfToken || '' },
      body: JSON.stringify({ author_name: name, body, is_spoiler }),
    });
    const data = await res.json();
    if (!res.ok) {
      msgEl.textContent = data.error || 'Failed to post comment.';
      msgEl.classList.add('error');
    } else {
      bodyEl.value = '';
      spoilerEl.checked = false;
      // Insert at top of list (after any pinned items)
      const firstUnpinned = _fcAllComments.findIndex(c => !c.is_pinned);
      if (firstUnpinned === -1) _fcAllComments.push(data);
      else _fcAllComments.splice(firstUnpinned, 0, data);
      _fcShowing = Math.max(_fcShowing, _fcAllComments.length);
      renderFilmComments();
      msgEl.textContent = 'Comment posted!';
      setTimeout(() => { msgEl.textContent = ''; }, 3000);
    }
  } catch(e) {
    msgEl.textContent = 'Network error. Please try again.';
    msgEl.classList.add('error');
  } finally {
    btn.disabled = false;
    btn.innerHTML = '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="22" y1="2" x2="11" y2="13"/><polygon points="22 2 15 22 11 13 2 9 22 2"/></svg> Post';
  }
}

// ══════════════════════════════════════════════════════════
// FILM COMMENTS — ADMIN MODERATION
// ══════════════════════════════════════════════════════════
let _adminAllComments = [];
let _adminCommentFilter = 'all';
let _kfsReplyTargetMovieId = null;

async function loadAdminComments() {
  const listEl = document.getElementById('admin-comments-list');
  listEl.innerHTML = '<div class="bc-loading">Loading…</div>';
  try {
    const data = await apiFetch('/api/admin/comments');
    _adminAllComments = Array.isArray(data) ? data : [];
    renderAdminComments();
  } catch(e) {
    listEl.innerHTML = '<div class="bc-loading">Failed to load comments.</div>';
  }
}

function filterAdminComments(filter, btn) {
  _adminCommentFilter = filter;
  document.querySelectorAll('.admin-comment-filter-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  renderAdminComments();
}

function renderAdminComments() {
  const listEl = document.getElementById('admin-comments-list');
  let comments = _adminAllComments;
  if (_adminCommentFilter === 'pinned') comments = comments.filter(c => c.is_pinned);
  else if (_adminCommentFilter === 'spoiler') comments = comments.filter(c => c.is_spoiler);
  else if (_adminCommentFilter === 'kfs') comments = comments.filter(c => c.is_kfs_reply);

  if (!comments.length) {
    listEl.innerHTML = '<div class="bc-loading">No comments match this filter.</div>';
    return;
  }
  listEl.innerHTML = comments.map(c => `
    <div class="admin-comment-row" data-id="${c.id}">
      <div class="admin-comment-meta">
        <span class="admin-comment-film">${escHtml(c.movies?.title || 'Unknown Film')}</span>
        <span class="admin-comment-author">${escHtml(c.author_name)}</span>
        ${c.is_kfs_reply ? '<span class="fc-badge kfs" style="font-size:9px">KFS Team</span>' : ''}
        ${c.is_pinned ? '<span class="fc-badge pinned" style="font-size:9px">Pinned</span>' : ''}
        ${c.is_spoiler ? '<span class="fc-badge pinned" style="font-size:9px">Spoiler</span>' : ''}
        <span class="admin-comment-time">${timeAgo(c.created_at)}</span>
      </div>
      <div class="admin-comment-body">${escHtml(c.body)}</div>
      <div class="admin-comment-actions">
        <button class="admin-comment-action${c.is_pinned?' pinned':''}" onclick="adminTogglePin('${c.id}',${!c.is_pinned})">
          <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="12" y1="17" x2="12" y2="22"/><path d="M5 17h14v-1.76a2 2 0 0 0-1.11-1.79l-1.78-.9A2 2 0 0 1 15 10.76V6h1a2 2 0 0 0 0-4H8a2 2 0 0 0 0 4h1v4.76a2 2 0 0 1-1.11 1.79l-1.78.9A2 2 0 0 0 5 15.24Z"/></svg>
          ${c.is_pinned ? 'Unpin' : 'Pin'}
        </button>
        <button class="admin-comment-action" onclick="openKfsReplyModal('${c.movie_id}')">
          <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/></svg>
          Reply as KFS
        </button>
        <button class="admin-comment-action danger" onclick="adminDeleteComment('${c.id}')">
          <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/></svg>
          Delete
        </button>
      </div>
    </div>`).join('');
}

async function adminTogglePin(commentId, pin) {
  const res = await apiFetch('/api/admin/comments/' + commentId + '/pin', 'PATCH', { is_pinned: pin });
  if (res) {
    const idx = _adminAllComments.findIndex(c => c.id === commentId);
    if (idx !== -1) _adminAllComments[idx].is_pinned = pin;
    renderAdminComments();
  }
}

async function adminDeleteComment(commentId) {
  if (!confirm('Delete this comment? This cannot be undone.')) return;
  const res = await apiFetch('/api/admin/comments/' + commentId, 'DELETE');
  if (res) {
    _adminAllComments = _adminAllComments.filter(c => c.id !== commentId);
    renderAdminComments();
  }
}

// KFS Team reply modal
function openKfsReplyModal(movieId) {
  _kfsReplyTargetMovieId = movieId || null;
  const overlay = document.getElementById('fc-reply-modal-overlay');
  const select = document.getElementById('kfs-reply-movie-select');
  // Populate movie dropdown if no movieId pre-selected
  if (!movieId && select) {
    apiFetch('/api/movies').then(movies => {
      if (!movies) return;
      select.innerHTML = movies.map(m => `<option value="${m.id}">${escHtml(m.title)}</option>`).join('');
    });
    document.getElementById('kfs-reply-movie-wrap').style.display = 'block';
  } else {
    if (document.getElementById('kfs-reply-movie-wrap')) document.getElementById('kfs-reply-movie-wrap').style.display = 'none';
  }
  document.getElementById('kfs-reply-body').value = '';
  document.getElementById('kfs-reply-msg').textContent = '';
  overlay.classList.add('open');
}

function closeKfsReplyModal() {
  document.getElementById('fc-reply-modal-overlay').classList.remove('open');
  _kfsReplyTargetMovieId = null;
}

async function submitKfsReply() {
  const body = (document.getElementById('kfs-reply-body').value || '').trim();
  const msgEl = document.getElementById('kfs-reply-msg');
  const movieId = _kfsReplyTargetMovieId || document.getElementById('kfs-reply-movie-select')?.value;
  if (!body) { msgEl.textContent = 'Reply cannot be empty.'; return; }
  if (!movieId) { msgEl.textContent = 'Please select a film.'; return; }
  msgEl.textContent = '';
  const btn = document.getElementById('kfs-reply-send-btn');
  btn.disabled = true;
  try {
    const res = await apiFetch('/api/admin/films/' + movieId + '/comments/reply', 'POST', { body });
    if (res) {
      closeKfsReplyModal();
      loadAdminComments();
    } else {
      msgEl.textContent = 'Failed to post reply.';
    }
  } catch(e) {
    msgEl.textContent = 'Network error.';
  } finally {
    btn.disabled = false;
  }
}

// ══════════════════════════════════════════════════════════
// BROADCAST — ADMIN
// ══════════════════════════════════════════════════════════
let _bcAudienceType = 'all_registrants';
let _bcFormat = 'text';
let _bcRecipients = [];          // unique people: [{email,name,events[],_i,_hay}]
let _bcSelected = new Set();     // emails currently ticked
let _bcQuery = '';
let _bcLoadSeq = 0;
let _bcLoadedKey = null;
let _bcLoading = false;
let _bcSending = false;
let _bcPreviewTimer = null;
const BC_RENDER_CAP = 300;

const BC_SEND_ICON = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="22" y1="2" x2="11" y2="13"/><polygon points="22 2 15 22 11 13 2 9 22 2"/></svg>';

function _bcEventId() {
  return _bcAudienceType === 'event' ? (document.getElementById('bc-event-select')?.value || null) : null;
}

function selectBcAudience(type) {
  _bcAudienceType = type;
  document.getElementById('bc-aud-all').classList.toggle('selected', type === 'all_registrants');
  document.getElementById('bc-aud-event').classList.toggle('selected', type === 'event');
  document.getElementById('bc-event-picker').style.display = type === 'event' ? 'block' : 'none';
  if (type === 'event') loadBcEvents();
  previewBroadcastRecipients();
}

function bcEventChanged() { previewBroadcastRecipients(); }

async function loadBcEvents() {
  const sel = document.getElementById('bc-event-select');
  if (!sel) return;
  if (!adminToken) { document.addEventListener('adminTokenReady', loadBcEvents, { once: true }); return; }
  const keep = sel.value;
  try {
    const events = await apiFetch('/api/admin/broadcast/events-with-registrants');
    if (!Array.isArray(events)) throw new Error('bad response');
    if (!events.length) {
      sel.innerHTML = '<option value="">No events with registrants yet</option>';
      return;
    }
    sel.innerHTML = '<option value="">Select an event…</option>' + events.map(e =>
      `<option value="${escHtml(String(e.id))}">${escHtml(e.title)}${e.event_date ? ' — ' + escHtml(String(e.event_date)) : ''}</option>`
    ).join('');
    if (keep && events.some(e => String(e.id) === keep)) sel.value = keep;
  } catch (e) {
    sel.innerHTML = '<option value="">Couldn’t load events — reopen Broadcast to retry</option>';
  }
}

// ── Recipients ───────────────────────────────────────────
async function previewBroadcastRecipients() {
  if (!adminToken) { document.addEventListener('adminTokenReady', previewBroadcastRecipients, { once: true }); return; }
  const seq = ++_bcLoadSeq;
  const eventId = _bcEventId();
  const key = _bcAudienceType + ':' + (eventId || '');

  if (_bcAudienceType === 'event' && !eventId) {
    _bcRecipients = []; _bcSelected = new Set(); _bcLoadedKey = key; _bcLoading = false;
    bcRenderRecipients(); bcUpdateSummary();
    return;
  }
  _bcLoading = true; bcUpdateSummary();
  try {
    const res = await apiFetch('/api/admin/broadcast/recipients', 'POST', { audience_type: _bcAudienceType, event_id: eventId });
    if (seq !== _bcLoadSeq) return; // a newer request superseded this one
    if (!res || !Array.isArray(res.recipients)) throw new Error('bad response');
    const prev = _bcSelected, sameList = key === _bcLoadedKey;
    const prevEmails = new Set(_bcRecipients.map(r => r.email));
    _bcRecipients = res.recipients.map((r, i) => ({
      email: r.email, name: r.name || '', events: r.events || [], _i: i,
      _hay: ((r.name || '') + ' ' + r.email + ' ' + (r.events || []).join(' ')).toLowerCase()
    }));
    // same audience refreshed → keep the person's ticks (new people start ticked); new audience → everyone ticked
    _bcSelected = new Set(_bcRecipients.filter(r => !sameList || prev.has(r.email) || !prevEmails.has(r.email)).map(r => r.email));
    _bcLoadedKey = key;
  } catch (e) {
    if (seq !== _bcLoadSeq) return;
    _bcRecipients = []; _bcSelected = new Set();
    const list = document.getElementById('bc-recip-list');
    if (list) list.innerHTML = '<div class="bc-recip-empty">Couldn’t load recipients. Press “Check count” to retry.</div>';
    _bcLoading = false; bcUpdateSummary();
    return;
  }
  _bcLoading = false;
  bcRenderRecipients(); bcUpdateSummary();
}

function bcMatches() {
  const q = _bcQuery.trim().toLowerCase();
  return q ? _bcRecipients.filter(r => r._hay.includes(q)) : _bcRecipients;
}

function bcRenderRecipients() {
  const list = document.getElementById('bc-recip-list');
  const foot = document.getElementById('bc-recip-foot');
  if (!list) return;
  const matches = bcMatches();
  if (!_bcRecipients.length) {
    list.innerHTML = `<div class="bc-recip-empty">${_bcAudienceType === 'event' && !_bcEventId() ? 'Choose an event to see its registrants.' : 'No registrants found.'}</div>`;
  } else if (!matches.length) {
    list.innerHTML = '<div class="bc-recip-empty">No one matches that search.</div>';
  } else {
    list.innerHTML = matches.slice(0, BC_RENDER_CAP).map(r => {
      const ev = r.events.length ? `<span class="bc-recip-ev">${escHtml(r.events[0])}${r.events.length > 1 ? ' +' + (r.events.length - 1) : ''}</span>` : '';
      return `<label class="bc-recip-row"><input type="checkbox" data-onchange="bcToggleRecipient(${r._i})" ${_bcSelected.has(r.email) ? 'checked' : ''}>` +
        `<span class="bc-recip-id"><span class="bc-recip-name">${escHtml(r.name || r.email)}</span>${r.name ? `<span class="bc-recip-mail">${escHtml(r.email)}</span>` : ''}</span>${ev}</label>`;
    }).join('');
  }
  if (foot) {
    foot.textContent = matches.length > BC_RENDER_CAP
      ? `Showing ${BC_RENDER_CAP} of ${matches.length} — search to narrow the list.`
      : 'Each email address appears once, even if it registered for several events.';
  }
  const all = document.getElementById('bc-sel-all');
  if (all) all.textContent = _bcQuery.trim() ? 'Select matches' : 'Select all';
}

function bcUpdateSummary() {
  const total = _bcRecipients.length, sel = _bcSelected.size;
  const sumEl = document.getElementById('bc-recip-summary');
  const countEl = document.getElementById('bc-recipient-count');
  if (_bcLoading) {
    if (sumEl) sumEl.textContent = 'Loading…';
    if (countEl) countEl.textContent = '…';
    return;
  }
  if (sumEl) sumEl.innerHTML = total ? `<b>${sel}</b> of ${total} selected` : (_bcAudienceType === 'event' && !_bcEventId() ? 'Pick an event' : 'No recipients');
  if (countEl) countEl.textContent = String(sel);
}

function bcToggleRecipient(i) {
  const r = _bcRecipients[i];
  if (!r) return;
  if (_bcSelected.has(r.email)) _bcSelected.delete(r.email); else _bcSelected.add(r.email);
  bcUpdateSummary();
}

function bcSelectVisible(on) {
  for (const r of bcMatches()) { if (on) _bcSelected.add(r.email); else _bcSelected.delete(r.email); }
  document.querySelectorAll('#bc-recip-list input[type=checkbox]').forEach(cb => { cb.checked = !!on; });
  bcUpdateSummary();
}

function bcFilterRecipients(v) {
  _bcQuery = v || '';
  bcRenderRecipients();
}

function bcToggleRecipPanel() {
  const panel = document.getElementById('bc-recip-panel');
  const btn = document.getElementById('bc-recip-toggle');
  const open = panel.classList.toggle('open');
  btn.setAttribute('aria-expanded', open ? 'true' : 'false');
  btn.textContent = open ? 'Done' : 'Choose people';
}

// ── Message format + preview ─────────────────────────────
function bcSetFormat(fmt) {
  _bcFormat = fmt === 'html' ? 'html' : 'text';
  const isHtml = _bcFormat === 'html';
  document.getElementById('bc-seg').dataset.format = _bcFormat;
  [['bc-seg-text', !isHtml], ['bc-seg-html', isHtml]].forEach(([id, on]) => {
    const b = document.getElementById(id);
    b.classList.toggle('active', on);
    b.setAttribute('aria-selected', on ? 'true' : 'false');
  });
  const ta = document.getElementById('bc-body');
  ta.classList.toggle('is-code', isHtml);
  ta.placeholder = isHtml
    ? '<h1>Hello!</h1>\n<p>Paste or write your HTML email here. Use inline styles for best results in email apps.</p>'
    : 'Write your message here. Plain text — line breaks are kept.';
  document.getElementById('bc-html-opts').style.display = isHtml ? 'flex' : 'none';
  bcBodyInput();
}

function bcBodyInput() {
  if (!document.getElementById('bc-preview-pane')?.classList.contains('open')) return;
  clearTimeout(_bcPreviewTimer);
  _bcPreviewTimer = setTimeout(bcRenderPreview, 250);
}

function bcTogglePreview() {
  const pane = document.getElementById('bc-preview-pane');
  const btn = document.getElementById('bc-preview-toggle');
  const open = pane.classList.toggle('open');
  btn.setAttribute('aria-expanded', open ? 'true' : 'false');
  btn.textContent = open ? 'Hide preview' : 'Preview email';
  if (open) bcRenderPreview();
}

function bcHtmlToText(html) {
  const t = String(html || '')
    .replace(/<(style|script)[\s\S]*?<\/\1>/gi, '')
    .replace(/<br\s*\/?>/gi, '\n')
    .replace(/<\/(p|div|tr|li|h[1-6])>/gi, '\n');
  const d = new DOMParser().parseFromString(t, 'text/html');
  return (d.body.textContent || '').replace(/[ \t]+\n/g, '\n').replace(/\n{3,}/g, '\n\n').trim();
}

function bcTemplate(innerHtml) {
  return `<!DOCTYPE html>
<html><body style="margin:0;padding:0;background:#0a0a0a;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif">
<table width="100%" cellpadding="0" cellspacing="0" style="background:#0a0a0a;padding:40px 20px">
<tr><td align="center">
<table width="560" cellpadding="0" cellspacing="0" style="background:#111;border-radius:16px;border:1px solid #1e1e1e;overflow:hidden;max-width:560px">
  <tr><td style="background:#0a0a0a;padding:28px 36px;border-bottom:1px solid #1e1e1e">
    <span style="font-size:18px;font-weight:700;color:#f5f5f5;letter-spacing:-.02em">KFS — KIIT Film Society</span>
  </td></tr>
  <tr><td style="padding:32px 36px">
    ${innerHtml}
  </td></tr>
  <tr><td style="padding:20px 36px 28px;border-top:1px solid #1e1e1e">
    <p style="font-size:12px;color:#444;margin:0">This message was sent by KFS — KIIT Film Society. <a href="https://kiitfilmsociety.in" style="color:#666;text-decoration:none">kiitfilmsociety.in</a></p>
  </td></tr>
</table>
</td></tr></table></body></html>`;
}

// Builds the final email { html, text, hasContent } from the composer
function bcBuildContent() {
  const raw = (document.getElementById('bc-body').value || '').trim();
  if (_bcFormat === 'html') {
    let html;
    if (document.getElementById('bc-wrap-template')?.checked) {
      html = bcTemplate(`<div style="font-size:15px;line-height:1.7;color:#aaa">${raw}</div>`);
    } else if (/<html[\s>]/i.test(raw)) {
      html = raw;
    } else {
      html = '<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head><body>' + raw + '</body></html>';
    }
    const text = bcHtmlToText(raw);
    return { html, text, hasContent: !!text || /<img\b/i.test(raw) };
  }
  const safe = raw.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/\r?\n/g, '<br>');
  return { html: bcTemplate(`<div style="font-size:15px;line-height:1.7;color:#aaa">${safe}</div>`), text: raw, hasContent: !!raw };
}

// Preview lives in a shadow root (email CSS can't leak into the admin UI) and is sanitised first
function bcRenderPreview() {
  const host = document.getElementById('bc-preview-host');
  if (!host) return;
  const root = host.shadowRoot || host.attachShadow({ mode: 'open' });
  const { html, hasContent } = bcBuildContent();
  const doc = new DOMParser().parseFromString(hasContent ? html : '<p style="color:#888;padding:24px;margin:0;font:13px sans-serif">Nothing to preview yet.</p>', 'text/html');
  let css = '';
  doc.querySelectorAll('style').forEach(st => { css += st.textContent + '\n'; st.remove(); });
  css = css.replace(/@import[^;]*;/gi, '').replace(/(^|[\s,}])body(?=[\s,{])/gi, '$1.kfs-prev');
  const bodyStyle = doc.body.getAttribute('style') || '';
  doc.querySelectorAll('script,iframe,object,embed,form').forEach(n => n.remove());
  const clean = (typeof DOMPurify !== 'undefined') ? DOMPurify.sanitize(doc.body.innerHTML) : escHtml(doc.body.textContent || '');
  const style = document.createElement('style');
  style.textContent = ':host{display:block}.kfs-prev{background:#fff;color:#111;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;word-break:break-word}.kfs-prev img{max-width:100%;height:auto}\n' + css;
  const wrap = document.createElement('div');
  wrap.className = 'kfs-prev';
  if (bodyStyle) wrap.setAttribute('style', bodyStyle);
  wrap.innerHTML = clean;
  root.replaceChildren(style, wrap);
}

async function sendBroadcast() {
  if (_bcSending) return;
  const subject = (document.getElementById('bc-subject').value || '').trim();
  const msgEl = document.getElementById('bc-send-msg');
  const btn = document.getElementById('bc-send-btn');

  msgEl.style.display = 'none';
  const eventId = _bcEventId();
  if (_bcAudienceType === 'event' && !eventId) { showBcMsg('Choose an event first.', 'error'); return; }
  if (!subject) { showBcMsg('Subject is required.', 'error'); return; }
  const content = bcBuildContent();
  if (!content.hasContent) { showBcMsg('Message body is required.', 'error'); return; }

  const selected = _bcRecipients.filter(r => _bcSelected.has(r.email)).map(r => r.email);
  if (!selected.length) { showBcMsg('Select at least one recipient.', 'error'); return; }
  if (!confirm(`Send to ${selected.length} recipient${selected.length !== 1 ? 's' : ''}? Each address receives it once.`)) return;

  _bcSending = true;
  btn.disabled = true;
  btn.innerHTML = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg> Sending…';

  try {
    const res = await apiFetch('/api/admin/broadcast/send', 'POST', {
      subject, body_html: content.html, body_text: content.text,
      audience_type: _bcAudienceType, event_id: eventId, selected_emails: selected
    });
    if (res && res.success) {
      showBcMsg(`Sent to ${res.sent} recipient${res.sent !== 1 ? 's' : ''}${res.failed ? ` (${res.failed} failed)` : ''}.`, 'success');
      document.getElementById('bc-subject').value = '';
      document.getElementById('bc-body').value = '';
      bcBodyInput();
      loadBroadcastHistory();
    } else {
      showBcMsg(res?.error || 'Send failed.', 'error');
    }
  } catch (e) {
    showBcMsg('Network error. Please try again.', 'error');
  } finally {
    _bcSending = false;
    btn.disabled = false;
    btn.innerHTML = BC_SEND_ICON + ' Send Broadcast';
  }
}

function showBcMsg(text, type) {
  const el = document.getElementById('bc-send-msg');
  el.textContent = text;
  el.className = 'bc-send-msg ' + type;
  el.style.display = 'block';
}

async function loadBroadcastHistory() {
  if (!adminToken) return; // token not yet hydrated — skip
  const tbody = document.getElementById('bc-history-tbody');
  try {
    const data = await apiFetch('/api/admin/broadcasts');
    if (!data || !data.length) {
      tbody.innerHTML = '<tr><td colspan="5" style="text-align:center;color:var(--grey);padding:32px">No broadcasts sent yet.</td></tr>';
      return;
    }
    // Fetch stats for each broadcast (parallel, capped at 20)
    const slice = data.slice(0, 20);
    const stats = await Promise.all(slice.map(b =>
      apiFetch('/api/admin/broadcasts/' + b.id + '/stats').catch(() => null)
    ));
    tbody.innerHTML = slice.map((b, i) => {
      const st = stats[i] || {};
      const opens = st.opens ?? '—';
      const rate = st.open_rate != null ? st.open_rate + '%' : '—';
      const fillW = st.open_rate ? Math.min(st.open_rate, 100) : 0;
      const audLabel = b.audience_type === 'all_registrants'
        ? 'All Registrants'
        : (b.events?.title ? escHtml(b.events.title) : 'Event');
      return `<tr>
        <td style="font-weight:500;max-width:220px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${escHtml(b.subject)}</td>
        <td style="color:var(--grey);font-size:12px">${audLabel}</td>
        <td style="color:var(--grey);font-size:12px;white-space:nowrap">${b.sent_at ? new Date(b.sent_at).toLocaleDateString('en-IN',{day:'numeric',month:'short',year:'numeric'}) : '—'}</td>
        <td style="color:var(--grey);font-variant-numeric:tabular-nums">${b.recipient_count ?? '—'}</td>
        <td>
          <span style="font-size:13px;font-weight:600;color:var(--white)">${rate}</span>
          <div class="bc-open-bar"><div class="bc-open-bar-fill" style="width:${fillW}%"></div></div>
          <span style="font-size:10px;color:var(--grey)">${opens !== '—' ? opens + ' opens' : ''}</span>
        </td>
      </tr>`;
    }).join('');
  } catch(e) {
    tbody.innerHTML = '<tr><td colspan="5" style="text-align:center;color:var(--grey);padding:32px">Failed to load history.</td></tr>';
  }
}

// ══════════════════════════════════════════════════════════════════════════════
// DONATIONS PAGE
// ══════════════════════════════════════════════════════════════════════════════

let _donSelectedAmount = 250; // default preset
let _donIsAnon = false;

// ── Mark body as admin-view so amount is visible in donor cards ──────────────
function _syncAdminAmountVisibility() {
  if (adminToken) {
    document.body.classList.add('kfs-admin-view');
  } else {
    document.body.classList.remove('kfs-admin-view');
  }
}

// ── Called by loadPageData when navigating to donations ─────────────────────
async function loadDonationsPage() {
  _syncAdminAmountVisibility();
  resetDonForm();
  await Promise.all([loadDonStats(), loadDonors()]);
}

// ── Amount preset buttons ────────────────────────────────────────────────────
function selectDonAmount(amount, btn) {
  _donSelectedAmount = amount;
  document.querySelectorAll('.don-amount-btn').forEach(b => b.classList.remove('active'));
  if (btn) btn.classList.add('active');
  // Clear custom input
  const custom = document.getElementById('don-custom-amount');
  if (custom) custom.value = '';
  updateDonSubmit();
}

// ── Custom amount input ──────────────────────────────────────────────────────
function onDonCustomAmount(input) {
  const val = parseInt(input.value, 10);
  // Deselect presets
  document.querySelectorAll('.don-amount-btn').forEach(b => b.classList.remove('active'));
  if (!isNaN(val) && val >= 10 && val <= 500) {
    _donSelectedAmount = val;
  } else {
    _donSelectedAmount = null;
  }
  updateDonSubmit();
}

// ── T&C modal toggle ─────────────────────────────────────────────────────────
function toggleDonTC(e) {
  if (e) { e.preventDefault(); e.stopPropagation(); }
  const overlay = document.getElementById('don-tc-overlay');
  if (!overlay) return;
  const opening = !overlay.classList.contains('open');
  overlay.classList.toggle('open', opening);
  document.body.style.overflow = opening ? 'hidden' : '';
}
function handleDonTCOverlayClick(e) {
  // close on backdrop click (not on modal itself)
  if (e.target === e.currentTarget || e.target.classList.contains('don-tc-backdrop')) toggleDonTC(e);
}
// Escape key closes modal
document.addEventListener('keydown', function(e) {
  if (e.key === 'Escape') {
    const overlay = document.getElementById('don-tc-overlay');
    if (overlay && overlay.classList.contains('open')) toggleDonTC(null);
  }
});

// ── Anonymous toggle ─────────────────────────────────────────────────────────
function toggleDonAnon() {
  _donIsAnon = !_donIsAnon;
  const toggle = document.getElementById('don-anon-toggle');
  if (toggle) toggle.classList.toggle('active', _donIsAnon);
}

// ── Enable/disable submit button based on T&C + amount validity ──────────────
function updateDonSubmit() {
  const tandcChecked = document.getElementById('don-tandc')?.checked;
  const amountOk = _donSelectedAmount && _donSelectedAmount >= 10 && _donSelectedAmount <= 500;
  const btn = document.getElementById('don-submit-btn');
  if (btn) btn.disabled = !(tandcChecked && amountOk);
}

// ── Show/hide error ──────────────────────────────────────────────────────────
function _donShowError(msg) {
  const el = document.getElementById('don-error');
  if (!el) return;
  el.textContent = msg;
  el.classList.toggle('show', !!msg);
}

// ── Reset form to initial state ──────────────────────────────────────────────
function resetDonForm() {
  _donIsAnon = false;
  _donSelectedAmount = 250;
  const toggle = document.getElementById('don-anon-toggle');
  if (toggle) toggle.classList.remove('active');

  // Reset preset buttons — highlight ₹250
  document.querySelectorAll('.don-amount-btn').forEach(b => {
    b.classList.toggle('active', b.textContent.includes('250'));
  });

  const ids = ['don-name', 'don-email', 'don-rollno', 'don-bio', 'don-custom-amount'];
  ids.forEach(id => { const el = document.getElementById(id); if (el) el.value = ''; });
  const tandc = document.getElementById('don-tandc');
  if (tandc) tandc.checked = false;
  const tcCard = document.getElementById('don-tc-overlay');
  if (tcCard) { tcCard.classList.remove('open'); document.body.style.overflow = ''; }

  _donShowError('');
  const formBody = document.getElementById('don-form-body');
  const success  = document.getElementById('don-success');
  if (formBody) formBody.style.display = '';
  if (success)  success.classList.remove('show');

  updateDonSubmit();
}

// ── Main donation flow ───────────────────────────────────────────────────────
async function submitDonation() {
  _donShowError('');

  // Guard: T&C
  if (!document.getElementById('don-tandc')?.checked) {
    _donShowError('Please agree to the Terms & Conditions before donating.');
    return;
  }

  // Guard: amount — must be whole integer between 10 and 500 (guide Section 3.2)
  if (!_donSelectedAmount || !Number.isInteger(_donSelectedAmount) || _donSelectedAmount < 10 || _donSelectedAmount > 500) {
    _donShowError('Please choose a valid whole-number amount between ₹10 and ₹500.');
    return;
  }

  // Razorpay SDK loaded statically in <head> — no lazy load needed

  // Guard: email required
  const email = (document.getElementById('don-email')?.value || '').trim();
  if (!email || !email.includes('@')) {
    _donShowError('A valid email is required for your receipt.');
    return;
  }

  const name    = (document.getElementById('don-name')?.value    || '').trim();
  const rollNo  = (document.getElementById('don-rollno')?.value  || '').trim();
  const bio     = (document.getElementById('don-bio')?.value     || '').trim();

  const btn = document.getElementById('don-submit-btn');
  if (btn) { btn.disabled = true; btn.textContent = 'Opening payment…'; }

  try {
    // Step 1 — Create order on our backend (amount enforced server-side)
    const orderRes = await fetch('/api/donation/create-order', {
      method: 'POST', credentials: 'include',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': _csrfToken || '' },
      body: JSON.stringify({
        amount: _donSelectedAmount,
        email,
        tandc_acknowledged: true,
        is_anonymous: _donIsAnon,
        ...(_donIsAnon ? {} : { name, roll_no: rollNo, bio }),
      }),
    });

    const orderData = await orderRes.json();
    if (!orderRes.ok) {
      _donShowError(orderData.error || 'Could not initiate payment. Please try again.');
      return;
    }

    const { order_id, key_id, amount_paise } = orderData;

    // Show TEST MODE banner if using test keys
    const existingBanner = document.getElementById('don-test-mode-banner');
    if (existingBanner) existingBanner.remove();
    if (key_id && key_id.startsWith('rzp_test_')) {
      const banner = document.createElement('div');
      banner.id = 'don-test-mode-banner';
      banner.style.cssText = 'background:rgba(255,193,7,.15);border:1px solid rgba(255,193,7,.4);color:#ffc107;border-radius:8px;padding:10px 14px;font-size:12px;font-weight:600;margin-bottom:12px;text-align:center;letter-spacing:.04em';
      banner.innerHTML = '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" style="vertical-align:middle;margin-right:6px"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg> TEST MODE — No real money will be charged. Use Razorpay test card: 4111 1111 1111 1111';
      const submitBtn = document.getElementById('don-submit-btn');
      if (submitBtn && submitBtn.parentNode) submitBtn.parentNode.insertBefore(banner, submitBtn);
    }

    // Step 2 — Open Razorpay Checkout
    const rzp = new (kfsCheckoutCtor(orderData))({
      key:         key_id,
      amount:      amount_paise,
      currency:    'INR',
      name:        'KFS — KIIT Film Society',
      description: 'Donation to KFS',
      order_id:    order_id,
      prefill: {
        name:  _donIsAnon ? '' : name,
        email: email,
      },
      theme: { color: '#f5f5f5' },
      modal: {
        ondismiss: () => {
          if (btn) { btn.disabled = false; btn.textContent = 'Donate with ' + (window.KfsPay ? window.KfsPay.gatewayName() : 'Razorpay'); }
        },
      },
      handler: async (response) => {
        // Step 3 — Verify payment signature on backend
        if (btn) btn.textContent = 'Verifying…';
        try {
          const verifyRes = await fetch('/api/donation/verify', {
            method: 'POST', credentials: 'include',
            headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': _csrfToken || '' },
            body: JSON.stringify({
              razorpay_order_id:   response.razorpay_order_id,
              razorpay_payment_id: response.razorpay_payment_id,
              razorpay_signature:  response.razorpay_signature,
              donor: {
                email,
                tandc_acknowledged: true,
                is_anonymous: _donIsAnon,
                ...(_donIsAnon ? {} : { name, roll_no: rollNo, bio }),
              },
            }),
          });
          const verifyData = await verifyRes.json();
          if (!verifyRes.ok) {
            _donShowError(verifyData.error || 'Payment verification failed. Contact support if amount was deducted.');
            if (btn) { btn.disabled = false; btn.textContent = 'Donate with ' + (window.KfsPay ? window.KfsPay.gatewayName() : 'Razorpay'); }
            return;
          }
          // Success
          const formBody = document.getElementById('don-form-body');
          const success  = document.getElementById('don-success');
          if (formBody) formBody.style.display = 'none';
          if (success)  success.classList.add('show');

          // ── Populate receipt card ───────────────────────────────────────
          const recCard   = document.getElementById('don-receipt-card');
          const recDlBtn  = document.getElementById('don-rec-dl-btn');
          if (recCard) {
            const recAmtRs = Math.round((verifyData.amount_paise || amount_paise || 0) / 100);
            const recDate  = verifyData.date
              ? new Date(verifyData.date).toLocaleDateString('en-IN', { day:'2-digit', month:'short', year:'numeric', timeZone:'Asia/Kolkata' }) + ' IST'
              : new Date().toLocaleDateString('en-IN', { day:'2-digit', month:'short', year:'numeric', timeZone:'Asia/Kolkata' }) + ' IST';
            const setRec = (id, val) => { const el = document.getElementById(id); if (el) el.textContent = val || '—'; };
            setRec('don-rec-name',       _donIsAnon ? 'Anonymous' : (name || '—'));
            setRec('don-rec-email',      email);
            setRec('don-rec-amount',     `₹${recAmtRs.toLocaleString('en-IN')}`);
            setRec('don-rec-payment-id', response.razorpay_payment_id || verifyData.payment_id || '—');
            setRec('don-rec-order-id',   response.razorpay_order_id   || order_id || '—');
            setRec('don-rec-date',       recDate);
            recCard.style.display = 'block';
            // Store receipt data on the button for donorDownloadReceipt()
            if (recDlBtn) {
              recDlBtn._receiptData = {
                name:        _donIsAnon ? null : name,
                email:       email,
                amount_paise: verifyData.amount_paise || amount_paise,
                payment_id:  response.razorpay_payment_id || verifyData.payment_id,
                order_id:    response.razorpay_order_id   || order_id,
                date:        verifyData.date || new Date().toISOString(),
                is_anonymous: _donIsAnon,
              };
              recDlBtn.style.display = 'flex';
            }
          }
          // Refresh donors list
          loadDonors();
          loadDonStats();
        } catch(e) {
          _donShowError('Network error during verification. Contact us if your amount was deducted.');
          if (btn) { btn.disabled = false; btn.textContent = 'Donate with ' + (window.KfsPay ? window.KfsPay.gatewayName() : 'Razorpay'); }
        }
      },
    });

    rzp.open();

  } catch(e) {
    _donShowError('Something went wrong. Please try again.');
    if (btn) { btn.disabled = false; btn.textContent = 'Donate with ' + (window.KfsPay ? window.KfsPay.gatewayName() : 'Razorpay'); }
  }
}

// ── Load impact stats ─────────────────────────────────────────────────────────
async function loadDonStats() {
  try {
    const data = await fetch('/api/donation/stats').then(r => r.ok ? r.json() : null);
    if (!data) return;

    const donorsEl = document.getElementById('don-stat-donors');
    const filmsEl  = document.getElementById('don-stat-films');
    if (donorsEl) donorsEl.textContent = data.active_donors ?? '—';
    if (filmsEl)  filmsEl.textContent  = data.films_supported ?? '—';
  } catch(e) {}
}

// ── Load & render donors list ─────────────────────────────────────────────────
async function loadDonors() {
  const container = document.getElementById('don-donors-container');
  if (!container) return;
  container.innerHTML = '<div class="don-donors-empty">Loading…</div>';

  try {
    // Use admin endpoint (includes amount) if logged in, else public endpoint
    const endpoint = adminToken ? '/api/admin/donation/donors' : '/api/donation/donors';
    const donors = await fetch(endpoint, {
      headers: adminToken ? { Authorization: 'Bearer ' + adminToken } : {},
    }).then(r => r.ok ? r.json() : []);

    if (!donors || !donors.length) {
      container.innerHTML = '<div class="don-donors-empty">No donors yet this semester. Be the first!</div>';
      return;
    }

    container.innerHTML = '<div class="don-donors-grid">' +
      donors.map(d => renderDonorCard(d)).join('') +
    '</div>';

  } catch(e) {
    container.innerHTML = '<div class="don-donors-empty">Could not load donors.</div>';
  }
}

function renderDonorCard(d) {
  const name    = d.is_anonymous ? 'Anonymous Donor' : escHtml(d.display_name || d.name || 'Donor');
  const rollNo  = d.is_anonymous ? null : (d.roll_no || null);
  const photo   = d.is_anonymous ? null : (d.photo_path  || null);
  const bio     = d.is_anonymous ? null : (d.bio         || null);
  const semester = escHtml(d.semester_label || '');

  const nameHtml = `<div class="don-donor-name">${name}</div>`;

  const rollHtml = rollNo
    ? `<div style="font-size:10px;color:var(--grey);letter-spacing:.06em;text-transform:uppercase;margin-top:2px">${escHtml(rollNo)}</div>`
    : '';

  const photoHtml = photo
    ? `<img src="${escHtml(photo)}" alt="${name}" style="width:32px;height:32px;border-radius:50%;object-fit:cover;margin-bottom:8px;display:block">`
    : '';

  const bioHtml = bio ? `<div style="font-size:11px;color:var(--grey);margin-top:4px;line-height:1.5;overflow:hidden;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical">${escHtml(bio)}</div>` : '';

  // Amount — only rendered if server sent it (admin endpoint) and kfs-admin-view is active
  const amtHtml = d.amount_paise != null
    ? `<div class="don-donor-amt">₹${Math.round(d.amount_paise / 100).toLocaleString('en-IN')}</div>`
    : '';

  // Download Receipt button — only for admins (amount_paise present = admin endpoint response)
  const receiptBtnHtml = (d.amount_paise != null && d.payment_id)
    ? `<button class="don-donor-receipt-btn" title="Download receipt"
         onclick="event.stopPropagation();adminDownloadReceipt(${JSON.stringify({
           id:           d.id,
           name:         d.name,
           email:        d.email,
           amount_paise: d.amount_paise,
           payment_id:   d.payment_id,
           order_id:     d.order_id || '',
           date:         d.date,
           is_anonymous: d.is_anonymous,
         }).replace(/"/g,'&quot;')})">
         <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 01-2 2H5a2 2 0 01-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>
         Receipt
       </button>`
    : '';

  const donorIdSafe = escHtml(String(d.id || ''));

  return `<div class="don-donor-card" data-donor-id="${donorIdSafe}" style="position:relative">
    ${photoHtml}
    ${nameHtml}
    ${rollHtml}
    <div class="don-donor-meta">${semester}</div>
    ${bioHtml}
    ${amtHtml}
    ${receiptBtnHtml}
  </div>`;
}

// ══════════════════════════════════════════════════════════════════════════════
// EVENT DELEGATION — replaces all inline onclick=/onchange=/oninput=/onkeydown=
// One listener per event type on document handles every data-action element.
// ══════════════════════════════════════════════════════════════════════════════

// ── Helper stubs for elements that used complex inline expressions ────────────
function scrollTo_don_form_wrap()      { document.getElementById('don-form-wrap')?.scrollIntoView({behavior:'smooth',block:'center'}); }
function scrollTo_don_donors_section() { document.getElementById('don-donors-section')?.scrollIntoView({behavior:'smooth',block:'start'}); }
function triggerClick_member_xlsx_input()  { document.getElementById('member-xlsx-input')?.click(); }
function triggerClick_portal_activate_input() { document.getElementById('portal-activate-input')?.click(); }
function triggerClick_set_team_photo_file(){ document.getElementById('set-team-photo-file')?.click(); }
function triggerClick_aboutus_gallery_file(){ document.getElementById('aboutus-gallery-file')?.click(); }
function triggerClick_home_about_gallery_file(){ document.getElementById('home-about-gallery-file')?.click(); }
function triggerClick_set_egg_img_file()   { document.getElementById('set-egg-img-file')?.click(); }
function triggerClick_cegg_img_file()      { document.getElementById('cegg-img-file')?.click(); }
function focusEl_movie_genre_input()       { document.getElementById('movie-genre-input')?.focus(); }
function togglePasswordVisibility() {
  const i = document.getElementById('admin-password');
  if (!i) return;
  const open = i.type === 'password';
  i.type = open ? 'text' : 'password';
  const eo = document.getElementById('eye-open');
  const ec = document.getElementById('eye-closed');
  if (eo) eo.style.display = open ? 'none' : 'block';
  if (ec) ec.style.display = open ? 'block' : 'none';
}

// ── Payment gateway (Razorpay / KFS Pay) — master admin only ─────────────────
function _pgMsg(text, ok) {
  const m = document.getElementById('pg-msg');
  if (!m) return;
  m.style.color = ok === true ? '#34c759' : ok === false ? '#ff453a' : 'var(--grey)';
  m.textContent = text || '';
}
function _pgSync() {
  const sel = (document.querySelector('input[name="pg-gateway"]:checked') || {}).value;
  document.querySelectorAll('.pg-card').forEach(c => c.classList.toggle('is-on', c.dataset.gw === sel));
  const f = document.getElementById('pg-kfs-fields');
  if (f) f.classList.toggle('is-dim', sel !== 'kfspay');
}
async function loadPaymentGatewayAdmin() {
  const sec = document.getElementById('pg-section');
  if (!sec) return;
  if (!(window._currentAdmin && window._currentAdmin.role === 'master')) { sec.hidden = true; return; }
  const d = await apiFetch('/api/admin/payment-gateway');
  if (!d || d.error) { sec.hidden = true; return; }
  sec.hidden = false;
  loadKfsHolds();
  const on = !!(d.kfspay.activated && d.kfspay.key_set);
  const rz = document.getElementById('pg-gw-razorpay'), kf = document.getElementById('pg-gw-kfspay');
  rz.checked = d.gateway === 'razorpay'; kf.checked = d.gateway === 'kfspay';
  rz.disabled = !d.razorpay_ready;
  document.getElementById('pg-rzp-status').textContent = d.razorpay_ready ? (d.razorpay_test ? 'Keys found · test mode' : 'Keys found · live') : 'Keys missing on server';
  document.getElementById('pg-kfs-status').textContent = on ? 'Ready · key ' + d.kfspay.key_hint : 'Not activated yet';
  document.getElementById('pg-setup').hidden = on;
  document.getElementById('pg-active').hidden = !on;
  sec.querySelectorAll('input[name="pg-gateway"]').forEach(r => { r.onchange = _pgSync; });
  _pgSync();
  const mer = document.getElementById('pg-merchant');
  if (mer) {
    mer.hidden = !on;
    if (on) {
      const m = await apiFetch('/api/admin/payment-gateway/merchant');
      if (m && !m.error) { document.getElementById('pg-m-name').value = m.name; document.getElementById('pg-m-upi').value = m.upi; }
      else _pgMsg((m && m.error) || 'Could not load the receiving account.', false);
    }
  }
}
function _pgShowKey(k) {
  const box = document.getElementById('pg-keybox');
  document.getElementById('pg-newkey').textContent = k;
  box.hidden = false;
}
async function activatePaymentGateway() {
  const name = document.getElementById('pg-s-name').value.trim();
  const upi = document.getElementById('pg-s-upi').value.trim();
  if (!name || !upi) { _pgMsg('Enter a display name and a UPI ID.', false); return; }
  if (!confirm('Send all KFS Pay payments to ' + upi + '?')) return;
  const btn = document.querySelector('[data-action="activatePaymentGateway"]');
  if (btn) btn.disabled = true;
  _pgMsg('Activating…');
  const d = await apiFetch('/api/admin/payment-gateway/activate', 'POST', { name, upi });
  if (btn) btn.disabled = false;
  if (d && d.success) {
    _pgMsg('KFS Pay is activated. Now choose it above and press Save Gateway.', true);
    await loadPaymentGatewayAdmin();
    _pgShowKey(d.api_key);
  } else _pgMsg((d && d.error) || 'Could not activate.', false);
}
async function rotatePaymentKey() {
  if (!confirm('Generate a new KFS Pay key? The old key stops working immediately. The website updates itself.')) return;
  const btn = document.querySelector('[data-action="rotatePaymentKey"]');
  if (btn) btn.disabled = true;
  _pgMsg('Generating…');
  const d = await apiFetch('/api/admin/payment-gateway/rotate-key', 'POST', {});
  if (btn) btn.disabled = false;
  if (d && d.success) { _pgMsg('New key generated.', true); _pgShowKey(d.api_key); }
  else _pgMsg((d && d.error) || 'Could not generate a key.', false);
}
function copyPaymentKey() {
  const t = (document.getElementById('pg-newkey') || {}).textContent || '';
  if (navigator.clipboard && t) navigator.clipboard.writeText(t).then(() => _pgMsg('Key copied.', true), () => _pgMsg('Select the key and copy it manually.', false));
}
async function savePaymentMerchant() {
  const name = document.getElementById('pg-m-name').value.trim();
  const upi = document.getElementById('pg-m-upi').value.trim();
  if (!confirm('Send all new payments to ' + upi + '?')) return;
  const btn = document.querySelector('[data-action="savePaymentMerchant"]');
  if (btn) btn.disabled = true;
  _pgMsg('Saving…');
  const d = await apiFetch('/api/admin/payment-gateway/merchant', 'POST', { name, upi });
  if (btn) btn.disabled = false;
  if (d && d.success) _pgMsg('Receiving account updated.', true);
  else _pgMsg((d && d.error) || 'Could not save.', false);
}
async function savePaymentGateway() {
  const btn = document.querySelector('[data-action="savePaymentGateway"]');
  const gateway = (document.querySelector('input[name="pg-gateway"]:checked') || {}).value;
  if (!gateway) { _pgMsg('Pick a gateway first.', false); return; }
  if (btn) btn.disabled = true;
  _pgMsg('Saving…');
  const d = await apiFetch('/api/admin/payment-gateway', 'POST', { gateway });
  if (btn) btn.disabled = false;
  if (d && d.success) { _pgMsg('Saved. New payments now use ' + (gateway === 'kfspay' ? 'KFS Pay' : 'Razorpay') + '.', true); loadPaymentGatewayAdmin(); }
  else _pgMsg((d && d.error) || 'Could not save.', false);
}
async function testPaymentGateway() {
  const btn = document.querySelector('[data-action="testPaymentGateway"]');
  if (btn) btn.disabled = true;
  _pgMsg('Contacting KFS Pay…');
  const d = await apiFetch('/api/admin/payment-gateway/test', 'POST', {});
  if (btn) btn.disabled = false;
  if (d && d.ok) _pgMsg('Connection works · ' + d.ms + ' ms', true);
  else _pgMsg((d && d.error) || 'Could not reach KFS Pay.', false);
}

// ── Core dispatcher ───────────────────────────────────────────────────────────
function _dispatch(el, eventObj) {
  const action = el.dataset.action;
  if (!action) return;
  const fn = window[action];
  if (typeof fn !== 'function') {
    console.warn('[dispatch] Unknown action:', action);
    return;
  }
  let args = [];
  if (el.dataset.args) {
    try {
      args = JSON.parse(el.dataset.args).map(a =>
        a === '__this__' ? el : a === '__event__' ? eventObj : a
      );
    } catch(e) { console.warn('[dispatch] Bad data-args on', action, e); }
  }
  fn(...args);
}

// ── Click delegation ──────────────────────────────────────────────────────────
document.addEventListener('click', function(e) {
  // data-action (regular buttons/links)
  const actionEl = e.target.closest('[data-action]');
  if (actionEl) {
    // Backdrop: only fire if click landed directly on this element
    if (actionEl.dataset.backdrop === 'true' && e.target !== actionEl) return;
    e.preventDefault();
    _dispatch(actionEl, e);
    return;
  }

  // data-nav-page (nav links + any element navigating to a page)
  const navEl = e.target.closest('[data-nav-page]');
  if (navEl) {
    e.preventDefault();
    const page = navEl.dataset.navPage;
    if (typeof navigate === 'function') navigate(page);
    if (typeof closeMenu === 'function') closeMenu();
    return;
  }
}, { capture: false });

// ── Change delegation (onchange) ──────────────────────────────────────────────
document.addEventListener('change', function(e) {
  const el = e.target.closest('[data-onchange]');
  if (!el) return;
  const expr = el.dataset.onchange;
  // Map known expressions to function calls
  _evalDataHandler(el, expr, e);
});

// ── Input delegation (oninput) ────────────────────────────────────────────────
document.addEventListener('input', function(e) {
  const el = e.target.closest('[data-oninput]');
  if (!el) return;
  _evalDataHandler(el, el.dataset.oninput, e);
});

// ── Keydown delegation (onkeydown) ────────────────────────────────────────────
document.addEventListener('keydown', function(e) {
  const el = e.target.closest('[data-onkeydown]');
  if (!el) return;
  _evalDataHandler(el, el.dataset.onkeydown, e);
});

// ── Handler expression evaluator ─────────────────────────────────────────────
// Handles the small set of expression patterns found in the codebase.
// This is NOT eval() — it's a whitelist matcher.
const _HANDLER_RE = /^(?:if\(event\.key===(['"])([^'"]+)\1\))?([a-zA-Z_$][a-zA-Z0-9_$]*)(?:\(([^)]*)\))?(?:;([a-zA-Z_$][a-zA-Z0-9_$]*)(?:\(([^)]*)\))?)?$/;

function _evalDataHandler(el, expr, eventObj) {
  if (!expr) return;

  // Handle paired expressions like "autoMemberSort();toggleDomainField()"
  const parts = expr.split(';').map(s => s.trim()).filter(Boolean);
  for (const part of parts) {
    // "if(event.key==='X')fn()" pattern
    const keyMatch = part.match(/^if\s*\(event\.key===(['"])([^'"]+)\1\)\s*(?:\{event\.preventDefault\(\);\s*\})?([a-zA-Z_$][a-zA-Z0-9_$]*)\(([^)]*)\)$/);
    if (keyMatch) {
      if (eventObj.key === keyMatch[2]) {
        if (part.includes('event.preventDefault()')) eventObj.preventDefault();
        const fn = window[keyMatch[3]];
        if (typeof fn === 'function') fn();
      }
      continue;
    }

    // Simple "fn()" or "fn(this)" or "fn(this.value)"
    const simpleMatch = part.match(/^([a-zA-Z_$][a-zA-Z0-9_$]*)\(([^)]*)\)$/);
    if (simpleMatch) {
      const fn = window[simpleMatch[1]];
      if (typeof fn !== 'function') { console.warn('[handler] Unknown fn:', simpleMatch[1]); continue; }
      const argStr = simpleMatch[2].trim();
      if (!argStr)              { fn(); continue; }
      if (argStr === 'this')    { fn(el); continue; }
      if (argStr === 'this.value') { fn(el.value); continue; }
      if (argStr === 'this.checked') { fn(el.checked); continue; }
      if (argStr === 'this.files[0]?.name||\'No file\'') {
        // onchange="document.getElementById('cegg-img-name').textContent=this.files[0]?.name||'No file'"
        // handled below
        continue;
      }
      // Try JSON parse for literal args
      try {
        const safe = argStr.replace(/'/g, '"');
        const args = JSON.parse('[' + safe + ']');
        fn(...args);
      } catch { fn(); }
      continue;
    }

    // Special: update a textContent from file input
    const fileNameMatch = part.match(/^document\.getElementById\('([^']+)'\)\.textContent=this\.files\[0\]\?\.name\|\|'([^']+)'$/);
    if (fileNameMatch) {
      const target = document.getElementById(fileNameMatch[1]);
      if (target) target.textContent = el.files?.[0]?.name || fileNameMatch[2];
      continue;
    }
  }
}

// ══════════════════════════════════════════════════════════════════════════════
// KFS QR REGISTRATION SYSTEM — additions
// ══════════════════════════════════════════════════════════════════════════════

async function loadScannerSection() {
  const events = await apiFetch('/api/events');
  const scanEvSel = document.getElementById('scan-event-select');
  const dataEvSel = document.getElementById('scan-data-event-select');

  if (events && events.length) {
    const sorted = [...events].sort((a, b) => {
      if (a.is_upcoming !== b.is_upcoming) return a.is_upcoming ? -1 : 1;
      return new Date(b.event_date || 0) - new Date(a.event_date || 0);
    });
    const opts = sorted.map(e =>
      `<option value="${e.id}">${e.is_upcoming ? '▶' : '●'} ${e.title}${e.event_date ? ' — ' + new Date(e.event_date).toLocaleDateString('en-IN', { day: 'numeric', month: 'short' }) : ''}</option>`
    ).join('');
    if (scanEvSel) scanEvSel.innerHTML = '<option value="">— Select event —</option>' + opts;
    if (dataEvSel) dataEvSel.innerHTML = '<option value="">— Select event —</option>' + opts;
  }
}

// ══════════════════════════════════════════════════════════════════════════
// SOCIAL STRAND ATTENDANCE — admin panel
// Separate from the public event-ticket Scanner above: this marks members
// present at GBMs/internal meetings via their permanent Strand QR, and DMs
// them a confirmation automatically.
// ══════════════════════════════════════════════════════════════════════════
let _attendanceCurrentSessionId = null;
let _attendanceStream = null;
let _attendanceScanLoopHandle = null;
let _attendanceBarcodeDetector = null;
let _attendanceScanCooldownUntil = 0;
let _attendanceSessionsCache = {}; // id -> session, so onclick handlers never need to embed free-text names

async function loadAttendanceSection() {
  closeAttendanceSession();
  await refreshAttendanceSessionsList();
}

async function refreshAttendanceSessionsList() {
  const tbody = document.getElementById('attendance-sessions-tbody');
  if (!tbody) return;
  const sessions = await apiFetch('/api/admin/attendance/sessions');
  if (sessions === null) {
    tbody.innerHTML = `<tr><td colspan="5" style="text-align:center;padding:40px;color:#e74c3c">Failed to load — check the error bar above.</td></tr>`;
    return;
  }
  _attendanceSessionsCache = {};
  sessions.forEach(s => { _attendanceSessionsCache[s.id] = s; });
  if (!sessions.length) {
    tbody.innerHTML = `<tr><td colspan="5" style="text-align:center;padding:40px;color:var(--grey)">No meetings yet. Create one to start scanning attendance.</td></tr>`;
    return;
  }
  // NOTE: only the UUID (never the free-text name) goes inside onclick="...".
  // HTML attribute values get entity-decoded by the browser before the JS
  // inside onclick runs, so an escaped apostrophe (&#39;) turns back into a
  // literal ' and breaks out of a single-quoted JS string. Names are looked
  // up from _attendanceSessionsCache instead of being interpolated inline.
  tbody.innerHTML = sessions.map(s => `
    <tr>
      <td style="font-weight:500;cursor:pointer" onclick="openAttendanceSession('${s.id}')">${escapeHtml(s.name)}</td>
      <td style="color:var(--grey)">${new Date(s.created_at).toLocaleString('en-IN', { dateStyle:'medium', timeStyle:'short' })}</td>
      <td style="color:var(--grey)">${escapeHtml(s.created_by_name || '—')}</td>
      <td style="color:var(--grey);font-variant-numeric:tabular-nums">${s.present_count}</td>
      <td><div class="action-btns">
        <button class="btn-sm" onclick="openAttendanceSession('${s.id}')">Scan</button>
        <button class="btn-sm" style="background:rgba(88,166,255,.1);color:#58a6ff;border:1px solid rgba(88,166,255,.2)" onclick="downloadAttendanceExport('${s.id}')">↓ XLSX</button>
        <button class="btn-sm danger" onclick="deleteAttendanceSession('${s.id}')">Delete</button>
      </div></td>
    </tr>
  `).join('');
}

async function createAttendanceSession() {
  const name = prompt('Meeting / GBM name (e.g. "GBM — 26 July"):');
  if (!name || !name.trim()) return;
  const result = await apiFetch('/api/admin/attendance/sessions', 'POST', { name: name.trim() });
  if (!result || result.error) return;
  await refreshAttendanceSessionsList();
  openAttendanceSession(result.id);
}

async function deleteAttendanceSession(id) {
  const name = _attendanceSessionsCache[id]?.name || 'this meeting';
  if (!confirm(`Delete "${name}"? This removes its attendance records permanently.`)) return;
  const result = await apiFetch(`/api/admin/attendance/sessions/${id}`, 'DELETE');
  if (result && result.success) {
    if (_attendanceCurrentSessionId === id) closeAttendanceSession();
    refreshAttendanceSessionsList();
  }
}

async function openAttendanceSession(id) {
  _attendanceCurrentSessionId = id;
  document.getElementById('attendance-session-list-view').style.display = 'none';
  document.getElementById('attendance-session-detail-view').style.display = 'block';
  document.getElementById('attendance-scan-result').innerHTML = '';
  await refreshAttendanceRoster();
}

function closeAttendanceSession() {
  stopAttendanceCamera();
  _attendanceCurrentSessionId = null;
  const listView = document.getElementById('attendance-session-list-view');
  const detailView = document.getElementById('attendance-session-detail-view');
  if (listView) listView.style.display = 'block';
  if (detailView) detailView.style.display = 'none';
}

async function refreshAttendanceRoster() {
  if (!_attendanceCurrentSessionId) return;
  const data = await apiFetch(`/api/admin/attendance/sessions/${_attendanceCurrentSessionId}`);
  if (!data || data.error) return;
  document.getElementById('attendance-detail-title').textContent = data.name;
  document.getElementById('attendance-present-count').textContent = data.records.length;
  const list = document.getElementById('attendance-roster-list');
  if (!data.records.length) {
    list.innerHTML = `<div style="text-align:center;padding:40px;color:var(--grey);font-size:13px">No one scanned yet</div>`;
    return;
  }
  list.innerHTML = data.records.map(r => `
    <div style="display:flex;align-items:center;gap:10px;padding:8px 6px;border-bottom:1px solid var(--border-subtle)">
      ${r.photo
        ? `<img src="${r.photo}" style="width:32px;height:32px;border-radius:50%;object-fit:cover;flex-shrink:0">`
        : `<div style="width:32px;height:32px;border-radius:50%;background:var(--faint);display:flex;align-items:center;justify-content:center;font-size:13px;flex-shrink:0">${escapeHtml((r.name||'?')[0].toUpperCase())}</div>`}
      <div style="flex:1;min-width:0">
        <div style="font-size:13px;font-weight:500;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${escapeHtml(r.name)}</div>
        <div style="font-size:11px;color:var(--grey)">${escapeHtml(r.roll_no || r.batch || '')}</div>
      </div>
      <div style="font-size:11px;color:var(--grey);white-space:nowrap">${new Date(r.scanned_at).toLocaleTimeString('en-IN',{hour:'2-digit',minute:'2-digit'})}</div>
    </div>
  `).join('');
}

function showAttendanceScanResult(status, member, error) {
  const el = document.getElementById('attendance-scan-result');
  if (!el) return;
  if (error) {
    el.innerHTML = `<div style="background:rgba(229,62,62,.1);color:#e53e3e;border:1px solid rgba(229,62,62,.25);border-radius:8px;padding:10px 12px">${escapeHtml(error)}</div>`;
  } else if (status === 'already') {
    el.innerHTML = `<div style="background:rgba(245,158,11,.1);color:#f59e0b;border:1px solid rgba(245,158,11,.25);border-radius:8px;padding:10px 12px">${escapeHtml(member.name)} was already marked present.</div>`;
  } else {
    el.innerHTML = `<div style="background:rgba(34,197,94,.1);color:#22c55e;border:1px solid rgba(34,197,94,.25);border-radius:8px;padding:10px 12px">✓ ${escapeHtml(member.name)} marked present — confirmation DM sent.</div>`;
  }
}

async function submitAttendanceScan(rawToken) {
  if (!_attendanceCurrentSessionId || !rawToken) return;
  const result = await apiFetch(`/api/admin/attendance/sessions/${_attendanceCurrentSessionId}/scan`, 'POST', { qr_token: rawToken });
  if (!result || result.error) {
    showAttendanceScanResult(null, null, result?.error || 'Scan failed.');
    return;
  }
  showAttendanceScanResult(result.status, result.member, null);
  refreshAttendanceRoster();
  refreshAttendanceSessionsList();
}

function manualAttendanceScan(evt) {
  evt.preventDefault();
  const input = document.getElementById('attendance-manual-token');
  const val = (input.value || '').trim();
  if (!val) return false;
  submitAttendanceScan(val);
  input.value = '';
  return false;
}

async function toggleAttendanceCamera() {
  if (_attendanceStream) { stopAttendanceCamera(); return; }
  await startAttendanceCamera();
}

async function startAttendanceCamera() {
  const video = document.getElementById('attendance-camera-video');
  const placeholder = document.getElementById('attendance-camera-placeholder');
  const btn = document.getElementById('attendance-camera-toggle-btn');
  if (!navigator.mediaDevices?.getUserMedia) {
    if (!window.isSecureContext) {
      // getUserMedia is only exposed on https:// (or localhost) — on plain
      // http:// the API doesn't exist at all, which otherwise looks
      // identical to "browser doesn't support cameras."
      showAttendanceScanResult(null, null, 'Camera needs a secure (https://) connection. Open this admin panel over HTTPS, or use manual entry below.');
    } else {
      showAttendanceScanResult(null, null, 'Camera not supported in this browser — use manual entry below.');
    }
    return;
  }

  // Prefer the rear camera on phones, but don't hard-require it — a laptop
  // webcam has no "environment" camera and some browsers throw
  // OverconstrainedError rather than silently ignoring the preference.
  let stream;
  try {
    stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: { ideal: 'environment' } } });
  } catch (e1) {
    if (e1.name === 'OverconstrainedError' || e1.name === 'ConstraintNotSatisfiedError') {
      try {
        stream = await navigator.mediaDevices.getUserMedia({ video: true });
      } catch (e2) {
        return handleAttendanceCameraError(e2);
      }
    } else {
      return handleAttendanceCameraError(e1);
    }
  }

  try {
    _attendanceStream = stream;
    video.srcObject = _attendanceStream;
    video.style.display = 'block';
    if (placeholder) placeholder.style.display = 'none';
    if (btn) btn.textContent = 'Stop Camera';
    await video.play();

    if ('BarcodeDetector' in window) {
      _attendanceBarcodeDetector = new BarcodeDetector({ formats: ['qr_code'] });
      attendanceScanLoopNative(video);
    } else {
      await ensureJsQrLoaded();
      attendanceScanLoopJsQr(video);
    }
  } catch (e) {
    handleAttendanceCameraError(e);
  }
}

function handleAttendanceCameraError(e) {
  console.error('[attendance] camera error:', e.name, e.message, e);
  const messages = {
    NotAllowedError:    'Camera access is blocked for this site. Check the camera icon in your browser\'s address bar (or your OS camera privacy settings), allow it, then try again.',
    PermissionDeniedError: 'Camera access is blocked for this site. Check the camera icon in your browser\'s address bar (or your OS camera privacy settings), allow it, then try again.',
    NotFoundError:       'No camera was found on this device — use manual entry below.',
    DevicesNotFoundError: 'No camera was found on this device — use manual entry below.',
    NotReadableError:    'The camera is already in use by another app or browser tab — close it and try again.',
    TrackStartError:     'The camera is already in use by another app or browser tab — close it and try again.',
    OverconstrainedError: 'This camera doesn\'t support the requested mode — use manual entry below.',
    SecurityError:       'Camera blocked by browser security settings for this page — use manual entry below.',
    AbortError:          'Camera access was interrupted — try again.',
    // Not actually a camera error — the QR-scanning library failed to load
    // from the CDN (network/firewall/ad-blocker), but the failure used to
    // surface as a misleading "Could not access camera (unknown error)".
    JsQrLoadError:       e.message || 'Failed to load the QR scanner library — check your internet connection, firewall, or ad blocker, then try again. You can also use manual entry below.',
  };
  const msg = messages[e.name] || `Could not access camera (${e.name || e.message || 'unknown error'}) — use manual entry below.`;
  showAttendanceScanResult(null, null, msg);
  stopAttendanceCamera();
}

function stopAttendanceCamera() {
  if (_attendanceScanLoopHandle) { cancelAnimationFrame(_attendanceScanLoopHandle); _attendanceScanLoopHandle = null; }
  if (_attendanceStream) { _attendanceStream.getTracks().forEach(t => t.stop()); _attendanceStream = null; }
  const video = document.getElementById('attendance-camera-video');
  const placeholder = document.getElementById('attendance-camera-placeholder');
  const btn = document.getElementById('attendance-camera-toggle-btn');
  if (video) { video.pause(); video.srcObject = null; video.style.display = 'none'; }
  if (placeholder) placeholder.style.display = 'flex';
  if (btn) btn.textContent = 'Start Camera';
}

function attendanceOnDecoded(text) {
  const now = Date.now();
  if (now < _attendanceScanCooldownUntil) return;
  _attendanceScanCooldownUntil = now + 2500; // debounce repeat scans of the same QR
  submitAttendanceScan(text.trim());
}

function attendanceScanLoopNative(video) {
  const tick = async () => {
    if (!_attendanceStream) return;
    try {
      const codes = await _attendanceBarcodeDetector.detect(video);
      if (codes && codes.length) attendanceOnDecoded(codes[0].rawValue);
    } catch { /* transient decode errors are expected between frames */ }
    _attendanceScanLoopHandle = requestAnimationFrame(tick);
  };
  _attendanceScanLoopHandle = requestAnimationFrame(tick);
}

let _jsQrLoadPromise = null;
function ensureJsQrLoaded() {
  if (window.jsQR) return Promise.resolve();
  if (_jsQrLoadPromise) return _jsQrLoadPromise;

  // Load a script and resolve/reject with a real Error (not a bare Event).
  const loadScript = (src) => new Promise((resolve, reject) => {
    const s = document.createElement('script');
    s.src = src;
    s.onload = resolve;
    s.onerror = () => {
      const err = new Error(`Failed to load script: ${src}`);
      err.name = 'JsQrLoadError';
      reject(err);
    };
    document.head.appendChild(s);
  });

  _jsQrLoadPromise = (async () => {
    try {
      // Self-hosted copy first — same-origin, so it isn't affected by
      // campus/firewall/ad-blocker rules that target known CDN hostnames
      // like cdnjs.cloudflare.com.
      await loadScript('/jsQR.js');
    } catch (e1) {
      try {
        // Fall back to the CDN in case the self-hosted file is missing
        // (e.g. not deployed yet) — better than failing outright.
        await loadScript('https://cdnjs.cloudflare.com/ajax/libs/jsQR/1.4.0/jsQR.js');
      } catch (e2) {
        _jsQrLoadPromise = null; // allow retry next time instead of caching the failure forever
        const err = new Error('Failed to load the QR scanner library — check your internet connection, firewall, or ad blocker.');
        err.name = 'JsQrLoadError';
        throw err;
      }
    }
  })();

  return _jsQrLoadPromise;
}

function attendanceScanLoopJsQr(video) {
  const canvas = document.createElement('canvas');
  const ctx = canvas.getContext('2d', { willReadFrequently: true });
  const tick = () => {
    if (!_attendanceStream) return;
    if (video.readyState === video.HAVE_ENOUGH_DATA && window.jsQR) {
      canvas.width = video.videoWidth;
      canvas.height = video.videoHeight;
      ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
      const imgData = ctx.getImageData(0, 0, canvas.width, canvas.height);
      const code = window.jsQR(imgData.data, imgData.width, imgData.height);
      if (code && code.data) attendanceOnDecoded(code.data);
    }
    _attendanceScanLoopHandle = requestAnimationFrame(tick);
  };
  _attendanceScanLoopHandle = requestAnimationFrame(tick);
}

async function downloadAttendanceExport(sessionId) {
  const id = sessionId || _attendanceCurrentSessionId;
  if (!id) return;
  try {
    const r = await fetch(`/api/admin/attendance/sessions/${id}/export`, {
      headers: { 'Authorization': `Bearer ${adminToken}`, 'x-csrf-token': _csrfToken || '' },
    });
    if (!r.ok) { showAdminError('Export failed'); return; }
    const blob = await r.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `kfs-attendance-${id}.xlsx`;
    a.click();
    URL.revokeObjectURL(url);
  } catch {
    showAdminError('Export failed');
  }
}


async function loadEventsWithRegs() {
  const events = await apiFetch('/api/events');
  const tbody = document.getElementById('admin-events-tbody');
  if (!tbody) return;
  if (events === null) {
    tbody.innerHTML = `<tr><td colspan="6" style="text-align:center;padding:40px;color:#e74c3c">Failed to load — check the error bar above.</td></tr>`;
    return;
  }
  if (!events.length) {
    tbody.innerHTML = `<tr><td colspan="6" style="text-align:center;padding:40px;color:var(--grey)">No events yet.</td></tr>`;
    return;
  }

  const statsMap = {};
  await Promise.allSettled(
    events.map(async e => {
      try {
        const s = await apiFetch(`/api/admin/events/${e.id}/registrations/stats`);
        if (s) statsMap[e.id] = s;
      } catch {}
    })
  );

  tbody.innerHTML = events.map(e => {
    const eJson = JSON.stringify(e).replace(/"/g, '&quot;');
    const stats = statsMap[e.id];
    const regBadge = stats
      ? `<span style="font-size:11px;color:var(--grey)">${stats.checked_in}/${stats.total} present</span>`
      : '';
    return `<tr data-id="${e.id}">
      <td style="font-weight:500">${e.title}</td>
      <td style="color:var(--grey)">${e.event_date || '—'}</td>
      <td><span class="tag ${e.is_upcoming ? 'upcoming' : ''}">${e.is_upcoming ? 'Upcoming' : 'Past'}</span></td>
      <td style="color:var(--grey)">${e.location || '—'}</td>
      <td>${regBadge}</td>
      <td><div class="action-btns">
        <button class="btn-sm" onclick="editEvent(${eJson})">Edit</button>
        <button class="btn-sm" style="background:rgba(88,166,255,.12);color:#58a6ff;border-color:rgba(88,166,255,.25)" onclick="openFormBuilder('${e.id}','${e.title.replace(/'/g,"\\x27")}')">Form</button>
        <button class="btn-sm" style="background:rgba(34,197,94,.1);color:#22c55e;border-color:rgba(34,197,94,.25)" onclick="openEventRegistrations('${e.id}')">Regs</button>
        <button class="btn-sm danger" onclick="deleteEvent('${e.id}')">Delete</button>
      </div></td>
    </tr>`;
  }).join('');
  _attachInlineEdits('events', tbody);
}

let _regEventId = null;
let _regsList = [];

async function openEventRegistrations(eventId) {
  _regEventId = eventId;
  const events = await apiFetch('/api/events');
  const ev = (events || []).find(e => String(e.id) === String(eventId));

  const modalHtml = `
    <div class="modal-header" style="padding:24px 28px;border-bottom:1px solid var(--border-subtle)">
      <h2 style="font-size:18px;font-weight:700;margin:0">Registrations — ${ev ? ev.title : 'Event'}</h2>
    </div>
    <div style="padding:20px 28px">
      <div id="reg-stats-strip" style="display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin-bottom:18px">
        <div style="background:#1a1a1a;border:1px solid var(--border-subtle);border-radius:10px;padding:14px;text-align:center">
          <div id="rstat-total" style="font-size:24px;font-weight:800;letter-spacing:-.03em">—</div>
          <div style="font-size:10px;color:var(--grey);text-transform:uppercase;letter-spacing:.07em;margin-top:2px">Total</div>
        </div>
        <div style="background:rgba(34,197,94,.06);border:1px solid rgba(34,197,94,.15);border-radius:10px;padding:14px;text-align:center">
          <div id="rstat-checked" style="font-size:24px;font-weight:800;letter-spacing:-.03em;color:#22c55e">—</div>
          <div style="font-size:10px;color:var(--grey);text-transform:uppercase;letter-spacing:.07em;margin-top:2px">Present</div>
        </div>
        <div style="background:rgba(245,158,11,.06);border:1px solid rgba(245,158,11,.15);border-radius:10px;padding:14px;text-align:center">
          <div id="rstat-pending" style="font-size:24px;font-weight:800;letter-spacing:-.03em;color:#f59e0b">—</div>
          <div style="font-size:10px;color:var(--grey);text-transform:uppercase;letter-spacing:.07em;margin-top:2px">Pending</div>
        </div>
      </div>
      <div style="display:flex;gap:10px;margin-bottom:14px">
        <input id="reg-search-input" type="text" placeholder="Search by name, email, roll no…"
          style="flex:1;background:#0d0d0d;border:1px solid var(--border-subtle);border-radius:8px;padding:10px 12px;font-size:13px;color:var(--text);outline:none"
          oninput="filterModalRegs(this.value)">
        <button class="btn-sm" style="background:rgba(88,166,255,.1);color:#58a6ff;border:1px solid rgba(88,166,255,.2);padding:10px 14px" onclick="downloadRegsExport('${eventId}')">↓ Export</button>
      </div>
      <div id="regs-modal-list" style="max-height:380px;overflow-y:auto;display:flex;flex-direction:column;gap:6px">
        <div style="text-align:center;padding:24px;color:var(--grey);font-size:13px">Loading…</div>
      </div>
    </div>
  `;

  showModal(modalHtml, '680px');

  const data = await apiFetch(`/api/admin/events/${eventId}/registrations`);
  _regsList = data || [];
  updateRegStats();
  renderModalRegs(_regsList);
}

function updateRegStats() {
  const total = _regsList.length;
  const checked = _regsList.filter(r => r.checked_in).length;
  const pending = total - checked;
  const el = id => document.getElementById(id);
  if (el('rstat-total'))   el('rstat-total').textContent = total;
  if (el('rstat-checked')) el('rstat-checked').textContent = checked;
  if (el('rstat-pending')) el('rstat-pending').textContent = pending;
}

function filterModalRegs(q) {
  const ql = q.toLowerCase();
  const filtered = _regsList.filter(r =>
    (r.name || '').toLowerCase().includes(ql) ||
    (r.email || '').toLowerCase().includes(ql) ||
    (r.roll_no || '').toLowerCase().includes(ql)
  );
  renderModalRegs(filtered);
}

function renderModalRegs(list) {
  const el = document.getElementById('regs-modal-list');
  if (!el) return;
  if (!list.length) {
    el.innerHTML = `<div style="text-align:center;padding:24px;color:var(--grey);font-size:13px">No registrations found</div>`;
    return;
  }
  el.innerHTML = list.map(r => `
    <div style="background:#111;border:1px solid ${r.checked_in ? 'rgba(34,197,94,.2)' : 'var(--border-subtle)'};border-radius:8px;padding:12px 14px;display:flex;align-items:center;gap:12px">
      <div style="width:7px;height:7px;border-radius:50%;background:${r.checked_in ? '#22c55e' : '#333'};flex-shrink:0"></div>
      <div style="flex:1;min-width:0">
        <div style="font-size:14px;font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${r.name}</div>
        <div style="font-size:11px;color:var(--grey);margin-top:2px">${r.email}${r.roll_no ? ' · ' + r.roll_no : ''}</div>
      </div>
      <div style="text-align:right;flex-shrink:0">
        ${r.checked_in
          ? `<div style="font-size:11px;color:#22c55e;font-weight:600">✓ ${r.checked_in_at ? new Date(r.checked_in_at).toLocaleTimeString('en-IN', { hour:'2-digit', minute:'2-digit' }) : 'Present'}</div>`
          : `<div style="font-size:11px;color:var(--grey)">${r.created_at ? new Date(r.created_at).toLocaleDateString('en-IN', { day:'numeric', month:'short' }) : ''}</div>`
        }
        <button class="btn-sm danger" style="margin-top:4px;font-size:10px;padding:3px 8px" onclick="deleteRegFromModal(${r.id})">Remove</button>
      </div>
    </div>
  `).join('');
}

async function deleteRegFromModal(id) {
  if (!confirm('Remove this registration?')) return;
  // apiFetch returns null on error (and shows admin error banner automatically)
  const res = await apiFetch(`/api/admin/events/${_regEventId}/registrations/${id}`, 'DELETE');
  if (res === null) return; // apiFetch already showed the error
  if (typeof showToast === 'function') showToast('Registration removed', 'success');
  _regsList = _regsList.filter(r => r.id !== id);
  updateRegStats();
  renderModalRegs(_regsList);
}

async function downloadRegsExport(eventId) {
  try {
    const r = await fetch(`/api/admin/events/${eventId}/registrations/export`, {
      headers: { 'Authorization': `Bearer ${adminToken}`, 'x-csrf-token': _csrfToken || '' },
    });
    if (!r.ok) { showAdminError('Export failed'); return; }
    const blob = await r.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `kfs-registrations-event-${eventId}.xlsx`;
    a.click();
    URL.revokeObjectURL(url);
  } catch {
    showAdminError('Export failed');
  }
}

async function downloadRegsExportFromSection() {
  const sel = document.getElementById('scan-data-event-select');
  if (!sel || !sel.value) return;
  await downloadRegsExport(sel.value);
}

let _scanSectionRegs = [];
let _scanSectionEventId = null;

async function loadScanDataSection() {
  const sel = document.getElementById('scan-data-event-select');
  const content = document.getElementById('scan-data-content');
  const exportBtn = document.getElementById('scan-export-btn');
  if (!sel || !sel.value) return;
  _scanSectionEventId = sel.value;
  if (exportBtn) exportBtn.style.display = 'inline-flex';
  if (content) content.innerHTML = `<div style="text-align:center;padding:24px;color:var(--grey);font-size:13px">Loading…</div>`;

  const data = await apiFetch(`/api/admin/events/${_scanSectionEventId}/registrations`);
  _scanSectionRegs = data || [];
  if (!content) return;
  renderScanDataSection();
}

function renderScanDataSection() {
  const content = document.getElementById('scan-data-content');
  if (!content) return;
  const total   = _scanSectionRegs.length;
  const checked = _scanSectionRegs.filter(r => r.checked_in).length;
  const searchVal = document.getElementById('scan-search-input')?.value || '';

  if (!total) {
    content.innerHTML = `<div style="text-align:center;padding:32px;color:var(--grey);font-size:13px">No registrations yet for this event.</div>`;
    return;
  }

  const filtered = searchVal
    ? _scanSectionRegs.filter(r =>
        (r.name||'').toLowerCase().includes(searchVal.toLowerCase()) ||
        (r.email||'').toLowerCase().includes(searchVal.toLowerCase()) ||
        (r.roll_no||'').toLowerCase().includes(searchVal.toLowerCase())
      )
    : _scanSectionRegs;

  content.innerHTML = `
    <div style="display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin-bottom:16px">
      <div style="background:#1a1a1a;border:1px solid var(--border-subtle);border-radius:10px;padding:14px;text-align:center">
        <div style="font-size:22px;font-weight:800">${total}</div>
        <div style="font-size:10px;color:var(--grey);text-transform:uppercase;letter-spacing:.07em;margin-top:2px">Total</div>
      </div>
      <div style="background:rgba(34,197,94,.06);border:1px solid rgba(34,197,94,.15);border-radius:10px;padding:14px;text-align:center">
        <div style="font-size:22px;font-weight:800;color:#22c55e">${checked}</div>
        <div style="font-size:10px;color:var(--grey);text-transform:uppercase;letter-spacing:.07em;margin-top:2px">Present</div>
      </div>
      <div style="background:rgba(245,158,11,.06);border:1px solid rgba(245,158,11,.15);border-radius:10px;padding:14px;text-align:center">
        <div style="font-size:22px;font-weight:800;color:#f59e0b">${total - checked}</div>
        <div style="font-size:10px;color:var(--grey);text-transform:uppercase;letter-spacing:.07em;margin-top:2px">Pending</div>
      </div>
    </div>
    <input id="scan-search-input" type="text" placeholder="Search name, email, roll no…" value="${searchVal}"
      oninput="renderScanDataSection()"
      style="width:100%;background:#0d0d0d;border:1px solid var(--border-subtle);border-radius:8px;padding:10px 12px;font-size:13px;color:var(--text);outline:none;margin-bottom:12px">
    <div style="display:flex;flex-direction:column;gap:6px">
      ${filtered.length ? filtered.map(r => `
        <div style="background:#111;border:1px solid ${r.checked_in ? 'rgba(34,197,94,.2)' : 'var(--border-subtle)'};border-radius:8px;padding:10px 14px;display:flex;align-items:center;gap:10px">
          <div style="width:7px;height:7px;border-radius:50%;background:${r.checked_in ? '#22c55e' : '#333'};flex-shrink:0"></div>
          <div style="flex:1;min-width:0">
            <div style="font-size:13px;font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${r.name}</div>
            <div style="font-size:11px;color:var(--grey);margin-top:1px">${r.email}${r.roll_no ? ' · ' + r.roll_no : ''}</div>
          </div>
          <div style="text-align:right;flex-shrink:0">
            <div style="font-size:11px;${r.checked_in ? 'color:#22c55e;font-weight:600' : 'color:var(--grey)'}">
              ${r.checked_in ? ('\u2713 ' + (r.checked_in_at ? new Date(r.checked_in_at).toLocaleTimeString('en-IN', { hour:'2-digit', minute:'2-digit' }) : 'Present')) : (r.created_at ? new Date(r.created_at).toLocaleDateString('en-IN', { day:'numeric', month:'short' }) : 'Pending')}
            </div>
            <button class="btn-sm danger" style="margin-top:5px;font-size:10px;padding:3px 8px" onclick="deleteScanSectionReg(${r.id})">Remove</button>
          </div>
        </div>
      `).join('') : '<div style="text-align:center;padding:24px;color:var(--grey);font-size:13px">No matches</div>'}
    </div>
  `;
}

async function deleteScanSectionReg(id) {
  if (!confirm('Remove this registration?')) return;
  const res = await apiFetch(`/api/admin/events/${_scanSectionEventId}/registrations/${id}`, 'DELETE');
  if (res === null) return;
  if (typeof showToast === 'function') showToast('Registration removed', 'success');
  _scanSectionRegs = _scanSectionRegs.filter(r => r.id !== id);
  renderScanDataSection();
}

async function submitEventRegistration(eventId) {
  const btn = document.getElementById('reg-submit-btn');
  const errEl = document.getElementById('reg-form-error');
  const successEl = document.getElementById('reg-form-success');
  errEl.style.display = 'none';
  btn.disabled = true;
  btn.textContent = 'Registering…';

  const name    = document.getElementById('reg-name').value.trim();
  const email   = document.getElementById('reg-email').value.trim();
  const roll_no = document.getElementById('reg-rollno').value.trim();
  const phone   = document.getElementById('reg-phone').value.trim();

  if (!name || !email) {
    errEl.textContent = 'Name and email are required.';
    errEl.style.display = 'block';
    btn.disabled = false;
    btn.textContent = 'Register & Get QR Ticket';
    return;
  }

  try {
    const r = await fetch(`/api/events/${eventId}/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name, email, roll_no, phone }),
    });
    const data = await r.json();
    if (!r.ok) {
      errEl.textContent = data.error || 'Registration failed.';
      errEl.style.display = 'block';
      btn.disabled = false;
      btn.textContent = 'Register & Get QR Ticket';
    } else {
      document.getElementById('reg-form-fields').style.display = 'none';
      successEl.style.display = 'block';
    }
  } catch {
    errEl.textContent = 'Network error — please try again.';
    errEl.style.display = 'block';
    btn.disabled = false;
    btn.textContent = 'Register & Get QR Ticket';
  }
}

// ══════════════════════════════════════════════════════════════════════════════
// END QR REGISTRATION SYSTEM
// ══════════════════════════════════════════════════════════════════════════════

// ═══════════════════════════════════════════════════════════════════════════════
// MEMBER PORTAL — Admin Functions
// ═══════════════════════════════════════════════════════════════════════════════

// ── Member Accounts ──────────────────────────────────────────────────────────

async function loadMemberAccounts() {
  const tbody = document.getElementById('admin-member-accounts-tbody');
  tbody.innerHTML = `<tr><td colspan="6" style="text-align:center;padding:40px;color:var(--grey)">Loading…</td></tr>`;
  const members = await apiFetch('/api/admin/members');
  if (!members || !members.length) {
    window._allMemberAccounts = [];
    tbody.innerHTML = `<tr><td colspan="6" style="text-align:center;padding:40px;color:var(--grey)">No members found.</td></tr>`;
    return;
  }
  // Fetch account status for each member in parallel
  const accounts = await Promise.all(
    members.map(m => apiFetch(`/api/admin/members/${m.id}/account`).catch(() => null))
  );
  // Cache combined rows so the search box can filter client-side without refetching
  window._allMemberAccounts = members.map((m, i) => ({ member: m, acc: accounts[i] }));

  // Re-apply any active search/filter (keeps filters sticky across refreshes)
  const q      = (document.getElementById('member-accounts-search')?.value || '').trim();
  const status = document.getElementById('ma-filter-status')?.value || '';
  if (q || status) { filterMemberAccounts(); return; }

  renderMemberAccountsTable(window._allMemberAccounts);
}

function renderMemberAccountsTable(rows) {
  const tbody = document.getElementById('admin-member-accounts-tbody');
  if (!rows || !rows.length) {
    tbody.innerHTML = `<tr><td colspan="6" style="text-align:center;padding:40px;color:var(--grey)">No matching accounts found.</td></tr>`;
    return;
  }
  tbody.innerHTML = rows.map(({ member: m, acc }) => {
    const hasAccount = acc && acc.username;
    const status = hasAccount ? acc.account_status : '—';
    const statusTag = hasAccount
      ? `<span class="tag ${status === 'active' ? 'upcoming' : ''}">${status}</span>`
      : `<span style="color:var(--grey);font-size:12px">No account</span>`;
    const twoFA = hasAccount ? (acc.totp_enabled ? '✓' : '✗') : '—';
    const lastLogin = hasAccount && acc.last_login
      ? new Date(acc.last_login).toLocaleDateString('en-IN')
      : '—';
    const isSuspended = hasAccount && acc.account_status === 'suspended';
    const actionBtns = hasAccount
      ? `<div class="action-btns">
          <button class="btn-sm" onclick="toggleMemberAccountStatus('${m.id}','${acc.account_status}')">${acc.account_status === 'active' ? 'Disable' : (isSuspended ? 'Unsuspend' : 'Enable')}</button>
          ${acc.account_status === 'active' ? `<button class="btn-sm" style="background:rgba(229,62,62,.12);color:#e53e3e;border-color:#e53e3e33" onclick="openSuspendModal('${m.id}')">Suspend</button>` : ''}
          ${isSuspended ? `<button class="btn-sm" style="background:rgba(56,161,105,.12);color:#38a169;border-color:#38a16933" onclick="unsuspendMember('${m.id}')">Lift</button>` : ''}
          <button class="btn-sm" onclick="resetMemberPassword('${m.id}','${(m.email||'').replace(/'/g,"\\'")}')">Reset PW</button>
          <button class="btn-sm" title="Resend the login credentials email" onclick="resendMemberPasswordEmail('${m.id}','${(m.email||'').replace(/'/g,"\\'")}')">Resend Email</button>
          <button class="btn-sm danger" onclick="forceMember2FAReset('${m.id}')">Clear 2FA</button>
        </div>`
      : `<div class="action-btns">
          <button class="btn-sm" style="background:rgba(99,102,241,.15);color:#818cf8;border-color:#4f46e533" onclick="openCreateMemberAccount('${m.id}','${m.name}')">Create Account</button>
        </div>`;
    return `<tr>
      <td style="font-weight:500">${m.name}</td>
      <td style="color:var(--grey);font-size:12px">${hasAccount ? acc.username : '—'}</td>
      <td>${statusTag}</td>
      <td style="text-align:center;color:${hasAccount && acc.totp_enabled ? '#4ade80' : '#f87171'}">${twoFA}</td>
      <td style="color:var(--grey);font-size:12px">${lastLogin}</td>
      <td>${actionBtns}</td>
    </tr>`;
  }).join('');
}

function filterMemberAccounts() {
  const q      = (document.getElementById('member-accounts-search')?.value || '').trim().toLowerCase();
  const status = document.getElementById('ma-filter-status')?.value || '';

  const clearBtn = document.getElementById('member-accounts-search-clear-btn');
  if (clearBtn) clearBtn.classList.toggle('visible', q.length > 0);

  const statusSel = document.getElementById('ma-filter-status');
  if (statusSel) statusSel.classList.toggle('active', !!status);

  const all = window._allMemberAccounts || [];
  let filtered = all;

  if (q) {
    filtered = filtered.filter(({ member: m, acc }) => {
      const hasAccount = acc && acc.username;
      const haystack = [
        m.name,
        hasAccount ? acc.username : '',
        hasAccount ? acc.account_status : 'no account'
      ].filter(Boolean).join(' ').toLowerCase();
      return haystack.includes(q);
    });
  }

  if (status) {
    filtered = filtered.filter(({ acc }) => {
      const hasAccount = acc && acc.username;
      if (status === 'activated')     return !!hasAccount;
      if (status === 'not_activated') return !hasAccount;
      // active / suspended / disabled — match the account's actual status
      return hasAccount && acc.account_status === status;
    });
  }

  renderMemberAccountsTable(filtered);

  const countEl = document.getElementById('ma-result-count');
  if (countEl) countEl.textContent = (q || status) ? `${filtered.length} of ${all.length}` : '';
}

function clearMemberAccountsSearch() {
  const searchEl = document.getElementById('member-accounts-search');
  if (searchEl) searchEl.value = '';
  filterMemberAccounts();
  searchEl?.focus();
}

// ── Bulk Portal Activation via Excel ───────────────────────────────────────
// Sheet needs Name + Email columns (any order, header row optional). For each
// row: match an existing member by name, set the given email as their official
// KIIT mail, create their portal account, and email them the login details.
// Members who already have an account, unmatched names, and duplicate rows
// (within the sheet) are all skipped and reported rather than failing loudly.

let _portalActivateRows = [];

function previewPortalActivation(input) {
  const file = input.files[0];
  if (!file) return;
  input.value = '';
  const reader = new FileReader();
  reader.onload = e => {
    let rows = [];
    if (file.name.endsWith('.csv')) {
      const lines = e.target.result.split(/\r?\n/).filter(l => l.trim());
      let start = 0, nameIdx = 0, emailIdx = 1;
      if (lines.length && /name/i.test(lines[0]) && /e[-\s]?mail/i.test(lines[0])) {
        const headers = lines[0].split(',').map(h => h.trim().toLowerCase());
        const ni = headers.findIndex(h => h.includes('name'));
        const ei = headers.findIndex(h => h.includes('email') || h.includes('mail'));
        if (ni > -1) nameIdx = ni;
        if (ei > -1) emailIdx = ei;
        start = 1;
      }
      for (let i = start; i < lines.length; i++) {
        const cols = lines[i].split(',');
        const name = (cols[nameIdx] || '').trim();
        const email = (cols[emailIdx] || '').trim();
        if (name) rows.push({ name, email });
      }
    } else {
      const wb = XLSX.read(e.target.result, { type: 'array' });
      const ws = wb.Sheets[wb.SheetNames[0]];
      const json = XLSX.utils.sheet_to_json(ws, { defval: '' });
      if (json.length) {
        const keys = Object.keys(json[0]);
        const nameKey = keys.find(k => /name/i.test(k)) || keys[0];
        const emailKey = keys.find(k => /e[-\s]?mail/i.test(k)) || keys[1];
        rows = json
          .map(r => ({ name: String(r[nameKey] || '').trim(), email: String(r[emailKey] || '').trim() }))
          .filter(r => r.name);
      }
    }
    _portalActivateRows = rows;
    renderPortalActivatePreview();
    document.getElementById('portal-activate-modal').style.display = 'flex';
  };
  file.name.endsWith('.csv') ? reader.readAsText(file) : reader.readAsArrayBuffer(file);
}

function renderPortalActivatePreview() {
  const tbody = document.getElementById('portal-activate-tbody');
  tbody.innerHTML = _portalActivateRows.map((r, i) => `
    <tr style="border-bottom:1px solid var(--border)">
      <td style="padding:9px 14px;color:var(--grey)">${i + 1}</td>
      <td style="padding:9px 14px;font-weight:500">${r.name}</td>
      <td style="padding:9px 14px;color:var(--grey);font-size:12px">${r.email || '<span style="color:#f87171">missing</span>'}</td>
      <td id="pa-status-${i}" style="padding:9px 14px;color:var(--grey)">—</td>
    </tr>`).join('');
  const n = _portalActivateRows.length;
  document.getElementById('portal-activate-summary').textContent = `${n} row${n !== 1 ? 's' : ''} found — review and click Activate All.`;
  const btn = document.getElementById('portal-activate-btn');
  btn.disabled = false;
  btn.textContent = `Activate ${n}`;
}

function closePortalActivation() {
  document.getElementById('portal-activate-modal').style.display = 'none';
  _portalActivateRows = [];
}

async function runPortalActivation() {
  if (!_portalActivateRows.length) return;
  const btn = document.getElementById('portal-activate-btn');
  btn.disabled = true;
  btn.textContent = 'Loading members…';

  // Pull the current member roster to match sheet names against
  const members = await apiFetch('/api/admin/members');
  if (!members) { btn.disabled = false; btn.textContent = 'Retry'; return; }

  const byName = new Map();
  members.forEach(m => {
    const key = m.name.trim().toLowerCase();
    if (!byName.has(key)) byName.set(key, []);
    byName.get(key).push(m);
  });

  const seenNames = new Set();
  const seenEmails = new Set();
  let created = 0, skipped = 0, failed = 0;

  btn.textContent = 'Activating…';

  for (let i = 0; i < _portalActivateRows.length; i++) {
    const { name, email } = _portalActivateRows[i];
    const statusEl = document.getElementById(`pa-status-${i}`);
    const nameKey = name.trim().toLowerCase();
    const emailKey = email.trim().toLowerCase();

    if (!email) {
      skipped++; statusEl.innerHTML = '<span style="color:#ff9800">No email — skipped</span>';
      continue;
    }
    if (seenNames.has(nameKey) || (emailKey && seenEmails.has(emailKey))) {
      skipped++; statusEl.innerHTML = '<span style="color:#ff9800">Duplicate in sheet</span>';
      continue;
    }

    const matches = byName.get(nameKey);
    if (!matches || !matches.length) {
      failed++; statusEl.innerHTML = '<span style="color:#f44" title="No member record with this exact name">Member not found</span>';
      continue;
    }
    if (matches.length > 1) {
      failed++; statusEl.innerHTML = '<span style="color:#f44" title="Multiple members share this name — activate manually">Ambiguous name</span>';
      continue;
    }

    const member = matches[0];
    seenNames.add(nameKey);
    if (emailKey) seenEmails.add(emailKey);

    statusEl.innerHTML = '<span style="color:var(--grey)">Creating…</span>';
    // Passing email here both sets it as the member's official KIIT mail and
    // is required for account creation — server rejects already-existing
    // accounts (409) and non-KIIT addresses on its own, so we just relay that.
    const res = await apiFetch(`/api/admin/members/${member.id}/create-account`, 'POST', { email });

    if (!res) { failed++; statusEl.innerHTML = '<span style="color:#f44">Error</span>'; continue; }

    if (res.error) {
      if (/already exists/i.test(res.error)) {
        skipped++; statusEl.innerHTML = `<span style="color:#ff9800">Already active${res.username ? ' ('+res.username+')' : ''}</span>`;
      } else {
        failed++; statusEl.innerHTML = `<span style="color:#f44" title="${res.error}">${res.error}</span>`;
      }
      continue;
    }

    // Account created — email the login credentials to the same address
    statusEl.innerHTML = '<span style="color:var(--grey)">Sending mail…</span>';
    const sent = await apiFetch(`/api/admin/members/${member.id}/send-credentials`, 'POST', { toEmail: email, customPassword: res.tempPassword });

    created++;
    statusEl.innerHTML = (sent && sent.success)
      ? `<span style="color:#4caf50">✓ Activated (${res.username})</span>`
      : `<span style="color:#ff9800" title="Account created but the email failed to send — use Reset PW or Test Email to retry">✓ Created (${res.username}), mail failed</span>`;
  }

  let summary = `Done — ${created} activated`;
  if (skipped) summary += `, ${skipped} skipped`;
  if (failed) summary += `, ${failed} failed`;
  document.getElementById('portal-activate-summary').textContent = summary;
  btn.textContent = 'Done';
  btn.disabled = false;

  loadMemberAccounts();
  localStorage.setItem('kfs_admin_data_change', Date.now().toString());
}

// Small inline prompt used when create-account is blocked because the member
// has no email on file yet. Returns {email, mobile} or null if cancelled.
function promptForMemberContactInfo(memberName) {
  return new Promise(resolve => {
    const overlay = document.createElement('div');
    overlay.style.cssText = 'position:fixed;inset:0;background:rgba(0,0,0,.7);display:flex;align-items:center;justify-content:center;z-index:9999';
    overlay.innerHTML = `
      <div style="background:#111;border:1px solid #2a2a2a;border-radius:16px;padding:28px 32px;width:420px;max-width:90vw">
        <p style="margin:0 0 6px;font-size:15px;font-weight:600;color:#f0f0f0">Add contact info for ${memberName}</p>
        <p style="margin:0 0 18px;font-size:13px;color:#888">An email is required before an account can be created — it's used for password recovery. Phone is optional.</p>
        <label style="font-size:11px;letter-spacing:.08em;color:#888;font-weight:600;display:block;margin-bottom:6px">EMAIL</label>
        <input id="mci-email-input" type="email" placeholder="firstname.lastname@kiit.ac.in"
          style="width:100%;box-sizing:border-box;background:#0d0d0d;border:1px solid #2a2a2a;border-radius:8px;padding:10px 12px;font-size:14px;color:#f0f0f0;outline:none;margin-bottom:14px">
        <label style="font-size:11px;letter-spacing:.08em;color:#888;font-weight:600;display:block;margin-bottom:6px">PHONE (OPTIONAL)</label>
        <input id="mci-phone-input" type="tel" placeholder="+91 9XXXXXXXX0"
          style="width:100%;box-sizing:border-box;background:#0d0d0d;border:1px solid #2a2a2a;border-radius:8px;padding:10px 12px;font-size:14px;color:#f0f0f0;outline:none;margin-bottom:8px">
        <p id="mci-err" style="font-size:12px;color:#e74c3c;min-height:16px;margin:0 0 12px"></p>
        <div style="display:flex;gap:10px;justify-content:flex-end">
          <button id="mci-cancel" style="background:transparent;border:1px solid #2a2a2a;color:#888;border-radius:8px;padding:8px 18px;cursor:pointer;font-size:13px">Cancel</button>
          <button id="mci-ok" style="background:#6366f1;border:none;color:#fff;border-radius:8px;padding:8px 18px;cursor:pointer;font-size:13px;font-weight:500">Continue</button>
        </div>
      </div>`;
    document.body.appendChild(overlay);
    const emailInput = overlay.querySelector('#mci-email-input');
    const phoneInput = overlay.querySelector('#mci-phone-input');
    const errEl = overlay.querySelector('#mci-err');
    emailInput.focus();
    const cleanup = () => overlay.remove();
    overlay.querySelector('#mci-cancel').onclick = () => { cleanup(); resolve(null); };
    overlay.querySelector('#mci-ok').onclick = () => {
      const email = emailInput.value.trim();
      const mobile = phoneInput.value.trim();
      if (!email) { errEl.textContent = 'Please provide an email.'; return; }
      cleanup();
      resolve({ email, mobile });
    };
  });
}

function openCreateMemberAccount(memberId, memberName) {
  showConfirmModal(
    `Create portal account for <strong>${memberName}</strong>?<br><br>A username and temporary password will be generated automatically.`,
    async () => {
      let res = await apiFetch(`/api/admin/members/${memberId}/create-account`, 'POST');
      if (!res) return;

      if (res.needs_contact_info) {
        // Member has no email on file yet — collect it inline, then retry once.
        const contact = await promptForMemberContactInfo(memberName);
        if (!contact) return; // admin cancelled
        res = await apiFetch(`/api/admin/members/${memberId}/create-account`, 'POST', contact);
        if (!res) return;
        if (res.needs_contact_info || res.error) {
          showAdminError(res.error || "Could not create account — please add an email from the member's profile and try again.");
          return;
        }
      } else if (res.error) {
        showAdminError(res.error);
        return;
      }
      loadMemberAccounts();

      // Show account details and ask whether to send email
      const confirmed = await showConfirmModal(
        `Account created!<br><br>` +
        `<strong>Username:</strong> ${res.username}<br>` +
        `<strong>Temp Password:</strong> <code style="background:#1a1a1a;padding:2px 6px;border-radius:4px">${res.tempPassword}</code>` +
        `<br><br>Send credentials to member via email?`,
        null, null, 'Send Email', 'Skip'
      );
      if (!confirmed) return;

      // Ask for the email address to send to
      const prefill = res.email || '';
      const emailToSend = await new Promise(resolve => {
        const overlay = document.createElement('div');
        overlay.style.cssText = 'position:fixed;inset:0;background:rgba(0,0,0,.7);display:flex;align-items:center;justify-content:center;z-index:9999';
        overlay.innerHTML = `
          <div style="background:#111;border:1px solid #2a2a2a;border-radius:16px;padding:28px 32px;width:420px;max-width:90vw">
            <p style="margin:0 0 6px;font-size:15px;font-weight:600;color:#f0f0f0">Send credentials to</p>
            <p style="margin:0 0 18px;font-size:13px;color:#888">Enter the email address to send the login details to.</p>
            <input id="send-creds-email-input" type="email" placeholder="member@example.com"
              value="${prefill}"
              style="width:100%;box-sizing:border-box;background:#0d0d0d;border:1px solid #2a2a2a;border-radius:8px;padding:10px 12px;font-size:14px;color:#f0f0f0;outline:none;margin-bottom:16px">
            <div style="display:flex;gap:10px;justify-content:flex-end">
              <button id="send-creds-cancel" style="background:transparent;border:1px solid #2a2a2a;color:#888;border-radius:8px;padding:8px 18px;cursor:pointer;font-size:13px">Cancel</button>
              <button id="send-creds-ok" style="background:#6366f1;border:none;color:#fff;border-radius:8px;padding:8px 18px;cursor:pointer;font-size:13px;font-weight:500">Send</button>
            </div>
          </div>`;
        document.body.appendChild(overlay);
        const input = overlay.querySelector('#send-creds-email-input');
        const okBtn = overlay.querySelector('#send-creds-ok');
        const cancelBtn = overlay.querySelector('#send-creds-cancel');
        // Focus and select prefilled value
        setTimeout(() => { input.focus(); input.select(); }, 50);
        const done = (val) => { document.body.removeChild(overlay); resolve(val); };
        okBtn.onclick = () => { const v = input.value.trim(); if (v) done(v); else input.focus(); };
        cancelBtn.onclick = () => done(null);
        input.onkeydown = (e) => { if (e.key === 'Enter') okBtn.click(); if (e.key === 'Escape') cancelBtn.click(); };
      });

      if (!emailToSend) return;
      const sent = await apiFetch(`/api/admin/members/${memberId}/send-credentials`, 'POST', { toEmail: emailToSend, customPassword: res.tempPassword });
      if (sent) showToast(`Credentials sent to ${emailToSend}`);
    }
  );
}

async function sendTestCredentialsEmail() {
  const overlay = document.createElement('div');
  overlay.style.cssText = 'position:fixed;inset:0;background:rgba(0,0,0,.7);display:flex;align-items:center;justify-content:center;z-index:9999';
  overlay.innerHTML = `
    <div style="background:#111;border:1px solid #2a2a2a;border-radius:16px;padding:28px 32px;width:420px;max-width:90vw">
      <p style="margin:0 0 6px;font-size:15px;font-weight:600;color:#f0f0f0">Send Test Credentials Email</p>
      <p style="margin:0 0 18px;font-size:13px;color:#888">Sends a sample credentials email so you can verify your Brevo setup is working.</p>
      <input id="test-creds-email-input" type="email" placeholder="your@email.com"
        style="width:100%;box-sizing:border-box;background:#0d0d0d;border:1px solid #2a2a2a;border-radius:8px;padding:10px 12px;font-size:14px;color:#f0f0f0;outline:none;margin-bottom:16px">
      <div id="test-creds-msg" style="font-size:12px;margin-bottom:12px;min-height:16px"></div>
      <div style="display:flex;gap:10px;justify-content:flex-end">
        <button id="test-creds-cancel" style="background:transparent;border:1px solid #2a2a2a;color:#888;border-radius:8px;padding:8px 18px;cursor:pointer;font-size:13px">Cancel</button>
        <button id="test-creds-send" style="background:#6366f1;border:none;color:#fff;border-radius:8px;padding:8px 18px;cursor:pointer;font-size:13px;font-weight:500">Send Test</button>
      </div>
    </div>`;
  document.body.appendChild(overlay);
  const input   = overlay.querySelector('#test-creds-email-input');
  const sendBtn = overlay.querySelector('#test-creds-send');
  const cancelBtn = overlay.querySelector('#test-creds-cancel');
  const msgEl   = overlay.querySelector('#test-creds-msg');
  setTimeout(() => input.focus(), 50);
  const close = () => document.body.removeChild(overlay);
  cancelBtn.onclick = close;
  input.onkeydown = (e) => { if (e.key === 'Escape') close(); if (e.key === 'Enter') sendBtn.click(); };
  sendBtn.onclick = async () => {
    const email = input.value.trim();
    if (!email || !email.includes('@')) { input.focus(); return; }
    sendBtn.disabled = true; sendBtn.textContent = 'Sending…';
    msgEl.style.color = '#888'; msgEl.textContent = '';
    try {
      const res = await apiFetch('/api/admin/members/test-credentials-email', 'POST', { toEmail: email });
      if (res && res.success) {
        msgEl.style.color = '#4ade80'; msgEl.textContent = '✓ Test email sent! Check your inbox.';
        sendBtn.textContent = 'Sent ✓';
        setTimeout(close, 2500);
      } else {
        msgEl.style.color = '#f87171'; msgEl.textContent = res?.error || 'Failed to send';
        sendBtn.disabled = false; sendBtn.textContent = 'Send Test';
      }
    } catch (e) {
      msgEl.style.color = '#f87171'; msgEl.textContent = 'Error: ' + e.message;
      sendBtn.disabled = false; sendBtn.textContent = 'Send Test';
    }
  };
}

async function exportMemberData(type) {
  type = ['current', 'alumni'].includes(type) ? type : 'all';
  try {
    const r = await fetch('/api/admin/members/export?type=' + type, {
      headers: { 'Authorization': `Bearer ${adminToken}`, 'x-csrf-token': _csrfToken || '' },
    });
    if (!r.ok) { showAdminError('Export failed'); return; }
    const blob = await r.blob();
    const url = URL.createObjectURL(blob);
    const el = document.createElement('a');
    el.href = url;
    const date = new Date().toISOString().slice(0, 10);
    el.download = `kfs-members${type === 'all' ? '' : '-' + type}-${date}.xlsx`;
    el.click();
    URL.revokeObjectURL(url);
    if (typeof showToast === 'function') showToast('Excel exported', 'success');
  } catch {
    showAdminError('Export failed');
  }
}

// ── Member Portal Modal (opened from Members list "Portal" button) ────────────

async function openMemberPortalModal(member) {
  // Build overlay immediately with a loading state
  const existing = document.getElementById('kfs-member-portal-modal');
  if (existing) existing.remove();
  _mpmActivityLoaded = false; // fresh per member — don't carry over the previous member's loaded state

  const overlay = document.createElement('div');
  overlay.id = 'kfs-member-portal-modal';
  overlay.style.cssText = `
    position:fixed;inset:0;background:rgba(0,0,0,.72);backdrop-filter:blur(6px);
    display:flex;align-items:center;justify-content:center;z-index:9999;
    padding:24px;animation:kfsMFadeIn .18s ease`;
  overlay.innerHTML = `
    <style>
      @keyframes kfsMFadeIn{from{opacity:0;transform:scale(.97)}to{opacity:1;transform:scale(1)}}
      #kfs-member-portal-modal .mpm-card{
        background:#111;border:1px solid #1e1e1e;border-radius:20px;
        width:100%;max-width:560px;max-height:90vh;overflow-y:auto;
        box-shadow:0 32px 80px rgba(0,0,0,.6);
      }
      #kfs-member-portal-modal .mpm-header{
        display:flex;align-items:center;gap:16px;
        padding:28px 28px 20px;border-bottom:1px solid #1a1a1a;
      }
      #kfs-member-portal-modal .mpm-avatar{
        width:56px;height:56px;border-radius:50%;object-fit:cover;
        background:#1e1e1e;flex-shrink:0;display:flex;align-items:center;
        justify-content:center;font-size:22px;font-weight:700;color:#888;overflow:hidden;
      }
      #kfs-member-portal-modal .mpm-avatar img{width:100%;height:100%;object-fit:cover}
      #kfs-member-portal-modal .mpm-name{font-size:18px;font-weight:700;letter-spacing:-.02em;color:#f5f5f5}
      #kfs-member-portal-modal .mpm-role-badge{
        display:inline-block;margin-top:4px;padding:3px 10px;border-radius:20px;
        font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.07em;
        background:rgba(99,102,241,.15);color:#818cf8;border:1px solid rgba(99,102,241,.3)
      }
      #kfs-member-portal-modal .mpm-close{
        margin-left:auto;background:transparent;border:none;color:#666;
        font-size:22px;cursor:pointer;padding:4px 8px;border-radius:8px;transition:color .12s;line-height:1
      }
      #kfs-member-portal-modal .mpm-close:hover{color:#f5f5f5}
      #kfs-member-portal-modal .mpm-body{padding:24px 28px}
      #kfs-member-portal-modal .mpm-section-label{
        font-size:11px;font-weight:700;color:#555;text-transform:uppercase;
        letter-spacing:.08em;margin:20px 0 10px
      }
      #kfs-member-portal-modal .mpm-section-label:first-child{margin-top:0}
      #kfs-member-portal-modal .mpm-field{margin-bottom:14px}
      #kfs-member-portal-modal .mpm-field label{
        display:block;font-size:11px;color:#666;text-transform:uppercase;
        letter-spacing:.07em;margin-bottom:5px
      }
      #kfs-member-portal-modal .mpm-field input,
      #kfs-member-portal-modal .mpm-field select,
      #kfs-member-portal-modal .mpm-field textarea{
        width:100%;background:#0d0d0d;border:1px solid #222;border-radius:10px;
        color:#f5f5f5;font-size:14px;padding:10px 13px;outline:none;
        transition:border-color .15s;font-family:inherit;resize:none;box-sizing:border-box
      }
      #kfs-member-portal-modal .mpm-field input:focus,
      #kfs-member-portal-modal .mpm-field select:focus,
      #kfs-member-portal-modal .mpm-field textarea:focus{border-color:#3a3a3a}
      #kfs-member-portal-modal .mpm-grid{display:grid;grid-template-columns:1fr 1fr;gap:14px}
      #kfs-member-portal-modal .mpm-account-row{
        display:flex;align-items:center;justify-content:space-between;
        background:#0d0d0d;border:1px solid #1a1a1a;border-radius:12px;
        padding:14px 16px;margin-bottom:10px
      }
      #kfs-member-portal-modal .mpm-account-label{font-size:13px;color:#f0f0f0;font-weight:500}
      #kfs-member-portal-modal .mpm-account-sub{font-size:11px;color:#555;margin-top:2px}
      #kfs-member-portal-modal .mpm-toggle{
        position:relative;width:44px;height:26px;cursor:pointer;flex-shrink:0
      }
      #kfs-member-portal-modal .mpm-toggle input{opacity:0;position:absolute;width:0;height:0}
      #kfs-member-portal-modal .mpm-toggle-track{
        position:absolute;inset:0;background:#2a2a2a;border-radius:13px;
        transition:background .2s;border:1px solid #333
      }
      #kfs-member-portal-modal .mpm-toggle input:checked+.mpm-toggle-track{background:#6366f1;border-color:#6366f1}
      #kfs-member-portal-modal .mpm-toggle-thumb{
        position:absolute;top:3px;left:3px;width:18px;height:18px;
        background:#fff;border-radius:50%;transition:transform .2s;
        box-shadow:0 1px 3px rgba(0,0,0,.4)
      }
      #kfs-member-portal-modal .mpm-toggle input:checked~.mpm-toggle-thumb{transform:translateX(18px)}
      #kfs-member-portal-modal .mpm-actions{
        display:flex;gap:10px;padding:20px 28px 24px;
        border-top:1px solid #1a1a1a;margin-top:4px
      }
      #kfs-member-portal-modal .mpm-btn-save{
        flex:1;background:#f5f5f5;color:#0a0a0a;border:none;
        border-radius:10px;padding:11px 18px;font-size:14px;
        font-weight:700;cursor:pointer;transition:opacity .15s;font-family:inherit
      }
      #kfs-member-portal-modal .mpm-btn-save:hover{opacity:.85}
      #kfs-member-portal-modal .mpm-btn-save:disabled{opacity:.4;cursor:default}
      #kfs-member-portal-modal .mpm-btn-secondary{
        background:transparent;border:1px solid #222;color:#888;
        border-radius:10px;padding:11px 18px;font-size:14px;
        font-weight:600;cursor:pointer;transition:all .15s;font-family:inherit
      }
      #kfs-member-portal-modal .mpm-btn-secondary:hover{border-color:#444;color:#f5f5f5}
      #kfs-member-portal-modal .mpm-status-tag{
        display:inline-flex;align-items:center;gap:6px;
        padding:3px 10px;border-radius:20px;font-size:11px;font-weight:700;
        text-transform:uppercase;letter-spacing:.06em
      }
      #kfs-member-portal-modal .mpm-status-active{background:#0d1f0d;color:#22c55e;border:1px solid #1a3a1a}
      #kfs-member-portal-modal .mpm-status-disabled{background:#1f1010;color:#ef4444;border:1px solid #3a1a1a}
      #kfs-member-portal-modal .mpm-status-none{background:#1a1a1a;color:#888;border:1px solid #2a2a2a}
      #kfs-member-portal-modal .mpm-msg{
        font-size:13px;padding:10px 14px;border-radius:8px;margin-top:12px;display:none
      }
      #kfs-member-portal-modal .mpm-msg.ok{background:#0d1f0d;color:#4ade80;border:1px solid #1a3a1a}
      #kfs-member-portal-modal .mpm-msg.err{background:#1f0d0d;color:#ef4444;border:1px solid #3a1a1a}
      #kfs-member-portal-modal .spinner-sm{
        display:inline-block;width:16px;height:16px;border:2px solid #333;
        border-top-color:#888;border-radius:50%;animation:kfsSpin .7s linear infinite;vertical-align:middle;margin-right:6px
      }
      @keyframes kfsSpin{to{transform:rotate(360deg)}}
      #kfs-member-portal-modal .mpm-activity-row{
        display:flex;align-items:center;justify-content:space-between;gap:12px;
        padding:10px 0;border-bottom:1px solid #161616;font-size:12px
      }
      #kfs-member-portal-modal .mpm-activity-row:last-child{border-bottom:none}
      #kfs-member-portal-modal .mpm-activity-action{color:#e5e5e5;font-weight:600}
      #kfs-member-portal-modal .mpm-activity-meta{color:#666;margin-top:2px}
      #kfs-member-portal-modal .mpm-activity-time{color:#555;white-space:nowrap;text-align:right;flex-shrink:0}
      #kfs-member-portal-modal .mpm-method-pill{
        display:inline-block;padding:1px 7px;border-radius:10px;font-size:10px;
        font-weight:700;text-transform:uppercase;letter-spacing:.04em;margin-left:6px
      }
      #kfs-member-portal-modal .mpm-method-google{background:rgba(66,133,244,.15);color:#8ab4f8}
      #kfs-member-portal-modal .mpm-method-password{background:#1a1a1a;color:#777}
      #kfs-member-portal-modal .mpm-activity-toggle{
        font-size:12px;color:#818cf8;cursor:pointer;background:transparent;border:none;
        font-family:inherit;padding:0;font-weight:600
      }
      #kfs-member-portal-modal .mpm-activity-toggle:hover{text-decoration:underline}
    </style>
    <div class="mpm-card">
      <div id="mpm-inner"><div style="padding:60px;text-align:center;color:#444"><span class="spinner-sm"></span> Loading…</div></div>
    </div>`;

  overlay.addEventListener('click', e => { if (e.target === overlay) closeMemberPortalModal(); });
  document.addEventListener('keydown', _mpmEscListener = e => { if (e.key === 'Escape') closeMemberPortalModal(); });
  document.body.appendChild(overlay);

  // Fetch account data only — member data passed in directly
  let account = null;
  const memberId = member.id;
  try {
    account = await apiFetch(`/api/admin/members/${memberId}/account`);
  } catch(e) {}

  const hasAccount = account && account.username;
  const accStatus  = hasAccount ? account.account_status : null;
  const avatarEl   = member.photo
    ? `<div class="mpm-avatar"><img src="${member.photo}" alt="" /></div>`
    : `<div class="mpm-avatar">${(member.name||'?')[0].toUpperCase()}</div>`;

  const statusBadge = !hasAccount
    ? `<span class="mpm-status-tag mpm-status-none">No Account</span>`
    : accStatus === 'active'
      ? `<span class="mpm-status-tag mpm-status-active">● Active</span>`
      : `<span class="mpm-status-tag mpm-status-disabled">● Disabled</span>`;

  const roleOptions = ['President','Vice President','Core','Lead','Member','Advisor','Collaborator'].map(r =>
    `<option value="${r}" ${member.role===r?'selected':''}>${r}</option>`).join('');

  document.getElementById('mpm-inner').innerHTML = `
    <div class="mpm-header">
      ${avatarEl}
      <div>
        <div class="mpm-name">${member.name}</div>
        <div style="margin-top:6px;display:flex;gap:8px;align-items:center;flex-wrap:wrap">
          <span class="mpm-role-badge">${member.role||'Member'}</span>
          ${statusBadge}
        </div>
      </div>
      <button class="mpm-close" onclick="closeMemberPortalModal()">×</button>
    </div>
    <div class="mpm-body">

      <div class="mpm-section-label">Profile Info</div>
      <div class="mpm-grid">
        <div class="mpm-field">
          <label>Full Name</label>
          <input id="mpm-name" type="text" value="${(member.name||'').replace(/"/g,'&quot;')}" />
        </div>
        <div class="mpm-field">
          <label>Role</label>
          <select id="mpm-role">${roleOptions}</select>
        </div>
        <div class="mpm-field">
          <label>Batch</label>
          <input id="mpm-batch" type="text" value="${(member.batch||'').replace(/"/g,'&quot;')}" placeholder="e.g. 2024–28" />
        </div>
        <div class="mpm-field">
          <label>Domain</label>
          <input id="mpm-domain" type="text" value="${(member.domain||'').replace(/"/g,'&quot;')}" placeholder="e.g. Direction" />
        </div>
      </div>
      <div class="mpm-field">
        <label>Bio</label>
        <textarea id="mpm-bio" rows="3">${(member.bio||'').replace(/</g,'&lt;')}</textarea>
      </div>
      <div class="mpm-field">
        <label>Special Tag</label>
        <input id="mpm-special-tag" type="text" value="${(member.special_tag||'').replace(/"/g,'&quot;')}" placeholder="e.g. Founder" />
      </div>

      <div class="mpm-grid">
        <div class="mpm-field">
          <label>Email <span style="color:#555;text-transform:none;letter-spacing:0">(KIIT domain only)</span></label>
          <input id="mpm-email" type="email" value="${(member.email||'').replace(/"/g,'&quot;')}" placeholder="name@kiit.ac.in" />
        </div>
        <div class="mpm-field">
          <label>Mobile</label>
          <input id="mpm-mobile" type="tel" value="${(member.mobile||'').replace(/"/g,'&quot;')}" placeholder="+91 9XXXXXXXX0" />
        </div>
      </div>

      <div class="mpm-section-label">Portal Account</div>

      ${hasAccount ? `
      <div class="mpm-account-row">
        <div>
          <div class="mpm-account-label">Portal Access</div>
          <div class="mpm-account-sub">Username: <strong style="color:#ccc">${account.username}</strong> · 2FA: ${account.totp_enabled ? '<span style="color:#4ade80">On</span>' : '<span style="color:#f87171">Off</span>'}</div>
        </div>
        <label class="mpm-toggle" title="${accStatus==='active'?'Disable portal access':'Enable portal access'}">
          <input type="checkbox" id="mpm-portal-toggle" ${accStatus==='active'?'checked':''} />
          <div class="mpm-toggle-track"></div>
          <div class="mpm-toggle-thumb"></div>
        </label>
      </div>
      <div style="display:flex;gap:8px;flex-wrap:wrap">
        <button class="mpm-btn-secondary" style="font-size:12px;padding:8px 14px" onclick="mpmResetPassword('${memberId}')">Reset Password</button>
        <button class="mpm-btn-secondary" title="Resend the login credentials email" style="font-size:12px;padding:8px 14px" onclick="mpmResendPasswordEmail('${memberId}')">Resend Email</button>
        <button class="mpm-btn-secondary" style="font-size:12px;padding:8px 14px;color:#f87171;border-color:rgba(239,68,68,.3)" onclick="mpmClear2FA('${memberId}')">Clear 2FA</button>
      </div>

      <div class="mpm-section-label" style="display:flex;align-items:center;justify-content:space-between">
        <span>Login Activity</span>
        <button class="mpm-activity-toggle" id="mpm-activity-toggle" onclick="mpmLoadActivity('${memberId}')">Show</button>
      </div>
      <div id="mpm-activity-list" style="display:none"></div>
      ` : `
      <div class="mpm-account-row">
        <div>
          <div class="mpm-account-label">No portal account yet</div>
          <div class="mpm-account-sub">Create one to give this member portal access</div>
        </div>
        <button class="mpm-btn-secondary" style="font-size:12px;padding:8px 16px;background:rgba(99,102,241,.12);border-color:rgba(99,102,241,.3);color:#818cf8" onclick="mpmCreateAccount('${memberId}','${(member.name||'').replace(/'/g,"\\'")}')">Create Account</button>
      </div>`}

      <div id="mpm-msg" class="mpm-msg"></div>
    </div>
    <div class="mpm-actions">
      <button class="mpm-btn-secondary" onclick="closeMemberPortalModal()">Cancel</button>
      <button class="mpm-btn-save" id="mpm-save-btn" onclick="mpmSave('${memberId}')">Save Changes</button>
    </div>`;

  // Wire portal toggle change
  const toggle = document.getElementById('mpm-portal-toggle');
  if (toggle) {
    toggle.addEventListener('change', async () => {
      toggle.disabled = true;
      try {
        await apiFetch(`/api/admin/members/${memberId}/account/toggle-status`, 'POST');
        // Update status badge
        const newStatus = toggle.checked ? 'active' : 'disabled';
        const badgeEl = overlay.querySelector('.mpm-status-tag');
        if (badgeEl) {
          badgeEl.className = `mpm-status-tag ${toggle.checked ? 'mpm-status-active' : 'mpm-status-disabled'}`;
          badgeEl.textContent = toggle.checked ? '● Active' : '● Disabled';
        }
        mpmShowMsg('Portal access ' + (toggle.checked ? 'enabled' : 'disabled'), true);
        loadMemberAccounts(); // refresh accounts table in background
      } catch(e) {
        toggle.checked = !toggle.checked; // revert
        mpmShowMsg(e.message || 'Failed to toggle access', false);
      } finally { toggle.disabled = false; }
    });
  }
}

let _mpmEscListener = null;

function closeMemberPortalModal() {
  const el = document.getElementById('kfs-member-portal-modal');
  if (el) { el.style.opacity='0'; el.style.transform='scale(.97)'; el.style.transition='all .15s'; setTimeout(()=>el.remove(),150); }
  if (_mpmEscListener) { document.removeEventListener('keydown', _mpmEscListener); _mpmEscListener = null; }
}

function mpmShowMsg(msg, ok) {
  const el = document.getElementById('mpm-msg');
  if (!el) return;
  el.textContent = msg;
  el.className = 'mpm-msg ' + (ok ? 'ok' : 'err');
  el.style.display = 'block';
  if (ok) setTimeout(() => { el.style.display = 'none'; }, 3500);
}

async function mpmSave(memberId) {
  const btn = document.getElementById('mpm-save-btn');
  if (btn) { btn.disabled = true; btn.textContent = 'Saving…'; }
  const fd = new FormData();
  fd.append('name',        document.getElementById('mpm-name')?.value || '');
  fd.append('role',        document.getElementById('mpm-role')?.value || '');
  fd.append('batch',       document.getElementById('mpm-batch')?.value || '');
  fd.append('domain',      document.getElementById('mpm-domain')?.value || '');
  fd.append('bio',         document.getElementById('mpm-bio')?.value || '');
  fd.append('special_tag', document.getElementById('mpm-special-tag')?.value || '');
  fd.append('email',       document.getElementById('mpm-email')?.value || '');
  fd.append('mobile',      document.getElementById('mpm-mobile')?.value || '');
  try {
    const res = await fetch(`/api/admin/members/${memberId}`, {
      method: 'PUT', credentials: 'include',
      headers: { 'Authorization': 'Bearer ' + adminToken, 'X-CSRF-Token': _csrfToken || '' },
      body: fd,
    });
    if (!res.ok) { const e = await res.json().catch(()=>{}); throw new Error(e?.error || 'Save failed'); }
    const saved = await res.json();
    mpmShowMsg('Changes saved successfully', true);
    // Update cache + re-render with filters
    if (window._allAdminMembers) {
      const idx = window._allAdminMembers.findIndex(m => m.id === memberId);
      if (idx >= 0) window._allAdminMembers[idx] = { ...window._allAdminMembers[idx], ...saved };
      filterAdminMembers();
    }
    // Signal member portal to refresh
    localStorage.setItem('kfs_admin_data_change', Date.now().toString());
  } catch(e) {
    mpmShowMsg(e.message, false);
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = 'Save Changes'; }
  }
}

async function mpmResetPassword(memberId) {
  const memberEmail = document.getElementById('mpm-email')?.value?.trim() || '';
  const msg = memberEmail
    ? `Member will need to set a new password on next login.
       <div style="margin-top:10px;display:flex;align-items:flex-start;gap:8px;text-align:left">
         <input type="checkbox" id="mpm-reset-resend-email" checked style="margin-top:3px">
         <label for="mpm-reset-resend-email" style="font-size:13px;color:var(--grey);cursor:pointer">
           Also email the new temporary password to <strong>${memberEmail}</strong>
         </label>
       </div>`
    : 'Member will need to set a new password on next login. (No email saved — the temp password can\'t be sent automatically.)';

  if (!await kfsConfirm({ title: 'Reset Password?', msg, okLabel: 'Reset' })) return;
  const wantsResend = !!document.getElementById('mpm-reset-resend-email')?.checked;
  try {
    const res = await apiFetch(`/api/admin/members/${memberId}/account/reset-password`, 'POST');
    if (wantsResend && memberEmail && res?.tempPassword) {
      const sent = await apiFetch(`/api/admin/members/${memberId}/send-credentials`, 'POST', {
        toEmail: memberEmail, customPassword: res.tempPassword
      });
      mpmShowMsg(sent ? 'Password reset — new password emailed to member' : 'Password reset, but the email failed to send', !!sent);
    } else {
      mpmShowMsg('Password reset — member must change on next login', true);
    }
  } catch(e) { mpmShowMsg(e.message, false); }
}

// Resend the current credentials email without forcing a new password reset —
// handy when the reset already happened but the email bounced or was missed.
async function mpmResendPasswordEmail(memberId) {
  const memberEmail = document.getElementById('mpm-email')?.value?.trim() || '';
  if (!memberEmail) { mpmShowMsg('No email saved for this member', false); return; }
  if (!await kfsConfirm({ title: 'Resend Email?', msg: `Resend the login credentials email to <strong>${memberEmail}</strong>?`, okLabel: 'Resend' })) return;
  try {
    const sent = await apiFetch(`/api/admin/members/${memberId}/send-credentials`, 'POST', { toEmail: memberEmail });
    mpmShowMsg(sent ? 'Email resent' : 'Failed to resend email', !!sent);
  } catch(e) { mpmShowMsg(e.message, false); }
}

async function mpmClear2FA(memberId) {
  if (!await kfsConfirm({ title: 'Clear 2FA?', msg: 'Member will need to set up 2FA again on next login.', okLabel: 'Clear 2FA' })) return;
  try {
    await apiFetch(`/api/admin/members/${memberId}/account/force-2fa-reset`, 'POST');
    mpmShowMsg('2FA cleared', true);
    loadMemberAccounts();
  } catch(e) { mpmShowMsg(e.message, false); }
}

let _mpmActivityLoaded = false;

async function mpmLoadActivity(memberId) {
  const listEl = document.getElementById('mpm-activity-list');
  const toggleBtn = document.getElementById('mpm-activity-toggle');
  if (!listEl) return;

  // Toggle visibility if already loaded
  if (_mpmActivityLoaded) {
    const showing = listEl.style.display !== 'none';
    listEl.style.display = showing ? 'none' : 'block';
    if (toggleBtn) toggleBtn.textContent = showing ? 'Show' : 'Hide';
    return;
  }

  listEl.style.display = 'block';
  listEl.innerHTML = `<div style="padding:16px 0;text-align:center;color:#444;font-size:12px"><span class="spinner-sm"></span> Loading…</div>`;
  if (toggleBtn) { toggleBtn.textContent = 'Hide'; toggleBtn.disabled = true; }

  try {
    const logs = await apiFetch(`/api/admin/members/${memberId}/activity?limit=20`);
    _mpmActivityLoaded = true;
    if (!logs || !logs.length) {
      listEl.innerHTML = `<div style="padding:16px 0;text-align:center;color:#444;font-size:12px">No activity recorded yet.</div>`;
      return;
    }
    listEl.innerHTML = logs.map(l => {
      const methodPill = l.login_method
        ? `<span class="mpm-method-pill mpm-method-${l.login_method}">${l.login_method === 'google' ? 'Google' : 'Password'}</span>`
        : '';
      const deviceStr = l.device_info ? l.device_info.label : null;
      const metaParts = [l.ip_address || null, deviceStr].filter(Boolean);
      const actionLabel = (l.action || '').replace(/_/g, ' ');
      return `<div class="mpm-activity-row">
        <div>
          <div class="mpm-activity-action">${actionLabel}${methodPill}</div>
          ${metaParts.length ? `<div class="mpm-activity-meta">${metaParts.join(' · ')}</div>` : ''}
        </div>
        <div class="mpm-activity-time">${mpmRelativeTime(l.created_at)}</div>
      </div>`;
    }).join('');
  } catch (e) {
    listEl.innerHTML = `<div style="padding:16px 0;text-align:center;color:#ef4444;font-size:12px">Failed to load activity.</div>`;
  } finally {
    if (toggleBtn) toggleBtn.disabled = false;
  }
}

function mpmRelativeTime(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  const diffMs = Date.now() - d.getTime();
  const mins = Math.floor(diffMs / 60000);
  if (mins < 1) return 'just now';
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  const days = Math.floor(hrs / 24);
  if (days < 7) return `${days}d ago`;
  return d.toLocaleDateString('en-IN', { day: 'numeric', month: 'short', year: 'numeric' });
}

async function mpmCreateAccount(memberId, memberName) {
  closeMemberPortalModal();
  // openCreateMemberAccount handles confirmation, the actual create-account call,
  // the needs_contact_info gate, and the post-create "send credentials" flow —
  // calling it directly here avoids creating the account twice.
  openCreateMemberAccount(memberId, memberName);
}

async function toggleMemberAccountStatus(memberId, currentStatus) {
  const action = currentStatus === 'active' ? 'Disable' : 'Enable';
  const isDanger = currentStatus === 'active';
  const confirmed = await showConfirmModal(
    `${action} this member's portal account?`,
    null, null, action, 'Cancel', isDanger ? 'danger' : 'accent'
  );
  if (!confirmed) return;
  const result = await apiFetch(`/api/admin/members/${memberId}/account/toggle-status`, 'POST');
  if (result !== null) { loadMemberAccounts(); localStorage.setItem('kfs_admin_data_change', Date.now().toString()); }
}

async function resetMemberPassword(memberId, memberEmail) {
  const emailHint = memberEmail
    ? `<div style="margin-top:12px;display:flex;align-items:flex-start;gap:8px;text-align:left">
        <input type="checkbox" id="reset-pw-resend-email" checked style="margin-top:3px">
        <label for="reset-pw-resend-email" style="font-size:13px;color:var(--grey);cursor:pointer">
          Also email the new temporary password to <strong style="color:#f0f0f0">${memberEmail}</strong>
        </label>
      </div>`
    : `<div style="margin-top:12px;font-size:12px;color:#f87171">No email saved for this member — the temporary password won't be sent automatically. Use "Send Credentials" separately if needed.</div>`;

  showConfirmModal(
    `Force a password reset for this member? They will be required to set a new password on next login.${emailHint}`,
    async () => {
      const wantsResend = !!document.getElementById('reset-pw-resend-email')?.checked;
      const res = await apiFetch(`/api/admin/members/${memberId}/account/reset-password`, 'POST');
      if (!res) return;

      if (wantsResend && memberEmail && res.tempPassword) {
        const sent = await apiFetch(`/api/admin/members/${memberId}/send-credentials`, 'POST', {
          toEmail: memberEmail, customPassword: res.tempPassword
        });
        showToast(sent
          ? 'Password reset — new password emailed to member'
          : 'Password reset, but the email failed to send — use "Resend Email" to retry');
      } else {
        showToast('Password reset — member must change password on next login');
      }
      loadMemberAccounts();
    }
  );
}

// Standalone "resend" action — re-sends the current temp password email without
// forcing a new reset. Useful when the reset succeeded but the earlier email
// bounced, or the member says they never received it.
async function resendMemberPasswordEmail(memberId, memberEmail) {
  if (!memberEmail) { showToast('No email saved for this member', 'error'); return; }
  showConfirmModal(
    `Resend the login credentials email to <strong style="color:#f0f0f0">${memberEmail}</strong>?`,
    async () => {
      const sent = await apiFetch(`/api/admin/members/${memberId}/send-credentials`, 'POST', { toEmail: memberEmail });
      showToast(sent ? 'Email resent' : 'Failed to resend email', sent ? 'success' : 'error');
    },
    null, 'Resend', 'Cancel'
  );
}

async function forceMember2FAReset(memberId) {
  showConfirmModal('Clear 2FA for this member? They will be required to set up 2FA again on next login.', async () => {
    await apiFetch(`/api/admin/members/${memberId}/account/force-2fa-reset`, 'POST');
    showToast('2FA cleared');
    loadMemberAccounts();
  });
}

// ── Profile Changes ──────────────────────────────────────────────────────────

async function loadMemberProfileChanges(status = 'pending') {
  const tbody = document.getElementById('admin-member-profile-changes-tbody');
  tbody.innerHTML = `<tr><td colspan="5" style="text-align:center;padding:40px;color:var(--grey)">Loading…</td></tr>`;

  // Update filter button styles
  ['pending','approved','rejected'].forEach(s => {
    const btn = document.getElementById(`mp-filter-${s}`);
    if (!btn) return;
    if (s === status) {
      btn.className = 'btn btn-primary';
      btn.style.cssText = 'font-size:12px;padding:8px 16px;border-radius:20px';
    } else {
      btn.className = 'btn';
      btn.style.cssText = 'font-size:12px;padding:8px 16px;border-radius:20px;background:transparent;border:1px solid var(--border);color:var(--grey)';
    }
  });

  const data = await apiFetch(`/api/admin/member-profile-changes?status=${status}`);
  if (!data || !data.length) {
    tbody.innerHTML = `<tr><td colspan="5" style="text-align:center;padding:40px;color:var(--grey)">No ${status} profile changes.</td></tr>`;
    return;
  }
  tbody.innerHTML = data.map(r => {
    const changes = r.new_values ? Object.keys(r.new_values).join(', ') : '—';
    const date = new Date(r.created_at).toLocaleDateString('en-IN');
    const actions = status === 'pending'
      ? `<div class="action-btns">
          <button class="btn-sm" style="background:rgba(74,222,128,.1);color:#4ade80;border-color:#4ade8033" onclick="reviewMemberProfileChange(${r.id},'approved')">Approve</button>
          <button class="btn-sm" onclick="reviewMemberProfileChange(${r.id},'changes_requested')">Request Changes</button>
          <button class="btn-sm danger" onclick="reviewMemberProfileChange(${r.id},'rejected')">Reject</button>
        </div>`
      : `<span style="font-size:12px;color:var(--grey)">${r.reviewed_by || '—'}</span>`;
    return `<tr>
      <td style="font-weight:500">${r.members?.name || r.member_id}</td>
      <td style="color:var(--grey);font-size:12px">${date}</td>
      <td style="font-size:12px;color:var(--grey)">${changes}</td>
      <td><span class="tag ${r.status === 'approved' ? 'upcoming' : ''}">${r.status}</span></td>
      <td>${actions}</td>
    </tr>`;
  }).join('');
}

async function reviewMemberProfileChange(changeId, decision) {
  let notes = '';
  if (decision === 'rejected' || decision === 'changes_requested') {
    notes = prompt(decision === 'rejected' ? 'Reason for rejection (optional):' : 'What changes are needed?') || '';
  }
  const actionMap = { approved: 'approve', rejected: 'reject', changes_requested: 'request_changes' };
  const action = actionMap[decision] || decision;
  await apiFetch(`/api/admin/member-profile-changes/${changeId}/review`, 'POST', { action, notes });
  loadMemberProfileChanges('pending');
}

// ── Movie Submissions ────────────────────────────────────────────────────────

async function loadMemberMovieSubmissions(status = 'pending') {
  const tbody = document.getElementById('admin-member-movie-submissions-tbody');
  tbody.innerHTML = `<tr><td colspan="5" style="text-align:center;padding:40px;color:var(--grey)">Loading…</td></tr>`;

  // Update filter button styles
  ['pending','approved','rejected'].forEach(s => {
    const btn = document.getElementById(`ms-filter-${s}`);
    if (!btn) return;
    if (s === status) {
      btn.className = 'btn btn-primary';
      btn.style.cssText = 'font-size:12px;padding:8px 16px;border-radius:20px';
    } else {
      btn.className = 'btn';
      btn.style.cssText = 'font-size:12px;padding:8px 16px;border-radius:20px;background:transparent;border:1px solid var(--border);color:var(--grey)';
    }
  });

  const data = await apiFetch(`/api/admin/member-movie-submissions?status=${status}`);
  if (!data || !data.length) {
    tbody.innerHTML = `<tr><td colspan="5" style="text-align:center;padding:40px;color:var(--grey)">No ${status} movie submissions.</td></tr>`;
    return;
  }
  tbody.innerHTML = data.map(r => {
    const title = r.movie_data?.title || '—';
    const date = new Date(r.created_at).toLocaleDateString('en-IN');
    const actions = status === 'pending'
      ? `<div class="action-btns">
          <button class="btn-sm" style="background:rgba(74,222,128,.1);color:#4ade80;border-color:#4ade8033" onclick="reviewMemberMovieSubmission(${r.id},'approved')">Approve</button>
          <button class="btn-sm" onclick="reviewMemberMovieSubmission(${r.id},'changes_requested')">Request Changes</button>
          <button class="btn-sm danger" onclick="reviewMemberMovieSubmission(${r.id},'rejected')">Reject</button>
        </div>`
      : status === 'approved' && r.published_movie_id
      ? `<div class="action-btns"><button class="btn-sm" onclick="showAdminSection('movies');setTimeout(()=>{const row=document.querySelector('#admin-movies-tbody tr[data-id=\\'${r.published_movie_id}\\']');if(row){row.scrollIntoView({behavior:'smooth',block:'center'});row.style.outline='2px solid #4ade80';setTimeout(()=>row.style.outline='',2000);}},400)">Edit in Films →</button></div>`
      : `<span style="font-size:12px;color:var(--grey)">${r.reviewed_by || '—'}</span>`;
    return `<tr>
      <td style="font-weight:500">${r.members?.name || r.member_id}</td>
      <td style="font-weight:500">${title}</td>
      <td style="color:var(--grey);font-size:12px">${date}</td>
      <td><span class="tag ${r.status === 'approved' ? 'upcoming' : ''}">${r.status}</span></td>
      <td>${actions}</td>
    </tr>`;
  }).join('');
}

async function reviewMemberMovieSubmission(submissionId, decision) {
  let notes = '';
  if (decision === 'rejected' || decision === 'changes_requested') {
    notes = prompt(decision === 'rejected' ? 'Reason for rejection (optional):' : 'What changes are needed?') || '';
  }
  const actionMap = { approved: 'approve', rejected: 'reject', changes_requested: 'request_changes' };
  const action = actionMap[decision] || decision;
  const result = await apiFetch(`/api/admin/member-movie-submissions/${submissionId}/review`, 'POST', { action, notes });
  localStorage.setItem('kfs_admin_data_change', Date.now().toString()); // signal portal
  loadMemberMovieSubmissions('pending');
  // If approved, navigate to Films section and highlight the new film row
  if (action === 'approve') {
    const publishedId = result?.publishedMovieId;
    showAdminSection('movies');
    await loadAdminData('movies');
    if (publishedId) {
      setTimeout(() => {
        const row = document.querySelector(`#admin-movies-tbody tr[data-id="${publishedId}"]`);
        if (row) {
          row.scrollIntoView({ behavior: 'smooth', block: 'center' });
          row.style.outline = '2px solid #4ade80';
          row.style.background = 'rgba(74,222,128,0.06)';
          setTimeout(() => { row.style.outline = ''; row.style.background = ''; }, 3000);
        }
      }, 300);
    }
  }
}

// ── Work Edit Requests ────────────────────────────────────────────────────────

async function loadWorkEditRequests(status = 'pending') {
  const tbody = document.getElementById('admin-work-edit-requests-tbody');
  tbody.innerHTML = `<tr><td colspan="6" style="text-align:center;padding:40px;color:var(--grey)">Loading…</td></tr>`;

  ['pending','approved','rejected'].forEach(s => {
    const btn = document.getElementById(`wer-filter-${s}`);
    if (!btn) return;
    if (s === status) {
      btn.className = 'btn btn-primary';
      btn.style.cssText = 'font-size:12px;padding:8px 16px;border-radius:20px';
    } else {
      btn.className = 'btn';
      btn.style.cssText = 'font-size:12px;padding:8px 16px;border-radius:20px;background:transparent;border:1px solid var(--border);color:var(--grey)';
    }
  });

  const data = await apiFetch(`/api/admin/work-edit-requests?status=${status}`);
  if (!data || !data.length) {
    tbody.innerHTML = `<tr><td colspan="6" style="text-align:center;padding:40px;color:var(--grey)">No ${status} work edit requests.</td></tr>`;
    return;
  }
  tbody.innerHTML = data.map(r => {
    const date = new Date(r.created_at).toLocaleDateString('en-IN');
    const desc = r.description ? (r.description.length > 80 ? r.description.slice(0,80)+'…' : r.description) : '—';
    const actions = status === 'pending'
      ? `<div class="action-btns">
          <button class="btn-sm" style="background:rgba(74,222,128,.1);color:#4ade80;border-color:#4ade8033" onclick="reviewWorkEditRequest(${r.id},'approve')">Approve</button>
          <button class="btn-sm danger" onclick="reviewWorkEditRequest(${r.id},'reject')">Reject</button>
        </div>`
      : `<span style="font-size:12px;color:var(--grey)">${r.reviewed_by || '—'}</span>`;
    return `<tr>
      <td style="font-weight:500">${r.members?.name || r.member_id}</td>
      <td style="font-size:13px">${r.movie_title || r.movie_id}</td>
      <td style="font-size:12px;color:var(--grey);max-width:220px">${desc}</td>
      <td style="color:var(--grey);font-size:12px">${date}</td>
      <td><span class="tag ${r.status === 'approved' ? 'upcoming' : ''}">${r.status}</span></td>
      <td>${actions}</td>
    </tr>`;
  }).join('');
}

async function reviewWorkEditRequest(requestId, action) {
  let notes = '';
  if (action === 'reject') notes = prompt('Reason for rejection (optional):') || '';
  await apiFetch(`/api/admin/work-edit-requests/${requestId}/review`, 'POST', { action, notes });
  loadWorkEditRequests('pending');
}

// ── Grievances & Suggestions ────────────────────────────────────────────────

let _grievancesCache = [];

function _adminGrvTypeLabel(type) {
  if (type === 'suggestion') return '💡 Suggestion';
  if (type === 'grievance')  return '🚨 Grievance';
  return '💬 General';
}

async function loadAdminGrievances(status) {
  if (status === undefined) {
    const activeBtn = document.querySelector('#section-grievances .btn-primary[id^="grv-filter-"]');
    status = activeBtn ? activeBtn.id.replace('grv-filter-', '') : '';
  }
  const tbody = document.getElementById('admin-grievances-tbody');
  if (!tbody) return;
  tbody.innerHTML = `<tr><td colspan="6" style="text-align:center;padding:40px;color:var(--grey)">Loading…</td></tr>`;

  ['all', 'open', 'in_progress', 'resolved'].forEach(s => {
    const btn = document.getElementById(`grv-filter-${s}`);
    if (!btn) return;
    if (s === (status || 'all')) {
      btn.className = 'btn btn-primary';
      btn.style.cssText = 'font-size:12px;padding:8px 16px;border-radius:20px';
    } else {
      btn.className = 'btn';
      btn.style.cssText = 'font-size:12px;padding:8px 16px;border-radius:20px;background:transparent;border:1px solid var(--border);color:var(--grey)';
    }
  });

  const type = document.getElementById('grv-admin-type-filter')?.value || '';
  const params = new URLSearchParams();
  if (status && status !== 'all') params.set('status', status);
  if (type) params.set('type', type);

  const data = await apiFetch(`/api/admin/grievances?${params.toString()}`);
  _grievancesCache = data || [];
  if (!_grievancesCache.length) {
    tbody.innerHTML = `<tr><td colspan="6" style="text-align:center;padding:40px;color:var(--grey)">No grievances or suggestions found.</td></tr>`;
    return;
  }

  const statusColors = { open: '#fbbf24', in_progress: '#60a5fa', resolved: '#4ade80' };
  const statusLabels = { open: 'Open', in_progress: 'In Progress', resolved: 'Resolved' };

  tbody.innerHTML = _grievancesCache.map(g => {
    const date = new Date(g.created_at).toLocaleDateString('en-IN');
    const subj = g.subject && g.subject.length > 60 ? g.subject.slice(0, 60) + '…' : (g.subject || '—');
    const who = g.anonymous ? 'Anonymous' : (g.member_name || '—');
    const color = statusColors[g.status] || '#888';
    return `<tr>
      <td style="color:var(--grey);font-size:12px">${date}</td>
      <td style="font-weight:500">${escapeHtml(who)}</td>
      <td style="font-size:12px">${_adminGrvTypeLabel(g.type)}</td>
      <td style="font-size:13px;max-width:220px">${escapeHtml(subj)}</td>
      <td><span class="tag" style="border-color:${color};color:${color}">${statusLabels[g.status] || g.status}</span></td>
      <td><button class="btn-sm" onclick="openGrievanceModal('${g.id}')">View</button></td>
    </tr>`;
  }).join('');
}

function openGrievanceModal(id) {
  const g = _grievancesCache.find(x => String(x.id) === String(id));
  if (!g) return;
  document.getElementById('grievance-modal-id').value = g.id;
  document.getElementById('grievance-modal-member').textContent = g.anonymous ? 'Anonymous' : (g.member_name || '—');
  document.getElementById('grievance-modal-type').textContent = _adminGrvTypeLabel(g.type);
  document.getElementById('grievance-modal-subject').textContent = g.subject || '';
  document.getElementById('grievance-modal-body').textContent = g.body || '';
  document.getElementById('grievance-modal-status').value = g.status || 'open';
  document.getElementById('grievance-modal-note').value = g.admin_note || '';
  document.getElementById('grievance-modal').classList.add('open');
}

function closeGrievanceModal() {
  document.getElementById('grievance-modal').classList.remove('open');
}

async function saveGrievanceStatus() {
  const id = document.getElementById('grievance-modal-id').value;
  const status = document.getElementById('grievance-modal-status').value;
  const admin_note = document.getElementById('grievance-modal-note').value;
  const saveBtn = document.querySelector('#grievance-modal .btn-success');
  if (saveBtn) { saveBtn.disabled = true; saveBtn.textContent = 'Saving…'; }
  const result = await apiFetch(`/api/admin/grievances/${id}`, 'PATCH', { status, admin_note });
  if (saveBtn) { saveBtn.disabled = false; saveBtn.textContent = 'Save'; }
  if (result && result.success) {
    closeGrievanceModal();
    loadAdminGrievances();
  }
}

// ── SITE CREDITS ────────────────────────────────────────────────────────────

// ── Public Credits Page ──────────────────────────────────────────────────────
async function loadCreditsPage() {
  const grid = document.getElementById('credits-grid');
  if (!grid) return;
  try {
    const credits = await apiFetch('/api/credits').catch(() => []);
    const members = window._allMembersCache || await apiFetch('/api/members').catch(() => []);
    window._allMembersCache = members;

    if (!credits || !credits.length) {
      grid.innerHTML = '<p style="color:var(--grey);font-size:14px">No credits yet.</p>';
      return;
    }

    // Social icons (reuse member profile icons)
    const SICONS = {
      github:    `<svg width="12" height="12" viewBox="0 0 24 24" fill="currentColor" stroke="none"><path d="M12 2C6.477 2 2 6.484 2 12.021c0 4.428 2.865 8.184 6.839 9.504.5.092.682-.217.682-.482 0-.237-.008-.868-.013-1.703-2.782.605-3.369-1.342-3.369-1.342-.454-1.155-1.11-1.463-1.11-1.463-.908-.62.069-.608.069-.608 1.003.07 1.531 1.032 1.531 1.032.892 1.53 2.341 1.088 2.91.832.092-.647.35-1.088.636-1.338-2.22-.253-4.555-1.113-4.555-4.951 0-1.093.39-1.988 1.029-2.688-.103-.253-.446-1.272.098-2.65 0 0 .84-.27 2.75 1.026A9.564 9.564 0 0 1 12 6.844a9.59 9.59 0 0 1 2.504.337c1.909-1.296 2.747-1.027 2.747-1.027.546 1.379.202 2.398.1 2.651.64.7 1.028 1.595 1.028 2.688 0 3.848-2.339 4.695-4.566 4.943.359.309.678.92.678 1.855 0 1.338-.012 2.419-.012 2.747 0 .268.18.58.688.482A10.02 10.02 0 0 0 22 12.021C22 6.484 17.522 2 12 2z"/></svg>`,
      linkedin:  `<svg width="12" height="12" viewBox="0 0 24 24" fill="currentColor" stroke="none"><path d="M20.447 20.452h-3.554v-5.569c0-1.328-.027-3.037-1.852-3.037-1.853 0-2.136 1.445-2.136 2.939v5.667H9.351V9h3.414v1.561h.046c.477-.9 1.637-1.85 3.37-1.85 3.601 0 4.267 2.37 4.267 5.455v6.286zM5.337 7.433a2.062 2.062 0 0 1-2.063-2.065 2.064 2.064 0 1 1 2.063 2.065zm1.782 13.019H3.555V9h3.564v11.452zM22.225 0H1.771C.792 0 0 .774 0 1.729v20.542C0 23.227.792 24 1.771 24h20.451C23.2 24 24 23.227 24 22.271V1.729C24 .774 23.2 0 22.222 0h.003z"/></svg>`,
      instagram: `<svg width="12" height="12" viewBox="0 0 24 24" fill="currentColor" stroke="none"><path d="M12 2.163c3.204 0 3.584.012 4.85.07 3.252.148 4.771 1.691 4.919 4.919.058 1.265.069 1.645.069 4.849 0 3.205-.012 3.584-.069 4.849-.149 3.225-1.664 4.771-4.919 4.919-1.266.058-1.644.07-4.85.07-3.204 0-3.584-.012-4.849-.07-3.26-.149-4.771-1.699-4.919-4.92-.058-1.265-.07-1.644-.07-4.849 0-3.204.013-3.583.07-4.849.149-3.227 1.664-4.771 4.919-4.919 1.266-.057 1.645-.069 4.849-.069zM12 0C8.741 0 8.333.014 7.053.072 2.695.272.273 2.69.073 7.052.014 8.333 0 8.741 0 12c0 3.259.014 3.668.072 4.948.2 4.358 2.618 6.78 6.98 6.98C8.333 23.986 8.741 24 12 24c3.259 0 3.668-.014 4.948-.072 4.354-.2 6.782-2.618 6.979-6.98.059-1.28.073-1.689.073-4.948 0-3.259-.014-3.667-.072-4.947-.196-4.354-2.617-6.78-6.979-6.98C15.668.014 15.259 0 12 0zm0 5.838a6.162 6.162 0 1 0 0 12.324 6.162 6.162 0 0 0 0-12.324zM12 16a4 4 0 1 1 0-8 4 4 0 0 1 0 8zm6.406-11.845a1.44 1.44 0 1 0 0 2.881 1.44 1.44 0 0 0 0-2.881z"/></svg>`,
      twitter:   `<svg width="12" height="12" viewBox="0 0 24 24" fill="currentColor" stroke="none"><path d="M18.244 2.25h3.308l-7.227 8.26 8.502 11.24H16.17l-4.714-6.231-5.401 6.231H2.734l7.73-8.835L2.054 2.25H8.08l4.253 5.622 5.911-5.622zm-1.161 17.52h1.833L7.084 4.126H5.117z"/></svg>`,
      youtube:   `<svg width="12" height="12" viewBox="0 0 24 24" fill="currentColor" stroke="none"><path d="M23.498 6.186a3.016 3.016 0 0 0-2.122-2.136C19.505 3.545 12 3.545 12 3.545s-7.505 0-9.377.505A3.017 3.017 0 0 0 .502 6.186C0 8.07 0 12 0 12s0 3.93.502 5.814a3.016 3.016 0 0 0 2.122 2.136c1.871.505 9.376.505 9.376.505s7.505 0 9.377-.505a3.015 3.015 0 0 0 2.122-2.136C24 15.93 24 12 24 12s0-3.93-.502-5.814zM9.545 15.568V8.432L15.818 12l-6.273 3.568z"/></svg>`,
      website:   `<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M2 12h20M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10A15.3 15.3 0 0 1 12 2z"/></svg>`,
    };

    const ROLE_CLASS = {
      'Lead': 'role-lead', 'Developer': 'role-developer', 'Frontend': 'role-developer',
      'Backend': 'role-developer', 'DevOps': 'role-developer',
      'Designer': 'role-designer', 'Security Tester': 'role-security',
      'Tester': 'role-tester', 'Ideator': 'role-ideator', 'Content': 'role-ideator',
    };

    function safeSocialUrl(url) {
      if (!url) return '';
      try { const u = new URL(url); return (u.protocol==='https:'||u.protocol==='http:') ? u.href : ''; } catch { return ''; }
    }

    function buildSocialLinks(member) {
      if (!member) return '';
      const links = [];
      const keys = { instagram:'Instagram', github:'GitHub', linkedin:'LinkedIn', twitter:'X', youtube:'YouTube', website:'Portfolio' };
      Object.entries(keys).forEach(([k, label]) => {
        let val = member[k];
        if (!val) return;
        val = val.trim();
        if (k==='instagram'&&!val.startsWith('http')) val=`https://instagram.com/${val.replace(/^@+/,'')}`;
        if (k==='github'&&!val.startsWith('http')) val=`https://github.com/${val.replace(/^@+/,'')}`;
        if (k==='twitter'&&!val.startsWith('http')) val=`https://x.com/${val.replace(/^@+/,'')}`;
        const safe = safeSocialUrl(val);
        if (!safe) return;
        links.push(`<a class="credit-social-link" href="${safe}" target="_blank" rel="noopener noreferrer">${SICONS[k]} ${label}</a>`);
      });
      return links.join('');
    }

    grid.innerHTML = credits.map(c => {
      // Find matched member for social links
      const member = c.member_id ? members.find(m => String(m.id) === String(c.member_id)) : null;
      const photo = c.member_photo || (member && member.photo);
      const photoHtml = photo
        ? `<img class="credit-photo" src="${photo}" alt="${c.member_name}">`
        : `<div class="credit-photo-placeholder"><svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="8" r="4"/><path d="M4 20c0-4 3.6-7 8-7s8 3 8 7"/></svg></div>`;
      const roles = (Array.isArray(c.credit_roles) ? c.credit_roles : (c.credit_roles ? JSON.parse(c.credit_roles) : []));
      const roleTags = roles.map(r => `<span class="credit-role-tag ${ROLE_CLASS[r]||''}">${r}</span>`).join('');
      const socials = buildSocialLinks(member);
      return `<div class="credit-card" ${member ? `style="cursor:pointer" onclick="navigate('members');setTimeout(()=>openMemberProfileById('${c.member_id}'),400)"` : ''}>
        ${photoHtml}
        <div class="credit-name">${c.member_name}</div>
        ${roleTags ? `<div class="credit-roles">${roleTags}</div>` : ''}
        ${c.description ? `<p class="credit-desc">${c.description}</p>` : ''}
        ${socials ? `<div class="credit-socials">${socials}</div>` : ''}
      </div>`;
    }).join('');
  } catch(e) {
    console.error('[credits]', e);
    if (grid) grid.innerHTML = '<p style="color:var(--grey)">Could not load credits.</p>';
  }
}

// ── Admin Credits ────────────────────────────────────────────────────────────
let _editingCreditId = null;

async function loadAdminCredits() {
  const tbody = document.getElementById('admin-credits-tbody');
  if (!tbody) return;
  tbody.innerHTML = '<tr><td colspan="4" class="loading">Loading…</td></tr>';
  try {
    const credits = await apiFetch('/api/admin/credits');
    if (!credits || !credits.length) {
      tbody.innerHTML = '<tr><td colspan="4" style="color:var(--grey);font-size:13px;padding:20px">No credits yet. Add the first person.</td></tr>';
      return;
    }
    tbody.innerHTML = credits.map(c => {
      const roles = Array.isArray(c.credit_roles) ? c.credit_roles : (c.credit_roles ? JSON.parse(c.credit_roles) : []);
      const rolesPillsHtml = roles.map(r => `<span class="credit-role-pill-sm">${r}</span>`).join('');
      const photoHtml = c.member_photo
        ? `<img class="credit-member-thumb" src="${c.member_photo}" alt="${c.member_name}">`
        : `<div class="credit-member-thumb-ph"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="8" r="4"/><path d="M4 20c0-4 3.6-7 8-7s8 3 8 7"/></svg></div>`;
      return `<tr>
        <td>
          <div class="credit-member-preview">
            ${photoHtml}
            <div>
              <div style="font-weight:600;font-size:14px">${c.member_name}</div>
              ${c.member_id ? '<div style="font-size:11px;color:var(--grey)">Linked member</div>' : ''}
            </div>
          </div>
        </td>
        <td><div class="credit-role-pills">${rolesPillsHtml || '<span style="color:var(--grey);font-size:12px">—</span>'}</div></td>
        <td style="max-width:200px;font-size:13px;color:var(--grey)">${c.description ? c.description.slice(0,80)+(c.description.length>80?'…':'') : '—'}</td>
        <td>
          <div class="action-btns">
            <button class="btn-sm" onclick="openCreditModal(${JSON.stringify(c).replace(/"/g,'&quot;')})">Edit</button>
            <button class="btn-sm danger" onclick="deleteCredit(${c.id})">Delete</button>
          </div>
        </td>
      </tr>`;
    }).join('');
  } catch(e) {
    console.error('[admin/credits]', e);
    tbody.innerHTML = '<tr><td colspan="4" style="color:var(--grey)">Error loading credits.</td></tr>';
  }
}

function openCreditModal(existing) {
  _editingCreditId = null;
  // Reset form
  document.getElementById('credit-member-search').value = '';
  document.getElementById('credit-member-id').value = '';
  document.getElementById('credit-member-photo-url').value = '';
  document.getElementById('credit-member-name-val').value = '';
  document.getElementById('credit-name').value = '';
  document.getElementById('credit-description').value = '';
  document.getElementById('credit-sort-order').value = '';
  document.getElementById('credit-selected-member').style.display = 'none';
  document.querySelectorAll('#credit-roles-picker input[type=checkbox]').forEach(cb => cb.checked = false);
  document.getElementById('credit-modal-title').textContent = 'Add Credit';

  if (existing && typeof existing === 'object') {
    _editingCreditId = existing.id;
    document.getElementById('credit-modal-title').textContent = 'Edit Credit';
    document.getElementById('credit-name').value = existing.member_name || '';
    document.getElementById('credit-description').value = existing.description || '';
    document.getElementById('credit-sort-order').value = existing.sort_order || '';
    if (existing.member_id) {
      document.getElementById('credit-member-id').value = existing.member_id;
      document.getElementById('credit-member-photo-url').value = existing.member_photo || '';
      document.getElementById('credit-member-name-val').value = existing.member_name || '';
      showSelectedCreditMember({ id: existing.member_id, name: existing.member_name, photo: existing.member_photo, role: '' });
    }
    const roles = Array.isArray(existing.credit_roles) ? existing.credit_roles : (existing.credit_roles ? JSON.parse(existing.credit_roles) : []);
    document.querySelectorAll('#credit-roles-picker input[type=checkbox]').forEach(cb => {
      cb.checked = roles.includes(cb.value);
    });
  }

  document.getElementById('credit-modal').classList.add('open');
  initCreditMemberSearch();
}

function closeCreditModal() {
  document.getElementById('credit-modal').classList.remove('open');
  document.getElementById('credit-member-dropdown').style.display = 'none';
}

function showSelectedCreditMember(m) {
  const wrap = document.getElementById('credit-selected-member');
  const thumbEl = document.getElementById('credit-sel-thumb');
  document.getElementById('credit-sel-name').textContent = m.name;
  document.getElementById('credit-sel-role').textContent = m.role || '';
  thumbEl.innerHTML = m.photo
    ? `<img src="${m.photo}" style="width:36px;height:36px;border-radius:8px;object-fit:cover;border:1px solid var(--border)">`
    : `<div style="width:36px;height:36px;border-radius:8px;background:rgba(255,255,255,.05);border:1px solid var(--border);display:flex;align-items:center;justify-content:center;color:var(--grey)"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="8" r="4"/><path d="M4 20c0-4 3.6-7 8-7s8 3 8 7"/></svg></div>`;
  wrap.style.display = 'flex';
  if (!document.getElementById('credit-name').value) {
    document.getElementById('credit-name').value = m.name;
  }
  document.getElementById('credit-member-id').value = m.id;
  document.getElementById('credit-member-photo-url').value = m.photo || '';
  document.getElementById('credit-member-name-val').value = m.name;
  document.getElementById('credit-member-search').value = '';
  document.getElementById('credit-member-dropdown').style.display = 'none';
}

function clearCreditMember() {
  document.getElementById('credit-member-id').value = '';
  document.getElementById('credit-member-photo-url').value = '';
  document.getElementById('credit-member-name-val').value = '';
  document.getElementById('credit-selected-member').style.display = 'none';
}

function initCreditMemberSearch() {
  const input = document.getElementById('credit-member-search');
  const dropdown = document.getElementById('credit-member-dropdown');
  if (input._creditsInited) return;
  input._creditsInited = true;

  input.addEventListener('input', async () => {
    const q = input.value.trim().toLowerCase();
    if (!q) { dropdown.style.display = 'none'; return; }
    const members = window._allMembersCache || await apiFetch('/api/members').catch(() => []);
    window._allMembersCache = members;
    const matches = members.filter(m => m.name.toLowerCase().includes(q)).slice(0, 8);
    if (!matches.length) { dropdown.innerHTML = '<div style="padding:12px 16px;font-size:13px;color:var(--grey)">No members found</div>'; dropdown.style.display = 'block'; return; }
    dropdown.innerHTML = matches.map(m => `
      <div class="credit-member-dropdown-item" style="display:flex;align-items:center;gap:10px;padding:10px 14px;cursor:pointer;transition:background .15s;border-radius:8px" onmouseover="this.style.background='rgba(255,255,255,.04)'" onmouseout="this.style.background=''" onmousedown="event.preventDefault();showSelectedCreditMember(${JSON.stringify({id:m.id,name:m.name,photo:m.photo||'',role:m.role||''}).replace(/"/g,'&quot;')})">
        ${m.photo ? `<img src="${m.photo}" style="width:30px;height:30px;border-radius:6px;object-fit:cover;filter:grayscale(100%)">` : `<div style="width:30px;height:30px;border-radius:6px;background:rgba(255,255,255,.05);display:flex;align-items:center;justify-content:center"><svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="8" r="4"/><path d="M4 20c0-4 3.6-7 8-7s8 3 8 7"/></svg></div>`}
        <div><div style="font-size:13px;font-weight:600">${m.name}</div><div style="font-size:11px;color:var(--grey)">${m.role||''}</div></div>
      </div>
    `).join('');
    dropdown.style.display = 'block';
  });

  input.addEventListener('blur', () => setTimeout(() => { dropdown.style.display = 'none'; }, 150));
}

async function saveCredit() {
  const btn = document.getElementById('save-credit-btn');
  const name = document.getElementById('credit-name').value.trim();
  if (!name) { showToast('Please enter a display name.', 'error'); return; }
  const roles = Array.from(document.querySelectorAll('#credit-roles-picker input[type=checkbox]:checked')).map(cb => cb.value);
  const payload = {
    member_id: document.getElementById('credit-member-id').value || null,
    member_name: name,
    member_photo: document.getElementById('credit-member-photo-url').value || null,
    credit_roles: roles,
    description: document.getElementById('credit-description').value.trim() || null,
    sort_order: parseInt(document.getElementById('credit-sort-order').value) || 99,
  };
  btn.textContent = 'Saving…';
  btn.disabled = true;
  try {
    if (_editingCreditId) {
      await apiFetch(`/api/admin/credits/${_editingCreditId}`, 'PUT', payload);
    } else {
      await apiFetch('/api/admin/credits', 'POST', payload);
    }
    closeCreditModal();
    loadAdminCredits();
  } catch(e) {
    alert('Failed to save credit. Please try again.');
  } finally {
    btn.textContent = 'Save';
    btn.disabled = false;
  }
}

async function deleteCredit(id) {
  if (!confirm('Remove this person from credits?')) return;
  try {
    await apiFetch(`/api/admin/credits/${id}`, 'DELETE');
    loadAdminCredits();
  } catch(e) {
    alert('Failed to delete credit. Please try again.');
  }
}

// ═══════════════════════════════════════════════════════════════════════════
// Public Studio Wall — index.html client
// Reads from /api/studio/* (no auth). Interactions nudge to /Social-Strand.
// ═══════════════════════════════════════════════════════════════════════════

const PSW = {
  feedPage:      1,
  feedTag:       null,
  feedExhausted: false,
  feedLoading:   false,
  tagTimer:      null,
};

// ── Helpers ──────────────────────────────────────────────────────────────────

function pswEsc(s) {
  return String(s ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

function pswFmt(n) {
  const v = Number(n) || 0;
  if (v >= 1_000_000) return (v/1_000_000).toFixed(1).replace(/\.0$/,'')+'M';
  if (v >= 1000)      return (v/1000).toFixed(1).replace(/\.0$/,'')+'k';
  return String(v);
}

function pswTime(ts) {
  const diff = Date.now() - new Date(ts).getTime();
  const m = Math.floor(diff/60000);
  if (m < 1)  return 'just now';
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(m/60);
  if (h < 24) return `${h}h ago`;
  const d = Math.floor(h/24);
  if (d < 30) return `${d}d ago`;
  return new Date(ts).toLocaleDateString('en-GB', { month:'short', year:'numeric' });
}

function pswAvatar(name, photo, size = 28) {
  if (photo) {
    return `<img src="${pswEsc(photo)}" alt="${pswEsc(name)}" style="width:${size}px;height:${size}px;border-radius:50%;object-fit:cover;flex-shrink:0;background:#1a1a1a">`;
  }
  const initials = (name||'?').split(' ').map(w=>w[0]).join('').slice(0,2).toUpperCase();
  return `<div style="width:${size}px;height:${size}px;border-radius:50%;background:#1e1e1e;border:1px solid #2a2a2a;display:flex;align-items:center;justify-content:center;font-size:${Math.round(size*.35)}px;font-weight:600;color:#666;flex-shrink:0">${pswEsc(initials)}</div>`;
}

function pswEmbedUrl(url, provider) {
  if (!url) return null;
  try {
    const u = new URL(url);
    if (provider === 'youtube' || u.hostname.includes('youtube') || u.hostname.includes('youtu.be')) {
      const vid = u.searchParams.get('v') || u.pathname.split('/').pop();
      return `https://www.youtube.com/embed/${vid}?rel=0&modestbranding=1`;
    }
    if (provider === 'vimeo' || u.hostname.includes('vimeo')) {
      return `https://player.vimeo.com/video/${u.pathname.split('/').pop()}?title=0&byline=0&portrait=0`;
    }
  } catch {}
  return null;
}

const PSW_ICONS = {
  eye:     `<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>`,
  heart:   `<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20.84 4.61a5.5 5.5 0 0 0-7.78 0L12 5.67l-1.06-1.06a5.5 5.5 0 0 0-7.78 7.78l1.06 1.06L12 21.23l7.78-7.78 1.06-1.06a5.5 5.5 0 0 0 0-7.78z"/></svg>`,
  comment: `<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/></svg>`,
  play:    `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="5 3 19 12 5 21 5 3"/></svg>`,
  user:    `<svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="8" r="4"/><path d="M4 20c0-4 3.6-7 8-7s8 3 8 7"/></svg>`,
  pin:     `<svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 10c0 7-9 13-9 13s-9-6-9-13a9 9 0 0 1 18 0z"/><circle cx="12" cy="10" r="3"/></svg>`,
};

const PSW_REACTIONS = [
  { type:'wow',        label:'Wow',        icon:`<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M8 14s1.5 2 4 2 4-2 4-2"/><line x1="9" y1="9" x2="9.01" y2="9"/><line x1="15" y1="9" x2="15.01" y2="9"/></svg>` },
  { type:'inspiring',  label:'Inspiring',  icon:`<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/></svg>` },
  { type:'fire',       label:'Fire',       icon:`<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M8.5 14.5A2.5 2.5 0 0011 12c0-1.38-.5-2-1-3-1.072-2.143-.224-4.054 2-6 .5 2.5 2 4.9 4 6.5 2 1.6 3 3.5 3 5.5a7 7 0 01-7 7 7 7 0 01-4.5-1.5c1-.5 1.5-1 1-2z"/></svg>` },
  { type:'mind_blown', label:'Mind Blown', icon:`<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 8v4"/><path d="M12 16h.01"/></svg>` },
];

// ── Feed card — Instagram-style ───────────────────────────────────────────────

function pswFeedCard(p) {
  const author   = p.members || {};
  const hasImage = !!p.cover_image;
  const hasVideo = !!p.video_url;
  const postType = p.post_type || (hasImage ? 'image' : hasVideo ? 'video' : 'text');

  // Avatar inner — photo or initials
  const avatarInner = author.photo
    ? `<img src="${pswEsc(author.photo)}" alt="${pswEsc(author.name)}" style="width:100%;height:100%;border-radius:50%;object-fit:cover;display:block;">`
    : `<div style="width:100%;height:100%;border-radius:50%;background:#1e1e1e;display:flex;align-items:center;justify-content:center;font-size:14px;font-weight:700;color:#666;">${pswEsc((author.name||'?').split(' ').map(w=>w[0]).join('').slice(0,2).toUpperCase())}</div>`;

  // Media section
  let mediaHtml = '';
  if (hasImage) {
    mediaHtml = `<div class="psw-ig-img-wrap"><img src="${pswEsc(p.cover_image)}" alt="" class="psw-ig-img" loading="lazy"></div>`;
  } else if (hasVideo) {
    const embedUrl = pswEmbedUrl(p.video_url, p.video_provider);
    if (embedUrl) {
      mediaHtml = `<div class="psw-ig-img-wrap" style="position:relative;padding-bottom:56.25%;background:#000;"><iframe src="${pswEsc(embedUrl)}" allowfullscreen loading="lazy" style="position:absolute;inset:0;width:100%;height:100%;border:none;"></iframe></div>`;
    } else {
      mediaHtml = `<div class="psw-ig-img-wrap" style="aspect-ratio:16/9;display:flex;align-items:center;justify-content:center;">${PSW_ICONS.play}</div>`;
    }
  } else if (p.description) {
    mediaHtml = `<div class="psw-ig-text-bg"><div class="psw-ig-text-content">${pswEsc(p.description)}</div></div>`;
  }

  // Caption
  let captionHtml = '';
  if (hasImage || hasVideo) {
    const captionBody = [p.title, p.description].filter(Boolean).join(' · ');
    if (captionBody) captionHtml = `<div class="psw-ig-caption"><span class="psw-ig-caption-author">${pswEsc(author.name||'Member')}</span> <span class="psw-ig-caption-text">${pswEsc(captionBody)}</span></div>`;
  } else if (postType !== 'text' && p.title) {
    captionHtml = `<div class="psw-ig-caption"><span class="psw-ig-caption-author">${pswEsc(author.name||'Member')}</span> <span class="psw-ig-caption-text">${pswEsc(p.title)}</span></div>`;
  }

  const tagsHtml = p.tags?.length
    ? `<div class="psw-ig-tags">${p.tags.map(t=>`<span class="psw-ig-tag">#${pswEsc(t)}</span>`).join(' ')}</div>` : '';

  const commentsHtml = p.comments_count > 0
    ? `<div class="psw-ig-view-comments" onclick="pswOpenDetail('${pswEsc(p.id)}')">${p.comments_count === 1 ? 'View 1 comment' : `View all ${pswFmt(p.comments_count)} comments`}</div>` : '';

  const likesHtml = p.reactions_count > 0
    ? `<div class="psw-ig-likes">${pswFmt(p.reactions_count)} like${p.reactions_count !== 1 ? 's' : ''}</div>` : '';

  return `<article class="psw-ig-post" data-project-id="${pswEsc(p.id)}">
    <div class="psw-ig-header">
      <div class="psw-ig-avatar-ring">
        <div class="psw-ig-avatar-inner">${avatarInner}</div>
      </div>
      <div class="psw-ig-author-block">
        <div class="psw-ig-author-name">${pswEsc(author.name||'Member')}</div>
        <div class="psw-ig-post-time">${pswTime(p.created_at)}</div>
      </div>
      <button class="psw-ig-options" onclick="pswOpenDetail('${pswEsc(p.id)}')" title="More">
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="12" cy="5" r="1"/><circle cx="12" cy="12" r="1"/><circle cx="12" cy="19" r="1"/></svg>
      </button>
    </div>

    ${mediaHtml}

    <div class="psw-ig-actions">
      <button class="psw-ig-btn" onclick="pswShowAuthNudge()" title="Like">
        <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20.84 4.61a5.5 5.5 0 0 0-7.78 0L12 5.67l-1.06-1.06a5.5 5.5 0 0 0-7.78 7.78l1.06 1.06L12 21.23l7.78-7.78 1.06-1.06a5.5 5.5 0 0 0 0-7.78z"/></svg>
      </button>
      <button class="psw-ig-btn" onclick="pswOpenDetail('${pswEsc(p.id)}')" title="Comment">
        <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/></svg>
      </button>
    </div>

    ${likesHtml}
    ${captionHtml}
    ${tagsHtml}
    ${commentsHtml}
    <div class="psw-ig-sign-in"><a href="/Social-Strand">Sign in</a> to like and comment.</div>
    <div class="psw-ig-timestamp">${pswTime(p.created_at)}</div>
  </article>`;
}

// ── Feed load ─────────────────────────────────────────────────────────────────

async function loadStudio(reset = false) {
  if (!reset) { reset = true; } // first call always resets
  const grid = document.getElementById('psw-feed');
  if (!grid) return;

  if (PSW.feedLoading) return;
  PSW.feedLoading = true;

  if (reset) {
    PSW.feedPage = 1;
    PSW.feedExhausted = false;
    grid.innerHTML = '<div class="psw-loading">Loading…</div>';
  }

  try {
    let url = `/api/studio/feed?page=${PSW.feedPage}`;
    if (PSW.feedTag) url += `&tag=${encodeURIComponent(PSW.feedTag)}`;
    const resp = await apiFetch(url);
    const data  = resp.feed || resp || [];
    const hasMore = resp.has_more ?? (data.length === 20);

    if (reset) grid.innerHTML = '';

    if (!data.length && PSW.feedPage === 1) {
      grid.innerHTML = `<div class="psw-empty"><div class="psw-empty-icon">${PSW_ICONS.heart}</div><div class="psw-empty-title">Nothing here yet</div><div class="psw-empty-sub">Members haven't posted any work yet.</div></div>`;
      const btn = document.getElementById('psw-load-more-btn');
      if (btn) btn.style.display = 'none';
      return;
    }

    if (!hasMore) {
      PSW.feedExhausted = true;
      const btn = document.getElementById('psw-load-more-btn');
      if (btn) btn.style.display = 'none';
    } else {
      const btn = document.getElementById('psw-load-more-btn');
      if (btn) btn.style.display = '';
    }

    grid.insertAdjacentHTML('beforeend', data.map(pswFeedCard).join(''));
    PSW.feedPage++;
  } catch (e) {
    if (grid) grid.innerHTML = `<div class="psw-empty"><div class="psw-empty-title">Could not load posts</div><button class="btn btn-secondary" onclick="loadStudio()" style="margin-top:12px;border-radius:8px;font-size:13px;padding:8px 18px">Retry</button></div>`;
  } finally {
    PSW.feedLoading = false;
  }
}

function pswLoadMore() {
  if (PSW.feedExhausted || PSW.feedLoading) return;
  pswLoadMoreInner();
}

async function pswLoadMoreInner() {
  const grid = document.getElementById('psw-feed');
  if (!grid || PSW.feedLoading) return;
  PSW.feedLoading = true;
  try {
    let url = `/api/studio/feed?page=${PSW.feedPage}`;
    if (PSW.feedTag) url += `&tag=${encodeURIComponent(PSW.feedTag)}`;
    const resp  = await apiFetch(url);
    const data  = resp.feed || resp || [];
    const hasMore = resp.has_more ?? (data.length === 20);
    if (!hasMore) {
      PSW.feedExhausted = true;
      const btn = document.getElementById('psw-load-more-btn');
      if (btn) btn.style.display = 'none';
    }
    grid.insertAdjacentHTML('beforeend', data.map(pswFeedCard).join(''));
    PSW.feedPage++;
  } catch {}
  finally { PSW.feedLoading = false; }
}

// ── Detail modal ──────────────────────────────────────────────────────────────

async function pswOpenDetail(projectId) {
  const overlay = document.getElementById('psw-detail-overlay');
  const body    = document.getElementById('psw-detail-body');
  if (!overlay || !body) return;
  body.innerHTML = '<div class="psw-loading" style="padding:60px 0;text-align:center">Loading…</div>';
  overlay.style.display = 'flex';
  document.body.style.overflow = 'hidden';

  try {
    const [p, cResp] = await Promise.all([
      apiFetch(`/api/studio/projects/${projectId}`),
      apiFetch(`/api/studio/projects/${projectId}/comments`),
    ]);
    const author   = p.members || {};
    const collabs  = (p.project_collaborators||[]).map(c=>c.members).filter(Boolean);
    const comments = cResp.comments || cResp || [];
    const embedUrl = pswEmbedUrl(p.video_url, p.video_provider);

    body.innerHTML = `
      ${p.cover_image && !embedUrl ? `<img src="${pswEsc(p.cover_image)}" alt="${pswEsc(p.title)}" class="psw-detail-cover">` : ''}
      ${embedUrl ? `<div class="psw-detail-video-wrap"><iframe src="${pswEsc(embedUrl)}" allowfullscreen loading="lazy"></iframe></div>` : ''}
      <div class="psw-detail-content">
        <div class="psw-detail-author-row">
          ${pswAvatar(author.name, author.photo, 34)}
          <div>
            <div class="psw-detail-author-name">${pswEsc(author.name||'Member')}</div>
            ${author.role ? `<div class="psw-detail-author-role">${pswEsc(author.role)}</div>` : ''}
          </div>
          ${p.domain ? `<span class="psw-detail-domain-pill" style="margin-left:auto">${pswEsc(p.domain)}</span>` : ''}
        </div>
        <div class="psw-detail-title">${pswEsc(p.title)}</div>
        ${p.description ? `<div class="psw-detail-desc">${pswEsc(p.description)}</div>` : ''}
        <div class="psw-detail-meta">
          <span class="psw-detail-stat">${PSW_ICONS.eye}&nbsp;${pswFmt(p.views_count)}</span>
          <span class="psw-detail-stat">${PSW_ICONS.heart}&nbsp;${pswFmt(p.reactions_count)}</span>
          <span class="psw-detail-stat">${PSW_ICONS.comment}&nbsp;${pswFmt(p.comments_count)}</span>
          <button id="psw-share-btn" class="psw-share-btn" style="margin-left:auto;display:flex;align-items:center;gap:5px;background:none;border:1px solid #333;color:#aaa;font-size:12px;padding:5px 12px;border-radius:20px;cursor:pointer;transition:border-color .2s,color .2s" onmouseover="this.style.borderColor='#666';this.style.color='#fff'" onmouseout="this.style.borderColor='#333';this.style.color='#aaa'"><svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="18" cy="5" r="3"/><circle cx="6" cy="12" r="3"/><circle cx="18" cy="19" r="3"/><line x1="8.59" y1="13.51" x2="15.42" y2="17.49"/><line x1="15.41" y1="6.51" x2="8.59" y2="10.49"/></svg> Share</button>
        </div>
        ${p.tags?.length ? `<div class="psw-detail-tags">${p.tags.map(t=>`<span class="psw-tag">${pswEsc(t)}</span>`).join('')}</div>` : ''}
        ${collabs.length ? `
          <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:18px">
            <span style="font-size:11px;color:var(--grey);text-transform:uppercase;letter-spacing:.07em">${PSW_ICONS.user}&nbsp;With</span>
            ${collabs.map(c=>`<span style="display:flex;align-items:center;gap:6px;font-size:12px;color:#bbb">${pswAvatar(c.name,c.photo,20)}&nbsp;${pswEsc(c.name)}</span>`).join('')}
          </div>` : ''}

        <!-- Reaction gate — visible but locked for guests -->
        <div class="psw-rxn-gate">
          <div class="psw-rxn-gate-label">React to this post</div>
          ${PSW_REACTIONS.map(r=>`<button class="psw-rxn-ghost" onclick="pswShowAuthNudge()" title="${pswEsc(r.label)}">${r.icon}<span style="font-size:11px">${pswEsc(r.label)}</span></button>`).join('')}
        </div>

        <div class="psw-comments-section">
          <div class="psw-comments-title">Comments (${p.comments_count||0})</div>
          <!-- Comment input gate -->
          <div class="psw-comment-gate" style="margin-bottom:20px">
            <a href="/Social-Strand">Join Social Strand</a> to leave a comment.
          </div>
          <div id="psw-comments-list">${pswRenderComments(comments)}</div>
        </div>
      </div>`;

    // Shareable, crawlable URL — canonical format: /social-strand/:username/:postid
    // Server has a matching SSR route that injects OG tags for link previews.
    const usernameSlug = (author.name || 'member').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
    const shareUrl = `/social-strand/${usernameSlug}/${p.id}`;
    history.pushState({ page: 'strand-detail', id: p.id }, '', shareUrl);
    window._currentStudioProjectId = p.id;
    const studioDesc = p.description
      ? p.description.slice(0, 155)
      : `${p.title} — work by ${author.name || 'a KFS member'} on the KFS Social Strand.`;
    updateMetaTags({
      title: p.title,
      description: studioDesc,
      image: `/og/studio/${p.id}`,
      url: shareUrl,
    });
    injectPageSchema({
      "@context": "https://schema.org",
      "@type": "CreativeWork",
      "name": p.title,
      "description": studioDesc,
      "image": `https://kiitfilmsociety.in/og/studio/${p.id}`,
      "url": `https://kiitfilmsociety.in${shareUrl}`,
      "creator": { "@type": "Person", "name": author.name || "KFS member" },
      "dateCreated": p.created_at || undefined,
      "publisher": {
        "@type": "Organization",
        "name": "KFS — KIIT Film Society",
        "logo": { "@type": "ImageObject", "url": "https://kiitfilmsociety.in/images/kfs-logo.png" }
      }
    });

    // Wire up Share button
    const shareBtn = document.getElementById('psw-share-btn');
    if (shareBtn) {
      shareBtn.onclick = async () => {
        const fullUrl = `https://kiitfilmsociety.in${shareUrl}`;
        try {
          if (navigator.share) {
            await navigator.share({ title: p.title, url: fullUrl });
          } else {
            await navigator.clipboard.writeText(fullUrl);
            shareBtn.textContent = 'Link copied!';
            setTimeout(() => { shareBtn.innerHTML = `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="18" cy="5" r="3"/><circle cx="6" cy="12" r="3"/><circle cx="18" cy="19" r="3"/><line x1="8.59" y1="13.51" x2="15.42" y2="17.49"/><line x1="15.41" y1="6.51" x2="8.59" y2="10.49"/></svg> Share`; }, 2000);
          }
        } catch(e) {
          // fallback: select from a temp input
          const inp = document.createElement('input');
          inp.value = fullUrl; document.body.appendChild(inp);
          inp.select(); document.execCommand('copy'); document.body.removeChild(inp);
          shareBtn.textContent = 'Link copied!';
          setTimeout(() => { shareBtn.innerHTML = `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="18" cy="5" r="3"/><circle cx="6" cy="12" r="3"/><circle cx="18" cy="19" r="3"/><line x1="8.59" y1="13.51" x2="15.42" y2="17.49"/><line x1="15.41" y1="6.51" x2="8.59" y2="10.49"/></svg> Share`; }, 2000);
        }
      };
    }
  } catch (e) {
    body.innerHTML = `<div style="padding:48px;text-align:center;color:var(--grey);font-size:14px">${pswEsc(e.message)}</div>`;
  }
}

function pswRenderComments(comments) {
  if (!comments.length) return `<div style="color:var(--grey);font-size:13px;padding:8px 0">No comments yet.</div>`;

  function renderOne(c, nested = false) {
    const a = c.members || {};
    return `<div class="psw-comment ${nested ? 'psw-comment-nested' : ''}">
      <div class="psw-comment-header">
        ${pswAvatar(a.name, a.photo, 22)}
        <span class="psw-comment-author">${pswEsc(a.name||'Member')}</span>
        <span class="psw-comment-time">${pswTime(c.created_at)}</span>
        ${c.is_pinned ? `<span class="psw-pin-badge">${PSW_ICONS.pin}&nbsp;Pinned</span>` : ''}
      </div>
      <div class="psw-comment-body">${pswEsc(c.body)}</div>
      ${(c.replies||[]).map(r=>renderOne(r,true)).join('')}
    </div>`;
  }

  return comments.map(c => renderOne(c, false)).join('');
}

function pswCloseDetail() {
  const o = document.getElementById('psw-detail-overlay');
  if (o) o.style.display = 'none';
  document.body.style.overflow = '';
  // Only touch history/meta if we actually pushed a detail state (avoids
  // clobbering the URL if this is ever called while no detail is open).
  if (window._currentStudioProjectId) {
    window._currentStudioProjectId = null;
    history.pushState({ page: 'strand' }, '', '/social-strand');
    updateMetaTags({
      title: 'KIIT Film Society',
      description: 'Official KIIT Film Society — a student-run collective passionate about cinema, filmmaking, storytelling, screenings, and creative collaboration.',
      image: '/images/og-banner.png',
      url: '/social-strand',
    });
    removePageSchema();
  }
}

function pswShowAuthNudge() {
  const n = document.getElementById('psw-auth-nudge');
  if (n) n.style.display = 'flex';
}

// ── Init: wire controls when the page is shown ────────────────────────────────

(function initPublicStudio() {
  // Escape key closes detail or nudge
  document.addEventListener('keydown', e => {
    if (e.key !== 'Escape') return;
    const nudge  = document.getElementById('psw-auth-nudge');
    const detail = document.getElementById('psw-detail-overlay');
    if (nudge  && nudge.style.display  === 'flex') { nudge.style.display = 'none'; return; }
    if (detail && detail.style.display === 'flex') { pswCloseDetail(); }
  });

  // Load More button
  const loadMoreBtn = document.getElementById('psw-load-more-btn');
  if (loadMoreBtn) loadMoreBtn.addEventListener('click', pswLoadMore);

  // Tag filter debounce
  const tagInput = document.getElementById('psw-tag-filter');
  if (tagInput) {
    tagInput.addEventListener('input', e => {
      clearTimeout(PSW.tagTimer);
      PSW.tagTimer = setTimeout(() => {
        PSW.feedTag = e.target.value.trim().toLowerCase() || null;
        loadStudio(true);
      }, 400);
    });
  }
})();

// ─────────────────────────────────────────────────────────────────────────────
// SECTION: Content Moderation — Admin Panel JS
// Covers: reports inbox, resolve modal, admin post creation, temp suspend
// ─────────────────────────────────────────────────────────────────────────────

// ── Moderation sidebar badge ─────────────────────────────────────────────────
async function loadModerationBadge() {
  if (!adminToken) return; // token not yet hydrated from refresh cookie — skip
  try {
    const r = await fetch('/api/admin/reports/count', {
      credentials: 'include',
      headers: { 'Authorization': 'Bearer ' + adminToken }
    });
    if (!r.ok) return; // 401/403 — silently skip, don't surface an error
    const { count } = await r.json();
    const badge = document.getElementById('moderation-badge');
    if (!badge) return;
    if (count > 0) {
      badge.textContent = count;
      badge.style.display = 'inline';
    } else {
      badge.style.display = 'none';
    }
  } catch {}
}


// ── Tab switching ────────────────────────────────────────────────────────────
function modTab(tab) {
  const panels = ['reports', 'posts', 'admin-posts', 'ban-appeals'];
  panels.forEach(t => {
    const el = document.getElementById('mod-' + t + '-panel');
    const btn = document.getElementById('mod-tab-' + t);
    if (!el || !btn) return;
    if (t === tab) {
      el.style.display = '';
      btn.className = 'btn btn-primary';
      btn.style.cssText = 'font-size:12px;padding:8px 18px;border-radius:20px';
    } else {
      el.style.display = 'none';
      btn.className = 'btn';
      btn.style.cssText = 'font-size:12px;padding:8px 18px;border-radius:20px;background:transparent;border:1px solid var(--border);color:var(--grey)';
    }
  });
  if (tab === 'reports') loadModReports();
  if (tab === 'posts') loadModPosts();
  if (tab === 'admin-posts') loadAdminPosts();
  if (tab === 'ban-appeals') loadBanAppeals();
}

// ── Strand Posts moderation (browse + delete any post/comment, no report needed) ──
async function loadModPosts() {
  if (!adminToken) return;
  const status = document.getElementById('mod-posts-status')?.value || 'published';
  const tbody = document.getElementById('mod-posts-tbody');
  if (!tbody) return;
  tbody.innerHTML = '<tr><td colspan="6" style="text-align:center;padding:24px;color:var(--grey)">Loading…</td></tr>';
  document.getElementById('mod-posts-comments-wrap').style.display = 'none';

  try {
    const r = await fetch(`/api/admin/wall/projects?status=${status}`, {
      credentials: 'include',
      headers: { 'Authorization': 'Bearer ' + adminToken }
    });
    if (!r.ok) {
      tbody.innerHTML = '<tr><td colspan="6" style="text-align:center;padding:24px;color:var(--red,#e53e3e)">Failed to load posts.</td></tr>';
      return;
    }
    const data = await r.json();
    if (!Array.isArray(data) || data.length === 0) {
      tbody.innerHTML = '<tr><td colspan="6" style="text-align:center;padding:24px;color:var(--grey)">No posts found.</td></tr>';
      return;
    }
    tbody.innerHTML = data.map(p => {
      const date = new Date(p.created_at).toLocaleDateString('en-IN', { day: 'numeric', month: 'short' });
      const author = p.members?.name || 'Member';
      const toggleLabel = status === 'published' ? 'Hide' : 'Restore';
      const toggleStatus = status === 'published' ? 'hidden' : 'published';
      return `<tr>
        <td style="white-space:nowrap">${date}</td>
        <td style="max-width:220px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${escHtml(p.title || '')}">${escHtml(p.title || '(untitled)')}</td>
        <td>${escHtml(author)}</td>
        <td>${p.views_count || 0}</td>
        <td>${p.comments_count || 0}</td>
        <td>
          <div style="display:flex;gap:6px;flex-wrap:wrap">
            <button onclick="viewModPostComments('${p.id}', ${JSON.stringify(p.title || '(untitled)').replace(/"/g, '&quot;')})" class="btn-sm" style="font-size:11px;padding:4px 10px;background:transparent;border:1px solid var(--border);color:var(--grey)">Comments</button>
            <button onclick="modTogglePostStatus('${p.id}', '${toggleStatus}')" class="btn-sm" style="font-size:11px;padding:4px 10px;background:transparent;border:1px solid var(--border);color:var(--grey)">${toggleLabel}</button>
            <button onclick="modDeletePost('${p.id}')" class="btn-sm" style="font-size:11px;padding:4px 10px;background:rgba(229,62,62,.12);color:#e53e3e;border-color:#e53e3e33">Delete</button>
          </div>
        </td>
      </tr>`;
    }).join('');
  } catch (e) {
    tbody.innerHTML = '<tr><td colspan="6" style="text-align:center;padding:24px;color:var(--red,#e53e3e)">Failed to load posts.</td></tr>';
  }
}

async function modTogglePostStatus(id, newStatus) {
  try {
    const r = await fetch(`/api/admin/wall/projects/${id}`, {
      method: 'PATCH',
      credentials: 'include',
      headers: { 'Authorization': 'Bearer ' + adminToken, 'Content-Type': 'application/json', 'X-CSRF-Token': _csrfToken || '' },
      body: JSON.stringify({ status: newStatus })
    });
    if (!r.ok) { const d = await r.json().catch(() => ({})); alert(d.error || 'Failed to update post.'); return; }
    loadModPosts();
  } catch { alert('Failed to update post.'); }
}

async function modDeletePost(id) {
  if (!confirm('Permanently delete this post? This cannot be undone.')) return;
  try {
    const r = await fetch(`/api/admin/wall/projects/${id}`, {
      method: 'DELETE',
      credentials: 'include',
      headers: { 'Authorization': 'Bearer ' + adminToken, 'X-CSRF-Token': _csrfToken || '' }
    });
    if (!r.ok) { const d = await r.json().catch(() => ({})); alert(d.error || 'Failed to delete post.'); return; }
    loadModPosts();
  } catch { alert('Failed to delete post.'); }
}

async function viewModPostComments(projectId, title) {
  const wrap  = document.getElementById('mod-posts-comments-wrap');
  const tbody = document.getElementById('mod-posts-comments-tbody');
  document.getElementById('mod-posts-comments-title').textContent = title || '';
  wrap.style.display = '';
  tbody.innerHTML = '<tr><td colspan="4" style="text-align:center;padding:20px;color:var(--grey)">Loading…</td></tr>';
  try {
    const r = await fetch(`/api/admin/wall/projects/${projectId}/comments`, {
      credentials: 'include',
      headers: { 'Authorization': 'Bearer ' + adminToken }
    });
    if (!r.ok) {
      tbody.innerHTML = '<tr><td colspan="4" style="text-align:center;padding:20px;color:var(--red,#e53e3e)">Failed to load comments.</td></tr>';
      return;
    }
    const data = await r.json();
    if (!Array.isArray(data) || data.length === 0) {
      tbody.innerHTML = '<tr><td colspan="4" style="text-align:center;padding:20px;color:var(--grey)">No comments on this post.</td></tr>';
      return;
    }
    tbody.innerHTML = data.map(c => {
      const date = new Date(c.created_at).toLocaleDateString('en-IN', { day: 'numeric', month: 'short' });
      const name = c.members?.name || 'Member';
      return `<tr>
        <td style="white-space:nowrap">${date}</td>
        <td>${escHtml(name)}</td>
        <td style="max-width:280px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${escHtml(c.body || '')}">${escHtml(c.body || '')}</td>
        <td><button onclick="modDeleteComment('${c.id}', '${projectId}', ${JSON.stringify(title || '').replace(/"/g, '&quot;')})" class="btn-sm" style="font-size:11px;padding:4px 10px;background:rgba(229,62,62,.12);color:#e53e3e;border-color:#e53e3e33">Delete</button></td>
      </tr>`;
    }).join('');
  } catch {
    tbody.innerHTML = '<tr><td colspan="4" style="text-align:center;padding:20px;color:var(--red,#e53e3e)">Failed to load comments.</td></tr>';
  }
}

async function modDeleteComment(commentId, projectId, title) {
  if (!confirm('Delete this comment?')) return;
  try {
    const r = await fetch(`/api/admin/wall/comments/${commentId}`, {
      method: 'DELETE',
      credentials: 'include',
      headers: { 'Authorization': 'Bearer ' + adminToken, 'X-CSRF-Token': _csrfToken || '' }
    });
    if (!r.ok) { const d = await r.json().catch(() => ({})); alert(d.error || 'Failed to delete comment.'); return; }
    viewModPostComments(projectId, title);
    loadModPosts();
  } catch { alert('Failed to delete comment.'); }
}

// ── Load reports ─────────────────────────────────────────────────────────────
async function loadModReports() {
  if (!adminToken) return; // token not yet hydrated from refresh cookie — skip
  const status = document.getElementById('mod-report-status')?.value || 'pending';
  const type   = document.getElementById('mod-report-type')?.value   || '';
  const tbody  = document.getElementById('mod-reports-tbody');
  if (!tbody) return;
  tbody.innerHTML = '<tr><td colspan="6" style="text-align:center;padding:24px;color:var(--grey)">Loading…</td></tr>';

  try {
    const url = `/api/admin/reports?status=${status}${type ? '&type=' + type : ''}`;
    const r = await fetch(url, {
      credentials: 'include',
      headers: { 'Authorization': 'Bearer ' + adminToken }
    });
    if (r.status === 403) {
      tbody.innerHTML = '<tr><td colspan="6" style="text-align:center;padding:24px;color:var(--grey)">Reports inbox is restricted to master admins.</td></tr>';
      return;
    }
    if (!r.ok) {
      const d = await r.json().catch(() => ({}));
      tbody.innerHTML = `<tr><td colspan="6" style="text-align:center;padding:24px;color:var(--red,#e53e3e)">Failed to load reports: ${escHtml(d.error || 'Unknown error')}</td></tr>`;
      return;
    }
    const data = await r.json();
    if (!Array.isArray(data) || data.length === 0) {
      tbody.innerHTML = '<tr><td colspan="6" style="text-align:center;padding:24px;color:var(--grey)">No reports found.</td></tr>';
      return;
    }

    tbody.innerHTML = data.map(rep => {
      const date = new Date(rep.created_at).toLocaleDateString('en-IN', { day:'numeric', month:'short' });
      const reporterName = rep.reporter?.name || 'Unknown';
      const preview = buildReportPreview(rep);
      const affected = getReportAffectedMember(rep);
      const typeBadge = { post: '📝 Post', dm: '💬 DM', comment: '🗨️ Comment' }[rep.content_type] || rep.content_type;
      const reviewArgs = `'${rep.id}','${rep.content_type}','${rep.content_id}',${JSON.stringify(preview).replace(/"/g,'&quot;')},${affected ? `'${affected.id}',${JSON.stringify(affected.name).replace(/"/g,'&quot;')}` : 'null,null'}`;
      const actionsBtns = status === 'pending'
        ? `<div style="display:flex;gap:6px;flex-wrap:wrap">
            <button onclick="openModResolveModal(${reviewArgs})" class="btn-sm btn-success" style="font-size:11px;padding:4px 10px">Review</button>
            <button onclick="quickDismissReport('${rep.id}')" class="btn-sm" style="font-size:11px;padding:4px 10px;background:transparent;border:1px solid var(--border);color:var(--grey)">Dismiss</button>
            ${rep.content_type === 'dm' && rep.snapshot?.link_id ? `<button onclick="viewDmConv('${rep.snapshot.link_id}')" class="btn-sm" style="font-size:11px;padding:4px 10px;background:transparent;border:1px solid var(--border);color:var(--grey)">View DM</button>` : ''}
            ${affected ? `<button onclick="openSuspendModal('${affected.id}')" class="btn-sm" style="font-size:11px;padding:4px 10px;background:rgba(229,62,62,.12);color:#e53e3e;border-color:#e53e3e33">Suspend</button>` : ''}
           </div>`
        : `<span style="font-size:11px;color:var(--grey)">${rep.reviewed_by || '—'} · ${rep.reviewed_at ? new Date(rep.reviewed_at).toLocaleDateString('en-IN') : ''}</span>`;

      return `<tr>
        <td style="white-space:nowrap">${date}</td>
        <td>${escHtml(reporterName)}</td>
        <td>${typeBadge}</td>
        <td style="max-width:180px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${escHtml(rep.reason)}">${escHtml(rep.reason)}</td>
        <td style="max-width:200px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:12px;color:var(--grey)" title="${escHtml(preview)}">${escHtml(preview)}</td>
        <td>${actionsBtns}</td>
      </tr>`;
    }).join('');
  } catch(e) {
    tbody.innerHTML = '<tr><td colspan="6" style="text-align:center;padding:24px;color:var(--red,#e53e3e)">Failed to load reports.</td></tr>';
  }
}

function buildReportPreview(rep) {
  if (!rep.snapshot) return '(content unavailable)';
  if (rep.content_type === 'post') {
    if (rep.snapshot.deleted_at) return '[deleted]';
    return rep.snapshot.title || rep.snapshot.description?.slice(0, 60) || '(no preview)';
  }
  if (rep.content_type === 'dm') return rep.snapshot.body?.slice(0, 80) || '(empty)';
  if (rep.content_type === 'comment') return rep.snapshot.body?.slice(0, 80) || '(empty)';
  return '(no preview)';
}

// Extracts { id, name } of the member who actually generated/owns the reported
// content (i.e. who an admin would want to suspend), from the snapshot shape
// returned by GET /api/admin/reports. Shape differs per content_type.
function getReportAffectedMember(rep) {
  if (!rep.snapshot) return null;
  if (rep.content_type === 'post' || rep.content_type === 'comment' || rep.content_type === 'group_message') {
    const m = rep.snapshot.members;
    return m?.id ? { id: m.id, name: m.name || 'Member' } : null;
  }
  if (rep.content_type === 'dm') {
    // actor_id is who sent the offending DM; fall back to member_id (recipient) only if absent
    const id = rep.snapshot.actor_id || rep.snapshot.member_id;
    const name = rep.snapshot.actor_name || 'Member';
    return id ? { id, name } : null;
  }
  if (rep.content_type === 'member') {
    return rep.snapshot.id ? { id: rep.snapshot.id, name: rep.snapshot.name || 'Member' } : null;
  }
  return null;
}

function escHtml(s) {
  return String(s || '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

// ── Resolve modal ────────────────────────────────────────────────────────────
function openModResolveModal(reportId, contentType, contentId, preview, affectedMemberId, affectedMemberName) {
  document.getElementById('mod-resolve-report-id').value  = reportId;
  document.getElementById('mod-resolve-content-type').value = contentType;
  document.getElementById('mod-resolve-content-id').value  = contentId;
  document.getElementById('mod-resolve-preview').textContent = preview || '(no preview available)';
  document.getElementById('mod-resolve-note').value = '';
  document.getElementById('mod-resolve-action').value = 'reviewed';
  // Rebuild hide/delete checkboxes for this content_type FIRST — a DM report
  // only renders the "delete" checkbox (no "hide"), so if the previous report
  // reviewed was a DM, document.getElementById('mod-resolve-hide') would be
  // null at this point and throw, silently aborting the whole function before
  // the modal ever opened. Build the markup before touching .checked.
  const contentActions = document.getElementById('mod-resolve-content-actions');
  if (contentType === 'dm') {
    contentActions.innerHTML = '<label style="font-size:12px;display:flex;align-items:center;gap:8px"><input type="checkbox" id="mod-resolve-delete"> Remove this DM (marks it as removed by admin)</label>';
  } else {
    contentActions.innerHTML = `
      <label style="font-size:12px;display:flex;align-items:center;gap:8px;margin-bottom:8px"><input type="checkbox" id="mod-resolve-hide"> Hide content (unpublish, reversible)</label>
      <label style="font-size:12px;display:flex;align-items:center;gap:8px"><input type="checkbox" id="mod-resolve-delete"> Delete content permanently</label>`;
  }
  const hideCb = document.getElementById('mod-resolve-hide');
  if (hideCb) hideCb.checked = false;
  document.getElementById('mod-resolve-delete').checked = false;
  // Suspend-while-reviewing convenience row — only shown when we know who to suspend.
  const suspendRow = document.getElementById('mod-resolve-suspend-row');
  if (suspendRow) {
    if (affectedMemberId) {
      suspendRow.style.display = '';
      suspendRow.innerHTML = `<button type="button" class="btn-sm" style="background:rgba(229,62,62,.12);color:#e53e3e;border-color:#e53e3e33" onclick="openSuspendModal('${affectedMemberId}')">Suspend ${escHtml(affectedMemberName || 'member')}</button>`;
    } else {
      suspendRow.style.display = 'none';
      suspendRow.innerHTML = '';
    }
  }
  document.getElementById('mod-resolve-modal').classList.add('active');
}

function closeModResolveModal() {
  document.getElementById('mod-resolve-modal').classList.remove('active');
}

async function submitModResolve() {
  const reportId    = document.getElementById('mod-resolve-report-id').value;
  const action      = document.getElementById('mod-resolve-action').value;
  const note        = document.getElementById('mod-resolve-note').value;
  const hideContent = document.getElementById('mod-resolve-hide')?.checked   || false;
  const delContent  = document.getElementById('mod-resolve-delete')?.checked || false;

  try {
    const r = await fetch(`/api/admin/reports/${reportId}/resolve`, {
      method: 'POST',
      credentials: 'include',
      headers: { 'Authorization': 'Bearer ' + adminToken, 'Content-Type': 'application/json', 'X-CSRF-Token': _csrfToken || '' },
      body: JSON.stringify({ action, admin_note: note, hide_content: hideContent, delete_content: delContent }),
    });
    const d = await r.json();
    if (!r.ok) { alert(d.error || 'Failed to resolve report'); return; }
    closeModResolveModal();
    loadModReports();
    loadModerationBadge();
  } catch { alert('Network error. Please try again.'); }
}

async function quickDismissReport(reportId) {
  if (!confirm('Dismiss this report with no action?')) return;
  try {
    const r = await fetch(`/api/admin/reports/${reportId}/resolve`, {
      method: 'POST',
      credentials: 'include',
      headers: { 'Authorization': 'Bearer ' + adminToken, 'Content-Type': 'application/json', 'X-CSRF-Token': _csrfToken || '' },
      body: JSON.stringify({ action: 'dismissed' }),
    });
    if (!r.ok) { const d = await r.json(); alert(d.error || 'Error'); return; }
    loadModReports();
    loadModerationBadge();
  } catch { alert('Network error'); }
}

// ── View DM conversation (admin) ─────────────────────────────────────────────
// NOTE: DMs are end-to-end encrypted (E2EE). The bodies stored in the DB are
// AES-GCM ciphertext — admins cannot decrypt them. Plaintext is only available
// when a member explicitly reports a specific message via the E2EE report flow
// (the reporter's client decrypts locally and submits the plaintext to the
// /api/admin/e2ee/report-decrypt endpoint, visible in the Reports tab).
async function viewDmConv(convKey) {
  const modal = document.getElementById('mod-dm-modal');
  const msgBox = document.getElementById('mod-dm-messages');
  const membersBox = document.getElementById('mod-dm-members');
  msgBox.innerHTML = '<div style="color:var(--grey);font-size:13px;text-align:center;padding:16px">Loading…</div>';
  membersBox.textContent = '';
  modal.classList.add('active');

  try {
    const r = await fetch(`/api/admin/moderation/dm/${convKey}`, {
      credentials: 'include',
      headers: { 'Authorization': 'Bearer ' + adminToken }
    });
    const data = await r.json();
    if (!r.ok) { msgBox.innerHTML = `<div style="color:#e53e3e;font-size:13px">${escHtml(data.error || 'Failed')}</div>`; return; }

    const memberList = Object.values(data.members || {}).join(' ↔ ');
    membersBox.textContent = `Conversation between: ${memberList}`;

    if (!data.messages?.length) {
      msgBox.innerHTML = '<div style="color:var(--grey);font-size:13px;text-align:center;padding:16px">No messages found.</div>';
      return;
    }

    // Check if first message body looks like E2EE ciphertext (base64:base64 format)
    const looksEncrypted = /^[A-Za-z0-9+/]+=*:[A-Za-z0-9+/]+=*$/.test(data.messages[0]?.body || '');
    const e2eeWarning = looksEncrypted
      ? `<div style="background:#1a1a1a;border:1px solid #2a2a2a;border-radius:8px;padding:10px 14px;margin-bottom:12px;font-size:12px;color:#888">
          ⚠️ <strong style="color:#f5f5f5">E2EE messages</strong> — DMs are end-to-end encrypted. The content below is ciphertext that cannot be read here.
          To view a reported message's content, use the <strong style="color:#f5f5f5">Reports tab</strong> where the member submitted decrypted content via the report flow.
         </div>`
      : '';

    msgBox.innerHTML = e2eeWarning + data.messages.map(m => {
      const name = m.sender_name || 'Unknown';
      const time = new Date(m.sent_at).toLocaleTimeString('en-IN', { hour: '2-digit', minute: '2-digit' });
      const date = new Date(m.sent_at).toLocaleDateString('en-IN', { day: 'numeric', month: 'short' });
      const bodyDisplay = looksEncrypted
        ? '<em style="color:#555;font-size:12px">[encrypted]</em>'
        : `<div style="font-size:13px;white-space:pre-wrap">${escHtml(m.body)}</div>`;
      return `<div style="background:var(--surface,#1a1a1a);border-radius:10px;padding:10px 12px">
        <div style="font-size:11px;color:var(--grey);margin-bottom:4px">${escHtml(name)} · ${date} ${time}</div>
        ${bodyDisplay}
      </div>`;
    }).join('');
    msgBox.scrollTop = msgBox.scrollHeight;
  } catch { msgBox.innerHTML = '<div style="color:#e53e3e;font-size:13px">Network error</div>'; }
}

// ── Admin posts ──────────────────────────────────────────────────────────────
async function loadAdminPosts() {
  const tbody = document.getElementById('mod-admin-posts-tbody');
  if (!tbody) return;
  tbody.innerHTML = '<tr><td colspan="5" style="text-align:center;padding:24px;color:var(--grey)">Loading…</td></tr>';
  try {
    const r = await fetch('/api/admin/wall/admin-posts', {
      credentials: 'include',
      headers: { 'Authorization': 'Bearer ' + adminToken }
    });
    const posts = await r.json();
    if (!posts.length) { tbody.innerHTML = '<tr><td colspan="5" style="text-align:center;padding:24px;color:var(--grey)">No KFS posts yet.</td></tr>'; return; }
    tbody.innerHTML = posts.map(p => {
      const date = new Date(p.created_at).toLocaleDateString('en-IN', { day: 'numeric', month: 'short', year: 'numeric' });
      return `<tr>
        <td style="white-space:nowrap">${date}</td>
        <td style="max-width:240px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${escHtml(p.title)}</td>
        <td>${p.views_count || 0}</td>
        <td>${p.reactions_count || 0}</td>
        <td><button onclick="deleteAdminPost('${p.id}')" class="btn-sm" style="font-size:11px;padding:4px 10px;background:#e53e3e;color:#fff;border:none;border-radius:6px">Delete</button></td>
      </tr>`;
    }).join('');
  } catch {
    tbody.innerHTML = '<tr><td colspan="5" style="text-align:center;padding:24px;color:#e53e3e">Failed to load.</td></tr>';
  }
}

async function createAdminPost() {
  const title = document.getElementById('mod-ap-title')?.value.trim();
  const body  = document.getElementById('mod-ap-body')?.value.trim();
  const image = document.getElementById('mod-ap-image')?.value.trim();
  const tagsRaw = document.getElementById('mod-ap-tags')?.value.trim();
  const msg   = document.getElementById('mod-ap-msg');

  if (!title || !body) { if (msg) { msg.textContent = 'Title and body are required.'; msg.style.color = '#e53e3e'; } return; }
  const tags = tagsRaw ? tagsRaw.split(',').map(t => t.trim()).filter(Boolean) : [];

  if (msg) { msg.textContent = 'Posting…'; msg.style.color = 'var(--grey)'; }
  try {
    const r = await fetch('/api/admin/wall/admin-post', {
      method: 'POST',
      credentials: 'include',
      headers: { 'Authorization': 'Bearer ' + adminToken, 'Content-Type': 'application/json', 'X-CSRF-Token': _csrfToken || '' },
      body: JSON.stringify({ title, description: body, tags, cover_image_url: image || null }),
    });
    const d = await r.json();
    if (!r.ok) { if (msg) { msg.textContent = d.error || 'Error'; msg.style.color = '#e53e3e'; } return; }
    if (msg) { msg.textContent = '✓ Posted successfully!'; msg.style.color = '#38a169'; }
    document.getElementById('mod-ap-title').value = '';
    document.getElementById('mod-ap-body').value = '';
    document.getElementById('mod-ap-image').value = '';
    document.getElementById('mod-ap-tags').value = '';
    setTimeout(() => { if (msg) msg.textContent = ''; }, 3000);
    loadAdminPosts();
  } catch { if (msg) { msg.textContent = 'Network error'; msg.style.color = '#e53e3e'; } }
}

async function deleteAdminPost(id) {
  if (!confirm('Delete this KFS post? This cannot be undone.')) return;
  try {
    const r = await fetch(`/api/admin/wall/admin-post/${id}`, {
      method: 'DELETE',
      credentials: 'include',
      headers: { 'Authorization': 'Bearer ' + adminToken, 'X-CSRF-Token': _csrfToken || '' },
    });
    if (!r.ok) { const d = await r.json(); alert(d.error || 'Error'); return; }
    loadAdminPosts();
  } catch { alert('Network error'); }
}

// ── Ban Appeals ───────────────────────────────────────────────────────────────

async function loadBanAppeals() {
  const tbody = document.getElementById('mod-appeals-tbody');
  if (!tbody) return;
  if (!adminToken) {
    tbody.innerHTML = '<tr><td colspan="5" style="text-align:center;padding:32px;color:var(--grey)">Please wait…</td></tr>';
    return;
  }
  tbody.innerHTML = '<tr><td colspan="5" style="text-align:center;padding:32px;color:var(--grey)">Loading…</td></tr>';
  try {
    const r = await fetch('/api/admin/ban-appeals', {
      credentials: 'include',
      headers: { 'Authorization': 'Bearer ' + adminToken }
    });
    if (!r.ok) {
      const d = await r.json().catch(() => ({}));
      tbody.innerHTML = `<tr><td colspan="5" style="text-align:center;padding:32px;color:#e53e3e">${escHtml(d.error || 'Failed to load appeals')}</td></tr>`;
      return;
    }
    const d = await r.json();
    const appeals = d.appeals || [];

    // Update badge
    const pending = appeals.filter(a => a.status === 'pending').length;
    const badge = document.getElementById('mod-appeals-badge');
    if (badge) {
      badge.textContent = pending;
      badge.style.display = pending > 0 ? 'inline' : 'none';
    }

    if (!appeals.length) {
      tbody.innerHTML = '<tr><td colspan="5" style="text-align:center;padding:32px;color:var(--grey)">No appeals yet. Members who are temp-banned can request a review.</td></tr>';
      return;
    }

    tbody.innerHTML = appeals.map(a => {
      const date = new Date(a.created_at).toLocaleString('en-IN', { dateStyle: 'medium', timeStyle: 'short' });
      const statusColor = a.status === 'pending' ? '#dd6b20' : a.status === 'approved' ? '#38a169' : '#e53e3e';
      const statusLabel = a.status === 'pending' ? '⏳ Pending' : a.status === 'approved' ? '✓ Approved' : '✗ Rejected';
      // Server now flattens members join → a.member_name (was a.members?.name before)
      const memberName = escHtml(a.member_name || a.member_id || 'Unknown');
      const reason = escHtml((a.message || 'No message provided').slice(0, 100));
      const actions = a.status === 'pending'
        ? `<button onclick="approveBanAppeal('${a.id}')" class="btn-sm" style="font-size:11px;padding:4px 10px;background:#38a169;color:#fff;border:none;border-radius:6px;margin-right:4px">✓ Approve</button>
           <button onclick="rejectBanAppeal('${a.id}')" class="btn-sm" style="font-size:11px;padding:4px 10px;background:#e53e3e;color:#fff;border:none;border-radius:6px">✗ Reject</button>`
        : `<span style="font-size:11px;color:var(--grey)">Reviewed by ${escHtml(a.reviewed_by || 'admin')}</span>`;
      return `<tr>
        <td style="font-weight:600">${memberName}</td>
        <td style="white-space:nowrap;font-size:12px;color:var(--grey)">${date}</td>
        <td style="max-width:220px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:12px;color:var(--grey)">${reason}</td>
        <td><span style="font-size:12px;font-weight:600;color:${statusColor}">${statusLabel}</span></td>
        <td style="white-space:nowrap">${actions}</td>
      </tr>`;
    }).join('');
  } catch {
    tbody.innerHTML = '<tr><td colspan="5" style="text-align:center;padding:32px;color:#e53e3e">Failed to load appeals.</td></tr>';
  }
}

async function approveBanAppeal(id) {
  if (!confirm('Approve this appeal? The member\'s account will be fully restored.')) return;
  try {
    const r = await fetch(`/api/admin/ban-appeals/${id}/approve`, {
      method: 'POST',
      credentials: 'include',
      headers: { 'Authorization': 'Bearer ' + adminToken, 'X-CSRF-Token': _csrfToken || '' }
    });
    const d = await r.json();
    if (!r.ok) { alert(d.error || 'Could not approve'); return; }
    loadBanAppeals();
    loadModerationBadge();
  } catch { alert('Network error'); }
}

async function rejectBanAppeal(id) {
  if (!confirm('Reject this appeal? The member\'s suspension will remain in effect.')) return;
  try {
    const r = await fetch(`/api/admin/ban-appeals/${id}/reject`, {
      method: 'POST',
      credentials: 'include',
      headers: { 'Authorization': 'Bearer ' + adminToken, 'X-CSRF-Token': _csrfToken || '' }
    });
    const d = await r.json();
    if (!r.ok) { alert(d.error || 'Could not reject'); return; }
    loadBanAppeals();
  } catch { alert('Network error'); }
}

// ── Poll appeals badge periodically so admin sees new requests ──────────────
(function startAppealsBadgePoll() {
  async function pollAppeals() {
    const tok = adminToken || window.adminToken;
    if (!tok) return; // token not yet hydrated — skip silently
    try {
      const r = await fetch('/api/admin/ban-appeals', {
        credentials: 'include',
        headers: { 'Authorization': 'Bearer ' + tok }
      });
      if (!r.ok) return;
      const d = await r.json();
      const pending = (d.appeals || []).filter(a => a.status === 'pending').length;
      const badge = document.getElementById('mod-appeals-badge');
      if (badge) {
        badge.textContent = pending;
        badge.style.display = pending > 0 ? 'inline' : 'none';
      }
      // Also bump the sidebar moderation badge to include appeals
      const sideBadge = document.getElementById('moderation-badge');
      if (sideBadge && pending > 0) {
        // Only update if no reports are loaded yet (avoid double-counting)
        if (sideBadge.style.display === 'none') {
          sideBadge.textContent = pending;
          sideBadge.style.display = 'inline';
        }
      }
    } catch {}
  }
  // Wait 6 s so the /api/admin/refresh token hydration (fires on load) has
  // time to complete before the first poll — avoids spurious 401 on cold load.
  setTimeout(pollAppeals, 6000);
  setInterval(pollAppeals, 60000); // check every 60 s
})();

// ── Temp Suspend (called from Members section) ───────────────────────────────
function openSuspendModal(memberId) {
  document.getElementById('mod-suspend-member-id').value = memberId;
  document.getElementById('mod-suspend-hours').value = '24';
  document.getElementById('mod-suspend-reason').value = '';
  document.getElementById('mod-suspend-modal').classList.add('active');
}

async function submitSuspend() {
  const memberId = document.getElementById('mod-suspend-member-id').value;
  const hours    = parseInt(document.getElementById('mod-suspend-hours').value, 10);
  const reason   = document.getElementById('mod-suspend-reason').value.trim();

  try {
    const r = await fetch(`/api/admin/members/${memberId}/account/suspend`, {
      method: 'POST',
      credentials: 'include',
      headers: { 'Authorization': 'Bearer ' + adminToken, 'Content-Type': 'application/json', 'X-CSRF-Token': _csrfToken || '' },
      body: JSON.stringify({ hours, reason }),
    });
    const d = await r.json();
    if (!r.ok) { alert(d.error || 'Failed to suspend'); return; }
    document.getElementById('mod-suspend-modal').classList.remove('active');
    alert(`Account suspended for ${hours} hour${hours !== 1 ? 's' : ''}. It will auto-restore on ${new Date(d.suspended_until).toLocaleString('en-IN')}.`);
    // Refresh members list if open
    if (typeof loadMembers === 'function') loadMembers();
  } catch { alert('Network error'); }
}

async function unsuspendMember(memberId) {
  if (!confirm('Lift this account suspension?')) return;
  try {
    const r = await fetch(`/api/admin/members/${memberId}/account/unsuspend`, {
      method: 'POST',
      credentials: 'include',
      headers: { 'Authorization': 'Bearer ' + adminToken, 'Content-Type': 'application/json', 'X-CSRF-Token': _csrfToken || '' },
    });
    if (!r.ok) { const d = await r.json(); alert(d.error || 'Error'); return; }
    if (typeof loadMembers === 'function') loadMembers();
  } catch { alert('Network error'); }
}

// ─────────────────────────────────────────────────────────────────────────────
// SECTION: DM & Messaging — Admin Panel JS
// Covers: broadcast DM, targeted DM, member conversation viewer
// ─────────────────────────────────────────────────────────────────────────────

let _dmTargetMemberId = null;
let _allMembersCache = [];

async function loadDmMemberCache() {
  if (_allMembersCache.length) return; // already loaded
  try {
    const data = await apiFetch('/api/admin/members');
    if (Array.isArray(data)) _allMembersCache = data;
  } catch {}
}

function dmMsgTab(tab) {
  ['broadcast', 'targeted', 'conversations'].forEach(t => {
    const panel = document.getElementById('dm-panel-' + t);
    const btn   = document.getElementById('dm-tab-' + t);
    if (panel) panel.style.display = t === tab ? '' : 'none';
    if (btn) {
      if (t === tab) {
        btn.className = 'btn btn-primary';
        btn.style.cssText = 'font-size:12px;padding:8px 18px;border-radius:20px';
      } else {
        btn.className = 'btn';
        btn.style.cssText = 'font-size:12px;padding:8px 18px;border-radius:20px;background:transparent;border:1px solid var(--border);color:var(--grey)';
      }
    }
  });
  if (tab === 'conversations') loadAdminDmConversations();
}

function dmTargetSearch(val) {
  _dmTargetMemberId = null;
  const box = document.getElementById('dm-target-results');
  if (!box) return;
  if (!val || val.length < 2) { box.style.display = 'none'; return; }
  const q = val.toLowerCase();
  const matches = _allMembersCache.filter(m => m.name && m.name.toLowerCase().includes(q)).slice(0, 8);
  if (!matches.length) {
    box.innerHTML = '<div style="padding:8px 12px;font-size:12px;color:var(--grey)">No members found</div>';
    box.style.display = 'block';
    return;
  }
  box.innerHTML = matches.map(m =>
    `<div onclick="dmSelectMember('${m.id}','${escHtml(m.name).replace(/'/g,"\\'")}')" style="padding:8px 12px;font-size:13px;cursor:pointer;border-bottom:1px solid var(--border);transition:background .15s" onmouseover="this.style.background='var(--surface2,#222)'" onmouseout="this.style.background=''">${escHtml(m.name)}</div>`
  ).join('');
  box.style.display = 'block';
}

function dmSelectMember(id, name) {
  _dmTargetMemberId = id;
  const inp = document.getElementById('dm-target-input');
  if (inp) inp.value = name;
  const box = document.getElementById('dm-target-results');
  if (box) box.style.display = 'none';
}

// Close dropdown when clicking outside
document.addEventListener('click', function(e) {
  const box = document.getElementById('dm-target-results');
  const inp = document.getElementById('dm-target-input');
  if (box && inp && !inp.contains(e.target) && !box.contains(e.target)) {
    box.style.display = 'none';
  }
});

async function sendTargetedDm() {
  const msgEl = document.getElementById('dm-targeted-msg');
  const body  = document.getElementById('dm-targeted-body')?.value?.trim();
  if (msgEl) { msgEl.style.color = 'var(--grey)'; msgEl.textContent = ''; }
  if (!_dmTargetMemberId) {
    if (msgEl) msgEl.textContent = 'Please select a member from the dropdown.';
    return;
  }
  if (!body) {
    if (msgEl) msgEl.textContent = 'Message cannot be empty.';
    return;
  }
  if (msgEl) msgEl.textContent = 'Sending…';
  try {
    const r = await fetch('/api/admin/kfs-broadcast', {
      method: 'POST',
      credentials: 'include',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': 'Bearer ' + adminToken,
        'X-CSRF-Token': _csrfToken || '',
      },
      body: JSON.stringify({ body, target: 'member_ids', member_ids: [_dmTargetMemberId] }),
    });
    const d = await r.json();
    if (!r.ok) { if (msgEl) msgEl.textContent = d.error || 'Failed to send.'; return; }
    if (msgEl) { msgEl.style.color = '#22c55e'; msgEl.textContent = `✓ Sent to ${d.sent} member.`; }
    const bodyEl = document.getElementById('dm-targeted-body');
    if (bodyEl) bodyEl.value = '';
    _dmTargetMemberId = null;
    const inp = document.getElementById('dm-target-input');
    if (inp) inp.value = '';
  } catch(e) {
    if (msgEl) msgEl.textContent = 'Network error. Please try again.';
  }
}

async function sendBroadcastDm() {
  const msgEl = document.getElementById('dm-broadcast-msg');
  const body  = document.getElementById('dm-broadcast-body')?.value?.trim();
  if (msgEl) { msgEl.style.color = 'var(--grey)'; msgEl.textContent = ''; }
  if (!body) {
    if (msgEl) msgEl.textContent = 'Message cannot be empty.';
    return;
  }
  if (!confirm('Send this DM to ALL active members as KFS? This cannot be undone.')) return;
  if (msgEl) msgEl.textContent = 'Sending…';
  try {
    const r = await fetch('/api/admin/kfs-broadcast', {
      method: 'POST',
      credentials: 'include',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': 'Bearer ' + adminToken,
        'X-CSRF-Token': _csrfToken || '',
      },
      body: JSON.stringify({ body, target: 'all' }),
    });
    const d = await r.json();
    if (!r.ok) { if (msgEl) msgEl.textContent = d.error || 'Failed to send.'; return; }
    if (msgEl) { msgEl.style.color = '#22c55e'; msgEl.textContent = `✓ Broadcast sent to ${d.sent} members.`; }
    const bodyEl = document.getElementById('dm-broadcast-body');
    if (bodyEl) bodyEl.value = '';
  } catch(e) {
    if (msgEl) msgEl.textContent = 'Network error. Please try again.';
  }
}

async function loadAdminDmConversations() {
  const box = document.getElementById('dm-conv-list');
  if (!box) return;
  box.innerHTML = '<div style="color:var(--grey);font-size:13px;padding:12px">Loading conversations…</div>';
  try {
    const r = await fetch('/api/admin/moderation/dm-list', {
      credentials: 'include',
      headers: { 'Authorization': 'Bearer ' + adminToken },
    });
    if (r.status === 403 || r.status === 401) {
      box.innerHTML = '<div style="color:var(--grey);font-size:13px;padding:12px">Member conversations are restricted to master admins.</div>';
      return;
    }
    if (!r.ok) {
      const d = await r.json().catch(() => ({}));
      box.innerHTML = `<div style="color:#e53e3e;font-size:13px;padding:12px">${escHtml(d.error || 'Failed to load conversations.')}</div>`;
      return;
    }
    const data = await r.json();
    if (!data.length) {
      box.innerHTML = '<div style="color:var(--grey);font-size:13px;padding:12px">No DM conversations found.</div>';
      return;
    }
    box.innerHTML = data.map(c => {
      const last = c.last_msg ? new Date(c.last_msg).toLocaleDateString('en-IN', { day:'numeric', month:'short' }) : '';
      return `<div onclick="viewDmConv('${c.conv_key}')" style="display:flex;align-items:center;justify-content:space-between;padding:10px 14px;border-bottom:1px solid var(--border);cursor:pointer;transition:background .15s" onmouseover="this.style.background='var(--surface2,#222)'" onmouseout="this.style.background=''">
        <span style="font-size:13px">${escHtml(c.member_a)} <span style="color:var(--grey)">↔</span> ${escHtml(c.member_b)}</span>
        <span style="font-size:11px;color:var(--grey)">${c.message_count} msgs · ${last}</span>
      </div>`;
    }).join('');
  } catch(e) {
    box.innerHTML = '<div style="color:#e53e3e;font-size:13px;padding:12px">Network error. Please try again.</div>';
  }
}

// Refresh badge whenever admin section shows
document.addEventListener('DOMContentLoaded', () => {
  // Auto-poll badge every 90 seconds when admin panel is visible
  setInterval(() => {
    const ap = document.getElementById('admin-panel');
    if (ap?.classList.contains('active') && adminToken) loadModerationBadge();
  }, 90000);
});


// ════════════════════════════════════════════════════════════════════════════
// VERIFY CURRENT MEMBERS — upload the current roster, tally, fill details,
// then decide what to do with anyone who isn't on the list.
// ════════════════════════════════════════════════════════════════════════════
let _cv = null; // state for the open session

const _CV_HEADER_MAP = [
  ['name',    /^(full\s*)?name$|^member(\s*name)?$|^student(\s*name)?$/i],
  ['roll_no', /roll|reg(istration)?\s*(no|num|#)|kiit\s*id|^sap/i],
  ['email',   /e-?mail|mail\s*id/i],
  ['mobile',  /mobile|phone|contact|whats\s*app|^ph\b/i],
  ['batch',   /batch|year|passing/i],
  ['domain',  /domain|department|dept|team|wing/i],
  ['role',    /role|position|designation|post/i],
];
const _CV_LABELS = { roll_no: 'Roll No', email: 'Email', mobile: 'Mobile', batch: 'Batch', domain: 'Domain', role: 'Role' };

function _cvEsc(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}
function _cvId(id) { return String(id).replace(/[^\w-]/g, ''); }
function _cvInitials(n) { return String(n || '?').trim().split(/\s+/).slice(0, 2).map(w => w[0] || '').join('').toUpperCase() || '?'; }
function _cvAvatar(m) {
  return m.photo
    ? `<img class="cv-av" src="${_cvEsc(m.photo)}" alt="">`
    : `<span class="cv-av cv-av-ph">${_cvEsc(_cvInitials(m.name))}</span>`;
}
function _cvToast(msg, type) {
  if (typeof showToast === 'function') return showToast(msg, type || 'success');
  if (type === 'error' && typeof showAdminError === 'function') showAdminError(msg);
}

// ── open / close ─────────────────────────────────────────────────────────────
function openCurrentVerify() {
  _cv = { step: 'upload', data: null, tab: 'matched', fileName: '', rejectFuzzy: new Set(), overwrite: new Set(), act: {}, sheetAct: {}, deleteArmed: false, busy: false };
  _cvRender();
  document.getElementById('cvf-modal').style.display = 'flex';
  _cvBindDrop();
}
function closeCurrentVerify() {
  if (_cv?.busy) return;
  document.getElementById('cvf-modal').style.display = 'none';
  _cv = null;
}
function cvPickFile() { document.getElementById('cv-file-input')?.click(); }
function cvBack() { if (!_cv || _cv.busy) return; _cv.wiz = null; _cv.step = 'upload'; _cv.data = null; _cv.deleteArmed = false; _cvRender(); _cvBindDrop(); }

function cvDownloadTemplate() {
  if (typeof XLSX === 'undefined') { _cvToast('Excel library not loaded yet', 'error'); return; }
  const aoa = [
    ['Name', 'Roll No', 'Email', 'Mobile', 'Batch', 'Domain', 'Role'],
    ['Arjun Sharma', '2205123', 'arjun@kiit.ac.in', '9876543210', '2022', 'Editing', 'Core'],
  ];
  const ws = XLSX.utils.aoa_to_sheet(aoa);
  ws['!cols'] = [{ wch: 24 }, { wch: 14 }, { wch: 28 }, { wch: 14 }, { wch: 10 }, { wch: 16 }, { wch: 14 }];
  const wb = XLSX.utils.book_new();
  XLSX.utils.book_append_sheet(wb, ws, 'Current Members');
  XLSX.writeFile(wb, 'kfs-current-members-template.xlsx');
}

// ── file handling ────────────────────────────────────────────────────────────
function _cvBindDrop() {
  const dz = document.getElementById('cv-drop');
  if (!dz || dz._bound) return;
  dz._bound = true;
  ['dragenter', 'dragover'].forEach(ev => dz.addEventListener(ev, e => { e.preventDefault(); dz.classList.add('over'); }));
  ['dragleave', 'drop'].forEach(ev => dz.addEventListener(ev, e => { e.preventDefault(); dz.classList.remove('over'); }));
  dz.addEventListener('drop', e => { const f = e.dataTransfer?.files?.[0]; if (f) _cvReadFile(f); });
}
function cvFileChosen(input) {
  const f = input.files && input.files[0];
  input.value = '';
  if (f) _cvReadFile(f);
}

function _cvReadFile(file) {
  if (!_cv) return;
  if (!/\.(xlsx|xls|csv)$/i.test(file.name)) { _cvToast('Please upload an .xlsx, .xls or .csv file', 'error'); return; }
  if (typeof XLSX === 'undefined') { _cvToast('Excel library not loaded yet — try again in a moment', 'error'); return; }
  _cv.fileName = file.name;
  _cv.busy = true; _cv.step = 'loading'; _cv.loadMsg = 'Reading your sheet…'; _cvRender();
  const reader = new FileReader();
  reader.onload = async e => {
    try {
      const wb = XLSX.read(e.target.result, { type: 'array' });
      const ws = wb.Sheets[wb.SheetNames[0]];
      const aoa = XLSX.utils.sheet_to_json(ws, { header: 1, defval: '', blankrows: false });
      const rows = _cvParseRows(aoa);
      if (!rows.length) throw new Error('No names found. Put names in the first column or add a "Name" header.');
      if (rows.length > 1000) throw new Error('Sheet is too large (max 1000 rows).');
      _cv.loadMsg = `Tallying ${rows.length} names against current members…`; _cvRender();
      const data = await apiFetch('/api/admin/members/current-sync/preview', 'POST', { rows });
      if (!data || data.error) throw new Error(data?.error || 'Could not analyse the sheet');
      _cv.data = data;
      // Default decision for everyone missing from the sheet = Keep (nothing destructive happens unless you pick it)
      data.not_in_sheet.forEach(m => { _cv.act[_cvId(m.id)] = 'keep'; });
      data.sheet_only.forEach(r => { _cv.sheetAct[r.row_index] = 'ignore'; });
      _cv.step = 'review';
      _cv.tab = data.not_in_sheet.length ? 'missing' : 'matched';
    } catch (err) {
      _cv.step = 'upload';
      _cvToast(err.message || 'Could not read that file', 'error');
    }
    _cv.busy = false; _cvRender(); _cvBindDrop();
  };
  reader.onerror = () => { _cv.busy = false; _cv.step = 'upload'; _cvRender(); _cvToast('Could not read that file', 'error'); };
  file.name.toLowerCase().endsWith('.csv') ? reader.readAsText(file) : reader.readAsArrayBuffer(file);
}

// array-of-arrays -> [{name, roll_no, email, ...}]. Works with or without a header row.
function _cvParseRows(aoa) {
  if (!aoa || !aoa.length) return [];
  const cell = v => (v == null ? '' : String(v).trim());
  let hdrIdx = -1, map = {};
  for (let i = 0; i < Math.min(aoa.length, 6); i++) {
    const m = {};
    aoa[i].forEach((c, ci) => {
      const t = cell(c); if (!t) return;
      for (const [key, re] of _CV_HEADER_MAP) { if (m[key] === undefined && re.test(t)) { m[key] = ci; break; } }
    });
    if (m.name !== undefined) { hdrIdx = i; map = m; break; }
  }
  if (hdrIdx === -1) { map = { name: 0 }; }   // plain list of names in column A
  const out = [];
  for (let i = hdrIdx + 1; i < aoa.length; i++) {
    const r = aoa[i]; const name = cell(r[map.name]);
    if (!name) continue;
    if (hdrIdx === -1 && i === 0 && /^(name|member|s\.?\s*no|sl)/i.test(name)) continue;
    const o = { name };
    Object.keys(map).forEach(k => { if (k !== 'name') o[k] = cell(r[map[k]]); });
    out.push(o);
  }
  return out;
}

// ── review-state mutations ───────────────────────────────────────────────────
function cvTab(t) { if (_cv) { _cv.tab = t; if (t !== 'missing') _cv.wiz = null; _cvRender(); } }
function cvSetAct(id, a) { if (!_cv) return; _cv.act[_cvId(id)] = a; _cv.deleteArmed = false; _cvRender(); }
function cvSetAllAct(a) {
  if (!_cv?.data) return;
  _cvVisibleMissing().forEach(m => { _cv.act[_cvId(m.id)] = a; });
  _cv.deleteArmed = false; _cvRender();
}
function cvSetSheetAct(idx, a) { if (_cv) { _cv.sheetAct[idx] = a; _cvRender(); } }
function cvToggleField(id, key) {
  if (!_cv) return;
  const k = _cvId(id) + '|' + key;
  _cv.overwrite.has(k) ? _cv.overwrite.delete(k) : _cv.overwrite.add(k);
  _cvRenderFooter();
}
function cvFuzzy(id, same) {
  if (!_cv) return;
  const k = _cvId(id);
  same ? _cv.rejectFuzzy.delete(k) : _cv.rejectFuzzy.add(k);
  _cv.deleteArmed = false; _cvRender();
}
// ── one-by-one review (Not in sheet) ─────────────────────────────────────────
function cvWizStart() {
  if (!_cv?.data) return;
  _cv.wiz = { list: _cvMissingAll().map(m => m.id), idx: 0 };
  _cvRenderBody();
}
function cvWizExit() { if (_cv) { _cv.wiz = null; _cvRender(); } }
function cvWizAct(a) {
  if (!_cv?.wiz) return;
  const w = _cv.wiz, id = w.list[w.idx];
  if (id === undefined) return;
  _cv.act[_cvId(id)] = a; _cv.deleteArmed = false;
  w.idx++;
  _cvRenderBody(); _cvRenderFooter();
}
function cvWizPrev() { if (_cv?.wiz && _cv.wiz.idx > 0) { _cv.wiz.idx--; _cvRenderBody(); } }
function cvWizSkip() { if (_cv?.wiz && _cv.wiz.idx < _cv.wiz.list.length) { _cv.wiz.idx++; _cvRenderBody(); } }
document.addEventListener('keydown', e => {
  if (!_cv?.wiz || _cv.step !== 'review' || _cv.tab !== 'missing') return;
  if (e.target && /input|textarea|select/i.test(e.target.tagName)) return;
  if (e.ctrlKey || e.metaKey || e.altKey) return;
  const k = e.key.toLowerCase();
  if (k === 'k') cvWizAct('keep');
  else if (k === 'a') cvWizAct('alumni');
  else if (k === 'd') cvWizAct('delete');
  else if (k === 'arrowleft') cvWizPrev();
  else if (k === 'arrowright') cvWizSkip();
});
function _cvWizHTML() {
  const w = _cv.wiz, all = _cvMissingAll();
  const byId = Object.fromEntries(all.map(m => [String(m.id), m]));
  if (w.idx >= w.list.length) {
    const c = _cvCounts();
    return `<div class="cv-wiz"><div class="cv-check"><svg width="30" height="30" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg></div>
      <h4>All reviewed</h4><div class="cv-wiz-sub">${c.keep} kept · ${c.alumni} to Alumni · ${c.delete} to delete</div>
      <div class="cv-wiz-nav" style="justify-content:center;gap:14px"><button class="cv-link" data-action="cvWizPrev">← Go back</button><button class="cv-link" data-action="cvWizExit">View as list</button></div>
      <div class="cv-wiz-q">Press <b>Apply changes</b> below to save.</div></div>`;
  }
  const m = byId[String(w.list[w.idx])] || { id: w.list[w.idx], name: 'Unknown' };
  const cur = _cv.act[_cvId(m.id)];
  const pct = Math.round((w.idx / w.list.length) * 100);
  return `<div class="cv-wiz">
    <div class="cv-wiz-bar"><i style="width:${pct}%"></i></div>
    <div class="cv-wiz-n">${w.idx + 1} of ${w.list.length}</div>
    ${_cvAvatar(m)}
    <h4>${_cvEsc(m.name)}</h4>
    <div class="cv-wiz-sub">${_cvEsc([m.role, m.batch].filter(Boolean).join(' · ') || 'Member')}</div>
    <div class="cv-wiz-q"><b>Not in your sheet.</b> What should happen to them?</div>
    <div class="cv-wiz-acts">
      <button class="k ${cur === 'keep' ? 'on' : ''}" data-action="cvWizAct" data-args='["keep"]'>Keep<small>stay current</small><kbd>K</kbd></button>
      <button class="a ${cur === 'alumni' ? 'on' : ''}" data-action="cvWizAct" data-args='["alumni"]'>Alumni<small>move to past</small><kbd>A</kbd></button>
      <button class="d ${cur === 'delete' ? 'on' : ''}" data-action="cvWizAct" data-args='["delete"]'>Delete<small>remove member</small><kbd>D</kbd></button>
    </div>
    <div class="cv-wiz-nav">
      <button class="cv-link" data-action="cvWizPrev" ${w.idx === 0 ? 'disabled style="opacity:.3"' : ''}>← Back</button>
      <button class="cv-link" data-action="cvWizExit">Switch to list</button>
      <button class="cv-link" data-action="cvWizSkip">Skip →</button>
    </div></div>`;
}

function cvSearch(v) { if (_cv) { _cv.q = String(v || '').toLowerCase(); _cvRenderBody(); } }

// A rejected fuzzy match turns into (a) a member who's "not in sheet" and (b) a sheet-only row.
function _cvMissingAll() {
  const d = _cv.data;
  const extra = d.matched.filter(m => m.match === 'fuzzy' && _cv.rejectFuzzy.has(_cvId(m.member.id)))
    .map(m => ({ id: m.member.id, name: m.member.name, photo: m.member.photo, role: m.member.role, batch: m.member.batch }));
  return [...d.not_in_sheet, ...extra];
}
function _cvVisibleMissing() {
  const q = _cv.q || '';
  return _cvMissingAll().filter(m => !q || String(m.name).toLowerCase().includes(q));
}
function _cvMatchedLive() { return _cv.data.matched.filter(m => !(m.match === 'fuzzy' && _cv.rejectFuzzy.has(_cvId(m.member.id)))); }
function _cvSheetOnlyAll() {
  const d = _cv.data;
  const extra = d.matched.filter(m => m.match === 'fuzzy' && _cv.rejectFuzzy.has(_cvId(m.member.id)))
    .map(m => ({ row_index: m.row_index, sheet: { name: m.sheet_name }, alumni_match: null, from_fuzzy: true, fieldsRaw: m.fields }));
  return [...d.sheet_only, ...extra];
}

function _cvCounts() {
  const missing = _cvMissingAll();
  const c = { keep: 0, alumni: 0, delete: 0 };
  missing.forEach(m => { c[_cv.act[_cvId(m.id)] || 'keep']++; });
  let fills = 0, over = 0;
  _cvMatchedLive().forEach(m => m.fields.forEach(f => {
    if (f.status === 'fill') fills++;
    if (f.status === 'conflict' && _cv.overwrite.has(_cvId(m.member.id) + '|' + f.key)) over++;
  }));
  let add = 0, reinstate = 0;
  _cvSheetOnlyAll().forEach(r => { const a = _cv.sheetAct[r.row_index]; if (a === 'add') add++; if (a === 'reinstate') reinstate++; });
  return { ...c, fills, over, add, reinstate };
}

// ── rendering ────────────────────────────────────────────────────────────────
function _cvRender() {
  const prev = document.getElementById('cv-body');
  const keep = prev ? prev.scrollTop : 0;
  _cvRenderStage();
  const nb = document.getElementById('cv-body');
  if (nb && keep) nb.scrollTop = keep;
  _cvRenderFooter();
}
function _cvRenderStage() {
  const box = document.getElementById('cv-stage');
  if (!box || !_cv) return;
  if (_cv.step === 'upload') {
    box.innerHTML = `
      <div class="cv-hero">
        <div class="cv-orb"></div>
        <h3>Verify current members</h3>
        <p>Upload your latest roster. We'll tally it against the members marked <b>Current</b>, fill in their details, and ask you what to do with anyone who isn't on the list.</p>
      </div>
      <div id="cv-drop" class="cv-drop" data-action="cvPickFile">
        <svg width="34" height="34" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg>
        <div class="cv-drop-t">Drop your sheet here, or click to browse</div>
        <div class="cv-drop-s">.xlsx · .xls · .csv</div>
      </div>
      <div class="cv-how">
        <div><b>Columns we understand</b><span>Name <i>(required)</i>, Roll No, Email, Mobile, Batch, Domain, Role. Header names can vary. A plain list of names in column A works too.</span></div>
        <div><b>Matching</b><span>By roll no, email, then name. Reordered names and small typos are caught, and typos ask for your confirmation.</span></div>
        <div><b>Safe by default</b><span>Nothing changes until you press Apply. Existing details are never overwritten unless you tick them.</span></div>
      </div>
      <button class="cv-link" data-action="cvDownloadTemplate">↓ Download template</button>`;
    return;
  }
  if (_cv.step === 'loading') {
    box.innerHTML = `<div class="cv-loading"><div class="cv-spin"></div><div>${_cvEsc(_cv.loadMsg || 'Working…')}</div><small>${_cvEsc(_cv.fileName)}</small></div>`;
    return;
  }
  if (_cv.step === 'applying') {
    box.innerHTML = `<div class="cv-loading"><div class="cv-spin"></div><div>Applying your changes…</div><small>Please don't close this window</small></div>`;
    return;
  }
  if (_cv.step === 'done') {
    const r = _cv.result || {};
    const rows = [
      ['Details updated', r.updated], ['Moved to Alumni', r.alumni], ['Deleted', r.deleted],
      ['Added', r.added], ['Reinstated', r.reinstated],
    ].filter(x => x[1]);
    box.innerHTML = `
      <div class="cv-done">
        <div class="cv-check"><svg width="30" height="30" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg></div>
        <h3>All synced</h3>
        <div class="cv-done-grid">${rows.length ? rows.map(x => `<div><b>${x[1]}</b><span>${x[0]}</span></div>`).join('') : '<div><b>0</b><span>Nothing to change</span></div>'}</div>
        ${r.deleted ? '<p class="cv-note">Deleted members can be restored within 30 minutes from the master Activity Log → Undo.</p>' : ''}
        ${(r.failed && r.failed.length) ? `<p class="cv-note cv-warn">${r.failed.length} item(s) failed. Check the server logs.</p>` : ''}
        ${(r.skipped && r.skipped.length) ? `<p class="cv-note">${r.skipped.length} item(s) were skipped (invalid value or already removed).</p>` : ''}
        <button class="btn btn-primary cv-btn" data-action="closeCurrentVerify">Close</button>
      </div>`;
    return;
  }
  // review
  const d = _cv.data, s = d.summary;
  const live = _cvMatchedLive().length;
  const missingN = _cvMissingAll().length;
  const soN = _cvSheetOnlyAll().length;
  box.innerHTML = `
    <div class="cv-top">
      <button class="cv-link" data-action="cvBack">← Different file</button>
      <span class="cv-file">${_cvEsc(_cv.fileName)} · ${s.sheet_rows} rows</span>
    </div>
    <div class="cv-stats">
      <div class="cv-stat ok"><b>${live}</b><span>Matched</span></div>
      <div class="cv-stat ${_cvCounts().fills ? 'info' : ''}"><b>${_cvCounts().fills}</b><span>Details to fill</span></div>
      <div class="cv-stat ${missingN ? 'warn' : ''}"><b>${missingN}</b><span>Not in sheet</span></div>
      <div class="cv-stat ${soN ? 'mute' : ''}"><b>${soN}</b><span>Only in sheet</span></div>
    </div>
    <div class="cv-tabs">
      <button class="${_cv.tab === 'missing' ? 'on' : ''}" data-action="cvTab" data-args='["missing"]'>Not in sheet <em>${missingN}</em></button>
      <button class="${_cv.tab === 'matched' ? 'on' : ''}" data-action="cvTab" data-args='["matched"]'>Matched <em>${live}</em></button>
      <button class="${_cv.tab === 'sheetonly' ? 'on' : ''}" data-action="cvTab" data-args='["sheetonly"]'>Only in sheet <em>${soN}</em></button>
      <input class="cv-search" placeholder="Search…" value="${_cvEsc(_cv.q || '')}" data-oninput="cvSearch(this.value)">
    </div>
    <div id="cv-body" class="cv-body"></div>`;
  _cvRenderBody();
  _cvRenderFooter();
}

function _cvRenderBody() {
  const body = document.getElementById('cv-body');
  if (!body || !_cv?.data) return;
  const q = _cv.q || '';
  if (_cv.tab === 'missing') {
    const list = _cvVisibleMissing();
    if (!_cvMissingAll().length) { body.innerHTML = `<div class="cv-empty">🎉 Everyone marked Current is on your sheet.</div>`; return; }
    if (_cv.wiz) { body.innerHTML = _cvWizHTML(); return; }
    body.innerHTML = `
      <div class="cv-bulk"><span>These current members were <b>not found</b> in your sheet. Choose what happens to each one:</span>
        <button class="cv-go" data-action="cvWizStart">Review one by one →</button>
        <div class="cv-seg">
          <button data-action="cvSetAllAct" data-args='["keep"]'>All: Keep</button>
          <button class="al" data-action="cvSetAllAct" data-args='["alumni"]'>All: Alumni</button>
          <button class="dl" data-action="cvSetAllAct" data-args='["delete"]'>All: Delete</button>
        </div>
      </div>` + (list.length ? list.map(m => {
        const id = _cvId(m.id), a = _cv.act[id] || 'keep';
        return `<div class="cv-row ${a}">
          ${_cvAvatar(m)}
          <div class="cv-who"><b>${_cvEsc(m.name)}</b><span>${_cvEsc([m.role, m.batch].filter(Boolean).join(' · ') || 'Member')}</span></div>
          <div class="cv-seg sm">
            <button class="${a === 'keep' ? 'on' : ''}" data-action="cvSetAct" data-args='["${id}","keep"]'>Keep</button>
            <button class="al ${a === 'alumni' ? 'on' : ''}" data-action="cvSetAct" data-args='["${id}","alumni"]'>Alumni</button>
            <button class="dl ${a === 'delete' ? 'on' : ''}" data-action="cvSetAct" data-args='["${id}","delete"]'>Delete</button>
          </div></div>`;
      }).join('') : `<div class="cv-empty">No matches for “${_cvEsc(q)}”.</div>`);
    return;
  }
  if (_cv.tab === 'matched') {
    const list = _cvMatchedLive().filter(m => !q || (m.member.name + ' ' + m.sheet_name).toLowerCase().includes(q));
    // fuzzy matches that were rejected still need a way to be re-accepted
    const rej = _cv.data.matched.filter(m => m.match === 'fuzzy' && _cv.rejectFuzzy.has(_cvId(m.member.id)) && (!q || m.member.name.toLowerCase().includes(q)));
    const HOW = { roll_no: 'Roll no', email: 'Email', name: 'Name', name_reordered: 'Name', fuzzy: 'Check me' };
    const fuzzy = list.filter(m => m.match === 'fuzzy'), rest = list.filter(m => m.match !== 'fuzzy');
    const row = m => {
      const id = _cvId(m.member.id);
      const chips = m.fields.filter(f => f.status !== 'same').map(f => {
        if (f.status === 'fill') return `<span class="cv-chip fill" title="Will be filled"><i>+</i>${_cvEsc(f.label)}: ${_cvEsc(f.new)}</span>`;
        if (f.status === 'invalid') return `<span class="cv-chip bad" title="${_cvEsc(f.reason)}">${_cvEsc(f.label)}: ${_cvEsc(f.new)} — ${_cvEsc(f.reason)}</span>`;
        const on = _cv.overwrite.has(id + '|' + f.key);
        return `<label class="cv-chip conf ${on ? 'on' : ''}" title="Already has a different value"><input type="checkbox" ${on ? 'checked' : ''} data-onchange="cvToggleField('${id}','${f.key}')">${_cvEsc(f.label)}: <s>${_cvEsc(f.old)}</s> → ${_cvEsc(f.new)}</label>`;
      }).join('');
      const same = m.fields.filter(f => f.status === 'same').length;
      const fz = m.match === 'fuzzy' ? `<div class="cv-seg sm"><button class="on" data-action="cvFuzzy" data-args='["${id}",true]'>Same person ✓</button><button class="dl" data-action="cvFuzzy" data-args='["${id}",false]'>Not them ✕</button></div>` : '';
      const differs = _cvNormName(m.member.name) !== _cvNormName(m.sheet_name);
      return `<div class="cv-row ${m.match === 'fuzzy' ? 'fz' : ''}">
        ${_cvAvatar(m.member)}
        <div class="cv-who"><b>${_cvEsc(m.member.name)}</b>
          <span>${differs ? `Sheet: ${_cvEsc(m.sheet_name)} · ` : ''}<em class="cv-tag">${HOW[m.match]}</em>${same ? ` · ${same} already up to date` : ''}</span>
          ${chips ? `<div class="cv-chips">${chips}</div>` : ''}
        </div>${fz}</div>`;
    };
    body.innerHTML =
      (fuzzy.length ? `<div class="cv-sec">Needs your confirmation <em>${fuzzy.length}</em></div>` + fuzzy.map(row).join('') : '') +
      (rest.length ? `<div class="cv-sec">Matched <em>${rest.length}</em></div>` + rest.map(row).join('') : '') +
      (rej.length ? `<div class="cv-sec">Rejected matches <em>${rej.length}</em></div>` + rej.map(m => `<div class="cv-row"><div class="cv-who"><b>${_cvEsc(m.member.name)}</b><span>Sheet: ${_cvEsc(m.sheet_name)}</span></div><div class="cv-seg sm"><button data-action="cvFuzzy" data-args='["${_cvId(m.member.id)}",true]'>Undo</button></div></div>`).join('') : '') +
      (!list.length && !rej.length ? `<div class="cv-empty">Nothing here${q ? ` for “${_cvEsc(q)}”` : ''}.</div>` : '');
    return;
  }
  // sheet only
  const list = _cvSheetOnlyAll().filter(r => !q || r.sheet.name.toLowerCase().includes(q));
  if (!_cvSheetOnlyAll().length) { body.innerHTML = `<div class="cv-empty">Every name on your sheet already exists as a current member.</div>`; return; }
  body.innerHTML = `<div class="cv-bulk"><span>These names are on your sheet but <b>aren't current members</b>. Default is to ignore them.</span></div>` +
    list.map(r => {
      const a = _cv.sheetAct[r.row_index] || 'ignore';
      const am = r.alumni_match;
      return `<div class="cv-row">
        <span class="cv-av cv-av-ph">${_cvEsc(_cvInitials(r.sheet.name))}</span>
        <div class="cv-who"><b>${_cvEsc(r.sheet.name)}</b>
          <span>${am ? `Found in <em class="cv-tag">Alumni</em> as “${_cvEsc(am.name)}”` : (r.from_fuzzy ? 'Rejected a similar-name match' : 'Not in your members list')}${r.duplicate_in_sheet ? ' · <em class="cv-tag bad">duplicate in sheet</em>' : ''}</span></div>
        <div class="cv-seg sm">
          <button class="${a === 'ignore' ? 'on' : ''}" data-action="cvSetSheetAct" data-args='[${r.row_index},"ignore"]'>Ignore</button>
          ${am ? `<button class="al ${a === 'reinstate' ? 'on' : ''}" data-action="cvSetSheetAct" data-args='[${r.row_index},"reinstate"]'>Make current</button>`
               : (r.from_fuzzy ? '' : `<button class="ok ${a === 'add' ? 'on' : ''}" data-action="cvSetSheetAct" data-args='[${r.row_index},"add"]'>Add member</button>`)}
        </div></div>`;
    }).join('') || `<div class="cv-empty">No matches for “${_cvEsc(q)}”.</div>`;
}
function _cvNormName(s) { return String(s || '').toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim().split(' ').sort().join(' '); }

function _cvRenderFooter() {
  const f = document.getElementById('cv-foot');
  if (!f) return;
  if (!_cv || _cv.step !== 'review') { f.innerHTML = ''; f.style.display = 'none'; return; }
  f.style.display = 'flex';
  const c = _cvCounts();
  const bits = [];
  if (c.fills + c.over) bits.push(`<span class="p ok">${c.fills + c.over} detail${c.fills + c.over > 1 ? 's' : ''} updated</span>`);
  if (c.alumni) bits.push(`<span class="p al">${c.alumni} → Alumni</span>`);
  if (c.delete) bits.push(`<span class="p dl">${c.delete} deleted</span>`);
  if (c.add) bits.push(`<span class="p ok">${c.add} added</span>`);
  if (c.reinstate) bits.push(`<span class="p al">${c.reinstate} reinstated</span>`);
  if (c.keep) bits.push(`<span class="p">${c.keep} kept</span>`);
  const nothing = !(c.fills + c.over + c.alumni + c.delete + c.add + c.reinstate);
  const armed = _cv.deleteArmed && c.delete > 0;
  f.innerHTML = `<div class="cv-sum">${bits.join('') || '<span class="p">No changes yet</span>'}</div>
    <button class="btn cv-btn ${armed ? 'cv-danger' : 'btn-primary'}" ${nothing ? 'disabled' : ''} data-action="cvApply">${armed ? `Yes, delete ${c.delete} & apply` : 'Apply changes'}</button>`;
}

// ── apply ────────────────────────────────────────────────────────────────────
async function cvApply() {
  if (!_cv?.data || _cv.busy) return;
  const c = _cvCounts();
  if (c.delete > 0 && !_cv.deleteArmed) { _cv.deleteArmed = true; _cvRenderFooter(); return; }

  const updates = [], alumni_ids = [], delete_ids = [], reinstate_ids = [], add = [];
  _cvMatchedLive().forEach(m => {
    const id = _cvId(m.member.id), fields = {};
    m.fields.forEach(f => {
      if (f.status === 'fill' || (f.status === 'conflict' && _cv.overwrite.has(id + '|' + f.key))) fields[f.key] = f.new;
    });
    if (Object.keys(fields).length) updates.push({ id: m.member.id, fields });
  });
  _cvMissingAll().forEach(m => {
    const a = _cv.act[_cvId(m.id)] || 'keep';
    if (a === 'alumni') alumni_ids.push(m.id);
    if (a === 'delete') delete_ids.push(m.id);
  });
  _cvSheetOnlyAll().forEach(r => {
    const a = _cv.sheetAct[r.row_index];
    if (a === 'add' && !r.from_fuzzy) add.push(r.sheet);
    if (a === 'reinstate' && r.alumni_match) reinstate_ids.push(r.alumni_match.id);
  });

  _cv.busy = true; _cv.step = 'applying'; _cvRender(); _cvRenderFooter();
  const res = await apiFetch('/api/admin/members/current-sync/apply', 'POST', { updates, alumni_ids, delete_ids, reinstate_ids, add });
  _cv.busy = false;
  if (!res || res.error || !res.success) {
    _cv.step = 'review'; _cv.deleteArmed = false; _cvRender();
    _cvToast(res?.error || 'Could not apply changes', 'error');
    return;
  }
  _cv.result = res; _cv.step = 'done'; _cvRender(); _cvRenderFooter();
  if (typeof loadAdminSection === 'function') loadAdminSection('members');
}

/* ─────────────────────────────────────────────────────────────────────────
   hero-video.js — homepage hero (big tagline + tilted video card; scroll zooms text and fills screen with the admin-uploaded video)
   Load AFTER app.js:  <script src="/hero-video.js" defer></script>

   Public side : reads hero_video_url + site_tagline from /api/settings,
                 plays the video muted/looped behind the big text, and
                 zooms + fades the text as the visitor scrolls.
   Admin side  : injects a "Hero Video" uploader into Settings (under the
                 Hero Tagline field). Uses the same direct-to-Cloudinary
                 chunked upload as the About Us video.
   ───────────────────────────────────────────────────────────────────────── */
(function () {
  'use strict';

  var reduceMotion = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  /* ══ PUBLIC HERO ═══════════════════════════════════════════════════════ */
  var section, stage, video, media, scrim, intro, title, foot, story, cue, word, ticking = false;

  function clamp(n, a, b) { return Math.min(b, Math.max(a, n)); }

  function setWord(tagline) {
    if (!word || !tagline) return;
    // "Lights. Camera. KFS."  ->  three lines
    var parts = String(tagline).match(/[^.]+\.?/g);
    if (!parts) return;
    word.textContent = '';
    parts.forEach(function (p, i) {
      if (i) word.appendChild(document.createElement('br'));
      word.appendChild(document.createTextNode(p.trim()));
    });
  }

  function setVideo(url) {
    if (!video) return;
    if (!url) {
      video.removeAttribute('src');
      video.style.display = 'none';
      return;
    }
    video.style.display = '';
    // Cloudinary serves a still frame at the same path with .jpg — instant poster.
    video.poster = url.replace(/\.[a-zA-Z0-9]+$/, '.jpg');
    video.src = url;
    video.muted = true;               // required for autoplay
    video.defaultMuted = true;
    video.loop = true;
    video.playsInline = true;
    var play = function () { var p = video.play(); if (p && p.catch) p.catch(function () {}); };
    play();
    // Safari/iOS low-power mode sometimes blocks the first attempt — retry on first touch.
    document.addEventListener('touchstart', play, { once: true, passive: true });
  }

  function lerp(a, b, t) { return a + (b - a) * t; }
  function ease(t) { return t < 0.5 ? 4 * t * t * t : 1 - Math.pow(-2 * t + 2, 3) / 2; }

  function onScroll() {
    if (ticking) return;
    ticking = true;
    requestAnimationFrame(function () {
      ticking = false;
      if (!section || !stage || !media) return;
      var r = section.getBoundingClientRect();
      var span = Math.max(1, r.height - window.innerHeight);
      var p = clamp(-r.top / span, 0, 1);

      var W = stage.clientWidth, H = stage.clientHeight;
      var small = W < 768;
      // resting card: tilted, on the right (desktop) or under the text (mobile)
      var sw, sh, sx, sy, tilt;
      if (small) { sw = W * 0.84; sh = H * 0.25; sx = (W - sw) / 2; sy = H * 0.52; tilt = -8; }
      else { sw = W * 0.38; sh = Math.min(H * 0.56, sw * 0.8); sx = W * 0.56; sy = (H - sh) / 2 + 24; tilt = -14; }

      var g = ease(clamp(p / 0.5, 0, 1));          // 0 = card, 1 = full screen
      media.style.left = lerp(sx, 0, g).toFixed(1) + 'px';
      media.style.top = lerp(sy, 0, g).toFixed(1) + 'px';
      media.style.width = lerp(sw, W, g).toFixed(1) + 'px';
      media.style.height = lerp(sh, H, g).toFixed(1) + 'px';
      media.style.transform = 'perspective(1400px) rotateY(' + lerp(tilt, 0, g).toFixed(2) + 'deg)';
      media.style.boxShadow = g > 0.98 ? 'none' : '';
      if (scrim) scrim.style.opacity = g.toFixed(3);
      stage.style.setProperty('--g', g.toFixed(3));
      stage.classList.toggle('hx-over', p > 0.02 && !document.body.classList.contains('light-mode'));

      // "Lights. Camera. KFS." zooms past the camera and fades; buttons drop out first
      if (title) {
        var z = ease(clamp(p / 0.42, 0, 1));
        title.style.transform = 'scale(' + (1 + 2.2 * z).toFixed(3) + ')';
        title.style.opacity = clamp(1 - (p - 0.08) / 0.3, 0, 1).toFixed(3);
      }
      if (foot) foot.style.opacity = clamp(1 - p / 0.1, 0, 1).toFixed(3);
      if (intro) intro.style.visibility = p > 0.4 ? 'hidden' : 'visible';

      // "Stories in motion." arrives once the video fills the screen
      if (story) {
        var so = clamp((p - 0.5) / 0.18, 0, 1);
        story.style.opacity = so.toFixed(3);
        story.style.transform = 'translateY(' + lerp(40, 0, so).toFixed(1) + 'px)';
      }
      if (cue) cue.style.opacity = String(clamp(0.6 - p * 8, 0, 0.6));
    });
  }

  function initHero() {
    section = document.getElementById('hero-section');
    stage   = document.getElementById('hero-stage');
    video   = document.getElementById('hero-video');
    media   = document.getElementById('hero-media');
    scrim   = document.getElementById('hero-scrim');
    intro   = document.getElementById('hero-intro');
    title   = document.getElementById('hero-tagline');
    foot    = document.getElementById('hero-foot');
    story   = document.getElementById('hero-story');
    word    = null; // tagline text is handled by the glow-word code (site_tagline) above
    cue     = document.getElementById('hero-cue');
    if (!section || !stage) return;

    window.addEventListener('scroll', onScroll, { passive: true });
    window.addEventListener('resize', onScroll);
    onScroll();

    fetch('/api/settings', { credentials: 'same-origin' })
      .then(function (r) { return r.ok ? r.json() : {}; })
      .then(function (s) {
        setWord(s.site_tagline);
        setVideo(s.hero_video_url || '');
      })
      .catch(function () { setVideo(''); });

    // Pause the video when the hero is off-screen (saves battery/data).
    if ('IntersectionObserver' in window && video) {
      new IntersectionObserver(function (es) {
        es.forEach(function (e) {
          if (!video.src) return;
          if (e.isIntersecting) { var p = video.play(); if (p && p.catch) p.catch(function () {}); }
          else video.pause();
        });
      }, { threshold: 0.05 }).observe(stage);
    }
  }

  /* ══ ADMIN: HERO VIDEO UPLOADER ═══════════════════════════════════════ */
  function authHeaders() {
    var tok = (typeof adminToken !== 'undefined') ? adminToken : '';
    var csrf = (typeof _csrfToken !== 'undefined') ? _csrfToken : '';
    return { 'Authorization': 'Bearer ' + tok, 'X-CSRF-Token': csrf || '' };
  }

  window.triggerClick_hero_video_file = function () {
    var f = document.getElementById('hero-video-file');
    if (f) f.click();
  };

  window.renderHeroVideoAdmin = function (url) {
    var name = document.getElementById('hero-video-filename');
    var rm = document.getElementById('hero-video-remove-btn');
    var pv = document.getElementById('hero-video-admin-preview');
    if (!name || !rm || !pv) return;
    if (url) {
      name.textContent = 'Current hero video uploaded';
      rm.style.display = 'inline-flex';
      pv.src = url;
      pv.style.display = 'block';
    } else {
      name.textContent = 'No video uploaded';
      rm.style.display = 'none';
      pv.removeAttribute('src');
      pv.style.display = 'none';
    }
  };

  window.uploadHeroVideo = async function (inputEl) {
    var file = inputEl.files && inputEl.files[0];
    if (!file) return;
    if (file.size > 180 * 1024 * 1024) {
      alert('Video too large — please use a file under 180MB');
      inputEl.value = '';
      return;
    }
    var nameEl = document.getElementById('hero-video-filename');
    var btn = document.getElementById('hero-video-upload-btn');
    if (btn) btn.disabled = true;
    var h = authHeaders();
    try {
      var sres = await fetch('/api/admin/hero-video/sign', { credentials: 'include', headers: h });
      var sig = await sres.json().catch(function () { return null; });
      if (!sres.ok || !sig) throw new Error((sig && sig.error) || 'Could not start upload');

      var endpoint = 'https://api.cloudinary.com/v1_1/' + sig.cloud_name + '/video/upload';
      var uploadId = Date.now() + '-' + Math.random().toString(36).slice(2);
      var CHUNK = 20 * 1024 * 1024;
      var result = null;
      for (var start = 0; start < file.size; start += CHUNK) {
        var end = Math.min(start + CHUNK, file.size);
        var fd = new FormData();
        fd.append('file', file.slice(start, end), file.name);
        fd.append('api_key', sig.api_key);
        fd.append('timestamp', sig.timestamp);
        fd.append('folder', sig.folder);
        fd.append('signature', sig.signature);
        var r = await fetch(endpoint, {
          method: 'POST',
          headers: { 'X-Unique-Upload-Id': uploadId, 'Content-Range': 'bytes ' + start + '-' + (end - 1) + '/' + file.size },
          body: fd
        });
        var j = await r.json().catch(function () { return null; });
        if (!r.ok) throw new Error((j && j.error && j.error.message) || 'Cloudinary upload failed');
        if (nameEl) nameEl.textContent = 'Uploading… ' + Math.round(end / file.size * 100) + '%';
        result = j;
      }
      if (!result || !result.secure_url) throw new Error('Upload did not finish');

      var res = await fetch('/api/admin/hero-video/save', {
        method: 'POST', credentials: 'include',
        headers: Object.assign({}, h, { 'Content-Type': 'application/json' }),
        body: JSON.stringify({ url: result.secure_url })
      });
      var data = await res.json().catch(function () { return null; });
      if (!res.ok) throw new Error((data && data.error) || 'Could not save video');
      inputEl.value = '';
      window.renderHeroVideoAdmin(data.url);
    } catch (e) {
      alert(e.message || 'Error uploading video');
      window.renderHeroVideoAdmin(null);
    } finally {
      if (btn) btn.disabled = false;
    }
  };

  window.removeHeroVideo = async function () {
    if (!confirm('Remove the hero video?')) return;
    if (typeof apiFetch === 'function') await apiFetch('/api/admin/hero-video', 'DELETE');
    window.renderHeroVideoAdmin(null);
  };

  function injectAdminUploader() {
    var tagline = document.getElementById('set-tagline');
    if (!tagline || document.getElementById('hero-video-admin-group')) return;
    var anchor = tagline.closest('.form-group');
    if (!anchor) return;

    var g = document.createElement('div');
    g.className = 'form-group';
    g.id = 'hero-video-admin-group';
    g.innerHTML =
      '<label>Hero Video <span style="font-weight:400;color:var(--grey)">(plays behind the big “Lights. Camera. KFS.” text on the homepage — muted, looping)</span></label>' +
      '<div style="margin-bottom:10px;display:flex;align-items:center;gap:10px;flex-wrap:wrap">' +
        '<input type="file" id="hero-video-file" accept="video/mp4,video/webm,video/quicktime" style="display:none" data-onchange="uploadHeroVideo(this)">' +
        '<button data-action="triggerClick_hero_video_file" type="button" class="btn btn-secondary" id="hero-video-upload-btn">+ Upload Video</button>' +
        '<span id="hero-video-filename" style="font-size:13px;color:var(--grey);opacity:.7">No video uploaded</span>' +
        '<button data-action="removeHeroVideo" type="button" class="btn btn-secondary" id="hero-video-remove-btn" style="display:none">Remove</button>' +
      '</div>' +
      '<video id="hero-video-admin-preview" controls muted style="display:none;margin-top:6px;max-width:360px;width:100%;border-radius:8px;background:#000"></video>' +
      '<p style="font-size:12px;color:var(--grey);opacity:.7;margin-top:6px">MP4 / WebM / MOV, under 180MB. Tip: 10–30 seconds, 1080p, no audio needed — shorter loads faster. Changes show on the site within about a minute.</p>';
    anchor.parentNode.insertBefore(g, anchor.nextSibling);

    // Fill in the current video whenever the Settings tab is opened.
    var sec = document.getElementById('section-settings');
    if (sec && 'MutationObserver' in window) {
      var load = function () {
        if (!sec.classList.contains('active')) return;
        fetch('/api/settings?_=' + Date.now(), { credentials: 'same-origin' })
          .then(function (r) { return r.ok ? r.json() : {}; })
          .then(function (s) { window.renderHeroVideoAdmin(s.hero_video_url || null); })
          .catch(function () {});
      };
      new MutationObserver(load).observe(sec, { attributes: true, attributeFilter: ['class'] });
      load();
    }
  }

  function boot() { initHero(); injectAdminUploader(); }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot);
  else boot();
})();

// ── Admin: pending verification (Payment Gateway section) ─────────────────
function kfsHoldEsc(v) { return String(v ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
async function loadKfsHolds() {
  const box = document.getElementById('kfs-holds'), list = document.getElementById('kfs-holds-list');
  if (!box || !list) return;
  const d = await apiFetch('/api/admin/kfs-holds');
  if (!d || d.error || !Array.isArray(d.holds)) { box.hidden = true; return; }
  box.hidden = false;
  if (!d.holds.length) { list.innerHTML = '<div style="font-size:13px;opacity:.7">Nothing pending.</div>'; return; }
  list.innerHTML = d.holds.map(h => {
    const fields = Object.entries(h.answers || {})
      .filter(([, v]) => typeof v === 'string' && !/^https?:\/\//.test(v))
      .slice(0, 6)
      .map(([k, v]) => `<div><span style="opacity:.6">${kfsHoldEsc(k)}:</span> ${kfsHoldEsc(v)}</div>`).join('');
    return `<div style="border-top:1px solid rgba(128,128,128,.25);padding:12px 0;font-size:13px">
      <div style="display:flex;justify-content:space-between;gap:10px;flex-wrap:wrap"><strong>${kfsHoldEsc(h.title || h.kind)}</strong><span>₹${(Number(h.amount_paise) / 100).toLocaleString('en-IN')}</span></div>
      <div style="margin:4px 0">UTR: <span style="font-family:ui-monospace,monospace">${kfsHoldEsc(h.utr || '-')}</span></div>
      <div style="line-height:1.5">${fields}</div>
      <div style="margin-top:8px;display:flex;gap:8px;flex-wrap:wrap">
        <button class="sm" data-kh="verify" data-o="${kfsHoldEsc(h.order_id)}">Verify</button>
        <button class="sm bad" data-kh="reject" data-o="${kfsHoldEsc(h.order_id)}">Reject</button>
      </div></div>`;
  }).join('');
}
document.addEventListener('click', async (e) => {
  const b = e.target.closest && e.target.closest('[data-kh]');
  if (!b) return;
  const act = b.dataset.kh;
  if (act === 'reject' && !confirm('Reject this payment? The buyer gets a "payment failed" mail and the entry is deleted.')) return;
  b.disabled = true;
  await apiFetch(`/api/admin/kfs-holds/${encodeURIComponent(b.dataset.o)}/${act}`, 'POST', {});
  loadKfsHolds();
});
