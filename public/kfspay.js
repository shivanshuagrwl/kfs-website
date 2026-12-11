/* KFS Pay checkout — a drop-in alternative to Razorpay Checkout.
 *
 * The server creates the order and later verifies it with the KFS Pay server;
 * this file only shows the UPI QR, polls status and reports "paid" back to the
 * page. Nothing here is trusted by the server.
 *
 *   const Checkout = kfsGatewayCtor(orderData);   // Razorpay, or KFS Pay when the
 *   new Checkout({ handler, modal:{ondismiss} }).open();   // server says gateway === 'kfspay'
 *
 * Needs /kfspay-qr.js (vendored qrcode-generator, MIT) loaded first.
 */
(function () {
  'use strict';

  var POLL_MS = 3000;
  var DONE_HOLD_MS = 3700;   // success animation: ~2.7s of motion + ~1s hold
  var LOGO = '/images/kfs-logo-transparent.png';
  var CLOSE_MS = 160;

  /* ───────────────────────── gateway lookup ───────────────────────── */
  var gwCache = null, gwAt = 0, gwName = 'Razorpay';
  function gateway() {
    if (gwCache && Date.now() - gwAt < 20000) return gwCache;
    gwAt = Date.now();
    gwCache = fetch('/api/payment-gateway', { cache: 'no-store' })
      .then(function (r) { return r.ok ? r.json() : { gateway: 'razorpay' }; })
      .then(function (j) { gwName = j.gateway === 'kfspay' ? 'KFS Pay' : 'Razorpay'; return j.gateway === 'kfspay' ? 'kfspay' : 'razorpay'; })
      .catch(function () { return 'razorpay'; });
    return gwCache;
  }
  function applyLabels() {
    document.querySelectorAll('[data-gw-name]').forEach(function (el) { el.textContent = gwName; });
    document.querySelectorAll('[data-gw-method]').forEach(function (el) {
      el.textContent = gwName === 'KFS Pay' ? 'KFS Pay (UPI)' : 'Razorpay (UPI / Card / Net Banking)';
    });
    document.querySelectorAll('[data-gw-secure]').forEach(function (el) {
      el.textContent = gwName === 'KFS Pay' ? 'UPI payments verified server-side' : 'PCI-DSS Level 1 secured by Razorpay';
    });
    var b = document.getElementById('don-submit-btn');
    if (b && /^Donate with /.test(b.textContent)) b.textContent = 'Donate with ' + gwName;
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', function () { gateway().then(applyLabels); });
  else gateway().then(applyLabels);

  /* ───────────────────────── styles ───────────────────────── */
  var CSS = [
    '.kp-overlay{--kp-out:cubic-bezier(.23,1,.32,1);position:fixed;inset:0;z-index:100000;display:flex;align-items:center;justify-content:center;padding:16px;background:rgba(0,0,0,.62);-webkit-backdrop-filter:blur(6px);backdrop-filter:blur(6px);opacity:0;transition:opacity .18s ease-out}',
    '.kp-overlay.is-in{opacity:1}',
    '.kp-sheet{position:relative;width:100%;max-width:400px;max-height:calc(100dvh - 32px);overflow:auto;background:var(--card,#111);color:var(--white,#f5f5f5);border:1px solid var(--border,#1e1e1e);border-radius:20px;padding:26px 24px 22px;box-shadow:0 24px 70px rgba(0,0,0,.45);transform:translateY(10px) scale(.97);opacity:0;transition:transform .22s var(--kp-out),opacity .18s ease-out;outline:none}',
    '.kp-overlay.is-in .kp-sheet{transform:none;opacity:1}',
    '.kp-overlay.is-out{opacity:0;transition-duration:.16s}.kp-overlay.is-out .kp-sheet{transform:translateY(6px) scale(.98);opacity:0;transition-duration:.16s}',
    '.kp-x{position:absolute;top:12px;right:12px;width:34px;height:34px;display:grid;place-items:center;border:0;border-radius:50%;background:transparent;color:var(--grey,#888);cursor:pointer;transition:background-color .15s,color .15s,transform .16s var(--kp-out)}',
    '.kp-x:active{transform:scale(.92)}',
    '@media (hover:hover){.kp-x:hover{background:rgba(128,128,128,.16);color:var(--white,#f5f5f5)}}',
    '.kp-x:focus-visible,.kp-btn:focus-visible,.kp-more summary:focus-visible{outline:2px solid var(--white,#f5f5f5);outline-offset:2px}',
    '.kp-eyebrow{font-size:11px;letter-spacing:.12em;text-transform:uppercase;color:var(--grey,#888);font-weight:600;margin:0 0 6px}',
    '.kp-title{font-size:15px;font-weight:600;margin:0;padding-right:36px;line-height:1.35}',
    '.kp-amount{font-size:44px;font-weight:700;letter-spacing:-.03em;line-height:1;margin:18px 0 6px;font-variant-numeric:tabular-nums}',
    '.kp-amount small{font-size:24px;font-weight:600;color:var(--grey,#888);margin-right:3px;letter-spacing:0}',
    '.kp-hint{font-size:12px;line-height:1.5;color:var(--grey,#888);margin:0}',
    '.kp-hint b{color:var(--white,#f5f5f5);font-weight:600}',
    '.kp-qrwrap{display:flex;justify-content:center;margin:18px 0 14px}',
    '.kp-qr{width:188px;height:188px;padding:12px;background:#fff;border-radius:16px;line-height:0;box-shadow:0 0 0 1px rgba(128,128,128,.18)}',
    '.kp-qr svg{width:100%;height:100%;display:block}',
    '.kp-btn{display:none;align-items:center;justify-content:center;width:100%;padding:13px 18px;border:0;border-radius:12px;background:var(--white,#f5f5f5);color:var(--black,#0a0a0a);font:inherit;font-size:14px;font-weight:700;letter-spacing:.02em;text-decoration:none;cursor:pointer;margin-bottom:14px;transition:transform .16s var(--kp-out),opacity .15s}',
    '.kp-btn:active{transform:scale(.97)}',
    '@media (hover:hover){.kp-btn:hover{opacity:.88}}',
    '.kp-btn.kp-solid{display:flex}',
    '.kp-status{display:flex;align-items:center;gap:10px;padding:11px 14px;border:1px solid var(--border,#1e1e1e);border-radius:12px;font-size:13px;color:var(--grey,#888)}',
    '.kp-status .kp-t{margin-left:auto;font-variant-numeric:tabular-nums;font-size:12px}',
    '.kp-dot{width:8px;height:8px;border-radius:50%;background:#e0a526;flex-shrink:0;animation:kp-pulse 1.4s ease-in-out infinite}',
    '@keyframes kp-pulse{50%{opacity:.25}}',
    '.kp-more{margin-top:12px;font-size:12px;color:var(--grey,#888)}',
    '.kp-more summary{cursor:pointer;padding:4px 0;width:fit-content;border-radius:4px}',
    '.kp-more form{margin-top:10px;display:flex;gap:8px}',
    '.kp-more input{flex:1;min-width:0;background:var(--black,#0a0a0a);color:var(--white,#f5f5f5);border:1px solid var(--border,#1e1e1e);border-radius:10px;padding:10px 12px;font:inherit;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:13px;letter-spacing:.04em;outline:none;transition:border-color .15s}',
    '.kp-more input:focus{border-color:var(--grey,#888)}',
    '.kp-more button{border:1px solid var(--border,#1e1e1e);background:transparent;color:var(--white,#f5f5f5);border-radius:10px;padding:0 14px;font:inherit;font-size:12px;font-weight:600;cursor:pointer;transition:transform .16s var(--kp-out),border-color .15s}',
    '.kp-more button:active{transform:scale(.97)}.kp-more button:disabled{opacity:.5}',
    '.kp-err{min-height:1.2em;margin-top:8px;font-size:12px;color:#ff453a}',
    '.kp-center{text-align:center;padding:14px 4px 4px}',
    '.kp-center h3{margin:14px 0 6px;font-size:20px;font-weight:700;letter-spacing:-.01em}',
    '.kp-center p{margin:0;font-size:13px;line-height:1.5;color:var(--grey,#888)}',
    '.kp-center .kp-btn{display:flex;margin:18px 0 0}',
    '.kp-tick{position:relative;width:76px;height:76px;margin:6px auto 0}',
    '.kp-tick svg{width:100%;height:100%;display:block;overflow:visible}',
    '.kp-tick circle,.kp-tick path{fill:none;stroke:#34c759;stroke-width:3;stroke-linecap:round;stroke-linejoin:round}',
    '.kp-tick circle{stroke-dasharray:189;stroke-dashoffset:189;animation:kp-draw .5s var(--kp-out) forwards}',
    '.kp-tick path{stroke-dasharray:44;stroke-dashoffset:44;animation:kp-draw .38s var(--kp-out) .22s forwards}',
    '.kp-tick::after{content:"";position:absolute;inset:0;border-radius:50%;border:2px solid #34c759;opacity:0;animation:kp-ring .7s ease-out .3s}',
    '@keyframes kp-draw{to{stroke-dashoffset:0}}',
    '@keyframes kp-ring{0%{opacity:.5;transform:scale(.9)}100%{opacity:0;transform:scale(1.5)}}',
    '.kp-warn{width:56px;height:56px;margin:6px auto 0;border-radius:50%;display:grid;place-items:center;background:rgba(255,69,58,.12);color:#ff453a}',
    '.kp-panel[hidden]{display:none}',
    '.kp-panel.kp-swap{animation:kp-in .22s var(--kp-out) both}',
    '@keyframes kp-in{from{opacity:0;transform:translateY(6px)}}',
    '@media (max-width:560px){.kp-overlay{align-items:flex-end;padding:0}.kp-sheet{max-width:none;border-radius:22px 22px 0 0;padding-bottom:calc(22px + env(safe-area-inset-bottom));transform:translateY(28px);max-height:92dvh}.kp-overlay.is-out .kp-sheet{transform:translateY(20px)}}',
    '.kp-ok{--kp-ac:#34c759;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:12px;min-height:300px;padding:10px 4px 6px;text-align:center}',
    '.kp-ok.is-pending{--kp-ac:#e0a526}',
    '.kp-slot{position:relative;width:64px;height:64px;display:grid}',
    '.kp-slot>*{grid-area:1/1;place-self:center}',
    '.kp-lg{width:64px;height:64px;object-fit:contain;opacity:0;animation:kp-lgin .5s var(--kp-out) 1.3s both}',
    '.kp-lgtxt{display:grid;place-items:center;font-weight:800;font-size:22px;letter-spacing:.04em}',
    '.kp-mc{width:78px;height:78px;animation:kp-mout .3s ease-in 1.2s forwards}',
    '.kp-mc *{fill:none;stroke:var(--kp-ac);stroke-width:4;stroke-linecap:round;stroke-linejoin:round;stroke-dasharray:1;stroke-dashoffset:1}',
    '.kp-mc circle{animation:kp-dr .7s var(--kp-out) .15s forwards}',
    '.kp-mc path{animation:kp-dr .4s var(--kp-out) .65s forwards}',
    '.kp-word{display:flex;overflow:hidden;font-size:40px;line-height:1.05;font-weight:800;letter-spacing:-.03em;padding:2px 2px 4px}',
    '.kp-word i{display:block;font-style:normal;transform:translateY(105%);animation:kp-rise .6s var(--kp-out) calc(1.6s + var(--i) * .07s) both}',
    '.kp-ul{display:block;width:56px;height:3px;border-radius:2px;background:var(--kp-ac);transform:scaleX(0);animation:kp-ul .5s var(--kp-out) 2.1s both}',
    '.kp-msg{margin-top:6px;opacity:0;animation:kp-up .4s var(--kp-out) 2.3s both}',
    '.kp-msg h3{margin:0 0 4px;font-size:16px;font-weight:600}',
    '.kp-msg p{margin:0 auto;max-width:260px;font-size:12px;line-height:1.5;color:var(--grey,#888)}',
    '@keyframes kp-dr{to{stroke-dashoffset:0}}',
    '@keyframes kp-mout{to{opacity:0;transform:scale(.8)}}',
    '@keyframes kp-lgin{from{opacity:0;transform:scale(.6)}to{opacity:1;transform:none}}',
    '@keyframes kp-rise{from{transform:translateY(105%)}to{transform:none}}',
    '@keyframes kp-ul{from{transform:scaleX(0)}to{transform:none}}',
    '@keyframes kp-up{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:none}}',
    '@media (prefers-reduced-motion:reduce){.kp-overlay,.kp-sheet,.kp-x,.kp-btn,.kp-more button,.kp-panel.kp-swap{transition:none!important;animation:none!important}.kp-dot{animation:none}.kp-tick circle,.kp-tick path{animation:none;stroke-dashoffset:0}.kp-tick::after{display:none}}',
    '@media (prefers-reduced-motion:reduce){.kp-ok *{animation-duration:.01ms!important;animation-delay:0s!important}}'
  ].join('\n');
  var cssDone = false;
  function ensureCss() {
    if (cssDone) return; cssDone = true;
    var s = document.createElement('style'); s.setAttribute('data-kfspay', ''); s.textContent = CSS; document.head.appendChild(s);
  }

  /* ───────────────────────── helpers ───────────────────────── */
  var SVG_X = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><line x1="6" y1="6" x2="18" y2="18"/><line x1="18" y1="6" x2="6" y2="18"/></svg>';
  var SVG_TICK = '<div class="kp-tick" aria-hidden="true"><svg viewBox="0 0 76 76"><circle cx="38" cy="38" r="30"/><path d="M25 39l9 9 18-20"/></svg></div>';
  var SVG_WARN = '<div class="kp-warn" aria-hidden="true"><svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><line x1="12" y1="7.5" x2="12" y2="12.5"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg></div>';

  function rupees(paise) {
    var n = paise / 100;
    return n.toLocaleString('en-IN', { minimumFractionDigits: paise % 100 ? 2 : 0, maximumFractionDigits: 2 });
  }
  function el(tag, cls, html) { var e = document.createElement(tag); if (cls) e.className = cls; if (html != null) e.innerHTML = html; return e; }
  function mmss(ms) { var t = Math.max(0, Math.floor(ms / 1000)); return Math.floor(t / 60) + ':' + String(t % 60).padStart(2, '0'); }
  function csrf() { try { return typeof _csrfToken !== 'undefined' ? _csrfToken || '' : ''; } catch (e) { return ''; } }
  var isMobile = /Android|iPhone|iPad|iPod/i.test(navigator.userAgent || '');

  /* ───────────────────────── modal ───────────────────────── */
  var open = null; // only one at a time

  function openModal(cfg) {
    if (open) return;
    ensureCss();
    var order = cfg.order;
    var id = String(order.order_id || '').replace(/^kfs_/, '');
    var payPaise = order.pay_amount_paise || order.amount_paise;
    // 'both' = auto-confirm for 90s, then UTR box · 'auto' = auto-confirm only (expires) · 'manual' = pay exact amount, enter UTR, admin confirms
    var mode = order.confirm_mode === 'auto' || order.confirm_mode === 'manual' ? order.confirm_mode : 'both';
    var prevFocus = document.activeElement;
    var finished = false, timers = [], pollT = null, tickT = null;

    var overlay = el('div', 'kp-overlay');
    overlay.setAttribute('role', 'dialog'); overlay.setAttribute('aria-modal', 'true'); overlay.setAttribute('aria-labelledby', 'kp-title');
    var sheet = el('div', 'kp-sheet'); sheet.tabIndex = -1;
    var x = el('button', 'kp-x', SVG_X); x.type = 'button'; x.setAttribute('aria-label', 'Close payment');
    sheet.appendChild(x);

    /* pay panel */
    var pay = el('div', 'kp-panel');
    var eyebrow = el('p', 'kp-eyebrow'); eyebrow.textContent = 'KFS Pay · UPI';
    var title = el('h2', 'kp-title'); title.id = 'kp-title'; title.textContent = cfg.title || 'Payment';
    var amount = el('div', 'kp-amount', '<small>₹</small>'); amount.appendChild(document.createTextNode(rupees(payPaise)));
    var hint = el('p', 'kp-hint');
    hint.innerHTML = mode === 'manual'
      ? 'Pay <b></b>, then enter the UPI transaction ID below. Your entry is confirmed after our team verifies the payment.'
      : 'Pay <b></b> exactly — the paise match this payment to your order.';
    hint.querySelector('b').textContent = '₹' + rupees(payPaise);
    var qrWrap = el('div', 'kp-qrwrap'), qrBox = el('div', 'kp-qr'); qrBox.setAttribute('role', 'img'); qrBox.setAttribute('aria-label', 'UPI QR code for ₹' + rupees(payPaise));
    qrWrap.appendChild(qrBox);
    var upi = typeof order.upi_link === 'string' && order.upi_link.indexOf('upi://pay?') === 0 ? order.upi_link : '';
    try {
      if (upi && typeof qrcode === 'function') { var q = qrcode(0, 'M'); q.addData(upi); q.make(); qrBox.innerHTML = q.createSvgTag({ cellSize: 4, margin: 0, scalable: true }); }
      else qrBox.textContent = 'QR unavailable';
    } catch (e) { qrBox.textContent = 'QR unavailable'; }
    var app = el('a', 'kp-btn' + (isMobile && upi ? ' kp-solid' : '')); app.textContent = 'Pay in UPI app'; if (upi) app.href = upi;
    var status = el('div', 'kp-status'); status.setAttribute('role', 'status'); status.setAttribute('aria-live', 'polite');
    var dot = el('span', 'kp-dot'), stText = el('span'), timer = el('span', 'kp-t');
    var WAIT_TXT = mode === 'manual' ? 'Pay, then enter your UPI transaction ID below' : 'Waiting for payment…';
    stText.textContent = WAIT_TXT;
    status.append(dot, stText, timer);
    var more = el('details', 'kp-more');
    more.innerHTML = '<summary>Paid but not updating?</summary><form novalidate><input inputmode="numeric" maxlength="12" autocomplete="off" placeholder="UPI transaction ID (12 digits)" aria-label="UPI transaction ID"><button type="submit">Submit</button></form><div class="kp-err" role="alert"></div>';
    var form = more.querySelector('form'), utrIn = more.querySelector('input'), utrBtn = more.querySelector('button'), utrErr = more.querySelector('.kp-err');
    // Shown when the 90-second window ends: the waiting line goes away, and the buyer either pays-and-enters-UTR or retries / cancels.
    var endNote = el('div', 'kp-endnote', '<strong>Timer has ended.</strong> If you have completed the payment, enter the UPI transaction ID below. Otherwise retry or cancel.');
    endNote.hidden = true;
    endNote.style.cssText = 'font-size:13px;line-height:1.5;color:#f0b429;padding:10px 12px;border-radius:12px;background:rgba(240,180,41,.08);border:1px solid rgba(240,180,41,.25)';
    var retryBtn = el('button', 'kp-btn', 'Retry'); retryBtn.type = 'button';
    var cancelBtn = el('button', 'kp-btn', 'Cancel'); cancelBtn.type = 'button';
    var actRow = el('div', 'kp-actrow'); actRow.hidden = true;
    actRow.style.cssText = 'gap:8px;margin-top:10px;';
    retryBtn.classList.add('kp-solid'); cancelBtn.classList.add('kp-solid');
    retryBtn.style.flex = '1'; cancelBtn.style.flex = '1';
    cancelBtn.style.cssText += ';background:transparent;color:var(--white,#f5f5f5);border:1px solid rgba(255,255,255,.22)';
    actRow.append(retryBtn, cancelBtn);
    if (mode === 'manual') { more.open = true; more.querySelector('summary').textContent = 'Enter UPI transaction ID after paying'; }
    pay.append(eyebrow, title, amount, hint, qrWrap, app, status);
    if (mode === 'both') pay.append(endNote);
    if (mode !== 'auto') pay.append(more);   // auto-only: no UTR box at all
    if (mode === 'both') pay.append(actRow);
    // 90-second auto-confirm window. The server sends ui_exp; fall back to 90s from now if it is missing.
    var uiEnd = order.ui_exp || (Date.now() + 90000);
    // Time is up: open the UTR box and offer Cancel. Polling continues, so a bank SMS can still confirm the payment.
    if (mode === 'both') timers.push(setTimeout(function () {
      if (finished || !open) return;
      status.hidden = true;
      endNote.hidden = false;
      more.open = true;
      actRow.hidden = false; actRow.style.display = 'flex';
    }, Math.max(0, uiEnd - Date.now())));
    // Auto-only: at 90s say so; after a 10s grace for the bank SMS, check once more, then expire (buyer starts again for a fresh QR).
    if (mode === 'auto') {
      timers.push(setTimeout(function () { if (!finished && open) stText.textContent = 'Confirming payment…'; }, Math.max(0, uiEnd - Date.now())));
      timers.push(setTimeout(function () {
        if (finished || !open) return;
        fetch('/api/kfspay/status/' + encodeURIComponent(id), { cache: 'no-store', credentials: 'include' })
          .then(function (r) { return r.ok ? r.json() : null; })
          .catch(function () { return null; })
          .then(function (j) { if (finished) return; if (j && j.status === 'paid') paid(); else expired(); });
      }, Math.max(0, (order.exp || (uiEnd + 10000)) - Date.now())));
    }
    retryBtn.addEventListener('click', function () { close('retry'); });
    cancelBtn.addEventListener('click', function () { close('cancel'); });
    sheet.appendChild(pay);

    /* done + failed panels */
    var done = el('div', 'kp-panel kp-ok'); done.hidden = true; done.setAttribute('role', 'status');
    var outcome = null; // 'paid' | 'pending' once the success animation has started
    var fail = el('div', 'kp-panel kp-center', SVG_WARN + '<h3></h3><p></p><button class="kp-btn" type="button">Close</button>'); fail.hidden = true;
    sheet.append(done, fail);
    overlay.appendChild(sheet);

    /* lifecycle */
    function swap(panel) {
      [pay, done, fail].forEach(function (p) { p.hidden = p !== panel; });
      panel.classList.remove('kp-swap'); void panel.offsetWidth; panel.classList.add('kp-swap');
    }
    function cleanup() {
      finished = true; clearTimeout(pollT); clearInterval(tickT); timers.forEach(clearTimeout);
      document.removeEventListener('keydown', onKey, true);
      document.removeEventListener('visibilitychange', onVis);
      document.documentElement.style.overflow = prevOverflow;
    }
    // mode: 'paid' (auto-confirmed), 'pending' (UTR accepted, awaiting admin check), or anything else (closed by buyer)
    function close(mode) {
      if (!open) return; var me = open; open = null; cleanup();
      if (outcome && mode !== 'paid' && mode !== 'pending') mode = outcome; // X pressed mid-animation: the payment already succeeded
      overlay.classList.add('is-out');
      setTimeout(function () {
        overlay.remove();
        try { if (prevFocus && prevFocus.focus) prevFocus.focus(); } catch (e) {}
        if (mode === 'paid') cfg.onPaid && cfg.onPaid();
        else if (mode === 'pending') cfg.onPending && cfg.onPending();
        else cfg.onClose && cfg.onClose();
      }, CLOSE_MS);
    }
    function expired() {
      if (finished) return; cleanup();
      fail.querySelector('h3').textContent = 'This payment window expired';
      fail.querySelector('p').textContent = mode === 'auto' ? 'We did not receive the payment in time. Close this and try again to get a fresh QR. If money was deducted, contact the organisers with your UPI reference.' : 'Close this and start again to get a fresh QR. If you already paid, contact the organisers with your UPI reference.';
      fail.querySelector('button').textContent = 'Try again';
      swap(fail); fail.querySelector('button').focus();
    }
    // Success screen (~3.7s): tick draws in a ring → becomes the logo → word rises → message.
    // kind 'paid' = auto-confirmed · 'pending' = UTR accepted, our team verifies and emails.
    function showDone(kind) {
      if (finished || outcome) return;
      outcome = kind; cleanup();
      var pend = kind === 'pending';
      done.classList.toggle('is-pending', pend);
      done.textContent = '';
      var slot = el('div', 'kp-slot');
      slot.innerHTML = '<svg class="kp-mc" viewBox="0 0 100 100" aria-hidden="true"><circle cx="50" cy="50" r="42" pathLength="1"/><path pathLength="1" d="' + (pend ? 'M50 28v24l14 9' : 'M30 52l14 14 27-30') + '"/></svg>';
      var logo = el('img', 'kp-lg'); logo.alt = ''; logo.decoding = 'async'; logo.src = LOGO;
      logo.addEventListener('error', function () { var t = el('span', 'kp-lg kp-lgtxt'); t.textContent = 'KFS'; if (logo.parentNode) logo.parentNode.replaceChild(t, logo); });
      slot.appendChild(logo);
      var word = el('div', 'kp-word'); word.setAttribute('aria-hidden', 'true');
      (pend ? 'Noted' : 'Paid').split('').forEach(function (ch, i) { var s = el('i'); s.style.setProperty('--i', i); s.textContent = ch; word.appendChild(s); });
      var msg = el('div', 'kp-msg'), h = el('h3'), p = el('p');
      h.textContent = pend ? 'Reference received' : 'Payment received';
      p.textContent = pend ? 'We’ll verify your payment and email you once it’s confirmed.' : '₹' + rupees(payPaise) + ' confirmed. You’re all set.';
      msg.append(h, p);
      done.append(slot, word, el('i', 'kp-ul'), msg);
      swap(done);
      timers.push(setTimeout(function () { close(kind); }, DONE_HOLD_MS));
    }
    function paid() { showDone('paid'); }
    function applyStatus(s) {
      if (s === 'paid') return paid();
      if (s === 'expired') return expired();
      if (s === 'submitted') { stText.textContent = 'Reference received — waiting for confirmation'; more.hidden = true; }
      else if (s === 'rejected') { stText.textContent = 'Couldn’t match that reference — check it and retry'; more.hidden = false; more.open = true; utrBtn.disabled = false; }
      else { stText.textContent = WAIT_TXT; }
    }
    function poll() {
      if (finished) return;
      fetch('/api/kfspay/status/' + encodeURIComponent(id), { cache: 'no-store', credentials: 'include' })
        .then(function (r) { return r.ok ? r.json() : null; })
        .then(function (j) { if (j && j.status) applyStatus(j.status); })
        .catch(function () {})
        .then(function () { if (!finished) pollT = setTimeout(poll, POLL_MS); });
    }
    function onVis() { if (!document.hidden && !finished) { clearTimeout(pollT); poll(); } } // back from the UPI app → check immediately
    function onKey(e) {
      if (e.key === 'Escape') { e.stopPropagation(); close(false); return; }
      if (e.key !== 'Tab') return;
      var f = Array.prototype.filter.call(sheet.querySelectorAll('button,a[href],input,summary'), function (n) { return n.offsetParent !== null && !n.disabled; });
      if (!f.length) return;
      var first = f[0], last = f[f.length - 1];
      if (e.shiftKey && (document.activeElement === first || document.activeElement === sheet)) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
    }

    x.addEventListener('click', function () { close(false); });
    fail.querySelector('button').addEventListener('click', function () { close(false); });
    overlay.addEventListener('mousedown', function (e) { if (e.target === overlay && !finished) close(false); });
    utrIn.addEventListener('input', function () { utrIn.value = utrIn.value.replace(/\D/g, '').slice(0, 12); utrErr.textContent = ''; });
    form.addEventListener('submit', function (e) {
      e.preventDefault();
      if (!/^\d{12}$/.test(utrIn.value)) { utrErr.textContent = 'Enter the 12-digit UPI transaction ID from your UPI app.'; return; }
      utrBtn.disabled = true; utrErr.textContent = '';
      fetch('/api/kfspay/' + encodeURIComponent(id) + '/utr', {
        method: 'POST', credentials: 'include',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf() },
        body: JSON.stringify({ utr: utrIn.value })
      }).then(function (r) { return r.json().then(function (j) { return { ok: r.ok, j: j }; }); })
        .then(function (res) { if (res.ok) { if (finished) return; showDone('pending'); } else { utrErr.textContent = res.j.error || 'Could not submit that reference.'; utrBtn.disabled = false; } })
        .catch(function () { utrErr.textContent = 'Network error — try again.'; utrBtn.disabled = false; });
    });

    var prevOverflow = document.documentElement.style.overflow;
    document.documentElement.style.overflow = 'hidden';
    document.body.appendChild(overlay);
    open = { close: close };
    document.addEventListener('keydown', onKey, true);
    document.addEventListener('visibilitychange', onVis);
    requestAnimationFrame(function () { overlay.classList.add('is-in'); sheet.focus({ preventScroll: true }); });

    /* 90-second auto-confirm window. At zero the UTR prompt opens (see timer above); the payment itself stays open. */
    function tick() {
      var left = uiEnd - Date.now();
      if (left <= 0) { timer.textContent = ''; clearInterval(tickT); return; }
      timer.textContent = mmss(left);
    }
    if (mode !== 'manual') { tick(); tickT = setInterval(tick, 1000); } else timer.textContent = '';
    pollT = setTimeout(poll, 1200);
  }

  /* ───────────────────────── Razorpay-compatible adapter ───────────────────────── */
  function checkoutFor(order) {
    return function KfsCheckout(opts) {
      opts = opts || {};
      this.open = function () {
        openModal({
          order: order,
          title: opts.description || 'Payment',
          onPaid: function () {
            // The server re-verifies with KFS Pay; these fields are only carriers for the order id.
            opts.handler && opts.handler({ razorpay_order_id: order.order_id, razorpay_payment_id: order.order_id, razorpay_signature: 'kfspay' });
          },
          // UTR accepted but bank credit not confirmed yet. The server saves the entry as pending and shows the thank-you screen.
          onPending: function () {
            opts.handler && opts.handler({ razorpay_order_id: order.order_id, razorpay_payment_id: order.order_id, razorpay_signature: 'kfspay' });
          },
          onClose: function () { opts.modal && opts.modal.ondismiss && opts.modal.ondismiss(); }
        });
      };
    };
  }

  window.kfsGatewayCtor = function (orderData) {
    return orderData && orderData.gateway === 'kfspay' ? checkoutFor(orderData) : window.Razorpay;
  };
  window.KfsPay = {
    isActive: function () { return gateway().then(function (g) { return g === 'kfspay'; }); },
    gatewayName: function () { return gwName; },
    refreshLabels: applyLabels
  };
})();
