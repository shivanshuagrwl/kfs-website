/* "Delivery" tab for the scanner page. Uses api(), esc(), toast(), sounds from scanner.js */
(() => {
  const bar = document.querySelector('.tab-bar'), scanTab = document.getElementById('tab-scan');
  bar.insertAdjacentHTML('beforeend', '<button class="tab-item" id="tab-btn-delivery">Delivery</button>');
  const pane = document.createElement('div');
  pane.id = 'tab-delivery'; pane.className = 'tab-content';
  const box = 'width:100%;box-sizing:border-box;padding:12px;margin:6px 0;border-radius:10px;font-size:16px';
  pane.innerHTML = `<div style="padding:12px">
    <select id="d-form" style="${box}"></select>
    <button class="btn btn-primary" id="d-cam">Scan delivery QR</button>
    <div id="d-reader"></div><div id="d-result"></div>
    <input id="d-q" placeholder="Search name, size, anything…" style="${box}">
    <div id="d-count"></div><div id="d-list"></div></div>`;
  scanTab.after(pane);
  const $ = id => document.getElementById(id);
  let items = [], cam = null, last = '', busy = false;

  const stopCam = async () => {
    if (!cam) return;
    const c = cam; cam = null;
    try { await c.stop(); c.clear(); } catch {}
    $('d-cam').textContent = 'Scan delivery QR';
  };

  function card(it, formId, title) {
    const el = document.createElement('div');
    el.style.cssText = 'border:1px solid #8886;border-radius:12px;padding:12px;margin:8px 0';
    el.innerHTML = (title ? `<b>${esc(title)}</b>` : '') + `<div>#${it.n}</div>` +
      it.fields.map(f => `<div>${esc(f.label)}: <b>${f.check === undefined ? esc(f.value || '—') : f.check ? '✅ TRUE' : '❌ FALSE'}</b></div>`).join('') +
      (it.delivered ? `<div style="color:#e5a00d">Delivered: ${esc(it.delivered)}</div>` : '');
    const b = document.createElement('button');
    b.className = it.delivered ? 'btn' : 'btn btn-primary';
    b.textContent = it.delivered ? 'Undo' : 'Mark delivered';
    b.onclick = async () => {
      if (it.delivered && b.textContent === 'Undo') { b.textContent = 'Tap again to undo'; return; }
      b.disabled = true;
      const { ok, data } = await api('POST', `/api/admin/delivery/${formId}/mark`, { key: it.key, undo: !!it.delivered });
      if (ok) { toast(it.delivered ? 'Undone' : 'Marked delivered'); if (!it.delivered) playSuccess(); }
      else { toast(data?.error || 'Failed, try again'); playError(); }
      $('d-result').innerHTML = ''; last = '';
      load();
    };
    el.append(b);
    return el;
  }

  function render() {
    const words = $('d-q').value.toLowerCase().split(/\s+/).filter(Boolean);
    const found = items.filter(it => {
      const text = `#${it.n} ${it.fields.map(f => f.value).join(' ')}`.toLowerCase();
      return words.every(w => text.includes(w));
    });
    $('d-count').textContent = `${items.filter(i => i.delivered).length} / ${items.length} delivered`;
    $('d-list').replaceChildren(...found.slice(0, 40).map(it => card(it, $('d-form').value)));
  }

  async function load() {
    const id = $('d-form').value;
    if (!id) { items = []; return render(); }
    const { ok, data } = await api('GET', `/api/admin/delivery/${id}/items`);
    if (id !== $('d-form').value) return;
    if (!ok) return toast(data?.error || 'Could not load');
    items = data.items; render();
  }

  async function onScan(code) {
    if (busy || code === last) return;
    busy = true; last = code;
    const { ok, data } = await api('POST', '/api/admin/delivery/lookup', { code });
    if (ok) {
      $('d-result').replaceChildren(card(data.item, data.formId, data.title));
      if (data.item.delivered) playError(); else playSuccess();
      vibrateDevice(100);
    } else { toast(data?.error || 'Scan failed'); playError(); last = ''; }
    setTimeout(() => { busy = false; }, 1500);
  }

  $('d-cam').onclick = async () => {
    if (cam) return stopCam();
    ensureAudioCtx(); last = '';
    cam = new Html5Qrcode('d-reader');
    try {
      await cam.start({ facingMode: 'environment' }, { fps: 12, qrbox: 230 }, onScan, () => {});
      $('d-cam').textContent = 'Stop camera';
    } catch { cam = null; toast('Camera not accessible'); }
  };
  $('d-form').onchange = () => { $('d-result').innerHTML = ''; load(); };
  $('d-q').oninput = render;

  const original = window.switchTab;
  window.switchTab = async tab => {
    const mine = tab === 'delivery';
    pane.classList.toggle('visible', mine);
    $('tab-btn-delivery').classList.toggle('active', mine);
    if (!mine) { await stopCam(); return original(tab); }
    original('');                       // hides the event tabs and stops auto-refresh
    if (_scanner && _scanning) {        // free the camera held by the event scanner
      _scanning = false;
      try { await _scanner.stop(); _scanner.clear(); } catch {}
      _scanner = null;
      $('start-scan-btn').style.display = 'flex';
      $('qr-reader-wrap').style.display = 'none';
    }
    const { ok, data } = await api('GET', '/api/admin/delivery/forms');
    if (!ok) return toast(data?.error || 'No access to delivery');
    const cur = $('d-form').value;
    $('d-form').innerHTML = '<option value="">— Select form —</option>' + data.map(f => `<option value="${esc(f.id)}">${esc(f.title)}</option>`).join('');
    $('d-form').value = cur;
    load();
  };
  $('tab-btn-delivery').onclick = () => window.switchTab('delivery');
})();
