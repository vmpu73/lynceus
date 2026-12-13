/* Lynceus LLayout: move and resize the chart cards of one grid (Live tab, Edge Cores, ESX top, recorded values).
 *
 *   const l = LLayout.attach(gridEl, {key: 'live:edge', store?: {get() -> state|null, set(state|null)}, order?: ids => void,
 *                                     id?: el -> string, resetHost?: el})
 *   state = {order: [id, ...], size: {id: {w: columns (0 = full row), h: plot height px (0 = default)}}}
 *
 * Each card gets a handle (⠿) at the start of its header: drag it to move the card (a bar shows where it will land),
 * click it for size options, or use the keyboard (Alt + left / right: move, Alt + Shift + left / right: narrower / wider,
 * Alt + up / down: lower / taller). The bottom-right corner resizes: width snaps to grid columns, height sets the plot.
 * The corner is hidden until the pointer is on the card or focus is inside it; on touch screens (no hover) it is always shown,
 * with a larger target. Each card keeps its own height: a taller card does not stretch the others in its row.
 * The layout is kept per user and screen: by default in this browser (localStorage), or through opts.store (Live tab:
 * the server, with the rest of the live view settings). "Reset layout" (shown while the layout differs from the default)
 * brings the default back. opts.order: the page owns the order (it is told the new order instead of the DOM being moved).
 */
(function () {
  'use strict';
  const tr = s => { try { return typeof T === 'function' ? T(s) : s; } catch (e) { return s; } };
  const clamp = (v, a, b) => (v < a ? a : v > b ? b : v);
  // Keys, steps and labels come from the shared chart rules table (static/chart.js LChart.RULES).
  const RU = (window.LChart && LChart.RULES) || { step: { cardHeight: 40, cardHeightMin: 120, cardHeightMax: 900 }, text: {} };
  const HMIN = RU.step.cardHeightMin, HMAX = RU.step.cardHeightMax, HSTEP = RU.step.cardHeight;
  const TX = k => tr(RU.text[k] || ({ grip: 'Drag to move this card. Click for size options. Keyboard: Alt + arrow keys', gripLabel: 'Move or resize this card', corner: 'Drag to resize: width snaps to the grid columns, height sets the chart', resetLayout: 'Reset layout', resetLayoutTip: 'Put the cards of this screen back in their default order and size' })[k]);
  const CSS = `
[data-lcl]{align-items:start}
[data-lcl]>*{position:relative}
button.lcl-grip{all:unset;box-sizing:border-box;flex:none;width:22px;height:24px;margin:0 2px 0 -6px;display:inline-grid;place-items:center;border-radius:4px;
 cursor:grab;color:var(--mut,#7a8a93);font-size:15px;line-height:1;letter-spacing:-1px;touch-action:none;user-select:none}
html [data-lcl] button.lcl-grip{padding:0!important;min-height:0!important;height:24px!important;width:22px!important;border:0!important;background:none!important;font-size:15px!important;box-shadow:none}
html [data-lcl] button.lcl-grip:hover{background:color-mix(in srgb,currentColor 12%,transparent)!important}
button.lcl-grip:hover{background:color-mix(in srgb,currentColor 12%,transparent);color:var(--fg,inherit)}
html [data-lcl] button.lcl-grip:focus-visible{box-shadow:0 0 0 2px var(--ac,#0072a3)}
.lcl-rz{position:absolute;right:2px;bottom:2px;width:12px;height:12px;cursor:nwse-resize;z-index:3;touch-action:none;opacity:0;transition:opacity .15s;
 background:linear-gradient(135deg,transparent 0 52%,var(--mut,#7a8a93) 52% 58%,transparent 58% 76%,var(--mut,#7a8a93) 76% 82%,transparent 82%)}
.lcl-host{position:relative}
[data-lcl]>:hover .lcl-rz,[data-lcl]>:focus-within .lcl-rz{opacity:.7}
.lcl-rz:hover,.lcl-sizing .lcl-rz{opacity:1}
@media (hover:none),(pointer:coarse){.lcl-rz{opacity:.7;width:22px;height:22px}}
.lc-maxed .lcl-rz,html [data-lcl] .lc-maxed button.lcl-grip,html [data-lcl] .lc-maxed+* button.lcl-grip{display:none!important}
.lcl-moving{opacity:.92;z-index:60!important;box-shadow:0 14px 40px rgba(0,0,0,.35)!important;pointer-events:none;transition:none!important}
.lcl-sizing{outline:2px dashed var(--ac,#0072a3);outline-offset:2px}
.lcl-ind{position:fixed;z-index:1200;width:4px;border-radius:2px;background:var(--ac,#0072a3);pointer-events:none;box-shadow:0 0 0 3px color-mix(in srgb,var(--ac,#0072a3) 25%,transparent)}
.lcl-ind[hidden]{display:none}
.lcl-tag{position:fixed;z-index:1201;pointer-events:none;padding:3px 8px;border-radius:10px;font-size:12px;background:var(--card,#fff);color:var(--fg,#222);border:1px solid var(--line,#ccc);box-shadow:0 2px 8px rgba(0,0,0,.2);white-space:nowrap}
.lcl-tag[hidden]{display:none}
.lcl-bar{display:flex;justify-content:flex-end;margin:-6px 0 6px}
.lcl-bar[hidden]{display:none}
button.lcl-reset{font-size:12px}
.lcl-menu{position:fixed;z-index:1150;min-width:230px;padding:4px 0;background:var(--card,#fff);color:var(--fg,#222);border:1px solid var(--line,#ccc);border-radius:4px;box-shadow:0 6px 18px rgba(0,0,0,.25);font-size:13px}
.lcl-menu .h{padding:6px 14px 2px;font-size:11.5px;color:var(--mut,#777);font-weight:600}
.lcl-menu .s{height:1px;margin:4px 0;background:var(--line,#ddd)}
.lcl-menu button{all:unset;box-sizing:border-box;display:flex;gap:8px;align-items:center;width:100%;padding:6px 14px;cursor:pointer}
.lcl-menu button:hover,.lcl-menu button:focus-visible{background:color-mix(in srgb,currentColor 9%,transparent)}
.lcl-menu button[aria-disabled=true]{opacity:.45;cursor:default}
.lcl-menu .ck{width:14px;text-align:center;font-weight:700;color:var(--ac,#0072a3)}
.lcl-menu .kb{margin-left:auto;padding-left:14px;color:var(--mut,#777);font-size:11.5px}`;
  function css() { if (document.getElementById('lclayout-css')) return; const s = document.createElement('style'); s.id = 'lclayout-css'; s.textContent = CSS; document.head.append(s); }
  const user = () => { try { return (typeof me !== 'undefined' && me && me.name) || ''; } catch (e) { return ''; } };
  const lsKey = k => 'lcl:' + user() + ':' + k;
  const lsGet = k => { try { const v = JSON.parse(localStorage.getItem(lsKey(k)) || 'null'); return v && typeof v === 'object' ? v : null; } catch (e) { return null; } };
  const lsSet = (k, v) => { try { if (v) localStorage.setItem(lsKey(k), JSON.stringify(v)); else localStorage.removeItem(lsKey(k)); } catch (e) { /* storage blocked: layout lasts until reload */ } };
  const empty = s => !s || (!(s.order || []).length && !Object.keys(s.size || {}).length);
  const ALL = new Set(); // attached grids (other instances with the same key repaint after a change)

  function attach(grid, o) {
    o = o || {}; css();
    if (grid._lcl) return grid._lcl;
    grid.setAttribute('data-lcl', o.key || '');
    const idOf = o.id || (el => el.dataset.lck || ((el.querySelector('h2>span:not(.lcl-grip)') || el.querySelector('h2') || {}).textContent || '').replace('⠿', '').trim());
    const cards = () => [...grid.children].filter(el => !el.hidden && el.nodeType === 1 && !el.classList.contains('lcl-skip') && !el.classList.contains('empty') && idOf(el));
    const store = o.store || { get: () => lsGet(o.key), set: v => lsSet(o.key, v) };
    let S = norm(store.get()), busy = false;
    function norm(s) { s = s && typeof s === 'object' ? s : {}; return { order: Array.isArray(s.order) ? s.order.slice() : [], size: s.size && typeof s.size === 'object' ? Object.assign({}, s.size) : {} }; }
    // "Reset layout": above the grid, only while the layout is not the default.
    const bar = document.createElement('div'), rb = document.createElement('button');
    bar.className = 'lcl-bar'; rb.type = 'button'; rb.className = 'l lcl-reset'; rb.textContent = TX('resetLayout');
    rb.title = TX('resetLayoutTip'); rb.onclick = () => reset();
    bar.append(rb); bar.hidden = true;
    const placeBar = () => { if (bar.isConnected) return; if (o.resetHost) o.resetHost.append(bar); else if (grid.parentNode) grid.before(bar); };

    const cols = () => { const t = getComputedStyle(grid).gridTemplateColumns; return t && t !== 'none' ? t.split(/\s+/).filter(Boolean).length : 1; };
    const charts = el => [...el.querySelectorAll('.lc')].map(e => e._lc).filter(Boolean);
    function applySize(el) {
      const z = S.size[idOf(el)] || {}, n = cols();
      el.style.gridColumn = z.w === 0 ? '1 / -1' : z.w > 1 ? `span ${Math.min(z.w, n)}` : '';
      for (const c of charts(el)) {
        if (c._lclH0 == null) c._lclH0 = c.options.height || 240;
        const want = z.h ? clamp(z.h, HMIN, HMAX) : c._lclH0;
        if (c.options.height !== want && !c.view.max) c.update(null, { height: want });
      }
    }
    function decorate(el) {
      if (el._lclOn) return; el._lclOn = 1;
      const hd = el.querySelector(':scope>h2, :scope>.ch, :scope>.wsh, :scope h2');
      const g = document.createElement('button'); g.type = 'button'; g.className = 'lcl-grip'; g.textContent = '⠿';
      g.title = TX('grip');
      g.setAttribute('aria-label', TX('gripLabel')); g.setAttribute('aria-haspopup', 'menu');
      if (hd) hd.prepend(g); else el.prepend(g);
      const rz = document.createElement('div'); rz.className = 'lcl-rz'; rz.title = TX('corner');
      // A wrapper around the card (Edge Cores: .cbox with the chart card and its login notice) gets the corner on the card itself.
      const host = el.classList.contains('card') ? el : el.querySelector(':scope>.card') || el; host.classList.add('lcl-host'); host.append(rz);
      g.addEventListener('pointerdown', e => startMove(e, el, g));
      g.addEventListener('keydown', e => key(e, el, g));
      g.addEventListener('click', e => { if (g._moved) { g._moved = false; return; } e.stopPropagation(); menu(g, el); });
      rz.addEventListener('pointerdown', e => startSize(e, el));
      // The header itself (not its buttons) also starts a move, as before (Live tab cards were dragged by the title).
      if (hd) hd.addEventListener('pointerdown', e => { if (e.target === hd || (e.target.closest && !e.target.closest('button,a,input,select,label') && hd.contains(e.target))) startMove(e, el, g, true); });
    }
    function paint() {
      busy = true;
      try {
        const L = cards(), D = grid._lclDefault || (grid._lclDefault = []);
        for (const e of grid.children) if (!D.includes(e)) D.push(e); // default order: as the page added the cards
        for (const el of L) { decorate(el); applySize(el); }
        if (!o.order && S.order.length) { // this module owns the order: saved ids first, new cards keep their place after them
          const pos = new Map(S.order.map((id, i) => [id, i])), cur = [...grid.children];
          const want = cur.slice().sort((a, b) => { const x = pos.has(idOf(a)) ? pos.get(idOf(a)) : 1e6 + cur.indexOf(a), y = pos.has(idOf(b)) ? pos.get(idOf(b)) : 1e6 + cur.indexOf(b); return x - y; });
          if (want.some((e, i) => e !== cur[i])) for (const e of want) grid.append(e);
        }
        bar.hidden = empty(S); placeBar();
      } finally { busy = false; }
    }
    function save() {
      store.set(empty(S) ? null : { order: S.order.slice(), size: Object.assign({}, S.size) });
      bar.hidden = empty(S);
      for (const x of ALL) if (x !== api && x.key === o.key && x.grid.isConnected) x._reload();
    }
    function setOrder(ids) {
      S.order = ids;
      if (o.order) o.order(ids.slice()); else paint();
      save();
    }
    function moveTo(el, idx) {
      const L = cards(), ids = L.map(idOf), id = idOf(el), from = ids.indexOf(id);
      if (from < 0) return; ids.splice(from, 1); ids.splice(clamp(idx, 0, ids.length), 0, id);
      if (!o.order) { const ref = L.filter(e => e !== el)[clamp(idx, 0, L.length - 1)]; if (ref && idx < L.length - 1) grid.insertBefore(el, ref); else grid.append(el); }
      setOrder(ids);
    }
    function setSize(el, z) {
      const id = idOf(el), cur = Object.assign({}, S.size[id] || {}, z);
      if (!cur.h) delete cur.h; if (cur.w == null || cur.w === 1) delete cur.w;
      if (Object.keys(cur).length) S.size[id] = cur; else delete S.size[id];
      applySize(el); save();
    }
    function reset() {
      S = { order: [], size: {} };
      for (const el of cards()) applySize(el);
      if (o.order) o.order([]); store.set(null); bar.hidden = true;
      if (!o.order && grid._lclDefault) for (const e of grid._lclDefault) if (e.parentNode === grid) grid.append(e);
      for (const x of ALL) if (x !== api && x.key === o.key && x.grid.isConnected) x._reload();
      const f = cards()[0]; const g = f && f.querySelector('.lcl-grip'); if (g) g.focus({ preventScroll: true });
    }

    /* ---------- drag to move ---------- */
    let ind = null, tag = null;
    const indEl = () => ind || (ind = Object.assign(document.createElement('div'), { className: 'lcl-ind', hidden: true }), document.body.append(ind), ind);
    const tagEl = () => tag || (tag = Object.assign(document.createElement('div'), { className: 'lcl-tag', hidden: true }), document.body.append(tag), tag);
    function scroller(el) { for (let e = el.parentElement; e; e = e.parentElement) { const s = getComputedStyle(e); if (/(auto|scroll)/.test(s.overflowY) && e.scrollHeight > e.clientHeight) return e; } return document.scrollingElement; }
    function startMove(e, el, g, fromHeader) {
      if (e.button !== 0 || el.classList.contains('lc-maxed') || el.querySelector('.lc-maxed')) return;
      const x0 = e.clientX, y0 = e.clientY, sc = scroller(grid), s0 = sc.scrollTop; let on = false, target = null, raf = 0, last = e;
      const others = () => cards().filter(c => c !== el);
      const pick = ev => {
        let best = null, bd = Infinity;
        for (const c of others()) {
          const r = c.getBoundingClientRect(), dx = ev.clientX < r.left ? r.left - ev.clientX : ev.clientX > r.right ? ev.clientX - r.right : 0, dy = ev.clientY < r.top ? r.top - ev.clientY : ev.clientY > r.bottom ? ev.clientY - r.bottom : 0, d = dx * dx + dy * dy;
          if (d < bd) { bd = d; best = { c, r, after: ev.clientX > r.left + r.width / 2 } }
        }
        return best;
      };
      const move = ev => {
        last = ev;
        if (!on) { if (Math.abs(ev.clientX - x0) + Math.abs(ev.clientY - y0) < 6) return; on = true; g._moved = true; el.classList.add('lcl-moving'); }
        ev.preventDefault();
        el.style.transform = `translate(${ev.clientX - x0}px,${ev.clientY - y0 + (sc.scrollTop - s0)}px)`;
        target = pick(ev); const i = indEl();
        if (target) { const r = target.r; i.hidden = false; i.style.left = (target.after ? r.right + 4 : r.left - 8) + 'px'; i.style.top = r.top + 'px'; i.style.height = r.height + 'px'; }
        else i.hidden = true;
        if (!raf) raf = requestAnimationFrame(auto);
      };
      const auto = () => { // scroll the page while the pointer is near its top or bottom edge
        raf = 0; if (!on) return; const vh = innerHeight, y = last.clientY, d = y < 40 ? -(40 - y) / 2 : y > vh - 40 ? (y - (vh - 40)) / 2 : 0;
        if (d) { sc.scrollTop += d; move(last); }
      };
      const up = () => {
        removeEventListener('pointermove', move, true); removeEventListener('pointerup', up, true); removeEventListener('pointercancel', up, true);
        cancelAnimationFrame(raf); if (ind) ind.hidden = true;
        if (!on) { if (fromHeader) g._moved = false; return; }
        el.classList.remove('lcl-moving'); el.style.transform = '';
        if (target) { const ids = cards().map(idOf), from = ids.indexOf(idOf(el)); let to = ids.indexOf(idOf(target.c)) + (target.after ? 1 : 0); if (from < to) to--; if (to !== from) moveTo(el, to); }
        setTimeout(() => { g._moved = false; }, 0);
        requestAnimationFrame(() => charts(el).forEach(c => c.resize()));
      };
      addEventListener('pointermove', move, true); addEventListener('pointerup', up, true); addEventListener('pointercancel', up, true);
      if (!fromHeader) e.preventDefault();
    }

    /* ---------- drag the corner to resize ---------- */
    function startSize(e, el) {
      if (e.button !== 0 || el.classList.contains('lc-maxed') || el.querySelector('.lc-maxed')) return; e.preventDefault(); e.stopPropagation();
      const r0 = el.getBoundingClientRect(), n = cols(), gs = getComputedStyle(grid), gap = parseFloat(gs.columnGap) || 0;
      const cw = (grid.clientWidth - gap * (n - 1)) / n, ch = charts(el)[0], h0 = ch ? ch.options.height : 0, x0 = e.clientX, y0 = e.clientY;
      const z0 = S.size[idOf(el)] || {}; let w = z0.w === 0 ? n : z0.w || 1, h = h0;
      el.classList.add('lcl-sizing'); const t = tagEl();
      const move = ev => {
        ev.preventDefault();
        w = clamp(Math.round((r0.width + ev.clientX - x0 + gap) / (cw + gap)), 1, n);
        el.style.gridColumn = w >= n && n > 1 ? '1 / -1' : w > 1 ? `span ${w}` : '';
        if (ch) { h = clamp(Math.round((h0 + ev.clientY - y0) / 10) * 10, HMIN, HMAX); for (const c of charts(el)) c.update(null, { height: h }); }
        t.hidden = false; t.textContent = (document.documentElement.lang === 'ko' ? `${w}칸` : `${w} ${w === 1 ? 'column' : 'columns'}`) + (ch ? ` × ${h} px` : '');
        t.style.left = ev.clientX + 14 + 'px'; t.style.top = ev.clientY + 14 + 'px';
      };
      const up = () => {
        removeEventListener('pointermove', move, true); removeEventListener('pointerup', up, true); removeEventListener('pointercancel', up, true);
        el.classList.remove('lcl-sizing'); t.hidden = true;
        setSize(el, { w: w >= n && n > 1 ? 0 : w, h: ch && h !== (ch._lclH0 || h0) ? h : 0 });
      };
      addEventListener('pointermove', move, true); addEventListener('pointerup', up, true); addEventListener('pointercancel', up, true);
    }

    /* ---------- keyboard ---------- */
    function key(e, el, g) {
      if (!e.altKey) return;
      const L = cards(), i = L.indexOf(el), z = S.size[idOf(el)] || {}, n = cols(), w = z.w === 0 ? n : z.w || 1, ch = charts(el)[0];
      if (e.key === 'ArrowLeft' || e.key === 'ArrowRight') {
        e.preventDefault(); const d = e.key === 'ArrowLeft' ? -1 : 1;
        if (e.shiftKey) { const nw = clamp(w + d, 1, n); setSize(el, { w: nw >= n && n > 1 ? 0 : nw }); }
        else if (i + d >= 0 && i + d < L.length) { moveTo(el, i + d); }
      } else if ((e.key === 'ArrowUp' || e.key === 'ArrowDown') && ch) {
        e.preventDefault(); const h = clamp((ch.options.height || 240) + (e.key === 'ArrowUp' ? -HSTEP : HSTEP), HMIN, HMAX); setSize(el, { h: h === ch._lclH0 ? 0 : h });
      } else return;
      requestAnimationFrame(() => g.focus({ preventScroll: true }));
    }

    /* ---------- size menu (click on the handle) ---------- */
    let mEl = null, mOff = null;
    function closeM() { if (mOff) { document.removeEventListener('pointerdown', mOff, true); mOff = null; } if (mEl) { mEl.remove(); mEl = null; } }
    function menu(g, el) {
      if (mEl) { const was = mEl._g; closeM(); if (was === g) return; }
      const m = document.createElement('div'); m.className = 'lcl-menu'; m.setAttribute('role', 'menu'); m._g = g;
      const id = idOf(el), z = S.size[id] || {}, n = cols(), ch = charts(el)[0], L = cards(), i = L.indexOf(el);
      const H = t => { const d = document.createElement('div'); d.className = 'h'; d.textContent = t; m.append(d); };
      const sep = () => { const d = document.createElement('div'); d.className = 's'; m.append(d); };
      const I = (label, fn, on, kb, off) => {
        const b = document.createElement('button'); b.type = 'button'; b.setAttribute('role', on == null ? 'menuitem' : 'menuitemradio'); if (on != null) b.setAttribute('aria-checked', String(!!on));
        const c = document.createElement('span'); c.className = 'ck'; c.textContent = on ? '●' : ''; const t = document.createElement('span'); t.textContent = label; b.append(c, t);
        if (kb) { const k = document.createElement('span'); k.className = 'kb'; k.textContent = kb; b.append(k); }
        if (off) { b.setAttribute('aria-disabled', 'true'); b.onclick = ev => ev.stopPropagation(); } else b.onclick = ev => { ev.stopPropagation(); closeM(); fn(); g.focus({ preventScroll: true }); };
        m.append(b);
      };
      H(tr('Width'));
      const wcur = z.w === 0 ? 'full' : z.w || 1;
      I(tr('1 column'), () => setSize(el, { w: 1 }), wcur === 1);
      if (n > 2) I(tr('2 columns'), () => setSize(el, { w: 2 }), wcur === 2);
      I(tr('Full row'), () => setSize(el, { w: 0 }), wcur === 'full', 'Alt+Shift+→');
      if (ch) {
        sep(); H(tr('Height'));
        const h0 = ch._lclH0 || ch.options.height, hc = z.h || 0;
        for (const [lab, v] of [[tr('Small'), 160], [tr('Default'), 0], [tr('Large'), 360], [tr('Extra large'), 520]]) I(lab + (v ? ` (${v} px)` : ` (${h0} px)`), () => setSize(el, { h: v }), hc === v);
      }
      sep();
      I(tr('Move earlier'), () => moveTo(el, i - 1), null, 'Alt+←', i <= 0);
      I(tr('Move later'), () => moveTo(el, i + 1), null, 'Alt+→', i >= L.length - 1);
      sep(); I(TX('resetLayout'), () => reset(), null, '', empty(S));
      document.body.append(m);
      const r = g.getBoundingClientRect(), mw = m.offsetWidth, mh = m.offsetHeight;
      m.style.left = clamp(r.left, 8, innerWidth - mw - 8) + 'px'; m.style.top = (r.bottom + 4 + mh > innerHeight - 8 ? Math.max(8, r.top - 4 - mh) : r.bottom + 4) + 'px';
      mEl = m; mOff = ev => { if (!m.contains(ev.target) && ev.target !== g) closeM(); }; document.addEventListener('pointerdown', mOff, true);
      m.onkeydown = ev => {
        const its = [...m.querySelectorAll('button:not([aria-disabled=true])')], k = its.indexOf(document.activeElement);
        if (ev.key === 'Escape' || ev.key === 'Tab') { ev.preventDefault(); ev.stopPropagation(); closeM(); g.focus(); }
        else if (ev.key === 'ArrowDown' || ev.key === 'ArrowUp') { ev.preventDefault(); its[(k + (ev.key === 'ArrowDown' ? 1 : its.length - 1) + (k < 0 && ev.key === 'ArrowUp' ? 1 : 0)) % its.length].focus(); }
      };
      const f = m.querySelector('button:not([aria-disabled=true])'); if (f) f.focus();
    }

    /* ---------- watch the grid: new cards (live values arrive later), width changes ---------- */
    const mo = new MutationObserver(() => { if (!busy) paint(); }); mo.observe(grid, { childList: true });
    const ro = new ResizeObserver(() => { for (const el of cards()) { const z = S.size[idOf(el)]; if (z && z.w > 1) applySize(el); } }); ro.observe(grid);
    const api = {
      key: o.key, grid,
      get state() { return { order: S.order.slice(), size: JSON.parse(JSON.stringify(S.size)) }; },
      reset, refresh: paint,
      _reload() { S = norm(store.get()); for (const el of cards()) applySize(el); paint(); },
      destroy() { mo.disconnect(); ro.disconnect(); ALL.delete(api); closeM(); bar.remove(); if (ind) ind.remove(); if (tag) tag.remove(); grid._lcl = null; },
    };
    grid._lcl = api; ALL.add(api);
    // Forget grids that left the page (each screen render makes new ones).
    let seen = grid.isConnected;
    const sweep = setInterval(() => { if (grid.isConnected) { if (!seen) { seen = true; paint(); } } else if (seen) { setTimeout(() => { if (!grid.isConnected) { clearInterval(sweep); api.destroy(); } }, 3000); } }, 5000);
    paint();
    return api;
  }

  window.LLayout = { attach };
})();
