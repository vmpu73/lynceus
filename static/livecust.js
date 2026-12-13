/* Lynceus Live tab add-ons (loaded after app.js):
 *  - Customize: choose cards and lines, order (menu or drag), legend clicks kept, scope "this object" or "all <kind> objects",
 *    stored per user on the server (/api/livecust). View only: reading, recording, alert rules and Boards are not affected.
 *  - Cards whose values have been 0 or missing for the whole window fold into one "N metrics with no data" row.
 *  - Card header: title + unit left, Download ▾ · Add to board (icon) · ⋮ right, on one row.
 *  - Service cores: always a card on Edges (NSX API average · highest). Under it only the Edge root login state when per-core
 *    detail needs a login (one line); the source and the observer effect are in the chart help (?).
 *  - Refresh (read now) and resume after a page reload for views the user had started.
 */
(function () {
  'use strict';
  const KOX = {
    'Customize': '사용자 지정', 'Customize live view': '실시간 보기 사용자 지정', 'Refresh now': '지금 새로 고침',
    'Read the device now, without waiting for the next interval': '다음 간격을 기다리지 않고 지금 장비를 읽습니다',
    'Choose the cards and lines shown on this tab. Reading, recording, alert rules and Boards are not affected.': '이 탭에 보이는 카드와 선을 고릅니다. 읽기 · 기록 · 알림 규칙 · Boards에는 영향이 없습니다.',
    'Filter metrics': '메트릭 필터', 'Save for': '저장 범위', 'This object only': '이 개체만', 'Select all': '모두 선택', 'Select none': '모두 해제',
    'Fold cards with no data (0 or no value for the whole window)': '값이 없는 카드 접기(창 전체가 0 또는 값 없음)',
    'Reset to default': '기본값으로', 'Save': '저장', 'Cancel': '취소', 'Saved': '저장했습니다', 'Reset to the default view': '기본 보기로 되돌렸습니다',
    'Hide': '숨기기', 'Move up': '위로', 'Move down': '아래로', 'Add to board': '보드에 추가', 'Already on a board': '이미 보드에 있음',
    'Card actions': '카드 작업', 'Added to Live & Collect › Boards': 'Live & Collect › Boards에 추가했습니다',
    'Drag to reorder': '끌어서 순서 바꾸기', 'Show': '보기', 'Hidden cards': '숨긴 카드', 'Show again': '다시 보기',
    'No metrics yet. Wait for the first value.': '아직 메트릭이 없습니다. 첫 값을 기다려 주십시오.',
    'Service core': '서비스 코어',
    'Per-core detail needs an Edge root login.': '코어별 값은 Edge root 로그인이 필요합니다.',
    'Service cores need an Edge root login.': '서비스 코어 값은 Edge root 로그인이 필요합니다.',
    'The Edge rejected the saved root password. Log in again.': 'Edge가 저장된 root 암호를 거부했습니다. 다시 로그인해 주십시오.',
    'Edge root login timed out.': 'Edge root 로그인 시간이 초과되었습니다.', 'Edge root SSH is unreachable.': 'Edge root SSH에 연결할 수 없습니다.',
    'Edge root login failed.': 'Edge root 로그인에 실패했습니다.', 'Log in': '로그인',
    'Ask an operator to log in to the Edge as root.': '운영자에게 Edge root 로그인을 요청해 주십시오.',
    'Source: NSX API, average and highest of all service cores. NSX refreshes these about once a minute.': '출처: NSX API, 전체 서비스 코어의 평균과 최고값. NSX가 약 1분에 한 번 갱신합니다.',
    'Per-core lines come from the Edge (root login, read with each sample).': '코어별 선은 Edge에서 읽습니다(root 로그인, 매 표본).',
    'Live reading runs CLI commands on the Edge with each sample, which adds to service-core usage while it runs. Values from the NSX API include that load.': '실시간 읽기는 표본마다 Edge에서 CLI 명령을 실행하므로, 읽는 동안 서비스 코어 사용률이 올라갑니다. NSX API 값에도 이 부하가 포함됩니다.',
  };
  if (window.KOD && KOD.x) for (const k in KOX) if (!(k in KOD.x)) KOD.x[k] = KOX[k];
  const tr = s => (typeof T === 'function' ? T(s) : s);
  const isKo = () => { try { return !!KO; } catch { return false; } };
  // Observer effect: live reading runs Edge CLI commands each sample. A measurement in testing on NSX 4.2.3 could not isolate a number from the
  // background swings (both Edges moved 40 <-> 85 % every 1-2 min with and without this reading), so no figure is shown.
  const OBS = 'Live reading runs CLI commands on the Edge with each sample, which adds to service-core usage while it runs. Values from the NSX API include that load.';
  const KIND = { edge: 'Edge', mgr: 'NSX Manager', host: 'host', vm: 'VM', vnic: 'vNIC', vmnic: 'vmnic', vmk: 'VMkernel', pport: 'Edge port', lif: 'interface', lb: 'load balancer', sr: 'service router' };

  /* ---------- per-user preferences (server) ---------- */
  let PREF = { o: {}, k: {} }, PREFP = null;
  const load = () => PREFP || (PREFP = fetch('/api/livecust').then(r => (r.ok ? r.json() : null)).then(j => { if (j && j.o) PREF = j; return PREF; }).catch(() => PREF));
  function prefOf(x) { const o = PREF.o[x.id], k = PREF.k[x.kind]; return o ? [o, 'o'] : k ? [k, 'k'] : [null, 'o']; }
  async function save(x, scope, v) {
    const id = scope === 'o' ? x.id : x.kind;
    const r = await fetch('/api/livecust', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ scope, id, v, drop: scope === 'k' ? [x.id] : [] }) });
    if (!r.ok) throw Error(((await r.json().catch(() => ({}))).error) || 'Could not save');
    if (v) { PREF[scope][id] = v; if (scope === 'k') delete PREF.o[x.id]; } else delete PREF[scope][id];
  }
  const blank = () => ({ hide: [], order: [], ser: {}, zero: true });
  const clone = v => JSON.parse(JSON.stringify(v || blank()));

  /* ---------- styles ---------- */
  const CSS = `
.lchart>h2.lchd{flex-wrap:nowrap;align-items:center;gap:6px;cursor:grab}
.lchart>h2.lchd>span:first-child{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0}
.lchart>h2.lchd>span.mut{white-space:nowrap}
.lchart>h2.lchd>button{flex:none}
.lchart>h2.lchd>button.pin{display:none!important}
.lchart.lcdrag{opacity:.45}.lchart.lcover{box-shadow:0 0 0 2px var(--ac)}
.lcnote{margin:6px 0 0;font-size:12px;color:var(--mut);line-height:1.4;min-width:0}
.lcnote .row{gap:8px;margin:0;flex-wrap:nowrap;align-items:center;min-width:0}
.lcnote .row>b,.lcnote .row>span{white-space:nowrap;overflow:hidden;text-overflow:ellipsis;min-width:0}
.lcnote .row>b{font-weight:600;color:var(--warn,inherit)}
.lcnote .row>button{flex:none;font-size:12px}
.lcz{margin-top:12px}.lcz>button.lczb{all:unset;cursor:pointer;color:var(--ac);font-size:13px;padding:4px 2px}
.lcz>button.lczb:focus-visible{outline:2px solid var(--ac)}
.lcz>.grid{margin-top:10px}
.lczp{position:fixed;inset:0;z-index:80;background:#0006;display:flex;justify-content:flex-end}
.lczp>div{width:min(460px,100%);height:100%;background:var(--card);border-left:1px solid var(--line);display:flex;flex-direction:column;color:var(--fg)}
.lczp .lczh{padding:16px 18px 10px;border-bottom:1px solid var(--line);display:block;background:none;height:auto;position:static}.lczp .lczh h2{margin:0 0 6px;font-size:17px;color:var(--fg)}
.lczp .lczs{flex:1;overflow:auto;padding:8px 18px}
.lczp .lczf{padding:12px 18px;border-top:1px solid var(--line);display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.lczg{border-bottom:1px solid var(--line);padding:8px 0}.lczg>div:first-child{display:flex;align-items:center;gap:8px}
.lczg>div:first-child label{font-weight:600;flex:1;display:flex;gap:8px;align-items:center}
.lczg button.l{font-size:12px;padding:0 4px;min-height:0;border:0;background:none;color:var(--ac)}
.lczg ul{list-style:none;margin:4px 0 0 26px;padding:0}.lczg li label{display:flex;gap:8px;align-items:center;font-size:13px;padding:2px 0}
.lczp input[type=checkbox],.lczp input[type=radio]{width:auto;min-height:0;margin:0}
.lczp .lczsc{display:flex;gap:14px;flex-wrap:wrap;font-size:13px;margin-top:8px}.lczp .lczsc label{display:flex;gap:6px;align-items:center}`;
  let cssOn = false;
  const css = () => { if (cssOn) return; cssOn = true; const s = document.createElement('style'); s.textContent = CSS; document.head.append(s); };

  /* ---------- small DOM helpers (app.js $ when present) ---------- */
  const h = (tag, attrs, ...kids) => { const e = document.createElement(tag); for (const k in attrs || {}) { const v = attrs[k]; if (v == null || v === false) continue; if (k.startsWith('on')) e[k] = v; else if (k === 'class') e.className = v; else e.setAttribute(k, v === true ? '' : v); } for (const c of kids.flat()) if (c != null && c !== false) e.append(c.nodeType ? c : document.createTextNode(c)); return e; };
  const ib = (lab, ic, fn, title) => { // icon button in the app style
    const b = h('button', { type: 'button', class: 'l', title: tr(title || lab), onclick: fn }, lab);
    try { if (typeof IBM === 'object' && ic && !IBM[lab]) IBM[lab] = [ic]; if (typeof ibify === 'function') ibify(b, lab); } catch { }
    if (title) b.title = tr(title);
    return b;
  };
  const ICONS = { lczCust: 'M4 6h10M18 6h2M4 12h4M12 12h8M4 18h12M20 18h0M14 4v4M8 10v4M16 16v4', lczPin: 'M4 4h7v7H4zM13 4h7v4h-7zM13 10h7v10h-7zM4 13h7v7H4z', lczMore: 'M10.6 5.5a1.4 1.4 0 1 0 2.8 0a1.4 1.4 0 1 0-2.8 0M10.6 12a1.4 1.4 0 1 0 2.8 0a1.4 1.4 0 1 0-2.8 0M10.6 18.5a1.4 1.4 0 1 0 2.8 0a1.4 1.4 0 1 0-2.8 0', lczRef: 'M4 12a8 8 0 0 1 14-5l2 2M20 4v5h-5M20 12a8 8 0 0 1-14 5l-2-2M4 20v-5h5' };
  try { if (typeof I === 'object') for (const k in ICONS) if (!I[k]) I[k] = ICONS[k]; } catch { }

  /* ---------- Edge root state for service cores ---------- */
  function svcText(sv) {
    if (!sv) return '';
    const m = sv.m ? ' ' + sv.m : '';
    return sv.s === 'blocked' ? tr('Too many failed logins to this device. To keep the device account from being locked, wait %d min before trying again').replace('%d', Math.floor((sv.wait || 60) / 60) + 1)
      : sv.s === 'rejected' ? tr('The Edge rejected the saved root password. Log in again.')
        : sv.s === 'timeout' ? tr('Edge root login timed out.') + m
          : sv.s === 'unreachable' ? tr('Edge root SSH is unreachable.') + m
            : sv.s === 'error' ? tr('Edge root login failed.') + m : '';
  }
  window.LiveSvcText = svcText; // also used by Edge › Cores

  /* ======================================================================= */
  function init(x, body, g, ch) {
    css(); load();
    const st = { x, body, g, ch, n: 0, tb: false, svc: null, svcCard: null };
    let [pv, scope] = prefOf(x); let v = clone(pv);
    const zbox = h('div', { class: 'lcz', hidden: true }), zbtn = h('button', { type: 'button', class: 'lczb', 'aria-expanded': 'false' }), zgrid = h('div', { class: 'grid', hidden: true });
    zbtn.onclick = () => { zgrid.hidden = !zgrid.hidden; zbtn.setAttribute('aria-expanded', String(!zgrid.hidden)); paintZ(); };
    zbox.append(zbtn, zgrid);
    const hbox = h('div', { class: 'lcz', hidden: true }), hbtn = h('button', { type: 'button', class: 'lczb' });
    hbtn.onclick = () => openPanel(); hbox.append(hbtn);
    g.after(zbox, hbox);
    PREFP.then(() => { [pv, scope] = prefOf(x); v = clone(pv); for (const t in ch) applyCard(t); arrange(); if (typeof relayout === 'function') relayout(); });

    const cards = () => Object.keys(ch).filter(t => ch[t] && ch[t].el);
    const persist = () => save(x, scope, v).catch(e => typeof toast === 'function' && toast(e.message));
    const isZero = c => { let n = 0; for (const [, a] of c.A) { n = Math.max(n, a.length); for (const p of a) if (p[1] != null && p[1] !== 0) return false; } return n >= 3; };
    // Only interface / packet / session / load-balancer cards fold. Drops, DPDK core, slowpath, Service core, CPU, Memory and Disk
    // stay visible even at 0: a flat 0 there is a result ("no drops", "idle core"), not missing data.
    const foldable = t => /^(Throughput|Packets|Current sessions|New connections|GFW connections|GFW half-open)\b/.test(t);

    function toolbar() {
      if (st.tb) return; const r = body.querySelector('.tlb'); if (!r) return; st.tb = true;
      const ref = ib('Refresh now', 'lczRef', () => refresh(), 'Read the device now, without waiting for the next interval');
      const cu = ib('Customize', 'lczCust', () => openPanel(), 'Customize live view');
      cu.classList.add('lczc'); ref.classList.add('lczr'); r.append(ref, cu);
    }
    function refresh() {
      const u = '/api/live/' + encodeURIComponent(x.id);
      const s = (window.socks || (typeof socks !== 'undefined' ? socks : [])).filter(z => z.url && z.url.includes(u) && z.readyState === 1).pop();
      if (s) s.send(JSON.stringify({ now: 1 }));
    }
    function header(t, c) {
      const hd = c.el.firstChild; if (!hd || hd.classList.contains('lchd')) return;
      hd.classList.add('lchd'); c.el.dataset.lck = t; // card id for the layout (LLayout: drag ⠿ to move, corner to resize)
      const pinned = () => typeof pins !== 'undefined' && pins.some(p => p.id === x.id && p.t === t);
      const pin = ib('Add to board', 'lczPin', () => {
        if (pinned()) return; pins.push({ id: x.id, name: typeof full === 'function' ? full(x) : x.name, t }); ls('pins', pins);
        pin.disabled = true; pin.title = tr('Already on a board'); typeof toastOk === 'function' && toastOk(tr('Added to Live & Collect › Boards'));
      }, 'Watch this chart on Live & Collect › Boards with other objects');
      pin.classList.add('lcpin'); if (pinned()) { pin.disabled = true; pin.title = tr('Already on a board'); }
      const more = ib('Card actions', 'lczMore', e => {
        e.stopPropagation(); const i = cards().filter(z => !ch[z].el.hidden), k = i.indexOf(t);
        menu(more, [['Hide', () => { v.hide.push(t); applyCard(t); arrange(); persist(); }],
          ...(k > 0 ? [['Move up', () => move(t, -1)]] : []), ...(k >= 0 && k < i.length - 1 ? [['Move down', () => move(t, 1)]] : []),
          ['Add to board', () => pin.click()], ['Excel', () => c.dl('xlsx', c.ttl)], ['CSV', () => c.dl('csv', c.ttl)], ['Image (PNG)', () => c.dl('png', c.ttl)]].map(([a, f]) => [tr(a), f]));
      }, 'Card actions');
      hd.append(pin, more);
    }
    // Move and resize (static/lclayout.js): order and sizes are kept with the rest of this view on the server (per user).
    const ll = window.LLayout ? LLayout.attach(g, {
      key: 'live:' + x.kind,
      store: { get: () => ({ order: (v.order || []).filter(t => ch[t]), size: v.size || {} }), set: z => { v.size = (z && z.size) || {}; if (!z) v.order = []; persist(); } },
      order: ids => { const vis = ids.filter(t => ch[t]); v.order = vis.length ? vis.concat(order().filter(t => !vis.includes(t))) : []; arrange(); },
    }) : null;
    const relayout = () => { if (ll) ll._reload(); };
    const order = () => { const o = v.order.filter(t => ch[t]); for (const t of cards()) if (!o.includes(t)) o.push(t); return o; };
    function move(t, d) { const o = order(), vis = o.filter(z => !v.hide.includes(z)), i = vis.indexOf(t), j = i + d; if (j < 0 || j >= vis.length) return; const a = o.indexOf(t), b = o.indexOf(vis[j]); o[a] = vis[j]; o[b] = t; v.order = o; arrange(); persist(); }
    function applyCard(t) {
      const c = ch[t]; if (!c || !c.lc) return;
      c.lc.update(null, { hidden: v.ser[t] || [], onToggle: hid => { if (hid.length) v.ser[t] = hid; else delete v.ser[t]; persist(); } });
    }
    // Place the cards: visible in the saved order, folded (no data) under the fold row, hidden ones out of view.
    function arrange() {
      let nz = 0, nh = 0; const want = new Map([[g, []], [zgrid, []]]);
      for (const t of order()) {
        const c = ch[t]; if (!c) continue;
        const hid = v.hide.includes(t), z = !hid && v.zero && foldable(t) && isZero(c);
        c.el.hidden = hid; if (hid) nh++; if (z) nz++;
        want.get(z ? zgrid : g).push(c.el);
      }
      if (st.svcCard) want.get(g).push(st.svcCard);
      for (const [box, list] of want) { // move elements only when the order really changed (no DOM churn on every sample)
        const cur = [...box.children].filter(e => list.includes(e));
        if (cur.length !== list.length || cur.some((e, i) => e !== list[i])) for (const e of list) box.append(e);
      }
      zbox.hidden = !nz; st.nz = nz; paintZ();
      hbox.hidden = !nh; hbtn.textContent = isKo() ? `숨긴 카드 ${nh}개 · 다시 보기` : `${nh} hidden ${nh === 1 ? 'card' : 'cards'} · Show again`;
      requestAnimationFrame(() => { for (const t of cards()) if (ch[t].el.isConnected && !ch[t].el.hidden) ch[t].draw && ch[t].draw(); });
    }
    function paintZ() { zbtn.textContent = `${zgrid.hidden ? '▸' : '▾'} ` + (isKo() ? `값이 없는 메트릭 카드 ${st.nz}개` : `${st.nz} ${st.nz === 1 ? 'metric' : 'metrics'} with no data`); }

    /* ---------- Service cores (Edge) ---------- */
    // Under the card only what the user has to act on (one line: root login needed and why). Where the values come from
    // and the observer effect are in the chart help (?) as "About this chart".
    const ABOUT = ['Source: NSX API, average and highest of all service cores. NSX refreshes these about once a minute.', 'Per-core lines come from the Edge (root login, read with each sample).', OBS];
    function svcNote(sv, hasApi) {
      const wrap = h('div', { class: 'lcnote lcsvc' });
      const why = svcText(sv), head = tr(hasApi ? 'Per-core detail needs an Edge root login.' : 'Service cores need an Edge root login.');
      const row = h('div', { class: 'row', title: why ? head + ' ' + why : head }, h('b', null, head), why ? h('span', null, why) : null);
      if (sv.s !== 'blocked') {
        if (typeof can === 'function' && can('operator','live')) row.append(h('button', { type: 'button', class: 's lcsvcl', onclick: () => unlock('edgeroot', x, () => { stop(); detail(body.parentNode); }) }, tr('Log in')));
        else row.append(h('span', { class: 'mut' }, tr('Ask an operator to log in to the Edge as root.')));
      }
      wrap.append(row);
      return wrap;
    }
    function svc(m) {
      if (x.kind !== 'edge') return;
      const sv = m.svc || null, key = JSON.stringify(sv), c = ch['Service core'], hasApi = !!c;
      if (c) {
        if (st.svcCard) { st.svcCard.remove(); st.svcCard = null; }
        if (c.lc && !c._about) { c._about = 1; c.lc.update(null, { about: ABOUT }); }
        const old = c.el.querySelector('.lcsvc'); if (old && old._k === key) return;
        const n = sv ? svcNote(sv, true) : null; if (n) n._k = key;
        if (old) { if (n) old.replaceWith(n); else old.remove(); } else if (n) c.el.append(n);
        return;
      }
      if (!sv) return;
      if (st.svcCard && st.svcCard._k === key) return;
      const card = h('div', { class: 'card lchart lcsvcc' }, h('h2', { class: 'row lchd', style: 'gap:8px' }, h('span', null, tr('Service core')), h('span', { class: 'mut', style: 'font-weight:400' }, '%')),
        h('div', { class: 'lc-empty-card mut', style: 'padding:30px 6px;text-align:center' }), svcNote(sv, hasApi));
      card._k = key; st.svcCard ? st.svcCard.replaceWith(card) : g.append(card); st.svcCard = card;
    }

    /* ---------- Customize panel ---------- */
    function openPanel() {
      const w = clone(v); let sc = scope;
      const q = h('input', { type: 'search', placeholder: tr('Filter metrics'), 'aria-label': tr('Filter metrics'), style: 'width:100%' });
      const list = h('div', { class: 'lczs' });
      const zero = h('input', { type: 'checkbox' }); zero.checked = w.zero !== false;
      const rad = (val, lab) => { const r = h('input', { type: 'radio', name: 'lczsc', value: val }); r.checked = sc === val; r.onchange = () => { sc = val; }; return h('label', null, r, lab); };
      function draw() {
        const f = q.value.trim().toLowerCase(); list.replaceChildren();
        const o = order(); if (!o.length) list.append(h('p', { class: 'mut' }, tr('No metrics yet. Wait for the first value.')));
        for (const t of o) {
          const c = ch[t], names = [...c.A.keys()], show = names.filter(n => !f || (t + ' ' + n).toLowerCase().includes(f));
          if (f && !show.length && !t.toLowerCase().includes(f)) continue;
          const cb = h('input', { type: 'checkbox', 'data-card': t }); cb.checked = !w.hide.includes(t);
          cb.onchange = () => { w.hide = w.hide.filter(z => z !== t); if (!cb.checked) w.hide.push(t); };
          const ser = (n) => { const s = h('input', { type: 'checkbox', 'data-ser': n }); s.checked = !(w.ser[t] || []).includes(n); s.onchange = () => { const a = (w.ser[t] || []).filter(z => z !== n); if (!s.checked) a.push(n); if (a.length) w.ser[t] = a; else delete w.ser[t]; }; return h('li', null, h('label', null, s, n)); };
          const all = on => () => { if (on) delete w.ser[t]; else w.ser[t] = names.slice(); cb.checked = true; w.hide = w.hide.filter(z => z !== t); draw(); };
          list.append(h('div', { class: 'lczg' }, h('div', null, h('label', null, cb, tr(c.ttl || t), c.unit ? h('span', { class: 'mut', style: 'font-weight:400' }, c.unit) : null),
            h('button', { type: 'button', class: 'l', onclick: all(true) }, tr('Select all')), h('button', { type: 'button', class: 'l', onclick: all(false) }, tr('Select none'))),
            h('ul', null, show.map(ser))));
        }
      }
      q.oninput = draw;
      const close = () => { p.remove(); document.removeEventListener('keydown', esc, true); };
      const esc = e => { if (e.key === 'Escape') { e.stopPropagation(); close(); } };
      const saveB = h('button', { type: 'button', class: 'p lczsave', onclick: async () => { w.zero = zero.checked; try { w.size = v.size || {}; v = w; scope = sc; for (const t in ch) applyCard(t); arrange(); relayout(); await save(x, sc, v); typeof toastOk === 'function' && toastOk(tr('Saved')); close(); } catch (e) { typeof toast === 'function' && toast(e.message); } } }, tr('Save'));
      const resetB = h('button', { type: 'button', class: 'lczreset', onclick: async () => { try { await save(x, 'o', null); if (PREF.k[x.kind]) await save(x, 'k', null); v = blank(); scope = 'o'; for (const t in ch) applyCard(t); arrange(); relayout(); typeof toastOk === 'function' && toastOk(tr('Reset to the default view')); close(); } catch (e) { typeof toast === 'function' && toast(e.message); } } }, tr('Reset to default'));
      const p = h('div', { class: 'lczp', role: 'dialog', 'aria-modal': 'true', 'aria-label': tr('Customize live view') },
        h('div', null,
          h('div', { class: 'lczh' }, h('h2', null, tr('Customize live view')), h('p', { class: 'mut', style: 'margin:0 0 8px;font-size:12.5px' }, tr('Choose the cards and lines shown on this tab. Reading, recording, alert rules and Boards are not affected.')), q,
            h('div', { class: 'lczsc' }, h('b', null, tr('Save for')), rad('o', tr('This object only')), rad('k', isKo() ? `모든 ${KIND[x.kind] || x.kind} 개체` : `All ${KIND[x.kind] || x.kind} objects`))),
          list,
          h('div', { class: 'lczf' }, h('label', { style: 'display:flex;gap:6px;align-items:center;font-size:12.5px;width:100%' }, zero, tr('Fold cards with no data (0 or no value for the whole window)')), saveB, h('button', { type: 'button', onclick: close }, tr('Cancel')), h('span', { class: 'grow' }), resetB)));
      p.onclick = e => { if (e.target === p) close(); };
      document.addEventListener('keydown', esc, true);
      document.body.append(p); draw(); q.focus();
    }

    return {
      card(t, c) { header(t, c); applyCard(t); toolbar(); },
      msg(m) {
        toolbar(); svc(m);
        if (++st.n % 3 === 1 || st.nz || cards().length !== st.nc) { st.nc = cards().length; arrange(); } // re-check folding every few samples
      },
      _st: st,
    };
  }

  /* ---------- resume live views after a reload (only those the user had started) ---------- */
  const SK = 'lv:on:';
  const keyNow = () => { try { return SK + page + (page === 'obj' && typeof sel !== 'undefined' && sel ? ':' + sel.id + ':' + tab : ''); } catch { return null; } };
  const ss = (k, v) => { try { if (v === undefined) return sessionStorage.getItem(k); if (v === null) sessionStorage.removeItem(k); else sessionStorage.setItem(k, v); } catch { return null; } };
  if (typeof gate === 'function') {
    const g0 = gate;
    gate = function (box, msg, run, bar) { // eslint-disable-line no-global-assign
      const k = keyNow();
      const run2 = b => {
        if (k) ss(k, '1');
        const r = run(b);
        try { const h0 = halt; if (h0) halt = why => { if (k) ss(k, null); h0(why); }; } catch { }
        return r;
      };
      if (k && ss(k) && !(typeof gateGo !== 'undefined' && gateGo)) { try { gateGo = { page, t: Date.now() }; } catch { } }
      return g0(box, msg, run2, bar);
    };
  }

  // Boards have their own Start / Pause all button (not gate()): remember it the same way and press Start again after a reload.
  const isBtn = (e, w) => e && e.tagName === 'BUTTON' && [w, tr(w)].includes(e.textContent.trim());
  document.addEventListener('click', e => {
    try {
      if (page !== 'board') return; const b = e.target.closest && e.target.closest('button'); if (!b || !e.isTrusted && !b._lvAuto) return;
      if (isBtn(b, 'Start')) ss(SK + 'board', '1'); else if (isBtn(b, 'Pause all')) ss(SK + 'board', null);
    } catch { }
  }, true);
  let resumedGen = -1;
  new MutationObserver(() => {
    try {
      if (page !== 'board' || !ss(SK + 'board') || resumedGen === gen) return;
      const b = [...document.querySelectorAll('#root button.p')].find(z => isBtn(z, 'Start') && !z.disabled);
      if (!b) return; resumedGen = gen; b._lvAuto = true; b.click();
    } catch { }
  }).observe(document.documentElement, { childList: true, subtree: true });

  window.LiveCust = { init, load };
})();
