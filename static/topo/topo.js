'use strict';
/* Lynceus 공통 그림 엔진 LTopo (static/topo/topo.js · topo.css) — 노드 · 링크 · 묶음(그룹) · 층(밴드) · 배지 · 상태를 한 가지 방식으로 그린다.
 *
 *   const v = LTopo.create(hostEl, opts)      // 그림 칸 하나. 도구줄(확대 · 축소 · 맞춤 · 미니맵 · 최대화 · 내보내기)과 미니맵 포함
 *   v.set(model[, {keep:true}])               // 처음 그리기(keep: 지금 확대 · 위치 유지)
 *   v.update(model)                           // 갱신: 바뀐 노드는 테두리가 2.4초 고리로 깜빡인다(움직임 줄이기 설정이면 고리만)
 *   v.fit() · v.zoom(k) · v.focus(id) · v.select(id) · v.reveal(id) · v.toggle(groupId[, collapsed]) · v.maximize(on) · v.export(opts) · v.destroy()
 *   v.reveal(id): 접힌 묶음 안이면 펼치고(maxNodes 안에서) 선택 · 가운데로 · onSelect. v.toggle 은 펼치지 못하면 false
 *
 * 뷰모델(model) — 화면 · 서버 데이터는 브랜치마다 다르고, 엔진은 이것만 안다:
 *   bands : [{id, label, sub, from, to}]            층: layer from..to 를 덮는 가로 띠(관리 · 논리 · 전송 노드 …). 묶음보다 뒤에 깔린다
 *   groups: [{id, label, sub, icon, st, collapsed}]   묶음: 같은 group 노드를 둘러싼 상자(Edge 클러스터 · 호스트 클러스터). 접으면 노드 1개로
 *   nodes : [{id, label, sub, icon, st, layer, group, order, badges:[{t, st, tip}], bar:{v, max, st, label}, tip:[[k, v]], go, mask, data}]
 *           st = ok | warn | bad | unk | off | maint | idle(값 없음)   icon = t0 t1 seg vlan edge host vm mgr vc lb cluster fw cloud nic tep pool vs
 *           pin = true 면 묶음이 접혀 있어도 이 노드는 하나씩 그린다(묶음 상자 + 나머지 '다른 개체 N' 노드 — 문제 개체용)
 *           layer = 계층 배치의 줄 번호(0 = 맨 위). go = 개체 ID(idx) — 있으면 끌어 내기 · 열기가 된다. mask = 내보내기 가리기 때 쓸 별칭 종류('Host' …)
 *   links : [{a, b, st, style: solid|dash|dot, kind, label, faint, chain}]   a·b = 노드 ID 또는 묶음 ID. faint = 평소 옅게(마우스 올림 · 선택 때 진하게)
 *           chain=false 면 마우스 올림 계보(위 · 아래로 이어진 노드 강조)에 쓰지 않는다
 *   legend: [{st | icon | style, label}]              범례(화면 아래 · 내보낸 그림 아래)
 *   meta  : {title, target, t}                        내보내기 머리글 · 파일 이름에 쓰인다(t = 값 시점, 초)
 *
 * opts: {layout: 'layers' | 'columns' | 'grid' | 'ring', key, height, minimap, onSelect(n, ev), onOpen(n), onHover(n | null),
 *        drag(n) → 개체 배열 | null(기본: n.go 가 idx 에 있으면 [idx[n.go]] — app.js 의 dragO 와 같은 형식), label (aria), screen (내보내기 파일 이름의 화면 이름)}
 * 조작(어디서나 같다 — 차트 LChart.RULES 와 같은 표): 휠 = 그림 위에 잠시(350 ms) 멈춘 뒤 확대 · Ctrl/Cmd + 휠 = 바로 확대, 빈 곳 끌기 = 이동,
 *  빈 곳 두 번 누르기 = 맞춤, + / - / 0 = 확대 · 축소 · 맞춤, V = 최대화, Esc = 선택 해제 · 최대화 풀기, 화살표 = 가까운 노드로 초점, Enter = 열기, Space = 선택,
 *  노드 끌기 = 다른 칸(보드 · 점검 · 수집)에 놓기, 노드 두 번 누르기 = 열기, 마우스 올림 = 이웃 · 계보 강조.
 */
(() => {
  const NS = 'http://www.w3.org/2000/svg';
  const tr = s => { try { return typeof T === 'function' ? T(s) : s; } catch (e) { return s; } };
  const RU = (window.LChart && LChart.RULES) || { keys: { zoomIn: ['+', '='], zoomOut: ['-', '_'], reset: ['0'], maximize: ['v', 'V'], restore: ['Escape'] }, step: { zoom: 1.6, wheelArmMs: 350 } };
  const isKey = (e, k) => (RU.keys[k] || []).includes(e.key);
  const SV = (t, a, ...k) => { const e = document.createElementNS(NS, t); for (const q in a || {}) { const v = a[q]; if (v != null && v !== false) e.setAttribute(q, v); } for (const c of k.flat(3)) if (c != null && c !== false) e.append(typeof c === 'string' || typeof c === 'number' ? document.createTextNode(String(c)) : c); return e; };
  const H = (t, a, ...k) => { const e = document.createElement(t); for (const q in a || {}) { const v = a[q]; if (v == null || v === false) continue; if (q.startsWith('on')) e[q] = v; else if (q === 'class') e.className = v; else e.setAttribute(q, v === true ? '' : v); } for (const c of k.flat(3)) if (c != null && c !== false) e.append(typeof c === 'string' ? document.createTextNode(c) : c); return e; };
  const clamp = (v, a, b) => (v < a ? a : v > b ? b : v);
  const RANK = { ok: 0, idle: 0, off: 1, unk: 2, maint: 2, warn: 3, bad: 4 };
  /* STATE-N3: 개체에 이어진 노드는 그 개체의 지금 상태(트리와 같은 판정 LST)가 더 나쁘면 그 색을 쓴다 — 모든 그림이 같은 상태를 보인다 */
  if (typeof addEventListener === 'function') addEventListener('lyn-tree-state', () => { for (const g of document.querySelectorAll('.tp-n')) { const n = g._n; if (!n) continue; const t = objSt(n); for (const c of [...g.classList]) if (c.startsWith('tp-st-')) g.classList.remove(c); g.classList.add('tp-st-' + t); } });      // STATE-N4: 열린 그림의 노드 색을 트리와 같이
  const objSt = n => { const s = n.st || 'ok'; try { const I = typeof idx !== 'undefined' ? idx : null, id = n.go || (n.open && n.open.obj), x = I && id && I[id];
      if (!x || !window.LST) return s; const t = window.LST(x); return (t === 'bad' || t === 'warn') && (RANK[t] || 0) > (RANK[s] || 0) ? t : s } catch (e) { return s } };
  const worst = L => L.reduce((a, s) => (RANK[s] || 0) > (RANK[a] || 0) ? s : a, 'ok');
  const STN = { ok: 'Normal', warn: 'Warning', bad: 'Critical', unk: 'Unknown', off: 'Powered off or down', maint: 'Maintenance', idle: 'No value' };
  const NW = 184, NH = 54, GX = 18, GY = 70, GP = 12, GH = 26, BANDL = 0;

  /* ---------- 글자 폭: canvas measureText(화면 글꼴과 같은 이름). 없으면 어림 ---------- */
  const mctx = (() => { try { return document.createElement('canvas').getContext('2d'); } catch (e) { return null; } })();
  const FF = '"Clarity City",VO,"Apple SD Gothic Neo","Malgun Gothic",sans-serif';
  const MW = new Map();
  function tw(s, px, wt) {
    const k = px + '|' + (wt || 400) + '|' + s; let w = MW.get(k); if (w != null) return w;
    if (mctx) { mctx.font = `${wt || 400} ${px}px ${FF}`; w = mctx.measureText(s).width; } else w = [...s].reduce((a, c) => a + (/[가-힣]/.test(c) ? px * .95 : px * .56), 0);
    if (MW.size > 20000) MW.clear(); MW.set(k, w); return w;
  }
  function fitText(s, px, wt, max) {
    s = String(s ?? ''); if (tw(s, px, wt) <= max) return s;
    let lo = 0, hi = s.length; while (lo < hi) { const m = (lo + hi + 1) >> 1; if (tw(s.slice(0, m) + '…', px, wt) <= max) lo = m; else hi = m - 1; }
    return s.slice(0, lo) + '…';
  }

  /* ---------- 아이콘: guide.js LynceusGlyph(흐름도 · 증상 안내와 같은 어휘)를 쓰고, 없는 종류만 여기서 그린다. 22×22 칸 ---------- */
  function icon(k, x, y) {
    const Gl = window.LynceusGlyph, g = SV('g', { class: 'tp-ic tp-ic-' + k, transform: `translate(${x},${y})` });
    const cx = 11, cy = 11;
    if (Gl && (k === 't0' || k === 't1' || k === 'gw')) g.append(Gl.router(cx, cy, 10, k === 't1' ? 'tp-r1' : 'tp-r0'));
    else if (Gl && (k === 'seg' || k === 'vlan')) g.append(SV('g', { class: k === 'vlan' ? 'tp-vlan' : 'tp-seg' }, Gl.sw(cx, cy, 21, 15)));
    else if (Gl && k === 'host') g.append(SV('g', { transform: 'translate(2,5)' }, Gl.hostIc(0, 0)));
    else if (Gl && k === 'edge') g.append(SV('g', { transform: 'translate(0,2)' }, Gl.edgeIc(0, 0)));
    else if (Gl && k === 'fw') g.append(Gl.brick(1, 4, 20, 14));
    else if (Gl && k === 'cloud') g.append(Gl.cloud(cx, cy + 1, 24));
    else if (k === 'vm') g.append(SV('rect', { x: 2, y: 4, width: 18, height: 12, rx: 2, class: 'tp-is' }), SV('path', { d: 'M8 19h6', class: 'tp-is' }));
    else if (k === 'mgr') g.append(...[0, 1, 2].map(i => SV('rect', { x: 2 + i * 3, y: 3 + i * 4, width: 14, height: 8, rx: 2, class: 'tp-is tp-if' })));
    else if (k === 'vc') g.append(SV('rect', { x: 2, y: 3, width: 18, height: 16, rx: 2, class: 'tp-is' }), SV('path', { d: 'M5 8h12M5 12h12M5 16h7', class: 'tp-is' }));
    else if (k === 'lb' || k === 'lbs') g.append(SV('circle', { cx: 6, cy: 11, r: 3.4, class: 'tp-is tp-if' }), SV('path', { d: 'M9.5 11l8-6M9.5 11h8M9.5 11l8 6', class: 'tp-is' }), ...[5, 11, 17].map(yy => SV('circle', { cx: 18.5, cy: yy, r: 1.8, class: 'tp-is tp-if' })));
    else if (k === 'vs') g.append(SV('circle', { cx: 11, cy: 11, r: 8, class: 'tp-is' }), SV('path', { d: 'M7 11h8M11 7v8', class: 'tp-is' }));
    else if (k === 'pool') g.append(...[[4, 4], [12, 4], [4, 12], [12, 12]].map(([a, b]) => SV('rect', { x: a, y: b, width: 7, height: 7, rx: 1.5, class: 'tp-is' })));
    else if (k === 'cluster') g.append(...[[2, 6], [8, 3], [14, 6]].map(([a, b]) => SV('rect', { x: a, y: b, width: 6, height: 13, rx: 1.2, class: 'tp-is tp-if' })));
    else if (k === 'nic' || k === 'tep' || k === 'pnic') g.append(SV('rect', { x: 1, y: 6, width: 20, height: 10, rx: 2, class: 'tp-is' }), SV('path', { d: 'M5 9v4M9 9v4M13 9v4M17 9v4', class: 'tp-is' }));
    // 개체 탭 그림 · 배치도 · 구조도가 쓰는 기호(objdiag.js SVGI 와 같은 모양)
    else if (Gl && (k === 'router' || k === 'phy' || k === 'br' || k === 'vrf')) g.append(Gl.router(cx, cy, 10, k === 'vrf' ? 'tp-rvrf' : k === 't1' ? 'tp-r1' : 'g-rphy'));
    else if (Gl && k === 'sw') g.append(Gl.sw(cx, cy, 20, 15));
    else if (k === 'pg') g.append(SV('rect', { x: 1.5, y: 5, width: 19, height: 12, rx: 6, class: 'tp-is' }), ...[6.5, 11, 15.5].map(a => SV('circle', { cx: a, cy: 11, r: 1.3, class: 'tp-id' })));
    else if (k === 'vmk') g.append(SV('circle', { cx, cy, r: 7.5, class: 'tp-is' }), SV('path', { d: 'M7.5 11h7M11 7.5v7', class: 'tp-is' }));
    else if (k === 'phys') g.append(SV('rect', { x: 1, y: 5, width: 20, height: 12, rx: 1.5, class: 'tp-is' }), SV('path', { d: 'M4 8h2.4v2.4H4zM8.6 8H11v2.4H8.6zM13.2 8h2.4v2.4h-2.4zM17.6 8h.1M4 13.6h14', class: 'tp-is' }));
    else if (k === 'disk') g.append(SV('ellipse', { cx, cy: 6, rx: 8, ry: 2.6, class: 'tp-is' }), SV('path', { d: 'M3 6v10c0 1.5 3.6 2.7 8 2.7s8-1.2 8-2.7V6', class: 'tp-is' }));
    else if (k === 'hba') g.append(SV('rect', { x: 2, y: 7, width: 18, height: 10, rx: 1.2, class: 'tp-is' }), SV('path', { d: 'M6 7V4M10 7V4M14 7V4M18 7V4', class: 'tp-is' }), SV('circle', { cx: 7, cy: 12, r: 1.5, class: 'tp-id' }));
    else if (k === 'vip') g.append(SV('circle', { cx, cy, r: 9, class: 'tp-is' }), SV('text', { x: cx, y: 14, 'text-anchor': 'middle', class: 'tp-it' }, 'VIP'));
    else if (k === 'target') g.append(SV('circle', { cx, cy, r: 8.5, class: 'tp-is' }), SV('circle', { cx, cy, r: 4, class: 'tp-is' }), SV('circle', { cx, cy, r: 1.2, class: 'tp-id' }));
    else if (k === 'fd') g.append(SV('path', { d: 'M2 5h7l2 2h9v11H2z', class: 'tp-is' }));
    else g.append(SV('circle', { cx, cy, r: 8, class: 'tp-is' }));
    return g;
  }
  // 상태 기호: 색만으로 구분하지 않는다(모양이 다르다) — 정상 ✓ 원, 경고 ! 삼각형, 심각 × 팔각형, 알 수 없음 ? 원, 꺼짐 – 원, 유지 보수 렌치
  function stGlyph(st, x, y) {
    const g = SV('g', { class: 'tp-sg tp-sg-' + st, transform: `translate(${x},${y})` });
    if (st === 'bad') g.append(SV('path', { d: 'M4 0h6l4 4v6l-4 4H4L0 10V4z', class: 'tp-sgb' }), SV('path', { d: 'M4.5 4.5l5 5M9.5 4.5l-5 5', class: 'tp-sgl' }));
    else if (st === 'warn') g.append(SV('path', { d: 'M7 0.5l7 13H0z', class: 'tp-sgb' }), SV('path', { d: 'M7 5v4M7 10.6v.8', class: 'tp-sgl' }));
    else if (st === 'ok') g.append(SV('circle', { cx: 7, cy: 7, r: 6.5, class: 'tp-sgb' }), SV('path', { d: 'M4 7.2l2 2 4-4.4', class: 'tp-sgl' }));
    else if (st === 'unk') g.append(SV('circle', { cx: 7, cy: 7, r: 6.5, class: 'tp-sgb' }), SV('path', { d: 'M5 5.2a2 2 0 1 1 2.6 1.9c-.5.2-.6.6-.6 1.2M7 10.4v.6', class: 'tp-sgl' }));
    else if (st === 'off') g.append(SV('circle', { cx: 7, cy: 7, r: 6.5, class: 'tp-sgb' }), SV('path', { d: 'M4 7h6', class: 'tp-sgl' }));
    else if (st === 'maint') g.append(SV('circle', { cx: 7, cy: 7, r: 6.5, class: 'tp-sgb' }), SV('path', { d: 'M4.3 9.7l3.4-3.4M8.2 3.6a2 2 0 1 0 2.2 2.2', class: 'tp-sgl' }));
    else return null;
    return g;
  }

  /* ---------- 배치: 계층(layers) · 열(columns) · 격자(grid) · 고리(ring) ---------- */
  function prep(model, collapsed) {
    const G = new Map((model.groups || []).map(g => [g.id, g])), N = [], alias = new Map(), seen = new Set();
    for (const n of model.nodes || []) {
      const g = n.group && G.get(n.group);
      if (g && collapsed.has(g.id) && !n.pin) { alias.set(n.id, 'g:' + g.id); continue; }      // n.pin: 접힌 묶음 안에서도 하나씩 그린다(문제 개체 — QA TP-1)
      if (seen.has(n.id)) continue; seen.add(n.id); N.push(n);
    }
    const MEM = new Map(), PIN = new Set(); for (const n of model.nodes || []) if (n.group && collapsed.has(n.group)) { if (n.pin) PIN.add(n.group); else (MEM.get(n.group) || MEM.set(n.group, []).get(n.group)).push(n); }      // 묶음마다 전체를 다시 훑지 않는다(QA PERF-01)
    for (const g of model.groups || []) if (collapsed.has(g.id)) {
      const mem = MEM.get(g.id) || []; if (!mem.length) continue;
      const lay = mem.reduce((a, n) => Math.min(a, n.layer || 0), Infinity), sts = mem.map(n => n.st || 'ok'), bad = sts.filter(s => s === 'bad').length, warn = sts.filter(s => s === 'warn').length;
      // 문제 개체를 남긴 묶음: 상자는 그대로 두고(위 경로), 나머지는 상자 안의 '다른 개체 N' 노드 하나로
      const part = PIN.has(g.id);
      N.push({ id: 'g:' + g.id, label: g.label, sub: (part ? `${tr('Other members')} ${mem.length}` : `${mem.length} ${tr('objects')}`) + (bad ? ` · ${bad} ${tr('Critical')}` : warn ? ` · ${warn} ${tr('Warning')}` : ''), icon: g.icon || 'cluster', st: part ? worst(sts) : g.st || worst(sts), layer: lay, order: part ? 1e6 : mem.reduce((a, n) => Math.min(a, n.order || 0), Infinity), isGroup: g.id, badges: [{ t: '+' + mem.length, st: 'idle', tip: 'Select to expand' }], parentGroup: g.parent, group: part ? g.id : undefined });
      alias.set(g.id, 'g:' + g.id);
    }
    const ids = new Set(N.map(n => n.id)), key = new Set(), L = [];
    for (const l of model.links || []) {
      const a = alias.get(l.a) || l.a, b = alias.get(l.b) || l.b; if (a === b || !ids.has(a) || !ids.has(b)) continue;
      const k = a + '>' + b + '|' + (l.kind || '') + '|' + (l.id ?? ''); if (key.has(k)) continue; key.add(k); L.push(Object.assign({}, l, { a, b }));
    }
    return { N, L, G };
  }

  function layoutLayers(N, L, G, width) {
    const by = new Map(); for (const n of N) { const k = n.layer || 0; (by.get(k) || by.set(k, []).get(k)).push(n); }
    const layers = [...by.keys()].sort((a, b) => a - b), adj = new Map(N.map(n => [n.id, []]));
    for (const l of L) { adj.get(l.a).push(l.b); adj.get(l.b).push(l.a); }
    const pos = new Map(); // 순서값(무게 중심 정렬용)
    const gOrd = new Map([...G.keys()].map((k, i) => [k, i]));
    for (const k of layers) by.get(k).sort((a, b) => (gOrd.get(a.group) ?? 1e9) - (gOrd.get(b.group) ?? 1e9) || (a.order || 0) - (b.order || 0) || String(a.label).localeCompare(String(b.label))).forEach((n, i) => pos.set(n.id, i));
    // 무게 중심(barycenter) 2회 왕복: 위 → 아래, 아래 → 위. 같은 묶음은 붙어 있게 묶음 평균으로 먼저 정렬
    const sweep = (seq, ref) => {
      for (const k of seq) {
        const row = by.get(k), bc = new Map();
        for (const n of row) { const nb = adj.get(n.id).filter(m => ref(m, k)).map(m => pos.get(m)); bc.set(n.id, nb.length ? nb.reduce((a, b) => a + b, 0) / nb.length : pos.get(n.id)); }
        const gb = new Map(); for (const n of row) if (n.group) { const z = gb.get(n.group) || [0, 0]; z[0] += bc.get(n.id); z[1]++; gb.set(n.group, z); }
        const gk = n => n.group && gb.has(n.group) ? gb.get(n.group)[0] / gb.get(n.group)[1] : bc.get(n.id);
        row.sort((a, b) => gk(a) - gk(b) || (a.group || '').localeCompare(b.group || '') || bc.get(a.id) - bc.get(b.id) || (a.order || 0) - (b.order || 0));
        row.forEach((n, i) => pos.set(n.id, i));
      }
    };
    const lay = new Map(N.map(n => [n.id, n.layer || 0]));
    for (let it = 0; it < 2; it++) { sweep(layers.slice(1), (m, k) => lay.get(m) < k); sweep(layers.slice(0, -1).reverse(), (m, k) => lay.get(m) > k); }
    // 줄마다 x: 묶음 사이 간격 + 넘치면 다음 줄로 접는다(묶음 단위로 접기)
    const P = new Map(), maxW = Math.max(width, 600); let y = 30; const rows = [], LN = [];      // LN: 줄마다 노드 x 목록(선이 노드 위를 지나지 않게 길을 찾을 때 쓴다)
    for (const k of layers) {
      const row = by.get(k), runs = [];
      for (const n of row) { const last = runs[runs.length - 1]; if (last && last.g === (n.group || null) && n.group) last.n.push(n); else runs.push({ g: n.group || null, n: [n] }); }
      let lines = [[]], lw = 0;
      const runW = r => r.n.length * NW + (r.n.length - 1) * GX + (r.g ? 2 * GP : 0);
      for (const r of runs) {
        // 너무 긴 묶음은 묶음 안에서 접는다
        const perLine = Math.max(1, Math.floor((maxW - 2 * GP + GX) / (NW + GX)));
        const chunks = r.g && r.n.length > perLine ? Array.from({ length: Math.ceil(r.n.length / perLine) }, (_, i) => ({ g: r.g, n: r.n.slice(i * perLine, (i + 1) * perLine), cont: i > 0 })) : r.g ? [r] : r.n.map(n => ({ g: null, n: [n] }));
        for (const c of chunks) { const w = runW(c); if (lw && lw + GX * 1.5 + w > maxW) { lines.push([]); lw = 0; } lines[lines.length - 1].push(c); lw += (lw ? GX * 1.5 : 0) + w; }
      }
      const rowTop = y;
      for (const line of lines) {
        const tw_ = line.reduce((a, c) => a + runW(c), 0) + Math.max(0, line.length - 1) * GX * 1.5; let x = Math.max(BANDL, (maxW - tw_) / 2);
        const hasG = line.some(c => c.g), yy = y + (hasG ? GH : 0), xs = [];
        for (const c of line) { if (c.g) x += GP; for (const n of c.n) { P.set(n.id, { x, y: yy }); xs.push(x); x += NW + GX; } x += -GX + (c.g ? GP : 0) + GX * 1.5; }
        y = yy + NH + (hasG ? GP : 0) + 22;
        if (xs.length) LN.push({ y: yy, top: yy - (hasG ? GH : 0), bot: yy + NH + (hasG ? GP : 0), xs });
      }
      rows.push({ layer: k, y0: rowTop - 14, y1: y - 22 + 14 }); y += GY - 22;
    }
    return { P, rows, W: maxW, H: y, lines: LN };
  }

  /* 선 길 찾기: 위아래 노드 사이에 다른 줄(층이 두 줄 이상으로 접힌 경우 포함)이 끼어 있고, 곧은 곡선이 그 줄의 노드를 지나면
     줄 사이 통로(채널)로 내려가 노드 사이 틈(거터)으로 빠져나가는 꺾은선을 둥근 모서리로 그린다. 끼인 노드가 없으면 원래 곡선 그대로 */
  const ROUTE_MAX = 1200;      // 선이 이보다 많으면 길 찾기(선마다 접힌 줄 전수 검사)를 하지 않고 곡선 그대로(QA PERF-01)
  function route(a, b, lines) {
    const up = a.y > b.y, A = up ? b : a, B = up ? a : b, ax = A.x + NW / 2, bx = B.x + NW / 2, ay = A.y + NH, by_ = B.y;
    const mid = lines.filter(l => l.top > ay - 1 && l.bot < by_ + 1 && l.y !== A.y && l.y !== B.y);
    if (!mid.length) return null;
    // 원래 곡선(세로 베지어)을 40 점으로 따라가며 끼인 줄의 노드 상자에 들어가는지 본다
    const m = (ay + by_) / 2, bz = t => { const u = 1 - t; return [u * u * u * ax + 3 * u * t * (u * ax + t * bx) + t * t * t * bx, u * u * u * ay + 3 * u * u * t * m + 3 * u * t * t * m + t * t * t * by_]; };
    let hit = false;
    for (let i = 1; i < 40 && !hit; i++) { const [x, y] = bz(i / 40); hit = mid.some(l => y > l.y - 4 && y < l.y + NH + 4 && l.xs.some(nx => x > nx - 4 && x < nx + NW + 4)); }
    if (!hit) return null;
    const own = lines.find(l => l.y === A.y), bl = lines.find(l => l.y === B.y), pts = [[ax, ay]];
    let cur = ax, prev = own ? own.bot : ay;
    for (const l of mid) {
      const g = [l.xs[0] - 16, ...l.xs.slice(1).map((x, i) => (l.xs[i] + NW + x) / 2), l.xs[l.xs.length - 1] + NW + 16];
      const free = !l.xs.some(nx => cur > nx - 6 && cur < nx + NW + 6);
      const gx = free ? cur : g.reduce((m, x) => (Math.abs(x - cur) + Math.abs(x - bx) < Math.abs(m - cur) + Math.abs(m - bx) ? x : m), g[0]);
      const ch = (prev + l.top) / 2;
      if (gx !== cur) pts.push([cur, ch], [gx, ch]);
      cur = gx; prev = l.bot;
    }
    const ch = (prev + (bl ? bl.top : by_)) / 2;
    if (cur !== bx) pts.push([cur, ch], [bx, ch]);
    pts.push([bx, by_]);
    if (up) pts.reverse();
    // 둥근 모서리(반지름 8): 꼭짓점마다 앞뒤로 r 만큼 물러나 이차 곡선으로 잇는다
    let d = `M${pts[0][0]} ${pts[0][1]}`;
    for (let i = 1; i < pts.length - 1; i++) {
      const [px, py] = pts[i - 1], [x, y] = pts[i], [nx, ny] = pts[i + 1], r = Math.min(8, Math.hypot(x - px, y - py) / 2, Math.hypot(nx - x, ny - y) / 2);
      const ux = Math.sign(x - px) * (Math.abs(x - px) > 0), uy = Math.sign(y - py) * (Math.abs(y - py) > 0), vx = Math.sign(nx - x) * (Math.abs(nx - x) > 0), vy = Math.sign(ny - y) * (Math.abs(ny - y) > 0);
      d += `L${x - ux * r} ${y - uy * r}Q${x} ${y} ${x + vx * r} ${y + vy * r}`;
    }
    return d + `L${pts[pts.length - 1][0]} ${pts[pts.length - 1][1]}`;
  }

  function layoutColumns(N, L, G, width) {
    // 묶음(또는 layer) 하나 = 열 하나. 열 안에서 위에서 아래로
    const cols = new Map(); for (const n of N) { const k = n.group || 'L' + (n.layer || 0); (cols.get(k) || cols.set(k, []).get(k)).push(n); }
    const P = new Map(); let x = 20, H_ = 0;
    for (const [k, L_] of cols) { L_.sort((a, b) => (a.order || 0) - (b.order || 0)); let y = 30 + (G.has(k) ? GH : 0); for (const n of L_) { P.set(n.id, { x: x + (G.has(k) ? GP : 0), y }); y += NH + 16; } H_ = Math.max(H_, y); x += NW + (G.has(k) ? 2 * GP : 0) + 40; }
    return { P, rows: [], W: Math.max(width, x), H: H_ + 20 };
  }

  function layoutGrid(N, L, G, width) {
    const per = Math.max(1, Math.floor((Math.max(width, 600) - 40) / (NW + GX))), P = new Map();
    const S = N.slice().sort((a, b) => (a.group || '').localeCompare(b.group || '') || (RANK[b.st] || 0) - (RANK[a.st] || 0) || (a.order || 0) - (b.order || 0));
    S.forEach((n, i) => P.set(n.id, { x: 20 + (i % per) * (NW + GX), y: 30 + Math.floor(i / per) * (NH + 26) }));
    return { P, rows: [], W: Math.max(width, 20 + per * (NW + GX)), H: 30 + Math.ceil(S.length / per) * (NH + 26) + 10 };
  }

  function layoutRing(N, L, G, width) {
    // 그물(메시): TEP 터널처럼 모두가 모두와 이어진 관계. 노드를 원 위에 고르게
    const n = N.length, r = Math.max(160, (n * (NW * .62)) / (2 * Math.PI)), cx = r + NW / 2 + 30, cy = r + NH / 2 + 30, P = new Map();
    N.forEach((x, i) => { const a = -Math.PI / 2 + (2 * Math.PI * i) / n; P.set(x.id, { x: cx + r * Math.cos(a) - NW / 2, y: cy + r * Math.sin(a) - NH / 2 }); });
    return { P, rows: [], W: Math.max(width, 2 * cx), H: 2 * cy };
  }
  const LAYOUT = { layers: layoutLayers, columns: layoutColumns, grid: layoutGrid, ring: layoutRing };

  /* ---------- 내용이 많은 노드(rich) · 띠 배치(bands) — 개체 탭 그림 · Edge 배치도 · 논리 구조도 ----------
     노드 크기가 내용에 따라 정해진다: 제목(여러 줄) · 부제 · 배지 · 값 줄(rows: 이름 · 값 · 상태) · 알약(pills) · 막대(bars).
     글자는 모두 14 px 이상(제목 15 px). 폭은 띠의 열 폭(fr · 최소값) 또는 묶음의 nw 로 정하고 넘치는 글자는 줄을 바꾼다 */
  const RF = { t: 15, x: 14 }, RLH = 19, RP = 10;
  function wrap(s, px, wt, max, lim) {
    s = String(s ?? '').trim(); if (!s) return [];
    if (max < 20) return [fitText(s, px, wt, Math.max(8, max))];
    const out = []; let cur = '';
    for (let w of s.split(/\s+/)) {
      const cand = cur ? cur + ' ' + w : w;
      if (tw(cand, px, wt) <= max) { cur = cand; continue; }
      if (cur) { out.push(cur); cur = ''; }
      // 긴 이름은 가능하면 - _ . / : 뒤에서 끊는다(글자 중간에서 끊지 않게)
      while (tw(w, px, wt) > max && w.length > 1) { let lo = 1, hi = w.length - 1; while (lo < hi) { const m = (lo + hi + 1) >> 1; if (tw(w.slice(0, m), px, wt) <= max) lo = m; else hi = m - 1; } const sp = Math.max(...['-', '_', '.', '/', ':'].map(c => w.lastIndexOf(c, lo - 1))); if (sp >= 2 && sp + 1 <= lo) lo = sp + 1; out.push(w.slice(0, lo)); w = w.slice(lo); }
      cur = w;
    }
    if (cur) out.push(cur);
    if (lim && out.length > lim) { const r = out.slice(0, lim); r[lim - 1] = fitText(out.slice(lim - 1).join(' '), px, wt, max); return r; }
    return out;
  }
  // 알약 줄: [{t, st, tip, cls}] 을 x0..x1 안에서 흘려 놓는다. 마지막 줄 아래 y 를 돌려준다
  function pills(g, L, x0, x1, y, cls) {
    let x = x0; const PH = 22;
    for (const b of L || []) {
      const t = String(b.t ?? ''); if (!t) continue; let w = tw(t, RF.x, 600) + 16, L = [t];
      if (w > x1 - x0) { L = wrap(t, RF.x, 600, x1 - x0 - 16, 3); w = x1 - x0; }     // 칸보다 긴 알약은 여러 줄로(자르지 않는다)
      if (x > x0 && x + w > x1) { x = x0; y += PH + 4; }
      const ph = PH + (L.length - 1) * 18, pg = SV('g', { class: `${cls} tp-st-${b.st || 'idle'}${b.cls ? ' ' + b.cls : ''}` }, SV('rect', { x, y, width: w, height: ph, rx: L.length > 1 ? 8 : 11 }));
      L.forEach((s, i) => pg.append(SV('text', { x: x + w / 2, y: y + 16 + i * 18, 'text-anchor': 'middle' }, s))); if (b.tip) pg.append(SV('title', {}, String(b.tip)));
      g.append(pg); if (L.length > 1) { y += ph - PH; x = x1; } else x += w + 5;
    }
    return y + PH;
  }
  function rich(n, w) {
    const st = objSt(n), g = SV('g', { class: `tp-n tp-rn tp-st-${st}${n.go ? ' tp-go' : ''}${n.more ? ' tp-more' : ''}${n.cls ? ' ' + n.cls : ''}`, 'data-id': n.id, role: 'button', tabindex: '-1', 'aria-label': `${n.label ?? ''}${n.sub ? ', ' + n.sub : ''}, ${tr(STN[st] || st)}` });
    g._n = n;      // STATE-N4: 트리 상태가 바뀌면 다시 칠할 때 쓴다
    const rect = SV('rect', { class: 'tp-nr', width: w, height: 10, rx: 6 }), strip = SV('rect', { class: 'tp-ns', x: 0, y: 0, width: 4, height: 10, rx: 2 }), c = SV('g', { class: 'tp-rc' });
    if (n.accent) strip.setAttribute('style', 'fill:' + n.accent);
    g.append(rect, strip, c);
    let y;
    if (n.more) { c.append(SV('text', { x: w / 2, y: 24, 'text-anchor': 'middle', class: 'tp-mt' }, fitText(n.label, RF.x, 600, w - 16))); y = 36; }
    else {
      const x0 = 14, xr = w - RP; let tx = x0; y = 9;
      if (n.icon) { c.append(icon(n.icon, x0 - 2, y)); tx = x0 + 27; }
      const sg = st !== 'ok' && stGlyph(st, w - 24, 11); if (sg) c.append(sg);
      const tl = n.label === '' ? [] : wrap(n.label, RF.t, 600, xr - tx - (sg ? 20 : 0), 3);
      tl.forEach((s, i) => c.append(SV('text', { x: tx, y: y + 17 + i * 20, class: 'tp-rt' }, s)));
      y = Math.max(y + (n.icon ? 24 : 0), y + 3 + tl.length * 20) + 3;
      if (n.sub) { for (const s of wrap(n.sub, RF.x, 400, xr - tx, 3)) { c.append(SV('text', { x: tx, y: y + 14, class: 'tp-rs' }, s)); y += RLH; } y += 2; }
      if (n.badges && n.badges.length) y = pills(c, n.badges, tx, xr, y + 2, 'tp-rp') + 5;
      if (n.rows && n.rows.length && n.flow) {
        // 흘림(flow): '이름 값' 짝을 한 줄에 이어 놓고 넘치면 다음 줄(HTML 원래 그림의 kv 와 같은 모양). 한 줄에 못 들어가는 짝은 이름 아래 값
        let x = x0, any = false;
        for (const r of n.rows) {
          const k = r.k || '', v = r.v == null || r.v === '' ? '-' : String(r.v), kw_ = k ? tw(k, RF.x, 400) + 6 : 0, pw = kw_ + tw(v, RF.x, 600);
          const rg = SV('g', { class: 'tp-row' + (r.st ? ' tp-st-' + r.st : ''), 'data-k': r.id || r.k || '' });
          if (pw <= xr - x0) {
            if (any && x + pw > xr) { x = x0; y += RLH; }
            rg.append(SV('rect', { class: 'tp-rowb', x: x - 3, y: y + 1, width: pw + 6, height: RLH, rx: 3 }));
            if (k) rg.append(SV('text', { x, y: y + 15, class: 'tp-rk' }, k)); rg.append(SV('text', { x: x + kw_, y: y + 15, class: 'tp-rv' }, v));
            x += pw + 16; any = true;
          } else {
            if (any) { y += RLH; x = x0; }
            const kl = k ? wrap(k, RF.x, 400, xr - x0, 2) : [], vl = wrap(v, RF.x, 600, xr - x0, 4);
            rg.append(SV('rect', { class: 'tp-rowb', x: x0 - 3, y: y + 1, width: xr - x0 + 6, height: (kl.length + vl.length) * RLH, rx: 3 }));
            kl.forEach((t, i) => rg.append(SV('text', { x: x0, y: y + 15 + i * RLH, class: 'tp-rk' }, t))); vl.forEach((t, i) => rg.append(SV('text', { x: x0, y: y + 15 + (i + kl.length) * RLH, class: 'tp-rv' }, t)));
            y += (kl.length + vl.length - 1) * RLH; any = true; x = xr;
          }
          c.append(rg);
        }
        y += RLH + 3;
      } else if (n.rows && n.rows.length) {
        // 이름 열이 노드 폭의 절반을 넘으면(좁은 노드) 이름 줄 아래에 값을 둔다(쌓기)
        const ks = n.rows.filter(r => r.k).map(r => tw(r.k, RF.x, 400)), kw0 = ks.length ? Math.max(...ks) + 12 : 0, stack = kw0 > (xr - x0) * .5, kw = stack ? 0 : kw0;
        for (const r of n.rows) {
          const vx = r.k && !stack ? x0 + kw : x0, kl = r.k ? wrap(r.k, RF.x, 400, stack ? xr - x0 : kw - 10, 2) : [], vl = wrap(r.v == null || r.v === '' ? '-' : r.v, RF.x, 600, xr - vx - (stack ? 0 : 0), 4), ko = stack ? kl.length : 0, nl = stack ? kl.length + vl.length : Math.max(kl.length, vl.length, 1);
          const rg = SV('g', { class: 'tp-row' + (r.st ? ' tp-st-' + r.st : ''), 'data-k': r.id || r.k || '' }, SV('rect', { class: 'tp-rowb', x: x0 - 4, y: y + 1, width: xr - x0 + 8, height: nl * RLH, rx: 3 }));
          kl.forEach((s, i) => rg.append(SV('text', { x: x0, y: y + 15 + i * RLH, class: 'tp-rk' }, s)));
          vl.forEach((s, i) => rg.append(SV('text', { x: vx, y: y + 15 + (i + ko) * RLH, class: 'tp-rv' }, s)));
          c.append(rg); y += nl * RLH;
        }
        y += 3;
      }
      if (n.pills && n.pills.length) y = pills(c, n.pills, x0, xr, y + 3, 'tp-rp tp-pl') + 5;
      if (n.bars && n.bars.length) {
        const lw = Math.max(...n.bars.map(b => tw(b.label, RF.x, 400))) + 10, vw_ = tw('100%', RF.x, 600) + 6, bx0 = x0 + lw, bx1 = xr - vw_;
        for (const b of n.bars) {
          const f = clamp((b.v || 0) / (b.max || 100), 0, 1), bg = SV('g', { class: 'tp-rbar tp-st-' + (b.st || 'ok') }, b.tip ? SV('title', {}, String(b.tip)) : null);
          bg.append(SV('text', { x: x0, y: y + 15, class: 'tp-rk' }, b.label), SV('rect', { class: 'tp-bar0', x: bx0, y: y + 7, width: Math.max(10, bx1 - bx0), height: 6, rx: 3 }));
          if (b.v != null) bg.append(SV('rect', { class: 'tp-bar tp-st-' + (b.st || 'ok'), x: bx0, y: y + 7, width: Math.max(2, (bx1 - bx0) * f), height: 6, rx: 3 }));
          if (b.mark != null) bg.append(SV('rect', { class: 'tp-barm', x: bx0 + (bx1 - bx0) * clamp(b.mark / (b.max || 100), 0, 1) - 1, y: y + 4, width: 2.4, height: 12 }));
          bg.append(SV('text', { x: xr, y: y + 15, 'text-anchor': 'end', class: 'tp-rv' }, b.v == null ? '—' : b.v + '%'));
          c.append(bg); y += 21;
        }
        y += 3;
      }
      if (n.foot) { for (const s of wrap(n.foot, RF.x, 400, xr - x0, 2)) { c.append(SV('text', { x: x0, y: y + 14, class: 'tp-rs' }, s)); y += RLH; } }
      y += 7;
    }
    rect.setAttribute('height', y); strip.setAttribute('height', y);
    return { el: g, h: y, c, rect, strip };
  }
  function setH(b, H_) { b.rect.setAttribute('height', H_); b.strip.setAttribute('height', H_); b.c.setAttribute('transform', `translate(0,${Math.round((H_ - b.h) / 2)})`); b.h = H_; }
  // 열 폭: fr(비율) 과 최소값. 최소값보다 작아지는 열은 최소값으로 고정하고 나머지를 다시 나눈다
  function frs(cols, inner) {
    const mins = cols.map(c => c.min || 150), fr = cols.map(c => c.w || 1), fix = cols.map(() => false); let ws = mins.slice();
    for (let it = 0; it <= cols.length; it++) {
      const fF = fr.reduce((a, f, i) => a + (fix[i] ? 0 : f), 0), fW = inner - mins.reduce((a, m, i) => a + (fix[i] ? m : 0), 0);
      ws = cols.map((c, i) => fix[i] ? mins[i] : fF ? fW * fr[i] / fF : mins[i]); let ch = false;
      ws.forEach((x, i) => { if (!fix[i] && x < mins[i]) { fix[i] = true; ch = true; } }); if (!ch) break;
    }
    return ws.map((x, i) => Math.max(mins[i], Math.floor(x)));
  }
  /* 띠 배치: 묶음 하나 = 가로 띠 하나(위에서 아래로 쌓는다). 띠 머리(기호 · 이름 · 부제 · 배지) 아래에
       cols 가 있으면 열 배치 — 노드 col · row(같은 칸은 위아래로 쌓음), span(띠 높이 전체) · mid(가운데). wrap 이면 열이 넘칠 때 다음 줄로
       cols 가 없으면 흘림 배치 — 노드 폭 nw(또는 노드 w), 넘치면 다음 줄 */
  function layoutBands(N, G, width, gapOf) {
    const P = new Map(), EL = new Map(), BD = [], X0 = 4, BP = 12; let y = 4, Wmax = width;
    for (const g of G.values()) {
      const mem = N.filter(n => n.group === g.id); if (!mem.length) continue;
      const bx = X0, bw = width - 2 * X0, head = SV('g', { class: 'tp-bh' }); let yy = y + 10, hx = bx + BP;
      if (g.icon) { head.append(icon(g.icon, hx, yy - 1)); hx += 28; }
      if (g.label) { const lab = fitText(g.label, RF.t, 700, bw - 2 * BP - (hx - bx) - 10); head.append(SV('text', { x: hx, y: yy + 15, class: 'tp-bht' }, lab)); hx += tw(lab, RF.t, 700) + 10; }
      if (g.sub) { const s = fitText(g.sub, RF.x, 400, Math.max(40, bx + bw - BP - hx)); head.append(SV('text', { x: hx, y: yy + 15, class: 'tp-bhs' }, s)); hx += tw(s, RF.x, 400) + 10; }
      let hb = yy + 22;
      if (g.badges && g.badges.length) { const b0 = hx + 120 > bx + bw - BP ? bx + BP : hx; hb = Math.max(hb, pills(head, g.badges, b0, bx + bw - BP, b0 === hx ? yy - 2 : yy + 24, 'tp-rp')); }
      yy = hb + 10;
      const place = (n, x, yv, b, extra) => { P.set(n.id, Object.assign({ x, y: yv, w: +b.el.querySelector('.tp-nr').getAttribute('width'), h: b.h, band: g.id }, extra || {})); b.el.setAttribute('transform', `translate(${x},${yv})`); };
      if (g.cols && g.cols.length) {
        const nc = g.cols.length, gap = gapOf(g), inner = bw - 2 * BP;
        // 열이 넘치면(wrap) 열을 몇 개씩 끊어 아래로 내린다
        const minSum = k => g.cols.slice(0, k).reduce((a, c) => a + (c.min || 150), 0) + gap * (k - 1);
        let per = nc; if (g.wrap) { while (per > 1 && minSum(per) > inner) per--; }
        for (let c0 = 0; c0 < nc; c0 += per) {
          const cols = g.cols.slice(c0, c0 + per), ws = frs(cols, inner - gap * (cols.length - 1)), xs = []; let cx = bx + BP;
          ws.forEach(w => { xs.push(cx); cx += w + gap; }); Wmax = Math.max(Wmax, cx - gap + BP + X0);
          if (cols.some(c => c.t)) { cols.forEach((c, i) => { if (c.t) head.append(SV('text', { x: xs[i], y: yy + 14, class: 'tp-ch' }, fitText(c.t, RF.x, 600, ws[i]))); }); yy += 26; }
          const cells = new Map(), spans = [], auto = {};
          for (const n of mem) {
            const c = (n.col || 0) - c0; if (c < 0 || c >= cols.length) continue;
            const b = rich(n, ws[c]); EL.set(n.id, b);
            if (n.span || n.mid) { spans.push([n, b, c]); continue; }
            let r = n.row; if (r == null) { auto[c] = auto[c] || 0; r = auto[c]++; }
            const k = r + '|' + c; (cells.get(k) || cells.set(k, []).get(k)).push([n, b]);
          }
          const rows = [...new Set([...cells.keys()].map(k => +k.split('|')[0]))].sort((a, b) => a - b), RY = new Map(); let ry = yy;
          for (const r of rows) { let mh = 0; for (const [k, L] of cells) if (+k.split('|')[0] === r) mh = Math.max(mh, L.reduce((a, [, b]) => a + b.h, 0) + (L.length - 1) * 8); RY.set(r, ry); ry += mh + 12; }
          let bot = rows.length ? ry - 12 : yy;
          for (const [, b] of spans) bot = Math.max(bot, yy + b.h);
          for (const [k, L] of cells) { const [r, c] = k.split('|').map(Number); let sy = RY.get(r); for (const [n, b] of L) { place(n, xs[c], sy, b, { col: c + c0, row: r }); sy += b.h + 8; } }
          for (const [n, b, c] of spans) { if (n.mid) place(n, xs[c], yy + Math.max(0, (bot - yy - b.h) / 2), b, { span: true, col: c + c0 }); else { setH(b, Math.max(b.h, bot - yy)); place(n, xs[c], yy, b, { span: true, col: c + c0 }); } }
          yy = bot + 14;
        }
        yy -= 14;
      } else {
        const nw = g.nw || 260, gap = 14, x1 = bx + bw - BP; let x = bx + BP, line = [], lh = 0; const lines = [];
        for (const n of mem) { const w = Math.min(n.w || nw, bw - 2 * BP), b = rich(n, w); EL.set(n.id, b); if (line.length && x + w > x1) { lines.push([line, lh]); line = []; lh = 0; x = bx + BP; } line.push([n, b, x]); lh = Math.max(lh, b.h); x += w + gap; }
        if (line.length) lines.push([line, lh]);
        lines.forEach(([L, lh_], li) => { const used = L.reduce((a, [, b]) => a + (+b.el.querySelector('.tp-nr').getAttribute('width')) + gap, -gap), off = g.center ? Math.max(0, (bw - 2 * BP - used) / 2) : 0; for (const [n, b, x_] of L) place(n, x_ + off, yy, b, { line: li, first: li === 0 }); yy += lh_ + 18; });
        yy -= 18;
      }
      const bh = yy + BP - y; BD.push({ g, x: bx, y, w: Math.max(bw, Wmax - 2 * X0), h: bh, head });
      y += bh + 14;
    }
    return { P, EL, BD, W: Wmax, H: y };
  }
  // 꺾은선 점 목록 → 둥근 모서리(반지름 8) 경로
  function rounded(pts) {
    let d = `M${pts[0][0]} ${pts[0][1]}`;
    for (let i = 1; i < pts.length - 1; i++) {
      const [px, py] = pts[i - 1], [x, y] = pts[i], [nx, ny] = pts[i + 1], r = Math.min(8, Math.hypot(x - px, y - py) / 2, Math.hypot(nx - x, ny - y) / 2);
      const ux = Math.sign(x - px), uy = Math.sign(y - py), vx = Math.sign(nx - x), vy = Math.sign(ny - y);
      d += `L${x - ux * r} ${y - uy * r}Q${x} ${y} ${x + vx * r} ${y + vy * r}`;
    }
    return d + `L${pts[pts.length - 1][0]} ${pts[pts.length - 1][1]}`;
  }

  /* ---------- 보기 ---------- */
  function create(host, opts) {
    opts = Object.assign({ layout: 'layers', height: 520, minimap: true }, opts || {});
    const root = H('div', { class: 'tp', role: 'group', 'aria-label': tr(opts.label || 'Diagram'), 'aria-roledescription': tr('diagram') });
    const vp = H('div', { class: 'tp-vp', tabindex: '0' });
    const svg = SV('svg', { class: 'tp-svg', xmlns: NS, role: 'presentation' });
    const world = SV('g', { class: 'tp-world' }), lBand = SV('g', { class: 'tp-bands' }), lGrp = SV('g', { class: 'tp-groups' }), lLink = SV('g', { class: 'tp-links' }), lNode = SV('g', { class: 'tp-nodes' }), lTop = SV('g', { class: 'tp-gtop' });
    // lTop: 띠 · 묶음 제목 글자(선 위에 그려 선이 글자를 가리지 않게, QA VIS-06)
    world.append(lBand, lGrp, lLink, lNode, lTop); svg.append(SV('defs', {}, ...['ok', 'warn', 'bad', 'n'].map(s => SV('marker', { id: 'tpa-' + s + (create.n = (create.n || 0) + 1), viewBox: '0 0 8 8', refX: 7, refY: 4, markerWidth: 7, markerHeight: 7, orient: 'auto-start-reverse', class: 'tp-arrow tp-arrow-' + s }, SV('path', { d: 'M0 0L8 4L0 8z' })))), world);
    const proxy = H('div', { class: 'tp-proxy', draggable: 'true', hidden: true, 'aria-hidden': 'true' });
    const hint = H('div', { class: 'tp-hint', hidden: true });
    const tip = H('div', { class: 'tp-tip', role: 'tooltip', hidden: true });
    const mm = H('canvas', { class: 'tp-mm', 'aria-hidden': 'true' });
    const tb = H('div', { class: 'tp-tb', role: 'toolbar', 'aria-label': tr('Diagram tools') });
    const leg = H('div', { class: 'tp-leg' });
    vp.append(svg, proxy, hint, mm);
    root.append(tb, vp, leg, tip); host.append(root);
    vp.style.height = (opts.height || 520) + 'px';

    const S = { model: null, N: [], L: [], P: new Map(), W: 800, Hh: 600, k: 1, x: 0, y: 0, sel: null, hov: null, focus: null, collapsed: new Set(), nodeEl: new Map(), linkEl: [], max: false, arm: false, armT: 0, mmOn: opts.minimap !== false, fitted: false, ro: null };
    const tbtn = (ic, lab, fn, key) => { const b = H('button', { type: 'button', class: 'tp-b', 'aria-label': tr(lab), 'data-tip': tr(lab) + (key ? ` (${key})` : ''), onclick: fn }); b.append(SV('svg', { viewBox: '0 0 24 24', width: 16, height: 16, 'aria-hidden': 'true' }, SV('path', { d: ic }))); return b; };
    const bMM = tbtn('M3 5h18v14H3zM13 11h6v6h-6z', 'Show or hide the overview map', () => { S.mmOn = !S.mmOn; bMM.setAttribute('aria-pressed', S.mmOn); paintMM(); });
    const bMax = tbtn('M4 9V4h5M15 4h5v5M20 15v5h-5M9 20H4v-5', 'Maximize', () => maximize(!S.max), 'V');
    const bExp = tbtn('M12 4v11M7 10l5 5 5-5M5 19h14', 'Export image (PNG, JPEG, SVG)', () => { if (window.LExport) LExport.dialog(view); });
    tb.append(tbtn('M11 5a6 6 0 1 0 0 12 6 6 0 0 0 0-12zM20 20l-4.5-4.5M8 11h6M11 8v6', 'Zoom in', () => zoomAt(RU.step.zoom), '+'),
      tbtn('M11 5a6 6 0 1 0 0 12 6 6 0 0 0 0-12zM20 20l-4.5-4.5M8 11h6', 'Zoom out', () => zoomAt(1 / RU.step.zoom), '-'),
      tbtn('M4 9V4h5M15 4h5v5M20 15v5h-5M9 20H4v-5M9 9h6v6H9z', 'Fit to view', () => fit(true), '0'), bMM, bMax, bExp);
    bMM.setAttribute('aria-pressed', S.mmOn);

    /* ----- 그리기 ----- */
    function gapOf(g) { const vw = window.innerWidth || vp.clientWidth || 1000; if (Array.isArray(g.gap)) return clamp(vw * g.gap[1], g.gap[0], g.gap[2]); return typeof g.gap === 'number' ? g.gap : 40; }
    // 띠 배치 그리기: 띠 → 선(같은 띠 = 옆으로 잇는 곡선 + 이름표, 다른 띠 = 위에서 아래로 꺾은선) → 노드
    function drawBands() {
      const vw = vp.clientWidth || 1000;
      const { N, L, G } = prep(S.model, S.collapsed); S.N = N; S.L = L; S.G = G; S.byId = new Map(N.map(n => [n.id, n]));
      const lay = layoutBands(N, G, Math.max(vw - 2, opts.minWidth || 600), gapOf);
      S.P = lay.P; S.W = lay.W; S.Hh = lay.H; S.rows = []; S.lines = null;
      lBand.replaceChildren(); lGrp.replaceChildren(); lLink.replaceChildren(); lNode.replaceChildren(); S.nodeEl.clear(); S.linkEl = [];
      for (const b of lay.BD) lBand.append(SV('g', { class: 'tp-band tp-rband', 'data-band': b.g.id }, SV('rect', { x: b.x, y: b.y, width: b.w, height: b.h, rx: 8, class: 'tp-bandr' }), b.head));
      const BDm = new Map(lay.BD.map(b => [b.g.id, b])), inc = new Map(), PV = [...S.P.values()], LAB = [];
      for (const l of L) { const a = S.P.get(l.a), b = S.P.get(l.b); if (!a || !b || a.band === b.band) continue; const k = a.y < b.y ? l.b : l.a; (inc.get(k) || inc.set(k, []).get(k)).push([l, a.y < b.y ? a : b]); }
      for (const A of inc.values()) A.sort((p, q) => (p[1].x + p[1].w / 2) - (q[1].x + q[1].w / 2));
      for (const l of L) {
        const a = S.P.get(l.a), b = S.P.get(l.b); if (!a || !b) continue;
        let d, lab = null, end = null; const hv = l.hover ? ' tp-hv' : '';
        if (a.band === b.band && Math.abs(a.x - b.x) > 4) {
          const lr = a.x < b.x, x1 = lr ? a.x + a.w : a.x, x2 = lr ? b.x : b.x + b.w, ac = a.y + a.h / 2, bc = b.y + b.h / 2;
          const ya = a.span && !b.span ? clamp(bc, a.y + 14, a.y + a.h - 14) : ac, yb = b.span && !a.span ? clamp(ac, b.y + 14, b.y + b.h - 14) : bc;
          const off = (l.off || 0) * (l.gapy || 9), y1 = ya + off, y2 = yb + off, dx = Math.max(24, Math.abs(x2 - x1) * .45) * (lr ? 1 : -1);
          d = `M${x1} ${y1}C${x1 + dx} ${y1} ${x2 - dx} ${y2} ${x2} ${y2}`; end = [x2, y2];
          if (l.label) { const u = l.lp ?? .5, v = 1 - u, mx = v * v * v * x1 + 3 * v * v * u * (x1 + dx) + 3 * v * u * u * (x2 - dx) + u * u * u * x2, my = v * v * v * y1 + 3 * v * v * u * y1 + 3 * v * u * u * y2 + u * u * u * y2, t = String(tr(l.label)), w = tw(t, RF.x, 600) + 12;
            lab = SV('g', { class: `tp-ll tp-st-${l.st || 'n'}${hv}` }, SV('rect', { x: mx - w / 2, y: my - 11, width: w, height: 22, rx: 4 }), SV('text', { x: mx, y: my + 5, 'text-anchor': 'middle' }, t)); }
        } else if (a.band === b.band) {
          const x = Math.max(a.x + a.w, b.x + b.w), ya = a.y + a.h / 2, yb = b.y + b.h / 2; d = `M${a.x + a.w} ${ya}C${x + 46} ${ya} ${x + 46} ${yb} ${b.x + b.w} ${yb}`; end = [b.x + b.w, yb];
        } else {
          const up = a.y < b.y, U = up ? a : b, D = up ? b : a, ub = BDm.get(U.band), db = BDm.get(D.band), list = inc.get(up ? l.b : l.a) || [], i = list.findIndex(z => z[0] === l), m = list.length;
          const ux = U.x + U.w / 2, ch1 = ub.y + ub.h + 7, top = !PV.some(q => q !== D && q.band === D.band && (D.col != null ? q.col === D.col : true) && q.y + q.h < D.y && q.x < D.x + D.w && q.x + q.w > D.x);
          let pts;
          // 흘림 띠로 들어가는 선은 띠 머리 글자를 지나지 않게 첫 줄 바로 위 통로로 간다
          const c1 = D.col == null ? Math.min(...PV.filter(q => q.band === D.band).map(q => q.y)) - 9 : ch1;
          if (top) { const ex = D.x + D.w * (m > 1 ? .35 + .3 * i / (m - 1) : .5); pts = [[ux, U.y + U.h], [ux, c1], [ex, c1], [ex, D.y]]; end = [ex, D.y]; }
          else { const gx = D.col != null ? D.x - 8 : db.x + 6, ey = D.col != null ? D.y + Math.min(D.h / 2, 22) : D.y - 9; pts = D.col != null ? [[ux, U.y + U.h], [ux, c1], [gx, c1], [gx, ey], [D.x, ey]] : [[ux, U.y + U.h], [ux, c1], [gx, c1], [gx, ey], [D.x + D.w / 2, ey], [D.x + D.w / 2, D.y]]; end = pts[pts.length - 1]; }
          pts = pts.filter((p, j) => !j || Math.abs(p[0] - pts[j - 1][0]) + Math.abs(p[1] - pts[j - 1][1]) > .5);
          d = rounded(pts);
        }
        const e = SV('path', { d, class: `tp-ln tp-ls-${l.style || 'solid'} tp-st-${l.st || 'n'}${l.faint ? ' tp-faint' : ''}${hv}${l.kind ? ' tp-lk-' + l.kind : ''}`, 'data-a': l.a, 'data-b': l.b });
        if (l.w) e.style.strokeWidth = l.w + 'px'; if (l.color) e.style.stroke = l.color;
        e._x = []; lLink.append(e);
        if (end) { const dot = SV('circle', { cx: end[0], cy: end[1], r: 2.8, class: `tp-ld tp-st-${l.st || 'n'}${hv}` }); if (l.color) dot.style.fill = l.color; lLink.append(dot); e._x.push(dot); }
        if (lab) { LAB.push(lab); e._x.push(lab); }
        S.linkEl.push([l, e]);
      }
      lLink.append(...LAB);   // 이름표는 모든 선 위에
      for (const n of N) { const b = lay.EL.get(n.id); if (!b || !S.P.has(n.id)) continue; lNode.append(b.el); S.nodeEl.set(n.id, b.el); }
      svg.setAttribute('width', S.W); svg.setAttribute('height', S.Hh);
      legend(); pageH(); apply(); paintSel();
    }
    function pageH() { if (opts.fit === 'page' && !S.max) vp.style.height = Math.ceil(S.Hh * (S.kFit || 1) + 4) + 'px'; }
    function draw() {
      if (S.dead) return; S.ver = (S.ver || 0) + 1;
      if (opts.layout === 'bands') return drawBands();
      const vw = vp.clientWidth || 1000;
      const { N, L, G } = prep(S.model, S.collapsed); S.N = N; S.L = L; S.G = G; S.byId = new Map(N.map(n => [n.id, n]));
      const fn = LAYOUT[opts.layout] || layoutLayers, vh = vp.clientHeight || 500, base = Math.max(vw - 40, 640);
      // 계층 배치는 폭을 몇 가지로 바꿔 보고 화면 비율에 가장 잘 맞는(맞춤 배율이 가장 큰) 것을 고른다: 줄이 지나치게 접혀 세로로 길어지는 것을 막는다
      let lay = fn(N, L, G, opts.readK && fn === layoutLayers && !opts.width ? Math.max((vw - 24) / opts.readK, 640) : base);
      if (fn === layoutLayers && !opts.width && !opts.readK) for (const f of [1.35, 1.8, 2.4]) { const z = fn(N, L, G, base * f), sc = q => Math.min(vw / q.W, vh / q.H, 1.25); if (sc(z) > sc(lay) * 1.04) lay = z; } S.P = lay.P; S.W = lay.W; S.Hh = lay.H; S.rows = lay.rows; S.lines = lay.lines || null;
      lBand.replaceChildren(); lGrp.replaceChildren(); lLink.replaceChildren(); lNode.replaceChildren(); lTop.replaceChildren(); S.nodeEl.clear(); S.linkEl = [];
      // 층(밴드): 계층 배치의 줄 범위를 덮는 띠. 위 띠가 아래 띠 위에 살짝 겹쳐 놓인 판처럼 보이게(그림자 · 윗면 밝은 선)
      for (const b of S.model.bands || []) {
        const R = S.rows.filter(r => r.layer >= b.from && r.layer <= b.to); if (!R.length) continue;
        const y0 = Math.min(...R.map(r => r.y0)) - 10, y1 = Math.max(...R.map(r => r.y1)) + 10;
        lBand.append(SV('g', { class: 'tp-band', 'data-band': b.id }, SV('rect', { x: 4, y: y0, width: S.W - 8, height: y1 - y0, rx: 10, class: 'tp-bandr' }), SV('path', { d: `M14 ${y0 + .5}H${S.W - 14}`, class: 'tp-bandh' })));
        lTop.append(SV('g', { class: 'tp-bandtg', 'data-band': b.id }, SV('text', { x: 16, y: y0 + 17, class: 'tp-bandt' }, tr(b.label)), b.sub ? SV('text', { x: 16 + tw(String(tr(b.label)).toUpperCase(), 11, 700) + String(tr(b.label)).length * .88 + 12, y: y0 + 17, class: 'tp-bands-s' }, tr(b.sub)) : null));
      }
      // 묶음 상자(구성원은 한 번 훑어 Map 으로 — 묶음 × 노드 반복을 하지 않는다)
      const GM = new Map(); for (const n of N) if (n.group && S.P.has(n.id)) (GM.get(n.group) || GM.set(n.group, []).get(n.group)).push(n);
      for (const [gid, g] of G) {
        const mem = GM.get(gid); if (!mem) continue;      // 접힌 묶음은 문제 개체를 남겼을 때만 구성원이 있다(상자를 그린다)
        let x0 = Infinity, y0 = Infinity, x1 = -Infinity, y1 = -Infinity; for (const n of mem) { const q = S.P.get(n.id); if (q.x < x0) x0 = q.x; if (q.y < y0) y0 = q.y; if (q.x > x1) x1 = q.x; if (q.y > y1) y1 = q.y; }
        x0 -= GP; y0 -= GH; x1 += NW + GP; y1 += NH + GP;
        const st = g.st || worst(mem.map(n => n.st || 'ok'));
        const ge = SV('g', { class: 'tp-grp tp-st-' + st, 'data-g': gid }, SV('rect', { x: x0, y: y0, width: x1 - x0, height: y1 - y0, rx: 8, class: 'tp-grpr' }),
          icon(g.icon || 'cluster', x0 + 8, y0 + 3),
          S.collapsed.has(gid) ? null : SV('g', { class: 'tp-grpc', role: 'button', tabindex: '-1', 'aria-label': tr('Collapse') + ' ' + g.label, transform: `translate(${x1 - 24},${y0 + 5})` }, SV('rect', { width: 16, height: 16, rx: 3 }), SV('path', { d: 'M4 8h8' })));
        const gt = SV('g', { class: 'tp-grptg tp-st-' + st, 'data-g': gid }, SV('text', { x: x0 + 34, y: y0 + 17, class: 'tp-grpt' }, fitText(g.label, 12, 600, x1 - x0 - 70)));
        if (g.sub) gt.append(SV('text', { x: x0 + 40 + tw(fitText(g.label, 12, 600, x1 - x0 - 70), 12, 600), y: y0 + 17, class: 'tp-grps' }, fitText(tr(g.sub), 11, 400, Math.max(0, x1 - x0 - 110 - tw(g.label, 12, 600)))));
        lTop.append(gt);
        const sg = st !== 'ok' && stGlyph(st, x1 - 44, y0 + 6); if (sg) ge.append(sg);
        lGrp.append(ge);
      }
      // 링크
      for (const l of L) {
        const a = S.P.get(l.a), b = S.P.get(l.b); if (!a || !b) continue;
        let d;
        if (Math.abs(a.y - b.y) < 4) { const x1 = a.x + NW / 2, x2 = b.x + NW / 2, yy = a.y; d = `M${x1} ${yy}C${x1} ${yy - 40} ${x2} ${yy - 40} ${x2} ${yy}`; }
        else if (!(S.lines && L.length <= ROUTE_MAX && (d = route(a, b, S.lines)))) { const up = a.y < b.y, ax = a.x + NW / 2, bx = b.x + NW / 2, ay = up ? a.y + NH : a.y, by_ = up ? b.y : b.y + NH, m = (ay + by_) / 2; d = `M${ax} ${ay}C${ax} ${m} ${bx} ${m} ${bx} ${by_}`; }
        const e = SV('path', { d, class: `tp-ln tp-ls-${l.style || 'solid'} tp-st-${l.st || 'n'}${l.faint ? ' tp-faint' : ''}${l.kind ? ' tp-lk-' + l.kind : ''}`, 'data-a': l.a, 'data-b': l.b });
        if (l.label) e.append(SV('title', {}, tr(l.label)));
        lLink.append(e); S.linkEl.push([l, e]);
      }
      // 노드
      for (const n of N) {
        const p = S.P.get(n.id); if (!p) continue;
        const st = objSt(n), g = SV('g', { class: `tp-n tp-st-${st}${n.isGroup ? ' tp-ng' : ''}${n.go ? ' tp-go' : ''}${n.more ? ' tp-more' : ''}${n.cls ? ' ' + n.cls : ''}`, transform: `translate(${p.x},${p.y})`, 'data-id': n.id, role: 'button', tabindex: '-1', 'aria-label': `${n.label}${n.sub ? ', ' + n.sub : ''}, ${tr(STN[st] || st)}` });
        g._n = n;      // STATE-N4
        g.append(SV('rect', { class: 'tp-nr', width: NW, height: NH, rx: 6 }), SV('rect', { class: 'tp-ns', x: 0, y: 0, width: 4, height: NH, rx: 2 }), icon(n.icon || 'vm', 10, 9));
        const sg = stGlyph(st, NW - 21, 7); if (sg) g.append(sg);
        const lab = String(n.label ?? ''), sub = String(n.sub ?? '');
        g.append(SV('text', { x: 40, y: 21, class: 'tp-nl' }, fitText(lab, 12.5, 600, NW - 40 - 26)));
        // 둘째 줄: 부제 + 오른쪽 배지
        let bx = NW - 8; const bs = [];
        for (const bd of (n.badges || []).slice(0, 3).reverse()) { const t = String(bd.t), w = tw(t, 10, 600) + 10; bx -= w; if (bx < 70) break; bs.push(SV('g', { class: 'tp-bd tp-st-' + (bd.st || 'idle') }, SV('rect', { x: bx, y: 28, width: w, height: 15, rx: 7.5 }), SV('text', { x: bx + w / 2, y: 39, 'text-anchor': 'middle' }, t), bd.tip ? SV('title', {}, tr(bd.tip)) : null)); bx -= 4; }
        if (sub) g.append(SV('text', { x: 40, y: 39, class: 'tp-nsub' }, fitText(sub, 11, 400, bx - 40 - 2)));
        g.append(...bs);
        if (n.bar && n.bar.max) { const f = clamp((n.bar.v || 0) / n.bar.max, 0, 1); g.append(SV('rect', { class: 'tp-bar0', x: 40, y: NH - 7, width: NW - 52, height: 3, rx: 1.5 }), SV('rect', { class: 'tp-bar tp-st-' + (n.bar.st || 'ok'), x: 40, y: NH - 7, width: Math.max(2, (NW - 52) * f), height: 3, rx: 1.5 })); }
        lNode.append(g); S.nodeEl.set(n.id, g);
      }
      svg.setAttribute('width', S.W); svg.setAttribute('height', S.Hh);
      legend(); apply(); paintSel();
    }
    function legend() {
      const L = S.model.legend; leg.replaceChildren(); if (!L || !L.length) { leg.hidden = true; return; } leg.hidden = false;
      for (const z of L) {
        const s = SV('svg', { width: z.style ? 26 : 16, height: 16, viewBox: z.style ? '0 0 26 16' : '0 0 16 16', 'aria-hidden': 'true' });
        if (z.st) { const gg = stGlyph(z.st, 1, 1); if (gg) s.append(gg); } else if (z.icon) s.append(SV('g', { transform: 'scale(.72)' }, icon(z.icon, 0, 0))); else if (z.style) s.append(SV('path', { d: 'M1 8H25', class: `tp-ln tp-ls-${z.style} tp-st-${z.lst || 'n'}` }));
        leg.append(H('span', { class: 'tp-li' }, s, H('span', {}, tr(z.label))));
      }
    }
    /* ----- 확대 · 이동 ----- */
    function apply() { world.setAttribute('transform', `translate(${S.x},${S.y}) scale(${S.k})`); root.classList.toggle('tp-far', S.k < .55); paintMM(); hideProxy(); }
    // whole = 전체 맞춤(단추 · 0 키 · 두 번 누르기). 자동 맞춤(처음 · 크기 바뀜 · 최대화)은 opts.readK(읽을 수 있는 최소 배율)보다 작게 줄이지 않고 위에서부터 보인다
    function fit(whole) {
      const vw = vp.clientWidth || 1000, vh = vp.clientHeight || 500; if (!S.W) return;
      if (opts.readK && whole !== true && opts.fit !== 'page') { const k0 = Math.min(vw / S.W, vh / S.Hh, 1.25); if (k0 < opts.readK) { S.k = opts.readK; S.x = Math.max(0, (vw - S.W * S.k) / 2); S.y = 0; S.fitted = true; apply(); return; } }
      // 'page' 맞춤: 글자 크기 그대로(1배) 폭에 맞추고 칸 높이를 그림 높이로 — 페이지처럼 위아래로 스크롤한다(최대화하면 화면에 맞춤)
      if (opts.fit === 'page' && !S.max) { S.k = clamp(Math.min(1, vw / S.W), opts.minK || .6, 1); S.kFit = S.k; S.x = Math.max(0, (vw - S.W * S.k) / 2); S.y = 0; S.fitted = true; pageH(); apply(); return; }
      S.k = clamp(Math.min(vw / S.W, vh / S.Hh, 1.25), .08, 4); S.x = (vw - S.W * S.k) / 2; S.y = Math.max(0, (vh - S.Hh * S.k) / 2); S.fitted = true; apply();
    }
    function zoomAt(f, cx, cy) { const vw = vp.clientWidth, vh = vp.clientHeight; cx = cx ?? vw / 2; cy = cy ?? vh / 2; const k = clamp(S.k * f, .08, 4); S.x = cx - (cx - S.x) * (k / S.k); S.y = cy - (cy - S.y) * (k / S.k); S.k = k; apply(); }
    function center(id) { const p = S.P.get(id); if (!p) return; const vw = vp.clientWidth, vh = vp.clientHeight; const pw = p.w || NW, ph = p.h || NH, sx = p.x * S.k + S.x, sy = p.y * S.k + S.y; if (sx < 20 || sy < 20 || sx + pw * S.k > vw - 20 || sy + ph * S.k > vh - 20) { S.x = vw / 2 - (p.x + pw / 2) * S.k; S.y = vh / 2 - (p.y + ph / 2) * S.k; apply(); } }
    vp.addEventListener('wheel', e => {
      const mod = e.ctrlKey || e.metaKey; if (!mod && !onInk(e, vp, svg)) return;      // 그림이 없는 빈 여백: 확대하지 않고 페이지를 스크롤한다(Ctrl · ⌘ + 휠은 어디서나 확대)
      if (!mod && !S.arm) { if (Date.now() - (S.hintT || 0) > 20000) { S.hintT = Date.now(); showHint(tr('Rest the pointer on the diagram, or hold Ctrl, to zoom with the wheel')); } return; }
      e.preventDefault(); const r = vp.getBoundingClientRect(), u = e.deltaMode === 1 ? 16 : e.deltaMode === 2 ? 400 : 1; zoomAt(Math.exp(-e.deltaY * u * .0022), e.clientX - r.left, e.clientY - r.top);
    }, { passive: false });
    vp.addEventListener('pointermove', e => { if (e.buttons) return; if (Math.abs(e.clientX - (S.px || 0)) + Math.abs(e.clientY - (S.py || 0)) < 2) return; S.px = e.clientX; S.py = e.clientY; clearTimeout(S.armT); S.arm = false; S.armT = setTimeout(() => { S.arm = true; }, RU.step.wheelArmMs || 350); });
    vp.addEventListener('pointerleave', () => { clearTimeout(S.armT); S.arm = false; setHover(null); });
    let pan = null;
    vp.addEventListener('pointerdown', e => {
      if (e.button !== 0 || e.target.closest('.tp-n,.tp-grpc,.tp-proxy,.tp-mm')) return;
      pan = { x: e.clientX, y: e.clientY, ox: S.x, oy: S.y, moved: false }; vp.setPointerCapture(e.pointerId);
    });
    vp.addEventListener('pointermove', e => { if (!pan) return; const dx = e.clientX - pan.x, dy = e.clientY - pan.y; if (Math.abs(dx) + Math.abs(dy) > 3) { pan.moved = true; vp.classList.add('tp-panning'); } S.x = pan.ox + dx; S.y = pan.oy + dy; apply(); });
    const endPan = () => { if (pan && !pan.moved) { select(null); if (opts.onBlank) try { opts.onBlank(); } catch (e) { } } pan = null; vp.classList.remove('tp-panning'); };
    vp.addEventListener('pointerup', endPan); vp.addEventListener('pointercancel', () => { pan = null; vp.classList.remove('tp-panning'); });
    vp.addEventListener('dblclick', e => { if (!e.target.closest('.tp-n,.tp-proxy')) fit(true); });
    /* ----- 미니맵: 노드 상태 색 칸 + 지금 보이는 범위. 누르거나 끌면 그곳으로 ----- */
    function paintMM() {
      mm.hidden = !S.mmOn || !S.W || (S.W * S.k <= vp.clientWidth + 2 && S.Hh * S.k <= vp.clientHeight + 2); if (mm.hidden) return;
      const W = 180, Hm = Math.max(60, Math.min(140, W * S.Hh / S.W)), dpr = window.devicePixelRatio || 1, sc = Math.min(W / S.W, Hm / S.Hh);
      mm.width = W * dpr; mm.height = Hm * dpr; mm.style.width = W + 'px'; mm.style.height = Hm + 'px';
      const c = mm.getContext('2d'), cs = getComputedStyle(root), col = s => cs.getPropertyValue('--tp-' + s).trim() || '#888', th = document.documentElement.getAttribute('data-theme') || '';
      if (!S.mmc || S.mmc.ver !== S.ver || S.mmc.w !== mm.width || S.mmc.h !== mm.height || S.mmc.th !== th) {
        const b = document.createElement('canvas'); b.width = mm.width; b.height = mm.height; const x = b.getContext('2d'); x.setTransform(dpr, 0, 0, dpr, 0, 0); x.fillStyle = col('mmbg'); x.fillRect(0, 0, W, Hm);
        const cb = { bad: col('bad'), warn: col('warn'), mmn: col('mmn') };
        for (const n of S.N) { const p = S.P.get(n.id); if (!p) continue; x.fillStyle = cb[n.st === 'bad' ? 'bad' : n.st === 'warn' ? 'warn' : 'mmn']; x.fillRect(p.x * sc, p.y * sc, Math.max(2, (p.w || NW) * sc), Math.max(2, (p.h || NH) * sc)); }
        S.mmc = { b, ver: S.ver, w: mm.width, h: mm.height, th };
      }
      c.setTransform(1, 0, 0, 1, 0, 0); c.clearRect(0, 0, mm.width, mm.height); c.drawImage(S.mmc.b, 0, 0); c.setTransform(dpr, 0, 0, dpr, 0, 0);
      c.strokeStyle = col('ac'); c.lineWidth = 1.5; c.strokeRect(-S.x / S.k * sc, -S.y / S.k * sc, vp.clientWidth / S.k * sc, vp.clientHeight / S.k * sc); S.mmSc = sc;
    }
    const mmGo = e => { const r = mm.getBoundingClientRect(), sc = S.mmSc || 1, wx = (e.clientX - r.left) / sc, wy = (e.clientY - r.top) / sc; S.x = vp.clientWidth / 2 - wx * S.k; S.y = vp.clientHeight / 2 - wy * S.k; apply(); };
    mm.addEventListener('pointerdown', e => { e.stopPropagation(); mm.setPointerCapture(e.pointerId); mmGo(e); const mv = ev => mmGo(ev), up = () => { mm.removeEventListener('pointermove', mv); mm.removeEventListener('pointerup', up); }; mm.addEventListener('pointermove', mv); mm.addEventListener('pointerup', up); });

    /* ----- 마우스 올림 · 계보 강조 ----- */
    function lineage(id) {
      const lay = new Map(S.N.map(n => [n.id, n.layer || 0])), on = new Set([id]), lk = new Set();
      if (S.adjV !== S.ver) { S.adj = new Map(); for (const [l] of S.linkEl) for (const k of [l.a, l.b]) (S.adj.get(k) || S.adj.set(k, []).get(k)).push(l); S.adjV = S.ver; }      // 선 전체를 노드마다 훑지 않는다
      for (const l of S.adj.get(id) || []) { on.add(l.a); on.add(l.b); lk.add(l); }
      // 같은 짝(peer: 같은 게이트웨이의 SR 들)은 함께 밝히고 그 사이 선도 보인다
      const n0 = S.byId.get(id); if (n0 && n0.peer != null) { for (const n of S.N) if (n.peer === n0.peer) on.add(n.id); for (const [l] of S.linkEl) if (l.peer === n0.peer) { lk.add(l); on.add(l.a); on.add(l.b); } }
      if (n0 && opts.layout === 'bands' && n0.row === 0) for (const n of S.N) if (n.group === n0.group && n.col === n0.col) on.add(n.id);      // 띠 배치: 위칸(Edge)을 고르면 같은 띠 · 같은 칸의 아래 노드(그 Edge 의 SR)도 밝힌다(QA TP10-V1)
      if (opts.lineage === 'direct') return { on, lk };
      const walk = dir => { let fr = [id]; const vis = new Set([id]); while (fr.length) { const nx = []; for (const x of fr) for (const l of S.adj.get(x) || []) { if (l.chain === false) continue; const o = l.a === x ? l.b : l.b === x ? l.a : null; if (o == null || vis.has(o)) continue; if (dir * (lay.get(o) - lay.get(x)) > 0) { vis.add(o); on.add(o); lk.add(l); nx.push(o); } } fr = nx; } };
      walk(-1); walk(1); return { on, lk };
    }
    function setHover(id) {
      if (S.hov === id) return; S.hov = id; const f = id || S.sel;
      if (!f || !S.byId.has(f)) { root.classList.remove('tp-hl'); for (const e of S.nodeEl.values()) e.classList.remove('tp-on'); for (const [, e] of S.linkEl) { e.classList.remove('tp-on'); for (const x of e._x || []) x.classList.remove('tp-on'); } }
      else { const { on, lk } = lineage(f); root.classList.add('tp-hl'); for (const [k, e] of S.nodeEl) e.classList.toggle('tp-on', on.has(k)); for (const [l, e] of S.linkEl) { const o = lk.has(l); e.classList.toggle('tp-on', o); for (const x of e._x || []) x.classList.toggle('tp-on', o); } }
      if (opts.onHover) try { opts.onHover(id ? S.byId.get(id) : null); } catch (e) { }
    }
    function showTip(n, ev) {
      if (!n) { tip.hidden = true; return; }
      tip.replaceChildren(H('b', {}, String(n.label ?? '')), n.sub ? H('div', { class: 'tp-tips' }, String(n.sub)) : null, H('div', { class: 'tp-tipst tp-st-' + (n.st || 'ok') }, tr(STN[n.st || 'ok'] || n.st)),
        ...(n.tip || []).map(([k, v]) => H('div', { class: 'tp-tipr' }, H('span', {}, tr(k)), H('span', {}, String(v ?? '')))),
        ...(n._chg || []).map(t => H('div', { class: 'tp-tipc' }, t)),
        (() => { const t = opts.hint ? opts.hint(n) : n.more ? 'Select to show or hide' : opts.clickOpen ? (n.go ? 'Select to open · drag to a board or check' : n.open ? 'Select to open' : null) : n.go || n.isGroup || opts.onOpen ? (n.isGroup ? 'Select to expand' : n.go ? 'Double-click to open · drag to a board or check' : 'Double-click to open') : null; return t ? H('div', { class: 'tp-tiph' }, tr(t)) : null; })());
      tip.hidden = false; const r = root.getBoundingClientRect(), x = ev.clientX - r.left + 14, y = ev.clientY - r.top + 16;
      tip.style.left = Math.min(x, r.width - tip.offsetWidth - 8) + 'px'; tip.style.top = (y + tip.offsetHeight > r.height ? ev.clientY - r.top - tip.offsetHeight - 10 : y) + 'px';
    }
    // 끌어 내기: SVG 요소는 HTML 끌어 놓기를 못 하므로, 마우스가 올라간 노드 위에 투명 HTML 대리 요소(draggable)를 겹친다.
    // 누르기 · 두 번 누르기 · 마우스 올림은 대리 요소가 받아 노드로 넘긴다
    function placeProxy(id) {
      const n = S.byId.get(id), el = S.nodeEl.get(id); if (!n || !el) return hideProxy();
      const p = S.P.get(id); proxy.style.left = (p.x * S.k + S.x) + 'px'; proxy.style.top = (p.y * S.k + S.y) + 'px'; proxy.style.width = (p.w || NW) * S.k + 'px'; proxy.style.height = (p.h || NH) * S.k + 'px';
      proxy.dataset.id = id; proxy.hidden = false; proxy.setAttribute('draggable', dragItems(n) ? 'true' : 'false');
    }
    function hideProxy() { proxy.hidden = true; delete proxy.dataset.id; }
    function dragItems(n) {
      if (opts.drag) return opts.drag(n);
      try { if (n.go && typeof idx !== 'undefined' && idx[n.go]) return [idx[n.go]]; } catch (e) { }
      return null;
    }
    lNode.addEventListener('pointerover', e => { if (e.buttons) return; const g = e.target.closest('.tp-n'); if (!g) return;      // 끄는 중에는 강조 · 풍선을 바꾸지 않는다(큰 그림에서 끌기가 느려진다)
      placeProxy(g.dataset.id); setHover(g.dataset.id); showTip(S.byId.get(g.dataset.id), e); });
    lGrp.addEventListener('click', e => { const c = e.target.closest('.tp-grpc'); if (c) toggle(c.closest('.tp-grp').dataset.g, true); });
    proxy.addEventListener('pointermove', e => { const id = proxy.dataset.id; if (!id || e.buttons) return; setHover(id); showTip(S.byId.get(id), e); });
    proxy.addEventListener('pointerleave', e => { if (e.relatedTarget && e.relatedTarget.closest && e.relatedTarget.closest('.tp-n') ) return; setHover(null); showTip(null); hideProxy(); });
    proxy.addEventListener('click', e => { const n = S.byId.get(proxy.dataset.id); if (!n) return; if (n.more) { if (opts.onMore) try { opts.onMore(n); } catch (x) { } return; } if (n.isGroup) return toggle(n.isGroup, false); select(n.id, e); if (opts.clickOpen) { showTip(null); open(n); } });
    proxy.addEventListener('dblclick', e => { const n = S.byId.get(proxy.dataset.id); if (n && !n.isGroup && !n.more && !opts.clickOpen) open(n); });
    proxy.addEventListener('wheel', e => vp.dispatchEvent(new WheelEvent('wheel', e)), { passive: true });
    proxy.addEventListener('dragstart', e => {
      const n = S.byId.get(proxy.dataset.id), L = n && dragItems(n); if (!L) { e.preventDefault(); return; }
      try { dragO = L; } catch (x) { window.dragO = L; }
      e.dataTransfer.effectAllowed = 'copy'; e.dataTransfer.setData('text/plain', L.map(z => z.name).join(', '));
      const b = H('div', { class: 'dgi tp-dgi' }, L.length > 1 ? `${L.length} objects` : String(n.label)); document.body.append(b); e.dataTransfer.setDragImage(b, -8, -8); setTimeout(() => b.remove(), 0); showTip(null);
    });
    /* ----- 선택 · 열기 · 키보드 ----- */
    function select(id, ev) { S.sel = id; paintSel(); setHover(null); setHover(S.hov); if (id && opts.onSelect) try { opts.onSelect(S.byId.get(id), ev); } catch (e) { } }
    function paintSel() { for (const [k, e] of S.nodeEl) { e.classList.toggle('tp-sel', k === S.sel); e.setAttribute('aria-pressed', k === S.sel ? 'true' : 'false'); } }
    function open(n) { if (opts.onOpen) try { opts.onOpen(n); } catch (e) { } }
    function focusNode(id) { const e = S.nodeEl.get(id); if (!e) return; for (const x of S.nodeEl.values()) x.setAttribute('tabindex', '-1'); e.setAttribute('tabindex', '0'); S.focus = id; center(id); e.focus({ preventScroll: true }); setHover(id); }
    root.addEventListener('keydown', e => {
      if (e.target.closest('input,textarea,select,.tp-tb')) return;
      if (isKey(e, 'zoomIn')) { e.preventDefault(); zoomAt(RU.step.zoom); }
      else if (isKey(e, 'zoomOut')) { e.preventDefault(); zoomAt(1 / RU.step.zoom); }
      else if (isKey(e, 'reset')) { e.preventDefault(); fit(true); }
      else if (isKey(e, 'maximize') && !e.ctrlKey && !e.metaKey) { e.preventDefault(); maximize(!S.max); }
      else if (e.key === 'Escape') { if (S.max) { e.preventDefault(); maximize(false); } else if (S.sel) { e.preventDefault(); select(null); } }
      else if (e.key.startsWith('Arrow')) {
        e.preventDefault(); const cur = S.focus && S.P.get(S.focus); if (!cur) { const f = S.N.find(n => n.st === 'bad') || S.N[0]; if (f) focusNode(f.id); return; }
        const dx = e.key === 'ArrowRight' ? 1 : e.key === 'ArrowLeft' ? -1 : 0, dy = e.key === 'ArrowDown' ? 1 : e.key === 'ArrowUp' ? -1 : 0; let best = null, bd = 1e12;
        for (const n of S.N) { const p = S.P.get(n.id); if (!p || n.id === S.focus) continue; const vx = p.x - cur.x, vy = p.y - cur.y, along = vx * dx + vy * dy; if (along <= 4) continue; const side = Math.abs(vx * dy) + Math.abs(vy * dx), d = along + side * 2.2; if (d < bd) { bd = d; best = n.id; } }
        if (best) focusNode(best);
      }
      else if (e.key === 'Enter' && S.focus) { e.preventDefault(); const n = S.byId.get(S.focus); if (n && n.more) { if (opts.onMore) opts.onMore(n); } else if (n && n.isGroup) toggle(n.isGroup, false); else if (n) open(n); }
      else if (e.key === ' ' && S.focus) { e.preventDefault(); select(S.focus === S.sel ? null : S.focus); }
    });
    // 키보드로 들어오면(Tab) 마지막 초점 노드로, 처음이면 문제 노드(심각 → 경고 → 첫 노드)로. 마우스로 누른 경우에는 옮기지 않는다(이동 중 화면이 튀지 않게)
    vp.addEventListener('focus', () => { if (!S.N.length || !vp.matches(':focus-visible')) return; const f = S.focus && S.byId.has(S.focus) ? S.focus : (S.N.find(n => n.st === 'bad') || S.N.find(n => n.st === 'warn') || S.N[0]).id; setTimeout(() => focusNode(f)); });
    function showHint(t) { hint.textContent = t; hint.hidden = false; clearTimeout(S.hintTo); S.hintTo = setTimeout(() => { hint.hidden = true; }, 2600); }
    function maximize(on) { S.max = !!on; root.classList.toggle('tp-max', S.max); bMax.setAttribute('aria-pressed', S.max); bMax.setAttribute('aria-label', tr(S.max ? 'Restore size' : 'Maximize')); bMax.dataset.tip = tr(S.max ? 'Restore size (Esc)' : 'Maximize (V)'); vp.style.height = S.max ? '' : (opts.height || 520) + 'px';
      // 폭이 바뀌므로 다시 배치한 뒤 맞춘다(QA VIS-06: 최대화해도 배율이 그대로였다). 크기가 자리 잡도록 두 프레임 뒤에
      requestAnimationFrame(() => requestAnimationFrame(() => { if (S.dead || !S.model) return;
        const had = root.contains(document.activeElement); S.lastW = vp.clientWidth; if (opts.layout !== 'bands' || S.max) draw(); fit();
        if (had && !root.contains(document.activeElement)) { const e = S.focus && S.nodeEl.get(S.focus); if (e) e.setAttribute("tabindex", "0"); (e || vp).focus({ preventScroll: true }); }      // 다시 그려도 키보드(Esc 등)가 그림에 남게
      })); }
    function toggle(gid, on) {
      if (on == null) on = !S.collapsed.has(gid);
      if (!on && S.model) {      // 펼치기: 그려질 노드가 maxNodes 를 넘으면 펼치지 않고 이유를 보인다(QA PERF-01 — 큰 묶음 하나로 브라우저가 멈추지 않게)
        // 한도는 그림 전체 합계(maxNodes)다(QA TP-4): 지금 몇 개가 그려져 있고, 이 묶음을 펼치면 몇 개가 더해져 넘는지를 말한다. 이미 그려진 문제 개체(n.pin)는 세지 않는다
        const n = (S.model.nodes || []).reduce((a, x) => a + (x.group === gid && !x.pin ? 1 : 0), 0), mx = opts.maxNodes || 2000;
        if (S.N.length - 1 + n > mx) { showHint(tr(`The map shows ${S.N.length.toLocaleString()} objects now. Expanding this group (${n.toLocaleString()}) would exceed the limit of ${mx.toLocaleString()}. Collapse another group first, or open these objects in Object Browser or Inventory.`)); return false; }
      }
      on ? S.collapsed.add(gid) : S.collapsed.delete(gid); draw(); return true;
    }
    // 개체 하나를 보이게: 접힌 묶음 안에 있으면 그 묶음을 펼치고(한도 안에서), 선택 · 가운데로 옮김 · 상세(onSelect). 그리지 못하면 false
    function reveal(id) {
      if (!S.model) return false;
      if (!S.byId.has(id)) {
        const n = (S.model.nodes || []).find(x => x.id === id); if (!n || !n.group || !S.collapsed.has(n.group)) return false;
        // 묶음을 펼칠 수 있으면 펼치고, 한도를 넘으면 묶음은 접은 채 이 개체만 따로 그린다(QA TP9-N1 — 묶음을 거쳐 찾아간다)
        const mx = opts.maxNodes || 2000, k = (S.model.nodes || []).reduce((a, x) => a + (x.group === n.group && !x.pin ? 1 : 0), 0);
        if (S.N.length - 1 + k <= mx) toggle(n.group, false);
        else if (S.N.length + 1 <= mx) { n.pin = true; draw(); }
        if (!S.byId.has(id)) { if (S.byId.has('g:' + n.group)) focusNode('g:' + n.group); return false; }
      }
      focusNode(id); select(id); return true;
    }
    /* ----- 갱신: 바뀐 노드 고리 강조 ----- */
    const sig = n => [n.st, n.label, n.sub, (n.badges || []).map(b => b.t + b.st).join(','), n.bar ? n.bar.v : '', n.rows || n.pills || n.vals || n.bars ? JSON.stringify([n.rows, n.pills, n.vals, n.bars]) : ''].join('|');
    function update(m) {
      const old = new Map((S.model ? S.model.nodes : []).map(n => [n.id, sig(n)])), oldR = new Map((S.model ? S.model.nodes : []).filter(n => n.rows).map(n => [n.id, new Map(n.rows.map(r => [r.id || r.k, String(r.v ?? '')]))]));
      // 값 줄이 바뀐 노드: 줄에 표시(다음 갱신까지)하고 말풍선에 '바뀜: 이전 → 지금'
      for (const n of m.nodes || []) { const o = oldR.get(n.id); if (!o || !n.rows) continue; const c = n.rows.filter(r => o.has(r.id || r.k) && o.get(r.id || r.k) !== String(r.v ?? '')); if (c.length) { n._chg = c.map(r => `${tr('Changed')}: ${r.k || ''} ${o.get(r.id || r.k)} → ${r.v}`); n._chk = new Set(c.map(r => r.id || r.k)); } }
      S.model = m; draw();
      for (const n of m.nodes || []) if (n._chk) { const el = S.nodeEl.get(n.id); if (el) el.querySelectorAll('.tp-row').forEach(r => { if (n._chk.has(r.getAttribute('data-k'))) r.classList.add('tp-rchg'); }); }
      const ch = [];
      for (const n of m.nodes || []) { const o = old.get(n.id), el = S.nodeEl.get(n.id); if (!el) continue; if (o == null) { el.classList.add('tp-new'); ch.push(n.id); } else if (o !== sig(n)) { el.classList.add('tp-chg'); ch.push(n.id); } }
      setTimeout(() => { for (const id of ch) { const e = S.nodeEl.get(id); if (e) e.classList.remove('tp-chg', 'tp-new'); } }, 2600);
      return ch;
    }
    function set(m, o) { S.model = m; if (!(o && o.keep)) { S.sel = null; S.focus = null; for (const g of m.groups || []) if (g.collapsed) S.collapsed.add(g.id); } draw(); if (!(o && o.keep) || !S.fitted) fit(); }
    const ro = typeof ResizeObserver === 'function' ? new ResizeObserver(() => { if (S.model && !S.max) { const w = vp.clientWidth; if (Math.abs(w - (S.lastW || 0)) > (opts.layout === 'bands' ? 6 : 40)) { S.lastW = w; draw(); fit(); } else paintMM(); } }) : null; if (ro) ro.observe(vp);
    if (document.fonts && document.fonts.ready) document.fonts.ready.then(() => { MW.clear(); if (S.model && !S.dead) { draw(); } });
    const view = {
      el: root, opts, set, update, fit, zoom: f => zoomAt(f), select, focus: focusNode, reveal, toggle, maximize,
      export: o => window.LExport && LExport.topo(view, o),
      get state() { return { k: S.k, x: S.x, y: S.y, W: S.W, H: S.Hh, sel: S.sel, collapsed: [...S.collapsed], n: S.N.length, l: S.L.length }; },
      // 내보내기가 쓰는 내부 접근(그림 SVG · 크기 · 뷰모델)
      _svg: () => svg, _pos: id => S.P.get(id), _el: id => S.nodeEl.get(id), _world: () => world, _vp: () => vp, _model: () => S.model, _nodes: () => S.N, _size: () => ({ W: S.W, H: S.Hh, k: S.k, x: S.x, y: S.y, vw: vp.clientWidth, vh: vp.clientHeight }),
      // 해제(QA PERF-02): 관찰자 · 타이머를 끊고 그림 · 참조를 비운다. 이후 fonts.ready 등이 와도 다시 그리지 않는다
      destroy() { S.dead = true; if (ro) ro.disconnect(); clearTimeout(S.armT); clearTimeout(S.hintTo); try { root.remove(); } catch (e) { } world.replaceChildren(); S.nodeEl.clear(); S.linkEl = []; S.adj = null; S.P = new Map(); S.N = []; S.L = []; S.byId = new Map(); S.model = null; S.mmc = null; },
    };
    return view;
  }
  /* ---------- pan: 이미 그려진 SVG(흐름도 등)에 같은 확대 · 이동 · 최대화 · 내보내기를 입힌다 ----------
     LTopo.pan(svg, {label, screen, meta, height, minK}) → {el, zoom, fit, maximize, export, state, destroy}
     규칙은 create 와 같다: 휠은 포인터를 350 ms 멈춘 뒤 또는 Ctrl, 빈 곳 끌기 = 이동(3 px 넘게 움직였을 때만 — 카드 누르기는 그대로), 두 번 누르기 = 맞춤,
     키 + - 0 V Esc. 처음에는 폭에 맞추되 글자가 너무 작아지지 않게 minK(기본 0.6)까지만 줄인다. */
  // 휠 확대는 그림(카드 · 선 · 글자 · 묶음 상자) 위에서만. 칸의 빈 곳 · SVG 바탕 · 그림 전체를 덮는 바탕 사각형 위에서는 false →
  // 이벤트를 막지 않으므로 브라우저가 페이지를 위아래로 스크롤한다: 빈 여백에서 휠을 돌리면 창이 움직여야 한다
  function onInk(e, vp, svg) {
    const t = e.target; if (!t || t === vp || t === svg || !svg.contains(t) || !t.tagName) return false;
    const tag = t.tagName.toLowerCase(); if (tag === 'svg' || tag === 'g' || tag === 'defs') return false;
    if (tag === 'rect') { try { const vb = svg.viewBox && svg.viewBox.baseVal, W = (vb && vb.width) || +svg.getAttribute('width') || 0, Hh = (vb && vb.height) || +svg.getAttribute('height') || 0, b = t.getBBox(); if (W && Hh && b.width >= W * .9 && b.height >= Hh * .9) return false; } catch (_) { } }
    return true;
  }
  function pan(svg, o) {
    o = Object.assign({ minK: .6 }, o || {});
    const vb = svg.viewBox && svg.viewBox.baseVal, W = (vb && vb.width) || +svg.getAttribute('width') || 800, Hh = (vb && vb.height) || +svg.getAttribute('height') || 400;
    const root = H('div', { class: 'tp tp-pan', role: 'group', 'aria-label': tr(o.label || 'Diagram') }), vp = H('div', { class: 'tp-vp', tabindex: '0' }), hint = H('div', { class: 'tp-hint', hidden: true }), tb = H('div', { class: 'tp-tb', role: 'toolbar', 'aria-label': tr('Diagram tools') });
    const S = { k: 1, x: 0, y: 0, max: false, arm: false, armT: 0, fitted: false };
    svg.style.transformOrigin = '0 0'; svg.style.position = 'absolute'; svg.style.left = '0'; svg.style.top = '0'; svg.setAttribute('width', W); svg.setAttribute('height', Hh);
    vp.append(svg, hint); root.append(tb, vp);
    const apply = () => { svg.style.transform = `translate(${S.x}px,${S.y}px) scale(${S.k})`; };
    const size = () => { if (S.max) return; vp.style.height = Math.round(Math.min(o.height || 1e9, Hh * S.k + 8)) + 'px'; };
    function fit(first) {
      const vw = vp.clientWidth || (root.parentElement && root.parentElement.clientWidth) || 1000;
      if (S.max) { const vh = vp.clientHeight || 600; S.k = clamp(Math.min(vw / W, vh / Hh, 2), .1, 4); S.x = (vw - W * S.k) / 2; S.y = Math.max(0, (vh - Hh * S.k) / 2); }
      else { S.k = clamp(Math.min(1, (vw - 8) / W), Math.min(1, o.minK), 4); S.x = Math.max(4, (vw - W * S.k) / 2); S.y = 4; size(); }
      S.fitted = true; apply();
    }
    function zoomAt(f, cx, cy) { const vw = vp.clientWidth, vh = vp.clientHeight; cx = cx ?? vw / 2; cy = cy ?? vh / 2; const k = clamp(S.k * f, .1, 4); S.x = cx - (cx - S.x) * (k / S.k); S.y = cy - (cy - S.y) * (k / S.k); S.k = k; apply(); }
    const showHint = t => { hint.textContent = t; hint.hidden = false; clearTimeout(S.hintTo); S.hintTo = setTimeout(() => { hint.hidden = true; }, 2600); };
    vp.addEventListener('wheel', e => {
      const mod = e.ctrlKey || e.metaKey; if (!mod && !onInk(e, vp, svg)) return;      // 그림이 없는 빈 여백: 확대하지 않고 페이지를 스크롤한다(Ctrl · ⌘ + 휠은 어디서나 확대)
      if (!mod && !S.arm) { if (Date.now() - (S.hintT || 0) > 20000) { S.hintT = Date.now(); showHint(tr('Rest the pointer on the diagram, or hold Ctrl, to zoom with the wheel')); } return; }
      e.preventDefault(); const r = vp.getBoundingClientRect(), u = e.deltaMode === 1 ? 16 : e.deltaMode === 2 ? 400 : 1; zoomAt(Math.exp(-e.deltaY * u * .0022), e.clientX - r.left, e.clientY - r.top);
    }, { passive: false });
    vp.addEventListener('pointermove', e => { if (e.buttons) return; if (Math.abs(e.clientX - (S.px || 0)) + Math.abs(e.clientY - (S.py || 0)) < 2) return; S.px = e.clientX; S.py = e.clientY; clearTimeout(S.armT); S.arm = false; S.armT = setTimeout(() => { S.arm = true; }, RU.step.wheelArmMs || 350); });
    vp.addEventListener('pointerleave', () => { clearTimeout(S.armT); S.arm = false; });
    let pn = null;
    vp.addEventListener('pointerdown', e => { if (e.button !== 0) return; pn = { x: e.clientX, y: e.clientY, ox: S.x, oy: S.y, moved: false, id: e.pointerId }; });
    vp.addEventListener('pointermove', e => {
      if (!pn) return; const dx = e.clientX - pn.x, dy = e.clientY - pn.y;
      if (!pn.moved && Math.abs(dx) + Math.abs(dy) > 3) { pn.moved = true; vp.classList.add('tp-panning'); try { vp.setPointerCapture(pn.id); } catch (_) { } }
      if (pn.moved) { S.x = pn.ox + dx; S.y = pn.oy + dy; apply(); }
    });
    const end = () => { if (pn && pn.moved) { const sup = ev => { ev.stopPropagation(); ev.preventDefault(); }; vp.addEventListener('click', sup, { capture: true, once: true }); setTimeout(() => vp.removeEventListener('click', sup, { capture: true }), 0); } pn = null; vp.classList.remove('tp-panning'); };
    vp.addEventListener('pointerup', end); vp.addEventListener('pointercancel', () => { pn = null; vp.classList.remove('tp-panning'); });
    vp.addEventListener('dblclick', () => fit());
    const tbtn = (ic, lab, fn, key) => { const b = H('button', { type: 'button', class: 'tp-b', 'aria-label': tr(lab), 'data-tip': tr(lab) + (key ? ` (${key})` : ''), onclick: fn }); b.append(SV('svg', { viewBox: '0 0 24 24', width: 16, height: 16, 'aria-hidden': 'true' }, SV('path', { d: ic }))); return b; };
    const bMax = tbtn('M4 9V4h5M15 4h5v5M20 15v5h-5M9 20H4v-5', 'Maximize', () => maximize(!S.max), 'V');
    const target = { kind: 'svg', el: svg, meta: Object.assign({ screen: o.screen || 'diagram', title: o.label || '' }, o.meta || {}) };
    tb.append(tbtn('M11 5a6 6 0 1 0 0 12 6 6 0 0 0 0-12zM20 20l-4.5-4.5M8 11h6M11 8v6', 'Zoom in', () => zoomAt(RU.step.zoom), '+'),
      tbtn('M11 5a6 6 0 1 0 0 12 6 6 0 0 0 0-12zM20 20l-4.5-4.5M8 11h6', 'Zoom out', () => zoomAt(1 / RU.step.zoom), '-'),
      tbtn('M4 9V4h5M15 4h5v5M20 15v5h-5M9 20H4v-5M9 9h6v6H9z', 'Fit to view', () => fit(), '0'), bMax,
      tbtn('M12 4v11M7 10l5 5 5-5M5 19h14', 'Export image (PNG, JPEG, SVG)', () => { if (window.LExport) LExport.dialog(target); }));
    function maximize(on) { S.max = !!on; root.classList.toggle('tp-max', S.max); bMax.setAttribute('aria-pressed', S.max); bMax.setAttribute('aria-label', tr(S.max ? 'Restore size' : 'Maximize')); bMax.dataset.tip = tr(S.max ? 'Restore size (Esc)' : 'Maximize (V)'); if (S.max) vp.style.height = ''; requestAnimationFrame(() => fit()); }
    root.addEventListener('keydown', e => {
      if (e.target.closest('input,textarea,select,.tp-tb')) return;
      if (isKey(e, 'zoomIn')) { e.preventDefault(); zoomAt(RU.step.zoom); } else if (isKey(e, 'zoomOut')) { e.preventDefault(); zoomAt(1 / RU.step.zoom); }
      else if (isKey(e, 'reset')) { e.preventDefault(); fit(); } else if (isKey(e, 'maximize') && !e.ctrlKey && !e.metaKey) { e.preventDefault(); maximize(!S.max); }
      else if (e.key === 'Escape' && S.max) { e.preventDefault(); maximize(false); }
    });
    // 문서에 붙은 뒤(폭을 알게 된 뒤) 처음 맞춤. 폭이 크게 바뀌면 다시 맞춘다(사용자가 확대 · 이동하기 전까지만)
    let lastW = 0, touched = false; vp.addEventListener('pointerdown', () => { touched = true; }); vp.addEventListener('wheel', () => { touched = true; }, { passive: true });
    const ro = typeof ResizeObserver === 'function' ? new ResizeObserver(() => { const w = vp.clientWidth; if (!w || S.max) return; if (!S.fitted || (!touched && Math.abs(w - lastW) > 40)) { lastW = w; fit(); } }) : null; if (ro) ro.observe(vp);
    size();
    return { el: root, target, fit: () => fit(), zoom: f => zoomAt(f), maximize, export: x => window.LExport && LExport.render(target, x), get state() { return { k: S.k, x: S.x, y: S.y, W, H: Hh, max: S.max }; }, destroy() { if (ro) ro.disconnect(); root.remove(); } };
  }
  window.LTopo = { create, pan, worst, RANK, icon, stGlyph, NW, NH, version: '1.0.0.0' };
})();
