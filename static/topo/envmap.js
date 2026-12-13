'use strict';
/* 홈 › 환경 지도. 공통 그림 엔진(LTopo) 위에 NSX Manager 클러스터 · vCenter · Tier-0 · Tier-1 · 세그먼트 · 로드 밸런서 · Edge 클러스터 · 호스트 클러스터를 한 그림으로.
 * 데이터: GET /api/envmap?view=sum · map · kids · find(동기화한 인벤토리 + 받아 둔 상태, 장비 호출 없음 — app/envview.py). 'NSX 알람 읽기' 단추만 ?alarms=1 로 NSX Manager 에 한 번 묻는다.
 * 큰 환경 · 여러 인스턴스: 첫 화면은 인스턴스 카드(NSX · vCenter) + 지금 봐야 할 개체, 카드를 누르면 그 인스턴스 지도(단계적 확대 — Tier-1 · 세그먼트 · 호스트 · VM 은 개수 타일).
 * vOver(옛 홈 개요)를 감싸 KPI 타일 아래에 카드를 끼운다(edgesr.js 와 같은 방식). Needs attention 판정은 app.js 의 두 군데 훅(LHome.att · LHome.basis)으로 더한다.
 * 뷰모델 변환: 단계 보기 fromView(m)(서버가 노드 수를 묶어 보낸 것), 예전 전체 모양은 toModel(d).
 */
(() => {
  const V0 = window.vOver; if (typeof V0 !== 'function' || !window.LTopo) return;
  const tr = s => { try { return typeof T === 'function' ? T(s) : s; } catch (e) { return s; } };
  const H = (t, a, ...k) => { const e = document.createElement(t); for (const q in a || {}) { const v = a[q]; if (v == null || v === false) continue; if (q.startsWith('on')) e[q] = v; else if (q === 'class') e.className = v; else e.setAttribute(q, v === true ? '' : v); } for (const c of k.flat(3)) if (c != null && c !== false) e.append(typeof c === 'string' ? document.createTextNode(c) : c); return e; };
  const agoT = t => { try { return t ? tr(ago(t)) : tr('never'); } catch (e) { return ''; } };
  const SRC = { health: 'Health check', alert: 'Alert rule', edge: 'Edge usage reading', vcenter: 'vCenter (at sync)', inventory: 'Inventory', alarm: 'NSX alarm', link: 'Port link (NSX · vCenter)', alarms: 'NSX alarms read (none open)', alarms_ack: 'NSX alarms read (only acknowledged ones open)', event: 'vCenter event', ha: 'SR HA state (read every 30 s)', tnode: 'Edge transport node status (read every 30 s)', lbst: 'Load balancer status (read every 30 s)', cluster: 'NSX Manager cluster status (read every 30 s)' };
  const HA = { ACTIVE_STANDBY: 'Active-Standby', ACTIVE_ACTIVE: 'Active-Active', PREEMPTIVE: 'Preemptive', NON_PREEMPTIVE: 'Non-preemptive' };
  let last = null, cur = null, alarmsOn = false;      // cur = 지금 홈에 붙어 있는 지도 카드(지도 view 는 카드마다 card._v)

  // QA TF3-1: 이전 값의 경고 · 심각에는 읽은 시각(HH:MM, 오늘이 아니면 날짜도)을 붙인다. 시각은 보는 사람의 시간대로
  const hhmm = t => { const d = new Date(t * 1e3), p = n => String(n).padStart(2, '0'), s = `${p(d.getHours())}:${p(d.getMinutes())}`; return d.toDateString() === new Date().toDateString() ? s : `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${s}`; };
  const wtx = z => !z.prev ? tr(z.text) : tr(z.base || String(z.text).split(' · Previous value')[0]) + ' · ' + (z.fail ? tr(`Previous value as of ${hhmm(z.prev)} · last refresh failed: ${z.fail} · Action: Refresh utilization`) : tr(`Previous value as of ${hhmm(z.prev)}, may differ now · Action: Refresh utilization`));      // QA TF4-N1: 마지막 읽기 실패 이유
  // ── 예전 전체 지도 변환(LEnvMap.toModel — /api/envmap 전체 모양을 받는 다른 화면 · 내보내기용). 홈 지도는 아래 단계 보기(fromView)를 쓴다
  function toModel(d) {
    // 근거(why)도 확인 기록(seen)도 없는 개체는 정상이 아니라 확인하지 못함(회색, QA FO-04)
    const st = id => (d.st || {})[id] || ((d.seen || {})[id] ? 'ok' : 'unk'), N = [], L = [], G = [], add = n => (N.push(n), n);
    (d.mgr || []).forEach((m, i) => add({ id: m.id, label: m.name, sub: m.ip, icon: 'mgr', st: st(m.id), layer: 0, order: i, go: m.id }));
    (d.vcs || []).forEach((v, i) => add({ id: v.id, label: v.name, sub: `${v.hosts} ${tr('hosts')}`, icon: 'vc', st: st(v.id), layer: 0, order: 10 + i }));
    for (const g of d.gw || []) { add({ id: g.id, label: g.name, icon: g.kind, st: st(g.id), layer: g.kind === 't0' ? 1 : 2, data: g }); if (g.t0) L.push({ a: g.id, b: 'gw:' + (g.inst || '') + g.t0, style: 'solid' }); }
    for (const s of d.seg || []) { add({ id: s.id, label: s.name, icon: s.vlan ? 'vlan' : 'seg', st: st(s.id), layer: 3, data: s }); if (s.gw) L.push({ a: s.id, b: s.gw, style: 'solid' }); }
    for (const c of d.ecl || []) for (const e of c.edges) add({ id: e.id, label: e.name, sub: e.ip, icon: 'edge', st: st(e.id), layer: 4, go: e.id });
    for (const c of d.hc || []) for (const h of c.hosts) add({ id: h.id, label: h.name, sub: h.ip, icon: 'host', st: h.mm ? 'maint' : st(h.id), layer: 5, go: h.id });
    return { groups: G, nodes: N, links: L, meta: { title: 'Environment map', target: `NSX ${d.manager || ''}`, t: d.t } };
  }

  // 펼친 타일은 OPEN_TILES 개까지(서버 envview.OPEN_TILES 와 같은 수): 넘으면 가장 먼저 펼친 것을 접는다(주소 길이 · 노드 수 상한)
  const OPEN_TILES = 6;
  function openTile(s, tid) { s.open.delete(tid); s.open.add(tid); while (s.open.size > OPEN_TILES) s.open.delete(s.open.values().next().value); }

  // ── 단계 보기(서버 view=map 응답 → 그림 엔진 모델). 서버가 노드 수를 묶어 보낸다(타일 · '+N')
  const ICON = { phy: 'phy', mgr: 'mgr', vc: 'vc', t0: 't0', t1: 't1', seg: 'seg', lb: 'lb', edge: 'edge', host: 'host', hcl: 'cluster', dc: 'pool', ecl: 'edge', vm: 'vm' };
  const TK = {      // 타일 종류: [이름(전체), 이름(나머지 +N)]
    t0: ['Tier-0', 'more Tier-0'], t1: ['Tier-1', 'more Tier-1'], seg: ['Segments', 'more segments'], segg: ['Segments', 'more segments'], lb: ['Load balancers', 'more load balancers'],
    edge: ['Edges', 'more Edges'], ecl: ['Edge clusters', 'more Edge clusters'], host: ['Hosts', 'more hosts'], hcl: ['Clusters', 'more clusters'], vm: ['VMs', 'more VMs'], dc: ['Datacenters', 'more datacenters'] };
  const SVW = { bad: 'Critical', warn: 'Warning', unk: 'Unknown', maint: 'Maintenance', nc: 'Not checked yet', ok: 'OK', off: 'Powered off' };
  const nst = s => s === 'nc' ? 'unk' : s;      // 아직 점검하지 않음 = 회색 알 수 없음(4상태)
  const num = n => Number(n || 0).toLocaleString();
  const byText = (by, keys) => (keys || ['bad', 'warn', 'unk', 'maint']).filter(k => by && by[k]).map(k => `${tr(SVW[k])} ${num(by[k])}`).join(' · ');
  function tileLabel(t) { const k = TK[t.kind] || [t.kind, t.kind]; return t.rest != null ? `+${num(t.rest)} ${tr(k[1])}` : `${tr(k[0])} ${num(t.n)}`; }
  function tileSub(t) {
    if (t.kind === 'vm') return `${tr('Powered on')} ${num(t.on)} · ${tr('off')} ${num(t.n - t.on)}`;
    const b = byText(t.by); return [t.note ? tr(t.note) : '', b || (t.by && (t.by.ok || t.by.nc) && !t.by.bad && !t.by.warn ? tr(t.by.ok ? 'No problem found' : 'Not checked yet') : ''), t.kind === 'host' && t.tn != null ? `NSX ${num(t.tn)}/${num(t.n)}` : ''].filter(Boolean).join(' · ');
  }
  function fromView(m) {
    const N = [], L = [], G = [], ename = m.ename || {};
    for (const g of m.groups || []) G.push({ id: g.id, label: `${tr(g.label)}${g.name ? ' ' + g.name : ''}`, sub: [g.n != null ? (g.icon === 'edge' ? `Edge ${num(g.n)}` : `${tr('Hosts')} ${num(g.n)}`) : g.sub ? tr(g.sub) : '', g.tn ? `NSX ${g.tn[0]}/${g.tn[1]}` : ''].filter(Boolean).join(' · '), icon: g.icon, st: g.st && g.st !== 'ok' && g.st !== 'nc' ? nst(g.st) : null, collapsed: !!g.collapsed });
    let i = 0;
    for (const n of m.nodes || []) {
      i++;
      if (n.kind === 'tile') {
        const t = n.tile, b = t.by || {};
        N.push({ id: n.id, label: tileLabel(t), sub: tileSub(t), icon: ICON[t.kind] || 'cluster', st: t.kind === 'vm' ? 'idle' : nst(n.st), layer: n.layer, group: n.group, order: 1e5 + i, more: true, tile: t, cls: 'em-tile',
          badges: [...(b.bad ? [{ t: num(b.bad), st: 'bad', tip: 'Critical' }] : []), ...(b.warn ? [{ t: num(b.warn), st: 'warn', tip: 'Warning' }] : [])],
          tip: [['Count tile', tileLabel(t)], ...(t.kind === 'vm' ? [['Powered on', num(t.on)]] : ['bad', 'warn', 'unk', 'maint', 'nc', 'ok'].filter(k => b[k]).map(k => [SVW[k], num(b[k])])), ...(t.tn != null ? [['NSX transport nodes', `${num(t.tn)} / ${num(t.n)}`]] : [])] });
        continue;
      }
      const k = n.kind, st = nst(n.mm && (n.st === 'ok' || n.st === 'nc') ? 'maint' : n.st), o = { id: n.id, label: n.name, sub: n.sub, icon: k === 'seg' && n.vlan ? 'vlan' : ICON[k] || 'vm', st, layer: n.layer, group: n.group, order: i, data: n, go: n.go };
      if (k === 't0' || k === 't1') {
        o.sub = [n.sub, (n.act || []).length ? `${tr('Active on')} ${n.act.map(e => ename[e] || '?').join(', ')}` : ''].filter(Boolean).join(' · ');
        o.badges = [{ t: k.toUpperCase(), st: 'ac' }, ...((n.lbs || []).length ? [{ t: 'LB', st: 'ac', tip: n.lbs.join(', ') }] : []), ...(n.nseg ? [{ t: `${num(n.nseg)} seg`, st: 'idle', tip: 'Segments on this gateway' }] : [])];
        o.tip = [['Type', k === 't0' ? 'Tier-0 gateway' : 'Tier-1 gateway'], ['HA mode', n.sub || '–'], ['Service router on', (n.edges || []).map(e => `${ename[e.edge] || '?'} (${e.ha || '?'})`).join(', ') || 'None (distributed only)'], ['Segments', num(n.nseg)]];
        if (n.rl) { o.sub = `${tr('Link')} ${n.rl[1] || '?'} ↔ T0 ${n.rl[0] || '?'}`; o.tip.push(['Tier-0 ↔ Tier-1 link', `Tier-1 ${n.rl[1] || '–'} · Tier-0 ${n.rl[0] || '–'}`]); }
        if (n.ifs && n.ifs.length) { o.sub = [n.sub, `${tr('Uplinks')} ${n.ifs.flatMap(z => z.ips).slice(0, 2).join(', ')}${n.ifs.flatMap(z => z.ips).length > 2 ? ' …' : ''}`].filter(Boolean).join(' · '); o.tip.push(...n.ifs.map(z => [`${tr('Uplink')} ${z.name}`, `${z.ips.join(', ') || '–'}${z.edge ? ' · Edge ' + z.edge : ''}${z.seg ? ' · ' + tr('segment') + ' ' + z.seg : ''}`])); }
      } else if (k === 'seg') { o.badges = n.ports ? [{ t: String(n.ports), st: 'idle', tip: 'Ports (VMs and services) on this segment' }] : []; o.tip = [['Type', n.vlan ? 'VLAN segment' : 'Overlay segment'], ['Gateway IP', n.subnet || '–'], ['VMs', num(n.nvm || 0)]]; if (!o.sub) o.sub = tr('Overlay, no subnet'); }
      else if (k === 'phy') { o.sub = n.sub; o.tip = [['Type', 'BGP neighbor (physical router or switch)'], ['Address', n.name], ['Remote AS', (n.nbr && n.nbr.as) || '–'], ['State', (n.nbr && n.nbr.state) || '–']]; }
      else if (k === 'lb') { o.sub = `${tr('Virtual servers')} ${n.vs_on || 0}/${n.vs || 0}`; o.tip = [['Type', 'Load balancer'], ['Size', n.size || '–']]; }
      else if (k === 'edge') {
        o.badges = [...(n.sra ? [{ t: `A ${n.sra}`, st: 'ok', tip: 'Active service routers' }] : []), ...(n.srs - (n.sra || 0) > 0 ? [{ t: `S ${n.srs - (n.sra || 0)}`, st: 'idle', tip: 'Standby service routers' }] : [])];
        o.bar = n.core != null ? { v: n.core, max: 100, st: n.core >= 95 ? 'bad' : n.core >= 80 ? 'warn' : 'ok' } : null;
        o.tip = [['IP', n.ip || '–'], ['Busiest core (last reading)', n.core != null ? n.core + ' %' : '–'], ['Memory', n.mem != null ? n.mem + ' %' : '–'], ['Tunnels up / down', n.tun ? n.tun.join(' / ') : '–']];
      } else if (k === 'host') {
        o.badges = [...(n.mm ? [{ t: 'MM', st: 'warn', tip: 'Maintenance mode' }] : []), ...(n.nsx === undefined || n.nsx ? [] : [{ t: 'No NSX', st: 'idle', tip: 'Host not prepared for NSX' }])];
        o.bar = n.cpu != null ? { v: n.cpu, max: 100, st: n.cpu >= 90 ? 'bad' : n.cpu >= 80 ? 'warn' : 'ok' } : null;
        o.tip = [['IP', n.ip || '–'], ['vCenter state', n.state || '–'], ['CPU (at sync)', n.cpu != null ? n.cpu + ' %' : '–'], ['VMs', n.vms || 0], ['NSX', n.nsx === false ? 'Not prepared' : 'Prepared']];
      } else if (k === 'hcl') {
        const hb = byText(n.hby, ['bad', 'warn', 'maint', 'unk']), kv = v => v >= 1000 ? (v / 1000).toFixed(v >= 10000 ? 0 : 1) + 'k' : String(v || 0);
        o.sub = [`${tr('Hosts')} ${num(n.n)}`, `VM ${kv(n.vms)}`, hb].filter(Boolean).join(' · '); o.st = nst(n.sth || n.st);
        o.badges = [n.tn === n.n ? { t: 'NSX', st: 'idle', tip: 'Hosts prepared as NSX transport nodes' } : { t: `NSX ${n.tn || 0}/${n.n || 0}`, st: 'warn', tip: 'Hosts prepared as NSX transport nodes' }];
        o.tip = [['Type', 'Cluster'], ['Hosts', num(n.n)], ['VMs (powered on)', `${num(n.vms)} (${num(n.on)})`], ['NSX transport nodes', `${n.tn || 0} / ${n.n || 0}`]];
      } else if (k === 'dc') { o.label = n.name || tr('Datacenter not read'); o.sub = n.name ? tr('Datacenter') : tr('Sync the inventory again to read datacenters'); o.st = nst(n.sth || n.st); }
      else if (k === 'vc') { o.sub = n.ver ? 'vCenter ' + n.ver : 'vCenter'; o.tip = [['Role', 'vCenter'], ['Version', n.ver || '–']]; }
      else if (k === 'mgr') o.tip = [['Role', 'NSX Manager node'], ['IP', n.sub || '–']];
      N.push(o);
    }
    for (const l of m.links || []) {
      if (l.kind === 'place') L.push({ a: l.a, b: l.b, style: l.style || 'dash', kind: 'place', faint: true, label: l.label });
      else if (l.kind === 'run') L.push({ a: l.a, b: l.b, style: 'dot', kind: 'run', faint: true, label: l.label });
      else L.push({ a: l.a, b: l.b, style: 'solid', kind: l.kind === 'seg' ? 'seg' : 'up', st: l.kind === 'seg' ? undefined : 'ac' });
    }
    const bands = m.map === 'vc'
      ? [{ id: 'mgmt', label: 'vCenter', from: 0, to: 0 }, { id: 'inv', label: 'Datacenters and clusters', from: 1, to: 2 }, { id: 'cmp', label: 'Hosts and VMs', from: 3, to: 4 }]
      : m.topo ? [{ id: 'phy', label: 'Physical network', sub: 'BGP neighbors of the Tier-0 uplinks', from: 0, to: 0 }, { id: 'logical', label: 'Logical network', sub: 'Tier-0 → Tier-1 → segments and load balancers', from: 1, to: 3 }, { id: 'vms', label: 'VMs', from: 4, to: 4 }, { id: 'transport', label: 'Transport nodes', sub: 'Edges that run the service routers and the ESX hosts of these VMs', from: 5, to: 6 }]
      : m.filter ? [{ id: 'mgmt', label: 'Management', from: 0, to: 0 }, { id: 'logical', label: 'Logical network', sub: 'Tier-0 → Tier-1 → segments and load balancers', from: 1, to: 3 }, { id: 'vms', label: 'VMs on these segments', from: 4, to: 4 }, { id: 'transport', label: 'Transport nodes', sub: 'Edge clusters and the ESX hosts these VMs run on', from: 5, to: 6 }]
      : [{ id: 'mgmt', label: 'Management', from: 0, to: 0 }, { id: 'logical', label: 'Logical network', sub: 'Tier-0 → Tier-1 → segments and load balancers', from: 1, to: 3 }, { id: 'transport', label: 'Transport nodes', sub: 'Edge clusters and ESX host clusters', from: 4, to: 5 }];
    if (m.topo) { const ly = new Set([...N.map(n => n.layer)]); bands.splice(0, bands.length, ...bands.filter(b => [...ly].some(l => l >= b.from && l <= b.to))); }      /* 토폴로지: 개체가 없는 띠(예: 업링크 없는 Tier-0 의 물리 네트워크)는 그리지 않는다 */
    const legend = [{ st: 'bad', label: 'Critical' }, { st: 'warn', label: 'Warning' }, { st: 'unk', label: 'Unknown or not checked' }, { st: 'maint', label: 'Maintenance' }, { icon: 'cluster', label: 'Dashed box: count tile, select to list' },
      ...(m.map === 'vc' ? [] : [{ style: 'solid', lst: 'ac', label: 'Connected to the gateway above' }, { style: 'dash', label: 'Service router (Standby: dashed)' }, { style: 'dot', label: 'Edge VM runs on host' }])];
    const c = m.crumbs || [];
    return { bands, groups: G, nodes: N, links: L, legend, meta: { title: 'Environment map', target: c.slice(1).map(z => z.name).join(' › '), t: (m.meta || {}).t } };
  }

  // ── 화면 상태: 고른 인스턴스(sel) · 범위(root) · 지도에서 펼친 타일(open) · 고른 개체(focus). 카드마다 따로
  const SK = 'em-sel';
  function selKey(s) { return s ? (s.t === 'vc' ? 'vc=' + encodeURIComponent(s.vid) : 'nsx=' + encodeURIComponent(s.px)) : ''; }
  function scope(card, sel, root) { const s = card._s; if (sel !== undefined) s.sel = sel; s.root = root || ''; s.open.clear(); s.focus = []; s.only = ''; s.list = null; if (card._list) card._list.hidden = true; }
  function mapUrl(c) { const s = c._s; if (s.sel && s.sel.t === 'nsx') return `/api/envmap?view=topo&${selKey(s.sel)}${s.root ? '&root=' + encodeURIComponent(s.root) : ''}${s.open.size ? '&open=' + encodeURIComponent([...s.open].join(',')) : ''}&gen=${c._gen || ''}`; return `/api/envmap?view=map&${selKey(s.sel)}${s.root ? '&root=' + encodeURIComponent(s.root) : ''}${s.open.size ? '&open=' + encodeURIComponent([...s.open].join(',')) : ''}${s.focus.length ? '&focus=' + encodeURIComponent(s.focus.join(',')) : ''}${s.only ? '&only=' + encodeURIComponent(s.only) : ''}&gen=${c._gen || ''}`; }

  // 다시 들어오면(홈으로 돌아오기 · 뒤로 가기) 공용 보관(VCache, app.js)의 저장본을 그리고 머리에 '언제 받은 지도인지'를 보인다(VIEWCACHE-N1).
  //  다시 받는 때: 처음 · ↻ 새로 고침 · NSX 알람 읽기 · 인벤토리 동기화 뒤(보관이 비워짐) · 저장본보다 새 현황 점검 결과가 있을 때(장비 호출 없음, 홈 '확인 필요'와 어긋나지 않게)
  async function load(card, alarms, force) {
    let d, r;
    try {
      const k = VCache.key('envmap', alarms ? 1 : 0), e0 = VCache.peek(k);
      const newer = e0 && e0.d && window.vcHomeHT != null && (+window.vcHomeHT || 0) > (+e0.d.health_t || 0);
      r = await VCache.get(k, () => api('/api/envmap?view=sum' + (alarms ? '&alarms=1' : '') + (force ? '&read=1' : '')), force || newer); d = r.d;
      if (card._at) asOf(card._at, r.t, r.cached);
    } catch (e) {
      card._body.replaceChildren(H('p', { class: 'mut' }, String(e.message || e)));
      mapUnk = { err: String(e.message || e), t: Date.now() };      // QA TP9-N6: 지도를 읽지 못하면 Home 이 개수를 모른다 — 정상이라 하지 않고 그 사실을 한 줄로
      if (homeEmpty && homeEmpty.isConnected) { const o = homeEmpty; o.replaceWith(LHome.empty(o._L)); }      // TP10-N1 과 같은 부류: 화면에 붙은 옛 요소를 먼저 잡아 둔다
      try { if (window.homeTopRefresh) homeTopRefresh(); } catch (e) { }
      return;
    }
    if (!card.isConnected && card._parked) return;      // 읽는 사이 화면을 떠났다
    last = d; card._gen = d.gen; card._sum = d; card._parked = false;
    const cards = d.cards || [], nsx = cards.filter(c => c.type === 'nsx');
    const s = card._s;
    if (s.sel && !cards.some(c => (s.sel.t === 'vc' ? c.type === 'vc' && c.vid === s.sel.vid : c.type === 'nsx' && c.px === s.sel.px))) { s.sel = null; s.root = ''; s.open.clear(); s.focus = []; }
    if (!s.sel && !s.home && nsx.length === 1) s.sel = { t: 'nsx', px: nsx[0].px };      // NSX 가 하나면 카드 단계를 건너뛰고 그 지도
    if (!s.sel && !s.home && !nsx.length && cards.length === 1) s.sel = { t: 'vc', vid: cards[0].vid };
    mapUnk = { unk: d.unk || 0, nc: d.nc || 0, t: Date.now() }; ncGo = d.ncdev || [];
    info(card, d); instCards(card, d); attList(card, d);
    if (homeEmpty && homeEmpty.isConnected) { const o = homeEmpty, e = LHome.empty(o._L); o.replaceWith(e); }      // 지도 개수를 받은 뒤 홈 '확인 필요' 빈 본문을 다시 판정(QA TP10-N1)
    try { if (window.homeTopRefresh) homeTopRefresh(); } catch (e) { }
    ncLine();      // QA TP9-N10
    await showMap(card, !!force);
  }
  // 머리 한 줄: 상태별 개수(모든 인스턴스) · 근거 시점 · 읽기 실패
  function info(card, d) {
    const al = d.alarms || {}, by = d.att_by || {}, box = card._info;
    const cnt = H('span', { class: 'em-cnt', role: 'status' },
      d.nc ? H('span', { class: 'em-nc', 'data-st': 'nc' }, H('span', { class: 'em-nc-n' }, `${tr('Not checked yet:')} ${num(d.nc)}`), ' · ', H('button', { type: 'button', class: 'l em-nc-go', onclick: hcGo }, hcLabel())) : null,
      !by.bad && !by.warn && !d.unk && !d.nc ? H('span', { class: 'em-okm' + ((al.err || []).length ? ' t-unk' : '') }, tr((al.err || []).length ? 'Not confirmed: no problem in the saved results, but NSX alarms could not be read at the last try' : al.t ? 'No problem found in the saved results and open NSX alarms' : 'No problem in the saved results. Read NSX alarms for the current state')) : null);
    const src = H('span', { class: 'em-src' }, `${tr('Inventory synced')} ${agoT(d.t)} · ${tr('Last health check')} ${agoT(d.health_t)} · ${(d.edges_err || []).length ? (d.edges_t ? tr(`Edge usage could not be read at the last try (values shown were read ${agoT(d.edges_t)})`) : tr('Edge usage could not be read at the last try')) : `${tr('Edge usage read')} ${agoT(d.edges_t)}`}${d.edges_old ? ` · ${tr(`Previous values only for ${d.edges_old} Edge(s) (not read in the last ${d.edges_old_min} min)`)}` : ''}${d.edges_old_alert ? ` · ${tr(`Stale alerts from previous Edge usage values: ${d.edges_old_alert} Edge(s)`)}` : ''}${(al.err || []).length ? ` · ${tr('NSX alarms could not be read at the last try')}` : al.t ? ` · ${tr('NSX alarms read')} ${agoT(al.t)} (${al.n})` : ''}`);
    box.replaceChildren(cnt, src);
    if (d.topo_err) box.append(H('span', { class: 't-warn' }, `${tr('NSX configuration could not be read, so gateways, segments and load balancers are missing')}: ${d.topo_err}`));
    if (al.err && al.err.length) box.append(H('span', { class: 't-bad' }, al.err.join('; ')));
    if (al.overload) box.append(H('span', { class: 't-warn' }, tr(al.overload)));      // QA COV-01
  }
  // 인스턴스 카드는 CARD_PAGE개씩 보인다(QA 검토 C E-2: NSX · vCenter가 수십 개면 카드가 끝없이 늘어난다).
  // 서버가 문제 있는 것을 앞에 두므로 앞쪽이 먼저 보이고, 고른 카드는 순서가 뒤여도 늘 보인다
  const CARD_PAGE = 12;
  function cardPage(C, n, isSel) {
    const v = C.slice(0, n), si = C.findIndex(isSel);
    if (si >= n) v.push(C[si]);
    return v;
  }
  // 인스턴스 카드 한 줄(NSX · vCenter). 문제 있는 것이 앞. 누르면 그 인스턴스의 지도
  function instCards(card, d) {
    const s = card._s, box = card._cards, C = d.cards || [];
    const isSel = c => s.sel && (c.type === 'vc' ? s.sel.t === 'vc' && s.sel.vid === c.vid : s.sel.t === 'nsx' && s.sel.px === c.px);
    const lim = s.cardN || CARD_PAGE, V = cardPage(C, lim, isSel), rest = C.length - V.length;
    const pick = c => { scope(card, c.type === 'vc' ? { t: 'vc', vid: c.vid } : { t: 'nsx', px: c.px }); s.home = false; instCards(card, card._sum); showMap(card); };
    const stc = by => { const w = ['bad', 'warn', 'unk', 'maint'].find(k => by[k]); return w || (by.nc && !by.ok ? 'unk' : 'ok'); };
    box.replaceChildren(...V.map(c => {
      const by = c.by || {}, n = c.cnt || {}, w = stc(by);
      const counts = c.type === 'nsx'
        ? [['Tier-0', n.t0], ['Tier-1', n.t1], ['Segments', n.seg], ['Edges', n.edge], ['Hosts', n.host]]
        : [['Datacenters', n.dcread ? n.dc : null], ['Clusters', n.cluster], ['Hosts', n.host], ['VMs', n.vm]];
      const rel = c.type === 'nsx' ? (c.vcs || []).map(v => H('button', { type: 'button', class: 'l em-rel', onclick: e => { e.stopPropagation(); pick(C.find(x => x.type === 'vc' && x.vid === v.vid) || { type: 'vc', vid: v.vid }); }, title: tr('Open the vCenter map') }, v.name))
        : c.nsx ? [H('button', { type: 'button', class: 'l em-rel', onclick: e => { e.stopPropagation(); pick(C.find(x => x.type === 'nsx' && x.px === c.inst) || { type: 'nsx', px: c.inst }); }, title: tr('Open the NSX map') }, c.nsx)] : [];
      return H('div', { class: `em-ic em-ic-${w}${isSel(c) ? ' sel' : ''}`, role: 'button', tabindex: '0', 'aria-pressed': isSel(c) ? 'true' : 'false', onclick: () => pick(c), onkeydown: e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); pick(c); } } },
        H('div', { class: 'em-ich' }, H('span', { class: 'em-ict' }, c.type === 'nsx' ? 'NSX' : 'vCenter'), H('b', { class: 'em-icn', title: c.manager || c.name }, c.name), c.version ? H('span', { class: 'mut em-icv' }, String(c.version).split('.').slice(0, 3).join('.')) : null),
        H('div', { class: 'em-icc' }, ...counts.filter(z => z[1] != null).map(([k, v]) => H('span', {}, H('small', {}, tr(k)), ' ', H('b', {}, num(v))))),
        H('div', { class: 'em-ics' }, ...['bad', 'warn', 'unk', 'maint'].filter(k => by[k]).map(k => H('span', { class: 'stt ' + k }, H('i', { 'aria-hidden': 'true' }, k === 'unk' ? '?' : '!'), `${tr(VW[k])} ${num(by[k])}`)),
          !['bad', 'warn', 'unk', 'maint'].some(k => by[k]) ? H('span', { class: by.nc && !by.ok ? 'mut' : 'stt ok' }, by.nc && !by.ok ? `${tr('Not checked yet:')} ${num(by.nc)}` : [H('i', { 'aria-hidden': 'true' }, '✓'), tr('No problem found')]) : null),
        /* 연결된 vCenter · NSX 표시는 두지 않는다(둘의 연결은 이미 아는 사실) */
        c.err ? H('div', { class: 't-bad em-ice', title: c.err }, c.err) : null);
    }), ...(C.length > CARD_PAGE ? [H('div', { class: 'em-icmore' },
      H('span', { class: 'mut' }, `${num(V.length)} / ${num(C.length)}`),
      rest > 0 ? H('button', { type: 'button', class: 's', onclick: () => { s.cardN = lim + CARD_PAGE; instCards(card, card._sum); } }, `${tr('Show more instances')} (${num(Math.min(rest, CARD_PAGE))})`) : null,
      lim > CARD_PAGE ? H('button', { type: 'button', class: 's', onclick: () => { s.cardN = CARD_PAGE; instCards(card, card._sum); } }, tr('Show fewer instances')) : null)] : []));
    box.hidden = !C.length;
  }
  // 지금 봐야 할 개체(모든 인스턴스, 심각부터). 누르면 그 인스턴스 지도 안의 그 개체로
  function attList(card, d) {
    const box = card._att, A = d.att || [], s = card._s;
    if (true || !A.length) {      // 한 목록 원칙: 문제 목록은 Home 'Needs attention' 한 곳, 지도는 카드별 상태 · 알람만
 box.hidden = true; box.replaceChildren(); return; }
    box.hidden = false;
    const more = s.attAll ? A.length : Math.min(A.length, 6);
    box.replaceChildren(H('div', { class: 'em-atth' }, H('b', {}, tr('Objects to look at now')), H('span', { class: 'mut' }, ` ${num(d.att_n)} · ${byText(d.att_by)}`),
      d.att_n > A.length ? H('span', { class: 'mut' }, ` · ${tr(`first ${A.length} shown`)}`) : null),
      H('ul', { class: 'em-attl' }, ...A.slice(0, more).map(a => H('li', {}, H('button', { type: 'button', class: 'em-attr em-chip em-' + a.st, onclick: () => goTo(card, a) },
        H('span', { class: 'stt ' + nst(a.st) }, H('i', { 'aria-hidden': 'true' }, a.st === 'unk' ? '?' : '!'), tr(SVW[a.st] || a.st)),
        H('span', { class: 'em-attn' }, a.name), H('span', { class: 'mut em-attp' }, [a.src, ...(a.path || [])].join(' › ')), H('span', { class: 'em-attw' }, a.why ? wtx({ text: a.why }) : ''))))),
      A.length > 6 ? H('button', { type: 'button', class: 'l', onclick: () => { s.attAll = !s.attAll; attList(card, d); } }, tr(s.attAll ? 'Show fewer' : `Show all ${num(A.length)}`)) : null);
  }
  // 개체 하나로 가기(지금 봐야 할 개체 · 검색 · 목록): 그 인스턴스 · 범위로 옮기고, focus 에 넣어 경로와 함께 그린 뒤 선택 · 가운데로
  async function goTo(card, a) {
    const s = card._s;
    if (a.where !== 'vc' && /^(gw|seg|lbs):/.test(a.id || '')) { scope(card, { t: 'nsx', px: a.key || '' }, a.id); s.home = false; instCards(card, card._sum); await showMap(card); return; }      // NSX 개체 = 그 개체 중심 토폴로지
    const sel = a.where === 'vc' ? { t: 'vc', vid: a.key } : { t: 'nsx', px: a.key }, same = s.sel && selKey(s.sel) === selKey(sel), keepList = same && s.list;
    const big = !same || !card._view || !card._view.full;
    const L = s.list; scope(card, sel, a.root && big ? a.root : ''); s.home = false; s.focus = [a.id];
    if (keepList) { s.list = L; card._list.hidden = false; }      // 같은 인스턴스의 목록에서 고른 것이면 목록을 그대로 둔다
    instCards(card, card._sum);
    await showMap(card);
    const v = card._v; if (v) { try { card._map.scrollIntoView({ block: 'nearest' }); } catch (e) { } v.reveal(a.id); }
  }
  // 경로 표시: 전체 › 인스턴스 › Tier-0 (또는 vCenter › 데이터센터 › 클러스터)
  function crumbs(card, m) {
    const s = card._s, C = (m && m.crumbs) || [{ t: 'all' }];
    const many = (card._sum && (card._sum.cards || []).length) > 1;
    const go_ = (z, i) => () => {
      if (z.t === 'all') { scope(card, null); s.home = true; instCards(card, card._sum); showMap(card); return; }
      scope(card, undefined, z.t === 'dc' || z.t === 't0' || (card._view && card._view.topo && z.id) ? z.id : ''); showMap(card);
    };
    card._crumb.replaceChildren(...C.filter(z => z.t !== 'all' || many).flatMap((z, i, A) => {
      const lab = z.t === 'all' ? tr('All instances') : z.t === 'nsx' ? `NSX ${z.name}` : z.t === 'vc' ? `vCenter ${z.name}` : z.t === 'dc' ? (z.name || tr('Datacenter not read')) : z.name;
      const el = i === A.length - 1 ? H('b', { 'aria-current': 'page' }, lab) : H('button', { type: 'button', class: 'l', onclick: go_(z, i) }, lab);
      return i ? [H('span', { class: 'em-crs', 'aria-hidden': 'true' }, '›'), el] : [el];
    }), m && !m.full && m.total ? H('span', { class: 'mut em-crn' }, tr(`${num(m.total)} objects summarized into ${num((m.nodes || []).length)} items`)) : null);
    card._crumb.hidden = !C.length;
  }
  async function showMap(card, force) {
    const s = card._s;
    { const k = s.sel ? selKey(s.sel) : ''; if (k !== card._hsk && window.homeScope) { card._hsk = k; try { homeScope(s.sel, card._sum); } catch (e) { } } }      // Home 위쪽(빨간 줄 · 첫 타일)도 고른 장비 기준
    if (!s.sel) {      // 카드 단계(여러 인스턴스): 지도 대신 안내 한 줄
      if (card._v) { try { card._v.destroy(); } catch (e) { } card._v = null; }
      card._view = null; crumbs(card, null); card._crumb.hidden = true; card._list.hidden = true; card._detail.hidden = true;
      card._body.replaceChildren(H('p', { class: 'mut em-pick' }, tr('Select an NSX or vCenter card above to open its map.')));
      return;
    }
    if (s.sel.t === 'vc') {      // vCenter 인벤토리(데이터센터 · 클러스터 · 호스트)는 그리지 않는다 — vCenter 에서 본다. VM 은 검색하면 NSX 경로로
      if (card._v) { try { card._v.destroy(); } catch (e) { } card._v = null; }
      card._view = null; crumbs(card, null); card._crumb.hidden = true; if (card._fb) card._fb.hidden = true;
      card._body.replaceChildren(alarmBox(card, 'vc', s.sel.vid));
      if (card._bA) card._bA.hidden = true;
      return;
    }
    let m;
    try {
      const url = mapUrl(card), k = VCache.key('envmap-map', url.replace(/&gen=[^&]*/, ''), card._gen);
      m = (await VCache.get(k, () => api(url), !!force)).d;
    } catch (e) { card._body.replaceChildren(H('p', { class: 'mut' }, String(e.message || e))); return; }
    if (!card.isConnected && card._parked) return;
    if (card._bA) card._bA.hidden = false;
    card._view = m; crumbs(card, m); fbar(card, m);
    if (m.empty) { if (card._v) { try { card._v.destroy(); } catch (e) { } card._v = null; } card._body.replaceChildren(alarmBox(card, 'nsx', s.sel.px)); return; }
    const model = fromView(m);
    let v = card._v;
    if (!v) {
      card._body.replaceChildren();
      v = card._v = LTopo.create(card._body, { layout: 'layers', key: 'envmap', screen: 'environment-map', height: Math.max(520, Math.min(820, (window.innerHeight || 900) - 260)), label: 'Environment map', readK: .9, maxNodes: 600,
        onSelect: n => showDetail(card, n), onOpen: n => openNode(card, n), onMore: n => openList(card, n.id, n.tile),
        hint: n => n.more ? 'Select to list these objects (problems first, search, pages)' : n.go ? 'Double-click to open · drag to a board or check' : /^gw:/.test(n.id) && n.data && n.data.kind === 't0' && !(card._view || {}).full ? 'Double-click to show only this Tier-0' : /^(hcl|dc):/.test(n.id) ? 'Double-click to open this level' : null });
      v.set(model);
    } else v.set(model, { keep: false });
    if (m.over) card._crumb.append(H('span', { class: 't-warn em-over', role: 'status' }, tr(`Not drawn one by one: ${num(m.over)} more problem objects. They are in Objects to look at now and in each count tile.`)));
  }
  function showDetail(card, n) {
    const box = card._detail, m = card._view || {}, s = card._s;
    if (!n) { box.hidden = true; return; } box.hidden = false;
    if (n.more) { box.hidden = true; return; }
    const w = (m.why || {})[n.id] || [], d = n.data || {}, A = [];
    if (d.kind === 't0' && !m.full && s.root !== n.id) A.push(H('button', { type: 'button', class: 's', onclick: () => { scope(card, undefined, n.id); showMap(card); } }, tr('Show only this Tier-0')));
    if ((d.kind === 't0' || d.kind === 't1') && d.nseg) A.push(H('button', { type: 'button', class: 's', onclick: () => openList(card, `tile|segg|${n.id}`, { kind: 'segg', n: d.nseg }) }, `${tr('Segments of this gateway')} (${num(d.nseg)})`));
    if (d.kind === 'hcl') A.push(H('button', { type: 'button', class: 's', onclick: () => openList(card, `tile|host|${n.id}`, { kind: 'host', n: d.n }) }, `${tr('Hosts')} (${num(d.n)})`), H('button', { type: 'button', class: 's', onclick: () => openList(card, `tile|vm|${n.id}`, { kind: 'vm', n: d.vms }) }, `${tr('VMs')} (${num(d.vms)})`));
    if (d.kind === 'hcl' && s.root !== n.id) A.push(H('button', { type: 'button', class: 's', onclick: () => { scope(card, undefined, n.id); showMap(card); } }, tr('Open this cluster')));
    if (d.kind === 'dc' && s.root !== n.id && d.name) A.push(H('button', { type: 'button', class: 's', onclick: () => { scope(card, undefined, n.id); showMap(card); } }, tr('Open this datacenter')));
    if (d.kind === 'vc' && m.map === 'nsx') A.push(H('button', { type: 'button', class: 's', onclick: () => { scope(card, { t: 'vc', vid: d.vc }); instCards(card, card._sum); showMap(card); } }, tr('Open the vCenter map')));
    if (n.go || /^gw:|^seg:|^lbs:/.test(n.id)) A.push(H('button', { type: 'button', class: 's', onclick: () => openNode(card, n, true) }, tr('Open')));
    const seen = (m.seen || {})[n.id];
    box.replaceChildren(H('div', { class: 'em-dh' }, H('b', {}, n.label), H('span', { class: 'mut' }, n.sub || ''), H('span', { class: 'grow' }), ...A),
      w.length ? H('ul', { class: 'em-why' }, ...w.map(z => H('li', { class: 'em-' + z.sev }, H('span', { class: 'em-wt' }, wtx(z)), H('small', {}, `${tr(SRC[z.src] || z.src)} · ${agoT(z.t)}`))))
        : H('p', { class: 'mut' }, tr(['hcl', 'dc'].includes(d.kind) ? (n.st === 'ok' ? 'No problem in the saved results for the hosts in it.' : 'See the hosts in it for the reasons.') : seen ? 'No problem in the saved results for this object.' : 'Not checked yet: there is no saved Health Check, usage or alarm result for this object.')));
  }
  function openNode(card, n, direct) {
    const s = card._s, d = n.data || {}, m = card._view || {};
    try {
      if (!direct) {      // 두 번 누르기: 묶음 단계는 한 단계 들어간다
        if (d.kind === 't0' && !m.full && s.root !== n.id) { scope(card, undefined, n.id); showMap(card); return; }
        if ((d.kind === 'hcl' || (d.kind === 'dc' && d.name)) && s.root !== n.id) { scope(card, undefined, n.id); showMap(card); return; }
        if (d.kind === 'vc' && m.map === 'nsx') { scope(card, { t: 'vc', vid: d.vc }); instCards(card, card._sum); showMap(card); return; }
      }
      if (n.go && idx[n.go]) return goObj(n.go);
      if (/^gw:/.test(n.id) && d.edges) { // 게이트웨이: Active Edge 의 SR 개체로
        const a = (d.edges.find(e => /active/i.test(e.ha)) || d.edges[0]); const e = a && idx[a.edge];
        const sr = e && Object.values(idx).find(x => x.kind === 'sr' && x.name === 'SR-' + d.name && x.edge === e.ip);
        if (sr) return goObj(sr.id);
      }
      if (/^seg:|^lbs:|^gw:/.test(n.id)) return go('inv');
    } catch (e) { }
  }
  // 타일 목록: 문제 먼저 · 이름 검색 · 상태 · 페이지. 행 = 지도에 놓기(경로와 함께), 머리 단추 = 지도에 펼치기(문제 먼저 40개까지)
  async function openList(card, tid, t) {
    const s = card._s, box = card._list; s.list = { tid, q: '', st: '', page: 0, t };
    box.hidden = false; await fillList(card);
    try { box.scrollIntoView({ block: 'nearest' }); } catch (e) { }
  }
  async function fillList(card) {
    const s = card._s, L = s.list, box = card._list; if (!L) return;
    let r;
    try { r = await api(`/api/envmap?view=kids&tile=${encodeURIComponent(L.tid)}&q=${encodeURIComponent(L.q)}&st=${L.st}&page=${L.page}&n=25&gen=${card._gen || ''}`); }
    catch (e) { box.replaceChildren(H('p', { class: 'mut' }, String(e.message || e))); return; }
    const t = r.tile || L.t || {}, pages = Math.max(1, Math.ceil(r.total / r.n)), vm = t.kind === 'vm', tid = L.tid.replace(/^(tile\|[^|]+\|.*)$/, '$1');
    const q = H('input', { type: 'search', class: 'em-lq', placeholder: tr(vm ? 'Name or IP' : 'Name, IP or subnet'), value: L.q, 'aria-label': tr('Search in this list') });
    let tmo = 0; q.oninput = () => { clearTimeout(tmo); tmo = setTimeout(() => { L.q = q.value; L.page = 0; fillList(card).then(() => { const e = box.querySelector('.em-lq'); if (e) { e.focus(); e.setSelectionRange(e.value.length, e.value.length); } }); }, 250); };
    const sel = H('select', { class: 'em-lst', 'aria-label': tr('State'), onchange: e => { L.st = e.target.value; L.page = 0; fillList(card); } },
      ...(vm ? [['', 'All'], ['on', 'Powered on'], ['off', 'Powered off']] : [['', 'All'], ['prob', 'Problems only'], ['bad', 'Critical'], ['warn', 'Warning'], ['unk', 'Unknown'], ['maint', 'Maintenance'], ['nc', 'Not checked yet'], ['ok', 'OK']]).map(([v, l]) => H('option', { value: v, selected: L.st === v }, tr(l))));
    const canOpen = !vm && /^tile\|(t1|seg|segg|lb|edge|host|t0|hcl|ecl|dc)\|/.test(L.tid), opened = s.open.has(L.tid);
    box.replaceChildren(
      H('div', { class: 'em-lh' }, H('b', {}, tileLabel({ kind: t.kind, n: t.n })), H('span', { class: 'mut' }, ' ' + (vm ? tileSub(t) : byText(r.by, ['bad', 'warn', 'unk', 'maint', 'nc', 'ok']))), H('span', { class: 'grow' }),
        canOpen ? H('button', { type: 'button', class: 's', onclick: () => { if (opened) s.open.delete(L.tid); else openTile(s, L.tid); showMap(card).then(() => fillList(card)); } }, tr(opened ? 'Fold on the map' : r.total > 40 || t.n > 40 ? 'Draw the first 40 on the map (problems first)' : 'Draw all on the map')) : null,
        H('button', { type: 'button', class: 'ib em-lx', 'aria-label': tr('Close'), title: tr('Close'), onclick: () => { box.hidden = true; s.list = null; } }, '×')),
      H('div', { class: 'em-lf' }, q, sel, H('span', { class: 'mut' }, tr(`${num(r.total)} found`))),
      r.rows.length ? H('ul', { class: 'em-ll' }, ...r.rows.map(z => H('li', {}, H('button', { type: 'button', class: 'em-lr', title: tr(vm ? 'Open this VM' : 'Show on the map with its path'), draggable: z.go ? 'true' : null,
        ondragstart: z.go ? (e => { try { const o = idx[z.go]; if (o && window.dragO) dragO(e, [o]); } catch (x) { } }) : null,
        onclick: () => vm ? pick(card, { vm: 1, name: z.name, go: z.go }) : goTo(card, { id: z.id, where: card._s.sel.t, key: card._s.sel.t === 'vc' ? card._s.sel.vid : card._s.sel.px, root: card._s.root }) },
        H('span', { class: 'stt ' + nst(z.st) }, H('i', { 'aria-hidden': 'true' }, z.st === 'ok' ? '✓' : z.st === 'unk' || z.st === 'nc' ? '?' : z.st === 'off' ? '–' : '!'), tr(SVW[z.st] || z.st)),
        H('b', { class: 'em-ln' }, z.name), H('span', { class: 'mut em-ls' }, rowSub(z)), z.why ? H('span', { class: 'em-lw' }, wtx({ text: z.why })) : null)))) : H('p', { class: 'mut' }, tr('Nothing matches.')),
      pages > 1 ? H('div', { class: 'em-lp' }, H('button', { type: 'button', class: 's', disabled: L.page <= 0, onclick: () => { L.page--; fillList(card); } }, tr('Previous')),
        H('span', { class: 'mut' }, `${num(L.page + 1)} / ${num(pages)}`), H('button', { type: 'button', class: 's', disabled: L.page >= pages - 1, onclick: () => { L.page++; fillList(card); } }, tr('Next'))) : null);
  }
  function rowSub(z) {      // 목록 한 줄의 둘째 칸: 서버가 준 수를 화면 언어로
    if (z.kind === 'hcl') return `${tr('Hosts')} ${num(z.n)} · NSX ${num(z.tn)}/${num(z.n)} · VM ${num(z.vms)}`;
    if (z.kind === 't0' || z.kind === 't1') return [z.sub, z.nseg != null ? `${tr('Segments')} ${num(z.nseg)}` : ''].filter(Boolean).join(' · ');
    return z.sub || '';
  }
  // 카드(NSX · vCenter)를 고르면: 그 장비가 지금 가진 열린 알람 전부(지금 읽음). NSX 는 OPEN · ACKNOWLEDGED, vCenter 는 빨강 · 노랑(모든 개체)
  const WSRC = { event: 'vCenter event', valarm: 'vCenter alarm', alarm: 'NSX alarm', link: 'Live link state', tnode: 'Edge transport node state', vcenter: 'vCenter host state', cluster: 'NSX Manager cluster', ha: 'Gateway HA state' };
  function alarmBox(card, src, key) {
    const box = H('div', { class: 'em-alb' }, H('p', { class: 'mut' }, tr('Loading')));
    const draw = async force => {
      let r; try { r = await alarmsGet(src, key, force); } catch (e) { box.replaceChildren(H('p', { class: 't-bad' }, String(e.message || e))); return; }
      const R = r.rows || [], sv = z => src === 'nsx' ? z.sev : z.st === 'red' ? 'bad' : 'warn';
      const head = H('div', { class: 'row', style: 'gap:10px;align-items:center;margin:4px 0 8px' }, H('b', {}, tr(src === 'nsx' ? `Open NSX alarms ${num(R.length)}` : `Triggered vCenter alarms ${num(R.length)}`)),
        H('span', { class: 'mut' }, `${tr('Read at')} ${new Date((r.t || 0) * 1000).toLocaleTimeString('sv-SE')}`), r.err ? H('span', { class: 't-bad' }, `${tr('Could not read')}: ${r.err}`) : null,
        H('button', { type: 'button', class: 's', onclick: () => draw(true) }, tr('Read again')));
      const th = src === 'nsx' ? ['Severity', 'Alarm', 'Object', 'Last reported', 'Status', 'Summary'] : ['Status', 'Alarm', 'Object', 'Triggered', 'Acknowledged', 'Description'];
      const tb = H('table', { class: 'tbl em-alt' }, H('thead', {}, H('tr', {}, ...th.map(h => H('th', {}, tr(h))))), H('tbody', {}, ...R.map(z => H('tr', {},
        H('td', {}, H('span', { class: 'em-' + sv(z) }, src === 'nsx' ? z.severity : (z.st === 'red' ? tr('Critical') : tr('Warning')))),
        H('td', {}, src === 'nsx' ? `${z.feat ? z.feat + ' · ' : ''}${z.ev}` : z.name),
        H('td', {}, src === 'nsx' ? (z.node_name || z.ent || '') : `${z.ename}${z.etype ? ' (' + z.etype + ')' : ''}`),
        H('td', {}, src === 'nsx' ? (z.t ? new Date(z.t * 1000).toLocaleString('sv-SE') : '') : (z.t || '').replace('T', ' ').slice(0, 19)),
        H('td', {}, src === 'nsx' ? z.st : (z.ack ? tr('Yes') : tr('No'))),
        H('td', { class: 'mut' }, src === 'nsx' ? z.sum : z.desc)))));
      // 알람은 아니지만 장비가 보고한 개체 문제(예: vCenter의 호스트 동기화 실패). Home 도넛 · 카드의 심각 · 경고 수와 같은 기준
      const an = new Set(R.map(z => src === 'nsx' ? (z.node_name || z.ent || '') : z.ename)),
        P = ((card._sum && card._sum.att) || []).filter(a => (a.st === 'bad' || a.st === 'warn') && (src === 'nsx' ? a.where === 'nsx' && (a.inst || '') === (key || '') : a.where === 'vc' && a.key === key) && !an.has(a.name));
      const pt = P.length ? [H('div', { class: 'row', style: 'gap:10px;align-items:center;margin:14px 0 8px' }, H('b', {}, tr(`Object problems reported by ${src === 'nsx' ? 'NSX' : 'vCenter'} ${num(P.length)}`)), H('span', { class: 'mut' }, tr('Not an alarm, but counted in the status above'))),
        H('div', { style: 'overflow-x:auto' }, H('table', { class: 'tbl em-alt' }, H('thead', {}, H('tr', {}, ...['Status', 'Object', 'Problem', 'Evidence', 'Reported'].map(h => H('th', {}, tr(h))))),
          H('tbody', {}, ...P.map(a => H('tr', {}, H('td', {}, H('span', { class: 'em-' + a.st }, tr(a.st === 'bad' ? 'Critical' : 'Warning'))), H('td', {}, a.name), H('td', { class: 'mut' }, a.why || ''), H('td', {}, tr(WSRC[a.wsrc] || a.wsrc || '')), H('td', {}, a.wt ? new Date(a.wt * 1000).toLocaleString('sv-SE') : '')))))) ] : [];
      box.replaceChildren(head, R.length ? H('div', { style: 'overflow-x:auto' }, tb) : H('p', { class: 'mut' }, tr(src === 'nsx' ? 'No open NSX alarms.' : 'No triggered vCenter alarms.')),
        ...pt);
    };
    draw(false); return box;
  }
  // 검색 결과 하나 → 그 개체 중심 토폴로지(NSX Topology 방식). VM 은 붙은 세그먼트가 있는 NSX 에서 VM → 세그먼트 → Tier-1 → Tier-0 → 물리. NSX 에 없으면 개체 화면
  async function pick(card, z) {
    const s = card._s;
    if (z.vm) {
      const nx = (card._sum && card._sum.cards || []).filter(c => c.type === 'nsx');
      for (const c of nx) { try { const m = await api(`/api/envmap?view=topo&nsx=${encodeURIComponent(c.px)}&root=${encodeURIComponent('vmn:' + z.name)}&gen=${card._gen || ''}`); if (m && !m.empty) { scope(card, { t: 'nsx', px: c.px }, 'vmn:' + z.name); s.home = false; instCards(card, card._sum); await showMap(card); return; } } catch (e) { } }
      if (z.go && idx[z.go]) { if (window.toastInfo) toastInfo(tr('This VM is not on an NSX segment. Its object page opens instead.')); goObj(z.go); }
      return;
    }
    if (z.where === 'nsx' && /^(gw|seg|lbs):/.test(z.id)) { scope(card, { t: 'nsx', px: z.key }, z.id); s.home = false; instCards(card, card._sum); await showMap(card); return; }
    if (z.go && typeof idx !== 'undefined' && idx[z.go]) { if (window.toastInfo) toastInfo(tr('The topology view starts from a VM, segment, Tier-1 or Tier-0. This object opens on its own page.')); goObj(z.go); return; }      /* Edge · 호스트 등: 토폴로지 시작점이 아니므로 개체 페이지로 */
    goTo(card, z);
  }
  // 검색 필터(NSX 토폴로지처럼): 맞은 개체 + 위 경로 + 바로 아래 + 서비스 라우터 Edge · 그 호스트만 그린다. 지운 뒤에는 전체 지도
  function fbar(card, m) {
    if (!card._fb) { card._fb = H('div', { class: 'em-fb', hidden: true }); card._body.before(card._fb); }
    const f = m && m.filter, b = card._fb, s = card._s;
    if (m && m.topo) { b.hidden = true; if (m.empty && card._qw) { const i = card._qw.querySelector('input'); if (i && document.activeElement !== i && !i.value) try { i.focus({ preventScroll: true }); } catch (e) { } } return; }
    if (!f && m && m.crumbs && !m.full && !s.root) { b.hidden = false; b.replaceChildren(H('span', { class: 'mut' }, tr('Large groups are folded into count tiles with their full counts. Search a Tier-0, Tier-1, segment, VM or IP to draw only the related objects.'))); return; }
    b.hidden = !f; if (!f) return;
    b.replaceChildren(H('b', {}, tr(`Showing only objects related to "${f.q}"`)), H('span', { class: 'mut' }, ' ' + tr(`${num(f.hit)} matches · ${num(f.shown)} objects on the map`) + (f.hit >= f.cap ? ' · ' + tr(`only the first ${num(f.cap)} matches. Type more to narrow`) : '')),
      H('button', { type: 'button', class: 's', onclick: () => { card._s.only = ''; showMap(card); } }, tr('Show the whole map')));
  }
  async function only(card, q) {
    q = (q || '').trim(); if (q.length < 2) return;
    const s = card._s; let sel = s.sel && s.sel.t === 'nsx' ? s.sel : null;
    if (!sel) { let r; try { r = await api(`/api/envmap?view=find&q=${encodeURIComponent(q)}&gen=${card._gen || ''}`); } catch (e) { return; }
      const z = (r.rows || []).find(x => x.where === 'nsx'); if (!z) { if (window.toastInfo) toastInfo(tr('No NSX object matches. VMs are found in the search list.')); return; } sel = { t: 'nsx', px: z.key }; }
    scope(card, sel); s.only = q; s.home = false; instCards(card, card._sum); await showMap(card);
  }
  // 검색(모든 인스턴스): 이름 · IP · 서브넷 · VM 이름. 결과를 누르면 그 개체가 있는 지도로, Enter · '관련 개체만' 은 지도를 걸러서
  const QK = { vm: 'VM', vnic: 'VM', edge: 'Edge', host: 'Host', t0: 'Tier-0', t1: 'Tier-1', seg: 'Segment', lb: 'Load balancer', mgr: 'NSX Manager', vc: 'vCenter', hcl: 'Cluster', dc: 'Datacenter', lif: 'Interface' };
  function searchBox(card) {
    const inp = H('input', { type: 'search', class: 'em-q', placeholder: tr('Search a VM, segment, Tier-1, Tier-0, Edge or IP. VMs, segments and gateways open as topology'), 'aria-label': tr('Find on the map') }), res = H('div', { class: 'em-qr', hidden: true, role: 'listbox' });
    let tmo = 0, seq = 0;
    const run = async () => {
      const q = inp.value.trim(), my = ++seq; if (q.length < 2) { res.hidden = true; return; }
      let r; try { r = await api(`/api/envmap?view=find&q=${encodeURIComponent(q)}&gen=${card._gen || ''}`); } catch (e) { return; }
      if (my !== seq) return;
      res.hidden = false;
      res.replaceChildren(...(r.rows.length ? r.rows.map(z => H('button', { type: 'button', class: 'em-qi', role: 'option', onclick: () => { res.hidden = true; pick(card, z); } },
        H('span', { class: 'stt ' + nst(z.st) }, H('i', { 'aria-hidden': 'true' }, z.st === 'ok' ? '✓' : z.st === 'unk' || z.st === 'nc' ? '?' : z.st === 'off' ? '–' : '!')), H('b', {}, z.name), H('span', { class: 'em-qk' }, tr(QK[z.kind] || (z.vm ? 'VM' : z.kind || ''))), H('span', { class: 'mut' }, [z.src, ...(z.path || [])].filter(x => x && String(x).trim()).join(' › ')))) : [H('p', { class: 'mut' }, tr('Nothing matches.'))]),
        r.total > r.rows.length ? H('p', { class: 'mut' }, tr(`${num(r.total)} found · type more to narrow`)) : null);
    };
    inp.oninput = () => { clearTimeout(tmo); tmo = setTimeout(run, 250); };
    inp.onkeydown = e => { if (e.key === 'Escape') { res.hidden = true; } if (e.key === 'Enter') { e.preventDefault(); const f = res.querySelector('.em-qi'); if (f && !res.hidden) f.click(); else { clearTimeout(tmo); run().then(() => { const g = res.querySelector('.em-qi'); if (g) g.click(); }); } } };
    inp.onblur = () => setTimeout(() => { if (!res.contains(document.activeElement)) res.hidden = true; }, 200);
    return H('div', { class: 'em-qw' }, inp, res);
  }
  function park(card) { const v = card._v; card._v = null; card._parked = true; if (v) { try { v.destroy(); } catch (e) { } } if (card._body) card._body.replaceChildren(H('p', { class: 'mut' }, tr('Loading'))); }
  window.vOver = async function () {
    const r = await V0.apply(this, arguments);
    try {
      if (page !== 'home' || !mainEl || mainEl.querySelector('.em-card')) return r;
      const tiles = mainEl.querySelector('.otiles'); if (!tiles) return r;
      const at = H('span', { class: 'mut em-at' }), bR = ibtn('ibRef', 'Refresh', async () => { bR.disabled = true; try { await load(card, alarmsOn, true); } finally { bR.disabled = false; } });
      const bA = H('button', { type: 'button', class: 's', onclick: async () => { bA.disabled = true; alarmsOn = true; try { await load(card, true, true); } finally { bA.disabled = false; } }, 'data-tip': tr('Reads the open alarms from NSX Manager once (one API call). Nothing else is read from devices.') }, tr('Read NSX alarms'));
      const card = H('section', { class: 'card em-card', 'aria-label': tr('Environment map') });
      card._s = { sel: null, root: '', open: new Set(), focus: [], home: false, list: null, attAll: false, cardN: CARD_PAGE };
      card._bA = bA; card._at = at; card._info = H('div', { class: 'em-info' }); card._cards = H('div', { class: 'em-insts', role: 'list' }); card._att = H('div', { class: 'em-attb', hidden: true });
      card._crumb = H('div', { class: 'em-crumb', role: 'navigation', 'aria-label': tr('Map level'), hidden: true }); card._body = H('div', { class: 'em-body' }); card._list = H('div', { class: 'em-list', hidden: true }); card._detail = H('div', { class: 'em-detail', hidden: true });
      card._map = H('div', { class: 'em-map' }, card._crumb, card._body, card._list, card._detail);
      card._qw = searchBox(card);      // 검색창은 하나: 지도 바로 위(빈 지도의 안내 자리)에 둔다
      card.append(H('div', { class: 'och' }, H('h2', {}, tr('Environment map')), H('span', { class: 'grow' }), at, bR, bA), card._info, card._cards, card._att, card._qw, card._map);
      // 지도 해제(QA PERF-02): 화면을 떠나 카드가 문서에서 빠지면 지도(SVG · 관찰자)를 없애고 자리 표시만 남긴다. 뒤로 가기로 다시 붙으면 그때 다시 그린다
      if (cur && cur !== card) park(cur);
      cur = card; tiles.after(card); load(card, alarmsOn);
      if (typeof IntersectionObserver === 'function') {
        const io = new IntersectionObserver(() => {
          if (!card.isConnected) { if (card._v) park(card); return; }
          if (card._parked) { if (cur && cur !== card) park(cur); cur = card; load(card, alarmsOn); }
        }, { rootMargin: '100000px' });
        io.observe(card);
      }
    } catch (e) { }
    return r;
  };
  // ── (옛 Home 확인 필요) 의 판정 근거(장비 호출 없음): 마지막으로 읽어 저장한 NSX 알람 · vCenter 문제 이벤트를 행으로 더하고, 근거마다 시점을 한 줄로
  const SNAP = { changes: 'Changes & Alarms', envmap: 'Environment map' }, OLD = 3600;
  let mapUnk = null, homeEmpty = null, homeBasis = null, ncGo = [];      // ncGo = 아직 점검하지 않은 장비 id(현황 점검 대상으로 미리 담는다)
  // 현황 점검으로 이동하면서 아직 점검하지 않은 장비를 대상으로 미리 담는다(한 번에 Edge 20 · 호스트 40, QA TP9-C4). 예약(시간 수집)은 operator 이상에게만 있으므로 문구도 권한에 맞춘다
  const hcLabel = () => { let op = false; try { op = can('operator'); } catch (e) { } return tr(op ? 'Run Health Check (or schedule it)' : 'Run Health Check'); };
  const hcGo = () => { try {
    // 지도의 미점검 장비 중 지금 인벤토리에 있고 현황 점검이 읽는 것만 고른다(현황 점검 화면도 같은 기준으로 거른다, app.js vHealth). QA C4
    const inv = ncGo.filter(i => idx[i] && !hcWhy(idx[i]));
    if (ncGo.length && !inv.length) { toast(tr('The map and the inventory are from different times, so no devices could be preselected — sync the inventory, then try again')); return; }      // 거른 뒤 0개일 때만: 빈 현황 점검 화면을 열지 않고 이유 · 조치를 알린다(일부라도 남으면 아래처럼 이동)
    const c = { edge: 0, host: 0 }, L = inv.filter(i => { const k = i.split(':')[0]; if (k === 'mgr') return true; c[k] = (c[k] || 0) + 1; return k === 'edge' ? c[k] <= 20 : c[k] <= 40; });
    if (L.length) { hlScope = ''; hlSel = L; } go('health'); } catch (e) { } };      // mapUnk = 지도에서 확인하지 못한 개체 수(홈 판정용, load 가 채운다), homeEmpty = 홈 '확인 필요' 빈 본문(지도를 읽은 뒤 다시 판정)
  const isOld = t => !t || Date.now() / 1e3 - t > OLD;
  // QA TP9-N10: '확인 필요' 에 표(다운 · 인증서 등)가 있으면 빈 본문(LHome.empty)이 그려지지 않으므로, 근거 줄 바로 아래에 Unknown 한 줄을 둔다
  //   읽기 실패(이유는 현황 점검) · 아직 점검하지 않음(회색, 현황 점검 실행). 빈 본문이 있으면 그쪽이 말하므로 두지 않는다
  const MAPG = ['nc', 'mu', 'me'];      // gaps() 4번째 칸: 지도에서 온 항목
  const ncLine = () => { try {
    const b = homeBasis; if (!b || !b.isConnected) return;
    const c = b.parentElement, old = c.querySelector(':scope > .hm-ncline'), hg = () => { try { go('health'); } catch (e) { } };
    if (c.querySelector('.hm-ncsum, .hm-gaps:not(.hm-more), .hm-empty') || !mapUnk || !(mapUnk.nc || mapUnk.unk || mapUnk.err)) { if (old) old.remove(); return; }
    const e = H('div', { class: 'hm-ncline', role: 'status' }, H('span', { class: 'stt unk' }, H('i', { 'aria-hidden': 'true' }, '?'), tr('Unknown')), ' · ',
      mapUnk.err ? [H('span', { class: 'hm-ncu' }, `${tr('The environment map could not be read, so objects not checked could not be counted')}: ${mapUnk.err}`), ' — ', H('button', { type: 'button', class: 'l', onclick: () => { try { go('home'); } catch (e) { } } }, tr('Refresh'))] : null,
      mapUnk.unk ? [H('span', { class: 'hm-ncu' }, `${tr('Could not be read (Unknown)')} ${mapUnk.unk.toLocaleString()}`), ' — ', H('button', { type: 'button', class: 'l', onclick: hg }, tr('Open Health Check to see which items and why')), mapUnk.nc ? ' · ' : null] : null,
      mapUnk.nc ? [H('span', { class: 'hm-ncn' }, `${tr('Not checked yet:')} ${mapUnk.nc.toLocaleString()}`), ' — ', H('button', { type: 'button', class: 'l em-nc-go', onclick: hcGo }, hcLabel())] : null);
    if (old) old.replaceWith(e); else b.after(e);
  } catch (e) { } };
  const OVL = ['alarm_service_overloaded', 'heavy_volume_of_alarms'], ovl = A => ((A && A.rows) || []).some(a => OVL.includes(a.et || String(a.ev || '').toLowerCase().replace(/[^a-z]+/g, '_').replace(/^_|_$/g, '')));
  const sttE = (s, l) => H('span', { class: 'stt ' + s }, H('i', {}, s === 'ok' ? '✓' : s === 'unk' ? '?' : '!'), tr(l));
  window.LHome = {
    map() { return mapUnk; },      // 지도에서 센 개수(Home 첫 화면 Unknown 요약 줄이 같은 수를 쓴다)
    att(L) {
      const R = [], A = L && L.alarms, E = L && L.events, cg = () => { try { go('chg'); } catch (e) { } };
      for (const a of (A && A.rows) || []) {
        const gw = (a.path || []).map(p => String(p).split('/').pop()).filter(Boolean), obj = gw.length ? `${gw.join(', ')}${a.node_name ? ` (${a.node_name})` : ''}` : a.node_name || a.ent || 'NSX';
        R.push([sttE(a.sev === 'bad' ? 'bad' : 'warn', a.sev === 'bad' ? 'Critical' : 'Warning'), obj, `${a.ev}${a.sum ? ' — ' + a.sum : ''}`, H('span', {}, `${tr('NSX alarm')} · ${agoT(A.t)}`), cg]);
      }
      for (const z of (E && E.rows) || []) R.push(Object.assign([z.sev === 'bad' ? sttE('bad', 'Critical') : z.sev === 'unk' ? sttE('unk', 'Unknown') : sttE('warn', 'Warning'), z.obj || 'vCenter', z.msg, H('span', {}, `${tr('vCenter event')} · ${agoT(z.t)}${z.why ? ' · ' + tr(z.why) + (z.since ? ' ' + agoT(z.since) + ' · ' + tr('Read alarms and events in Changes & Alarms with a longer period') : '') : z.old ? ' · ' + tr('no recovery event yet') : ''}`), cg], { inst: 'vc:' + (z.vc || '') }));      // 오래된 미해결 문제도 남긴다(QA ACC-06). 복구를 확인하지 못한 문제는 Unknown + 이유(QA UX5-01)
      return R.map((r, i) => [r, i]).sort((a, b) => (b[0][0].classList.contains('bad') - a[0][0].classList.contains('bad')) || a[1] - b[1]).map(z => z[0]);      // 심각 먼저, 그다음 원래 순서
    },
    // 확인 필요 표가 비었을 때의 본문(4상태 규칙): 읽지 않았거나 오래된 근거가 하나라도 있으면 '확인할 것 없음' 이라고 단정하지 않고
    // '일부를 확인하지 못했습니다' + 무엇을 · 할 일. 근거가 모두 1시간 안에 읽혔고 문제가 없을 때만 확인할 것 없음.
    gaps(L) {
      const G = [], H_ = L && L.health, A = L && L.alarms, E = L && L.events, cg = () => { try { go('chg'); } catch (e) { } }, hg = () => { try { go('health'); } catch (e) { } };
      let nsx = true, nvc = 0; try { nsx = !!((tree.mgr || []).length || (tree.edges || []).length); nvc = Object.keys(tree.vc || {}).length; } catch (e) { }
      const unk = H_ ? (H_.objs ? H_.objs.reduce((a, z) => a + z.items.filter(i => i.sev === 'unk').length, 0) : (H_.find || []).filter(f => f.sev === 'unk').length) : 0;
      const F_ = (L && L._fail) || {};      // 이 화면이 받지 못한 API(QA UX4-03)
      if (F_.last) G.push([`${tr('The saved results could not be read')}: ${tr(F_.last)}`, 'Reload this page', () => { try { go('home'); } catch (e) { } }]);
      if (F_.alerts) G.push([`${tr('Alert rule states could not be read')}: ${tr(F_.alerts)}`, 'Reload this page', () => { try { go('home'); } catch (e) { } }]);
      const objs = H_ && H_.objs;
      if (!H_) G.push(['No health check has run yet', 'Run a health check', hg]);
      else if (H_.cancelled) G.push(['The last health check was cancelled before it finished', 'Run a health check', hg]);      // QA UX4-02
      else if (objs && !objs.length) G.push(['The last health check checked no object', 'Run a health check', hg]);
      else if (objs && objs.every(z => (z.items || []).every(i => i.sev === 'skip'))) G.push(['Every item of the last health check was skipped (not applicable)', 'Run a health check', hg]);
      else if (isOld(L.health_t)) G.push([`${tr('The last health check ran')} ${agoT(L.health_t)}`, 'Run the health check again for the current state', hg]);
      if (H_ && H_.edges === 0 && H_.hosts === 0) G.push(['The last health check did not include any Edge or host', 'Run a health check that includes the Edges and hosts', hg]);      // QA SCN-09
      if (unk) G.push([`${tr('Items the last health check could not check')}: ${unk}`, 'Open Health Check to see which items and why', hg]);
      // 4상태 규칙: 지도에 Unknown 이 있으면 정상이라 하지 않는다. 읽기 실패(이유 · 할 일)와 아직 점검하지 않음(회색 한 줄, 4번째 칸 'nc')을 나눈다
      if (mapUnk && mapUnk.unk) G.push([`${tr('Objects in the environment map that could not be read (Unknown)')}: ${mapUnk.unk.toLocaleString()}`, 'Open Health Check to see which items and why', hg, 'mu']);
      if (mapUnk && mapUnk.nc) G.push([`${tr('Not checked yet:')} ${mapUnk.nc.toLocaleString()}`, hcLabel(), hcGo, 'nc']);
      if (mapUnk && mapUnk.err) G.push([`${tr('The environment map could not be read, so objects not checked could not be counted')}: ${mapUnk.err}`, 'Refresh', () => { try { go('home'); } catch (e) { } }, 'me']);      // QA TP9-N6
      if (nsx) {
        if (!A) G.push(['NSX alarms not read yet', 'Read alarms and events in Changes & Alarms', cg]);
        else if ((A.err || []).length) G.push([`${tr('NSX alarms could not be read from some NSX Managers')}: ${A.err.length}`, 'Read alarms and events in Changes & Alarms', cg]);
        else if (isOld(A.t)) G.push([`${tr('NSX alarms were read')} ${agoT(A.t)}`, 'Read alarms and events in Changes & Alarms', cg]);
        if (A && ovl(A)) G.push(['The NSX alarm service is overloaded, so new alarms are not in the alarm list. No open alarm does not mean normal', 'Read alarms and events in Changes & Alarms', cg]);
      }
      if (nvc) {
        if (!E || !E.vc) G.push(['vCenter events not read yet', 'Read alarms and events in Changes & Alarms', cg]);
        else if ((E.err || []).length) G.push([`${tr('vCenter events could not be read at the last try')}: ${tr(E.err[0])}`, 'Read alarms and events in Changes & Alarms', cg]);      // QA SCN-08
        else if (isOld(E.t)) G.push([`${tr('vCenter events were read')} ${agoT(E.t)}`, 'Read alarms and events in Changes & Alarms', cg]);
        if (E && E.vc && E.hole) G.push([`${tr('vCenter events between the last full read and this period could not be read to the end; problems in that time may be missing')}: ${agoT(E.hole[0])} – ${agoT(E.hole[1])}`, 'Read alarms and events in Changes & Alarms with a longer period', cg]);      // QA UX9-N1(b)
        if (E && E.vc && (E.cat || []).length) G.push([`${tr('vCenter event categories could not be read')}: ${E.cat.join(', ')} · ${tr('events without a severity were classified by their names only')}`, 'Read alarms and events in Changes & Alarms', cg]);      // QA UX5-03
      }
      return G;
    },
    // 확인 필요 표에 행이 있어도 확인하지 못한 근거는 표 아래에 함께 보인다(QA UX4-06)
    more(L) {
      const G = LHome.gaps(L).filter(g => !MAPG.includes(g[3])); if (!G.length) return null;      // 지도에서 온 항목(읽기 실패 · 아직 점검하지 않음 · 지도 못 읽음)은 근거 줄 아래 Unknown 한 줄(ncLine)이 지도를 읽은 뒤 최신으로 보인다
      return H('div', { class: 'hm-gaps hm-more', role: 'note' }, H('p', {}, H('span', { class: 'stt unk' }, H('i', { 'aria-hidden': 'true' }, '?'), tr('Unknown')), ' ', H('b', {}, tr('Also not checked')), H('span', { class: 'mut' }, ' · ' + tr('There may be more problems than the rows above.'))),
        H('ul', { class: 'hm-gl' }, ...G.map(([w, a, f]) => H('li', {}, H('span', {}, tr(w)), ' — ', H('button', { type: 'button', class: 'l', onclick: f }, tr(a))))));
    },
    empty(L) {
      const A_ = LHome.gaps(L), G = A_.filter(g => g[3] !== 'nc'), NC = A_.filter(g => g[3] === 'nc'), ncLi = ([w, a, f]) => H('li', { class: 'hm-nc' }, H('span', {}, tr(w)), ' — ', H('button', { type: 'button', class: 'l', onclick: f }, tr(a)));
      // 아직 점검하지 않은 개체만 남았으면: 정상 문구 대신 회색 한 줄(경보 아님) + 현황 점검 단추
      //   점검 결과가 0건이면 '문제 없음' 이 아니라 '결과 없음' 을 앞에 쓴다(결과가 1건 이상일 때만 'No problem in the saved results')
      // int UX4-02 'The last health check checked no object' 과 이 요약의 '점검 결과 없음 — N개 아직 점검하지 않음'은 같은 사실: 다른 틈이 없으면 요약 하나로(QA TP-1(a) 문구)
      if (NC.length && G.every(g => g[0] === 'The last health check checked no object')) {
        const H_ = L && L.health, nres = H_ ? (H_.objs ? H_.objs.reduce((a, z) => a + z.items.length, 0) : (H_.find || []).length + (H_.ok || []).length) : 0;
        // QA TP9-C2: 요약은 Unknown 계열(? 아이콘 · 'Not checked yet: N'), 정상 문구와 섞지 않는다. 점검 결과가 0건이면 '결과 없음'을 먼저
        const head = nres ? `${tr('Not checked yet:')} ${mapUnk.nc.toLocaleString()}` : tr(`No Health Check result yet — ${mapUnk.nc.toLocaleString()} objects not checked.`);
        const e = H('div', { class: 'hm-ncsum', role: 'status', 'data-res': String(nres), 'data-nc': String(mapUnk.nc) }, H('p', {}, H('span', { class: 'stt unk' }, H('i', { 'aria-hidden': 'true' }, '?'), tr('Unknown')), ' ', H('b', { class: 'hm-nch' }, head)), H('p', { class: 'hm-nca' }, ...NC.map(([w, a, f]) => H('button', { type: 'button', class: 'l', onclick: f }, tr(a))))); e._L = L; homeEmpty = e; return e;      // QA TP10-N2: 개수는 머리 한 번, 아래는 할 일만. data-nc = 같은 수(시험이 지도와 같은 개수인지 읽는 곳)
      }
      const r = G.length ? null : H('p', { class: 'mut hm-empty' }, tr('Nothing needs attention: no active alerts, no devices down, the last health check found no problems, and there is no open NSX alarm or unresolved vCenter problem event.'));
      const e = r || H('div', { class: 'hm-gaps', role: 'status' },
        H('p', {}, H('span', { class: 'stt unk' }, H('i', { 'aria-hidden': 'true' }, '?'), tr('Unknown')), ' ', H('b', {}, tr('Some things could not be checked')), H('span', { class: 'mut' }, ' · ' + tr('No active alert and no device down was found, but the results below are missing or old, so there may be problems not shown here.'))),
        H('ul', { class: 'hm-gl' }, ...G.map(([w, a, f]) => H('li', {}, H('span', {}, tr(w)), ' — ', H('button', { type: 'button', class: 'l', onclick: f }, tr(a)))), ...NC.map(ncLi)));
      e._L = L; homeEmpty = e;      // 지도를 읽은 뒤(load) 확인하지 못한 개체 수를 넣어 다시 판정한다
      return e;
    },
    basis(L) {
      const A = L && L.alarms, E = L && L.events, it = (k, t, x, warn) => H('span', { class: 'hm-b' + (warn ? ' hm-old' : '') }, H('b', {}, tr(k)), ` ${t}${x ? ' ' + x : ''}`);
      const P = [it('Alert rules', (L && L._fail && L._fail.alerts) ? tr('could not be read') : tr('now'), '', !!(L && L._fail && L._fail.alerts)), it('Last health check', agoT(L && L.health_t), '', isOld(L && L.health_t)),
        A ? ((A.err || []).length ? it('NSX alarms', tr('could not be read at the last try'), A.t ? `(${tr('last read')} ${agoT(A.t)})` : '', true) : it('NSX alarms', agoT(A.t), `(${tr(SNAP[A.src] || A.src)}, ${(A.rows || []).length} ${tr('open')})`, isOld(A.t))) : it('NSX alarms', tr('not read yet'), '', true),
        E ? ((E.err || []).length ? it('vCenter events', tr('could not be read at the last try'), E.t ? `(${tr('last read')} ${agoT(E.t)})` : '', true) : it('vCenter events', agoT(E.t), `(${tr('Changes & Alarms')})`, isOld(E.t))) : it('vCenter events', tr('not read yet'), '', true)];      // 읽기 실패를 '방금 읽음'으로 보이지 않는다(QA SCN-08)
      try { P.push(it('Inventory synced', agoT(tree.t), '', Date.now() / 1e3 - tree.t > 86400)); } catch (e) { }
      const stale = !A || !E || isOld(A.t) || isOld(E.t) || (A.err || []).length || (E.err || []).length;
      const el = H('div', { class: 'hm-basis', role: 'note' }, H('span', { class: 'hm-bl' }, tr('Based on')), ...P,
        stale ? H('button', { type: 'button', class: 'l', onclick: () => { try { go('chg'); } catch (e) { } } }, tr('Read alarms and events in Changes & Alarms')) : null);
      homeBasis = el; setTimeout(ncLine, 0);      // 화면이 표 또는 빈 본문을 붙인 뒤 판정(QA TP9-N10)
      return el;
    }
  };
  // ── 개체 화면 머리의 한 줄 판정(공통 함수 LVerdict). 근거는 /api/envmap 과 같다(장비 호출 없음, 30초 동안 한 번만 받는다).
  //   LVerdict.of(x, d) → {st, text, more, src, t}: 개체 x 의 판정. 지도에 없는 개체(SR · VM · LB …)는 게이트웨이 · 위 개체의 판정을 쓴다.
  //   LVerdict.el(x)    → 한 줄 요소(먼저 자리만 두고, 받으면 채운다). 다른 화면(Edge 토폴로지 · 흐름도 …)도 이 함수만 부르면 같은 말과 색이 된다.
  let vc = null;
  // 개체마다 필요한 근거만 받는다(view=verdict — 수천 개체의 전체 지도를 내려받지 않는다). 같은 개체는 30초 동안 한 번
  const vData = x => { const ids = vIds(x, {}), k = ids.join(',') + '|' + (x.kind === 'sr' ? x.name : '') + '|' + (x.kind === 'lb' ? x.name : '');
    if (vc && vc.k === k && Date.now() - vc.t < 30000) return vc.p;
    const p = api(`/api/envmap?view=verdict&ids=${encodeURIComponent(ids.join(','))}${x.kind === 'sr' ? '&sr=' + encodeURIComponent(x.name) : ''}${x.kind === 'lb' ? '&lb=' + encodeURIComponent(x.name) : ''}`).catch(() => null); vc = { k, t: Date.now(), p }; return p; };
  const VW = { ok: 'OK', bad: 'Critical', warn: 'Warning', unk: 'Unknown', maint: 'Maintenance' };
  function vIds(x, d) {
    const ids = [x.id];
    try {
      if (x.kind === 'sr') { const g = (d.gw || []).find(g => 'SR-' + g.name === x.name); if (g) ids.push(g.id); }
      if (x.kind === 'lb') { const l = (d.lbs || []).find(l => l.name === x.name); if (l) ids.push(l.id); }
      for (let y = x.up; y; y = y.up) ids.push(y.id);      // SR · LB · 인터페이스 → Edge, VM · vNIC → 호스트
    } catch (e) { }
    return ids;
  }
  const VCK = new Set(['host', 'vm', 'vnic', 'cluster', 'vc', 'ds']);
  function vFail(x, d) {
    const E = d.events, A = d.alarms || {};
    if (VCK.has(x.kind) && E && (E.err || []).length) return `Not confirmed: vCenter events could not be read at the last try (${E.err[0]})`;
    if (!VCK.has(x.kind) && (A.err || []).length) return `Not confirmed: NSX alarms could not be read at the last try (${A.err[0]})`;
    return '';
  }
  function vOf(x, d) {
    if (!d) return { st: 'unk', text: 'Could not read the saved results', more: 0 };
    const ids = vIds(x, d), W = [], AK = [];
    ids.forEach((i, k) => ((d.why || {})[i] || []).forEach(z => (z.sev === 'ack' ? AK : W).push({ ...z, own: k === 0, via: i })));      // 확인(Acknowledge)한 근거는 판정에서 빼고 따로 보인다
    const R = { bad: 3, warn: 2, maint: 1, unk: 1, ok: 0 }; W.sort((a, b) => (R[b.sev] || 0) - (R[a.sev] || 0) || (b.own - a.own) || ((b.t || 0) - (a.t || 0)));
    const top = W.find(z => z.sev === 'bad' || z.sev === 'warn') || W[0];
    if (!top) {      // 문제 근거가 없을 때: 이 개체(또는 위 개체)를 실제로 읽은 기록이 있어야 정상(QA FO-04)
      const k = ids.findIndex(i => (d.seen || {})[i]), sn = k >= 0 ? d.seen[ids[k]] : null;
      if (!sn && AK.length) return { st: 'ok', text: 'Only acknowledged problems remain', more: 0, acked: AK, basis: d };
      if (!sn) return { st: 'unk', text: 'Not checked yet: there is no saved Health Check, usage or alarm result for this object', more: 0, basis: d };
      const fe = vFail(x, d);      // 이 개체의 근거를 마지막에 읽지 못했으면 정상이라 하지 않는다(QA SCN-08)
      if (fe) return { st: 'unk', text: fe, more: 0, src: sn.src, t: sn.t, acked: AK, basis: d };
      return { st: 'ok', text: AK.length ? 'Only acknowledged problems remain' : 'No problem in the saved results', more: 0, src: AK.length && sn.src === 'alarms' ? 'alarms_ack' : sn.src, t: sn.t, acked: AK, basis: d };
    }
    const via = top.own ? '' : ((d.gw || []).find(g => g.id === top.via) || (typeof idx !== 'undefined' && idx[top.via]) || {}).name || '';
    return { st: top.sev, text: top.text, prev: top.prev, base: top.base, fail: top.fail, more: W.filter(z => z !== top && (z.sev === 'bad' || z.sev === 'warn')).length, src: top.src, t: top.t, k: top.k, aid: top.aid, obj: top.via, via, acked: AK, basis: d };
  }
  // 근거 행(알람 · 이벤트 · 링크)으로 가는 길: 변경 및 알람 화면을 그 문장 · 그 시각으로 걸러 연다
  const vGo = (v, x) => { const q = String(v.text || '').split(' — ')[0].split(' · ')[0].slice(0, 80), m = v.t ? Math.min(10080, Math.max(120, Math.ceil((Date.now() / 1000 - v.t) / 60) + 30)) : 120;
    window.CTX = { page: 'chg', obj: v.src === 'link' ? (x.name || '') : q, since: m }; if (typeof go === 'function') go('chg'); };
  const AKH = [[1, '1 hour'], [8, '8 hours'], [24, '24 hours'], [168, '7 days']];
  async function vAck(v, hours, why) { await api('/api/envmap/ack', { k: v.k, obj: v.obj || v.via || '', src: v.src || '', text: v.text || '', why, hours }); vc = null; }
  window.LVerdict = {
    of: vOf,
    el(x) {
      const box = H('div', { class: 'vd vd-unk', role: 'status', 'aria-live': 'polite' }, H('span', { class: 'mut' }, tr('Checking the saved results…')));
      vData(x).then(d => {
        const v = vOf(x, d), b = v.basis || {}, al = (b.alarms || {});
        if (v.st === 'ok') {      // QA UX7-N8: 판정은 그대로 두고, 같은 화면(탭 내용)에 Unknown 이 1건 이상 보이면 머리를 회색 ?로 낮춘다
          const host = box.parentNode, cnt = () => { if (!host) return 0; const g = new Set(); for (const e of host.querySelectorAll('.stt.unk, .b.unk')) { if (box.contains(e)) continue; let r = e; while (r && r !== host && r.tagName !== 'TR') r = r.parentNode; g.add(r && r.tagName === 'TR' ? r : e); } return g.size; };      // 표의 한 행(Gateway 하나)에 Unknown 칸이 여럿이어도 1건
          const mark = () => { const n = cnt(); if (n) { v.st = 'unk'; v.text = `No problem found in what was read · ${n} not read`; } else if (v.st === 'unk') { v.st = 'ok'; v.text = 'No problem in the saved results'; } };
          mark(); if (host && !box._unkObs) { let k = 0; box._unkObs = new MutationObserver(() => { if (!box.isConnected) { box._unkObs.disconnect(); return; } const was = v.st + v.text; mark(); if (v.st + v.text !== was && !k) { k = 1; requestAnimationFrame(() => { k = 0; paint(); }); } }); box._unkObs.observe(host, { childList: true, subtree: true }); }
        }
        const paint = () => {
        const ev = b.events, when = [`${tr('Last health check')} ${agoT(b.health_t)}`, (al.err || []).length ? tr('NSX alarms could not be read at the last try') : al.t ? `${tr('NSX alarms')} ${agoT(al.t)}` : tr('NSX alarms not read yet'), ev ? ((ev.err || []).length ? tr('vCenter events could not be read at the last try') : `${tr('vCenter events')} ${agoT(ev.t)}`) : ''].filter(Boolean).join(' · ');
        box.className = 'vd vd-' + v.st;
        box.replaceChildren(H('span', { class: 'stt ' + v.st }, H('i', {}, v.st === 'ok' ? '✓' : v.st === 'unk' ? '?' : '!'), tr(VW[v.st] || v.st)),
          H('span', { class: 'vd-t', title: wtx(v) }, wtx(v), v.via ? ` (${tr('Found on')}: ${v.via})` : '', ),
          v.more ? H('span', { class: 'vd-more', title: tr('Select Changes & Alarms above to see all of them') }, `${tr('More problems')} ${v.more}`) : null,
          v.src ? H('small', { class: 'mut' }, `${tr(SRC[v.src] || v.src)} · ${agoT(v.t)}`) : null,
          H('small', { class: 'mut vd-b' }, `${tr('Based on')}: ${when}`));
        const redo = () => { const nb = LVerdict.el(x); box.replaceWith(nb); };
        const act = H('span', { class: 'vd-act' }); let na = 0;
        if ((v.st === 'bad' || v.st === 'warn') && v.src && v.src !== 'ha' && ++na) act.append(H('button', { class: 'lnk', title: tr('Open Changes & Alarms filtered to this alarm or event'), onclick: () => vGo(v, x) }, tr(v.src === 'alarm' ? 'Open the alarm' : v.src === 'event' ? 'Open the event' : 'Open Changes & Alarms')));
        if ((v.st === 'bad' || v.st === 'warn') && v.k && typeof can === 'function' && can('operator', 'inventory') && ++na) act.append(H('button', { class: 'lnk', title: tr('Mark this problem as known in Lynceus. The device alarm itself is not changed'), onclick: () => {
          const why = H('input', { type: 'text', maxlength: 300, placeholder: tr('Reason (required)'), 'aria-label': tr('Reason') }), hs = H('select', { 'aria-label': tr('For') }, ...AKH.map(([h, l]) => H('option', { value: h }, tr(l)))), msg = H('small', { class: 't-bad' });
          const f = H('form', { class: 'vd-ackf', onsubmit: async e => { e.preventDefault(); if (!why.value.trim()) { msg.textContent = tr('Enter a reason'); return; } try { await vAck(v, +hs.value, why.value.trim()); redo(); } catch (er) { msg.textContent = er.message || String(er); } } },
            H('b', {}, tr('Acknowledge')), why, hs, H('button', { type: 'submit' }, tr('Save')), H('button', { type: 'button', onclick: () => f.remove() }, tr('Cancel')), msg,
            H('small', { class: 'mut' }, tr('Hidden from the colour and counts until it ends. NSX and vCenter are not changed.')));
          box.after(f); why.focus(); } }, tr('Acknowledge')));
        if (na) box.append(act);
        const AK = v.acked || [];
        if (AK.length) { const dt = H('details', { class: 'vd-ack' }, H('summary', {}, `${tr('Acknowledged')} ${AK.length}`),
          ...AK.map(z => H('div', { class: 'vd-ackr' }, H('span', {}, z.text), H('small', { class: 'mut' }, `${z.ack.who} · ${z.ack.why} · ${tr('until')} ${new Date(z.ack.until * 1000).toLocaleString()}`),
            typeof can === 'function' && can('operator', 'inventory') ? H('button', { class: 'lnk', onclick: async () => { try { await vAck(z, 0, ''); redo(); } catch (e) { } } }, tr('Remove')) : null)));
          box.append(dt); }
        };
        paint();
      });
      return box;
    }
  };
  window.LEnvMap = { toModel, fromView, get view() { return cur && cur._v; }, get data() { return last; } };
})();
