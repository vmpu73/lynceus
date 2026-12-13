'use strict';
/* 공통 그림 엔진 데모 · 시험 대상(tests/qa/test_topo_core.py). 로그인 없이 열린다: 가짜 데이터만 쓴다(장비 · API 호출 없음) */
(() => {
  const $ = (t, a, ...k) => { const e = document.createElement(t); Object.assign(e, a || {}); e.append(...k); return e; };
  const css = document.createElement('style'); css.textContent = 'body.tpd{margin:0;padding:16px 20px;background:var(--bg);color:var(--fg);font-family:var(--ff)}.tpd-h{display:flex;gap:14px;align-items:center;margin-bottom:10px}.tpd-h button{margin-left:6px}.tpd section{margin:0 0 22px}.tpd h2{font-size:15px;margin:0 0 6px}'; document.head.append(css);
  // 작은 환경: 실제 환경 지도와 같은 모양(관리 · 논리 · 전송 노드)
  function env(o) {
    o = Object.assign({ edges: 4, hosts: 8, t1: 3, seg: 5, badEdge: 1 }, o || {});
    const N = [], L = [], G = [{ id: 'mgrc', label: 'NSX Manager cluster 10.0.0.10', icon: 'mgr', mask: 'NSX' }, { id: 'ecl', label: 'Edge cluster ec-01', icon: 'edge' }, { id: 'hc', label: 'Cluster compute-01', icon: 'cluster' }];
    for (let i = 1; i <= 3; i++) N.push({ id: 'm' + i, label: 'nsx-0' + i, sub: '10.0.0.1' + i, icon: 'mgr', layer: 0, group: 'mgrc', mask: 'Manager' });
    N.push({ id: 'vc', label: 'vcenter01.example.com', sub: o.hosts + ' hosts', icon: 'vc', layer: 0, mask: 'vCenter' });
    N.push({ id: 't0', label: 'T0-core', sub: 'Active-Standby', icon: 't0', layer: 1, badges: [{ t: 'T0', st: 'ac' }] });
    for (let i = 1; i <= o.t1; i++) { N.push({ id: 't1-' + i, label: 'T1-app' + i, sub: 'Active-Standby', icon: 't1', layer: 2, badges: [{ t: 'T1', st: 'ac' }].concat(i === 1 ? [{ t: 'LB', st: 'ac' }] : []) }); L.push({ a: 't1-' + i, b: 't0', st: 'ac' }); G.push({ id: 'sg' + i, label: 'Segments of T1-app' + i, icon: 'seg' });
      for (let j = 1; j <= o.seg; j++) { N.push({ id: `s${i}-${j}`, label: `seg-${i}-${j}`, sub: `10.${10 + i}.${j}.1/24`, icon: 'seg', layer: 3, group: 'sg' + i, badges: [{ t: String(j * 3), st: 'idle' }] }); L.push({ a: `s${i}-${j}`, b: 't1-' + i, kind: 'seg' }); } }
    N.push({ id: 'lb', label: 'lb-web', sub: '3 virtual servers · 2 on', icon: 'lb', layer: 3 }); L.push({ a: 'lb', b: 't1-1', style: 'dash', st: 'ac' });
    for (let i = 1; i <= o.edges; i++) { const bad = i === o.badEdge; N.push({ id: 'e' + i, label: 'edge-0' + i, sub: '10.0.1.' + i + ' · Medium VM', icon: 'edge', layer: 4, group: 'ecl', go: null, st: bad ? 'bad' : 'ok', mask: 'Edge', bar: { v: bad ? 97 : 30 + i * 9, max: 100, st: bad ? 'bad' : 'ok' }, badges: [{ t: i % 2 ? 'A 2' : 'S 2', st: i % 2 ? 'ok' : 'idle' }], tip: [['Busiest core', (bad ? 97 : 30 + i * 9) + ' %']] });
      L.push({ a: 't0', b: 'e' + i, style: i % 2 ? 'solid' : 'dash', kind: 'place', faint: true }); }
    for (let i = 1; i <= o.hosts; i++) { N.push({ id: 'h' + i, label: `esx-${String(i).padStart(2, '0')}.example.com`, sub: '10.0.2.' + i, icon: 'host', layer: 5, group: 'hc', st: i === 3 ? 'warn' : i === 5 ? 'maint' : 'ok', mask: 'Host', bar: { v: 20 + i * 7 % 70, max: 100 } }); }
    L.push({ a: 'e1', b: 'h1', style: 'dot', faint: true }); L.push({ a: 'e2', b: 'h2', style: 'dot', faint: true });
    return { bands: [{ id: 'm', label: 'Management', from: 0, to: 0 }, { id: 'l', label: 'Logical network', from: 1, to: 3 }, { id: 't', label: 'Transport nodes', from: 4, to: 5 }], groups: G, nodes: N, links: L,
      legend: [{ st: 'bad', label: 'Critical' }, { st: 'warn', label: 'Warning' }, { st: 'maint', label: 'Maintenance' }, { style: 'solid', lst: 'ac', label: 'Tier-1 to Tier-0' }, { style: 'dash', label: 'Service router (Standby: dashed)' }], meta: { title: 'Environment map (demo)', target: 'NSX 10.0.0.10', t: Date.now() / 1e3 - 60 } };
  }
  // 큰 그림: 노드 n · 링크 m (성능 시험)
  function big(n, m) {
    const N = [], L = [], G = [], layers = 6, per = Math.ceil(n / layers);
    for (let g = 0; g < 30; g++) G.push({ id: 'g' + g, label: 'Group ' + g, icon: 'cluster' });
    for (let i = 0; i < n; i++) N.push({ id: 'n' + i, label: 'node-' + i, sub: '10.' + (i >> 8) + '.' + (i & 255) + '.1', icon: ['t0', 't1', 'seg', 'edge', 'host', 'vm'][Math.floor(i / per)], layer: Math.floor(i / per), group: 'g' + (i % 30), st: i % 97 === 0 ? 'bad' : i % 41 === 0 ? 'warn' : 'ok' });
    let s = 7; const rnd = () => (s = (s * 1103515245 + 12345) % 2147483648) / 2147483648;
    for (let j = 0; j < m; j++) { const a = Math.floor(rnd() * n), b = Math.floor(rnd() * n); if (a !== b) L.push({ a: 'n' + a, b: 'n' + b, faint: true }); }
    return { groups: G, nodes: N, links: L, meta: { title: 'Scale test', target: `${n} nodes` } };
  }
  const ctl = document.getElementById('tpd-ctl'), main = document.getElementById('tpd-main'), V = {};
  const sec = (id, title, model, opts) => { const s = $('section', { className: 'tpd-s', id: 'sec-' + id }, $('h2', {}, title)); main.append(s); V[id] = LTopo.create(s, Object.assign({ key: id, screen: 'demo-' + id, height: 460, onSelect: n => { window.lastSel = n && n.id; }, onOpen: n => { window.lastOpen = n && n.id; } }, opts || {})); V[id].set(model); };
  sec('env', 'Layers (environment map)', env(), {});
  sec('cols', 'Columns (host network)', { groups: [{ id: 'vds', label: 'vds-01 (MTU 9000)', icon: 'nic' }, { id: 'vmk', label: 'VMkernel', icon: 'nic' }, { id: 'pn', label: 'Physical NICs', icon: 'nic' }], nodes: [['vmk0', 'vmk', 'Management 10.0.2.1'], ['vmk1', 'vmk', 'vMotion 10.0.3.1'], ['vmk10', 'vmk', 'TEP 10.0.4.1'], ['up1', 'vds', 'uplink1 → vmnic0'], ['up2', 'vds', 'uplink2 → vmnic1'], ['vmnic0', 'pn', '25 Gb/s up'], ['vmnic1', 'pn', 'Down']].map(([id, g, sub], i) => ({ id, label: id, sub, group: g, icon: 'nic', order: i, st: id === 'vmnic1' ? 'bad' : 'ok' })), links: [{ a: 'vmk10', b: 'up1' }, { a: 'vmk10', b: 'up2', style: 'dash' }, { a: 'up1', b: 'vmnic0' }, { a: 'up2', b: 'vmnic1', st: 'bad' }] }, { layout: 'columns', height: 320 });
  sec('ring', 'Ring (TEP tunnel mesh)', { nodes: Array.from({ length: 8 }, (_, i) => ({ id: 't' + i, label: (i < 2 ? 'edge0' : 'esx0') + (i + 1), sub: 'TEP 10.0.4.' + (i + 1), icon: i < 2 ? 'edge' : 'host', st: i === 6 ? 'bad' : 'ok' })), links: Array.from({ length: 8 }, (_, i) => Array.from({ length: 8 }, (_, j) => j > i ? { a: 't' + i, b: 't' + j, st: i === 6 || j === 6 ? 'bad' : 'ok', style: i === 6 || j === 6 ? 'dash' : 'solid', chain: false } : null)).flat().filter(Boolean) }, { layout: 'ring', height: 460 });
  sec('grid', 'Grid (many objects at a glance)', { nodes: Array.from({ length: 24 }, (_, i) => ({ id: 'v' + i, label: 'vm-' + i, sub: '10.0.1.' + i, icon: 'vm', st: i === 4 ? 'bad' : i === 9 ? 'warn' : i === 11 ? 'off' : 'ok' })) }, { layout: 'grid', height: 300, minimap: false });
  for (const [t, f] of [['Light', () => document.documentElement.dataset.theme = 'light'], ['Dark', () => document.documentElement.dataset.theme = 'dark'], ['Change Edge 2', () => { const m = env({ badEdge: 2 }); V.env.update(m); }], ['Collapse hosts', () => V.env.toggle('hc')]]) ctl.append($('button', { className: 's', onclick: f }, t));
  window.DEMO = { V, env, big, LTopo };
})();
