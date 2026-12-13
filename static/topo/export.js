'use strict';
/* Lynceus 그림 내보내기 LExport (static/topo/export.js) — 모든 그림 · 차트가 같은 단추 · 같은 창으로 PNG · JPEG · SVG 를 만든다.
 * 외부 라이브러리 없이 브라우저 내장 기능만: SVG 직렬화(계산된 스타일을 요소마다 적어 넣음 + 글꼴을 data: 로 넣음) → Image → canvas → toBlob.
 *
 *   LExport.button(getTarget)          → 도구줄에 넣을 단추(같은 아이콘 · 같은 창). getTarget() 은 아래 대상 하나를 돌려준다
 *   LExport.dialog(target)             → 내보내기 창 열기
 *   LExport.render(target, opts)       → Promise<{blob, name, w, h, svg}> (내려받지 않음 — 시험 · 다른 기능용)
 *   LExport.save(target, opts)         → render 후 내려받기
 *   대상(target):
 *     LTopo 보기(v)                                    공통 엔진 그림(환경 지도 · 배치도 · 구성도). v.opts.screen · v._model().meta 를 머리글에 쓴다
 *     {kind:'svg', el: <svg>, meta}                   흐름도(flow.js) 등 SVG 그림
 *     {kind:'canvas', el: 차트 칸(.lchart 등), meta}    LChart 차트: 칸 안 canvas 를 겹쳐 그린다(밝은 테마 요청이면 테마를 잠깐 바꿔 다시 그리게 한 뒤 읽는다)
 *     {kind:'html', el: 요소, meta}                     HTML 로 그린 그림(격자 + SVG 덮개 등): foreignObject 로 감싼다
 *     meta = {screen, title, target, t(값 시점, 초), legend:[{st|style, label}], names:[가릴 이름 …]}
 *   opts = {fmt:'png'|'jpeg'|'svg', scale:1|2|3, area:'all'|'view', theme:'light'|'screen', title, info, legend, brand, transparent, mask}
 * 파일 이름: lynceus-<화면>-<대상>-<YYYYMMDD-HHMMSS>.<확장자> (가리기를 켜면 대상은 'masked')
 */
(() => {
  const NS = 'http://www.w3.org/2000/svg', XL = 'http://www.w3.org/1999/xlink';
  const tr = s => { try { return typeof T === 'function' ? T(s) : s; } catch (e) { return s; } };
  const SV = (t, a, ...k) => { const e = document.createElementNS(NS, t); for (const q in a || {}) if (a[q] != null && a[q] !== false) e.setAttribute(q, a[q]); for (const c of k.flat(3)) if (c != null && c !== false) e.append(typeof c === 'string' || typeof c === 'number' ? document.createTextNode(String(c)) : c); return e; };
  const H = (t, a, ...k) => { const e = document.createElement(t); for (const q in a || {}) { const v = a[q]; if (v == null || v === false) continue; if (q.startsWith('on')) e[q] = v; else if (q === 'class') e.className = v; else e.setAttribute(q, v === true ? '' : v); } for (const c of k.flat(3)) if (c != null && c !== false) e.append(typeof c === 'string' ? document.createTextNode(c) : c); return e; };
  const PROPS = ['fill', 'fill-opacity', 'stroke', 'stroke-width', 'stroke-dasharray', 'stroke-linecap', 'stroke-linejoin', 'stroke-opacity', 'opacity', 'font-family', 'font-size', 'font-weight', 'letter-spacing', 'text-transform', 'visibility', 'filter', 'paint-order'];
  const DEF = { fmt: 'png', scale: 2, area: 'all', theme: 'light', title: true, info: true, legend: true, brand: true, transparent: false, mask: false };
  const lsGet = () => { try { return Object.assign({}, DEF, JSON.parse(localStorage.getItem('lx-export') || '{}')); } catch (e) { return Object.assign({}, DEF); } };
  const lsSet = o => { try { localStorage.setItem('lx-export', JSON.stringify(o)); } catch (e) { } };

  /* ----- 테마: 요청한 테마로 잠깐 바꿔 계산된 스타일을 읽고 바로 되돌린다(같은 작업 안이라 화면에 그려지지 않는다) ----- */
  function withTheme(theme, fn) {
    const de = document.documentElement, old = de.getAttribute('data-theme');
    if (theme !== 'light' && theme !== 'dark') return fn();
    de.setAttribute('data-theme', theme);
    try { return fn(); } finally { if (old == null) de.removeAttribute('data-theme'); else de.setAttribute('data-theme', old); }
  }
  // 살아 있는 요소와 복제 요소를 같은 순서로 걸으며 계산된 스타일을 style 속성으로 적는다
  function inline(live, clone) {
    const a = [live, ...live.querySelectorAll('*')], b = [clone, ...clone.querySelectorAll('*')];
    for (let i = 0; i < a.length && i < b.length; i++) {
      const el = a[i], cl = b[i]; if (!(el instanceof Element)) continue;
      const cs = getComputedStyle(el), st = [];
      for (const at of [...cl.attributes]) if (/^(aria-|data-|role$|tabindex$|class$|draggable$)/.test(at.name)) cl.removeAttribute(at.name);
      if (cs.display === 'none') { cl.setAttribute('display', 'none'); continue; }
      if (el instanceof SVGElement) { for (const p of PROPS) { const v = cs.getPropertyValue(p); if (v && v !== 'normal' && v !== 'none' || p === 'fill' || p === 'stroke') st.push(p + ':' + v); } }
      else for (let j = 0; j < cs.length; j++) { const p = cs[j]; if (/^(transition|animation|cursor|pointer-events|will-change|caret|outline)/.test(p)) continue; st.push(p + ':' + cs.getPropertyValue(p)); }
      cl.setAttribute('style', st.join(';')); cl.removeAttribute('class');
      if (el.tagName === 'text' && el.closest && el.closest('.tp-ic')) cl.setAttribute('data-lx-ic', '1');      // 기호 안 글자(VIP 등): 아래 글자 크기 규칙에서 따로 다룬다
      if (cl.getAttribute('tabindex') != null) cl.removeAttribute('tabindex');
    }
  }
  /* ----- 글꼴: 화면이 쓰는 글꼴 파일을 data: 로 넣는다(내보낸 파일을 다른 PC 에서 열어도 글자가 같다) ----- */
  const FONT = new Map();
  async function fontCss(text, weights) {
    const want = [], han = /[가-힣ㄱ-ㅎ]/.test(text);
    for (const r of [...document.styleSheets].flatMap(s => { try { return [...s.cssRules]; } catch (e) { return []; } })) {
      if (!(r instanceof CSSFontFaceRule)) continue;
      const fam = r.style.getPropertyValue('font-family').replace(/["']/g, '').trim(), w = r.style.getPropertyValue('font-weight') || '400';
      if (fam === 'VO' && !han) continue; if (fam !== 'Clarity City' && fam !== 'VO') continue;
      const ws = w.split(/\s+/).map(Number); if (!weights.some(x => ws.length > 1 ? x >= ws[0] && x <= ws[1] : Math.abs(x - ws[0]) < 50)) continue;
      const m = /url\(["']?([^"')]+)["']?\)/.exec(r.style.getPropertyValue('src')); if (!m) continue;
      want.push({ fam, w, url: new URL(m[1], r.parentStyleSheet && r.parentStyleSheet.href || location.href).href });
    }
    const css = [];
    for (const f of want) {
      if (!FONT.has(f.url)) FONT.set(f.url, fetch(f.url).then(r => r.ok ? r.blob() : null).then(b => b && new Promise(ok => { const fr = new FileReader(); fr.onload = () => ok(fr.result); fr.readAsDataURL(b); })).catch(() => null));
      const d = await FONT.get(f.url); if (d) css.push(`@font-face{font-family:"${f.fam}";src:url(${d}) format("woff2");font-weight:${f.w}}`);
    }
    return css.join('');
  }
  /* ----- 가리기: IP 주소 → ***.***.***.***, 이름 → 종류-번호(같은 그림 안에서 같은 이름은 같은 별칭) ----- */
  function masker(names) {
    const A = new Map(), cnt = {};
    for (const [n, kind] of names) { if (!n || A.has(n)) continue; const k = kind || 'Object'; cnt[k] = (cnt[k] || 0) + 1; A.set(n, `${k}-${cnt[k]}`); }
    const keys = [...A.keys()].sort((a, b) => b.length - a.length).map(s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
    const re = keys.length ? new RegExp(keys.join('|'), 'g') : null;
    return s => { let o = String(s); if (re) o = o.replace(re, m => A.get(m)); o = o.replace(/\b\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?\b/g, '***.***.***.***'); o = o.replace(/\b[a-z0-9-]+(\.[a-z0-9-]+){2,}\b/gi, m => /^\*/.test(m) ? m : 'host.masked'); return o; };
  }
  /* ----- 내보낸 그림의 글자는 모두 14 px 이상(QA TP-3) — 화면 크기와 무관하고 PNG 배율(1x · 2x · 3x)과도 무관하다 -----
   * 그림 본문(복제본)의 좌표 · 크기 · 선 굵기 · 글자 크기를 같은 비율 F 로 실제 값으로 키운다(transform 으로 늘이지 않는다). 모든 것이 같은 비율로 커지므로
   * 화면에서 겹치지 않던 이름 · 배지 · 상자는 내보낸 그림에서도 겹치지 않는다. F = 14 / (본문에서 가장 작은 글자). 기호 안 글자(VIP 등)는
   * 기호보다 클 수 없어 14 px 가 안 되면 내보낸 그림에서 뺀다(노드 이름 · 부제가 같은 뜻을 적는다) */
  const MINPX = 14;
  const NUMRE = /-?(?:\d+\.?\d*|\.\d+)(?:e[-+]?\d+)?/gi;
  const sc = (v, F) => { const n = +v; return String(Math.round(n * F * 1000) / 1000); };
  function scalePath(d, F) {
    let out = '', i = 0, cmd = '', k = 0;
    const num = () => { const m = /^[\s,]*(-?(?:\d+\.?\d*|\.\d+)(?:e[-+]?\d+)?)/i.exec(d.slice(i)); if (!m) return null; i += m[0].length; return m[1]; };
    const flag = () => { const m = /^[\s,]*([01])/.exec(d.slice(i)); if (!m) return null; i += m[0].length; return m[1]; };
    while (i < d.length) {
      const c = /^[\s,]*([MmLlHhVvCcSsQqTtAaZz])/.exec(d.slice(i));
      if (c) { cmd = c[1]; k = 0; i += c[0].length; out += cmd; if (/[Zz]/.test(cmd)) continue; }
      else if (!cmd) break;
      if (/[Aa]/.test(cmd)) {      // rx ry 회전 큰호 방향 x y: 회전 · 깃발은 그대로
        const a = [num(), num(), num(), flag(), flag(), num(), num()]; if (a.some(z => z == null)) break;
        out += ` ${sc(a[0], F)} ${sc(a[1], F)} ${a[2]} ${a[3]} ${a[4]} ${sc(a[5], F)} ${sc(a[6], F)}`;
      } else { const n = num(); if (n == null) { if (/^\s*$/.test(d.slice(i))) break; i++; continue; } out += (k++ ? ' ' : '') + sc(n, F); }
    }
    return out;
  }
  function scaleTf(t, F) {
    return t.replace(/(translate|matrix|rotate)\(([^)]*)\)/g, (m, f, a) => {
      const v = a.split(/[\s,]+/).filter(Boolean);
      if (f === 'translate') return `translate(${v.map(x => sc(x, F)).join(',')})`;
      if (f === 'matrix' && v.length === 6) return `matrix(${v.slice(0, 4).join(',')},${sc(v[4], F)},${sc(v[5], F)})`;
      if (f === 'rotate' && v.length === 3) return `rotate(${v[0]},${sc(v[1], F)},${sc(v[2], F)})`;
      return m;
    });
  }
  const GEO = ['x', 'y', 'x1', 'y1', 'x2', 'y2', 'cx', 'cy', 'r', 'rx', 'ry', 'width', 'height', 'dx', 'dy'];
  const SPX = /^(font-size|stroke-width|stroke-dasharray|stroke-dashoffset|letter-spacing|filter|r|rx|ry)$/;
  function scaleTree(el, F) {
    for (const a of GEO) { const v = el.getAttribute(a); if (v != null && v !== '' && !/%/.test(v)) el.setAttribute(a, v.replace(NUMRE, z => sc(z, F))); }
    const d = el.getAttribute('d'); if (d) el.setAttribute('d', scalePath(d, F));
    const pt = el.getAttribute('points'); if (pt) el.setAttribute('points', pt.replace(NUMRE, z => sc(z, F)));
    const t = el.getAttribute('transform'); if (t) el.setAttribute('transform', scaleTf(t, F));
    const st = el.getAttribute('style');
    if (st) el.setAttribute('style', st.split(';').map(kv => { const i = kv.indexOf(':'); if (i < 0) return kv; const k = kv.slice(0, i).trim(), v = kv.slice(i + 1); if (!SPX.test(k)) return kv;
      return k + ':' + (k === 'stroke-dasharray' ? v.replace(NUMRE, z => sc(z, F)) : v.replace(/(-?(?:\d+\.?\d*|\.\d+))px/g, (m, z) => sc(z, F) + 'px')); }).join(';'));
    if (el.tagName === 'svg' && el.parentNode || el.tagName === 'foreignObject' || el.tagName === 'marker') return;      // 안쪽 viewBox 가 비율을 이미 맞춘다
    for (const c of el.children) scaleTree(c, F);
  }
  // 글자마다 실제 크기(style 의 font-size × 위 transform 의 scale)
  function texts(root) {
    const R = [], fs = e => { for (let y = e; y && y !== root.parentNode; y = y.parentElement) { const m = /font-size:\s*([\d.]+)px/.exec(y.getAttribute('style') || ''); if (m) return +m[1]; } return 16; };
    const k = e => { let z = 1; for (let y = e.parentElement; y && y !== root.parentNode; y = y.parentElement) { const t = y.getAttribute('transform') || ''; for (const m of t.matchAll(/scale\(([^)]*)\)/g)) z *= +m[1].split(/[\s,]+/)[0] || 1; } return z; };
    for (const e of root.querySelectorAll('text,tspan')) { if (e.tagName === 'text' && !e.textContent.trim()) continue; if (/display:\s*none/.test(e.getAttribute('style') || '') || e.getAttribute('display') === 'none') continue; R.push({ e, px: fs(e) * k(e), ic: e.getAttribute('data-lx-ic') === '1', k: k(e) }); }
    return R;
  }
  function minText(root) {
    const T = texts(root).filter(t => !t.ic), m = T.length ? Math.min(...T.map(t => t.px)) : MINPX, F = m < MINPX ? Math.ceil(MINPX / m * 1000) / 1000 : 1;
    if (F > 1) scaleTree(root, F);
    for (const t of texts(root)) { if (t.px >= MINPX - .01) continue; if (t.ic) t.e.setAttribute('display', 'none'); else t.e.setAttribute('style', (t.e.getAttribute('style') || '').replace(/font-size:[^;]*;?/g, '') + `;font-size:${Math.ceil(MINPX / t.k * 100) / 100}px`); }
    for (const e of root.querySelectorAll('[data-lx-ic]')) e.removeAttribute('data-lx-ic');
    return F;
  }
  const pad = n => String(n).padStart(2, '0');
  const stamp = d => `${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}-${pad(d.getHours())}${pad(d.getMinutes())}${pad(d.getSeconds())}`;
  const when = d => { const o = -d.getTimezoneOffset(), z = `UTC${o >= 0 ? '+' : '-'}${pad(Math.floor(Math.abs(o) / 60))}:${pad(Math.abs(o) % 60)}`; let tz = ''; try { tz = Intl.DateTimeFormat().resolvedOptions().timeZone || ''; } catch (e) { } return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())} ${z}${tz ? ' (' + tz + ')' : ''}`; };
  const safe = s => String(s || '').trim().replace(/[\\/:*?"<>|\s]+/g, '_').replace(/[^\w가-힣.-]/g, '').slice(0, 60) || 'view';

  /* ----- 대상 → {body:<g>, w, h, meta, names} (테마를 바꾼 상태에서 부른다) ----- */
  function bodyTopo(v, o) {
    const svg = v._svg(), world = v._world(), sz = v._size(), m = v._model() || {};
    // 화면 상태(멀리서 보기 · 마우스 올림 흐림 · 선택 · 갱신 고리)는 내보낸 그림에 남기지 않는다
    const keep = ['tp-far', 'tp-hl'].filter(c => v.el.classList.contains(c)); v.el.classList.remove(...keep); v.el.classList.add('tp-exp');
    const marks = [...world.querySelectorAll('.tp-sel,.tp-chg,.tp-new,.tp-on')].map(e => [e, [...e.classList].filter(c => /^tp-(sel|chg|new|on)$/.test(c))]); marks.forEach(([e, c]) => e.classList.remove(...c));
    const cl = world.cloneNode(true); try { inline(world, cl); } finally { v.el.classList.remove('tp-exp'); v.el.classList.add(...keep); marks.forEach(([e, c]) => e.classList.add(...c)); } cl.removeAttribute('transform');
    let x = 0, y = 0, w = sz.W, h = sz.H;
    if (o.area === 'view') { x = -sz.x / sz.k; y = -sz.y / sz.k; w = sz.vw / sz.k; h = sz.vh / sz.k; }
    const defs = svg.querySelector('defs');
    const g = SV('svg', { x: 0, y: 0, width: w, height: h, viewBox: `${x} ${y} ${w} ${h}`, overflow: 'hidden' }, defs ? defs.cloneNode(true) : null, cl);
    const names = (v._nodes() || []).filter(n => n.mask).map(n => [String(n.label), n.mask]).concat((m.groups || []).filter(z => z.mask).map(z => [String(z.label), z.mask]));
    // 엔진은 긴 이름을 '…' 로 줄여 그린다: 가리기는 노드마다 별칭으로 바꾼다
    if (o.mask) { const mk = masker(names), live = [...world.querySelectorAll('.tp-n')], cn = [...cl.querySelectorAll(':scope > .tp-nodes > g, :scope > g:nth-child(4) > g')]; const byId = new Map((v._nodes() || []).map(n => [n.id, n]));
      live.forEach((e, i) => { const n = byId.get(e.dataset.id), c = cn[i]; if (!n || !n.mask || !c) return;
        // 풍부한 노드(bands)는 제목이 여러 줄(.tp-rt)일 수 있다: 첫 줄에 별칭, 나머지 줄은 지운다
        const rt = [...c.querySelectorAll('text.tp-rt')], t = rt[0] || c.querySelector('text'); if (!t) return; t.textContent = mk(String(n.label)); rt.slice(1).forEach(z => z.remove()); }); }
    const F = minText(cl); if (F > 1) { x *= F; y *= F; w *= F; h *= F; g.setAttribute('width', w); g.setAttribute('height', h); g.setAttribute('viewBox', `${x} ${y} ${w} ${h}`); }
    return { body: g, w, h, F, meta: Object.assign({ screen: v.opts.screen || v.opts.key || 'diagram', legend: m.legend }, m.meta || {}), names };
  }
  function bodySvg(t, o) {
    const el = t.el, bb = el.getBoundingClientRect(), vb = el.viewBox && el.viewBox.baseVal && el.viewBox.baseVal.width ? el.viewBox.baseVal : null;
    let w = vb ? vb.width : bb.width, h = vb ? vb.height : bb.height, x = vb ? vb.x : 0, y = vb ? vb.y : 0;
    if (o.area === 'view') { // 스크롤 칸 안에서 보이는 부분만
      let p = el.parentElement; while (p && p !== document.body) { const cs = getComputedStyle(p); if (/(auto|scroll|hidden)/.test(cs.overflow + cs.overflowX + cs.overflowY)) break; p = p.parentElement; }
      if (p && p !== document.body) { const pr = p.getBoundingClientRect(), sx = (vb ? vb.width : bb.width) / bb.width, sy = (vb ? vb.height : bb.height) / bb.height; const l = Math.max(pr.left, bb.left), t_ = Math.max(pr.top, bb.top), r = Math.min(pr.right, bb.right), b = Math.min(pr.bottom, bb.bottom); if (r > l && b > t_) { x += (l - bb.left) * sx; y += (t_ - bb.top) * sy; w = (r - l) * sx; h = (b - t_) * sy; } }
    }
    const cl = el.cloneNode(true); inline(el, cl);
    for (const a of ['width', 'height', 'style', 'class']) cl.removeAttribute(a);
    cl.removeAttribute('viewBox'); const F = minText(cl); x *= F; y *= F; w *= F; h *= F;
    cl.setAttribute('viewBox', `${x} ${y} ${w} ${h}`); cl.setAttribute('width', w); cl.setAttribute('height', h); cl.setAttribute('x', 0); cl.setAttribute('y', 0);
    return { body: cl, w, h, F, meta: Object.assign({ screen: 'diagram' }, t.meta || {}), names: (t.meta && t.meta.names || []).map(n => Array.isArray(n) ? n : [n, 'Object']) };
  }
  function bodyHtml(t, o) {
    const el = t.el, r = el.getBoundingClientRect(), w = Math.ceil(el.scrollWidth || r.width), h = Math.ceil(el.scrollHeight || r.height), cl = el.cloneNode(true); inline(el, cl);
    cl.setAttribute('xmlns', 'http://www.w3.org/1999/xhtml'); cl.style.margin = '0';
    // HTML 칸은 너비 · 높이가 값으로 적혀 있어 글자만 키우면 넘친다: 가장 작은 글자가 14 px 가 되게 칸 전체를 같은 비율로 키운다
    let m = Infinity; for (const e of [cl, ...cl.querySelectorAll('*')]) { if (![...e.childNodes].some(n => n.nodeType === 3 && n.textContent.trim())) continue; const z = parseFloat(e.style.fontSize); if (z > 0 && z < m) m = z; }
    const F = m < MINPX ? Math.ceil(MINPX / m * 1000) / 1000 : 1;
    const fo = SV('foreignObject', { x: 0, y: 0, width: w, height: h }); fo.append(cl);
    const W2 = w * F, H2 = h * F;
    return { body: SV('svg', { width: W2, height: H2, viewBox: `0 0 ${w} ${h}` }, fo), w: W2, h: H2, F, meta: Object.assign({ screen: 'diagram' }, t.meta || {}), names: (t.meta && t.meta.names || []).map(n => Array.isArray(n) ? n : [n, 'Object']) };
  }
  async function bodyCanvas(t, o) {
    // 차트: 칸 안의 canvas 들(본 그림 + 덮개)을 화면 위치대로 겹친다. 글자는 canvas 에 이미 그려져 있다
    const el = t.el, cs = [...el.querySelectorAll('canvas')].filter(c => c.width && c.height && c.offsetParent !== null);
    if (!cs.length) throw new Error('Nothing to export: the chart has no values yet');
    const r = el.getBoundingClientRect(), dpr = window.devicePixelRatio || 1, cv = document.createElement('canvas'); cv.width = Math.ceil(r.width * dpr); cv.height = Math.ceil(r.height * dpr);
    const c = cv.getContext('2d');
    for (const x of cs) { const q = x.getBoundingClientRect(); c.drawImage(x, (q.left - r.left) * dpr, (q.top - r.top) * dpr, q.width * dpr, q.height * dpr); }
    const img = SV('image', { x: 0, y: 0, width: r.width, height: r.height, href: cv.toDataURL('image/png') });
    return { body: SV('svg', { width: r.width, height: r.height, viewBox: `0 0 ${r.width} ${r.height}` }, img), w: r.width, h: r.height, meta: Object.assign({ screen: 'chart' }, t.meta || {}), names: [], raster: true };
  }

  /* ----- 그림 한 장 조립: 머리글(제목 · 대상 · 시각) + 그림 + 범례 + 'Lynceus' ----- */
  async function compose(target, o) {
    o = Object.assign({}, DEF, o || {});
    const isTopo = target && typeof target._svg === 'function', kind = isTopo ? 'topo' : target.kind;
    if (kind === 'html' && o.fmt !== 'svg') throw new Error('This picture is drawn with HTML. Browsers do not allow it to become PNG or JPEG; choose SVG, or draw it with the shared diagram engine');
    let B;
    if (kind === 'canvas') {
      const want = o.theme === 'light' || o.theme === 'dark' ? o.theme : null, de = document.documentElement, old = de.getAttribute('data-theme');
      if (want && want !== old) { de.setAttribute('data-theme', want); await new Promise(r => requestAnimationFrame(() => requestAnimationFrame(() => setTimeout(r, 60)))); }
      try { B = await bodyCanvas(target, o); } finally { if (want && want !== old) { if (old == null) de.removeAttribute('data-theme'); else de.setAttribute('data-theme', old); } }
    }
    let pal = {}; const LIC = new Map();
    const out = withTheme(o.theme, () => {
      if (!B) B = kind === 'topo' ? bodyTopo(target, o) : kind === 'svg' ? bodySvg(target, o) : bodyHtml(target, o);
      const cs = getComputedStyle(document.body), v = n => cs.getPropertyValue(n).trim();
      pal = { bg: v('--card') || v('--bg') || '#fff', fg: v('--fg') || '#222', mut: v('--mut') || '#666', line: v('--line2') || v('--line') || '#ddd', ok: v('--g-ok') || v('--ok'), warn: v('--warn'), bad: v('--bad'), unk: v('--unk') };
      // 범례 아이콘: 엔진 그림 안에 잠깐 넣어 같은 테마의 계산된 색을 옮겨 적는다(그대로 만들면 CSS 가 없어 검게 나온다)
      const host = kind === 'topo' ? target._world() : null, L = (B.meta && B.meta.legend) || [];
      if (host && window.LTopo) for (const z of L) if (z.icon && !z.st && !z.style) { const ic = LTopo.icon(z.icon, 0, -3); host.append(ic); try { const c = ic.cloneNode(true); inline(ic, c); LIC.set(z, c); } finally { ic.remove(); } }
      return B;
    });
    const meta = out.meta || {}, mk = o.mask ? masker(out.names || []) : s => s, P = 24, now = new Date();
    const ff = '"Clarity City",VO,"Apple SD Gothic Neo","Malgun Gothic",sans-serif';
    let y = P; const head = [];
    if (o.title && (meta.title || meta.screen)) { head.push(SV('text', { x: P, y: y + 18, style: `font:700 18px ${ff};fill:${pal.fg}` }, tr(meta.title || meta.screen))); y += 28; }
    if (o.info) {
      const parts = [meta.target ? `${tr('Target')}: ${mk(meta.target)}` : '', `${tr('Exported')}: ${when(now)}`, meta.t ? `${tr('Values as of')}: ${when(new Date(meta.t * 1000))}` : ''].filter(Boolean);
      head.push(SV('text', { x: P, y: y + 15, style: `font:400 14px ${ff};fill:${pal.mut}` }, parts.join('   ·   '))); y += 24;
    }
    if (head.length) y += 8;
    const bw = Math.ceil(out.w), bh = Math.ceil(out.h), W = Math.max(bw + 2 * P, 420), body = out.body; body.setAttribute('x', P + Math.max(0, (W - 2 * P - bw) / 2)); body.setAttribute('y', y);
    y += bh + 10;
    const foot = [];
    if (o.legend && meta.legend && meta.legend.length) {
      let x = P; const ly = y + 6, MC = document.createElement('canvas').getContext('2d'); MC.font = `400 14px ${ff}`;
      for (const z of meta.legend) {
        // 글자 폭은 실제로 잰다(한글은 글자 수 × 7 보다 넓다). 아이콘 칸은 22 px 아이콘 + 4 px 틈
        const lab = tr(z.label), tx = z.icon && !z.st && !z.style ? 26 : 22, w = tx + Math.ceil(MC.measureText(lab).width) + 18;
        if (x + w > W - P) { x = P; y += 24; }
        const g = SV('g', { transform: `translate(${x},${y + 4})` });
        if (z.st && window.LTopo) { const s = LTopo.stGlyph(z.st, 0, 0); if (s) { s.querySelectorAll('.tp-sgb').forEach(e => e.setAttribute('style', `fill:${pal[z.st] || pal.unk};stroke:none`)); s.querySelectorAll('.tp-sgl').forEach(e => e.setAttribute('style', 'fill:none;stroke:#fff;stroke-width:1.6;stroke-linecap:round')); g.append(s); } }
        else if (z.style) g.append(SV('path', { d: 'M0 7H18', style: `fill:none;stroke:${pal[z.lst] || pal.mut};stroke-width:2;${z.style === 'dash' ? 'stroke-dasharray:6 4' : z.style === 'dot' ? 'stroke-dasharray:1.5 4;stroke-linecap:round' : ''}` }));
        else if (LIC.has(z)) g.append(LIC.get(z));
        else if (z.icon && window.LTopo) { const ic = LTopo.icon(z.icon, 0, -3); g.append(ic); }
        g.append(SV('text', { x: tx, y: 12, style: `font:400 14px ${ff};fill:${pal.mut}` }, lab)); foot.push(g); x += w;
      }
      y += 28; void ly;
    }
    if (o.brand) { foot.push(SV('text', { x: W - P, y: y + 12, 'text-anchor': 'end', style: `font:600 14px ${ff};fill:${pal.mut};letter-spacing:.06em` }, 'Lynceus')); y += 20; }
    const Ht = Math.ceil(y + P - 6);
    if (o.mask) {      // 가린 글자(***.***.***.*** 등)가 칸 폭에 맞춰 줄여 둔 원래 글자보다 길면 그 폭 안으로 줄인다(옆 배지와 겹치지 않게)
      const MC = document.createElement('canvas').getContext('2d');
      const fit = (e, t, max) => { const st = e.getAttribute('style') || '', fz = (/font-size:\s*([\d.]+)px/.exec(st) || [0, 14])[1], fw = (/font-weight:\s*(\d+)/.exec(st) || [0, 400])[1]; MC.font = `${fw} ${fz}px ${ff}`; const W_ = z => MC.measureText(z).width; if (W_(t) <= max + .5) return t; let lo = 0, hi = t.length; while (lo < hi) { const m = (lo + hi + 1) >> 1; if (W_(t.slice(0, m) + '…') <= max) lo = m; else hi = m - 1; } return t.slice(0, lo) + '…'; };
      for (const e of body.querySelectorAll('text,title')) { const a = e.textContent, b = mk(a); if (a === b) continue; if (e.tagName !== 'text') { e.textContent = b; continue; } const st = e.getAttribute('style') || '', fz = (/font-size:\s*([\d.]+)px/.exec(st) || [0, 14])[1], fw = (/font-weight:\s*(\d+)/.exec(st) || [0, 400])[1]; MC.font = `${fw} ${fz}px ${ff}`; e.textContent = /…$/.test(a) ? fit(e, b, MC.measureText(a).width) : b; }      // 원래 글자가 칸 폭에 맞춰 줄여져 있었으면(…) 그 폭이 칸의 끝이다
    }
    const root = SV('svg', { xmlns: NS, 'xmlns:xlink': XL, width: W, height: Ht, viewBox: `0 0 ${W} ${Ht}` });
    const all = [...head, body, ...foot], txt = all.map(e => e.textContent).join(' ');
    const wts = [...new Set([400, 600, 700, ...[...body.querySelectorAll('[style*="font-weight"]')].map(e => +(/font-weight:\s*(\d+)/.exec(e.getAttribute('style')) || [0, 400])[1])])];
    const css = await fontCss(txt, wts);
    if (css) root.append(SV('style', {}, css));
    const bgOn = !(o.transparent && o.fmt === 'png');
    if (bgOn || o.fmt === 'jpeg') root.append(SV('rect', { x: 0, y: 0, width: W, height: Ht, style: `fill:${pal.bg}` }));
    root.append(...all);
    const s = new XMLSerializer().serializeToString(root);
    const name = `lynceus-${safe(meta.screen)}-${o.mask ? 'masked' : safe(meta.target || meta.title || '')}-${stamp(now)}.${o.fmt === 'jpeg' ? 'jpg' : o.fmt}`;
    return { svg: s, W, H: Ht, name, bg: pal.bg };
  }
  const CVA = 96e6, CVS = 32767;      // 캔버스 면적 · 한 변 상한: 브라우저 한도(약 1억 3,400만 화소)보다 낮게 둔다(그 근처에서는 파일 만들기가 실패할 수 있다. 수정 전 Large 2x 8,900만 화소는 성공)
  const kmax = (W, H) => Math.floor(Math.min(Math.sqrt(CVA / (W * H)), CVS / W, CVS / H) * 20) / 20;      // 0.05 단위로 내림
  async function render(target, opts) {
    const o = Object.assign({}, DEF, opts || {}), c = await compose(target, o);
    if (o.fmt === 'svg') return { blob: new Blob([c.svg], { type: 'image/svg+xml' }), name: c.name, w: c.W, h: c.H, svg: c.svg };
    const url = URL.createObjectURL(new Blob([c.svg], { type: 'image/svg+xml' }));
    try {
      const img = await new Promise((ok, no) => { const i = new Image(); i.onload = () => ok(i); i.onerror = () => no(new Error('The browser could not draw this picture')); i.src = url; });
      // QA TP9-N2: 글자를 14 px 로 키운 그림은 커서 고른 배율로 캔버스 한도를 넘을 수 있다 — 오류로 끝내지 않고 들어가는 배율로 낮춰 만들고 알린다
      const ask = +o.scale || 1, k = Math.min(ask, kmax(c.W, c.H)), cv = document.createElement('canvas');
      if (k < .5) throw new Error('The picture is too large to save as an image. Choose the visible area or SVG');
      cv.width = Math.round(c.W * k); cv.height = Math.round(c.H * k);
      const x = cv.getContext('2d'); if (o.fmt === 'jpeg') { x.fillStyle = c.bg || '#fff'; x.fillRect(0, 0, cv.width, cv.height); }
      x.drawImage(img, 0, 0, cv.width, cv.height);
      const blob = await new Promise((ok, no) => cv.toBlob(b => b ? ok(b) : no(new Error('The browser could not make the file')), o.fmt === 'jpeg' ? 'image/jpeg' : 'image/png', .93));
      return Object.assign({ blob, name: c.name, w: cv.width, h: cv.height, svg: c.svg }, k < ask ? { scaled: { asked: ask, used: Math.round(k * 100) / 100 } } : {});
    } finally { URL.revokeObjectURL(url); }
  }
  async function save(target, opts) {
    const r = await render(target, opts), a = H('a', { href: URL.createObjectURL(r.blob), download: r.name }); document.body.append(a); a.click(); setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1500); return r;
  }

  /* ----- 창: 형식 · 배율 · 범위 · 테마 · 넣을 것 · 가리기. 고른 값은 이 브라우저에 기억한다 ----- */
  // 창의 크기 어림: 글자를 14 px 로 키우는 비율(본문에서 가장 작은 글자 기준)까지 곱한다
  function estF(target) { try { let m = Infinity; for (const e of target._world().querySelectorAll('text')) { if (e.closest('.tp-ic') || !e.textContent.trim()) continue; const z = parseFloat(getComputedStyle(e).fontSize); if (z > 0 && z < m) m = z; } return m < MINPX ? MINPX / m : 1; } catch (e) { return 1; } }
  function dialog(target) {
    const isCanvas = target && target.kind === 'canvas', htmlOnly = target && target.kind === 'html';
    // HTML 로 그린 칸(표 · 격자)은 브라우저가 PNG · JPEG 로 바꾸지 못한다: 형식을 SVG 로 고정하고 이유를 처음부터 보인다(기억한 형식은 바꾸지 않는다)
    const o = Object.assign(lsGet(), htmlOnly ? { fmt: 'svg' } : {}), keepFmt = lsGet().fmt;
    const rad = (name, val, opts) => H('div', { class: 'lx-row', role: 'radiogroup', 'aria-label': tr(name) }, H('span', { class: 'lx-k' }, tr(name)), ...opts.map(([v, l]) => H('label', { class: 'lx-r' }, H('input', { type: 'radio', name: 'lx-' + name, value: v, checked: String(o[val]) === String(v), onchange: () => { o[val] = typeof DEF[val] === 'number' ? +v : v; sync(); } }), H('span', {}, tr(l)))));
    const chk = (k, l, hint) => H('label', { class: 'lx-c' }, H('input', { type: 'checkbox', checked: !!o[k], onchange: e => { o[k] = e.target.checked; sync(); } }), H('span', {}, tr(l)), hint ? H('small', {}, tr(hint)) : null);
    const msg = H('p', { class: 'lx-msg', role: 'status' }), size = H('span', { class: 'lx-size' });
    const trans = chk('transparent', 'Transparent background', 'PNG only');
    const dlg = H('dialog', { class: 'dlg lx-dlg', 'aria-labelledby': 'lx-h' },
      H('h2', { id: 'lx-h' }, tr('Export image')),
      rad('Format', 'fmt', [['png', 'PNG'], ['jpeg', 'JPEG'], ['svg', 'SVG']]),
      rad('Scale', 'scale', [[1, '1x'], [2, '2x'], [3, '3x']]),
      isCanvas ? null : rad('Area', 'area', [['all', 'Whole diagram'], ['view', 'Visible area only']]),
      rad('Colors', 'theme', [['light', 'Light (for reports)'], ['screen', 'Same as the screen']]),
      H('div', { class: 'lx-row lx-col' }, H('span', { class: 'lx-k' }, tr('Include')), chk('title', 'Title'), chk('info', 'Target and time (with time zone)'), chk('legend', 'Legend'), chk('brand', 'Small Lynceus mark'), trans),
      H('div', { class: 'lx-row lx-col' }, H('span', { class: 'lx-k' }, tr('For customer reports')), chk('mask', 'Hide IP addresses and host names', 'Names become Host-1, Edge-1 …; IP addresses become ***.***.***.***')),
      H('div', { class: 'lx-foot' }, size, msg, H('span', { class: 'grow' }),
        H('button', { type: 'button', class: 's', onclick: () => close() }, tr('Cancel')),
        H('button', { type: 'button', class: 'p lx-go', onclick: async e => { const b = e.currentTarget; b.disabled = true; msg.textContent = tr('Making the file…'); try { lsSet(htmlOnly ? Object.assign({}, o, { fmt: keepFmt }) : o); const r = await save(target, o); if (r.scaled) { msg.textContent = `${tr('Saved')}: ${r.name} · ${tr(`The picture was too large for ${r.scaled.asked}x, so it was saved at ${r.scaled.used}x (${r.w} × ${r.h} px)`)}`; setTimeout(close, 4000); } else { msg.textContent = `${tr('Saved')}: ${r.name}`; setTimeout(close, 900); } } catch (x) { msg.textContent = String(x.message || x); } finally { b.disabled = false; } } }, tr('Export'))));
    function sync() { if (htmlOnly) { dlg.querySelectorAll('input[name="lx-Format"]').forEach(i => { i.disabled = i.value !== 'svg'; i.checked = i.value === 'svg'; }); msg.textContent = tr('This table is drawn with HTML, so it is saved as SVG only. Diagrams save as PNG, JPEG or SVG.'); }
      trans.hidden = o.fmt !== 'png'; dlg.querySelectorAll('input[name="lx-Scale"]').forEach(i => { i.disabled = o.fmt === 'svg'; }); const sz = target && typeof target._size === 'function' ? target._size() : null; if (sz) { const f = estF(target), w = (o.area === 'view' ? sz.vw / sz.k : sz.W) * f, h = (o.area === 'view' ? sz.vh / sz.k : sz.H) * f; const W0 = w + 48, H0 = h + 140, km = kmax(W0, H0); size.textContent = o.fmt === 'svg' ? tr('Vector (any size)') : km < o.scale ? `≈ ${Math.round(W0 * Math.max(km, .5))} × ${Math.round(H0 * Math.max(km, .5))} px · ${km < .5 ? tr('too large for an image: choose the visible area or SVG') : tr(`too large for ${o.scale}x, will be saved at ${km}x`)}` : `≈ ${Math.round(W0 * o.scale)} × ${Math.round(H0 * o.scale)} px`; } }
    function close() { try { dlg.close(); } catch (e) { } dlg.remove(); }
    dlg.addEventListener('close', () => dlg.remove()); document.body.append(dlg); sync(); dlg.showModal(); return dlg;
  }
  function button(getTarget, cls) {
    const b = H('button', { type: 'button', class: cls || 'tp-b lx-btn', 'aria-label': tr('Export image (PNG, JPEG, SVG)'), 'data-tip': tr('Export image (PNG, JPEG, SVG)'), onclick: () => { const t = getTarget(); if (t) dialog(t); } });
    b.append(SV('svg', { viewBox: '0 0 24 24', width: 16, height: 16, 'aria-hidden': 'true' }, SV('path', { d: 'M12 4v11M7 10l5 5 5-5M5 19h14', style: 'fill:none;stroke:currentColor;stroke-width:1.7;stroke-linecap:round;stroke-linejoin:round' })));
    return b;
  }
  window.LExport = { dialog, render, save, button, topo: (v, o) => save(v, o), _mask: masker, _name: (s, t, d) => `lynceus-${safe(s)}-${safe(t)}-${stamp(d || new Date())}` };
})();
