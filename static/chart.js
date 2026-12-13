/* Lynceus LChart: dependency-free time-series chart (Canvas 2D plot + HTML tooltip/legend).
 *
 *   const c = LChart.create(el, {mode:'stacked', series:[{name, data:[[tMs, v|null], ...]}], y:{unit:'%'}});
 *   c.update(series, opts)   replace data (and optionally merge options)
 *   c.append(tMs, values)    live: add one sample ({name: v} or [v, ...]); keeps a sliding window
 *   c.resize(); c.destroy();
 *
 * Two canvases are stacked: the base layer (grid, axes, series, thresholds) is redrawn only
 * when data, size, zoom or theme change; the overlay layer (crosshair, ring markers, zoom band)
 * is redrawn on hover, so pointer movement stays cheap even with tens of thousands of points.
 */
(function () {
  'use strict';

  // Categorical palette: 10 hues in fixed order, validated for colour-vision deficiency on adjacent
  // pairs (worst CVD dE 10.6 light / 12.2 dark) on #ffffff and #1e282e. No pure red or amber: those
  // are reserved for status (thresholds).
  const PAL = {
    light: ['#2f7ed8', '#e8743b', '#0f9b8e', '#8e6bd8', '#b7832f', '#d65f9b', '#5a9e2f', '#4f6bb8', '#c06a2b', '#119fc7'],
    dark: ['#4795e8', '#e27a3a', '#12a698', '#9f84ec', '#bf8b2e', '#da6ca2', '#5ea830', '#6f85dc', '#cc6f2e', '#1ba3d0'],
  };
  const STATUS = { critical: ['#ad000e', '#ffb7b7'], warning: ['#865600', '#e9ad4f'] }; // [light, dark] fallback when the page has no --bad / --warn tokens (same values as theme.css)
  const STEPS = [1e3, 2e3, 5e3, 1e4, 15e3, 3e4, 6e4, 12e4, 3e5, 6e5, 9e5, 18e5, 36e5, 72e5, 108e5, 216e5, 432e5, 864e5, 1728e5, 6048e5];
  const KEEP_MS = 216e5, MAX_PTS = 4e5; // live charts keep 6 h, at most 400,000 points per chart
  /* Interaction rules of every chart and card grid, in one place (the product UX guide maps to this table).
   * keys: KeyboardEvent.key values; mouse: what each gesture does; text: tool tips and labels (English source, the screen
   * translator gives Korean). static/lclayout.js reads LChart.RULES for the card handle, so both follow the same table. */
  const RULES = Object.freeze({
    keys: Object.freeze({
      zoomIn: ['+', '='], zoomOut: ['-', '_'], reset: ['0'], maximize: ['v', 'V'], help: ['?'], resume: ['End'], restore: ['Escape'],
      panEarlier: 'ArrowLeft', panLater: 'ArrowRight', readValues: 'Shift', // Shift + left / right steps the crosshair
      cardMove: 'Alt', cardWiden: 'Alt+Shift', cardHeight: 'Alt',           // on the card handle: Alt + left / right, Alt + Shift + left / right, Alt + up / down
    }),
    step: Object.freeze({ zoom: 1.6, pan: 0.25, wheelArmMs: 350, cardHeight: 40, cardHeightMin: 120, cardHeightMax: 900, legendRows: 2 }),
    mouse: Object.freeze({
      wheel: 'zoom at the pointer after it rests on the plot (wheelArmMs); Ctrl / Cmd + wheel at once; otherwise the page scrolls',
      shiftWheel: 'move earlier / later', dragPlot: 'zoom to the dragged range', dragAxis: 'move (drag the time-axis labels)',
      shiftDrag: 'move', dblclick: 'default view', navDrag: 'overview: drag the window to move, its edges to resize, click to jump',
      gripDrag: 'move the card (a bar shows where it lands)', cornerDrag: 'resize the card (columns, chart height)', headerDblclick: 'none',
    }),
    text: Object.freeze({
      zin: 'Zoom in (+ key, Ctrl + scroll, or drag across the chart)',
      zout: 'Zoom out (- key): wider, up to every value kept since the page opened',
      pan: 'Pan: drag the chart (or Shift + drag, drag the time axis, or the left and right arrow keys)',
      help: 'How to zoom and move this chart', max: 'Maximize (V key)', unmax: 'Restore size (Esc)', menu: 'Chart options',
      reset: 'Reset zoom', resume: 'Resume live', nav: 'Time overview: drag the window to move, drag its edges to widen or narrow it',
      axis: 'Drag the time axis to move earlier or later',
      grip: 'Drag to move this card. Click for size options. Keyboard: Alt + arrow keys', gripLabel: 'Move or resize this card',
      corner: 'Drag to resize: width snaps to the grid columns, height sets the chart', resetLayout: 'Reset layout',
      resetLayoutTip: 'Put the cards of this screen back in their default order and size',
    }),
  });
  const isKey = (e, k) => RULES.keys[k].includes(e.key);
  const DAY = 864e5, MON = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

  /* ---------- small helpers ---------- */
  const p2 = n => (n < 10 ? '0' : '') + n;
  const esc = s => String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
  const clamp = (v, a, b) => (v < a ? a : v > b ? b : v);
  // Screen text goes through the app translator (T in app.js, Korean screen) when it is loaded; English otherwise.
  const tr = s => { try { return typeof T === 'function' ? T(s) : s; } catch (e) { return s; } };
  // First index i with a[i] >= x (a sorted ascending).
  function lb(a, x) { let lo = 0, hi = a.length; while (lo < hi) { const m = (lo + hi) >> 1; if (a[m] < x) lo = m + 1; else hi = m; } return lo; }
  // Index of the element nearest to x, or -1 for an empty array.
  function nearest(a, x) { const i = lb(a, x); if (!a.length) return -1; if (i === 0) return 0; if (i >= a.length) return a.length - 1; return x - a[i - 1] <= a[i] - x ? i - 1 : i; }
  function median(a) { if (a.length < 2) return 0; const d = []; for (let i = Math.max(1, a.length - 200); i < a.length; i++) d.push(a[i] - a[i - 1]); d.sort((x, y) => x - y); return d[d.length >> 1]; }
  function fmtNum(v) {
    const a = Math.abs(v);
    return a >= 1e9 ? +(v / 1e9).toFixed(2) + 'G' : a >= 1e6 ? +(v / 1e6).toFixed(2) + 'M' : a >= 1e4 ? +(v / 1e3).toFixed(1) + 'k'
      : a >= 100 ? v.toFixed(0) : a >= 10 ? String(+v.toFixed(1)) : a >= 1 || !a ? String(+v.toFixed(2)) : String(+v.toPrecision(3)); // small values keep 3 significant digits (0.0234, not 0.02)
  }
  // Longest time gap a line still bridges for a series sampled about every `iv` ms: three intervals and at least one
  // interval + 10 s, so devices that answer irregularly (busy CLI, NSX Manager relay) keep a continuous line. A known
  // minimum (opts.gapMs) only widens it; an unknown interval never splits the line.
  function gapLimit(iv, min) { return iv > 0 ? Math.max(3 * iv, iv + 1e4, min || 0) : min > 0 ? min : Infinity; }
  // Y-axis labels: decimals follow the tick step (0.005 -> 3 decimals), so neighbouring labels never repeat
  // ("0.01, 0, 0"). Large values use k/M/G with the same rule.
  function axisFmt(step, mag) {
    const [div, suf] = mag >= 1e9 ? [1e9, 'G'] : mag >= 1e6 ? [1e6, 'M'] : mag >= 1e4 ? [1e3, 'k'] : [1, ''];
    const st = step / div; let d = 0;
    while (d < 8 && Math.abs(st * 10 ** d - Math.round(st * 10 ** d)) > 1e-6 * Math.max(1, st * 10 ** d)) d++;
    return v => { const x = v / div; return (Math.abs(x) < st * 1e-6 ? '0' : x.toFixed(d)) + (Math.abs(x) < st * 1e-6 ? '' : suf); };
  }
  const WEEK = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
  // Clock text: 24h "17:53:50" or 12h "05:53:50 PM" (opts.clock = 12).
  function clock(d, sec, h12) {
    const h = d.getHours(), s = sec ? ':' + p2(d.getSeconds()) : '';
    return h12 ? `${p2(h % 12 || 12)}:${p2(d.getMinutes())}${s} ${h < 12 ? 'AM' : 'PM'}` : `${p2(h)}:${p2(d.getMinutes())}${s}`;
  }
  // Tooltip timestamp, VCF Operations style: "Friday, Dec 4, 05:53:50 PM".
  // Korean screens: "2026-12-06 (일) 19:31:24".
  const WEEK_KO = '일월화수목금토';
  const fmtLong = (t, h12) => { const d = new Date(t); return document.documentElement.lang === 'ko' ? `${d.getFullYear()}-${p2(d.getMonth() + 1)}-${p2(d.getDate())} (${WEEK_KO[d.getDay()]}) ${clock(d, true, h12)}` : `${WEEK[d.getDay()]}, ${MON[d.getMonth()]} ${d.getDate()}, ${clock(d, true, h12)}`; };
  const fmtFull = t => { const d = new Date(t); return `${d.getFullYear()}-${p2(d.getMonth() + 1)}-${p2(d.getDate())} ${clock(d, true)}`; };
  function fmtTick(t, step, h12) {
    const d = new Date(t);
    if (step >= DAY || (step >= 6e4 && !d.getHours() && !d.getMinutes())) return MON[d.getMonth()] + ' ' + d.getDate();
    return clock(d, step < 6e4, h12);
  }
  // Relative time axis (opts.xFmt = 'rel': t is milliseconds from the start, e.g. a packet file): "12.5 s".
  const STEPS_R = [1, 2, 5, 10, 20, 50, 100, 200, 250, 500].concat(STEPS);
  const relS = (t, step) => { const d = step >= 1000 ? 0 : step >= 100 ? 1 : step >= 10 ? 2 : 3; return (t / 1000).toFixed(d) + ' s'; };
  const MINMAX = ['#e8890c', '#f5a623']; // peak/minimum marker (VCF Operations orange) [light, dark]
  const ICON = { // 16px stroke icons for the header tools
    obj: '<svg viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.2"><rect x="4" y="1.5" width="8" height="13" rx="1"/><path d="M2 3.5v9M14 3.5v9M6 4.5h4M6 6.5h4"/></svg>',
    type: '<svg viewBox="0 0 18 16" width="18" height="16" fill="none" stroke="currentColor" stroke-width="1.3"><path d="M1.5 1v13.5H17"/><path d="M3 11l3-4 2 3 2-6 2 5 2-2 2 2" stroke-linejoin="round"/></svg>',
    menu: '<svg viewBox="0 0 16 16" width="16" height="16" fill="currentColor"><circle cx="8" cy="3" r="1.4"/><circle cx="8" cy="8" r="1.4"/><circle cx="8" cy="13" r="1.4"/></svg>',
    close: '<svg viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M3 3l10 10M13 3L3 13"/></svg>',
    zin: '<svg viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.4"><circle cx="7" cy="7" r="4.6"/><path d="M10.4 10.4L14.5 14.5M4.8 7h4.4M7 4.8v4.4"/></svg>',
    zout: '<svg viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.4"><circle cx="7" cy="7" r="4.6"/><path d="M10.4 10.4L14.5 14.5M4.8 7h4.4"/></svg>',
    hand: '<svg viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.25" stroke-linejoin="round"><path d="M5 8.5V3.2a1 1 0 0 1 2 0V7.5M7 7V2.4a1 1 0 0 1 2 0V7M9 7V3.2a1 1 0 0 1 2 0V8M11 8V5.2a1 1 0 0 1 2 0v4.6c0 2.8-1.8 4.7-4.6 4.7-1.9 0-3-.9-4-2.4L2.6 9.2a1 1 0 0 1 1.6-1.2L5 9"/></svg>',
    max: '<svg viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.4"><path d="M2.5 6V2.5H6M10 2.5h3.5V6M13.5 10v3.5H10M6 13.5H2.5V10"/></svg>',
    unmax: '<svg viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.4"><path d="M6 2.5V6H2.5M13.5 6H10V2.5M10 13.5V10h3.5M2.5 10H6v3.5"/></svg>',
  };
  // "Nice" axis: round bounds to a 1/2/2.5/5 x 10^n step.
  function nice(lo, hi, n) {
    if (!(hi > lo)) hi = lo + 1;
    const raw = (hi - lo) / n, p = 10 ** Math.floor(Math.log10(raw)), f = raw / p;
    const st = (f <= 1 ? 1 : f <= 2 ? 2 : f <= 2.5 ? 2.5 : f <= 5 ? 5 : 10) * p;
    return { lo: Math.floor(lo / st + 1e-9) * st, hi: Math.ceil(hi / st - 1e-9) * st, step: st };
  }

  // Colour parsing via a scratch canvas, so any CSS colour string works.
  const cx0 = document.createElement('canvas').getContext('2d');
  function rgba(c) {
    cx0.fillStyle = '#000'; cx0.fillStyle = c; const s = cx0.fillStyle;
    if (s[0] === '#') return [parseInt(s.slice(1, 3), 16), parseInt(s.slice(3, 5), 16), parseInt(s.slice(5, 7), 16), 1];
    const m = s.match(/[\d.]+/g).map(Number); return [m[0], m[1], m[2], m[3] == null ? 1 : m[3]];
  }
  const alpha = (c, a) => { const [r, g, b] = rgba(c); return `rgba(${r},${g},${b},${a})`; };
  function surfaceOf(el) { // first opaque background going up the tree
    for (let e = el; e && e.nodeType === 1; e = e.parentElement) { const bg = getComputedStyle(e).backgroundColor; if (rgba(bg)[3] > 0.5) return bg; }
    return '#ffffff';
  }

  /* ---------- styles (injected once; scoped by the .lc prefix) ---------- */
  const CSS = `
.lc{position:relative;color:var(--lc-txt);font-size:12.5px;line-height:1.4}
.lc-plot{position:relative;touch-action:pan-y}
.lc-plot canvas{position:absolute;left:0;top:0;width:100%;height:100%;display:block}
.lc-plot canvas.lc-ov{cursor:crosshair;outline:none}
.lc-plot canvas.lc-ov:focus-visible{box-shadow:0 0 0 2px var(--lc-focus);border-radius:4px}
.lc-tip{position:absolute;z-index:20;pointer-events:none;max-width:min(380px,calc(100% - 4px));padding:8px 12px 7px;border-radius:4px;
 background:var(--lc-card);border:1px solid var(--lc-tipb);box-shadow:0 2px 8px rgba(8,20,30,var(--lc-shadow));font-size:12.5px;user-select:text}
.lc-tt{font-weight:600;margin-bottom:3px;white-space:nowrap;font-variant-numeric:tabular-nums}
.lc-row{display:flex;align-items:baseline;gap:6px;line-height:1.6;white-space:nowrap}
.lc-row .n{overflow:hidden;text-overflow:ellipsis;min-width:0}
.lc-row .v{font-weight:700;font-variant-numeric:tabular-nums}
.lc-row.tot{border-top:1px solid var(--lc-line);margin-top:4px;padding-top:3px}
.lc-tip.cols{column-gap:18px}.lc-tip.cols .lc-tt{column-span:all}.lc-tip.cols .lc-row{break-inside:avoid}
.lc-sw{width:7px;height:7px;border-radius:50%;flex:none;align-self:center}
.lc-row.tot .lc-sw{visibility:hidden}
.lc-hd{display:flex;align-items:flex-start;gap:12px;margin-bottom:8px}
.lc-hd>div:first-child{flex:1;min-width:0}
.lc-obj{display:flex;align-items:center;gap:7px;font-weight:600;font-size:14.5px;color:var(--lc-link);text-decoration:none;min-width:0}
a.lc-obj:hover span{text-decoration:underline}
.lc-obj svg{flex:none;color:var(--lc-mut)}.lc-obj span{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.lc-met{color:var(--lc-mut);font-size:13px;margin-top:5px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.lc-tools{display:flex;gap:2px;align-self:flex-end;position:relative}
button.lc-tb{all:unset;box-sizing:border-box;width:28px;height:28px;display:grid;place-items:center;border-radius:4px;cursor:pointer;color:var(--lc-link)}
button.lc-tb:hover,button.lc-tb[aria-expanded=true]{background:var(--lc-hov)}button.lc-tb:focus-visible{box-shadow:0 0 0 2px var(--lc-focus)}
button.lc-tb[aria-pressed=true]{background:var(--lc-hov)}
.lc-menu{position:absolute;right:0;top:31px;z-index:30;min-width:160px;padding:4px 0;background:var(--lc-card);border:1px solid var(--lc-tipb);border-radius:4px;box-shadow:0 6px 18px rgba(8,20,30,var(--lc-shadow))}
.lc-menu[hidden]{display:none}
button.lc-mi{all:unset;box-sizing:border-box;display:block;width:100%;padding:6px 14px;cursor:pointer;color:var(--lc-txt);font-size:13px}
button.lc-mi:hover,button.lc-mi:focus-visible{background:var(--lc-hov)}
.lc-stack>.lc-cell{padding:12px 0 4px}
.lc-grip{height:12px;margin:0 -4px;cursor:row-resize;display:flex;align-items:center;justify-content:center;border-bottom:1px solid var(--lc-line);touch-action:none}
.lc-grip::before{content:"";width:32px;height:5px;border-top:1.5px solid var(--lc-line);border-bottom:1.5px solid var(--lc-line)}
.lc-grip:hover::before,.lc-grip:focus-visible::before{border-color:var(--lc-mut)}
.lc-lg{display:grid;grid-template-columns:repeat(auto-fill,minmax(var(--lc-lgw,190px),1fr));gap:0 18px;margin-top:10px}
.lc-lg[hidden]{display:none}
.lc-lgbox{position:relative;flex:none;display:flex;align-items:flex-end;gap:6px;margin-top:10px}
.lc-lgbox[hidden]{display:none}
.lc-lgbox>.lc-lg{flex:1;min-width:0;margin-top:0}
.lc-lg>button.lc-li.lc-fold{display:none}
button.lc-lgmore{all:unset;box-sizing:border-box;flex:none;height:25px;margin-bottom:1px;padding:0 9px;border-radius:12px;font-size:12px;font-weight:600;cursor:pointer;white-space:nowrap;
 color:var(--lc-link);box-shadow:inset 0 0 0 1px var(--lc-line);font-variant-numeric:tabular-nums}
button.lc-lgmore:hover,button.lc-lgmore[aria-expanded=true]{background:var(--lc-hov)}
button.lc-lgmore:focus-visible{box-shadow:0 0 0 2px var(--lc-focus)}
button.lc-lgmore[hidden]{display:none}
button.lc-lgmore.lc-lgoff{box-shadow:inset 0 0 0 1px var(--lc-mut)}
.lc-lgpop{position:absolute;right:0;bottom:100%;z-index:26;box-sizing:border-box;width:min(560px,100%);max-height:min(300px,60vh);overflow:auto;padding:6px;
 display:grid;grid-template-columns:repeat(auto-fill,minmax(var(--lc-lgw,190px),1fr));gap:0 12px;
 background:var(--lc-card);border:1px solid var(--lc-tipb);border-radius:4px;box-shadow:0 6px 18px rgba(8,20,30,var(--lc-shadow))}
.lc-lgpop[hidden]{display:none}
.lc-about{padding:2px 14px 8px;font-size:12.5px;line-height:1.5;color:var(--lc-txt);max-width:440px}
.lc-about p{margin:0 0 4px}
button.lc-li{all:unset;box-sizing:border-box;display:flex;align-items:center;gap:10px;min-width:0;padding:3px 6px;border-radius:5px;cursor:pointer;color:var(--lc-txt);font-size:12.5px;line-height:1.5}
button.lc-li:hover{background:var(--lc-hov)}
button.lc-li:focus-visible{box-shadow:0 0 0 2px var(--lc-focus)}
button.lc-li[aria-pressed=false]{color:var(--lc-mut)}
button.lc-li[aria-pressed=false] .lc-k{background:transparent!important;box-shadow:inset 0 0 0 1.5px var(--lc-mut)}
.lc-k{width:26px;height:7px;border-radius:2px;flex:none}
.lc-k.d{height:3px;border-radius:0}
.lc-li span{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.lc-empty{position:absolute;inset:0;display:flex;align-items:center;justify-content:center;color:var(--lc-mut);font-size:13px;pointer-events:none;text-align:center;padding:0 16px}
.lc-empty[hidden]{display:none}
button.lc-reset{all:unset;box-sizing:border-box;height:26px;font-size:11.5px;padding:0 8px;border-radius:5px;cursor:pointer;display:inline-flex;align-items:center;white-space:nowrap;
 color:var(--lc-txt);background:var(--lc-card);border:1px solid var(--lc-line)}
button.lc-reset:hover{background:var(--lc-hov)}button.lc-reset:focus-visible{box-shadow:0 0 0 2px var(--lc-focus)}button.lc-reset[hidden]{display:none}
button.lc-reset.live{border-color:var(--lc-link);color:var(--lc-link);font-weight:600}
.lc-bar{display:flex;align-items:center;gap:8px;min-height:28px;margin:0 0 4px}
.lc-bar[hidden]{display:none}
.lc-st{flex:1;min-width:0;display:flex;align-items:center;gap:6px;font-size:12px;color:var(--lc-mut);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;font-variant-numeric:tabular-nums}
.lc-st i{width:8px;height:8px;border-radius:50%;flex:none;background:var(--lc-live)}
.lc-st.paused i{background:transparent;box-shadow:inset 0 0 0 2px var(--lc-mut)}
.lc-st.static i{display:none}
.lc-st span{overflow:hidden;text-overflow:ellipsis}
.lc-zt{display:flex;gap:2px;align-items:center;flex:none}
.lc-zt button.lc-tb{width:26px;height:26px;background:var(--lc-card);box-shadow:0 0 0 1px var(--lc-line)}
.lc-zt button.lc-tb:hover,.lc-zt button.lc-tb[aria-pressed=true],.lc-zt button.lc-tb[aria-expanded=true]{background:var(--lc-sel)}
.lc-zt button.lc-tb:disabled{opacity:.4;cursor:default;background:var(--lc-card)}
.lc-zt button.lc-tb.q{font-weight:700;font-size:13px}
.lc-plot canvas.lc-ov.pan,.lc-plot canvas.lc-ov.axis{cursor:grab}.lc-plot canvas.lc-ov.drag{cursor:grabbing}
.lc-nav{position:relative;height:30px;margin-top:2px;touch-action:none;outline:none}
.lc-nav[hidden]{display:none}
.lc-nav canvas{position:absolute;left:0;top:0;width:100%;height:100%;display:block;cursor:pointer}
.lc-nav canvas.in{cursor:grab}.lc-nav canvas.edge{cursor:ew-resize}.lc-nav canvas.drag{cursor:grabbing}
.lc-nav:focus-visible{box-shadow:0 0 0 2px var(--lc-focus);border-radius:4px}
.lc-help{padding:8px 14px 10px;display:grid;grid-template-columns:auto 1fr;gap:5px 14px;font-size:12.5px;color:var(--lc-txt);max-width:440px}
.lc-help b{font-weight:600;white-space:nowrap;color:var(--lc-link)}
.lc-hint{position:absolute;left:50%;bottom:30px;transform:translateX(-50%);z-index:11;pointer-events:none;padding:4px 10px;border-radius:12px;font-size:12px;
 background:var(--lc-card);color:var(--lc-txt);border:1px solid var(--lc-tipb);box-shadow:0 2px 8px rgba(8,20,30,var(--lc-shadow));white-space:nowrap;max-width:calc(100% - 16px);overflow:hidden;text-overflow:ellipsis}
.lc-hint[hidden]{display:none}
.lc-menu.lc-pop{position:fixed;right:auto;top:auto;z-index:1100;min-width:230px;max-height:min(560px,calc(100vh - 16px));overflow:auto}
.lc-mh{padding:6px 14px 2px;font-size:11.5px;color:var(--lc-mut);font-weight:600}
.lc-ms{height:1px;margin:4px 0;background:var(--lc-line)}
button.lc-mi{display:flex!important;align-items:center;gap:8px}
button.lc-mi .ck{width:14px;flex:none;text-align:center;font-weight:700;color:var(--lc-link)}
button.lc-mi .kb{margin-left:auto;padding-left:16px;color:var(--lc-mut);font-size:11.5px}
button.lc-mi[aria-disabled=true]{color:var(--lc-mut);cursor:default}
.lc-mf{padding:8px 14px;display:grid;grid-template-columns:auto 1fr;gap:6px 10px;align-items:center;font-size:13px;color:var(--lc-txt)}
.lc-mf input{width:110px;padding:3px 6px;font:inherit;color:inherit;background:transparent;border:1px solid var(--lc-line);border-radius:4px}
.lc-mf .b{grid-column:1/3;display:flex;gap:8px;justify-content:flex-end}.lc-mf .e{grid-column:1/3;color:var(--lc-bad);font-size:12px}
.lc-mf button{all:unset;cursor:pointer;padding:3px 12px;border-radius:4px;border:1px solid var(--lc-line)}.lc-mf button.p{background:var(--lc-link);color:var(--lc-card);border-color:var(--lc-link)}
.lc-mf button:focus-visible{box-shadow:0 0 0 2px var(--lc-focus)}
.lc-maxed{position:fixed!important;inset:4vh 3vw!important;z-index:1001!important;margin:0!important;width:auto!important;height:auto!important;max-width:none!important;max-height:none!important;overflow:auto!important;
 background:var(--card,var(--lc-card,#fff))!important;box-shadow:0 10px 40px rgba(0,0,0,.45)!important;border-radius:8px}
.lc-back{position:fixed;inset:0;z-index:1000;background:rgba(5,12,18,.5)}`;
  function injectCSS() {
    if (document.getElementById('lchart-css')) return;
    const s = document.createElement('style'); s.id = 'lchart-css'; s.textContent = CSS; document.head.appendChild(s);
  }
  const mk = (tag, cls, attrs) => { const e = document.createElement(tag); if (cls) e.className = cls; for (const k in attrs || {}) e.setAttribute(k, attrs[k]); return e; };

  /* ---------- registry of attached charts (shared theme hooks, detach watch) ----------
   * One MutationObserver on <html> and one prefers-color-scheme listener serve every chart. A chart
   * is in the registry only while its element is in the document: once it has been detached for
   * DETACH_MS, it is released from the registry (and its menu listener and frame are dropped), so
   * nothing global references it any more and a page that never calls destroy() does not leak.
   * A released chart is not destroyed: if its element is attached again (back/forward cache,
   * parked live page), its ResizeObserver fires and it re-registers and repaints. */
  const DETACH_MS = 2000, REG = new Set();
  let regMo = null, regMq = null, regTick = 0;
  const regTheme = () => { for (const e of REG) e.theme(); };
  function regSweep() {
    const now = Date.now();
    for (const e of [...REG]) {
      if (e.root.isConnected) { e.off = 0; continue; }
      if (!e.off) e.off = now; else if (now - e.off > DETACH_MS) e.sleep();
    }
  }
  function regAdd(e) {
    e.off = 0; REG.add(e); if (REG.size > 1) return;
    regMo = new MutationObserver(regTheme); regMo.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme', 'class', 'style'] });
    regMq = window.matchMedia ? matchMedia('(prefers-color-scheme: dark)') : null;
    if (regMq && regMq.addEventListener) regMq.addEventListener('change', regTheme);
    regTick = setInterval(regSweep, 1000);
  }
  function regDel(e) {
    if (!REG.delete(e) || REG.size) return;
    if (regMo) regMo.disconnect(); if (regMq && regMq.removeEventListener) regMq.removeEventListener('change', regTheme);
    clearInterval(regTick); regMo = regMq = null; regTick = 0;
  }

  /* ======================================================================= */
  function create(el, opts) {
    injectCSS();
    const st = {
      o: {}, S: [], byName: new Map(), T: [], slot: new Map(), hid: new Set(), zoom: null,
      h: -1, hpx: null, py: 0, kb: false, drag: null, L: null, th: null, W: 0, H: 0, dpr: 1,
      raf: 0, dirty: 0, padL: 0, perf: { base: 0, over: 0, wheel: 0 }, aria: '', dead: false,
      yz: null, held: 0, arm: false, max: null, panD: null, span: null, navD: null, navT: 0, navK: '', navTo: 0,
      // Viewer tools (menu ⋮ and zoom toolbar), VCF Operations metric chart style. ymode: auto | zero | fit | fixed
      ui: { zx: true, zy: false, pan: false, ymode: 'auto', yfix: null, pts: false, tips: true, trend: false, mm: !!opts.minmax, sync: opts.sync !== false },
    };
    // DOM: root > plot(canvas base, canvas overlay, empty, reset) + tooltip + legend
    const root = mk('div', 'lc'), plot = mk('div', 'lc-plot');
    const cb = mk('canvas', '', { 'aria-hidden': 'true' });
    const tipId = 'lc-tip-' + Math.random().toString(36).slice(2, 8);
    const co = mk('canvas', 'lc-ov', { role: 'img', tabindex: '0', 'aria-describedby': tipId });
    const empty = mk('div', 'lc-empty'), reset = mk('button', 'lc-reset', { type: 'button' });
    const tip = mk('div', 'lc-tip', { id: tipId, role: 'status', 'aria-live': 'off' }), lg = mk('div', 'lc-lg', { role: 'group', 'aria-label': 'Series' });
    // Legend box: the items (folded to RULES.step.legendRows rows), a "+N" button, and the popover with every item.
    const lgb = mk('div', 'lc-lgbox'), lgMore = mk('button', 'lc-lgmore', { type: 'button', 'aria-haspopup': 'true', 'aria-expanded': 'false' }), lgPop = mk('div', 'lc-lgpop', { role: 'group' });
    lgMore.hidden = true; lgPop.hidden = true; lgb.append(lg, lgMore, lgPop);
    let lgT = 0, lgQuiet = false;
    reset.textContent = tr('Reset zoom'); reset.hidden = true; tip.hidden = true;
    const hd = mk('div', 'lc-hd'); hd.hidden = true;
    // Tool bar above the plot, always visible: what the view shows (live / paused / range) on the left, zoom tools on the right.
    const bar = mk('div', 'lc-bar'), stt = mk('div', 'lc-st', { role: 'status', 'aria-live': 'off' }), sttTxt = mk('span');
    stt.append(mk('i', '', { 'aria-hidden': 'true' }), sttTxt);
    const zt = mk('div', 'lc-zt', { role: 'toolbar', 'aria-label': tr('Zoom tools') }), hint = mk('div', 'lc-hint', { role: 'status' }); hint.hidden = true;
    const ztb = (k, icon, label, fn) => { const b = mk('button', 'lc-tb', { type: 'button', title: label, 'aria-label': label, 'data-k': k }); b.innerHTML = icon; b.onclick = e => { e.stopPropagation(); fn(b); }; return b; };
    const zIn = ztb('zin', ICON.zin, tr(RULES.text.zin), () => zoomBy(1 / RULES.step.zoom));
    const zOut = ztb('zout', ICON.zout, tr(RULES.text.zout), () => zoomBy(RULES.step.zoom));
    const zPan = ztb('pan', ICON.hand, tr(RULES.text.pan), () => setUi({ pan: !st.ui.pan }));
    const zHelp = ztb('help', '?', tr(RULES.text.help), b => openHelp(b)); zHelp.classList.add('q');
    zHelp.setAttribute('aria-haspopup', 'dialog'); zHelp.setAttribute('aria-expanded', 'false');
    const zMax = ztb('max', ICON.max, tr(RULES.text.max), () => maximize(!st.max));
    const zMenu = ztb('menu', ICON.menu, tr(RULES.text.menu), b => openMenu(b));
    zMenu.setAttribute('aria-haspopup', 'menu'); zMenu.setAttribute('aria-expanded', 'false');
    zt.append(reset, zIn, zOut, zPan, zHelp, zMax, zMenu); bar.append(stt, zt);
    // Overview below the plot (live charts): every value kept since the page opened, with the window the plot shows.
    const nav = mk('div', 'lc-nav', { tabindex: '0', role: 'group', 'aria-label': tr(RULES.text.nav) });
    const nc = mk('canvas', '', { 'aria-hidden': 'true' }); nav.append(nc); nav.hidden = true; nav.title = tr(RULES.text.nav);
    plot.append(cb, co, empty, hint); root.append(hd, bar, plot, nav, tip, lgb); el.appendChild(root);
    const bx = cb.getContext('2d'), ox = co.getContext('2d'), nx = nc.getContext('2d');

    /* ---------- data ---------- */
    function colorOf(s) {
      const pal = st.th ? st.th.pal : PAL.light, i = st.slot.get(s.name);
      return s.color || pal[i % pal.length];
    }
    const dashOf = s => s.dash || (st.slot.get(s.name) >= 10 ? [6, 4] : null); // 11th+ series: same hues, dashed
    function addSeries(d) {
      if (!st.slot.has(d.name)) st.slot.set(d.name, st.slot.size);
      if (st.o.hidden && st.o.hidden.includes(d.name)) st.hid.add(d.name);
      const s = { name: d.name, color: d.color, unit: d.unit, dash: d.dash, t: [], v: [], step: 0 };
      let sorted = true;
      for (const p of d.data || []) {
        if (!p || p[0] == null) continue;
        const t = +p[0]; if (s.t.length && t < s.t[s.t.length - 1]) sorted = false;
        s.t.push(t); s.v.push(p[1] == null || !isFinite(p[1]) ? null : +p[1]);
      }
      if (!sorted) { const ix = s.t.map((_, i) => i).sort((a, b) => s.t[a] - s.t[b]); s.t = ix.map(i => s.t[i]); s.v = ix.map(i => s.v[i]); }
      s.step = median(s.t);
      st.S.push(s); st.byName.set(s.name, s); return s;
    }
    function rebuildT() { // union of all timestamps (for snapping and stacking)
      let n = 0; for (const s of st.S) n += s.t.length;
      const a = new Float64Array(n); let k = 0; for (const s of st.S) for (const t of s.t) a[k++] = t;
      a.sort(); const T = []; for (let i = 0; i < n; i++) if (!i || a[i] !== a[i - 1]) T.push(a[i]);
      st.T = T; st.step = median(T) || 1000;
    }
    const gapMs = () => gapLimit(st.step, st.o.gapMs);
    const gapOf = s => gapLimit(s.step || st.step, st.o.gapMs); // each series by its own sampling interval

    /* ---------- theme ---------- */
    function readTheme() {
      const cs = getComputedStyle(root), v = k => cs.getPropertyValue(k).trim();
      const card = v('--card') || surfaceOf(el), dark = (() => { const [r, g, b] = rgba(card); return (0.2126 * r + 0.7152 * g + 0.0722 * b) / 255 < 0.45; })();
      const th = {
        dark, card, pal: PAL[dark ? 'dark' : 'light'],
        txt: v('--txt') || v('--fg') || (dark ? '#e3e9ec' : '#1f2a30'),
        mut: v('--mut') || (dark ? '#98a9b3' : '#5d6a72'),
        line: v('--line') || (dark ? '#33444d' : '#e1e5e8'),
        link: v('--ac') || v('--link') || (dark ? '#57c8f2' : '#0072a3'),
        critical: v('--bad'), warning: v('--warn'), good: v('--ok') || v('--good'),
        font: cs.fontFamily || 'system-ui,sans-serif',
      };
      th.grid = alpha(th.line, dark ? 0.75 : 0.9);
      const key = [th.dark, th.card, th.txt, th.mut, th.line].join();
      if (!st.th || st.th.key !== key) {
        th.key = key; st.th = th;
        const r = root.style;
        r.setProperty('--lc-txt', th.txt); r.setProperty('--lc-mut', th.mut); r.setProperty('--lc-line', th.line);
        r.setProperty('--lc-card', th.card); r.setProperty('--lc-hov', alpha(th.txt, 0.07));
        r.setProperty('--lc-focus', alpha(th.pal[0], 0.7)); r.setProperty('--lc-shadow', dark ? '0.45' : '0.14');
        r.setProperty('--lc-link', th.link); r.setProperty('--lc-tipb', dark ? alpha(th.mut, 0.45) : '#a6aeb3');
        r.setProperty('--lc-sel', alpha(th.link, dark ? 0.22 : 0.14)); r.setProperty('--lc-bad', th.critical || STATUS.critical[dark ? 1 : 0]);
        r.setProperty('--lc-live', th.good || (dark ? '#4cc38a' : '#2f8f5b')); st.navK = '';
        paintLegend();
      } else th.key = key;
    }

    /* ---------- legend ---------- */
    function legend() {
      const show = st.o.legend === true || (st.o.legend !== false && st.S.length > 1);
      lgb.hidden = !show;
      lg.replaceChildren(...st.S.map(item));
      paintLegend(); fitLegend();
      if (!lgPop.hidden) fillPop();
    }
    function item(s) {
      const b = mk('button', 'lc-li', { type: 'button', title: s.name + ' (click: show/hide, Shift+click: show only this)' });
      b.append(mk('i', 'lc-k'), mk('span')); b.lastChild.textContent = s.name; b._s = s;
      b.onclick = e => toggle(s.name, e.shiftKey); return b;
    }
    // Fold the legend to a fixed number of rows so every card of a row keeps the same height whatever its line count.
    // The rest is behind "+N": hover or focus opens a popover over the chart (no layout shift) with every item.
    // Maximized charts show the whole legend.
    function fitLegend() {
      if (lgb.hidden) return;
      const L = [...lg.children], vis = L.filter(b => !b.hidden), rows = st.o.legendRows != null ? st.o.legendRows : RULES.step.legendRows;
      const cols = () => Math.max(1, (getComputedStyle(lg).gridTemplateColumns || '').split(/\s+/).filter(z => z && z !== 'none').length);
      for (const b of L) b.classList.remove('lc-fold');
      lgMore.hidden = true;
      if (st.max || !rows || !lg.clientWidth || vis.length <= cols() * rows) { closeLg(); return; }
      lgMore.hidden = false; // the button takes room: count the columns again with it
      const cap = Math.max(1, cols() * rows), n = vis.length - cap;
      if (n <= 0) { lgMore.hidden = true; closeLg(); return; }
      vis.slice(cap).forEach(b => b.classList.add('lc-fold'));
      lgMore._n = n; lgMore._all = vis.length; lgBadge();
      if (!lgPop.hidden) fillPop();
    }
    // "+N" also says how many of the folded lines are turned off, so a line hidden behind "+N" is not lost from view.
    function lgBadge() {
      if (lgMore.hidden || !lgMore._n) return;
      const off = [...lg.children].filter(b => b.classList.contains('lc-fold') && !b.hidden && st.hid.has(b._s.name)).length;
      lgMore.textContent = '+' + lgMore._n + (off ? ` \u00b7 ${off} ${tr('off')}` : '');
      lgMore.classList.toggle('lc-lgoff', !!off);
      lgMore.setAttribute('aria-label', `${tr('Show all lines')} (${lgMore._all})` + (off ? `, ${tr(`${off} turned off`)}` : '')); // no title: the popover itself opens on hover
    }
    function fillPop() { lgPop.replaceChildren(...[...lg.children].filter(b => !b.hidden).map(b => item(b._s))); paintLegend(); }
    function openLg() { clearTimeout(lgT); if (lgQuiet || lgMore.hidden || !lgPop.hidden) return; fillPop(); lgPop.hidden = false; lgMore.setAttribute('aria-expanded', 'true'); }
    function closeLg(focus) {
      clearTimeout(lgT); if (lgPop.hidden) return;
      lgPop.hidden = true; lgPop.replaceChildren(); lgMore.setAttribute('aria-expanded', 'false');
      if (focus && !lgMore.hidden) { lgQuiet = true; try { lgMore.focus({ preventScroll: true }); } finally { lgQuiet = false; } }
    }
    lgPop.setAttribute('aria-label', tr('All lines'));
    lgMore.addEventListener('mouseenter', openLg);
    lgMore.addEventListener('focus', openLg);
    lgMore.addEventListener('click', e => { e.stopPropagation(); if (lgPop.hidden) openLg(); else closeLg(true); });
    lgb.addEventListener('mouseenter', () => clearTimeout(lgT));
    // Pointer leaves: close after a short delay, unless the keyboard is working inside the popover.
    lgb.addEventListener('mouseleave', () => { clearTimeout(lgT); lgT = setTimeout(() => { if (!lgb.querySelector(':focus-visible')) closeLg(); }, 250); });
    lgb.addEventListener('focusout', e => { if (!lgb.contains(e.relatedTarget)) closeLg(); });
    // Esc closes only this popover (stopPropagation: a dialog or maximized chart around it stays open).
    lgb.addEventListener('keydown', e => { if (e.key === 'Escape' && !lgPop.hidden) { e.preventDefault(); e.stopPropagation(); closeLg(true); } });
    function paintLegend() {
      for (const b of [...lg.children, ...lgPop.children]) {
        const s = b._s, c = colorOf(s), k = b.firstChild, d = dashOf(s);
        k.className = d ? 'lc-k d' : 'lc-k';
        k.style.background = d ? `repeating-linear-gradient(90deg,${c} 0 ${d[0]}px,transparent ${d[0]}px ${d[0] + d[1]}px)` : c;
        b.setAttribute('aria-pressed', String(!st.hid.has(s.name)));
      }
      lgBadge();
    }
    function toggle(name, isolate) {
      if (isolate) {
        const only = st.S.every(s => s.name === name || st.hid.has(s.name)) && !st.hid.has(name);
        st.hid = only ? new Set() : new Set(st.S.filter(s => s.name !== name).map(s => s.name));
      } else st.hid.has(name) ? st.hid.delete(name) : st.hid.add(name);
      st.o.hidden = [...st.hid]; paintLegend(); schedule(3); if (st.o.onToggle) st.o.onToggle(st.o.hidden);
    }

    /* ---------- layout & scales ---------- */
    function xDomain(nozoom) {
      if (st.zoom && !nozoom) return st.zoom;
      const x = st.o.x; if (x && x.min != null && x.max != null) return [x.min, x.max]; // shared axis (LChart.stack)
      const T = st.T; if (!T.length) { const n = Date.now(); return [n - 6e4, n]; }
      let a = T[0], b = T[T.length - 1];
      if (st.o.mode === 'bar') { a -= st.step / 2; b += st.step / 2; } // whole bars at both ends
      // Live: follow the latest value with the window width the viewer chose (st.span; Infinity = everything kept).
      if (st.o.live) a = Math.max(a, b - (st.span === Infinity ? b - a : st.span || (st.o.window || 300) * 1e3));
      const ms = st.o.minSpan != null ? st.o.minSpan : 1e4;
      if (b - a < ms) a = b - ms; // never collapse to a single instant
      return [a, b];
    }
    // Widest range the view may show (zooming out stops here): the normal view, or all data kept in memory.
    function xBounds() {
      const d = xDomain(true), T = st.T, h = st.o.mode === 'bar' ? st.step / 2 : 0;
      return T.length ? [Math.min(d[0], T[0] - h), Math.max(d[1], T[T.length - 1] + h)] : d;
    }
    // The plot shows less than everything there is (so zoom out, pan and the overview have somewhere to go).
    const following = () => !!(st.o.live && !st.zoom);
    const partial = () => { const [A, B] = xBounds(), [a, b] = xDomain(); return a > A + 1 || b < B - 1; };
    const minSpan = () =>Math.max((st.step || 1000) * 3, st.o.minZoom != null ? st.o.minZoom : 2e3);
    // Stacked mode: cumulative values on the union timeline for indices [k0,k1).
    function stack(vis, k0, k1) {
      const T = st.T, n = k1 - k0, cum = vis.map(() => new Float64Array(n)), none = new Uint8Array(n);
      const ptr = vis.map(s => lb(s.t, T[k0]));
      for (let k = k0; k < k1; k++) {
        const t = T[k]; let base = 0, any = false;
        for (let i = 0; i < vis.length; i++) {
          const s = vis[i]; let j = ptr[i]; while (j < s.t.length && s.t[j] < t) j++; ptr[i] = j;
          const v = s.t[j] === t ? s.v[j] : null; if (v != null) { base += v; any = true; } cum[i][k - k0] = base;
        }
        none[k - k0] = any ? 0 : 1;
      }
      return { cum, none };
    }
    function layout() {
      const o = st.o, th = st.th, y = o.y || {}, vis = st.S.filter(s => !st.hid.has(s.name));
      const [x0, x1] = xDomain();
      let lo = Infinity, hi = -Infinity, stk = null, k0 = 0, k1 = 0;
      if (o.mode === 'stacked') {
        k0 = Math.max(0, lb(st.T, x0) - 1); k1 = Math.min(st.T.length, lb(st.T, x1) + 1);
        if (k1 > k0 && vis.length) { stk = stack(vis, k0, k1); const top = stk.cum[vis.length - 1]; for (let i = 0; i < top.length; i++) if (!stk.none[i]) { if (top[i] > hi) hi = top[i]; if (top[i] < lo) lo = top[i]; } }
      } else for (const s of vis) {
        const i1 = Math.min(s.t.length, lb(s.t, x1) + 1);
        for (let i = Math.max(0, lb(s.t, x0) - 1); i < i1; i++) { const v = s.v[i]; if (v != null) { if (v > hi) hi = v; if (v < lo) lo = v; } }
      }
      const has = hi >= lo, um = st.ui.ymode;
      let ymin = y.min, ymax = y.max;
      if (!has) { lo = 0; hi = 1; }
      if (um === 'auto') for (const t of o.thresholds || []) hi = Math.max(hi, t.value * 1.04);
      if (um === 'zero') { ymin = null; ymax = null; if (hi <= 0 && lo >= 0) hi = 1; }
      else if (um === 'fit') { ymin = ymax = null; if (has) { const sp = (hi - lo) || Math.abs(hi) * 0.1 || 1; lo -= sp * 0.06; hi += sp * 0.06; } }
      else if (um === 'fixed' && st.ui.yfix) { ymin = st.ui.yfix[0]; ymax = st.ui.yfix[1]; }
      if (st.yz) { ymin = st.yz[0]; ymax = st.yz[1]; } // Zoom by Y (range selector) wins over the axis mode
      lo = ymin != null ? ymin : um === 'fit' ? lo : Math.min(0, lo); hi = ymax != null ? ymax : hi;
      if (!(hi > lo)) hi = lo + 1;
      const W = st.W, H = st.H, unitCap = y.unit && y.unit !== '%' ? y.unit : '';
      const right = o.yAxis === 'right', pt = unitCap ? 22 : 12, pb = 24, ph = Math.max(20, H - pt - pb);
      let nz = nice(lo, hi, clamp(Math.round(ph / 52), 2, 6));
      if (y.unit === '%' && ymax == null && um !== 'fit' && hi <= 100 && nz.hi > 100) nz = { lo: nz.lo, hi: 100, step: nz.step };
      if (ymin != null) nz.lo = ymin; if (ymax != null) nz.hi = ymax;
      bx.font = `11px ${th.font}`;
      const ticks = []; for (let v = Math.ceil(nz.lo / nz.step - 1e-9) * nz.step; v <= nz.hi + nz.step * 1e-6; v += nz.step) ticks.push(+v.toPrecision(12));
      const af = axisFmt(nz.step, Math.max(Math.abs(nz.lo), Math.abs(nz.hi))), fy = v => y.format ? y.format(v) : af(v) + (y.unit === '%' ? '%' : '');
      const labW = Math.max(...ticks.map(v => bx.measureText(fy(v)).width), unitCap ? bx.measureText(unitCap).width : 0);
      let ax = Math.ceil(labW) + 14; if (o.live) ax = st.padL = Math.max(ax, st.padL); // no jitter while streaming
      const mp = o.minPad || {}, pl = Math.max(right ? 12 : ax, mp.l || 0), pr = Math.max(right ? ax : 12, mp.r || 0);
      const pw = Math.max(20, W - pl - pr), sx = pw / (x1 - x0), sy = ph / (nz.hi - nz.lo);
      return {
        x0, x1, lo: nz.lo, hi: nz.hi, ticks, fy, pl, pt, pw, ph, pr, right, unitCap, vis, stk, k0, k1, has,
        X: t => pl + (t - x0) * sx, Y: v => pt + ph - (v - nz.lo) * sy, inv: px => x0 + (px - pl) / sx, invY: py => nz.lo + (pt + ph - py) / sy, sx, sy,
      };
    }
    const tLong = t => st.o.xFmt === 'rel' ? relS(t, 1) : fmtLong(t, st.o.clock === 12);
    const tFull = t => st.o.xFmt === 'rel' ? relS(t, 1) : fmtFull(t);
    function fmtV(v, unit) { const y = st.o.y || {}; const s = y.format ? y.format(v) : fmtNum(v); return unit ? s + (unit === '%' ? '%' : ' ' + unit) : s; }

    /* ---------- base layer ---------- */
    function size(c, ctx) {
      const w = Math.round(st.W * st.dpr), h = Math.round(st.H * st.dpr);
      if (c.width !== w || c.height !== h) { c.width = w; c.height = h; }
      ctx.setTransform(st.dpr, 0, 0, st.dpr, 0, 0); ctx.clearRect(0, 0, st.W, st.H);
    }
    // Screen-space polyline segments for one series, split at nulls and time gaps. When there are more
    // points than pixels, keep first/min/max/last per pixel column (shape-preserving decimation).
    function segs(s, L) {
      const t = s.t, v = s.v, gap = gapOf(s), out = [];
      const i0 = Math.max(0, lb(t, L.x0) - 1), i1 = Math.min(t.length, lb(t, L.x1) + 1), dec = i1 - i0 > L.pw * 2;
      let cur = null, prev = -Infinity, col = NaN, fy = 0, mn = 0, mx = 0, ly = 0;
      const flush = () => { if (col === col) { cur.push(col, fy); if (mn !== fy && mn !== ly) cur.push(col, mn); if (mx !== fy && mx !== ly) cur.push(col, mx); if (ly !== fy) cur.push(col, ly); col = NaN; } };
      for (let i = i0; i < i1; i++) {
        const y = v[i];
        if (y == null || t[i] - prev > gap) { if (cur) { if (dec) flush(); out.push(cur); cur = null; } if (y == null) { prev = -Infinity; continue; } }
        prev = t[i]; if (!cur) cur = [];
        const px = L.X(t[i]), py = L.Y(y);
        if (!dec) { cur.push(px, py); continue; }
        const c = Math.round(px);
        if (c !== col) { flush(); col = c; fy = mn = mx = ly = py; } else { ly = py; if (py < mn) mn = py; if (py > mx) mx = py; }
      }
      if (cur) { if (dec) flush(); out.push(cur); }
      return out;
    }
    function trace(ctx, p, from) { ctx.moveTo(p[0], p[1]); for (let i = 2; i < p.length; i += 2) ctx.lineTo(p[i], p[i + 1]); }
    function strokeSegs(ctx, list, c, dash, lw) {
      ctx.strokeStyle = c; ctx.lineWidth = lw; ctx.setLineDash(dash || []); ctx.beginPath();
      for (const p of list) if (p.length > 2) trace(ctx, p);
      ctx.stroke(); ctx.setLineDash([]); ctx.fillStyle = c;
      for (const p of list) if (p.length === 2) { ctx.beginPath(); ctx.arc(p[0], p[1], Math.max(2.4, lw * 1.2), 0, 7); ctx.fill(); } // isolated sample: a dot, never nothing
    }
    function drawBase() {
      const t0 = performance.now(), th = st.th, o = st.o, ctx = bx;
      size(cb, ctx);
      const L = st.L = layout(), { pl, pt, pw, ph } = L, W = st.W;
      ctx.font = `11px ${th.font}`; ctx.textBaseline = 'middle';
      const noData = !st.S.some(s => s.v.some(v => v != null));
      let lgCh = false; for (const b of lg.children) { const nd = !b._s.v.some(v => v != null); if (b.hidden !== nd) { b.hidden = nd; lgCh = true; } } // no legend colour for a series without any value
      if (lgCh) fitLegend();
      if (noData) { // empty state: a quiet skeleton grid, no invented axis values
        ctx.strokeStyle = th.grid; ctx.lineWidth = 1;
        for (let i = 0; i <= 4; i++) { const y = Math.round(pt + ph * i / 4) + 0.5; ctx.beginPath(); ctx.moveTo(12, y); ctx.lineTo(W - 12, y); ctx.stroke(); }
      }
      // Horizontal gridlines and y labels (quiet axis: no tick marks, baseline slightly stronger).
      ctx.lineWidth = 1;
      for (const v of noData ? [] : L.ticks) {
        const y = Math.round(L.Y(v)) + 0.5;
        ctx.strokeStyle = v === L.lo ? th.line : th.grid; ctx.beginPath(); ctx.moveTo(pl, y); ctx.lineTo(pl + pw, y); ctx.stroke();
        ctx.fillStyle = th.mut; ctx.textAlign = 'right'; ctx.fillText(L.fy(v), L.right ? W - 4 : pl - 8, y);
      }
      if (L.unitCap && !noData) { ctx.textAlign = L.right ? 'right' : 'left'; ctx.textBaseline = 'alphabetic'; ctx.fillText(L.unitCap, L.right ? W - 4 : 4, 11); ctx.textBaseline = 'middle'; }
      // Time ticks: pick the smallest step that leaves room for the labels, aligned to local time.
      // Smallest step whose widest label (plus breathing room) still fits the plot width.
      const h12 = o.clock === 12, span = L.x1 - L.x0, sample = new Date(2026, 11, 30, 22, 58, 58).getTime(), rel = o.xFmt === 'rel';
      const tz = rel ? 0 : new Date(L.x0).getTimezoneOffset() * 6e4, yl = pt + ph + 15, STP = rel ? STEPS_R : STEPS;
      const fmtT = rel ? relS : (t, s) => fmtTick(t, s, h12);
      // Labels for one step; null when two would touch, so the next larger step is tried (regular spacing,
      // instead of dropping single labels and leaving uneven holes).
      const ticksAt = step => {
        const out = []; let prevR = -Infinity;
        for (let t = Math.ceil((L.x0 - tz) / step) * step + tz; t <= L.x1; t += step) {
          const x = L.X(t), s = fmtT(t, step), w = ctx.measureText(s).width, cx = clamp(x, w / 2 + 2, W - w / 2 - 2); // nudge edge labels inward
          if (cx - w / 2 < prevR + 12) return null;
          out.push([x, cx, s]); prevR = cx + w / 2;
        }
        return out;
      };
      let k = STP.findIndex(s => (span / s) * (ctx.measureText(rel ? relS(L.x1, s) : fmtTick(s >= DAY ? sample - 79318e3 : sample, s, h12)).width + 24) <= pw), xt = null;
      if (k < 0) k = STP.length - 1;
      for (; k < STP.length && !(xt = ticksAt(STP[k])); k++);
      ctx.textAlign = 'center'; ctx.fillStyle = th.mut;
      for (const [x, cx, s] of noData ? [] : xt || []) {
        if (o.vgrid) { const gx = Math.round(x) + 0.5; ctx.strokeStyle = th.grid; ctx.beginPath(); ctx.moveTo(gx, pt); ctx.lineTo(gx, pt + ph); ctx.stroke(); }
        ctx.fillText(s, cx, yl);
      }
      // Series (clipped to the plot rectangle).
      ctx.save(); ctx.beginPath(); ctx.rect(pl, pt - 2, pw, ph + 3); ctx.clip(); ctx.lineJoin = 'round'; ctx.lineCap = 'round';
      const base = L.Y(clamp(0, L.lo, L.hi));
      if (o.mode === 'stacked' && L.stk) drawStack(ctx, L, base);
      else if (o.mode === 'bar') for (const s of L.vis) drawBars(ctx, L, s, base);
      else for (const s of L.vis) {
        const c = colorOf(s), list = segs(s, L);
        if (o.mode === 'area') {
          const g = ctx.createLinearGradient(0, pt, 0, pt + ph); g.addColorStop(0, alpha(c, th.dark ? 0.30 : 0.24)); g.addColorStop(1, alpha(c, 0.02));
          ctx.fillStyle = g; ctx.beginPath();
          for (const p of list) if (p.length > 2) { trace(ctx, p); ctx.lineTo(p[p.length - 2], base); ctx.lineTo(p[0], base); ctx.closePath(); }
          ctx.fill();
        }
        strokeSegs(ctx, list, c, dashOf(s), 2);
      }
      if (st.ui.pts && o.mode !== 'bar') drawPoints(ctx, L);
      if (st.ui.trend && o.mode !== 'stacked') for (const s of L.vis) drawTrend(ctx, L, s);
      ctx.restore();
      if (st.ui.mm && L.vis.length === 1 && o.mode !== 'stacked') drawMinMax(ctx, L, L.vis[0]);
      // Thresholds: dashed status lines with a right-aligned label on a surface-coloured chip.
      for (const tr of o.thresholds || []) {
        if (tr.value < L.lo || tr.value > L.hi) continue;
        const c = STATUS[tr.color] ? (th[tr.color] || STATUS[tr.color][th.dark ? 1 : 0]) : tr.color || STATUS.warning[th.dark ? 1 : 0];
        const y = Math.round(L.Y(tr.value)) + 0.5;
        ctx.strokeStyle = c; ctx.lineWidth = 1.25; ctx.setLineDash([5, 4]); ctx.beginPath(); ctx.moveTo(pl, y); ctx.lineTo(pl + pw, y); ctx.stroke(); ctx.setLineDash([]);
        if (tr.label) {
          ctx.font = `600 10.5px ${th.font}`; const w = ctx.measureText(tr.label).width + 10, ly = y - 9 < pt ? y + 9 : y - 9;
          ctx.fillStyle = alpha(th.card, 0.9); ctx.fillRect(pl + pw - w - 2, ly - 7, w, 14);
          ctx.fillStyle = c; ctx.textAlign = 'right'; ctx.fillText(tr.label, pl + pw - 7, ly); ctx.font = `11px ${th.font}`;
        }
      }
      // Empty state, zoom button, accessible summary.
      empty.hidden = !(noData || !L.vis.length || !L.has);
      empty.textContent = noData ? (o.empty || 'No data') : !L.vis.length ? 'All series are hidden. Select a legend item to show it.' : 'No values in this time range';
      const paused = !!(o.live && st.zoom);
      reset.hidden = !(st.zoom || st.yz || (o.live && st.span != null)); reset.classList.toggle('live', paused);
      reset.textContent = paused ? tr(RULES.text.resume) + (st.held ? ' (+' + st.held + ')' : '') : tr(RULES.text.reset);
      reset.title = paused ? tr('The view stays while zoomed or moved back; new values keep arriving. Select to follow the latest values again') : tr('Show the default time range (double-click the chart, or 0 key)');
      zt.classList.toggle('on', !!(st.zoom || st.yz || st.max || st.ui.pan || st.menu || (o.live && st.span != null)));
      zPan.setAttribute('aria-pressed', String(st.ui.pan)); co.classList.toggle('pan', st.ui.pan);
      const part = !noData && partial();
      zOut.disabled = noData || !part; zMax.innerHTML = st.max ? ICON.unmax : ICON.max;
      const ml = st.max ? tr(RULES.text.unmax) : tr(RULES.text.max); zMax.title = ml; zMax.setAttribute('aria-label', ml);
      status(noData, L, paused);
      drawNav(noData, L);
      const last = L.vis.slice(0, 10).map(s => { let i = s.v.length - 1; while (i >= 0 && s.v[i] == null) i--; return i < 0 ? s.name : `${s.name} ${fmtV(s.v[i], s.unit || (o.y || {}).unit)}`; });
      const aria = noData ? `${o.title || 'Chart'}: ${o.empty || 'no data'}` : `${o.title || 'Chart'}: ${o.mode || 'line'} chart of ${L.vis.length} series from ${tFull(L.x0)} to ${tFull(L.x1)}. Latest: ${last.join(', ')}. Left and right arrow keys move the time window, Shift with the arrow keys reads values, plus and minus zoom.`;
      if (aria !== st.aria) co.setAttribute('aria-label', st.aria = aria);
      st.perf.base = performance.now() - t0;
    }
    // Status at the left of the tool bar: "Live · last 5 min", "Paused · 14:02:10 – 14:07:10", or the shown range.
    const ko = () => document.documentElement.lang === 'ko';
    function fmtDur(ms) {
      const s = Math.round(ms / 1e3), k = ko();
      if (s < 120) return k ? `${s}초` : `${s} s`;
      const m = Math.round(s / 60); if (m < 120) return k ? `${m}분` : `${m} min`;
      const h = Math.floor(m / 60), r = m % 60; return k ? `${h}시간` + (r ? ` ${r}분` : '') : `${h} h` + (r ? ` ${r} min` : '');
    }
    function fmtRange(a, b) {
      if (st.o.xFmt === 'rel') return `${relS(a, 1)} – ${relS(b, 1)}`;
      const da = new Date(a), db = new Date(b), sameDay = da.toDateString() === db.toDateString(), h12 = st.o.clock === 12;
      const day = d => `${MON[d.getMonth()]} ${d.getDate()} `, dk = d => `${p2(d.getMonth() + 1)}-${p2(d.getDate())} `;
      const f = d => (sameDay ? '' : ko() ? dk(d) : day(d)) + clock(d, true, h12);
      return `${f(da)} – ${f(db)} (${fmtDur(b - a)})`;
    }
    function status(noData, L, paused) {
      let txt = '', cls = 'lc-st static';
      if (!noData && st.o.live) {
        if (paused) { cls = 'lc-st paused'; txt = (ko() ? '일시 정지 · ' : 'Paused · ') + fmtRange(L.x0, L.x1); }
        else { cls = 'lc-st'; const all = st.span === Infinity; txt = ko() ? `실시간 · ${all ? '보관된 전체 ' : '최근 '}${fmtDur(L.x1 - L.x0)}` : `Live · ${all ? 'all kept, ' : 'last '}${fmtDur(L.x1 - L.x0)}`; }
      } else if (!noData && st.zoom) txt = (ko() ? '확대 · ' : 'Zoomed · ') + fmtRange(L.x0, L.x1);
      else if (!noData && st.T.length) txt = fmtRange(L.x0, L.x1);
      if (stt.className !== cls) stt.className = cls;
      if (sttTxt.textContent !== txt) { sttTxt.textContent = txt; stt.title = txt; }
    }

    /* ---------- overview (navigator) under the plot ---------- */
    // Shown for live charts (opts.nav true / false overrides) when the plot is tall enough. The lines are drawn into an
    // offscreen canvas at most every 600 ms (data changes); the window box is drawn on every base redraw.
    const navOn = noData => !noData && (st.o.nav != null ? !!st.o.nav : !!st.o.live) && st.H >= 110 && st.W >= 200;
    function navGeo(L) {
      const [A, B] = xBounds(), pl = L.pl, pw = L.pw, sc = pw / Math.max(1, B - A);
      return { A, B, pl, pw, sc, X: t => pl + (t - A) * sc, inv: px => A + (px - pl) / sc };
    }
    function drawNav(noData, L) {
      const on = navOn(noData);
      if (nav.hidden === on) { nav.hidden = !on; if (st.max) requestAnimationFrame(() => { plot._h = 0; measure(); }); }
      if (!on) return;
      const W = st.W, H = 30, th = st.th, dpr = st.dpr, g = navGeo(L), ctx = nx;
      const w = Math.round(W * dpr), h = Math.round(H * dpr); if (nc.width !== w || nc.height !== h) { nc.width = w; nc.height = h; st.navK = ''; }
      // Lines: rebuild the cached image when data, size, theme or bounds changed, at most every 600 ms.
      const key = [W, g.A, g.B, st.T.length, st.hid.size, th.key].join();
      const now = performance.now();
      if (key !== st.navK) {
        if (now - st.navT < 600 && st.navD) { if (!st.navTo) st.navTo = setTimeout(() => { st.navTo = 0; schedule(1); }, 620); }
        else {
          st.navT = now; st.navK = key;
          const off = st.navD || (st.navD = document.createElement('canvas')); off.width = w; off.height = h;
          const c = off.getContext('2d'); c.setTransform(dpr, 0, 0, dpr, 0, 0); c.clearRect(0, 0, W, H);
          c.fillStyle = alpha(th.txt, th.dark ? 0.05 : 0.035); c.fillRect(g.pl, 0, g.pw, H);
          let lo = Infinity, hi = -Infinity; const vis = L.vis.slice(0, 8);
          for (const s of vis) for (const v of s.v) if (v != null) { if (v < lo) lo = v; if (v > hi) hi = v; }
          if (lo > 0) lo = 0; if (!(hi > lo)) hi = lo + 1;
          const Y = v => H - 3 - (v - lo) / (hi - lo) * (H - 7);
          c.lineWidth = 1; c.lineJoin = 'round';
          for (const s of vis) {
            c.strokeStyle = alpha(colorOf(s), 0.85); c.beginPath(); let col = NaN, mn = 0, mx = 0, pen = false, prev = -Infinity; const gap = gapOf(s);
            const put = () => { if (col === col) { if (!pen) { c.moveTo(col, mn); pen = true; } else c.lineTo(col, mn); if (mx !== mn) c.lineTo(col, mx); } };
            for (let i = 0; i < s.t.length; i++) {
              const v = s.v[i]; if (v == null || s.t[i] - prev > gap * 4) { put(); col = NaN; pen = false; if (v == null) { prev = -Infinity; continue; } }
              prev = s.t[i]; const x = Math.round(g.X(s.t[i])), y = Y(v);
              if (x !== col) { put(); col = x; mn = mx = y; } else { if (y < mn) mn = y; if (y > mx) mx = y; }
            }
            put(); c.stroke();
          }
        }
      }
      ctx.setTransform(1, 0, 0, 1, 0, 0); ctx.clearRect(0, 0, w, h); if (st.navD) ctx.drawImage(st.navD, 0, 0);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      // Window: the part the plot shows; outside is dimmed, the edges are handles.
      const x0 = clamp(g.X(L.x0), g.pl, g.pl + g.pw), x1 = clamp(g.X(L.x1), g.pl, g.pl + g.pw);
      ctx.fillStyle = alpha(th.card, 0.62); ctx.fillRect(g.pl, 0, x0 - g.pl, H); ctx.fillRect(x1, 0, g.pl + g.pw - x1, H);
      ctx.fillStyle = alpha(th.link, th.dark ? 0.16 : 0.1); ctx.fillRect(x0, 0, Math.max(2, x1 - x0), H);
      ctx.strokeStyle = th.link; ctx.lineWidth = 1.5; ctx.strokeRect(Math.round(x0) + 0.75, 0.75, Math.max(2, Math.round(x1 - x0) - 1.5), H - 1.5);
      ctx.fillStyle = th.link; for (const x of [x0, x1]) ctx.fillRect(Math.round(x) - 2, H / 2 - 6, 4, 12);
      ctx.strokeStyle = th.line; ctx.lineWidth = 1; ctx.strokeRect(g.pl + 0.5, 0.5, g.pw - 1, H - 1);
      st.navG = Object.assign(g, { x0, x1 });
    }
    // Peak and minimum of the visible range: orange dots on the line + labels inside the plot
    // (peak top-left, minimum bottom-left), as in VCF Operations metric charts.
    function drawMinMax(ctx, L, s) {
      const i0 = Math.max(0, lb(s.t, L.x0)), i1 = Math.min(s.t.length, lb(s.t, L.x1 + 1));
      let a = -1, b = -1;
      for (let i = i0; i < i1; i++) { const v = s.v[i]; if (v == null) continue; if (a < 0 || v > s.v[a]) a = i; if (b < 0 || v < s.v[b]) b = i; }
      if (a < 0) return;
      const th = st.th, c = MINMAX[th.dark ? 1 : 0], unit = s.unit || (st.o.y || {}).unit;
      ctx.fillStyle = c;
      for (const i of a === b ? [a] : [a, b]) { ctx.beginPath(); ctx.arc(L.X(s.t[i]), L.Y(s.v[i]), 3.5, 0, 7); ctx.fill(); }
      ctx.font = `12px ${th.font}`; ctx.textAlign = 'left'; ctx.textBaseline = 'middle';
      [[a, L.pt + 10], [b, L.pt + L.ph - 10]].forEach(([i, y]) => {
        const txt = fmtV(s.v[i], unit === '%' ? '' : unit), w = ctx.measureText(txt).width;
        ctx.fillStyle = alpha(th.card, 0.85); ctx.fillRect(L.pl + 2, y - 8, w + 20, 16);
        ctx.fillStyle = c; ctx.beginPath(); ctx.arc(L.pl + 8, y, 3.5, 0, 7); ctx.fill();
        ctx.fillStyle = th.txt; ctx.fillText(txt, L.pl + 16, y);
      });
      ctx.font = `11px ${th.font}`;
    }
    // Visible index range of one series [i0, i1).
    const vrange = (s, L) => [Math.max(0, lb(s.t, L.x0)), Math.min(s.t.length, lb(s.t, L.x1 + 1e-9) )];
    // Data points: a dot per sample when they are at least 4 px apart (denser lines would turn into a solid band).
    function drawPoints(ctx, L) {
      for (const s of L.vis) {
        const [i0, i1] = vrange(s, L); if (i1 - i0 > L.pw / 4) continue;
        ctx.fillStyle = colorOf(s); ctx.strokeStyle = st.th.card; ctx.lineWidth = 1;
        let cum = null;
        for (let i = i0; i < i1; i++) {
          const v = s.v[i]; if (v == null) continue;
          let yv = v;
          if (st.o.mode === 'stacked' && L.stk) { const k = lb(st.T, s.t[i]) - L.k0, si = L.vis.indexOf(s); if (k < 0 || k >= L.stk.cum[si].length) continue; yv = L.stk.cum[si][k]; }
          ctx.beginPath(); ctx.arc(L.X(s.t[i]), L.Y(yv), 2.6, 0, 7); ctx.fill(); ctx.stroke();
        }
      }
    }
    // Trend line: least-squares fit of the visible values, drawn dashed in the series colour.
    function drawTrend(ctx, L, s) {
      const [i0, i1] = vrange(s, L); let n = 0, sx = 0, sy = 0, sxx = 0, sxy = 0;
      const x0 = L.x0;
      for (let i = i0; i < i1; i++) { const v = s.v[i]; if (v == null) continue; const x = (s.t[i] - x0) / 1e3; n++; sx += x; sy += v; sxx += x * x; sxy += x * v; }
      if (n < 2) return;
      const d = n * sxx - sx * sx; if (!d) return;
      const b = (n * sxy - sx * sy) / d, a = (sy - b * sx) / n, ta = s.t[i0], tb = s.t[i1 - 1];
      ctx.strokeStyle = alpha(colorOf(s), 0.9); ctx.lineWidth = 1.5; ctx.setLineDash([2, 4]); ctx.beginPath();
      ctx.moveTo(L.X(ta), L.Y(a + b * (ta - x0) / 1e3)); ctx.lineTo(L.X(tb), L.Y(a + b * (tb - x0) / 1e3)); ctx.stroke(); ctx.setLineDash([]);
    }
    // Bars (opts.mode 'bar'): one bar per sample centred on its time, as wide as the sampling step. Later series are
    // drawn over earlier ones (a part-of value, e.g. TCP issues within packets). Denser than the pixels: highest per column.
    function drawBars(ctx, L, s, base) {
      const [i0, i1] = vrange(s, L), w = Math.max(1, (s.step || st.step) * L.sx), gap = w > 4 ? 1 : 0;
      ctx.fillStyle = colorOf(s);
      if (i1 - i0 > L.pw * 1.5) {
        let col = NaN, top = Infinity;
        const put = () => { if (col === col && top < base) ctx.fillRect(col, top, 1, base - top); };
        for (let i = i0; i < i1; i++) { const v = s.v[i]; if (v == null) continue; const c = Math.round(L.X(s.t[i])), y = L.Y(v); if (c !== col) { put(); col = c; top = y; } else if (y < top) top = y; }
        put(); return;
      }
      for (let i = i0; i < i1; i++) { const v = s.v[i]; if (v == null) continue; const x = L.X(s.t[i]) - w / 2 + gap / 2, y = L.Y(v); ctx.fillRect(x, Math.min(y, base), Math.max(1, w - gap), Math.abs(base - y)); }
    }
    function drawStack(ctx, L, base) {
      const { cum, none } = L.stk, T = st.T, n = none.length, gap = gapMs(), th = st.th;
      const stride = Math.max(1, Math.floor(n / (L.pw * 2))), runs = []; // runs of drawable indices
      let run = null;
      for (let i = 0; i < n; i += (i + stride < n || i === n - 1) ? stride : n - 1 - i || 1) {
        if (none[i] || (run && T[L.k0 + i] - T[L.k0 + run[run.length - 1]] > gap * stride)) { if (run) runs.push(run); run = null; if (none[i]) continue; }
        (run || (run = [])).push(i);
      }
      if (run) runs.push(run);
      const xs = runs.map(r => r.map(i => L.X(T[L.k0 + i])));
      L.vis.forEach((s, si) => {
        const c = colorOf(s), top = cum[si], bot = si ? cum[si - 1] : null;
        ctx.fillStyle = alpha(c, th.dark ? 0.30 : 0.26); ctx.beginPath();
        runs.forEach((r, ri) => {
          const x = xs[ri];
          ctx.moveTo(x[0], L.Y(top[r[0]])); for (let j = 1; j < r.length; j++) ctx.lineTo(x[j], L.Y(top[r[j]]));
          for (let j = r.length - 1; j >= 0; j--) ctx.lineTo(x[j], bot ? L.Y(bot[r[j]]) : base);
          ctx.closePath();
        });
        ctx.fill();
      });
      L.vis.forEach((s, si) => strokeSegs(ctx, runs.map((r, ri) => { const p = []; r.forEach((i, j) => p.push(xs[ri][j], L.Y(cum[si][i]))); return p; }), colorOf(s), dashOf(s), 1.75));
    }

    /* ---------- overlay layer: crosshair, markers, zoom band, tooltip ---------- */
    function valueAt(s, t) { const j = nearest(s.t, t); return j >= 0 && Math.abs(s.t[j] - t) <= Math.max(s.step * 0.6, 1) ? s.v[j] : null; }
    // Visible box (viewport and every ancestor that clips: overflow hidden/auto/scroll/clip), in page coordinates.
    function visBox() {
      let top = 0, bottom = innerHeight, l = 0, r = innerWidth;
      for (let e = root.parentElement; e && e !== document.body && e !== document.documentElement; e = e.parentElement) {
        const cs = getComputedStyle(e);
        if (/hidden|auto|scroll|clip/.test(cs.overflowY + cs.overflowX)) { const q = e.getBoundingClientRect(); top = Math.max(top, q.top); bottom = Math.min(bottom, q.bottom); l = Math.max(l, q.left); r = Math.min(r, q.right); }
      }
      return { top, bottom, left: l, right: r };
    }
    // Tooltip placement that stays still while the pointer moves:
    //  - height: anchored to the top of the plot (not to the pointer), moved only as much as needed to stay visible
    //  - width: never shrinks while hovering the same chart, side (right/left of the line) kept unless it no longer fits
    //  - many rows: 2 or 3 columns when one column does not fit the visible height (the box may also rise above the plot)
    function placeTip(h, x, n, L) {
      const k = n + '|' + st.W;                                    // a new hover state: different row count or chart width
      if (st.tipK !== k) { st.tipK = k; st.tipW = 0; st.tipSide = null; }
      tip.innerHTML = h; tip.hidden = false; tip.classList.remove('cols'); tip.style.columnCount = ''; tip.style.maxWidth = ''; tip.style.minWidth = '';
      const rr = root.getBoundingClientRect(), vb = visBox(), oy = plot.offsetTop, gapX = 14;
      const minTop = vb.top - rr.top + 2, maxBot = vb.bottom - rr.top - 2, avail = Math.max(40, maxBot - minTop);   // root coordinates
      for (const c of [2, 3]) {
        if (tip.offsetHeight <= avail || n < 4) break;
        tip.classList.add('cols'); tip.style.columnCount = c; tip.style.maxWidth = Math.max(200, Math.min(380 * c, st.W - 4, vb.right - vb.left - 8)) + 'px';
      }
      st.tipW = Math.max(st.tipW || 0, tip.offsetWidth); tip.style.minWidth = Math.min(st.tipW, st.W - 4) + 'px';
      const tw = tip.offsetWidth, tH = tip.offsetHeight;
      const fitR = x + gapX + tw <= st.W - 2, fitL = x - gapX - tw >= 2;
      if (st.tipSide === 'l' ? !fitL && fitR : !fitR && fitL) st.tipSide = st.tipSide === 'l' ? 'r' : 'l';
      else if (!st.tipSide) st.tipSide = fitR || !fitL ? 'r' : 'l';
      let left = st.tipSide === 'r' ? x + gapX : x - gapX - tw;
      left = clamp(left, 2, Math.max(2, st.W - tw - 2));
      let top = oy + L.pt + 4;                                     // anchor: top of the plot area
      top = Math.min(top, maxBot - tH); top = Math.max(top, minTop);
      tip.style.left = left + 'px'; tip.style.top = top + 'px';
    }
    function drawOver() {
      const t0 = performance.now(), ctx = ox, L = st.L, th = st.th;
      size(co, ctx);
      if (!L) return;
      const dg = st.drag;
      if (dg && (Math.abs(dg.b - dg.a) > 2 || Math.abs(dg.yb - dg.ya) > 2)) { // range selector: Zoom by X (columns), Zoom by Y (rows) or both
        const zx = st.ui.zx, zy = st.ui.zy;
        const a = zx ? clamp(Math.min(dg.a, dg.b), L.pl, L.pl + L.pw) : L.pl, b = zx ? clamp(Math.max(dg.a, dg.b), L.pl, L.pl + L.pw) : L.pl + L.pw;
        const ya = zy ? clamp(Math.min(dg.ya, dg.yb), L.pt, L.pt + L.ph) : L.pt, yb = zy ? clamp(Math.max(dg.ya, dg.yb), L.pt, L.pt + L.ph) : L.pt + L.ph;
        ctx.fillStyle = alpha(th.pal[0], 0.14); ctx.fillRect(a, ya, b - a, yb - ya);
        ctx.strokeStyle = alpha(th.pal[0], 0.6); ctx.lineWidth = 1; ctx.strokeRect(Math.round(a) + 0.5, Math.round(ya) + 0.5, Math.round(b - a), Math.round(yb - ya) - 1);
      }
      const t = st.h >= 0 ? st.T[st.h] : null;
      if (t == null || t < L.x0 || t > L.x1 || !L.vis.length || !empty.hidden) { tip.hidden = true; st.tipK = null; st.tipOrdK = null; st.perf.over = performance.now() - t0; return; }
      const x = Math.round(L.X(t)) + 0.5;
      ctx.strokeStyle = alpha(th.mut, 0.75); ctx.lineWidth = 1; ctx.beginPath(); ctx.moveTo(x, L.pt); ctx.lineTo(x, L.pt + L.ph); ctx.stroke();
      const unit = (st.o.y || {}).unit, stacked = st.o.mode === 'stacked', rows = [];
      let cum = 0;
      for (const s of L.vis) {
        const v = stacked ? (s.t[lb(s.t, t)] === t ? s.v[lb(s.t, t)] : null) : valueAt(s, t);
        if (v != null) cum += v;
        const yv = stacked ? cum : v;
        rows.push({ s, v, y: v == null ? null : L.Y(yv) });
      }
      for (const r of rows) if (r.y != null && r.y >= L.pt - 1 && r.y <= L.pt + L.ph + 1) { // halo + ring markers
        const c = colorOf(r.s);
        ctx.beginPath(); ctx.arc(x, r.y, L.vis.length === 1 ? 11 : 9, 0, 7); ctx.fillStyle = alpha(c, th.dark ? 0.32 : 0.26); ctx.fill();
        ctx.beginPath(); ctx.arc(x, r.y, 4, 0, 7); ctx.fillStyle = c; ctx.fill(); ctx.lineWidth = 1.5; ctx.strokeStyle = th.card; ctx.stroke();
      }
      // Tooltip order matches what the eye sees: top of the stack first, or highest value first.
      if (stacked) rows.reverse(); else {
        // Highest value first at the moment the pointer arrives; the order is then kept while it stays on this chart,
        // so rows do not jump when values cross (moving along the time axis or a live update).
        const key = rows.map(r => r.s.name).sort().join('\u0001');
        if (st.tipOrdK !== key) { rows.sort((a, b) => (b.v == null ? -Infinity : b.v) - (a.v == null ? -Infinity : a.v)); st.tipOrdK = key; st.tipOrd = rows.map(r => r.s.name); }
        else { const o = new Map(st.tipOrd.map((n, i) => [n, i])); rows.sort((a, b) => o.get(a.s.name) - o.get(b.s.name)); }
      }
      // "● name : value" rows; the series name already carries the unit when the header shows it.
      let h = `<div class="lc-tt">${esc(tLong(t))}</div>`;
      for (const r of rows) h += `<div class="lc-row"><i class="lc-sw" style="background:${colorOf(r.s)}"></i><span class="n">${esc(r.s.name)} :</span><span class="v">${r.v == null ? '–' : esc(fmtV(r.v, r.s.unit || unit))}</span></div>`;
      if (stacked && rows.length > 1) h += `<div class="lc-row tot"><i class="lc-sw"></i><span class="n">Total :</span><span class="v">${esc(fmtV(cum, unit))}</span></div>`;
      if (!st.ui.tips || st.panD) { tip.hidden = true; st.tipK = null; st.tipOrdK = null; st.perf.over = performance.now() - t0; return; } // Show values on hover: off
      placeTip(h, x, rows.length, L);
      st.perf.over = performance.now() - t0;
    }

    /* ---------- header: object link + metric name + tools (type switch, menu, close) ---------- */
    let menuOff = null;
    function header() {
      const h = st.o.header; hd.hidden = !h; hd.replaceChildren(); if (!h) return;
      const left = mk('div'), obj = mk(h.href ? 'a' : 'div', 'lc-obj', h.href ? { href: h.href } : null), name = mk('span');
      obj.innerHTML = h.icon === false ? '' : h.icon || ICON.obj; name.textContent = h.object || ''; obj.append(name);
      if (h.onObjectClick) { obj.style.cursor = 'pointer'; obj.onclick = e => h.onObjectClick(e, api); }
      left.append(obj);
      if (h.metric) { const m = mk('div', 'lc-met'); m.textContent = h.metric; left.append(m); }
      const tools = mk('div', 'lc-tools', { role: 'toolbar', 'aria-label': tr('Chart tools') });
      const btn = (icon, label, fn) => { const b = mk('button', 'lc-tb', { type: 'button', title: label, 'aria-label': label }); b.innerHTML = icon; b.onclick = fn; tools.append(b); return b; };
      for (const k of h.tools || ['type', 'menu'].concat(st.o.onClose ? ['close'] : [])) {
        if (k === 'type') {
          const area = st.o.mode === 'area', b = btn(ICON.type, area ? tr('Show as line chart') : tr('Show as area chart'), () => {
            const m = st.o.mode === 'area' ? 'line' : 'area'; api.update(null, { mode: m }); if (st.o.onModeChange) st.o.onModeChange(m, api);
          });
          b.setAttribute('aria-pressed', String(area));
        } else if (k === 'menu') { // the same chart menu as the ⋮ on the zoom toolbar (that one is hidden when the header has it)
          const b = btn(ICON.menu, tr('More actions'), () => openMenu(b));
          b.setAttribute('aria-haspopup', 'menu'); b.setAttribute('aria-expanded', 'false');
        } else if (k === 'close') btn(ICON.close, tr('Close chart'), () => st.o.onClose && st.o.onClose(api));
      }
      hd.append(left, tools);
      zMenu.hidden = !!tools.querySelector('[aria-haspopup=menu]');
    }
    const fileName = () => { const h = st.o.header || {}; return ([h.object, h.metric].filter(Boolean).join(' ') || st.o.title || 'chart').replace(/[\\/:*?"<>|]+/g, '_'); };
    function save(href, name) { const a = mk('a', '', { href, download: name }); document.body.append(a); a.click(); a.remove(); }
    function defaultMenu(f) {
      if (f === 'csv') { const u = URL.createObjectURL(new Blob(['\ufeff' + api.toCSV()], { type: 'text/csv' })); save(u, fileName() + '.csv'); setTimeout(() => URL.revokeObjectURL(u), 4e3); }
      else if (f === 'png') save(api.toPNG(), fileName() + '.png');
    }

    /* ---------- zoom, pan, Y axis, sync, maximize, chart menu ---------- */
    // Charts in one group (opts.group, or the nearest element with data-lcgroup: a live tab, an Edge card, a board panel)
    // follow each other's zoom and crosshair while "Sync" is on in both.
    const grpOf = () => st.o.group || root.closest('[data-lcgroup]');
    function peers() {
      if (!st.ui.sync) return [];
      const g = grpOf(); if (!g) return [];
      const out = []; for (const e of REG) if (e !== reg && e.api && e.grp() === g && e.syncOn()) out.push(e.api);
      return out;
    }
    // Set the time window [a, b] (ms) or null for the whole range. quiet: from a linked chart (no onZoom, no re-broadcast).
    // Live charts: a window that reaches the latest value follows it (st.zoom null, st.span = its width; Infinity = all kept);
    // a window that ends earlier is held (st.zoom set, "Resume live" shows). keepSpan: r null keeps the chosen width (Resume live).
    function setZoom(r, quiet, keepSpan) {
      let span = keepSpan ? st.span : null;
      if (r) {
        const [A, B] = xBounds(), ms = minSpan(); let a = +r[0], b = +r[1];
        if (!(b > a)) return;
        if (b - a < ms) { const c = (a + b) / 2; a = c - ms / 2; b = c + ms / 2; }
        const whole = b - a >= (B - A) * 0.999;
        if (whole) { a = A; b = B; } else { if (a < A) { b += A - a; a = A; } if (b > B) { a -= b - B; b = B; } }
        if (st.o.live && st.T.length) {
          const tol = Math.max((st.step || 1000) * 1.5, (b - a) * 0.02), w = (st.o.window || 300) * 1e3;
          if (b >= B - tol) { span = whole ? Infinity : b - a; if (Math.abs(span - w) < w * 0.01) span = null; r = null; }
          else r = [a, b];
        } else r = whole ? null : [a, b];
      }
      applyView(r, span, quiet);
    }
    function applyView(r, span, quiet) {
      const same = ((!r && !st.zoom) || (r && st.zoom && r[0] === st.zoom[0] && r[1] === st.zoom[1])) && span === st.span;
      st.zoom = r; st.span = span; if (!r) st.held = 0;
      schedule(3);
      if (!quiet && !same) {
        for (const p of peers()) p._syncView(r, span);
        // opts.zoomDelay (ms): the page reloads data for the new range (Recorded Values), so wheel and pan steps are
        // reported once they settle. Reset is reported at once.
        const z = st.o.zoomDelay; clearTimeout(st.zt);
        if (st.o.onZoom) { if (z && r) st.zt = setTimeout(() => { if (!st.dead && st.o.onZoom) st.o.onZoom(st.zoom); }, z); else st.o.onZoom(r); }
      }
    }
    function zoomBy(f, tc) {
      if (!st.T.length) return false;
      const [a, b] = xDomain();
      if (tc == null || !(tc >= a && tc <= b)) tc = st.h >= 0 && st.T[st.h] >= a && st.T[st.h] <= b ? st.T[st.h] : (a + b) / 2;
      if (f > 1 && !partial()) return false; // already showing everything kept
      if (f > 1 && following()) tc = b; // zooming out a live view keeps following: widen to the left
      setZoom([tc - (tc - a) * f, tc + (b - tc) * f]); return true;
    }
    // Move the window by dt ms (negative: earlier). Works on a following live view too (it then holds).
    function panBy(dt) { if (!st.T.length || !partial()) return false; const [a, b] = xDomain(); setZoom([a + dt, b + dt], false, true); return true; }
    function resetView() { st.yz = null; setZoom(null); }
    // Resume live: follow the latest values again, keeping the width the viewer was looking at.
    function resume() { const w = st.zoom ? st.zoom[1] - st.zoom[0] : st.span, d = (st.o.window || 300) * 1e3; applyView(null, w == null || w === Infinity || Math.abs(w - d) < d * 0.01 ? (w === Infinity ? w : null) : w); }
    // Fit to data: time range from the first to the last value of the visible lines, Y axis tight around the values.
    function fitData() {
      let a = Infinity, b = -Infinity;
      for (const s of st.S) {
        if (st.hid.has(s.name)) continue;
        let i = 0; while (i < s.v.length && s.v[i] == null) i++; let j = s.v.length - 1; while (j >= 0 && s.v[j] == null) j--;
        if (i <= j) { a = Math.min(a, s.t[i]); b = Math.max(b, s.t[j]); }
      }
      st.yz = null; st.ui.ymode = 'fit';
      if (b > a) { const h = st.o.mode === 'bar' ? st.step / 2 : 0; setZoom([a - h, b + h]); } else setZoom(null);
    }
    function setUi(o) {
      Object.assign(st.ui, o);
      if ('ymode' in o && o.ymode !== 'fixed') st.ui.yfix = null;
      if ('ymode' in o || 'yfix' in o) st.yz = null;
      schedule(3); if (st.o.onUi) st.o.onUi(Object.assign({}, st.ui), api);
    }
    let hintT = 0;
    function showHint(txt, ms) {
      hint.textContent = txt; hint.hidden = false; clearTimeout(hintT); hintT = setTimeout(() => { hint.hidden = true; }, ms || 1800);
    }

    // Maximize: the chart's card (opts.maxEl, or the nearest .lchart / stack cell / .card) fills the window over a dimmed page.
    let maxKey = null;
    function maximize(on) {
      if (!!on === !!st.max) return;
      if (on) {
        const t = st.o.maxEl || root.closest('.lchart,.lc-cell,.card') || root, back = mk('div', 'lc-back');
        back.onclick = () => maximize(false); document.body.append(back);
        st.max = { t, back, h: st.o.height, fo: document.activeElement }; fitLegend();
        const other = Math.max(0, t.offsetHeight - plot.offsetHeight); // title, legend, notes around the plot
        t.classList.add('lc-maxed');
        st.o.height = Math.max(240, Math.round(t.clientHeight - other - 8));
        maxKey = e => { if (isKey(e, 'restore') && !st.menu) { e.preventDefault(); maximize(false); } };
        document.addEventListener('keydown', maxKey, true);
        co.focus({ preventScroll: true });
      } else {
        const m = st.max; st.max = null; m.t.classList.remove('lc-maxed'); m.back.remove(); st.o.height = m.h; fitLegend();
        document.removeEventListener('keydown', maxKey, true); maxKey = null;
        if (m.fo && m.fo.isConnected) try { m.fo.focus({ preventScroll: true }); } catch (e) { /* ignore */ }
      }
      plot._h = 0; measure(); schedule(3);
    }

    // The chart menu (⋮): zoom, range selector axes, pan, Y axis, display options, sync, maximize, downloads.
    // Built each time it opens so check marks show the current state. Keyboard: arrows, Home/End, Esc.
    // Help (?): every way to zoom and move, in the screen language. Uses the menu popover frame.
    function openHelp(btn) {
      if (st.menu) { const was = st.menu.btn; closeMenu(); if (was === btn) return; }
      const box = mk('div', 'lc-menu lc-pop', { role: 'dialog', 'aria-label': tr('How to zoom and move this chart'), tabindex: '-1' });
      const h = mk('div', 'lc-mh'); h.textContent = tr('How to zoom and move this chart');
      const g = mk('div', 'lc-help'), rows = [
        [tr('Drag across the chart'), tr('Zoom to that time range')],
        [tr('Ctrl + scroll'), tr('Zoom in or out at the pointer (a plain scroll also zooms after the pointer rests on the chart)')],
        ['+ / −', tr('Zoom in / zoom out. Zooming out goes back to every value kept since the page opened')],
        [tr('Drag the time axis'), tr('Move earlier or later (also Shift + drag, or the hand tool)')],
        ['← / →', tr('Move a quarter of the window. Shift + ← / → reads the values one by one')],
        [tr('Overview bar'), tr('Drag the window to move, drag its edges to widen or narrow it, click elsewhere to jump there')],
        [tr('Live'), tr('Zooming or moving back holds the view; new values keep arriving. Resume live (or End) follows the latest values again')],
        [tr('Double-click · 0'), tr('Back to the default view')],
        ['V · Esc', tr('Maximize this chart / restore it')],
      ];
      if (root.closest('[data-lcl]')) rows.push(['⠿', tr('Drag the handle in the card header to move the card; drag the bottom-right corner to resize it')]);
      for (const [k, v] of rows) { const a = mk('b'), b = mk('span'); a.textContent = k; b.textContent = v; g.append(a, b); }
      // opts.about: where the values come from and how to read them (kept here instead of a paragraph under the card).
      // Each entry is a string or an array of strings translated one by one and joined.
      const ab = [].concat(st.o.about || []).filter(Boolean);
      if (ab.length) {
        const ah = mk('div', 'lc-mh'), ad = mk('div', 'lc-about'); ah.textContent = tr('About this chart');
        for (const z of ab) { const p = mk('p'); p.textContent = [].concat(z).map(tr).join(''); ad.append(p); }
        box.append(ah, ad);
      }
      box.append(h, g); root.append(box);
      const r = btn.getBoundingClientRect(), mw = box.offsetWidth, mh = box.offsetHeight;
      box.style.left = clamp(r.right - mw, 8, Math.max(8, innerWidth - mw - 8)) + 'px';
      box.style.top = (r.bottom + 4 + mh > innerHeight - 8 && r.top - 4 - mh > 8 ? r.top - 4 - mh : clamp(r.bottom + 4, 8, Math.max(8, innerHeight - mh - 8))) + 'px';
      st.menu = { el: box, btn }; btn.setAttribute('aria-expanded', 'true'); schedule(1);
      menuOff = e => { if (!box.contains(e.target) && !btn.contains(e.target)) closeMenu(); };
      document.addEventListener('pointerdown', menuOff, true);
      box.onkeydown = e => { if (e.key === 'Escape' || e.key === 'Tab') { e.preventDefault(); e.stopPropagation(); closeMenu(); btn.focus(); } };
      box.focus({ preventScroll: true });
    }
    function closeMenu() {
      if (menuOff) { document.removeEventListener('pointerdown', menuOff, true); menuOff = null; }
      const m = st.menu; if (!m) return; st.menu = null; m.el.remove(); m.btn.setAttribute('aria-expanded', 'false'); schedule(1);
      return m.btn;
    }
    function openMenu(btn) {
      if (st.menu) { const was = st.menu.btn; closeMenu(); if (was === btn) return; }
      const menu = mk('div', 'lc-menu lc-pop', { role: 'menu', 'aria-label': tr('Chart options') });
      const done = (fn, keep) => e => { if (e) e.stopPropagation(); if (!keep) { closeMenu(); btn.focus(); } fn(); if (keep === 1) fill(); };
      const H = t => { const d = mk('div', 'lc-mh', { role: 'presentation' }); d.textContent = t; menu.append(d); };
      const S = () => menu.append(mk('div', 'lc-ms', { role: 'separator' }));
      const I = (label, fn, o = {}) => {
        const b = mk('button', 'lc-mi', { type: 'button', role: o.role || 'menuitem', 'data-k': o.k || '' });
        if (o.role) b.setAttribute('aria-checked', String(!!o.on));
        const ck = mk('span', 'ck', { 'aria-hidden': 'true' }); ck.textContent = o.role === 'menuitemradio' ? (o.on ? '●' : '') : o.role ? (o.on ? '✓' : '') : '';
        const t = mk('span'); t.textContent = label; b.append(ck, t);
        if (o.kb) { const k = mk('span', 'kb', { 'aria-hidden': 'true' }); k.textContent = o.kb; b.append(k); }
        if (o.off) { b.setAttribute('aria-disabled', 'true'); if (o.why) b.title = o.why; b.onclick = e => e.stopPropagation(); }
        else b.onclick = done(fn, o.keep);
        menu.append(b); return b;
      };
      function fill() {
        const f = document.activeElement && menu.contains(document.activeElement) ? document.activeElement.dataset.k : null;
        menu.replaceChildren(); const u = st.ui, z = !!(st.zoom || st.yz);
        H(tr('Zoom'));
        I(tr('Zoom in'), () => zoomBy(1 / 1.6), { k: 'zin', kb: '+' });
        I(tr('Zoom out'), () => zoomBy(1.6), { k: 'zout', kb: '-', off: !partial() });
        if (st.o.live && st.zoom) I(tr('Resume live'), resume, { k: 'resume', kb: 'End' });
        I(tr('Reset zoom'), resetView, { k: 'reset', kb: '0', off: !z && !(st.o.live && st.span != null) });
        I(tr('Fit to data'), fitData, { k: 'fit' });
        I(tr('Zoom by X (drag across the time axis)'), () => setUi({ zx: !u.zx }), { k: 'zx', role: 'menuitemcheckbox', on: u.zx, keep: 1 });
        I(tr('Zoom by Y (drag across the value axis)'), () => setUi({ zy: !u.zy }), { k: 'zy', role: 'menuitemcheckbox', on: u.zy, keep: 1 });
        I(tr('Pan (drag, or Shift + drag)'), () => setUi({ pan: !u.pan }), { k: 'pan', role: 'menuitemcheckbox', on: u.pan, keep: 1 });
        S(); H(tr('Y axis'));
        for (const [m, l] of [['auto', tr('Automatic')], ['zero', tr('Start at zero')], ['fit', tr('Fit to values')]]) I(l, () => setUi({ ymode: m }), { k: 'y-' + m, role: 'menuitemradio', on: u.ymode === m && !st.yz, keep: 1 });
        I(tr('Fixed range…'), () => fixedForm(), { k: 'y-fixed', role: 'menuitemradio', on: u.ymode === 'fixed' && !st.yz, keep: 2 });
        S(); H(tr('Show on the chart'));
        I(tr('Data points'), () => setUi({ pts: !u.pts }), { k: 'pts', role: 'menuitemcheckbox', on: u.pts, keep: 1 });
        I(tr('Values on hover'), () => setUi({ tips: !u.tips }), { k: 'tips', role: 'menuitemcheckbox', on: u.tips, keep: 1 });
        I(tr('Trend line'), () => setUi({ trend: !u.trend }), { k: 'trend', role: 'menuitemcheckbox', on: u.trend, keep: 1, off: st.o.mode === 'stacked' });
        I(tr('Peak and minimum (one line)'), () => setUi({ mm: !u.mm }), { k: 'mm', role: 'menuitemcheckbox', on: u.mm, keep: 1, off: st.o.mode === 'stacked' });
        if (st.hid.size) I(tr('Show all lines'), () => { st.hid.clear(); st.o.hidden = []; paintLegend(); schedule(3); if (st.o.onToggle) st.o.onToggle([]); }, { k: 'showall' });
        S();
        if (grpOf()) I(tr('Sync zoom and crosshair with the other charts here'), () => setUi({ sync: !u.sync }), { k: 'sync', role: 'menuitemcheckbox', on: u.sync, keep: 1 });
        I(st.max ? tr('Restore size') : tr('Maximize'), () => maximize(!st.max), { k: 'max', kb: st.max ? 'Esc' : 'V' });
        const ext = (st.o.menu || (st.o.header || {}).menu || []);
        if (st.o.downloads !== false || ext.length) S();
        for (const [f, label] of (st.o.downloads === false ? [] : [['csv', tr('Download CSV')], ['png', tr('Download PNG')]]).concat(ext.map(([f, l]) => [f, tr(l)]))) I(label, () => (st.o.onMenu || defaultMenu)(f, api), { k: 'dl-' + f });
        // Shared image export (static/topo/export.js, ux-vision 9-5): same dialog as the diagrams, chart canvas laid over its own header and legend
        if (window.LExport) { const h = st.o.header || {}; I(tr('Export image (PNG, JPEG, SVG)'), () => LExport.dialog({ kind: 'canvas', el: root, meta: { screen: 'chart', title: h.metric || st.o.title || 'Chart', target: h.object || '', t: st.L ? st.L.x1 : Date.now(), legend: st.S.filter(s => !st.hid.has(s.name)).map(s => s.name) } }), { k: 'dl-export' }); }
        const back = f && menu.querySelector(`[data-k="${f}"]`); if (back) back.focus();
      }
      function fixedForm() {
        const L = st.L || {}, cur = st.ui.yfix || [L.lo, L.hi];
        const box = mk('div', 'lc-mf', { role: 'group', 'aria-label': tr('Fixed range…') });
        const lab = (t, v) => { const l = mk('label'); l.textContent = t; const i = mk('input', '', { type: 'number', step: 'any' }); i.value = v == null ? '' : +(+v).toPrecision(6); l.htmlFor = i.id = 'lc-' + Math.random().toString(36).slice(2, 8); box.append(l, i); return i; };
        const a = lab(tr('Minimum'), cur[0]), b = lab(tr('Maximum'), cur[1]), er = mk('div', 'e', { role: 'alert' });
        const bt = mk('div', 'b'), ok = mk('button', 'p', { type: 'button' }), no = mk('button', '', { type: 'button' });
        ok.textContent = tr('Apply'); no.textContent = tr('Cancel'); bt.append(no, ok); box.append(er, bt);
        const apply = () => {
          const lo = parseFloat(a.value), hi = parseFloat(b.value);
          if (!isFinite(lo) || !isFinite(hi) || !(hi > lo)) { er.textContent = tr('Enter a minimum that is smaller than the maximum'); return; }
          closeMenu(); btn.focus(); setUi({ ymode: 'fixed', yfix: [lo, hi] });
        };
        ok.onclick = e => { e.stopPropagation(); apply(); }; no.onclick = e => { e.stopPropagation(); fill(); };
        box.onkeydown = e => { if (e.key === 'Enter') { e.preventDefault(); apply(); } e.stopPropagation(); if (e.key === 'Escape') { e.preventDefault(); fill(); } };
        menu.replaceChildren(box); a.focus(); a.select();
      }
      fill(); root.append(menu);
      const r = btn.getBoundingClientRect(), mw = menu.offsetWidth, mh = menu.offsetHeight;
      menu.style.left = clamp(r.right - mw, 8, Math.max(8, innerWidth - mw - 8)) + 'px';
      menu.style.top = (r.bottom + 4 + mh > innerHeight - 8 && r.top - 4 - mh > 8 ? r.top - 4 - mh : clamp(r.bottom + 4, 8, Math.max(8, innerHeight - mh - 8))) + 'px';
      st.menu = { el: menu, btn }; btn.setAttribute('aria-expanded', 'true'); schedule(1);
      menuOff = e => { if (!menu.contains(e.target) && !btn.contains(e.target)) closeMenu(); };
      document.addEventListener('pointerdown', menuOff, true);
      menu.onkeydown = e => {
        const its = [...menu.querySelectorAll('button.lc-mi:not([aria-disabled=true])')], i = its.indexOf(document.activeElement);
        if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); closeMenu(); btn.focus(); }
        else if (e.key === 'ArrowDown' || e.key === 'ArrowUp') { e.preventDefault(); const n = its.length; if (n) its[(i + (e.key === 'ArrowDown' ? 1 : n - 1) + (i < 0 && e.key === 'ArrowUp' ? 1 : 0)) % n].focus(); }
        else if (e.key === 'Home' || e.key === 'End') { e.preventDefault(); if (its.length) its[e.key === 'Home' ? 0 : its.length - 1].focus(); }
        else if (e.key === 'Tab') { closeMenu(); }
      };
      const first = menu.querySelector('button.lc-mi:not([aria-disabled=true])'); if (first) first.focus();
    }

    /* ---------- scheduling ---------- */
    function hoverFromPx() {
      const L = st.L; if (st.hpx == null || !L) return;
      st.h = st.hpx < L.pl - 4 || st.hpx > L.pl + L.pw + 4 ? -1 : nearest(st.T, clamp(L.inv(st.hpx), L.x0, L.x1));
    }
    function frame() {
      st.raf = 0; if (st.dead || st.asleep) return; // a released chart keeps st.dirty and repaints when it wakes
      if (!root.isConnected) { if (!reg.off) reg.off = Date.now(); return; } // nothing to paint off-document; the sweep releases it
      const d = st.dirty; st.dirty = 0;
      if (!st.W) return;
      if (d & 1) { readTheme(); drawBase(); }
      hoverFromPx(); drawOver();
      const t = st.h >= 0 && !st.ext ? st.T[st.h] : null; // tell listeners (LChart.stack) where the crosshair is
      if (t !== st.lastHover && !st.ext) { st.lastHover = t; if (st.o.onHover) st.o.onHover(t); for (const p of peers()) p.setHover(t); }
    }
    function schedule(bits) { st.dirty |= bits; if (!st.raf && !st.asleep && !st.dead) st.raf = requestAnimationFrame(frame); }
    function measure() {
      if (st.dead) return;
      if (st.asleep) { if (!root.isConnected) return; wake(); }
      const want = st.o.height || 240;
      if (plot._h !== want) { plot.style.height = want + 'px'; plot._h = want; }
      // A flex parent (a Boards panel with several charts) may shrink the plot below the asked height:
      // draw at the real size, otherwise the canvas is stretched and text looks squashed.
      const w = plot.clientWidth, h = plot.clientHeight || want;
      if (w !== st.W) fitLegend();
      if (w !== st.W || h !== st.H || (window.devicePixelRatio || 1) !== st.dpr) { st.W = w; st.H = h; st.dpr = window.devicePixelRatio || 1; st.padL = 0; schedule(3); }
    }

    /* ---------- input ---------- */
    // Mouse wheel zooms the time axis at the pointer. To keep page scrolling working, a plain wheel zooms only once the
    // pointer has rested on the plot (ARM_MS without wheel events), after a click on it, or with Ctrl / ⌘ (also trackpad
    // pinch). Scrolling down on a chart that is not zoomed passes to the page. Horizontal wheel / Shift + wheel pans.
    const pos = e => { const r = co.getBoundingClientRect(); return [e.clientX - r.left, e.clientY - r.top]; };
    const ARM_MS = RULES.step.wheelArmMs; let armT = 0;
    const arm = () => { clearTimeout(armT); armT = setTimeout(() => { armT = 0; st.arm = true; }, ARM_MS); };
    co.addEventListener('pointerenter', e => { if (e.pointerType === 'mouse') arm(); });
    const onAxis = (y, L) => y > L.pt + L.ph + 2; // the time-axis labels: drag there to move (Grafana style)
    co.addEventListener('pointermove', e => {
      const [x, y] = pos(e); st.hpx = x; st.py = y; st.kb = false; st.ext = false;
      if (!st.arm && !armT && e.pointerType === 'mouse') arm();
      if (st.panD) { // pan: the view follows the pointer
        const d = st.panD, L = st.L;
        if (d.z) setZoom([d.z[0] - (x - d.x) / d.sx, d.z[1] - (x - d.x) / d.sx], false, true);
        if (d.yz) { const dv = (y - d.y) / d.sy; st.yz = [d.yz[0] + dv, d.yz[1] + dv]; }
        if (L) schedule(3);
        return;
      }
      if (st.drag) { st.drag.b = x; st.drag.yb = y; }
      else if (st.L) { const ax = onAxis(y, st.L) && partial(); if (co.classList.contains('axis') !== ax) { co.classList.toggle('axis', ax); co.title = ax ? tr(RULES.text.axis) : ''; } }
      schedule(2); // coalesced to one overlay redraw per animation frame
    });
    co.addEventListener('pointerleave', e => {
      clearTimeout(armT); armT = 0; st.arm = false;
      if (!st.drag && !st.panD && e.pointerType !== 'touch') { st.hpx = null; st.h = -1; schedule(2); }
    });
    co.addEventListener('pointerdown', e => {
      if (e.button !== 0 || !st.L) return;
      const [x, y] = pos(e), L = st.L; st.arm = true; clearTimeout(armT); armT = 0;
      if (st.ui.pan || e.shiftKey || onAxis(y, L)) {
        const px = partial();
        if (px || st.yz) { st.panD = { x, y, z: px ? xDomain() : null, yz: st.yz && st.yz.slice(), sx: L.sx, sy: L.sy }; co.classList.add('drag'); capture(e); schedule(2); }
        else if (!onAxis(y, L)) showHint(tr('Everything kept is already shown. Zoom in first, then drag to move'));
        return;
      }
      st.drag = { a: x, b: x, ya: y, yb: y }; capture(e);
      st.hpx = x; st.py = y; st.kb = false; st.ext = false; schedule(2); // a tap also shows the tooltip
    });
    function capture(e) { try { co.setPointerCapture(e.pointerId); } catch (x) { /* synthetic or already released pointer */ } }
    const endPan = () => { st.panD = null; co.classList.remove('drag'); schedule(3); };
    co.addEventListener('pointercancel', () => { st.drag = null; if (st.panD) endPan(); });
    co.addEventListener('pointerup', e => {
      if (st.panD) { endPan(); return; }
      const d = st.drag, L = st.L; st.drag = null; if (!d || !L) return;
      const wx = Math.abs(d.b - d.a) > 6 && st.ui.zx, wy = Math.abs(d.yb - d.ya) > 6 && st.ui.zy;
      if (wx || wy) { // range selector
        if (wy) {
          const a = L.invY(clamp(Math.max(d.ya, d.yb), L.pt, L.pt + L.ph)), b = L.invY(clamp(Math.min(d.ya, d.yb), L.pt, L.pt + L.ph));
          if (b - a > (L.hi - L.lo) * 1e-4) st.yz = [a, b];
        }
        if (wx) { const a = L.inv(clamp(Math.min(d.a, d.b), L.pl, L.pl + L.pw)), b = L.inv(clamp(Math.max(d.a, d.b), L.pl, L.pl + L.pw)); setZoom([a, b]); }
        schedule(3);
      } else { schedule(2); if (st.o.onPointClick && st.h >= 0) st.o.onPointClick(st.T[st.h]); }
    });
    let wheelHintT = 0;
    co.addEventListener('wheel', e => {
      const L = st.L; if (!L || !st.T.length || !empty.hidden) return;
      const t0 = performance.now(), unit = e.deltaMode === 1 ? 16 : e.deltaMode === 2 ? st.H : 1;
      const dx = e.deltaX * unit, dy = e.deltaY * unit, mod = e.ctrlKey || e.metaKey;
      if ((Math.abs(dx) > Math.abs(dy) || (e.shiftKey && !mod)) && !mod) { // horizontal: move the window
        if (!partial() || !(st.arm || e.shiftKey)) return;
        e.preventDefault(); panBy((Math.abs(dx) > Math.abs(dy) ? dx : dy) / L.sx * 1.0); st.perf.wheel = performance.now() - t0; return;
      }
      if (!dy) return;
      if (!mod && !st.arm) { // page scroll passes through; tell how to zoom (at most every 20 s per page)
        arm(); const n = Date.now(); if (n - (window.__lcHintT || 0) > 2e4) { window.__lcHintT = n; showHint(tr('To zoom, rest the pointer on the chart and scroll, or hold Ctrl and scroll'), 2600); }
        return;
      }
      if (dy > 0 && !partial()) { if (mod) e.preventDefault(); return; } // already showing everything: let the page scroll
      e.preventDefault(); clearTimeout(wheelHintT);
      const f = clamp(Math.exp(clamp(dy, -400, 400) * (mod ? 0.006 : 0.0018)), 0.6, 1.66);
      const [x] = pos(e); zoomBy(f, L.inv(clamp(x, L.pl, L.pl + L.pw)));
      st.perf.wheel = performance.now() - t0;
    }, { passive: false });
    co.addEventListener('dblclick', e => { if (st.L && onAxis(pos(e)[1], st.L)) return; resetView(); });
    reset.onclick = e => { e.stopPropagation(); if (st.o.live && st.zoom) resume(); else resetView(); co.focus(); };
    co.addEventListener('focus', () => { st.arm = true; });
    co.addEventListener('keydown', e => {
      const L = st.L; if (!L || !st.T.length) return;
      if (!e.ctrlKey && !e.metaKey && !e.altKey) {
        if (isKey(e, 'zoomIn')) { e.preventDefault(); zoomBy(1 / RULES.step.zoom); return; }
        if (isKey(e, 'zoomOut')) { e.preventDefault(); zoomBy(RULES.step.zoom); return; }
        if (isKey(e, 'reset')) { e.preventDefault(); resetView(); return; }
        if (isKey(e, 'maximize')) { e.preventDefault(); maximize(!st.max); return; }
        if (isKey(e, 'help')) { e.preventDefault(); openHelp(zHelp); return; }
        if (isKey(e, 'resume') && st.o.live && st.zoom) { e.preventDefault(); resume(); return; }
      }
      // Left / right: move the window a quarter of its width (Ctrl / Alt too). When everything is shown, or with Shift:
      // step the crosshair one value at a time (keyboard reading of values).
      if ((e.key === RULES.keys.panEarlier || e.key === RULES.keys.panLater) && !e.shiftKey && !e.metaKey) {
        const [a, b] = xDomain();
        if (panBy((b - a) * RULES.step.pan * (e.key === RULES.keys.panEarlier ? -1 : 1)) || partial()) { e.preventDefault(); st.h = -1; schedule(2); return; }
      }
      const lo = lb(st.T, L.x0), hi = Math.max(lo, lb(st.T, L.x1 + 1) - 1), n = 1;
      let h = st.h < 0 ? hi : st.h;
      if (e.key === 'ArrowLeft') h -= n; else if (e.key === 'ArrowRight') h += n;
      else if (e.key === 'Home') h = lo; else if (e.key === 'End') h = hi;
      else if (e.key === 'Escape') { if (st.max) return; st.h = -1; schedule(2); return; }
      else if (e.key === 'Enter' && st.h >= 0 && st.o.onPointClick) { st.o.onPointClick(st.T[st.h]); return; }
      else return;
      e.preventDefault(); st.kb = true; st.ext = false; st.hpx = null; st.h = clamp(h, lo, hi);
      tip.setAttribute('aria-live', 'polite'); schedule(2);
    });
    co.addEventListener('blur', () => { if (st.kb) { st.h = -1; st.kb = false; tip.setAttribute('aria-live', 'off'); schedule(2); } });

    /* ---------- overview input: drag the window, drag its edges, click elsewhere to move there ---------- */
    const npos = e => e.clientX - nc.getBoundingClientRect().left;
    const navPart = px => { const g = st.navG; if (!g) return ''; if (Math.abs(px - g.x0) <= 6) return 'l'; if (Math.abs(px - g.x1) <= 6) return 'r'; return px > g.x0 && px < g.x1 ? 'in' : 'out'; };
    nc.addEventListener('pointermove', e => {
      const px = npos(e), d = st.navDr;
      if (!d) { const p = navPart(px); nc.className = p === 'l' || p === 'r' ? 'edge' : p === 'in' ? 'in' : ''; return; }
      const dt = (px - d.px) / d.g.sc, ms = minSpan();
      if (d.m === 'in') setZoom([d.a + dt, d.b + dt], false, true);
      else if (d.m === 'l') setZoom([Math.min(d.a + dt, d.b - ms), d.b], false, true);
      else if (d.m === 'r') setZoom([d.a, Math.max(d.b + dt, d.a + ms)], false, true);
    });
    nc.addEventListener('pointerdown', e => {
      if (e.button !== 0 || !st.navG) return; e.preventDefault();
      const px = npos(e), g = st.navG; let m = navPart(px), [a, b] = xDomain();
      if (m === 'out') { const c = g.inv(px), w = b - a; setZoom([c - w / 2, c + w / 2], false, true); [a, b] = xDomain(); m = 'in'; }
      st.navDr = { m, px, a, b, g }; nc.classList.add('drag');
      try { nc.setPointerCapture(e.pointerId); } catch (x) { /* synthetic pointer */ }
    });
    const navEnd = () => { st.navDr = null; nc.classList.remove('drag'); };
    nc.addEventListener('pointerup', navEnd); nc.addEventListener('pointercancel', navEnd);
    nc.addEventListener('dblclick', () => resetView());
    nav.addEventListener('keydown', e => {
      const [a, b] = xDomain(), w = b - a;
      if (e.key === 'ArrowLeft' || e.key === 'ArrowRight') { e.preventDefault(); panBy(w * 0.25 * (e.key === 'ArrowLeft' ? -1 : 1)); }
      else if (e.key === '+' || e.key === '=') { e.preventDefault(); zoomBy(1 / 1.6); }
      else if (e.key === '-' || e.key === '_') { e.preventDefault(); zoomBy(1.6); }
      else if (e.key === 'Home') { e.preventDefault(); const [A] = xBounds(); setZoom([A, A + w], false, true); }
      else if (e.key === 'End') { e.preventDefault(); if (st.o.live) resume(); else { const [, B] = xBounds(); setZoom([B - w, B]); } }
      else if (e.key === '0') { e.preventDefault(); resetView(); }
    });
    nav.addEventListener('wheel', e => { // horizontal wheel (or Shift + wheel) over the overview: move along the timeline
      if (!partial() || !(Math.abs(e.deltaX) > Math.abs(e.deltaY) || e.shiftKey)) return; const g = st.navG; if (!g) return; e.preventDefault();
      const d = Math.abs(e.deltaX) > Math.abs(e.deltaY) ? e.deltaX : e.deltaY; panBy(d / g.sc * 0.5);
    }, { passive: false });

    // Theme changes (OS scheme switch or an attribute change on <html>) come from the shared registry.
    const reg = {
      root, off: 0,
      theme: () => schedule(3),
      sleep() { regDel(reg); st.asleep = true; cancelAnimationFrame(st.raf); st.raf = 0; st.dirty |= 3; closeMenu(); if (st.max) maximize(false); },
      grp: () => grpOf(), syncOn: () => st.ui.sync, api: null,
    };
    function wake() { st.asleep = false; regAdd(reg); schedule(3); }
    regAdd(reg);
    const ro = new ResizeObserver(measure); ro.observe(plot);

    /* ---------- public API ---------- */
    const api = {
      update(series, o) {
        if (o) st.o = Object.assign({}, st.o, o, { y: Object.assign({}, st.o.y, o.y) });
        if (o && Array.isArray(o.hidden)) { st.hid = new Set(o.hidden); paintLegend(); } // series hidden by the viewer (kept across redraws)
        if (series) {
          const names = series.map(s => s.name).join('\u0001'), same = names === st.S.map(s => s.name).join('\u0001');
          st.S = []; st.byName.clear();
          for (const s of series) addSeries(s);
          for (const n of [...st.hid]) if (!st.byName.has(n) && !(st.o.hidden || []).includes(n)) st.hid.delete(n);
          rebuildT();
          if (!same) legend(); else for (let i = 0; i < lg.children.length; i++) lg.children[i]._s = st.S[i];
        } else if (o && 'legend' in o) legend();
        if (o && ('header' in o || 'mode' in o || 'onClose' in o)) header();
        measure(); schedule(3); return api;
      },
      // Live sampling: append one timestamp. Trims points older than the window; no legend rebuild
      // unless a new series name appears.
      append(t, vals) {
        let added = false;
        const put = (s, v) => {
          const n = s.t.length; v = v == null || !isFinite(v) ? null : +v;
          if (n && t <= s.t[n - 1]) { if (t === s.t[n - 1]) s.v[n - 1] = v; return; }
          s.t.push(t); s.v.push(v); if (n < 40 || !(n % 16)) s.step = median(s.t); // keep following the device's real interval
        };
        if (Array.isArray(vals)) vals.forEach((v, i) => st.S[i] && put(st.S[i], v));
        else for (const k in vals) { let s = st.byName.get(k); if (!s) { s = addSeries({ name: k }); added = true; } put(s, vals[k]); }
        const T = st.T; if (!T.length || t > T[T.length - 1]) T.push(t); else if (T[lb(T, t)] !== t) rebuildT();
        if (T.length < 40 || !(T.length % 16)) st.step = median(T) || 1000;
        // Keep every value since the page opened, up to opts.keep (default 6 h) and a point budget per chart
        // (opts.maxPoints, default 400,000 over all lines, at least 720 per line), so the whole timeline stays reachable
        // by zooming out, panning and the overview. While the live view is held, count new values for "Resume live (+N)".
        const keep = st.o.keep || KEEP_MS, cap = Math.max(720, Math.floor((st.o.maxPoints || MAX_PTS) / Math.max(1, st.S.length)));
        if (st.zoom && st.o.live) st.held++;
        let t0 = Infinity;
        for (const s of st.S) { const k = Math.max(lb(s.t, t - keep), s.t.length - cap); if (k > 0) { s.t.splice(0, k); s.v.splice(0, k); } if (s.t.length && s.t[0] < t0) t0 = s.t[0]; }
        const k = lb(T, Math.max(t - keep, t0 === Infinity ? t : t0)); if (k) T.splice(0, k);
        if (added) legend();
        schedule(3); return api;
      },
      resize() { measure(); schedule(3); return api; },
      // Releases everything: frame, ResizeObserver, registry entry (shared theme hooks), menu listener, DOM.
      destroy() {
        if (st.dead) return; if (st.max) maximize(false); closeMenu(); st.dead = true; cancelAnimationFrame(st.raf); st.raf = 0; ro.disconnect();
        regDel(reg); closeMenu(); root.remove();
      },
      get destroyed() { return st.dead; },
      // Show or hide a series by name (same as clicking its legend item).
      toggle(name, isolate) { toggle(name, isolate); return api; },
      resetZoom() { resetView(); return api; },
      // Set the zoom window [t0, t1] (ms) or null; silent = do not fire onZoom nor zoom the linked charts (LChart.stack).
      zoom(r, silent) { setZoom(r, silent); return api; },
      _syncZoom(r) { setZoom(r, true); return api; },
      _syncView(r, span) { applyView(r && r.slice(), span, true); return api; },
      // Live: follow the latest values again with the chosen width (same as the Resume live button).
      resume() { resume(); return api; },
      // Zoom by factor f (<1 in, >1 out) around time t (ms, default: crosshair or centre). Returns false when nothing changed.
      zoomBy(f, t) { return zoomBy(f, t); },
      pan(dt) { return panBy(dt); },
      fit() { fitData(); return api; },
      // Viewer options: {zx, zy, pan, ymode: auto|zero|fit|fixed, yfix: [min, max], pts, tips, trend, mm, sync}
      set(o) { setUi(o || {}); return api; },
      maximize(on) { maximize(on == null ? !st.max : !!on); return api; },
      menu(btn) { openMenu(btn || zMenu); return api; },
      get view() { return { zoom: st.zoom && st.zoom.slice(), span: st.span, follow: !!(st.o.live && !st.zoom), bounds: st.T.length ? xBounds() : null, nav: !nav.hidden, ui: Object.assign({}, st.ui), max: !!st.max, held: st.held, x: st.L ? [st.L.x0, st.L.x1] : null, yr: st.L ? [st.L.lo, st.L.hi] : null, plot: st.L ? [st.L.pl, st.L.pw] : null, peers: peers().length }; },
      // Show the crosshair and tooltip at time t (ms) as if hovered; null hides it. Does not fire onHover.
      setHover(t) {
        st.ext = true; st.kb = false; st.hpx = null;
        let h = t == null ? -1 : nearest(st.T, t); if (h >= 0 && Math.abs(st.T[h] - t) > gapMs()) h = -1;
        st.h = h; schedule(2); return api;
      },
      // Export: CSV text (one row per timestamp) and a PNG data URL of the plot on the card colour.
      toCSV() {
        const unit = (st.o.y || {}).unit, q = v => { if (/^[=+\-@\t\r]/.test(v)) v = "'" + v; return /[",\n\r]/.test(v) || v[0] === "'" ? '"' + v.replace(/"/g, '""') + '"' : v; };      // SEC-08: 수식 주입 방지
        const rows = [['Time'].concat(st.S.map(s => q(s.name + ((s.unit || unit) ? ` (${s.unit || unit})` : '')))).join(',')];
        const ptr = st.S.map(() => 0);
        for (const t of st.T) rows.push([tFull(t)].concat(st.S.map((s, i) => { let j = ptr[i]; while (j < s.t.length && s.t[j] < t) j++; ptr[i] = j; return s.t[j] === t && s.v[j] != null ? s.v[j] : ''; })).join(','));
        return rows.join('\r\n');
      },
      toPNG() {
        const c = document.createElement('canvas'), r = st.dpr, th = st.th, title = fileName(), top = 30;
        c.width = cb.width; c.height = cb.height + top * r; const x = c.getContext('2d');
        x.fillStyle = rgba(th.card)[3] > 0.5 ? th.card : '#fff'; x.fillRect(0, 0, c.width, c.height);
        x.scale(r, r); x.fillStyle = th.txt; x.font = `600 13px ${th.font}`; x.textBaseline = 'middle'; x.fillText(title, 8, top / 2);
        x.setTransform(1, 0, 0, 1, 0, 0); x.drawImage(cb, 0, top * r); return c.toDataURL('image/png');
      },
      get options() { return st.o; },
      _layout() { return st.L && { pl: st.L.pl, pr: st.L.pr }; },
      get element() { return root; },
      // Diagnostics: synchronous redraws for benchmarking. hoverAt(px) moves the crosshair.
      _perf: st.perf,
      _drawBase() { readTheme(); drawBase(); return st.perf.base; },
      _hoverAt(px, py) { st.hpx = px; st.py = py == null ? st.H / 2 : py; st.kb = false; hoverFromPx(); drawOver(); return st.perf.over; },
    };
    reg.api = api; root._lc = api;
    api.update(opts.series || [], Object.assign({ mode: 'line', height: 240 }, opts));
    measure(); if (st.W) { st.dirty = 0; readTheme(); drawBase(); drawOver(); } // first paint synchronously
    return api;
  }

  /* ======================================================================= */
  // Several charts stacked vertically on one shared time axis, with a synchronised crosshair and
  // zoom, aligned plot edges and a resize grip under each chart.
  //   LChart.stack(el, [chartOpts, ...], commonOpts) -> {charts, update(i, series, opts), resize(), destroy()}
  function stack(el, list, common) {
    injectCSS();
    const root = mk('div', 'lc-stack'), charts = [];
    el.appendChild(root);
    const live = (common && common.live) || list.some(o => o.live);
    function bounds() {
      let a = Infinity, b = -Infinity;
      for (const o of list) for (const s of o.series || []) for (const p of s.data || []) { if (p[0] < a) a = p[0]; if (p[0] > b) b = p[0]; }
      return a < b ? { min: a, max: b } : null;
    }
    const x = live ? null : bounds();
    list.forEach((o, i) => {
      const cell = mk('div', 'lc-cell'); root.append(cell);
      const c = create(cell, Object.assign({}, common, o, {
        x,
        onHover(t) { charts.forEach((d, j) => j !== i && d.setHover(t)); if (o.onHover) o.onHover(t); },
        onZoom(r) { charts.forEach((d, j) => j !== i && d.zoom(r, true)); if (o.onZoom) o.onZoom(r); },
      }));
      charts.push(c);
      // Resize grip (keyboard: arrow up/down)
      const g = mk('div', 'lc-grip', { role: 'separator', tabindex: '0', 'aria-orientation': 'horizontal', 'aria-label': 'Resize chart', title: 'Drag to resize' });
      const setH = h => c.update(null, { height: clamp(Math.round(h), 90, 900) });
      g.onpointerdown = e => {
        e.preventDefault(); g.setPointerCapture(e.pointerId); const y0 = e.clientY, h0 = c.options.height;
        g.onpointermove = m => setH(h0 + m.clientY - y0);
        g.onpointerup = () => { g.onpointermove = g.onpointerup = null; };
      };
      g.onkeydown = e => { if (e.key === 'ArrowUp' || e.key === 'ArrowDown') { e.preventDefault(); setH(c.options.height + (e.key === 'ArrowUp' ? -16 : 16)); } };
      root.append(g);
    });
    // Align plot edges so the time axes line up, and borrow the theme tokens for the grips.
    function align() {
      const L = charts.map(c => c._layout()).filter(Boolean); if (!L.length) return;
      const mp = { l: Math.max(...L.map(l => l.pl)), r: Math.max(...L.map(l => l.pr)) };
      charts.forEach(c => c.update(null, { minPad: mp }));
      const src = charts[0].element.style; for (const k of ['--lc-line', '--lc-mut', '--lc-focus']) root.style.setProperty(k, src.getPropertyValue(k));
    }
    align();
    return {
      charts,
      update(i, series, o) { if (series) list[i] = Object.assign({}, list[i], { series }); charts[i].update(series, o); if (!live) { const b = bounds(); charts.forEach(c => c.update(null, { x: b })); } align(); },
      resize() { charts.forEach(c => c.resize()); },
      destroy() { charts.forEach(c => c.destroy()); root.remove(); },
    };
  }

  /* ======================================================================= */
  // Wheel zoom for charts drawn outside LChart (Live Logs event histogram), with the same rules as LChart plots:
  // a plain wheel zooms only after the pointer has rested on the chart (or after a click), Ctrl / ⌘ + wheel at once,
  // horizontal wheel or Shift + wheel pans a zoomed chart, scrolling down on a chart that is not zoomed scrolls the page.
  //   LChart.wheelZoom(el, {at(e) -> 0..1 position across the plot, zoom(f, pos) , pan(frac), zoomed() -> bool, hint(text)})
  function wheelZoom(el, h) {
    let arm = false, t = 0;
    const A = () => { clearTimeout(t); t = setTimeout(() => { t = 0; arm = true; }, 350); };
    el.addEventListener('pointerenter', e => { if (e.pointerType === 'mouse') A(); });
    el.addEventListener('pointermove', e => { if (!arm && !t && e.pointerType === 'mouse') A(); });
    el.addEventListener('pointerleave', () => { clearTimeout(t); t = 0; arm = false; });
    el.addEventListener('pointerdown', () => { arm = true; });
    el.addEventListener('wheel', e => {
      const u = e.deltaMode === 1 ? 16 : e.deltaMode === 2 ? 400 : 1, dx = e.deltaX * u, dy = e.deltaY * u, mod = e.ctrlKey || e.metaKey;
      const w = el.getBoundingClientRect().width || 1;
      if ((Math.abs(dx) > Math.abs(dy) || (e.shiftKey && !mod)) && !mod) {
        if (!h.zoomed() || !(arm || e.shiftKey)) return;
        e.preventDefault(); h.pan((Math.abs(dx) > Math.abs(dy) ? dx : dy) / w); return;
      }
      if (!dy) return;
      if (!mod && !arm) { A(); const n = Date.now(); if (h.hint && n - (window.__lcHintT || 0) > 2e4) { window.__lcHintT = n; h.hint(tr('To zoom, rest the pointer on the chart and scroll, or hold Ctrl and scroll')); } return; }
      if (dy > 0 && !h.zoomed()) { if (mod) e.preventDefault(); return; }
      e.preventDefault();
      h.zoom(clamp(Math.exp(clamp(dy, -400, 400) * (mod ? 0.006 : 0.0018)), 0.6, 1.66), clamp(h.at(e), 0, 1));
    }, { passive: false });
  }

  window.LChart = { create, stack, wheelZoom, RULES, palette: PAL, status: STATUS, _registry: () => REG.size, _fx: { gapLimit, axisFmt, fmtNum, nice, median } };
})();
