'use strict';
/* 흐름도(flow.js: 경로 진단 · Traceflow)에 공통 확대 · 이동(LTopo.pan)을 입힌다. flow.js 는 고치지 않는다:
 * LynceusFlow.path / trace 가 돌려준 .fl-wrap 안의 SVG 를 LTopo.pan 보기로 감싼다(가로 스크롤 대신 확대 · 끌어 이동 · 최대화 · 내보내기).
 * 카드 누르기(개체 열기)는 그대로 — 3 px 넘게 끌었을 때만 이동으로 본다. */
(() => {
  const F = window.LynceusFlow; if (!F || !window.LTopo || !LTopo.pan) return;
  const wrap = (fn, screen, label) => function () {
    const box = fn.apply(this, arguments);
    try {
      const svg = box && box.querySelector && box.querySelector(':scope > svg.fl-svg'); if (!svg) return box;
      const v = LTopo.pan(svg, { screen, label, height: 640 });
      box.classList.add('fl-pan'); box.replaceChildren(v.el); box.lpan = v;
    } catch (e) { console.error(e); }
    return box;
  };
  F.path = wrap(F.path, 'path-diagnosis', 'Path');
  F.trace = wrap(F.trace, 'traceflow', 'Traceflow');
})();
