// Packet Analyzer 분할 화면: 칸 1개 · 2개 좌우 · 2개 상하. 칸마다 분석기 전체(vPkPane, app.js)가 따로 돈다.
// 칸 배치 · 번호 · 최대화 · 닫기 · Ctrl+1/2 는 공용 칸 도구 paneGrid(app.js, Device Commands · Terminal · Live Logs 와 같은 것)를 쓴다.
// 칸 상태 S={sel,f}는 화면을 떠나도 남는다(PG.pk). 활성 칸의 상태는 전역 pkSel · pkF 에 비춘다(다른 화면 · ai.js 가 그 값을 읽고 쓴다).
// Sync filter: 한 칸에서 필터를 적용하면 다른 칸에도 같은 필터. Sync time: 두 칸 모두 시각(Time of day)으로 보이고, 한 칸에서 패킷을 고르면
// 다른 칸은 시각이 가장 가까운 패킷을 고른다. pkpane-integration-apply.py 가 app.js 에 vPkPane 을 만들고 index.html 에 이 파일을 넣는다.
(()=>{'use strict';
if(typeof paneGrid!=='function'||typeof vPkPane!=='function')return;
const CSS=`.pkw{height:100%;display:flex;flex-direction:column;min-height:0}
.pkw>.pkgt{flex:none;margin:0;padding:6px 16px;gap:6px 18px;flex-wrap:wrap;align-items:center;background:var(--card);border-bottom:1px solid var(--line)}
.pkw>.pkgt[hidden]{display:none}
.pkw>.pkgt .pkck{gap:6px;font-size:13px;cursor:pointer;white-space:nowrap}
.pkw>.pkgt .pkck input{width:auto;min-height:0;margin:0}
.pkw>.pkgt .pkhint{font-size:12px}
.pkw>.pgd{flex:1;min-height:0;gap:0;align-items:stretch;grid-template-rows:minmax(0,1fr)}
.pkw.split>.pgd{gap:8px;padding:8px}
.pkw>.pgd.pl2v:not(.pmx){grid-template-rows:minmax(0,1fr) minmax(0,1fr)}
.pkw>.pgd>.pgp{display:flex;flex-direction:column;min-height:0!important;max-height:none!important;overflow:hidden!important;padding:0!important;border-radius:4px}
.pkw>.pgd.pl1>.pgp,.pkw>.pgd.pmx>.pgp{border:0!important;box-shadow:none!important;border-radius:0}
.pkw>.pgd>.pgp>.pgh{display:none}
.pkw .pgb{flex:1;min-height:0;display:flex;flex-direction:column}
.pkw .pgb>.pk{flex:1;height:auto;min-height:0;min-width:0;grid-template-columns:minmax(0,1fr)}
.pkw .pgb>.pg{overflow:auto}
.pkslot{display:inline-flex;gap:6px;align-items:center;flex:none}
.pkslot:empty{display:none}
.pkslot .pgn{flex:none;width:20px;height:20px;border-radius:50%;display:grid;place-items:center;font-size:11px;font-weight:600;background:var(--soft);color:var(--mut);border:1px solid var(--line)}
.pgp.on .pkslot .pgn{background:var(--ac);color:#fff;border-color:var(--ac)}
.pkslotrow{padding:8px 12px;border-bottom:1px solid var(--line)}
.pktop .pkib{height:30px}
.pkw.split .pktop{padding:8px 12px}
.pkw.split .pktop>.row{gap:6px 8px}
.pkw.split .pktop>.row:first-child{flex-wrap:wrap;position:relative;padding-right:84px}
.pkw.split .pktop>.row:first-child>.pkslot{position:absolute;right:0;top:6px}
.pkw.split .pktop>.row:first-child>select{min-width:0;max-width:100%;flex:0 1 auto}
.pkw.split .pktop>.chips{flex-wrap:nowrap;overflow-x:auto;overflow-y:hidden;padding:0 28px 2px 0;scrollbar-width:thin;-webkit-mask-image:linear-gradient(to right,#000 calc(100% - 28px),transparent);mask-image:linear-gradient(to right,#000 calc(100% - 28px),transparent)}
.pkw.split .pktop>.chips>button{flex:none}
.pkw.split .pks{padding:0 10px;gap:10px;white-space:nowrap;overflow:hidden}
.pkw.split .pks>span{overflow:hidden;text-overflow:ellipsis}
@media (max-width:900px){.pkw>.pgd.pl2h:not(.pmx){grid-template-rows:minmax(0,1fr) minmax(0,1fr)}}`;
const addCss=()=>{if(document.getElementById('pkpane-css'))return;const s=document.createElement('style');s.id='pkpane-css';s.textContent=CSS;document.head.append(s)};
const sync={f:!!ls('pksf'),t:!!ls('pkst')};let G=null,wrap=null,top=null,seen=null,lock=0;
const other=c=>G&&G.C.length>1?G.C.find(z=>z!==c)||null:null;
// 활성 칸 → 전역 pkSel · pkF(다른 화면에서 Analyze 로 들어오면 그 값을 활성 칸에 넣는다)
const mirror=c=>{if(!G||!c||G.act()!==c||!c.S.sel)return;pkSel=c.S.sel;pkF=c.S.f||'';seen=pkSel};
const quiet=fn=>{lock=1;try{fn()}finally{lock=0}};
const tgl=k=>{const [t,w]=k==='f'?['Sync filter','Apply the same display filter in both panes']:['Sync time','Show the time of day in both panes. When you select a packet in one pane, the other pane selects the packet closest in time'];
 const i=$('input',{type:'checkbox',checked:sync[k],'aria-label':t,onchange:()=>{sync[k]=i.checked;ls(k==='f'?'pksf':'pkst',sync[k]?1:0);if(sync[k])start(k,G&&G.act())}});return $('label',{class:'row pkck',title:w},i,$('span',t))};
// 맞추기를 켜거나 칸을 새로 그렸을 때: 기준 칸(a)의 필터 · 고른 패킷에 다른 칸을 맞춘다
const start=(k,a)=>{const o=other(a);if(!a||!o||!a.S.api||!o.S.api)return;
 if(k==='f'){if((o.S.f||'')!==(a.S.f||''))quiet(()=>o.S.api.apply(a.S.f||''))}
 else{G.C.forEach(c=>c.S.api&&c.S.api.tf('abs'));const r=a.S.api.cur();if(r)o.S.api.seek(+r[2])}};
const place=()=>{if(!G||!wrap)return;const n=G.C.length;wrap.classList.toggle('split',n>1);top.hidden=n<2;
 if(n<2){const c=G.C[0];if(c&&c.slot)c.slot.replaceChildren(G.bar);return}
 top.replaceChildren(G.bar,tgl('f'),tgl('t'),$('span',{class:'grow'}),$('span',{class:'mut pkhint'},'Ctrl+1 and Ctrl+2 move between panes'));
 G.C.forEach(c=>{if(!c.slot)return;const k=c.slot.children;if(k.length===3&&k[0]===c.num&&k[1]===c.mxB&&k[2]===c.clB)return;c.slot.replaceChildren(c.num,c.mxB,c.clB)})};      // 이미 제자리면 다시 붙이지 않는다: pointerdown(칸 활성화)과 click 사이에 단추를 옮기면 첫 클릭이 사라진다
// 새로 연 두 번째 칸: 첫 칸과 다른 지점(같은 캡처) 또는 다른 캡처로 시작한다
async function first(S){const a=G&&G.C[0]&&G.C[0].S.sel;if(!a)return;try{const L=(await api('/api/cap')).filter(d=>d.state!=='running'),d=L.find(z=>z.id===a.id),ok=(x,i)=>x.upload||(x.points[i]||{}).bytes>24;
 const i=d&&d.points.length>1?d.points.findIndex((p,j)=>String(j)!==a.n&&ok(d,j)):-1;if(i>=0){S.sel={id:d.id,n:String(i)};return}
 const e=L.find(z=>z.id!==a.id);S.sel=e?{id:e.id,n:e.points.length>1?'all':'0'}:{id:a.id,n:a.n}}catch{}}
function render(S,c){const slot=$('span',{class:'pkslot'}),ok=c.live();c.slot=slot;S.api=null;
 Object.assign(S,{host:c.body,slot,ok,P:(...k)=>{const d=$('div',{class:'pg'},...k);c.body.replaceChildren(d);return d},
  re:(s,f)=>{S.sel=s;S.f=f;c.re()},
  onf:v=>{mirror(c);const o=other(c);if(sync.f&&!lock&&o&&o.S.api&&(o.S.f||'')!==v)quiet(()=>o.S.api.apply(v))},
  ont:r=>{const o=other(c);if(sync.t&&o&&o.S.api)o.S.api.seek(+r[2])}});
 (async()=>{if(S.fresh){delete S.fresh;await first(S)}if(!ok())return;await vPkPane(S);if(!ok())return;
  if(!slot.isConnected)c.body.prepend($('div',{class:'row pkslotrow'},slot));mirror(c);place();
  const o=other(c);if(o&&o.S.api&&S.api){if(sync.f&&(o.S.f||'')!==(S.f||''))quiet(()=>S.api.apply(o.S.f||''));if(sync.t){S.api.tf('abs');o.S.api.tf('abs')}}})()}
function view(){addCss();const M=PG.pk;
 if(M&&M.st.length&&pkSel&&pkSel!==seen){const S=M.st[M.act]||M.st[0];S.sel=pkSel;S.f=pkF||''}
 wrap=$('div',{class:'pkw'});top=$('div',{class:'row pkgt',hidden:true});
 G=paneGrid('pk',{max:2,init:i=>i?{sel:null,f:'',fresh:1}:{sel:pkSel,f:pkF||''},render,onact:c=>{mirror(c);place()}});
 wrap.append(typeof toolHead==='function'?toolHead('pk'):'',top,G.el);mainEl.replaceChildren(wrap);place()}
window.PKP={view,version:1};
// 화면을 이미 칸 없이 그렸으면(이 파일이 늦게 읽힌 경우) 다시 그린다
if(typeof page!=='undefined'&&page==='pk'&&document.querySelector('main .pk')&&!document.querySelector('main .pkw'))vPk();
})();
