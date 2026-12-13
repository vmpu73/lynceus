// 1.0.0.0 — 새 Home(작업 시작 화면)과 묶음 화면 탭(hubBar).
// Home 은 알람 수 · 인벤토리 타일 · 환경 지도(vROps · vRNI 영역)를 두지 않는다. 장애 때 어디서 시작할지 · 지금 장비에 닿아 있는 것 · 대비 상태 · 내게 온 일만.
(function(){
const css=`.hubt{display:flex;gap:2px;border-bottom:1px solid var(--line);margin:0 0 10px;padding:0 4px;overflow-x:auto}
.hubt button{background:none;border:0;border-bottom:3px solid transparent;color:var(--mut,#8a94a6);padding:8px 14px;font-size:14px;cursor:pointer;white-space:nowrap}
.hubt button.on{color:var(--fg);border-bottom-color:var(--ac);font-weight:600}
.hm2{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px}
@media(max-width:1100px){.hm2{grid-template-columns:minmax(0,1fr)}}
.hm2 .card{padding:16px 18px;min-width:0}
.hm2 h3{margin:0 0 4px;font-size:16px}.hm2 .why{margin:0 0 12px;color:var(--mut,#8a94a6);font-size:13px}
.hm2 .sy{display:grid;grid-template-columns:repeat(auto-fill,minmax(180px,1fr));gap:8px}
.hm2 .sy button{display:flex;flex-direction:column;align-items:flex-start;gap:2px;text-align:left;padding:10px 12px;border:1px solid var(--line);border-radius:4px;background:var(--bg2,transparent);color:var(--fg);cursor:pointer}
.hm2 .sy button:hover{border-color:var(--ac)}.hm2 .sy b{font-size:14px}.hm2 .sy small{color:var(--mut,#8a94a6);font-size:12px}
.hm2 .kv{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:6px 12px;align-items:center;font-size:14px}
.hm2 .kv .n{font-weight:600;text-align:right}.hm2 .kv .ok{color:var(--ok,#3fb950)}.hm2 .kv .wa{color:var(--warn,#d29922)}
.hm2 .act{margin-top:12px;display:flex;gap:8px;flex-wrap:wrap}
.hm2 .full{grid-column:1/-1}`;
document.head.append(Object.assign(document.createElement('style'),{textContent:css}));

window.hubBar=function(){const h=PARP[page]&&HUB[PARP[page]]?PARP[page]:HUB[page]?page:null;if(!h)return null;
 return $('div',{class:'hubt',role:'tablist'},HUB[h].filter(([k])=>!ADMIN.includes(k)||canP(k)).map(([k,t])=>$('button',{class:k===page?'on':'',role:'tab','aria-selected':k===page?'true':'false',onclick:()=>{if(k!==page)go(k)}},t)))};

const row=(l,v,c)=>[$('span',l),$('span',{class:'n '+(c||'')},v)];
window.vHome2=async function(){const g=gen;P(load('Loading',1));let AC=null,PN=null,EX=null;
 await Promise.all([api('/api/activity').then(x=>AC=x).catch(()=>{}),api('/api/pins').then(x=>PN=x).catch(()=>{}),api('/api/export').then(x=>EX=x).catch(()=>{})]);
 if(g!==gen)return;
 const SY=[['Traffic does not pass','Connectivity Diagnosis: path, DFW and routing','diag'],['Slow or packet loss','Drop Reasons on hosts and Edges','drops'],['Edge is overloaded','Edge Cores: per-core load now','core'],['Problem after a change','Before/After Compare','cmp'],['Collect files for an SR','Support Bundles','bundles']];
 const c1=$('div',{class:'card full'},$('h3','Start from the symptom'),$('p',{class:'why'},'Pick what the customer reports. Lynceus opens the screen that reads the right data. To start from one object, type its name in the search box at the top.'),
  $('div',{class:'sy'},SY.map(([t,s,k])=>$('button',{onclick:()=>go(k)},$('b',t),$('small',s)))));
 const A=AC||{},V=A.verification||{},n=(A.activities||[]).length,lv=(A.live||[]).length,cp=(A.caps||[]).length,un=V.unverified||0;
 const c2=$('div',{class:'card'},$('h3','Touching devices now'),$('p',{class:'why'},'What Lynceus is reading from devices right now, and whether every device it used is verified clean.'),
  $('div',{class:'kv'},...row('Running tasks',String(n),n?'wa':'ok'),...row('Live views reading devices',String(lv),lv?'wa':'ok'),...row('Packet captures running',String(cp),cp?'wa':'ok'),...row('Devices used in the last 24 hours, not verified',String(un),un?'wa':'ok')),
  $('div',{class:'act'},$('button',{class:'btn',onclick:()=>go('act')},'Open Running Tasks')));
 const pn=Array.isArray(PN)?PN.length:0,age=tree&&tree.t?ago(tree.t):'-';
 const c3=$('div',{class:'card'},$('h3','Ready for an incident'),$('p',{class:'why'},'Fix these before an incident, so collection does not stop when it is needed.'),
  $('div',{class:'kv'},...row('Device certificates to review',String(pn),pn?'wa':'ok'),...row('Devices Lynceus could not verify',String(un),un?'wa':'ok'),...row('Inventory synced',age)),
  $('div',{class:'act'},canP('cert')?$('button',{class:'btn',onclick:()=>go('cert')},'Open Certificates'):null,$('button',{class:'btn',onclick:()=>go('health')},'Run Health Check')));
 const rows=(EX&&EX.rows)||[],[wa,up]=typeof EXPN!=='undefined'?EXPN:[0,0];
 const c4=$('div',{class:'card full'},$('h3','Waiting for you'),$('p',{class:'why'},'Export requests that need your approval, and the latest results of your own requests.'),
  $('div',{class:'kv'},...row('Export requests waiting for your approval',String(wa||0),wa?'wa':'ok'),...row('Updates on your export requests',String(up||0)),
   ...rows.slice(0,3).flatMap(r=>row((r.sr?'SR '+r.sr+' · ':'')+(r.reason||r.name||''),T(r.state||''),''))),
  $('div',{class:'act'},$('button',{class:'btn',onclick:()=>go('exp')},'Open Export Requests')));
 P($('div',{class:'hm2'},c1,c2,c3,c4))};
})();
