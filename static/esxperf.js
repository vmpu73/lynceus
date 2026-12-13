'use strict';
// ESX 호스트 › Performance 탭(CPU · 메모리 · NUMA · 스토리지 지연 차트와 판정)과 Storage · APD/PDL 탭(경로 · iSCSI · 사건 · 구성도).
// app.js detail() 이 호스트의 xperf · xstor 탭에서 EsxPerf.perf(x, body) · EsxPerf.stor(x, body) 를 부른다.
// 값은 서버 /api/esxperf/{id} · /api/esxstor/{id} (app/esxperf.py) 가 vCenter 성능 통계 · 이벤트 · 구성에서, ESX root 로그인이 있을 때만 esxtop · localcli 로 읽는다.
// 구성도는 {nodes, links, groups} 보기 모형을 그대로 그린다(나중에 공용 topo 그리기로 바꿀 수 있게 그리기만 이 파일에 둔다).
(()=>{
const css=`.xp-bar{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin:0 0 12px}
.xp-chip{display:inline-flex;align-items:center;gap:6px;padding:1px 10px;border-radius:11px;font-size:12px;font-weight:600;line-height:20px;border:1px solid var(--line);background:var(--soft);color:var(--mut);white-space:nowrap}
.xp-chip:before{content:'';width:7px;height:7px;border-radius:50%;background:currentColor}
.xp-chip.on{color:var(--ok);background:var(--okb);border-color:color-mix(in srgb,var(--ok) 35%,transparent)}
.xp-chip.wn{color:var(--warn);background:var(--warnb);border-color:color-mix(in srgb,var(--warn) 35%,transparent)}
.xp-chip.bd{color:var(--bad);background:var(--badb);border-color:color-mix(in srgb,var(--bad) 35%,transparent)}
.xp-seg{display:inline-flex;border:1px solid var(--line);border-radius:3px;overflow:hidden}.xp-seg button{border:0;border-radius:0;min-height:28px;padding:0 12px;background:transparent;color:var(--fg)}
.xp-seg button.on{background:var(--sel);color:var(--ac);font-weight:600}.xp-seg button:disabled{opacity:.5}
.xp-kpis{display:flex;gap:12px;flex-wrap:wrap;margin:0 0 14px}
.xp-k{background:var(--card);border:1px solid var(--line);border-radius:3px;padding:10px 14px;min-width:150px;flex:1 1 150px;border-top:3px solid var(--line)}
.xp-k.ok{border-top-color:var(--ok)}.xp-k.warn{border-top-color:var(--warn)}.xp-k.bad{border-top-color:var(--bad)}
.xp-k small{display:block;color:var(--mut);font-size:12px}.xp-k b{display:block;font-size:22px;font-weight:400;margin-top:2px;font-variant-numeric:tabular-nums}
.xp-k span{display:block;color:var(--mut);font-size:12px;margin-top:2px}
.xp-vd{display:flex;gap:10px;align-items:flex-start;padding:10px 14px;border-radius:3px;border:1px solid var(--line);border-left:4px solid var(--ok);background:var(--card);margin:0 0 12px}
.xp-vd.warn{border-left-color:var(--warn)}
.xp-vd.unk{border-left-color:var(--unk,var(--mut));background:var(--unkb)}.xp-vd.bad{border-left-color:var(--bad);background:color-mix(in srgb,var(--badb) 60%,var(--card))}
.xp-vd h3{margin:0 0 2px;font-size:15px}.xp-vd p{margin:0;color:var(--mut);font-size:13px}
.xp-f{list-style:none;margin:0;padding:0}.xp-f li{display:grid;grid-template-columns:auto 1fr;gap:4px 10px;padding:7px 0;border-top:1px solid var(--line2)}
.xp-f li:first-child{border-top:0}.xp-f .xp-src{grid-column:2;color:var(--mut);font-size:12px}.xp-f .xp-src a{color:var(--ac)}
.xp-inf{display:inline-block;margin-left:6px;padding:0 6px;border-radius:3px;font-size:11px;font-weight:600;border:1px dashed var(--mut);color:var(--mut)}
.xp-off{display:inline-block;margin-left:6px;padding:0 6px;border-radius:3px;font-size:11px;font-weight:600;border:1px solid color-mix(in srgb,var(--ok) 50%,transparent);color:var(--ok)}
.xp-sec{margin:18px 0 8px;font-size:16px;font-weight:600;display:flex;gap:10px;align-items:center}
.xp-sec small{font-weight:400;color:var(--mut);font-size:12px}
.xp-note{color:var(--mut);font-size:12px;margin:4px 0 0}
.xp-v.warn{color:var(--warn);font-weight:600}.xp-v.bad{color:var(--bad);font-weight:600}
.xp-root{border-left:4px solid var(--inf)}
.xp-ban{display:flex;gap:12px;align-items:flex-start;padding:12px 16px;border-radius:3px;margin:0 0 12px;border:1px solid color-mix(in srgb,var(--bad) 45%,transparent);background:var(--badb);color:var(--fg)}
.xp-ban b{color:var(--bad)}
.xp-th td,.xp-th th{font-size:12px}
.xp-topo{position:relative;border:1px solid var(--line);border-radius:3px;background:var(--bg);overflow:auto;max-height:680px;min-height:220px}
.xp-tin{position:relative;transform-origin:0 0}
.xp-tin>svg{position:absolute;left:0;top:0;overflow:visible;pointer-events:none}
.xp-col{position:absolute;top:6px;font-size:11px;font-weight:600;color:var(--mut);text-transform:uppercase;letter-spacing:.04em}
.xp-grp{position:absolute;border:1px dashed var(--line);border-radius:4px;background:color-mix(in srgb,var(--soft) 60%,transparent)}
.xp-grp.bad{border-color:var(--bad);background:color-mix(in srgb,var(--badb) 70%,transparent)}
.xp-n{position:absolute;display:flex;gap:7px;align-items:center;padding:3px 8px 3px 6px;border:1px solid var(--line);border-radius:4px;background:var(--card);font-size:12px;line-height:15px;cursor:pointer;user-select:none;box-sizing:border-box;overflow:hidden}
.xp-n .xp-l{font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}.xp-n .xp-s{color:var(--mut);font-size:11px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.xp-n>svg,.xp-n>span:not(.xp-tx){flex:none}.xp-n .xp-tx{min-width:0;display:flex;flex-direction:column}
.xp-n.sm{padding:1px 6px 1px 4px}.xp-n.sm .xp-l{font-weight:400;font-size:11px}
.xp-n.st-bad{border-color:var(--bad);border-width:2px;background:color-mix(in srgb,var(--badb) 75%,var(--card))}
.xp-n.st-warn{border-color:var(--warn);border-width:2px}
.xp-n.st-idle .xp-l,.xp-n.st-off .xp-l{color:var(--mut)}
.xp-n.sel{outline:2px solid var(--ac);outline-offset:1px}
.xp-n.dim{opacity:.22}.xp-n:focus-visible{outline:2px solid var(--ac)}
.xp-n[draggable=true]{cursor:grab}
.xp-ic{flex:none;width:16px;height:16px;color:var(--mut)}
.xp-g{flex:none;width:14px;height:14px}
.xp-lg{display:flex;gap:14px;flex-wrap:wrap;font-size:12px;color:var(--mut);align-items:center;margin:8px 0 0}
.xp-lg span{display:inline-flex;gap:6px;align-items:center}
.xp-det{border:1px solid var(--line);border-radius:3px;background:var(--card);padding:12px 14px;margin-top:10px}
.xp-det h3{margin:0 0 6px;font-size:15px;display:flex;gap:8px;align-items:center}
.xp-det dl{display:grid;grid-template-columns:max-content 1fr;gap:3px 14px;margin:6px 0 0;font-size:13px}.xp-det dt{color:var(--mut)}.xp-det dd{margin:0;word-break:break-all}
.xp-tl{width:100%;display:block}
.xp-tl text{fill:var(--mut);font-size:11px}
.xp-kb{margin:0;padding-left:18px}.xp-kb li{margin:4px 0}
.xp-kb a{color:var(--ac)}
`;
document.head.append(Object.assign(document.createElement('style'),{textContent:css}));
const NS='http://www.w3.org/2000/svg',S=(t,a={},...k)=>{const e=document.createElementNS(NS,t);for(const n in a)if(a[n]!=null)e.setAttribute(n,a[n]);k.flat().forEach(c=>c!=null&&e.append(c));return e};
const SEVW={bad:3,warn:2,unk:1.5,info:1,ok:0};
const num=(v,d=1)=>v==null||v===''||isNaN(v)?'-':(+v).toLocaleString(undefined,{maximumFractionDigits:d});
const lastv=a=>{if(!Array.isArray(a))return a;for(let i=a.length-1;i>=0;i--)if(a[i]!=null)return a[i];return null};
const peak=a=>{const z=(a||[]).filter(v=>v!=null);return z.length?Math.max(...z):null};
// 기준 판정(서버 esxperf.judge 와 같은 규칙: op '>' 면 경계값은 정상, low 면 낮을수록 나쁨)
const judge=(th,k,v)=>{const t=th&&th[k];if(!t||v==null||isNaN(v))return'unk';const gt=t.op==='>'?(a,b)=>a>b:(a,b)=>a>=b;if(t.low)return t.b!=null&&v<t.b?'bad':v<t.w?'warn':'ok';return t.b!=null&&gt(v,t.b)?'bad':gt(v,t.w)?'warn':'ok'};
const cv=(th,k,v,d=1,u='')=>{const s=judge(th,k,v);return{v:v??-1,s,mk:()=>$('span',{class:'xp-v '+s},v==null?'-':num(v,d)+u)}};
const hot=r=>r.some(c=>c&&typeof c==='object'&&(c.s==='warn'||c.s==='bad'||c['!']==='bad'||c['!']==='warn'));
const thr=(th,k)=>{const t=th&&th[k];if(!t)return[];const o=[{value:t.w,label:`${T('Warning')} ${t.low?'<':t.op} ${t.w}`,color:'warning'}];if(t.b!=null)o.push({value:t.b,label:`${T('Critical')} ${t.low?'<':t.op} ${t.b}`,color:'critical'});return o};
const srcs=(list,SRC)=>{const a=(list||[]).map(s=>typeof s==='string'?Object.assign({id:s},SRC&&SRC[s]||{name:s}):s);return a.length?a.map((s,i)=>[i?' · ':'',s.url?$('a',{href:s.url,target:'_blank',rel:'noopener noreferrer'},s.name):$('span',s.name)]).flat():null};
const infTag=()=>$('span',{class:'xp-inf',title:'Field rule from experience, not stated in a Broadcom document or KB'},'Inference');
const offTag=()=>$('span',{class:'xp-off',title:'Stated in a Broadcom document or KB'},'Official');
const findVM=n=>{try{return Object.values(idx).find(o=>o&&o.kind==='vm'&&o.name===n)||null}catch{return null}};
const vmLink=n=>{const o=findVM(n);return o?$('a',{href:'#',onclick:e=>{e.preventDefault();goObj(o.id)}},n):n};
const kpi=(lab,val,sub,st)=>$('div',{class:'xp-k '+(st||'')},$('small',lab),$('b',val),sub?$('span',sub):null);
const rootCard=(x,why,after)=>$('div',{class:'card xp-root'},$('h2','ESX root login needed for this part'),$('p',why),$('p',{class:'mut'},'Lynceus reads esxtop and localcli with read-only commands and does not change the host. The login is used only for this host. Nothing is read from the host until you log in.'),$('div',{class:'row'},can('operator','devcmd')?$('button',{class:'p',onclick:()=>unlock('host',x,after,'Performance and storage diagnosis read the host with esxtop, sched-stats and localcli (read-only).')},'Log in with ESX root'):$('span',{class:'mut'},'Ask an operator to log in with ESX root for this host.')));
// 요약 상태 4가지: 확인하지 못한 항목(unk)이 하나라도 있으면 정상(Normal)이라고 말하지 않는다
const verdictBox=(F,okText,area)=>{const c=k=>F.filter(z=>z.st===k).length,nb=c('bad'),nw=c('warn'),nu=c('unk'),st=nb?'bad':nw?'warn':nu?'unk':'ok';return $('div',{class:'xp-vd '+st,role:'status'},badge(st,st==='ok'?'Normal':st==='bad'?'Critical':st==='warn'?'Warning':'Not checked'),$('div',$('h3',st==='ok'?okText:st==='unk'?`${nu} items could not be checked`:nu?`${nb} critical, ${nw} warning findings, ${nu} items not checked`:`${nb} critical, ${nw} warning findings`),$('p',area)))};
// 장치 상태 배지: unk(경로 정보 없음) · off(꺼짐)는 회색, 정상 초록으로 바꾸지 않는다(QA FO-08)
const devBadge=z=>z.st==='bad'?badge('bad',z.npath&&z.ndead===z.npath?'All paths down':'Device not reachable'):z.st==='warn'?badge('warn','Degraded'):z.st==='ok'?badge('ok','Normal'):badge('unk',z.st==='off'?'Turned off':'No path information');
const unkLi=z=>$('li',{class:'xp-unk'},badge('unk'),$('span',T(String(z.text||'').replace(/^Not checked: /,''))),$('span',{class:'xp-src'},T(z.why),' ',$('b','What to do:'),' ',T(z.todo)));

// ── Performance 탭
const VCH=[// 차트 정의: id, 제목, 단위, 기준 키, 보조 설명. vc(p, put) · top(pt, put) 가 값을 넣는다. put(t, name, v)
 {id:'rdy',t:'CPU ready per vCPU',u:'%',k:'rdy',vm:'rdy'},
 {id:'cstp',t:'Co-stop per vCPU',u:'%',k:'cstp',vm:'cstp'},
 {id:'swpwt',t:'Swap wait per vCPU',u:'%',k:'swpwt',vm:'swpwt'},
 {id:'mlmtd',t:'CPU limit wait (%MLMTD) per vCPU',u:'%',k:'mlmtd',vm:'mlmtd'},
 {id:'hcpu',t:'Host CPU',u:'%',ymax:100},
 {id:'load',t:'CPU load (run queue, 1-minute average)',u:'',top:1},
 {id:'hmem',t:'Host memory',u:'GB'},
 {id:'hrecl',t:'Host memory reclaimed',u:'MB'},
 {id:'hswap',t:'Host swap and compression rate',u:'KB/s'},
 {id:'vmbal',t:'VM balloon',u:'MB',k:'balloon',vm:'balloon'},
 {id:'vmswp',t:'VM swapped',u:'MB',vm:'swapped'},
 {id:'vmswr',t:'VM swap-in rate',u:'KB/s',k:'swin',vm:'swin'},
 {id:'davg',t:'Device latency (DAVG)',u:'ms',k:'davg',dv:'davg'},
 {id:'kavg',t:'Kernel latency (KAVG)',u:'ms',k:'kavg',dv:'kavg'},
 {id:'qavg',t:'Queue latency (QAVG)',u:'ms',k:'qavg',dv:'qavg'},
 {id:'iops',t:'Device IOPS',u:'IOPS'},
 {id:'mbps',t:'Device throughput',u:'MB/s'},
 {id:'vdl',t:'VM disk latency (GAVG)',u:'ms',k:'gavg'},
 {id:'hba',t:'Adapter latency',u:'ms'},
 {id:'numaf',t:'NUMA node free memory',u:'GB',root:1},
 {id:'numal',t:'Local NUMA memory per VM',u:'%',k:'nl',root:1,ymax:100}];
function vcPut(p,put,dn){const t=p.t||[],h=p.host||{};t.forEach((ts,i)=>{put('hcpu',ts,'Usage',(h.cpu||[])[i]);put('hcpu',ts,'Ready',(h.rdy||[])[i]);put('hcpu',ts,'Co-stop',(h.cstp||[])[i]);
  put('hmem',ts,'Total capacity',(h.cap||[])[i]);put('hmem',ts,'Granted',(h.granted||[])[i]);put('hmem',ts,'Consumed',(h.consumed||[])[i]);put('hmem',ts,'Active',(h.active||[])[i]);
  put('hrecl',ts,'Balloon',(h.balloon||[])[i]);put('hrecl',ts,'Swap used',(h.swused||[])[i]);put('hrecl',ts,'Compressed',(h.zipped||[])[i]);put('hrecl',ts,'Swapped to host cache',(h.llswap||[])[i]);
  put('hswap',ts,'Swap in',(h.swin||[])[i]);put('hswap',ts,'Swap out',(h.swout||[])[i]);put('hswap',ts,'Compression',(h.zip||[])[i]);put('hswap',ts,'Decompression',(h.unzip||[])[i]);
  for(const n in p.dev||{}){const d=p.dev[n],l=dn(n);put('davg',ts,l,(d.davg||[])[i]);put('kavg',ts,l,(d.kavg||[])[i]);put('qavg',ts,l,(d.qavg||[])[i]);const r=(d.rio||[])[i],w=(d.wio||[])[i];put('iops',ts,l,r==null&&w==null?null:(r||0)+(w||0));const rk=(d.rkb||[])[i],wk=(d.wkb||[])[i];put('mbps',ts,l,rk==null&&wk==null?null:Math.round(((rk||0)+(wk||0))/10.24)/100)}
  for(const n in p.hba||{}){const d=p.hba[n],a=(d.rlat||[])[i],b=(d.wlat||[])[i];put('hba',ts,n,a==null&&b==null?null:Math.max(a||0,b||0))}});
 for(const n in p.vms||{}){const v=p.vms[n];(v.t||[]).forEach((ts,i)=>{for(const c of VCH)if(c.vm)put(c.id,ts,n,(v[c.vm]||[])[i]);for(const k in v.disks||{}){const d=v.disks[k],a=(d.rlat||[])[i],b=(d.wlat||[])[i];put('vdl',ts,`${n} ${k}`,a==null&&b==null?null:Math.max(a||0,b||0))}})}}
const busyMs=b=>{const s=+((b||{}).s);return (Number.isFinite(s)&&s>0?Math.max(1,Math.min(s,3600)):60)*1000+1000};      // QA OPS8-N3: 서버가 준 대기 초가 0 · 음수 · 숫자 아님이면 60초(쉬지 않고 다시 묻지 않게), 1~3600초로 묶는다
function topPut(pt,put,dn){const[ts,d]=pt;put('hcpu',ts,'Usage',d.cpu);put('load',ts,'CPU load',d.load1);
 if(d.total)put('hmem',ts,'Total',Math.round(d.total/10.24)/100);if(d.free!=null)put('hmem',ts,'Free',Math.round(d.free/10.24)/100);
 put('hrecl',ts,'Balloon',d.balloon);put('hrecl',ts,'Swap used',d.swused);put('hrecl',ts,'Compressed',d.zipped);
 put('hswap',ts,'Swap in',d.swin==null?null:Math.round(d.swin*1024));put('hswap',ts,'Swap out',d.swout==null?null:Math.round(d.swout*1024));
 for(const n in d.vm||{}){const v=d.vm[n];for(const c of VCH)if(c.vm)put(c.id,ts,n,v[c.vm]);if(v.nl!=null)put('numal',ts,n,v.nl)}
 for(const n in d.dev||{}){const z=d.dev[n],l=dn(n);put('davg',ts,l,z.davg);put('kavg',ts,l,z.kavg);put('qavg',ts,l,z.qavg);put('iops',ts,l,z.cmds);put('mbps',ts,l,z.rmb==null&&z.wmb==null?null:(z.rmb||0)+(z.wmb||0))}
 for(const n in d.vdisk||{}){const z=d.vdisk[n];put('vdl',ts,n,z.rlat==null&&z.wlat==null?null:Math.max(z.rlat||0,z.wlat||0))}
 for(const n in d.numa||{}){const z=d.numa[n];if(z&&z.free!=null)put('numaf',ts,`Node ${n}`,Math.round(z.free/10.24)/100)}}

function perf(x,body){const g=gen;let S={mode:'vc',p:null,tLast:0,topLast:0,ch:{},dn:{},nm:null};
 const chips=$('span',{class:'row',style:'gap:8px'}),seg=$('div',{class:'xp-seg',role:'group','aria-label':'Value source'}),bVc=$('button',{class:'on',onclick:()=>mode('vc'),title:'vCenter real-time statistics, one value every 20 seconds, the last hour'},'vCenter 20 s'),bTop=$('button',{onclick:()=>mode('top'),title:'esxtop on the host, one value every 5 seconds while this screen is open. Needs the ESX root login'},'esxtop 5 s');seg.append(bVc,bTop);
 const at=$('span',{class:'mut'}),re=$('button',{class:'s',onclick:()=>rd(true)},'Refresh'),vbox=$('div'),kbox=$('div',{class:'xp-kpis'}),rbox=$('div'),grid=$('div',{class:'grid','data-lcgroup':'esxperf'}),tbox=$('div'),nbox=$('div'),thbox=$('div');
 body.append($('div',{class:'xp-bar'},seg,re,chips,$('span',{class:'grow'}),at),vbox,rbox,kbox,$('div',{class:'xp-sec'},'Charts',$('small','Lines show the highest values; open Lines ▾ on a chart for all of them. Threshold lines come from the table at the bottom of this tab.')),grid,nbox,tbox,thbox);
 let sock=null;
 function mkCharts(){Object.values(S.ch).forEach(c=>{try{c.destroy()}catch{}});S.ch={};grid.replaceChildren();const th=S.p&&S.p.th||{};
  for(const c of VCH){if(c.top&&S.mode!=='top')continue;if(c.root&&S.p&&S.p.root!=='ok')continue;const o={th:c.k?thr(th,c.k):[],height:200};if(c.ymax)o.ymax=c.ymax;const ch=new Chart(c.t,c.u,o);ch.el.dataset.lcid='xp-'+c.id;ch.span=3600;ch.gap=S.mode==='top'?15:60;S.ch[c.id]=ch;grid.append(ch.el)}
  window.LLayout&&requestAnimationFrame(()=>grid.isConnected&&LLayout.attach(grid,{key:'esxperf'}))}
 function feed(fill){const B=new Map(),put=(id,t,n,v)=>{if(v==null||!S.ch[id])return;let m=B.get(t);if(!m)B.set(t,m={});(m[id]||(m[id]={}))[n]=v};fill(put);[...B.keys()].sort((a,b)=>a-b).forEach(t=>{const m=B.get(t);for(const id in m)S.ch[id].add(t,m[id])})}
 const dn=n=>S.dn[n]||n;
 // CD2-N4: esxtop 5 s 는 ESX Live 와 같은 esxtop 프로세스를 호스트에 띄운다(server.py /api/live ?top=1 → esxtop.py) → 처음 켤 때 같은 확인 창. 개체 Live(STREAM LIVE)는 매 조회가 스스로 끝나는 조회 명령 · API 라서 확인 창을 두지 않는다
 async function mode(m){if(m===S.mode)return;if(m==='top'&&S.p&&S.p.root!=='ok'){rbox.firstChild&&rbox.firstChild.scrollIntoView({block:'center',behavior:'smooth'});return}if(m==='top'&&!S.topOk){if(!await devConfirm('esxtop',{name:x.name}))return;if(S.mode==='top')return;S.topOk=1}S.mode=m;bVc.className=m==='vc'?'on':'';bTop.className=m==='top'?'on':'';if(sock){sock._stop=1;try{sock.close()}catch{}sock=null}mkCharts();
  if(m==='vc'){if(S.p)feed(put=>vcPut(S.all,put,dn))}else{sock=ws(`/api/live/${enc(x.id)}?top=1&iv=5`,j=>{if(j.error){chips.lastChild&&(chips.lastChild.className='xp-chip bd',chips.lastChild.textContent=j.error)}},()=>{});S.topLast=0;feed(put=>(S.top||[]).forEach(pt=>topPut(pt,put,dn)))}chipDraw();if(S.p)tables()}
 function chipDraw(){const p=S.p;if(!p)return;chips.replaceChildren($('span',{class:'xp-chip '+(p.src==='vc'?'on':'bd'),title:'CPU, memory, disk and adapter values'},p.src==='vc'?'vCenter real-time':'vCenter not available'),$('span',{class:'xp-chip '+(p.root==='ok'?'on':'wn'),title:'esxtop (run queue, 5-second values) and sched-stats (NUMA)'},p.root==='ok'?(S.mode==='top'?'esxtop streaming':'ESX root ready'):'ESX root not logged in'),p.numa_err?$('span',{class:'xp-chip bd'},`NUMA: ${p.numa_err}`):null)}
 // 수집 기록 합치기(차트는 한 번 넣은 값을 지니므로 표 · 판정용으로 마지막 값만 남긴다)
 function merge(p){if(!S.all){S.all=p;return}const A=S.all,cut=A.t&&A.t.length?A.t[A.t.length-1]:0,ix=(p.t||[]).findIndex(t=>t>cut);if(ix>=0){A.t=A.t.concat(p.t.slice(ix));for(const k in p.host)A.host[k]=(A.host[k]||[]).concat((p.host[k]||[]).slice(ix));for(const grp of['dev','hba'])for(const n in p[grp]){const a=A[grp][n]||(A[grp][n]={});for(const k in p[grp][n])a[k]=(a[k]||[]).concat(p[grp][n][k].slice(ix))}}
  for(const n in p.vms){const v=p.vms[n],a=A.vms[n];if(!a){A.vms[n]=v;continue}const c=a.t.length?a.t[a.t.length-1]:0,j=v.t.findIndex(t=>t>c);if(j<0)continue;a.t=a.t.concat(v.t.slice(j));for(const k in v)if(Array.isArray(v[k])&&k!=='t')a[k]=(a[k]||[]).concat(v[k].slice(j));for(const d in v.disks){const z=a.disks[d]||(a.disks[d]={});for(const k in v.disks[d])z[k]=(z[k]||[]).concat(v.disks[d][k].slice(j))}}
  const keep=360;if(A.t.length>keep){const s=A.t.length-keep;A.t=A.t.slice(s);for(const k in A.host)A.host[k]=A.host[k].slice(s)}}
 async function rd(full){if(rd.busy)return;rd.busy=1;re.disabled=true;try{const first=!S.p||full;const p=await api(`/api/esxperf/${enc(x.id)}`+(first?'':`?since=${S.tLast}`));if(!LG.has(g))return;
   if(first){S.all=null;S.top=[]}const rootChg=S.p&&S.p.root!==p.root;S.p=p;merge(p);S.tLast=p.t_last||S.tLast;S.top=(S.top||[]).concat((p.top||[]).filter(z=>z[0]>(S.top.length?S.top[S.top.length-1][0]:0))).slice(-720);
   await devNames();if(first||rootChg){mkCharts();if(S.mode==='vc')feed(put=>vcPut(S.all,put,dn));else feed(put=>S.top.forEach(pt=>topPut(pt,put,dn)))}else if(S.mode==='vc')feed(put=>vcPut(p,put,dn));
   if(p.numa&&S.ch.numaf&&S.mode==='vc'){const t=p.now;feed(put=>{(p.numa.nodes||[]).forEach(z=>put('numaf',t,`Node ${z.id}`,z.free_gb));(p.numa.vms||[]).forEach(v=>v.local!=null&&put('numal',t,v.name,v.local))})}
   draw();at.textContent=`Read ${stamp()}`}catch(e){if(LG.has(g))vbox.replaceChildren(err(e))}finally{rd.busy=0;re.disabled=false}}
 // 장치 이름 옆 데이터스토어 이름(구성은 Storage 탭과 같은 서버 캐시를 쓴다)
 async function devNames(){if(S.nm)return;S.nm=1;try{const s=await api(`/api/esxstor/${enc(x.id)}`);for(const d of s.model&&s.model.dev||[])S.dn[d.name]=d.ds&&d.ds.length?`${d.ds.join(', ')} (${d.name.slice(-8)})`:d.name;S.stor=s}catch{}}
 async function topPoll(){if(S.mode!=='top'||!LG.has(g))return;try{const last=S.top.length?S.top[S.top.length-1][0]:0,j=await api(`/api/esxperf/${enc(x.id)}?top=1&since=${last}`);if(!LG.has(g)||S.mode!=='top')return;const nw=(j.top||[]).filter(z=>z[0]>last);if(nw.length){S.top=S.top.concat(nw).slice(-720);feed(put=>nw.forEach(pt=>topPut(pt,put,dn)));tables()}}catch{}}
 function draw(){const p=S.p,th=p.th||{};chipDraw();
  // 판정
  const F=p.find||[];vbox.replaceChildren(verdictBox(F,p.numa?'No CPU, memory, NUMA or storage latency value is above its threshold in the last 5 minutes':'No CPU, memory or storage latency value is above its threshold in the last 5 minutes',[`${Object.keys(p.vms||{}).length} VMs read`,p.cut?' · ':null,p.cut?`${p.cut} VMs with fewer vCPUs not read`:null,' · ',`${Object.keys(p.dev||{}).length} storage devices read`,' · ',p.numa?(p.numa.single?'One NUMA node':'NUMA read with sched-stats'):p.numa_err?'NUMA could not be read':'NUMA not read (needs ESX root)']),
   F.length?$('div',{class:'card'},$('h2','Findings'),$('ul',{class:'xp-f'},F.slice(0,60).map(z=>{if(z.st==='unk')return unkLi(z);const t=th[z.k]||{};return $('li',badge(z.st),$('span',(()=>{const t=T(z.text),i=z.obj&&findVM(z.obj)?t.indexOf(z.obj):-1;return i<0?t:[t.slice(0,i),vmLink(z.obj),t.slice(i+z.obj.length)]})()),$('span',{class:'xp-src'},t.label?[t.b!=null?`Threshold: warning ${t.low?'<':t.op} ${t.w}${t.unit?' '+t.unit:''}, critical ${t.low?'<':t.op} ${t.b}${t.unit?' '+t.unit:''}`:`Threshold: warning ${t.low?'<':t.op} ${t.w}${t.unit?' '+t.unit:''}`,' · ',...(srcs(t.src)||[]),t.inf?infTag():offTag()]:''))})),F.length>60?$('p',{class:'mut'},`${F.length-60} more findings are not shown`):null):null);
  // root 안내
  rbox.replaceChildren(p.root==='ok'?'':rootCard(x,'The run queue (CPU load), 5-second esxtop values, NUMA locality per VM (home node, local memory %, migrations) and memory per NUMA node are read on the host. vCenter does not provide them.',()=>{S.nm=null;rd(true)}));
  // 요약 지표
  const h=p.host||{},ms=lastv(h.mstate),msN=['High state','Clear state','Soft state','Hard state','Low state'][ms]||'-',conf=p.conf_mb/1024,ov=p.ram_gb?conf/p.ram_gb:null,wr=Object.entries(p.vms||{}).map(([n,v])=>[n,lastv(v.rdy)]).sort((a,b)=>(b[1]||0)-(a[1]||0))[0],wd=Object.entries(p.dev||{}).map(([n,v])=>[n,lastv(v.davg)]).sort((a,b)=>(b[1]||0)-(a[1]||0))[0];
  kbox.replaceChildren(kpi('Host CPU usage',lastv(h.cpu)==null?'-':num(lastv(h.cpu))+' %',`Ready ${num(lastv(h.rdy),2)} %, co-stop ${num(lastv(h.cstp),2)} %`,''),
   kpi('Memory state',msN,ms==null?'':`Level ${ms} of 0 (high) to 4 (low)`,ms==null?'':judge(th,'mstate',ms)),
   kpi('Memory overcommit',ov==null?'-':num(ov,2)+' ×',`${num(conf,0)} GB configured, ${num(p.ram_gb,0)} GB physical`,ov!=null&&ov>1?'warn':'ok'),
   kpi('Balloon · swap · compressed',`${num(lastv(h.balloon),0)} · ${num(lastv(h.swused),0)} · ${num(lastv(h.zipped),0)} MB`,`Swap in ${num(lastv(h.swin),0)} KB/s`,(lastv(h.balloon)||0)>0||(lastv(h.swin)||0)>0?'warn':'ok'),
   kpi('Highest VM ready',wr&&wr[1]!=null?num(wr[1],2)+' %':'-',wr?wr[0]:'',wr?judge(th,'rdy',wr[1]):''),
   kpi('Highest device latency',wd&&wd[1]!=null?num(wd[1],0)+' ms':'-',wd?dn(wd[0]):'',wd?judge(th,'davg',wd[1]):''));
  tables()}
 function tables(){const p=S.p,th=p.th||{},A=S.all||p,top=S.mode==='top'&&S.top.length?S.top[S.top.length-1][1]:null,nv=Object.keys(A.vms||{}).length;
  const L=(v,k)=>top&&top.vm&&top.vm[v]?top.vm[v][k]:lastv(((A.vms||{})[v]||{})[k]);
  const vmr=Object.keys(A.vms||{}).map(n=>{const v=A.vms[n];return[vmLink(n),v.vcpu,cv(th,'rdy',L(n,'rdy'),2),cv(th,'cstp',L(n,'cstp'),2),cv(th,'swpwt',L(n,'swpwt'),2),cv(th,'mlmtd',L(n,'mlmtd'),2),{v:lastv(v.cpu)??-1,t:num(lastv(v.cpu))}]});
  const memr=Object.keys(A.vms||{}).map(n=>{const v=A.vms[n];return[vmLink(n),{v:v.ram||0,t:num(v.ram,0)},{v:lastv(v.granted)??-1,t:num(lastv(v.granted),0)},{v:lastv(v.active)??-1,t:num(lastv(v.active),0)},cv(th,'balloon',L(n,'balloon'),0),{v:L(n,'btarget')??-1,t:num(L(n,'btarget'),0)},{v:L(n,'swapped')??-1,t:num(L(n,'swapped'),0),'!':(L(n,'swapped')||0)>0?'warn':''},cv(th,'swin',L(n,'swin'),0),{v:L(n,'zipped')??-1,t:num(L(n,'zipped'),0)}]});
  const dev=Object.keys(A.dev||{}).map(n=>{const d=A.dev[n],z=top&&top.dev&&top.dev[n]||{},l=k=>z[k]??lastv(d[k]),r=lastv(d.rio),w=lastv(d.wio);return[$('span',{title:n},dn(n)),cv(th,'davg',l('davg'),1),cv(th,'kavg',l('kavg'),2),cv(th,'qavg',l('qavg'),2),cv(th,'gavg',l('gavg'),1),{v:z.cmds??((r||0)+(w||0)),t:num(z.cmds??((r||0)+(w||0)),0)},{v:(lastv(d.rkb)||0)+(lastv(d.wkb)||0),t:num(((lastv(d.rkb)||0)+(lastv(d.wkb)||0))/1024,2)},{v:l('dqlen')??-1,t:num(l('dqlen'),0)},top?{v:z.actv??-1,t:num(z.actv,0)}:'-',top?{v:z.qued??-1,t:num(z.qued,0)}:'-']});
  const vd=[];for(const n in A.vms||{})for(const k in A.vms[n].disks||{}){const d=A.vms[n].disks[k];vd.push([vmLink(n),k,cv(th,'gavg',lastv(d.rlat),0),cv(th,'gavg',lastv(d.wlat),0),{v:lastv(d.rio)??-1,t:num(lastv(d.rio),0)},{v:lastv(d.wio)??-1,t:num(lastv(d.wio),0)},{v:peak((d.rlat||[]).concat(d.wlat||[]))??-1,t:num(peak((d.rlat||[]).concat(d.wlat||[])),0)}])}
  tbox.replaceChildren($('div',{class:'xp-sec'},'CPU per VM',$('small',S.mode==='top'?'esxtop, last 5 s':'vCenter, last 20 s')),$('div',{class:'card'},table(['VM','vCPU','Ready %/vCPU','Co-stop %/vCPU','Swap wait %/vCPU','Limit wait %/vCPU','CPU usage %'],vmr,[1,2,3,4,5,6],{hot,sort:2,dir:-1,page:25}),p.cut?$('p',{class:'xp-note'},`${p.cut} VMs with fewer vCPUs are not read, to keep the vCenter query small (${nv} read).`):null),
   $('div',{class:'xp-sec'},'Memory per VM',$('small','MB, KB/s')),$('div',{class:'card'},table(['VM','Configured MB','Granted MB','Active MB','Balloon MB','Balloon target MB','Swapped MB','Swap in KB/s','Compressed MB'],memr,[1,2,3,4,5,6,7,8],{hot,sort:4,dir:-1,page:25})),
   $('div',{class:'xp-sec'},'Storage devices',$('small','DAVG device · KAVG kernel · QAVG queue · GAVG total, ms')),$('div',{class:'card'},table(['Device','DAVG','KAVG','QAVG','GAVG','IOPS','MB/s','Queue depth (DQLEN)','Active (ACTV)','Queued (QUED)'],dev,[1,2,3,4,5,6,7,8,9],{hot,sort:1,dir:-1,page:25}),top?null:$('p',{class:'xp-note'},'ACTV and QUED come from esxtop only (esxtop 5 s).')),
   $('div',{class:'xp-sec'},'VM virtual disks',$('small','latency the guest sees, ms')),$('div',{class:'card'},table(['VM','Disk','Read latency','Write latency','Read IOPS','Write IOPS','Highest latency (1 h)'],vd,[2,3,4,5,6],{hot,sort:6,dir:-1,page:25})));
  numa();thTable()}
 function numa(){const p=S.p,th=p.th||{},n=p.numa;if(p.root!=='ok'||!n){nbox.replaceChildren(p.root==='ok'&&p.numa_err?$('div',{class:'card'},$('h2','NUMA'),err({message:p.numa_err})):'');return}
  if(n.single){nbox.replaceChildren($('div',{class:'xp-sec'},'NUMA',$('small','1 node, read with sched-stats')),$('div',{class:'card'},$('p',{class:'mut',style:'margin:0'},'This host has one NUMA node, so NUMA placement does not apply: all VM memory is on the node where its vCPUs run. sched-stats lists no NUMA client.')));return}
  const top=S.top.length?S.top[S.top.length-1][1]:null;
  nbox.replaceChildren($('div',{class:'xp-sec'},'NUMA',$('small',`${n.n||n.nodes.length} nodes, read with sched-stats`)),
   $('div',{class:'card'},$('h2','NUMA nodes'),table(['Node','Free GB','Total GB','CPU load','vCPUs homed'],n.nodes.map(z=>[z.id,{v:z.free_gb,t:num(z.free_gb,1),'!':z.total_gb&&z.free_gb/z.total_gb<.05?'warn':''},num(z.total_gb,1),num(z.load,2),z.vcpu??'-']),[0,1,2,3,4])),
   $('div',{class:'card'},$('h2','NUMA placement per VM'),table(['VM','Home node','NUMA clients','Local memory %','Memory MB','Remote MB','Migrations','Migrations/min','Spans nodes'],n.vms.map(v=>[vmLink(v.name),String(v.home),v.clients,cv(th,'nl',top&&top.vm&&top.vm[v.name]&&top.vm[v.name].nl!=null?top.vm[v.name].nl:v.local,1),{v:v.mem_mb,t:num(v.mem_mb,0)},{v:v.rem_mb,t:num(v.rem_mb,0)},v.mig??'-',{v:v.mig_min??-1,t:num(v.mig_min,1)},v.span?{v:1,t:'Yes','!':'warn'}:{v:0,t:'No'}]),[2,3,4,5,6,7],{hot,sort:3,dir:1,page:25}),
    $('p',{class:'xp-note'},'A VM that spans nodes has its vCPUs or memory on more than one NUMA node. Low local memory % means memory accesses cross nodes (slower). Migrations are moves of the VM between home nodes by the NUMA scheduler.')))}
 function thTable(){const th=S.p.th||{};if(thbox.firstChild)return;thbox.replaceChildren($('details',{class:'card'},$('summary',$('b','Thresholds and sources')),$('p',{class:'mut'},'Official: stated in a Broadcom document or KB. Inference: a common field rule that no Broadcom document states; treat it as a hint, not a limit.'),
   $('div',{class:'xp-th'},table(['Metric','Warning','Critical','Unit','Basis','Reference','Meaning'],Object.keys(th).map(k=>{const t=th[k];return[t.label,`${t.low?'<':t.op} ${t.w}`,t.b==null?'-':`${t.low?'<':t.op} ${t.b}`,t.unit,t.inf?infTag():offTag(),$('span',srcs(t.src)||'-'),t.about]}),[],{page:50}))))}
 rd(true);timers.push(setInterval(()=>{if(S.mode==='vc')rd(false);else rd(false).then(()=>{})},20000));timers.push(setInterval(topPoll,5000))}

// ── Storage · APD/PDL 탭
const GL={ok:'M4 8.5l2.6 2.6L12 5.6',warn:'M8 3.2 13.6 13H2.4z',bad:'M3 3h10v10H3zM5.5 5.5l5 5M10.5 5.5l-5 5',idle:'',off:'M4 8h8',unk:'M6 6.2a2 2 0 1 1 2.6 1.9c-.4.2-.6.5-.6.9v.6M8 11.5v.1'};
const glyph=st=>{const c={ok:'var(--ok)',warn:'var(--warn)',bad:'var(--bad)',idle:'var(--mut)',off:'var(--mut)',unk:'var(--unk)'}[st]||'var(--mut)';return S('svg',{class:'xp-g',viewBox:'0 0 16 16','aria-hidden':'true'},st==='ok'?[S('circle',{cx:8,cy:8,r:7,fill:c}),S('path',{d:GL.ok,stroke:'var(--card)','stroke-width':2,fill:'none','stroke-linecap':'round'})]:st==='warn'?[S('path',{d:GL.warn,fill:c}),S('path',{d:'M8 6.5v3M8 11.2v.1',stroke:'var(--card)','stroke-width':1.6,'stroke-linecap':'round'})]:st==='bad'?[S('rect',{x:1.5,y:1.5,width:13,height:13,rx:2,fill:c}),S('path',{d:'M5 5l6 6M11 5l-6 6',stroke:'var(--card)','stroke-width':2,'stroke-linecap':'round'})]:st==='off'?[S('circle',{cx:8,cy:8,r:6.5,fill:'none',stroke:c,'stroke-width':1.5}),S('path',{d:GL.off,stroke:c,'stroke-width':1.6})]:[S('circle',{cx:8,cy:8,r:6.2,fill:'none',stroke:c,'stroke-width':1.6,'stroke-dasharray':st==='idle'?'2.5 2':''})])};
const ICO={vm:'M3 4h10v7H3zM6 13h4M8 11v2',ds:'M3 4.5C3 3.7 5.2 3 8 3s5 .7 5 1.5v7c0 .8-2.2 1.5-5 1.5s-5-.7-5-1.5zM3 4.5c0 .8 2.2 1.5 5 1.5s5-.7 5-1.5M3 8c0 .8 2.2 1.5 5 1.5S13 8.8 13 8',dev:'M3 3h10v10H3zM5.5 6h5M5.5 8h5M5.5 10h3',path:'M2 8h12M10 5l3 3-3 3',hba:'M2 5h12v6H2zM4 11v2M7 11v2M10 11v2M12 3v2',vmk:'M8 2v4M4 6h8v4H4zM6 10v4M10 10v4',portal:'M8 2a6 6 0 1 0 0 12A6 6 0 0 0 8 2zM2 8h12M8 2c2 2 2 10 0 12M8 2c-2 2-2 10 0 12'};
const ico=k=>S('svg',{class:'xp-ic',viewBox:'0 0 16 16','aria-hidden':'true'},S('path',{d:ICO[k]||ICO.dev,fill:'none',stroke:'currentColor','stroke-width':1.3,'stroke-linejoin':'round'}));
const LC={ok:'var(--ok)',idle:'var(--mut)',bad:'var(--bad)',warn:'var(--warn)',off:'var(--mut)',unk:'var(--mut)'};

// 구성도: 보기 모형(cols, nodes{id,label,sub,icon,st,layer,tip,why,vm,group,small}, links{a,b,st,style,faint}, groups{id,label,st}, legend) → HTML 상자 + SVG 선
function topo(vm,o={}){const W=196,GAP=54,PADX=12,TOP=30,H=40,HS=24,VG=6,cols=vm.cols||[];const only=!!o.only;
 let nodes=vm.nodes,links=vm.links;
 if(only){const bad=new Set(nodes.filter(n=>n.st==='bad'||n.st==='warn').map(n=>n.id)),keep=new Set(bad),adj=new Map();links.forEach(l=>{(adj.get(l.a)||adj.set(l.a,[]).get(l.a)).push(l.b);(adj.get(l.b)||adj.set(l.b,[]).get(l.b)).push(l.a)});const L=new Map(nodes.map(n=>[n.id,n.layer]));
  // 문제 개체의 앞뒤 계보(왼쪽으로는 왼쪽으로만, 오른쪽으로는 오른쪽으로만)
  const walk=(id,dir)=>{for(const z of adj.get(id)||[])if(!keep.has(z+dir)&&Math.sign(L.get(z)-L.get(id))===dir){keep.add(z+dir);keep.add(z);walk(z,dir)}};bad.forEach(id=>{walk(id,1);walk(id,-1)});nodes=nodes.filter(n=>keep.has(n.id));const ids=new Set(nodes.map(n=>n.id));links=links.filter(l=>ids.has(l.a)&&ids.has(l.b))}
 // 열마다 줄 세우기: 경로는 장치 묶음 순서, 나머지는 이웃 평균 위치(교차 줄이기)
 const byL=cols.map((_,i)=>nodes.filter(n=>n.layer===i)),pos=new Map(),Y=new Map(),gbox=[];
 const nb=new Map();links.forEach(l=>{(nb.get(l.a)||nb.set(l.a,[]).get(l.a)).push(l.b);(nb.get(l.b)||nb.set(l.b,[]).get(l.b)).push(l.a)});
 const order=[2,1,0,3,4,5,6];const done=new Set();
 for(const li of order){const arr=byL[li]||[];if(li!==2)arr.forEach((n,i)=>{const ks=(nb.get(n.id)||[]).filter(z=>done.has(z)).map(z=>pos.get(z));n._o=ks.length?ks.reduce((a,b)=>a+b,0)/ks.length:1e6+i});else arr.forEach((n,i)=>n._o=(n.st==='bad'?-1e3:0)+i);
  if(li===3){const gi=new Map((byL[2]||[]).map(d=>[d.id.replace(/^dev:/,'g:'),pos.get(d.id)??0]));arr.forEach((n,i)=>n._o=(gi.get(n.group)??1e5)*1e3+i)}
  arr.sort((a,b)=>a._o-b._o);let y=TOP;let pg=null;arr.forEach((n,i)=>{if(li===3&&n.group!==pg){if(pg!==null)y+=10;pg=n.group}const h=n.small?HS:H;pos.set(n.id,i);Y.set(n.id,[y,h]);y+=h+VG;done.add(n.id)})}
 // 세로 위치: 경로 열을 기준으로 두고, 나머지 열은 이미 놓인 이웃의 가운데 높이에 맞춘 뒤 겹치지 않게 아래로 민다
 // (열 전체를 가운데로 모으면 개체가 적은 열이 긴 열 한가운데로 가서 화면 첫머리에 보이지 않는다)
 const fin=new Set((byL[3]||[]).map(n=>n.id)),anchor=fin.size?3:-1;
 for(const li of [2,1,0,4,5,6]){if(li===anchor)continue;const arr=byL[li]||[];if(!arr.length)continue;
  const want=arr.map((n,i)=>{const cs=(nb.get(n.id)||[]).filter(z=>fin.has(z)).map(z=>{const[y,h]=Y.get(z);return y+h/2});return{n,i,c:cs.length?cs.reduce((a,b)=>a+b,0)/cs.length:null}});
  let prev=null;want.forEach(w=>{if(w.c==null)w.c=prev==null?TOP:prev+1;prev=w.c});
  want.sort((a,b)=>a.c-b.c||a.i-b.i);let end=TOP-VG;
  want.forEach(({n,c})=>{const h=n.small?HS:H,y=Math.max(TOP,end+VG,Math.round(c-h/2));Y.set(n.id,[y,h]);end=y+h});
  arr.forEach(n=>fin.add(n.id))}
 const colH=byL.map(a=>a.reduce((m,n)=>Math.max(m,Y.get(n.id)[0]+Y.get(n.id)[1]),TOP)),HH=Math.max(160,...colH)+14;
 const X=li=>PADX+li*(W+GAP),WW=PADX*2+cols.length*W+(cols.length-1)*GAP;
 const inner=$('div',{class:'xp-tin',style:`width:${WW}px;height:${HH}px`}),svg=S('svg',{width:WW,height:HH});
 cols.forEach((c,i)=>inner.append($('div',{class:'xp-col',style:`left:${X(i)}px;width:${W}px`},c)));
 // 장치별 경로 묶음 상자
 for(const gr of vm.groups||[]){const ps=(byL[3]||[]).filter(n=>n.group===gr.id);if(!ps.length)continue;const y0=Math.min(...ps.map(n=>Y.get(n.id)[0]))-4,y1=Math.max(...ps.map(n=>Y.get(n.id)[0]+Y.get(n.id)[1]))+4;inner.append($('div',{class:'xp-grp'+(gr.st==='bad'?' bad':''),style:`left:${X(3)-6}px;top:${y0}px;width:${W+12}px;height:${y1-y0}px`,title:gr.label}))}
 inner.append(svg);
 const E=new Map(),LN=[];
 for(const n of nodes){const[y,h]=Y.get(n.id),li=n.layer,vmO=n.vm?findVM(n.vm):null;
  const el=$('div',{class:`xp-n st-${n.st||'unk'}${n.small?' sm':''}`,tabindex:0,role:'button','aria-label':`${n.label} ${n.st||''}`,style:`left:${X(li)}px;top:${y}px;width:${W}px;height:${h}px`,title:[n.label,n.sub,...(n.tip||[]).map(t=>`${T(t[0])}: ${t[1]}`),n.why].filter(Boolean).join('\n'),
   onmouseenter:()=>hl(n.id),onmouseleave:()=>hl(null),onfocus:()=>hl(n.id),onblur:()=>hl(null),onclick:()=>o.pick&&o.pick(n,el),onkeydown:e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();o.pick&&o.pick(n,el)}}},
   glyph(n.st||'unk'),n.small?null:ico(n.icon),$('span',{class:'xp-tx'},$('span',{class:'xp-l'},n.label),n.small||!n.sub?null:$('span',{class:'xp-s'},n.sub)));
  // VM 상자는 트리의 개체처럼 끌어 다른 화면(비교 · 차트 · 흐름)에 놓을 수 있다(dragO 는 app.js 공용)
  if(vmO){el.draggable=true;el.ondragstart=e=>{dragO=[vmO];e.dataTransfer.effectAllowed='copy';e.dataTransfer.setData('text/plain',vmO.name)}}
  E.set(n.id,el);inner.append(el)}
 for(const l of links){const a=nodes.find(n=>n.id===l.a),b=nodes.find(n=>n.id===l.b);if(!a||!b)continue;const[L_,R_]=a.layer<b.layer?[a,b]:[b,a],[ya,ha]=Y.get(L_.id),[yb,hb]=Y.get(R_.id),x1=X(L_.layer)+W,y1=ya+ha/2,x2=X(R_.layer),y2=yb+hb/2,mx=(x1+x2)/2;
  const st=l.st||'ok',p=S('path',{d:`M${x1} ${y1}C${mx} ${y1} ${mx} ${y2} ${x2} ${y2}`,fill:'none',stroke:LC[st],'stroke-width':st==='bad'?2.4:st==='ok'?1.6:1.2,'stroke-dasharray':st==='bad'?'6 4':st==='idle'||l.style==='dash'?'3 3':st==='off'?'1 3':'',opacity:l.faint?.35:.85});
  p._a=l.a;p._b=l.b;svg.append(p);LN.push(p);if(st==='bad')svg.append(S('circle',{cx:mx,cy:(y1+y2)/2,r:4,fill:'var(--bad)'}))}
 // 마우스를 올린 개체의 앞뒤 계보만 밝게
 const adj=new Map();links.forEach(l=>{(adj.get(l.a)||adj.set(l.a,[]).get(l.a)).push(l.b);(adj.get(l.b)||adj.set(l.b,[]).get(l.b)).push(l.a)});const LY=new Map(nodes.map(n=>[n.id,n.layer]));
 function hl(id){if(id==null){E.forEach(e=>e.classList.remove('dim'));LN.forEach(p=>p.style.opacity='');return}const on=new Set([id]);const walk=(z,d)=>{for(const q of adj.get(z)||[])if(Math.sign(LY.get(q)-LY.get(z))===d&&!on.has(q)){on.add(q);walk(q,d)}};walk(id,1);walk(id,-1);E.forEach((e,k)=>e.classList.toggle('dim',!on.has(k)));LN.forEach(p=>p.style.opacity=on.has(p._a)&&on.has(p._b)?'1':'.08')}
 return{el:inner,w:WW,h:HH,E}}

function stor(x,body){const g=gen;let D=null,zoom=1,only=false,selId=null;
 const at=$('span',{class:'mut'}),re=$('button',{class:'s',onclick:()=>rd(true)},'Refresh'),out=$('div');
 body.append($('div',{class:'xp-bar'},re,$('span',{class:'mut'},'Paths, iSCSI and events are read from vCenter. Nothing is changed on the host.'),$('span',{class:'grow'}),at),out);
 let rt=null;async function rd(force){clearTimeout(rt);rt=null;re.disabled=true;if(!out.firstChild)out.replaceChildren(load('Reading storage configuration and events from vCenter'));try{const r=await VCache.get(VCache.key('esxstor',x.id),()=>api(`/api/esxstor/${enc(x.id)}`),force),d=r.d;if(!LG.has(g))return;D=d;draw();asOf(at,r.t,r.cached);if(d.root==='wait')rt=setTimeout(()=>{if(LG.has(g))rd(true)},busyMs(d.busy))}catch(e){if(LG.has(g))out.replaceChildren(err(e))}finally{re.disabled=false}}
 function draw(){const d=D,m=d.model||{},SRC=d.src||{},F=d.find||[];
  const dev=(m.dev||[]).filter(z=>!z.local&&!z.cdrom),nd=dev.length,np=dev.reduce((a,z)=>a+(z.npath||0),0),dead=dev.reduce((a,z)=>a+(z.ndead||0),0),apd=dev.filter(z=>z.st==='bad').length,ev=d.events||[];
  const cur=d.current||[];
  const ban=cur.length?cur.map(c=>$('div',{class:'xp-ban',role:'alert'},glyph('bad'),$('div',$('b',c.area==='pdl'?'Permanent device loss (PDL)':'All paths down (APD)'),$('div',c.text),$('div',{class:'xp-src mut',style:'font-size:12px;margin-top:4px'},srcs(c.src,SRC))))):null;
  const vb=verdictBox(F.filter(z=>z.st!=='info'),'Paths, iSCSI bindings and datastore access are normal',[`${nd} shared devices`,' · ',`${np} paths`,' · ',`${(m.iscsi||[]).length} iSCSI adapters`,' · ',(d.evsrc||['vc']).includes('vc')?`${d.nev} storage events in 7 days`:`${d.nev} storage events in the last 300 log lines`,d.root==='ok'?null:' · ',d.root==='ok'?null:d.root==='unk'?'Part of the host output not read':'Device state from vCenter only']);
  const fl=F.length?$('div',{class:'card'},$('h2','Findings'),$('ul',{class:'xp-f'},F.map(z=>z.st==='unk'?unkLi(z):$('li',badge(z.st),$('span',z.text),$('span',{class:'xp-src'},...(srcs(z.src,SRC)||[]),(z.src||[]).length?' ':'',z.inf?infTag():(z.src||[]).length?offTag():null))))):null;
  const kp=$('div',{class:'xp-kpis'},kpi('Shared devices',String(nd),`${(m.ds||[]).length} datastores`,''),kpi('Paths',String(np),`${dead} dead`,dead?'bad':'ok'),kpi('Devices with all paths down',String(apd),'',apd?'bad':'ok'),
   kpi('Datastore access lost (7 days)',String((d.hb||[]).reduce((a,z)=>a+z.n,0)),(d.hb||[]).map(z=>`${z.ds} ${z.n}`).join(' · ')||'None',(d.hb||[]).some(z=>z.open)?'bad':(d.hb||[]).length?'warn':'ok'),
   kpi('VM Component Protection',m.vmcp?(m.vmcp.on?'On':'Off'):'-',m.vmcp?`APD ${m.vmcp.apd||'-'} · PDL ${m.vmcp.pdl||'-'}`:'Host is not in an HA cluster',m.vmcp&&!m.vmcp.on?'warn':m.vmcp?'ok':''));
  const bz=d.busy||{s:60},rc=d.root==='ok'||d.root==='unk'?null:d.root==='wait'?$('div',{class:'card'},$('h2',`Host is busy · retrying in ${bz.s} s`),$('p',bz.why||''),$('p',{class:'mut'},bz.todo||'')):d.root==='err'?$('div',{class:'card'},$('h2','ESX root read failed'),err({message:d.err||'Error'})):rootCard(x,'The device status as the host sees it (on, dead, permanent loss), iSCSI sessions and connections, and APD or PDL messages in vmkernel.log and vobd.log are read on the host with localcli. vCenter shows paths and events only.',()=>rd());
  out.replaceChildren(...(ban||[]),vb,rc,kp,fl,diag(),timeline(),tablesS(),vmcpCard(),guide())}
 // 구성도 카드
 function diag(){const d=D,vm=d.diagram;if(!vm||!vm.nodes||!vm.nodes.length)return $('div',{class:'card'},$('h2','Storage map'),$('p',{class:'mut'},'No storage device was found on this host.'));
  const det=$('div'),box=$('div',{class:'xp-topo'}),zl=$('span',{class:'mut'});
  const pick=(n,el)=>{selId=n.id;box.querySelectorAll('.xp-n.sel').forEach(e=>e.classList.remove('sel'));el.classList.add('sel');det.replaceChildren(detail(n))};
  const render=()=>{const t=topo(vm,{only,pick});t.el.style.transform=`scale(${zoom})`;const wrap=$('div',{style:`width:${t.w*zoom}px;height:${t.h*zoom}px;position:relative`},t.el);box.replaceChildren(wrap);zl.textContent=Math.round(zoom*100)+'%';if(selId&&t.E.get(selId))t.E.get(selId).classList.add('sel')};
  const fit=()=>{const t=topo(vm,{only});zoom=Math.max(.35,Math.min(1,(box.clientWidth-4)/t.w));render()};
  const nb=vm.nodes.filter(n=>n.st==='bad').length;
  const card=$('div',{class:'card'},$('div',{class:'row',style:'gap:8px;align-items:center;margin-bottom:8px'},$('h2',{style:'margin:0'},'Storage map'),$('span',{class:'mut'},'VM › datastore › device › path › adapter › VMkernel port › target portal'),$('span',{class:'grow'}),
   $('label',{class:'row',style:'gap:6px;font-weight:400'},$('input',{type:'checkbox',style:'width:auto;min-height:0',checked:only,onchange:e=>{only=e.target.checked;render()}}),nb?`Only problems (${nb})`:'Only problems'),
   $('button',{class:'s',title:'Zoom out',onclick:()=>{zoom=Math.max(.3,zoom-.1);render()}},'−'),zl,$('button',{class:'s',title:'Zoom in',onclick:()=>{zoom=Math.min(1.6,zoom+.1);render()}},'+'),$('button',{class:'s',onclick:fit},'Fit')),box,
   $('div',{class:'xp-lg'},(vm.legend||[]).map(z=>$('span',glyph(z.st),z.label)),$('span',S('svg',{width:30,height:8},S('path',{d:'M0 4h30',stroke:'var(--bad)','stroke-width':2.4,'stroke-dasharray':'6 4'})),'Dead path'),$('span',S('svg',{width:30,height:8},S('path',{d:'M0 4h30',stroke:'var(--mut)','stroke-width':1.2,'stroke-dasharray':'3 3'})),'Standby path'),$('span','Point at an object to follow its chain; select it for details; drag a VM to another screen.')),det);
  requestAnimationFrame(()=>{if(box.isConnected)fit()});render();return card}
 function detail(n){const m=D.model||{},rows=[];let extra=null;
  for(const t of n.tip||[])rows.push([t[0],t[1]]);
  if(n.id.startsWith('dev:')){const z=(m.dev||[]).find(v=>'dev:'+v.name===n.id);if(z){rows.length=0;rows.push(['Device',z.name],['Display name',z.disp],['Operational state',(z.ops||[]).join(', ')],['Path selection',z.prefer?`${z.psp}, preferred path ${z.prefer}`:z.psp],['Paths',`${z.npath} paths, ${z.nact} active, ${z.ndead} dead`],['Queue depth',z.qd],['Datastores',(z.ds||[]).join(', ')||'-'],['VMs',String((z.vms||[]).length)],...(z.status?[['localcli status',z.status]]:[]));extra=table(['Path','State','Adapter','Target portal'],(m.path||[]).filter(p=>p.dev===z.name).map(p=>[p.name,{v:p.state,t:p.state,'!':p.state==='dead'?'bad':''},p.hba,p.portal||'-']),[],{page:20})}}
  if(n.id.startsWith('path:')){const p=(m.path||[]).find(v=>'path:'+v.name===n.id);if(p)rows.push(['State',p.state],['Working',p.work?'Yes':'No'],['Adapter',p.hba],['Protocol',p.proto],['Target',p.iqn||'-'],['Target portal',p.portal||'-'],['Device',p.dev])}
  if(n.id.startsWith('ds:')){const z=(m.ds||[]).find(v=>'ds:'+v.name===n.id);if(z)rows.push(['Type',z.type],['Accessible',z.ok?'Yes':'No'],['Devices',(z.disks||[]).join(', ')||z.nfs||'-'],['VMs',(z.vms||[]).join(', ')||'-'])}
  if(n.id.startsWith('hba:')){const z=(m.iscsi||[]).find(v=>'hba:'+v.dev===n.id)||(m.hba||[]).find(v=>'hba:'+v.dev===n.id);if(z)rows.push(['Model',z.model],['Status',z.status],['IQN',z.iqn||'-'],...(z.send?[['Dynamic discovery',(z.send||[]).join(', ')||'-'],['Static targets',`${(z.static||[]).length}`]]:[]))}
  const vO=n.vm?findVM(n.vm):null,evs=(D.events||[]).filter(e=>n.id.endsWith(':'+e.dev)||n.id==='ds:'+e.ds||n.vm&&e.vm===n.vm).slice(-8).reverse();
  return $('div',{class:'xp-det'},$('h3',glyph(n.st||'unk'),n.label,vO?$('button',{class:'s',onclick:()=>goObj(vO.id)},'Open VM'):null),n.why?$('p',{class:n.st==='bad'?'t-bad':'mut'},n.why):null,rows.length?$('dl',rows.flatMap(([a,b])=>[$('dt',a),$('dd',b==null?'-':String(b))])):null,extra,evs.length?[$('h3',{style:'margin-top:10px'},'Recent events'),table(['Time','Event','Message'],evs.map(e=>[stamp(e.t*1000),{v:e.id,mk:()=>$('span',badge(e.st==='ok'?'ok':e.st,''),' ',e.id)},e.msg]),[],{page:8})]:null)}
 // 7일 사건 타임라인: 데이터스토어 · 장치마다 한 줄, 접근 끊김 구간과 APD · PDL · 경로 사건 표시
 function timeline(){const ev=D.events||[],hb=D.hb||[],now=D.t||Date.now()/1000,t0=now-7*86400;const rows=[...new Set([...hb.map(z=>z.ds),...ev.map(e=>e.ds||e.dev).filter(Boolean)])];
  if(!rows.length)return $('div',{class:'card'},$('h2','Storage events, last 7 days'),$('p',{class:'mut'},'No APD, PDL, path or datastore access event in the last 7 days.'));
  const LW=200,W=1000,RH=24,H=28+rows.length*RH,xs=t=>LW+(W-LW-10)*(t-t0)/(now-t0);
  const svg=S('svg',{class:'xp-tl',viewBox:`0 0 ${W} ${H}`,role:'img','aria-label':'Storage event timeline'});
  for(let i=0;i<=7;i++){const t=t0+i*86400,x=xs(t);svg.append(S('line',{x1:x,x2:x,y1:16,y2:H,stroke:'var(--line2)','stroke-width':1}),S('text',{x,y:12,'text-anchor':i===7?'end':'middle'},new Date(t*1000).toLocaleDateString(undefined,{month:'2-digit',day:'2-digit'})))}
  const shp=(e,x,y)=>{const c=e.st==='ok'?'var(--ok)':e.st==='bad'?'var(--bad)':'var(--warn)',ti=S('title',{},`${stamp(e.t*1000)} ${e.id}\n${e.msg}`);return e.kind==='apd'||e.kind==='apdto'||e.kind==='pdl'?S('rect',{x:x-5,y:y-5,width:10,height:10,fill:c},ti):e.st==='ok'?S('circle',{cx:x,cy:y,r:3.5,fill:'none',stroke:c,'stroke-width':1.5},ti):S('path',{d:`M${x} ${y-5}L${x+5} ${y+4}H${x-5}z`,fill:c},ti)};
  rows.forEach((r,i)=>{const y=28+i*RH+RH/2;svg.append(S('text',{x:4,y:y+4},r.length>30?r.slice(0,29)+'…':r),S('line',{x1:LW,x2:W-10,y1:y,y2:y,stroke:'var(--line2)','stroke-dasharray':'2 3'}));
   const h=hb.find(z=>z.ds===r);if(h)for(const[a,b]of h.lost||[]){const x1=xs(Math.max(a,t0)),x2=Math.max(x1+3,xs(b||now));svg.append(S('rect',{x:x1,y:y-7,width:x2-x1,height:14,fill:'var(--bad)',opacity:.75},S('title',{},`Access lost ${stamp(a*1000)} – ${b?stamp(b*1000):'not restored'}`)))}
   ev.filter(e=>(e.ds||e.dev)===r&&e.kind!=='hb'&&e.t>=t0).forEach(e=>svg.append(shp(e,xs(e.t),y)))});
  return $('div',{class:'card'},$('h2','Storage events, last 7 days'),svg,$('div',{class:'xp-lg'},$('span',S('svg',{width:14,height:10},S('rect',{width:14,height:10,fill:'var(--bad)',opacity:.75})),'Datastore access lost (VMFS heartbeat)'),$('span',S('svg',{width:10,height:10},S('rect',{width:10,height:10,fill:'var(--bad)'})),'APD or PDL'),$('span',S('svg',{width:10,height:10},S('path',{d:'M5 0L10 9H0z',fill:'var(--warn)'})),'Path or connectivity problem'),$('span',S('svg',{width:10,height:10},S('circle',{cx:5,cy:5,r:3.5,fill:'none',stroke:'var(--ok)','stroke-width':1.5})),'Recovered')))}
 function tablesS(){const m=D.model||{},th=$('div');
  const dev=(m.dev||[]).map(z=>[$('span',{title:z.disp},z.name),z.disp,{v:SEVW[z.st]||0,mk:()=>devBadge(z)},z.npath,z.nact,{v:z.ndead,t:String(z.ndead),'!':z.ndead?'bad':''},z.psp,z.prefer||'-',z.qd,(z.ds||[]).join(', ')||'-',(z.vms||[]).length,z.why||'']);
  const pth=(m.path||[]).map(p=>[p.name,p.dev,{v:p.state,t:p.state,'!':p.state==='dead'?'bad':''},p.hba,p.proto,p.portal||'-',p.iqn||'-']);
  const vmk=(m.vmk||[]).map(v=>[v.hba,v.vmk,`${v.ip}/${v.mask}`,{v:v.mtu,t:String(v.mtu)},v.pnic||'-',v.up===false?{v:0,t:'Down','!':'bad'}:v.speed?`${v.speed} Mb/s`:'-',v.pg,v.sw,v.path||'-',v.comp?{v:v.comp,t:v.comp,'!':/non/i.test(v.comp)?'bad':''}:'-']);
  const isc=(m.iscsi||[]).map(h=>[h.dev,h.model,h.status,h.iqn,(h.send||[]).join(', ')||'-',(h.static||[]).length]);
  const ev=(D.events||[]).slice().reverse().map(e=>[{v:e.t,t:stamp(e.t*1000)},{v:SEVW[e.st]||0,mk:()=>badge(e.st==='ok'?'ok':e.st==='bad'?'bad':'warn',e.st==='ok'?'Recovered':'')},e.id,e.dev||'-',e.ds||'-',e.msg,e.src]);
  return $('div',$('div',{class:'xp-sec'},'Devices'),$('div',{class:'card'},table(['Device','Name','State','Paths','Active','Dead','Path selection','Preferred path','Queue depth','Datastores','VMs','Reason'],dev,[3,4,5,8,10],{hot:r=>r[2].v>=2,sort:2,dir:-1,page:25})),
   $('div',{class:'xp-sec'},'Paths'),$('div',{class:'card'},table(['Path','Device','State','Adapter','Protocol','Target portal','Target'],pth,[],{hot:r=>r[2].v==='dead',sort:2,dir:1,page:25})),
   isc.length?[$('div',{class:'xp-sec'},'iSCSI'),$('div',{class:'card'},$('h2','Adapters'),table(['Adapter','Model','Status','IQN','Dynamic discovery','Static targets'],isc,[5])),$('div',{class:'card'},$('h2','Port binding'),table(['Adapter','VMkernel','IP','MTU','Uplink','Link','Port group','Switch','Path status','Compliance'],vmk,[3],{hot:r=>r[5]&&r[5]['!']==='bad'||r[9]&&r[9]['!']==='bad'}),vmk.length?null:$('p',{class:'mut'},'No VMkernel port is bound to the software iSCSI adapter. That is valid when the targets are in other subnets; with one subnet, bind one VMkernel port per uplink.'),
    $('p',{class:'xp-note'},'Each bound VMkernel port must have one active uplink and no standby uplink, and every hop must carry the same MTU (for jumbo frames: VMkernel port, switch, physical switches and array).'))]:null,
   $('div',{class:'xp-sec'},'Storage events',$('small',`${(D.events||[]).length} of ${D.nev} shown, last 7 days`)),$('div',{class:'card'},table(['Time','State','Event','Device','Datastore','Message','Source'],ev,[],{sort:0,dir:-1,page:25,empty:'No APD, PDL, path or datastore access event in the last 7 days'})))}
 function vmcpCard(){const v=(D.model||{}).vmcp;if(!v)return null;const R={restartConservative:'Power off and restart VMs, conservative',restartAggressive:'Power off and restart VMs, aggressive',warning:'Issue events',disabled:'Disabled',clusterDefault:'Cluster default'};
  return $('div',{class:'card'},$('h2','vSphere HA: datastore with PDL or APD'),$('dl',{style:'display:grid;grid-template-columns:max-content 1fr;gap:4px 14px;margin:0'},[['vSphere HA',v.ha?'On':'Off'],['VM Component Protection',v.on?'On':'Off'],['Host monitoring',v.hostmon?'On':'Off'],['Datastore with PDL',R[v.pdl]||v.pdl||'-'],['Datastore with APD',R[v.apd]||v.apd||'-'],['Response delay for APD',v.delay!=null?`${v.delay} s`:'-'],['Response for APD recovery after APD timeout',v.cleared==='reset'?'Reset VMs':v.cleared==='none'?'Disabled':v.cleared||'-'],['APD timeout for hosts',v.apdto?'On':'Off']].flatMap(([a,b])=>[$('dt',{class:'mut'},a),$('dd',{style:'margin:0'},b)])),
   $('p',{class:'xp-note'},'With APD, vSphere HA acts only after the host APD timeout (default 140 s) plus the response delay. PDL is acted on at once. These are cluster settings; Lynceus only reads them.'),$('p',{class:'xp-src mut',style:'font-size:12px'},srcs(['doc-vmcp','doc-apdto'],D.src)))}
 function guide(){const s=D.src||{},L=k=>s[k]?$('a',{href:s[k].url||'#',target:'_blank',rel:'noopener noreferrer'},s[k].name):k;
  return $('details',{class:'card'},$('summary',$('b','What APD and PDL mean, and what to check')),
   $('ul',{class:'xp-kb'},$('li',$('b','APD (all paths down): '),'the host lost every path to a device and the array did not say why. The host keeps retrying I/O for the APD timeout (default 140 s, Misc.APDTimeout), then fails non-VM I/O fast. Usual causes: the iSCSI network, a switch, a target portal or the array controller. ',L('doc-apdto')),
    $('li',$('b','PDL (permanent device loss): '),'the array answered with SCSI sense data that the device is gone (for example H:0x0 D:0x2 P:0x0 Valid sense data: 0x5 0x25 0x0 on every path). Usual causes: the LUN was unmapped or deleted on the array. ',L('doc-pdl')),
    $('li','Check in order: device state (localcli storage core device list), path state, iSCSI sessions per target portal, VMkernel port binding and MTU, then the array and switch logs at the same time. ',L('kb2004684')),
    $('li','A datastore that loses access for a few seconds and recovers (VMFS heartbeat timed out, then recovered) is not APD, but repeated short losses point to the same network or array problems. ',L('kb2032940')),
    $('li','Port binding: each bound VMkernel port has one active uplink and no standby uplink, all in the target subnet. ',L('doc-bind'),' · ',L('kb2038869')),
    $('li','Jumbo frames: every hop carries the same MTU. ',L('doc-jumbo')),
    $('li','Do not remove a device while it is in APD or PDL without first unmounting the datastore and detaching the device on every host.',' ',L('kb2004684'))))}
 rd(false);timers.push(setInterval(()=>{if(document.visibilityState==='visible')rd(true)},60000))}      // 다시 들어오면 저장본(VIEWCACHE-N1). 이 탭에 머무는 동안은 전처럼 1분마다 다시 읽는다(APD · PDL 사건)

window.EsxPerf={perf,stor,topo,judge};
})();
