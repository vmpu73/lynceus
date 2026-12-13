'use strict';
// Edge 개체 › Gateways · HA 탭, Memory · Disk 탭 요약, 캡처 · 기간 수집 대상의 Active Edge 안내.
// app.js 를 고치지 않는다: 개체 탭 결과는 result(j) 가 그린다 → 서버가 표시(j.edgesr · j.memdisk)를 붙인 결과만 여기서 그리고 나머지는 원래 result 로 넘긴다.
(()=>{
const R0=window.result;if(typeof R0!=='function')return;
const css=`.esr-c{display:inline-flex;align-items:center;gap:5px;padding:1px 9px;border-radius:11px;font-size:12px;font-weight:600;line-height:20px;white-space:nowrap;border:1px solid transparent}
.esr-c:before{content:'';width:7px;height:7px;border-radius:50%;background:currentColor}
.esr-c.esr-a{background:var(--okb);color:var(--ok);border-color:color-mix(in srgb,var(--ok) 35%,transparent)}
.esr-c.esr-s{background:var(--soft);color:var(--mut);border-color:var(--line)}
.esr-c.esr-d{background:var(--badb);color:var(--bad);border-color:color-mix(in srgb,var(--bad) 35%,transparent)}
.esr-c.esr-w{background:var(--warnb);color:var(--warn);border-color:color-mix(in srgb,var(--warn) 35%,transparent)}.esr-c.esr-u{background:var(--unkb);color:var(--unk);border-color:color-mix(in srgb,var(--unk) 45%,transparent)}
.esr-sum{display:flex;gap:12px;flex-wrap:wrap;margin:0 0 12px}
.esr-k{background:var(--card);border:1px solid var(--line);border-radius:3px;padding:10px 14px;min-width:150px;flex:1 1 150px}
.esr-k small{display:block;color:var(--mut);font-size:12px}.esr-k b{display:block;font-size:22px;font-weight:400;margin-top:2px;font-variant-numeric:tabular-nums}
.esr-k .esr-sub{color:var(--mut);font-size:12px;margin-top:2px}
.esr-bar{position:relative;height:8px;background:var(--soft);border:1px solid var(--line);border-radius:4px;overflow:hidden;min-width:90px}
.esr-bar i{position:absolute;left:0;top:0;bottom:0;background:var(--ac)}.esr-bar.w i{background:var(--warn)}.esr-bar.d i{background:var(--bad)}
.esr-pc{display:flex;align-items:center;gap:8px}.esr-pc span{min-width:38px;text-align:right;font-variant-numeric:tabular-nums}
.esr-svc{display:flex;flex-wrap:wrap;gap:4px}.esr-svc span{font-size:12px;padding:0 6px;border:1px solid var(--line);border-radius:3px;background:var(--soft);white-space:nowrap}
.esr-p{display:flex;flex-direction:column;gap:3px}.esr-p>div{display:flex;gap:6px;align-items:center;flex-wrap:wrap}
.esr-hint{margin-top:6px;display:flex;gap:8px;align-items:center;flex-wrap:wrap;font-size:12.5px;padding:5px 8px;border-radius:3px;background:var(--warnb);color:var(--fg);border:1px solid color-mix(in srgb,var(--warn) 40%,transparent)}
.esr-hint.ok{background:transparent;border-color:transparent;padding:2px 0;color:var(--mut)}
.esr-flt{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin:0 0 10px}
.esr-chg{display:inline-flex;align-items:center;gap:6px;flex-wrap:wrap}
.esr-mut{color:var(--mut);font-size:12px}
details.esr-raw{margin-top:12px}details.esr-raw summary{cursor:pointer;color:var(--ac)}`;
document.head.append(Object.assign(document.createElement('style'),{textContent:css}));
const chipC=s=>'esr-'+(/^active$/i.test(s)?'a':/^(standby|primary|backup)$/i.test(s)?'s':/^(down|admin down|error|offline|unreachable)$/i.test(s)?'d':/^(unknown|could not be read now)$/i.test(s)?'u':/^(sync|init|not realized|inactive)$/i.test(s)?'w':'s');
const chip=s=>{const e=$('span',{class:'esr-c '+chipC(s||'Unknown')});e.append(document.createTextNode(s||'Unknown'));return e};      // NSX 상태 이름(Active · Standby · Down)은 NSX 화면과 같게 번역하지 않는다
const chipL=s=>{const e=chip(s),k=typeof KO!=='undefined'&&KO&&KO.x['[state] '+(s||'Unknown')];if(k)e.lastChild.data=k;return e};      // 캡처 · 수집 대상 카드: 한국어 화면에서는 상태 이름을 한국어와 함께(대기(Standby)) 보인다
const fmtB=b=>{if(b==null)return'';const u=['B','KB','MB','GB','TB'];let i=0,v=b;while(v>=1024&&i<u.length-1){v/=1024;i++}return`${v>=100||i===0?Math.round(v):v.toFixed(1)} ${u[i]}`};
const ts=t=>t?stamp(t*1e3):'';
const lsg=(k,d)=>{try{const v=JSON.parse(localStorage.getItem('esr.'+k));return v==null?d:v}catch{return d}},lss=(k,v)=>{try{localStorage.setItem('esr.'+k,JSON.stringify(v))}catch{}};
const pct=(v,w,b)=>{const c=v!=null&&b!=null&&v>=b?'d':v!=null&&w!=null&&v>=w?'w':'';      // null = NSX 에서 끈 단계(QA UX4-07)
 return $('div',{class:'esr-pc'},$('div',{class:'esr-bar '+c,style:'flex:1'},$('i',{style:`width:${Math.max(0,Math.min(100,v))}%`})),$('span',{class:c==='d'?'t-bad':c==='w'?'t-warn':''},v==null?'':v+'%'))};

// ── Gateways · HA
const HST=new Map();window.addEventListener('vcache-clear',()=>HST.clear());      // 장애 조치 이력 칸도 동기화 · 로그아웃 때 공용 보관과 함께 비운다(VIEWCACHE-N1)      // Edge 노드 → 이력 상자(5초 새로 고침에도 다시 읽지 않는다)
// 읽지 못한 부분(QA GW-01): 빨간 '없음' 이 아니라 회색 알 수 없음 + 이유 · 할 일. KPI 의 '—' 는 VIS-02 j.unread 한 곳에서만
const gwUnk=w=>$('span',{class:'stt unk',title:w},$('i',{'aria-hidden':'true'},'?'),T('Unknown'));
const gwUnkBox=U=>U&&U.length?$('div',{class:'gw-unk',role:'status',style:'margin:0 0 10px'},U.map(u=>$('p',{style:'margin:0 0 4px'},$('span',{class:'stt unk'},$('i',{'aria-hidden':'true'},'?'),T('Unknown')),' ',$('b',T('Could not read')+' · '+T(u.part)),$('span',{class:'mut'},' · '+T(u.why)+' · '+T('Action')+': '+T(u.act))))):null;
function gwView(j){
 const rows=j.rows||[],me=j.edge,srs=rows.filter(r=>r.kind==='sr'),nA=srs.filter(r=>r.state==='Active').length,nS=srs.filter(r=>r.state==='Standby').length,other=srs.length-nA-nS;
 const open=r=>r.obj&&idx[r.obj]?$('button',{class:'l',title:'Open this gateway in Object Browser',onclick:()=>goObj(r.obj)},r.gw):$('span',{title:r.kind==='sr'?T('Not in the synced inventory. Sync the inventory to open it in Object Browser'):''},r.gw);
 const peer=p=>$('div',p.id&&idx[p.id]?$('button',{class:'l',title:'Open Gateways · HA of this Edge',onclick:()=>goObj(p.id,'gw')},p.edge):$('span',p.edge),chip(p.state));
 const T_=['Gateway','This Edge','Peer Edge','Active Edge','HA mode','Services on this gateway','State since'];
 const tr=rows.map(r=>[
  $('div',$('div',open(r),' ',$('span',{class:'esr-mut'},T(r.type))),r.path?$('div',{class:'esr-mut',title:r.path},r.path):null,r.parent?$('div',{class:'esr-mut'},T('Connected to')+' '+r.parent):null),
  $('div',{class:'esr-p'},$('div',chip(r.state),r.role?$('span',{class:'esr-mut'},T(r.role+' in the profile')):null),r.mismatch?$('div',{class:'t-warn',style:'font-size:12px'},r.mismatch):null,r.err?$('div',{class:'t-bad',style:'font-size:12px'},r.err):null,r.note?$('div',{class:'esr-mut',style:'max-width:260px;white-space:normal'},r.note):null),
  $('div',{class:'esr-p'},(r.peers||[]).length?r.peers.map(peer):r.unk?gwUnk(r.unk):$('span',{class:'esr-mut'},'None')),
  r.kind==='bridge'?$('span',{class:'esr-mut'},'—'):r.unk&&!(r.active&&r.active.length)?gwUnk(r.unk):r.active&&r.active.length?$('div',{class:'esr-p'},r.active.map(n=>$('b',{class:n===me?'t-ok':''},n)),r.active.length>1&&r.ha_mode!=='Active-Active'?$('span',{class:'t-bad',style:'font-size:12px'},'More than one Edge reports Active'):null):$('span',{class:'t-bad'},'None'),
  $('div',$('div',T(r.ha_mode||'')),r.failover?$('div',{class:'esr-mut'},T(r.failover)):null,r.pref?$('div',{class:'esr-mut'},T('Preferred Edge')+': '+r.pref):null),
  $('div',{class:'esr-svc'},(r.svc||[]).length?r.svc.map(s=>$('span',s)):$('span',{class:'esr-mut',style:'border:0;background:none'},'No services')),
  $('div',{'data-since':r.lr||''},r.since?ts(r.since):'',r.since?$('div',{class:'esr-mut'},r.since_src||''):null)]);
 const tb=table(T_,tr,[],{page:50});
 const unr=j.st_unread?T('Routers not read')+': '+j.st_unread:T('Unknown: could not be read');      // CD2-N1: 몇 개를 읽지 못했는지(상태 오류 + 한도 초과)
 const sum=$('div',{class:'esr-sum'},j.unread?$('p',{class:'esr-unk',role:'status',style:'flex-basis:100%;margin:0 0 8px;color:var(--unk)'},badge('unk','Unknown'),' ',j.unread):null,
  $('div',{class:'esr-k'},$('small','Gateways on this Edge'),$('b',{class:j.unread&&!srs.length?'mut':''},j.unread&&!srs.length?'—':String(srs.length)),$('div',{class:'esr-sub'},j.unread&&!srs.length?T('Unknown: could not be read'):j.cluster?T('Edge cluster')+' '+j.cluster:'')),      // QA UX10-N6: 게이트웨이 목록을 읽었으면(표에 있음) 수는 보인다. HA 상태만 모르면 Active · Standby 칸만 —
  $('div',{class:'esr-k'},$('small','Active on this Edge'),$('b',{class:j.unread?'mut':nA?'t-ok':''},j.unread?'—':String(nA)),$('div',{class:'esr-sub'},j.unread?unr:'Capture and collect here for these')),
  $('div',{class:'esr-k'},$('small','Standby on this Edge'),$('b',{class:j.unread?'mut':''},j.unread?'—':String(nS)),$('div',{class:'esr-sub'},j.unread?unr:'Their traffic goes through the peer Edge')),
  other?$('div',{class:'esr-k'},$('small','Down or other state'),$('b',{class:'t-bad'},String(other)),$('div',{class:'esr-sub'},j.unread?'Among the gateways that were read':'Check the Edge and its tunnels')):null);
 const hb=HST.get(j.node)||histBox(j);HST.set(j.node,hb);hb.upd(j);
 return $('div',sum,
  gwUnkBox(j.unk),
  $('p',{class:'mut',style:'margin:0 0 10px'},T('Which edge forwards each gateway right now. Capture packets and collect data on the Active Edge: a Standby Edge does not forward the traffic of that gateway.'),' ',j.src?T('Read from')+' '+T(j.src)+' · '+ts(j.t):T('Read at '+ts(j.t))),      // UX7-N2: 행이 없으면 읽은 출처를 말하지 않는다
  ...(j.notes||[]).map(n=>$('p',{class:'t-warn',style:'margin:0 0 8px'},n)),
  tb,hb.el)}

function histBox(j0){
 let data=null,busy=false,cur=j0,gw=lsg('gw',''),per=lsg('per',7),all=lsg('all',false);
 const st=$('span',{class:'mut'}),out=$('div'),gsel=$('select',{'aria-label':'Gateway',onchange:()=>{gw=gsel.value;lss('gw',gw);draw()}}),
  psel=$('select',{'aria-label':'Period',onchange:()=>{per=+psel.value;lss('per',per);draw()}},[[1/24,'Last 1 hour'],[1,'Last 24 hours'],[7,'Last 7 days'],[30,'Last 30 days'],[0,'All']].map(([v,t])=>$('option',{value:v,selected:v===per},t))),
  ck=$('input',{type:'checkbox',style:'min-height:0;width:auto',checked:all,onchange:()=>{all=ck.checked;lss('all',all);draw()}}),
  rb=$('button',{class:'s',onclick:()=>load(true)},'Read history'),
  del=$('button',{class:'s',hidden:true,title:'Delete the observed entries shown in this list (administrators only)',onclick:()=>delObs()},'Delete observed entries');
 const el=$('div',{class:'card',style:'margin-top:14px'},$('div',{class:'row',style:'align-items:center;margin-bottom:6px'},$('h2',{class:'grow',style:'margin:0'},'Failover history'),st,rb,del),
  $('p',{class:'mut',style:'margin:0 0 10px'},'Changes of the Active Edge of each gateway: worked out from the HA state history of this Edge and its peer Edge (Edge CLI), NSX gateway failover alarms, and the state changes Lynceus saw each time it read this tab. Edge history keeps only the latest entries of each gateway.'),
  $('div',{class:'esr-flt'},$('label',{class:'row',style:'gap:6px'},$('span','Gateway'),gsel),$('label',{class:'row',style:'gap:6px'},$('span','Period'),psel),$('label',{class:'row',style:'gap:6px'},ck,$('span','Show every state entry'))),out);
 const vis=()=>{if(!data)return[];const lim=per?Date.now()/1e3-per*86400:0;return data.rows.filter(e=>e.t>=lim&&(!gw||e.lr===gw||(all&&e.kind==='node'))&&(all||e.kind!=='state'&&e.kind!=='node'))};
 // 한 Edge의 같은 사건(터널 끊김 등)이 Gateway마다 한 줄씩 나오므로 2초 안의 같은 변화는 한 줄로 묶는다
 const grp=L=>{const o=[];for(const e of L){const k=[e.kind,e.edge,e.from,e.to,e.state,e.event,e.reason,e.src].join('|'),p=o[o.length-1];if(p&&p.k===k&&Math.abs(p.t-e.t)<2&&!p.lrs.includes(e.lr)){p.lrs.push(e.lr);p.gws.push(e.gw);p.ids.push(e.id);continue}o.push({...e,k,lrs:[e.lr],gws:[e.gw],ids:[e.id]})}return o};
 const gwl=e=>$('div',{class:'esr-p'},e.gws.map((n,i)=>{const r=(cur.rows||[]).find(z=>z.lr===e.lrs[i]);return r&&r.obj&&idx[r.obj]?$('div',$('button',{class:'l',onclick:()=>goObj(r.obj)},n)):$('div',n)}));
 function chg(e){
  if(e.kind==='failover')return $('span',{class:'esr-chg'},$('b',e.from),'→',$('b',{class:'t-ok'},e.to),e.both?$('span',{class:'t-bad',style:'font-size:12px'},'Both Edges reported Active'):null);
  if(e.kind==='alarm'||e.kind==='observed')return $('span',{class:'esr-chg'},chip(e.from),'→',chip(e.to));
  return $('span',{class:'esr-chg'},chip(e.state),e.event?$('span',{class:'esr-mut'},e.event):null)}
 const KN={failover:'Active Edge changed',alarm:'NSX alarm',observed:'Observed',state:'State',node:'Edge node'};
 function draw(){
  const gws=(data&&data.gws)||(cur.rows||[]).filter(r=>r.kind==='sr').map(r=>({lr:r.lr,gw:r.gw}));
  gsel.replaceChildren($('option',{value:''},'All gateways'),...gws.map(g=>$('option',{value:g.lr,selected:g.lr===gw},g.gw)));
  if(gw&&!gws.some(g=>g.lr===gw)){gw='';gsel.value=''}
  if(!data){out.replaceChildren(busy?loadBox('Reading the HA history of this Edge and its peer Edge'):$('p',{class:'mut'},'Select Read history.'));return}
  const L=vis();del.hidden=!(can('admin','inventory')&&L.some(e=>e.kind==='observed'));
  out.replaceChildren(...(data.notes||[]).map(n=>$('p',{class:'t-warn',style:'margin:0 0 8px'},n)),
   table(['Time','Gateway','Change','Reported by','Reason','Recorded by'],grp(L).map(e=>[ts(e.t),gwl(e),$('div',$('div',{class:'esr-mut'},T(KN[e.kind]||e.kind)),chg(e)),e.edge,$('span',e.reason||'',e.kind==='alarm'&&e.status?$('div',{class:'esr-mut'},T(e.status)+(e.resolved?' · '+ts(e.resolved):'')):null),T(e.src)]),[],{page:25,empty:data.unread?T('Unknown: the history could not be read.')+' '+data.unread:'No entries in this period'}),
   $('p',{class:'mut',style:'margin:6px 0 0'},'Times are shown in this browser\'s time zone. Edge history times are recorded by the Edge in UTC.'))}
 async function load(force){
  if(busy)return;busy=true;rb.disabled=true;st.textContent='';if(!data||force)draw();const t0=Date.now();
  try{const p_=api(`/api/edgesr/${encodeURIComponent(cur.id||('edge:'+cur.node))}/history`);data=await(typeof capWait==='function'?capWait(p_,95):p_);      // QA UX7-N3: 서버 기한 90초보다 조금 길게st.textContent=`${T('Last read')} ${stamp()} · ${((Date.now()-t0)/1e3).toFixed(1)} s`;
   for(const k in data.since||{}){const c=document.querySelector(`[data-since="${k}"]`);if(c&&!c.dataset.done){c.dataset.done=1;c.replaceChildren(ts(data.since[k]),$('div',{class:'esr-mut'},T('Edge HA history')))}}}
  catch(e){out.replaceChildren(e.cap&&typeof capBox==='function'?capBox(e):err(e))}busy=false;rb.disabled=false;if(data)draw()}
 async function delObs(){const L=vis().filter(e=>e.kind==='observed'),m=$('p',{class:'t-bad',role:'alert'});let D;const ok=$('button',{class:'p',onclick:async()=>{ok.disabled=true;try{const r=await api('/api/edgesr/history/delete',{delete:L.map(e=>e.id)});D.close();toastOk(`${T('Deleted')}: ${r.n}`);load(true)}catch(e){m.textContent=e.message;ok.disabled=false}}},'Delete');
  D=modal('Delete observed entries',$('p',`${T('Observed HA state changes shown in the list')}: ${L.length}. ${T('Edge history and NSX alarms are not changed.')}`),m,$('div',{class:'row',style:'justify-content:flex-end;gap:8px;margin-top:12px'},$('button',{onclick:()=>D.close()},'Cancel'),ok));D.showModal&&!D.open&&D.showModal()}
 return {el,upd(j){cur=j;if(!data&&!busy)load();else draw()}}}

// ── Memory · Disk
let mdRaw=false;
function mdView(j){
 const m=j.mem||{},d_=(k,v)=>k in j?j[k]:v,w=d_('w',80),b=d_('b',90),mw=d_('mw',80),mb=d_('mb',90),lim=v=>v==null?T('off in NSX'):v+'%',showTmp=lsg('tmpfs',false);
 const card=(t,v,sub,cls)=>$('div',{class:'esr-k'},$('small',t),$('b',{class:cls||''},v),sub?$('div',{class:'esr-sub'},sub):null);
 const up=m.used_pct;
 const cards=$('div',{class:'esr-sum'},card('Total memory',fmtB(m.total)),card('Available memory',fmtB(m.avail),'MemAvailable'),
  $('div',{class:'esr-k'},$('small','Memory used'),$('b',{class:up!=null&&mb!=null&&up>=mb?'t-bad':up!=null&&mw!=null&&up>=mw?'t-warn':''},up==null?'':up+'%'),pct(up??0,mw,mb),$('div',{class:'esr-sub'},T('1 − Available ÷ Total')+` · ${T('Warning')} ${lim(mw)} · ${T('Critical')} ${lim(mb)}`)),
  card('Cached / Buffers',`${fmtB(m.cached)} / ${fmtB(m.buffers)}`,'Page cache the kernel frees when needed'),
  m.hugetlb?card('Huge pages (DPDK)',fmtB(m.hugetlb),'Reserved for the datapath. Not counted as available'):null);
 const fs=(j.fs||[]).filter(f=>showTmp||!f.tmp),nh=(j.fs||[]).filter(f=>f.tmp).length;
 const tg=$('input',{type:'checkbox',style:'min-height:0;width:auto',checked:showTmp,onchange:()=>{lss('tmpfs',tg.checked);wrap.replaceWith(mdView(j))}});
 const ft=table(['Mount point','File system','Size','Used','Free space','Use %'],fs.map(f=>[f.mount,f.fs,f.size,f.used,f.avail,$('div',{'data-v':f.pct},pct(f.pct,w,b))]),[],{page:50,sort:5,dir:-1});
 const det=$('details',{class:'esr-raw',ontoggle:()=>{mdRaw=det.open}},$('summary','Show raw output'),$('pre',{tabindex:0},j.raw||''));det.open=mdRaw;
 const wrap=$('div',cards,$('div',{class:'card'},$('div',{class:'row',style:'align-items:center;margin-bottom:8px'},$('h2',{class:'grow',style:'margin:0'},'File systems'),$('label',{class:'row',style:'gap:6px'},tg,$('span',T('Show tmpfs and /run')+(nh?` (${nh})`:'')))),
  ft,$('p',{class:'mut',style:'margin:6px 0 0'},`${T('Warning from')} ${lim(w)}, ${T('critical from')} ${lim(b)} (${T('NSX alarm definitions edge_disk_usage_high and edge_disk_usage_very_high')}).`)),det);
 return wrap}

window.result=function(j){try{if(j&&j.edgesr)return gwView(j);if(j&&j.memdisk)return mdView(j)}catch(e){console.error(e)}return R0.apply(this,arguments)};

// ── 캡처 · 기간 수집 대상: Standby Edge의 인터페이스 · Gateway · LB 를 고르면 Active Edge를 알려 주고 바꿀 수 있게
const HC=new Map();let pend=null,raf=0;
async function hints(ids){const k=ids.join(',');const c=HC.get(k);if(c&&Date.now()-c.t<15000)return c.p;const p=api('/api/edgesr/active',{ids}).catch(()=>({}));HC.set(k,{t:Date.now(),p});return p}
function hintEl(h,onSwitch){
 if(!h||!h.state)return null;
 if(h.state==='Active')return $('div',{class:'esr-hint ok'},chipL('Active'),T('This Edge is Active for this gateway'));
 return $('div',{class:'esr-hint'},chipL(h.state),$('span',h.active.length?`Standby on ${h.edge}. Active is ${h.active.join(', ')}.`:`Standby on ${h.edge}. No Edge is Active for it.`),h.alt&&onSwitch?$('button',{class:'s',onclick:onSwitch},`${T('Switch to the Active Edge')} (${h.active[0]})`):null)}
async function scan(){
 raf=0;if(typeof page==='undefined')return;
 if(page==='cap'){const R=[...document.querySelectorAll('.cpt .cpr')];if(!R.length||R.length!==picked.length)return;const ids=picked.map(p=>p.id);
  const want=ids.filter(i=>{const x=idx[i.split('#')[0]];return x&&['lif','sr','lb'].includes(x.kind)});if(!want.length)return;
  const H=await hints(want);if(page!=='cap')return;const R2=[...document.querySelectorAll('.cpt .cpr')];if(R2.length!==picked.length)return;
  R2.forEach((row,i)=>{const p=picked[i],h=H[p.id],key=p.id+'|'+(h&&h.state);if(row.dataset.esr===key)return;row.dataset.esr=key;row.querySelector('.esr-hint')?.remove();
   const e=hintEl(h,()=>{const a=idx[h.alt];if(!a)return;picked[i]={...p,id:h.alt+(p.id.includes('#')?'#'+p.id.split('#')[1]:''),name:full(a)};HC.clear();go('cap')});if(e)row.firstChild.append(e)})}
 else if(page==='coll'){const R=[...document.querySelectorAll('.colo')];const O=colIds.map(i=>idx[i]).filter(Boolean);if(!R.length||R.length!==O.length)return;
  const want=O.filter(x=>['lif','sr','lb'].includes(x.kind)).map(x=>x.id);if(!want.length)return;
  const H=await hints(want);if(page!=='coll')return;const R2=[...document.querySelectorAll('.colo')];if(R2.length!==O.length)return;
  R2.forEach((row,i)=>{const x=O[i],h=H[x.id],key=x.id+'|'+(h&&h.state);if(row.dataset.esr===key)return;row.dataset.esr=key;row.querySelector('.esr-hint')?.remove();
   const e=hintEl(h,()=>{if(!idx[h.alt])return;const k=colIds.indexOf(x.id);if(k<0)return;colIds[k]=h.alt;if(colM[x.id]){colM[h.alt]=colM[x.id];delete colM[x.id]}HC.clear();go('coll')});if(e)row.append(e)})}}
new MutationObserver(()=>{if(raf)return;raf=requestAnimationFrame(()=>{scan()})}).observe(document.body,{childList:true,subtree:true});
window.EdgeSR={gwView,mdView,hints,unkBox:gwUnkBox};
})();
