'use strict';
// 요약 숫자 풍선(popover): 숫자 뒤에 무엇이 있는지 바로 보여 준다. 어느 화면이든 요소에 data-pop="키[:인자]" 만 붙이면 된다.
// - 공급자(provider): POP.add(키, async (인자, 요소) => ({title, items:[{t, s, go}], total, empty, more:{label, go}}))
//   items 는 최대 8개를 보이고 나머지는 '+N more'. go 는 함수 또는 {page, sel}(그 화면으로 가서 sel 요소를 찾아 강조)
// - 마우스를 올리거나 키보드로 초점을 주면 열리고, Esc · 밖을 누름 · 마우스가 떠나면 닫힌다. 열린 상태에서 ↓ 는 첫 항목으로 간다
// - 숫자가 0 이면 이유(empty)를 보여 준다. 공급자가 실패하면 오류 문장을 보여 준다(숫자를 지어내지 않는다)
// app.js 보다 먼저 읽는다(index.html). app.js 의 $, T, go 는 실행할 때만 쓴다.
(()=>{
const MAX=8,DELAY=180,GRACE=220,R={},C={};let box=null,cur=null,tmO=null,tmC=null,seq=0;
const t_=s=>typeof T==='function'?T(s):s;
const h=(tag,a,...k)=>{const e=document.createElement(tag);for(const x in a||{}){const v=a[x];if(v==null||v===false)continue;if(x.startsWith('on'))e[x]=v;else if(x==='class')e.className=v;else e.setAttribute(x,v===true?'':v)}for(const c of k.flat(3))if(c!=null&&c!==false)e.append(c instanceof Node?c:t_(String(c)));return e};
const POP=window.POP={
 add(k,f){R[k]=f},
 // 같은 자료를 여러 풍선이 함께 쓴다(ttl 초 동안 다시 묻지 않음)
 cache(k,ttl,f){const z=C[k],now=Date.now();if(z&&now-z.t<ttl*1e3)return z.p;const p=Promise.resolve().then(f);C[k]={t:now,p};p.catch(()=>{delete C[k]});return p},
 drop(k){k?delete C[k]:Object.keys(C).forEach(x=>delete C[x])},
 want:null,
 // 화면 안의 요소를 찾아 보이게 하고 잠깐 강조한다. 아직 없으면(화면을 여는 중) 나타날 때까지 5초 기다린다
 flash(sel){const e=sel&&document.querySelector(sel);if(!e){POP.want={sel,t:Date.now()};return false}POP.want=null;e.scrollIntoView({block:'center',behavior:'smooth'});e.classList.remove('pop-flash');void e.offsetWidth;e.classList.add('pop-flash');const d=e.closest('details');if(d)d.open=true;if(e.dataset.expand!=null&&e.click&&!e.classList.contains('open'))e.click();setTimeout(()=>e.classList.remove('pop-flash'),2400);return true},
 nav(g){close(true);if(typeof g==='function')return g();if(!g)return;if(g.page&&typeof go==='function'&&(typeof page==='undefined'||page!==g.page))go(g.page);if(g.sel)setTimeout(()=>POP.flash(g.sel),g.page?60:0)},
 close:()=>close(true),
 // 시험 · 화면 사진용: 요소의 풍선을 바로 연다
 open:e=>open(e,true)
};
const esc=e=>{if(e.key==='Escape'&&box&&!box.hidden){e.stopPropagation();const c=cur;close(true);c&&c.focus&&c.focus()}};
function ensure(){if(box)return box;box=h('div',{class:'popv',role:'dialog',hidden:true,tabindex:'-1'});box.addEventListener('mouseenter',()=>clearTimeout(tmC));box.addEventListener('mouseleave',()=>{if(!box.contains(document.activeElement))later()});box.addEventListener('keydown',e=>{esc(e);if(e.key==='ArrowDown'||e.key==='ArrowUp'){const L=[...box.querySelectorAll('button')],i=L.indexOf(document.activeElement);if(L.length){e.preventDefault();L[(i+(e.key==='ArrowDown'?1:-1)+L.length)%L.length].focus()}}});box.addEventListener('focusout',e=>{if(!box.contains(e.relatedTarget)&&e.relatedTarget!==cur)later()});document.body.append(box);return box}
function later(){clearTimeout(tmC);tmC=setTimeout(()=>close(),GRACE)}
function close(now){clearTimeout(tmO);clearTimeout(tmC);document.body.classList.remove('popon');if(box){box.hidden=true;box.replaceChildren()}if(cur){cur.removeAttribute('aria-expanded');cur=null}}
function place(e){const r=e.getBoundingClientRect(),b=box.getBoundingClientRect(),W=innerWidth,H=innerHeight;let x=Math.min(Math.max(8,r.left),W-b.width-8),y=r.bottom+6;if(y+b.height>H-8&&r.top-b.height-6>8)y=r.top-b.height-6;box.style.left=(x+scrollX)+'px';box.style.top=(y+scrollY)+'px'}
async function open(e,now){const k=e.dataset.pop;if(!k)return;if(e.title){e.dataset.popTitle=e.title;e.removeAttribute('title')}const[key,...rest]=k.split(':'),arg=rest.join(':'),f=R[key];if(!f)return;ensure();clearTimeout(tmC);if(cur&&cur!==e)close();cur=e;e.setAttribute('aria-expanded','true');const my=++seq;const tip=document.querySelector('.tipb');if(tip)tip.hidden=true;document.body.classList.add('popon');
 box.hidden=false;box.replaceChildren(h('div',{class:'popl'},'Loading'));box.setAttribute('aria-label',t_(e.dataset.popTitle||e.getAttribute('aria-label')||'Details'));place(e);
 let d;try{d=await f(arg,e)}catch(x){d={title:'',items:[],error:x&&x.message||String(x)}}if(my!==seq||cur!==e)return;
 const it=d.items||[],tot=d.total!=null?d.total:it.length,L=it.slice(0,MAX),more=tot-L.length;
 const row=z=>{const b=h('button',{type:'button',class:'popi'+(z.go?'':' popn'),tabindex:z.go?null:'-1',onclick:ev=>{ev.stopPropagation();z.go&&POP.nav(z.go)}},z.dot?h('i',{class:'popd '+z.dot}):null,h('span',{class:'popt'},z.t),z.s?h('span',{class:'pops'},z.s):null);return b};
 box.replaceChildren(...[d.title?h('div',{class:'poph'},h('b',null,d.title),tot?h('span',{class:'popc'},String(tot)):null):'',d.error?h('div',{class:'pope'},d.error):L.length?h('div',{class:'popb'},L.map(row)):h('div',{class:'pop0'},d.empty||'Nothing to show'),more>0?h('button',{type:'button',class:'popm',onclick:ev=>{ev.stopPropagation();POP.nav(d.more&&d.more.go||null)}},`+${more} ${t_('more')}`):d.more&&d.more.label&&L.length?h('button',{type:'button',class:'popm',onclick:ev=>{ev.stopPropagation();POP.nav(d.more.go)}},d.more.label):null,d.foot?h('div',{class:'popf'},d.foot):null].filter(Boolean));
 place(e)}
// 이벤트: 문서 하나에서 받아 data-pop 요소를 찾는다(화면을 다시 그려도 따로 붙일 것이 없다)
const trg=t=>t&&t.closest?t.closest('[data-pop]'):null;
document.addEventListener('mouseover',e=>{const t=trg(e.target);if(!t||t===cur&&box&&!box.hidden){if(t===cur)clearTimeout(tmC);return}clearTimeout(tmO);tmO=setTimeout(()=>open(t),DELAY)});
document.addEventListener('mouseout',e=>{const t=trg(e.target);if(!t)return;if(t.contains(e.relatedTarget))return;clearTimeout(tmO);if(t===cur&&!(box&&box.contains(e.relatedTarget)))later()});
document.addEventListener('focusin',e=>{const t=trg(e.target);if(t&&t===e.target){clearTimeout(tmO);tmO=setTimeout(()=>open(t),DELAY)}});
document.addEventListener('focusout',e=>{const t=trg(e.target);if(t&&t===cur&&!(box&&box.contains(e.relatedTarget)))later()});
document.addEventListener('keydown',e=>{if(e.key==='Escape'&&box&&!box.hidden){esc(e);return}const t=trg(e.target);if(t&&t===e.target&&e.key==='ArrowDown'&&box&&!box.hidden&&cur===t){const b=box.querySelector('button');if(b){e.preventDefault();b.focus()}}},true);
document.addEventListener('click',e=>{if(box&&!box.hidden&&!box.contains(e.target)&&!trg(e.target))close()});
addEventListener('scroll',()=>{if(cur&&box&&!box.hidden)place(cur)},true);
// 초점을 받을 수 없는 요소(span · svg)에는 tabindex 를 준다. 화면이 열리기를 기다리던 강조(POP.want)도 여기서 처리한다
let qd=0;const fix=()=>{qd=0;document.querySelectorAll('[data-pop]:not([tabindex]):not(button):not(a)').forEach(e=>{e.setAttribute('tabindex','0');if(!e.getAttribute('role'))e.setAttribute('role','button')});document.querySelectorAll('[data-pop]').forEach(e=>{e.setAttribute('aria-haspopup','dialog');if(e.title&&!e.dataset.popTitle){e.dataset.popTitle=e.title;e.removeAttribute('title')}});if(POP.want){if(Date.now()-POP.want.t>5000)POP.want=null;else POP.flash(POP.want.sel)}if(cur&&!cur.isConnected)close()};
new MutationObserver(()=>{if(!qd){qd=1;requestAnimationFrame(fix)}}).observe(document.documentElement,{childList:true,subtree:true});
// 스타일(밝은 · 어두운 화면 모두 theme.css 의 색 변수를 쓴다)
const st=document.createElement('style');st.textContent=`
.popv{position:absolute;z-index:9000;min-width:260px;max-width:min(460px,calc(100vw - 16px));background:var(--card);color:var(--fg);border:1px solid var(--line2,var(--line));border-radius:6px;box-shadow:0 8px 28px #0006;padding:6px 0;font-size:13px;line-height:1.35}
.popv[hidden]{display:none}.popv:focus{outline:none}
.poph{display:flex;align-items:center;gap:8px;padding:4px 12px 6px;border-bottom:1px solid var(--line);margin-bottom:4px}.poph b{font-weight:600}.popc{margin-left:auto;color:var(--mut);font-variant-numeric:tabular-nums}
.popb{display:flex;flex-direction:column}
.popi{all:unset;box-sizing:border-box;display:flex;align-items:baseline;gap:8px;width:100%;padding:5px 12px;cursor:pointer}.popi.popn{cursor:default}
.popi:hover:not(.popn),.popi:focus-visible{background:var(--hov,var(--soft));outline:none}.popi:focus-visible{box-shadow:inset 2px 0 0 var(--ac)}
.popt{flex:1;min-width:0;overflow-wrap:anywhere}.pops{color:var(--mut);white-space:nowrap;font-size:12px}
.popd{width:8px;height:8px;border-radius:50%;flex:none;align-self:center;background:var(--unk)}.popd.bad{background:var(--badl,var(--bad))}.popd.warn{background:var(--warnl,var(--warn))}.popd.ok{background:var(--okl,var(--ok))}.popd.info{background:var(--infl,var(--inf))}
.pop0,.popl,.pope{padding:6px 12px;color:var(--mut)}.pope{color:var(--bad)}
.popm{all:unset;display:block;padding:6px 12px 2px;color:var(--ac);cursor:pointer;font-size:12.5px}.popm:hover,.popm:focus-visible{text-decoration:underline;outline:none}
.popf{padding:6px 12px 2px;color:var(--mut);font-size:12px;border-top:1px solid var(--line);margin-top:4px}
[data-pop]{cursor:help}button[data-pop],a[data-pop]{cursor:pointer}[data-pop]:focus-visible{outline:2px solid var(--ac);outline-offset:2px}
svg [data-pop]:hover{opacity:.82}body.popon .tipb{display:none!important}
.pop-flash{animation:popf 2.2s ease-out}@keyframes popf{0%,30%{box-shadow:0 0 0 3px var(--ac);background:var(--sel,var(--soft))}100%{box-shadow:0 0 0 0 transparent}}`;
document.head.append(st);
if(window.KOD&&KOD.x)Object.entries({'more':'개 더 보기','Nothing to show':'표시할 항목이 없습니다','Details':'상세','Loading':'불러오는 중',
 'Active alerts':'활성 알림','No active alert':'활성 알림 없음','Not active':'비활성','Active':'활성','now':'현재','No alert rules. Add one in Alerts.':'알림 규칙이 없습니다. 알림 화면에서 추가하십시오.','Rules that are watching now. None of them is active.':'지금 감시 중인 규칙입니다. 활성 상태인 것은 없습니다.',
 'Alert rules':'알림 규칙','Active now':'지금 발생 중','No alert is active now.':'지금 발생 중인 알림이 없습니다.','Fired in the last 24 hours':'최근 24시간 발생','No alert fired in the last 24 hours.':'최근 24시간에 발생한 알림이 없습니다.','No alert in this hour.':'이 시간에 알림이 없습니다.',
 'Edges':'Edge','Error':'오류','Down':'다운','Through NSX Manager':'NSX Manager 경유','Connected':'연결됨','Connected at sync':'동기화 시 연결됨','No Edges in the inventory. Sync the inventory.':'인벤토리에 Edge가 없습니다. 인벤토리를 동기화하십시오.',
 'Hosts by cluster':'클러스터별 호스트','No cluster':'클러스터 없음','host':'호스트','hosts':'호스트','Maintenance':'유지 관리','Not prepared for NSX':'NSX 미준비','No hosts in the inventory. Sync the inventory.':'인벤토리에 호스트가 없습니다. 인벤토리를 동기화하십시오.',
 'Web certificate':'웹 인증서','Self-signed':'자체 서명','Names (SAN)':'이름(SAN)','Issuer':'발급자','Expires':'만료','days':'일','Key':'키','Administrators see the full certificate in Administration › Certificates.':'관리자는 관리 › 인증서에서 전체 인증서를 볼 수 있습니다.',
 'Last health check':'마지막 상태 점검','No health check has run yet.':'아직 상태 점검을 실행하지 않았습니다.','Require attention':'주의 필요','The last health check found nothing that requires attention.':'마지막 상태 점검에서 주의가 필요한 항목이 없었습니다.','No check in this state.':'이 상태의 점검 항목이 없습니다.','Critical':'심각','Warning':'경고','Not checked':'점검 못 함','OK':'정상'}).forEach(([k,v])=>{if(!(k in KOD.x))KOD.x[k]=v});      // 이미 있는 번역은 바꾸지 않는다
})();

// ── Overview(Home) 공급자: 알림 · 실행 중 · 인벤토리 · 인증서 · 마지막 점검 · 24시간 알림
(()=>{const P=window.POP,ap=u=>P.cache(u,5,()=>api(u)),hm=t=>new Date(t*1e3).toLocaleString('sv-SE').slice(5,16),since=t=>typeof ago==='function'?ago(t):hm(t),sev={bad:'bad',warn:'warn',unk:'unk',ok:'ok',info:'ok',skip:'unk'},tx=s=>typeof T==='function'?T(s):s;
 const ruleTxt=r=>`${String(r.metric||'').replace(/^@/,'')} ${r.op||''} ${r.val??''}`.trim();
 P.add('alerts',async a=>{const A=await ap('/api/alerts'),R=A.rules||[],on=R.filter(r=>r.active);if(on.length)return{title:tx('Active alerts'),total:on.length,items:on.map(r=>({dot:'bad',t:`${r.name} · ${ruleTxt(r)}`,s:r.since?since(r.since):r.now!=null?`${tx('now')} ${r.now}`:'',go:{page:'alerts'}})),more:{go:{page:'alerts'}}};
  return{title:tx('No active alert'),total:0,items:R.map(r=>({dot:'ok',t:`${r.name||r.obj} · ${ruleTxt(r)}`,s:tx('Not active'),go:{page:'alerts'}})),empty:R.length?'':tx('No alert rules. Add one in Alerts.'),foot:R.length?tx('Rules that are watching now. None of them is active.'):'',more:{go:{page:'alerts'}}}});
 P.add('alerts.rules',async()=>{const A=await ap('/api/alerts'),R=A.rules||[];return{title:tx('Alert rules'),total:R.length,items:R.map(r=>({dot:r.active?'bad':'ok',t:`${r.name||r.obj} · ${ruleTxt(r)}`,s:r.active?tx('Active'):tx('Not active'),go:{page:'alerts'}})),empty:tx('No alert rules. Add one in Alerts.'),more:{go:{page:'alerts'}}}});
 P.add('alerts.active',async()=>{const A=await ap('/api/alerts'),R=(A.rules||[]).filter(r=>r.active);return{title:tx('Active now'),total:R.length,items:R.map(r=>({dot:'bad',t:`${r.name||r.obj} · ${ruleTxt(r)}`,s:r.since?since(r.since):'',go:{page:'alerts'}})),empty:tx('No alert is active now.'),more:{go:{page:'alerts'}}}});
 const evs=(A,a,b)=>(A.events||[]).filter(e=>e.t>=a&&e.t<b&&(e.state==='fired'||e.state==='unread')).sort((x,y)=>y.t-x.t),evsv={critical:['bad','Critical'],warning:['warn','Warning'],info:['info','Info']},evi=e=>{const s=e.state==='unread'?['','Not monitored']:evsv[e.sev]||evsv.warning;return{dot:s[0],t:`${e.name||e.obj} · ${String(e.metric||'').replace(/^@/,'')} ${e.op||''} ${e.val??''}${e.value!=null?` (${e.value})`:''}`,s:`${tx(e.state==='unread'?s[1]:'Triggered')}${e.state==='unread'?'':' · '+tx(s[1])} · ${hm(e.t)}`,go:{page:'alerts'}}};
 P.add('alerts.fired24',async()=>{const A=await ap('/api/alerts'),n=Date.now()/1e3,E=evs(A,n-86400,n+60).filter(e=>e.state==='fired');return{title:tx('Triggered in the last 24 hours'),total:E.length,items:E.map(evi),empty:tx('No alert was triggered in the last 24 hours.'),more:{go:{page:'alerts'}}}});
 P.add('alerts.h',async a=>{const A=await ap('/api/alerts'),t0=+a,E=evs(A,t0,t0+3600),f=t=>new Date(t*1e3).toTimeString().slice(0,5);return{title:`${f(t0)}–${f(t0+3600)}`,total:E.length,items:E.map(evi),empty:tx('No alert in this hour.'),more:{go:{page:'alerts'}}}});
 P.add('inventory.edges',async()=>{const E=(window.tree||tree||{}).edges||[];return{title:tx('Edges'),total:E.length,items:E.map(e=>({dot:e.error||e.down?'bad':e.via==='central'?'warn':'ok',t:`${e.name} · ${e.ip||''}`,s:[e.cluster,e.error?tx('Error'):e.down?tx('Down'):e.via==='central'?tx('Through NSX Manager'):tx('Connected at sync')].filter(Boolean).join(' · '),go:()=>typeof goObj==='function'?goObj(e.id,'live'):go('obj')})),empty:tx('No Edges in the inventory. Sync the inventory.'),more:{go:{page:'obj'}}}});
 P.add('inventory.hosts',async()=>{const H=(window.tree||tree||{}).hosts||[],G={};H.forEach(x=>(G[x.cluster||tx('No cluster')]=G[x.cluster||tx('No cluster')]||[]).push(x));const st=x=>x.down||x.error?'bad':x.mm?'warn':x.nonsx||/not prepared/i.test(x.nossh||'')?'unk':'ok',lab={bad:'Down',warn:'Maintenance',unk:'Not prepared for NSX',ok:'Connected at sync'};
  return{title:`${tx('Hosts by cluster')} · ${H.length} ${tx(H.length===1?'host':'hosts')}`,items:Object.entries(G).sort((a,b)=>b[1].length-a[1].length).map(([c,L])=>{const n={};L.forEach(x=>{const k=st(x);n[k]=(n[k]||0)+1});const w=n.bad?'bad':n.warn?'warn':n.ok?'ok':'unk';return{dot:w,t:`${c} · ${L.length} ${tx(L.length===1?'host':'hosts')}`,s:Object.entries(n).map(([k,v])=>`${tx(lab[k])} ${v}`).join(' · '),go:{page:'obj'}}}),empty:tx('No hosts in the inventory. Sync the inventory.'),more:{go:{page:'obj'}}}});
 P.add('cert',async()=>{let c;try{c=await P.cache('/api/certs',30,()=>api('/api/certs'))}catch{c=await ap('/api/certs/state')}const d=x=>x?new Date(x*1e3).toLocaleDateString('sv-SE'):'–',I=[];
  if(c.cn)I.push({t:`CN ${c.cn}`,s:c.self?tx('Self-signed'):''});const san=[...(c.dns||[]),...(c.ips||[])];if(san.length)I.push({t:`${tx('Names (SAN)')} ${san.join(', ')}`});if(c.issuer)I.push({t:`${tx('Issuer')} ${c.issuer}`});I.push({dot:c.state==='expired'?'bad':c.state==='expiring'?'warn':'ok',t:`${tx('Expires')} ${d(c.until)}`,s:c.days!=null?`${c.days} ${tx('days')}`:''});if(c.key)I.push({t:`${tx('Key')} ${c.key}${c.sig?' · '+c.sig:''}`});
  return{title:tx('Web certificate'),total:0,items:I.map(z=>Object.assign(z,{go:can('admin','integration')?{page:'cert'}:null})),foot:c.cn?'':tx('Administrators see the full certificate in Administration › Certificates.')}});
 const hlast=()=>P.cache('/api/last',10,()=>api('/api/last'));
 const LBL={bad:'Critical',warn:'Warning',unk:'Not checked',ok:'OK'};
 P.add('health',async k=>{const L=await hlast(),H=L.health;if(!H)return{title:tx('Last health check'),items:[],empty:tx('No health check has run yet.')};const I=[];
  if(H.objs)H.objs.forEach(o=>o.items.forEach(i=>{const s=i.sev==='skip'?'unk':i.sev==='info'?'ok':i.sev;if(k==='att'?(s==='bad'||s==='warn'):s===k)I.push({dot:sev[s],t:`${o.name} · ${tx(i.check)}`,s:tx(String(i.val||'')).slice(0,60),go:{page:'health'}})}));
  else H.find.filter(f=>k==='att'?(f.sev==='bad'||f.sev==='warn'):f.sev===k).forEach(f=>I.push({dot:sev[f.sev],t:tx(f.name),s:tx(f.cat||''),go:{page:'health'}}));
  I.sort((a,b)=>(a.dot==='bad'?0:1)-(b.dot==='bad'?0:1));return{title:k==='att'?tx('Require attention'):`${tx(LBL[k]||k)} · ${tx('Last health check')}`,total:I.length,items:I,empty:k==='att'?tx('The last health check found nothing that requires attention.'):tx('No check in this state.'),more:{go:{page:'health'}}}});
})();
