'use strict';
// Edge 개체 › Failover analysis: 사건 고르기 · 요약 · 원인 판정 · 시간축 타임라인 · 영향 · 사후 점검 · 증적 · 감지 설정.
// app.js 를 고치지 않는다: 개체 탭 결과(j.edgefo)를 result(j) 앞에서 가로채 그린다(edgesr.js 와 같은 방식). 화면 진입: #obj/<Edge id>/fo · EdgeFO.open(id, t)
(()=>{
const R0=window.result;if(typeof R0!=='function')return;
const css=`.efo-sum{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px;margin:0 0 14px}
.efo-tbl table{table-layout:fixed;width:100%}.efo-tbl th:nth-child(1){width:170px}.efo-tbl th:nth-child(2){width:150px}.efo-tbl th:nth-child(3){width:140px}.efo-tbl th:nth-child(6){width:150px}.efo-tbl td{overflow-wrap:anywhere;white-space:normal}.efo-tbl td:first-child{white-space:nowrap}
.efo-k{background:var(--card);border:1px solid var(--line);border-radius:3px;padding:10px 14px;min-width:0}
.efo-k small{display:block;color:var(--mut);font-size:12px}.efo-k b{display:block;font-size:20px;font-weight:400;margin-top:2px;font-variant-numeric:tabular-nums;overflow-wrap:anywhere}
.efo-k .efo-sub{color:var(--mut);font-size:12px;margin-top:3px}
.efo-bar{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin:0 0 12px}
.efo-c{display:inline-flex;align-items:center;gap:5px;padding:1px 9px;border-radius:11px;font-size:12px;font-weight:600;line-height:20px;white-space:nowrap;border:1px solid transparent}
.efo-c:before{content:'';width:7px;height:7px;border-radius:50%;background:currentColor}
.efo-c.likely{background:var(--badb);color:var(--bad);border-color:color-mix(in srgb,var(--bad) 35%,transparent)}
.efo-c.excluded{background:var(--soft);color:var(--mut);border-color:var(--line)}
.efo-c.unknown{background:var(--warnb);color:var(--warn);border-color:color-mix(in srgb,var(--warn) 35%,transparent)}
.efo-c.ok{background:var(--okb);color:var(--ok);border-color:color-mix(in srgb,var(--ok) 35%,transparent)}
.efo-v{border:1px solid var(--line);border-left:3px solid var(--line);border-radius:3px;padding:8px 12px;margin:0 0 8px;background:var(--card)}
.efo-v.likely{border-left-color:var(--bad)}.efo-v.unknown{border-left-color:var(--warn)}
.efo-v>summary{cursor:pointer;display:flex;gap:10px;align-items:center;flex-wrap:wrap;list-style:none}.efo-v>summary::-webkit-details-marker{display:none}
.efo-v>summary .g{color:var(--mut);font-size:12px;min-width:120px}
.efo-v ul{margin:8px 0 0 18px;padding:0}.efo-v li{margin:2px 0;overflow-wrap:anywhere}
.efo-ref{margin-top:8px;font-size:12px;color:var(--mut)}.efo-ref blockquote{margin:4px 0 6px 0;padding:4px 10px;border-left:2px solid var(--line);color:var(--fg);font-size:12px}
.efo-tl{position:relative;border:1px solid var(--line);border-radius:3px;background:var(--card);overflow:hidden;user-select:none}
.efo-tl svg{display:block;width:100%}
.efo-bar .lx-btn{align-self:center;flex:none;padding:0!important;width:28px!important;min-width:28px!important;height:28px!important;min-height:28px!important;border:1px solid var(--line);color:var(--ac,var(--fg))}
.efo-tl .lane{fill:var(--mut);font-size:11px}.efo-tl .ax{fill:var(--mut);font-size:10.5px}.efo-tl .gl{stroke:var(--line);stroke-width:1}
.efo-tl .lb{fill:var(--soft)}.efo-tl .mk{stroke:var(--bad);stroke-width:1.5;stroke-dasharray:4 3}
.efo-tl circle,.efo-tl rect.p{cursor:pointer;stroke:var(--card);stroke-width:1}
.efo-tl .s-bad{fill:var(--bad)}.efo-tl .s-warn{fill:var(--warn)}.efo-tl .s-ok{fill:var(--ok)}.efo-tl .s-info{fill:var(--ac)}
.efo-tl .sel{stroke:var(--fg);stroke-width:2}
.efo-tip{position:absolute;pointer-events:none;background:var(--card);border:1px solid var(--line);box-shadow:0 2px 8px rgba(0,0,0,.25);padding:6px 9px;font-size:12px;max-width:420px;z-index:5;border-radius:3px}
.efo-flt{display:flex;flex-wrap:wrap;gap:6px;margin:8px 0}
.efo-flt label{display:inline-flex;gap:5px;align-items:center;font-size:12px;border:1px solid var(--line);border-radius:3px;padding:2px 8px;cursor:pointer}
.efo-flt input{min-height:0;width:auto}
.efo-mut{color:var(--mut);font-size:12px}
.efo-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(340px,1fr));gap:14px}
.efo-row-hi td{background:var(--sel)}
@media (max-width:700px){.efo-v>summary .g{min-width:0}}`;
document.head.append(Object.assign(document.createElement('style'),{textContent:css}));
const ts=t=>t?stamp(t*1e3):'';
const lsg=(k,d)=>{try{const v=JSON.parse(localStorage.getItem('efo.'+k));return v==null?d:v}catch{return d}},lss=(k,v)=>{try{localStorage.setItem('efo.'+k,JSON.stringify(v))}catch{}};
const ST={likely:'Likely',excluded:'Excluded',unknown:'Undetermined'};
const chip=(s,txt)=>$('span',{class:'efo-c '+s},txt||ST[s]||s);
const CAT={fo:'Active Edge change',ha:'SR HA state',node:'Edge node state',boot:'Edge boot',proc:'Process start',core:'Core file',bfd:'BFD',bgp:'BGP',nsxev:'NSX event (Edge)',log:'Edge log',cli:'Edge CLI command',alarm:'NSX alarm',vc:'vCenter event',host:'Host',metric:'Lynceus recording',obs:'Lynceus observed'};
const secs=v=>v==null?'—':v<1?`${Math.round(v*1000)} ms`:v<120?`${v.toFixed(1)} s`:`${Math.floor(v/60)} min ${Math.round(v%60)} s`;
const BOX=new Map();      // Edge → 화면 상자(자동 새로 고침에도 분석을 다시 읽지 않는다)

function view(j){let b=BOX.get(j.id);if(!b){b=box(j);BOX.set(j.id,b)}b.upd(j);const u=j.unk&&j.unk.length&&window.EdgeSR&&EdgeSR.unkBox?EdgeSR.unkBox(j.unk):null;return u?$('div',u,b.el):b.el}      // QA UX7-N3: Edge 클러스터를 읽지 못하면 빈 결과가 아니라 알 수 없음 · 이유 · 할 일

function box(j0){
 let cur=j0,data=null,busy=false,incs=null,pick=+(sessionStorage.getItem('efo.t.'+j0.id)||0)||null,win=lsg('win',30);
 const st=$('span',{class:'mut'}),out=$('div'),det=$('div'),evb=$('div'),
  ps=$('select',{'aria-label':'Failover',style:'max-width:420px',onchange:()=>{pick=+ps.value||null;load(false)}}),
  ws=$('select',{'aria-label':'Time range',onchange:()=>{win=+ws.value;lss('win',win);load(false)}},[[15,'±15 min'],[30,'±30 min'],[60,'±1 hour'],[120,'±2 hours']].map(([v,t])=>$('option',{value:v,selected:v===win},t))),
  rb=$('button',{class:'p',onclick:()=>load(true)},'Analyze'),
  ex=$('button',{class:'s',onclick:e=>exMenu(e.currentTarget)},'Export ▾');
 const el=$('div',
  $('div',{class:'efo-bar'},$('h2',{style:'margin:0;flex:1 1 auto'},'Edge failover analysis'),st,ex,rb),
  $('p',{class:'mut',style:'margin:0 0 10px'},'Pick a failover of this Edge cluster to see what happened on both Edges, NSX, vCenter and the hosts on one time axis, which cause is likely, what was affected, and whether everything is back. Lynceus reads Edge history, so it works even if Lynceus was not watching at that time.'),
  $('div',{class:'efo-bar'},$('label',{class:'row',style:'gap:6px'},$('span','Failover'),ps),$('label',{class:'row',style:'gap:6px'},$('span','Time range'),ws)),
  out,evb,det);
 const q=()=>`id=${encodeURIComponent(cur.id)}&pre=${win*60}&post=${win*60}`+(pick?`&t=${pick}`:'');
 function exMenu(a){const m=$('div',{class:'card',style:'position:absolute;z-index:20;padding:6px;display:flex;flex-direction:column;gap:4px;min-width:240px'},
   $('button',{class:'s',onclick:()=>{location.href=(window.LWorld?LWorld.url:x=>x)('/api/edgefo/export?'+q());m.remove()}},'Summary for a support request (text)'),
   $('button',{class:'s',onclick:()=>{location.href=(window.LWorld?LWorld.url:x=>x)('/api/edgefo/export?fmt=csv&'+q());m.remove()}},'Timeline (CSV)'));
  const r=a.getBoundingClientRect();m.style.left=(r.left+scrollX)+'px';m.style.top=(r.bottom+scrollY+4)+'px';document.body.append(m);setTimeout(()=>document.addEventListener('click',function c(e){if(!m.contains(e.target)){m.remove();document.removeEventListener('click',c)}}),0)}
 function opts(){
  const L=[];const seen=new Set();
  for(const c of (data&&data.cand)||[]){const k=Math.round(c.t);seen.add(k);L.push([c.t,`${ts(c.t)} · ${c.from} → ${c.to} · ${c.gws.slice(0,3).join(', ')}${c.gws.length>3?' +'+(c.gws.length-3):''}`])}
  for(const i of incs||[]){if((i.edges||[]).some(n=>(cur.members||[]).includes(n))&&![...seen].some(k=>Math.abs(k-i.t)<120))L.push([i.t,`${ts(i.t)} · ${T('Detected by Lynceus')}: ${T(i.summary)}`])}
  L.sort((a,b)=>b[0]-a[0]);
  ps.replaceChildren($('option',{value:''},'Latest failover'),...L.map(([t,s])=>$('option',{value:Math.round(t),selected:pick&&Math.abs(pick-t)<2},s)));
  if(pick&&!L.some(([t])=>Math.abs(pick-t)<2))ps.append($('option',{value:pick,selected:true},ts(pick)))}
 async function load(force){
  if(busy)return;busy=true;rb.disabled=true;if(pick)sessionStorage.setItem('efo.t.'+cur.id,pick);else sessionStorage.removeItem('efo.t.'+cur.id);
  out.replaceChildren(loadBox('Reading both Edges, NSX alarms, vCenter events and Lynceus records'));const t0=Date.now();
  try{data=await api('/api/edgefo/analyze?'+q()+(force?'&fresh=1':''));st.textContent=`${T('Last read')} ${stamp()} · ${((Date.now()-t0)/1e3).toFixed(1)} s`;draw()}
  catch(e){out.replaceChildren(err(e))}busy=false;rb.disabled=false;opts()}
 async function loadInc(){try{incs=(await api('/api/edgefo/incidents'));detect(incs);evid(incs);incs=incs.incidents;opts()}catch(e){det.replaceChildren(err(e))}}
 function draw(){
  const d=data,V=d.verdict||[],lk=V.filter(v=>v.status==='likely'),imp=d.impact||[],pc=d.post||{};
  const mx=imp.filter(i=>i.secs!=null).reduce((a,i)=>Math.max(a,i.secs),-1);
  const bfdOk=(pc.bfd||[]).filter(z=>z.ok).length,bgpOk=(pc.bgp||[]).filter(z=>z.ok).length;
  const sum=$('div',{class:'efo-sum'},
   $('div',{class:'efo-k'},$('small','Failover time'),$('b',ts(d.T)),$('div',{class:'efo-sub'},T('Edge cluster')+' '+(d.cluster||''))),
   $('div',{class:'efo-k'},$('small','Active Edge'),$('b',d.transient?`${d.new} (${T('unchanged')})`:`${d.old||'?'} → ${d.new||'?'}`),$('div',{class:'efo-sub'},d.transient?T('Another Edge reported Active for a moment: ')+(d.old||'?'):T('Edge that lost Active')+': '+(d.old||'?'))),
   $('div',{class:'efo-k'},$('small',d.transient||(imp.length&&imp.every(i=>i.both||i.transient))?'Both Edges Active for':'Switchover time'),$('b',mx<0?'—':secs(mx)),$('div',{class:'efo-sub'},imp.length?T(`Longest of ${imp.length} gateways`):T('No gateway changed'))),
   $('div',{class:'efo-k'},$('small','Likely cause'),$('b',{style:'font-size:15px'},lk.length?lk.map(v=>T(v.title)).join(' · '):T('Not determined')),$('div',{class:'efo-sub'},`${V.filter(v=>v.status==='excluded').length} ${T('excluded')} · ${V.filter(v=>v.status==='unknown').length} ${T('undetermined')}`)),
   $('div',{class:'efo-k'},$('small','After the failover'),$('b',{class:pc.ok?'t-ok':'t-warn'},pc.ok?T('Recovered'):T('Needs attention')),$('div',{class:'efo-sub'},`BFD ${bfdOk}/${(pc.bfd||[]).length} · BGP ${bgpOk}/${(pc.bgp||[]).length}`)));
  out.replaceChildren(sum,...(d.notes||[]).map(n=>$('p',{class:'t-warn',style:'margin:0 0 6px'},n)),verdicts(d),tlCard(d),$('div',{class:'efo-grid',style:'margin-top:14px'},impCard(d),postCard(d)))}
 function verdicts(d){
  const R=d.refs||{},order={likely:0,unknown:1,excluded:2};
  const V=[...(d.verdict||[])].sort((a,b)=>order[a.status]-order[b.status]);
  return $('div',{class:'card'},$('h2',{style:'margin:0 0 4px'},'Cause assessment'),
   $('p',{class:'mut',style:'margin:0 0 10px'},'Each possible cause with the signals that support or rule it out. Likely: the signals point to it. Excluded: the signals rule it out. Undetermined: the data needed was not available. Statements marked inference are not in official documents.'),
   ...V.map(v=>{const x=$('details',{class:'efo-v '+v.status},$('summary',chip(v.status),$('span',{class:'g'},T(v.group)),$('b',{style:'font-weight:600'},T(v.title))),
     $('ul',v.why.map(w=>$('li',w))),v.refs.length?$('div',{class:'efo-ref'},$('div','References'),...v.refs.map(k=>R[k]).filter(Boolean).map(r=>$('div',r.url?$('a',{href:r.url,target:'_blank',rel:'noopener'},r.title):$('span',r.title),r.official?null:$('span',{class:'t-warn'},' · '+T('not an official statement')),$('blockquote',r.quote)))):null);
    if(v.status==='likely')x.open=true;return x}))}
 // ── 타임라인(시간축)
 function tlCard(d){
  const L=d.timeline||[],cats=[...new Set(L.map(e=>e.cat))],off=new Set(lsg('off',['log']));
  const flt=$('div',{class:'efo-flt'},...cats.map(c=>{const n=L.filter(e=>e.cat===c).length,i=$('input',{type:'checkbox',checked:!off.has(c),onchange:()=>{i.checked?off.delete(c):off.add(c);lss('off',[...off]);render()}});return $('label',i,$('span',T(CAT[c]||c)),$('span',{class:'efo-mut'},String(n)))}));
  const wrap=$('div',{class:'efo-tl'}),tip=$('div',{class:'efo-tip',hidden:true}),tb=$('div',{class:'efo-tbl'});wrap.append(tip);
  let z0=d.a,z1=d.b,selI=-1;
  const zr=$('div',{class:'row',style:'gap:6px'},$('button',{class:'s',title:'Zoom in around the failover',onclick:()=>{const c=d.T,w=(z1-z0)/4;z0=Math.max(d.a,c-w);z1=Math.min(d.b,c+w);render()}},'Zoom in'),$('button',{class:'s',onclick:()=>{z0=d.a;z1=d.b;render()}},'Reset zoom'),$('span',{class:'efo-mut'},T('Drag across the chart to zoom into a range.')),window.LExport?LExport.button(()=>{const el=wrap.querySelector('svg');return el?{kind:'svg',el,meta:{screen:'edge-failover',title:T('Failover analysis'),target:(d.edges||[]).join(' · '),t:(d.T||Date.now()/1e3)*1e3}}:null}):null);      // ux-vision 9-4: 타임라인 그림 내보내기(PNG · JPEG · SVG)
  function render(){
   const E=L.map((e,i)=>({...e,i})).filter(e=>!off.has(e.cat)&&e.t>=z0&&e.t<=z1);
   const lanes=[...new Set(['Gateways',...(d.edges||[]),'NSX alarms','vCenter',...L.map(e=>e.lane)])].filter(n=>E.some(e=>e.lane===n)||n==='Gateways'||(d.edges||[]).includes(n));
   const W=Math.max(640,wrap.clientWidth||900),LW=130,H=28,top=24,h=top+lanes.length*H+22,x=t=>LW+(t-z0)/(z1-z0||1)*(W-LW-14),NS='http://www.w3.org/2000/svg';
   const s=document.createElementNS(NS,'svg');s.setAttribute('viewBox',`0 0 ${W} ${h}`);s.setAttribute('height',h);s.setAttribute('role','img');s.setAttribute('aria-label',T('Failover timeline'));
   const mk=(t,a,txt)=>{const e=document.createElementNS(NS,t);for(const k in a)e.setAttribute(k,a[k]);if(txt!=null)e.textContent=txt;s.append(e);return e};
   lanes.forEach((n,i)=>{if(i%2===0)mk('rect',{x:0,y:top+i*H,width:W,height:H,class:'lb'});mk('text',{x:8,y:top+i*H+18,class:'lane'},(T(n)||n).slice(0,20))});
   const span=z1-z0,steps=[1,5,10,30,60,120,300,600,900,1800,3600,7200],st=steps.find(z=>span/z<=8)||7200;
   for(let t=Math.ceil(z0/st)*st;t<=z1;t+=st){mk('line',{x1:x(t),x2:x(t),y1:top,y2:h-20,class:'gl'});mk('text',{x:x(t),y:h-6,'text-anchor':'middle',class:'ax'},new Date(t*1e3).toLocaleTimeString('sv-SE',st<60?{}:{hour:'2-digit',minute:'2-digit'}))}
   mk('text',{x:LW,y:14,class:'ax'},new Date(z0*1e3).toLocaleDateString('sv-SE')+' '+TZ);
   if(d.T>=z0&&d.T<=z1){mk('line',{x1:x(d.T),x2:x(d.T),y1:top-6,y2:h-20,class:'mk'});mk('text',{x:x(d.T)+4,y:14,class:'ax'},T('Failover'))}
   const yOf=n=>top+lanes.indexOf(n)*H+H/2;
   for(const e of E){const cx=x(e.t),cy=yOf(e.lane),c='s-'+(e.sev||'info')+(e.i===selI?' sel':'');
    const g=e.cat==='fo'||e.cat==='boot'||e.cat==='core'?mk('rect',{x:cx-5,y:cy-5,width:10,height:10,class:'p '+c,transform:`rotate(45 ${cx} ${cy})`}):mk('circle',{cx,cy,r:e.cat==='log'?3:5,class:c});
    g.addEventListener('mousemove',v=>{tip.hidden=false;tip.replaceChildren($('b',ts(e.t)),$('div',T(CAT[e.cat]||e.cat)+' · '+(T(e.lane)||e.lane)),$('div',e.title),e.detail?$('div',{class:'efo-mut'},e.detail.slice(0,300)):null);const r=wrap.getBoundingClientRect();tip.style.left=Math.min(r.width-430,v.clientX-r.left+12)+'px';tip.style.top=(v.clientY-r.top+12)+'px'});
    g.addEventListener('mouseleave',()=>{tip.hidden=true});g.addEventListener('click',()=>{selI=e.i;render();const row=tb.querySelector(`[data-i="${e.i}"]`);if(row){row.scrollIntoView({block:'nearest'});row.closest('tr')?.classList.add('efo-row-hi')}})}
   let dx=null,band=null;
   s.addEventListener('mousedown',v=>{const r=s.getBoundingClientRect(),px=(v.clientX-r.left)*W/r.width;if(px<LW)return;dx=px;band=mk('rect',{x:px,y:top,width:0,height:h-20-top,fill:'var(--ac)',opacity:.15})});
   s.addEventListener('mousemove',v=>{if(dx==null)return;const r=s.getBoundingClientRect(),px=(v.clientX-r.left)*W/r.width;band.setAttribute('x',Math.min(dx,px));band.setAttribute('width',Math.abs(px-dx))});
   s.addEventListener('mouseup',v=>{if(dx==null)return;const r=s.getBoundingClientRect(),px=(v.clientX-r.left)*W/r.width,a=Math.min(dx,px),b=Math.max(dx,px);dx=null;if(b-a>8){const tt=p=>z0+(p-LW)/(W-LW-14)*(z1-z0);[z0,z1]=[tt(a),tt(b)]}render()});
   wrap.querySelector('svg')?.remove();wrap.prepend(s);
   const rows=E.slice().sort((a,b)=>b.t-a.t).slice(0,2000);
   tb.replaceChildren(table(['Time','Object','Type','Event','Details','Data source'],rows.map(e=>[$('span',{'data-i':e.i},ts(e.t)),T(e.lane)||e.lane,T(CAT[e.cat]||e.cat),$('span',{class:e.sev==='bad'?'t-bad':e.sev==='warn'?'t-warn':''},e.title),$('span',{class:'efo-mut',style:'overflow-wrap:anywhere'},(e.detail||'').slice(0,400)),T(e.src||'')]),[],{page:50,empty:'No entries for the selected types in this range'}))}
  const c=$('div',{class:'card',style:'margin-top:14px'},$('div',{class:'efo-bar',style:'margin-bottom:4px'},$('h2',{style:'margin:0;flex:1'},'Timeline'),zr),
   $('p',{class:'mut',style:'margin:0'},`${T('Both Edges, NSX alarms, vCenter and hosts on one time axis')} (${ts(d.a)} – ${ts(d.b)}). ${T('Edge log lines are hidden by default; turn them on below.')}`),flt,wrap,$('div',{style:'margin-top:10px'},tb));
  requestAnimationFrame(render);new ResizeObserver(()=>{if(c.isConnected)render()}).observe(wrap);return c}
 function impCard(d){
  const imp=d.impact||[];
  const t=table(['Gateway','Active Edge','Time','Services that were switched'],imp.map(i=>[$('div',$('b',i.gw),$('div',{class:'efo-mut'},T(i.type))),i.transient?$('span',T('unchanged')+' ('+i.to+')'):$('span',`${i.from} → ${i.to}`),$('div',$('span',secs(i.secs)),$('div',{class:'efo-mut'},T(i.how))),$('div',{class:'efo-mut'},(i.svc||[]).join(' · ')||T('No services'))]),[],{empty:'No gateway changed its Active Edge in this failover'});
  const vp=(d.vips||[]).map(v=>$('button',{class:'s',title:T('Open Path Diagnosis with this destination'),onclick:()=>{try{DQ={dst:v.ip,port:String(v.port||'').split('-')[0],proto:'TCP'}}catch{}go('diag')}},`${v.ip}${v.port?':'+v.port:''} · ${v.what}`));
  return $('div',{class:'card'},$('h2',{style:'margin:0 0 6px'},'Impact'),t,
   $('h3',{style:'margin:14px 0 6px'},'Check the paths again'),vp.length?$('div',{class:'efo-flt'},...vp):$('p',{class:'mut'},'No load balancer VIP or DNAT address on these gateways.'),
   $('h3',{style:'margin:14px 0 6px'},'Compare with the state before'),d.state?$('div',$('span',`${T('Latest saved state before the failover')}: ${d.state.name} (${ts(d.state.t)})`),' ',$('button',{class:'s',onclick:()=>go('cmp')},'Open Before/After Compare')):$('p',{class:'mut'},'No saved state of these Edges from before the failover. Save the current state now to compare with later changes.'))}
 function postCard(d){
  const p=d.post||{};
  const g=table(['Gateway','Original Active','Current Active',''],(p.gws||[]).map(z=>[z.gw,z.orig,$('span',{class:z.back?'t-ok':''},z.now),z.back?chip('ok','Back'):$('span',{class:'efo-mut'},z.note)]),[],{empty:'No gateway changed'});
  const bad=[...(p.bfd||[]).filter(z=>!z.ok).map(z=>`BFD ${z.edge} ${z.local} → ${z.remote}: ${z.state}`),...(p.bgp||[]).filter(z=>!z.ok).map(z=>`BGP ${z.edge} ${z.sr} ${z.peer}: ${z.state}`)];
  return $('div',{class:'card'},$('h2',{style:'margin:0 0 6px'},'After the failover'),$('p',{class:'mut',style:'margin:0 0 8px'},`${T('Read now')}: ${ts(d.t)}`),g,
   $('div',{style:'margin-top:10px'},...(p.edges||[]).map(e=>$('div',`${e.edge}: ${T('status')} ${e.status||'?'} · Edge HA ${e.ha||'?'} · ${T('admin state')} ${e.admin||'?'} · ${T('uptime')} ${e.uptime}`))),
   $('div',{style:'margin-top:6px'},`BFD ${T('sessions up')}: ${(p.bfd||[]).filter(z=>z.ok).length} / ${(p.bfd||[]).length} · BGP ${T('neighbors established')}: ${(p.bgp||[]).filter(z=>z.ok).length} / ${(p.bgp||[]).length}`),
   ...bad.map(b=>$('div',{class:'t-bad'},b)),
   $('div',{class:'row',style:'gap:8px;margin-top:10px'},$('button',{class:'s',onclick:()=>go('health')},'Run Health Check'),$('button',{class:'s',onclick:()=>goObj(cur.id,'gw')},'Open Gateways · HA')))}
 // ── 증적
 function evid(I){
  const L=(I&&I.evidence)||[],bun=$('input',{type:'checkbox',checked:false}),hst=$('input',{type:'checkbox',checked:true}),m=$('div');
  const go_=$('button',{class:'p',disabled:!can('operator','trace'),onclick:async()=>{go_.disabled=true;m.replaceChildren(loadBox('Collecting evidence'));
   try{const r=await api('/api/edgefo/evidence',{id:cur.id,t:data?Math.round(data.T):pick,pre:win*60,post:win*60,bundles:bun.checked,hosts:hst.checked});m.replaceChildren($('p',{class:'t-ok'},T('Evidence saved')+(r.bundles.length?` · ${T('support bundles started')}: ${r.bundles.length}`:'')),r.bundle_err?$('p',{class:'t-warn'},r.bundle_err):null,r.bundles.length?$('button',{class:'s',onclick:()=>go('bundles')},'Open Support Bundles'):null);loadInc()}
   catch(e){m.replaceChildren(err(e))}go_.disabled=false}},'Collect incident evidence');
  const t=table(['Collected','By','Failover time','Edge','Size','Support bundles',''],L.map(z=>[ts(z.t),z.who,ts(z.T),z.edge,fmtB(z.size),z.bundles.length?$('button',{class:'l',onclick:()=>go('bundles')},String(z.bundles.length)):'—',
   $('div',{class:'row',style:'gap:6px'},$('a',{class:'button s',href:'/api/edgefo/evidence/'+z.id},'Download'),can('operator','trace')?$('button',{class:'s dng',onclick:()=>sure('Delete evidence',`${ts(z.t)} · ${z.edge}`,async()=>{await api('/api/edgefo/evidence/delete',{id:z.id});loadInc()})},'Delete'):null)]),[],{page:10,empty:'No evidence collected yet'});
  evb.replaceChildren($('div',{class:'card',style:'margin-top:14px'},$('h2',{style:'margin:0 0 4px'},'Incident evidence'),
   $('p',{class:'mut',style:'margin:0 0 8px'},'One file for the support request: the summary text, the timeline (CSV), the cause assessment, vCenter events, NSX alarms, the log lines of both Edges in the time range and, if selected, the log lines of the hosts of the Edge VMs. Core files are listed, not downloaded.'),
   $('div',{class:'row',style:'gap:14px;flex-wrap:wrap'},$('label',{class:'row',style:'gap:6px'},hst,$('span','Include host logs in the time range (vmkernel, vobd, hostd, fdm)')),$('label',{class:'row',style:'gap:6px'},bun,$('span','Also start support bundles of both Edges (Support Bundles, last 1 day, disk guard applies)')),go_),m,$('div',{style:'margin-top:10px'},t)))}
 const fmtB=b=>{if(!b)return'';const u=['B','KB','MB','GB'];let i=0,v=b;while(v>=1024&&i<3){v/=1024;i++}return`${v>=100||!i?Math.round(v):v.toFixed(1)} ${u[i]}`};
 // ── 감지(상시)
 function detect(I){
  const c=I.conf||{},K=I.kinds||{},adm=can('admin','trace');
  const on=$('input',{type:'checkbox',checked:!!c.enabled,disabled:!adm}),iv=$('input',{type:'number',min:10,max:600,value:c.interval||30,style:'width:80px',disabled:!adm});
  const sels=Object.keys(K).map(k=>[k,$('select',{disabled:!adm,'aria-label':K[k]},['off','info','warning','critical'].map(v=>$('option',{value:v,selected:(c.notify||{})[k]===v},{off:'Off',info:'Info',warning:'Warning',critical:'Critical'}[v])))]);
  const body=x=>Object.assign({enabled:on.checked,interval:+iv.value,notify:Object.fromEntries(sels.map(([k,s])=>[k,s.value]))},x||{});
  const ask=E=>new Promise(res=>{let ok=false;const D=modal('Turn on failover detection?',$('p','When on, Lynceus calls NSX Manager all the time, every interval, even when nobody has this screen open. Check the load below before turning it on.'),
   table(['Item','Value'],[['NSX Managers checked',String(E.managers)],['Edges checked',String(E.edges)],['Gateways (routers) checked',String(E.routers)],['Check every',E.interval+' s'],['NSX API calls per check',String(E.per_check)],['NSX API calls per minute (about)',String(E.per_min)]],[]),
   $('p',{class:'efo-mut'},'Per check: one transport node status per Edge, one router status per gateway and the open alarms per NSX Manager. The configuration (about 11 calls per NSX Manager) is read once a minute. If NSX answers 429 or 503, Lynceus pauses for the Retry-After time.'),
   ...(E.notes||[]).map(n=>$('p',{class:'t-warn'},n)),
   $('div',{class:'row'},$('button',{class:'p',onclick:()=>{ok=true;D.close()}},'Turn on'),$('button',{onclick:()=>D.close()},'Cancel')));D.addEventListener('close',()=>res(ok))});
  const save=adm?$('button',{class:'s',onclick:async()=>{try{let j=await api('/api/edgefo/settings',body());if(j.need_confirm){if(!await ask(j.estimate||{})){on.checked=!!(j.conf||{}).enabled;return}j=await api('/api/edgefo/settings',body({confirm:1}))}toastOk('Saved')}catch(e){toast(e.message)}}},'Save'):null;
  const mine=(I.incidents||[]).filter(i=>!(i.edges||[]).length||(i.edges||[]).some(n=>(cur.members||[]).includes(n)));
  const t=table(['Time','Signals','Gateways','Edges','Summary','Notification',''],mine.map(i=>[ts(i.t),$('div',...(i.kinds||[]).map(k=>$('div',T(K[k]||k)))),(i.gws||[]).join(', '),(i.edges||[]).join(', '),$('span',{style:'overflow-wrap:anywhere'},i.summary),$('span',{class:'efo-mut'},((i.signals||[]).map(s=>s.sent).filter(Boolean)[0])||''),
   $('button',{class:'s',onclick:()=>{pick=Math.round(i.t);load(false);el.scrollIntoView({behavior:'smooth'})}},'Analyze')]),[],{page:10,empty:'No failover detected by Lynceus yet'});
  det.replaceChildren($('div',{class:'card',style:'margin-top:14px'},$('h2',{style:'margin:0 0 4px'},'Failover detection'),
   $('p',{class:'mut',style:'margin:0 0 8px'},'Off by default. When on, Lynceus calls NSX Manager all the time: every interval, even when nobody has this screen open, it checks the Active Edge of each gateway, Edge uptime (a reset means a reboot), more than one Active Edge, no Active Edge, a return to the preferred Edge, and new HA, Edge health and routing alarms. Notifications use Administration › Settings › Alert delivery. Only NSX Manager API calls are used.'),
   $('div',{class:'row',style:'gap:14px;flex-wrap:wrap;align-items:center'},$('label',{class:'row',style:'gap:6px'},on,$('span','Detect failovers')),$('label',{class:'row',style:'gap:6px'},$('span','Check every (s)'),iv),
    $('span',{class:'efo-mut'},I.last?`${T('Last check')} ${ts(I.last)}`:T('Not checked yet')),I.err?$('span',{class:'t-warn'},I.err):null),
   $('div',{class:'efo-grid',style:'margin:10px 0;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:8px'},...sels.map(([k,s])=>$('label',{class:'row',style:'gap:6px;justify-content:space-between'},$('span',T(K[k])),s))),save,
   $('h3',{style:'margin:14px 0 6px'},'Detected by Lynceus'),t))}
 return {el,upd(j){cur=j;if(!data&&!busy){load(false);loadInc()}}}}

window.result=function(j){try{if(j&&j.edgefo)return view(j)}catch(e){console.error(e)}return R0.apply(this,arguments)};
window.EdgeFO={ok(){return typeof me!=='undefined'&&!!(me&&me.efo)},async on(id){try{return(await api('/api/views/'+encodeURIComponent(id))).some(v=>v[0]==='fo')}catch{return false}},async open(id,t){if(!await this.on(id))return goObj(id);if(t)sessionStorage.setItem('efo.t.'+id,Math.round(t));BOX.delete(id);goObj(id,'fo')}};      // 기능 스위치(NT_FEATURE_EDGEFO=0)로 꺼지면 탭이 없으므로 개체 기본 탭으로 연다
})();
