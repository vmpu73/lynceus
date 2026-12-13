'use strict';
// 논리 구조도: Tier-0 · Tier-1 · 세그먼트를 열면 맨 위 '구조' 카드 — 위(상위 연결) · 가운데(이 개체와 Edge 배치) · 아래(하위 연결).
// Tier-0: 물리 라우터(BGP 이웃 · AS · 상태 · 받은/보낸 경로) · Edge별 업링크 · HA · 아래 Tier-1(라우터 링크 100.64.x) · VRF · 재분배
// Tier-1: 위 Tier-0(또는 단독) · Active/Standby Edge · 아래 세그먼트(게이트웨이 IP · 대역) · 서비스 인터페이스 · 광고 유형
// 세그먼트: 연결된 게이트웨이 · 대역 · Overlay/VLAN · Transport Zone · 호스트별 VM/vNIC · Edge 서비스 포트 · 브리지
// 서버: GET /api/lstruct?path=… | ?obj=<SR 개체>(app/lstruct.py, NSX Manager GET만, 열 때만). 세 층: 자료(서버) → 뷰모델(vm) → 그리기(paint → LTopo).
// 가상 개체 'lst:|infra|tier-1s|T1-A' 로 개체 화면에서 연다(#obj/lst:…). app.js 는 고치지 않는다(window.detail · window.index 감싸기).
(()=>{
if(typeof window.detail!=='function')return;
const NS='http://www.w3.org/2000/svg',G=()=>window.LynceusGlyph,txt=s=>document.createTextNode(String(s??''));
const SE=(t,a,...k)=>{const e=document.createElementNS(NS,t);for(const q in a||{})if(a[q]!=null)e.setAttribute(q,a[q]);k.flat(3).forEach(c=>c!=null&&e.append(c));return e};
const ID=(p,i)=>'lst:'+(/^n\d+~$/.test(i||'')?i:'')+String(p).replace(/\//g,'|'),PATH=id=>String(id).slice(4).replace(/^n\d+~/,'').replace(/\|/g,'/'),INST=id=>(/^lst:(n\d+~)/.exec(String(id))||[])[1];      // 여러 NSX: 둘째부터 ID 에 인스턴스 표시(n2~ …) — 같은 Policy 경로가 다른 NSX 에도 있을 수 있다(scalefix-n1)
const LIM={kids:24,hosts:8,vms:12,peers:8};
const ic={
 gw:(k,big)=>{const g=G(),s=big?40:20;return SE('svg',{class:'lst-ic lst-'+k,viewBox:'0 0 20 20',width:s,height:s,'aria-hidden':'true'},g?g.router(10,10,8.6,k==='phy'?'g-rphy':''):null)},
 seg:()=>{const g=G();return SE('svg',{class:'lst-ic lst-seg',viewBox:'0 0 30 18',width:28,height:17,'aria-hidden':'true'},g?g.sw(15,9,28,16):null)},
 vm:on=>SE('svg',{class:'lst-ic lst-vmi'+(on===false?' off':''),viewBox:'0 0 20 18',width:18,height:16,'aria-hidden':'true'},SE('rect',{x:2,y:2,width:16,height:11,rx:1.5}),SE('path',{d:'M7 16h6M10 13v3'})),
 host:()=>{const g=G();return SE('svg',{class:'lst-ic',viewBox:'0 0 20 14',width:18,height:13,'aria-hidden':'true'},g?g.hostIc(1,1):null)},
 edge:()=>{const g=G();return SE('svg',{class:'lst-ic lst-edge',viewBox:'0 0 24 20',width:20,height:17,'aria-hidden':'true'},g?g.edgeIc(1,1):null)}};
const SVCN={GFW:'Gateway Firewall',NAT:'NAT',LB:'Load balancer',VPN:'VPN',DHCP:'DHCP',DNS:'DNS forwarder'};
const svcB=L=>(L||[]).filter(z=>SVCN[z]).length?$('span',{class:'lst-sv'},(L||[]).filter(z=>SVCN[z]).map(z=>$('i',{class:'ect-b ect-b'+z.toLowerCase(),title:T(SVCN[z])},z==='GFW'?'FW':z))):null;
const stC=s=>/^(active|established|up)$/i.test(s)?'a':/^standby$/i.test(s)?'s':/^(unknown|sync|init)$/i.test(s)?'u':'d';
const chipS=(s,t,bgp)=>$('span',{class:'lst-st lst-s'+(bgp?bgC(s):stC(s)),title:t||''},txt(s));
const bgC=s=>/^established$/i.test(s)?'a':/^(unknown|)$/i.test(s)?'u':'d';// BGP 의 'Active' 는 연결 시도 중(실패) — Edge HA 의 Active 와 다르다
const tyk=t=>/^Tier-0/.test(t)?'t0':t==='VRF'?'vrf':/one-arm/.test(t)?'lb':'t1';
// 다시 들어오면 장비를 다시 읽지 않고 공용 보관(VCache, app.js)의 저장본을 그린다. ↻ 새로 고침일 때만 NSX Manager 를 다시 읽는다(VIEWCACHE-N1)
const VK=q=>VCache.key('lstruct',q),get=(q,force)=>VCache.get(VK(q),()=>{const p0=api('/api/lstruct?'+q);return typeof capWait==='function'?capWait(p0,50):p0},force);      /* QA UX7-N3 */
const dragA=o=>o&&idx[o]?{draggable:'true',ondragstart:e=>{e.stopPropagation();dragO=[idx[o]];e.dataTransfer.effectAllowed='copy';e.dataTransfer.setData('text/plain',idx[o].name);const b=$('div',{class:'dgi'},txt(typeof fname==='function'?fname(idx[o]):idx[o].name));document.body.append(b);e.dataTransfer.setDragImage(b,-8,-8);setTimeout(()=>b.remove(),0)}}:{};
const ADV={TIER1_CONNECTED:'Connected',TIER1_STATIC_ROUTES:'Static routes',TIER1_NAT:'NAT IP',TIER1_LB_VIP:'LB VIP',TIER1_LB_SNAT:'LB SNAT IP',TIER1_DNS_FORWARDER_IP:'DNS forwarder IP',TIER1_IPSEC_LOCAL_ENDPOINT:'IPsec local endpoint'};
const RD=t=>String(t).replace(/^TIER([01])_/,'T$1 ').replace(/_/g,' ').toLowerCase().replace(/^t(\d) /,'T$1 ');

// ── 뷰모델: {nodes, links, groups, badges, status}
//  groups: [{id:'up'|'mid'|'down'|'host:<이름>', kind:'band'|'host', label}]
//  nodes : [{id, kind:'peer'|'uplink'|'gw'|'self'|'seg'|'vm'|'port'|'more', group, label, sub:[줄…], status, badges:[…], open:{lst|obj}, drag:<개체 ID>, data}]
//  links : [{from, to, kind:'bgp'|'uplink'|'router-link'|'connect', status}]
function vm(d){const nodes=[],links=[],groups=[{id:'up',kind:'band',label:d.kind==='seg'?'Connected gateway':d.kind==='t0'?'Physical network (BGP neighbors)':'Upstream gateway'},{id:'mid',kind:'band',label:d.kind==='seg'?'This segment':'This gateway'},{id:'down',kind:'band',label:d.kind==='t0'?'Connected gateways and segments':d.kind==='t1'?'Connected segments':'Attached VMs'}];
 const self={id:'self',kind:'self',group:'mid',label:d.name,data:d,status:d.kind==='seg'?'':d.place&&d.place.some(p=>p.state==='Active')?'a':'d'};nodes.push(self);
 if(d.kind==='t0'){d.peers.forEach((p,i)=>{const nb=p.state.filter(s=>bgC(s.state)!=='a').length,st=!p.state.length?'u':!nb?'a':nb===p.state.length?'d':'w';nodes.push({id:'peer'+i,kind:'peer',group:'up',label:p.ip,status:st,data:p});links.push({from:'peer'+i,to:'self',kind:'bgp',status:st})});      // 일부 세션만 끊김 = w(주황), 모두 = d(빨강)
  d.t1s.concat(d.vrfs).forEach((k,i)=>{nodes.push({id:'k'+i,kind:'gw',group:'down',label:k.name,status:k.dr_only?'':k.active.length?'a':k.ha_unread?'u':'d',badges:k.svc,open:{lst:k.path},data:k});links.push({from:'self',to:'k'+i,kind:k.vrf?'vrf':'router-link'})});
  d.segs.forEach((s,i)=>{nodes.push({id:'s'+i,kind:'seg',group:'down',label:s.name,open:{lst:s.path},data:s});links.push({from:'self',to:'s'+i,kind:'connect'})})}
 if(d.kind==='t1'){if(d.up){nodes.push({id:'u0',kind:'gw',group:'up',label:d.up.name,badges:d.up.svc,open:{lst:d.up.path},data:d.up});links.push({from:'u0',to:'self',kind:'router-link'})}
  d.svcif.forEach((s,i)=>{nodes.push({id:'i'+i,kind:'seg',group:'down',label:s.seg,sub:['Service interface',s.ip],open:{lst:s.seg_path},data:{name:s.seg,path:s.seg_path,svcif:s}});links.push({from:'self',to:'i'+i,kind:'service-if'})})
  d.segs.forEach((s,i)=>{nodes.push({id:'s'+i,kind:'seg',group:'down',label:s.name,open:{lst:s.path},data:s});links.push({from:'self',to:'s'+i,kind:'connect'})});}
 if(d.kind==='seg'){if(d.gw){nodes.push({id:'u0',kind:'gw',group:'up',label:d.gw.name,badges:d.gw.svc,open:{lst:d.gw.path},data:d.gw});links.push({from:'u0',to:'self',kind:'connect'})}
  d.hosts.forEach((h,j)=>{groups.push({id:'host:'+j,kind:'host',label:h.host||'Host not known',obj:h.host_obj});h.vms.forEach((v,i)=>nodes.push({id:`v${j}.${i}`,kind:'vm',group:'host:'+j,label:v.name,status:v.on===false?'off':'a',drag:v.obj,open:v.obj?{obj:v.obj}:null,data:v}))})}
 return{nodes,links,groups,badges:{},status:{kind:d.kind,ha:d.ha_mode||'',ecmp:!!d.ecmp}}}

// ── 그리기
function card(q,opt={}){let d=null,V=null,busy=false,hov=null;const more=new Set();
 const el=$('div',{class:'card lst','data-lst':q}),body=$('div',{class:'lst-body'}),st=$('span',{class:'mut',style:'font-size:12px'}),at=$('span',{class:'mut lst-at',style:'font-size:12px'});
 const rb=typeof ibtn==='function'?ibtn('ibRef','Refresh',()=>load(true)):$('button',{class:'s',onclick:()=>load(true)},'Refresh');
 el.append($('div',{class:'row',style:'align-items:center;gap:10px'},$('h2',{class:'grow',style:'margin:0'},'Structure'),st,at,rb),$('p',{class:'mut',style:'margin:2px 0 10px'},'How this object connects upward and downward, read from NSX Manager. Select an item to open it. Drag a VM or an Edge to Health Check, a board or Connectivity Diagnosis.'),body);
 // 그리기: 공통 그림 엔진 LTopo(layout 'bands'). 띠 = 위(상위 연결) · 가운데(이 개체 · Edge 배치 · 업링크) · 아래(하위 연결, 세그먼트는 호스트마다 띠).
 //  위 → 가운데 → 아래 선은 엔진이 띠 사이 통로로 꺾어 긋는다. SVG 한 장이라 PNG · JPEG · SVG 내보내기가 모두 된다
 let TV=null;const host=$('div',{class:'lst-dia'});
 const SS={a:'ok',s:'idle',u:'unk',d:'bad',w:'warn'},more_=(id,g,k,n,lim,o)=>n>lim?[Object.assign({id,group:g,more:1,of:k,label:more.has(k)?T('Show less'):`+${n-lim} ${T('more')}`},o||{})]:[];
 function gwN(n){const k=n.data,t=tyk(k.type||''),rows=[];
  if(k.link&&(k.link.t0||k.link.t1))rows.push({k:T('Router link'),v:`${k.link.t0||'?'} ↔ ${k.link.t1||'?'}`});
  if(k.active)rows.push(k.dr_only?{k:T('Edge'),v:T('Distributed only (no Edge)')}:k.active.length?{k:T('Active'),v:k.active.join(', '),st:'ok'}:k.ha_unread?{k:T('Edge'),v:T('HA state not read'),st:'idle'}:{k:T('Edge'),v:T('No Active Edge'),st:'bad'});
  if(typeof k.segs==='number')rows.push({k:T('segments'),v:String(k.segs)});if(k.advst)rows.push(advRow(k.advst));
  return{id:n.id,label:k.name,icon:k.vrf?'vrf':t==='lb'?'lb':t,badges:[{t:k.vrf?'VRF':T(k.type||''),st:'ac'},...advBadge(k.advst),...(n.badges||[]).filter(z=>SVCN[z]).map(z=>({t:z==='GFW'?'FW':z,st:'info',tip:T(SVCN[z])}))],rows,st:n.status==='d'?'bad':n.status==='u'?'idle':'ok',open:n.open,tip:[[T('Type'),k.vrf?'VRF':T(k.type||'')],...(k.path?[[T('Policy path'),k.path]]:[])]}}
 /* ADV-N1: 주소(세그먼트 서브넷)가 실제로 BGP 이웃까지 광고되는지 — 서버가 Tier-0 라우팅 표와 이웃별 advertised-routes 로 판정 */
 const ADVV={ok:a=>`${T('All subnets')} (${a.n}) · ${T('every neighbor')} (${a.nb})`,warn:a=>`${a.full}/${a.nb} ${T('neighbors')}${a.miss&&a.miss.length?' · '+T('missing')+' '+a.miss.slice(0,2).join(', '):''}`,bad:()=>T('Not advertised to any BGP neighbor'),off:()=>T('Off on Tier-1 (connected not advertised)'),unk:()=>T('Not read')};
 const advRow=a=>a?{k:T('Advertised to BGP'),v:(ADVV[a.st]||ADVV.unk)(a),st:a.st==='ok'?'ok':a.st==='warn'?'warn':a.st==='bad'?'bad':a.st==='off'?'idle':'unk',tip:T(a.why||'')}:null;
 const advBadge=a=>a&&(a.st==='bad'||a.st==='warn'||a.st==='off')?[{t:T(a.st==='off'?'Not advertised':a.st==='bad'?'Not advertised':'Partly advertised'),st:a.st==='bad'?'bad':a.st==='warn'?'warn':'idle',tip:T(a.why||'')}]:[];
 function segN(n){const s=n.data,rows=[],A=(s.svcif&&s.svcif.advst)||s.advst;
  if(s.svcif)rows.push({k:T('Service interface'),v:s.svcif.ip});else{if(s.gw_ip)rows.push({k:T('Gateway address'),v:s.gw_ip});else if(s.cidr)rows.push({k:T('Subnet'),v:s.cidr})}
  if(s.vms!=null)rows.push({k:T('VMs'),v:String(s.vms)});if(A)rows.push(advRow(A));
  return{id:n.id,label:s.name,icon:/vlan/i.test(s.kind||'')?'vlan':'seg',badges:[...advBadge(A),...(s.kind?[{t:s.kind+(s.vlan?' '+s.vlan:''),st:/vlan/i.test(s.kind)?'vlan':'idle'}]:[]),...(s.dhcp?[{t:'DHCP',st:'info'}]:[]),...(s.bridge?[{t:'BRIDGE',st:'idle'}]:[])],rows,st:'ok',open:n.open}}
 function peerN(n){const p=n.data;return{id:n.id,label:p.ip,sub:p.name||'',icon:'router',badges:[{t:'AS '+(p.as||'?'),st:'idle'},...(p.bfd?[{t:'BFD',st:'idle'}]:[])],st:SS[n.status]||'unk',
  rows:p.state.length?p.state.map(s=>({id:s.edge,k:s.edge,v:`${s.state} · ${s.in??'—'}↓ ${s.out??'—'}↑`,st:bgC(s.state)==='a'?'ok':bgC(s.state)==='u'?'unk':'bad'})):[{k:'',v:T('No session state from NSX Manager'),st:'off'}],
  tip:p.state.map(s=>[s.edge,`${s.state}${s.up_s?' · '+T(`Up for ${Math.round(s.up_s/60)} min`):''} · ${T('Prefixes received / advertised')} ${s.in??'—'} / ${s.out??'—'}`])}}
 function topo(){const x=d,k=x.kind==='seg'?'seg':tyk(x.type),by=g=>V.nodes.filter(n=>n.group===g),G=[],N=[],K=[],lab=g=>T(V.groups.find(z=>z.id===g).label);
  // 위
  const up=by('up');G.push({id:'up',label:lab('up'),nw:300,center:true});
  if(up.length){const L=more.has('up')?up:up.slice(0,LIM.peers);for(const n of L)N.push(Object.assign(n.kind==='peer'?peerN(n):gwN(n),{group:'up'}));N.push(...more_('more:up','up','up',up.length,LIM.peers))}
  else N.push({id:'none:up',group:'up',label:'',sub:T(d.kind==='t1'?'Standalone: not connected to a Tier-0 gateway':d.kind==='seg'?'Not connected to a gateway (isolated or VLAN segment)':'No BGP neighbor configured'),st:'off',cls:'tp-dim'});
  for(const l of V.links.filter(l=>l.to==='self'))K.push({a:l.from,b:'self',st:l.status==='d'?'bad':l.status==='w'?'warn':l.kind==='bgp'?(l.status==='a'?'ok':'unk'):'n',style:l.status==='d'?'dash':'solid',kind:l.kind==='bgp'?'bgp':'rl',chain:false});
  // 가운데: 이 개체 · Edge 배치 · 업링크
  const meta=x.kind==='seg'?[x.gw_ip?['Gateway address',x.gw_ip]:null,x.cidr?['Subnet',x.cidr]:null,['Type',x.net+(x.vlan?' · VLAN '+x.vlan:'')+(x.seg_type?' · '+x.seg_type.toLowerCase():'')],x.tz&&x.tz.name?['Transport zone',x.tz.name+(x.tz.type?' ('+x.tz.type+')':'')]:null,['VMs',String(x.n_vms)]]:
   [['HA mode',T(x.ha_mode||'')+(x.failover?' · '+T(x.failover):'')],x.ecl?['Edge cluster',x.ecl]:null,x.kind==='t1'&&x.adv&&x.adv.length?['Advertised',x.adv.map(a=>T(ADV[a]||RD(a))).join(', ')]:null,x.kind==='t0'&&x.redist&&x.redist.length?['Redistributed to BGP',x.redist.map(RD).join(', ')]:null,x.kind==='t1'&&x.dr_only?['Edge','Distributed only (no service router)']:null];
  const ports=x.kind==='seg'?[...x.svc.map(s=>({k:T(s.type),v:s.name})),...x.bridges.map(b=>({k:T('L2 bridge'),v:`${b.profile} · VLAN ${b.vlan}`}))]:[];
  const pl=x.place||[],ul=x.kind==='t0'?x.uplinks||[]:[],cols=[{t:'',w:1.5,min:380}];if(pl.length)cols.push({t:T('Edge placement'),w:.8,min:220});if(ul.length)cols.push({t:T('Uplinks'),w:1,min:260});if(cols.length===1)cols.push({t:'',w:1,min:150});
  G.push({id:'mid',label:lab('mid'),cols,gap:[48,.04,90]});
  N.push({id:'self',group:'mid',col:0,span:true,label:x.name,sub:x.kind==='seg'?T('Segment'):T(x.type||''),icon:k==='seg'?'seg':k==='vrf'?'vrf':k==='lb'?'lb':k,st:V.nodes[0].status==='d'?'bad':'ok',
   badges:[...(x.ecmp?[{t:'ECMP',st:'gen'}]:[]),...(x.svc&&x.kind!=='seg'?x.svc:[]).filter(z=>SVCN[z]).map(z=>({t:z==='GFW'?'FW':z,st:'info',tip:T(SVCN[z])}))],
   rows:[...meta.filter(Boolean).map(([a,b])=>({k:T(a),v:T(String(b))})),...ports],mask:k==='seg'?null:'Gateway'});
  const eRow=new Map();pl.forEach((p,i)=>{const o=p.obj&&idx[p.obj]?p.obj:p.id&&idx[p.id]?p.id:null,sc=stC(p.state);eRow.set(p.edge,i);
   N.push({id:'pl'+i,group:'mid',col:1,row:i,label:p.edge,icon:'edge',st:p.est==='bad'?'bad':p.est==='warn'&&SS[sc]!=='idle'?'warn':SS[sc]||'unk',badges:[{t:p.state,st:SS[sc]==='idle'?'idle':SS[sc]||'unk'},...(p.est?[{t:T(p.est==='bad'?'Problem':'Problem below'),st:p.est==='bad'?'bad':'warn',tip:T(p.ewhy||'')}]:[])],go:o,open:o?{obj:o}:null,mask:'Edge',tip:[[T('State'),p.state],...(p.ewhy?[[T('Problem'),T(p.ewhy)]]:[])]});
   K.push({a:'self',b:'pl'+i,st:SS[sc]==='ok'?'ok':SS[sc]==='bad'?'bad':'idle',style:sc==='a'?'solid':'dash',kind:'place',chain:false})});
  ul.forEach((u,i)=>{const r=eRow.has(u.edge)?eRow.get(u.edge):i;N.push({id:'ul'+i,group:'mid',col:pl.length?2:1,row:r,label:u.seg||'-',sub:`${u.edge} · ${u.ip}`,icon:'vlan',badges:u.vlan?[{t:'VLAN '+u.vlan,st:'vlan'}]:[],rows:[...(u.name?[{k:T('Interface'),v:u.name}]:[]),...(u.pport&&u.pport.length?[{k:T('Edge port'),v:`${u.pport.join(', ')} · ${T(String(u.why||'').replace(/ on fp-eth\S+$/,''))}${x.link_t?' · '+new Date(x.link_t*1e3).toLocaleTimeString([],{hour12:false}):''}`,tip:x.link_t?`${T('Port link read at')} ${new Date(x.link_t*1e3).toLocaleString()}`:null,st:u.st==='bad'?'bad':u.st==='ok'?'ok':'unk'}]:[])],st:u.st==='bad'?'bad':u.st==='unk'?'unk':'ok',tip:u.why?[[T('State'),T(u.why)]]:null,open:u.seg_path?{lst:u.seg_path}:null});
   K.push({a:eRow.has(u.edge)?'pl'+eRow.get(u.edge):'self',b:'ul'+i,st:u.st==='bad'?'bad':u.st==='ok'?'ok':u.st==='unk'?'unk':'n',style:u.st==='bad'?'dash':'solid',kind:'uplink',chain:false})});
  // 아래
  if(d.kind==='seg'){const H=V.groups.filter(z=>z.kind==='host'),HL_=more.has('hosts')?H:H.slice(0,LIM.hosts);
   if(!H.length){G.push({id:'down',label:lab('down')});N.push({id:'none:down',group:'down',label:'',sub:T('No VM is attached to this segment'),st:'off',cls:'tp-dim'})}
   HL_.forEach(hg=>{const L=by(hg.id),gid=hg.id;G.push({id:gid,label:`${lab('down')} · ${hg.label==='Host not known'?T(hg.label):hg.label}`,sub:`${T('VMs')} ${L.length}`,icon:'host',nw:250});
    const ho=hg.obj&&idx[hg.obj]?hg.obj:null;if(ho)N.push({id:'h:'+gid,group:gid,label:hg.label,icon:'host',st:'ok',go:ho,open:{obj:ho},mask:'Host',w:230});
    for(const n of(more.has(gid)?L:L.slice(0,LIM.vms))){const v=n.data;N.push({id:n.id,group:gid,label:v.name,sub:(v.ip||[]).join(', '),foot:v.nic||'',icon:'vm',st:v.on===false?'off':'ok',cls:v.on===false?'tp-dim tp-vmoff':'',go:v.obj&&idx[v.obj]?v.obj:null,open:v.obj?{obj:v.obj}:null,mask:'VM'})}
    N.push(...more_('more:'+gid,gid,gid,L.length,LIM.vms))});
   if(H.length>LIM.hosts){G.push({id:'hmore'});N.push(...more_('more:hosts','hmore','hosts',H.length,LIM.hosts,{label:more.has('hosts')?T('Show less'):`+${H.length-LIM.hosts} ${T('more')}`}))}}
  else{const dn=by('down');G.push({id:'down',label:lab('down'),nw:280});
   if(!dn.length)N.push({id:'none:down',group:'down',label:'',sub:T(d.kind==='t0'?'No Tier-1 gateway or segment is connected':'No segment is connected'),st:'off',cls:'tp-dim'});
   for(const n of(more.has('down')?dn:dn.slice(0,LIM.kids)))N.push(Object.assign(n.kind==='seg'?segN(n):gwN(n),{group:'down'}));
   N.push(...more_('more:down','down','down',dn.length,LIM.kids));
   for(const l of V.links.filter(l=>l.from==='self'))K.push({a:'self',b:l.to,st:'n',style:l.kind==='service-if'?'dash':'solid',kind:l.kind==='router-link'||l.kind==='vrf'?'rl':l.kind==='service-if'?'si':'cn',chain:false})
   // STRUCT-SI: 같은 세그먼트에 붙은 다른 게이트웨이(VPC T1 ↔ TGW T1, VPC T1 ↔ LB T1 one-arm). 세그먼트 아래 띠에 한 번씩, 선은 세그먼트 → 게이트웨이
   const PR=new Map(),PL=[];for(const n of(more.has('down')?dn:dn.slice(0,LIM.kids)))for(const q of((n.data&&n.data.svcif&&n.data.svcif.peers)||(n.data&&n.data.peers)||[])){if(!PR.has(q.path)){PR.set(q.path,'pg'+PR.size);PL.push(q)}K.push({a:n.id,b:PR.get(q.path),st:'n',style:q.how==='Service interface'?'dash':'solid',kind:q.how==='Service interface'?'si':'cn',chain:false})}
   if(PL.length){G.push({id:'peer',label:T('Gateways on the same segment'),nw:280});PL.forEach(q=>N.push({id:PR.get(q.path),group:'peer',label:q.name,sub:`${T(q.type)} · ${T(q.how)}${q.ip?' · '+q.ip:''}`,icon:tyk(q.type),st:'ok',badges:(q.svc||[]).filter(z=>SVCN[z]).map(z=>({t:z==='GFW'?'FW':z,st:'info',tip:T(SVCN[z])})),open:{lst:q.path},mask:'Gateway'}))}}
  return{groups:G,nodes:N,links:K,meta:{title:T('Structure'),target:x.name,t:d.t||Math.round(Date.now()/1000),legend:[...(d.kind==='t0'?[{style:'solid',lst:'ok',label:'BGP session (green = Established)'}]:[]),{style:'solid',lst:'n',label:'Connection'},{style:'dash',lst:'idle',label:'Standby Edge or service interface'},{icon:'t0',label:'Tier-0'},{icon:'t1',label:'Tier-1'},{icon:'seg',label:'Segment'}]}}}
 function paint(){if(!d)return;V=vm(d);
  if(!TV&&window.LTopo)TV=LTopo.create(host,{layout:'bands',fit:'page',lineage:'direct',clickOpen:true,minimap:false,screen:'logical-structure',label:T('Structure'),
   onOpen:n=>{const o=n.open;if(!o)return;if(o.obj&&idx[o.obj])goObj(o.obj,'live');else if(o.lst)open_(o.lst,n.label,d&&d.inst)},
   onMore:n=>{more.has(n.of)?more.delete(n.of):more.add(n.of);paint()}});
  if(TV){TV.set(topo(),TV._set?{keep:true}:undefined);TV._set=1}
  body.replaceChildren(...(d.notes||[]).map(t=>$('p',{class:'t-warn',style:'margin:0 0 8px'},t)),host,legend(d.kind))}
 function legend(k){const L=(c,t)=>$('span',{class:'ect-lg'},$('i',{class:'lst-lw lst-lw-'+c}),$('span',t));return $('div',{class:'ect-leg'},k==='t0'?L('bgp','BGP session (green = Established)'):null,k!=='seg'?L('rl','Router link (100.64.x)'):null,L('cn','Segment connection'),k==='t1'?L('si','Service interface'):null,$('span',{class:'ect-lg'},chipS('Active'),$('span','Edge state')),$('span',{class:'ect-lg'},ic.gw('t0'),$('span','Tier-0')),$('span',{class:'ect-lg'},ic.gw('t1'),$('span','Tier-1')),$('span',{class:'ect-lg'},ic.seg(),$('span','Segment')),k==='seg'?$('span',{class:'ect-lg'},ic.vm(true),$('span','VM (grey = powered off)')):null)}
 async function load(force){if(busy)return;busy=true;rb.disabled=true;if(!d)body.replaceChildren(typeof loadBox==='function'?loadBox('Reading the structure from NSX Manager',1):$('p',{class:'mut'},'Loading'));
  try{const r=opt.data?{d:opt.data}:await get(q,force);d=r.d;if(d.link_t&&window.treeState)treeState();st.textContent=`${T('Read from')} ${d.src||'NSX Manager'} ·`;asOf(at,d.t?d.t*1e3:r.t,r.cached);paint()}catch(e){body.replaceChildren(err(e))}busy=false;rb.disabled=false}
 let rz=0;const ro=new ResizeObserver(()=>{if(!el.isConnected){ro.disconnect();return}cancelAnimationFrame(rz);rz=requestAnimationFrame(()=>{})});ro.observe(el);
 load();el.lst={reload:()=>load(true),get data(){return d},get vm(){return V},get view(){return TV}};return el}

// ── 가상 개체 'lst:' 와 진입점
const pseudo=(path,name,inst)=>{const id=ID(path,inst),k=/\/tier-0s\//.test(path)?'Tier-0 gateway':/\/tier-1s\//.test(path)?'Tier-1 gateway':'Segment';if(!idx[id])idx[id]={id,kind:'lst',name:name||path.split('/').pop(),path,what:k,children:[]};if(typeof inst==='string')idx[id].inst=inst;return idx[id]};
const KEEP=new Map();function open_(path,name,inst){const x=pseudo(path,name,inst);KEEP.set(x.id,x);goObj(x.id)}
const I0=window.index;if(typeof I0==='function')window.index=function(){const dp=typeof DEEP!=='undefined'&&DEEP&&DEEP.s&&String(DEEP.s).startsWith('lst:')?DEEP:null;if(dp)DEEP=null;const r=I0.apply(this,arguments);for(const[k,v]of KEEP)idx[k]=v;if(dp){sel=pseudo(PATH(dp.s),undefined,INST(dp.s));KEEP.set(sel.id,sel);tab=null}else if(sel&&sel.kind==='lst')sel=idx[sel.id]||sel;return r};
const D0=window.detail;window.detail=function(sec){const x=sel;if(!x||x.kind!=='lst')return D0.apply(this,arguments);KEEP.set(x.id,x);
 sec.replaceChildren($('div',{class:'row'},$('div',{class:'grow'},$('div',{class:'cr'},$('span',x.what),' › ',$('span',txt(x.name))),$('h1',txt(x.name)),$('div',{class:'mut'},$('span',x.what),txt(' · '+x.path)))),card('path='+encodeURIComponent(x.path)+(typeof x.inst==='string'?'&inst='+encodeURIComponent(x.inst):'')))};      // inst 를 모르면(옛 북마크) 서버가 그 경로를 가진 NSX 를 찾는다
// SR 개체: 탭 위에 구조 카드
function decorate(){if(typeof page==='undefined'||page!=='obj'||!sel||sel.kind!=='sr')return;const tb=document.querySelector('main section .tabs');if(!tb||tb.previousElementSibling&&tb.previousElementSibling.dataset&&tb.previousElementSibling.dataset.lst==='obj='+encodeURIComponent(sel.id))return;
 document.querySelectorAll('main section .lst').forEach(z=>z.remove());const c=card('obj='+encodeURIComponent(sel.id));c.style.margin='12px 0 14px';tb.before(c)}
let raf=0;new MutationObserver(()=>{if(raf)return;raf=requestAnimationFrame(()=>{raf=0;try{decorate()}catch(e){console.error(e)}})}).observe(document.body,{childList:true,subtree:true});
window.LStruct={card,vm,open:open_,clear:()=>VCache.keys().filter(k=>k.startsWith('lstruct|')).forEach(VCache.del)};
})();
