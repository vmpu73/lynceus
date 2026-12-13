'use strict';
// Edge 클러스터 배치도: Edge 클러스터 외곽 → 멤버 Edge 카드 → 각 Edge가 실행하는 SR(Tier-0 · VRF · Tier-1 · LB 전용 Tier-1 · L2 bridge) 칩과 서비스 배지.
// 자리: ① 개체 › Edge › 'Edge cluster · HA' 탭 맨 위 ② 개체 트리의 'Edge cluster …' 묶음 행 → 클러스터를 개체처럼 연다(#obj/ecl:…).
// 서버: GET /api/ectopo/<멤버 Edge 개체 ID>(app/ectopo.py, NSX Manager API 읽기만, 열 때만). app.js 는 고치지 않는다:
//  window.detail · window.index 를 감싸 'ecl' 가상 개체를 그리고, 탭 본문 · 트리 묶음 행은 MutationObserver 로 붙인다.
(()=>{
if(typeof window.detail!=='function')return;
const NS='http://www.w3.org/2000/svg',G=()=>window.LynceusGlyph,txt=s=>document.createTextNode(String(s??''));
const SE=(t,a,...k)=>{const e=document.createElementNS(NS,t);for(const q in a||{})if(a[q]!=null)e.setAttribute(q,a[q]);k.flat(3).forEach(c=>c!=null&&e.append(c));return e};
// 게이트웨이 구분 색: 테마 계열 토큰 --s0 … --s7(고정 hex 없음, ux-vision 9-1절)
const PAL=[0,1,2,3,4,5,6,7].map(i=>`var(--s${i})`);
const TYC=t=>t==='Tier-0'?'t0':t==='VRF'?'vrf':t==='L2 bridge'?'br':/one-arm LB/.test(t)?'lb':'t1';
const TYS={t0:'T0',vrf:'VRF',t1:'T1',lb:'T1 LB',br:'Bridge'};
const SVCN={GFW:'Gateway Firewall',NAT:'NAT',LB:'Load balancer',VPN:'VPN',DHCP:'DHCP',DNS:'DNS forwarder',BRIDGE:'L2 bridge'};
const HL={ok:['Up','ok'],warn:['Warning','warn'],bad:['Critical','bad'],maint:['Maintenance','mm'],unk:['Unknown','unk']};
const stC=s=>/^active$/i.test(s)?'a':/^(standby)$/i.test(s)?'s':/^primary$/i.test(s)?'p':/^backup$/i.test(s)?'b':/^unknown$/i.test(s)?'u':'d';
// 배치도 자료는 공용 보관(VCache, app.js)에 Edge 개체 ID 로 둔다: 다시 들어오거나 탭을 오가도 다시 읽지 않고, ↻ 새로 고침일 때만 NSX Manager 를 다시 읽는다(VIEWCACHE-N1)
const VK=id=>VCache.key('ectopo',id),get=(id,force)=>VCache.get(VK(id),()=>{const p0=api('/api/ectopo/'+encodeURIComponent(id));return typeof capWait==='function'?capWait(p0,50):p0},force);      /* QA UX7-N3: 서버 기한 45초 + 여유 */
const lsg=(k,d)=>{try{const v=JSON.parse(localStorage.getItem('ect.'+k));return v==null?d:v}catch{return d}},lss=(k,v)=>{try{localStorage.setItem('ect.'+k,JSON.stringify(v))}catch{}};
const edgeSvg=()=>{const g=G();return SE('svg',{class:'ect-ei',viewBox:'0 0 24 20','aria-hidden':'true'},g?g.edgeIc(1,1):null)};
const rtSvg=k=>{const g=G();return SE('svg',{class:'ect-ri ect-'+k,viewBox:'0 0 18 18','aria-hidden':'true'},g?g.router(9,9,7.6,k==='br'?'g-rphy':''):null)};
const fdSvg=()=>SE('svg',{class:'ect-hi',viewBox:'0 0 16 16','aria-hidden':'true'},SE('path',{d:'M2 4h12v9H2zM2 7h12',fill:'none',stroke:'currentColor','stroke-width':'1.3'}));
const bar=(lab,v,mx,w,b,sub)=>{const c=v==null?'':mx!=null&&b!=null&&mx>=b||v>=b?'d':mx!=null&&w!=null&&mx>=w||v>=w?'w':'';return $('div',{class:'ect-rb',title:`${T(lab)}: ${v==null?'—':v+'%'}${mx!=null?` · ${T('highest core')} ${mx}%`:''}${sub?' · '+sub:''}`},$('span',{class:'ect-rl'},lab),$('span',{class:'ect-rt '+c},$('i',{style:`width:${Math.max(0,Math.min(100,v||0))}%`}),mx!=null?$('b',{style:`left:${Math.max(0,Math.min(100,mx))}%`}):null),$('span',{class:'ect-rv '+(c==='d'?'t-bad':c==='w'?'t-warn':'')},txt(v==null?'—':v+'%')))};
const hb=h=>{const[t,c]=HL[h]||HL.unk;return $('span',{class:'ect-hb ect-h'+c},t)};
const nm=g=>g&&g.name||'';
// 이 Edge가 멈추면: 이유 코드 → [판정 뒤 문장, 설명](서버 app/ectopo.py stop_one), 판정 이름
const whyL=(W,inl)=>W&&W.length?$('span',{class:'mut ect-wy',style:inl?'margin-left:4px':'display:block'},txt(inl?'(':''),W.some(z=>z.lv==='warn')?$('span',{class:'t-warn'},'Needs attention:'):null,W.some(z=>z.lv==='warn')?txt(' '):null,...W.flatMap((z,i)=>[txt((i?' · ':'')+z.edge+': '),...(z.why.length?z.why:['Not healthy']).flatMap((w,j)=>[j?txt(', '):null,$('span',w)])]),txt(inl?')':'')):null;
const STALE=300,STOPV={bad:'Outage',warn:'Failover',ok:'No impact',unknown:'Not checked'};
const STOPK={unread:['HA state not read',"Refresh the placement diagram. If it stays unknown, check the gateway in NSX Manager."],nostb:['No Standby on another Edge','Traffic of this gateway stops until this Edge is back.'],
 stb_bad:['Standby not healthy:','Traffic of this gateway stops until this Edge is back.'],stb_unk:['State of the Edge that takes over not read:','Refresh the placement diagram, then check again.'],
 t0_out:['North-south traffic stops with the Tier-0 above it:','East-west traffic between the segments of this gateway keeps running on the hosts.'],
 noact:['No Edge reports Active for this gateway, so it is not known where it runs.','Check the HA state of the gateway in NSX Manager.'],
 t0_unk:['Not confirmed because the state of the gateway above it is not confirmed:','Check the row of that gateway first. North-south traffic of this gateway depends on it.'],
 unread_lim:['HA state not read',"Search the gateway in the inventory (HA state from the last sync) or check it in NSX Manager. Refresh does not help: it reads the same first 400 gateways again."],unplaced_lim:['HA state not read and no member index in the configuration, so it is not known whether this gateway runs on this Edge.',"Search the gateway in the inventory (HA state from the last sync) or check it in NSX Manager. Refresh does not help: it reads the same first 400 gateways again."],
 act_bad:['Active Edge not healthy:','The gateway may already be down. If this Edge stops too, no Edge can run it.'],act_unk:['State of the Active Edge not read:','Refresh the placement diagram, then check again.'],
 unplaced:['HA state not read and no member index in the configuration, so it is not known whether this gateway runs on this Edge.','Refresh the placement diagram. If it stays unknown, check the gateway in NSX Manager.'],
 noalt:['No other healthy Active Edge','Traffic of this gateway stops until this Edge is back.'],fo:['Fails over to',''],ecmp:['Keeps running on the other Active Edges (fewer ECMP paths):',''],
 br_fo:['The bridge fails over to',''],br_bad:['Backup Edge not healthy:','The bridged segment stops until this Edge is back.'],
 br_pri_bad:['Primary Edge not healthy:','The bridged segment stops until this Edge is back.'],pri_unk:['State of the Primary Edge not read:','Refresh the placement diagram, then check again.'],nopri:['No Primary Edge for this bridge','The bridged segment stops until this Edge is back.'],stays:['Keeps running on','No Standby until this Edge is back.'],idle:['Not running on this Edge. State:','']};

// ── 뷰모델: 서버 자료(/api/ectopo) → {nodes, links, groups, badges, status}. 그리기 층(paint · hl)은 이것만 읽는다(나중에 공통 그림 엔진으로 바꿀 자리)
//  groups: [{id, kind:'edge-cluster'|'failure-domain', label, parent, children:[노드 ID]}]
//  nodes : [{id:'edge:<노드>', kind:'edge', label, group, status:'ok|warn|bad|maint|unk', badges:[…], obj, data}
//           {id:'sr:<lr>@<노드>', kind:'sr', subtype:'t0|vrf|t1|lb|br', label, parent:'edge:<노드>', status:'a|s|p|b|d|u', badges:['GFW',…,'ECMP'], obj, key:<lr>}]
//  links : [{id, from, to, kind:'ha-pair', key:<lr>, style:'dashed'(Active↔Standby)|'solid'(Active↔Active ECMP)}]
//  badges: {<lr>: {color, type, svc}}, status: {health:{…}, skew, sum}
function vm(d){const groups=[],nodes=[],links=[],badges={},cl='ecl:'+d.cluster.id,fds=d.cluster.fds||[];
 d.gws.forEach((g,i)=>badges[g.lr]={color:PAL[i%PAL.length],type:TYC(g.type),svc:g.svc||[],ecmp:!!g.ecmp});
 groups.push({id:cl,kind:'edge-cluster',label:d.cluster.name,parent:null,children:[]});
 if(fds.length>1)fds.forEach(f=>groups.push({id:'fd:'+f,kind:'failure-domain',label:f,parent:cl,children:[]}));
 const gOf=e=>fds.length>1&&e.fdn?'fd:'+e.fdn:cl;
 for(const e of d.edges){const id='edge:'+e.node,gid=gOf(e);(groups.find(z=>z.id===gid)||groups[0]).children.push(id);
  nodes.push({id,kind:'edge',label:e.name,group:gid,status:e.health,badges:[e.etype==='Bare Metal'?'Bare Metal':'VM',e.ff,...(d.skew&&d.skew.node===e.node?['Skewed']:[])].filter(Boolean),obj:e.id||null,data:e});
  for(const s of e.srs){const g=d.gws.find(z=>z.lr===s.lr);if(!g)continue;nodes.push({id:'sr:'+s.lr+'@'+e.node,kind:'sr',subtype:TYC(g.type),label:g.name,parent:id,status:stC(s.state),state:s.state,badges:[...(g.svc||[]).filter(z=>z!=='BRIDGE'),...(g.ecmp&&s.state==='Active'?['ECMP']:[])],obj:s.obj||null,key:s.lr})}}
 for(const g of d.gws){const P=g.place.map(p=>'sr:'+g.lr+'@'+p.node).filter(i=>nodes.some(n=>n.id===i)),A=g.place.filter(p=>p.state==='Active'||p.state==='Primary').map(p=>'sr:'+g.lr+'@'+p.node);
  const src=A[0]||P[0];if(!src)continue;for(const t of P)if(t!==src)links.push({id:src+'>'+t,from:src,to:t,kind:'ha-pair',key:g.lr,style:A.includes(t)?'solid':'dashed'})}
 return{nodes,links,groups,badges,status:{health:d.sum.health,skew:d.skew,sum:d.sum}}}
// ── 배치도 카드
function card(id,opt={}){
 let stopP=null,d=null,V=null,selK=lsg('sel',null),hov=null,q='',actOnly=lsg('act',false),busy=false,more=new Set();
 const el=$('div',{class:'card ect','data-ect':id}),body=$('div',{class:'ect-body'}),st=$('span',{class:'mut ect-rd'}),at=$('span',{class:'mut ect-at'});
 const qi=$('input',{'data-noenter':true,type:'search',placeholder:'Filter gateways',class:'ect-q','aria-label':'Filter gateways',oninput:()=>{q=qi.value.trim().toLowerCase();paint()}});
 const ao=$('input',{type:'checkbox',style:'min-height:0;width:auto',checked:actOnly,onchange:()=>{actOnly=ao.checked;lss('act',actOnly);paint()}});
 const rb=typeof ibtn==='function'?ibtn('ibRef','Refresh',()=>load(true)):$('button',{class:'s',onclick:()=>load(true)},'Refresh');
 const mb=opt.me?$('button',{type:'button',class:'s ect-stopb',disabled:true,title:'Which gateways stop and which fail over to another Edge if this Edge stops. Uses the HA state already read for this diagram',onclick:()=>{const e=d&&d.edges.find(z=>z.id===id);if(e)stopDlg(e)}},'If this Edge stops'):null;
 el.append($('div',{class:'row ect-hd'},$('h2',{class:'grow',style:'margin:0'},'Placement diagram'),st,at,mb,rb),
   // 그림 내보내기 · 확대 · 최대화는 그림 칸 위 엔진 도구줄(LTopo)에 있다
  $('p',{class:'mut',style:'margin:2px 0 10px'},'Which Edge runs each gateway service router (SR) and its services, read from NSX Manager. Select an Edge or a gateway to see its details. Drag an Edge or a gateway to Health Check, a board or another screen.'),
  $('div',{class:'row ect-flt'},qi,$('label',{class:'row',style:'gap:6px'},ao,$('span','Active only'))),body);
 const gw=lr=>d&&d.gws.find(g=>g.lr===lr),ed=n=>d&&d.edges.find(e=>e.node===n);
 const col=lr=>V&&V.badges[lr]?V.badges[lr].color:PAL[0];
 const vis=g=>!q||g.name.toLowerCase().includes(q)||g.type.toLowerCase().includes(q)||(g.svc||[]).some(s=>s.toLowerCase()===q);
 const dragA=(o)=>o&&idx[o]?{draggable:'true',ondragstart:e=>{e.stopPropagation();dragO=[idx[o]];e.dataTransfer.effectAllowed='copy';e.dataTransfer.setData('text/plain',idx[o].name);const b=$('div',{class:'dgi'},txt(typeof fname==='function'?fname(idx[o]):idx[o].name));document.body.append(b);e.dataTransfer.setDragImage(b,-8,-8);setTimeout(()=>b.remove(),0)}}:{};
 function chip(s,e){const g=gw(s.lr);if(!g)return null;const k=TYC(g.type),sc=stC(s.state),ec=g.ecmp&&s.state==='Active';
  return $('button',{type:'button','data-id':'sr:'+g.lr+'@'+e.node,class:`ect-ch ect-${k} ect-s${sc}`+(selK===('g:'+g.lr)?' on':''),style:`--pc:${col(g.lr)}`,'data-lr':g.lr,'data-st':sc,title:`${g.name} · ${T(g.type)} · ${s.state}${ec?' · ECMP':''}`,
   ...dragA(s.obj),onmouseenter:()=>{hov=g.lr;hl()},onmouseleave:()=>{hov=null;hl()},onfocus:()=>{hov=g.lr;hl()},onblur:()=>{hov=null;hl()},onclick:ev=>{ev.stopPropagation();pick('g:'+g.lr)}},
   rtSvg(k),$('span',{class:'ect-cn'},txt(g.name)),$('em',{class:'ect-ty'},TYS[k]),ec?$('em',{class:'ect-ecmp'},'ECMP'):null,spm(g,s,e)?$('em',{class:'ect-spm',title:T('Single point of failure: fewer than two healthy Edges can run this gateway')},'SPOF'):null,
   (()=>{const S=(g.svc||[]).filter(z=>z!=='BRIDGE'),mx=d.edges.length>6||ec?2:4,L=S.length>mx?S.slice(0,mx-1):S;return S.length?$('span',{class:'ect-sv'},L.map(z=>$('i',{class:'ect-b ect-b'+z.toLowerCase(),title:T(SVCN[z])},z==='GFW'?'FW':z)),S.length>L.length?$('i',{class:'ect-b ect-bmore',title:S.slice(L.length).map(z=>T(SVCN[z])).join(', ')},txt('+'+(S.length-L.length))):null):null})(),
   $('span',{class:'ect-dot'},sc==='a'?'A':sc==='s'?'S':sc==='p'?'P':sc==='b'?'B':sc==='u'?'?':'D'))}
 function legend(){const k=(cls,t)=>$('span',{class:'ect-lg'},$('i',{class:cls}),$('span',t));
  return $('div',{class:'ect-leg'},k('ect-ls ect-sa',txt('Active')),k('ect-ls ect-ss',txt('Standby')),k('ect-ls ect-sd',txt('Down')),k('ect-ls ect-sp','Bridge primary'),$('span',{class:'ect-lg'},$('em',{class:'ect-ecmp'},'ECMP'),$('span','Active-Active Tier-0')),
   $('span',{class:'ect-lg'},rtSvg('t0'),$('span','Tier-0')),$('span',{class:'ect-lg'},rtSvg('vrf'),$('span','VRF')),$('span',{class:'ect-lg'},rtSvg('t1'),$('span','Tier-1')),$('span',{class:'ect-lg'},rtSvg('lb'),$('span','Tier-1 for a load balancer only')),
   ...['GFW','NAT','LB','VPN','DHCP','DNS'].map(z=>$('span',{class:'ect-lg'},$('i',{class:'ect-b ect-b'+z.toLowerCase()},z==='GFW'?'FW':z),$('span',SVCN[z]))),
   $('span',{class:'ect-lg'},$('i',{class:'ect-lc'}),$('span','Same gateway on two Edges (line on hover)')))}
 // 그리기: 공통 그림 엔진 LTopo(layout 'bands', ux-vision 9-1절). 띠 = Edge 클러스터(또는 Failure domain), 열 = Edge,
 //  열 맨 위 = Edge 노드(상태 · 자원 막대 · 호스트), 그 아래 = SR 노드(게이트웨이 색 띠 · 종류 · 상태 · 서비스). 같은 게이트웨이 SR 끼리는 짝(peer)이라
 //  마우스를 올리거나 고르면 함께 밝아지고 Active ↔ Standby 선이 보인다. 그림이 SVG 한 장이라 PNG · JPEG · SVG 내보내기가 모두 된다
 const SRST={a:'ok',p:'ok',s:'idle',b:'idle',u:'unk',d:'bad'},RIC={t0:'t0',vrf:'vrf',t1:'t1',lb:'lb',br:'br'};
 let TV=null,quiet=false;const host=$('div',{class:'ect-dia'});
 // wed-scope SPOF 표시(배치도 칩과 같은 조건): 이 Edge 의 Active · Primary · Backup SR 중 단일 장애점인 게이트웨이
 const spm=(g,s,e)=>g.spof===true&&/^(Active|Primary|Backup)$/.test(s.state)&&!(g.spof_why||[]).some(w=>w.edge===e.name&&w.lv!=='unk')&&(s.state!=='Backup'||(g.spof_why||[]).length);
 const barSt=(v,mx,w,b)=>v==null?'ok':mx!=null&&b!=null&&mx>=b||v>=b?'bad':mx!=null&&w!=null&&mx>=w||v>=w?'warn':'ok';
 function topo(){const n=d.edges.length,small=n>6,fds=V.groups.filter(z=>z.kind==='failure-domain'),eOf=gid=>V.groups.find(z=>z.id===gid).children.map(i=>V.nodes.find(z=>z.id===i).data),th=d.th;
  const hb_=['ok','warn','bad','maint','unk'].filter(h=>d.sum.health[h]).map(h=>({t:`${T(HL[h][0])} ${d.sum.health[h]}`,st:h})).concat([{t:`T0 ${d.sum.t0} · T1 ${d.sum.t1}`,st:'idle'}],d.sum.aa?[{t:`ECMP ${d.sum.aa}`,st:'gen'}]:[]);
  const B=fds.length?[...fds.map(f=>({id:f.id,label:`${T('Failure domain')} ${f.label}`,sub:d.cluster.fd_rule?T('Active and Standby are placed in different failure domains'):'',icon:'fd',E:eOf(f.id)})),...(V.groups[0].children.length?[{id:V.groups[0].id,label:d.cluster.name,icon:'edge',E:eOf(V.groups[0].id)}]:[])]
   :[{id:V.groups[0].id,label:d.cluster.name,sub:`${T('Edge cluster')} · ${d.cluster.type?T(d.cluster.type)+' · ':''}${n} ${T('Edges')}`,icon:'edge',badges:hb_,E:eOf(V.groups[0].id)}];
  const groups=[],nodes=[],links=[];
  for(const b of B){groups.push({id:b.id,label:b.label,sub:b.sub||'',icon:b.icon,badges:b.badges,cols:b.E.map(()=>({w:1,min:small?230:260})),wrap:true,gap:18});
   b.E.forEach((e,c)=>{const tags=[[e.etype==='Bare Metal'?'Bare Metal':'VM',e.ff].filter(Boolean).join(' · ')];
    nodes.push({id:'edge:'+e.node,group:b.id,col:c,row:0,label:e.name,sub:'#'+(e.idx??'?')+(e.ip?' · '+e.ip:''),icon:'edge',st:e.health||'unk',go:e.id&&idx[e.id]?e.id:null,mask:'Edge',
     badges:[{t:T((HL[e.health]||HL.unk)[0]),st:e.health||'unk'}],
     pills:[...(e.n_active==null?[{t:`${T('Gateways not read')}: ${e.ha_unread}`,st:'unk',tip:T('HA state not read')}]:[]),{t:tags[0],st:'idle'},...(e.vcpu?[{t:`${e.vcpu} vCPU${e.ram_mb?' · '+Math.round(e.ram_mb/1024)+' GB':''}`,st:'idle'}]:[]),...(e.as_active&&d.skew&&d.skew.node===e.node?[{t:T('Skewed'),st:'warn',tip:T('Most Active-Standby gateways are Active on this Edge')}]:[])],
     rows:[{k:T('Host'),v:e.host?e.host.name+(e.host.cluster&&!small?' · '+e.host.cluster:''):e.etype==='Bare Metal'?'Bare Metal':T('Host not found in the inventory')}],
     bars:[{label:'DPDK',v:e.dp,mark:e.dpx,st:barSt(e.dp,e.dpx,th.dp[0],th.dp[1]),tip:`DPDK: ${e.dp??'—'}%${e.dpx!=null?` · ${T('highest core')} ${e.dpx}%`:''}`},{label:T('Service'),v:e.sv,mark:e.svx,st:barSt(e.sv,e.svx,th.sv[0],th.sv[1]),tip:`${T('Service')}: ${e.sv??'—'}%${e.svx!=null?` · ${T('highest core')} ${e.svx}%`:''}`},{label:T('Memory'),v:e.mem,st:barSt(e.mem,null,th.mem[0],th.mem[1])}],
     foot:e.n_active==null?`${T('Unknown')} — ${T('Active')} · — ${T('Standby')} · ${T('Gateways not read')}: ${e.ha_unread}`:`${e.n_active} ${T('Active')} · ${e.n_standby} ${T('Standby')}${e.tun&&e.tun.up!=null?` · TEP ${e.tun.up}↑${e.tun.down?' '+e.tun.down+'↓':''}`:''}`,      // int CD2-N3: HA 상태를 읽지 못한 Edge 는 0/0 이 아니라 '알 수 없음 — Active · — Standby · Gateways not read: N'
     tip:[[T('Form factor'),tags[0]],[T('Management IP'),e.ip||'-'],[T('Host'),e.host?[e.host.name,e.host.cluster,e.host.vc&&'vCenter '+e.host.vc].filter(Boolean).join(' · '):'-'],[T('Version'),e.version||'-']]});
    const srs=e.srs.filter(s=>{const g=gw(s.lr);return g&&vis(g)&&(!actOnly||s.state==='Active'||s.state==='Primary')}),lim=small?8:12,all=more.has(e.node),L=all?srs:srs.slice(0,lim);
    for(const s of L){const g=gw(s.lr),k=TYC(g.type),sc=stC(s.state),ec=g.ecmp&&s.state==='Active',S_=(g.svc||[]).filter(z=>z!=='BRIDGE');
     nodes.push({id:'sr:'+g.lr+'@'+e.node,group:b.id,col:c,row:1,label:g.name,icon:RIC[k],accent:col(g.lr),st:s.st==='bad'?'bad':s.st==='warn'&&SRST[sc]!=='idle'?'warn':SRST[sc],peer:g.lr,go:s.obj&&idx[s.obj]?s.obj:null,srst:sc,
      badges:[{t:TYS[k],st:'ac'},{t:s.state,st:SRST[sc]==='idle'?'idle':SRST[sc]},...(s.st?[{t:T(String(s.why||'Problem').replace(/ \(.*$/,'')),st:s.st,tip:T(s.why||'')}]:[]),...(ec?[{t:'ECMP',st:'gen'}]:[]),...(spm(g,s,e)?[{t:'SPOF',st:'warn',tip:T('Single point of failure: fewer than two healthy Edges can run this gateway')}]:[]),...S_.map(z=>({t:z==='GFW'?'FW':z,st:'info',tip:T(SVCN[z])}))],
      spof:spm(g,s,e)?1:0,tip:[[T('Type'),T(g.type)],[T('State'),s.state],...(S_.length?[[T('Services'),S_.map(z=>T(SVCN[z])).join(', ')]]:[]),...(ec?[['ECMP',T('Active-Active Tier-0')]]:[])]})}
    if(srs.length>lim)nodes.push({id:'more:'+e.node,group:b.id,col:c,row:1,more:1,of:e.node,label:all?T('Show less'):`+${srs.length-lim} ${T('more')}`});
    if(!srs.length)nodes.push({id:'none:'+e.node,group:b.id,col:c,row:1,label:'',sub:T(e.srs.length?'No gateway matches the filter':'No gateway runs on this Edge'),st:'off',cls:'tp-dim'})})}
  for(const l of V.links)links.push({a:l.from,b:l.to,st:l.style==='solid'?'ok':'idle',style:l.style==='solid'?'solid':'dash',hover:true,peer:l.key,color:col(l.key),w:2.4,kind:'ha',chain:false});
  return{groups,nodes,links,meta:{title:T('Placement diagram'),target:d.cluster.name,t:d.t||Math.round(Date.now()/1000),legend:[{st:'ok',label:'Active'},{style:'dash',lst:'idle',label:'Standby (line from Active, shown on hover)'},{st:'bad',label:'Down'},{st:'warn',label:'Warning'},{st:'maint',label:'Maintenance'},{icon:'t0',label:'Tier-0'},{icon:'t1',label:'Tier-1'}]}}}
 const selId=()=>!selK?null:selK.startsWith('e:')?'edge:'+selK.slice(2):(()=>{const g=gw(selK.slice(2)),p=g&&(g.place.find(p=>p.state==='Active'||p.state==='Primary')||g.place[0]);return p?'sr:'+g.lr+'@'+p.node:null})();
 function paint(){if(!d)return;V=vm(d);const n=d.edges.length,fds=V.groups.filter(z=>z.kind==='failure-domain');
  const clh=fds.length?$('div',{class:'ect-clh'},edgeSvg(),$('b',txt(d.cluster.name)),$('span',{class:'mut'},txt(`${T('Edge cluster')} · ${d.cluster.type?T(d.cluster.type)+' · ':''}${n} ${T('Edges')}`)),
    $('span',{class:'grow'}),...['ok','warn','bad','maint','unk'].filter(h=>d.sum.health[h]).map(h=>$('span',{class:'ect-cnt'},hb(h),txt(' '+d.sum.health[h]))),
    $('span',{class:'ect-cnt mut'},txt(`T0 ${d.sum.t0} · T1 ${d.sum.t1}`)),d.sum.aa?$('span',{class:'ect-cnt'},$('em',{class:'ect-ecmp'},'ECMP'),txt(' '+d.sum.aa)):null):null;
  if(!TV&&window.LTopo){TV=LTopo.create(host,{layout:'bands',fit:'page',lineage:'direct',minimap:false,screen:'edge-placement',label:T('Placement diagram'),
    onSelect:x=>{if(quiet||!x)return;if(x.id.startsWith('edge:'))pick('e:'+x.id.slice(5));else if(x.peer)pick('g:'+x.peer)},onBlank:()=>{if(!quiet&&selK)pick(null)},
    onMore:x=>{more.has(x.of)?more.delete(x.of):more.add(x.of);paint()},hint:x=>x.more?'Select to show or hide':x.peer||x.id.startsWith('edge:')?(x.go?'Select for details · drag to a board or check':'Select for details'):null})}
  if(TV){const m=topo(),first=!TV._set;TV.set(m,first?undefined:{keep:true});TV._set=1;quiet=true;try{TV.select(selId())}finally{quiet=false}}
  const pn=panel(),wrap=$('div',{class:'ect-wrap'+(pn?' pn':'')},$('div',{class:'ect-dw'},clh,host),pn);
  const SP=d.gws.filter(g=>g.spof===true),SU=d.gws.filter(g=>g.spof==null),SUG=[...SU.reduce((m,g)=>{const e=g.spof_unk_e||[],k=(g.spof_unk||'Not confirmed')+'|'+e.join(',')+'|'+(g.spof_unk_k||'refresh');if(!m.has(k))m.set(k,{why:g.spof_unk||'Not confirmed',e,k:g.spof_unk_k||'refresh',g:[]});m.get(k).g.push(g);return m},new Map()).values()],SUK={lim:'Search the gateway in the inventory (HA state from the last sync) or check it in NSX Manager. Refresh does not help: it reads the same first 400 gateways again.',nsx:'Check the HA state of these gateways and the state of the named Edges in NSX Manager. Refresh reads the same values again.',refresh:'Refresh the placement diagram. If it stays unknown, check the state of the named Edges in NSX Manager.'},HU=d.ha_unread||d.unread||[],HD=HU.filter(g=>!g.placed).length,HL_=HU.some(g=>g.lim);      // wed-scope: 단일 장애점(SPOF) · 확인하지 못함 · 읽지 못한 게이트웨이 알림은 그림 위에 그대로
  body.replaceChildren(...(d.notes||[]).map(t=>$('p',{class:'t-warn',style:'margin:0 0 8px'},t)),HU.length?$('p',{class:'t-warn ect-unr',style:'margin:0 0 8px'},txt(HU.length),$('span',HU.length===1?' gateway could not be read':' gateways could not be read'),txt(': '+HU.slice(0,10).map(g=>g.name).join(', ')+(HU.length>10?' +'+(HU.length-10):'')+' · '),HD?$('span',$('span','Not drawn because it is not known which Edge runs them:'),txt(' '+HD+' · ')):null,$('span','Reason:'),txt(' '),$('span',HU[0].why),txt('. '),$('span','To do:'),txt(' '),$('span',HL_?'Search the gateway in the inventory (HA state from the last sync) or check it in NSX Manager. Refresh does not help: it reads the same first 400 gateways again.':'Refresh the placement diagram. If it stays unknown, check the gateway in NSX Manager.')):null,
   SU.length?$('div',{class:'bar info ect-spu',role:'note'},$('div',$('b','Single point of failure not confirmed'),txt(` ${SU.length} · `),$('span','For these gateways it is not known whether another Edge can take over, so they are not counted as single points of failure.'),
    ...SUG.map(z=>$('span',{class:'ect-sug',style:'display:block;margin-top:4px'},$('span','Reason:'),txt(' '),$('span',z.why),z.e.length?txt(': '+z.e.join(', ')):null,txt(' · '),...z.g.slice(0,10).map((g,i)=>[i?txt(', '):null,$('button',{type:'button',class:'l',onclick:()=>pick('g:'+g.lr)},txt(g.name))]).flat(),z.g.length>10?txt(' +'+(z.g.length-10)):null,txt('. '),$('span','To do:'),txt(' '),$('span',z.k==='nsx'&&!z.e.length?'Check the HA state of these gateways in NSX Manager. Refresh reads the same values again.':SUK[z.k]||SUK.refresh))))):null,
   SP.length?$('div',{class:'bar warn ect-spb',role:'note'},$('div',$('b','Single point of failure'),txt(` ${SP.length} · `),$('span','Fewer than two healthy Edges can run these gateways (the reason is next to each name). If that Edge stops, their traffic stops.'),txt(' '),$('span',{class:'ect-spl'},SP.map(g=>$('span',$('button',{type:'button',class:'l',onclick:()=>pick('g:'+g.lr)},txt(g.name)),whyL(g.spof_why,1)))))):null,d.skew?$('div',{class:'bar ect-skb'},$('span',`Placement skew (info): ${d.skew.edge} is Active for ${d.skew.n} / ${d.skew.of} Active-Standby gateways (even share ${d.skew.fair}).`),txt(' '),$('span','Traffic of these gateways goes through one Edge. Placement follows the Edge cluster member order and failovers; NSX does not move gateways back on its own in non-preemptive mode.')):null,
   wrap,legend());
  requestAnimationFrame(()=>{const w=body.clientWidth;wrap.classList.toggle('pnb',!!pn&&w<980)})}
 function hl(){}
 function pick(k){selK=selK===k?null:k;lss('sel',selK);paint();const p=body.querySelector('.ect-pn');if(p&&body.querySelector('.ect-wrap.pnb'))p.scrollIntoView({block:'nearest'})}
 const kv=(k,v)=>v==null||v===''||v===false?null:$('div',{class:'ect-kv'},$('span',{class:'mut'},k),$('span',v&&v.nodeType?v:txt(v)));
 const linkB=(t,fn,ti)=>$('button',{type:'button',class:'s',title:ti||t,onclick:fn},t);
 function panel(){if(!selK||!d)return null;const[kind,key]=[selK.slice(0,1),selK.slice(2)],X=$('button',{type:'button',class:'ect-x',title:'Close details','aria-label':'Close details',onclick:()=>pick(null)},'×');
  if(kind==='e'){const e=ed(key);if(!e){selK=null;return null}const fo=window.EdgeFO&&typeof EdgeFO.open==='function'&&EdgeFO.ok()&&e.id;
   const gl=st=>{const L=e.srs.filter(s=>s.state===st);return L.length?$('div',{class:'ect-pl'},$('div',{class:'mut'},txt(`${st} · ${L.length}`)),$('div',{class:'ect-srs'},L.map(s=>chip(s,e)))):null};
   return $('aside',{class:'ect-pn'},$('div',{class:'ect-ph'},edgeSvg(),$('b',txt(e.name)),hb(e.health),X),
    e.why&&e.why.length?$('ul',{class:'ect-why'},e.why.map(w=>$('li',w))):null,
    kv('Form factor',[e.etype==='Bare Metal'?'Bare Metal':'Edge VM',e.ff,e.vcpu?e.vcpu+' vCPU':'',e.ram_mb?Math.round(e.ram_mb/1024)+' GB':''].filter(Boolean).join(' · ')),
    kv('Management IP',e.ip),kv('Member index',e.idx==null?'':String(e.idx)),kv('Host',e.host?[e.host.name,e.host.cluster,e.host.vc&&'vCenter '+e.host.vc].filter(Boolean).join(' · '):''),kv('Failure domain',e.fdn),kv('Version',e.version),
    kv('Manager · Controller',[e.mgmt&&'Manager '+e.mgmt.toLowerCase(),e.ctrl&&'Controller '+e.ctrl.toLowerCase()].filter(Boolean).join(' · ')),
    kv('TEP',e.tep&&e.tep.join(', ')),kv('Tunnels',e.tun&&e.tun.up!=null?`${e.tun.up} up · ${e.tun.down||0} down`:''),kv('BFD',e.bfd&&e.bfd.up!=null?`${e.bfd.up} up · ${e.bfd.down||0} down · ${e.bfd.init||0} init`:''),kv('Physical ports',e.pnic&&e.pnic.up!=null?`${e.pnic.up} up · ${e.pnic.down||0} down`:''),
    $('div',{class:'ect-res ect-res2',title:T('Average of the cores, the mark is the busiest core. NSX Manager updates these about once a minute.')},bar('DPDK',e.dp,e.dpx,d.th.dp[0],d.th.dp[1]),bar('Service',e.sv,e.svx,d.th.sv[0],d.th.sv[1]),bar('Memory',e.mem,null,d.th.mem[0],d.th.mem[1]),e.dpmem!=null?bar('Datapath memory',e.dpmem,e.pool,85,95,e.pooln):null,e.lbpool&&e.lbpool.pct!=null?bar('LB pool',e.lbpool.pct,null,80,95):null),
    gl('Active'),gl('Standby'),gl('Primary'),gl('Backup'),gl('Down'),
    $('div',{class:'row ect-pa'},e.id&&idx[e.id]?linkB('Open object',()=>goObj(e.id,'live'),'Open this Edge in Object Browser'):null,e.id&&idx[e.id]?linkB('Gateways · HA',()=>goObj(e.id,'gw')):null,
     e.id&&idx[e.id]?linkB('Add to Health Check',()=>{if(!hlSel.includes(e.id))hlSel.push(e.id);toastOk(`${T('Added to Health Check')}: ${e.name}`)},'Add this Edge to the Health Check list'):null,linkB('If this Edge stops',()=>stopDlg(e),'Which gateways stop and which fail over to another Edge if this Edge stops'),fo?linkB('Failover analysis',()=>EdgeFO.open(e.id)):null))}
  const g=gw(key);if(!g){selK=null;return null}const k=TYC(g.type),act=g.place.filter(p=>p.state==='Active'),ao=act.find(p=>p.obj&&idx[p.obj])||g.place.find(p=>p.obj&&idx[p.obj]),fo=window.EdgeFO&&typeof EdgeFO.open==='function'&&EdgeFO.ok()&&act[0]&&(ed(act[0].node)||{}).id;
  return $('aside',{class:'ect-pn'},$('div',{class:'ect-ph'},rtSvg(k),$('b',txt(g.name)),$('span',{class:'ect-tg'},g.type),X),
   g.warn?$('p',{class:'t-bad',style:'margin:4px 0'},g.warn):null,g.err?$('p',{class:'t-bad',style:'margin:4px 0'},txt(g.err)):null,
   kv('HA mode',g.ha_mode?$('span',T(g.ha_mode),g.ecmp?$('em',{class:'ect-ecmp',style:'margin-left:6px'},'ECMP'):null):''),g.ecmp?$('p',{class:'mut',style:'margin:4px 0'},'ECMP: by default the distributed router chooses the Active Tier-0 Edge by a hash of the source and destination IP only (2-tuple). Ports are not used unless 5-tuple hashing is set through the API, which only Enhanced Data Path hosts support. Large flows between the same two addresses all go to one Edge, so one Edge can be saturated while the others are idle. This is not a fault of that Edge'):null,kv('Failover mode',g.failover?T(g.failover):''),kv('Preferred Edge',g.pref),kv('Connected to',g.parent),kv('LB size',g.lbsize?T(g.lbsize):''),kv('Policy path',g.path?$('code',{class:'ect-code'},txt(g.path)):''),
   $('div',{class:'ect-pl'},$('div',{class:'mut'},'HA placement'),$('table',{class:'ect-pt'},$('tbody',g.place.map(p=>{const e=ed(p.node);return $('tr',$('td',e?$('button',{type:'button',class:'l',onclick:()=>pick('e:'+p.node)},txt(p.edge)):txt(p.edge)),$('td',$('span',{class:'ect-st ect-s'+stC(p.state)},txt(p.state))),$('td',p.obj&&idx[p.obj]?$('button',{type:'button',class:'l',title:T('Open this service router in Object Browser'),onclick:()=>goObj(p.obj,'live')},'Open'):''))})))),
   $('div',{class:'ect-pl'},$('div',{class:'mut'},'Services'),(g.svc_text||[]).length?$('ul',{class:'ect-why ect-svl'},g.svc_text.map(s=>$('li',s))):$('p',{class:'mut'},'No services')),
   $('div',{class:'row ect-pa'},ao?linkB('Open object',()=>goObj(ao.obj,'live'),'Open the service router on the Active Edge'):null,ao&&g.type!=='L2 bridge'?linkB('Routes',()=>goObj(ao.obj,'rt'),'Route table of this gateway on that Edge'):null,ao&&/^(Tier-0|VRF)$/.test(g.type)?linkB('BGP',()=>goObj(ao.obj,'bgp')):null,
    window.LStruct&&g.path&&g.type!=='L2 bridge'?linkB('Structure',()=>LStruct.open(g.path,g.name,d&&d.inst)):null,fo?linkB('Failover analysis',()=>EdgeFO.open(ed(act[0].node).id)):null))}
 // 이 Edge가 멈추면: 서버가 배치도 자료로 만든 e.stop(장비 호출 없음)을 보여 준다. HA 상태를 읽은 지 오래되었으면 단정하지 않고 '확인하지 못함'
 // WED-09: 창을 열어 둔 동안 15초마다 다시 판정(장비 호출 없음 — 받은 자료의 나이만 다시 잰다), 배치도를 새로 읽으면 바로 다시 그린다. 나이는 브라우저가 자료를 받은 시각 기준(서버 · 브라우저 시계 차이와 무관)
 function stopDlg(e0){if(!d)return;const node=e0.node,wr=$('div',{class:'ect-stw'});let D=null;
  const content=()=>{const e=(d.edges||[]).find(z=>z.node===node)||e0,age=Math.max(0,Date.now()/1e3-(d._rx||d.t)),lim=d.stale_s||STALE,old=age>lim,R=e.stop||[],sp_=typeof KO!=='undefined'&&KO?'':' ',ago=age<90?`${Math.round(age)}${sp_}${T('s ago')}`:`${Math.round(age/60)}${sp_}${T('min ago')}`;
  const UK=new Set(['unread','unread_lim','unplaced','unplaced_lim']),UR=R.filter(r=>UK.has(r.k)),URL=UR.some(r=>/_lim$/.test(r.k)),V=r=>old?'unknown':r.v,cnt=k=>R.filter(r=>V(r)===k).length,nm=L=>L&&L.length?txt(' '+L.join(', ')):null,qv=x=>window.LSearch&&LSearch.qv?LSearch.qv(x):x;
  const runQ=q=>{D.close();if(window.LSearch)LSearch.run(q)},STL=d.stale?'Check the NSX Manager connection (the NSX account in Integrations), then refresh the placement diagram.':'Refresh the placement diagram, then check again.';
  const what=r=>{if(old)return $('span',{class:'ect-unk'},$('b','Not checked'),txt(' · '),$('span','Reason:'),txt(' '),$('span','the HA state was read'),txt(' '+ago+'. '),$('span','To do:'),txt(' '),$('span',STL));
   const k=STOPK[r.k]||STOPK.unread;return $('span',$('span',k[0]),nm(r.k==='idle'?[r.here]:r.to),whyL(r.why),r.err?$('span',{class:'mut',style:'display:block'},$('span','Reason:'),txt(' '),$('span',r.err)):null,k[1]?$('span',{class:'mut',style:'display:block'},k[1]):null,r.cfg?$('span',{class:'mut',style:'display:block'},'Primary and Backup follow the Edge order in the bridge profile. Which Edge forwards now is shown only on the Edge CLI.'):null,
   r.own?$('span',{class:'mut',style:'display:block'},$('span','This gateway itself:'),txt(' '),$('span',STOPV[r.own.v]),r.own.to&&r.own.to.length?txt(' ('+r.own.to.join(', ')+')'):null):null,
   r.kids&&r.kids.length?$('span',{class:'t-bad',style:'display:block'},$('span','Gateways connected to this Tier-0 also lose north-south traffic:'),txt(` ${r.kids.length} · ${r.kids.slice(0,8).join(', ')}${r.kids.length>8?' +'+(r.kids.length-8):''}`)):null)};
  const rows=R.map(r=>[badge(V(r)==='unknown'?'unk':V(r),STOPV[V(r)]),$('span',$('b',txt(r.name)),$('small',{class:'mut',style:'display:block'},T(r.type))),$('span',{class:'ect-st ect-s'+stC(r.here)},txt(r.here)),what(r),
   /_lim$/.test(r.k)&&/^Tier-[01]/.test(r.type)&&window.LSearch?$('button',{type:'button',class:'s',title:T('Search this gateway in the inventory (HA state from the last sync)'),onclick:()=>runQ((/^Tier-0/.test(r.type)?'t0':'t1')+' where name = '+qv(r.name))},'Search'):r.kids&&r.kids.length&&window.LSearch?$('button',{type:'button',class:'s',title:T('Search the Tier-1 gateways connected to this Tier-0 (inventory sync)'),onclick:()=>runQ('t1 where t0 = '+qv(r.name))},'Tier-1s'):r.lb&&window.LSearch?$('button',{type:'button',class:'s',title:T('Search the virtual servers (VIPs) of this gateway'),onclick:()=>runQ('lb where gateway = '+qv(r.name))},'VIPs'):'']);
  return [$('p',{class:'mut',style:'margin:0 0 8px'},$('span','HA state read at'),txt(' '+stamp(d.t*1e3)+' ('+ago+') · '),$('span',d.stale?'Last read (NSX Manager)':'NSX Manager'),txt(' · '),$('span','Uses the state already read for the placement diagram. Nothing is read from the devices.')),
   old?$('div',{class:'bar info ect-old',role:'note'},$('div',$('b','Not checked'),txt(' · '),$('span','Reason:'),txt(' '),$('span',`The HA state is older than ${Math.round(lim/60)} minutes, so the result is not judged.`),txt(' '),$('span','To do:'),txt(' '),$('span',STL),txt(' '),rfB())):null,
   d.stale&&!old?$('div',{class:'bar warn ect-stl',role:'note'},$('div',$('b','Last values read'),txt(' · '),$('span','NSX Manager cannot be read now. The results below use the HA state read at the time shown above, not the current state.'),txt(' '),$('span','To do:'),txt(' '),$('span',STL))):null,
   UR.length?$('div',{class:'bar warn ect-unr',role:'note'},$('span',$('b',txt(UR.length)),$('b',UR.length===1?' gateway could not be read':' gateways could not be read'),txt(': '+UR.slice(0,10).map(g=>g.name).join(', ')+(UR.length>10?' +'+(UR.length-10):'')+' · '),$('span','Reason:'),txt(' '),$('span',UR[0].err),txt('. '),$('span','To do:'),txt(' '),$('span',URL?'Search the gateway in the inventory (HA state from the last sync) or check it in NSX Manager. Refresh does not help: it reads the same first 400 gateways again.':'Refresh the placement diagram. If it stays unknown, check the gateway in NSX Manager.'))):null,
   $('p',{class:'row',style:'gap:12px;margin:4px 0 10px;flex-wrap:wrap'},...['bad','warn','ok','unknown'].map(k=>$('span',badge(k==='unknown'?'unk':k,STOPV[k]),txt(' '+cnt(k))))),
   R.length?table(['Result','Gateway','On this Edge','If this Edge stops',''],rows,[],{noexp:true,empty:UR.length?'Not checked':'No gateway runs on this Edge'}):$('p',{class:'mut'},UR.length?'Not checked':'No gateway runs on this Edge'),
   $('p',{class:'mut',style:'font-size:12.5px;margin:8px 0 0'},'Outage: no healthy Standby on another Edge. Failover: the Standby on the named Edge takes over; traffic pauses while it does. The result follows the HA placement in NSX; it does not check the capacity of the Edge that takes over.'),
   $('div',{class:'row',style:'gap:8px;margin-top:12px'},window.LSearch?$('button',{type:'button',class:'s',title:T('Search the virtual servers (VIPs) whose load balancer is Active on this Edge (inventory sync)'),onclick:()=>runQ('lb where active edge = '+qv(e.name))},'VIPs Active on this Edge'):null,$('span',{class:'grow'}),rfB(),$('button',{type:'button',onclick:()=>D.close()},'Close'))]};
  const rfB=()=>$('button',{type:'button',class:'s ect-strf',title:T('Read the placement diagram from NSX Manager again and judge again'),onclick:async ev=>{ev.target.disabled=true;await load(true);paintS()}},'Refresh');
  const paintS=()=>{if(D&&D.isConnected)wr.replaceChildren(...content().filter(z=>z!=null))};
  D=modal(T('If this Edge stops')+' · '+e0.name,wr);paintS();stopP=paintS;const iv=setInterval(()=>{if(!D.isConnected||!D.open){clearInterval(iv);if(stopP===paintS)stopP=null;return}paintS()},15000);
  D.addEventListener('close',()=>{clearInterval(iv);if(stopP===paintS)stopP=null});D.classList.add('wide','ect-stop');return D}
 async function load(force){if(busy)return;busy=true;rb.disabled=true;if(!d)body.replaceChildren(typeof loadBox==='function'?loadBox('Reading the Edge cluster from NSX Manager',1):$('p',{class:'mut'},'Loading'));
  try{const r=opt.data?{d:opt.data}:await get(id,force);d=r.d;if(d.link_t&&window.treeState)treeState();if(!opt.data&&!d._rx)d._rx=Date.now()/1e3-(+d.age_s||0);st.textContent=`${T('Read from')} ${T(d.src||'NSX Manager')} ·`;asOf(at,d.t?d.t*1e3:r.t,r.cached);if(mb)mb.disabled=!d.edges.some(z=>z.id===id);paint();if(stopP)stopP()}catch(e){body.replaceChildren(err(e))}busy=false;rb.disabled=false}
 let rz=0;const ro=new ResizeObserver(()=>{if(!el.isConnected){ro.disconnect();return}cancelAnimationFrame(rz);rz=requestAnimationFrame(()=>{const w=body.clientWidth,wr=body.querySelector('.ect-wrap');if(wr)wr.classList.toggle('pnb',wr.classList.contains('pn')&&w<980);hl()})});ro.observe(el);
 load();el.ect={reload:()=>load(true),get data(){return d},get vm(){return V},get view(){return TV},pick};return el}

// ── Edge 클러스터를 개체로: 'ecl' 가상 개체(트리 묶음 행 · #obj/ecl:… 주소)
const IS=()=>tree&&tree.insts&&tree.insts.length?tree.insts:[{px:'',name:tree&&tree.manager||''}];
function pseudo(){if(typeof tree==='undefined'||!tree||!tree.edges)return;const by=new Map();
 for(const I of IS())for(const x of tree.edges.filter(x=>(x.inst||'')===I.px&&x.cluster)){const k='ecl:'+(I.px||'')+':'+x.cluster;if(!by.has(k))by.set(k,{id:k,kind:'ecl',name:x.cluster,inst:I.px||'',key:'/NSX '+(I.name||'')+'/Edge cluster '+x.cluster,members:[],children:[]});by.get(k).members.push(x.id)}
 for(const[k,v]of by)idx[k]=v;return by}
const I0=window.index;if(typeof I0==='function')window.index=function(){const dp=typeof DEEP!=='undefined'&&DEEP&&DEEP.s&&String(DEEP.s).startsWith('ecl:')?DEEP:null;if(dp)DEEP=null;const r=I0.apply(this,arguments);pseudo();if(dp&&idx[dp.s]){sel=idx[dp.s];tab=null}else if(dp)setTimeout(()=>toast('The object in this address is not in the inventory. Sync the inventory, or select another object.'),300);if(sel&&sel.kind==='ecl'&&idx[sel.id])sel=idx[sel.id];return r};
const D0=window.detail;window.detail=function(sec){const x=sel;if(!x||x.kind!=='ecl')return D0.apply(this,arguments);
 const m=(x.members||[]).find(i=>idx[i]);if(!m)return sec.replaceChildren(err(Error(T('No member Edge of this Edge cluster is in the inventory. Sync the inventory'))));
 const I=IS().find(z=>(z.px||'')===x.inst),c=card(m);
 sec.replaceChildren($('div',{class:'row'},$('div',{class:'grow'},$('div',{class:'cr'},I&&I.name?$('span',txt('NSX '+I.name)):null,I&&I.name?' › ':null,$('span',txt(x.name))),$('h1',txt(x.name)),$('div',{class:'mut'},txt(`${T('Edge cluster')} · ${(x.members||[]).length} ${T('Edges')}`))),
  $('div',{class:'row oact',style:'gap:8px;flex-wrap:wrap;justify-content:flex-end'},$('button',{title:'Run the health check on the Edges of this cluster',onclick:()=>{hlSel=(x.members||[]).filter(i=>idx[i]).slice(0,20);hlScope='';go('health')}},'Health check'),
   $('button',{title:'Open Changes & Alarms for these Edges over the last 2 hours',onclick:()=>{window.CTX={page:'chg',obj:x.name,since:120};go('chg')}},'Changes & Alarms'))),
  $('div',{class:'rel'},$('b','Member Edges'),(x.members||[]).filter(i=>idx[i]).map(i=>$('button',{class:'s',onclick:()=>goObj(i,'cl')},txt(idx[i].name)))),c)};
// 트리 묶음 행 'Edge cluster …' 에 배치도 단추를 붙인다(행은 스크롤마다 다시 그려지므로 그때마다)
function decorate(){if(typeof page==='undefined'||page!=='obj')return;const by=pseudo();if(!by)return;const K=new Map([...by.values()].map(v=>[v.key,v]));
 document.querySelectorAll('.vt .n.g').forEach(r=>{const v=K.get(r.dataset.id);if(!v||r.querySelector('.ect-tb'))return;const b=$('button',{type:'button',class:'ect-tb'+(sel&&sel.id===v.id?' on':''),title:'Open the placement diagram of this Edge cluster','aria-label':T('Placement diagram')+' · '+v.name,tabindex:-1,
  onclick:e=>{e.stopPropagation();goObj(v.id)},ondblclick:e=>e.stopPropagation(),onkeydown:e=>e.stopPropagation()},edgeSvg());const sm=r.querySelector('small');sm?r.insertBefore(b,sm):r.append(b)});
 // Edge 개체 › Edge cluster · HA 탭 맨 위
 if(sel&&sel.kind==='edge'&&tab==='cl'&&sel.cluster){const tb=document.querySelector('main section .tabs'),bd=tb&&tb.nextElementSibling;if(bd&&!bd.querySelector(`.ect[data-ect="${CSS.escape(sel.id)}"]`)){bd.querySelectorAll('.ect').forEach(z=>z.remove());const c=card(sel.id,{me:1});c.style.marginBottom='14px';bd.prepend(c)}}}
let raf=0;new MutationObserver(()=>{if(raf)return;raf=requestAnimationFrame(()=>{raf=0;try{decorate()}catch(e){console.error(e)}})}).observe(document.body,{childList:true,subtree:true});
window.ECTopo={card,vm,STOPK,STOPV,open:id=>{const by=pseudo(),v=by&&[...by.values()].find(z=>z.members.includes(id)||z.id===id);if(v)goObj(v.id)},clear:()=>VCache.keys().filter(k=>k.startsWith('ectopo|')).forEach(VCache.del)};
})();
