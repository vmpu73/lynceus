'use strict';
// LB 구조(개체 › Edge › LB › Structure). 세 층으로 나눈다 — 나중에 그리기 층만 공통 그림 엔진(static/topo/topo.js)으로 바꿀 수 있게.
//  1) 데이터: 서버 /api/view/<lb>/struct 의 {lbs:{svc, vs[], pools{}, ...}} (app/lbdiag.py)
//  2) 뷰모델: model(d) → {nodes, links, groups, badges, status}  ·  connModel(vs, pool, svc) → 가상 서버 하나의 연결 구조
//  3) 그리기: drawTree(vm, opt) · drawConn(cm) → SVG (아이콘 · 글자 폭 · 자물쇠는 flow.js 의 LynceusFlow.kit)
// 근거: NSX 4.2 Load Balancer Topologies(one-arm · inline) · Add an Application Profile(HTTP 프로필은 클라이언트 TCP 연결을 LB에서 끝냄)
//  · Add Layer 7 HTTP Virtual Servers(Client SSL만 = SSL offload, 둘 다 = end-to-end) · LBVirtualServer API(access_log_enabled · log_significant_event_only)
(()=>{
const K=()=>window.LynceusFlow&&window.LynceusFlow.kit;
const tr=s=>typeof T==='function'?T(s):s;
const sv=v=>v&&typeof v==='object'?String(v.v??''):String(v??'');
const stOf=v=>{const s=sv(v).toLowerCase();return !s?'unk':/^(up|ok|success)$/.test(s)?'ok':/disabled|admin/.test(s)?'off':/partial|degrad|warn/.test(s)?'warn':'bad'};
const big=n=>n==null?'':Number(n).toLocaleString();
const ago=t=>t?new Date(t*1e3).toISOString().slice(0,10):'';
// HA-STALE-N1: Edge 줄의 HA = 지금 Manager 값(ha_src 'manager'). 못 읽었으면 마지막 동기화 값과 그 시각(상대 시간)
const rago=t=>{if(!t)return '';const s=Date.now()/1e3-t,sp=typeof KO!=='undefined'&&KO?'':' ';return s<90?tr('just now'):s<5400?Math.round(s/60)+sp+tr('min ago'):s<172800?Math.round(s/3600)+sp+tr('h ago'):Math.round(s/86400)+sp+tr('d ago')};      // 한국어는 '5분 전'(app.js ago와 같은 규칙)
const haTxt=e=>`${e.name} ${tr(e.ha)}${e.ha_src==='sync'&&(e.ha==='Active'||e.ha==='Standby')?` (${tr('as of last sync')} ${rago(e.ha_t)})`:''}`;
const STATE={};      // LB 서비스마다 화면 상태(고른 카드 · 펼친 묶음 · 흐르는 Access log): 새로 고침해도 유지
const MEMB_SHOW=5,VS_SHOW=20;

// ───────────────────────── 2) 뷰모델
function monText(m){if(!m)return '';const a=[m.type];if(m.method||m.url)a.push(`${m.method||'GET'} ${m.url||'/'}`);if(m.port)a.push(':'+m.port);
 if((m.codes||[]).length)a.push('→ '+m.codes.slice(0,3).join(',')+(m.codes.length>3?'…':''));if(m.send)a.push('send '+m.send.slice(0,16));if(m.interval)a.push(`${m.interval}s × ${m.fall??'?'}`);return a.join(' ')}
// SNAT 포트(SNATMON-N1): 사용률 = SNAT IP마다 할당 포트 ÷ 포트 범위, 가장 높은 IP. 70% 이상 경고색 · 90% 이상 빨강(화면 색 기준, NSX 알람 정의 아님)
const SNAT_W=70,SNAT_B=90,snatC=p=>p==null?'mute':p>=SNAT_B?'bad':p>=SNAT_W?'warn':'snat';
function snatBadge(u){if(!u||u.pct==null)return null;      // 못 읽은 것은 카드마다 표시하지 않는다(LB 카드 · 상세 창이 알린다)
 const n=(u.ips||[]).length;
 return {t:`${tr('SNAT ports')} ${big(u.alloc)} / ${big(u.range)}${n>1?` × ${n} IP`:''} · ${u.pct}%`,c:snatC(u.pct)}}
function snatTable(L,used){const k=K(),{H_}=k;return H_('table',{class:'lbd-st'},H_('thead',{},H_('tr',{},['SNAT pool','SNAT IP','Allocated ports','Port range','Usage %','Port overload factor',...(used?['Used by pools']:[])].map(c=>H_('th',{},tr(c))))),
 H_('tbody',{},L.flatMap(p=>(p.ips||[]).map(z=>H_('tr',{class:z.pct>=SNAT_B?'t-bad':z.pct>=SNAT_W?'t-warn':''},[p.name||z.pool||'-',z.ip,big(z.alloc),p.range!=null?big(p.range):'-',z.pct!=null?z.pct+'%':'-',p.factor??'-',...(used?[(p.used||[]).join(', ')||'-']:[])].map(c=>H_('td',{class:'mono'},String(c))))))))}
const SNAT_NOTE='Usage = ports allocated on a SNAT IP ÷ its port range (Max Port − Min Port + 1); the highest SNAT IP counts. With the port overload factor (fixed to 32 in the NSX load balancer engine, NSX 4.2 API) a port can be reused for connections to different destinations, so this is the conservative view. Read from the Edge where the LB is active (get load-balancer snat-pools).';
function vsStatus(v){if(!v.enabled)return 'off';return v.state==null?'unk':stOf(v.state)}
function poolStatus(p){if(p.missing)return 'bad';if(p.up==null)return p.state?stOf(p.state):'unk';return p.up===0&&p.total?'bad':p.up<p.total?'warn':'ok'}
// 선 색 · 이유(LBCOLOR-N1): Pool 상태(bad 빨강 · warn 경고색), VS 상태(down 빨강 · disabled 회색 점선 · unknown 회색)
function poolWhy(p,path){if(!p)return `Pool ${String(path||'').split('/').pop()}: ${tr('not found in the configuration')}`;if(p.missing)return `Pool ${p.name}: ${tr('not found in the configuration')}`;return `Pool ${p.name}: `+(p.up==null?(p.state?`${tr('state')} ${sv(p.state)}`:tr('Member status not read')):`${tr('members up')} ${p.up}/${p.total}`)}
function vsWhy(v){const s=vsStatus(v);return `${tr('Virtual server')} ${v.name}: `+(s==='off'?tr('Disabled'):s==='unk'?tr('State not read'):sv(v.state))}
function vsSes(v){return v.cur!=null?v.cur:v.ses&&v.ses.read?(v.ses.l4||0)+(v.ses.l7||0):null}      // 현재 세션: virtual-servers stats Cur, 못 읽으면 세션 표 행 수
function vsBadges(v){const b=[{t:tr(v.kind_name),c:'kind'}];if(v.tls_end)b.push({t:tr('TLS ends'),c:'tls'});else if(v.kind==='ssl_pass')b.push({t:tr('TLS passes'),c:'tls'});
 if(v.persist)b.push({t:tr('Persistence')+' '+tr(v.persist.type),c:'info'});b.push(v.alog.on?{t:tr(v.alog.sig?'Access log · errors only':'Access log on'),c:'ok'}:{t:tr('Access log off'),c:'mute'});
 if(v.alog.acl&&v.alog.acl.on)b.push({t:'ACL '+v.alog.acl.action,c:'info'});return b}
function model(d,st){const S=d.svc,P=d.pools||{},nodes=[],links=[],groups=[];st=st||{};
 const shared=Object.values(P).filter(p=>(p.used||[]).length>1).map(p=>p.path);
 nodes.push({id:'svc',type:'lbsvc',label:S.name,sub:[`${tr(S.mode==='one-arm'?'One-arm':S.mode==='inline'?'Inline':'Mode not determined')} · ${S.gw_name||'?'}`,`${S.size||''}${S.edges.length?' · '+S.edges.map(haTxt).join(', '):''}`],
  status:S.enabled===false?'off':'ok',badges:[{t:tr(S.mode==='one-arm'?'One-arm':S.mode==='inline'?'Inline':'Mode not determined'),c:S.mode==='unknown'?'mute':'kind'},{t:`${tr('Virtual servers')} ${d.vs.length}`,c:'info'},...(S.snat&&S.snat.read&&S.snat.pct!=null?[{t:`SNAT ${tr('highest')} ${S.snat.pct}% · ${big(S.snat.alloc)} ${tr('ports')}`,c:snatC(S.snat.pct)}]:S.snat&&S.snat.read===false?[{t:tr('SNAT ports not read'),c:'mute'}]:[])],data:S});
 const VS=d.vs.slice(),showV=st.allVs?VS:VS.slice(0,VS_SHOW);
 showV.forEach(v=>{const ns=vsSes(v);nodes.push({id:'vs:'+v.id,type:'vs',label:v.name,sub:[`${v.vip}:${v.ports.join(',')}${ns!=null?` · ${tr('Sessions')} ${big(ns)}`:''}`],status:vsStatus(v),badges:vsBadges(v),data:v,drag:{ip:v.vip}});
  links.push({from:'svc',to:'vs:'+v.id,kind:'tree',status:vsStatus(v),why:vsWhy(v)});
  const pl=(path,kind,label)=>links.push({from:'vs:'+v.id,to:'pool:'+path,kind,label,status:P[path]?poolStatus(P[path]):'bad',why:poolWhy(P[path],path)});
  if(v.pool)pl(v.pool,'default');(v.rules||[]).forEach(r=>pl(r.path,'rule',r.match));if(v.sorry)pl(v.sorry,'sorry','Sorry pool')});
 if(VS.length>showV.length)nodes.push({id:'vs-more',type:'more',label:`${tr('Show all virtual servers')} (${VS.length})`,sub:[],status:'',badges:[],act:'allVs'});
 const seen=new Set(links.filter(l=>l.to.startsWith('pool:')).map(l=>l.to.slice(5)));
 Object.values(P).filter(p=>seen.has(p.path)).forEach(p=>{const pid='pool:'+p.path,open=st.open&&st.open[p.path],M=p.members,show=open||M.length<=MEMB_SHOW+1?M:M.slice(0,MEMB_SHOW);
  nodes.push({id:pid,type:'pool',label:p.name,sub:[`${p.algo} · SNAT ${tr(p.snat)}${p.snat_ips.length?' '+p.snat_ips[0]:''}`,p.up==null?tr('Member status not read'):`${tr('Members up')} ${p.up}/${p.total}`],
   status:poolStatus(p),badges:[...(snatBadge(p.snat_use)?[snatBadge(p.snat_use)]:[]),...(p.mon||[]).map(m=>({t:tr('Monitor')+' '+monText(m),c:'mon'})),...(p.pmon?[{t:tr('Passive monitor')+' '+p.pmon.name,c:'mon'}]:[]),...((p.used||[]).length>1?[{t:`${tr('Shared by virtual servers')} ${(p.used||[]).length}`,c:'warn'}]:[])],data:p});
  const g={id:'g:'+p.path,label:p.name,nodes:[],collapsed:show.length<M.length,hidden:M.length-show.length};
  show.forEach((m,k)=>{const id=`m:${p.path}:${m.ip}:${m.port}`;nodes.push({id,type:'member',label:m.vm||m.name||m.ip,sub:[`${m.ip}${m.port?':'+m.port:''}${m.weight!=null&&m.weight!==1?' · w'+m.weight:''}${m.backup?' · backup':''}`,...(m.why?[m.why]:[])],
   status:m.admin!=='ENABLED'?'off':m.state?stOf(m.state):'unk',badges:m.admin!=='ENABLED'?[{t:m.admin,c:'mute'}]:[],group:g.id,data:m,drag:{ip:m.ip,oid:m.oid}});g.nodes.push(id);const ms=m.admin!=='ENABLED'?'off':m.state?stOf(m.state):'unk',ps=poolStatus(p);links.push({from:pid,to:id,kind:'member',status:ms==='bad'?(ps==='warn'?'warn':'bad'):'',why:`${m.vm||m.name||m.ip} ${m.ip}${m.port?':'+m.port:''}: ${m.state||tr('Not read')}${m.why?' · '+m.why:''}`})});      // Down 멤버 선: Pool 일부 Up이면 경고색, 전부 Down이면 빨강
  if(g.hidden)nodes.push({id:'more:'+p.path,type:'more',label:`${tr('Show all members')} (+${g.hidden})`,sub:[],status:'',badges:[],group:g.id,act:'open',pool:p.path}),g.nodes.push('more:'+p.path);
  groups.push(g)});
 return {nodes,links,groups,shared,badges:[],status:{vs:d.vs.length,pools:Object.keys(P).length,members:Object.values(P).reduce((a,p)=>a+p.total,0)}}}

// 가상 서버 하나의 연결 구조: 왼쪽(클라이언트 ↔ LB) · 오른쪽(LB ↔ 멤버). L4는 한 연결, L7은 둘로 나뉜다
function connModel(v,p,S){const L7=v.l7,snat=p?(p.snat==='Disabled'?'':(p.snat_ips[0]||p.snat)):'';
 const left={proto:v.kind==='l4udp'?'UDP':'TCP',tls:v.tls_client?{on:1,cert:v.cssl?v.cssl.cn||v.cssl.cert:'',exp:v.cssl&&v.cssl.exp,profile:v.cssl&&v.cssl.profile}:null,
  title:L7?'Client-side connection (ends at the load balancer)':v.kind==='l4udp'?'One UDP flow from the client to a pool member':'One TCP connection from the client to a pool member',
  rows:v.ses.rows||[],count:L7?v.ses.l7:v.ses.l4,badges:[...(v.persist?[{t:`${tr('Persistence')} ${tr(v.persist.type)}${v.persist.cookie?' '+v.persist.cookie:''}`,c:'info'}]:[]),...(v.app.idle?[{t:`${tr('Idle timeout')} ${v.app.idle} s`,c:'info'}]:[]),...(v.alog.on?[{t:tr('Access log'),c:'ok'}]:[])]};
 const right=L7?{proto:'TCP',tls:v.tls_server?{on:1,profile:v.sssl&&v.sssl.profile,cert:v.sssl&&(v.sssl.cn||v.sssl.cert)}:null,title:v.tls_server?'New TCP connection with TLS again (server SSL)':'New TCP connection to the pool member, plain HTTP',
  rows:[],count:null,note:'NSX does not list the server-side connection of L7 sessions in the session table',badges:[...(v.app.xff?[{t:`X-Forwarded-For ${v.app.xff}`,c:'info'}]:[]),...(p&&p.mux?[{t:tr('TCP multiplexing'),c:'info'}]:[])]}:null;
 return {kind:v.kind,l7:L7,pass:v.kind==='ssl_pass',vs:v,pool:p,svc:S,left,right,src:'Client',snat:snat?{from:'client address',to:snat}:{from:'client address',to:'',off:p&&p.snat==='Disabled'},
  members:p?p.members.slice(0,4):[],more:p?Math.max(0,p.members.length-4):0}}

// ───────────────────────── 3) 그리기 — 트리
const COL={svc:8,vs:270,pool:590,mem:916},W={svc:232,vs:282,pool:290,mem:232},HV=90,HM=42,GAP=18;
function layout(vm){const pos={},N=new Map(vm.nodes.map(n=>[n.id,n])),vs=vm.nodes.filter(n=>n.type==='vs'||n.id==='vs-more');let y=8;
 const poolOrder=[];vm.links.forEach(l=>{if(l.to.startsWith('pool:')&&!poolOrder.includes(l.to))poolOrder.push(l.to)});
 const vsOf=pid=>vs.filter(n=>vm.links.some(l=>l.from===n.id&&l.to===pid&&l.kind==='default')&&!pos[n.id]);
 const ph=n=>58+16*Math.min(4,(n.badges||[]).length);
 poolOrder.forEach(pid=>{const pn=N.get(pid);if(!pn)return;const V=vsOf(pid),g=vm.groups.find(g=>'pool:'+g.id.slice(2)===pid),M=g?g.nodes:[];
  V.forEach((n,k)=>pos[n.id]={x:COL.vs,y:y+k*HV,w:W.vs,h:HV-12});pos[pid]={x:COL.pool,y,w:W.pool,h:ph(pn)};M.forEach((id,k)=>pos[id]={x:COL.mem,y:y+k*HM,w:W.mem,h:HM-8});
  y+=Math.max(V.length*HV,ph(pn)+12,M.length*HM)+GAP});
 vs.filter(n=>!pos[n.id]).forEach(n=>{pos[n.id]={x:COL.vs,y,w:W.vs,h:HV-12};y+=HV});
 const sb=(N.get('svc')||{}).badges||[];pos.svc={x:COL.svc,y:8,w:W.svc,h:Math.max(118,90+17*sb.length)};const H=Math.max(y,140);return {pos,H,W:COL.mem+W.mem+12}}
const LC={bad:' lbd-bad',warn:' lbd-warn',off:' lbd-off',unk:' lbd-unk'};      // 선 상태 → 클래스(ok · 빈 값은 기본색)
function drawTree(vm,opt){opt=opt||{};const k=K(),{E,GG,TX,W_,fit,icon}=k,{pos,H,W:Wd}=layout(vm),bg=[],ln=[],fg=[],lines=vm.lines=[];
 const tt=(el,why)=>{if(why)el.append(E('title',{},document.createTextNode(why)));return el},L_=(el,a,b)=>{lines.push({el,a,b});return el};      // 선마다 이유(마우스를 올리면) · 강조용 양 끝
 const P=id=>pos[id];
 // 링크: LB 서비스 → VS(줄기), VS → Pool(기본 · 규칙 · Sorry), Pool → 멤버(줄기)
 const sv_=P('svc'),vsIds=vm.nodes.filter(n=>n.type==='vs'||n.id==='vs-more').map(n=>n.id).filter(id=>P(id));
 if(vsIds.length){const tx=COL.vs-26,ys=vsIds.map(id=>P(id).y+P(id).h/2),tl=id=>vm.links.find(l=>l.kind==='tree'&&l.to===id)||{};ln.push(L_(E('path',{d:`M${sv_.x+sv_.w} ${sv_.y+40}H${tx}V${Math.max(...ys)}`,class:'lbd-ln'}),'svc','*'));
  vsIds.forEach((id,i)=>{const l=tl(id);ln.push(L_(tt(GG({},E('path',{d:`M${tx} ${ys[i]}H${COL.vs}`,class:'lbd-ln'+(l.status&&l.status!=='ok'?LC[l.status]||'':'')})),l.status&&l.status!=='ok'?l.why:''),'svc',id))})}
 vm.links.forEach(l=>{const a=P(l.from),b=P(l.to);if(!a||!b)return;
  if(l.kind==='default'||l.kind==='rule'||l.kind==='sorry'){const y1=a.y+a.h/2,y2=b.y+22,x1=a.x+a.w,x2=b.x,mx=(x1+x2)/2;
   ln.push(L_(GG({},E('path',{d:`M${x1} ${y1}C${mx} ${y1} ${mx} ${y2} ${x2} ${y2}`,class:'lbd-ln lbd-'+l.kind+(l.status==='bad'||l.status==='warn'?LC[l.status]:'')}),E('title',{},document.createTextNode([l.label&&l.kind!=='default'?tr(l.kind==='rule'?'L7 rule':'Sorry pool')+': '+l.label:'',l.why||''].filter(Boolean).join('\n')))),l.from,l.to))}
  if(l.kind==='member'){const x0=b.x-16;ln.push(L_(tt(GG({},E('path',{d:`M${a.x+a.w} ${a.y+22}H${x0}V${b.y+b.h/2}H${b.x}`,class:'lbd-ln lbd-mem'+(LC[l.status]||'')})),l.status?l.why:''),l.from,l.to))}});
 // 카드
 const card=n=>{const p=P(n.id);if(!p)return null;const go=n.type!=='more'&&opt.nav?opt.nav(n):null,gw=go?18:0;const g=GG({class:`lbd-card lbd-${n.type} lbd-st-${n.status||'none'}`,tabindex:0,role:'button','data-id':n.id,'aria-label':tr(n.type==='more'?n.label:n.type)+' '+n.label});
  g.append(E('rect',{x:p.x,y:p.y,width:p.w,height:p.h,rx:4,class:'lbd-box'}));
  if(n.type==='more'){g.append(TX(p.x+p.w/2,p.y+p.h/2+4,fit(n.label,p.w-16),'lbd-more','middle',1))}
  else{const ic=n.type==='lbsvc'?'lb':n.type==='vs'?'lb':n.type==='pool'?'seg':'vm',big_=n.type==='lbsvc'||n.type==='vs'||n.type==='pool';
   if(n.type==='member'){g.append(E('circle',{cx:p.x+12,cy:p.y+p.h/2,r:4.5,class:'lbd-dot lbd-dot-'+n.status}),TX(p.x+24,p.y+14,fit(n.label,p.w-32-gw),'lbd-tt','start',1),TX(p.x+24,p.y+28,fit(n.sub[1]?n.sub[1]:n.sub[0],p.w-32-gw,!n.sub[1]),'lbd-ts'+(n.sub[1]?' lbd-why':' mono'),'start',1));if(n.sub[1])g.append(E('title',{},document.createTextNode(n.sub.join('\n'))))}
   else{const tx0=n.type==='pool'?52:44;g.append(GG({transform:`translate(0,0)`},icon(ic,p.x+22,p.y+24)),E('circle',{cx:p.x+p.w-12,cy:p.y+12,r:4.5,class:'lbd-dot lbd-dot-'+n.status}),
    TX(p.x+tx0,p.y+18,fit(n.label,p.w-tx0-20-gw),'lbd-tt','start',1),...n.sub.map((s,i)=>TX(p.x+tx0,p.y+33+i*14,fit(s,p.w-tx0-8,/^\d/.test(s)),'lbd-ts'+(/^\d/.test(s)?' mono':''),'start',1)));
    // 배지: VS는 한 줄(종류 · TLS · Access log …), Pool은 줄마다(모니터)
    if(n.type==='vs'){let bx=p.x+44,row=0;n.badges.forEach(b=>{const t=b.t,nw=W_(t,0,11)+10;if(row<2&&bx+nw>p.x+p.w-6&&bx>p.x+44){row++;bx=p.x+44}if(row>1)return;const w=Math.min(nw,p.x+p.w-bx-6);if(w<24)return;const by=p.y+p.h-22+row*18;g.append(GG({class:'lbd-b lbd-b-'+b.c},E('rect',{x:bx,y:by-12,width:w,height:14,rx:3}),TX(bx+5,by-2,fit(t,w-8,0,11),'lbd-bt','start',1)));bx+=w+4})}
    if(n.type==='pool')n.badges.forEach((b,i)=>{if(i>3)return;const t=b.t,by=p.y+62+i*16,w=Math.min(W_(t,0,11)+10,p.w-16);g.append(GG({class:'lbd-b lbd-b-'+b.c},E('rect',{x:p.x+8,y:by-11,width:w,height:14,rx:3}),TX(p.x+13,by-1,fit(t,w-8,0,11),'lbd-bt','start',1)))});
    if(n.type==='lbsvc')n.badges.forEach((b,i)=>{const t=b.t,by=p.y+80+i*17,w=Math.min(W_(t,0,11)+10,p.w-16);g.append(GG({class:'lbd-b lbd-b-'+b.c},E('rect',{x:p.x+8,y:by-11,width:w,height:14,rx:3}),TX(p.x+13,by-1,fit(t,w-8,0,11),'lbd-bt','start',1)))})}}
  // 카드가 가리키는 실제 개체 열기(LBLINK-N1): 두 번 클릭 또는 오른쪽 위 ↗. 한 번 클릭은 선택(강조 · 상세)
  if(go){g.addEventListener('dblclick',e=>{e.stopPropagation&&e.stopPropagation();go.fn()});const ox=n.type==='member'?p.x+p.w-14:p.x+p.w-28,oy=p.y+14,o=GG({class:'lbd-open',role:'button',tabindex:0,'aria-label':tr(go.t)},E('rect',{x:ox-8,y:oy-10,width:16,height:14,rx:3}),TX(ox,oy+1,'↗','lbd-ot','middle',1),E('title',{},document.createTextNode(tr(go.t)+' · '+tr('or double-click the card'))));
   o.addEventListener('click',e=>{e.stopPropagation&&e.stopPropagation();go.fn()});o.addEventListener('keydown',e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();e.stopPropagation&&e.stopPropagation();go.fn()}});g.append(o)}
  const act=()=>opt.pick&&opt.pick(n);g.addEventListener('click',act);g.addEventListener('keydown',e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();act()}});
  if(n.drag){g.setAttribute('draggable','true')}
  n.el=g;return g};
 vm.nodes.forEach(n=>{const c=card(n);if(c)fg.push(c)});
 // 묶음 상자: Pool 멤버를 감싼다(멤버가 있을 때)
 vm.groups.forEach(gr=>{const ps=gr.nodes.map(P).filter(Boolean);if(!ps.length)return;const y0=Math.min(...ps.map(p=>p.y))-5,y1=Math.max(...ps.map(p=>p.y+p.h))+5;bg.push(E('rect',{x:COL.mem-8,y:y0,width:W.mem+16,height:y1-y0,rx:5,class:'lbd-grp'}))});
 // 머리글(열 이름)
 const hd=[[COL.svc,'Load balancer'],[COL.vs,'Virtual servers'],[COL.pool,'Pools · health monitors'],[COL.mem,'Pool members']].map(([x,t])=>TX(x,0,tr(t),'lbd-col','start',1));
 const svg=E('svg',{viewBox:`0 -18 ${Wd} ${H+22}`,class:'lbd-svg',style:`width:100%;min-width:${Math.round(Wd*.78)}px;max-width:${Wd}px;height:auto`,role:'img','aria-label':tr('Load balancer structure')},GG({},bg),GG({},ln),GG({},hd),GG({},fg));
 // 끌어 놓기: SVG 요소는 HTML 드래그를 시작하지 못하므로 감싼 div 에서 시작한다(눌린 카드의 IP · 개체)
 return svg}

// 관계 강조(LBHL-N1): 고른 카드와 이어진 카드 · 선만 남기고 나머지는 흐리게. LB 카드(또는 없음)는 흐림을 푼다
function related(vm,sel){if(!sel||sel==='svc')return null;const n=vm.nodes.find(z=>z.id===sel);if(!n||n.type==='lbsvc')return null;const S=new Set([sel]),L=vm.links;
 const mem=pid=>{const g='g:'+pid.slice(5);vm.nodes.forEach(z=>{if(z.group===g)S.add(z.id)})},vsOf=pid=>L.forEach(l=>{if(l.to===pid&&l.from.startsWith('vs:'))S.add(l.from)});
 if(n.type==='vs')L.forEach(l=>{if(l.from===sel&&l.to.startsWith('pool:')){S.add(l.to);mem(l.to)}});
 else if(n.type==='pool'){vsOf(sel);mem(sel)}
 else if(n.type==='member'){const pl=L.find(l=>l.kind==='member'&&l.to===sel);if(pl){S.add(pl.from);vsOf(pl.from)}}
 return S}
function highlight(vm,sel,svg){const S=related(vm,sel);if(svg&&svg.classList)svg.classList.toggle('lbd-focus',!!S);
 vm.nodes.forEach(n=>{if(!n.el)return;n.el.classList.toggle('lbd-sel',n.id===sel);n.el.classList.toggle('lbd-dim',!!S&&!S.has(n.id));n.el.classList.toggle('lbd-rel',!!S&&S.has(n.id)&&n.id!==sel)});
 (vm.lines||[]).forEach(z=>{const on=!!S&&S.has(z.a)&&S.has(z.b);z.el.classList&&(z.el.classList.toggle('lbd-dim',!!S&&!on),z.el.classList.toggle('lbd-hl',on))});return S}

// 두 줄 감싸기: 단어 단위로 나누고 넘치면 둘째 줄을 줄인다
const wrap2=(t,w)=>{const {W_,fit}=K(),s=String(t);if(W_(s)<=w)return [s];const ws=s.split(' ');let a='';while(ws.length&&W_((a?a+' ':'')+ws[0])<=w)a+=(a?' ':'')+ws.shift();if(!a)return [fit(s,w)];return [a,fit(ws.join(' '),w)]};
// ───────────────────────── 3) 그리기 — 연결 구조(VS 하나)
function drawConn(cm){const k=K(),{E,GG,TX,W_,fit,icon,lock}=k,o=[],x0=16,xl=356,xr=596,x1=880,y=70;let H=0;
 const box=(x,yy,w,h,cls)=>E('rect',{x,y:yy,width:w,height:h,rx:5,class:cls});
 // 클라이언트
 o.push(box(x0,y-34,150,68,'lbd-cbox'),icon('vm',x0+28,y-8),TX(x0+50,y-10,tr('Client'),'lbd-tt','start',1),TX(x0+50,y+6,tr('any address'),'lbd-ts','start',1));
 // LB(가운데): L7 = 연결을 끝내는 실선 상자, L4 = 지나가는 점선 상자
 o.push(box(xl,y-46,xr-xl,92,'lbd-lbbox'+(cm.l7?' lbd-term':' lbd-pass')),icon('lb',xl+24,y-22),TX(xl+44,y-24,fit(cm.vs.name,xr-xl-52),'lbd-tt','start',1),TX(xl+44,y-9,`${cm.vs.vip}:${cm.vs.ports.join(',')}`,'lbd-ts mono','start',1),
  TX(xl+12,y+12,fit(tr(cm.vs.kind_name),xr-xl-20),'lbd-ts','start',1),TX(xl+12,y+28,fit(tr(cm.l7?'Ends the client connection and opens a new one':cm.pass?'Forwards the TLS bytes without decrypting':'Forwards the packets of the same connection'),xr-xl-20),'lbd-ts lbd-mut','start',1));
 if(cm.l7){o.push(E('path',{d:`M${xl+3} ${y-40}v80M${xl+7} ${y-40}v80M${xr-7} ${y-40}v80M${xr-3} ${y-40}v80`,class:'lbd-termbar'}))}
 // 멤버
 const M=cm.members;M.forEach((m,i)=>{const yy=y-34+i*40;o.push(box(x1,yy,210,34,'lbd-cbox'),E('circle',{cx:x1+12,cy:yy+17,r:4.5,class:'lbd-dot lbd-dot-'+(m.state?stOf(m.state):'unk')}),TX(x1+24,yy+14,fit(m.vm||m.name||m.ip,180),'lbd-tt','start',1),TX(x1+24,yy+28,`${m.ip}${m.port?':'+m.port:''}`,'lbd-ts mono','start',1))});
 if(cm.more)o.push(TX(x1+8,y-34+M.length*40+14,`${tr('More members')}: ${cm.more}`,'lbd-ts lbd-mut','start',1));
 H=Math.max(y+40,y-34+M.length*40+(cm.more?24:6));
 // 선: 왼쪽 · 오른쪽
 const seg=(xa,xb,side,cls)=>{const L=[];L.push(E('path',{d:`M${xa} ${y}H${xb}`,class:'lbd-cl '+cls,'marker-end':'url(#lbd-ar)'}));
  if(side&&side.tls){L.push(lock((xa+xb)/2,y-12,cm.pass?'fl-lockon':'fl-lockon'))}return L};
 const mx=x1-10;
 if(cm.l7){o.push(...seg(x0+150,xl,cm.left,'lbd-cl-l'+(cm.left.tls?' lbd-tls':'')),...seg(xr,mx,cm.right,'lbd-cl-r'+(cm.right.tls?' lbd-tls':'')));
  M.forEach((m,i)=>{if(i)o.push(E('path',{d:`M${mx-30} ${y}V${y-34+i*40+17}H${x1}`,class:'lbd-cl lbd-cl-r'+(cm.right.tls?' lbd-tls':'')}))})}
 else{o.push(E('path',{d:`M${x0+150} ${y}H${mx}`,class:'lbd-cl lbd-one'+(cm.left.tls?' lbd-tls':''),'marker-end':'url(#lbd-ar)'}));if(cm.left.tls)o.push(lock((x0+150+xl)/2,y-12,'fl-lockon'),lock((xr+mx)/2,y-12,'fl-lockon'));
  M.forEach((m,i)=>{if(i)o.push(E('path',{d:`M${mx-30} ${y}V${y-34+i*40+17}H${x1}`,class:'lbd-cl lbd-one'}))})}
 // 구간 제목(선 아래) · 배지
 const lab=(xa,xb,s,yy)=>{const t=[],L2=wrap2(tr(s.title),xb-xa-8);L2.forEach((z,i)=>t.push(TX((xa+xb)/2,yy+i*13,z,'lbd-ts','middle',1)));yy+=(L2.length-1)*13;
  if(s.tls){const q=s.tls===true?{}:s.tls,L3=wrap2(`TLS${q.cert?' · '+q.cert:''}${q.exp?' · '+tr('expires')+' '+ago(q.exp):''}${q.profile?' · '+q.profile:''}`,xb-xa-8);L3.forEach((z,i)=>t.push(TX((xa+xb)/2,yy+14+i*13,z,'lbd-ts lbd-tlst','middle',1)));yy+=(L3.length-1)*13}
  let bx=xa+4,row=0;const b0=yy+(s.tls?20:6);(s.badges||[]).forEach(b=>{const tt=b.t,nw=W_(tt,0,11)+10;if(bx+nw>xb-4&&bx>xa+4){row++;bx=xa+4}if(row>2)return;const w=Math.min(nw,xb-bx-4);if(w<24)return;t.push(GG({class:'lbd-b lbd-b-'+b.c},E('rect',{x:bx,y:b0+row*18,width:w,height:14,rx:3}),TX(bx+5,b0+row*18+10,fit(tt,w-8,0,11),'lbd-bt','start',1)));bx+=w+4});H=Math.max(H,b0+(s.badges&&s.badges.length?(row+1)*18+4:4));return t};
 if(cm.l7){o.push(...lab(x0+150,xl,cm.left,y+20),...lab(xr,mx-34,cm.right,y+20))}else{o.push(...lab(x0+150,xl,cm.left,y+20))}
 // SNAT: 서버가 보는 출발지
 const sn=cm.snat;o.push(TX(xr+8,y-58,sn.to?`SNAT: ${tr('client address')} → ${sn.to}`:sn.off?tr('SNAT disabled: the server sees the client address'):'',`lbd-ts ${sn.off?'lbd-warnt':''}`,'start',1));
 const defs=E('defs',{},E('marker',{id:'lbd-ar',viewBox:'0 0 10 10',refX:9,refY:5,markerWidth:7,markerHeight:7,orient:'auto'},E('path',{d:'M0 0L10 5L0 10z',class:'lbd-mk'})));
 H+=10;return E('svg',{viewBox:`0 0 ${x1+230} ${H}`,class:'lbd-svg lbd-conn',style:`width:100%;min-width:${Math.round((x1+230)*.78)}px;max-width:${x1+230}px;height:auto`,role:'img','aria-label':tr('Connection structure')},defs,GG({},o))}

// ───────────────────────── 세션 표 · Access log
function sesBlock(cm){const k=K(),{H_}=k,v=cm.vs,rows=cm.left.rows||[],tot=cm.l7?v.ses.l7:v.ses.l4,S=cm.svc||{};
 // 행이 많으면 일부만 받는다(LBSES-N1): 보인 행 수와 전체를 함께, 전체는 이 가상 서버로 거른 CSV(Edge CLI 한 번)
 const more=v.ses.read&&tot>rows.length?H_('p',{class:'mut'},`${tr('Showing')} ${big(rows.length)} / ${big(tot)} ${tr('rows')}. `,S.id?H_('a',{class:'l',href:`/api/viewcsv/${encodeURIComponent(S.id)}/ses?vip=${encodeURIComponent(v.vip)}&ports=${encodeURIComponent(v.ports.join(','))}`,download:''},tr('Download CSV')+` (${tr('all rows of this virtual server')})`):''):null;
 const t=rows.length?H_('table',{class:'lbd-st'},H_('thead',{},H_('tr',{},['Table','Protocol','Client','VIP','SNAT (source the server sees)','Server'].map(c=>H_('th',{},tr(c))))),H_('tbody',{},rows.map(r=>H_('tr',{},r.map(c=>H_('td',{class:'mono'},tr(String(c||'-')))))))):null;
 return H_('div',{class:'lbd-ses'},H_('h3',{},tr('Session table')),!v.ses.read?H_('p',{class:'mut'},tr('The session table could not be read now')):
  H_('p',{class:'mut'},cm.l7?`${tr('Client side')}: ${v.ses.l7} ${tr('rows')} · ${tr('Server side')}: ${tr('NSX does not list the server-side connection of L7 sessions in the session table')}`:`${tr('Rows for this virtual server')}: ${v.ses.l4}${v.kind==='l4udp'?' · '+tr('NSX may not list UDP flows in the session table'):''}`),t,more)}
// Access log 한 줄 → 칸. NSX 4.2 KB 376344 형식(Client.Ip: '…' 같은 키)과 nginx combined(get load-balancer … access-log 예시) 둘 다
function parseAcc(line){const r={};let m;const kv=/([A-Za-z]+(?:\.[A-Za-z][A-Za-z-]*)+):\s*'([^']*)'/g;let n=0;while((m=kv.exec(line))&&n<60){r[m[1]]=m[2];n++}
 const g=(...a)=>{for(const k of a)if(r[k]!=null&&r[k]!=='')return r[k];return ''};
 const ts=(/^(?:<\d+>\d?\s*)?(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z?)/.exec(line)||[])[1]||'';
 if(n>=2)return {t:ts,client:g('Client.Ip','Client.IP')+(g('Client.Port')?':'+g('Client.Port'):''),vs:g('Vs.Ip','Vs.IP','VirtualServer.Ip')+(g('Vs.Port')?':'+g('Vs.Port'):''),vsid:g('Vs.UUID','Vs.Uuid'),lb:g('Lb.UUID','Lb.Uuid'),vsname:g('Vs.Name'),lbname:g('Lb.Name'),pool:g('Pool.Name'),op:g('Operation.Type'),
  member:g('PoolMember.IP','PoolMember.Ip','Server.Ip')+(g('PoolMember.Port','PoolMemeber.Port','Server.Port')?':'+g('PoolMember.Port','PoolMemeber.Port','Server.Port'):''),snat:g('Snat.Ip','Snat.IP')+(g('Snat.Port')?':'+g('Snat.Port'):''),
  method:g('HttpRequest.Method','Http.Method'),uri:g('HttpRequest.Uri','HttpRequest.URI','HttpRequest.Url','Http.Uri'),status:g('HttpResponse.Status','Http.Status'),bytes:g('HttpResponse.Size','HttpResponse.BodyBytesSent','HttpResponse.Bytes','Bytes.Sent','Bytes'),
  rt:g('HttpResponse.TotalTime','HttpResponse.ServerTime','HttpRequest.Time','Request.Time','Upstream.ResponseTime','HttpResponse.Time'),srt:g('HttpResponse.ServerTime'),state:g('Session.state','Session.State'),err:g('Error.Reason'),fmt:'kv'};
 const c=/(?:\[([0-9a-f-]{36})\]\[([0-9a-f-]{36}|\(null\))\]\s+)?(unix:|\d{1,3}(?:\.\d{1,3}){3})(?::(\d+))?\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"(\w+)\s+(\S+)[^"]*"\s+(\d{3})\s+(\d+|-)(.*)$/.exec(line);
 if(c){const rest=c[10]||'',up=(/\b(\d{1,3}(?:\.\d{1,3}){3}:\d+)\b/.exec(rest)||[])[1]||'',t2=(/(?:^|\s)(\d+\.\d{3,6})(?=\s|$)/.exec(rest)||[])[1]||'';return {t:ts||c[5],client:c[3]+(c[4]?':'+c[4]:''),lb:c[1]||'',vsid:c[2]&&c[2]!=='(null)'?c[2]:'',vs:'',member:up,method:c[6],uri:c[7],status:c[8],bytes:c[9]==='-'?'':c[9],rt:t2,internal:c[3]==='unix:',fmt:'nginx'}}
 return null}
function accSummary(R){const cnt=(f)=>{const m=new Map();R.forEach(r=>{const k=f(r);if(k)m.set(k,(m.get(k)||0)+1)});return [...m].sort((a,b)=>b[1]-a[1])};
 return {codes:cnt(r=>r.status||r.err||r.state||'-'),clients:cnt(r=>r.client.split(':')[0]).slice(0,5),members:cnt(r=>r.member).slice(0,8),slow:R.filter(r=>r.rt!=='').slice().sort((a,b)=>+b.rt-+a.rt).slice(0,5)}}
function accBlock(st,v,S,opt){const k=K(),{H_}=k;
 if(!v.alog.on)return H_('div',{class:'lbd-acc'},H_('h3',{},tr('Access log')),H_('p',{},tr('Access log is off for this virtual server. Lynceus does not change the setting.')),
  H_('p',{class:'mut'},tr('To turn it on in NSX Manager: Networking › Load Balancing › Virtual Servers › edit the virtual server › Access Log. Log Significant Event Only keeps only significant events (for L7, HTTP status 400 or higher).')),
  H_('p',{class:'t-warn'},tr('Access log lines go to /var/log/syslog of the active Edge. Every request adds a line, which adds disk and syslog load on a busy virtual server: turn it off again after troubleshooting (KB 376344).')));
 const ed=(S.edges.find(e=>e.ha==='Active')||S.edges[0]||{}),eo=opt.obj&&ed.eid?opt.obj(ed.eid):null,key=v.id;
 let A=st.acc&&st.acc[key];
 if(A&&A.el){A.paint();return A.el}
 const out=H_('div',{class:'lbd-acc'}),sum=H_('div',{class:'lbd-accsum'}),tb=H_('div',{class:'lbd-acctab'}),info=H_('span',{class:'mut'}),btn=H_('button',{class:'s',type:'button'},tr('Start streaming'));
 A={el:out,R:[],ws:null};st.acc=st.acc||{};st.acc[key]=A;
 const lbu=String(S.id||'').split(':').pop(),mine=r=>!r.internal&&(!r.lb||!lbu||r.lb===lbu)&&(r.vsname?r.vsname===v.name:(!r.vs||r.vs.split(':')[0]===v.vip));
 A.paint=()=>{const R=A.R,s=accSummary(R),pair=(t,L)=>H_('div',{},H_('b',{},tr(t)),H_('span',{},L.length?L.map(([a,n])=>`${a} ${n}`).join(' · '):'-'));
  sum.replaceChildren(pair('Status codes',s.codes),pair('Top clients',s.clients),pair('By pool member',s.members),H_('div',{},H_('b',{},tr('Slowest requests')),H_('span',{},s.slow.length?s.slow.map(r=>`${r.rt}s ${r.uri||''}`).join(' · '):R.length?tr('No response time in these lines'):'-')));
  const L=R.slice(-200).reverse();tb.replaceChildren(H_('table',{class:'lbd-st'},H_('thead',{},H_('tr',{},['Time','Client','Virtual server','Pool member','Request','Status','Bytes','Response time'].map(c=>H_('th',{},tr(c))))),
   H_('tbody',{},L.map(r=>H_('tr',{class:+r.status>=500?'t-bad':+r.status>=400?'t-warn':''},[r.t,r.client,r.vs||v.vip,r.member||'-',`${r.method||''} ${r.uri||r.state||''}`.trim()||r.op||'-',r.status||r.err||'-',r.bytes||'-',r.rt||'-'].map(c=>H_('td',{class:'mono'},String(c))))))));
  info.textContent=`${R.length} ${tr('lines')}${A.hid?` · ${tr('Edge internal status lines hidden')}: ${A.hid}`:''}`};
 const stop=()=>{if(A.ws){A.ws.close();A.ws=null}btn.textContent=tr('Start streaming')};
 btn.onclick=()=>{if(A.ws)return stop();if(!eo||!window.LogX)return info.textContent=tr('The active Edge of this load balancer is not in the inventory');
  const api_=LogX.appStream(eo,{});btn.textContent=tr('Stop');A.ws=api_.open('lb_access',{onLines:L=>{(Array.isArray(L)?L:[L]).forEach(z=>{const r=parseAcc(typeof z==='string'?z:z&&(z.l||z.line||z.r)||'');if(r&&mine(r))A.R.push(r);else if(r&&r.internal)A.hid=(A.hid||0)+1});if(A.R.length>5000)A.R.splice(0,A.R.length-5000);A.paint()},
   onError:(e)=>{info.textContent=String(e);stop()},onClose:()=>stop()})};
 out.append(H_('h3',{},tr('Access log')),H_('p',{class:'mut'},`${v.alog.sig?tr('Significant events only (errors)'):tr('Every request or connection')} · ${tr('Active Edge')} ${ed.name||'-'}: /var/log/syslog (subcomp="lb" s2comp="access", KB 376344)`),H_('div',{class:'row'},btn,info),sum,tb);A.paint();return out}

// ───────────────────────── 상세 창
function detail(n,d,st,opt,nav){const k=K(),{H_,copyTxt}=k,S=d.svc,row=(a,b,m)=>b===''||b==null?null:H_('tr',{},H_('th',{},tr(a)),H_('td',{class:m?'mono':''},m?String(b):tr(String(b))));
 const openB=(id,t,v)=>id&&opt.open&&(!opt.obj||opt.obj(id))?H_('button',{class:'l',type:'button',onclick:()=>opt.open(id,v)},tr(t)):null,act_=(S.edges.find(e=>e.ha==='Active')||{}).eid;
 if(n.type==='lbsvc')return H_('div',{class:'lbd-dp'},H_('div',{class:'fl-dh'},H_('span',{class:'fl-dk'},tr('Load balancer')),H_('b',{},S.name),H_('span',{class:'grow'}),openB(S.sr_id,'Open gateway'),' ',openB(act_,'Open active Edge')),H_('table',{class:'fl-dtab'},H_('tbody',{},
  row('Mode',S.mode==='one-arm'?'One-arm':S.mode==='inline'?'Inline':'Not determined'),row('Why',S.why),row('Gateway',S.gw_name),row('Service interfaces',S.sif.map(z=>`${z.name} ${z.ip}`).join(', '),1),row('Size',S.size),
  row('Edges',S.edges.map(haTxt).join(', '),1),row('Error log level',S.err_level),row('Configuration',d.src==='live'?'Read from NSX now':'Synced configuration'),
  row('SNAT ports',S.snat&&S.snat.read?(S.snat.pools.length?`${S.snat.pools.length} ${tr('SNAT pools')} · ${S.snat.ips} IP · ${big(S.snat.alloc)} ${tr('ports allocated')} · ${tr('highest')} ${S.snat.pct}%`:tr('No SNAT pool on this load balancer')):S.snat?tr('SNAT ports not read'):'',1))),
  ...(S.snat&&S.snat.read&&S.snat.pools.length?[H_('h3',{},tr('SNAT ports')),snatTable(S.snat.pools,1),H_('p',{class:'mut'},tr(SNAT_NOTE))]:[]),
  H_('p',{class:'mut'},tr('NSX: one-arm mode requires virtual server SNAT; in inline mode the load balancer is in the traffic path between the client and the server (NSX 4.2 Load Balancer Topologies)')));
 if(n.type==='vs'){const v=n.data,p=d.pools[v.pool],cm=connModel(v,p,S);
  return H_('div',{class:'lbd-dp'},H_('div',{class:'fl-dh'},H_('span',{class:'fl-dk'},tr('Virtual server')),H_('b',{},v.name),H_('span',{class:'grow'}),openB(S.id,'Open the Virtual Servers tab','vs')),
   H_('div',{class:'lbd-cwrap'},drawConn(cm)),
   H_('table',{class:'fl-dtab'},H_('tbody',{},row('VIP',`${v.vip}:${v.ports.join(',')}`,1),row('State',v.enabled?sv(v.state)||'Not read':'Disabled'),row('Current sessions',v.cur!=null?big(v.cur):v.ses&&v.ses.read?`${big(vsSes(v))} (${tr('rows in the session table')})`:'',1),row('Type',v.kind_name),row('Application profile',`${v.app.name} (${v.app.type}${v.app.idle?' · idle '+v.app.idle+' s':''}${v.app.xff?' · X-Forwarded-For '+v.app.xff:''})`,1),
    row('Client SSL',v.cssl?`${v.cssl.profile} · ${v.cssl.cert}${v.cssl.cn?' (CN '+v.cssl.cn+')':''}${v.cssl.exp?' · expires '+ago(v.cssl.exp):''}`:'',1),row('Server SSL',v.sssl?`${v.sssl.profile}${v.sssl.cert?' · '+v.sssl.cert:''}`:'',1),
    row('TLS',v.tls_end?(v.tls_server?'Ends at the load balancer and starts again to the pool members (server SSL)':'Ends at the load balancer (client SSL). Plain HTTP to the pool members'):v.kind==='ssl_pass'?'The load balancer passes TLS through to the pool members (inference from the port)':'Not used by the load balancer'),
    row('Persistence',v.persist?`${v.persist.name} (${v.persist.type}${v.persist.cookie?' '+v.persist.cookie:''}${v.persist.timeout?' · '+v.persist.timeout+' s':''})`:'None',!!v.persist),
    row('Default pool',p?p.name:v.pool?v.pool:'None',1),row('L7 rules to other pools',(v.rules||[]).map(r=>`${r.match} → ${String(r.path).split('/').pop()}`).join('; '),1),row('Sorry pool',v.sorry?String(v.sorry).split('/').pop():'',1),
    row('Access log',v.alog.on?(v.alog.sig?'On · significant events only':'On'):'Off'),row('Access list control',v.alog.acl&&v.alog.acl.on?`${v.alog.acl.action} · ${v.alog.acl.group}`:'',1),
    row('Max concurrent connections',v.maxconn,1),row('Max new connection rate',v.maxrate,1))),sesBlock(cm),accBlock(st,v,S,opt))}
 if(n.type==='pool'){const p=n.data;return H_('div',{class:'lbd-dp'},H_('div',{class:'fl-dh'},H_('span',{class:'fl-dk'},tr('Pool')),H_('b',{},p.name),H_('span',{class:'grow'}),openB(S.id,'Open the Pool tab','pool')),H_('table',{class:'fl-dtab'},H_('tbody',{},
  row('Algorithm',p.algo,1),row('SNAT',`${p.snat}${p.snat_ips.length?' · '+p.snat_ips.join(', '):''}`,1),row('Members up',p.up==null?'Not read':`${p.up} / ${p.total}`,1),row('Minimum active members',p.min_active,1),
  row('Used by',(p.used||[]).join(', '),1),row('TCP multiplexing',p.mux?'On':''),
  row('SNAT ports',p.snat_use?(p.snat_use.pct!=null?`${big(p.snat_use.alloc)} / ${big(p.snat_use.range)}${(p.snat_use.ips||[]).length>1?' × '+p.snat_use.ips.length+' IP':''} · ${p.snat_use.pct}%`:`${tr('Not read')}${p.snat_use.err?' · '+p.snat_use.err:''}`):'',1),
  row('SNAT pool shared with',p.snat_use&&S.snat&&S.snat.pools?[...new Set(S.snat.pools.filter(z=>(p.snat_use.pools||[]).includes(z.name)).flatMap(z=>z.used||[]).filter(n=>n!==p.name))].join(', '):'',1))),
  ...(p.snat_use&&(p.snat_use.ips||[]).length?[H_('h3',{},tr('SNAT ports')),snatTable([{ips:p.snat_use.ips,range:p.snat_use.range,factor:p.snat_use.factor}]),H_('p',{class:'mut'},`${tr(p.snat_use.src==='pool'?'SNAT pool of this pool read from the Edge (get load-balancer <lb> pool <pool> snat-pools).':'Matched by SNAT address in the load balancer SNAT pools (the per-pool command was not read).')} ${tr(SNAT_NOTE)}`)]:[]),
  H_('h3',{},tr('Health monitors')),(p.mon||[]).length||p.pmon?H_('table',{class:'lbd-st'},H_('thead',{},H_('tr',{},['Monitor','Type','Request','Expected response','Interval','Failures to mark down','Timeout'].map(c=>H_('th',{},tr(c))))),
   H_('tbody',{},[...(p.mon||[]).map(m=>H_('tr',{},[m.name,m.type,`${m.method||''} ${m.url||''}${m.port?' :'+m.port:''}${m.send?' send '+m.send:''}`.trim()||'-',(m.codes||[]).join(', ')||m.body||m.receive||(m.type==='TCP'?tr('TCP connection opens'):m.type==='ICMP'?tr('Echo reply'):'-'),m.interval!=null?m.interval+' s':'-',m.fall??'-',m.timeout!=null?m.timeout+' s':'-'].map(c=>H_('td',{class:'mono'},String(c))))),
    ...(p.pmon?[H_('tr',{},[p.pmon.name,'Passive',tr('Real traffic'),'-','-',p.pmon.max_fails??'-',p.pmon.timeout!=null?p.pmon.timeout+' s':'-'].map(c=>H_('td',{class:'mono'},String(c))))]:[])])):H_('p',{class:'mut'},tr('No health monitor: members are treated as up')),
  H_('h3',{},tr('Pool members')),H_('table',{class:'lbd-st'},H_('thead',{},H_('tr',{},['Member','Address','State','Weight','Admin state','Check','Last state change (UTC)','Reason'].map(c=>H_('th',{},tr(c))))),
   H_('tbody',{},p.members.map(m=>H_('tr',{class:m.state&&m.state!=='up'?'t-bad':''},[m.vm||m.name||'-',`${m.ip}${m.port?':'+m.port:''}`,m.state||tr('Not read'),m.weight,m.admin,m.check||'-',m.changed||'-',m.why||'-'].map(c=>H_('td',{class:'mono'},String(c))))))))}
 if(n.type==='member'){const m=n.data;return H_('div',{class:'lbd-dp'},H_('div',{class:'fl-dh'},H_('span',{class:'fl-dk'},tr('Pool member')),H_('b',{},m.vm||m.ip),H_('span',{class:'grow'}),openB(m.vmid,'Open VM'),' ',openB(m.oid,'Open vNIC'),' ',m.ip&&opt.ip?H_('button',{class:'l',type:'button',onclick:()=>opt.ip(m.ip)},tr('Find connections')):null),H_('table',{class:'fl-dtab'},H_('tbody',{},
  row('Address',`${m.ip}${m.port?':'+m.port:''}`,1),row('State',m.state||'Not read'),row('Check',m.check,1),row('Failures',m.fails,1),row('Last state change (UTC)',m.changed,1),row('Reason',m.why,1),row('Weight',m.weight,1),row('Admin state',m.admin,1),row('Segment',m.seg,1))))}
 return null}

// ───────────────────────── 화면(탭 내용)
function view(d,opt){opt=opt||{};const k=K();if(!k)return document.createTextNode('');const {H_}=k,S=d.svc,st=STATE[S.id]=STATE[S.id]||{open:{},sel:'svc'};
 const root=H_('div',{class:'lbd'}),wrap=H_('div',{class:'lbd-wrap'}),det=H_('div',{class:'fl-det lbd-det',role:'region','aria-live':'polite','aria-label':tr('Details')});
 const head=H_('div',{class:'lbd-head'},H_('b',{},tr('Structure')),H_('span',{class:'mut'},`${tr('Virtual servers')} ${d.vs.length} · ${tr('Pools')} ${Object.keys(d.pools).length} · ${tr('Pool members')} ${Object.values(d.pools).reduce((a,p)=>a+p.total,0)}`),
  H_('span',{class:'grow'}),H_('span',{class:'mut'},tr('Select a card to see how it works and what it is connected to. Double-click a card (or ↗) to open its object. Drag a card to Path diagnosis, Health check or a board.')),
  // 그림 내보내기(LExport, ux-vision 9-3절): 구조 SVG 를 PNG · JPEG · SVG 로
  window.LExport?LExport.button(()=>{const el=wrap.querySelector('svg.lbd-svg');return el?{kind:'svg',el,meta:{screen:'lb-structure',title:tr('Load balancer structure'),target:S.name||S.id||'',t:Date.now()}}:null}):'');
 const notes=[d.note,...Object.entries(Object.entries(d.rerr||{}).reduce((o,[a,b])=>((o[b]=o[b]||[]).push(tr({vs:'Virtual server status',pool:'Pool status',hc:'Member health checks',ses:'Session table'}[a]||a)),o),{})).map(([b,a])=>`${a.join(' · ')}: ${b}`)].filter(Boolean);
 // 카드 → 실제 개체(LBLINK-N1): LB = Tier-1 게이트웨이(없으면 Active Edge), 가상 서버 · Pool = 이 LB의 Virtual Servers · Pool 탭(인벤토리에 가상 서버 · Pool 개체는 없다), 멤버 = VM(없으면 vNIC, 그것도 없으면 IP로 연결 찾기)
 const has=id=>!!(id&&opt.open&&(!opt.obj||opt.obj(id))),act_=(S.edges.find(e=>e.ha==='Active')||{}).eid;
 const nav=n=>{if(n.type==='lbsvc')return has(S.sr_id)?{t:'Open gateway',fn:()=>opt.open(S.sr_id)}:has(act_)?{t:'Open active Edge',fn:()=>opt.open(act_)}:null;
  if(n.type==='vs')return has(S.id)?{t:'Open the Virtual Servers tab',fn:()=>opt.open(S.id,'vs')}:null;if(n.type==='pool')return has(S.id)?{t:'Open the Pool tab',fn:()=>opt.open(S.id,'pool')}:null;
  if(n.type==='member'){const m=n.data;return has(m.vmid)?{t:'Open VM',fn:()=>opt.open(m.vmid)}:has(m.oid)?{t:'Open vNIC',fn:()=>opt.open(m.oid)}:opt.ip&&m.ip?{t:'Find connections',fn:()=>opt.ip(m.ip)}:null}return null};
 const seen=()=>{try{const r=det.getBoundingClientRect(),h=window.innerHeight||0;if(h&&(r.top>h-60||r.bottom<0))det.scrollIntoView({behavior:'smooth',block:'start'})}catch{}};      // 상세 창이 화면 밖일 때만 부드럽게
 const draw=()=>{const vm=model(d,st);const svg=drawTree(vm,{nav,pick:n=>{if(n.act==='allVs'){st.allVs=1;return draw()}if(n.act==='open'){st.open[n.pool]=1;return draw()}st.sel=n.id;mark(vm);det.replaceChildren(detail(n,d,st,opt,nav)||'');seen()}});vm.svg=svg;
  wrap.replaceChildren(svg);
  // 끌어 놓기: 카드 = 그 개체(멤버 vNIC 또는 이 LB) · 글자 = IP(경로 진단 칸에 놓으면 들어간다)
  svg.querySelectorAll('.lbd-card[draggable]').forEach(g=>{g.addEventListener('mousedown',()=>{wrap.setAttribute('draggable','true');wrap._n=vm.nodes.find(z=>z.id===g.dataset.id)})});
  const cur=vm.nodes.find(n=>n.id===st.sel)||vm.nodes[0];mark(vm);det.replaceChildren(detail(cur,d,st,opt,nav)||'')};
 const mark=vm=>highlight(vm,st.sel,vm.svg);
 wrap.addEventListener('dragstart',e=>{wrap.classList.add('lbd-dragging');const n=wrap._n;if(!n||!n.drag){e.preventDefault();return}e.dataTransfer.effectAllowed='copy';e.dataTransfer.setData('text/plain',n.drag.ip||'');
  const o=n.drag.oid&&opt.obj?opt.obj(n.drag.oid):opt.obj?opt.obj(S.id):null;if(o&&opt.drag)opt.drag([o])});
 wrap.addEventListener('dragend',()=>{wrap.classList.remove('lbd-dragging');wrap.removeAttribute('draggable');wrap._n=null});wrap.addEventListener('mouseup',()=>setTimeout(()=>{if(!wrap.classList.contains('lbd-dragging')){wrap.removeAttribute('draggable');wrap._n=null}}));
 const me_=S.edges.find(e=>e.id===S.id),em=d.empty?H_('p',{class:'t-warn'},me_&&me_.ha_src==='manager'?tr('This Edge returned no load balancer state.'):tr('This Edge returned no load balancer state. The load balancer may be Standby on this Edge now (the HA role shown is from the last sync).'),d.empty.peer&&opt.open?[' ',H_('button',{class:'l',type:'button',onclick:()=>opt.open(d.empty.peer)},`${tr('Open the load balancer on')} ${d.empty.peer_name}`)]:''):null;
 const hac=S.edges.filter(e=>e.ha_src==='manager'&&e.ha_changed).map(e=>H_('p',{class:'t-warn'},`${e.name}: ${tr(`HA changed since the last inventory sync (synced: ${e.ha_sync}, now: ${e.ha}). Sync to update the tree.`)}`));
 // 선 색 범례(LBCOLOR-N1)
 const lg=H_('div',{class:'lbd-lg'},...[['','Normal'],['lbd-warn','Pool partly up · member down in it'],['lbd-bad','Pool down or missing · virtual server or member down'],['lbd-off','Virtual server disabled'],['lbd-unk','State not read']].map(([c,t])=>H_('span',{},H_('i',{class:'lbd-lgl '+c}),tr(t))),H_('span',{class:'mut'},tr('Point at a line to see why')));
 root.append(head,lg,...notes.map(t=>H_('p',{class:'t-warn'},t)),...hac,...(em?[em]:[]),wrap,det);draw();return root}

window.LynceusLB={view,model,connModel,layout,drawTree,drawConn,parseAcc,accSummary,related,highlight,sesBlock,_state:STATE,version:1};
})();
