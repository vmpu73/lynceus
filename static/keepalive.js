// KEEPALIVE-N1: LB 세션 표의 행 하나에서 TCP keep-alive 동작을 확인한다.
// NSX 세션 표에는 유휴 · 시간 제한 칸이 없고, keep-alive는 클라이언트 · 서버 OS의 소켓 설정이라 LB가 알려 줄 수 없다. 패킷으로만 보인다.
// 행 동작은 기존 패킷 캡처 화면을 그 연결(클라이언트 쪽 · 서버 쪽)로 미리 채울 뿐이다. 시작은 사용자가 캡처 화면에서 누르고,
// 그때 기존 확인 창(devConfirm('cap'))이 먼저 뜬다. 끝나면 /api/cap/<id>/keepalive 요약을 캡처 결과 아래에 보인다.
(()=>{
const DEF_SECS=120,MAXPT=5;      // 기본 길이(초): 탐침은 흔히 45~75초 이상 간격. MAXPT: Edge 하나에서 함께 잡을 수 있는 지점 수(capture.py)
const TT=s=>typeof T==='function'?T(s):s;
// 'a.b.c.d:port' · 'v6::addr:port' → [주소, 포트]. 주소:포트가 아니면 null
const ap=v=>{const s=String(v&&typeof v==='object'?(v.v??''):v??'').trim(),i=s.lastIndexOf(':');if(i<1)return null;const a=s.slice(0,i).replace(/^\[|\]$/g,''),p=+s.slice(i+1);if(!/^[0-9a-fA-F.:]+$/.test(a)||!(p>0&&p<65536))return null;return[a,p]};
// 세션 행([표, 프로토콜, 클라이언트, VIP, SNAT, 서버]) → 확인할 두 연결
function tuples(row){const c=ap(row[2]),v=ap(row[3]),s=ap(row[4]),d=ap(row[5]),l7=String(row[0]||'').startsWith('l7')||/Not shown for L7/.test(String(row[5]||''));
 if(!c||!v)return null;return{client:[c[0],c[1],v[0],v[1]],server:s&&d?[s[0],s[1],d[0],d[1]]:null,l7}}
const udp=row=>/udp|^17$/i.test(String(row[1]||''));
// 캡처 필터(tcpdump): 두 연결의 양방향만, 주소 · 포트 · 방향을 모두 고정(app/keepalive.py bpf 와 같은 식)
const one=(a,p,b,q)=>`(src host ${a} and src port ${p} and dst host ${b} and dst port ${q}) or (src host ${b} and src port ${q} and dst host ${a} and dst port ${p})`;
const bpf=k=>'tcp and ('+['client','server'].filter(z=>k[z]).map(z=>one(...k[z])).join(' or ')+')';
// LB 개체 → LB가 Active인 Edge의 그 게이트웨이(SR) 인터페이스. 트리의 HA가 지금 값(ha_now, HA-STALE-N2)이면 그것을 쓴다
function points(lbId,I){I=I||idx;const x=I[lbId];if(!x)return{err:'This load balancer is not in the inventory. Sync the inventory and try again.'};
 const st=y=>y.ha_now||y.ha,L=Object.values(I).filter(y=>y.kind==='lb'&&y.lb===x.lb),act=st(x)==='Active'?x:L.find(y=>st(y)==='Active');
 if(!act)return{err:'No Edge reports this load balancer as Active, so there is no place to capture. Sync the inventory and try again.'};
 const own=y=>y.kind==='lif'&&y.edge===act.edge&&(act.sr?y.sr===act.sr:!!act.lr&&y.lr===act.lr),R={service:0,uplink:1,routerlink:2,downlink:3};
 const P=Object.values(I).filter(own).sort((a,b)=>(R[a.ptype]??4)-(R[b.ptype]??4)||String(a.name).localeCompare(String(b.name)));
 if(!P.length)return{lb:act,err:NOIF,ask:!act.sr&&!act.lr};      // ask: 이전 트리(KEEPALIVE-N1 이전 동기화)의 LB에는 sr · lr이 없다 → 서버가 동기화한 구성으로 찾는다(KEEPALIVE-N2)
 return{lb:act,pts:P.slice(0,MAXPT),cut:P.length>MAXPT}}
const NOIF='No interface of the gateway of this load balancer was found on its Active Edge. Sync the inventory and try again.';
// 트리에 sr · lr이 없을 때: 서버가 동기화한 Policy 구성(LB 서비스 → 게이트웨이 → 'SR-'+이름)으로 찾은 SR 인터페이스. 이름이 둘 이상 맞으면 추측하지 않고 이유를 돌려준다
async function pointsSrv(lbId,P,I){I=I||idx;let r;try{r=await api(`/api/keepalive/points/${encodeURIComponent(lbId)}?edge=${encodeURIComponent(P.lb.edge||'')}`)}catch(e){return{lb:P.lb,err:NOIF}}
 const L=(r&&r.ok&&Array.isArray(r.lifs)?r.lifs:[]).map(i=>I[i]).filter(Boolean);
 if(!L.length)return{lb:P.lb,err:NOIF,why:r&&!r.ok&&r.why||''};
 return{lb:P.lb,pts:L.slice(0,MAXPT),cut:L.length>MAXPT,srv:1}}
const nm=y=>typeof full==='function'?full(y):`${y.edge_name||y.edge} / ${y.router||''} / ${y.name}`;
// 행 동작: 캡처 화면을 채운다(아직 장비에는 아무것도 만들지 않는다)
async function prep(lbId,row){const k=tuples(row);if(!k)return toast(TT('This row has no client or VIP address and port, so it cannot be prepared.'));
 let P=points(lbId);if(P.err&&P.ask)P=await pointsSrv(lbId,P);if(P.err)return toast(TT(P.err)+(P.why?' '+TT(P.why):''));const f=bpf(k);
 picked=P.pts.map(y=>({id:y.id,name:nm(y),expr:f}));capExpr='';
 capKA={ka:{client:k.client,server:k.server,l7:k.l7,lb:P.lb.name||''},secs:DEF_SECS,cut:P.cut,edge:P.lb.edge,lbName:P.lb.name||''};go('cap')}
// 행 끝의 단추(Operator만). UDP 행은 TCP keep-alive가 없어 끈다
function rowBtn(lbId,row){if(typeof can==='function'&&!can('operator','capture'))return '';const u=udp(row),k=tuples(row);
 return $('button',{class:'s',type:'button','data-ka':'1',disabled:u||!k,title:TT(u?'UDP has no TCP keep-alive.':'Prepare a packet capture of this connection to see its keep-alive behaviour'),onclick:()=>prep(lbId,row)},'Check keep-alive')}
// 캡처 화면 위 안내(미리 채웠을 때)
function note(c){if(!c)return null;const k=c.ka;return $('div',{class:'card','data-ka-note':'1'},$('h2','Check keep-alive'),
 $('p',TT('The capture points and filter below are prepared for one session of this load balancer: the client side and the server side on the Edge where the load balancer is Active. Nothing is created on the Edge until you press Start capture.')),
 $('p',TT(`Client side: ${k.client[0]}:${k.client[1]} ↔ ${k.client[2]}:${k.client[3]}`)),
 k.server?$('p',TT(`Server side: ${k.server[0]}:${k.server[1]} ↔ ${k.server[2]}:${k.server[3]}`)):$('p',{class:'mut'},TT(k.l7?'Server side: not in the session table for L7. The load balancer opens its own connection to the pool member, so only the client side is captured.':'Server side: not in the session table, so only the client side is captured.')),
 $('p',{class:'mut'},TT(`Length is set to ${c.secs} seconds. Keep-alive probes are often sent only every 45 to 75 seconds or less often, so a short capture may see none. You can change the length (up to 300 seconds).`)),
 $('p',{class:'mut'},TT('The session table has no idle or timeout column, and TCP keep-alive is a socket setting of the client and server operating systems, so the load balancer cannot report it. This check shows only what is observed in the capture.')),
 $('p',{class:'mut'},TT('Bytes saved per packet is set to Full (1600 bytes) so that plain-text HTTP headers can be read.')),
 c.cut?$('p',{class:'mut'},TT('The gateway has more interfaces than one Edge can capture together (5). The first 5 are selected.')):null)}
const fs=v=>v==null?'':(Math.round(v*10)/10).toLocaleString();
// 캡처 요약 한 쪽 → 문장 목록(영문, T()로 번역)
function lines(s){const A=s.a,B=s.b,who=w=>w==='a'?A.role:B.role,o=[];
 if(s.skipped)return[[TT(s.skipped==='l7'?'Not captured: for L7 the session table shows only the client side, so the server connection is not known.':'Not captured: the session table did not show this side.'),'mut']];
 if(!s.pkts)return[[TT('No packet of this connection was observed in the capture. The connection may have closed before the capture started, or it passes a different interface or Edge.'),'warn']];
 o.push([TT(`Observed in the capture at ${s.point}: ${s.pkts} packets over ${fs(s.span)} s.`),'']);
 if(s.ka&&s.ka.length)for(const k of s.ka){o.push([TT(`TCP keep-alive sent by ${who(k.by)}: ${k.n}. Acknowledged by ${who(k.by==='a'?'b':'a')}: ${k.acks}.`),'ok']);
  if(k.iv)o.push([TT(`Interval between keep-alives from ${who(k.by)}: min ${fs(k.iv.min)} s, median ${fs(k.iv.med)} s, max ${fs(k.iv.max)} s.`),'']);else o.push([TT('Only one keep-alive was observed, so no interval can be measured. A longer capture shows the interval.'),'mut'])}
 else o.push([TT('No TCP keep-alive was observed in the capture. The probes may be sent less often than the capture length, or the application may keep the connection open with its own messages. Try a longer capture (up to 300 seconds).'),'warn']);
 if(s.gaps&&s.gaps.length){o.push([TT(`Idle gaps (no packet for 5 s or more): ${s.ngaps}, longest ${fs(s.gaps[0].secs)} s.`),'']);for(const g of s.gaps)o.push([TT(`No packet from ${fs(g.from)} s to ${fs(g.to)} s (${fs(g.secs)} s).`),'mut'])}
 else o.push([TT('No idle gap of 5 s or more between packets.'),'mut']);
 if(s.lead!=null&&s.lead>=5)o.push([TT(`No packet in the first ${fs(s.lead)} s of the capture.`),'mut']);
 if(s.tail!=null&&s.tail>=5)o.push([TT(`No packet in the last ${fs(s.tail)} s of the capture.`),'mut']);
 for(const w of['a','b']){const h=s.http&&s.http[w];if(!h||!(h.connection.length||h.keep_alive.length))continue;
  if(h.connection.length)o.push([TT(`HTTP Connection header from ${who(w)}: ${h.connection.join(', ')}.`),'']);
  if(h.keep_alive.length)o.push([TT(`HTTP Keep-Alive header from ${who(w)}: ${h.keep_alive.join(', ')}.`)+(h.kv.timeout?' '+TT(`Timeout ${h.kv.timeout} s.`):'')+(h.kv.max?' '+TT(`Max requests ${h.kv.max}.`):''),''])}
 if(s.close)o.push([TT(s.close.kind==='RST'?`Closed by RST from ${who(s.close.by)} at ${fs(s.close.at)} s.`:`Closing started with FIN from ${who(s.close.by)} at ${fs(s.close.at)} s.`),s.close.kind==='RST'?'warn':'']);
 else o.push([TT('No FIN or RST was observed: the connection was still open when the capture ended.'),'mut']);
 return o}
// 캡처 결과 아래 요약 카드
async function render(id,d,box){if(!d.ka||d.state==='running')return;box.replaceChildren(typeof load==='function'?load('Loading',1):'');let r;try{r=await api(`/api/cap/${id}/keepalive`)}catch(e){return box.replaceChildren(typeof err==='function'?err(e):String(e))}
 box.replaceChildren($('div',{class:'card','data-ka-sum':'1'},$('h2','Keep-alive check'),
  $('p',{class:'mut'},TT('Observed in the capture only. The load balancer and this check cannot read the keep-alive settings of the client or server operating systems.')),
  ...r.sides.map(s=>$('div',{style:'margin:10px 0'},$('h3',{style:'margin:0 0 4px'},TT(s.side==='client'?'Client side':'Server side'),s.a.addr?$('span',{class:'mut'},`  ${s.a.addr} ↔ ${s.b.addr}`):''),
   $('div',{class:'mut',style:'font-size:12px'},TT(s.a.role)+' ↔ '+TT(s.b.role)),
   ...lines(s).map(([t,c])=>$('p',{class:c==='warn'?'t-warn':c==='mut'?'mut':'',style:'margin:2px 0'},t))))))}
window.KeepAlive={DEF_SECS,tuples,bpf,points,pointsSrv,prep,rowBtn,note,lines,render};
})();
