'use strict';
// 흐름도: 경로 진단(/api/diagnose) 결과와 Traceflow 관찰 결과를 같은 아이콘으로 그린다.
// 기호(라우터 · 스위치 · 벽돌 방화벽 · 구름 · 호스트 · Edge · 칩)는 guide.js 의 LynceusGlyph 를 그대로 쓴다(Troubleshooting guide 예시 그림과 같은 어휘).
// 그림 구성: 구역(ESX Host · Edge Node · 물리망 · NSX 밖) 안에 순서 번호가 붙은 카드, 카드 사이 흐름선(구역 안 = 실선,
//  호스트 ↔ Edge = Geneve 점선 + TEP 칩, Edge ↔ 물리망 = Uplink VLAN, 확인하지 않는 물리망 = 회색 점선),
//  방화벽은 따로 카드(DFW · GFW 벽돌 + 규칙 번호 · 이름 · 동작 · 적중 수), LB 는 VIP 카드에서 Pool 멤버로 갈라지는 묶음.
// 연결: LynceusFlow.path(d, opt) · LynceusFlow.trace(j, opt) → HTML 요소(가로로 넘치면 그림 칸 안에서 스크롤).
(()=>{
const NS='http://www.w3.org/2000/svg',tr=s=>typeof T==='function'?T(s):s;
const E=(t,a,...k)=>{const e=document.createElementNS(NS,t);for(const q in a||{}){const v=a[q];if(v!=null&&v!==false)e.setAttribute(q,v)}for(const c of k.flat(3))if(c!=null&&c!==false)e.append(c);return e};
const GG=(a,...k)=>E('g',a,...k);
// 글자: 번역할 글(tr)과 그대로 둘 값(이름 · 주소)을 나눈다
const TX=(x,y,t,cls,anc,raw)=>E('text',{x,y,class:'g-t '+(cls||''),'text-anchor':anc||'start'},document.createTextNode(raw?String(t):String(tr(t))));
const W_=(t,mono,sz)=>{const s=String(t),k=(sz||11.5)/11.5;return [...s].reduce((a,c)=>a+(/[가-힣]/.test(c)?11.6:mono?6.9:c===' '?3.4:/[il.,:'|]/.test(c)?3.3:/[mwMW]/.test(c)?9.4:/[A-Z]/.test(c)?7.6:6.4),0)*k};
const fit=(t,w,mono,sz)=>{let s=String(t);if(W_(s,mono,sz)<=w)return s;while(s.length>1&&W_(s+'…',mono,sz)>w)s=s.slice(0,-1);return s+'…'};
const GL=()=>window.LynceusGlyph;
// 구역 제목: 종류(굵게) + 이름(가는 글씨) 한 줄. 이름만 줄여 칸 안에 맞춘다
const zhead=(x,y,t0,n,w)=>{let t=t0,tw=W_(t,0,12.5);if(n&&w-tw-14<W_(n,1)){const sh=String(t0).split(' ')[0];if(sh!==t0&&w-W_(sh,0,12.5)-14>=W_(n,1)){t=sh;tw=W_(t,0,12.5)}}      /* 종류와 이름이 함께 들어가지 않으면 종류를 첫 낱말('ESX' · 'Edge')로 줄여 둘 다 보인다 */
 if(n&&w-tw-14<W_(n,1)&&W_(n,1)<=w)return E('text',{x,y,class:'g-t'},E('tspan',{class:'g-zt'},document.createTextNode(n)),E('title',{},document.createTextNode(t0+' '+n)));const e=E('text',{x,y,class:'g-t'},E('tspan',{class:'g-zt'},document.createTextNode(fit(t,w,0,12.5))),t!==t0?E('title',{},document.createTextNode(t0+' '+n)):null);if(n&&w-tw-14>30)e.append(E('tspan',{dx:8,class:'g-ts fl-zn'},document.createTextNode(fit(n,w-tw-14,1))));return e};
// 이 파일에서 새로 쓰는 글의 한국어(ko.js 에 없을 때만 채운다 — ko.js 가 우선). 서버 문구 중 값이 든 것은 패턴으로
const FK={"ESX Host · VLAN port group": "ESX 호스트 · VLAN 포트 그룹", "ESX Host": "ESX 호스트", "Edge Node": "Edge 노드", "Physical network": "물리망", "Outside NSX": "NSX 밖", "Pool members": "Pool 멤버", "Geneve": "Geneve", "Uplink VLAN": "Uplink VLAN", "Not traced": "추적 안 함", "Physical": "물리망", "Traffic path": "트래픽 경로", "Geneve overlay (TEP)": "Geneve 오버레이(TEP)", "Physical network (not checked)": "물리망(확인하지 않음)", "Not traced by Traceflow": "Traceflow가 추적하지 않음", "Rule allows": "규칙 허용", "Rule drops or rejects": "규칙 차단 · 거부", "Firewall not used": "방화벽 거치지 않음", "Member up": "멤버 Up", "Member down": "멤버 Down", "Not used": "거치지 않음", "Not read": "읽지 못함", "Delivered": "전달됨", "Dropped": "차단됨", "Delivered to VIP": "VIP에 전달됨", "Not checked by Lynceus": "Lynceus가 확인하지 않음", "Not checked by Lynceus (physical network)": "Lynceus가 확인하지 않음(물리망)", "ToR / L3 switch": "ToR / L3 스위치", "Injected at the vNIC": "vNIC에서 주입", "Delivered to the vNIC": "vNIC에 전달", "Sent out of the uplink": "Uplink로 내보냄", "Not traced further": "더 추적하지 않음", "Distributed (on the host)": "분산(호스트에서 처리)", "Not used on this path": "이 경로에서 거치지 않음", "NAT rule: Bypass": "NAT 룰이 Bypass", "Rules not applied": "룰 적용 안 함", "GFW not applied": "GFW 검사 제외", "Bypass: the gateway firewall of this gateway does not apply its rules to traffic of this NAT rule": "Bypass: 이 게이트웨이의 GFW 룰을 이 NAT 룰의 트래픽에 적용하지 않습니다", "Not readable": "읽지 못함", "No matching rule": "맞는 규칙 없음", "Hit count not read": "적중 수를 읽지 못함", "No translation": "변환 없음", "Segment": "세그먼트", "Service router (SR)": "서비스 라우터(SR)", "Distributed router (DR)": "분산 라우터(DR)", "Not read by Lynceus": "Lynceus가 읽지 않음", "Avi virtual service": "Avi 가상 서비스", "Load balancer": "로드 밸런서", "hits": "적중", "up": "Up", "via": "경유", "Pool": "Pool", "not traced": "추적 안 함", "Pool member": "Pool 멤버", "Health check": "상태 확인", "No health check information": "상태 확인 정보 없음", "Rule": "규칙", "Observations": "관찰", "Reason": "이유", "The load balancer opens a new connection to a pool member. Traceflow does not follow it": "로드 밸런서가 Pool 멤버로 새 연결을 엽니다. Traceflow는 이 연결을 따라가지 않습니다", "Hop list": "구간 목록", "Numbers show the order. Firewall cards show the rule that decides this traffic (rule ID, name, action, hits). Select a card to open the object.": "번호는 순서입니다. 방화벽 카드는 이 트래픽을 판정하는 규칙(규칙 ID · 이름 · 동작 · 적중 수)을 표시합니다. 카드를 선택하면 해당 개체가 열립니다.", "Path": "경로", "The Traceflow object was deleted on NSX Manager while it was running (by a user, or by another Lynceus that uses the same appliance identity). Run it again": "실행 중에 NSX Manager에서 Traceflow 개체가 삭제되었습니다(사용자 또는 같은 어플라이언스 표식을 쓰는 다른 Lynceus). 다시 실행합니다", "Invalid port": "포트가 올바르지 않습니다", "Invalid protocol": "프로토콜이 올바르지 않습니다"};
const FP=[[/^The source and the destination are the same address \((.+)\)\. Enter the address of the other end as the destination$/,['출발지와 목적지가 같은 주소입니다(',1,'). 목적지에는 상대편 주소를 입력합니다']],
 [/^NSX could not run this Traceflow: (.+)$/,['NSX가 이 Traceflow를 실행하지 못했습니다: ',1]],
 [/^NSX returned no observation within (\d+) seconds\. Check that the source VM is powered on and that the host of the source VM is connected to NSX Manager, then run it again$/,['NSX가 ',1,'초 안에 관찰 결과를 주지 않았습니다. 출발지 VM이 켜져 있고 그 호스트가 NSX Manager에 연결되어 있는지 확인한 뒤 다시 실행합니다']],
 [/^Left NSX through uplink (\S+) of (.+) on (\S+) toward (\S+)\. Traceflow does not follow the packet into the physical network$/,[3,'의 ',2,' Uplink ',1,'(으)로 NSX를 벗어나 ',4,' 쪽으로 나갔습니다. Traceflow는 물리망 안까지 따라가지 않습니다']],
 [/^The source IP must belong to a VM on an NSX segment \((\S+) is on a port group that is not an NSX segment\)$/,['출발지 IP는 NSX 세그먼트에 연결된 VM이어야 합니다(',1,'은(는) NSX 세그먼트가 아닌 포트 그룹에 연결됨)']]];
try{if(typeof KO!=='undefined'&&KO&&KO.x){for(const k in FK)if(KO.x[k]==null)KO.x[k]=FK[k];if(KO.p)for(const f of FP){const k=f[0].source.replace(/^\^/,'').slice(0,2);(KO.p[k]=KO.p[k]||[]).unshift(f)}}}catch{}
const big=n=>n==null||n===''?'':n>=1e9?(n/1e9).toFixed(1)+'B':n>=1e6?(n/1e6).toFixed(1)+'M':n>=1e4?(n/1e3).toFixed(1)+'K':Number(n).toLocaleString();
const ipOf=s=>(String(s||'').match(/\d+\.\d+\.\d+\.\d+|[0-9a-f:]*:[0-9a-f:]+/i)||[''])[0];
const vmOf=p=>String(p||'').split('.vmx@')[0].split('@')[0];

// ── 아이콘(카드 위쪽 가운데, cx · cy 기준) ─────────────────────
function icon(k,cx,cy,st){const g=GL();
 switch(k){
  case 'vm':return GG({class:'fl-ic'},E('rect',{x:cx-15,y:cy-12,width:30,height:21,rx:2.5,class:'g-vmi fl-vmf'}),E('path',{d:`M${cx-7} ${cy+14}h14M${cx} ${cy+9}v5`,class:'g-vmi'}));
  case 'se':return GG({class:'fl-ic'},E('rect',{x:cx-15,y:cy-12,width:30,height:21,rx:2.5,class:'g-vmi fl-vmf'}),E('path',{d:`M${cx-7} ${cy+14}h14M${cx} ${cy+9}v5`,class:'g-vmi'}),TX(cx,cy+2,'SE','fl-ict','middle',1));
  case 'cloud':return GG({},g.cloud(cx,cy+2,54));
  case 'tor':return g.router(cx,cy,15,'g-rphy');
  case 'sr':return g.router(cx,cy,15,'g-rnsx');
  case 'dr':return g.router(cx,cy,15,'g-rnsx g-rdr');
  case 'vpc':return GG({},g.router(cx,cy,15,'g-rnsx'),E('rect',{x:cx-22,y:cy-19,width:44,height:38,rx:6,class:'fl-vpcb'}));
  case 'seg':return g.sw(cx,cy,44,24);
  case 'fw':return GG({class:'fl-fw '+(st||'')},g.brick(cx-15,cy-11,30,22));
  case 'nat':return GG({class:'fl-nat'},E('rect',{x:cx-17,y:cy-14,width:34,height:28,rx:4,class:'fl-natb'}),E('path',{d:`M${cx-10} ${cy-5}h17m-4 -4l4 4l-4 4M${cx+10} ${cy+5}h-17m4 -4l-4 4l4 4`,class:'fl-nata'}));
  case 'lb':return GG({class:'fl-lb'},E('circle',{cx,cy,r:15,class:'fl-lbc'}),E('path',{d:`M${cx-9} ${cy}h6M${cx-3} ${cy}l10 -7M${cx-3} ${cy}h10M${cx-3} ${cy}l10 7`,class:'fl-lba'}),E('circle',{cx:cx-3,cy,r:2.2,class:'fl-lbd'}));
  case 'br':return GG({class:'fl-br'},E('rect',{x:cx-20,y:cy-13,width:40,height:26,rx:4,class:'fl-natb'}),E('path',{d:`M${cx-14} ${cy+8}v-7a14 9 0 0 1 28 0v7M${cx-17} ${cy+1}h34`,class:'fl-nata'}));      /* L2 bridge: 다리 */
  case 'nic':return GG({},E('rect',{x:cx-17,y:cy-9,width:34,height:18,rx:3,class:'fl-nic'}),[0,1,2,3].map(i=>E('path',{d:`M${cx-11+i*7} ${cy-4}v8`,class:'fl-nicl'})));
  case 'tep':return GG({},E('rect',{x:cx-17,y:cy-9,width:34,height:18,rx:3,class:'fl-tep'}),TX(cx,cy+4,'TEP','fl-tept','middle',1));
  default:return GG({},E('circle',{cx,cy,r:13,class:'fl-gen'}),TX(cx,cy+4,'?','fl-ict','middle',1))}}

// 자물쇠(TLS): cls fl-lockon = TLS 유지 · fl-lockend = 여기서 TLS가 끝남(열린 고리)
const lock=(cx,cy,cls)=>GG({class:'fl-lock '+(cls||'')},E('rect',{x:cx-5.5,y:cy-2,width:11,height:8.5,rx:1.6}),E('path',{d:cls==='fl-lockend'?`M${cx-3.2} ${cy-2}v-3.2a3.2 3.2 0 0 1 6.2 -1`:`M${cx-3.2} ${cy-2}v-3.2a3.2 3.2 0 0 1 6.4 0v3.2`}));
// ── 그리기: stations = [{k, title, lines:[[글, mono]], st, zone:{t,n}, fw:{act,rule,id,hits,sub}, link, group:[...], id, tip, w}] ──
const CW=150,FW=124,CH=116,ZH=34,PADX=14,GAP=40,FZ=272,LW=196;
const tp1=(T,n)=>n&&T&&T[n]&&T[n][0]||'';
const ZT={vhost:'ESX Host · VLAN port group',host:'ESX Host',edge:'Edge Node',phys:'Physical network',out:'Outside NSX',logical:'NSX',unknown:'Location not known'};
const LK={int:'',gen:'Geneve overlay',vlan:'Uplink VLAN',phy:'Not checked by Lynceus (physical network)',nt:'Not traced',unk:'Location not known'};
function draw(st,opt){opt=opt||{};const g=GL();if(!g)return document.createElement('div');
 const zk=s=>s.zone?s.zone.t+'|'+(s.zone.n||''):'logical|',maxW=Math.max(960,opt.width||1480),ROWG=46,X0=PADX+8;
 // 흐름선 종류와 카드 사이 간격: 같은 구역 안 GAP, 구역이 바뀌면 흐름선 종류에 따라 더 넓게
 st.forEach((s,i)=>{s.w=s.group?196:s.w||(s.k==='fw'?FW:CW);s.gap=0;if(!i)return;const p=st[i-1],ch=zk(p)!==zk(s),T_=[p.zone&&p.zone.t,s.zone&&s.zone.t];
  s.link=s.link||(!ch?'int':T_.includes('unknown')?'unk':T_.includes('edge')&&(T_.includes('host'))||T_[0]==='host'&&T_[1]==='host'&&p.zone.n&&s.zone.n&&p.zone.n!==s.zone.n?'gen':T_.includes('phys')||T_.includes('out')?(T_.includes('edge')?'vlan':'phy'):'int');
  // 경로 진단의 Geneve 구간: TEP 주소는 구성(전송 노드 상태 API)에서. Traceflow는 관찰한 TEP(s.tep)를 그대로 쓴다
  if(s.link==='gen'&&!s.tep&&opt.teps){const a=tp1(opt.teps,p.zone&&p.zone.n),b=tp1(opt.teps,s.zone&&s.zone.n);if(a&&b){s.tep=[a,b];s.tepCfg=1}}
  s.gap=ch?(s.link==='gen'?(s.tep?168:118):s.link==='vlan'?108:s.link==='unk'?118:88):GAP});
 const fan=st.length&&st[st.length-1].fan?st[st.length-1]:null,GF=fan&&fan.lbx?300:70,fanW=fan?GF+FZ+PADX:0;
 // 줄 나누기: 화면 폭(maxW)을 넘으면 다음 줄로. 마지막 카드는 Pool 멤버 묶음 자리까지 함께 본다
 const rows=[];let cur=[],x=X0;
 st.forEach((s,i)=>{const need=x+(cur.length?s.gap:0)+s.w+PADX+(i===st.length-1?fanW:0);if(cur.length&&need>maxW){rows.push(cur);cur=[];x=X0}if(cur.length)x+=s.gap;s.x=x;s.row=rows.length;cur.push(s);x+=s.w});
 if(cur.length)rows.push(cur);
 let y=10,W=0;rows.forEach(R=>{const hh=Math.max(...R.map(s=>s.group?Math.max(CH,s.group.length*64-10):CH))+(R.includes(fan)&&fan.ret?40:0);R.top=y;R.zh=hh+ZH+22;R.forEach(s=>{s.y=y+ZH+8;if(s.group){s.gy=s.y;s.gh=hh}});W=Math.max(W,R[R.length-1].x+R[R.length-1].w+PADX+8);y+=R.zh+ROWG});
 let H=y-ROWG+12;
 if(fan){fan.fx=fan.x+fan.w+GF;W=Math.max(W,fan.fx+FZ+PADX)}
 const bg=[],ln=[],fg=[];
 // 구역: 한 줄 안에서 이어진 같은 구역 카드를 한 상자로
 rows.forEach(R=>{for(let i=0;i<R.length;){let j=i;while(j+1<R.length&&zk(R[j+1])===zk(R[i]))j++;const a=R[i],b=R[j],z=a.zone||{t:'logical'},x0=a.x-PADX,x1=b.x+b.w+PADX,ic=z.t==='host'||z.t==='vhost'?g.hostIc:z.t==='edge'?g.edgeIc:null,zt=tr(ZT[z.t]||'NSX'),tx=x0+(ic?36:12);
  bg.push(GG({class:'g-zone fl-z fl-z-'+z.t},E('rect',{x:x0,y:R.top,width:x1-x0,height:R.zh,rx:6}),ic?ic(x0+10,R.top+10):null,zhead(tx,R.top+21,zt,z.n,x1-tx-8)));i=j+1}});
 // Pool 멤버 묶음: 호스트마다 구역(호스트를 모르면 'Pool members')
 if(fan){const by=new Map();fan.fan.forEach(m=>{const n=(m.zone&&m.zone.t==='host'&&m.zone.n)||'';by.has(n)||by.set(n,[]);by.get(n).push(m)});fan.fan=[].concat(...by.values());let yy=rows[fan.row].top;
  for(const[n,L]of by){const m0=L[0],sub=m0.link==='gen'&&m0.tep||m0.link==='vlan'?18:0,h=ZH+sub+L.length*54+4,zt=tr(n?'ESX Host':'Pool members'),zx=fan.fx-PADX;
   bg.push(GG({class:'g-zone fl-z '+(n?'fl-z-host':'fl-z-out')},E('rect',{x:zx,y:yy,width:FZ,height:h,rx:6}),n?g.hostIc(zx+10,yy+10):null,zhead(zx+(n?36:12),yy+21,zt,n,FZ-(n?44:20))));
   // 호스트 묶음마다 LB Edge → 호스트 구간: Geneve(TEP 쌍) 또는 VLAN. 구성 기준이라 툴팁에 밝힌다
   if(sub){const t_=m0.link==='gen'?E('text',{x:zx+24,y:yy+ZH+8,class:'g-t g-ts'},E('tspan',{class:'fl-gent'},document.createTextNode('Geneve')),E('tspan',{dx:6,class:'g-mono fl-tepl'},document.createTextNode(fit(`TEP ${m0.tep[0]} → ${m0.tep[1]}`,FZ-86,1)))):E('text',{x:zx+24,y:yy+ZH+8,class:'g-t g-ts fl-vlant'},document.createTextNode(fit(tr('VLAN · physical network (not checked)'),FZ-24)));
    bg.push(GG({},t_,E('title',{},document.createTextNode(m0.link==='gen'?`${tr('Geneve overlay (TEP)')}: ${m0.tep[0]} (${m0.edge||'Edge'}) → ${m0.tep[1]} (${n})\n${tr('From the NSX configuration (transport node state), not observed by Traceflow')}`:tr('The pool member is on a VLAN segment or port group: the Edge reaches it through the physical network, not Geneve')))))}
   L.forEach((m,k)=>{m.y=yy+ZH+sub+4+k*54});yy+=h+12}
  fan.ty=yy+2;H=Math.max(H,yy+(fan.fanTitle?26:6))}
 H+=40;
 // 흐름선
 const arr=(x1,y1,x2,y2,cls,dash)=>ln.push(E('path',{d:`M${x1} ${y1}L${x2-7} ${y2}`,class:'fl-ln '+cls+(dash?' fl-dash':''),'marker-end':`url(#fla-${cls})`}));
 const pill=(m,y,t,k)=>{const tw_=W_(tr(t),0,11)+16;ln.push(GG({class:'fl-pill fl-p-'+k},E('rect',{x:m-tw_/2,y:y-8.5,width:tw_,height:17,rx:8.5}),TX(m,y+4,t,'fl-pt','middle')))};
 const LT_=s=>s.link==='gen'?'Geneve':s.link==='vlan'?(s.vlan?'VLAN '+s.vlan:'Uplink VLAN'):s.link==='nt'?'Not traced':s.link==='unk'?'Not known':'Physical';
 st.forEach((s,i)=>{if(!i)return;const p=st[i-1],y=s.y+30,x1=p.x+p.w,x2=s.x;
  if(p.row!==s.row){const c={int:'fl-int',gen:'fl-gen',vlan:'fl-vlan',phy:'fl-phy',nt:'fl-phy',unk:'fl-phy'}[s.link]||'fl-int',py=p.y+30,R=rows[p.row],yc=R.top+R.zh+ROWG/2;
   ln.push(E('path',{d:`M${x1} ${py}H${x1+12}V${yc}H${x2-22}V${y}H${x2-7}`,class:'fl-ln '+c+(s.link==='phy'||s.link==='nt'||s.link==='unk'?' fl-dash':''),'stroke-linejoin':'round','marker-end':`url(#fla-${c})`}));
   if(s.link!=='int')pill((x2+x1)/2,yc,LT_(s),s.link);if(s.link==='gen'&&s.tep)ln.push(TX((x2+x1)/2+W_(tr('Geneve'),0,11)/2+16,yc+4,`TEP ${s.tep[0]} → ${s.tep[1]}`,'g-ts g-mono fl-tepl','start',1));return}
  if(p.group){p.group.forEach((m,k)=>{const yy=p.gy+k*64+23;ln.push(E('path',{d:`M${x1} ${yy}C${x1+20} ${yy} ${x2-24} ${y} ${x2-7} ${y}`,class:'fl-ln fl-int','marker-end':'url(#fla-fl-int)'}))});return}
  if(s.group){s.group.forEach((m,k)=>{const yy=s.gy+k*64+23;ln.push(E('path',{d:`M${x1} ${y}C${x1+24} ${y} ${x2-20} ${yy} ${x2-7} ${yy}`,class:'fl-ln fl-int','marker-end':'url(#fla-fl-int)'}))});return}
  const c={int:'fl-int',gen:'fl-gen',vlan:'fl-vlan',phy:'fl-phy',nt:'fl-phy',unk:'fl-phy'}[s.link]||'fl-int';arr(x1,y,x2,y,c,s.link==='phy'||s.link==='nt'||s.link==='unk');
  if(s.tlsIn&&s.link==='int')pill((x1+x2)/2,y-13,'TLS','tls');
  if(s.link==='gen'||s.link==='vlan'||s.link==='phy'||s.link==='nt'||s.link==='unk'){const m=(x1+x2)/2;pill(m,y-19,LT_(s),s.link);
   if(s.link==='gen'&&s.tep){ln.push(GG({},TX(m,y+20,fit(s.tep[0],x2-x1-8,1,11),'g-ts g-mono fl-tepl','middle',1),TX(m,y+34,'→ '+fit(s.tep[1],x2-x1-20,1,11),'g-ts g-mono fl-tepl','middle',1),E('title',{},document.createTextNode(`TEP ${s.tep[0]} → ${s.tep[1]}`+(s.tepCfg?'\n'+tr('From the NSX configuration (transport node state), not observed by Traceflow'):'')))))}
   if(s.link==='gen'){fg.push(GG({},icon('tep',x1+19,y),icon('tep',x2-19,y)))}}});
 // LB → 멤버: 줄기(SNAT 표시 · 연결 방식) → 세로 묶음선 → 멤버마다 가로선(Geneve · VLAN · 구역 안). one-arm · inline 응답 경로
 if(fan){const x1=fan.x+fan.w,y=fan.y+30,bx=fan.lbx?fan.fx-PADX-62:fan.fx-52,ys=fan.fan.map(m=>m.y+23),lo=Math.min(y,...ys),hi=Math.max(y,...ys),tc=fan.fan.every(m=>m.trace);
  ln.push(E('path',{d:`M${x1} ${y}H${bx}`,class:'fl-ln '+(tc?'fl-phy fl-dash':'fl-int')}),E('path',{d:`M${bx} ${lo}V${hi}`,class:'fl-ln '+(tc?'fl-phy fl-dash':'fl-int')}));
  fan.fan.forEach(m=>{const yy=m.y+23,bad=m.st==='bad'||m.fw&&/fl-drop/.test(m.fw.cls||''),c=bad?'fl-bad':m.trace?'fl-phy':m.link==='gen'?'fl-gen':m.link==='vlan'?'fl-vlan':'fl-int';ln.push(E('path',{d:`M${bx} ${yy}H${fan.fx-7}`,class:'fl-ln '+c+(m.trace?' fl-dash':''),'marker-end':`url(#fla-${c})`}));
   if(m.link==='gen'&&fan.lbx)fg.push(icon('tep',fan.fx-PADX-21,yy));
   if(m.fw)fg.push(GG({class:'fl-fw '+(m.fw.cls||'')},g.brick(bx+6,yy-7,18,14),E('title',{},document.createTextNode(m.fw.tip||''))))});
  const L=fan.lbx;if(L){const tw=bx-x1-16,cx=x1+8+tw/2;
   // 출발지 변환(SNAT): 서버가 보는 출발지
   if(L.snatL){const w_=L.snatC==='bad'?'fl-snat-bad':L.snatC==='warn'?'fl-snat-warn':'';ln.push(GG({class:'fl-snat '+w_},E('rect',{x:x1+8,y:y-50,width:tw,height:36,rx:5}),TX(cx,y-36,fit(L.snatL,tw-10,0,10.5),'g-ts fl-snatt','middle',1),TX(cx,y-21,fit(L.snatV,tw-10,1,11),'g-ts g-mono fl-snatv','middle',1),E('title',{},document.createTextNode(L.snatTip||''))))}
   // 연결 방식(L4 = 연결 하나, L7 = LB에서 끊고 새로 엶) · 서버 쪽 TLS
   if(L.conn){const lk=L.tlsS?16:0,ci=L.conn.indexOf(' · '),two=W_(L.conn,0,10.5)>tw-lk&&ci>0,c1=two?L.conn.slice(0,ci):L.conn,c2=two?L.conn.slice(ci+3):'';const f1=fit(c1,tw-lk,0,10.5),x0=cx-(lk+W_(f1,0,10.5))/2;ln.push(GG({class:'fl-conn'},L.tlsS?lock(x0+5.5,y+19,'fl-lockon'):null,L.tlsS?TX(x0+lk,y+22,f1,'g-ts fl-connt','start',1):TX(cx,y+22,f1,'g-ts fl-connt','middle',1),two?TX(cx,y+36,fit(c2,tw,0,10.5),'g-ts fl-connt','middle',1):null,E('title',{},document.createTextNode(L.connTip||''))))}
   // 응답 경로
   if(fan.ret){const r=fan.ret,ry=Math.max(hi+28,fan.y+CH+28,(fan.ty||0)+(fan.fanTitle?22:6)),xe=x1-34,c=r.c==='bad'?'fl-bad':r.c==='warn'?'fl-warn':'fl-int';
    ln.push(E('path',{d:`M${bx} ${hi}V${ry}H${xe}V${fan.y+CH+12}`,class:'fl-ln fl-ret '+c,'stroke-linejoin':'round','marker-end':`url(#fla-${c})`}));
    ln.push(GG({class:'fl-rett '+(r.c||'')},TX(xe,ry+16,fit(r.t,fan.fx+FZ-xe-10,0,11),'g-ts','start',1),E('title',{},document.createTextNode(r.tip||r.t))));
    H=Math.max(H,ry+64)}}}
 // 카드
 const oSt=s=>{try{const x=s.id&&typeof idx!=='undefined'&&idx[s.id];const t=x&&window.LST?LST(x):'';return t==='bad'||t==='warn'?(s.st==='bad'?'bad':t):s.st}catch(e){return s.st}};      /* STATE-N3: 경로의 개체도 지금 상태(트리와 같은 판정) */
 const card=(s,n)=>{const w=s.w,x=s.x,y=s.y,cx=x+w/2,o=[],cls='fl-card'+(oSt(s)?' fs-'+oSt(s):'')+(s.k==='fw'?' fl-fwc':'')+(s.dim?' fl-dim':'');
  o.push(E('rect',{x,y,width:w,height:CH,rx:5,class:'fl-cb'}));o.push(icon(s.k,cx,y+25,s.fw&&s.fw.cls));
  o.push(GG({class:'fl-no'},E('circle',{cx:x+1,cy:y+1,r:10}),TX(x+1,y+5,String(n),'','middle',1)));
  o.push(TX(cx,y+56,fit(s.title,w-12,0,12.5),'g-tb fl-tt','middle',!s.tr));
  (s.lines||[]).slice(0,3).forEach((l,k)=>{const[t,mono,c,raw]=Array.isArray(l)?l:[l];o.push(TX(cx,y+72+k*14.5,fit(mono||raw?t:tr(t),w-10,mono),'g-ts '+(mono?'g-mono ':'')+(c||''),'middle',1))});
  if(s.badge){const b=s.badge,bw=W_(tr(b.t),0,10.5)+14;o.push(GG({class:'fl-bg fl-bg-'+b.c},E('rect',{x:cx-bw/2,y:y+CH-9,width:bw,height:18,rx:9}),TX(cx,y+CH+3.8,b.t,'fl-bgt','middle')))}
  if(s.lbx){const L=s.lbx;if(L.tlsC)o.push(GG({},lock(x+16,y+17,L.tlsEnd?'fl-lockend':'fl-lockon'),E('title',{},document.createTextNode(L.tlsTip||''))));
   if(L.l7)o.push(GG({class:'fl-term'},E('path',{d:`M${x+w+3} ${y+18}v24M${x+w+8} ${y+18}v24`}),E('title',{},document.createTextNode(tr('The client connection ends at the load balancer. The load balancer opens a new connection to the pool member')))))}
  if(s.tip)o.push(E('title',{},document.createTextNode(s.tip)));
  const g_=GG({class:cls,'data-n':n},o);try{g_._s=s}catch(e){}return sel_(g_,s)};
 /* STATE-N4: 트리 상태가 바뀌면(treeState) 열린 흐름도 카드의 색도 다시 칠한다 */
 if(typeof addEventListener==='function')addEventListener('lyn-tree-state',()=>{for(const g of document.querySelectorAll('.fl-card')){const s=g._s;if(!s)continue;const t=oSt(s);for(const c of [...g.classList])if(c.startsWith('fs-'))g.classList.remove(c);if(t)g.classList.add('fs-'+t)}});
 // 카드 선택: 세부 정보 패널(opt.select). 개체 열기는 패널 안 링크로
 const sel_=(e,s)=>{if(!opt.select){if(s.id&&opt.open){e.setAttribute('tabindex',0);e.setAttribute('role','button');e.style.cursor='pointer';e.addEventListener('click',()=>opt.open(s.id,s.view));e.addEventListener('keydown',ev=>{if(ev.key==='Enter')opt.open(s.id,s.view)})}return e}e.setAttribute('tabindex',0);e.setAttribute('role','button');e.setAttribute('aria-label',`${s.title}`);e.style.cursor='pointer';s.el=e;
  e.addEventListener('click',()=>opt.select(s));e.addEventListener('keydown',ev=>{if(ev.key==='Enter'||ev.key===' '){ev.preventDefault();opt.select(s)}});if(s.open_&&opt.open)e.addEventListener('dblclick',()=>opt.open(s.id,s.view));return e};
 const mini=(m,x,y,n)=>{const o=[E('rect',{x,y,width:206,height:46,rx:4,class:'fl-cb'}),icon(m.k||'vm',x+22,y+23)],tx=x+44;
  o.push(TX(tx,y+19,fit(m.title,206-54,0,12.5),'g-tb','start',1),TX(tx,y+35,fit(m.sub||'',206-54,1),'g-ts g-mono','start',1));
  if(m.state){const c=m.st==='bad'?'bad':m.st==='ok'?'ok':'unk';o.push(E('circle',{cx:x+196,cy:y+10,r:4.5,class:'fl-dot fl-dot-'+c}))}
  if(m.tip)o.push(E('title',{},document.createTextNode(m.tip)));
  const e=GG({class:'fl-card fl-mini'+(m.st?' fs-'+m.st:'')+(m.fw&&/fl-drop/.test(m.fw.cls||'')?' fs-bad':'')},o);if(!opt.select&&m.id&&opt.open){e.style.cursor='pointer';e.addEventListener('click',()=>opt.open(m.id,m.view))}return sel_(e,m)};
 let n=0;st.forEach(s=>{n++;if(s.group){s.group.forEach((m,k)=>fg.push(mini(m,s.x-4,s.gy+k*64,n)));fg.push(GG({class:'fl-no'},E('circle',{cx:s.x-4,cy:s.gy+1,r:10}),TX(s.x-4,s.gy+5,String(n),'','middle',1)))}else fg.push(card(s,n))});
 if(fan){n++;fan.fan.forEach(m=>fg.push(mini(m,fan.fx,m.y,n)));fg.push(GG({class:'fl-no'},E('circle',{cx:fan.fx,cy:fan.fan[0].y+1,r:10}),TX(fan.fx,fan.fan[0].y+5,String(n),'','middle',1)));
  if(fan.fanTitle)fg.push(TX(fan.fx-PADX,fan.ty+8,fit(fan.fanTitle,Math.max(286,W-fan.fx-PADX)),'g-ts fl-fant','start'))}
 // 범례
 const LG=opt.legend||['int','gen','vlan','phy','allow','drop','off'],ly=H-18;let lx=PADX+8;const leg=[];
 const LT={nr:'Not read (check needed)',ret:'Reply path',int:'Traffic path',gen:'Geneve overlay (TEP)',vlan:'Uplink VLAN',phy:'Physical network (not checked)',nt:'Not traced by Traceflow',allow:'Rule allows',drop:'Rule drops or rejects',off:'Firewall not used',up:'Member up',down:'Member down'};
 LG.forEach(k=>{const t=tr(LT[k]);let sym;if(['int','gen','vlan','phy','nt'].includes(k))sym=E('path',{d:`M${lx} ${ly}h24`,class:'fl-ln fl-'+(k==='nt'?'phy':k)+(k==='phy'||k==='nt'?' fl-dash':'')});else if(k==='up'||k==='down')sym=E('circle',{cx:lx+8,cy:ly,r:4.5,class:'fl-dot fl-dot-'+(k==='up'?'ok':'bad')});else sym=GG({class:'fl-fw '+(k==='allow'?'fl-allow':k==='drop'?'fl-drop':'fl-off')},g.brick(lx+2,ly-6,18,12));
  if(k==='ret')sym=E('path',{d:`M${lx} ${ly}h24`,class:'fl-ln fl-ret fl-int'});if(k==='nr')sym=GG({class:'fs-unk'},E('rect',{x:lx+2,y:ly-7,width:22,height:14,rx:3,class:'fl-cb'}));
  leg.push(sym,TX(lx+(k==='up'||k==='down'?18:30),ly+4,t,'g-ts','start',1));lx+=(k==='up'||k==='down'?18:30)+W_(t,0)+22});
 W=Math.max(W,lx+PADX);
 const defs=E('defs',{},['fl-int','fl-gen','fl-vlan','fl-phy','fl-bad','fl-warn'].map(c=>E('marker',{id:'fla-'+c,viewBox:'0 0 10 10',refX:1,refY:5,markerWidth:7,markerHeight:7,orient:'auto-start-reverse',class:'fl-mk '+c},E('path',{d:'M0 0L10 5L0 10z'}))));
 const svg=E('svg',{viewBox:`0 0 ${Math.ceil(W)} ${Math.ceil(H)}`,width:Math.ceil(W),height:Math.ceil(H),class:'fl-svg',role:'img','aria-label':tr(opt.label||'Path')},defs,bg,ln,fg,leg);
 const box=document.createElement('div');box.className='fl-wrap';box.append(svg);return box}

// ── 방화벽 카드: 경로 진단의 판정 행(fw.gfw · fw.dfw) → 카드 ──
function fwCard(row,kind,zone){const R=row.rules||[],hit=R.find(r=>r.delta)||null,blk=row.sev==='bad'?(hit||R[0]):null,cand=blk||(row.sev==='warn'||row.sev==='unk'&&R[0]&&(R[0].cond||R[0].nr)?R[0]:null)||row.allow,act=cand?String(cand.action||'').toUpperCase():'',
  off=row.sev==='info',unk=row.sev==='unk',cls=off?'fl-off':unk?'fl-unk':act==='DROP'||act==='REJECT'?(row.sev==='bad'?'fl-drop':'fl-warnr'):act?'fl-allow':'fl-unk';
 const cnd=(row.sev==='warn'||row.sev==='unk')&&cand&&cand.cond,lines=[];if(cand){lines.push([`#${cand.rule_id??''} ${cand.name}`,0]);lines.push([cnd?tr('Context profile or time window'):cand.nr?tr('Rule not evaluated'):cand.hits!=null?`${big(cand.hits)} ${tr('hits')}${cand.delta?` (+${cand.delta})`:''}`:tr('Hit count not read'),0])}else lines.push([off?(/Bypass/.test(row.msg)?'NAT rule: Bypass':'Not used on this path'):unk?'Not readable':'No matching rule',0]);
 const where=kind==='GFW'?row.name:(row.name||'').split(' (')[0];
 return {k:'fw',title:`${kind} · ${where}`,lines,st:row.sev==='bad'?'bad':row.sev==='warn'?'warn':'',fw:{cls},badge:off?{t:/Bypass/.test(row.msg||'')?'Rules not applied':'Not used',c:'off'}:unk&&!cnd?{t:'Could not read',c:'unk'}:cnd||row.edge_unread&&row.sev==='warn'?{t:'Check needed',c:'unk'}:act?{t:act,c:act==='ALLOW'?'ok':'bad'}:null,zone,id:row.id,view:kind==='DFW'?'rules':'',
  tip:[tr(row.msg),row.why?tr(row.why):'',row.edge_unread?`${tr('Could not read')}: ${tr(row.edge_unread)}`:'',cnd?`${tr('Condition')}: ${tr(cand.cond)}`:'',cand?`${tr('Rule')} ${cand.rule_id??''} ${cand.name} (${cand.policy||''}) ${act}${cand.hits!=null?' · '+cand.hits+' '+tr('hits'):''}`:'',`${row.src||''} → ${row.dst||''}${row.port?':'+row.port:''}`].filter(Boolean).join('\n')}}

// 물리망(확인하지 않는 구간): NSX 밖 클라이언트 · VLAN 포트 그룹의 VM ↔ Edge uplink
const torCard=t=>({k:'tor',title:'ToR / L3 switch',lines:[['Not checked by Lynceus',0]],zone:{t:'phys'},dim:1,tip:tr(t||'Not checked by Lynceus (physical network)')});
// 세부 정보(카드를 선택하면 아래 패널에 표시): kind = 구간 종류, rows = [이름, 값, 고정폭 글꼴, 번역하지 않음], links = [[개체 ID, 보기]], notes = 문장
const KD={bridge:'L2 bridge',src:'Source',dst:'Destination',nat:'NAT',LB:'Load Balancer',T0:'Tier-0',T1:'Tier-1',sw:'Segment',phys:'Physical network',VPC:'VPC gateway',TGW:'Transit gateway',SE:'Avi service engine',avi:'Avi'};
const DT=(kind,rows,links,notes)=>({kind,rows:rows.filter(r=>r&&r[1]!==''&&r[1]!=null&&r[1]!==false),links:(links||[]).filter(l=>l&&l[0]),notes:(notes||[]).filter(Boolean)});
const lks=h=>(h.ids||[]).map(i=>[i,'']);
const placeT=p=>!p?'':p.t==='host'?`${tr('ESX Host')} ${p.n||'?'}${p.vlan?' · '+tr('VLAN port group (not an NSX overlay segment)'):''}`:p.t==='edge'?`${tr('Edge Node')} ${p.n||'?'}`:p.t==='out'?tr('Outside NSX'):p.t==='phys'?tr('Physical network'):'';
const algoT=a=>a?a.replace(/_/g,' ').toLowerCase().replace(/^\w/,c=>c.toUpperCase()):'';
// LB 유형별 표시: 연결 방식 · TLS · SNAT · 응답 경로(근거: NSX 4.2 Add an Application Profile · Add Layer 7 HTTP Virtual Servers · Load Balancer Topologies · Add a Server Pool)
function lbView(L,src,avi){const k=L.kind||'',l7=!!L.l7,snat=L.snat||'',sip=(L.snat_ips||[])[0]||'',one=!!L.onearm,v={};
 v.l7=l7;v.tlsC=!!L.tls_client;v.tlsS=!!L.tls_server;v.tlsEnd=!!L.tls_end;
 v.tlsTip=k==='ssl_off'?tr('TLS from the client ends at the load balancer (client SSL). The connection to the pool members is plain HTTP'):k==='ssl_e2e'?tr('TLS from the client ends at the load balancer (client SSL). The load balancer starts a new TLS connection to the pool members (server SSL)'):k==='ssl_pass'?tr('TLS is not decrypted: the load balancer forwards the encrypted packets to the pool members (L4)'):'';
 v.conn=avi?tr('Avi application profile not read'):k==='l4udp'?tr('Same UDP flow (L4)'):k==='l4tcp'?tr('Same TCP connection (L4)'):k==='ssl_pass'?tr('Same TCP connection · TLS not decrypted'):k==='ssl_e2e'?tr('New TCP connection · TLS again (server SSL)'):k==='ssl_off'?tr('New TCP connection · plain HTTP'):k==='l7http'?tr('New TCP connection · HTTP'):'';
 v.connTip=avi?tr('Lynceus does not connect to the Avi Controller, so the application profile (L4, HTTP, SSL) of this virtual service is not known'):l7?tr('L7: the HTTP application profile ends the client TCP connection at the load balancer and opens a new TCP connection to the pool member'):tr('L4 (Fast TCP or Fast UDP): the load balancer forwards the packets of the client connection to the pool member. There is one connection');
 if(avi){v.snatL=tr('Avi SE SNAT (default, inference)');v.snatV=`${src} → ${tr('SE data address')}`;v.snatTip=tr('By default, Avi service engines replace the client address with the address of the SE interface toward the servers. Preserve Client IP in the application profile turns this off. Lynceus does not read the Avi configuration');return v}
 if(snat==='Disabled'){v.snatL=tr('SNAT disabled (transparent)');v.snatV=`${src} (${tr('not changed')})`;v.snatC=one?'bad':'warn'}
 else if(snat){v.snatL=`SNAT ${snat==='IP pool'?tr('IP pool'):snat}`;v.snatV=`${src} → ${sip||'?'}`}
 v.snatTip=snat==='Disabled'?tr('The servers see the client address. Their replies must come back through the load balancer: NSX supports this in inline mode only (one-arm mode requires SNAT)'):snat==='Automap'?tr('Automap: the load balancer uses the IP address of the interface of its gateway (uplink or service interface). The servers see this address as the source and reply to it'):snat?tr('IP pool: the load balancer uses addresses from the SNAT IP pool of the pool. The servers see one of them as the source and reply to it'):'';
 return v}
function lbRet(L,src,avi){const snat=L.snat||'',sip=(L.snat_ips||[])[0]||'SNAT',gw=L.gw_name||'Tier-1',R=tr('Reply'),PM=tr('pool member');
 if(avi)return {t:`${R}: ${PM} → ${tr('SE data address')} → ${src} (${tr('inference')})`,tip:tr('By default, Avi service engines replace the client address with the address of the SE interface toward the servers. Preserve Client IP in the application profile turns this off. Lynceus does not read the Avi configuration')};
 if(!snat)return null;
 if(snat==='Disabled')return L.onearm?{c:'bad',t:`${R}: ${PM} → ${src} · ${tr('skips the load balancer (one-arm needs SNAT)')}`,tip:tr('NSX: One-arm mode requires virtual server Source NAT (SNAT) configuration, and inline mode does not.')}:{c:'warn',t:`${R}: ${PM} → ${gw} (${tr('default gateway of the pool members, inline load balancer')}) → ${src}`,tip:tr('NSX: In the inline mode, the load balancer is in the traffic path between the client and the server. The pool members must send their replies through this gateway.')};
 return {t:`${R}: ${PM} → ${sip} (${tr('load balancer')}${L.onearm?' · one-arm':' · '+gw}) → ${src}`,tip:tr('The pool members reply to the SNAT address, so the replies come back to the load balancer, which sends them to the client')}}
function lbDet(h,L,avi,src){const rows=[],k=L.kind||'',up=(L.members||[]).filter(x=>/up/i.test(x.state)).length;
 if(avi){rows.push(['VIP',ipOf(h.sub),1],['Details',h.sub],['Type','Not read by Lynceus (Avi Controller is not connected)'],['SNAT','By default the service engine replaces the client address with its data address (Avi, inference)'],['Pool members','Members of the NSX pool with the same VIP, if any (inference)']);
  return DT('Avi virtual service',rows,lks(h),['Avi application profile, SSL, persistence and health monitors are configured on the Avi Controller. Check them there'])}
 rows.push(['Virtual server',L.vs,0,1],['VIP',`${L.vip}:${(L.ports||[]).join(',')}`,1],['State',L.vs_state?L.vs_state.toUpperCase():'',0,1],['Type',L.kind_name+(L.app&&!L.app.read?' · '+tr('profile not read: type taken from the profile name'):'')],
  ['Connections',L.l7?'The client connection ends at the load balancer. The load balancer opens a new connection to the pool member':k==='l4udp'?'One flow: the load balancer forwards the UDP packets of the client to the pool member':'One connection: the load balancer forwards the packets of the client connection to the pool member'],
  ['TLS',k==='ssl_off'?'Ends at the load balancer (client SSL). Plain HTTP to the pool members':k==='ssl_e2e'?'Ends at the load balancer (client SSL) and starts again to the pool members (server SSL)':k==='ssl_pass'?'Not decrypted by the load balancer: passes through to the pool members (inferred from the port)':'Not used by the load balancer'],
  L.pass_rule?['TLS rule','A transport-phase load balancer rule selects SSL passthrough for some requests']:null,
  L.cssl?['Client SSL',`${L.cssl.profile} · ${tr('certificate')} ${L.cssl.cert}${L.cssl.auth?' · client auth '+L.cssl.auth:''}`,0,1]:null,
  L.sssl?['Server SSL',`${L.sssl.profile}${L.sssl.cert?' · '+tr('certificate')+' '+L.sssl.cert:''}${L.sssl.auth?' · server auth '+L.sssl.auth:''}`,0,1]:null,
  L.app?['Application profile',`${L.app.name} (${L.app.type}${L.app.xff?' · X-Forwarded-For '+L.app.xff:''}${L.app.idle!=null?' · idle '+L.app.idle+' s':''})`,0,1]:null,
  ['Persistence',L.persist?`${L.persist.name} (${L.persist.type}${L.persist.cookie?' · cookie '+L.persist.cookie:''}${L.persist.mode?' '+L.persist.mode:''})`:tr('None'),0,1],
  ['Health monitor',(L.mon||[]).length?L.mon.map(m=>`${m.name} (${m.type}${m.port?' · port '+m.port:''}${m.url?' · '+m.url:''})`).join(', ')+(L.pmon?' · passive '+L.pmon:''):L.pmon?'passive '+L.pmon:tr('None'),0,1],
  ['Pool',`${L.pool} · ${algoT(L.algo)} · ${(L.members||[]).some(x=>x.state)?`${up}/${(L.members||[]).length} up`:tr('member status not read')}${L.mux?' · TCP multiplexing':''}`,0,1],
  ['SNAT',L.snat==='Disabled'?tr('Disabled (transparent): the servers see the client address'):`${L.snat}${(L.snat_ips||[]).length?' · '+L.snat_ips.join(', '):''}`,0,L.snat!=='Disabled'],
  ['Source the servers see',L.snat==='Disabled'?src:(L.snat_ips||[])[0]||'',1],
  ['Load balancer',`${L.lb} · ${L.gw_name}${L.edge?' · Active '+L.edge:''} · ${L.onearm?'one-arm':'inline'}`,0,1],['Details',h.sub]);
 const n=[];if(L.snat==='Disabled')n.push(L.onearm?'NSX: One-arm mode requires virtual server Source NAT (SNAT) configuration, and inline mode does not.':'NSX: In the inline mode, the load balancer is in the traffic path between the client and the server. The pool members must send their replies through this gateway.');
 if(L.l7)n.push('NSX lists only the client side of L7 sessions in the LB session table. The source address the servers see is the SNAT row above.');
 return DT('Load Balancer',rows,lks(h),n)}
// ── 경로 진단 → 카드 ──
function fromPath(d){const H=d.hops||[],F=d.fw||{},S=[],gfw=new Map((F.gfw||[]).map(r=>[r.gw,r])),dfw=F.dfw||[],used=new Set(),C=d.checks||[],TP=d.teps||{};
 const zoneOf=h=>h&&h.place?{t:h.place.vlan?'vhost':h.place.t,n:h.place.n}:{t:'logical'};
 if(F.err&&!(F.gfw||[]).length&&!(F.dfw||[]).length)S.push({k:'fw',title:tr('Firewall rules'),lines:[['Not readable',0]],st:'unk',fw:{cls:'fl-unk'},badge:{t:'Could not read',c:'unk'},zone:zoneOf(H[0]),tip:tr(F.err),det:DT('Firewall',[['Result',tr('Could not read')],['Reason',F.err]],[],['The firewall rules of this path were not checked. The diagram does not show any firewall result. Check the connection to NSX Manager and run the diagnosis again'])});
 const dfwOf=w=>{const r=dfw.find(x=>!used.has(x)&&w(x));if(r)used.add(r);return r};
 const bad=n=>C.some(c=>c.sev==='bad'&&c.name===n),stOf=n=>bad(n)?'bad':C.some(c=>(c.sev==='warn'||c.sev==='unk')&&c.name===n)?'warn':'';
 const pend=new Map();// 들어오는 방향 GFW: 같은 게이트웨이의 DNAT 카드 뒤에 그린다(처리 순서 NAT → GFW)
 const nrc=(h,z,kd)=>{const p=h.place||{},nv=p.why==='novm';return {k:'vm',title:h.name,lines:[[ipOf(h.sub)||h.name,1],[nv?'VM not found':'Host not known',0]],zone:{t:'unknown'},st:'unk',dim:1,badge:{t:'Could not read',c:'unk'},id:(h.ids||[])[0],tip:[h.sub,tr(nv?'No VM with this address was found in the synced inventory: the VM may be powered off or deleted, it may not be a VM (a physical server or an appliance), or the inventory is older than the VM':'The VM was found, but its ESX host is not known')].filter(Boolean).join('\n'),open_:1,
  det:DT(KD[kd],[['Address',ipOf(h.sub)||h.name,1],['Placed on',tr('Not known'),0,1],['Could not read',nv?'No VM with this address was found in the synced inventory':'The ESX host of the VM is not known',0],p.seg?['Segment',p.seg,0,1]:null,['Details',h.sub]],lks(h),[nv?'The VM may be powered off or deleted, it may not be a VM (a physical server or an appliance), or the inventory may be older than the VM. Sync the inventory and run the diagnosis again':'Sync the inventory and run the diagnosis again'])}};
 const src0=ipOf((H[0]||{}).sub)||(H[0]||{}).name||'';
 const fwc=(r,kd,z)=>{const c=fwCard(r,kd,z);if(r.sev==='unk')c.st='unk';c.det=DT(kd==='GFW'?'Gateway Firewall':'Distributed Firewall (DFW)',[['Result',r.msg],['Reason',r.why],r.edge_unread?['Could not read',tr(r.edge_unread),0,1]:null,(r.rules||[])[0]&&r.rules[0].cond&&(r.sev==='warn'||r.sev==='unk')?['Condition',r.rules[0].cond]:null,...(r.rules||[]).slice(0,6).map(x=>['Rule',`#${x.rule_id??''} ${x.name} · ${x.policy||''} · ${String(x.action||'').toUpperCase()}${x.hits!=null?' · '+x.hits+' '+tr('hits'):''}${x.delta?' (+'+x.delta+')':''}`,0,1]),r.allow?['First matching allow rule',`#${r.allow.rule_id??''} ${r.allow.name} · ${r.allow.policy||''}`,0,1]:null,['Addresses',`${r.src||''} → ${r.dst||''}${r.port?':'+r.port:''}`,1]],[[r.id,kd==='DFW'?'rules':'']],[r.sev==='unk'&&!((r.rules||[])[0]&&r.rules[0].cond)?'Not read: the result above is not a pass. Fix the cause in the reason and run the diagnosis again':'',(r.rules||[])[0]&&r.rules[0].cond&&(r.sev==='warn'||r.sev==='unk')?'The rule matches these addresses and this service, but also checks the application, domain name or time. Check the rule hit count, or verify with Traceflow or the firewall log':'']);c.open_=1;return c};
 for(let i=0;i<H.length;i++){const h=H[i],z=zoneOf(h),ip=ipOf(h.sub);
  if(h.kind==='src'&&h.bridged){const b=h.bridged;
   S.push({k:'vm',title:h.name,vlan:b.vlan,lines:[[ip||h.name,1],[`VLAN ${b.vlan} · ${tr('bridged')}`,0,'',1]],zone:{t:'phys'},id:'',tip:h.sub,st:stOf('Source'),open_:1,
    det:DT(KD.src,[['Address',ip||h.name,1],['Placed on',tr('Physical network'),0,1],['VLAN',b.vlan,1],['Segment',b.seg,0,1],['Details',h.sub]],[],['Not an NSX VM: taken to be a device on the VLAN side of the bridge (inference). Lynceus does not check the physical network'])});continue}
  if(h.kind==='src'&&z.t==='unknown'){S.splice(F.err&&S.length&&S[0].k==='fw'?0:S.length,0,nrc(h,z,'src'));const r=dfwOf(x=>x.who==='Source');if(r)S.push(fwc(r,'DFW',z));continue}
  if(h.kind==='src'){const out=z.t==='out'||/Outside NSX/.test(h.sub||'');S.splice(F.err&&S.length&&S[0].k==='fw'?0:S.length,0,{k:out?'cloud':'vm',title:h.name,lines:[[ip||h.name,1],[out?'Outside NSX':(h.sub||'').split(' · ').slice(1).join(' · ')||'',0]],zone:out?{t:'out'}:z,id:(h.ids||[])[0],tip:h.sub,st:stOf('Source'),open_:1,
    det:DT(KD.src,[['Address',ip||h.name,1],['Placed on',placeT(h.place),0,1],['Details',h.sub]],lks(h),[h.place&&h.place.vlan?'Not on an NSX overlay segment: the traffic reaches the Edge uplink through the physical network (VLAN), not Geneve':''])});
   const r=dfwOf(x=>x.who==='Source');if(r)S.push(fwc(r,'DFW',z));if(h.place&&h.place.vlan&&H[i+1]&&H[i+1].kind!=='phys')S.push(torCard());continue}
  if(h.kind==='phys'){const c=torCard(h.sub);c.det=DT(KD.phys,[['Details',h.sub]],[],['Not checked by Lynceus (physical network)']);S.push(c);continue}
  if(['T0','T1','VPC','TGW'].includes(h.kind)){const r=h.gw&&gfw.get(h.gw),dr=!!h.dr||(h.place&&h.place.dr);if(r&&!used.has(r)&&r.dir!=='out'){used.add(r);if(H.slice(i+1).some(x=>x.kind==='nat'&&x.nat&&x.nat.gw===h.gw&&x.nat.dir!=='out'))pend.set(h.gw,r);else S.push(fwc(r,'GFW',z))}
   const ed=(String(h.sub||'').match(/(?:Active:? )(\S+)|^(\S+) Active/)||[]).slice(1).find(Boolean),ty={T0:'Tier-0',T1:'Tier-1',VPC:'VPC gateway',TGW:'Transit gateway'}[h.kind]+(dr?' DR':h.kind==='T0'||h.kind==='T1'?' SR':'');
   const nr=h.unread,ec=h.ecmp&&h.ecmp.length?h.ecmp:null;
   S.push({k:h.kind==='VPC'||h.kind==='TGW'?'vpc':dr?'dr':'sr',title:h.name,lines:[[nr?{T0:'Tier-0',T1:'Tier-1'}[h.kind]||ty:ty,0],[nr?'Edge not read':ec?`ECMP · ${ec.join(', ')}`:dr?'Distributed (on the host)':ed?`Active ${ed}`:(h.sub||''),0],h.snat?[`SNAT → ${h.snat.new}`,1]:null].filter(Boolean),zone:z,id:(h.ids||[])[0],tip:tr(h.sub||'')+(h.snat?`\nSNAT ${h.snat.rule}: ${h.snat.orig} → ${h.snat.new}`:'')+(ec?'\n'+tr('Which Edge carries this flow depends on the ECMP hash. The diagram does not pick one'):''),open_:1,
    st:nr?'unk':'',dim:nr?1:0,badge:nr?{t:'Could not read',c:'unk'}:ec?{t:'ECMP',c:'unk'}:null,
    det:DT(KD[h.kind]||h.kind,[['Type',nr?tr('Service router (SR) not identified'):ty],['Placed on',nr?tr('Not known'):ec?`${tr('Edge Node')} ${ec.join(', ')} (ECMP)`:placeT(h.place),0,1],nr?['Could not read',tr(nr),0,1]:null,['Details',h.sub],h.snat?['SNAT',`${h.snat.rule}: ${h.snat.orig} → ${h.snat.new}`,1]:null],lks(h),[nr?'Edge information could not be read, so whether this traffic passes a service router (SR) of this gateway is not known. Check SSH to the Edge and sync the inventory, then run the diagnosis again':'',ec?'Active/Active (ECMP): the physical router and the Edges choose the Edge for each flow by hash. Use Traceflow or the Edge sessions to see which Edge carries this flow':''])});
   if(r&&!used.has(r)){used.add(r);S.push(fwc(r,'GFW',z))}continue}
  // NAT 카드: 단계마다 하나(DNAT 연쇄 T0 → T1, SNAT 연쇄 T1 → T0). 제목 = 종류 · 게이트웨이, 줄 = 규칙 · 바뀌기 전(주소:포트) → 바뀐 뒤
  if(h.kind==='nat'){const n=h.nat||{},out=n.dir==='out',ap=(a,p)=>a?(p?`${a}:${p}`:a):'',no=/^NO_/.test(n.type||''),o=ap(n.orig,!out&&n.nport?n.port:0),w=ap(n.new,!out?n.nport:0);
   S.push({k:'nat',title:(n.type||'NAT')+(n.gw_name?` · ${n.gw_name}`:''),tr:0,lines:[[n.rule||h.name.replace(/^\S+ /,''),0,'',1],no?[o,1]:[o?`${o} →`:'',1],no?['Not translated',0]:[w,1]],zone:z,
    tip:[h.sub,n.rule?`${tr('Rule')} ${n.rule}${n.prio!=null?' (rule_priority '+n.prio+')':''}`:'',n.src_net&&!out?`source_network ${n.src_net}`:'',(n.scope||[]).length?`scope ${n.scope.join(', ')}`:'',n.fm?`firewall_match ${n.fm}`+(n.fm==='BYPASS'?'\n'+tr('Bypass: the gateway firewall of this gateway does not apply its rules to traffic of this NAT rule'):''):''].filter(Boolean).join('\n'),badge:n.fm==='BYPASS'&&!no?{t:'GFW not applied',c:'off'}:no?{t:'No NAT',c:'off'}:null,
    det:DT('NAT',[['Type',n.type||'NAT',0,1],['Rule',`${n.rule||''}${n.prio!=null?' (rule_priority '+n.prio+')':''}`,0,1],['Gateway',n.gw_name,0,1],['Before',o,1],['After',no?tr('Not translated'):w,1],!out&&n.src_net?['source_network',n.src_net,1]:null,(n.scope||[]).length?['scope',n.scope.join(', '),1]:null,n.fm?['firewall_match',n.fm,1]:null,['Details',h.sub]],[],[n.fm==='BYPASS'?'Bypass: the gateway firewall of this gateway does not apply its rules to traffic of this NAT rule':''])});
   if(!out&&pend.has(n.gw)){S.push(fwc(pend.get(n.gw),'GFW',z));pend.delete(n.gw)}continue}
  if(h.kind==='sw'){S.push({k:'seg',title:h.name,lines:[[h.sub||'Segment',0]],zone:z,tip:h.sub,det:DT(KD.sw,[['Details',h.sub],['Placed on',placeT(h.place),0,1]],lks(h))});continue}
  if(h.kind==='LB'||h.kind==='avi'){const L=h.lb||{},avi=h.kind==='avi',gr=L.gw&&gfw.get(L.gw);if(gr&&!used.has(gr)){used.add(gr);S.push(fwc(gr,'GFW',z))}
   const V=avi?lbView({},src0,1):lbView(L,src0,0),edge=avi?'':L.edge||(z.t==='edge'?z.n:'');
   const s={k:'lb',w:LW,title:avi?'Avi virtual service':L.vs||h.name.replace(/^LB /,''),lines:avi?[[ip||'',1],['Not read by Lynceus',0]]:[[`VIP ${L.vip||ip}:${(L.ports||[]).join(',')}`,1],[L.kind_name||'',0],V.tlsEnd?['TLS ends here',0]:L.kind==='ssl_pass'?['TLS passes through',0]:[algoT(L.algo),0,'',1]],zone:z,id:(h.ids||[])[0],view:'vs',open_:1,
    badge:L.vs_state?{t:L.vs_state.toUpperCase(),c:/^up$/i.test(L.vs_state)?'ok':'bad'}:null,tip:[h.sub,L.pool?`Pool ${L.pool}`:'',L.onearm?'one-arm':''].filter(Boolean).join('\n'),lbx:V,det:lbDet(h,L,avi,src0)};S.push(s);
   if(V.tlsC){const p_=S[S.length-2];if(p_)s.tlsIn=1}
   const M=[];let j=i+1,via='';while(j<H.length&&H[j].kind==='sw'){via=H[j].name;j++}while(j<H.length&&H[j].kind==='dst'){M.push(H[j]);j++}if(!M.length)j=i+1
   if(M.length){s.ret=lbRet(L,src0,avi);
    s.fan=M.map((m,k)=>{const mi=ipOf(m.sub),mm=(L.members||[]).find(x=>x.ip===mi)||{},r=dfwOf(x=>x.who===`Pool member ${m.name}`||x.name===m.name||String(x.name).startsWith(m.name+' ')),fc=r?fwCard(r,'DFW',zoneOf(m)):null,mz=zoneOf(m),hn=mz.t==='host'||mz.t==='vhost'?mz.n:'';
     // 멤버 구간: VLAN 세그먼트 · 포트 그룹 = VLAN, 호스트와 LB Edge를 알면 Geneve(Edge TEP → 호스트 TEP, 구성 기준), 모르면 구분하지 않음
     const lk=m.place&&m.place.vlan?'vlan':hn&&edge&&z.t==='edge'?'gen':'int',tp=lk==='gen'&&tp1(TP,edge)&&tp1(TP,hn)?[tp1(TP,edge),tp1(TP,hn)]:null;
     const nv=mz.t==='unknown';return {title:m.name,sub:`${mi}${mm.port?':'+mm.port:''}`,st:mm.state?(/up/i.test(mm.state)?'ok':'bad'):avi?'':'unk',state:mm.state,zone:mz.t==='vhost'?{t:'host',n:mz.n}:mz,id:(m.ids||[])[0],fw:fc?{cls:fc.fw.cls,tip:fc.tip}:null,link:lk,tep:tp,edge,open_:1,
      tip:[`${tr('Pool member')} ${m.name} ${mi}${mm.port?':'+mm.port:''}`,mm.state?`${tr('Member health check')}: ${mm.state}${mm.why?' — '+mm.why:''}`:tr('No health check information'),fc?fc.tip:''].filter(Boolean).join('\n'),
      det:DT('Pool member',[['Address',`${mi}${mm.port?':'+mm.port:''}`,1],['Member health check',mm.state?`${mm.state}${mm.why?' — '+mm.why:''}`:'No health check information',0,!!mm.state],['Placed on',nv?tr(m.place.why==='novm'?'VM not found':'Host not known'):placeT(m.place),0,1],
       ['Link from the load balancer',lk==='gen'?(tp?`Geneve · TEP ${tp[0]} (${edge}) → ${tp[1]} (${hn})`:`Geneve (${tr('TEP not read')})`):lk==='vlan'?tr('VLAN · physical network (not checked)'):'',0,lk==='gen'],
       ['Source the server sees',avi?tr('SE data address (inference)'):L.snat==='Disabled'?src0:(L.snat_ips||[])[0]||'',1],['DFW',fc?fc.tip:'',0,1],['Details',m.sub]],lks(m),[lk==='gen'?'From the NSX configuration (transport node state), not observed by Traceflow':''])}});
    // 그리지 않은 멤버: 수와 Up이 아닌 수(숨은 Down이 없도록). DFW는 앞 4개 멤버만 확인했음을 밝힌다
    const mo=L.more||h.more,dm=F.dfw_more;if(mo&&mo.n){const dn=mo.down,ur=mo.down==null?mo.n:mo.unread||0,sb=[dn?`${dn} ${tr('members down')}`:'',ur?`${ur} ${tr('status not read')}`:''].filter(Boolean).join(' · ')||tr('all up');s.fan.push({k:'vm',title:tr(`+${mo.n} more members`),sub:[dn?`Down ${dn}`:'',ur?`${tr('Unverified')} ${ur}`:''].filter(Boolean).join(' · ')||tr('all up'),st:dn?'bad':ur?'unk':'',state:dn?'down':ur?'':'up',zone:{t:'out'},link:'int',tip:`${tr('Not drawn')}: ${mo.n} / ${mo.total}\n${sb}`,
     det:DT('Pool member',[['Not drawn',`${mo.n} / ${mo.total}`,1],['Down',dn==null?'':String(dn),1],['Status not read',ur?String(ur):'',1]],[],['The pool has more members than the diagram can show. Members that are down or not read are drawn first. See the full list on the Pool page'])})}
    const nAll=(L.members||[]).length||M.length;s.fanTitle=`${tr('Pool')} ${L.pool||''} · ${(L.members||[]).some(x=>x.state)?`${(L.members||[]).filter(x=>/up/i.test(x.state)).length}/${nAll} ${tr('up')}`:tr('member status not read')}${mo&&mo.n?` · ${tr('members shown')} ${M.length}/${mo.total}`:''}${dm?` · ${tr('DFW checked')} ${dm.checked}/${dm.total}`:''}${via?' · '+tr('via')+' '+via:''}`;i=j-1}continue}
  if(h.kind==='SE'){const G_=[];let j=i;while(j<H.length&&H[j].kind==='SE'){G_.push({k:'se',title:H[j].name,sub:ipOf(H[j].sub),zone:zoneOf(H[j]),id:(H[j].ids||[])[0],tip:H[j].sub,open_:1,det:DT(KD.SE,[['Address',ipOf(H[j].sub),1],['Details',H[j].sub]],lks(H[j]))});j++}S.push({group:G_,zone:z,title:'Avi SE'});i=j-1;continue}
  // L2 bridge 카드: bridge 가 Active 인 Edge(못 읽었으면 구성상 Primary) · VLAN · 상태 · 판정. 세부 정보에 Edge 마다 상태 · 실현 · bridge firewall
  if(h.kind==='bridge'){const B=h.bridge||{},st=B.state||'',ok=st==='Active',nr=st==='Not read',sb=st==='Standby only',nz=st==='Not realized',two=/^Active on/.test(st);
   const F_=(B.find||[]).filter(x=>x[0]!=='ok'&&x[0]!=='info'),fw=B.fw||{},rl=B.real||{},Fb=F_.some(x=>x[0]==='bad');
   // get bridge <uuid> 세부 정보(Edge 마다 det): 전달(Forwarding) · 차단(Blocked) Edge, uplink device 와 그 상태. 값은 NSX 원문 그대로.
   // 카드 첫 줄은 'Uplink fp-ethN Up'(VLAN 은 uplink 연결선 이름표와 세부 정보에 있다: 'VLAN … · fp-ethN Down' 은 카드 폭을 넘는다)
   const DE=(B.edges||[]).filter(e=>e.det),devDown=!!(B.device_state&&!/^up$/i.test(B.device_state)),sn=x=>/^block/i.test(x||'')?'Blocked':x,per=(f,g)=>DE.filter(e=>e.det[f]).map(e=>`${e.name}: ${g?g(e.det):e.det[f]}`).join('\n');
   const fwl=(B.forwarding||[]).length&&!two?[[`Forwarding ${B.forwarding.join(', ')}`,0,'',1],...((B.blocked||[]).length?[[`Blocked ${B.blocked.join(', ')}`,0,'',1]]:[])]:null;
   const l2=ok?`Active ${B.active}`:nr?`${tr('Primary')} ${B.primary||'?'} · ${tr('state not read')}`:sb?`${tr('Standby only')} · ${tr('no Active Edge')}`:nz?tr('On no Edge'):two?`${tr('Active on 2 Edges')}`:st;
   S.push({k:'br',title:h.name,vlan:B.vlan,lines:fwl&&B.device?[[`${tr('Uplink')} ${B.device} ${B.device_state||'?'}`,0,devDown?'fl-brdown':'',1],...fwl,...(fwl.length<2?[[`${tr('Segment')} ${B.seg||''}`,0,'',1]]:[])]:[[`VLAN ${B.vlan||'?'}`,1],[l2,0,'',1],[`${tr('Segment')} ${B.seg||''}`,0,'',1]],zone:z,id:(h.ids||[])[0],open_:1,st:ok&&!F_.length?'':nr?'unk':ok&&!Fb?'warn':'bad',dim:nr?1:0,
    badge:{t:ok?(devDown?'Uplink down':F_.length?'Check needed':'Active'):nr?'Could not read':sb?'Standby':nz?'Not realized':two?'Active ×2':'Check needed',c:ok&&!F_.length?'ok':nr||ok&&!Fb?'unk':'bad'},
    tip:[h.sub,...F_.map(x=>tr(x[1]))].filter(Boolean).join('\n'),
    det:DT(KD.bridge,[['Bridge profile',B.profile,0,1],['Segment',B.seg,0,1],['VLAN',B.vlan,1],['VLAN transport zone',B.vlan_tz_name||B.vlan_tz,0,1],['State',nr?tr('Could not read'):tr(st)],['Placed on',placeT(h.place)+(h.place&&h.place.cfg?` (${tr('configured primary, state not read')})`:''),0,1],['Failover',B.failover,1],
     ...(B.edges||[]).map(e=>['Edge',`${e.name} · ${e.role} · ${e.err?tr('Could not read')+': '+e.err:tr(e.state||'')}${e.sstate&&e.sstate!==e.state&&!(e.det&&sn(e.sstate)===sn(e.det.state))?` (${e.sstate})`:''}${e.det&&e.det.state?' · '+e.det.state:''}${e.det&&e.det.ha_state?' · HA '+e.det.ha_state:''}${(e.rows||[]).length?' · VLAN '+e.rows.map(r=>r.vlan).join(','):''}`,0,1]),
     DE.length?['Uplink device',per('device',d=>`${d.device} · ${d.device_state||'?'}`),1]:null,DE.length?['HA failover mode',per('failover_mode'),1]:null,
     DE.length?['HA event',per('ha_event',d=>`${d.ha_event}${d.ha_time?' · '+d.ha_time:''}`),1]:null,DE.length?['HA peer',per('peer_ha_state',d=>`${d.peer_name||d.peer_node||'?'} · ${d.peer_ha_state}`),1]:null,
     DE.length?['Last RARP',per('last_rarp'),1]:null,DE.length?['RARP count',per('rarp_count'),1]:null,DE.length?['Rank',per('rank'),1]:null,
     ...(B.edges||[]).filter(e=>e.det_err).map(e=>['get bridge',`${e.name}: ${tr('Could not read')}: ${e.det_err}`,0,1]),
     rl.state?['Realization',`${rl.state}${(rl.alarms||[]).length?' — '+rl.alarms[0]:''}`,0,1]:null,(B.tz_missing||[]).length?['Not in the VLAN transport zone',B.tz_missing.join(', '),0,1]:null,
     ['Bridge firewall',fw.read===false?`${tr('Could not read')}: ${fw.err||''}`:(fw.sections||[]).length?`${fw.sections.join(', ')} (${fw.rules} ${tr('rules')})`:tr('No section for this segment'),0,1],
     ...(B.find||[]).map(x=>[x[0]==='ok'?'Result':x[0]==='info'?'Note':'Finding',x[1]]),(B.detail||[]).length?['get bridge',(B.detail_edge?B.detail_edge+'\n':'')+B.detail.join('\n'),1]:null],lks(h),
     [nr?'The bridge state could not be read on its Edges, so the diagram shows the configured primary Edge, not the Active one':'',DE.length?'Rank and RARP count are shown as NSX reports them (get bridge), without interpretation':'','Overlay side: Geneve to the Edge where the bridge is Active. VLAN side: the Edge VLAN uplink and the physical network (not checked)'])});continue}
  if(h.kind==='dst'&&h.bridged){const b=h.bridged;
   S.push({k:'vm',title:h.name,vlan:b.vlan,lines:[[ip||h.name,1],[`VLAN ${b.vlan} · ${tr('bridged')}`,0,'',1]],zone:{t:'phys'},id:'',tip:h.sub,st:stOf('Destination'),open_:1,
    det:DT(KD.dst,[['Address',ip||h.name,1],['Placed on',tr('Physical network'),0,1],['VLAN',b.vlan,1],['Segment',b.seg,0,1],['Details',h.sub]],[],['Not an NSX VM: taken to be a device on the VLAN side of the bridge (inference). Lynceus does not check the physical network'])});continue}
  if(h.kind==='dst'){const out=z.t==='out'||/Outside NSX|non-NSX/.test(h.sub||'');if(h.place&&h.place.vlan&&H[i-1]&&H[i-1].kind!=='phys')S.push(torCard());const r=dfwOf(x=>x.who==='Destination'||x.who===`Pool member ${h.name}`);if(r)S.push(fwc(r,'DFW',z));
   if(z.t==='unknown'){S.push(nrc(h,z,'dst'));continue}
   S.push({k:out?'cloud':'vm',title:h.name,lines:[[ip||h.name,1],[(h.sub||'').split(' · ').slice(1).join(' · '),0]],zone:out?{t:'out'}:z,id:(h.ids||[])[0],tip:h.sub,st:stOf('Destination'),open_:1,
    det:DT(KD.dst,[['Address',ip||h.name,1],['Placed on',placeT(h.place),0,1],['Details',h.sub]],lks(h))});continue}
  S.push({k:'gen',title:h.name,lines:[[h.sub||'',0]],zone:z,det:DT(KD[h.kind]||h.kind,[['Details',h.sub]],lks(h))})}
 for(const[,r]of pend)S.push(fwc(r,'GFW',{t:'logical'}));
 // 물리망 · NSX 밖 구간의 흐름선 종류: Edge ↔ 물리망 = VLAN, 그 밖 = 회색 점선
 return S}

// ── Traceflow 관찰 → 카드 ──
function fromTrace(f){const O=f.obs||[],S=[];let pend=null,curDst=f.dst,curSrc=f.src;
 const zone=o=>({t:o.ntype==='EDGE'?'edge':o.ntype==='ESX'||o.ntype==='HOST'?'host':'logical',n:o.node});
 const same=(s,o,k)=>s&&s.k===k&&s.node===o.node&&s.cname===o.cname&&!s.closed;
 const ev=(s,o)=>{(s.ev=s.ev||[]).push(o.ev);s.obs=(s.obs||[]).concat(o.n);if(o.ev==='Dropped'){s.st='bad';s.drop=o.reason||'Dropped';s.closed=1}};
 O.forEach((o,i)=>{const z=zone(o),last=S[S.length-1];
  if(o.comp==='PHYSICAL'||o.comp==='EDGE_TUNNEL'){
   if(o.ev==='Received'&&!o.remote&&!S.length){S.push({k:'vm',title:f.src_vm||f.src,lines:[[f.src,1],['Injected at the vNIC',0]],zone:z,node:o.node,cname:'src',obs:[o.n],ev:['Injected']});return}
   if(o.ev==='Forwarded'&&o.remote){pend={tep:[o.local,o.remote]};return}
   if(o.ev==='Received'&&o.remote){if(!pend)pend={tep:[o.remote,o.local]};return}
   if(o.comp==='EDGE_TUNNEL')return;
   if(o.ev==='Delivered'){S.push({k:'vm',title:vmOf(o.port)||f.dst_vm||curDst,lines:[[curDst,1],['Delivered to the vNIC',0]],zone:z,node:o.node,cname:'dst',obs:[o.n],ev:['Delivered'],st:'ok',badge:{t:'Delivered',c:'ok'}});return}
   if(o.ev==='Dropped'){const s={k:'nic',title:'Physical',lines:[[o.reason||'',0]],zone:z,node:o.node,cname:'phys',st:'bad',badge:{t:'Dropped',c:'bad'}};ev(s,o);S.push(s);return}
   return}
  const add=s=>{s.node=o.node;s.cname=o.cname;s.zone=z;if(pend){s.link='gen';s.tep=pend.tep;pend=null}ev(s,o);S.push(s);return s};
  if(o.comp==='DFW'||o.comp==='EDGE_FW'||o.comp==='FW_BRIDGE'||o.comp==='IDFW'){const kd=o.comp==='DFW'||o.comp==='IDFW'?'DFW':'GFW';
   if(same(last,o,'fw')&&last.cname===o.cname&&last.port===o.port&&!last.done){ev(last,o)}else{const s=add({k:'fw',title:kd,port:o.port,lines:[],fw:{cls:'fl-unk'}});s.title=kd+(kd==='DFW'?(o.port?' · '+vmOf(o.port):''):(o.iface||o.port)?' · '+(o.iface||o.port):'')}
   const s=S[S.length-1];if(o.rule_id!=null){s.done=1;s.lines=[[`#${o.rule_id} ${o.rule||''}`,0],[o.ev==='Dropped'?(o.reason||'Dropped'):kd==='DFW'?(vmOf(o.port)?`vNIC ${vmOf(o.port)}`:''):(o.port||''),0]];const a=o.ev==='Dropped'?/REJECT/i.test(o.reason||'')?'REJECT':'DROP':'ALLOW';s.fw={cls:a==='ALLOW'?'fl-allow':'fl-drop'};s.badge={t:a,c:a==='ALLOW'?'ok':'bad'}}
   else if(o.ev==='Dropped'){s.fw={cls:'fl-drop'};s.badge={t:'DROP',c:'bad'};s.lines=[[o.reason||'Dropped',0]]}
   return}
  if(o.comp==='LS'){if(/^transit-/.test(o.cname))return;if(same(last,o,'seg')){ev(last,o);return}add({k:'seg',title:o.cname,lines:[[o.vni?`VNI ${o.vni}`:o.vlan!=null?`VLAN ${o.vlan}`:'Segment',1]]});return}
  if(o.comp==='LR'){if(o.ev==='Delivered'){const s=add({k:'nic',title:o.iface||'Uplink',lines:[['Sent out of the uplink',0],[o.vlan!=null?`VLAN ${o.vlan}`:'',1]],badge:{t:'Delivered',c:'ok'},st:'ok'});S.push({k:'cloud',title:'Physical network',lines:[[curDst,1],['Not traced further',0]],zone:{t:'out'},link:'nt',dim:1,node:'',cname:'out'});return}
   const ed=o.ntype==='EDGE';if(same(last,o,ed?'sr':'dr')){ev(last,o);if(o.route)last.lines=[[ed?'Service router (SR)':'Distributed router (DR)',0],[`${o.route} → ${o.nh||''}`,1]];return}
   const tier=/tier-0s/.test(o.path)?'Tier-0':/tier-1s/.test(o.path)?'Tier-1':'';add({k:ed?'sr':'dr',title:o.cname,lines:[[(tier?tier+' ':'')+(ed?'SR':'DR'),0],[o.route?`${o.route} → ${o.nh||''}`:'',1]]});return}
  if(o.comp==='NAT'){if(same(last,o,'nat')){ev(last,o)}else add({k:'nat',title:'NAT',lines:[]});const s=S[S.length-1];
   if(o.tdst){s.title='DNAT';s.lines=[[o.nat_rule||'',0],[`${curDst} →`,1],[o.tdst,1]];curDst=o.tdst}else if(o.tsrc){s.title='SNAT';s.lines=[[o.nat_rule||'',0],[`${curSrc} →`,1],[o.tsrc,1]];curSrc=o.tsrc}else if(!s.lines.length)s.lines=[['No translation',0]];return}
  if(o.comp==='LOAD_BALANCER'){if(same(last,o,'lb')){ev(last,o)}else add({k:'lb',title:(f.lb&&f.lb.vs)||'Load balancer',lines:[[`VIP ${(f.lb&&f.lb.vip)||curDst}`,1],[f.lb&&f.lb.algo?f.lb.algo.replace(/_/g,' ').toLowerCase().replace(/^\w/,c=>c.toUpperCase()):'',0,'',1]]});const s=S[S.length-1];
   if(o.ev==='Delivered'){s.badge={t:'Delivered to VIP',c:'ok'};if(f.lb&&(f.lb.members||[]).length){s.fan=f.lb.members.map(m=>({title:m.vm||m.ip,sub:`${m.ip}${m.port?':'+m.port:''}`,trace:1,zone:{t:'out'},tip:tr('The load balancer opens a new connection to a pool member. Traceflow does not follow it')}));s.fanTitle=`${tr('Pool')} ${f.lb.pool||''} · ${tr('not traced')}`}}return}
  add({k:'gen',title:o.cname||o.comp,lines:[[o.reason||o.comp,0]]})});
 S.forEach(s=>{if(s.ev&&s.k!=='fw'&&!s.badge&&s.ev.includes('Dropped'))s.badge={t:'Dropped',c:'bad'};s.tip=[s.title,(s.lines||[]).map(l=>Array.isArray(l)?l[0]:l).filter(Boolean).join(' · '),s.ev?`${tr('Observations')} ${s.obs.join(', ')}: ${s.ev.join(' → ')}`:'',s.drop?`${tr('Reason')}: ${s.drop}`:'',s.tep?`TEP ${s.tep[0]} → ${s.tep[1]}`:''].filter(Boolean).join('\n')});
 return S}

// ── 세부 정보 패널(그림 바로 아래): 선택한 카드의 모든 값 · 개체 링크 · 복사 ──
const H_=(t,a,...k)=>{const e=document.createElement(t);for(const q in a||{}){const v=a[q];if(v==null||v===false)continue;if(q.startsWith('on'))e.addEventListener(q.slice(2),v);else e.setAttribute(q,v)}for(const c of k.flat(3))if(c!=null&&c!==false)e.append(c);return e};
const detText=s=>{const D=s.det||{rows:[]};return [`${tr(D.kind||'')} · ${s.title}`,...D.rows.map(r=>`${tr(r[0])}: ${r[2]||r[3]?r[1]:tr(r[1])}`),...D.notes.map(n=>tr(n))].join('\n')};
function copyTxt(t){const ok=()=>{if(typeof toastOk==='function')toastOk(tr('Copied'))};try{if(navigator.clipboard&&window.isSecureContext)return navigator.clipboard.writeText(t).then(ok,()=>fb())}catch{}fb();function fb(){const a=H_('textarea',{style:'position:fixed;left:-9999px'});a.value=t;document.body.append(a);a.select();try{document.execCommand('copy');ok()}catch{}a.remove()}}
function showDet(box,s,opt){const D=s&&s.det;if(!D){box.replaceChildren(H_('p',{class:'mut fl-dhint'},tr('Select a card in the diagram to see its details here. Links in the details open the object.')));return}
 const nm=i=>opt.name?opt.name(i):i,L=D.links.map(([i,v])=>{const n=nm(i);return n?H_('button',{class:'l fl-dl',type:'button',onclick:()=>opt.open&&opt.open(i,v)},n):null}).filter(Boolean);
 box.replaceChildren(H_('div',{class:'fl-dh'},H_('span',{class:'fl-dk'},tr(D.kind||'')),H_('b',{class:'fl-dt'},String(s.title)),H_('span',{class:'grow'}),H_('button',{class:'s fl-dc',type:'button',title:tr('Copy these details as text'),onclick:()=>copyTxt(detText(s))},tr('Copy'))),
  H_('table',{class:'fl-dtab'},H_('tbody',{},D.rows.map(r=>H_('tr',{},H_('th',{},tr(r[0])),H_('td',{class:r[2]?'mono':''},r[2]||r[3]?String(r[1]):tr(String(r[1]))))))),
  ...(L.length?[H_('div',{class:'fl-dlinks'},H_('span',{class:'mut'},tr('Open')+':'),L)]:[]),...D.notes.map(n=>H_('p',{class:'mut fl-dn'},tr(n))))}
function withPanel(S,opt,mk){const out=H_('div',{class:'fl-box'}),det=H_('div',{class:'fl-det',role:'region','aria-live':'polite','aria-label':tr('Details')});
 let cur=null;opt.select=s=>{if(cur&&cur.el)cur.el.classList.remove('fl-sel');cur=s;if(s.el)s.el.classList.add('fl-sel');showDet(det,s,opt)};
 out.append(mk(),det);const all=[].concat(...S.map(s=>[s,...(s.group||[]),...(s.fan||[])]));const first=all.find(s=>s.k==='lb'&&s.det)||all.find(s=>s.st==='bad'&&s.det)||all.find(s=>s.st==='unk'&&s.det)||all.find(s=>s.det);if(first)opt.select(first);else showDet(det,null,opt);return out}
window.LynceusFlow={
 path:(d,opt)=>{const S=fromPath(d);opt=Object.assign({label:'Path',legend:['int','gen','vlan','phy',...(S.some(s=>s.ret)?['ret']:[]),'allow','drop','off','up','down',...([].concat(...S.map(s=>[s,...(s.fan||[])])).some(s=>s.st==='unk')?['nr']:[])],teps:d.teps||{}},opt||{});return withPanel(S,opt,()=>draw(S,opt))},
 trace:(j,opt)=>{const f=j.flow;if(!f||!(f.obs||[]).length)return null;const S=fromTrace(f);return draw(S,Object.assign({label:'Traceflow',legend:['int','gen','vlan','nt','allow','drop']},opt||{}))},
 _fromPath:fromPath,_fromTrace:fromTrace,_lbView:lbView,_lbRet:lbRet,version:2,
 // 다른 그림(LB 구조 static/lbdiag.js)이 같은 아이콘 · 글자 폭 · 자물쇠 · 상세 창 부품을 쓴다
 kit:{E,GG,TX,W_,fit,icon,lock,H_,copyTxt,tr}};
})();
