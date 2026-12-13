'use strict';
// Troubleshooting guide: (옛 Home 개요)의 'Start here' 카드를 대신한다.
// 증상 카드(작은 구성도) → 단계별 안내(큰 구성도 + 단계 흐름 + 분기 + 화면 바로 열기).
// app.js의 공용 함수($, T, go, toast, peek, ls, can)와 전역(lastDiag, sesQ, capExpr, idx)을 그대로 쓴다.
// 연결 지점은 하나: LynceusGuide.panel() (.devtools-recovered/guide-integration-apply.py 가 넣는다).
(()=>{
const NS='http://www.w3.org/2000/svg',tr=s=>typeof T==='function'?T(s):s;
// SVG 요소: 글자는 textContent로 넣어 번역(T)을 거친다
const S=(t,a,...k)=>{const e=document.createElementNS(NS,t);for(const q in a||{}){const v=a[q];if(v!=null&&v!==false)e.setAttribute(q,v)}for(const c of k.flat(3))if(c!=null&&c!==false)e.append(typeof c==='string'||typeof c==='number'?document.createTextNode(tr(String(c))):c);return e};
const G=(a,...k)=>S('g',a,...k),f1=n=>Math.round(n*10)/10;
// 이 파일에서 새로 쓰는 글의 한국어(ko.js 에 아직 없을 때만 채운다 — ko.js 가 우선)
const GK={"Illustration — not the state of your environment":"예시 그림이며 현재 환경 상태가 아닙니다","Possible failure point (example)":"가능한 장애 지점(예시)","Example: core ≥ 80%":"예시: 코어 80% 이상","Example: half-open ≥ 1,000":"예시: Half-open 1,000개 이상","Service access check":"서비스 접속 점검","Traffic performance check":"트래픽 성능 점검","Connection stability check":"연결 안정성 점검","MTU and large packet check":"MTU · 큰 패킷 점검","Session and scan check":"세션 · 스캔 점검","VM-to-VM communication check":"VM 간 통신 점검","Use when":"사용 시점","clients time out or get a reset on the VIP or public IP":"VIP나 공인 IP 접속이 시간 초과되거나 끊길 때","responses take seconds and throughput is low, while nothing fails":"오류는 없지만 응답에 몇 초가 걸리고 처리량이 낮을 때","sessions end now and then and recover on their own":"세션이 가끔 끊기고 저절로 다시 연결될 때","ping and small requests work, but file copies, TLS handshakes or large pages hang":"ping과 작은 요청은 되지만 파일 복사, TLS 핸드셰이크, 큰 페이지가 멈출 때","Gateway Firewall or DFW session tables grow fast, with many half-open connections":"Gateway Firewall이나 DFW 세션 테이블이 빠르게 늘고 half-open 연결이 많을 때","two VMs on NSX segments cannot connect, on the same host or on different hosts":"NSX 세그먼트의 두 VM이 같은 호스트나 다른 호스트에서 서로 연결되지 않을 때","Example: pool member health":"예시: 풀 멤버 상태","Example: BFD session state":"예시: BFD 세션 상태","Example: MTU on the path":"예시: 경로 MTU","Example: CPU %RDY":"예시: CPU %RDY","Input: Source IP":"입력: 출발지 IP","Outside Lynceus' view":"Lynceus 확인 범위 밖","NAT · BGP · GFW (if used)":"NAT · BGP · GFW(사용 시)","North-south path: the Edge runs the Tier-1 SR (load balancer) and the Tier-0 SR (NAT, BGP and the Gateway Firewall if used). DFW filters at each VM vNIC.":"남북 경로: Edge에서 Tier-1 SR(로드 밸런서)과 Tier-0 SR(NAT, BGP, 사용 시 Gateway Firewall)이 동작합니다. DFW는 각 VM vNIC에서 필터링합니다.","A hop in red under Results by hop: no NAT rule, no virtual server on the port, a pool member that fails its health check, or a Gateway Firewall or DFW rule that blocks the traffic.":"구간별 확인 결과에 빨간 구간이 있습니다. NAT 룰 없음, 해당 포트의 가상 서버 없음, 상태 검사에 실패한 풀 멤버, 트래픽을 차단하는 Gateway Firewall 또는 DFW 룰 중 하나입니다.","A Gateway Firewall or DFW rule finding":"Gateway Firewall 또는 DFW 룰 발견","Confirm the firewall rule with Traceflow":"Traceflow로 방화벽 룰 확인","Lynceus checks both Gateway Firewall and DFW rules; Traceflow confirms. In Traceflow & MTU Test, run Traceflow with the same addresses. NSX sends a test packet and reports every component it passes.":"Lynceus는 Gateway Firewall 룰과 DFW 룰을 모두 확인하고, Traceflow로 최종 확인합니다. Traceflow 및 MTU 시험에서 같은 주소로 Traceflow를 실행합니다. NSX가 시험 패킷을 보내고 통과한 구성 요소를 모두 보고합니다.","Dropped at a component: the result names the Gateway Firewall or DFW rule. Review that rule with the application owner.":"특정 구성 요소에서 차단됩니다. 결과에 Gateway Firewall 또는 DFW 룰이 표시되므로 애플리케이션 담당자와 해당 룰을 검토합니다.","Example: DFW rule":"예시: DFW 룰"};
try{if(typeof KO!=="undefined"&&KO&&KO.x)for(const k in GK)if(KO.x[k]==null)KO.x[k]=GK[k]}catch{}

// ── 공용 기호 ──────────────────────────────────────────────
// Gateway 글리프: tools/figs.py router_svg() 와 같은 치수(원 + 블록 화살표 4개, 좌우 안쪽 · 상하 바깥, 원 안 글자 없음)
const ARM={i:[.76,.385,.16],o:[.18,.57,.77]};
function router(cx,cy,r,cls){const sw=.086*r,out=[S('circle',{cx,cy,r:f1(r-sw/2),'stroke-width':f1(sw),class:'g-rc'})];
 for(const[dx,dy,a]of[[-1,0,ARM.i],[1,0,ARM.i],[0,-1,ARM.o],[0,1,ARM.o]]){const[t,h,tip]=a,nx=-dy,ny=dx,s=.105,hw=.22,P=(d,w)=>f1(cx+dx*d*r+nx*w*r)+' '+f1(cy+dy*d*r+ny*w*r);
  out.push(S('path',{d:`M${P(t,s)} L${P(h,s)} L${P(h,hw)} L${P(tip,0)} L${P(h,-hw)} L${P(h,-s)} L${P(t,-s)}Z`,class:'g-ra'}))}
 return G({class:'g-rt '+(cls||'')},out)}
// 스위치: 사각형 + 평행 화살표 4개(좌우 번갈아)
function sw(cx,cy,w,h){const x=cx-w/2,y=cy-h/2,o=[S('rect',{x,y,width:w,height:h,rx:3,class:'g-sw'})];
 for(let i=0;i<4;i++){const yy=y+h*(i+1)/5,l=x+w*.2,r=x+w*.8,d=i%2?-1:1,a=d>0?r:l,b=d>0?l:r;o.push(S('path',{d:`M${f1(b)} ${f1(yy)}H${f1(a)}m${-4*d} -2.6l${4*d} 2.6l${-4*d} 2.6`,class:'g-swa'}))}
 return G({},o)}
// 방화벽(벽돌): DFW · GFW
function brick(x,y,w,h,cls){const o=[S('rect',{x,y,width:w,height:h,rx:1.5,class:'g-bk'})],rows=3,rh=h/rows;
 for(let i=1;i<rows;i++)o.push(S('path',{d:`M${x} ${f1(y+i*rh)}H${x+w}`,class:'g-bkl'}));
 for(let i=0;i<rows;i++){const off=i%2?w/4:w/2;for(let xx=x+off;xx<x+w-1;xx+=w/2)o.push(S('path',{d:`M${f1(xx)} ${f1(y+i*rh)}v${f1(rh)}`,class:'g-bkl'}))}
 return G({class:'g-fw '+(cls||'')},o)}
// 구름: 외부 · 클라이언트
const cloud=(cx,cy,w)=>{const s=w/64;return S('path',{class:'g-cl',d:`M${f1(cx-26*s)} ${f1(cy+12*s)}h${f1(52*s)}a${f1(11*s)} ${f1(11*s)} 0 0 0 -2 -21.5a${f1(15*s)} ${f1(15*s)} 0 0 0 -28 -6a${f1(10*s)} ${f1(10*s)} 0 0 0 -15 8a${f1(10*s)} ${f1(10*s)} 0 0 0 -7 19.5z`})};
// 호스트(랙 서버) · Edge(라우터 + 벽돌) 머리 아이콘
const hostIc=(x,y)=>G({class:'g-ic'},S('rect',{x,y,width:18,height:12,rx:1.5}),[3,6,9,12].map(d=>S('path',{d:`M${x+d} ${y+3}v6`})),S('circle',{cx:x+15,cy:y+6,r:1,class:'g-dot'}));
const edgeIc=(x,y)=>G({class:'g-ic'},router(x+7,y+7,7.2,'g-ici'),brick(x+12,y+9,9,7));
// VM: 둥근 상자 + 화면 아이콘 + 이름 · 주소
function vm(x,y,w,h,name,sub,id){const o=[S('rect',{x,y,width:w,height:h,rx:4,class:'g-vm'}),S('rect',{x:x+8,y:(sub?y+9:y+h/2-8),width:16,height:11,rx:1.5,class:'g-vmi'}),S('path',{d:`M${x+13} ${sub?y+23:y+h/2+6}h6`,class:'g-vmi'}),
 S('text',{x:x+30,y:sub?y+19:y+h/2+4.5,class:'g-t g-tb'},name)];if(sub)o.push(S('text',{x:x+30,y:y+34,class:'g-t g-ts g-mono'},sub));return G({'data-h':id},o)}
// 칩: TEP · Uplink · vmnic · MTU
const chip=(x,y,w,t,cls)=>G({class:'g-chip '+(cls||'')},S('rect',{x,y,width:w,height:17,rx:3}),S('text',{x:x+w/2,y:y+12.5,'text-anchor':'middle'},t));
// 구역(물리 경계 = 실선, 논리 = 점선)
const zone=(x,y,w,h,title,sub,ic,cls)=>G({class:'g-zone '+(cls||'')},S('rect',{x,y,width:w,height:h,rx:6}),ic?ic(x+12,y+11):null,S('text',{x:x+(ic?38:14),y:y+22,class:'g-t g-zt'},title),sub?S('text',{x:x+(ic?38:14),y:y+37,class:'g-t g-ts'},sub):null);
const lbl=(x,y,t,cls,anc)=>S('text',{x,y,class:'g-t '+(cls||''),'text-anchor':anc||'middle'},t);
const line=(d,cls,id)=>S('path',{d,class:'g-ln '+(cls||''),'data-h':id||null});
// 예시 장애 지점 표시: 실제 장비 상태가 아니라 '여기를 확인한다'는 뜻이다.
// 빨강 · 맥동 · X 는 쓰지 않는다(빨강은 실제 장비 상태 전용). 황색 점선 고리 + 돋보기 + 'Example: …' 꼬리표.
const tw=t=>{const k=String(tr(t));return [...k].reduce((a,c)=>a+(/[가-힣]/.test(c)?11.6:c===' '?3.4:6.6),0)};
// 돋보기 배지(작은 원 + 렌즈 + 손잡이)
const exGlyph=(x,y,r)=>G({class:'g-exg'},S('circle',{cx:x,cy:y,r,class:'g-exc'}),S('circle',{cx:f1(x-r*.16),cy:f1(y-r*.16),r:f1(r*.36),class:'g-exl'}),S('path',{d:`M${f1(x+r*.12)} ${f1(y+r*.12)}L${f1(x+r*.46)} ${f1(y+r*.46)}`,class:'g-exl'}));
// 지점 하나: 점선 고리 + 가운데 돋보기
const exMark=(x,y,r,t,tx,ty)=>G({class:'g-ex'},S('circle',{cx:x,cy:y,r:r+5,class:'g-exr'}),exGlyph(x,y,r),t?extag(x+(tx||0),y+(ty||-r-14),t):null);
// 영역 둘레: 점선 고리(원) + 고리 오른쪽 위 돋보기 배지
const exRing=(x,y,r,t,tx,ty)=>G({class:'g-ex'},S('circle',{cx:x,cy:y,r,class:'g-exr g-exa'}),exGlyph(f1(x+r*.71),f1(y-r*.71),7.5),t?extag(x+(tx||0),y+(ty||-r-10),t):null);
// 영역 둘레: 점선 사각형 + 오른쪽 위 모서리 돋보기 배지
// c: 배지 자리 'tr'(기본) · 'br' · 'r'(오른쪽 가운데)
const exBox=(x,y,w,h,t,tx,ty,c)=>G({class:'g-ex'},S('rect',{x,y,width:w,height:h,rx:5,class:'g-exr g-exa'}),exGlyph(x+w,c==='br'?y+h:c==='r'?y+h/2:y,7.5),t?extag(x+w/2+(tx||0),y+(ty||-10),t):null);
function extag(x,y,t){const w=tw(t)+18;return G({class:'g-extag'},S('rect',{x:f1(x-w/2),y:y-12,width:f1(w),height:18,rx:9}),S('text',{x,y:y+1,'text-anchor':'middle'},t))}
// 입력 표시(번호 없는 점검 지점): 화살표가 들어가는 상자 + 'Input: …', 입력한 값이 있으면 오른쪽에 고정폭 글꼴로
function inTag(x,y,t,val){const w=tw(t)+30,o=[S('rect',{x,y,width:f1(w),height:18,rx:9,class:'g-inr'}),S('path',{d:`M${x+7} ${y+9}h7m-3 -3l3 3l-3 3M${x+15} ${y+4.5}h3.5v9H${x+15}`,class:'g-ini'}),S('text',{x:x+24,y:y+13,class:'g-int2'},t)];
 if(val)o.push(S('text',{x:f1(x+w+8),y:y+13,class:'g-t g-ts g-mono'},val));return G({class:'g-in'},o)}
// 확인 범위 밖 표시: 오른쪽 끝을 x 에 맞춘 점선 꼬리표 + 눈(빗금) 아이콘
function outTag(x,y,t){const w=tw(t)+30,l=f1(x-w);return G({class:'g-out'},S('rect',{x:l,y:y-12,width:f1(w),height:18,rx:9}),S('path',{d:`M${f1(l+8)} ${y-3}q6 -6 12 0q-6 6 -12 0zM${f1(l+9)} ${y+2}l10 -10`,class:'g-outi'}),S('text',{x:f1(l+25),y:y+1},t))}
const frag=(x,y,big)=>G({class:'g-ex g-frag'},big?G({},S('rect',{x:x-45,y:y-13,width:76,height:26,rx:5,class:'g-exr g-exa'}),exGlyph(x+31,y-13,7.5)):S('circle',{cx:x,cy:y,r:19,class:'g-exr g-exa'}),S('path',{d:`M${x-41} ${y-9}h36l-4 4.5l4 4.5l-4 4.5l4 4.5h-36z`,class:'g-pk'}),S('path',{d:`M${x+1} ${y-9}h26v18h-26l4 -4.5l-4 -4.5l4 -4.5z`,class:'g-pk g-pkb'}),S('text',{x:x-24,y:y+4,class:'g-pkt','text-anchor':'middle'},'1600'),S('text',{x:x+15,y:y+4,class:'g-pkt','text-anchor':'middle'},'DF'));
const cpb=(x,y,n)=>G({class:'g-cp','data-s':n,transform:`translate(${x} ${y})`},S('circle',{r:11}),S('text',{y:4,'text-anchor':'middle'},n));

// ── 큰 구성도: 북-남(Client → ToR → Edge T0 SR · T1 SR → Geneve → 호스트 → VM) ──
// 760 x 540. bg = 구역(흐름 선 아래), o = 장비 · 글자(흐름 선 위), A[id] = 체크포인트 번호 자리 [x, y, 겹칠 때 dx, dy]
function nsScene(v,Q){const bg=[],o=[],A={};
 bg.push(zone(16,14,728,104,'Physical network','Underlay · routed core',null,'g-phys'));
 if(v.surge){for(const[dx,dy]of[[-30,-12],[-30,12],[0,-16],[0,16],[30,-6],[30,10]])o.push(S('circle',{cx:110+dx,cy:86+dy,r:5.5,class:'g-src','data-h':'client'}));
  o.push(lbl(158,82,'Many sources','g-tb','start'),lbl(158,98,'SYN without ACK','g-ts','start'))}
 else if(v.inputSrc){o.push(G({'data-h':'client'},cloud(100,86,64)),lbl(144,80,'Client','g-tb','start'),inTag(144,90,'Input: Source IP',Q.src))}
 else{o.push(G({'data-h':'client'},cloud(100,86,64)),lbl(144,82,'Client','g-tb','start'),lbl(144,98,Q.src||'Source IP','g-ts g-mono','start'))}
 if(v.outside)bg.push(outTag(734,22,"Outside Lynceus' view"));
 A.client=[56,86,0,26];
 o.push(line('M262 86H538','g-phy','tor'),lbl(400,78,'Routed network','g-ts'));
 o.push(G({'data-h':'tor'},router(560,86,20,'g-rphy')),lbl(588,82,'ToR · L3 switch','g-tb','start'),lbl(588,98,'BGP peer','g-ts','start'));A.tor=[530,62,-25,0];
 bg.push(G({class:'g-zone g-ghost'},S('rect',{x:264,y:132,width:480,height:196,rx:6})));
 bg.push(G({'data-h':'edge',class:'g-zh'},zone(256,140,480,196,'Edge Node','Edge cluster · Active',edgeIc,'g-edge')));A.edge=[716,158,-25,0];
 o.push(line('M560 108V202','g-vlan','up'),lbl(572,160,'Uplink VLAN','g-ts g-vl','start'),lbl(572,175,'BGP · BFD','g-ts','start'));A.up=[538,168,0,26];
 if(v.flap)o.push(S('path',{d:'M560 120l-7 6l14 6l-14 6l14 6l-7 6',class:'g-flap'}));
 o.push(G({'data-h':'t0'},router(560,226,22,'g-rnsx'),brick(588,234,18,12,v.gfwHot?'g-hotfw':'')),lbl(560,266,'Tier-0 SR','g-tb'),lbl(560,281,'NAT · BGP · GFW (if used)','g-ts'));A.t0=[524,204,-25,0];
 o.push(line('M538 226H466','g-int','t0'),G({'data-h':'t0dr'},router(450,226,15,'g-rnsx g-rdr')),lbl(450,256,'Tier-0 DR','g-ts'),line('M435 226H362','g-int','t1'));
 o.push(G({'data-h':'t1'},router(340,226,22,'g-rnsx'),chip(358,194,30,'LB','g-lb')),lbl(340,266,'Tier-1 SR','g-tb'),lbl(340,281,'Load balancer · VIP','g-ts'));A.t1=[306,202,-25,0];
 const cv=v.cores||[34,41,38,30];o.push(G({'data-h':'cores'},lbl(628,296,'DPDK cores','g-ts','start'),cv.map((p,i)=>G({},S('rect',{x:628+i*24,y:304,width:18,height:22,rx:2,class:'g-bar'}),S('rect',{x:628+i*24,y:f1(326-22*p/100),width:18,height:f1(22*p/100),rx:2,class:'g-barf'+(p>=80?' g-barh':'')})))));A.cores=[611,315,0,-26];
 o.push(line('M318 226H280V306','g-int','t1'),chip(260,306,40,'TEP','g-tep'));
 o.push(S('path',{d:'M280 323V372',class:'g-gen','data-h':'gen'}),lbl(294,353,'Geneve · UDP 6081 · MTU 1600+','g-ts g-gl','start'));A.gen=[258,347,-25,0];
 bg.push(G({'data-h':'hosta',class:'g-zh'},zone(16,360,728,164,'ESX Host','Transport Node',hostIc,'g-host')));A.hosta=[724,378,-25,0];
 o.push(chip(260,372,40,'TEP','g-tep'));
 o.push(line('M300 386L456 432','g-int','t1dr'),G({'data-h':'t1dr'},router(470,440,15,'g-rnsx g-rdr')),lbl(492,436,'Tier-1 DR','g-tb','start'),lbl(492,451,'On every host','g-ts','start'));A.t1dr=[452,416,-25,0];
 o.push(line('M470 455V492','g-seg','seg'),line('M100 492H470','g-seg','seg'),lbl(492,496,'Segment · overlay','g-ts g-sl','start'));
 [[40,'Pool member 1','','vmb'],[210,'Pool member 2','','vmb2']].forEach(([x,n,ip,id])=>{const c=x+75;
  o.push(line(`M${c} 492V470`,'g-seg',id),G({'data-h':'dfwb'},brick(c-9,458,18,12)),line(`M${c} 458V452`,'g-int',id),S('rect',{x:c-5,y:448,width:10,height:6,rx:1,class:'g-vnic','data-h':'vnicb'}),vm(x,408,150,42,v.vmName||n,ip,id))});
 o.push(lbl(129,468,'DFW','g-ts','start'));
 A.vmb=[40,408,0,0];A.vnicb=[92,446,-25,0];A.dfwb=[92,474,-25,0];
 const hv=v.rdy||[6,9,5,7];o.push(G({'data-h':'rdy'},lbl(628,428,'CPU %RDY','g-ts','start'),hv.map((p,i)=>G({},S('rect',{x:628+i*24,y:436,width:18,height:22,rx:2,class:'g-bar'}),S('rect',{x:628+i*24,y:f1(458-22*Math.min(100,p*4)/100),width:18,height:f1(22*Math.min(100,p*4)/100),rx:2,class:'g-barf'+(p>=10?' g-barh':'')})))));A.rdy=[724,424,0,-25];
 bg.push(legend(16,140,224,196,[['flow','Traffic path'],['vlan','Uplink VLAN'],['gen','Geneve overlay'],['seg','Segment'],['cp','Checkpoint'],['prob','Possible failure point (example)'],['fw','DFW · GFW']]));
 const fl='M132 86H540 M560 106V204 M538 226H362 M318 226H280V306 M280 323V372 M300 386L456 432 M470 455V492H115V450';
 return{bg,o,A,fl}}
// ── 큰 구성도: 동-서(VM A ↔ VM B, 호스트 TEP 사이 Geneve, 밑에 물리 underlay) ──
function ewScene(v,Q){const bg=[],o=[],A={};
 bg.push(zone(16,14,728,120,'Underlay · physical fabric','Carries Geneve between host TEPs',null,'g-phys'));
 o.push(line('M220 98L350 60','g-phy','sw'),line('M410 60L540 98','g-phy','sw'));
 for(const[x,y,n,id]of[[380,52,'Spine','spine'],[190,104,'ToR A','tora'],[570,104,'ToR B','torb']]){const bad=v.mtuBad===id,left=id==='tora';
  o.push(G({'data-h':id==='spine'?'sw':id},sw(x,y,60,28)),lbl(left?x-40:x+40,y-2,n,'g-tb',left?'end':'start'),chip(left?x-104:x+40,y+5,64,bad?'MTU 1500':'MTU 9000',bad?'g-mtub':'g-mtu'))}
 A.sw=[340,30,-25,0];A.tora=[124,84,-25,0];A.torb=[636,84,25,0];
 const host=(X,n,vmn,ip,s)=>{const id='host'+s,R=s==='b';bg.push(G({'data-h':id,class:'g-zh'},zone(X,160,352,310,n,'Transport Node',hostIc,'g-host')));
  const c=X+174,tx=R?X+30:X+282;o.push(line(`M${c} 118V226`,'g-phy','tor'+s));
  o.push(G({'data-h':'vds'+s},S('rect',{x:X+20,y:232,width:312,height:24,rx:3,class:'g-vds'}),lbl(R?X+322:X+30,248,'VDS','g-ts g-vdt',R?'end':'start')),chip(c-28,223,56,'vmnic0','g-nic'),chip(tx-20,235,40,'TEP','g-tep'));
  o.push(line(`M${c} 256V284`,'g-int','dr'+s),G({'data-h':'dr'+s},router(c,302,17,'g-rnsx g-rdr')),lbl(c+26,298,'Tier-1 DR','g-tb','start'),lbl(c+26,313,'Distributed','g-ts','start'));
  o.push(line(`M${c} 319V360`,'g-int','dr'+s),line(`M${X+40} 360H${X+312}`,'g-seg','seg'+s),lbl(X+40,352,'Segment','g-ts g-sl','start'));
  o.push(line(`M${c} 360V378`,'g-seg','vnic'+s),G({'data-h':'dfw'+s},brick(c-9,378,18,12,v.dfwBad===s?'g-hotfw':'')),lbl(c+16,388,'DFW','g-ts','start'),line(`M${c} 390V397`,'g-int','vnic'+s),S('rect',{x:c-5,y:396,width:10,height:6,rx:1,class:'g-vnic','data-h':'vnic'+s}),vm(c-75,402,150,44,vmn,ip,'vm'+s));
  A[id]=[R?X+330:X+330,180,-25,0];A['vds'+s]=[X+20,268,25,0];A['tep'+s]=[tx,218,R?-25:25,0];A['dr'+s]=[c-28,284,-25,0];A['dfw'+s]=[c-26,384,-25,0];A['vnic'+s]=[c-52,384,-25,0];A['vm'+s]=[c-75,402,-25,0]};
 host(16,'ESX Host A','VM A',Q.src||'Source IP','a');host(392,'ESX Host B','VM B',Q.dst||'Destination IP','b');
 o.push(S('path',{d:'M298 235C326 194 394 194 422 235',class:'g-gen g-genw','data-h':'gen'}),lbl(380,152,'Geneve tunnel · UDP 6081 · MTU 1600+','g-ts g-gl'));A.gen=[360,184,25,0];
 bg.push(legend(16,482,728,44,[['flow','Traffic path'],['gen','Geneve overlay'],['seg','Segment'],['phy','Physical link'],['cp','Checkpoint'],['prob','Possible failure point (example)']],1));
 const fl='M190 402V256 M298 235C326 194 394 194 422 235 M566 256V402';
 return{bg,o,A,fl}}
function legend(x,y,w,h,items,row){const o=[S('rect',{x,y,width:w,height:h,rx:6,class:'g-leg'})];
 const sym=(k,a,b)=>k==='flow'?S('path',{d:`M${a} ${b}h26`,class:'g-flow g-flowl'}):k==='cp'?cpb(a+13,b,'1'):k==='prob'?G({class:'g-ex'},S('circle',{cx:a+13,cy:b,r:9.5,class:'g-exr'}),exGlyph(a+13,b,6)):k==='fw'?brick(a+4,b-6,18,12):S('path',{d:`M${a} ${b}h26`,class:'g-ln g-'+k});
 // 글 폭(번역 뒤)이 max 를 넘으면 마지막 빈칸에서 두 줄로 나눈다
 const wrap=(t,max)=>{const k=String(tr(t));if(tw(k)<=max)return[k];let cut=-1;for(let i=0;i<k.length;i++)if(k[i]===' '&&tw(k.slice(0,i))<=max)cut=i;return cut>0?[k.slice(0,cut),k.slice(cut+1)]:[k]};
 const txt=(tx,b,L)=>S('text',{x:tx,y:L.length>1?b-2.5:b+4,class:'g-t g-ts'},L.map((z,j)=>{const e=S('tspan',{x:tx,dy:j?13:0});e.textContent=z;return e}));
 if(row){const LL=items.map(([,t])=>wrap(t,150)),ws=LL.map(L=>34+Math.max(...L.map(z=>tw(z)*.93))),gap=Math.max(10,(w-32-ws.reduce((a,b)=>a+b,0))/(items.length-1));let a=x+16;items.forEach(([k],i)=>{const b=y+h/2;o.push(sym(k,a,b),txt(a+34,b,LL[i]));a+=ws[i]+gap});return G({class:'g-legend'},o)}
 o.push(S('text',{x:x+14,y:y+22,class:'g-t g-zt'},'Legend'));let b=y+44;items.forEach(([k,t])=>{const L=wrap(t,w-64);if(L.length>1)b+=3;o.push(sym(k,x+14,b),txt(x+50,b,L));b+=L.length>1?27:21});return G({class:'g-legend'},o)}

// ── 작은 구성도(카드용, 400 x 150) ──
function miniNS(v){const bg=[],o=[];
 bg.push(G({class:'g-zone g-host'},S('rect',{x:8,y:20,width:88,height:122,rx:5})),G({class:'g-zone g-edge'},S('rect',{x:148,y:20,width:122,height:122,rx:5})));
 o.push(lbl(16,36,'ESX Host','g-ts g-zt2','start'),lbl(156,36,'Edge Node','g-ts g-zt2','start'));
 o.push(S('rect',{x:18,y:64,width:68,height:32,rx:3,class:'g-vm'}),S('rect',{x:26,y:72,width:13,height:9,rx:1.2,class:'g-vmi'}),lbl(45,85,'VM','g-tb','start'),S('path',{d:'M52 96V102M52 113V124M18 124H86',class:'g-ln g-seg'}),brick(43,102,18,11,v.dfw?'g-hotfw':''));
 o.push(S('path',{d:'M86 80H148',class:'g-gen'}),lbl(122,112,'Geneve','g-ts'));
 o.push(router(182,80,13,'g-rnsx'),router(242,80,13,'g-rnsx'),S('path',{d:'M195 80H229',class:'g-ln g-int'}),lbl(182,110,'T1 SR','g-ts'),lbl(242,110,'T0 SR','g-ts'),chip(168,46,28,'LB','g-lb'),brick(253,56,15,10,v.gfw?'g-hotfw':''));
 if(v.cores)v.cores.forEach((p,i)=>o.push(S('rect',{x:174+i*20,y:118,width:14,height:16,rx:1.5,class:'g-bar'}),S('rect',{x:174+i*20,y:f1(134-16*p/100),width:14,height:f1(16*p/100),rx:1.5,class:'g-barf'+(p>=80?' g-barh':'')})));
 o.push(S('path',{d:'M270 80H307',class:'g-ln g-vlan'}),lbl(289,128,'VLAN','g-ts'),router(322,80,15,'g-rphy'),lbl(322,110,'ToR','g-ts'),S('path',{d:'M337 80H352',class:'g-ln g-phy'}));
 if(v.surge){for(const[dx,dy]of[[-10,-16],[-10,16],[6,-22],[6,22],[18,0],[0,0]])o.push(S('circle',{cx:372+dx,cy:80+dy,r:4,class:'g-src'}));o.push(lbl(374,124,'Sources','g-ts'))}
 else o.push(cloud(372,82,44),lbl(372,110,'Client','g-ts'));
 return{bg,o,fl:v.fl||'M372 80H60'}}
function miniEW(v){const bg=[],o=[];
 for(const[X,n,R]of[[8,'Host A',0],[262,'Host B',1]]){bg.push(G({class:'g-zone g-host'},S('rect',{x:X,y:44,width:130,height:98,rx:5})));o.push(lbl(R?X+120:X+10,60,n,'g-ts g-zt2',R?'end':'start'));
  const c=X+65;o.push(S('path',{d:`M${c} 64V74M${c} 85V96`,class:'g-ln g-int'}),S('rect',{x:c-34,y:96,width:68,height:30,rx:3,class:'g-vm'}),S('rect',{x:c-27,y:103,width:12,height:9,rx:1.2,class:'g-vmi'}),lbl(c-10,116,R?'VM B':'VM A','g-tb','start'),brick(c-9,74,18,11,v.dfw&&R?'g-hotfw':''),chip(R?X+6:X+84,64,40,'TEP','g-tep'))}
 o.push(S('path',{d:'M90 44L176 28M224 28L310 44',class:'g-ln g-phy'}),sw(200,26,48,22),lbl(200,58,'Underlay','g-ts'));
 o.push(S('path',{d:'M112 81C150 106 250 106 288 81',class:'g-gen'}),lbl(200,130,'Geneve','g-ts'));
 return{bg,o,fl:v.fl||'M73 96V72 M112 81C150 106 250 106 288 81 M327 72V96'}}
const MINI={ns:miniNS,ew:miniEW};

// ── 증상 · 단계 ─────────────────────────────────────────────
// pg: 여는 화면, hop: 구성도에서 강조할 곳, at: 번호를 붙일 곳, fork: [조건, 갈 단계]
const SY=[
 {k:'unreach',t:'Service access check',see:'clients time out or get a reset on the VIP or public IP',b:'ns',ai:'noconn',v:{inputSrc:1,outside:1},
  mini:{fl:'M372 80H122'},miniP:o=>o.push(exMark(122,80,8)),
  big:(o,A)=>o.push(exBox(34,402,162,54),extag(115,512,'Example: pool member health')),
  st:[{n:'1',run:'path',pg:'diag',hop:['client','tor','up','t0','t1','gen','t1dr','seg','dfwb','vmb'],at:['up'],t:'Find where this flow fails on the path',why:'The official connectivity procedure first places the problem on the path (Broadcom KB 381235). Lynceus reads every hop of this flow: NAT, the gateways and the Edges that run them, the load balancer and its pool members, the Gateway Firewall and DFW rules for these addresses.',d:'Enter the client as Source IP and the VIP or public IP as Destination IP with the port at the top of the guide, then select Check now.',look:['The path strip shows each hop of this flow and the Edge that runs it','Each finding names the hop and what is wrong','Lynceus marks the next step that matches the finding'],ok:'No problem found in what was checked: go to step 3 and send a test packet.',bad:'A red finding: follow the step Lynceus marks for it.',auto:1,fork:[['Load balancer: virtual server or pool member','2a'],['A Gateway Firewall or DFW rule drops the flow','2b'],['No NAT rule, or the public IP is not advertised','2c'],['No problem found','3']]},
{n:'2a',run:'lb',pg:'lb',tg:'lb',hop:['t1'],at:['t1'],t:'Virtual server and pool members of this flow',why:'A virtual server is reported down when all of its pool members are down (Broadcom KB 381976). A member is marked down when it does not answer the health monitor on the monitor port within the timeout (KB 404352, KB 443003).',d:'Lynceus shows the load balancer findings of this flow. Start opens the same load balancer with the Member health checks tab.',look:['Virtual server state of the VIP and port of this flow','For each member: state, the monitor type and port, the time of the last state change','A member on another subnet than the load balancer interface needs a route back or SNAT (KB 420321)'],ok:'The virtual server is UP and every member is UP: the load balancer is not the cause; go to step 3.',bad:'A member is DOWN: check that the application listens on the member port and answers the monitor in time. Then capture at the member vNIC (step 4) to see whether the monitor probes arrive and are answered.',fork:[['Monitor probes need checking at the member','4'],['Load balancer looks fine','3']]},
{n:'2b',run:'fw',pg:'diag',hop:['up','dfwb'],at:['dfwb'],t:'Firewall rule that drops this flow',why:'The diagnosis evaluated the Gateway Firewall and DFW rules for these addresses and port in the order NSX applies them, and names the first rule that matches.',d:'Lynceus lists the rule, where it is applied and its hit counter. Confirm with a test packet before you change the rule.',look:['Rule name, policy and the gateway or vNIC where it is applied','Hit counter: a counter that grows while the client retries confirms the match','Gateway Firewall is skipped for a NAT rule set to Bypass'],ok:'No drop rule matches this flow.',bad:'A drop or reject rule matches first: review it with the application owner, then confirm with Traceflow in step 3.',fork:[['Confirm with a test packet','3']]},
{n:'2c',run:'nat',pg:'diag',hop:['up','t0','t1'],at:['t0'],t:'NAT rule and advertisement of the public IP',why:'A public IP works only when a DNAT rule translates it on a gateway of this flow, and the Tier-1 advertises NAT IPs and the Tier-0 redistributes them to the physical routers.',d:'Lynceus shows the NAT translation found for this flow. The network map shows whether the Tier-0 advertises it over BGP.',look:['The DNAT rule, its gateway and the translated address','On the network map, the advertisement mark of the Tier-1: green advertised, orange partly, red not advertised'],ok:'A DNAT rule translates the address and the route is advertised.',bad:'No DNAT rule: add it on the gateway that owns the public IP. Not advertised: enable NAT IP in the Tier-1 route advertisement and redistribution on the Tier-0, then check the BGP session to the routers.',fork:[['Translation and advertisement are fine','3']]},
{n:'3',pg:'trace',hop:['t1','vnicb'],at:['vnicb'],t:'Send a test packet with Traceflow',why:'Traceflow injects a packet at a VM vNIC and reports every component it passes and the reason it was dropped (Broadcom KB 387914). It needs a source VM on an NSX segment, so a client outside NSX cannot be the source.',d:'Start opens Traceflow with the addresses of this flow. If the client is outside NSX, use a VM on the same segment as a pool member as the source.',look:['The last component the packet reached','The drop reason: ARP failure at the Edge or Tier-1 (KB 413576), no gateway for the address (KB 445297), or a firewall rule with its ID'],ok:'Delivered to the destination VM.',bad:'Dropped: the component and reason point to the fix. Delivered but the client still fails: the problem is outside NSX or in the return path; go to step 4.',fork:[['Delivered, but the client still fails','4'],['Dropped','5']]},
{n:'4',pg:'cap',hop:['up','vnicb'],at:['up','vnicb'],t:'Capture at the Edge uplink and the server vNIC together',why:'Broadcom recommends Traceflow first and then targeted captures to locate the loss (KB 406414). Seeing the same SYN at two points shows the segment in between is fine.',d:'Start prepares the capture points of this flow from the diagnosis. Start the capture, reproduce the request, then select Analyze together.',look:['SYN at the uplink but not at the server: lost inside NSX','SYN at the server, no SYN-ACK back at the uplink: the reply takes another path (asymmetric routing) or SNAT is missing','RST from the server: the application refused the port'],ok:'The same packets at every point in both directions.',bad:'A red count at a point in Path comparison: the packets were lost between that point and the one before it.'},
{n:'5',run:'chg',pg:'chg',hop:['t0','t1','dfwb'],at:['edge'],t:'Changes to this path before the problem started',why:'A rule, NAT, load balancer or routing change made shortly before the start is the most common cause of a sudden failure.',d:'Lynceus lists the NSX changes and vCenter events of the objects on this path for the last 2 hours.',look:['Changes on the gateways, the load balancer, the Edges and the server VMs of this flow','Compare the time of each change with the time the problem started'],ok:'No change on this path near the start time.',bad:'A change shortly before the start: compare it with the findings above and with the person who made it.'}]},
 {k:'slow',t:'Traffic performance check',see:'responses take seconds and throughput is low, while nothing fails',b:'ns',ai:'slow',v:{cores:[38,96,41,35],rdy:[6,14,5,8]},
  mini:{cores:[38,96,41,35]},miniP:o=>o.push(exBox(170,115,82,23,'',0,0,'r')),
  big:(o,A)=>o.push(exBox(624,300,100,32,'Example: core ≥ 80%',-4,-40),exBox(624,432,100,32,'',0,0,'br'),extag(672,481,'Example: CPU %RDY')),
  st:[{n:'1',run:'path',pg:'diag',hop:['client','up','t0','t1','vmb'],at:['up'],t:'Find the Edges and hosts this flow uses',why:'Throughput is limited by the busiest component on the path. Lynceus first finds which Edges run the gateways and the load balancer of this flow, and which hosts run the client and server VMs, so that only those are checked.',d:'Enter the client and server addresses and port at the top of the guide, then select Check now.',look:['The Edges and hosts listed under This flow uses','Any red finding on the path: fix that first'],ok:'The Edges and hosts of the flow are known.',bad:'The diagnosis cannot find the VMs: check the addresses.',fork:[['Continue with the Edges and hosts of this flow','2']]},
{n:'2',pg:'health',tg:'pathobjs',hop:['edge','hosta'],at:['edge','hosta'],t:'Health Check on the Edges and hosts of this flow',why:'Health Check reads the forwarding cores, port drops and vNIC buffers of exactly these objects in about a minute, and judges each value against its limit.',d:'Start opens Health Check with the Edges and hosts of this flow already selected. Select Run check.',look:['Edge: DPDK core load and physical port drops','Host: physical NIC drops, VM vNIC receive buffer shortage, CPU ready of the server VM'],ok:'Every item passes.',bad:'A failed item: follow the step for that component.',fork:[['Edge cores or Edge port drops','3a'],['Server VM CPU ready or vNIC drops','3b'],['Host physical NIC drops or near line rate','3c'],['Nothing found','4']]},
{n:'3a',pg:'core',tg:'edges',hop:['cores'],at:['cores'],t:'Read the forwarding cores of the Edge live',why:'The Edge forwards each flow on one DPDK core. One core near 100% while others are light means one large flow; all cores high means the Edge is short of capacity. Overloaded cores can also drop BGP and BFD packets (Broadcom KB 385542).',d:'Start opens Edge Cores on the Edge of this flow.',look:['Per-core load of the DPDK (forwarding) cores','Service cores: high load points at the load balancer (nginx) or another service'],ok:'DPDK cores below 80%.',bad:'One core high: a single large flow; spread it over more flows or move the service. All cores high: scale the Edge (size or more Edges).'},
{n:'3b',pg:'esx',tg:'dsthost',hop:['vmb','rdy'],at:['rdy'],t:'Read the server VM on its host live',why:'A VM that waits for CPU (%RDY) or loses packets at its vNIC answers slowly no matter how fast the network is.',d:'Start opens ESX Live on the host of the server VM. Find the VM in the CPU and Network tabs.',look:['CPU: %RDY of the VM','Network: %DRPRX and receive throughput of the vNIC'],ok:'No highlighted row for the VM.',bad:'High %RDY: the host is CPU-contended; move the VM or reduce load. Receive drops: the guest does not drain its ring; increase the vNIC ring size in the guest.'},
{n:'3c',pg:'esx',tg:'dsthost',hop:['hosta'],at:['hosta'],t:'Read the physical NICs of the host',why:'A host uplink near its line rate, or one that drops packets, slows every VM behind it.',d:'Start opens ESX Live on the host. Select the Network tab and look at the vmnic rows.',look:['Throughput of each vmnic compared with its link speed','%DRPRX and %DRPTX of the vmnic rows'],ok:'Well below line rate and no drops.',bad:'Near line rate: the uplink is saturated; balance the teaming or add uplinks. Drops: check the physical switch port.'},
{n:'4',pg:'cap',hop:['vnicb'],at:['vnicb'],t:'Capture at the server vNIC and read TCP',why:'When no component is overloaded, the TCP behaviour shows whether the network loses packets or the application is slow.',d:'Start prepares a capture at the server vNIC of this flow. Run a slow request, then open the result in Packet Analyzer and select the TCP issues filter.',look:['Retransmissions','Zero window from the server or the client','Time between the request and the first byte of the answer'],ok:'Few retransmissions and a quick answer.',bad:'Retransmissions: loss on the path. Zero window: the receiver reads slowly. A long wait before the answer: the application itself is slow.'}]},
 {k:'flap',t:'Connection stability check',see:'sessions end now and then and recover on their own',b:'ns',ai:'drops',v:{flap:1},
  mini:{fl:'M372 80H298'},miniP:o=>o.push(S('path',{d:'M289 68l-5 6l10 4l-10 4l10 4l-5 6',class:'g-flap'}),exRing(289,80,14)),
  big:(o,A)=>o.push(exBox(547,116,24,40),extag(470,150,'Example: BFD session state')),
  st:[{n:'1',pg:null,hop:['vmb','client'],at:['vmb'],t:'Find out when the sessions end',why:'The pattern points to the cause. A session that ends after a quiet period is closed by a timeout. Sessions that end together while in use point to an event on the path.',d:'Ask the users or read the application log: how long the session was idle before it ended, and whether many users lost it at the same moment.',ok:'You know the time of at least one disconnect and whether the session was idle before it.',bad:'No time is known: start a Timed Collection (step 5) and wait for the next disconnect.',fork:[['Ends after a quiet period','2a'],['Ends while in use, or many at once','2b']]},
{n:'2a',run:'path',pg:'diag',hop:['t1','vmb'],at:['t1'],t:'Compare the quiet time with the load balancer idle timeout',why:'A load balancer closes a connection that has had no traffic for its idle timeout. The client notices only when it sends again.',d:'Enter the client, the VIP and the port at the top of the guide, then select Check now.',look:['Destination IP = the VIP, Port = the service port','In the load balancer part of the result, the virtual server shows its application profile and Idle timeout','Compare the idle timeout with the quiet time before a disconnect'],ok:'The quiet time is clearly shorter than the idle timeout, or the flow does not pass a load balancer.',bad:'The quiet time matches the idle timeout: raise the idle timeout in the application profile, or have the application send keepalives more often.'},
{n:'2b',run:'chg',pg:'chg',hop:['up','t0','tor','edge'],at:['edge'],t:'What happened on this path at the disconnect time',why:'An Edge failover, an uplink or BGP flap, or a vMotion of the server VM ends sessions in use and recovers by itself. Each leaves an alarm or an event.',d:'Lynceus lists the alarms and events of the objects on this path. With no addresses entered, it lists the Edge and host events of the whole environment.',look:['Edge HA state change, BGP or BFD down, link down','vMotion of the server VM or of an Edge VM','Compare the time of each row with the disconnect time'],ok:'Nothing within a minute of the disconnect.',bad:'An event within a minute of the disconnect: that event ended the sessions.',fork:[['Edge, BGP, BFD or link event','3'],['Nothing at that time','4']]},
{n:'3',pg:'edgebfd',tg:'t0edges',hop:['up','tor'],at:['up'],t:'Check the BFD and BGP history of the Edge',why:'When BFD goes down, BGP to the physical router goes down with it and traffic through that Edge stops. Most BFD flaps come from packet loss in the physical network, not from the Edge (Broadcom KB 435173, KB 371151). A vMotion of an active Edge VM also flaps BFD and is expected (KB 319087).',d:'Start opens the BFD tab of the Edge that runs the Tier-0 of this flow.',look:['For each BFD peer: Last down and Flaps','A down time that matches the disconnects, or a flap counter that keeps growing','In Device Commands, get bgp neighbor <peer> session-diagnostics shows why the session dropped'],ok:'No down time near the disconnects.',bad:'BFD went down at the disconnect times: give the times and the peer address to the network team to check the ToR port and the physical path. Also check the Edge DPDK cores at that time.'},
{n:'4',pg:'cap',hop:['up','vnicb'],at:['vnicb'],t:'Capture on both sides to find who ends the session',why:'When no event explains it, the packet that ends the session (RST or FIN) shows which side ended it.',d:'Capture at the Edge uplink and at the server vNIC for the client and server addresses until a disconnect happens.',look:['Start the capture at both points with the prepared filter','After a disconnect, open both in Packet Analyzer and select the RST quick filter','See at which point the RST first appears and who sent it'],ok:'No RST, or RST only at the normal end of a session.',bad:'RST from the server: the application ended it. RST seen at the vNIC but sent by neither VM: a firewall or the load balancer ended it.'},
{n:'5',pg:'coll',tg:'t0edges',hop:['edge','up'],at:['t0'],t:'Record until it happens again',why:'A rare disconnect needs a record that is running when it happens.',d:'Start a Timed Collection on the Edge and the uplink for the hours when it usually happens.',look:['Select the Edge and its uplink interface and set the period','When it happens again, open State changes: BFD, BGP and HA changes are listed with their times'],ok:'No state change at the time of the next disconnect.',bad:'A state change at the time of a disconnect: that is the trigger.'}]},
 {k:'mtu',t:'MTU and large packet check',see:'ping and small requests work, but file copies, TLS handshakes or large pages hang',b:'ew',ai:'drops',v:{mtuBad:'spine'},
  mini:{fl:'M73 96V72 M112 81C130 93 145 98 160 99'},miniP:o=>o.push(frag(207,99)),
  big:(o,A)=>o.push(frag(505,90,1),extag(452,124,'Example: MTU on the path')),
  st:[{n:'1',pg:'tool',hop:['tepa','tepb','gen','sw'],at:['gen'],t:'Test the overlay MTU between TEPs',why:'Geneve adds about 100 bytes, so the physical path between TEPs needs an MTU of 1600 or more; 9000 is recommended (Broadcom KB 374882, KB 447403). 1572 bytes of data with DF set and 28 bytes of headers make a 1600-byte packet.',d:'In TEP MTU Test keep Data size 1572 and run the test from the hosts of the two VMs, and from a host to the Edge TEPs if the traffic leaves NSX.',look:['Result for every TEP pair: host to host and host to Edge'],ok:'Pass for every pair: the overlay carries 1600-byte packets.',bad:'Failed pairs: a switch, VDS or VMkernel adapter between those TEPs has a lower MTU.',fork:[['Fails from one host to every peer','2a'],['Fails only between some hosts','2b'],['All pass, only traffic to outside NSX fails','2c'],['All pass, VM to VM still fails','2d']]},
{n:'2a',pg:'hostvds',tg:'srchost',hop:['vdsa','tepa'],at:['vdsa'],t:'Check the VDS and TEP VMkernel MTU of that host',why:'When every test from one host fails, the cause is on that host: its VDS or its TEP VMkernel adapter.',d:'Start opens the host. Review the VDS and VMkernel tabs.',look:['VDS MTU','MTU of the TEP VMkernel adapters (vmk10 and up)'],ok:'1600 or more on both.',bad:'1500 on the VDS or on a TEP adapter: raise it to match the physical network.'},
{n:'2b',pg:'dcmd',tg:'srchost',hop:['sw','tora','torb'],at:['sw'],t:'Find the largest size that passes',why:'Lowering the size until the ping passes measures the real MTU of the physical path between two TEPs.',d:'In Device Commands, select the Overlay and TEP command (vmkping with DF to another TEP) on the source host, and lower the size until it passes.',look:['The largest data size that passes, plus 28 bytes = the path MTU'],ok:'1572 passes to every TEP.',bad:'Only smaller sizes pass: a physical switch port between the TEPs has a lower MTU. Ask the network team to set 1600 or more on every hop.'},
{n:'2c',pg:'gfwses',tg:'t0up',hop:['up','tor'],at:['up'],t:'Compare the Tier-0 uplink MTU with the physical router',why:'Traffic leaving NSX uses the MTU of the Tier-0 uplink interface (1500 by default), not the overlay MTU. If it is larger than the router interface, large packets are lost on the way out.',d:'Start opens the Tier-0 uplink interface of this flow. Read its MTU and compare it with the router interface.',look:['MTU of the uplink interface','MTU of the ToR interface of the same VLAN (from the network team)'],ok:'The same MTU on both sides.',bad:'Different MTU: set the same value on both sides.'},
{n:'2d',run:'path',pg:'diag',hop:['vma','vmb','dfwa','dfwb'],at:['vma'],t:'Check guest MTU and path MTU discovery',why:'A guest with MTU above the segment MTU relies on path MTU discovery. It needs the ICMP Fragmentation needed message to reach the sender; a firewall that drops ICMP breaks large transfers while ping works (Broadcom KB 454346).',d:'Run the path check between the two VMs, then check the firewall rules for ICMP.',look:['Guest MTU of both VMs (ip link or netsh in the guest)','A Gateway Firewall or DFW rule that drops ICMP between the two VMs'],ok:'Guest MTU at or below the segment MTU, or ICMP is allowed.',bad:'Guest MTU above the path and ICMP dropped: allow ICMP type 3 code 4, or lower the guest MTU.'},
{n:'3',pg:'cap',hop:['vnica','vnicb'],at:['vnica','vnicb'],t:'Confirm with a capture at both vNICs',why:'A large transfer captured at both ends shows where the large packets disappear.',d:'Capture at the source and destination vNICs during a large transfer and compare them in Path comparison.',look:['Large packets at the source vNIC and whether they arrive at the destination','ICMP Fragmentation needed messages back to the sender'],ok:'Large packets arrive at both vNICs.',bad:'Large packets leave the source but never arrive: they are dropped in the overlay or the physical network.'}]},
 {k:'surge',t:'Session and scan check',see:'new connections fail or are slow, while existing ones keep working',b:'ns',ai:'edge',v:{surge:1,gfwHot:1},
  mini:{surge:1,gfw:1,fl:'M362 80H256'},miniP:o=>o.push(exRing(260,61,12)),
  big:(o,A)=>o.push(exRing(597,240,16),extag(645,196,'Example: half-open connections')),
  st:[{n:'1',pg:'health',tg:'pathobjs',hop:['t0','hosta'],at:['t0','hosta'],t:'Health Check on the gateways and hosts that carry the service',why:'When new connections fail or are slow while existing ones keep working, a session table or the Edge is usually at its limit. Health Check reads the Gateway Firewall and DFW session counts and the half-open connections, and judges them against the limits of this environment.',d:'With the service address entered at the top of the guide, Start opens Health Check with the Edges and hosts of its path selected; otherwise select the Edges in front of the service.',look:['Gateway Firewall sessions and half-open connections of each gateway','DFW sessions of each host compared with its limit','Edge DPDK cores'],ok:'Every item passes.',bad:'A session or core item fails: follow the step for it.',fork:[['Gateway sessions or half-open high','2'],['Edge cores high','3b'],['Host DFW sessions or memory high','4']]},
{n:'2',pg:'gfwses',tg:'t0up',hop:['t0','up'],at:['up'],t:'See which sources hold the gateway sessions',why:'A few addresses holding most sessions, many in SYN state, is a scan or a flood. Many different addresses is real load.',d:'Start opens GFW sessions of the Tier-0 uplink of this path. Sort by source address.',look:['Number of sessions per source address','State of those sessions: SYN only, or established'],ok:'Sessions are spread over the expected clients.',bad:'A few sources dominate: follow the top source in step 3a.',fork:[['A few sources dominate','3a'],['Many different sources','3b']]},
{n:'3a',pg:'ses',hop:['client'],at:['client'],t:'Follow the top source',why:'The connections of one address show whether it scans many ports or servers, or is a busy legitimate client.',d:'In Current connections, enter the top source IP to see every connection it has now and the rule that allowed it.',look:['Destinations and ports of its connections','The rule that allowed them'],ok:'A few connections to the expected service.',bad:'Connections to many ports or many servers: block the address on the Gateway Firewall.'},
{n:'3b',pg:'core',tg:'edges',hop:['cores'],at:['cores'],t:'Check whether the Edge keeps up',why:'Real load that exceeds the Edge shows as high forwarding or service cores.',d:'Start opens Edge Cores on the Edge of this path while the load lasts.',look:['DPDK cores and service cores'],ok:'Cores below 80%.',bad:'Cores at 80% or more: the Edge is short of capacity for this load; scale it up or out.'},
{n:'4',pg:'hostvsip',tg:'dsthost',hop:['dfwb','hosta'],at:['dfwb'],t:'Check DFW memory on the host',why:'When a DFW memory pool reaches its limit, the host refuses new connections while existing ones continue.',d:'Start opens DFW memory of the host of the server VM.',look:['Use of each DFW memory pool compared with its limit'],ok:'Every pool below its limit.',bad:'A pool near its limit: reduce sessions (shorter timeouts for idle flows) or spread the VMs over more hosts.'}]},
 {k:'vmvm',t:'VM-to-VM communication check',see:'two VMs on NSX segments cannot connect, on the same host or on different hosts',b:'ew',ai:'noconn',v:{dfwBad:'b'},
  mini:{dfw:1,fl:'M73 96V72 M112 81C150 106 250 106 288 81 M327 72V76'},miniP:o=>o.push(exRing(327,80,12)),
  big:(o,A)=>o.push(exRing(566,384,12.5),extag(676,388,'Example: DFW rule')),
  st:[{n:'1',run:'path',pg:'diag',hop:['vma','vmb','dfwa','dfwb','dra','drb','gen'],at:['vma'],t:'Find where the traffic between the two VMs stops',why:'For east-west traffic the official procedure checks the VMs and their ports, then the segment or the distributed router between them, then DFW and the tunnel between hosts (Broadcom KB 381235).',d:'Enter both VM addresses and the port at the top of the guide, then select Check now.',look:['Both VMs found and powered on, with their host and segment','Same segment, or routed by the Tier-1 distributed router','DFW drops on either vNIC, and the TEP tunnel between the hosts'],ok:'Nothing found: send a test packet in step 2b.',bad:'A red finding: follow the step Lynceus marks for it.',auto:1,fork:[['A DFW rule or DFW drops on a vNIC','2a'],['No problem found','2b'],['A VM is off, not found, or has no segment','2c'],['TEP tunnel down between the hosts','3']]},
{n:'2a',run:'fw',pg:'vnicrules',tg:'dstvnic',hop:['dfwb','vnicb'],at:['dfwb'],t:'Rules applied to the destination vNIC',why:'DFW applies the rules of each vNIC in order; the first rule that matches decides.',d:'Lynceus lists the DFW findings of this flow. Start opens the destination vNIC with its DFW rules in the order they apply.',look:['The first rule that matches the source, destination and port','Its hit counter while the application retries'],ok:'An allow rule for the port comes before any drop rule.',bad:'A drop or reject rule matches first: change the rule or its order in NSX.'},
{n:'2b',pg:'trace',hop:['tepa','tepb','gen'],at:['gen'],t:'Send a test packet with Traceflow',why:'Traceflow sends a real packet from the source vNIC and reports each component and the drop reason (Broadcom KB 387914).',d:'Start opens Traceflow with the same addresses.',look:['The last component reached and the drop reason'],ok:'Delivered to the destination VM.',bad:'Dropped at a component: the reason names it. Lost between the TEPs: run the MTU guide.'},
{n:'2c',pg:'obj',tg:'dstvnic',hop:['vmb','vnicb'],at:['vnicb'],t:'Check the VM, its vNIC and its gateway',why:'A VM that is off, a vNIC that is disconnected, or a VM on a subnet without a segment gateway cannot reach the other VM, and neither rules nor tunnels matter then.',d:'Start opens the vNIC of the destination VM.',look:['Power state of the VM and Connected state of the vNIC','The segment of the port and its gateway address','The guest default gateway matches the segment gateway'],ok:'Both VMs on, vNICs connected, gateways correct.',bad:'Fix the VM, the vNIC connection or the guest gateway, then run step 1 again.'},
{n:'3',pg:'cap',hop:['vnicb','dfwb'],at:['vnicb'],t:'Capture before and after DFW',why:'A capture at a VM vNIC point sees the packet before and after DFW, which shows directly whether DFW dropped it.',d:'Start prepares a capture at the destination vNIC.',look:['Packets before DFW and after DFW'],ok:'The packets are seen both before and after DFW.',bad:'Seen before DFW but not after: DFW dropped them. Path comparison reports Dropped by DFW.'}]}];
// 화면: [이름, 아이콘 경로]
const PG={diag:['Connectivity Diagnosis','M5 5h4v4H5zM15 15h4v4h-4zM9 7h5a3 3 0 0 1 3 3v5'],tool:['TEP MTU Test','M14 6a4 4 0 0 0 5 5l-9 9-5-5 9-9z'],trace:['Connectivity Diagnosis › Traceflow','M5 5h4v4H5zM15 15h4v4h-4zM9 7h5a3 3 0 0 1 3 3v5'],cap:['Packet Capture','M12 3v10m0 0-4-4m4 4 4-4M4 17v3h16v-3'],health:['Health Check','M3 12h4l2-6 4 13 3-9 1 2h4'],
 core:['Edge Cores','M7 7h10v10H7zM10 3v4M14 3v4M10 17v4M14 17v4M3 10h4M3 14h4M17 10h4M17 14h4'],esx:['ESX Live','M4 5h16v6H4zM4 13h16v6H4zM7 8h.01M7 16h.01'],ses:['Connectivity Diagnosis › Current connections','M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM16 16l5 5'],chg:['Changes & Alarms','M12 4a8 8 0 1 0 0 16 8 8 0 0 0 0-16zM12 8v4l3 2'],
 coll:['Timed Collection','M12 4a8 8 0 1 1-8 8M12 8v4l3 2M4 4v4h4M18 18l3 3'],board:['Boards','M4 4h7v7H4zM13 4h7v4h-7zM13 10h7v10h-7zM4 13h7v7H4z'],dcmd:['Device Commands','M4 5h16v14H4zM7 10l3 2-3 2M12 15h5'],
 obj:['Object Browser','M4 5h7M4 12h10M4 19h13M17 5h3M18 12h2']};
for(const k of['lb','edgebfd','hostvds','gfwses','hostvsip','vnicrules'])PG[k]=PG.obj;
const QL=[['Two addresses cannot talk, or it is slow','diag'],['Which connections does an IP have right now','ses'],['Where are packets lost','cap'],['An Edge or a load balancer looks overloaded','board'],['Keep values over time and take them away','coll'],['What changed just before the problem','chg']];
// 그림 아래 작은 안내: 예시 그림이지 지금 환경의 상태가 아니다
const illus=()=>$('div',{class:'tsg-illus'},pic('M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM12 11v5M12 8h.01'),$('span','Illustration — not the state of your environment'));
const pic=(d,c)=>S('svg',{viewBox:'0 0 24 24',class:'i '+(c||''),'aria-hidden':'true'},S('path',{d}));

// ── 상태(새로 고침 · 화면 이동 뒤에도 같은 안내를 다시 연다) ──
let GS={k:null,q:{src:'',dst:'',port:''},seen:{}};
try{const s=JSON.parse(sessionStorage.getItem('lgGuide')||'null');if(s&&s.q)GS=Object.assign(GS,s)}catch{}
const save=()=>{try{sessionStorage.setItem('lgGuide',JSON.stringify(GS))}catch{}};

// ── 인벤토리에서 대상 찾기 ──
const IDX=()=>typeof idx!=='undefined'&&idx?Object.values(idx):[],ipIn=(x,ip)=>!!ip&&String(x.ip||'').split(/[\s,\/]+/).includes(ip);
const vmBy=ip=>IDX().find(x=>x.kind==='vm'&&ipIn(x,ip)),vnicOf=v=>v&&IDX().find(x=>x.kind==='vnic'&&x.vm===v.name),hostOf=n=>n&&IDX().find(x=>x.kind==='host'&&(x.name===n.host_name||x.ip===n.host));
// 대상 결정: ① 가이드 주소로 돌린 통신 진단 결과가 짚은 개체 ② 주소로 찾은 VM · vNIC · 호스트 ③ 직접 선택. 아무 개체나 하나 고르지 않는다.
const RK={bad:3,warn:2,unk:1},stOf=x=>{try{return window.LST?window.LST(x)||'ok':'ok'}catch{return'ok'}},edgeOf=l=>l&&IDX().find(e=>e.kind==='edge'&&(e.ip===l.edge||e.name===l.edge_name));
const dgR=()=>{const q=GS.q,dq={src:q.src.trim(),dst:q.dst.trim(),port:q.port.trim(),proto:'tcp'};if(!dq.src||!dq.dst||typeof VCache==='undefined'||typeof dgK==='undefined')return null;const e=VCache.peek(dgK(dq));return e&&e.d?{d:e.d,q:dq}:null};
// kinds: 열 개체 종류, hk: 경로 구간 종류, map: 구간 개체 → 열 개체
function fromDiag(kinds,hk,map){const r=dgR();if(!r)return null;const I=typeof idx!=='undefined'&&idx?idx:{},m=map||(x=>x),ok=x=>x&&kinds.includes(x.kind),Q=`${r.q.src} → ${r.q.dst}${r.q.port?':'+r.q.port:''}`;
 const c=(r.d.checks||[]).map(z=>({z,o:z.id&&m(I[z.id])})).filter(v=>ok(v.o)&&(RK[v.z.sev]||0)>=2).sort((a,b)=>(RK[b.z.sev]||0)-(RK[a.z.sev]||0))[0];
 if(c)return{o:c.o,view:c.z.view,from:Q,why:c.z.msg};
 const H=(r.d.hops||[]).filter(z=>hk.includes(z.kind)),L=[...new Set(H.flatMap(z=>(z.ids||[]).map(i=>m(I[i]))).filter(ok))];
 if(!L.length)return{none:Q};const o=L.find(x=>x.ha==='Active')||(L.length===1?L[0]:null);return o?{o,from:Q,why:H[0].name+(H[0].sub?' · '+H[0].sub:'')}:{list:L,from:Q}}
// 사례: 가이드 주소의 진단 결과에서 이 흐름이 쓰는 개체(Edge · LB · Tier-0 업링크 · VM · vNIC · 호스트)와 문제를 모은다
function caseOf(){const r=dgR();if(!r)return null;const I=typeof idx!=='undefined'&&idx?idx:{},d=r.d,H=d.hops||[],E=new Map(),addE=x=>{const e=x&&(x.kind==='edge'?x:edgeOf(x));if(e)E.set(e.id,e)},lbs=[],t0up=[],t0E=new Map();
 for(const h of H){const os=(h.ids||[]).map(i=>I[i]).filter(Boolean);
  if(h.kind==='LB')os.filter(x=>x.kind==='lb').forEach(x=>{lbs.push({o:x,vs:String(h.name).replace(/^LB /,''),sub:h.sub||''});addE(x)});
  if(h.kind==='T0')os.filter(x=>x.kind==='lif').forEach(x=>{t0up.push(x);addE(x);const e=edgeOf(x);if(e)t0E.set(e.id,e)});
  if(h.kind==='T1')os.forEach(addE)}
 const vm=k=>H.filter(h=>h.kind===k).map(h=>{const v=(h.ids||[]).map(i=>I[i]).find(x=>x&&x.kind==='vnic');return{name:h.name,vnic:v,host:hostOf(v)}}),src=vm('src'),dst=vm('dst');
 const A=[...(d.checks||[]).map(c=>Object.assign({k:'chk'},c)),...(d.fw?[...(d.fw.gfw||[]).map(c=>Object.assign({k:'gfw'},c)),...(d.fw.dfw||[]).map(c=>Object.assign({k:'dfw'},c))]:[])],F=A.filter(c=>c.sev==='bad'||c.sev==='warn');
 const kindOf=c=>{const o=c.id&&I[c.id];if(c.k==='gfw'||c.k==='dfw'||/\bDFW\b|Gateway Firewall|GFW/.test(c.name||''))return'fw';if(o&&o.kind==='lb'||/^(LB|Load balancer|Pool|Virtual server)/i.test(c.name||''))return'lb';if(/NAT/.test(c.name||'')||/NAT rule/i.test(c.msg||''))return'nat';if(/TEP|tunnel/i.test((c.name||'')+' '+(c.msg||'')))return'tep';if(/^(Source|Destination)$/.test(c.name||'')||/powered off|not found|no NSX segment/i.test(c.msg||''))return'vm';return'other'};
 F.forEach(c=>c.cls=kindOf(c));
 return{q:r.q,from:`${r.q.src} → ${r.q.dst}${r.q.port?':'+r.q.port:''}`,d,A,F,H,edges:[...E.values()],t0edges:[...t0E.values()],lbs,t0up,src,dst,hosts:[...new Map([...src,...dst].map(v=>v.host).filter(Boolean).map(h=>[h.id,h])).values()]}}
// 단계 대상: 사례에서 고른다. 사례가 없으면 null(선택 목록으로)
function tgOf(tg,C){if(!C)return null;switch(tg){
 case'lb':return C.lbs.map(l=>l.o);case'edges':return C.edges;case't0edges':return C.t0edges.length?C.t0edges:C.edges;case't0up':return C.t0up;
 case'pathobjs':return[...C.edges,...C.hosts];case'srchost':return C.src.map(v=>v.host).filter(Boolean);case'dsthost':return C.dst.map(v=>v.host).filter(Boolean);
 case'dstvnic':return C.dst.map(v=>v.vnic).filter(Boolean)}return null}
const TGK={lb:['lb','Select the load balancer'],edges:['edge','Select the Edge'],t0edges:['edge','Select the Edge'],t0up:['lif','Select the Tier-0 uplink interface'],pathobjs:['edge','Select the Edges'],srchost:['host','Select the source host'],dsthost:['host','Select the host of the server VM'],dstvnic:['vnic','Select the destination vNIC']};
const TGF={lif:x=>x.kind==='lif'&&x.ptype==='uplink'&&x.ha!=='Distributed',lb:x=>x.kind==='lb'&&x.ha!=='Standby'};
// 후보가 여럿이면 문제 있는 것부터 보여 주고 고르게 한다
function choose(title,why,L,view,miss,multi){if(!L.length){go('obj');return toast(miss)}
 const R=L.map(x=>({x,st:stOf(x)})).sort((a,b)=>(RK[b.st]||0)-(RK[a.st]||0)||String(a.x.name).localeCompare(String(b.x.name),undefined,{numeric:true})),N=30,box=$('div',{class:'tsg-pk',role:'list'}),more=$('p',{class:'mut tsg-pkm'}),
  q=$('input',{type:'search',placeholder:'Search by name or IP',class:'tsg-pkq','aria-label':'Search',oninput:()=>fill()}),pickd=new Set(),go_=$('button',{class:'p',hidden:!multi,onclick:()=>{if(!pickd.size)return toast('Select at least one');D.close();multi([...pickd].map(i=>idx[i]).filter(Boolean))}},'Open with the selected');
 const fill=()=>{const t=q.value.trim().toLowerCase(),M=t?R.filter(r=>(String(r.x.name)+' '+String(r.x.ip||'')+' '+String(r.x.edge_name||'')).toLowerCase().includes(t)):R;
  box.replaceChildren(...M.slice(0,N).map(({x,st})=>$('button',{class:'tsg-pki'+(pickd.has(x.id)?' on':''),role:'listitem',onclick:e=>{if(multi){pickd.has(x.id)?pickd.delete(x.id):pickd.add(x.id);e.currentTarget.classList.toggle('on');return}D.close();GS.tgt={id:x.id,from:'',why:'Selected by you'};save();setTimeout(card,120);go('obj');setTimeout(()=>peek(x.id,view),60)}},$('i',{class:'tsg-pkd st-'+st,title:T({ok:'Normal',warn:'Warning',bad:'Critical',unk:'Unknown'}[st]||st)}),$('b',x.name),$('small',{class:'mut'},[x.kind==='lb'||x.kind==='lif'?x.edge_name||(edgeOf(x)||{}).name:'',x.ip,x.ha].filter(Boolean).join(' · ')))));
  more.textContent=M.length>N?T(`${N} of ${M.length} shown. Type a name or IP to find the others.`):M.length?'':T('Nothing matches')};
 const D=modal(title,$('p',{class:'mut'},why),q,box,more,$('div',{class:'row'},go_));fill();setTimeout(()=>q.focus(),50)}
// 단계의 Start: 해당 화면을 맥락(주소 · 대상 · 탭)과 함께 연다
function card(){document.querySelectorAll('.tsg-cc').forEach(e=>e.remove());const c=GS.cur,sy=c&&SY.find(x=>x.k===c.k),s=sy&&sy.st.find(x=>x.n===c.n);if(!s)return;
 const back=to=>{const k=c.k;GS.cur=null;save();document.querySelectorAll('.tsg-cc').forEach(e=>e.remove());go('home');setTimeout(()=>{GS.k=k;save();draw();setTimeout(()=>{const t=document.querySelector(`.tsg-st[data-s="${to||s.n}"]`);if(t){t.scrollIntoView({block:'center'});t.classList.add('pulse');setTimeout(()=>t.classList.remove('pulse'),1500)}},300)},80)};
 const el=$('aside',{class:'tsg-cc',role:'complementary','aria-label':'Guide step'},
  $('div',{class:'tsg-cch'},$('span',{class:'tsg-n'},s.n),$('div',{class:'grow'},$('small',{class:'mut'},sy.t),$('b',s.t)),$('button',{class:'tsg-ccx',title:'Close the guide card','aria-label':'Close',onclick:()=>{GS.cur=null;save();el.remove()}},'×')),
  (()=>{const g=GS.tgt,I_=typeof idx!=='undefined'&&idx||{},nm_=g?((g.ids&&g.ids.length?g.ids:[g.id]).map(i=>I_[i]&&I_[i].name).filter(Boolean).join(', ')||g.why||''):'',x=nm_?{name:nm_}:null;return x?$('div',{class:'tsg-cct'},$('span',{class:'mut'},'Opened'),' ',$('b',x.name),$('br'),$('small',{class:'mut'},g.from?`From the diagnosis of ${g.from}`:g.why),g.from&&g.why?$('small',{class:'mono'},g.why):null):null})(),
  s.look?$('div',$('div',{class:'tsg-ccl'},'On this screen'),$('ol',{class:'tsg-look'},s.look.map(x=>$('li',x)))):$('p',{class:'tsg-sd'},s.d),
  $('div',{class:'tsg-gb'},$('div',{class:'tsg-ok'},$('i'),$('span',$('b','Good'),' ',$('span',s.ok))),$('div',{class:'tsg-bad'},$('i'),$('span',$('b','Problem'),' ',$('span',s.bad)))),
  $('div',{class:'tsg-ccf'},s.fork?s.fork.map(([t,to])=>$('button',{class:'tsg-fb',onclick:()=>back(to)},$('span',t),$('b','→ '+to))):(()=>{const i=sy.st.indexOf(s),nx=sy.st[i+1];return nx?$('button',{class:'tsg-fb',onclick:()=>back(nx.n)},$('span','Next step'),$('b','→ '+nx.n)):null})(),$('button',{class:'s',onclick:()=>back()},'Back to the guide')));
 document.body.append(el)}
if(typeof window.addEventListener==='function')window.addEventListener('load',()=>setTimeout(card,500));
function start(s){GS.seen[GS.k+':'+s.n]=1;GS.cur={k:GS.k,n:s.n};GS.tgt=null;save();setTimeout(card,120);const q=GS.q,src=q.src.trim(),dst=q.dst.trim(),port=q.port.trim(),dq={src,dst,port,proto:'tcp'},
 setD=()=>{window.CTX={page:'diag',q:dq,tab:s.pg==='trace'?'trace':'path'};if(typeof lastDiag!=='undefined')lastDiag=Object.assign({},dq)},
 open=(o,view)=>{go('obj');if(o&&typeof peek==='function')setTimeout(()=>peek(o.id,view),60)},
 C=caseOf(),who=dst||src,mark=(L,why)=>{GS.tgt={ids:L.map(x=>x.id),id:L[0]&&L[0].id,from:C?C.from:'',why};save();setTimeout(card,140)};
 // 이 단계가 여는 대상: 사례(진단 결과)에서. 없으면 고르게 한다 — 아무 개체나 하나 고르지 않는다
 const want=(tg,view,then)=>{let L=tgOf(tg,C)||[];const k=TGK[tg]||['obj','Select'],f=TGF[k[0]]||(x=>x.kind===k[0]);
  if(tg==='lb'&&C){const r=fromDiag(['lb'],['LB']);if(r&&r.o)L=[r.o]}
  if(L.length===1||(L.length&&then.multi)){mark(L,C?'On the path of this flow':'');return then(L)}
  const all=IDX().filter(f),why=C&&L.length>1?T(`The diagnosis of ${C.from} passes ${L.length} of them. Select the one to open.`):C?T(`The diagnosis of ${C.from} passes none of them. Select one yourself, or check the addresses at the top of the guide.`):T('No diagnosis result for the addresses at the top of the guide, so Lynceus does not know which one is on your path. Run step 1 first, or select one below. Objects with a problem are listed first.');
  return choose(k[1],why,L.length>1?L:all,view,'Nothing of this kind in the inventory.',then.multi?(S_=>{mark(S_,'Selected by you');then(S_)}):null)};
 const one=(view)=>Object.assign(L=>open(L[0],view),{});
 switch(s.pg){
  case'diag':case'trace':setD();return go(s.pg);
  case'tool':return go('tool');
  case'ses':window.CTX={page:'ses',ip:s.n==='3a'&&src?src:who,port};if(typeof sesQ!=='undefined')sesQ={ip:window.CTX.ip,port};return go('ses');
  case'chg':window.CTX={page:'chg',obj:'',since:120};return go('chg');
  case'cap':if(C&&C.d.points&&C.d.points.length&&typeof picked!=='undefined'){picked=C.d.points.filter(p_=>!p_.id.startsWith('vmnic')).slice(0,12);capExpr='';mark([], 'Capture points of this flow');return go('cap')}
   if(typeof capExpr!=='undefined')capExpr=src&&dst?`host ${src} and host ${dst}`:who?`host ${who}`:'';return go('cap');
  case'health':return want(s.tg||'pathobjs','',Object.assign(L=>{if(typeof hlSel!=='undefined'){hlSel=L.map(x=>x.id);hlScope=''}go('health')},{multi:1}));
  case'core':return want(s.tg||'edges','',Object.assign(L=>{if(typeof coreSel!=='undefined'){coreSel=L.map(x=>x.id).slice(0,4);coreView=true}go('core')},{multi:1}));
  case'coll':return want(s.tg||'edges','',Object.assign(L=>{if(typeof colGo==='function')colGo(L.map(x=>x.id));else go('coll')},{multi:1}));
  case'esx':return want(s.tg||'dsthost','',L=>{if(typeof esxHost!=='undefined'){esxHost=L[0].id;esxOn=!L[0].nossh}go('esx')});
  case'lb':return want('lb','hc',one('hc'));
  case'edgebfd':return want(s.tg||'t0edges','bfd',one('bfd'));
  case'gfwses':return want('t0up','ses',one('ses'));
  case'hostvds':return want(s.tg||'srchost','dvs',one('dvs'));
  case'hostvsip':return want(s.tg||'dsthost','vsip',one('vsip'));
  case'vnicrules':return want('dstvnic','rules',one('rules'));
  case'obj':return want(s.tg||'dstvnic','',one(''));
  case'dcmd':return want(s.tg||'srchost','',L=>{window.CTX={page:'dcmd',obj:L[0].id};go('dcmd')});
  default:return go(s.pg)}}

// ── 가이드 안에서 바로 하는 읽기 전용 점검(Check now) ──
const sevI=v=>$('i',{class:'tsg-sv sv-'+v});
const finding=c=>$('li',{class:'tsg-fi'},sevI(c.sev),$('b',c.name||c.who||''),' ',$('span',c.msg||c.why||''));
function pathStrip(C){const nm=h=>{const os=(h.ids||[]).map(i=>idx[i]).filter(Boolean),e=os.map(edgeOf).find(Boolean)||os.find(x=>x.kind==='edge');return e?e.name:''};
 return $('div',{class:'tsg-ps',role:'list'},C.H.filter(h=>h.kind!=='sw').map((h,i)=>$('span',{class:'tsg-ph'+(C.F.some(c=>c.id&&(h.ids||[]).includes(c.id))?' bad':''),role:'listitem'},$('b',h.name),nm(h)?$('small',nm(h)):null)))}
// 조사 과정: 단계를 차례로 보여 주고, 끝나면 단계마다 실제 결과를 붙인다
const PG_STEPS=[['src','Find the source VM and vNIC by IP'],['dst','Find the destination VM, VIP or address by IP'],['path','Compute the path: segments, Tier-1, Tier-0 and Edges'],['gfw','Evaluate Gateway Firewall rules on each gateway'],['dfw','Evaluate DFW rules on the source and destination vNIC'],['svc','Check NAT and load balancers on the path'],['cnt','Measure DFW drop counters for 2 seconds'],['sum','Summarize the result']];
function progStart(box){const t0=Date.now(),li=PG_STEPS.map(([k,l])=>$('li',{class:'tsg-pgi','data-k':k},$('i',{class:'tsg-pgm'}),$('span',{class:'tsg-pgl'},T(l)),$('div',{class:'tsg-pgr'}))),el=$('small',{class:'mut tsg-pgt'}),
  w=$('div',{class:'tsg-prog'},$('div',{class:'tsg-rl'},T('Investigation steps'),' ',el),$('ol',{class:'tsg-pgo'},li));
 box.replaceChildren(w);let cur=0;const set=()=>li.forEach((x,i)=>x.className='tsg-pgi '+(i<cur?'done':i===cur?'run':'wait'));set();
 const tick=()=>{el.textContent=((Date.now()-t0)/1000).toFixed(0)+' s';if(cur<li.length-2&&Date.now()-t0>(cur+1)*900){cur++;set()}},tm=setInterval(tick,250);tick();
 return{w,end(res){clearInterval(tm);cur=li.length;set();el.textContent=((Date.now()-t0)/1000).toFixed(1)+' s';if(res)li.forEach(x=>{const r=res[x.getAttribute('data-k')];if(r){x.querySelector('.tsg-pgr').textContent=r[1];x.classList.add('r-'+r[0])}})},
  fail(){clearInterval(tm);li[cur].className='tsg-pgi r-bad done'}}}
const wst=L=>L.some(c=>c.sev==='bad')?'bad':L.some(c=>c.sev==='warn')?'warn':L.some(c=>c.sev==='unk')?'unk':'ok';
function progRes(C){const d=C.d,ck=n=>(d.checks||[]).find(c=>c.name===n),fw=d.fw||{},G=fw.gfw||[],D=fw.dfw||[],cn=(d.checks||[]).filter(c=>/ DFW$/.test(c.name||'')),s=ck('Source'),t=ck('Destination');
 return{src:s?[s.sev,s.msg]:['unk',T('Not found')],dst:t?[t.sev,t.msg]:['unk',T('Not found')],
  path:['ok',C.H.map(h=>h.name).join(' › ')],
  gfw:[wst(G),G.length?G.map(g=>g.name+': '+(g.msg||'')).join(' / '):T('No Gateway Firewall on this path')],
  dfw:[wst(D),D.length?D.map(g=>T(g.who||'')+': '+(g.msg||'')).join(' / '):T('No DFW on this path')],
  svc:['ok',[(d.natpath||[]).length?T('NAT rules')+' '+d.natpath.length:T('No NAT on this path'),C.lbs.length?T('Load balancer')+' '+C.lbs.map(l=>l.vs).join(', '):T('No load balancer on this path')].join(' · ')],
  cnt:[wst(cn),cn.length?cn.map(c=>T(c.name)+': '+(c.sev==='bad'?T('dropping now'):T('no drop now'))).join(' / '):T('Not measured')],
  sum:[wst(C.F),C.F.length?T('Issues found')+' '+C.F.length:T('No problem found in what was checked')]}}
const SEVL={ok:'OK',info:'Info',warn:'Warning',bad:'Problem',unk:'Could not check'},HOPL={src:'Source',dst:'Destination',T0:'Tier-0',T1:'Tier-1',LB:'Load balancer',nat:'NAT'};
const sevB=v=>$('span',{class:'tsg-sev sb-'+(v||'ok')},T(SEVL[v]||'OK'));
function chkRow(c){if(c.k!=='gfw'&&c.k!=='dfw')return $('div',{class:'tsg-dk'},sevB(c.sev),' ',$('b',T(c.name||'')),$('div',c.msg||''));
 const a=c.allow,R=c.rules||[];return $('div',{class:'tsg-dk'},sevB(c.sev),' ',$('b',(c.k==='gfw'?'Gateway Firewall':'DFW')+' · '+(c.role?c.role+' ':'')+(c.who?T(c.who)+' ':'')+(c.name||'')),$('div',c.msg||''),
  c.why?$('div',{class:'tsg-rr'},T('Reason')+': '+c.why):null,
  a?$('div',{class:'mono tsg-rr'},T('First matching rule')+': '+[a.name,a.policy,a.action,'ID '+a.rule_id,T('hits')+' '+(a.hits!=null?a.hits.toLocaleString():'?')].join(' · ')):null,
  R.length?$('div',{class:'mono tsg-rr'},T('Matching drop rules')+': '+R.slice(0,5).map(r=>`${r.name||''} (${r.action||''}, ${T('hits')} ${r.hits!=null?r.hits:'?'})`).join(' / ')):null)}
function hopDetail(C){const d=C.d,A=C.A,used=new Set(),out=[],n={bad:0,warn:0,unk:0,info:0,ok:0};A.forEach(c=>n[c.sev in n?c.sev:'ok']++);
 out.push($('div',{class:'tsg-rl'},T('Diagnosis by hop')),$('p',{class:'tsg-sumc'},['bad','warn','unk','info','ok'].filter(k=>n[k]).map(k=>$('span',sevB(k),' '+n[k]))));
 C.H.forEach((h,i)=>{const ids=new Set(h.ids||[]),mine=A.filter(c=>!used.has(c)&&(c.id&&ids.has(c.id)||c.gw&&h.gw&&c.gw===h.gw));mine.forEach(c=>used.add(c));
  const w=wst(mine),pl=h.place?(h.place.t==='host'?T('Host'):'Edge')+' '+h.place.n+(h.place.dr?' · '+T('distributed router on the host'):''):'';
  out.push($('div',{class:'tsg-hop'},$('div',{class:'tsg-hh'},$('span',{class:'tsg-hn sv-'+w},String(i+1)),$('b',T(HOPL[h.kind]||h.kind)+' · '+h.name),sevB(w)),
   $('div',{class:'tsg-rr'},[h.sub,pl].filter(Boolean).join('  ·  ')),mine.length?mine.map(chkRow):$('div',{class:'tsg-dk tsg-rr'},T('No separate check applies to this hop'))))});
 const rest=A.filter(c=>!used.has(c));if(rest.length)out.push($('div',{class:'tsg-hop'},$('div',{class:'tsg-hh'},$('b',T('Other checks'))),rest.map(chkRow)));
 const tp=Object.entries(d.teps||{});if(tp.length)out.push($('p',{class:'tsg-rr'},T('Overlay tunnel endpoints (TEP)')+': '+tp.map(([h,v])=>h+' '+v.join(', ')).join('  /  ')));
 if((d.points||[]).length)out.push($('p',{class:'tsg-rr'},T('Capture points for step 4')+': '+d.points.map(p=>p.name).join(', ')));
 return out}
// 지금 확인: 큰 진단 창을 띄워 그 안에서 조사 과정과 상세 결과를 보여 준다
function runDlg(sy,s,fb,cb){const q=GS.q;if(s.run!=='chg'&&(!q.src.trim()||!q.dst.trim()))return runStep(sy,s,cb,fb);
 if(cb._dlg)cb._dlg.remove();const box=$('div',{class:'tsg-res tsg-dres','aria-live':'polite'}),
  d=$('dialog',{class:'tsg-dlg'},$('div',{class:'tsg-dh'},$('div',{class:'grow'},$('small',{class:'mut'},T('Step')+' '+s.n),$('h3',T(s.t)),
    s.run!=='chg'?$('div',{class:'mono tsg-dq'},`${q.src.trim()} → ${q.dst.trim()}${q.port.trim()?':'+q.port.trim():''}  TCP`):null),
   $('span',{class:'mut tsg-ro'},T('Read-only. Nothing is changed on the devices.')),$('button',{type:'button',class:'s',onclick:()=>d.close()},T('Close'))),box);
 cb._dlg=d;document.body.append(d);d.showModal();
 cb.replaceChildren($('p',{class:'mut'},T('Investigating in the diagnosis window')));
 return runStep(sy,s,box,fb).then(()=>{const n=box.querySelectorAll('.tsg-hop').length,bad=box.querySelectorAll('.tsg-pgi.r-bad,.tsg-pgi.r-warn').length;
  cb.replaceChildren($('div',{class:'tsg-sa'},$('span',{class:bad?'tsg-rw':'tsg-rok'},bad?T('Problems or warnings found. See the result.'):T('No problem found in what was checked')),$('span',{class:'grow'}),$('button',{type:'button',class:'s',onclick:()=>d.showModal()},T('View the result'))))})}
async function runStep(sy,s,box,fb){const q=GS.q,dq={src:q.src.trim(),dst:q.dst.trim(),port:q.port.trim(),proto:'tcp'};
 if(s.run!=='chg'&&(!dq.src||!dq.dst)){box.replaceChildren($('p',{class:'tsg-rw'},T('Enter the Source IP and the Destination IP above, then select Check now.')));const sb=fb||box.parentNode,e=sb&&sb.querySelector(`input[data-gq="${!dq.src?'src':'dst'}"]`);if(e)e.focus();return}
 const pg=s.run!=='chg'?progStart(box):null;if(!pg)box.replaceChildren($('p',{class:'mut'},T('Reading changes and events')));
 try{if(s.run!=='chg'||dq.src&&dq.dst)await VCache.get(dgK(dq),()=>api('/api/diagnose?'+new URLSearchParams(dq)),false);
  const C=caseOf();let out=[],sug=null;
  if(s.run==='path'){out.push($('div',{class:'tsg-rl'},T('This flow uses')),pathStrip(C),
    $('p',{class:'mut tsg-uses'},[C.edges.length?T('Edges')+': '+C.edges.map(x=>x.name).join(', '):'',C.hosts.length?T('Hosts')+': '+C.hosts.map(x=>x.name).join(', '):''].filter(Boolean).join('   ')));
   const F=C.F;out.push(...hopDetail(C));
   if(s.fork){const by=k=>F.some(c=>c.cls===k);sug=sy.k==='vmvm'?(by('vm')?'2c':by('fw')?'2a':by('tep')?'3':'2b'):sy.k==='unreach'?(by('fw')?'2b':by('lb')?'2a':by('nat')?'2c':'3'):null}}
  if(s.run==='lb'){const L=C.F.filter(c=>c.cls==='lb'),LB=C.lbs;out.push($('div',{class:'tsg-rl'},T('Load balancer on this path')),$('p',LB.length?LB.map(l=>`${l.o.name} · ${l.vs} · ${l.sub}`).join('  /  '):T('This flow passes no NSX load balancer')),
   L.length?$('ul',{class:'tsg-fl2'},L.map(finding)):$('p',{class:'tsg-rok'},T('The virtual server and its members reported no problem')))}
  if(s.run==='fw'){const L=C.A.filter(c=>(c.k==='gfw'||c.k==='dfw')&&(c.sev==='bad'||c.sev==='warn'||(c.rules||[]).length));out.push($('div',{class:'tsg-rl'},T('Firewall rules evaluated for this flow')),
   L.length?$('ul',{class:'tsg-fl2'},L.map(c=>$('li',{class:'tsg-fi'},sevI(c.sev),$('b',(c.role?c.role+' ':'')+(c.name||c.who||'')),' ',$('span',c.msg||''),(c.rules||[]).slice(0,3).map(r=>$('div',{class:'mono tsg-rr'},`${r.name||''} · ${r.policy||''} · ${r.action||''} · hits ${r.hits!=null?r.hits:'?'}`))))):$('p',{class:'tsg-rok'},T('No drop rule matched this flow')))}
  if(s.run==='nat'){const N=C.H.filter(h=>h.kind==='nat'),L=C.F.filter(c=>c.cls==='nat');out.push($('div',{class:'tsg-rl'},T('NAT on this path')),N.length?$('ul',{class:'tsg-fl2'},N.map(h=>$('li',{class:'tsg-fi'},sevI('ok'),$('b',h.name),' ',$('span',h.sub||'')))):$('p',{class:'tsg-rw'},T('No NAT rule translates this destination')),L.length?$('ul',{class:'tsg-fl2'},L.map(finding)):null)}
  if(s.run==='chg'){const r=await VCache.get(VCache.key('chg',120),()=>api('/api/changes?min=120'),false),R=(r.d&&r.d.rows)||[],nm=new Set(C?[...C.edges,...C.hosts,...C.lbs.map(l=>l.o)].map(x=>x.name).concat(C.H.map(h=>h.name)):[]),
    hit=R.filter(x=>(C?nm.has(x.obj):/^(Edge|Host)/i.test(x.kind||'')||x.src==='NSX')&&!(x.sev==='info'&&/SSH session|logged in|logged out/i.test(x.msg||''))).slice(0,15);
   out.push($('div',{class:'tsg-rl'},C?T(`Changes and events of the objects on the path of ${C.from}, last 2 hours`):T('Changes and events of Edges and hosts, last 2 hours')),
    hit.length?$('ul',{class:'tsg-fl2'},hit.map(x=>$('li',{class:'tsg-fi'},sevI(x.sev==='info'?'ok':x.sev),$('span',{class:'mono'},new Date(x.t*1e3).toLocaleTimeString('sv-SE')),' ',$('b',x.obj||''),' ',$('span',x.msg||'')))):$('p',{class:'tsg-rok'},T('No change or event on these objects in the last 2 hours')))}
  if(sug&&fb){fb.querySelectorAll('.tsg-fb').forEach(b=>b.classList.toggle('sug',b.getAttribute('data-to')===sug));out.push($('p',{class:'tsg-sug'},T('Suggested next step')+' → ',$('b',sug)))}
  if(pg){pg.end(C&&progRes(C));box.replaceChildren(pg.w,$('div',{class:'tsg-out'},...out))}else box.replaceChildren(...out)}catch(e){console.error('runStep',e);if(pg){pg.fail();box.replaceChildren(pg.w,err(e))}else box.replaceChildren(err(e))}}

// ── AI: 같은 증상 조사를 AI Assistant(Investigate)에서 실행 ──
const aiOK=()=>!!(window.LynceusAI&&typeof LynceusAI.open==='function');
function aiRun(sy){const q=GS.q;if(typeof lastDiag!=='undefined')lastDiag={src:q.src.trim(),dst:q.dst.trim(),port:q.port.trim(),proto:'tcp'};
 LynceusAI.open({tab:'inv'});const dr=document.querySelector('.aidr'),sel=dr&&dr.querySelector('.aibd select');if(!sel)return;
 if(sel.value!==sy.ai){sel.value=sy.ai;sel.dispatchEvent(new Event('change'))}
 const need=['slow','noconn','drops'].includes(sy.ai);if(need&&!(q.src.trim()&&q.dst.trim()))return toast('Enter the Source IP and the Destination IP at the top of the guide.');
 const b=dr.querySelector('.aibd .airow button.p');if(b)b.click()}

// ── 그리기 ─────────────────────────────────────────────────
function mini(sy){const v=Object.assign({},sy.v,sy.mini),sc=MINI[sy.b](v),o=[...sc.bg,S('path',{d:sc.fl,class:'g-flow'}),...sc.o];sy.miniP(o);
 return S('svg',{viewBox:'0 0 400 150',class:'tsg-mini','aria-hidden':'true',preserveAspectRatio:'xMidYMid meet'},o)}
function big(sy,Q){const sc=(sy.b==='ns'?nsScene:ewScene)(sy.v,Q),o=[...sc.bg,S('path',{d:sy.flb||sc.fl,class:'g-flow g-flowb'}),...sc.o];sy.big(o,sc.A);
 // 체크포인트 번호: 같은 자리에 여러 단계면 [dx, dy] 방향으로 나란히
 const used={};for(const s of sy.st)for(const a of s.at){const p=sc.A[a];if(!p)continue;const n=used[a]=(used[a]||0)+1;o.push(cpb(p[0]+(n-1)*(p[2]||0),p[1]+(n-1)*(p[3]||0),s.n))}
 return S('svg',{viewBox:'0 0 760 540',class:'tsg-big',role:'img','aria-label':tr(sy.t)},o)}

let root=null;
function panel(){root=$('div',{class:'card tsg'});draw();return root}
const QS={ses:'Current connections',trace:'Traceflow'};      // 바로가기 줄은 좁아 'Connectivity Diagnosis › …' 가 잘려 같은 이름 두 개로 보인다: 짧은 이름
function head(){const ql=$('div',{class:'tsg-ql',role:'list'},QL.map(([q,k])=>$('button',{class:'tsg-qb',role:'listitem',title:q,onclick:()=>go(k)},pic(PG[k][1]),$('span',$('b',QS[k]||PG[k][0]),$('small',q)))));
 return[$('div',{class:'tsg-hd'},$('h2','Troubleshooting guide'),$('span',{class:'grow'}),GS.k?$('button',{class:'l tsg-back',onclick:()=>{GS.k=null;save();draw()}},'‹ All symptoms'):null),ql]}
function draw(){if(!root)return;const sy=SY.find(x=>x.k===GS.k);root.replaceChildren(...head(),sy?detail(sy):grid())}
function grid(){return $('div',{class:'tsg-grid'},SY.map(sy=>$('button',{class:'tsg-card',onclick:()=>{GS.k=sy.k;save();draw();root.scrollIntoView({behavior:'smooth',block:'start'})}},
 $('div',{class:'tsg-art'},mini(sy),illus()),$('div',{class:'tsg-ct'},$('b',sy.t),$('p',$('span',{class:'tsg-ys'},'Use when'),' ',$('span',sy.see)),
 $('div',{class:'tsg-cf'},$('span',{class:'tsg-pgs'},[...new Set(sy.st.map(s=>s.pg).filter(Boolean))].slice(0,5).map(p=>$('i',{title:PG[p][0]},pic(PG[p][1])))),$('span',{class:'grow'}),$('span',{class:'tsg-open'},'Open guide'))))))}
// 가이드 주소(출발지 · 목적지 · 포트)는 위쪽 칸과 단계 카드 칸이 같은 값: 한쪽을 고치면 다른 쪽도 바뀐다
function gqSync(me,k){document.querySelectorAll(`input[data-gq="${k}"]`).forEach(i=>{if(i!==me&&i.value!==(GS.q[k]||''))i.value=GS.q[k]||''})}
function stepIn(sy,s,box,run){const q=GS.q,f=(k,l,ph,w)=>$('label',{class:'f'},T(l),$('input',{value:q[k]||'',placeholder:T(ph),'data-gq':k,style:`width:${w}px`,oninput:e=>{q[k]=e.target.value;save();gqSync(e.target,k)},onkeydown:e=>{if(e.key==='Enter'){e.preventDefault();run()}}}));
 return $('form',{class:'tsg-in tsg-sin',onsubmit:e=>{e.preventDefault();run()}},f('src','Source IP','e.g. 10.0.1.10',150),f('dst','Destination IP','e.g. 10.0.2.20',150),f('port','Port','443',70))}
function detail(sy){const q=GS.q,inp=(k,l,ph,w)=>$('label',{class:'f'},l,$('input',{value:q[k]||'',placeholder:ph,'data-gq':k,style:`width:${w}px`,oninput:e=>{q[k]=e.target.value;save();gqSync(e.target,k);clearTimeout(detail.t);detail.t=setTimeout(redraw,500)}}));
 const art=$('div',{class:'tsg-dg'}),flow=$('div',{class:'tsg-flow'}),redraw=()=>{art.replaceChildren(big(sy,q),illus());wire()};
 const aiB=aiOK()?$('button',{class:'s tsg-ai aix',hidden:typeof LynceusAI.available==='function'&&!LynceusAI.available(),title:'Runs the read-only checks of this symptom with the AI Assistant and explains the result',onclick:()=>aiRun(sy)},pic('M4 5.5h16v10.5H10.5L6 19.5V16H4z'),'Investigate with AI'):null;
 if(aiB&&typeof LynceusAI.mount==='function')try{LynceusAI.mount()}catch{}
 const top=$('div',{class:'tsg-top'},$('div',{class:'tsg-tt'},$('h3',sy.t),$('p',{class:'mut'},$('span',{class:'tsg-ys'},'Use when'),' ',$('span',sy.see))),
  $('form',{class:'tsg-in',onsubmit:e=>e.preventDefault()},inp('src','Source IP','e.g. 10.0.1.10',170),inp('dst','Destination IP','e.g. 10.0.2.20',170),inp('port','Port','443',80),aiB));
 // 단계 흐름
 sy.st.forEach((s,i)=>{const seen=GS.seen[sy.k+':'+s.n],el=$('div',{class:'tsg-st'+(seen?' seen':''),'data-s':s.n,tabindex:0},
  $('div',{class:'tsg-rail'},$('span',{class:'tsg-n'},s.n),i<sy.st.length-1?$('span',{class:'tsg-ln'}):null),
  $('div',{class:'tsg-sb'},$('div',{class:'tsg-sh'},$('b',s.t),seen?$('small',{class:'tsg-seen'},'Opened'):null),s.why?$('p',{class:'tsg-why'},$('b','Why this step'),' ',$('span',s.why)):null,$('p',{class:'tsg-sd'},s.d),s.look?$('ol',{class:'tsg-look'},s.look.map(x=>$('li',x))):null,
   $('div',{class:'tsg-gb'},$('div',{class:'tsg-ok'},$('i'),$('span',$('b','Good'),' ',$('span',s.ok))),$('div',{class:'tsg-bad'},$('i'),$('span',$('b','Problem'),' ',$('span',s.bad)))),
   s.run?(()=>{const box=$('div',{class:'tsg-res','aria-live':'polite'}),btn=$('button',{type:'button',class:'p tsg-run',onclick:()=>runDlg(sy,s,btn.closest('.tsg-sb'),box)},'Check now'),run=()=>btn.click();return $('div',s.run!=='chg'?stepIn(sy,s,box,run):null,$('div',{class:'tsg-sa'},btn,$('span',{class:'mut tsg-ro'},'Read-only. Nothing is changed on the devices.')),box)})():null,      /* 단계 카드 안에서 주소를 넣고 바로 확인 */
   s.pg?$('div',{class:'tsg-sa'},$('span',{class:'tsg-pg'},pic(PG[s.pg][1]),$('span',PG[s.pg][0])),$('span',{class:'grow'}),s.run?null:$('button',{class:'s tsg-go',onclick:()=>start(s)},'Start')):null,
   s.fork?$('div',{class:'tsg-fork'},$('span',{class:'tsg-dm','aria-hidden':'true'}),$('span',{class:'tsg-fl'},'Then'),s.fork.map(([c,to])=>$('button',{class:'tsg-fb','data-to':to,onclick:()=>{const t=flow.querySelector(`.tsg-st[data-s="${to}"]`);if(t){t.scrollIntoView({behavior:'smooth',block:'nearest'});t.classList.add('pulse');setTimeout(()=>t.classList.remove('pulse'),1200);hl(to)}}},$('span',c),$('b','→ '+to)))):null));
  flow.append(el)});
 redraw();
 function hl(n){const s=sy.st.find(x=>x.n===n);art.classList.toggle('hl',!!s);art.querySelectorAll('.on').forEach(e=>e.classList.remove('on'));flow.querySelectorAll('.tsg-st.on').forEach(e=>e.classList.remove('on'));
  if(!s)return;art.querySelectorAll('[data-h]').forEach(e=>{if(s.hop.includes(e.getAttribute('data-h')))e.classList.add('on')});art.querySelectorAll(`.g-cp[data-s="${n}"]`).forEach(e=>e.classList.add('on'));const st=flow.querySelector(`.tsg-st[data-s="${n}"]`);if(st)st.classList.add('on')}
 function wire(){art.querySelectorAll('.g-cp').forEach(c=>{const n=c.getAttribute('data-s');c.addEventListener('mouseenter',()=>hl(n));c.addEventListener('mouseleave',()=>hl(null));c.addEventListener('click',()=>{const t=flow.querySelector(`.tsg-st[data-s="${n}"]`);if(t)t.scrollIntoView({behavior:'smooth',block:'nearest'})})})}
 flow.querySelectorAll('.tsg-st').forEach(e=>{const n=e.getAttribute('data-s');e.addEventListener('mouseenter',()=>hl(n));e.addEventListener('mouseleave',()=>hl(null));e.addEventListener('focusin',()=>hl(n));e.addEventListener('focusout',()=>hl(null))});
 return $('div',{class:'tsg-det'},top,$('div',{class:'tsg-body'},$('div',{class:'tsg-dgw'},art,$('p',{class:'tsg-cap mut'},sy.b==='ns'?'North-south path: the Edge runs the Tier-1 SR (load balancer) and the Tier-0 SR (NAT, BGP and the Gateway Firewall if used). DFW filters at each VM vNIC.':'East-west path: the Tier-1 DR runs on every host, and Geneve carries the traffic between host TEPs over the underlay (MTU 1600 or more).')),flow))}
// 흐름도(static/flow.js)가 같은 기호를 쓴다
window.LynceusGlyph={S,G,f1,router,sw,brick,cloud,hostIc,edgeIc,vm,chip,zone,lbl,line,tw};
window.LynceusGuide={panel,symptoms:()=>SY.map(s=>({key:s.k,title:s.t,steps:s.st.map(x=>({n:x.n,page:x.pg,title:x.t}))})),open:k=>{GS.k=k;save();draw()},version:1};
})();
