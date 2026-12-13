'use strict';
// 개체 화면 탭의 그림 · 판정. 서버가 탭 결과에 od(그림용 구조)를 붙이면 여기서 그리고, 원래 표 · 원문은 '원문' 접기 아래에 둔다.
// app.js 를 고치지 않는다: edgesr.js 와 같은 방식으로 window.result 를 감싼다(od 가 없으면 원래 result 로 넘긴다).
// 세 층: ① 데이터(서버 od) → ② 뷰모델 VM = {groups, nodes, links, find, legend} → ③ 그리기 draw(VM).
//   group: {id, label, sub, icon, cols:[{t, w}]}           한 띠(밴드). 열마다 머리글 · 폭(fr)
//   node : {id, g, c, r?, span?, icon, t, sub, st, badges:[[cls, text]], chips:[...], tip:[[k, v]], go, vals:{k: v}, cls, w?}
//          g=띠, c=열, r=행(같은 r 끼리 같은 높이), span='all' 이면 띠의 모든 행, st=ok|bad|warn|idle|off, go=개체 id(누르면 열기 · 끌어 놓기)
//   link : {a, b, st, style: solid|dash|dot, w, label, hover, off}   a → b(노드 id). hover=true 면 a 위에 마우스가 있을 때만
// 그리기 층은 HTML 격자(노드) + SVG 덮개(선)라 글자가 줄바꿈되고 폭 1280~2560 에서 겹치지 않는다. 나중에 공통 그림 엔진으로 바꿀 때 ③만 바꾼다.
(()=>{
const R0=window.result;if(typeof R0!=='function')return;
const tr=s=>typeof T==='function'?T(s):s,NS='http://www.w3.org/2000/svg';
const h=(t,a,...k)=>{const e=document.createElement(t);for(const q in a||{}){const v=a[q];if(v==null||v===false)continue;if(q.startsWith('on'))e[q]=v;else if(q==='class')e.className=v;else e.setAttribute(q,v===true?'':v)}for(const c of k.flat(3))if(c!=null&&c!==false)e.append(c&&c.nodeType?c:document.createTextNode(String(c)));return e};
const L=s=>document.createTextNode(String(fmsg(String(s))));          // 번역할 글(값이 든 문구는 KP 정규식)
const RV=v=>{const e=document.createElement('span');e.className='raw';e.textContent=v==null?'':String(v);return e};   // 값(이름 · 주소 · 숫자)은 번역하지 않는다
const S=(t,a)=>{const e=document.createElementNS(NS,t);for(const q in a||{})if(a[q]!=null)e.setAttribute(q,a[q]);return e};
const nf=v=>{const n=+v;if(!isFinite(n))return String(v??'');const a=Math.abs(n);return a>=1e9?(n/1e9).toFixed(2)+'G':a>=1e6?(n/1e6).toFixed(2)+'M':a>=1e4?(n/1e3).toFixed(1)+'k':Number.isInteger(n)?n.toLocaleString('en-US'):String(+n.toFixed(2))};

// ── 한국어: 이 화면에서 새로 쓰는 문구. ko.js 에 있으면 그쪽이 우선(T 가 먼저 찾는다). 값이 든 판정 문장은 정규식으로

// 누적 카운터 이름(objparse.cum 의 what) → 한국어
const ODCW=a=>String(a).replace(/^Tunnel to (.+): packets dropped on receive$/,'$1 터널 수신 드롭').replace(/: receive errors$/,': 수신 오류').replace(/: no-buffer drops$/,': 버퍼 부족 드롭').replace(/: transmit drops$/,': 송신 드롭');
const KP=[
 [/^(\d+) port groups$/,'포트 그룹 $1개'],
 [/^No connected ports$/,'연결된 포트 없음'],
 [/^Port groups with connected ports$/,'연결된 포트가 있는 포트 그룹'],
 [/^Show ›$/,'펼치기 ›'],
 [/^Hide ›$/,'접기 ›'],
 [/^‹ Previous (\d+)$/,'‹ 이전 $1개'],
 [/^Next (\d+) ›$/,'다음 $1개 ›'],
 [/^Connected to (\d+) of (\d+) Managers, controller session up with (.+)$/,'Manager $2대 중 $1대 연결, 컨트롤러 세션 정상($3)'],
 [/^The Edge reports no NSX Manager connection$/,'Edge가 NSX Manager 연결을 보고하지 않습니다'],
 [/^No NSX Manager connection is up$/,'연결된 NSX Manager가 없습니다'],
 [/^Manager connection is down: (.+)$/,'Manager 연결 끊김: $1'],
 [/^No controller \(CCP\) session is up\. .*$/,'컨트롤러(CCP) 세션이 없습니다. Edge가 새 구성 · 포워딩 정보를 받지 못합니다'],
 [/^Controller (.+?): (.+)$/,'컨트롤러 $1: $2'],
 [/^The connected controller \((.+)\) is not the Physical Master \((.+)\)$/,'연결된 컨트롤러($1)가 Physical Master($2)가 아닙니다'],
 // 읽지 못한 입력은 확인하지 못함(objparse.note · unk, QA FO-03). 꼬리의 장비 오류 문장은 원문 그대로 둔다
 [/^(The\ Manager\ connection\ list\ could\ not\ be\ read\ from\ the\ Edge|The\ controller\ \(CCP\)\ session\ table\ could\ not\ be\ read\ from\ the\ Edge|No\ physical\ port\ could\ be\ read\ from\ the\ Edge|NUMA\ nodes\ could\ not\ be\ read\ from\ the\ Edge|No\ DPDK\ core\ load\ could\ be\ read\ from\ the\ Edge|No\ memory\ pool\ use\ could\ be\ read\ from\ the\ Edge|The\ cluster\ status\ could\ not\ be\ read\ from\ the\ Manager|No\ service\ group\ status\ could\ be\ read\ from\ the\ Manager|No\ storage\ device\ or\ path\ could\ be\ read\ from\ the\ host|No\ port\ statistics\ could\ be\ read\ from\ the\ host|\ \(출력\ 없음\))( \(the device answered: .*\)| \(no output\))?$/,(m,a,t)=>{const K={'The Manager connection list could not be read from the Edge':'Edge에서 Manager 연결 목록을 읽지 못했습니다','The controller (CCP) session table could not be read from the Edge':'Edge에서 컨트롤러(CCP) 세션 표를 읽지 못했습니다','No physical port could be read from the Edge':'Edge에서 물리 포트를 하나도 읽지 못했습니다','NUMA nodes could not be read from the Edge':'Edge에서 NUMA 노드를 읽지 못했습니다','No DPDK core load could be read from the Edge':'Edge에서 DPDK 코어 사용률을 하나도 읽지 못했습니다','No memory pool use could be read from the Edge':'Edge에서 메모리 풀 사용률을 하나도 읽지 못했습니다','The cluster status could not be read from the Manager':'Manager에서 클러스터 상태를 읽지 못했습니다','No service group status could be read from the Manager':'Manager에서 서비스 그룹 상태를 읽지 못했습니다','No storage device or path could be read from the host':'호스트에서 스토리지 장치 · 경로를 하나도 읽지 못했습니다','No port statistics could be read from the host':'호스트에서 포트 통계를 하나도 읽지 못했습니다'}[a];return K+(t?(t===' (no output)'?' (출력 없음)':' (장비 응답: '+t.slice(23,-1)+')'):'')}],
 [/^The Edge reported (\d+) ports but none in use by the datapath$/,'Edge가 포트 $1개를 보고했지만 데이터 경로가 쓰는 포트가 없습니다'],
 [/^All (\d+) sessions are up$/,'세션 $1개 모두 정상(up)'],
 [/^No session was reported$/,'보고된 세션이 없습니다'],
 [/^(\S+) (\S+) → (.+) is (\S+)(?: \((.+)\))?$/,(m,t,a,b,s,d)=>`${t} ${a} → ${b}: ${s}${d?` (${d})`:''}`],
 // 누적 카운터는 구간 증가량으로 판정(objparse.cum, QA ACC-08) · 기준은 NSX 알람 정의(nsxdefs.edge_th, QA ACC-09)
 [/^(.+): \+(\d+) in the last (\d+) s \((\d+) since boot\)$/,(m,a,d,s,v)=>`${ODCW(a)}: 최근 ${s}초 동안 ${d} 증가(부팅 이후 ${v})`],
 [/^(.+): (\d+) since boot, not increasing in the last (\d+) s$/,(m,a,v,s)=>`${ODCW(a)}: 부팅 이후 ${v}, 최근 ${s}초 동안 증가 없음`],
 [/^(.+): (\d+) since boot \(count since the Edge started; refresh to see whether it is still increasing\)$/,(m,a,v)=>`${ODCW(a)}: 부팅 이후 누적 ${v}(다시 읽으면 증가 여부를 확인할 수 있습니다)`],
 [/^DPDK core (\S+) is (\d+)% busy \((critical|warning) from ([\d.]+)%\)$/,(m,c,v,k,t)=>`DPDK 코어 ${c} 사용률 ${v}%(${k==='critical'?'심각':'경고'} 기준 ${t}%)`],
 [/^(\S+) is ([\d.]+)% used \((\S+) of (\S+), (critical|warning) from ([\d.]+)%\)$/,(m,n,v,u,z,k,t)=>`${n} 사용률 ${v}%(${z} 중 ${u}, ${k==='critical'?'심각':'경고'} 기준 ${t}%)`],
 [/^Tunnel to (.+): (\S+) packets dropped on receive \(since boot\)$/,'$1 터널: 수신 드롭 $2개(부팅 이후 누적)'],
 [/^Tunnel to (.+) went down and up (\S+) times \(flap count\)$/,'$1 터널이 $2번 끊겼다 다시 연결됨(flap)'],
 [/^(\d+) ports in use, all links up$/,'사용 중 포트 $1개, 모든 링크 up'],
 [/^(\S+) link is (\S+)$/,'$1 링크 $2'],
 [/^(\S+): (\S+) receive errors since boot$/,'$1: 수신 오류 $2개(부팅 이후)'],
 [/^(\S+): (\S+) no-buffer drops since boot$/,'$1: 버퍼 부족 드롭 $2개(부팅 이후)'],
 [/^(\S+): (\S+) transmit drops since boot$/,'$1: 송신 드롭 $2개(부팅 이후)'],
 [/^Packets missed on receive since boot \(the DPDK core did not poll in time\): (.+)\. Compare with Per-core processing$/,'부팅 이후 수신 누락(missed, DPDK 코어가 제때 읽지 못한 패킷): $1. 코어별 처리량과 함께 확인'],
 [/^DPDK core (\S+) is (\d+)% busy$/,'DPDK 코어 $1 사용률 $2%'],
 [/^Core (\S+): (\d+)% of received packets take the slow path .*$/,'코어 $1: 수신 패킷의 $2%가 slow path(새 연결 · 캐시 없음)'],
 [/^Highest DPDK core load is (\d+)%$/,'가장 바쁜 DPDK 코어 $1%'],
 [/^(\S+) is ([\d.]+)% used \((\S+) of (\S+)\)$/,'$1 사용률 $2%($4 중 $3)'],
 [/^Highest pool use is ([\d.]+)% \((.+)\)$/,'가장 많이 쓴 풀 $1%($2)'],
 [/^Management and control clusters are stable, (\d+) nodes, all (\d+) service groups up$/,'관리 · 컨트롤 클러스터 안정(STABLE), 노드 $1대, 서비스 그룹 $2개 모두 UP'],
 [/^(\S+): (.+) is (.+)$/,'$1: $2 상태 $3'],
 [/^(\S+) group is (\S+)$/,'$1 그룹 상태 $2'],
 [/^(Management cluster|Control cluster) is (\S+)$/,(m,a,b)=>`${a==='Management cluster'?'관리 클러스터':'컨트롤 클러스터'} 상태 ${b}`],
 [/^(\d+) devices, (\d+) paths, all active(, every shared LUN has more than one path)?$/,(m,a,b,c)=>`장치 ${a}개 · 경로 ${b}개 모두 active${c?', 공유 LUN은 모두 경로 2개 이상':''}`],
 [/^(.+): (\d+) of (\d+) paths are dead$/,'$1: 경로 $3개 중 $2개 dead'],
 [/^(.+) has no active path$/,'$1: active 경로 없음'],
 [/^(.+) has a single path \(no redundancy\)$/,'$1: 경로 1개뿐(이중화 없음)'],
 [/^NFS datastore (.+) is not accessible$/,'NFS 데이터스토어 $1 접근 불가'],
 [/^No port dropped packets in the 2-second measurement \((\d+) ports\)$/,'2초 측정 동안 드롭한 포트 없음(포트 $1개)'],
 [/^(\S+) drops (\S+)\/s \(tx (\S+), rx (\S+)\)$/,'$1 초당 드롭 $2(송신 $3, 수신 $4)'],
 [/^(\S+): one receive queue carries most of the load \((.+)\)$/,'$1: 수신 큐 하나에 부하가 몰림($2)'],
 [/^(\S+) interrupt use is (\S+)%$/,'$1 인터럽트 사용률 $2%'],
 [/^(.+): uplink (.+) link is down$/,'$1: 업링크 $2 링크 down'],
 [/^(.+) has one uplink \(no redundancy\)$/,'$1: 업링크 1개뿐(이중화 없음)'],
 [/^(.+) has no physical uplink on this host$/,'$1: 이 호스트에 연결된 물리 업링크 없음'],
 [/^Port group (.+): no active uplink is up$/,'포트 그룹 $1: up 상태인 Active 업링크 없음'],
 [/^(\S+) MTU (\d+) is larger than (.+) MTU (\d+)$/,'$1 MTU $2가 $3 MTU $4보다 큼'],
 [/^(\S+): physical switch port MTU (\S+) is smaller than (.+) MTU (\d+)$/,'$1: 물리 스위치 포트 MTU $2가 $3 MTU $4보다 작음'],
 [/^Port (\S+) is on NUMA node (\d+) but no DPDK core is$/,'포트 $1은 NUMA 노드 $2에 있는데 그 노드에 DPDK 코어 없음'],
 [/^Port (\S+) is on NUMA node (\d+), (\d+) of (\d+) DPDK cores are on another node$/,'포트 $1은 NUMA 노드 $2, DPDK 코어 $4개 중 $3개가 다른 노드'],
];
const KO_=()=>{try{return JSON.parse(localStorage.getItem('lang'))==='ko'}catch{return false}};
const fmsg=s=>{if(!KO_())return s;const t=tr(s);if(t!==s)return t;for(const[re,o]of KP){const m=re.exec(s);if(m)return typeof o==='function'?o(...m):s.replace(re,o)}return s};

// ── 상태(새로 고침 사이에 남길 것): 바뀐 값 강조 · 원문 접기 · 펼친 묶음
const MEM=new Map();const key=k=>{try{return(sel&&sel.id||'')+'|'+k}catch{return '|'+k}};
const memo=k=>{const q=key(k);if(!MEM.has(q))MEM.set(q,{vals:new Map(),raw:false,more:new Set(),first:true});return MEM.get(q)};

// ── 공통 조각
const SEV={ok:['ok','OK'],bad:['bad','Problem'],warn:['warn','Warning'],info:['info','Info'],unk:['unk','Unknown']};
const ICON={ok:'✓',bad:'!',warn:'!',info:'i',unk:'?'};
function findBar(F){if(!F||!F.length)return null;const w=F.reduce((a,[s])=>({bad:3,warn:2,unk:1,info:0,ok:0}[s]>({bad:3,warn:2,unk:1,info:0,ok:0}[a]||0)?s:a),'ok');
 // 탭 고유 판정 한 줄: 개체 머리의 LVerdict 와 같은 말(Critical · Warning · OK · Unknown)과 같은 .vd 모양(ux-vision 9-2절)
 const vs={bad:'bad',warn:'warn',unk:'unk'}[w]||'ok',top=F.find(([s])=>s===w)||F[0],more=F.filter(([s])=>s==='bad'||s==='warn').length-(vs==='bad'||vs==='warn'?1:0);
 const vd=h('div',{class:'vd vd-'+vs+' od-vd',role:'status'},h('span',{class:'stt '+vs},h('i',{'aria-hidden':'true'},vs==='ok'?'✓':vs==='unk'?'?':'!'),tr({ok:'OK',bad:'Critical',warn:'Warning',unk:'Unknown'}[vs])),h('span',{class:'vd-t'},fmsg(top[1])),more>0?h('span',{class:'vd-more'},`${tr('More problems')} ${more}`):null);
 const rest=F.filter(z=>z!==top);      // 판정 줄에 쓴 항목은 목록에서 빼서 같은 문장이 두 번 나오지 않게
 return h('div',{class:'od-findw'},vd,rest.length?h('div',{class:'od-find od-'+w},rest.map(([s,t])=>h('div',{class:'od-fi od-'+s},h('i',{'aria-hidden':'true'},ICON[s]||''),h('span',{class:'vh'},tr((SEV[s]||SEV.unk)[1])+': '),h('span',{},fmsg(t))))):null)}
function rawFold(j,M){const d=h('details',{class:'od-raw'},h('summary',{},L('Raw output'),h('small',{class:'mut'},' ',L('(device text and the original table)'))));d.open=M.raw;d.ontoggle=()=>{M.raw=d.open;if(d.open&&!d.lastChild.classList?.contains('od-rawb')){const j2={...j};delete j2.od;d.append(h('div',{class:'od-rawb'},R0(j2)))}};if(M.raw){const j2={...j};delete j2.od;d.append(h('div',{class:'od-rawb'},R0(j2)))}return d}
const legend=items=>h('div',{class:'od-leg','aria-label':tr('Legend')},items.map(([cls,t])=>h('span',{class:'od-li'},h('i',{class:cls}),L(t))));
const BADGE=(c,t,raw)=>h('span',{class:'od-b od-b-'+c},raw?RV(t):L(t));
const dotSt=st=>h('i',{class:'od-dot od-'+(st||'off'),'aria-hidden':'true'});
const SVGI={      // 머리 아이콘: guide.js(LynceusGlyph)와 같은 기호
 edge:'<svg viewBox="0 0 22 18" class="od-ic"><circle cx="8" cy="8" r="6.6" class="g-rc" stroke-width=".9"/><path d="M4.5 8h7M8 4.5v7" class="od-icl"/><rect x="12" y="10" width="9" height="7" rx="1.2" class="g-bk"/><path d="M12 12.4h9M12 14.7h9M16.5 10v2.4M14 12.4v2.3M18.5 12.4v2.3M16.5 14.7V17" class="g-bkl"/></svg>',
 host:'<svg viewBox="0 0 22 16" class="od-ic"><rect x="1.5" y="2" width="19" height="12" rx="1.5" class="od-icr"/><path d="M5 5v6M8 5v6M11 5v6M14 5v6" class="od-icl"/><circle cx="17.3" cy="8" r="1.1" class="od-icd"/></svg>',
 mgr:'<svg viewBox="0 0 22 18" class="od-ic"><rect x="2" y="1.5" width="18" height="6" rx="1.2" class="od-icr"/><rect x="2" y="10" width="18" height="6" rx="1.2" class="od-icr"/><circle cx="5.5" cy="4.5" r="1" class="od-icd"/><circle cx="5.5" cy="13" r="1" class="od-icd"/><path d="M9 4.5h8M9 13h8" class="od-icl"/></svg>',
 vm:'<svg viewBox="0 0 22 16" class="od-ic"><rect x="2" y="1.5" width="18" height="11" rx="1.5" class="od-icr"/><path d="M8 14.5h6" class="od-icl"/></svg>',
 vmk:'<svg viewBox="0 0 22 16" class="od-ic"><circle cx="11" cy="8" r="6" class="od-icr"/><path d="M8 8h6M11 5v6" class="od-icl"/></svg>',
 pg:'<svg viewBox="0 0 22 16" class="od-ic"><rect x="2" y="3" width="18" height="10" rx="5" class="od-icr"/><circle cx="7" cy="8" r="1.2" class="od-icd"/><circle cx="11" cy="8" r="1.2" class="od-icd"/><circle cx="15" cy="8" r="1.2" class="od-icd"/></svg>',
 sw:'<svg viewBox="0 0 22 16" class="od-ic"><rect x="1.5" y="1.5" width="19" height="13" rx="2" class="g-sw"/><path d="M6 5h10m-3-2 3 2-3 2M16 11H6m3-2-3 2 3 2" class="g-swa"/></svg>',
 nic:'<svg viewBox="0 0 22 16" class="od-ic"><rect x="2" y="4" width="18" height="9" rx="1" class="od-icr"/><path d="M5 13v2M9 13v2M13 13v2M17 13v2M6 7h4v3H6z" class="od-icl"/></svg>',
 phys:'<svg viewBox="0 0 22 16" class="od-ic"><rect x="1" y="3" width="20" height="10" rx="1.5" class="od-icr"/><path d="M4 6h2v2H4zM8 6h2v2H8zM12 6h2v2h-2zM16 6h2v2h-2z" class="od-icl"/><path d="M4 10.5h14" class="od-icl"/></svg>',
 router:'<svg viewBox="0 0 22 18" class="od-ic"><circle cx="11" cy="9" r="7.4" class="g-rc" stroke-width="1"/><path d="M6.5 9h9M11 4.5v9" class="od-icl"/></svg>',
 tep:'<svg viewBox="0 0 22 16" class="od-ic"><rect x="2" y="3" width="18" height="10" rx="2" class="od-ict"/><text x="11" y="11" text-anchor="middle" class="od-ictt">TEP</text></svg>',
 disk:'<svg viewBox="0 0 22 16" class="od-ic"><ellipse cx="11" cy="4" rx="8" ry="2.5" class="od-icr"/><path d="M3 4v8c0 1.4 3.6 2.5 8 2.5s8-1.1 8-2.5V4" class="od-icr"/></svg>',
 hba:'<svg viewBox="0 0 22 16" class="od-ic"><rect x="2" y="4" width="18" height="8" rx="1" class="od-icr"/><path d="M6 4V2M10 4V2M14 4V2M18 4V2" class="od-icl"/><circle cx="7" cy="8" r="1.3" class="od-icd"/></svg>',
 vip:'<svg viewBox="0 0 22 16" class="od-ic"><circle cx="11" cy="8" r="6.5" class="od-icr"/><text x="11" y="10.5" text-anchor="middle" class="od-ictt">VIP</text></svg>',
 target:'<svg viewBox="0 0 22 16" class="od-ic"><circle cx="11" cy="8" r="6.5" class="od-icr"/><circle cx="11" cy="8" r="3" class="od-icr"/><circle cx="11" cy="8" r=".9" class="od-icd"/></svg>',
};
const ic=k=>{const s=document.createElement('span');s.className='od-icw';s.innerHTML=SVGI[k]||'';return s};

// ── 말풍선(마우스 올림 · 초점)
let tipEl=null;
function tipShow(el,rows){if(!rows||!rows.length)return;tipHide();tipEl=h('div',{class:'od-tip',role:'tooltip'},rows.map(([k,v])=>h('div',{},h('span',{class:'od-tk'},L(k)),h('span',{class:'od-tv'},RV(v)))));document.body.append(tipEl);
 const r=el.getBoundingClientRect(),w=tipEl.offsetWidth,ht=tipEl.offsetHeight;let x=r.left,y=r.bottom+6;if(x+w>innerWidth-8)x=innerWidth-8-w;if(y+ht>innerHeight-8)y=r.top-ht-6;tipEl.style.left=Math.max(8,x)+'px';tipEl.style.top=Math.max(8,y)+'px'}
function tipHide(){if(tipEl){tipEl.remove();tipEl=null}}
document.addEventListener('scroll',tipHide,true);

// ── 개체 열기 · 끌어 놓기(트리 · 현황 점검 · 보드와 같은 dragO)
const objOf=id=>{try{return id&&idx[id]}catch{return null}};
function bindObj(el,id){const x=objOf(id);if(!x)return;el.classList.add('od-go');el.tabIndex=0;el.setAttribute('role','button');
 el.onclick=e=>{if(e.target.closest('a,button,summary')&&e.target.closest('a,button,summary')!==el)return;tipHide();try{goObj(id)}catch{}};el.onkeydown=e=>{if(e.key==='Enter'){e.preventDefault();el.onclick(e)}};
 el.draggable=true;el.ondragstart=e=>{try{dragO=[x];e.dataTransfer.effectAllowed='copy';e.dataTransfer.setData('text/plain',x.name);const b=h('div',{class:'dgi'},typeof fname==='function'?fname(x):x.name);document.body.append(b);e.dataTransfer.setDragImage(b,-8,-8);setTimeout(()=>b.remove(),0)}catch{}}}

// ── ③ 그리기: 공통 그림 엔진 LTopo(SVG, layout 'bands'). 뷰모델 VM → LTopo 모델(toTopo)만 바꾸고 생성기(VMS)는 그대로 쓴다.
//   SVG 한 장이라 PNG · JPEG · SVG 내보내기가 모두 되고, 확대 · 이동 · 최대화는 LChart.RULES 와 같은 규칙(엔진 도구줄).
//   5초 갱신 때는 같은 보기를 다시 써서(M.views) 확대 · 위치를 지키고 v.update 로 바뀐 노드 · 값 줄을 강조한다.
const gapOf=s=>{const m=/clamp\((\d+)px,\s*([\d.]+)vw,\s*(\d+)px\)/.exec(String(s||''));return m?[+m[1],+m[2]/100,+m[3]]:typeof s==='number'?s:/^(\d+)px$/.test(String(s||''))?parseInt(s):64};
const MASK={edge:'Edge',host:'Host',mgr:'Manager',vm:'VM',phys:'Switch',router:'Router'};
const tipT=r=>r?r.map(([k,v])=>[fmsg(String(k)),v==null?'':String(v)]):null;
const goOk=id=>id&&objOf(id)?id:null;
function legendOf(items){return(items||[]).map(([cls,t])=>{const st=(/\bod-(ok|bad|warn|idle|off)\b/.exec(cls)||[])[1];
 if(/od-lk/.test(cls))return{style:/od-s-dash/.test(cls)?'dash':/od-s-dot/.test(cls)?'dot':'solid',lst:st||'n',label:fmsg(t)};return{st:st==='idle'?'off':st||'unk',label:fmsg(t)}})}
function toTopo(VM,M){
 const groups=VM.groups.map(g=>({id:g.id,label:g.raw?String(g.label):fmsg(g.label),sub:g.sub?(g.subraw?String(g.sub):fmsg(g.sub)):'',icon:g.icon,
  badges:(g.badges||[]).map(([c,t,r])=>({t:r?String(t):fmsg(t),st:c})),cols:g.cols.map(c=>({t:fmsg(c.t),w:c.w||1,min:Math.max(150,Math.round((c.min||120)*1.15))})),gap:gapOf(g.gap)}));
 const nodes=[],links=[],alias=new Map(),hid=new Set(),PG=M.pg||(M.pg={}),FW=20;      /* fold: 같은 키(fold)의 노드를 FW 개씩 쪽으로 나눈다. fz 키는 처음에 접힘(개수 한 줄), 나머지는 첫 쪽. 보이는 노드만 행을 앞에서부터 다시 매겨 빈 행이 생기지 않게 한다 */
 const FT={},FZ={},vis=n=>{const k=n.fold,o=PG[k];if(FZ[k]&&o==null)return false;const x=o||0;return n.fi>=x&&n.fi<x+FW};
 for(const n of VM.nodes)if(n.fold!=null){FT[n.fold]=Math.max(FT[n.fold]||0,n.fi+1);if(n.fz)FZ[n.fold]=1}
 const ctl={},RM={};
 for(const n of VM.nodes)if(n.fold!=null){if(!vis(n)){hid.add(n.id);continue}const c=ctl[n.fold];if(!c||n.r>c.r)ctl[n.fold]={r:n.r,g:n.g,c:n.c}}
 for(const k in FT){const tot=FT[k],o=PG[k],first=VM.nodes.find(n=>n.fold===k&&n.c===1);if(!first)continue;const at=ctl[k]||{r:first.r-.5,g:first.g,c:1},B=[];
  if(FZ[k]&&o==null)B.push(['i',`${tot} port groups`,null,'No connected ports'],['z','Show ›',0]);
  else{const x=o||0,e=Math.min(x+FW,tot);if(x>0)B.push(['p',`‹ Previous ${FW}`,Math.max(0,x-FW)]);
   B.push(['i',`${x+1}–${e} / ${tot}`,null,FZ[k]?'No connected ports':'Port groups with connected ports']);if(e<tot)B.push(['n',`Next ${Math.min(FW,tot-e)} ›`,e]);
   if(FZ[k])B.push(['h','Hide ›',null])}
  B.forEach(([t,l,to,sub],j)=>nodes.push({id:'fold#'+k+'#'+t,more:t==='i'?0:1,of:'fold:'+k,to,label:fmsg(l),sub:sub?fmsg(sub):'',icon:'pg',group:at.g,col:1,row:at.r+.1+j*.01,span:false,mid:false}))}
 for(const n of VM.nodes)if(!hid.has(n.id)){const pos={group:n.g,col:n.c,row:n.r,span:n.span==='all'&&!n.mid,mid:n.span==='all'&&!!n.mid};
  if(n.chips){const lim=n.lim||6,open=M.more.has(n.id),sh=open?n.chips:n.chips.slice(0,lim),ids=[];
   sh.forEach((c,i)=>{const id=n.id+'#'+i;ids.push(id);nodes.push(Object.assign({id,label:String(c.t??''),sub:c.sub?String(c.sub):'',icon:c.icon,st:c.st||'ok',cls:c.dim?'tp-dim':'',
    badges:(c.badges||[]).map(([k,t])=>({t:fmsg(t),st:k})),tip:tipT(c.tip),go:goOk(c.go),mask:MASK[c.icon]},pos,{span:false,mid:false}))});
   if(n.chips.length>lim)nodes.push(Object.assign({id:n.id+'#more',more:1,of:n.id,label:open?tr('Show less'):(KO_()?`${n.chips.length-lim}${tr('more')}`:`+${n.chips.length-lim} more`)},pos,{span:false,mid:false}));
   alias.set(n.id,ids);continue}
  nodes.push(Object.assign({id:n.id,label:n.t===''?'':n.tl?fmsg(n.t):String(n.t??''),sub:n.sub?(n.subl?fmsg(n.sub):String(n.sub)):'',icon:n.icon,st:n.st||'off',cls:/od-dimn/.test(n.cls||'')?'tp-dim':'',
   badges:(n.badges||[]).map(([c,t,r])=>({t:r?String(t):fmsg(t),st:c})),rows:(n.kv||[]).map(([k,v,c])=>({id:k,k:fmsg(k),v:v==null||v===''?'-':String(v),st:c||''})),
   pills:n.pills,flow:true,tip:tipT(n.tip),go:goOk(n.go),vals:n.vals,mask:MASK[n.icon]},pos))}
 if(Object.keys(FT).length){const R={};for(const n of nodes)if(n.row!=null)(R[n.group]||(R[n.group]=new Set())).add(n.row);for(const g in R)R[g]=new Map([...R[g]].sort((a,b)=>a-b).map((r,i)=>[r,i]));for(const n of nodes)if(n.row!=null)n.row=R[n.group].get(n.row)}      /* 접힌 · 다른 쪽 노드가 비운 행을 당긴다 */
 VM.links.forEach((l,li)=>{if(hid.has(l.a)||hid.has(l.b))return;for(const a of alias.get(l.a)||[l.a])for(const b of alias.get(l.b)||[l.b])links.push({a,b,st:l.st||'off',style:l.style||'solid',w:l.w,label:l.label?String(l.label):'',off:l.off,gapy:l.gapy,lp:l.lp,hover:!!l.hover,chain:false,id:li})});
 return{groups,nodes,links,legend:legendOf(VM.legend)}}
function draw(VM,M,o={}){
 const stage=h('div',{class:'od-stage od-tp'}),meta=Object.assign({t:Math.round(Date.now()/1000)},o.meta||{});
 if(!window.LTopo){stage.append(h('p',{class:'mut'},L('The diagram engine did not load. Reload the page.')));return stage}
 const name=o.name||'main',V=M.views||(M.views={}),model=()=>Object.assign(toTopo(VM,M),{meta});
 let v=o.reuse!==false&&V[name];
 if(v){stage.append(v.el);v._vm=VM;v.update(model())}
 else{v=LTopo.create(stage,{layout:'bands',fit:'page',lineage:'direct',clickOpen:true,minimap:false,screen:o.screen||'object',label:meta.title||tr('Diagram'),
   onOpen:n=>{if(n.go&&objOf(n.go)){tipHide();try{goObj(n.go)}catch{}}},
   onMore:n=>{if(/^fold:/.test(n.of)){const k=n.of.slice(5),P=M.pg||(M.pg={});if(n.to==null)delete P[k];else P[k]=n.to}else M.more.has(n.of)?M.more.delete(n.of):M.more.add(n.of);v.set(Object.assign(toTopo(v._vm,M),{meta}),{keep:true})}});
  v._vm=VM;if(o.reuse!==false)V[name]=v;v.set(model())}
 stage._view=v;return stage}
// ── ② 뷰모델(종류별)
const stOf=s=>({ok:'ok',bad:'bad',warn:'warn',idle:'idle',off:'off'}[s]||'off');
const VMS={
 ctl(d){const e='edge',G=[{id:'g',label:'Management plane (NSX-RPC) and control plane (CCP)',sub:d.at?`${d.at}`:'',subraw:1,icon:'mgr',gap:'clamp(170px,22vw,340px)',cols:[{t:'Edge',w:.55,min:160},{t:'NSX Manager · Controller',w:1.2,min:260}]}],N=[],K=[];
  N.push({id:e,g:'g',c:0,span:'all',mid:1,icon:'edge',t:d.edge||'Edge',sub:d.eip,st:d.find.some(f=>f[0]==='bad')?'bad':d.find.some(f=>f[0]==='warn')?'warn':'ok',go:d.eid,kv:[['Manager connections',`${d.nodes.filter(n=>n.ms==='ok').length} / ${d.nodes.filter(n=>n.mgr).length}`],['Controller session',d.nodes.filter(n=>n.cs==='ok').map(n=>n.name||n.ip).join(', ')||'-']]});
  d.nodes.forEach((n,i)=>{const c=n.ctl||{},m=n.mgr||{},b=[];if(m.cur)b.push(['ac','In use (*)']);if(c.master)b.push(['ok','Physical Master']);
   N.push({id:'m'+i,g:'g',c:1,r:i,icon:'mgr',t:n.name||n.ip,sub:n.name?n.ip:'',st:n.ms==='bad'||n.cs==='bad'?'bad':n.ms==='ok'?'ok':'off',go:n.id,badges:b,
    kv:[['Manager',m.state?`${m.state}${m.proto?` (${m.proto})`:''}`:'-',n.ms==='bad'?'bad':''],['Controller',c.status?`${c.status} · ${c.port}/${c.ssl==='enabled'?'SSL':'no SSL'}`:'-',n.cs==='bad'?'bad':''],['Session',c.session||'-',n.cs==='bad'?'bad':''],...(c.fail?[['Failure reason',c.fail,'bad']]:[])],
    vals:{Manager:m.state||'',Controller:c.status||'',Session:c.session||'','Physical Master':String(!!c.master)},
    tip:[['IP',n.ip],['Manager connection',m.state||'-'],['Protocol',m.proto||'-'],['In use by the Edge',m.cur?'Yes (*)':'No'],['Controller port',c.port||'-'],['SSL',c.ssl||'-'],['Controller status',c.status||'-'],['Is Physical Master',c.master?'true':'false'],['Session state',c.session||'-'],['Controller FQDN',c.fqdn||'NA'],['Failure reason',c.fail||'NA']]});
   K.push({a:e,b:'m'+i,st:n.ms==='ok'?'ok':n.ms==='bad'?'bad':'off',style:n.ms==='bad'?'dash':'solid',w:m.cur?3:1.8,label:m.state?`MP ${m.state}${m.cur?' *':''}`:'',off:-1,gapy:13,lp:.62});
   if(n.ctl)K.push({a:e,b:'m'+i,st:n.cs==='ok'?'ok':n.cs==='bad'?'bad':'idle',style:n.cs==='ok'?'solid':n.cs==='bad'?'dash':'dot',w:n.cs==='ok'?2.6:1.4,label:`CCP ${c.port} ${c.status}${c.session&&c.session!=='null'?' · '+c.session:''}`,off:1,gapy:13,lp:.62})});
  return{groups:G,nodes:N,links:K,find:d.find,legend:[['od-lk od-ok','Connected'],['od-lk od-idle od-s-dot','Not used (standby controller)'],['od-lk od-bad od-s-dash','Down or failed'],['od-lk od-ok od-thick','Session the Edge uses now']]}},
 mesh(d){const TY={TUNNEL:['Overlay tunnels (Geneve TEP to TEP)','tep'],UPLINK:['Uplinks (BFD to the physical router)','router'],VLAN:['Edge to Edge (VLAN, HA)','edge'],MGMT:['Edge to Edge (management, HA)','edge']},G=[],N=[],K=[];
  const by={};for(const s of d.sess)(by[s.type||'TUNNEL']=by[s.type||'TUNNEL']||[]).push(s);
  for(const t of Object.keys(by)){const[lab,ico]=TY[t]||[t,'tep'],ss=by[t],gid='g'+t,dn=ss.filter(s=>!s.ok).length;
   G.push({id:gid,label:lab,icon:ico,badges:[[dn?'bad':'ok',dn?`${dn} down`:`${ss.length} up`]],gap:'clamp(60px,9vw,180px)',cols:[{t:d.mkind==='host'?'Host':'Edge',w:.5,min:130},{t:'Local',w:.45,min:120},{t:'Remote',w:1.3,min:240}]});
   N.push({id:gid+'me',g:gid,c:0,span:'all',mid:1,icon:d.mkind==='host'?'host':'edge',t:d.me,st:dn?'bad':'ok',go:d.mid});
   const locs=[...new Set(ss.map(s=>s.local))];locs.forEach((l,i)=>{N.push({id:gid+'l'+l,g:gid,c:1,r:i,icon:t==='TUNNEL'?'tep':null,t:l,st:ss.filter(s=>s.local===l).every(s=>s.ok)?'ok':'bad'});K.push({a:gid+'me',b:gid+'l'+l,st:'ok',w:1.2})});
   ss.forEach((s,i)=>{const id=gid+'r'+i,kv=[];if(s.mtu!=null&&s.mtu!=='')kv.push(['MTU',s.mtu]);if(s.rxd!=null&&s.rxd!=='')kv.push(['Rx drops',nf(s.rxd),+s.rxd>0?'warn':'']);if(s.txd!=null&&s.txd!=='')kv.push(['Tx drops',nf(s.txd),+s.txd>0?'warn':'']);if(s.flap!=null&&s.flap!=='')kv.push(['Flaps',s.flap,+s.flap>=10?'warn':'']);if(s.down)kv.push(['Last down',s.down]);if(s.iv)kv.push(['Interval',s.iv+' ms']);
    N.push({id,g:gid,c:2,r:i,icon:t==='UPLINK'?'router':t==='TUNNEL'?(s.id&&s.id.startsWith('edge')?'edge':'host'):'edge',t:s.name||s.remote,sub:s.name?s.remote:(t==='UPLINK'?'Physical router (BGP peer)':''),subl:!s.name&&t==='UPLINK',st:s.ok?'ok':'bad',go:s.id,kv,badges:[[s.ok?'ok':'bad',s.state||'?',1]],
     vals:{state:s.state,'Rx drops':s.rxd??'','Tx drops':s.txd??'',Flaps:s.flap??'','Last down':s.down??''},tip:[['Type',s.type],['Local',s.local],['Remote',s.remote],['State',s.state],['Encapsulation',s.encap||'-'],['Diagnostic',s.diag||'-'],['Last down (UTC)',s.down||'-'],['Last up (UTC)',s.up||'-'],...(s.rx!=null?[['Rx packets',nf(s.rx)],['Tx packets',nf(s.tx)]]:[])]});
    K.push({a:gid+'l'+s.local,b:id,st:s.ok?'ok':'bad',style:s.ok?'solid':'dash',w:s.ok?2:2.2,label:d.src==='tun'?`MTU ${s.mtu}`:(s.ok?'':s.diag||'down'),lp:.5})})}
  return{groups:G,nodes:N,links:K,find:d.find,legend:[['od-lk od-ok','Up'],['od-lk od-bad od-s-dash','Down'],['od-bx od-warn','Drops or flaps counted (cumulative)']]}},
 ports(d){const G=[{id:'g',label:'Fast path ports (DPDK) and NSX uplinks',icon:'nic',gap:'clamp(40px,5vw,90px)',cols:[{t:'Edge',w:.45,min:130},{t:'Port',w:1.3,min:240},{t:'NSX uplink · VLAN',w:1,min:200}]}],N=[],K=[];
  N.push({id:'e',g:'g',c:0,span:'all',mid:1,icon:'edge',t:d.edge,sub:'DPDK fast path',subl:1,st:d.find.some(f=>f[0]==='bad')?'bad':'ok',go:d.eid});
  d.ports.forEach((p,i)=>{const z=v=>+v>0;N.push({id:'p'+i,g:'g',c:1,r:i,icon:'nic',t:p.name,sub:p.mac,st:!p.use?'off':p.ok?(z(p.rxe)||z(p.nob)||z(p.txd)?'warn':'ok'):'bad',cls:p.use?'':'od-dimn',go:p.id,
   badges:[[p.use?(p.ok?'ok':'bad'):'off',p.use?`${p.link}`:'Not in use']],kv:[['Speed',p.speed?(+p.speed>=1000?nf(p.speed/1000)+' Gb/s':p.speed+' Mb/s'):'-'],['Rx errors',nf(p.rxe),z(p.rxe)?'warn':''],['Rx missed',nf(p.rxm),z(p.rxm)?'info':''],['No buffer',nf(p.nob),z(p.nob)?'warn':''],['Tx drops',nf(p.txd),z(p.txd)?'warn':'']],
   vals:{'Rx errors':p.rxe,'Rx missed':p.rxm,'No buffer':p.nob,'Tx drops':p.txd,link:p.link}});
   K.push({a:'e',b:'p'+i,st:!p.use?'off':p.ok?'ok':'bad',style:!p.use?'dot':p.ok?'solid':'dash'});
   if(p.nsx){N.push({id:'u'+i,g:'g',c:2,r:i,icon:'sw',t:p.nsx.uplink||'-',sub:p.nsx.sw,st:p.ok?'ok':'bad',badges:p.nsx.role?[[p.nsx.role==='Active'?'ok':'idle',p.nsx.role]]:[],kv:[['Transport VLAN',p.nsx.vlan??'-'],['Uplink profile',p.nsx.profile||'-'],...(p.nsx.mtu?[['MTU',p.nsx.mtu]]:[])],tip:[['Host switch',p.nsx.sw],['Uplink',p.nsx.uplink],['Teaming',p.nsx.policy||'-'],['Role',p.nsx.role||'-']]});K.push({a:'p'+i,b:'u'+i,st:p.ok?'ok':'bad'})}});
  return{groups:G,nodes:N,links:K,find:d.find.concat(d.nsx_err?[['unk','NSX uplink names were not read: '+d.nsx_err]]:[]),legend:[['od-lk od-ok','Link up'],['od-lk od-bad od-s-dash','Link down'],['od-lk od-off od-s-dot','Not in use (no DPDK core polls it)'],['od-bx od-warn','Errors or drops since boot']]}},
 mgr(d){const G=[{id:'g',label:'NSX Manager cluster',icon:'mgr',gap:'clamp(40px,6vw,110px)',cols:[{t:'Virtual IP',w:.5,min:150},{t:'Nodes',w:1.6,min:300}]}],N=[],K=[];
  const top=Object.entries(d.top||{}).map(([k,v])=>[k.startsWith('mgmt')?'Management cluster':'Control cluster',v]);
  N.push({id:'v',g:'g',c:0,span:'all',mid:1,icon:'vip',t:d.vip||'Not set',tl:!d.vip,sub:d.vip?'Cluster VIP':'No cluster VIP configured',subl:1,st:d.vip?'ok':'off',kv:top.map(([k,v])=>[k,v,v.toUpperCase()==='STABLE'?'':'bad'])});
  d.nodes.forEach((n,i)=>{const sv=Object.entries(n.svc),bad=sv.filter(([g,v])=>v&&v.toUpperCase()!=='UP');
   N.push({id:'n'+i,g:'g',c:1,r:i,icon:'mgr',t:n.name,sub:n.ip||n.fqdn,st:bad.length?'bad':'ok',go:n.id,badges:[[bad.length?'bad':'ok',bad.length?`${bad.length} groups not UP`:`${sv.length} groups UP`]],
    pills:sv.map(([g,v])=>({t:g.replace(/_/g,' ').toLowerCase(),st:v.toUpperCase()==='UP'?'ok':v?'bad':'off',tip:`${g}: ${v||'-'}`})),extra:h('div',{class:'od-svc'},sv.map(([g,v])=>h('span',{class:'od-sv od-'+(v.toUpperCase()==='UP'?'ok':v?'bad':'off'),title:`${g}: ${v||'-'}`},RV(g.replace(/_/g,' ').toLowerCase())))),vals:Object.fromEntries(sv),tip:[['FQDN',n.fqdn],['IP',n.ip||'-'],...sv.map(([g,v])=>[g,v||'-'])]});
   K.push({a:'v',b:'n'+i,st:bad.length?'bad':'ok',style:d.vip?'solid':'dot'})});
  return{groups:G,nodes:N,links:K,find:d.find,legend:[['od-bx od-ok','Service group UP'],['od-bx od-bad','Service group not UP']]}},
 stor(d){const G=[{id:'g',label:'Storage paths: adapter → target → device',icon:'disk',cols:[{t:'Adapter',w:.9,min:170},{t:'Target',w:.6,min:110},{t:'Device (LUN)',w:1.4,min:260}]}],N=[],K=[];
  d.ad.forEach((a,i)=>{N.push({id:'a'+a.name,g:'g',c:0,r:i,icon:'hba',t:a.name,sub:a.id||'',badges:[['info',a.kind]],st:'ok',kv:[['Paths',a.paths]],tip:[['Adapter',a.name],['Type',a.kind],['Identifier',a.id||'-']]})});
  const tg={};let r=0;d.lun.forEach(l=>l.paths.forEach(p=>{const k=p.a+':'+p.tg;if(!tg[k]){tg[k]=1;N.push({id:'t'+k,g:'g',c:1,r:r++,icon:'target',t:p.tg||'-',sub:p.a,st:'ok',cls:l.local?'od-dimn':'',tip:[['Adapter',p.a],['Channel · target',p.tg],['Target ID',p.tid||'-']]});K.push({a:'a'+p.a,b:'t'+k,st:'ok',w:1.3,style:l.local?'dot':'solid'})}}));
  d.lun.forEach((l,i)=>{const n=l.paths.length,dead=l.dead,act=l.act,st=l.cd?'off':dead?'bad':!act?'bad':(!l.local&&n===1)?'warn':'ok';
   N.push({id:'l'+i,g:'g',c:2,r:i,icon:'disk',t:l.name,sub:l.dev,st,cls:l.local?'od-dimn':'',badges:[[l.local?'off':'info',l.cd?'CD-ROM':l.local?'Local':'Shared'],[st==='warn'?'warn':dead?'bad':'ok',n===1&&!l.local?'Single path':`${n} paths`]],
    kv:[['Active',act],['Dead',dead,dead?'bad':'']],vals:{Active:act,Dead:dead},tip:l.paths.map(p=>[p.rt,p.state])});
   l.paths.forEach(p=>K.push({a:'t'+p.a+':'+p.tg,b:'l'+i,st:p.state==='active'?'ok':p.state==='dead'?'bad':'idle',style:p.state==='active'?'solid':p.state==='dead'?'dash':'dot',w:l.local?1.2:2,label:p.lun!=null?'L'+p.lun:''}))});
  if(d.nfs.length){G.push({id:'n',label:'NFS datastores',icon:'disk',cols:[{t:'Server',w:1},{t:'Datastore',w:1.4}]});d.nfs.forEach((f,i)=>{N.push({id:'ns'+i,g:'n',c:0,r:i,icon:'host',t:f.server,st:'ok'});N.push({id:'nd'+i,g:'n',c:1,r:i,icon:'disk',t:f.name,sub:f.share,st:f.ok?'ok':'bad'});K.push({a:'ns'+i,b:'nd'+i,st:f.ok?'ok':'bad',style:f.ok?'solid':'dash'})})}
  return{groups:G,nodes:N,links:K,find:d.find,legend:[['od-lk od-ok','Active path'],['od-lk od-idle od-s-dot','Standby path'],['od-lk od-bad od-s-dash','Dead path'],['od-bx od-off','Local device (shown faint)']]}},
 hostnet(d){const G=[],N=[],K=[],sw=d.sw,pgBy={},nic={};for(const n of d.nic)nic[n.name]=n;
  for(const p of d.pg)(pgBy[p.sw]=pgBy[p.sw]||[]).push(p);
  const SVC={Management:'ac',vMotion:'gen',vSAN:'vlan',TEP:'tep','FT logging':'info',Provisioning:'info',Replication:'info','Backup NFC':'info','NSX hyperbus':'gen'};
  const anyH=d.nic.some(n=>n.hint);
  for(const s of sw){const gid='s'+s.id,pgs=pgBy[s.id]||[],ups=s.uplinks;
   G.push({id:gid,label:s.name,raw:1,sub:`${s.type}${s.version?' '+s.version:''} · MTU ${s.mtu||'-'}${s.nsx?' · NSX':''}`,subraw:1,icon:'sw',badges:[...(s.lacp&&s.lacp.length?[['info','LACP']]:[]),[ups.filter(u=>u.nic&&nic[u.nic]&&nic[u.nic].up).length?'ok':'bad',`${ups.filter(u=>u.nic).length} uplinks`]],
    cols:[{t:'VM · VMkernel',w:1.35,min:160},{t:'Port group · VLAN',w:1.05,min:150},{t:'Switch',w:.6,min:100},{t:'Uplink ↔ vmnic',w:.85,min:130},...(anyH?[{t:'Physical switch (CDP · LLDP)',w:.9,min:120}]:[])]});
   const used_=p=>p.n||d.end.some(e=>e.pg===p.id);pgs.sort((a,b)=>(used_(b)?1:0)-(used_(a)?1:0));const nU=pgs.filter(used_).length,nZ=pgs.length-nU,FU=nU>30,FZ_=nZ>10;      /* 연결된 포트가 있는 포트 그룹 먼저. 없는 것은 스위치마다 한 줄로 접는다(toTopo fold — NSX 세그먼트 수백 개 호스트에서 그림이 수만 px 로 늘어나지 않게) */
   pgs.forEach((p,i)=>{const es=d.end.filter(e=>e.pg===p.id),pid='p'+p.id,u_=used_(p),fold=u_?(FU?s.id+':u':undefined):(FZ_?s.id+':z':undefined),fi=u_?i:i-nU,fz=!u_;
    if(es.length){N.push({id:'e'+p.id,g:gid,c:0,r:i,fold,fi,fz,cls:'od-endn',st:es.every(e=>e.up)?'ok':es.some(e=>e.up)?'warn':'off',t:'',lim:5,
     chips:es.map(e=>e.kind==='vmk'?{icon:'vmk',t:e.name,sub:e.ip,st:'ok',badges:(e.svc||[]).map(z=>[SVC[z]||'info',z]),tip:[['VMkernel',e.name],['IP',e.ip||'-'],['MTU',e.mtu],['TCP/IP stack',e.stack],['MAC',e.mac],['Services',(e.svc||[]).join(', ')||'-']]}
       :{icon:'vm',t:e.vm,sub:e.name.split(' · ')[1],st:e.up?'ok':'off',dim:e.off,go:e.vmid,tip:[['VM',e.vm],['Adapter',e.name.split(' · ')[1]],['MAC',e.mac],['Connected',e.up?'Yes':e.off?'Powered off':'No']]})});
     K.push({a:'e'+p.id,b:pid,st:es.some(e=>e.up)?'ok':'off',w:1.4})}
    const tb=[...(p.active||[]).length?[['ok',tr('Active')+' '+p.active.join(' · ')]]:[],...(p.standby||[]).length?[['idle',tr('Standby')+' '+p.standby.join(' · ')]]:[]];
    N.push({id:pid,g:gid,c:1,r:i,fold,fi,fz,icon:'pg',t:p.name,sub:p.vk==='trunk'||p.vk==='nsx'||p.vk==='pvlan'?p.vlan:'',subl:1,st:p.n?'ok':'off',cls:p.n?'':'od-dimn',badges:[[p.vk==='trunk'?'warn':p.vk==='nsx'?'gen':p.vk==='none'?'off':'vlan',p.vk==='trunk'?'Trunk':p.vk==='nsx'?'NSX':p.vk==='none'?'Untagged':p.vlan.replace('VLAN ','VLAN ')]],
     pills:tb.map(([c,t])=>({t,st:c})),extra:tb.length?h('div',{class:'od-team'},tb.map(([c,t])=>h('span',{class:'od-tm od-'+c},RV(t)))):null,
     tip:[['Port group',p.name],['VLAN',p.vlan],['Teaming',p.policy||'-'],['Active uplinks',(p.active||[]).join(', ')||'-'],['Standby uplinks',(p.standby||[]).join(', ')||'-'],['Connected ports',p.n]]});
    K.push({a:pid,b:'w'+s.id,st:p.n?'ok':'off',w:1.2,style:p.n?'solid':'dot'});
    const un={};ups.forEach(u=>un[u.name]=u);
    for(const a of p.active||[])if(un[a])K.push({a:pid,b:'u'+s.id+a,st:'ok',w:2.6,hover:true});
    for(const a of p.standby||[])if(un[a])K.push({a:pid,b:'u'+s.id+a,st:'idle',style:'dash',w:1.8,hover:true})});
   N.push({id:'w'+s.id,g:gid,c:2,span:'all',icon:'sw',t:s.name,sub:s.type+(s.nsx?' · NSX':''),st:ups.some(u=>u.nic&&nic[u.nic]&&nic[u.nic].up)?'ok':'bad',kv:[['MTU',s.mtu||'-'],['Port groups',pgs.length],...(s.disc?[['Discovery',s.disc]]:[]),...(s.lacp||[]).map(l=>['LAG '+l[0],`${l[1]} · ${l[2]}`])],tip:s.team?[['Teaming',s.team[2]||'-'],['Active',s.team[0].join(', ')||'-'],['Standby',s.team[1].join(', ')||'-']]:null});
   ups.forEach((u,i)=>{const n=nic[u.nic]||{},id='u'+s.id+u.name,st=!u.nic?'off':n.up?'ok':'bad';
    N.push({id,g:gid,c:3,r:i,icon:'nic',t:u.nic||'-',sub:u.name!==u.nic?u.name:'',st,cls:u.nic?'':'od-dimn',badges:[[st==='ok'?'ok':st==='bad'?'bad':'off',!u.nic?'Not assigned':n.up?`${nf(n.mb/1000)} Gb`:'Down']],kv:u.nic?[['Driver',n.driver||'-']]:[],vals:{link:String(n.up),speed:n.mb},
     tip:u.nic?[['vmnic',u.nic],['Uplink',u.name],['Link',n.up?'Up':'Down'],['Speed',n.mb?n.mb+' Mbps':'-'],['Driver',n.driver||'-'],['MAC',n.mac||'-'],['PCI',n.pci||'-'],['VLANs seen (hint)',(n.vlans||[]).join(', ')||'-']]:null});
    K.push({a:'w'+s.id,b:id,st,style:st==='ok'?'solid':st==='bad'?'dash':'dot',w:1.6});
    if(u.nic&&ups.some(z=>z.nic&&nic[z.nic]&&nic[z.nic].hint)){const hn=n.hint;N.push({id:'x'+id,g:gid,c:4,r:i,icon:'phys',t:hn?(hn.name||hn.sw||'-'):'No CDP · LLDP information',tl:!hn,sub:hn?`${hn.proto} · ${tr('port')} ${hn.port||'-'}`:(d.hint_err?'Not read: '+d.hint_err:'The switch did not send CDP or LLDP'),subl:!hn,st:hn?'ok':'off',cls:hn?'':'od-dimn',
     kv:hn?[['Native VLAN',hn.vlan||'-'],['Mgmt IP',hn.mgmt||'-'],...(hn.mtu?[['MTU',hn.mtu]]:[])]:[],tip:hn?[['Protocol',hn.proto],['Switch',hn.sw],['Port',hn.port],['Management address',hn.mgmt||'-'],['Native VLAN',hn.vlan||'-'],['MTU',hn.mtu||'-'],['Model',hn.model||'-']]:null});
     K.push({a:id,b:'x'+id,st:hn?st:'off',style:hn?'solid':'dot',w:1.4})}})
   if(anyH&&ups.some(u=>u.nic)&&!ups.some(z=>z.nic&&nic[z.nic]&&nic[z.nic].hint)){N.push({id:'x'+s.id,g:gid,c:4,span:'all',icon:'phys',t:'Not reported',tl:1,sub:d.hint_err?'CDP · LLDP not read':'The physical switch sent no CDP or LLDP to these uplinks',subl:1,st:'off',cls:'od-dimn'});ups.forEach(u=>u.nic&&K.push({a:'u'+s.id+u.name,b:'x'+s.id,st:'off',style:'dot',w:1.2}))}}
  const vmk=d.end.filter(e=>e.kind==='vmk').length,vn=d.end.filter(e=>e.kind==='vnic').length,down=d.nic.filter(n=>n.sw&&!n.up).length;
  const F=d.warn.map(w=>[w[0],w[1]]);if(!F.length)F.push(['ok',`${sw.length} switches · ${d.pg.length} port groups · ${vmk} VMkernel · ${vn} VM adapters · all ${d.nic.filter(n=>n.sw).length} uplinks up`]);
  if(!d.nic.some(n=>n.hint))F.push(['info',d.hint_err?'CDP · LLDP not read: '+d.hint_err:'No physical switch sent CDP or LLDP to this host (enable CDP or LLDP on the VDS and the switch to see the switch port here)']);
  return{groups:G,nodes:N,links:K,find:F,legend:[['od-lk od-ok','Connected'],['od-lk od-ok od-thick','Active uplink (hover a port group)'],['od-lk od-idle od-s-dash','Standby uplink (hover a port group)'],['od-lk od-bad od-s-dash','Link down'],['od-bx od-off','Unused or not reported']]}},
};
KP.push([/^(\d+) uplinks$/,'업링크 $1개'],[/^(\d+) up$/,'$1개 up'],[/^(\d+) down$/,'$1개 down'],[/^(\d+) groups UP$/,'그룹 $1개 UP'],[/^(\d+) groups not UP$/,'UP 아닌 그룹 $1개'],[/^(\d+) paths$/,'경로 $1개'],[/^Active (.+)$/,'Active $1'],[/^Not read: (.+)$/,'읽지 못함: $1'],[/^NSX segment \(VNI (\d+)\)$/,'NSX 세그먼트(VNI $1)']);
KP.push([/^(\d+) switches · (\d+) port groups · (\d+) VMkernel · (\d+) VM adapters · all (\d+) uplinks up$/,'스위치 $1개 · 포트 그룹 $2개 · VMkernel $3개 · VM 어댑터 $4개 · 업링크 $5개 모두 up'],[/^No physical switch sent CDP or LLDP .*$/,'이 호스트에 CDP · LLDP를 보낸 물리 스위치가 없습니다(VDS와 스위치에서 CDP 또는 LLDP를 켜면 스위치 포트가 여기 표시됩니다)'],[/^CDP · LLDP not read: (.+)$/,'CDP · LLDP를 읽지 못함: $1'],[/^NSX uplink names were not read: (.+)$/,'NSX 업링크 이름을 읽지 못함: $1']);

// ── 표 + 판정(숫자가 핵심인 탭): 코어 히트맵 · 메모리 풀 막대 · 네트워크 통계
const heat=v=>v==null?'od-hn':v>=90?'od-h4':v>=70?'od-h3':v>=40?'od-h2':v>=10?'od-h1':'od-h0';
function perfView(d,M){const box=h('div',{class:'od-cores'},d.cores.map(c=>{const el=h('div',{class:'od-core '+heat(c.use),'data-k':'c'+c.core,tabindex:0},h('small',{},L('Core'),' ',RV(c.core)),h('b',{},RV(c.use==null?'n/a':c.use+'%')),h('span',{},RV(`Rx ${nf(c.rx)} · Tx ${nf(c.tx)} pps`)),c.slow?h('span',{class:'od-slow'},RV(`slow ${nf(c.slow)}`)):null);
  el.addEventListener('mouseenter',()=>tipShow(el,[['Core',c.core],['Utilization',c.use==null?'n/a (not a DPDK polling core)':c.use+'%'],['Rx pps',nf(c.rx)],['Tx pps',nf(c.tx)],['slowpath pps',nf(c.slow)],['crypto pps',nf(c.cr)],['intercore pps',nf(c.ic)],['kni pps',nf(c.kni)],['Packets per poll',nf(c.ppp)]]));el.addEventListener('mouseleave',tipHide);chg(el,M,'c'+c.core,c.use);return el}));
 return h('div',{},box,legend([['od-bx od-h0','0–10%'],['od-bx od-h1','10–40%'],['od-bx od-h2','40–70%'],['od-bx od-h3','70–90%'],['od-bx od-h4','90% or more']]))}
function chg(el,M,k,v){const q='v#'+k,s=String(v);if(!M.first&&M.vals.has(q)&&M.vals.get(q)!==s)el.classList.add('od-chg');M.vals.set(q,s)}
const bar=(p,w,b)=>h('span',{class:'od-bar'+(p>=b?' od-bbad':p>=w?' od-bwarn':'')},h('i',{style:`width:${Math.max(0,Math.min(100,p))}%`}));
function poolView(d,M){return h('div',{class:'od-tbl'},h('table',{class:'od-t'},h('thead',{},h('tr',{},['Memory pool','Use','Used %','In use','Size','Description'].map(t=>h('th',{},L(t))))),
 h('tbody',{},d.pools.map(p=>{const tr_=h('tr',{class:p.pct>=90?'od-rbad':p.pct>=80?'od-rwarn':''},h('td',{},RV(p.name)),h('td',{class:'od-bc'},bar(p.pct,80,90)),h('td',{class:'num'},RV(p.pct+'%')),h('td',{class:'num'},RV(nf(p.use))),h('td',{class:'num'},RV(nf(p.size))),h('td',{class:'mut'},RV(p.desc)));chg(tr_,M,p.name,p.use);return tr_}))))}
function netView(d,M){const P=d.ports,mx=Math.max(1,...P.map(p=>p.txpps+p.rxpps)),K={uplink:'Uplink (vmnic)',vmk:'VMkernel',vm:'VM',internal:'Internal'};
 const t=h('table',{class:'od-t'},h('thead',{},h('tr',{},['Port','Type','Switch','Packets/s (Rx · Tx)','Rx pps','Tx pps','Rx Mbps','Tx Mbps','Drops/s','Queues (Rx · Tx)','Interrupt use'].map(x=>h('th',{},L(x))))),
  h('tbody',{},P.map(p=>{const dr=(p.txeps||0)+(p.rxeps||0),dn=p.txeps==null&&p.rxeps==null,r=h('tr',{class:dr?(p.kind==='uplink'||p.kind==='vmk'?'od-rbad':'od-rwarn'):''},h('td',{},RV(p.name)),h('td',{},L(K[p.kind])),h('td',{class:'mut'},RV(p.sw)),
   h('td',{class:'od-bc'},h('span',{class:'od-bar od-b2'},h('i',{class:'od-rx',style:`width:${100*p.rxpps/mx}%`}),h('i',{class:'od-tx',style:`width:${100*p.txpps/mx}%`}))),
   ...[p.rxpps,p.txpps,p.rxmbps,p.txmbps].map(v=>h('td',{class:'num'},RV(nf(v)))),h('td',{class:'num'+(dr?' t-bad':'')},RV(dn?'—':dr?`${nf(dr)} (Rx ${p.rxeps==null?'—':nf(p.rxeps)} · Tx ${p.txeps==null?'—':nf(p.txeps)})`:'0')),
   h('td',{class:'num'},RV(p.rxq!=null||p.txq!=null?`${p.rxq??'-'} · ${p.txq??'-'}`:'-'),p.qload&&p.qload.length>1?h('div',{class:'od-ql'},p.qload.map(q=>h('i',{style:`height:${Math.max(2,(q||0)/5)}px`,title:q==null?'-':q+'%'}))):null),
   h('td',{class:'num'},p.intr!=null?h('span',{class:'od-pc'},bar(p.intr,60,80),RV(p.intr+'%')):RV('-')));chg(r,M,p.name,p.txpps+p.rxpps);return r})));
 return h('div',{},h('div',{class:'od-tbl'},t),legend([['od-bx od-rx','Received'],['od-bx od-tx','Transmitted'],['od-bx od-warn','Drops on a VM port'],['od-bx od-bad','Drops on an uplink or VMkernel port']]))}
function netMini(d){// 보조 연결도: 많이 쓰는 VM · vmk 포트 → 스위치 → 업링크
 const by={};for(const p of d.ports)(by[p.sw]=by[p.sw]||[]).push(p);const G=[],N=[],K=[];
 Object.entries(by).forEach(([s,ps],gi)=>{const g='g'+gi,up=ps.filter(p=>p.kind==='uplink'),ep=ps.filter(p=>p.kind==='vm'||p.kind==='vmk').slice(0,8);if(!up.length&&!ep.length)return;
  G.push({id:g,label:s,raw:1,icon:'sw',cols:[{t:'Busiest ports',w:1.2},{t:'Switch',w:.6},{t:'Uplink (vmnic)',w:1}]});N.push({id:g+'s',g,c:1,span:'all',icon:'sw',t:s,st:'ok'});
  ep.forEach((p,i)=>{N.push({id:g+'e'+i,g,c:0,r:i,icon:p.kind==='vmk'?'vmk':'vm',t:p.name,sub:`${nf(p.rxpps+p.txpps)} pps`,st:p.txeps==null&&p.rxeps==null?'off':(p.txeps||0)+(p.rxeps||0)?'warn':'ok'});K.push({a:g+'e'+i,b:g+'s',st:p.txeps==null&&p.rxeps==null?'off':(p.txeps||0)+(p.rxeps||0)?'warn':'ok',w:1+Math.min(3,(p.rxpps+p.txpps)/2000)})});
  up.forEach((p,i)=>{N.push({id:g+'u'+i,g,c:2,r:i,icon:'nic',t:p.name,sub:`${nf(p.rxmbps+p.txmbps)} Mbps`,st:p.txeps==null&&p.rxeps==null?'off':(p.txeps||0)+(p.rxeps||0)?'bad':'ok'});K.push({a:g+'s',b:g+'u'+i,st:p.txeps==null&&p.rxeps==null?'off':(p.txeps||0)+(p.rxeps||0)?'bad':'ok',w:1+Math.min(3,(p.rxpps+p.txpps)/2000)})})});
 return{groups:G,nodes:N,links:K}}
function numaView(d,M){const P=d.ports,box=h('div',{class:'od-numa'},d.nodes.map(n=>{const ps=P.filter(p=>p.node===n.node);
  return h('div',{class:'od-socket'},h('div',{class:'od-bh'},ic('host'),h('b',{},L('NUMA node'),' ',RV(n.node)),h('span',{class:'od-bs'},RV(`${n.mem} GB · ${tr('free')} ${n.free} GB`))),
   h('div',{class:'od-cgrid'},n.cpus.map(c=>{const dp=n.dp.includes(c);return h('span',{class:'od-cc '+(dp?'od-ccdp':'od-ccsv'),title:`CPU ${c}: ${tr(dp?'DPDK core (packet processing)':'Other core (service · OS)')}`},RV(c))})),
   h('div',{class:'od-nports'},ps.length?ps.map(p=>h('span',{class:'od-chip od-'+(p.st||'off')+(/Not in use/.test(p.res)?' od-dim':'')},ic('nic'),RV(p.name),h('small',{},RV(`Rx q ${p.rxq} · Tx q ${p.txq}`)),BADGE(p.st==='bad'?'bad':p.st==='warn'?'warn':p.st==='ok'?'ok':'off',p.res))):h('span',{class:'mut'},L('No port on this node'))))}));
 const np=P.filter(p=>p.node==null);if(np.length)box.append(h('div',{class:'od-socket od-dimn'},h('div',{class:'od-bh'},h('b',{},L('NUMA node not reported'))),h('div',{class:'od-nports'},np.map(p=>h('span',{class:'od-chip od-off'},ic('nic'),RV(p.name),BADGE('off',p.res))))));
 return h('div',{},box,legend([['od-bx od-ccdp','DPDK core (packet processing)'],['od-bx od-ccsv','Other core (service · OS)'],['od-bx od-ok','Port on the same node as DPDK cores']]))}

// ── ① → ②/③ 연결
// 그림 칸 제목 줄의 내보내기 단추(LExport) — LTopo 로 그리지 않는 칸(NUMA · 코어 성능 · 메모리 풀 · 포트 통계 표)에만 붙는다.
// 이 칸들은 HTML 표 · 격자라 kind:'html' — SVG 로만 저장되고 PNG · JPEG 는 이유와 함께 거절된다. LTopo 그림 칸은 엔진 도구줄에서 PNG · JPEG · SVG 모두 된다
const xbtn=(card,k,d)=>window.LExport?LExport.button(()=>({kind:'html',el:card(),meta:{screen:'object-'+k,title:tr(TITLE[k]||'Diagram'),target:(d&&(d.edge||d.me||d.host||d.name))||'',t:Math.round(Date.now()/1000)}})):null;
const TITLE={ctl:'Connection diagram',mesh:'Session diagram',ports:'Port diagram',mgr:'Cluster diagram',stor:'Path diagram',hostnet:'Host network layout',perf:'DPDK cores',pool:'Memory pools',net:'Ports by traffic',numa:'NUMA layout'};
function render(j){const d=j.od,k=d.od,M=memo(k+(d.src||''));tipHide();
 const out=h('div',{class:'od-wrap','data-od':k});let body;
 if(VMS[k]){const VM=VMS[k](d);out.append(findBar(VM.find));const meta={title:tr(TITLE[k]||'Diagram'),target:(d&&(d.edge||d.me||d.host||d.name))||(typeof sel!=='undefined'&&sel&&sel.name)||''};body=draw(VM,M,{screen:'object-'+k+(d.src?'-'+d.src:''),meta});out.append(h('div',{class:'od-card'},h('div',{class:'od-ttl'},h('b',{},L(TITLE[k]||'Diagram')),h('span',{class:'mut od-hint'},L(k==='hostnet'?'Hover a port group to see its active and standby uplinks. Select an object to open it, or drag it to Health Check or a board.':'Select an object to open it, or drag it to Health Check or a board. Values refresh with Refresh every 5 s.'))),body))}
 else if(k==='perf'){out.append(findBar(d.find),h('div',{class:'od-card'},h('div',{class:'od-ttl'},h('b',{},L(TITLE[k]))),perfView(d,M)))}
 else if(k==='pool'){out.append(findBar(d.find),h('div',{class:'od-card'},h('div',{class:'od-ttl'},h('b',{},L(TITLE[k]))),poolView(d,M)))}
 else if(k==='numa'){out.append(findBar(d.find),h('div',{class:'od-card'},h('div',{class:'od-ttl'},h('b',{},L(TITLE[k]))),numaView(d,M)))}
 else if(k==='net'){out.append(findBar(d.find),h('div',{class:'od-card'},h('div',{class:'od-ttl'},h('b',{},L(TITLE[k])),h('span',{class:'mut od-hint'},L('2-second measurement, per second. Sorted by packets.'))),netView(d,M)));const mv=netMini(d);if(mv.groups.length){const dd=h('details',{class:'od-card od-sub'},h('summary',{},L('Connection view (busiest ports)')));dd.open=!M.minicl;dd.ontoggle=()=>{M.minicl=!dd.open};dd.append(draw(mv,M,{name:'mini',screen:'object-net-ports',meta:{title:tr('Connection view (busiest ports)'),target:(typeof sel!=='undefined'&&sel&&sel.name)||''}}));out.append(dd)}}
 else return R0(j);
 if(j.note)out.append(h('p',{class:'mut'},L(j.note)));
 out.querySelectorAll(':scope>.od-card>.od-ttl').forEach(t=>{if(t.parentNode.querySelector('.tp'))return;const c=t.parentNode,b=xbtn(()=>c,k,d);if(b)t.append(b)});
 out.append(rawFold(j,M));M.first=false;return out}
window.result=function(j){try{if(j&&j.od&&j.od.od)return render(j)}catch(e){console.error('objdiag',e);try{const fb=findBar(j.od.find);if(fb){const w=h('div',{class:'od-wrap'},fb);w.append(R0.apply(this,arguments));return w}}catch(_){}}return R0.apply(this,arguments)};      // 그림을 못 그려도 판정 막대(확인하지 못함 포함)는 남긴다(QA FO-03)
// 다른 화면(진단 도구 › TEP MTU 시험 등)이 같은 그림을 쓰도록: ObjDiag.draw(VM) · ObjDiag.vm.mesh(od) 등
window.ObjDiag={draw:(VM,k,o)=>draw(VM,memo(k||'ext'),Object.assign({reuse:false},o||{})),toTopo,vm:VMS,render,version:1};
})();
