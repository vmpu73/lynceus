'use strict';
// Export Requests 흐름 그림: 묶음(zip) → 요청 → 승인 · 반려 → 고객 Proxy → Broadcom SFTP(22) → SR 폴더, 알림 · 감사 줄, 실패 → 다시 보내기.
// 표에서 고른 요청이 지금 어느 단계인지 그림에 표시하고, 전송 중이면 /api/export/live 를 1초마다 읽어 진행(%, MB/s, 남은 시간)을 보여 준다.
// 상태 · 분기는 app/export.py 에 있는 것만 쓴다(STATES: Requested · Approved · Rejected · Sending · Sent · Failed · Cancelled · Expired).
// app.js 의 공용 이름($, T, KO, api, fbytes, badge, can, LG, page)을 그대로 쓴다. 연결은 .devtools-recovered/exportflow-integration-apply.py.
(()=>{
const NS='http://www.w3.org/2000/svg';
// 한국어(tools/i18n/ko_ov.json 의 '[runtime] …' 항목과 같다 — ko.js 를 다시 만들기 전에도 보이도록 없는 것만 채운다)
const XK={'Export flow':'반출 흐름','How it works':'동작 방식','Select a request in the list below to see where it is now.':'아래 목록에서 요청을 선택하면 지금 어느 단계인지 표시됩니다.',
'No export requests yet. This is how a request travels to Broadcom Support.':'아직 반출 요청이 없습니다. 요청이 Broadcom Support로 전달되는 과정입니다.',
'Done':'완료','Current step':'현재 단계','Waiting for a person':'사람의 결정 대기','Reconnecting':'다시 연결 중','Stopped or failed':'중단 · 실패','Live':'실시간',
'Bundle':'묶음','Request':'요청','Approve':'승인','Proxy':'Proxy','Upload':'업로드','Delivered':'전달',
'Lynceus appliance':'Lynceus 어플라이언스','Export request':'반출 요청','Approval':'승인','Customer proxy':'고객 Proxy','Broadcom SR':'Broadcom SR','SFTP server':'SFTP 서버','Other Broadcom SFTP server (enter host)':'기타 Broadcom SFTP 서버(호스트 직접 입력)',
'Collected data in one zip':'수집 자료를 zip 하나로','SR number and reason':'SR 번호와 사유','Another user approves':'다른 사용자가 승인','No proxy (direct)':'Proxy 없음(직접)',
'zip · SHA-256':'zip · SHA-256','SR · reason':'SR · 사유','Approved':'승인됨','SFTP · TCP 22':'SFTP · TCP 22','SR folder':'SR 폴더',
'Rejected':'반려됨','Cancelled':'취소됨','Expired':'만료됨','Failed':'실패','Retries 3 times per send':'보낼 때마다 3번까지 다시 시도','Send again':'다시 보내기',
'Notify and audit':'알림 및 감사','Mail · Webhook · Audit log':'메일 · Webhook · 감사 로그','Approvers notified':'승인자에게 알림','Requester notified':'요청자에게 알림',
'Requester and approver notified':'요청자 · 승인자에게 알림','Failure notified':'실패 알림','Every step is recorded in the audit log':'모든 단계가 감사 로그에 기록됩니다',
'Waiting for an approver':'승인자 대기 중','Approval window passed':'승인 유효 시간 지남','Ready to send':'보낼 준비 완료','Waiting for the SFTP password':'SFTP 암호 입력 대기',
'Starting':'시작 중','Checking the bundle SHA-256':'묶음 SHA-256 확인 중','Connecting through the proxy':'Proxy를 거쳐 연결 중','Connecting':'연결 중','Finding the SR folder':'SR 폴더 확인 중',
'Uploading':'업로드 중','Checking the size on the server':'서버의 파일 크기 확인 중','Connection lost. Retrying':'연결 끊김. 다시 시도 중','Finishing':'마무리 중',
'Uploaded':'업로드 완료','Not sent':'보내지 않음','Bundle deleted':'묶음 삭제됨','Not reached':'진행 안 됨',
'Requested':'요청','Approved by':'승인','Rejected by':'반려','Rejected by {1}':'{1} 반려','Send within {1} h of approval':'승인 후 {1}시간 안에 보내기','Send until':'보내기 기한','Destination':'목적지','Through':'경유','File':'파일','Sent':'보냄','Reason':'사유','Upload result':'업로드 결과','Failure reason':'실패 원인','Note':'메모',
'left':'남음','Approval expired':'승인 만료','Make a new export request':'새 반출 요청 필요','about {1} left':'약 {1} 남음','Attempt {1} of 3':'시도 {1}/3','{1} of {2}':'{1} / {2}','Sent {1} times':'{1}번 보냄',
'Request {1} of {2}':'요청 {1}/{2}','Not decided yet':'아직 결정 안 됨','Bundles are deleted {1} days after the request':'묶음은 요청 {1}일 뒤 삭제됩니다',
'HTTP CONNECT':'HTTP CONNECT','SOCKS5':'SOCKS5','Selected':'선택됨','Click a row to show it in the flow':'행을 선택하면 흐름 그림에 표시됩니다',
'Files are zipped with a file list and SHA-256. Device logins are never included.':'파일 목록 · SHA-256과 함께 zip으로 묶습니다. 장비 계정은 넣지 않습니다.',
'An operator enters the 8-digit SR number and the reason.':'운영자가 8자리 SR 번호와 사유를 입력합니다.',
'Another user marked as approver checks the files and approves or rejects.':'승인자로 지정된 다른 사용자가 파일을 확인하고 승인하거나 반려합니다.',
'Lynceus uploads through the customer proxy to the SR folder on the Broadcom SFTP server.':'Lynceus가 고객 Proxy를 거쳐 Broadcom SFTP 서버의 SR 폴더에 업로드합니다.',
'Mail and webhook at each step, all recorded in the audit log.':'단계마다 메일 · Webhook 알림, 모두 감사 로그에 기록됩니다.',
};
if(typeof KO==='object'&&KO&&KO.x)for(const k in XK)if(KO.x[k]==null)KO.x[k]=XK[k];
const L=s=>KO&&KO.x&&KO.x[s]!=null?KO.x[s]:s,F=(s,...a)=>L(s).replace(/\{(\d)\}/g,(m,i)=>a[i-1]??'');
const tm=t=>t?new Date(t*1e3).toLocaleString('sv-SE').slice(5,16):'';
const dur=s=>{s=Math.max(0,Math.round(s));const h=Math.floor(s/3600),m=Math.floor(s%3600/60),z=s%60,[H,N,S]=KO?['시간','분','초']:[' h',' min',' s'];return h?`${h}${H} ${m}${N}`:m?`${m}${N}${m<10&&z?' '+z+S:''}`:`${s}${S}`};
const mbps=b=>b>=1e6?(b/1e6).toFixed(1)+' MB/s':b>0?(b/1e3).toFixed(0)+' KB/s':'';
const HOST={bc:'supportftp.broadcom.com',fed:'vcf-upload.broadcom.com'};
const sv=(t,a={},...k)=>{const e=document.createElementNS(NS,t);for(const n in a){const v=a[n];if(v==null||v===false)continue;if(n==='style'&&typeof v==='object')Object.assign(e.style,v);else e.setAttribute(n,v)}for(const c of k.flat(3))if(c!=null&&c!==false)e.append(c);return e};
const M={sel:null,E:null,ctx:null,live:{rows:{}},proxy:null,hero:null,svg:null,det:null,W:0,ro:null,tm:null,sig:'',ref:{},rl:0,polled:0};

// ── 상태 → 그림 모형 ──
const ACTIVE=['Sending','Requested','Approved','Failed'];
const failWhere=(r,x)=>{if(x&&x.fail_at)return x.fail_at;r=(r||'').toLowerCase();      // 서버가 남긴 실패 단계를 먼저 쓴다. 예전 기록만 문구로 짐작한다
if(/host key|username or password|upload incomplete|sftp server/.test(r))return'sftp';if(/\b407\b|proxy refused|proxy authentication/.test(r))return'proxy';if(/proxy/.test(r))return M.proxy&&M.proxy!=='none'?'proxy':'sftp';if(/bundle/.test(r))return'app';if(/folder for sr/.test(r))return'sr';if(/sftp|did not answer/.test(r))return'sftp';return null};      // SFTP 문구에도 'proxy'가 들어 있어 SFTP를 먼저 본다. Proxy를 쓰지 않으면 Proxy 단계는 실패일 수 없다
const tgt=x=>(M.E&&M.E.targets||[]).find(t=>x&&t.id===x.target)||(M.E&&M.E.targets||[])[0]||{kind:'bc'};
const deadline=x=>x&&x.at?x.at+3600*((M.E&&M.E.send_hours)||24):0;
function model(x){
 const S={app:'idle',req:'idle',gate:'idle',proxy:'idle',sftp:'idle',sr:'idle'},G={ar:'idle',rg:'idle',gp:'idle',ps:'idle',ss:'idle'},m={S,G,stop:null,fail:'idle',retry:0,ev:{req:0,dec:0,end:0,fail:0},ph:null};
 if(!x){m.idle=1;for(const k in G)G[k]='tour';return m}
 const now=Date.now()/1e3,dl=deadline(x),open_=dl>now,lv=M.live.rows[x.id];S.app='done';S.req='done';G.ar='done';m.ev.req=1;
 const after=(...ks)=>ks.forEach(k=>{if(S[k]==='idle')S[k]='skip'}),gs=(...ks)=>ks.forEach(k=>{if(G[k]==='idle')G[k]='skip'});
 switch(x.state){
  case'Requested':S.gate='wait';G.rg='flow';break;
  case'Approved':S.gate='done';G.rg='done';m.ev.dec=1;if(open_){S.proxy='ready';G.gp='flow'}else{S.gate='warn';m.gone=1;after('proxy','sftp','sr');gs('gp','ps','ss')}break;
  case'Sending':{S.gate='done';G.rg='done';G.gp='done';m.ev.dec=1;const ph=m.ph=lv?lv.phase:'connect';
   if(ph==='upload'){S.proxy='done';G.ps='prog';S.sftp='cur'}else if(ph==='folder'){S.proxy='done';G.ps='done';S.sftp='cur'}else if(ph==='verify'){S.proxy='done';G.ps='done';S.sftp='cur';G.ss='flow'}else{S.proxy='cur';G.ps='flow';if(ph==='retry')m.fail='warn'}break}
  case'Sent':for(const k in S)S[k]='done';for(const k in G)G[k]='done';S.sr='final';m.ev.dec=1;m.ev.end=1;break;
  case'Failed':{S.gate='done';G.rg='done';G.gp='done';m.ev.dec=1;m.ev.fail=1;m.fail='bad';const w=failWhere(x.result,x);
   if(w==='app')S.app='bad';else if(w==='proxy'){S.proxy='bad';G.ps='bad'}else if(w==='sftp'){S.proxy='done';G.ps='done';S.sftp='bad'}else if(w==='sr'){S.proxy='done';G.ps='done';S.sftp='done';G.ss='bad';S.sr='bad'}else G.ps='bad';
   after('proxy','sftp','sr');gs('ss','ps');m.retry=open_?1:0;break}
  case'Rejected':S.gate='bad';G.rg='done';m.stop='Rejected';m.ev.dec=1;after('proxy','sftp','sr');gs('gp','ps','ss');break;
  default:m.stop=x.state==='Cancelled'?'Cancelled':'Expired';if(x.approver){S.gate='done';G.rg='done';m.ev.dec=1}else{S.gate='skip';G.rg='skip'}after('proxy','sftp','sr');gs('gp','ps','ss');if(x.state==='Expired')S.app='gone'}
 return m}

// ── 아이콘(40×40, 가운데 기준으로 옮겨 쓴다) ──
const IC={
 app:()=>[sv('rect',{x:3,y:7,width:26,height:9,rx:2.2}),sv('rect',{x:3,y:18.5,width:26,height:9,rx:2.2}),sv('circle',{cx:7.5,cy:11.5,r:1.3,class:'xfl'}),sv('circle',{cx:7.5,cy:23,r:1.3,class:'xfl'}),sv('path',{d:'M12 11.5h9M12 23h6'}),
  sv('path',{class:'bgf',d:'M21.5 17.5h9.5l5.5 5.5v13a1.5 1.5 0 0 1-1.5 1.5h-12a1.5 1.5 0 0 1-1.5-1.5z'}),sv('path',{d:'M31 17.5v5.5h5.5'}),sv('path',{class:'ac',d:'M27 21.5h2M27 25h2M27 28.5h2'}),sv('rect',{class:'ac',x:26.2,y:30.5,width:3.6,height:4.2,rx:.8})],
 req:()=>[sv('path',{d:'M9 4.5h14l7.5 7.5v21a2 2 0 0 1-2 2h-19.5a2 2 0 0 1-2-2v-26.5a2 2 0 0 1 2-2z'}),sv('path',{d:'M23 4.5v7.5h7.5'}),sv('path',{d:'M12 17h12M12 21.5h12M12 26h6'}),
  sv('circle',{class:'bgf',cx:30.5,cy:29.5,r:7.5}),sv('circle',{class:'ac',cx:30.5,cy:27.4,r:2.4}),sv('path',{class:'ac',d:'M26.2 34a4.6 4.2 0 0 1 8.6 0'})],
 gate:(m)=>[sv('path',{d:'M20 3.5l13 4.8v9.8c0 8.8-5.8 14.6-13 18-7.2-3.4-13-9.2-13-18v-9.8z'}),sv('path',{class:'ac',d:'M20 8.2l8.6 3.2v6.9c0 6.2-3.9 10.3-8.6 12.8-4.7-2.5-8.6-6.6-8.6-12.8v-6.9z',opacity:.45}),
  m==='bad'?sv('path',{class:'xb',d:'M15.5 14.5l9 9M24.5 14.5l-9 9'}):sv('path',{class:'xck',d:'M14.8 19.2l3.7 3.7 7-7.6'})],
 proxy:()=>[sv('rect',{x:12,y:5,width:16,height:30,rx:2}),sv('path',{d:'M12 12.5h16M12 27.5h16M20 5v7.5M16 27.5v7.5M24 27.5v7.5'}),sv('rect',{class:'bgf xnb',x:12.8,y:13.6,width:14.4,height:12.8}),
  sv('path',{class:'ac',d:'M2.5 20h33'}),sv('path',{class:'ac',d:'M30.5 15.5l5 4.5-5 4.5'}),sv('path',{class:'ac',d:'M2.5 20h3',opacity:.5})],
 sftp:()=>[sv('path',{d:'M11.5 29h17.5a6.3 6.3 0 0 0 .9-12.55 8.8 8.8 0 0 0-17.1-2.3 6.5 6.5 0 0 0-1.3 14.85z'}),sv('path',{class:'ac',d:'M20.2 25.5v-9M16.4 20l3.8-3.8 3.8 3.8'}),
  sv('rect',{class:'bgf',x:25.5,y:27.5,width:10,height:8.5,rx:1.6}),sv('path',{d:'M27.6 27.5v-2.3a2.9 2.9 0 0 1 5.8 0v2.3'}),sv('circle',{cx:30.5,cy:31.6,r:1.1,class:'xfl'}),sv('path',{d:'M8 34.5h13',opacity:.5})],
 sr:()=>[sv('path',{d:'M5 11.5h30v5.5a3 3 0 0 0 0 6v5.5h-30v-5.5a3 3 0 0 0 0-6z'}),sv('path',{d:'M13.5 12.5v15',class:'xdash'}),sv('text',{x:24.5,y:23.6,class:'ict','text-anchor':'middle'},'SR'),sv('path',{class:'ac',d:'M8 6.5h12M8 33.5h18',opacity:.55})],
 fail:()=>[sv('circle',{cx:20,cy:20,r:12}),sv('path',{d:'M15.5 15.5l9 9M24.5 15.5l-9 9'})],
 bell:()=>[sv('path',{d:'M12.5 25.5v-6.5a7.5 7.5 0 0 1 15 0v6.5l2 2.5h-19z'}),sv('path',{d:'M17.5 31a2.6 2.6 0 0 0 5 0'})],
};

// ── 배치: 넓으면 가로 한 줄(6칸), 좁으면 세로 ──
function layout(W){
 if(W>=900){const pl=22,cw=(W-pl*2)/6,cx=i=>pl+cw*(i+.5),y=104,ts=68;
  return{mode:'h',W,H:404,ts,cw,P:['app','req','gate','proxy','sftp','sr'].map((k,i)=>({k,x:cx(i),y})),cap:(n)=>({x:n.x,y:n.y+ts/2+26,a:'middle',w:cw-22}),step:n=>({x:n.x,y:n.y-ts/2-18}),
   fail:{x:(cx(3)+cx(4))/2,y:290,w:Math.min(168,cw*1.05),h:44},stop:{x:cx(2),y0:232,y:272,right:cx(2)+cw/2-12,dir:'h'},retry:{x:(cx(2)+cx(3))/2},lane:{x:pl,y:336,w:W-pl*2,h:60},
   tick:{req:cx(1),dec:cx(2),fail:(cx(3)+cx(4))/2,end:cx(5)}}}
 const ts=58,sx=Math.round(Math.max(150,Math.min(210,W*.27))),ys=[64,170,276,404,546,652],cx0=sx+ts/2+22,P=['app','req','gate','proxy','sftp','sr'].map((k,i)=>({k,x:sx,y:ys[i]}));
 return{mode:'v',W,H:832,ts,cw:W-cx0-14,P,cap:n=>({x:cx0,y:n.y-12,a:'start',w:W-cx0-14}),step:n=>({x:cx0,y:n.y-30}),
  fail:{x:(sx-ts/2-14)/2+2,y:(ys[3]+ys[4])/2,w:Math.min(124,sx-ts/2-30),h:40},stop:{x:sx,y0:ys[2],y:ys[2]-4,right:sx-ts/2-20,dir:'v'},retry:{y:(ys[2]+ys[3])/2+22},lane:{x:14,y:722,w:W-28,h:96},tick:null}}

// ── 그리기 ──
const DEFS=()=>sv('defs',{},
 sv('linearGradient',{id:'xf-gt',x1:0,y1:0,x2:0,y2:1},sv('stop',{offset:0,class:'g-t1'}),sv('stop',{offset:1,class:'g-t2'})),
 sv('linearGradient',{id:'xf-gc',x1:0,y1:0,x2:1,y2:1},sv('stop',{offset:0,class:'g-c1'}),sv('stop',{offset:1,class:'g-c2'})),
 sv('linearGradient',{id:'xf-gk',x1:0,y1:0,x2:1,y2:1},sv('stop',{offset:0,class:'g-k1'}),sv('stop',{offset:1,class:'g-k2'})),
 sv('linearGradient',{id:'xf-gp',x1:0,y1:0,x2:1,y2:0},sv('stop',{offset:0,class:'xg-p1'}),sv('stop',{offset:1,class:'xg-p2'})),
 sv('linearGradient',{id:'xf-gpv',x1:0,y1:0,x2:0,y2:1},sv('stop',{offset:0,class:'xg-p1'}),sv('stop',{offset:1,class:'xg-p2'})),
 sv('radialGradient',{id:'xf-gl',cx:.5,cy:.5,r:.5},sv('stop',{offset:0,class:'g-l1'}),sv('stop',{offset:1,class:'g-l2'})),
 sv('pattern',{id:'xf-dots',width:18,height:18,patternUnits:'userSpaceOnUse'},sv('circle',{cx:1.5,cy:1.5,r:1,class:'dot'})),
 sv('filter',{id:'xf-blur',x:'-60%',y:'-60%',width:'220%',height:'220%'},sv('feGaussianBlur',{stdDeviation:9})),
 sv('filter',{id:'xf-sh',x:'-30%',y:'-30%',width:'160%',height:'170%'},sv('feDropShadow',{dx:0,dy:3,stdDeviation:4,class:'shc'})),
 ...['idle','done','flow','bad','warn','tour','skip','prog'].map(c=>sv('marker',{id:'xf-a-'+c,viewBox:'0 0 10 10',refX:8.2,refY:5,markerWidth:7,markerHeight:7,orient:'auto-start-reverse',markerUnits:'userSpaceOnUse'},sv('path',{d:'M1 1.2L8.6 5 1 8.8z',class:'xah ah-'+c}))));

function fit(t,w){if(!w||!t.getComputedTextLength)return t;for(const z of t.querySelectorAll('title'))z.remove();let s=t.textContent,n;try{n=t.getComputedTextLength()}catch{return t}if(!n||n<=w)return t;t.append(sv('title',{},s));const tn=t.firstChild;while(s.length>2&&t.getComputedTextLength()>w){s=s.slice(0,-1);tn.data=s.trimEnd()+'…'}return t}
const tx=(g,x,y,s,cls,a='middle',w)=>{if(s==null||s==='')return null;const t=sv('text',{x,y,class:cls,'text-anchor':a},String(s));g.append(t);fit(t,w);return t};

function tile(g,n,st,lyo,m){
 const s=lyo.ts,h=s/2,c=sv('g',{class:'nd st-'+st,transform:`translate(${n.x},${n.y})`});
 if(['cur','wait','ready','final','warn'].includes(st))c.append(sv('rect',{class:'halo',x:-h-10,y:-h-10,width:s+20,height:s+20,rx:22,filter:'url(#xf-blur)'}));
 c.append(sv('rect',{class:'xtl',x:-h,y:-h,width:s,height:s,rx:15,filter:'url(#xf-sh)'}),sv('rect',{class:'xtl-in',x:-h+1.5,y:-h+1.5,width:s-3,height:s-3,rx:13.5}));
 if(['cur','ready','wait','final'].includes(st))c.append(sv('rect',{class:'xring',x:-h-6,y:-h-6,width:s+12,height:s+12,rx:19}));
 const ic=sv('g',{class:'xic',transform:`translate(-20,-20) scale(1)`},IC[n.k](st));if(s<64)ic.setAttribute('transform','translate(-17.4,-17.4) scale(.87)');c.append(ic);
 const b=(cls,kids)=>c.append(sv('g',{class:'bdg '+cls,transform:`translate(${h-3},${-h+3})`},sv('circle',{r:10.5}),kids));
 if(st==='done'||st==='final')b('b-ok',sv('path',{d:'M-4.6 .2l3 3 6-6.2'}));
 else if(st==='bad')b('b-bad',sv('path',{d:'M-3.8-3.8l7.6 7.6M3.8-3.8l-7.6 7.6'}));
 else if(st==='wait'||st==='warn')b('b-warn',[sv('circle',{r:5.6,class:'clk'}),sv('path',{d:'M0-3v3.2l2.2 1.4'})]);
 else if(st==='gone')b('b-gone',sv('path',{d:'M-4 0h8'}));
 g.append(c);return c}

function seg(g,pts,st,lbl,lbls,o={}){
 const d='M'+pts.map(p=>p.join(' ')).join(' L'),c=sv('g',{class:'sg sg-'+st});
 if(st==='prog'){c.append(sv('path',{d,class:'trk'}));const f=sv('path',{d,class:'pf'+(o.v?' pv':''),pathLength:1000,'stroke-dasharray':'0 1000'});const sh=sv('path',{d,class:'psh',pathLength:1000,'stroke-dasharray':'0 1000'});const[a,b]=[pts[0],pts[pts.length-1]],v=a[0]===b[0],len=Math.hypot(b[0]-a[0],b[1]-a[1]),r=v?sv('rect',{x:a[0]-7,y:a[1]-7,width:14,height:0}):sv('rect',{x:a[0]-7,y:a[1]-7,width:0,height:14});
  c.append(f,sh,sv('clipPath',{id:'xf-pc'},r),sv('path',{d,class:'xpk','clip-path':'url(#xf-pc)'}));M.ref.pf=[f,sh];M.ref.pc={r,len,v}}
 else{if(st==='flow'||st==='tour')c.append(sv('path',{d,class:'under'}));c.append(sv('path',{d,class:'ln','marker-end':o.noarrow?null:`url(#xf-a-${st})`}))}
 g.append(c);if(lbl&&lbls)tx(g,lbls[0],lbls[1],lbl,'sgl'+(o.la==='start'?' sgl-s':''),o.la||'middle',o.lw);return c}

function draw(force){
 if(!M.svg||!M.hero.isConnected)return;const W=Math.round(M.wrap.clientWidth);if(W<200)return;const x=cur(),m=model(x),lyo=layout(W),sig=JSON.stringify([W,x&&[x.id,x.state,x.approver,x.at,x.result,x.sends],m,M.proxy,KO?1:0]);
 if(!force&&sig===M.sig){tick();return}M.sig=sig;M.ref={};const g=sv('g'),S=M.svg;S.setAttribute('width',W);S.setAttribute('height',lyo.H);S.setAttribute('viewBox',`0 0 ${W} ${lyo.H}`);
 S.replaceChildren(DEFS(),sv('rect',{class:'bgdots',x:0,y:0,width:W,height:lyo.H,fill:'url(#xf-dots)'}),g);
 const P=Object.fromEntries(lyo.P.map(n=>[n.k,n])),h=lyo.ts/2,t=tgt(x),kind=t.kind||'bc',V=lyo.mode==='v',gap=8;
 // 이음선
 const SG=[['ar','app','req','zip · SHA-256'],['rg','req','gate','SR · reason'],['gp','gate','proxy','Approved'],['ps','proxy','sftp','SFTP · TCP 22'],['ss','sftp','sr','SR folder']];
 for(const[k,a,b,l]of SG){const A=P[a],B=P[b],st=m.G[k];
  if(!V)seg(g,[[A.x+h+gap,A.y],[B.x-h-gap-(st==='prog'?0:2),B.y]],st,st==='prog'?null:L(l),[(A.x+B.x)/2,A.y-11],{lw:B.x-A.x-lyo.ts-14});
  else seg(g,[[A.x,A.y+h+gap],[B.x,B.y-h-gap-(st==='prog'?0:2)]],st,st==='prog'?null:L(l),[A.x+12,(A.y+B.y)/2+ (k==='ps'?-14:4)],{la:'start',lw:lyo.cw+20,v:1})}
 // 실패 → 다시 보내기
 const f=lyo.fail,fs=m.fail,FG=sv('g',{class:'fl-g st-'+(fs==='idle'?(m.idle?'tour':'idle'):fs)+(m.S.proxy==='skip'&&fs==='idle'?' st-skip':'')});
 if(!V){const pm=(P.proxy.x+P.sftp.x)/2;FG.append(sv('path',{class:'br',d:`M${pm} ${P.proxy.y+6} V${f.y-f.h/2-4}`,'marker-end':'url(#xf-a-'+(fs==='bad'?'bad':fs==='warn'?'warn':'idle')+')'}));
  FG.append(sv('path',{class:'rt'+(m.retry?' xon':''),d:`M${f.x-f.w/2-4} ${f.y} H${lyo.retry.x} V${P.gate.y+10}`,'marker-end':'url(#xf-a-'+(m.retry?'flow':'idle')+')'}));
  tx(FG,lyo.retry.x+8,f.y-7,L('Send again'),'rtl'+(m.retry?' xon':''),'start',f.x-f.w/2-lyo.retry.x-16)}
 else{FG.append(sv('path',{class:'br',d:`M${P.proxy.x-6} ${f.y} H${f.x+f.w/2+5}`,'marker-end':'url(#xf-a-'+(fs==='bad'?'bad':fs==='warn'?'warn':'idle')+')'}));
  FG.append(sv('path',{class:'rt'+(m.retry?' xon':''),d:`M${f.x} ${f.y-f.h/2-4} V${lyo.retry.y} H${P.gate.x-8}`,'marker-end':'url(#xf-a-'+(m.retry?'flow':'idle')+')'}));
  tx(FG,f.x+6,lyo.retry.y-6,L('Send again'),'rtl'+(m.retry?' xon':''),'start',P.gate.x-f.x-20)}
 const fb=sv('g',{transform:`translate(${f.x},${f.y})`});fb.append(sv('rect',{class:'fbx',x:-f.w/2,y:-f.h/2,width:f.w,height:f.h,rx:f.h/2}));
 const fic=sv('g',{class:'fic',transform:`translate(${-f.w/2+8},${-11}) scale(.55)`},IC.fail());fb.append(fic);FG.append(fb);g.append(FG);
 tx(FG,f.x-f.w/2+34,f.y+4.5,L('Failed'),'fbt','start',f.w-42);
 tx(FG,f.x,f.y+f.h/2+16,m.fail==='warn'?L('Connection lost. Retrying'):L('Retries 3 times per send'),'fbs','middle',Math.min(f.w+40,2*f.x-6));
 // 승인에서 멈춤: 반려 · 취소 · 만료
 const SP=sv('g',{class:'xstp'+(m.stop?' xon':'')+(m.idle?' tour':'')});const names=['Rejected','Cancelled','Expired'],ch=24,cg=6;
 const wd=names.map(n=>Math.max(64,L(n).length*(KO?12.5:6.9)+30));
 if(!V){const tot=wd.reduce((a,b)=>a+b,0)+cg*2;let x0=lyo.stop.right-tot;const cs=[];for(const w of wd){cs.push(x0+w/2);x0+=w+cg}
  SP.append(sv('path',{class:'bus',d:`M${P.gate.x} ${lyo.stop.y0} V${lyo.stop.y-10} M${cs[0]} ${lyo.stop.y-10} H${cs[2]} ${cs.map(c=>`M${c} ${lyo.stop.y-10} V${lyo.stop.y-1}`).join(' ')}`}),sv('path',{class:'dia',d:`M${P.gate.x} ${lyo.stop.y0-5} l4 4 -4 4 -4 -4z`}));
  names.forEach((n,i)=>chip(SP,cs[i],lyo.stop.y+ch/2,wd[i],ch,n,m.stop===n))}
 else{const xr=lyo.stop.right,ys=[-30,0,30].map(d=>lyo.stop.y+d),wm=Math.max(...wd),cx_=xr-12-wm/2;
  SP.append(sv('path',{class:'bus',d:`M${P.gate.x-h-6} ${lyo.stop.y} H${xr} M${xr} ${ys[0]} V${ys[2]} ${ys.map(y=>`M${xr} ${y} H${cx_+wm/2+1}`).join(' ')}`}));
  names.forEach((n,i)=>chip(SP,cx_,ys[i],wm,ch,n,m.stop===n))}
 g.append(SP);
 // 단계 상자 · 글
 const STEP=['Bundle','Request','Approve','Proxy','Upload','Delivered'],D=details(x,m,t,kind);
 lyo.P.forEach((n,i)=>{const st=m.S[n.k]==='idle'&&m.idle?'tour':m.S[n.k];tile(g,n,st,lyo,m);const c=lyo.cap(n),s=lyo.step(n),cg_=sv('g',{class:'cap st-'+st});
  tx(cg_,s.x,s.y,`${i+1} · ${KO?L(STEP[i]):L(STEP[i]).toUpperCase()}`,'stp-l',c.a,c.w);
  const d=D[n.k];tx(cg_,c.x,c.y,d[0],'ct',c.a,c.w);tx(cg_,c.x,c.y+(V?16:18),d[1],'cs',c.a,c.w);const z=tx(cg_,c.x,c.y+(V?33:37),d[2],'cd'+(d[4]?' '+d[4]:''),c.a,c.w);tx(cg_,c.x,c.y+(V?49:54),d[3],'cd2',c.a,c.w);if(n.k==='sftp'){M.ref.sd1=z;M.ref.sd2=cg_.lastChild&&cg_.lastChild!==z?cg_.lastChild:null;M.ref.sw=c.w}g.append(cg_)});
 // 알림 · 감사 줄
 lane(g,lyo,m,x);
 if(m.G.ps==='prog'){const A=P.proxy,B=P.sftp;M.ref.pl=V?tx(g,A.x+16,(A.y+B.y)/2+2,' ','xpgl','start',lyo.cw):tx(g,(A.x+B.x)/2,A.y-13,' ','xpgl','middle',B.x-A.x-lyo.ts);M.ref.pr=V?tx(g,A.x+16,(A.y+B.y)/2+19,' ','xpgr','start',lyo.cw):tx(g,(A.x+B.x)/2,A.y+22,' ','xpgr','middle',B.x-A.x-lyo.ts);M.ref.pw=V?lyo.cw:B.x-A.x-lyo.ts-6}
 tick()}

function chip(g,x,y,w,h,n,on){const c=sv('g',{class:'chp c-'+n.toLowerCase()+(on?' xon':''),transform:`translate(${x},${y})`});c.append(sv('rect',{x:-w/2,y:-h/2,width:w,height:h,rx:h/2}),sv('circle',{cx:-w/2+12,cy:0,r:3.6,class:'cdot'}));const t=sv('text',{x:-w/2+22,y:4,class:'chl'},L(n));c.append(t);g.append(c)}

function lane(g,lyo,m,x){const l=lyo.lane,G_=sv('g',{class:'lane'});G_.append(sv('rect',{class:'lbx',x:l.x,y:l.y,width:l.w,height:l.h,rx:10}));
 const bi=sv('g',{class:'lic',transform:`translate(${l.x+10},${l.y+5}) scale(.5)`},IC.bell());G_.append(bi);
 tx(G_,l.x+34,l.y+17,L('Notify and audit').toUpperCase(),'lt','start',220);const tw=tx(G_,l.x+l.w-12,l.y+17,L('Mail · Webhook · Audit log'),'ls','end',l.w/2-40);
 const E_=[['req','Approvers notified',m.ev.req,'ok'],['dec',x&&x.state==='Rejected'?'Requester notified':'Requester notified',m.ev.dec,x&&x.state==='Rejected'?'bad':'ok'],['fail','Failure notified',m.ev.fail,'bad'],['end','Requester and approver notified',m.ev.end,'ok']];
 if(lyo.tick){const ry=l.y+33,xs=E_.map(e=>lyo.tick[e[0]]);G_.append(sv('path',{class:'rail',d:`M${l.x+16} ${ry} H${l.x+l.w-16}`}));
  E_.forEach((e,i)=>{const on=e[2]&&!m.idle,cx=xs[i];G_.append(sv('circle',{class:'tk'+(on?' xon xt-'+e[3]:'')+(m.idle?' tour':''),cx,cy:ry,r:on?5.5:4.5}));if(on)G_.append(sv('circle',{class:'tkr xt-'+e[3],cx,cy:ry,r:9}));tx(G_,cx,ry+17,L(e[1]),'tkl'+(on?' xon':''),'middle',(i===2||i===3?Math.min(lyo.cw*1.4,240):lyo.cw-14))})}
 else{const cw=(l.w-28)/2;E_.forEach((e,i)=>{const on=e[2]&&!m.idle,cx=l.x+14+(i%2)*cw,cy=l.y+44+Math.floor(i/2)*26;G_.append(sv('circle',{class:'tk'+(on?' xon xt-'+e[3]:''),cx:cx+6,cy,r:on?5.5:4.5}));tx(G_,cx+18,cy+4,L(e[1]),'tkl'+(on?' xon':''),'start',cw-26)})}
 g.append(G_)}

// 단계별 글: [제목, 보조, 선택한 요청의 값, 둘째 값, 색 class]
function details(x,m,t,kind){
 const px={http:L('HTTP CONNECT'),socks5:L('SOCKS5'),none:L('No proxy (direct)')}[M.proxy]||'HTTP CONNECT · SOCKS5',host=HOST[kind]?HOST[kind]+':22':((((M.E&&M.E.targets)||[]).find(z=>x&&z.id===x.target)||{}).name||L('Not set')),srv=L('SFTP server');
 const dst=dpath(x,kind),lv=x&&M.live.rows[x.id];
 const D={app:[L('Lynceus appliance'),L('Collected data in one zip')],req:[L('Export request'),L('SR number and reason')],gate:[L('Approval'),L('Another user approves')],proxy:[L('Customer proxy'),px],sftp:['Broadcom '+srv,host],sr:[L('Broadcom SR'),kind==='bc'?'files_from_customer':L('SR folder')]};
 if(kind==='sftp')D.sr=[L('SR folder'),L('Folder named after the SR number')];
 if(!x){const hs=(M.E&&M.E.send_hours)||24;D.app.push('','');D.req.push('','');D.gate.push(F('Send within {1} h of approval',hs),'');D.proxy.push('','');D.sftp.push('','');D.sr.push('','');return D}
 D.app.push(fbytes(x.size),x.state==='Expired'?L('Bundle deleted'):'SHA-256 '+(x.sha||'').slice(0,10)+'…',m.S.app==='bad'?'xt-bad':'');
 D.req.push(x.who+' · '+tm(x.t),'SR '+x.sr);
 const dl=deadline(x),left=dl-Date.now()/1e3;
 if(x.state==='Requested')D.gate.push(L('Waiting for an approver'),'','xt-warn');
 else if(x.state==='Rejected')D.gate.push(F('Rejected by {1}',x.approver),tm(x.at),'xt-bad');
 else if(x.approver&&x.at)D.gate.push(x.approver+' · '+tm(x.at),['Approved','Failed','Sent'].includes(x.state)?(left>0?L('Send until')+' '+tm(dl):L('Approval expired')):'',m.gone?'xt-warn':'');
 else D.gate.push(L('Not decided yet'),'');
 const ph={queued:'Starting',check:'Checking the bundle SHA-256',connect:'Connecting through the proxy',folder:'Finding the SR folder',upload:'Uploading',verify:'Checking the size on the server',retry:'Connection lost. Retrying'};
 if(x.state==='Sending'){const p=lv?lv.phase:'connect';if(['queued','check','connect','retry'].includes(p))D.proxy.push(L(M.proxy==='none'&&p==='connect'?'Connecting':ph[p]),'','xt-ac');else D.proxy.push(L('Done'),'');
  D.sftp.push(['folder','upload','verify'].includes(p)?L(p==='upload'&&lv&&lv.pct>=100?'Finishing':ph[p]):'',p==='upload'&&lv?F('{1} of {2}',fbytes(lv.n),fbytes(lv.m)):'','xt-ac');D.sr.push(dst,'')}
 else if(x.state==='Sent'){D.proxy.push(L('Done'),'');D.sftp.push(L('Uploaded'),tm(x.sent));D.sr.push(dst,(x.sends>1?F('Sent {1} times',x.sends)+' · ':'')+tm(x.sent),'xt-ok')}
 else if(x.state==='Failed'){const w=failWhere(x.result,x);D.proxy.push(w==='proxy'?L('Failed'):'','',w==='proxy'?'xt-bad':'');D.sftp.push(w==='sftp'?L('Failed'):'','',w==='sftp'?'xt-bad':'');D.sr.push(w==='sr'?L('Failed'):dst,'',w==='sr'?'xt-bad':'')}
 else if(x.state==='Approved'){D.proxy.push(m.gone?'':tgt(x).auth==='ask'?L('Waiting for the SFTP password'):L('Ready to send'),'',m.gone?'':'xt-ac');D.sftp.push('','');D.sr.push(dst,'')}
 else{const n=m.stop?L('Not sent'):'';D.proxy.push(n,'');D.sftp.push('','');D.sr.push(m.stop?'':dst,'')}
 return D}
function dpath(x,kind){if(!x)return'';if(x.state==='Sent'&&x.result){const r=x.result.match(/ to \S+?:(\/\S*?),/);if(r)return r[1]}const lv=M.live.rows[x.id];if(lv&&lv.dest)return lv.dest;return kind==='bc'?`/${x.sr}/files_from_customer`:kind==='fed'?`/${x.sr}`:`…/${x.sr}`}

// ── 1초마다 바뀌는 값(진행 · 남은 시간) ──
const V_=()=>M.svg&&+M.svg.getAttribute('width')<900,set=(t,s,w)=>{if(!t)return;t.textContent=s;w=w||M.ref.pw;if(w)fit(t,w)};
function tick(){const x=cur();if(!x)return;const lv=M.live.rows[x.id];
 if(M.ref.pf&&lv){const p=Math.max(0,Math.min(100,lv.pct||0));for(const e of M.ref.pf)e.setAttribute('stroke-dasharray',`${p*10} 1000`);if(M.ref.pc){const q=M.ref.pc;q.r.setAttribute(q.v?'height':'width',Math.max(0,q.len*p/100+7))}set(M.ref.pl,p.toFixed(p<10?1:0)+'%');set(M.ref.pr,(V_()?[mbps(lv.rate),lv.eta!=null&&p<100?F('about {1} left',dur(lv.eta)):'']:[mbps(lv.rate)]).filter(Boolean).join(' · ')||(p>=100?L('Finishing'):' '));set(M.ref.sd2,F('{1} of {2}',fbytes(lv.n),fbytes(lv.m))+(lv.eta!=null&&p<100&&!V_()?' · '+dur(lv.eta):''),M.ref.sw);if(M.ref.sd1)set(M.ref.sd1,L(p>=100?'Finishing':'Uploading'),M.ref.sw)}
 const pb=M.det&&M.det.querySelector('.xf-pbar i'),pn=M.det&&M.det.querySelector('.xf-pn');if(pb&&lv){pb.style.width=Math.min(100,lv.pct||0)+'%';pn.replaceChildren(...pnums(lv).filter(Boolean))}
 const cd=M.det&&M.det.querySelector('.xf-cd');if(cd){const l=deadline(x)-Date.now()/1e3;cd.textContent=l>0?tm(deadline(x))+' · '+dur(l)+' '+L('left'):L('Approval expired');cd.className='xf-cd '+(l>0?l<3600?'xt-warn':'':'xt-bad')}}
function pnums(lv){const p=Math.min(100,lv.pct||0);return[$('b',{class:'xf-pp'},p.toFixed(1)+'%'),$('span',F('{1} of {2}',fbytes(lv.n),fbytes(lv.m))),lv.rate?$('span',mbps(lv.rate)):null,lv.eta!=null&&p<100?$('span',F('about {1} left',dur(lv.eta))):p>=100?$('span',L('Finishing')):null,lv.try>1?$('span',{class:'xt-warn'},F('Attempt {1} of 3',lv.try)):null]}

// ── 아래 설명 칸(HTML) ──
function detail(){const x=cur(),d=M.det;if(!d)return;const R=(M.E&&M.E.rows)||[];
 if(!x){d.replaceChildren($('div',{class:'xf-how'},...[['1','Files are zipped with a file list and SHA-256. Device logins are never included.'],['2','An operator enters the 8-digit SR number and the reason.'],['3','Another user marked as approver checks the files and approves or rejects.'],['4','Lynceus uploads through the customer proxy to the SR folder on the Broadcom SFTP server.'],['5','Mail and webhook at each step, all recorded in the audit log.']].map(([n,s])=>$('div',{class:'xf-hw'},$('i',n),$('span',L(s))))));return}
 const t=tgt(x),kind=t.kind||'bc',lv=M.live.rows[x.id],i=R.findIndex(r=>r.id===x.id),dl=deadline(x),ST={Requested:'warn',Approved:'info',Rejected:'bad',Sending:'info',Sent:'ok',Failed:'bad',Cancelled:'unk',Expired:'unk'};
 const fact=(k,v,cls)=>v==null||v===''?null:$('div',{class:'xf-f'},$('label',L(k)),$('div',{class:cls||''},v));
 const host=HOST[kind]?HOST[kind]+':22':t.name;
 d.replaceChildren(...[$('div',{class:'xf-hd'},$('span',{class:'xf-sr'},'SR '+x.sr),badge(ST[x.state]||'unk',x.state),$('span',{class:'xf-fn',title:x.name},x.name),$('span',{class:'grow'}),R.length>1?$('span',{class:'xf-nav'},$('button',{class:'s xf-pv','aria-label':'Previous',title:'Previous',disabled:i<=0,onclick:()=>select(R[i-1].id)},'‹'),$('span',{class:'mut'},F('Request {1} of {2}',i+1,R.length)),$('button',{class:'s xf-nx','aria-label':'Next',title:'Next',disabled:i>=R.length-1,onclick:()=>select(R[i+1].id)},'›')):null),
  x.state==='Sending'?$('div',{class:'xf-prog'},$('div',{class:'xf-pbar'+(lv?'':' wait')},$('i',{style:'width:'+(lv?Math.min(100,lv.pct||0):0)+'%'})),$('div',{class:'xf-pn'},...(lv?pnums(lv).filter(Boolean):[$('span',L('Connecting'))]))):null,
  $('div',{class:'xf-facts'},fact('Requested',x.who+' · '+new Date(x.t*1e3).toLocaleString('sv-SE').slice(0,16)),
   fact(x.state==='Rejected'?'Rejected by':'Approved by',x.approver?x.approver+(x.at?' · '+new Date(x.at*1e3).toLocaleString('sv-SE').slice(0,16):''):x.state==='Requested'?L('Waiting for an approver'):null,x.state==='Rejected'?'xt-bad':''),
   ['Approved','Failed','Sent','Sending'].includes(x.state)&&dl?$('div',{class:'xf-f'},$('label',L('Send until')),$('div',{class:'xf-cd'})):null,
   fact('Destination',$('span',$('b',host),$('code',{class:'xf-path'},dpath(x,kind)))),fact('Through',{http:'HTTP CONNECT proxy',socks5:'SOCKS5 proxy',none:L('No proxy (direct)')}[M.proxy]||''),
   fact('File',fbytes(x.size)+' · SHA-256 '+(x.sha||'').slice(0,16)+'…'),x.sent?fact('Sent',new Date(x.sent*1e3).toLocaleString('sv-SE').slice(0,16)+(x.sends>1?' · '+F('Sent {1} times',x.sends):'')):null,
   fact('Reason',x.reason),x.note?fact(x.state==='Rejected'?'Rejection reason':'Note',x.note):null),
  x.result&&x.state!=='Sending'?$('div',{class:'xf-res'+(x.state==='Failed'?' xf-rbad':'')},$('label',L(x.state==='Failed'?'Failure reason':'Upload result')),$('div',x.result)):null,
  x.state==='Expired'?$('p',{class:'mut xf-foot'},F('Bundles are deleted {1} days after the request',(M.E&&M.E.keep_days)||7)):null].filter(Boolean));
 tick()}

// ── 선택 ──
const cur=()=>{const R=(M.E&&M.E.rows)||[];return R.find(r=>r.id===M.sel)||null};
function pick(){const R=(M.E&&M.E.rows)||[];if(M.sel&&R.some(r=>r.id===M.sel))return;const a=R.filter(r=>ACTIVE.includes(r.state));M.sel=(a.find(r=>r.state==='Sending')||a[0]||R[0]||{}).id||null}
function select(id){M.sel=id;mark();detail();draw();poll()}
function mark(){const T_=M.ctx&&M.ctx.table;if(!T_)return;for(const tr of T_.querySelectorAll('tbody tr')){const z=tr.querySelector('[data-xid]'),on=!!z&&z.dataset.xid===M.sel;tr.classList.toggle('xf-on',on);if(z){tr.classList.add('xf-row');if(!tr.title)tr.title=T('Click a row to show it in the flow')}}}

// ── 전송 진행 읽기(전송 중일 때만 1초마다, 화면이 숨겨지면 쉼) ──
async function poll(force){const R=(M.E&&M.E.rows)||[],sending=R.filter(r=>r.state==='Sending').map(r=>r.id);if(!force&&!sending.length&&!Object.keys(M.live.rows).length&&M.proxy)return;
 if(document.hidden||M.busy)return;M.busy=1;try{let j;try{j=await api('/api/export/live');M.live_.classList.remove('xf-off');M.live_.lastChild.textContent=L('Live')}catch(e){M.live_.classList.add('xf-off');M.live_.lastChild.textContent=L('Reconnecting');throw e}M.proxy=j.proxy;M.live=j;M.polled=Date.now();
  const ids=Object.keys(j.rows||{}),gone=sending.filter(i=>!ids.includes(i)),fresh=ids.filter(i=>!sending.includes(i));
  if((gone.length||fresh.length)&&Date.now()-M.rl>2500&&M.ctx&&M.ctx.reload){M.rl=Date.now();M.ctx.reload();return}
  draw();if(cur()&&cur().state==='Sending')detail();for(const i of sending){const z=M.ctx&&M.ctx.table&&M.ctx.table.querySelector(`[data-xid="${CSS.escape(i)}"] .xf-pill`),r=R.find(q=>q.id===i);if(z&&r)z.replaceWith(EXPFLOW.pill(r,M.E));const pc=M.ctx&&M.ctx.table&&M.ctx.table.querySelector(`[data-xid="${CSS.escape(i)}"] .xf-pct`),lv=(j.rows||{})[i];if(pc&&lv)pc.textContent=Math.round(lv.pct)+'%'}}catch(e){}finally{M.busy=0}}
function alive(){return M.ctx&&typeof LG==='object'&&LG.has(M.ctx.g)&&page==='exp'&&M.hero&&M.hero.isConnected}
function loop(){clearInterval(M.tm);M.tm=setInterval(()=>{if(!alive()){clearInterval(M.tm);M.tm=null;return}if(document.hidden)return;const R=(M.E&&M.E.rows)||[];if(R.some(r=>r.state==='Sending'))poll();else tick()},1000)}
document.addEventListener('visibilitychange',()=>{if(!document.hidden&&alive())poll()});

// ── 그림 판(한 번 만들고 다시 그릴 때마다 같은 자리에 둔다) ──
function hero(){if(M.hero)return M.hero;M.svg=sv('svg',{class:'xf-svg',role:'img','aria-label':'Export flow'});M.wrap=$('div',{class:'xf-cv'},M.svg);M.det=$('div',{class:'xf-det'});
 M.lg=$('div',{class:'xf-lg'},$('span',{class:'lg-done'},$('i'),L('Done')),$('span',{class:'lg-now'},$('i'),L('Current step')),$('span',{class:'lg-wait'},$('i'),L('Waiting for a person')),$('span',{class:'lg-bad'},$('i'),L('Stopped or failed')));
 M.ttl=$('h2',{class:'xf-h'},L('Export flow'));M.sub=$('p',{class:'xf-sub'});M.live_=$('span',{class:'xf-live',hidden:true},$('i'),L('Live'));
 M.hero=$('div',{class:'card xf'},$('div',{class:'xf-top'},$('div',M.ttl,M.sub),$('span',{class:'grow'}),M.live_,M.lg),M.wrap,M.det);
 M.ro=new ResizeObserver(()=>{const w=Math.round(M.wrap.clientWidth);if(w!==M.W){M.W=w;draw(true)}});M.ro.observe(M.wrap);return M.hero}

window.EXPFLOW={
 prefer(id){M.sel=id;M.scroll=1},      // 새로 만든 요청을 다음 그리기에서 고르고 흐름 그림으로 올린다
 pill(x,E){const m=(M.E=E,model(x)),k=['req','gate','proxy','sftp','sr'],c=s=>s==='done'||s==='final'?'pd-d':s==='bad'?'pd-b':['cur','wait','ready','warn'].includes(s)?'pd-c':s==='skip'||s==='gone'?'pd-s':'pd-i';
  return $('span',{class:'xf-pill','aria-hidden':'true'},...k.map((z,i)=>[i?$('b',{class:'xf-pl'+(c(m.S[z])==='pd-d'?' pd-d':'')}):null,$('i',{class:'xf-pd '+c(m.S[z])})]))},
 mount(d,E,ctx){M.E=E;M.ctx=ctx;const H=hero(),first=[...d.children].find(c=>c.classList&&c.classList.contains('card'));if(first)first.after(H);else d.prepend(H);
  pick();const R=E.rows||[];M.sub.textContent=R.length?L('Select a request in the list below to see where it is now.'):L('No export requests yet. This is how a request travels to Broadcom Support.');M.ttl.textContent=R.length?L('Export flow'):L('Export flow')+' · '+L('How it works');
  M.live_.hidden=!R.some(r=>r.state==='Sending');H.classList.toggle('xf-empty',!R.length);
  const T_=ctx.table;if(T_&&!T_._xf){T_._xf=1;T_.addEventListener('click',e=>{if(e.target.closest('button,a,input,select,textarea,label,.rz,th'))return;const tr=e.target.closest('tbody tr'),z=tr&&tr.querySelector('[data-xid]');if(z)select(z.dataset.xid)});new MutationObserver(()=>{clearTimeout(T_._xm);T_._xm=setTimeout(mark,30)}).observe(T_,{childList:true,subtree:true})}
  mark();M.sig='';M.W=Math.round(M.wrap.clientWidth);detail();draw(true);poll(!M.proxy||R.some(r=>r.state==='Sending'));if(!M.tm)loop();if(M.scroll){M.scroll=0;requestAnimationFrame(()=>H.scrollIntoView({block:'start',behavior:'smooth'}))}}};
})();
