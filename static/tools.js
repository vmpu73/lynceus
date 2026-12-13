// ── 도구(Tools) 메뉴 v2: 증상별 길잡이 · TEP MTU(경로 MTU · 역방향 · 메시 그림) · Drop Reasons · Event Timeline · Control Plane and Clock
// app.js의 공용 함수($ · T · api · devBox · table · result · svg · sv · sumBar · badge · P · go)를 그대로 쓴다. 모든 도구는 읽기 전용이며 장비 부하 상한이 서버에 있다(app/tools2.py).
(()=>{
Object.assign(I,{tools:'M4 5h7v6H4zM13 5h7v6h-7zM4 13h7v6H4zM15.5 13v6M13 16h5.5',drops:'M12 3.5c3 4 5.5 7 5.5 10a5.5 5.5 0 0 1-11 0c0-3 2.5-6 5.5-10zM9.5 14.5h5',evt:'M3.5 6h17M3.5 12h17M3.5 18h17M7 4v4M14 10v4M10 16v4M17 16v4',clk:'M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM12 7v5l3.5 2',devapi:'M8 7l-4.5 5L8 17M16 7l4.5 5L16 17M13.5 5l-3 14'});
Object.assign(AUA,{'test.drops':'Read drop reasons (host capture or Edge counters)','test.timeline':'Read the event timeline','test.clock':'Read control plane and clock state'});
// 도구 설명: 쓰임 한 줄 · 언제 · 읽는 곳 · 부하 상한(모두 읽기 전용)
const M={
 tool:['TEP MTU Test','Finds the largest packet that crosses between TEPs with DF set, in both directions.','Only large transfers fail, HTTPS or file copies hang, or the physical MTU changed.','ESX vmkping ++netstack=vxlan -d -s · Edge ping … dfbit enable vrfid (tunnel VRF)','Up to 400 TEP pairs per run, 60 when finding the path MTU, 20 Edge pairs in the reverse direction'],
 drops:['Drop Reasons','Shows why packets were dropped: on a host, uplink, VMkernel port or vNIC packet by packet with the reason, and on an Edge, gateway, interface or physical port from its drop counters. DFW drops are shown by rule.','Packets disappear, VLAN or MTU mismatch is suspected, a DFW rule may block traffic, or a port shows drops.','ESX pktcap-uw --capture Drop (--uplink · --vmk · --switchport) · vsish · vsipioctl getfilterstat · getrules -s · NSX rule search and statistics API · Edge get logical-router interfaces stats · get physical-port stats verbose · get firewall interface stats','At most 30 s and 200 packets per run, stopped on the host by timeout; Edge counters are read twice'],
 evt:['Event Timeline','Puts Edge HA, BGP, BFD, NSX alarms, transport node and vCenter events of Edges, Gateways, hosts, NSX Manager and vCenter on one time axis.','An outage was short or intermittent and you need to know what changed first.','Edge HA and Edge cluster history · get bgp neighbor summary · get bfd-sessions · NSX API alarms, transport node status, configuration search · vCenter events','Up to 16 objects and 10 Edges, read only'],
 clk:['Control Plane and Clock','Checks clock skew, NTP, controller and manager connections and certificate expiry.','Configuration is not applied, hosts show controller down, logins or certificates fail, or log times do not line up.','NSX API node status · NTP service · trust-management certificates · Edge get clock / get controller / get managers · ESX ntpq, nsxcli','Up to 20 devices, read only'],
 cap:['Packet Capture','Captures packets at points along the path on Edges and hosts.','A diagnosis needs proof that packets reach or leave a point.','ESX pktcap-uw · Edge start capture','Time and packet limits per capture point'],
 pk:['Packet Analyzer','Opens saved captures with filters, flows and expert findings.','After a capture, to find retransmissions, resets, zero window and slow responses.','Saved capture files on this appliance','Reads files only'],
 tail:['Live Logs','Streams device logs live with a time histogram and filters.','An error appears intermittently and you want to see it as it happens.','NSX API node logs · Edge and ESX log files over SSH','Polling interval shown in the legend'],
 dcmd:['Device Commands','Runs read-only commands on several Edges and hosts side by side.','To compare the same command output across devices.','Edge NSX CLI · edge-appctl · ESX shell (read-only list)','Commands are checked against the read-only list'],
 devapi:['Device API','Calls read-only REST APIs of NSX Manager, Edges, vCenter and hosts.','When a value is not on any screen and the API has it.','NSX Manager · Edge · vCenter · ESX REST (GET)','GET only'],
 term:['Terminal','Opens a device shell for administrators, with every command recorded.','Only when no read-only tool answers the question.','SSH to the device','Administrators only, audit logged']};
window.LTools={meta:M,
 head:k=>{const m=M[k];if(!m)return '';const d=$('details',{class:'th2'},$('summary',$('span',{class:'th2i'},icon(k)),$('b',m[0]),$('span',{class:'th2p'},$('span',{class:'th2w'},'Use when'),' ',m[2]),$('span',{class:'th2m'},'Details')),$('dl',$('dt','What it does'),$('dd',m[1]),$('dt','Reads from'),$('dd',$('code',m[3])),$('dt','Limits'),$('dd',T(m[4])+' · '+T('Read only, no device setting is changed'))));try{d.open=!!ls('th2:'+k)}catch{}d.addEventListener('toggle',()=>ls('th2:'+k,d.open?1:0));return d}};
Object.assign(HELP,{tools:['Pick a tool by the symptom you see.',[]],drops:[M.drops[1],[]],evt:[M.evt[1],[]],clk:[M.clk[1],[]]});
const tm=t=>t?new Date(t*1000).toLocaleString([], {month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit',hour12:false}):'—';
const sevc=s=>s==='bad'?'var(--bad)':s==='warn'?'var(--warn)':s==='ok'?'var(--ok)':s==='info'?'var(--inf)':'var(--mut)';
const tip=(e,t)=>{e.setAttribute('data-tip',T(t));return e};
const runBtn=(t,f)=>{const b=$('button',{class:'p',disabled:!can('operator','trace'),title:can('operator','trace')?null:'Operator role is needed'},t);b.onclick=async()=>{b.disabled=true;try{await f()}finally{b.disabled=!can('operator','trace')}};return b};
const errs=L=>L&&L.length?$('div',{class:'card'},$('h2','Devices not read'),table(['Device','Reason'],L.map(z=>[z.name||z.edge,z.msg]))):null;
// 확인하지 못한 항목(unknown): 회색 · 무엇을 · 왜 · 할 일 · 장비 출력. 정상으로 보이지 않게 따로 표시한다
const unkBox=(U,title)=>U&&U.length?$('div',{class:'card tunk'},$('h2',title||'Not checked'),...U.map(u=>$('div',{class:'tunki'},$('b',{class:'t-unk'},T(u.what||'')),$('span',T(u.why||'')),u.todo?$('span',{class:'mut'},T(u.todo)):null,u.out?$('pre',{class:'tunko'},u.out):null))):null;
const unkTxt=U=>(U||[]).map(u=>`${T('Not checked')}: ${T(u.what)} · ${T(u.why)}${u.todo?' · '+T(u.todo):''}`);
const sevLbl=s=>({'!':s==='unknown'||!s?'unk':s,'v':s==='bad'?'Critical':s==='warn'?'Warning':s==='ok'?'OK':'Not checked'});
// 결과 그림 견본(길잡이 카드): 실제 결과 화면과 같은 모양을 작게 그린다
const thumb={
 tool:()=>svg(120,52,[...[[18,10],[18,42]].map(([x,y])=>sv('rect',{x:x-12,y:y-6,width:24,height:12,rx:3,fill:'var(--soft)',stroke:'var(--line)'})),...[[102,10],[102,26],[102,42]].map(([x,y])=>sv('rect',{x:x-12,y:y-6,width:24,height:12,rx:3,fill:'var(--soft)',stroke:'var(--line)'})),sv('path',{d:'M30 10L90 10M30 10L90 26M30 42L90 26M30 42L90 42',stroke:'var(--ok)','stroke-width':1.6,fill:'none'}),sv('path',{d:'M30 42L90 10',stroke:'var(--bad)','stroke-width':1.6,'stroke-dasharray':'4 3',fill:'none'})],'tth'),
 drops:()=>svg(120,52,[[0,92,'var(--bad)'],[1,58,'var(--warn)'],[2,30,'var(--inf)'],[3,14,'var(--mut)']].map(([i,w,c])=>sv('rect',{x:4,y:4+i*12,width:w,height:8,rx:2,fill:c})),'tth'),
 evt:()=>svg(120,52,[...[8,22,36].map(y=>sv('line',{x1:2,x2:118,y1:y+4,y2:y+4,stroke:'var(--line)'})),sv('rect',{x:52,y:2,width:20,height:46,fill:'var(--bad)',opacity:.12}),...[[20,8,'ok'],[56,8,'bad'],[60,22,'warn'],[64,36,'bad'],[90,36,'ok'],[96,22,'ok']].map(([x,y,s])=>sv('rect',{x,y,width:3,height:9,rx:1,fill:sevc(s)}))],'tth'),
 clk:()=>svg(120,52,[...[10,26,42].map((y,i)=>[sv('line',{x1:10,x2:110,y1:y,y2:y,stroke:'var(--line)'}),sv('circle',{cx:[62,57,88][i],cy:y,r:4,fill:i===2?'var(--warn)':'var(--ok)'})]).flat(),sv('line',{x1:60,x2:60,y1:2,y2:50,stroke:'var(--mut)','stroke-dasharray':'2 2'})],'tth'),
 cap:()=>svg(120,52,[sv('path',{d:'M6 26h108',stroke:'var(--line)','stroke-width':2}),...[20,50,80,104].map((x,i)=>sv('circle',{cx:x,cy:26,r:6,fill:i<3?'var(--ok)':'var(--bad)'}))],'tth'),
 pk:()=>svg(120,52,[...[0,1,2,3,4].map(i=>sv('rect',{x:4,y:4+i*9,width:112,height:7,rx:1.5,fill:i===2?'color-mix(in srgb,var(--bad) 35%,transparent)':'var(--soft)'}))],'tth'),
 tail:()=>svg(120,52,[...[6,9,3,12,7,0,4,10,14,5,8,2,11,6].map((v,i)=>sv('rect',{x:4+i*8,y:44-v*2.6,width:6,height:Math.max(1,v*2.6),fill:v?'var(--ac)':'var(--line)'})),sv('line',{x1:2,x2:118,y1:45,y2:45,stroke:'var(--line)'})],'tth'),
 dcmd:()=>svg(120,52,[[4,4],[62,4],[4,28],[62,28]].map(([x,y])=>sv('rect',{x,y,width:54,height:20,rx:2,fill:'var(--soft)',stroke:'var(--line)'})),'tth'),
 devapi:()=>svg(120,52,[sv('text',{x:8,y:20,class:'tthc'},'GET /api/v1/…'),sv('text',{x:8,y:38,class:'tthc'},'{ "results": [ … ] }')],'tth'),
 term:()=>svg(120,52,[sv('rect',{x:4,y:4,width:112,height:44,rx:3,fill:'var(--soft)',stroke:'var(--line)'}),sv('text',{x:10,y:22,class:'tthc'},'edge-a> get …'),sv('rect',{x:10,y:30,width:7,height:10,fill:'var(--ac)'})],'tth')};
// ── 길잡이: 증상 → 도구
const SYM=[['Only large transfers, HTTPS or file copies fail','The overlay adds about 100 bytes. A physical path with a smaller MTU drops large packets only.',[['tool','Find path MTU, then select Reverse to test from the Edges'],['drops','Look for MTU or VLAN drop reasons on the host']]],
 ['Packets disappear on a host','The host drops packets for a reason it records (VLAN, MTU, no port). DFW drops are counted per rule, not at the drop capture point.',[['drops','Capture drop reasons for up to 30 s, or drag a vNIC to see the DFW rule'],['cap','Capture before and after the suspected point']]],
 ['A short or intermittent outage','Several Edges change state within seconds of each other. The first change is usually the cause.',[['evt','Line up HA, BGP and BFD events of the Edges'],['tail','Watch the Edge and manager logs live']]],
 ['Configuration is not applied, or controllers show down','A host or Edge that lost the controller, or whose clock drifts, does not receive changes.',[['clk','Check clock skew, NTP and controller connections'],['tail','Check the manager log for errors']]],
 ['Certificates, logins or API calls fail suddenly','An expired certificate or a large clock difference breaks TLS and tokens.',[['clk','Check certificate expiry and clock skew'],['devapi','Read the certificate or node API directly']]],
 ['Need raw evidence for a vendor case','A capture or command output from the device itself.',[['cap','Capture packets'],['pk','Open the capture and export findings'],['dcmd','Run the same read command on several devices']]]];
window.vTools=()=>{const nm=k=>(M[k]||[k])[0],card=k=>$('button',{class:'tcard',onclick:()=>go(k)},$('div',{class:'tcard1'},$('span',{class:'th2i'},icon(k)),$('b',nm(k))),thumb[k]?thumb[k]():null,$('p',M[k][1]),$('small',{class:'mut'},M[k][2]));
 const sym=SYM.map(([s,why,L])=>$('div',{class:'tsymr'},$('div',$('b',s),$('p',{class:'mut'},why)),$('div',{class:'tsymt'},L.map(([k,t])=>$('button',{class:'tsymb',type:'button',onclick:()=>go(k)},icon(k),$('span',$('b',nm(k)),$('small',t)))))));
 const all=['tool','drops','evt','clk','cap','pk','tail','dcmd','devapi',...(can('admin','terminal')?['term']:[])];
 P($('div',{class:'card'},$('h2','Start from the symptom'),$('p',{class:'mut'},'Each row names what you see, why it usually happens and the tools that show it. All tools only read from devices.'),$('div',{class:'tsym'},sym)),
  $('div',{class:'card'},$('h2','All tools'),$('div',{class:'tgrid'},all.map(card))))};
// 왼쪽 인벤토리 트리 + 고른 장비 칸(devBox): 트리에서 고르면 맞는 칸에 더하고, 트리에서 칸으로 끌어 놓아도 더한다(다른 도구와 같은 끌어 놓기)
const withTree=(kinds,B,why)=>{const bx=$('div',{class:'tbx'}),sel=()=>[...new Set(B.flatMap(b=>b.get()))];let lay=null;const draw=()=>{bx.replaceChildren(...B.map(b=>devBox({...b,set:v=>{b.set(v);lay&&lay.redraw()},drop:{after:()=>lay&&lay.redraw()}})))};
 lay=devLay({kinds,multi:()=>true,max:60,sel,why:x=>x.error?{hard:true,t:'Unreachable'}:why?why(x):null,pick:(ids,x)=>{if(!x)return;const S=sel();if(S.includes(x.id)){if(!ids.includes(x.id))B.forEach(b=>b.set(b.get().filter(i=>i!==x.id)))}else{const fit=B.filter(b=>b.kinds.includes(x.kind)&&(!b.ok||b.ok(x))).sort((a,c)=>(a.pref&&!a.pref(x)?1:0)-(c.pref&&!c.pref(x)?1:0)),b=fit.find(b=>b.max===1||b.get().length<b.max);if(!b)toast(fit.length?T(`Up to ${fit[0].max} devices`):T('This device cannot be used here'));else b.set(b.max===1?[x.id]:[...b.get(),x.id])}draw()}});
 draw();return{lay,bx}};
// ── TEP MTU Test v3: 출발 = 호스트 · Edge · TEP vmk, 대상 = 호스트 · Edge · TEP vmk · 터널 탭에서 넘어온 TEP 주소, 클러스터 표본, 진행 표시, BFD 상태
let tMode=ls('tep:mode')||'fixed',tRev=!!ls('tep:rev'),tLast=null,tepIps=[],tepCS=[],tepCD=[],tepPer=+(ls('tep:per')||4),tepVmk=ls('tep:vmk')||'',tepFrom='';
M.tool[3]='ESX vmkping ++netstack=vxlan -d -s · Edge ping … dfbit enable vrfid (tunnel VRF) · BFD: nsxdp-cli bfd sessions list · get bfd-sessions · NSX GET /api/v1/transport-nodes/state';
M.tool[4]='Up to 400 TEP pairs from hosts per run (60 when finding the path MTU), 20 pairs per Edge. Clusters: a sample of up to 16 hosts each, 6 host pings at a time';
// 다른 화면(TEP 터널 탭 · VMkernel TEP 탭)에서 시험을 미리 채워 연다: {src:[ID], dst:[ID], ips:[TEP 주소], from:'어디에서 왔는지 한 줄'}
LTools.tep=o=>{tepS=(o.src||[]).slice(0,10);tepD=(o.dst||[]).slice(0,30);tepIps=[...new Set(o.ips||[])].slice(0,64);tepCS=[];tepCD=[];tepFrom=o.from||'';if(o.vmk!=null)tepVmk=o.vmk;fAll.tepc=1;tLast=null;go('tool')};
// TEP 메시 그림: 데이터 → 뷰모델 → 그리기 세 층(공통 그림 엔진으로 옮길 때 meshVM의 결과만 넘기면 된다)
// meshVM(j) → {groups:[{id,label,members}], nodes:[{id,label,kind,group,lines,status}], links:[{a,b,dir,status,label,dash,tip}], badges}
const TKN={host:'Host',edge:'Edge',tep:'TEP'},dirT=(a,b)=>`${T(TKN[a&&a.kind]||'?')} → ${T(TKN[b&&b.kind]||'?')}`;
const meshVM=j=>{const N=j.mesh.nodes,Lk=j.mesh.links,byId=new Map(N.map(n=>[n.id,n]));if(!N.length)return null;
 const S=N.filter(n=>n.src),P=N.filter(n=>Lk.some(l=>l.dir==='fwd'&&l.b===n.id||l.dir==='rev'&&l.a===n.id)||!n.src);
 const node=(n,g)=>({id:g+':'+n.id,ref:n.id,label:(n.kind==='edge'?'Edge · ':n.kind==='tep'?'TEP · ':'')+n.name,kind:n.kind,group:g,lines:n.teps.length?n.teps.map(t=>`${t.ip}${t.vmk?` · ${t.vmk}`:''}${t.mtu?` · MTU ${t.mtu}`:''}${n.vrf!=null&&n.kind==='edge'?` · VRF ${n.vrf}`:''}`):[T('No TEP')],status:n.teps.length?'':'warn'});
 // 같은 두 장비 사이 · 같은 방향은 한 선으로 묶는다(가장 작은 경로 MTU, 하나라도 실패하면 실패)
 const G=new Map();Lk.forEach(l=>{const k=l.a+'|'+l.b+'|'+l.dir,g=G.get(k)||{a:l.a,b:l.b,dir:l.dir,ok:true,unk:false,max:null,cap:false,exact:true,why:[],bfd:new Set(),L:[]};if(l.ok===null)g.unk=true;else g.ok=g.ok&&l.ok;if(l.max!=null)g.max=g.max==null?l.max:Math.min(g.max,l.max);g.cap=g.cap||l.cap;g.exact=g.exact&&l.exact!==false;if(l.why)g.why.push(l.why);if(l.bfd)g.bfd.add(l.bfd);g.L.push(l);G.set(k,g)});
 const links=[...G.values()].map(g=>{const fwd=g.dir==='fwd',why=[...new Set(g.why)].slice(0,2).join(' · '),bf=[...g.bfd].join(', ');return{a:'src:'+(fwd?g.a:g.b),b:'peer:'+(fwd?g.b:g.a),dir:g.dir,dash:!fwd,status:!g.ok?'bad':g.unk?'unk':'ok',
  label:!g.ok?(j.mode==='probe'&&g.max?g.max+(g.exact?'':'+'):'✕'):g.unk&&!g.max?'?':j.mode==='probe'?g.max+(g.exact?'':'+'):'✓',
  tip:`${dirT(byId.get(g.a),byId.get(g.b))}: ${g.L.map(l=>`${l.src} → ${l.dst}`).slice(0,4).join(', ')}${j.mode==='probe'&&g.max?` · ${T('Path MTU')} ${g.max}${g.cap?' ('+T('source limit')+')':''}`:''}${bf?` · BFD ${bf}`:''}${why?' · '+why:''}`}});
 return{groups:[{id:'src',label:'Sources',members:S.map(n=>'src:'+n.id)},{id:'peer',label:'Peers (hosts, Edges and TEP addresses)',members:P.map(n=>'peer:'+n.id)}],nodes:[...S.map(n=>node(n,'src')),...P.map(n=>node(n,'peer'))],links,badges:[]}};
// 그리기: 그룹마다 한 열, 노드는 위에서 아래로, 링크는 곡선(점선 = 역방향) + 가운데 라벨
const meshDraw=vm=>{if(!vm)return null;const W=900,bw=236,bh=n=>26+n.lines.length*15,pos=new Map(),k=[];
 vm.groups.forEach((g,gi)=>{const x=gi?W-10-bw:10;let y=28;k.push(sv('text',{x:x+bw/2,y:16,'text-anchor':'middle',class:'mshh'},T(g.label)));vm.nodes.filter(n=>n.group===g.id).forEach(n=>{pos.set(n.id,[x,y,bh(n)]);y+=bh(n)+14})});
 const H=Math.max(...[...pos.values()].map(([,y,h])=>y+h))+24;
 for(const l of vm.links){const sa=pos.get(l.a),sb=pos.get(l.b);if(!sa||!sb)continue;const off=l.dash?3:-3,y1=sa[1]+sa[2]/2+off,y2=sb[1]+sb[2]/2+off,x1=sa[0]+bw,x2=sb[0],c=`var(--${l.status})`;
  const p=tip(sv('path',{d:`M${x1} ${y1}C${x1+120} ${y1} ${x2-120} ${y2} ${x2} ${y2}`,stroke:c,'stroke-width':l.status==='ok'?1.8:2.4,fill:'none','stroke-dasharray':l.dash?'6 4':null,class:'mshl','marker-end':`url(#mk-${l.status})`}),l.tip);
  const t=l.dash?.84:.66,mx=x1+(x2-x1)*t,my=y1+(y2-y1)*t;k.push(p,sv('rect',{x:mx-19,y:my-8,width:38,height:15,rx:7,class:'mshb',stroke:c}),sv('text',{x:mx,y:my+3.5,'text-anchor':'middle',class:'mshv',fill:c},l.label))}
 for(const n of vm.nodes){const[x,y,h]=pos.get(n.id);k.push(sv('rect',{x,y,width:bw,height:h,rx:6,class:'mshn'+(n.kind==='edge'?' e':'')+(n.status==='warn'?' w':'')}),sv('text',{x:x+10,y:y+17,class:'mshnm'},n.label),...n.lines.map((t,i)=>sv('text',{x:x+10,y:y+33+i*15,class:'mshtp'},t)))}
 const defs=sv('defs',{},...['ok','bad','unk'].map(s=>sv('marker',{id:'mk-'+s,viewBox:'0 0 8 8',refX:7,refY:4,markerWidth:7,markerHeight:7,orient:'auto'},sv('path',{d:'M0 0L8 4L0 8z',fill:`var(--${s})`}))));
 const e=svg(W,H,[defs,...k],'msh');e.style.maxWidth=W+'px';return e};
// 장비가 많으면(출발 또는 상대가 12개 넘게) 곡선 대신 행렬: 행 = 출발, 열 = 상대, 칸 = 가장 나쁜 결과(정방향 위 삼각 · 역방향 아래 삼각)
const MESHMAX=12;
const matrixDraw=vm=>{if(!vm)return null;const R=vm.nodes.filter(n=>n.group==='src'),C=vm.nodes.filter(n=>n.group==='peer'),cw=26,lw=200,th=150,W=lw+C.length*cw+10,H=th+R.length*cw+10,k=[],L=new Map();
 vm.links.forEach(l=>L.set(l.a+'|'+l.b+'|'+(l.dash?'r':'f'),l));
 C.forEach((c,i)=>k.push(sv('text',{x:lw+i*cw+cw/2,y:th-6,transform:`rotate(-55 ${lw+i*cw+cw/2} ${th-6})`,class:'mshtp mxh'},c.label.length>28?c.label.slice(0,27)+'…':c.label)));
 R.forEach((r,j)=>{const y=th+j*cw;k.push(sv('text',{x:lw-8,y:y+cw/2+4,'text-anchor':'end',class:'mshtp mxh'},r.label.length>30?r.label.slice(0,29)+'…':r.label));
  C.forEach((c,i)=>{const x=lw+i*cw,f=L.get(r.id+'|'+c.id+'|f'),b=L.get(r.id+'|'+c.id+'|r');k.push(sv('rect',{x,y,width:cw-2,height:cw-2,rx:3,class:'mxc'}));
   if(f)k.push(tip(sv('path',{d:`M${x} ${y}h${cw-2}v${cw-2}z`,fill:`var(--${f.status})`,class:'mxf'}),f.tip));
   if(b)k.push(tip(sv('path',{d:`M${x} ${y}v${cw-2}h${cw-2}z`,fill:`var(--${b.status})`,class:'mxf',opacity:.75}),b.tip))})});
 const e=svg(W,H,k,'msh mx');e.style.maxWidth=W+'px';return e};
const mesh=j=>{const v=meshVM(j);if(!v)return null;const s=v.nodes.filter(n=>n.group==='src').length,p=v.nodes.length-s;return s>MESHMAX||p>MESHMAX?matrixDraw(v):meshDraw(v)};
LTools.meshVM=meshVM;
// 클러스터: NSX 호스트가 있는 클러스터 · 호스트 수 · root 로그인 수(출발로 쓸 수 있는 호스트)
const tepClusters=()=>{const m=new Map();for(const h of tree.hosts){if(h.nonsx||h.error||!h.cluster)continue;const z=m.get(h.cluster)||{n:0,root:0};z.n++;if(!h.nossh)z.root++;m.set(h.cluster,z)}return[...m].sort((a,b)=>a[0].localeCompare(b[0]))};
const clBox=(label,get,set,src)=>{const e=$('div',{class:'dvb tcl'}),dr=()=>{const C=tepClusters(),cur=get(),sel=$('select',{'aria-label':label,onchange:()=>{if(sel.value){set([...cur,sel.value].slice(0,8));dr()}}},$('option',{value:''},T('Add a cluster')),...C.filter(([n])=>!cur.includes(n)).map(([n,z])=>$('option',{value:n},`${n} · ${T(`${z.n} NSX hosts`)}${src?` · ${T(`${z.root} with root login`)}`:''}`)));
  e.replaceChildren($('span',{class:'tcll'},label),...cur.map(n=>{const z=(C.find(c=>c[0]===n)||[0,{n:0,root:0}])[1];return $('span',{class:'chip'},n,$('span',{class:'mut'},` ${Math.min(tepPer,src?z.root:z.n)}/${z.n}`),$('button',{type:'button','aria-label':n+' remove',onclick:()=>{set(cur.filter(c=>c!==n));dr()}},'×'))}),C.length?sel:$('span',{class:'mut'},'No cluster with NSX hosts'))};dr();e.dr=dr;return e};
window.vTool2=()=>{{const c_=typeof ctxTake==='function'&&ctxTake('tool');if(c_&&c_.q){window.CTX={page:'diag',q:c_.q,tab:'trace'};return go('trace')}}
 if(!fAll.tepc&&!tepS.length)tepS=fdev('host').filter(h=>!h.nonsx&&!h.error).slice(0,10).map(x=>x.id);if(!fAll.tepc&&!tepD.length){const E_=tree.edges.filter(h=>!h.error).slice(0,20);tepD=[...E_,...fdev('host').filter(h=>!h.nonsx&&!h.error)].slice(0,30).map(x=>x.id)}
 const g=gen,out=$('div'),sz=$('input',{type:'number',value:ls('tep:size')||1572,min:500,max:8972,style:'width:110px','aria-label':'Data size (bytes)'}),
  seg=$('div',{class:'seg'}),drs=()=>seg.replaceChildren(...[['fixed','Fixed size'],['probe','Find path MTU']].map(([v,t])=>$('button',{type:'button',class:tMode===v?'on':'',onclick:()=>{tMode=v;ls('tep:mode',v);drs();szl.hidden=v==='probe';lad.hidden=v!=='probe'}},t))),
  szl=$('label',{class:'f',hidden:tMode==='probe'},'Data size (bytes)',sz),lad=$('p',{class:'mut',hidden:tMode!=='probe',style:'margin:0;max-width:520px'},'Tries 9000, 1700, 1600 and 1500-byte packets, then narrows down between the largest pass and the smallest failure. The vmk MTU of the source is the upper limit.'),
  rv=$('label',{class:'chk'},$('input',{type:'checkbox',checked:tRev,onchange:e=>{tRev=e.target.checked;ls('tep:rev',tRev?1:0)}}),' ','Reverse: also test from destination Edges to the sources, and from destination hosts when an Edge is a source'),
  per=$('input',{type:'number',min:1,max:16,value:tepPer,style:'width:70px','aria-label':'Hosts per cluster',onchange:()=>{tepPer=Math.max(1,Math.min(16,+per.value||4));per.value=tepPer;ls('tep:per',tepPer);cs.dr();cd.dr()}}),
  vk=$('input',{value:tepVmk,placeholder:'All TEP interfaces',style:'width:170px','aria-label':'TEP interface (vmk)',oninput:()=>{tepVmk=vk.value.trim();ls('tep:vmk',tepVmk)}}),
  cs=clBox(T('Source clusters'),()=>tepCS,v=>tepCS=v,1),cd=clBox(T('Destination clusters'),()=>tepCD,v=>tepCD=v,0),
  ipB=$('div',{class:'dvb'}),ipDr=()=>ipB.replaceChildren(...(tepIps.length?[$('span',{class:'tcll'},T('TEP addresses')),...tepIps.slice(0,8).map(a=>$('span',{class:'chip mono'},a,$('button',{type:'button','aria-label':a+' remove',onclick:()=>{tepIps=tepIps.filter(z=>z!==a);ipDr()}},'×'))),tepIps.length>8?$('span',{class:'mut'},`+${tepIps.length-8}`):null,$('button',{type:'button',class:'l',onclick:()=>{tepIps=[];ipDr()}},'Clear')]:[]));ipDr();drs();
 const vmks=()=>tepVmk.split(/[\s,]+/).filter(v=>/^vmk\d+$/.test(v));
 const go3=async(conf)=>{if(!(tepS.length||tepCS.length)||!(tepD.length||tepCD.length||tepIps.length))return out.replaceChildren(err(Error('Select source hosts and destinations')));
  if(tepVmk&&!vmks().length)return out.replaceChildren(err(Error('Enter TEP interfaces as vmk10 or vmk10 vmk11')));
  if(conf!==true&&!await devConfirm('tep',{src:tepS,dst:tepD,ips:tepIps,csrc:tepCS,cdst:tepCD,per:tepPer,size:+sz.value,reverse:tRev,mode:tMode}))return;
  const S=tepS.map(i=>idx[i]).filter(Boolean),nd=S.filter(x=>x.kind==='host'&&noRoot(x));if(S.length&&nd.length===S.length&&!tepCS.length)return unlock('host',nd[0],()=>go3(true));ls('tep:size',+sz.value);
  const rid='t'+Date.now().toString(36)+Math.random().toString(36).slice(2,6),pb=$('div',{class:'pbar det'},$('i',{style:'width:0%'})),pt=$('span',{class:'mut'},T('Reading TEP addresses'));
  out.replaceChildren($('div',{class:'card'},load(tMode==='probe'?'Finding the path MTU. A failing Edge ping takes about 11 s':'Testing'),pb,$('p',{style:'margin:6px 0 0'},pt)));
  const poll=setInterval(async()=>{try{const p=await api('/api/tools/tep/progress?rid='+rid);if(!pb.isConnected)return clearInterval(poll);if(p.total){pb.firstChild.style.width=Math.round(100*p.done/p.total)+'%';pt.textContent=T(`${p.done} of ${p.total} TEP pairs tested`)}else if(p.phase)pt.textContent=T(p.phase)}catch{}},1500);
  try{const j=await api('/api/tep',{size:+sz.value,src:tepS,dst:tepD,dst_ips:tepIps,csrc:tepCS,cdst:tepCD,per:tepPer,vmks:vmks(),mode:tMode,reverse:tRev,rid});tLast=j;if(LG.has(g))out.replaceChildren(...tepRes(j,nd))}catch(x){out.replaceChildren(err(x))}finally{clearInterval(poll)}};
 const{lay,bx}=withTree(['host','edge'],[{label:'Sources',kinds:['host','edge','vmk'],max:10,get:()=>tepS,set:v=>tepS=v,ok:h=>!h.nonsx&&!h.error,none:'Required',pref:x=>x.kind!=='edge'},{label:'Destinations',kinds:['edge','host','vmk'],max:30,get:()=>tepD,set:v=>tepD=v,ok:h=>!h.nonsx&&!h.error,none:tepIps.length||tepCD.length?'None':'Required',pref:x=>x.kind==='edge'}],x=>x.kind==='host'&&x.nonsx?{hard:true,t:'Not NSX-prepared'}:null);
 lay.sec.replaceChildren(LTools.head('tool'),$('div',{class:'card'},$('h2','TEP MTU Test'),$('p',{class:'mut'},'Sends DF-set pings between TEPs on the overlay network stack. Data size + 28 bytes of headers = the packet size (1572 → 1600).'),
  tepFrom?$('div',{class:'bar info'},$('span',T(tepFrom)),$('button',{type:'button',class:'s',onclick:()=>{tepFrom='';tepIps=[];go('tool')}},'Clear')):null,
  bx,ipB,$('p',{class:'mut tbxh'},'Selecting a host in the tree adds it to Sources, an Edge to Destinations. Drag an Edge onto Sources to test from the Edge, or a host onto Destinations to test it as a peer.'),
  $('details',{class:'tclw',open:!!(tepCS.length||tepCD.length)},$('summary',T('Clusters (sample of hosts)')),$('p',{class:'mut',style:'margin:4px 0 8px'},'For large clusters Lynceus tests a sample: one host per TEP subnet first, then hosts spread by name. Sources need the ESX root login; destination TEP addresses are read from NSX Manager without logging in to the hosts.'),cs,cd,$('label',{class:'f',style:'margin-top:6px'},'Hosts per cluster',per)),
  $('div',{class:'row',style:'align-items:end;margin:12px 0;gap:14px;flex-wrap:wrap'},seg,szl,lad,$('label',{class:'f'},'TEP interface (vmk)',vk)),$('div',{class:'row',style:'gap:10px;align-items:center'},rv,$('span',{class:'grow'}),runBtn('Run',go3),$('button',{type:'button',title:'Clear the devices, clusters and the result',onclick:()=>{tepS=[];tepD=[];tepIps=[];tepCS=[];tepCD=[];tepFrom='';tLast=null;fAll.tepc=1;go('tool')}},'Clear'))),out);
 if(tLast)out.replaceChildren(...tepRes(tLast,[]))};
const tepRes=(j,nd)=>{const L=j.mesh.links,f=L.filter(l=>l.ok===false),nt=L.filter(l=>l.ok==null),pm=L.map(l=>l.max).filter(v=>v!=null),rv=L.filter(l=>l.dir==='rev'),bd=L.filter(l=>l.bfd&&l.bfd!=='No session'&&String(l.bfd).toLowerCase()!=='up'),mx=(()=>{const v=meshVM(j);return v&&(v.nodes.filter(n=>n.group==='src').length>MESHMAX||v.nodes.filter(n=>n.group==='peer').length>MESHMAX)})();
 return[nd.length?$('p',{class:'row',style:'gap:8px'},$('span',{class:'mut'},'Not used as a source because ESX root login is missing: '),...nd.map(h=>$('button',{class:'s',onclick:()=>unlock('host',h,()=>go('tool'))},h.name))):'',
  $('div',{class:'card'},$('div',{class:'row',style:'margin-bottom:8px'},$('h2',{class:'grow',style:'margin:0'},j.mode==='probe'?'Path MTU between TEPs':`Result at ${j.size} bytes`),$('span',{class:'mut'},tm(j.t))),
   nt.length?$('p',{class:'t-unk',style:'font-weight:600;margin:0 0 8px'},T(`Not all tested: ${nt.length} pair(s) could not be tested (the command did not run). They say nothing about the MTU.`)):null,
   sumBar([['TEP pairs',L.length],['Failed',f.length,null,f.length?badge('bad'):null],...(nt.length?[['Not tested',nt.length]]:[]),...(j.mode==='probe'?[['Smallest path MTU',pm.length?Math.min(...pm):'—','bytes']]:[]),['Reverse pairs',rv.length,null,rv.length?null:$('span',{class:'mut'},'Not selected')],...(L.some(l=>l.bfd!=null)?[['BFD not up',bd.length,null,bd.length?badge('bad'):null]]:[])]),
   $('div',{class:'mshw'},mesh(j)),$('p',{class:'mut mshlg'},$('i',{class:'lgk',style:'background:var(--ok)'}),'Pass',' ',$('i',{class:'lgk',style:'background:var(--bad)'}),'Failed',' ',$('i',{class:'lgk',style:'background:var(--unk)'}),'Not tested',' · ',mx?T('Rows = sources, columns = peers. Upper triangle = source → peer, lower triangle = reverse direction'):T('Solid line = source → peer, dashed line = reverse direction'),j.mode==='probe'?' · '+T('Label = path MTU in bytes, + = between this value and the next size tried'):'')),
  ...(j.notes||[]).map(n=>$('p',{class:'mut'},T(n))),errs(j.errors),$('div',{class:'card'},$('h2','Pairs'),result(j.table))]};
// ── Drop Reasons: 대상 종류에 따라 방식이 다르다(app/dropx.py). 호스트 · uplink · VMkernel · vNIC = Drop 캡처(패킷 단위) + 카운터, Edge · Gateway · 인터페이스 · 물리 포트 = 카운터 두 번 읽기(패킷 캡처 아님)
const DK=['host','vmnic','vmk','vnic','vm','edge','sr','lif','pport'],DCAP=new Set(['host','vmnic','vmk','vnic','vm']);
const DWAY={host:'Drop capture on the whole host (packet by packet) + NIC and DFW counters',vmnic:'Drop capture limited to this uplink (packet by packet) + NIC counters',vmk:'Drop capture limited to this VMkernel port (packet by packet) + port counters',vnic:'Drop capture limited to this vNIC port (packet by packet) + port, vNIC and DFW rule counters',vm:'Drop capture limited to the vNIC of this VM (packet by packet) + DFW rule counters',edge:'Counters only: drop counters of every interface, physical port and gateway firewall of this Edge, read twice',sr:'Counters only: drop counters of the interfaces of this gateway, read twice',lif:'Counters only: drop counters of this interface and its gateway firewall, read twice',pport:'Counters only: drop counters of this physical port, read twice'};
let dH=null,dSecs=ls('drop:secs')||10,dCnt=ls('drop:cnt')||100,dIp='',dLast=null;
window.dropsFor=id=>{dH=id;dLast=null;go('drops')};      // 개체 화면(vNIC DFW 탭 · 폐기 카운터 탭)에서 이 도구로
const hostOfD=x=>!x?null:x.kind==='host'?x:(tree.hosts||[]).find(h=>h.ip===(x.host||((x.children||[])[0]||{}).host));
window.vDrops=()=>{const g=gen,out=$('div'),H=()=>dH?[dH]:[],secs=$('input',{type:'number',min:3,max:30,value:dSecs,style:'width:80px','aria-label':'Seconds'}),cnt=$('input',{type:'number',min:10,max:200,value:dCnt,style:'width:90px','aria-label':'Packets'}),ip=$('input',{value:dIp,placeholder:'e.g. 10.1.1.10',style:'width:160px','aria-label':'IP filter'}),way=$('p',{class:'dway'}),capf=$('span',{class:'row',style:'gap:14px;align-items:end'});
 if(!dH){const h=fdev('host').find(h=>!h.nonsx&&!h.error)||tree.hosts.find(h=>!h.error);dH=h&&h.id}
 const sync=()=>{const x=idx[dH],c=!x||DCAP.has(x.kind);way.replaceChildren(x?$('b',full(x)+'  '):'',$('span',{class:'dmode '+(c?'dcap':'dcnt')},c?T('Packet capture'):T('Counters, not a packet capture')),' ',T(x?DWAY[x.kind]||'':'Select a target'));way.className='dway '+(c?'dcap':'dcnt');capf.style.display=c?'':'none'};
 const run=async(conf)=>{const x=idx[dH];if(!x)return out.replaceChildren(err(Error('Select a host, uplink, VMkernel port, vNIC, Edge, gateway, interface or physical port')));dSecs=Math.max(3,Math.min(30,+secs.value||10));dCnt=Math.max(10,Math.min(200,+cnt.value||100));dIp=ip.value.trim();ls('drop:secs',dSecs);ls('drop:cnt',dCnt);
  const c=DCAP.has(x.kind),h=c?hostOfD(x):null;if(c&&!h)return out.replaceChildren(err(Error('The host of this object is not in the inventory')));
  if(c&&conf!==true&&!await devConfirm('drops',{id:dH,secs:dSecs,ip:dIp}))return;if(c&&noRoot(h))return unlock('host',h,()=>run(true));
  out.replaceChildren(load(c?T(`Capturing drops on ${full(x)} for up to ${dSecs} s`):T(`Reading drop counters of ${full(x)} twice, ${dSecs} s apart`)));try{const j=await api('/api/tools/drops',{id:dH,secs:dSecs,count:dCnt,ip:dIp});dLast=j;if(LG.has(g))out.replaceChildren(...dropRes(j))}catch(e){out.replaceChildren(err(e))}};
 const{lay,bx}=withTree(DK,[{label:'Target',kinds:DK,max:1,get:H,set:v=>{dH=v[v.length-1]||null;sync()},ok:x=>!x.error,none:'Required'}],x=>x.kind==='vm'&&(x.children||[]).filter(c=>c.kind==='vnic').length!==1?{hard:true,t:'Select one vNIC of this VM'}:null);
 capf.append($('label',{class:'f'},'Packets (10–200)',cnt),$('label',{class:'f'},'Only this IP (optional)',ip));sync();
 lay.sec.replaceChildren(LTools.head('drops'),$('div',{class:'card'},$('h2','Drop Reasons'),$('p',{class:'mut'},'Drag a host, an uplink (vmnic), a VMkernel port, a vNIC, an Edge, a gateway, an interface or an Edge physical port from the tree. Hosts and their ports are captured packet by packet; Edges are read from their drop counters, because the Edge datapath has no drop capture point.'),
  bx,way,
  $('div',{class:'row',style:'align-items:end;gap:14px;margin-top:12px;flex-wrap:wrap'},$('label',{class:'f'},'Seconds (3–30)',secs),capf,$('span',{class:'grow'}),runBtn('Find drop reasons',run))),out);
 if(dLast)out.replaceChildren(...dropRes(dLast))};
const DCLS={forward:['warn','Forwarding drop'],policy:['info','Rule decision'],quiet:['ok','Usually background']};
const cntCard=j=>{const C=j.counters||[];if(!C.length&&j.mode!=='counters')return null;
 return $('div',{class:'card'},$('h2',j.mode==='counters'?'Drop counters that increased':'Drop counters that increased during the capture'),
  $('p',{class:'mut'},j.mode==='counters'?T(j.note||''):'Counters read before and after the capture. They include drops the capture point does not see (NIC ring, vNIC buffers, DFW).'),
  C.length?table(['Where','Counter','Increase','Kind','What it means','Counter source'],C.map(r=>[r.where,$('code',r.name),{'!':DCLS[r.cls][0],v:'+'+r.d},T(DCLS[r.cls][1]),r.hint||'',r.src]),[2],{page:25}):(j.cunread||[]).length||j.sev==='unknown'?$('p',{class:'t-unk'},j.read===0?T('No counter could be compared. This is not a result of zero drops.'):T('No increase in the counters that were compared, but some counters could not be compared (see Not read). This is not a result of zero drops.')):$('p',{class:'t-ok'},'No drop counter increased while reading.'))};
const dfwCard=(j,x)=>{const D=j.dfw;if(!D)return j.target&&j.target.kind==='host'&&j.dfw_scope?$('p',{class:'mut'},T(`DFW counters were read for ${j.dfw_scope.read} of ${j.dfw_scope.n} vNICs. Select one vNIC to see which DFW rule dropped its packets.`)):null;
 const go2=x?$('button',{class:'s',onclick:()=>goObj(x.id,'fstat')},'Open the DFW pass · drop tab of this vNIC'):null;
 if(D.none||D.unread)return $('div',{class:'card'},$('h2','Distributed firewall (DFW)'),$('p',{class:D.unread?'t-unk':'mut'},T(D.none||D.unread)),go2);
 const R=D.rules||[],hit=R.filter(r=>r.d_in+r.d_out);
 return $('div',{class:'card'},$('div',{class:'row',style:'margin-bottom:8px'},$('h2',{class:'grow',style:'margin:0'},'Distributed firewall (DFW)'),go2),
  $('p',{class:'mut'},T(`Drop and Reject rules applied to this vNIC: ${D.block} of ${D.applied} rules. Counts come from the host (vsipioctl) in real time; the NSX Manager total is collected by NSX and can lag by several minutes.`)),
  hit.length?$('p',{class:'t-warn'},T(`DFW rules dropped ${hit.reduce((a,r)=>a+r.d_in+r.d_out,0)} packet(s) while reading.`)):$('p',{class:'t-ok'},'No DFW Drop or Reject rule matched while reading.'),
  R.length?table(['Rule ID','Rule','Policy (section)','Action','Direction','Dropped now (to VM)','Dropped now (from VM)','Host total','NSX Manager hits','Logged'],R.map(r=>[r.id,r.name||'',r.policy||'',{'!':'bad',v:r.action},r.dir,r.d_in?{'!':'warn',v:r.d_in}:0,r.d_out?{'!':'warn',v:r.d_out}:0,r.in+r.out,r.nsx_err?{'!':'unk',v:T('Not checked')}:r.nsx_hits==null?T('Not checked'):r.nsx_hits,r.log?T('Yes (dfwpktlogs.log)'):T('No')]),[0,5,6,7,8],{page:20}):null,
  ...(D.notes||[]).map(n=>$('p',{class:'t-unk'},T(n))))};
const dropRes=j=>{const tg=j.target||{},x=tg.id&&idx[tg.id],nm=tg.name||j.host||'',sub=tg.host||tg.edge||'';
 const hd=()=>$('div',{class:'row',style:'margin-bottom:8px'},$('h2',{class:'grow',style:'margin:0'},nm,sub&&sub!==nm?$('small',{class:'mut',style:'margin-left:8px'},sub):null),$('span',{class:`dmode ${j.mode==='counters'?'dcnt':'dcap'}`},j.mode==='counters'?T('Counters, not a packet capture'):T('Packet capture')),$('span',{class:'mut',style:'margin-left:10px'},tm(j.t)));
 if(j.mode==='counters'){const C=j.counters||[];return[$('div',{class:'card dres'},hd(),sumBar([['Forwarding drops',j.forward||0],['Rule decisions',j.policy||0],['Counters that increased',C.length],['Counters read',j.read||0],['Read over',j.elapsed,'s']]),
   $('p',{class:j.sev==='warn'?'t-warn':j.sev==='unknown'?'t-unk':'mut'},j.sev==='warn'?T('Forwarding drops increased. See the reasons below.'):j.sev==='unknown'?(j.read?T('Some counters could not be compared (see Not read). No increase was found in the others, but this is not a result of zero drops.'):T('The counters could not be read. This is not a result of zero drops.')):T('No forwarding drop increased while reading.')),...(j.notes||[]).map(n=>$('p',{class:'t-unk'},T(n)))),cntCard(j),unkBox(j.cunread,'Not read')].filter(Boolean)}
 if(j.sev==='unknown'&&j.unread)return[$('div',{class:'card dres'},hd(),sumBar([['Result',T('Not checked')],['Captured for',j.elapsed,'s']]),$('p',{class:'t-unk'},'Drops were not checked: the capture did not run. This is not a result of zero drops.')),unkBox([j.unread],'Not checked'),cntCard(j),dfwCard(j,x&&x.kind==='vnic'?x:null)].filter(Boolean);
 const G=j.groups||[],mx=Math.max(1,...G.map(z=>z.n)),pal=['var(--bad)','var(--warn)','var(--s6)','var(--inf)','var(--s2)','var(--mut)'];
 const bars=G.length?svg(640,G.length*30+8,G.flatMap((z,i)=>{const w=Math.max(3,420*z.n/mx),y=4+i*30;return[sv('text',{x:0,y:y+15,class:'dbl'},`${z.reason} · ${z.port}`),tip(sv('rect',{x:210,y:y+3,width:w,height:16,rx:3,fill:pal[i%pal.length]}),`${z.reason} · ${z.func} · ${z.port} · ${z.n}`),sv('text',{x:216+w,y:y+15,class:'dbv'},String(z.n))]}),'dbars'):null;
 return[$('div',{class:'card dres'},hd(),
  sumBar([['Dropped packets',j.n],['Per second',j.rate],['Reasons',new Set(G.map(z=>z.reason)).size],['Captured for',j.elapsed,'s'],...(j.lost?[['Not shown (buffer)',j.lost]]:[])]),
  j.ports_note?$('p',{class:'mut'},T(j.ports_note)):null,
  j.full?$('p',{class:'t-warn'},T(`The packet limit (${j.count}) was reached. Drops continue; run again with an IP filter to narrow down.`)):null,
  G.length?bars:$('p',{class:'mut'},'No packet was dropped while capturing. Drops can come in bursts; run again for longer if the problem is intermittent.'),G.length&&j.note?$('p',{class:'mut'},j.note):null,
  j.dfw_note?$('p',{class:'dnote'},T(j.dfw_note)):null),
  ...G.map((z,i)=>$('div',{class:'card dgrp'},$('div',{class:'row',style:'gap:10px'},$('i',{class:'lgk',style:`background:${pal[i%pal.length]}`}),$('b',z.reason),$('span',{class:'mut'},`${z.func} · ${z.port}${z.sw?' · '+z.sw:''}`),$('span',{class:'grow'}),$('b',String(z.n))),
   z.hint?$('p',z.hint):null,$('div',{class:'row',style:'gap:6px;flex-wrap:wrap'},$('span',{class:'mut'},'VLAN'),...(z.vlans||[]).map(v=>$('span',{class:'chip'},String(v))),$('span',{class:'mut',style:'margin-left:12px'},'Flows'),...(z.flows||[]).slice(0,8).map(f=>$('code',{class:'chip'},Array.isArray(f)?f.join(' '):String(f)))))),
  dfwCard(j,x&&x.kind==='vnic'?x:null),cntCard(j),unkBox(j.cunread,'Not read'),
  (j.samples||[]).length?$('div',{class:'card'},$('h2','Dropped packets'),table(['Time','Reason','Function','Port','VLAN','Protocol','Source','Destination','Length','Source MAC','Destination MAC'],j.samples.map(s=>[s.t,s.reason,s.func,s.pname||s.port,s.vlan_meta||'',s.proto||s.etype||'',s.src||'',s.dst||'',s.len||'',s.smac||'',s.dmac||'']),[8],{page:25})):null].filter(Boolean)};
// ── Event Timeline: Edge · Gateway · 호스트 · NSX Manager · vCenter 를 한 시간축에(app/events.py)
// 그림은 세 층: 응답 → 뷰모델(evtVM: 그룹 · 행 · 구간 · 표식 · 사고 구간 · 축) → 그리기(evtDraw). 상태색은 CSS 토큰(--ok · --warn · --bad · --inf · --unk)만 쓴다
let eS=[],eHours=+(ls('evt:h')||24),eLast=null;const eV={z:null,sel:null,hide:new Set(),closed:new Set()};
const EK=['edge','sr','host','mgr','vcsa','vm'],LN={ha:'HA',node:'Edge node',bgp:'BGP',bfd:'BFD',tn:'NSX status',vc:'vCenter',alarm:'NSX alarms',cfg:'Configuration changes'};
const KN={edge:'Edge',sr:'Gateway',host:'Host',mgr:'NSX Manager',vcsa:'vCenter',vm:'VM',svc:'NSX object'};let eStart=ls('evt:start')||'';
window.vEvt=()=>{const g=gen,out=$('div');if(!eS.length)eS=(fdev('edge').length?fdev('edge'):tree.edges).filter(e=>!e.error).slice(0,2).map(e=>e.id);
 if(!RANGES.some(([h])=>h===eHours))eHours=24;
 const hs=$('span');const hsR=()=>hs.replaceChildren(rangeChips(eHours,h=>{eHours=h;ls('evt:h',eHours);hsR();if(eLast)run()}));hsR();
 const more=z=>{const n=nextRange((Date.now()/1e3-z[0])/3600);if(!n||n<=eHours)return false;eHours=n;ls('evt:h',eHours);hsR();run(z);return true};
 const ip=$('input',{value:eStart,placeholder:'e.g. 10.1.1.11','aria-label':'Service path start',style:'width:190px',oninput:e=>{eStart=e.target.value.trim();ls('evt:start',eStart)}});
 const run=async keep=>{if(keep&&!Array.isArray(keep))keep=null;const vm=eS.find(i=>(dvX(i)||{}).kind==='vm'),start=eStart||vm||'',ids=eS.filter(i=>i!==start);if(!ids.length&&!start)return out.replaceChildren(err(Error('Select objects')));out.replaceChildren(load(start?'Following the service path and reading events':'Reading events'));try{const j=await api('/api/tools/timeline',{ids,hours:eHours,start});eLast=j;eV.z=keep&&keep[0]>j.from?keep:null;eV.sel=null;if(LG.has(g))out.replaceChildren(...evtRes(j,eV,{more}))}catch(x){out.replaceChildren(err(x))}};
 const{lay,bx}=withTree(EK,[{label:'Objects',kinds:EK,max:16,get:()=>eS,set:v=>eS=v,ok:x=>!x.error,none:'Required'}]);
 lay.sec.replaceChildren(LTools.head('evt'),$('div',{class:'card'},$('h2','Event Timeline'),$('p',{class:'mut'},'Select Edges, Gateways, hosts, NSX Manager or vCenter in the tree or drag them here. A VM follows its service path.'),
  bx,
  $('div',{class:'row',style:'align-items:end;gap:14px;margin-top:12px;flex-wrap:wrap'},$('label',{class:'f'},'Period',hs),$('label',{class:'f',title:T('A VM in the objects box or an IP address (VM, virtual server VIP) follows the service path: segment, gateways, Edges, hosts, vCenter and NSX Manager')},'Service path from IP (optional)',ip),$('span',{class:'grow'}),runBtn('Read events',run))),out);
 if(eLast)out.replaceChildren(...evtRes(eLast))};
// 시각: 축은 시:분, 표 · 툴팁은 날짜와 초까지
const p2=n=>String(n).padStart(2,'0'),hm=t=>{const d=new Date(t*1000);return`${p2(d.getHours())}:${p2(d.getMinutes())}`},md=t=>{const d=new Date(t*1000);return`${p2(d.getMonth()+1)}/${p2(d.getDate())}`};
const dur=s=>s<90?`${Math.round(s)} s`:s<5400?`${Math.round(s/60)} min`:`${(s/3600).toFixed(1)} h`;
const SC={bad:'var(--bad)',warn:'var(--warn)',ok:'var(--ok)',info:'var(--inf)'},SR={bad:3,warn:2,ok:1,info:0};
// 뷰모델: 숨긴 종류 · 접은 그룹을 빼고 행을 펼친다
const evtVM=(j,o={})=>{const z=o.z||[j.from,j.t],hide=o.hide||new Set(),closed=o.closed||new Set(),rows=[],at={};
 (j.objs||[]).forEach(g=>{const R=g.rows.filter(r=>!hide.has(r.lane));rows.push({grp:1,g,n:R.length,open:!closed.has(g.k)});if(!closed.has(g.k))R.forEach(r=>{at[g.k+'|'+r.k]=rows.length;rows.push({g,r})})});
 const inZ=t=>t>=z[0]&&t<=z[1],ev=(j.events||[]).filter(e=>at[e.o+'|'+e.r]!=null);
 return{axis:{t0:z[0],t1:z[1]},rows,
  spans:(j.spans||[]).filter(s=>at[s.o+'|'+s.r]!=null&&s.t1>=z[0]&&s.t0<=z[1]).map(s=>({...s,row:at[s.o+'|'+s.r]})),
  marks:ev.filter(e=>inZ(e.t)).map(e=>({...e,row:at[e.o+'|'+e.r]})),
  inc:(j.incidents||[]).filter(i=>i.t1>=z[0]&&i.t0<=z[1])}};
// 축 눈금: 보기 좋은 간격(1분 ~ 1일), 자정은 날짜로
const ticks=(t0,t1,w)=>{const S=[60,120,300,600,900,1800,3600,7200,10800,21600,43200,86400,172800,345600,604800],st=S.find(s=>(t1-t0)/s<=w/86)||S[S.length-1],off=-new Date(t0*1000).getTimezoneOffset()*60,o=[];for(let t=Math.ceil((t0+off)/st)*st-off;t<=t1;t+=st)o.push(t);return o};
let evNM=x=>x;      // 그리는 응답의 그룹 이름(그릴 때마다 바꾼다: 타임라인 · 관련 이벤트 패널)
const evName=x=>evNM(x);
const tw=s=>[...String(s)].reduce((w,c)=>w+(c.charCodeAt(0)>0x2e80?12.5:c===' '?3.6:7.4),0);      // 글자 폭 어림(굵은 13px: 영문 · 숫자 7.4, 한글 12.5)
const gName=(n,w)=>{n=String(n);if(tw(n)<=w)return n;let o='';for(const c of n){if(tw(o+c+'…')>w)break;o+=c}return o+'…'};      // 그룹 이름: 칸을 넘을 때만 줄이고 전체 이름은 툴팁
const gHead=(g,L,y0)=>{const k=T(g.role||KN[g.kind]||''),fit=tw(g.name)+tw(k)*.85+14<=L-32;      // 이름이 우선: 종류 글자와 겹치면 종류를 뺀다
 return[sv('text',{x:24,y:y0+17,class:'etlgn'},gName(g.name,L-32)),fit?sv('text',{x:L-8,y:y0+17,'text-anchor':'end',class:'etlgk'},k):null].filter(Boolean)};
const rowName=(r)=>r.sub?`${T(r.lab)} · ${r.sub}`:T(r.lab);
const evTip=(L)=>{const s=[...L].sort((a,b)=>a.t-b.t),k=[];s.slice(0,8).forEach((e,i)=>{if(i)k.push($('hr',{class:'etlhr'}));k.push($('div',{class:'etlt'},$('i',{class:'etld',style:`background:${SC[e.sev]||'var(--unk)'}`}),$('b',T(e.what)),e.from&&e.to&&!String(e.what).includes('→')?$('span',` ${T(e.from)} → ${T(e.to)}`):e.to&&!e.from&&e.kind==='alarm'?$('span',' · ',T(e.to)):null),
  $('div',{class:'mut'},`${md(e.t)} ${tm(e.t).split(' ').pop()} · ${evName(e.o)}`),e.pos?$('div',{class:'etlpos'},T('Path'),' ',e.pos):null,e.gws&&e.gws.length>1?$('div',{class:'mut'},e.gws.join(', ')):null,e.why?$('div',{class:'etlwy'},T(e.why)):null,$('div',{class:'mut etlsrc'},T(e.src),e.who?` · ${e.who}`:''))});if(s.length>8)k.push($('div',{class:'mut'},T(`+${s.length-8} more`)));return k};
// 그리기
const evtDraw=(vm,W,on)=>{const{t0,t1}=vm.axis,L=Math.min(250,Math.max(190,W*.2)),R=14,TOP=44,RH=26,GH=26,PW=W-L-R,X=t=>L+(t-t0)/(t1-t0||1)*PW,k=[],Y=[];let y=TOP;
 vm.rows.forEach(r=>{Y.push(y);y+=r.grp?GH:RH});const H=y+6,yb=TOP,ye=y;
 // 행 배경 · 이름
 vm.rows.forEach((r,i)=>{const y0=Y[i];if(r.grp){const c=sv('g',{class:'etlg',tabindex:0,role:'button','aria-expanded':String(r.open)},sv('rect',{x:0,y:y0,width:W,height:GH,class:'etlgr'}),sv('path',{d:r.open?`M8 ${y0+10}l4.5 5 4.5-5`:`M10 ${y0+8.5}l5 4.5-5 4.5`,class:'etlca'}),...gHead(r.g,L,y0));if(gName(r.g.name,L-32)!==r.g.name)c._tip=()=>[$('b',r.g.name)];c.onclick=()=>on.toggle(r.g.k);c.onkeydown=e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();on.toggle(r.g.k)}};k.push(c);return}
  const lab=sv('text',{x:L-8,y:y0+17,'text-anchor':'end',class:'etll'},T(r.r.lab),r.r.sub?sv('tspan',{class:'etll2'},' · '+r.r.sub):'');if(r.r.full&&r.r.full.length>1)lab._tip=()=>[$('b',T(r.r.lab)),...r.r.full.map(n=>$('div',n))];if(r.r.unk)lab._tip=()=>[T('NSX alarms could not be read')];
  k.push(sv('rect',{x:L,y:y0,width:PW,height:RH,class:i%2?'etlr':'etlr0'}),lab)});
 // 눈금 · 날짜
 const tk=ticks(t0,t1,PW);let lastD='';tk.forEach(t=>{const x=X(t),d=md(t),nd=d!==lastD&&(new Date(t*1000).getHours()===0&&new Date(t*1000).getMinutes()===0);k.push(sv('line',{x1:x,x2:x,y1:TOP-4,y2:ye,class:nd?'etlgd':'etlgl'}),sv('text',{x,y:TOP-8,'text-anchor':'middle',class:nd?'etlxd':'etlx'},nd?d:hm(t)));lastD=d});
 // 사고 구간: 띠 + 위쪽 번호
 let px=-99;vm.inc.forEach(c=>{const x0=Math.max(L,X(c.t0)-3),x1=Math.min(L+PW,X(c.t1)+3),w=Math.max(6,x1-x0),sel=on.sel&&on.sel.type==='inc'&&on.sel.id===c.id,cx=x0+w/2;
  const band=sv('rect',{x:x0,y:yb,width:w,height:ye-yb,class:'etlib'+(sel?' on':'')});band._tip=()=>incTip(c);band.onclick=()=>on.inc(c);k.push(band);
  const fits=cx-px>=22,p=sv('g',{class:'etlip'+(sel?' on':''),tabindex:0,role:'button','aria-label':T(`Incident ${c.id}`)},sv('rect',{x:cx-10,y:4,width:20,height:16,rx:8}),sv('text',{x:cx,y:15.5,'text-anchor':'middle'},String(c.id)));p._tip=()=>incTip(c);p.onclick=()=>on.inc(c);p.onkeydown=e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();on.inc(c)}};if(fits){k.push(p);px=cx}});      // 번호가 겹치면 띠만(띠에도 툴팁 · 클릭)
 // 상태 구간(알람은 가는 막대)
 vm.spans.forEach(s=>{const y0=Y[s.row],x0=Math.max(L,X(s.t0)),x1=Math.min(L+PW,X(s.t1)),w=Math.max(1.5,x1-x0),c=SC[s.sev]||'var(--unk)';
  const al=!!s.alarm,b=sv('rect',{x:x0,y:al?y0+16:y0+6,width:w,height:al?4:14,rx:al?2:3,class:'etls'+(al?' al':'')+(s.unk?' unk':''),style:`--c:${c}`});b._tip=()=>[$('b',T(s.st)),$('div',{class:'mut'},`${md(s.t0)} ${hm(s.t0)} – ${md(s.t1)} ${hm(s.t1)} · ${dur(s.t1-s.t0)}`)];k.push(b);
  if(!al&&w>T(s.st).length*5.9+9)k.push(sv('text',{x:x0+6,y:y0+17,class:'etlst'+(s.unk?' unk':''),style:`--c:${c}`},T(s.st)))});
 // 표식: 가까운 것(7px)은 하나로 묶고 개수를 보인다. 이름은 자리가 있을 때만
 const byRow={};vm.marks.forEach(m=>(byRow[m.row]=byRow[m.row]||[]).push(m));
 Object.entries(byRow).forEach(([ri,M])=>{M.sort((a,b)=>a.t-b.t);const cl=[];M.forEach(m=>{const x=X(m.t),c=cl[cl.length-1];if(c&&x-c.x1<7){c.L.push(m);c.x1=x}else cl.push({x0:x,x1:x,L:[m]})});const y0=Y[+ri],ym=y0+13;
  cl.forEach((c,ci)=>{const x=(c.x0+c.x1)/2,w=c.L.reduce((a,m)=>SR[m.sev]>SR[a.sev]?m:a,c.L[0]),col=SC[w.sev]||'var(--unk)',n=c.L.length,sel=on.sel&&on.sel.type==='ev'&&c.L.some(m=>on.sel.ids.includes(m.i));
   const sh=n>1?[sv('circle',{cx:x,cy:ym,r:8,class:'etlm',style:`--c:${col}`}),sv('text',{x,y:ym+3.5,'text-anchor':'middle',class:'etlmn'},n>99?'99+':String(n))]:[w.sev==='bad'?sv('path',{d:`M${x} ${ym-6.5}l6.5 6.5-6.5 6.5-6.5-6.5z`,class:'etlm',style:`--c:${col}`}):w.sev==='warn'?sv('path',{d:`M${x} ${ym-6.5}l6.5 11.5h-13z`,class:'etlm',style:`--c:${col}`}):sv('circle',{cx:x,cy:ym,r:5,class:'etlm'+(w.sev==='info'?' hol':''),style:`--c:${col}`})];
   const gm=sv('g',{class:'etlmk'+(sel?' on':''),tabindex:0,role:'button','aria-label':`${hm(w.t)} ${T(w.what)}`},...sh);gm._tip=()=>evTip(c.L);gm.onclick=e=>{e.stopPropagation();on.pick(c.L)};gm.onkeydown=e=>{if(e.key==='Enter'){e.preventDefault();on.pick(c.L)}};k.push(gm);
   // 이름: 구간이 없는 행(BFD · vCenter · 설정 · 알람 열림)에만, 다음 표식 앞까지 자리가 있을 때
   const nx=ci+1<cl.length?cl[ci+1].x0:L+PW,lab=n>1?'':T(w.what),room=nx-x-14;if(lab&&!vm.spans.some(s=>s.row===+ri&&!s.alarm)&&room>40){const tx=lab.length*6.2>room?lab.slice(0,Math.max(3,Math.floor(room/6.2)-1))+'…':lab;k.push(sv('text',{x:x+9,y:ym+4,class:'etlml'},tx))}})});
 // 확대 선택 상자(끌기)
 const zr=sv('rect',{x:0,y:yb,width:0,height:ye-yb,class:'etlz',visibility:'hidden'});k.push(zr);
 const s=svg(W,H,k,'etl');s.setAttribute('role','img');s.setAttribute('aria-label',T('Event timeline'));
 let d0=null;const sx=e=>{const b=s.getBoundingClientRect();return(e.clientX-b.left)*W/b.width};
 s.addEventListener('pointerdown',e=>{const x=sx(e);if(x<L||e.button)return;d0=x;s.setPointerCapture(e.pointerId)});
 s.addEventListener('pointermove',e=>{if(d0==null)return;const x=Math.max(L,Math.min(L+PW,sx(e)));zr.setAttribute('x',Math.min(d0,x));zr.setAttribute('width',Math.abs(x-d0));zr.setAttribute('visibility',Math.abs(x-d0)>4?'visible':'hidden')});
 s.addEventListener('pointerup',e=>{if(d0==null)return;const x=Math.max(L,Math.min(L+PW,sx(e))),a=Math.min(d0,x),b=Math.max(d0,x);d0=null;zr.setAttribute('visibility','hidden');if(b-a>6){const T_=v=>t0+(v-L)/PW*(t1-t0);on.zoom([T_(a),T_(b)])}});
 // 시간 이동: 휠 = 앞뒤로 이동, Ctrl(⌘)+휠 · 트랙패드 오므리기 = 마우스 자리 기준 확대 · 축소, 두 번 클릭 = 전체 기간
 if(on.view){const w=t1-t0;
  // 페이지 스크롤은 살린다(차트 LChart.RULES 와 같은 규칙): 그림 위에 0.35초 머문 뒤 · 클릭한 뒤 · Ctrl(⌘) · 가로 휠만 그림을 움직인다
  const arm=()=>{clearTimeout(on.armT);on.armT=setTimeout(()=>{on.arm=1},350)};
  s.addEventListener('pointerenter',e=>{if(e.pointerType==='mouse')arm()});s.addEventListener('pointerleave',()=>{clearTimeout(on.armT);on.arm=0});s.addEventListener('pointerdown',()=>{on.arm=1});
  s.addEventListener('wheel',e=>{const x=sx(e);if(x<L)return;if(!(e.ctrlKey||e.metaKey||on.arm||Math.abs(e.deltaX)>Math.abs(e.deltaY))){arm();return}e.preventDefault();const tc=t0+(x-L)/PW*w;
   if(e.ctrlKey||e.metaKey){const f=Math.exp(Math.max(-.6,Math.min(.6,e.deltaY*.0025)));on.view(tc-(tc-t0)*f,tc+(t1-tc)*f)}
   else{const d=Math.abs(e.deltaX)>Math.abs(e.deltaY)?e.deltaX:e.deltaY;const m=d/PW*w*1.2;on.view(t0+m,t1+m)}},{passive:false});
  s.addEventListener('dblclick',e=>{if(sx(e)>=L)on.zoom(null)});
  s.setAttribute('tabindex','0');
  s.addEventListener('keydown',e=>{const k=e.key,m=w*.15;if(k==='ArrowLeft')on.view(t0-m,t1-m);else if(k==='ArrowRight')on.view(t0+m,t1+m);else if(k==='+'||k==='=')on.view(t0+w*.2,t1-w*.2);else if(k==='-'||k==='_')on.view(t0-w*.25,t1+w*.25);else if(k==='0'||k==='Home')on.zoom(null);else return;e.preventDefault();on.kf=1})}
 return s};
// 기간 단추: 한 번 눌러 바로 바꾼다. pm = 기준 시각 앞뒤(관련 이벤트)
const RANGES=[[1,'1h'],[6,'6h'],[24,'24h'],[72,'3d'],[168,'7d'],[336,'14d'],[720,'30d']];
const rangeChips=(cur,pick,pm)=>$('div',{class:'seg etlrng',role:'group','aria-label':T(pm?'Period before and after':'Period')},RANGES.map(([h,t])=>$('button',{type:'button',class:h===cur?'on':'','aria-pressed':String(h===cur),title:T(pm?`${t} before and after`:`Last ${t}`),onclick:()=>pick(h)},(pm?'±':'')+T(t))));
const nextRange=need=>(RANGES.find(([h])=>h>=need)||[0])[0];
const incTip=c=>[$('b',T(`Incident ${c.id}`)),$('div',{class:'mut'},`${md(c.t0)} ${tm(c.t0).split(' ').pop()} – ${tm(c.t1).split(' ').pop()} · ${dur(Math.max(1,c.t1-c.t0))}`),$('div',T(`${c.n} events · ${c.bad} problems`)),$('div',{class:'etlwy'},`${evName(c.first.o)}: ${T(c.first.what)}${c.first.to&&!String(c.first.what).includes('→')?' · '+T(c.first.to):''}`),$('div',{class:'mut'},(c.objs||[]).map(evName).join(', ')),$('div',{class:'mut etlsrc'},T('Select to list its events'))];
// 서비스 경로: 단계 칩(시작점 → … → NSX Manager). 이벤트의 '경로상 위치'와 같은 번호
const pathBar=P=>$('div',{class:'etlpath'},$('span',{class:'mut'},T('Service path from'),' ',$('b',P.label||P.start)),...(P.steps||[]).map(st=>$('span',{class:'etlps'},$('b',String(st.n)),' ',T(st.role),' ',$('span',st.name),st.ha?$('small',{class:'mut'},' '+Object.entries(st.ha).map(([e,h])=>`${e} ${h}`).join(' · ')):''),),...(P.notes||[]).map(n=>$('span',{class:'mut etlpn'},T(n))));
// 공용 '관련 이벤트' 패널: 도구 결과 아래에 붙인다. o = {ids, topic, kinds, t(기준 시각), hours, title}. 붙이는 곳: Control Plane and Clock(topic clock)
const relState=new WeakMap();
LTools.related=o=>{const box=$('div',{class:'etlrelw'}),V={z:null,sel:null,hide:new Set(),closed:new Set()};let H=+(ls('rel:h')||o.hours||24);
 if(!RANGES.some(([h])=>h===H))H=24;
 const more=z=>{const c=o.t||Date.now()/1e3,n=nextRange(Math.max(c-z[0],z[1]-c)/3600);if(!n||n<=H)return false;H=n;ls('rel:h',H);go(z);return true};
 const go=async keep=>{box.replaceChildren(load('Reading related events'));try{const j=await api('/api/tools/related',{ids:o.ids,topic:o.topic||'',kinds:o.kinds||[],t:o.t||0,hours:H});V.z=keep&&keep[0]>j.from?keep:null;V.sel=null;box.replaceChildren(...evtRes(j,V,{compact:1,title:o.title||'Related events',tools:[rangeChips(H,h=>{H=h;ls('rel:h',H);go()},1)],more}))}catch(x){box.replaceChildren(err(x))}};
 go();return box};
LTools.evtVM=evtVM;LTools.evtZ=()=>eV.z;LTools.evtTicks=ticks;LTools.evtSel=v=>{if(v)eS=v;return eS};LTools.evtStart=v=>{eStart=v||'';ls('evt:start',eStart)};      // 시험 · 다른 화면에서 대상 미리 담기
// 범례: 접어 두고 마우스를 올리면 펼친다
const evLegend=()=>{const sw=(c,t,cls)=>$('span',{class:'etlk'},$('i',{class:cls||'etlks',style:`--c:${c}`}),T(t));const d=$('details',{class:'etllg'},$('summary','Legend'),$('div',{class:'etllgb'},
 $('div',$('b','State'),sw('var(--ok)','Active · Up · Established'),sw('var(--inf)','Standby'),sw('var(--warn)','Init · Sync · Degraded'),sw('var(--bad)','Down · Offline'),$('span',{class:'etlk'},$('i',{class:'etlkn'}),T('No record in the device history'))),
 $('div',$('b','Event'),$('span',{class:'etlk'},$('i',{class:'etlkm bad'}),T('Down or failed')),$('span',{class:'etlk'},$('i',{class:'etlkm warn'}),T('Changed')),$('span',{class:'etlk'},$('i',{class:'etlkm ok'}),T('Up or recovered')),$('span',{class:'etlk'},$('i',{class:'etlkm info'}),T('Other')),$('span',{class:'etlk'},$('i',{class:'etlkm n'},'3'),T('Events close together'))),
 $('div',$('b','Other'),sw('var(--bad)','Open NSX alarm','etlka'),$('span',{class:'etlk'},$('i',{class:'etlki'},'1'),T('Incident: events within 90 s across rows')))));
 d.addEventListener('mouseenter',()=>d.open=true);d.addEventListener('mouseleave',()=>d.open=false);return d};
const evtRes=(j,V=eV,o={})=>{const eV=V,E=j.events||[],ue=[...new Set((j.errors||[]).map(e=>e.edge))],fig=$('div',{class:'etlw'}),tbl=$('div'),bar=$('div',{class:'row etlbar'}),hd=$('span',{class:'mut'});
 const lanes=[...new Set((j.objs||[]).flatMap(g=>g.rows.map(r=>r.lane)))];
 let pend=null,busy=0;const full=[j.from,j.t];
 const on={view:(a,b)=>{pend=[a,b];if(busy)return;busy=1;requestAnimationFrame(()=>{busy=0;const[a0,b0]=pend;let w=Math.max(120,b0-a0),a=a0,b=a0+w;const F=full[1]-full[0];
   if((a<full[0]-1||w>F+1)&&o.more&&o.more([a,Math.min(b,full[1])]))return;      // 읽은 범위 밖: 더 넓게 다시 읽는다
   if(w>=F){eV.z=null}else{if(a<full[0]){a=full[0];b=a+w}if(b>full[1]){b=full[1];a=b-w}eV.z=[a,b]}const kf=on.kf;on.kf=0;draw();if(kf){const g=fig.querySelector('svg');g&&g.focus()}})},toggle:k=>{eV.closed.has(k)?eV.closed.delete(k):eV.closed.add(k);draw()},zoom:z=>{eV.z=z;draw()},inc:c=>{eV.sel=eV.sel&&eV.sel.type==='inc'&&eV.sel.id===c.id?null:{type:'inc',id:c.id,t0:c.t0,t1:c.t1};draw()},pick:L=>{eV.sel={type:'ev',ids:L.map(m=>m.i)};draw()}};
 const draw=()=>{const nmap=new Map((j.objs||[]).map(g=>[g.k,g.name]));evNM=x=>nmap.get(x)||x;const z=eV.z||[j.from,j.t],W=Math.max(760,Math.round((fig.clientWidth||(fig.parentNode&&fig.parentNode.clientWidth)||1000)));fig.replaceChildren(evtDraw(evtVM(j,{z:eV.z,hide:eV.hide,closed:eV.closed}),W,on));
  hd.textContent=`${md(z[0])} ${hm(z[0])} – ${md(z[1])} ${hm(z[1])}`;
  bar.replaceChildren(...lanes.map(l=>$('button',{type:'button',class:'chip etlc'+(eV.hide.has(l)?'':' on'),'aria-pressed':String(!eV.hide.has(l)),onclick:()=>{eV.hide.has(l)?eV.hide.delete(l):eV.hide.add(l);draw()}},LN[l]||l)),$('span',{class:'grow'}),
   eV.z?$('button',{type:'button',class:'s',onclick:()=>{eV.z=null;draw()}},'Reset zoom'):null,$('span',{class:'mut etlhint'},T('Rest the pointer, then wheel: move in time · Ctrl+wheel: zoom · Drag: zoom to a range · Double-click: whole period')),evLegend());
  table_()};
 const table_=()=>{const z=eV.z||[j.from,j.t],sel=eV.sel,vis=new Set((j.objs||[]).flatMap(g=>g.rows.filter(r=>!eV.hide.has(r.lane)).map(r=>g.k+'|'+r.k)));
  let L=E.filter(e=>vis.has(e.o+'|'+e.r)&&e.t>=z[0]&&e.t<=z[1]);let lab='';
  if(sel&&sel.type==='inc'){L=E.filter(e=>vis.has(e.o+'|'+e.r)&&e.t>=sel.t0&&e.t<=sel.t1+0.5);lab=T(`Incident ${sel.id}`)}else if(sel&&sel.type==='ev'){const S=new Set(sel.ids);L=E.filter(e=>S.has(e.i));lab=T('Selected events')}
  const rn=e=>{const g=(j.objs||[]).find(g=>g.k===e.o),r=g&&g.rows.find(r=>r.k===e.r);return r?rowName(r):''};
  tbl.replaceChildren($('div',{class:'card'},$('div',{class:'row',style:'gap:10px;margin-bottom:8px;flex-wrap:wrap'},$('h2',{style:'margin:0'},'Events'),lab?$('span',{class:'chip on'},lab,` · ${L.length}`):$('span',{class:'mut'},String(L.length)),
    sel&&sel.type==='inc'?$('button',{type:'button',class:'s',onclick:()=>{const d=Math.max(60,(sel.t1-sel.t0)*.3);eV.z=[sel.t0-d,sel.t1+d];draw()}},'Zoom to incident'):null,sel?$('button',{type:'button',class:'s',onclick:()=>{eV.sel=null;draw()}},'Show all'):null),
   table(['Time',...(j.path?['Path']:[]),'Object','Row','Event','Change','Detail','Source'],[...L].sort((a,b)=>a.t-b.t).map(e=>[tm(e.t),...(j.path?[e.pos||'']:[]),evName(e.o),rn(e),$('span',{class:'etlte'},T(e.what)),e.to?{'!':e.sev==='info'?'unk':e.sev,'v':e.from?`${T(e.from)} → ${T(e.to)}`:T(e.to)}:'',$('span',{class:'etltd'},T(e.why||''),e.who?$('span',{class:'mut'},` · ${e.who}`):''),T(e.src)]),[],{page:25,empty:ue.length?'No events were read. See the errors above.':'No events in this period'})))};
 const fixc=(j.clocks||[]).filter(c=>c.fixed),Inc=j.incidents||[];
 const card=$('div',{class:'card'+(o.compact?' etlrel':'')},$('div',{class:'row',style:'margin-bottom:8px;gap:10px'},$('h2',{class:'grow',style:'margin:0'},o.title||'Timeline'),hd,...(o.tools||[])),
   j.path?pathBar(j.path):'',
   ue.length?$('p',{class:'t-unk',style:'font-weight:600;margin:0 0 8px'},T(`Not all read: part of the history of ${ue.length} object(s) could not be read (${ue.join(', ')}). Events from them may be missing; this is not a result of no events.`)):'',
   sumBar([['Events',E.length],['Incidents',Inc.length,null,Inc.length?$('span',{class:'mut'},T(`Last: ${md(Inc[Inc.length-1].t0)} ${hm(Inc[Inc.length-1].t0)}`)):null],['Problems',E.filter(e=>e.sev==='bad').length],['Objects',(j.objs||[]).length]]),
   bar,fig,fixc.length?$('p',{class:'mut etlnote'},T('Edge times corrected by the Edge clock offset (get clock)')+': '+fixc.map(c=>`${c.edge} ${c.skew>0?'+':''}${c.skew.toFixed(1)} s`).join(', ')):'');
 const res=[card,...(j.notes||[]).map(n=>$('p',{class:'t-warn'},T(n))),errs(j.errors),(j.empty||[]).length?$('p',{class:'mut'},T('Read with no entries (the command ran and returned no records; this is not a read failure)')+': '+j.empty.slice(0,20).map(x=>T(x)).join(', ')+(j.empty.length>20?` +${j.empty.length-20}`:'')):'',tbl,
  !o.compact&&(j.now||[]).length?$('div',{class:'card'},$('h2','Current state'),table(['Object','Type','Item','State','Since','Detail'],j.now.map(n=>[evName(n.o),LN[n.lane]||n.lane,n.obj,{'!':/^(up|established|active|stable)/i.test(n.state||'')?'ok':/standby/i.test(n.state||'')?'info':/degraded|unknown/i.test(n.state||'')?'warn':'bad','v':n.state||''},n.since?tm(n.since):'—',n.bfd?'BFD '+n.bfd:n.diag||n.detail||'']),[],{page:25})):null];
 requestAnimationFrame(draw);let rw=0;const ro=new ResizeObserver(()=>{const w=fig.clientWidth;if(w&&Math.abs(w-rw)>40){rw=w;draw()}});ro.observe(fig);
 return res};
// ── Control Plane and Clock
let cS=[],cLast=null;LTools.clkSel=v=>{if(v)cS=v;return cS};      // 시험 · 다른 화면에서 대상 미리 담기
window.vClk=()=>{const g=gen,out=$('div');const show=j=>out.replaceChildren(...clkRes(j),LTools.related({ids:[...(tree.mgr||[]).map(m=>m.id),...cS],topic:'clock',kinds:['alarm','tn','cluster','vc'],t:j.t,title:'Related events: clock, NTP, certificates and connections'}));if(!cS.length)cS=[...tree.edges.filter(e=>!e.error).slice(0,6),...(fdev('host').length?fdev('host'):tree.hosts).filter(h=>!h.nonsx&&!h.error).slice(0,6)].map(x=>x.id);
 const run=async()=>{const ids=[...(tree.mgr||[]).map(m=>m.id),...cS];out.replaceChildren(load('Reading clocks and connections'));try{const j=await api('/api/tools/clock',{ids});cLast=j;if(LG.has(g))show(j)}catch(x){out.replaceChildren(err(x))}};
 const{lay,bx}=withTree(['edge','host','vcsa','mgr'],[{label:'Edges, hosts and vCenter',kinds:['edge','host','vcsa','mgr'],max:20,get:()=>cS,set:v=>cS=v,ok:x=>!x.error,none:'Managers only'}]);
 lay.sec.replaceChildren(LTools.head('clk'),$('div',{class:'card'},$('h2','Control Plane and Clock'),$('p',{class:'mut'},'NSX Managers are always included. The clock offset is measured against this appliance; ± is half the round-trip time of the read.'),
  bx,
  $('div',{class:'row',style:'margin-top:12px'},$('span',{class:'grow'}),runBtn('Check',run))),out);
 if(cLast)show(cLast)};
const gauge=(v,e,w,b)=>{if(v==null)return $('span',{class:'mut'},'—');const W=150,lim=Math.max(b*1.6,Math.abs(v)+(e||0)),X=x=>W/2+x/lim*(W/2-4),c=Math.abs(v)>=b?'var(--bad)':Math.abs(v)>=w?'var(--warn)':'var(--ok)';
 const s=svg(W,18,[sv('rect',{x:X(-w),y:5,width:X(w)-X(-w),height:8,class:'ckok'}),sv('line',{x1:W/2,x2:W/2,y1:2,y2:16,class:'ck0'}),...(e?[sv('rect',{x:X(v-e),y:7,width:Math.max(1,X(v+e)-X(v-e)),height:4,fill:c,opacity:.35})]:[]),sv('circle',{cx:X(v),cy:9,r:4.2,fill:c})],'ckg');
 return $('span',{class:'ckw'},s,$('b',{style:`color:${c}`},`${v>0?'+':''}${v} s`),e!=null?$('small',{class:'mut'},`±${e}`):null)};
const clkRes=j=>{const R=j.rows||[],C=j.cluster||{},kn={mgr:'NSX Manager',edge:'Edge',host:'Host',vc:'vCenter'};
 const ctl=r=>r.kind==='mgr'||r.kind==='vc'?'':r.ctrl==null?$('span',{class:'t-unk'},T('Could not read')):(r.ctrl||[]).filter(c=>c.status!=='not used').map(c=>`${c.ip} ${c.status}${c.master?' (master)':''}`).join(', ')||'—',mg=r=>r.kind==='mgr'||r.kind==='vc'?'':r.mgr==null?$('span',{class:'t-unk'},T('Could not read')):(r.mgr||[]).map(m=>`${m.ip} ${m.state}`).join(', ')||'—';
 const rows=R.map(r=>[sevLbl(r.sev),r.name,kn[r.kind]||r.kind,r.msg?$('span',{class:'mut',style:'white-space:normal;display:inline-block;max-width:560px'},r.msg):gauge(r.skew,r.err,j.warn,j.bad),r.ntp_note?$('span',{style:'white-space:normal'},T(r.ntp_note)):r.peer?`${r.peer.mark||''}${r.peer.server} · stratum ${r.peer.st} · reach ${r.peer.reach}`:(r.ntp||'—'),ctl(r),mg(r),$('span',{style:'white-space:normal'},[...(r.why||[]).map(t=>T(t)),...unkTxt(r.unread)].join(' · '))]);
 const ct=j.certs||{rows:[]},cr=[...(ct.rows||[])].sort((a,b)=>a.days-b.days);
 return[$('div',{class:'card'},$('div',{class:'row',style:'margin-bottom:8px'},$('h2',{class:'grow',style:'margin:0'},'Control plane'),$('span',{class:'mut'},tm(j.t))),
  $('p',{class:j.sev==='unknown'?'t-unk':'t-'+(j.sev||'unk'),style:'font-weight:600;margin:0 0 8px'},j.sev==='unknown'?((j.counts||{}).unknown?T(`Not all checked: ${(j.counts||{}).unknown} device(s) could not be checked. The result is not shown as normal.`):T(`Not all checked: ${(j.top_unread||[]).map(u=>T(u.what)).join(', ')} could not be read. The result is not shown as normal.`)):T(j.sev==='bad'?'Critical':j.sev==='warn'?'Warning':'Normal')),
  (j.top||[]).length?$('ul',{class:'tlist',style:'margin:0 0 8px'},...j.top.map(z=>$('li',{class:'t-'+z.sev},T(z.text)))):'',      // QA N-4: 클러스터 상태 · 사용 중인 인증서 만료도 요약에
  sumBar([['Management cluster',C.mgmt||'—'],['Control cluster',C.ctrl||'—'],['Managers online',C.online!=null?`${C.online}/${(C.online||0)+(C.offline||0)}`:'—'],[T(`Clock over ${j.warn} s`),R.filter(r=>r.skew!=null&&Math.abs(r.skew)>=j.warn).length],['Certificates expiring in 30 days',ct.msg?'—':ct.soon!=null?ct.soon:cr.filter(c=>c.days<30).length]]),
  table(['Result','Device','Type','Clock offset','NTP','Controller','Managers','Finding'],rows,[],{page:25}),
  $('p',{class:'mut'},T(`Green band = within ±${j.warn} s. Red from ${j.bad} s: TLS, tokens and log correlation start to fail.`))),
  unkBox([...(j.top_unread||[]).map(u=>Object.assign({},u,{what:T(u.what)})),...R.flatMap(r=>(r.unread||[]).map(u=>Object.assign({},u,{what:`${r.name} · ${T(u.what)}`})))],'Not checked'),
  $('div',{class:'card'},$('h2','Certificates'),(ct.unread||[]).length?$('p',{class:'t-unk'},T(`Expiry not known for ${ct.unread.length} certificate(s): the certificate could not be parsed`),': ',ct.unread.slice(0,5).map(u=>`${u.name} (${u.why})`).join('; ')):'',ct.msg?$('p',{class:'t-unk'},T('Certificates were not read')+': '+ct.msg):cr.length?table(['Result','Name','Used by','Category','Expires','Days left'],cr.map(c=>[{'!':c.sev,'v':c.sev==='bad'?'Expires soon':c.sev==='warn'?'Within 30 days':'OK'},c.name,(c.used||[]).join(', ')||$('span',{class:'mut'},'Not used'),c.cat||'',tm(c.until),c.days]),[5],{page:25}):$('p',{class:'mut'},'No certificate was read.'))]};
})();
