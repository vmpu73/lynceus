'use strict';
// 개체 범위 넓히기(cover-n1): 한 종류 장비만 받던 진단을 같은 서비스를 이루는 개체 전체로 잇는다. 서버 app/cover.py · app/tools2.py(TEP MTU).
//  · 탭 결과 바로가기(window.TabX, app.js 의 탭 결과 뒤): Edge 'TEP tunnels' · 'BFD', 호스트 'TEP tunnels (BFD)', VMkernel 'TEP · overlay' → 이 터널들 MTU 시험 · Geneve 캡처,
//    Gateway 'HA · failover' → Edge Failover analysis · Edge BFD, Gateway 'BFD' → Edge 의 터널 BFD
//  · 세그먼트 · Tier-0 · Tier-1(논리 구조도 개체 'lst:') 아래 진단 탭: 상태 · 포트(또는 연결된 세그먼트) · 알람 (GET /api/cover/lobj)
//  · Edge 코어 화면: Edge VM 이 올라간 ESX 호스트의 CPU 사용 · 코어 사용, Edge VM 의 CPU ready · co-stop (GET /api/cover/edgehost, vCenter 20초 값)
//  · 캡처: TEP 인 VMkernel 지점을 고르면 필터를 Geneve(udp port 6081)로 미리 채운다 (GET /api/cover/teps, NSX transport node 상태)
(()=>{
if(typeof window.detail!=='function')return;
const txt=s=>document.createTextNode(String(s??''));
if(window.LTools&&LTools.meta&&LTools.meta.dcmd){LTools.meta.dcmd[1]='Runs read-only commands on several Edges, hosts and NSX Manager nodes side by side.';LTools.meta.dcmd[3]='Edge and NSX Manager NSX CLI get · edge-appctl · ESX shell (read-only list)'}
const bar=(...k)=>$('div',{class:'row cvbar'},...k.filter(Boolean));
const uniq=a=>[...new Set(a.filter(Boolean))];
// ── TEP MTU 시험으로: 출발 = 이 장비(또는 vmk), 대상 = 터널 상대(인벤토리에 있으면 개체, 없으면 TEP 주소)
const tepGo=(src,S,from)=>{if(!window.LTools||!LTools.tep)return;const ids=uniq(S.map(z=>z.id&&idx[z.id]?z.id:'')),ips=uniq(S.filter(z=>!(z.id&&idx[z.id])).map(z=>z.ip));
 LTools.tep({src:[src],dst:ids.slice(0,30),ips:[...ips,...(ids.length>30?S.filter(z=>ids.slice(30).includes(z.id)).map(z=>z.ip):[])].slice(0,64),from})};
const tepBtn=(src,S,from)=>S.length&&can('operator','trace')?$('button',{class:'s p',title:T('Open the TEP MTU Test with this device as the source and the remote TEPs of these tunnels as destinations'),onclick:()=>tepGo(src,S,from)},T(`Test MTU of these tunnels (${S.length})`)):null;
const sessOf=(d,types)=>((d.od&&d.od.sess)||[]).filter(z=>!types||types.includes(String(z.type||'').toUpperCase())).map(z=>({ip:z.remote,id:z.id||'',name:z.name||z.remote,state:z.state,local:z.local}));
const TX={
 'edge.tun':(x,d)=>{const S=sessOf(d);return bar($('span',{class:'mut'},T('Geneve tunnels of this Edge.')),tepBtn(x.id,S,`TEP tunnels of ${x.name}`),$('button',{class:'s',onclick:()=>goObj(x.id,'bfd')},'BFD state of the tunnels'))},
 'edge.bfd':(x,d)=>{const S=sessOf(d,['TUNNEL','VLAN']);return bar($('span',{class:'mut'},T('TUNNEL = Edge to host TEP, VLAN = Edge to Edge TEP in the same Edge cluster.')),tepBtn(x.id,S,`Tunnel BFD sessions of ${x.name}`))},
 'host.bfd':(x,d)=>{let S=sessOf(d);if(!S.length)S=(d.rows||[]).map(r=>({ip:r[1],id:'',local:r[0]}));return bar($('span',{class:'mut'},T('Tunnels from the TEPs of this host.')),tepBtn(x.id,S,`TEP tunnels of ${x.name}`))},
 'vmk.tep':(x,d)=>{const t=d.tep;if(!t)return null;const S=(t.peers||[]).map(p=>({ip:p.ip,id:p.id,name:p.name}));
  return bar($('span',{class:'mut'},T(`Overlay TEP ${t.ips.join(', ')} · MTU ${t.mtu}`)),
   can('operator','trace')?$('button',{class:'s p',title:T('Open the TEP MTU Test from this TEP. Destinations are the TEPs it has tunnels to; add more in the test'),onclick:()=>LTools.tep({src:[x.id],dst:uniq(S.map(z=>z.id&&idx[z.id]?z.id:'')).slice(0,30),ips:uniq(S.filter(z=>!(z.id&&idx[z.id])).map(z=>z.ip)),from:`TEP ${t.vmk} of ${x.host_name||''}`})},S.length?T(`Test MTU from this TEP (${S.length} peers)`):T('Test MTU from this TEP')):null,
   can('operator','capture')?$('button',{class:'s',title:T('Capture Geneve (UDP 6081) packets on this VMkernel interface'),onclick:()=>capGeneve(x)},'Capture Geneve here'):null,
   t.host&&idx[t.host]?$('button',{class:'s',onclick:()=>goObj(t.host,'bfd')},'All tunnels of this host'):null)},
 'sr.ha':(x,d)=>{const fo=d.fo||{};if(!fo.edges)return null;
  return bar($('span',{class:'mut'},T('HA of this gateway changes on its Edges.')),...fo.edges.map(e=>idx[e.id]?$('button',{class:'s'+(fo.on?' p':''),title:T(fo.on?'Open Failover analysis on this Edge: what changed first when HA moved':'Open this Edge (Failover analysis is turned off on this appliance; the Edge tabs Edge cluster · HA and BFD show the rest)'),onclick:()=>fo.on&&window.EdgeFO?EdgeFO.open(e.id):goObj(e.id,'cl')},fo.on?T(`Failover analysis · ${e.name}`):T(`${e.name} · ${e.state||''}`)):null),
   ...fo.edges.slice(0,2).map(e=>idx[e.id]?$('button',{class:'s',onclick:()=>goObj(e.id,'bfd')},T(`BFD of ${e.name}`)):null))},
 'sr.bfd':(x,d)=>{const e=tree.edges.find(y=>y.ip===x.edge);return e?bar($('span',{class:'mut'},T('Tunnel (TEP) BFD between transport nodes is on the BFD tab of the Edge.')),$('button',{class:'s',onclick:()=>goObj(e.id,'bfd')},T(`BFD of ${e.name}`))):null}};
window.TabX=(x,k,d,out)=>{const f=TX[x.kind+'.'+k];if(!f||!d)return;try{const e=f(x,d);if(e)out.prepend(e)}catch(e){console.error(e)}};
// ── 캡처: TEP vmk 면 Geneve 필터를 미리 채운다
let TEPV=null,tepvAt=0;const tepvLoad=()=>{if(TEPV&&Date.now()-tepvAt<60000)return;tepvAt=Date.now();api('/api/cover/teps').then(r=>{TEPV=new Set(r.vmk||[])}).catch(()=>{})};
const GEN='udp port 6081';
const T0=window.toggle;if(typeof T0==='function')window.toggle=function(x){const had=picked.some(p=>p.id.split('#')[0]===x.id);const r=T0.apply(this,arguments);if(!had&&x&&x.kind==='vmk'&&TEPV&&TEPV.has(x.id)){const p=picked.find(p=>p.id===x.id);if(p&&!p.expr){p.expr=GEN;toastOk(T('TEP interface: the filter is set to Geneve (UDP 6081). Change it in the point if needed.'))}}return r};
const capGeneve=x=>{if(!picked.some(p=>p.id.split('#')[0]===x.id))T0?T0(x):null;const p=picked.find(p=>p.id===x.id);if(p)p.expr=GEN;capExpr='';go('cap')};
const VC=window.vCap;if(typeof VC==='function')window.vCap=function(){tepvLoad();return VC.apply(this,arguments)};
// ── Edge 코어 화면: Edge VM 이 올라간 ESX 호스트
const sevOf=(v,w,b)=>v==null?'':v>=b?'bad':v>=w?'warn':'';
const pct=(v,w,b)=>v==null?'—':$('span',{class:sevOf(v,w,b)?'t-'+sevOf(v,w,b):''},v.toFixed(1));
function edgeHostCard(){const cores=document.querySelector('main .cores');if(!cores||cores.parentNode.querySelector('.cveh'))return;const ids=(typeof coreSel!=='undefined'?coreSel:[]).filter(i=>idx[i]);if(!ids.length)return;
 const at=$('span',{class:'mut'}),body=$('div'),c=$('div',{class:'card cveh'},$('div',{class:'row',style:'margin-bottom:6px'},$('h2',{class:'grow',style:'margin:0'},'ESX hosts of these Edge VMs'),at),$('p',{class:'mut',style:'margin:0 0 8px'},'When the DPDK cores of an Edge VM are busy, check that its host gives the vCPUs time: CPU ready per vCPU of 5% or more means the Edge waits for a physical core. Read from vCenter every 20 seconds, last minute averaged.'),body);
 cores.after(c);let busy=0;const rd=async()=>{if(!c.isConnected)return clearInterval(iv);if(busy)return;busy=1;try{const r=await api('/api/cover/edgehost?ids='+ids.map(encodeURIComponent).join(','));if(!c.isConnected)return;asOf(at,r.t*1e3,false);
  body.replaceChildren(table(['Edge','Host','Host CPU %','Host core utilization %','Edge VM CPU ready per vCPU %','Edge VM co-stop per vCPU %','Edge vCPUs · host cores','Result'],r.rows.map(z=>z.why?[z.edge,{'!':'unk',v:z.why},'','','','','','']:[
   $('button',{class:'l',onclick:()=>goObj(z.id,'live')},z.edge),z.host_id&&idx[z.host_id]?$('button',{class:'l',onclick:()=>goObj(z.host_id,'xperf')},z.host):z.host,pct(z.host_cpu,85,95),pct(z.host_core,90,98),pct(z.ready,5,10),pct(z.costop,3,6),`${z.vcpu} · ${z.cores??'?'}`,
   {'!':z.sev,v:z.sev==='ok'?'OK':z.sev==='warn'?'Warning':'Critical'}]),[2,3,4,5],{page:10}))}catch(e){body.replaceChildren(err(e))}busy=0};
 const iv=setInterval(rd,20000);rd()}
const CR=window.coreRun;if(typeof CR==='function')window.coreRun=function(){const r=CR.apply(this,arguments);try{requestAnimationFrame(edgeHostCard)}catch(e){console.error(e)}return r};
// ── 세그먼트 · Tier-0 · Tier-1: 구조 카드 아래 진단 탭
const LTAB=new Map(),PT=id=>String(id).slice(4).replace(/\|/g,'/');
const cellify=rows=>(rows||[]).map(r=>r.map(c=>c&&typeof c==='object'&&!c.nodeType&&c.obj&&idx[c.obj]?$('button',{class:'l',onclick:()=>goObj(c.obj,'live')},c.v):c&&typeof c==='object'&&!c.nodeType&&c.lst?$('button',{class:'l',onclick:()=>window.LStruct&&LStruct.open(c.lst,c.v)},c.v):c));
const fix=d=>d&&d.sections?Object.assign({},d,{sections:d.sections.map(z=>Object.assign({},z,{rows:cellify(z.rows)}))}):d&&d.rows?Object.assign({},d,{rows:cellify(d.rows)}):d;
function lobjTabs(sec,x){const path=x.path||PT(x.id),seg=/\/segments\//.test(path),TB=[['status','Status'],['ports',seg?'Ports':'Connected segments'],['alarms','Alarms']];let k=LTAB.get(path)||'status';
 const tabs=$('div',{class:'tabs',role:'tablist'}),out=$('div'),at=$('span',{class:'mut'}),re=$('button',{class:'s',onclick:()=>rd(true)},'Refresh'),c=$('div',{class:'cvlt'},tabs,$('div',{class:'row',style:'margin:10px 0'},re,at),out),g=gen;
 const draw=()=>tabs.replaceChildren(...TB.map(([v,t])=>$('button',{class:v===k?'on':'',role:'tab','aria-selected':String(v===k),onclick:()=>{k=v;LTAB.set(path,v);draw();rd(false)}},t)));
 let busy=0;async function rd(force){if(busy)return;busy=1;re.disabled=true;const kk=k;out.replaceChildren(typeof loadBox==='function'?loadBox('Reading from NSX Manager',1):load());
  try{const r=await VCache.get(VCache.key('lobj',path,kk),()=>api(`/api/cover/lobj?path=${encodeURIComponent(path)}&tab=${kk}`),force);if(!LG.has(g)||kk!==k)return;out.replaceChildren(result(fix(r.d)));asOf(at,r.t,r.cached)}catch(e){if(LG.has(g))out.replaceChildren(err(e))}busy=0;re.disabled=false}
 draw();sec.append(c);rd(false)}
const D1=window.detail;window.detail=function(sec){const r=D1.apply(this,arguments);try{const x=sel;if(x&&x.kind==='lst'&&!sec.querySelector('.cvlt'))lobjTabs(sec,x)}catch(e){console.error(e)}return r};
})();
