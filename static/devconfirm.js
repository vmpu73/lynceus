// 장비에 개체를 만드는 진단 작업(Traceflow · 패킷 캡처 · 지원 번들)을 시작하기 전 확인 창.
// 대상 장비 · 장비에 만들어지는 것 · 정리 방법(자동 · 실패 시) · 필요한 권한을 보여 주고, 사용자가 시작을 누를 때만 true.
// 시작 지점에는 `if(!await devConfirm(kind,ctx))return;` 한 줄만 넣는다(다른 작업과 충돌 최소화).
(()=>{
const RBAC='https://techdocs.broadcom.com/us/en/vmware-cis/nsx/vmware-nsx/4-2/administration-guide/authentication-and-authorization/role-based-access-control.html';
const css=document.createElement('style');css.textContent=`
.dcf{max-width:720px}.dcf .dcf-s{border:1px solid var(--line);border-radius:4px;padding:10px 14px;margin:0 0 10px;background:var(--card)}
.dcf .dcf-h{margin:0 0 6px;padding:0;font-size:13px;font-weight:600;color:var(--mut)}.dcf .dcf-s ul{margin:0;padding-left:18px}.dcf .dcf-s li{margin:2px 0;line-height:1.45}
.dcf .dcf-s li code{font-size:12px}.dcf .dcf-w{border-left:3px solid var(--warn)}.dcf .dcf-src{font-size:12px}`;document.head.append(css);
const mgrs=()=>((typeof tree!=='undefined'&&tree&&tree.mgr)||[]).map(x=>x.name).filter(Boolean);
const pt=id=>{const x=(typeof idx!=='undefined'&&idx[String(id).split('#')[0]])||null;if(!x)return null;
 if(x.kind==='lif'||x.kind==='pport'){const e=((typeof tree!=='undefined'&&tree&&tree.edges)||[]).find(z=>z.ip===x.edge);return{dev:'edge',name:e?e.name:(x.edge||'?'),port:x.name}}
 if(['vmnic','vmk','vnic'].includes(x.kind))return{dev:'host',name:x.host_name||x.host||'?',port:x.name};return null};
// tree.vc 는 vCenter id → 개체(dict). 배열로 오는 경우(tree.vcs)도 받는다. dict 의 키가 id 이므로 id 를 붙여 돌려준다.
const vcList=t=>{const v=t.vcs||t.vc;if(!v)return[];if(Array.isArray(v))return v;if(typeof v==='object')return Object.entries(v).map(([k,x])=>Object.assign({id:k},x&&typeof x==='object'?x:{}));return[]};
// 종류별 내용. 문장은 한 줄씩 번역(ko_ov.json)한다. 권한 근거는 NSX 4.2 Administration Guide의 Role-Based Access Control 표.
const K={
 traceflow:ctx=>({title:'Run Traceflow?',go:'Run Traceflow',
  target:[[T('NSX Manager')+': '+(mgrs().join(', ')||T('the registered NSX Manager'))],[T('Test packet')+`: ${ctx.src||'?'} → ${ctx.dst||'?'}`+(ctx.port?` ${String(ctx.proto||'tcp').toUpperCase()}/${ctx.port}`:'')],['NSX injects the packet at the port of the source vNIC, on the host of the source VM.']],
  make:[['One Traceflow object in NSX: ',$('code','/policy/api/v1/infra/traceflows/nsx-ts-<Lynceus ID>-<random>')],['One test packet sent by NSX from the source vNIC port.']],
  clean:[['Deleted automatically right after the result is read.'],['If deleting fails (for example the connection to NSX Manager drops), Lynceus tries again after 1, 2, 4 … minutes (at most 1 hour apart) and stops after 8 failures; the object then appears in Running Tasks.'],['Lynceus records each Traceflow it creates, so its next start deletes the recorded ones that remain, by ID. Verify clean state (Running Tasks) also finds the leftover nsx-ts objects of this Lynceus.'],['By hand: NSX API DELETE /policy/api/v1/infra/traceflows/<ID>.']],
  perm:[['NSX account registered in Lynceus with Plan & Troubleshoot › Traceflow access. In the NSX 4.2 Policy role table the roles with Full Access are Enterprise Admin, Auditor, Network Admin, Network Operator, Security Admin, Security Operator, Cloud Admin, Cloud Operator, Cloud Partner Admin, LB Admin and LB Operator.'],['Lynceus role: Operator.']],src:RBAC}),
 cap:ctx=>{const P=(ctx.ids||[]).map(pt).filter(Boolean),E=P.filter(p=>p.dev==='edge'),H=P.filter(p=>p.dev==='host'),grp=L=>[...new Set(L.map(p=>p.name))].map(n=>n+' ('+L.filter(p=>p.name===n).map(p=>p.port).join(', ')+')').join(' · ');
  const target=[];if(E.length)target.push([T('NSX Edge')+': '+grp(E)]);if(H.length)target.push([T('ESX host')+': '+grp(H)]);if(!target.length)target.push(['The selected capture points']);target.push([T('Length (seconds)')+`: ${ctx.secs||'?'}`]);
  const make=[],clean=[],perm=[];
  if(E.length){make.push(['Edge: one capture session per point (',$('code','set capture session <1-5> interface <port> direction dual'),'), which adds a span-<n> interface. Session 0 is left for manual use.'],['Edge: a tcpdump process on span-<n>. Packets stream to Lynceus; no file is written on the Edge.']);
   clean.push(['Edge: at the end (time up, Stop or an error) Lynceus runs del capture session <n> and checks that the port is gone.'],['Edge: if that fails, the capture shows "Failed to clean up span-<n>". Lynceus retries at its next start and when Verify clean state runs. By hand: Edge CLI get capture session <n> · del capture session <n>.']);
   perm.push(['Edge: Edge CLI (admin) and Edge root logins over SSH. No NSX Manager role is used.'])}
  if(H.length){make.push(['ESX host: pktcap-uw and tcpdump-uw processes over SSH, limited by timeout to the capture length. Packets stream to Lynceus; no file is written on the host.']);
   clean.push(['ESX host: the processes end with the timeout or Stop. The command carries a Lynceus job tag, so Verify clean state finds and ends any that remain.']);
   perm.push(['ESX host: root login over SSH (SSH enabled on the host). No NSX role is used.'])}
  perm.push(['Lynceus role: Operator.']);return{title:'Start packet capture?',go:'Start capture',target,make,clean,perm}},
 drops:ctx=>{const x=(typeof idx!=='undefined'&&idx[ctx.id])||{},vn=x.kind==='vm'?(x.children||[]).find(c=>c.kind==='vnic')||{}:x,hn=x.kind==='host'?x.name:(vn.host_name||vn.host||'?'),sel={vmnic:`--uplink ${vn.name}`,vmk:`--vmk ${vn.name}`,vnic:`--switchport ${vn.port}`}[vn.kind]||'';return{title:'Start drop capture?',go:'Start capture',lead:'run',
  target:[[T('ESX host')+': '+hn],...(sel?[[T('Capture point')+': '+(vn.kind==='vnic'?`${vn.vm}.${vn.name}`:vn.name)+' ',$('code',sel)]]:[]),[T('Length (seconds)')+`: ${ctx.secs||'?'}`+(ctx.ip?` · IP ${ctx.ip}`:'')]],
  make:[['ESX host: one pktcap-uw --capture Drop process over SSH, limited by timeout to the capture length and by the packet count. Output streams to Lynceus; no file is written on the host.'],['Before and after the capture, drop counters are read (vsish, and vsipioctl for the DFW). Reading changes nothing.']],
  clean:[['The process ends with the timeout or the packet count. The command carries a Lynceus job tag, so Verify clean state (Running Tasks) finds and ends one that remains.'],['By hand: ESX shell ps -c | grep pktcap-uw, then kill the process ID.']],
  perm:[['ESX host: root login over SSH (SSH enabled on the host). No NSX role is used.'],['Lynceus role: Operator.']]}},
 bundle:ctx=>{const t0=(typeof tree!=='undefined'&&tree)||{},pool={mgr:t0.mgr||[],edge:t0.edges||[],host:t0.hosts||[],vc:vcList(t0)},by=k=>(ctx.targets||[]).filter(z=>z.kind===k).map(z=>z.name||((pool[k].find(x=>x.id===z.id)||{}).name)||z.id),N={mgr:'NSX Manager',edge:'NSX Edge',host:'ESX host',vc:'vCenter'},target=[],make=[],clean=[],perm=[];
  for(const k of ['mgr','edge','host','vc']){const n=by(k);if(n.length)target.push([T(N[k])+': '+n.join(', ')])}if(!target.length)target.push(['The selected devices']);
  const nsx=by('mgr').length||by('edge').length;
  if(nsx){make.push(['NSX Manager · Edge: a support bundle archive that NSX writes on the device disk (support-bundles?action=collect).']);clean.push(['NSX Manager · Edge: NSX deletes the archive after Lynceus downloads it. If the download stops, Lynceus calls action=delete_async_response; the result is in the Cleanup column.']);perm.push(['NSX: System › Support Bundle. In NSX 4.2 only Enterprise Admin and Support Bundle Collector have Full Access.'])}
  if(by('vc').length){make.push(['vCenter: a support bundle that the appliance writes on its own disk.']);clean.push(['vCenter: Lynceus deletes it with DELETE /api/appliance/support-bundle/<id> after the download and checks that it is gone from the list.']);perm.push(['vCenter: the vCenter account registered in Lynceus, with the privilege to collect support bundles (Global › Diagnostics, as listed in Broadcom KB 375817). Without it vCenter refuses the request and the bundle shows the error.'])}
  if(by('host').length){make.push(['ESX host: vm-support -s streams the bundle to Lynceus; no file is kept on the host.']);clean.push(['ESX host: Lynceus checks that no vm-support process or new file in /var/tmp · /tmp remains.']);perm.push(['ESX host: root login over SSH.'])}
  if(nsx||by('vc').length)make.push(['The bundle uses CPU and disk on the device while it is generated.']);
  perm.push(['Lynceus role: Operator.']);return{title:'Start support bundles?',go:'Start',target,make,clean,perm,src:nsx?RBAC:''}},
 // CD-N4: 같은 기준(장비에서 프로세스를 시작하는 작업은 시작 전 확인). 파일은 만들지 않지만 장비에 SSH 프로세스를 띄운다
 esxtop:ctx=>({title:'Start esxtop?',go:'Start',lead:'run',
  target:[[T('ESX host')+': '+(ctx.name||T('the hosts you add to the panes'))]],
  make:[['ESX host: one esxtop batch process (esxtop -b -d 2) over SSH for each host shown in a pane. Values stream to Lynceus; no file is written on the host.']],
  clean:[['The process ends when reading stops (Stop, leaving the screen or the inactivity limit). It is limited to 1 hour on the host and carries a Lynceus job tag, so it ends within about a minute when the connection drops, and Verify clean state (Running Tasks) finds one that remains.']],
  perm:[['ESX host: root login over SSH (SSH enabled on the host). Hosts without it show 20-second values from vCenter instead. No NSX role is used.'],['Lynceus role: Viewer.']]}),
 numa:ctx=>{const h=(typeof idx!=='undefined'&&idx[ctx.id])||{};return{title:'Start the NUMA move measurement?',go:'Measure',lead:'run',
  target:[[T('ESX host')+': '+(h.name||ctx.id||'?')],[T('Length (seconds)')+': '+(ctx.secs||'?')]],
  make:[['ESX host: one shell loop over SSH that runs read commands (sched-stats, localcli, vsish get) every 10 or 20 seconds for the measuring time. No file is written and no setting is changed on the host.']],
  clean:[['The loop ends after the measuring time (at most 10 minutes). Stop in Running Tasks closes the SSH connection, and the host ends the command by its time limit.']],
  perm:[['ESX host: root login over SSH (SSH enabled on the host). No NSX role is used.'],['Lynceus role: Operator.']]}},
 // CD2-N2: 'Find path MTU'(probe)는 크기 하나를 3번 보내는 것이 아니라 크기를 여러 번 바꿔 보낸다(app/tools2.py _probe · tep_mtu). Reverse를 고르지 않으면 Edge는 ping을 보내지 않는다
 tep:ctx=>{const nm=L=>(L||[]).map(i=>((typeof idx!=='undefined'&&idx[i])||{}).name||i).join(', '),pr=ctx.mode==='probe',eS=(ctx.src||[]).some(i=>typeof idx!=='undefined'&&idx[i]&&idx[i].kind==='edge'),cl=[...(ctx.csrc||[]),...(ctx.cdst||[])];return{title:'Start the TEP MTU test?',go:'Start test',lead:'run',
  target:[[T('Sources')+': '+([nm(ctx.src),(ctx.csrc||[]).length?T('Clusters')+' '+ctx.csrc.join(', '):''].filter(Boolean).join(' · ')||'?')],[T('Destinations')+': '+([nm(ctx.dst),(ctx.cdst||[]).length?T('Clusters')+' '+ctx.cdst.join(', '):'',(ctx.ips||[]).length?T(`${ctx.ips.length} TEP addresses`):''].filter(Boolean).join(' · ')||'?')],...(cl.length?[[T(`Clusters: up to ${ctx.per||4} hosts each (one per TEP subnet first, then spread by name)`)]]:[]),pr?[T('Packet sizes (bytes)')+': 9000, 1700, 1600, 1500 · '+T('then sizes in between')]:[T('Packet size (bytes)')+': '+(ctx.size?ctx.size+28:'?')]],
  make:[pr?['ESX host: vmkping on the overlay network stack (++netstack=vxlan, DF set, 2 packets per size) over SSH for each TEP pair, up to 6 pairs at a time. It tries 9000, 1700, 1600 and 1500-byte packets (not above the vmk MTU of the source), then up to 6 sizes between the largest pass and the smallest failure: about 10 vmkping runs per pair, at most 60 pairs.']:['ESX host: vmkping on the overlay network stack (++netstack=vxlan, DF set, 3 packets) over SSH for each TEP pair, up to 6 at a time.'],
   ['ESX host and Edge that send pings: the BFD session list is read once (nsxdp-cli bfd sessions list · get bfd-sessions) to show the tunnel state next to each pair.'],
   ...(cl.length||(ctx.dst||[]).length||(ctx.ips||[]).length?[['NSX Manager: GET /api/v1/transport-nodes/state once (TEP addresses of destination hosts and Edges, no login to them).']]:[]),
   eS?(pr?['NSX Edge (source): each source Edge pings the destination TEPs from its TEPs in the tunnel VRF (DF set, 2 packets per size), starting at 9000 bytes and using the MTU the Edge reports. A failing Edge ping takes about 11 seconds and an Edge tests its pairs one after another (at most 20 pairs per Edge).']:['NSX Edge (source): each source Edge sends DF-set pings (2 packets) from its TEPs to the destination TEPs in the tunnel VRF, one pair after another (at most 20 pairs per Edge).']):null,
   ctx.reverse?(pr?['NSX Edge: the tunnel port list is read with the Edge CLI. Reverse: each destination Edge pings the source TEPs from its TEPs (DF set, 2 packets per size), starting at 9000 bytes and using the MTU the Edge reports. A failing Edge ping takes about 11 seconds, and an Edge tests its pairs one after another (at most 20 pairs per Edge), so this can take several minutes.']:['NSX Edge: the tunnel port list is read with the Edge CLI. Reverse: each destination Edge sends DF-set pings (2 packets) from its TEPs to the source TEPs, one pair after another (at most 20 pairs per Edge).']):[eS?'Reverse is not selected, so destination Edges send no ping.':'NSX Edge: only the tunnel port list is read with the Edge CLI. Reverse is not selected, so the Edges send no ping.']].filter(Boolean),
  clean:[['Each ping ends by itself within a few seconds. No file, object or setting remains on the devices.']],
  perm:[['ESX host: root login over SSH (SSH enabled on the host), for source hosts only.'],['NSX Edge: Edge CLI (admin) login. NSX Manager: the registered NSX account, read only.'],['Lynceus role: Operator.']]}},
 collect:ctx=>{const X=(ctx.ids||[]).map(i=>((typeof idx!=='undefined'&&idx[i])||{name:i})),It=ctx.items||[];return{title:'Start collection?',go:'Start collection',lead:'run',
  target:[[T('Objects')+': '+(X.map(x=>x.name).join(', ')||'?')],[T('Period (minutes)')+': '+Math.round((ctx.dur||0)/60)+(It.includes('live')?' · '+T('Interval (seconds)')+': '+(ctx.iv||'?'):'')]],
  make:[['For the whole period Lynceus runs read commands on the devices of the selected objects: live values at each interval (SSH on Edges and hosts with a root login, API on NSX Manager and vCenter).'],...(It.includes('state')?[['State tables: Edge CLI and ESX read commands at the start, at the end and at the state interval.']]:[]),...(It.includes('log')?[['Logs: tail of the device logs at the end, over SSH.']]:[]),['No file, object or setting is created on the devices; the results are kept on Lynceus.']],
  clean:[['Each read command ends by itself. The collection ends at the end of the period or with Stop; then no more commands are sent.']],
  perm:[['NSX Edge: Edge CLI (admin), and Edge root for logs. ESX host: root login over SSH. NSX Manager and vCenter: the accounts registered in Lynceus (read only).'],['Lynceus role: Operator.']]}},
};
const sec=(h,L,w)=>$('div',{class:'dcf-s'+(w?' dcf-w':'')},$('div',{class:'dcf-h',role:'heading','aria-level':'3'},h),$('ul',L.map(l=>$('li',...l))));
window.DEVCONFIRM=K;
// CD2-N6: 머리 문장 · 섹션 제목은 종류에 맞게. 개체를 만드는 작업(Traceflow · 캡처 · 번들)과 명령만 실행하는 작업(esxtop · NUMA · TEP · 드롭 · 수집)
const LEAD={make:['This creates objects on the devices below. Read what is created and how it is cleaned up, then start.','Created on the device'],run:['This runs commands on the devices below. Read what runs and how it ends, then start.','Run on the device']};
window.devConfirm=(kind,ctx={})=>new Promise(res=>{const f=K[kind];if(!f)return res(true);let c,bad='';try{c=f(ctx)}catch(e){console.error(e);bad=String(e&&e.message||e);c={title:'Could not prepare the confirmation',go:'Start',target:[],make:[],clean:[],perm:[]}}
 // CD2-N7: 내용을 만들지 못하면 무엇이 만들어지는지 모르는 채 시작하지 않도록 시작 단추를 끄고 이유를 보인다
 let done=false;const fin=v=>{if(done)return;done=true;res(v);D.close()},L=LEAD[c.lead]||LEAD.make;
 const D=modal(c.title,bad?$('p',{class:'t-bad',role:'alert',style:'margin:0 0 10px'},T('The details of this task could not be prepared, so it cannot be started here. Reload the page and try again')+' ('+bad+')'):$('p',{class:'mut',style:'margin:0 0 10px'},L[0]),
  ...(bad?[]:[sec('Target devices',c.target),sec(L[1],c.make,1),sec('Cleanup',c.clean),sec('Permissions needed',c.perm)]),
  c.src?$('p',{class:'dcf-src mut'},T('Roles: NSX 4.2 Administration Guide, Role-Based Access Control')+' — ',$('a',{href:c.src,target:'_blank',rel:'noopener'},'techdocs.broadcom.com')):'',
  bad?'':$('p',{class:'mut',style:'font-size:12px;margin:0 0 10px'},'Starting is recorded in the Audit Log.'),
  $('div',{class:'row'},$('button',{class:'p',type:'button','data-dcf':'go',disabled:!!bad,onclick:()=>{if(!bad)fin(true)}},c.go),$('button',{type:'button','data-dcf':'no',onclick:()=>fin(false)},'Cancel')));
 D.classList.add('dcf');D.dataset.kind=kind;D.addEventListener('close',()=>{if(!done){done=true;res(false)}})});
})();
