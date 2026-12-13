'use strict';
// Administration › Certificates: NSX Manager System › Certificates 와 같은 구조.
// 탭 3개(Certificates · CSRs · Trusted CA Bundles) · 요약 띠(전체 · 만료 · 사용) · 도구 모음(IMPORT ▾ · GENERATE ▾ · ACTIONS ▾ · EXPAND ALL · 거르기)
// · 분류 거르기(Web · Trusted CA · Device · Other) · 펼침 표 · 바닥(REFRESH · 1 - N of N).
// 서버: /api/certs(웹 인증서 · 백업 · 대기 CSR · 신뢰할 CA), /api/certs/devices(등록 장비가 내보인 인증서, 읽기 전용), POST /api/certs/{csr,import,restore,selfsigned,trust,backup}.
// 장비 인증서 고정 · SSH 호스트 키는 Integrations 기능이라 여기서는 보여 주기만 하고 그쪽으로 연결한다. 지우기는 모두 빨간 확인 창 + 서버 감사 로그.
// app.js 의 공용 함수($, P, load, err, api, modal, cfm, toast, toastOk, dl, menu, ibtn, badge, certChip, certDay, certTs, filePem, fileB64, cn_, pinRv, go, can, gen, LG, ls, T)를 쓴다.
(()=>{const A=window;if(typeof $!=='function')return;
 if(!document.getElementById('crtcss')){const s=document.createElement('style');s.id='crtcss';s.textContent=`
.crt .tabs{margin:0 0 14px}
.crt-ban{margin:0 0 14px}
.crt-sum{display:flex;flex-wrap:wrap;align-items:stretch;border:1px solid var(--line);border-radius:3px;background:var(--card);margin:0 0 14px}
.crt-sum>div{padding:10px 20px;display:flex;flex-direction:column;gap:4px;min-width:0}
.crt-sum>div+div{border-left:1px solid var(--line)}
.crt-sum small{color:var(--mut);font-size:12px;letter-spacing:.02em}
.crt-sum .cs-n{font-size:24px;font-weight:400;line-height:30px;color:var(--fg)}
.crt-sum .cs-r{display:flex;gap:18px;align-items:center;flex-wrap:wrap}
.crt-sum button.cs-k{all:unset;cursor:pointer;display:inline-flex;align-items:center;gap:7px;font-size:14px;color:var(--fg);padding:2px 4px;border-radius:3px}
.crt-sum button.cs-k b{font-size:20px;font-weight:400}
.crt-sum button.cs-k:hover,.crt-sum button.cs-k.on{background:var(--soft);box-shadow:inset 0 -2px 0 var(--ac)}
.crt-sum button.cs-k:focus-visible{outline:2px solid var(--ac);outline-offset:1px}
.crt-sum button.cs-k[disabled]{cursor:default;opacity:.7}
.crt-sum button.cs-k[disabled]:hover{background:none;box-shadow:none}
.crt-ic{display:inline-grid;place-items:center;width:16px;height:16px;border-radius:50%;font:700 10px/1 system-ui;color:#fff;flex:none}
.crt-ic.bad{background:var(--bad)}.crt-ic.warn{background:var(--warn);color:#1b1b1b}.crt-ic.ok{background:var(--ok)}.crt-ic.unk{background:var(--mut)}
.crt-tb{display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin:0 0 10px}
.crt-tb .grow{flex:1}
.crt-tb input.crt-q{width:min(340px,100%);min-height:32px}
.crt-cats{display:flex;align-items:center;gap:6px 18px;flex-wrap:wrap;margin:0 0 10px;font-size:13px}
.crt-cats label{display:inline-flex;align-items:center;gap:6px;cursor:pointer;white-space:nowrap}
.crt-cats input{width:auto;min-height:0;margin:0}
.crt-cats .crt-cn{color:var(--mut)}
.crt-cats .crt-hk{margin-left:auto}
.crt-af{display:flex;gap:8px;align-items:center;margin:0 0 8px;font-size:13px}
.crt-g{width:100%;border-collapse:collapse;table-layout:fixed}
.crt-g th,.crt-g td{text-align:left;vertical-align:middle;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;padding:7px 8px}.crt-g tbody td:not(.c0):not(.c1):not(.c2){white-space:normal;overflow-wrap:anywhere;text-overflow:clip}.crt-g tbody td.c9{white-space:nowrap;overflow-wrap:normal}
.crt-g th{cursor:pointer;user-select:none}
.crt-g th.u::after{content:' ↑';color:var(--mut)}.crt-g th.d::after{content:' ↓';color:var(--mut)}
.crt-g th.nos{cursor:default}
.crt-g td.c0,.crt-g th.c0{width:40px;padding:0 4px 0 12px!important;text-align:left;text-overflow:clip;overflow:visible}
.crt-g td.c1,.crt-g th.c1{width:30px;padding:0!important;text-align:center;text-overflow:clip}
.crt-g td.c2,.crt-g th.c2{width:30px;padding:0!important;text-align:center;text-overflow:clip}
.crt-g input[type=checkbox]{width:auto;min-height:0;margin:0}
.crt-g button.crt-x,.crt-g button.crt-m{all:unset;cursor:pointer;width:24px;height:24px;display:inline-grid;place-items:center;border-radius:3px;color:var(--mut)}
.crt-g button.crt-x:hover,.crt-g button.crt-m:hover{background:var(--soft);color:var(--fg)}
.crt-g button.crt-x:focus-visible,.crt-g button.crt-m:focus-visible{outline:2px solid var(--ac)}
.crt-g button.crt-x svg{transition:transform .12s}
.crt-g tr.open button.crt-x svg{transform:rotate(90deg)}
.crt-g tr.sel td{background:color-mix(in srgb,var(--ac) 12%,transparent)}
.crt-g tr.crt-d>td{background:var(--soft);white-space:normal;padding:14px 16px 16px 112px!important;cursor:default}
.crt-g tr.crt-d:hover>td{background:var(--soft)}
.crt-g tr.crt-d.d1>td{padding-left:42px!important}
.crt-g .crt-nm{font-weight:500}
.crt .crt-sub{color:var(--mut);font-size:12px;margin-left:6px}
.crt .tabs .crt-sub{font-size:13px;margin-left:4px}
.crt-chip{display:inline-block;padding:0 8px;border-radius:10px;font-size:11px;line-height:18px;font-weight:600;border:1px solid currentColor;white-space:nowrap}
.crt-chip.web{color:var(--ac)}.crt-chip.ca{color:#8c6bd1}.crt-chip.dev{color:#2f9e8f}.crt-chip.other{color:var(--mut)}
:root[data-theme=light] .crt-chip.ca{color:#6a4bb0}:root[data-theme=light] .crt-chip.dev{color:#1f7a6e}
.crt-v{display:inline-flex;align-items:center;gap:7px}
.crt-v i{width:9px;height:9px;border-radius:50%;flex:none}
.crt-v.ok i{background:var(--ok)}.crt-v.warn i{background:var(--warn)}.crt-v.bad i{background:var(--bad)}.crt-v.unk i{background:var(--mut)}
.crt-ub{all:unset;cursor:pointer;color:var(--ac);font-weight:500;padding:0 4px;border-radius:3px}
.crt-ub:hover{text-decoration:underline}
.crt-ub:focus-visible{outline:2px solid var(--ac)}
.crt-ub0{color:var(--mut)}
.crt-dt{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:4px 32px}
@media (max-width:1100px){.crt-dt{grid-template-columns:1fr}}
.crt-dt .kv{grid-template-columns:150px 1fr;gap:6px 12px;font-size:13px}
.crt-dt .mono{font-size:12px}
.crt-fp{display:inline-flex;align-items:center;gap:4px;flex-wrap:wrap}
.crt-fp code{font-size:12px;overflow-wrap:anywhere;white-space:normal}
.crt-dh{font-size:13px;font-weight:600;margin:14px 0 6px;color:var(--fg)}
.crt-dacts{display:flex;gap:8px;margin-top:12px;flex-wrap:wrap}
.crt-ft{display:flex;align-items:center;gap:10px;border-top:1px solid var(--line);padding:8px 10px;font-size:13px;color:var(--mut)}
.crt-ft .grow{flex:1}
.crt-wrap{border:1px solid var(--line);border-radius:3px;background:var(--card);overflow:auto}
.crt-wrap table{border:0}
.crt-note{color:var(--mut);font-size:13px;margin:10px 2px 0}
.crt-dlg .f{margin-bottom:12px}
.crt-dlg .crt-g2{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:0 24px}
@media (max-width:700px){.crt-dlg .crt-g2{grid-template-columns:1fr}}
.crt-dlg textarea{width:100%;font-size:12px}
.crt-dlg.dlg{width:min(760px,95vw);max-height:88vh;overflow:auto}
.crt-dlg>h2{position:sticky;top:-24px;z-index:3;background:var(--card);margin:-24px -24px 16px;padding:20px 58px 14px 24px}
.crt-dlg .dlgx{position:absolute;top:16px;right:14px}
.crt-pemv{width:100%;font-size:12px}
.pop button.crt-dis,.pop button.crt-dis:hover{color:var(--disl,var(--mut))!important;background:none!important;cursor:not-allowed}
`;document.head.append(s)}
 const IC={chev:'M9 6l6 6-6 6',dots:'M12 5.5h.01M12 12h.01M12 18.5h.01'};
 const svg=(d,w=16)=>{const s=document.createElementNS('http://www.w3.org/2000/svg','svg'),p=document.createElementNS('http://www.w3.org/2000/svg','path');s.setAttribute('viewBox','0 0 24 24');s.setAttribute('width',w);s.setAttribute('height',w);s.setAttribute('fill','none');s.setAttribute('stroke','currentColor');s.setAttribute('stroke-width',d===IC.dots?'3':'2');s.setAttribute('stroke-linecap','round');s.setAttribute('stroke-linejoin','round');s.setAttribute('aria-hidden','true');p.setAttribute('d',d);s.append(p);return s};
 const CAT={web:'Web (UI) certificate',ca:'Trusted CA',dev:'Device',other:'Other'},CATK=['web','ca','dev','other'];
 const VAL={valid:['ok','Valid'],expiring:['warn','Expiring'],expired:['bad','Expired'],notyet:['bad','Not yet valid'],unknown:['unk','Unknown']};
 const ROLE={Leaf:'Server certificate',Intermediate:'Intermediate CA',Root:'Root CA',Issuer:'Issuer CA'},WH={'Trusted CA certificates':'Trusted CA Bundles','System CA store':'System CA store'};
 const stOf=x=>{if(!x||!x.until)return'unknown';const n=Date.now()/1e3;if(x.until<n)return'expired';if(x.from&&x.from>n)return'notyet';return(x.until-n)/86400<30?'expiring':'valid'};
 const daysOf=x=>x&&x.until?Math.floor((x.until-Date.now()/1e3)/86400):null;
 const kv=L=>$('div',{class:'kv'},L.filter(([,v])=>v!==''&&v!=null).map(([k,v])=>[$('span',k),$('b',v)]));
 const mono=t=>$('span',{class:'mono'},t),ta=(o={})=>$('textarea',Object.assign({rows:6,class:'mono',spellcheck:false,autocomplete:'off'},o));
 const copyT=async(t,ok='Copied')=>{try{await navigator.clipboard.writeText(t)}catch{const x=$('textarea',{style:'position:fixed;left:-9999px'});x.value=t;document.body.append(x);x.select();document.execCommand('copy');x.remove()}toastOk(ok)};
 const fpBox=f=>f?$('span',{class:'crt-fp'},$('code',{class:'mono'},f),ibtn('ibCopy','Copy',()=>copyT(f,'Fingerprint copied'))):'';
 const dlText=(t,n)=>{const u=URL.createObjectURL(new Blob([t],{type:'application/x-pem-file'})),a=$('a',{href:u,download:n});document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(u),30000);toastOk(T('Downloaded')+': '+n)};
 const L2=(t,e,h)=>$('label',{class:'f'},t,e,h?$('small',{class:'mut'},h):null);
 const I_=(v,o={})=>$('input',Object.assign({value:v||'',autocomplete:'off',spellcheck:false},o));
 const upl=(accept,on)=>{const i=$('input',{type:'file',accept,hidden:true,onchange:async()=>{const f=i.files[0];i.value='';if(f)try{await on(f)}catch(e){toast(e.message)}}});return[i,$('button',{type:'button',class:'s'},'Upload file')].map((x,k)=>(k===1&&(x.onclick=()=>i.click()),x))};
 const dd=(lab,items,o={})=>{const b=$('button',{type:'button',class:'s crt-dd','aria-haspopup':'menu',disabled:!!o.disabled,'data-noib':true,onclick:e=>{const L=items();menu(e.currentTarget,L.map(([t,f,c])=>[t,f,c]));const p=[...document.querySelectorAll('.pop[role=menu]')].pop();if(p)[...p.querySelectorAll('button')].forEach((x,i)=>{const z=L[i];if(z&&/crt-dis/.test(z[2]||'')){x.disabled=true;x.setAttribute('aria-disabled','true');if(z[3])x.title=T(z[3])}else if(z&&z[3])x.title=T(z[3])})}},T(lab)+' ▾');if(o.title)b.title=T(o.title);iblify(b,lab+' ▾');return b};
 const vdot=s=>{const v=VAL[s]||VAL.unknown;return $('span',{class:'crt-v '+v[0]},$('i'),v[1])};
 const chip=k=>$('span',{class:'crt-chip '+k},CAT[k]);
 let ST={tab:'certs',cats:['all'],q:'',ef:'',open:new Set(),sel:new Set(),sc:-1,dir:1,probed:0};
 try{const o=JSON.parse(localStorage.getItem('crtUI')||'null');if(o&&typeof o==='object'){if(['certs','csrs','trust'].includes(o.tab))ST.tab=o.tab;if(Array.isArray(o.cats)&&o.cats.length)ST.cats=o.cats}}catch{}
 const keep=()=>{try{localStorage.setItem('crtUI',JSON.stringify({tab:ST.tab,cats:ST.cats}))}catch{}};

 A.vCert=async function(){const g=gen,d=P(load('Loading',1));let c,D=[];
  try{[c,D]=await Promise.all([api('/api/certs'),api('/api/certs/devices').catch(()=>[])])}catch(e){return d.replaceChildren(err(e))}if(!LG.has(g))return;
  const again=()=>{if(LG.has(g))A.vCert()};
  // 장비 인증서는 이 화면에 처음 들어올 때 · REFRESH 때 장비에서 다시 읽는다(최대 8초, 화면은 먼저 그린다)
  const probe=async()=>{ST.probed=Date.now();try{const x=await api('/api/certs/devices?probe=1');if(!LG.has(g)||page!=='cert')return;D=x;build();if(ST.tab==='certs')draw();else if(ST.tab==='trust')vTrust()}catch{}};
  let R=[];
  // ── 표의 행: 웹 인증서 · 백업 · 체인 CA · 신뢰할 CA · 장비
  function build(){R=[];const web=c,usedWeb=[T('Web UI of this appliance (HTTPS)')];
   const webDet={subject:web.subject,san:[...(web.dns||[]),...(web.ips||[])],serial:web.serial,from:web.from,until:web.until,key:web.key,sig:web.sig,fp:web.fp,issuer:web.issuer};
   R.push({k:'web',cat:'web',name:web.cn,sub:'In use',type:web.self?'Self signed':'CA signed',to:web.cn,by:cn_(web.issuer||''),used:usedWeb,until:web.until,state:web.state,det:webDet,chain:web.chain,pemUrl:'/api/certs/pem/chain',pemName:'chain',inuse:1,delWhy:'The certificate in use cannot be deleted. Replace it first'});
   (web.chain||[]).forEach((x,i)=>{if(i===0||!x.present)return;R.push({k:'chain'+i,cat:'other',name:x.cn,sub:'In the web certificate file',type:'CA',to:x.cn,by:x.role==='Root'?x.cn:cn_(x.issuer||''),used:[T('Web UI certificate chain')],until:x.until,state:stOf(x),det:{subject:x.subject,serial:x.serial,from:x.from,until:x.until,key:x.key,sig:x.sig,fp:x.fp,issuer:x.issuer,role:ROLE[x.role]||x.role},pemUrl:'/api/certs/pem/chain',inuse:1,delWhy:'Part of the web certificate file. Import a new certificate chain to change it'})});
   (web.backups||[]).forEach(b=>R.push({k:'bak-'+b.ts,cat:'web',name:b.cn,sub:T('Backup')+' '+certTs(b.ts),type:b.self?'Self signed':'CA signed',to:b.cn,by:b.self?b.cn:b.issuer,used:[],until:b.until,state:b.state||stOf(b),det:{subject:b.subject,san:[...(b.dns||[]),...(b.ips||[])],serial:b.serial,from:b.from,until:b.until,key:b.key,sig:b.sig,fp:b.fp,issuer:b.issuer_dn,saved:certTs(b.ts)},pemUrl:'/api/certs/pem/bak-'+b.ts,bak:b,del:async()=>{await api('/api/certs/backup',{action:'remove',ts:b.ts})},delT:'Delete',delMsg:`${T('The saved certificate and its private key are deleted')}: ${b.cn} (${T('Backup')} ${certTs(b.ts)}). ${T('It can no longer be restored.')}`}));
   const devBy=new Map();D.forEach(z=>{const x=z.cert||{};if(z.mode==='ca'&&x.issuer){const a=devBy.get(x.issuer)||[];a.push(z);devBy.set(x.issuer,a)}});
   (c.trust||[]).forEach(x=>{const u=(devBy.get(x.subject)||[]).map(z=>`${z.kind==='nsx'?'NSX Manager':'vCenter'} ${z.name}`);R.push({k:'ca-'+x.id,cat:'ca',name:x.cn,sub:'',type:'CA',to:x.cn,by:x.self?x.cn:cn_(x.issuer||''),used:u,until:x.until,state:x.state,det:{subject:x.subject,serial:x.serial,from:x.from,until:x.until,key:x.key,sig:x.sig,fp:x.fp,issuer:x.issuer,role:x.self?'Root CA':'Intermediate CA'},pemUrl:'/api/certs/pem/'+x.id,ca:x,del:async()=>{await api('/api/certs/trust',{action:'remove',id:x.id})},delT:'Remove',delMsg:`${T('The CA certificate is removed')}: ${x.cn}. ${T('Connections that verify certificates issued by this CA will fail until it is added again.')}`})});
   D.forEach(z=>{const x=z.cert||{},K=z.kind==='nsx'?'NSX Manager':'vCenter',has=!!x.fp;R.push({k:'dev-'+z.kind+'-'+(z.id||'')+'-'+z.addr,cat:'dev',name:z.name,sub:z.addr!==z.name?z.addr:'',type:has?(x.issuer&&x.issuer===x.subject?'Self signed':'CA signed'):'',to:x.cn||'',by:x.issuer?cn_(x.issuer):'',used:[`${K} ${z.name}${z.kind==='vcenter'?' ('+T('443 and VAMI 5480')+')':''}`],until:x.until,state:has?stOf(x):'unknown',det:{subject:x.subject,san:[...(x.dns||[]),...(x.ips||[])],serial:x.serial,from:x.from,until:x.until,key:x.key,sig:x.sig,fp:x.fp,issuer:x.issuer},dev:z,pem:x.pem,delWhy:'Device certificates are managed in Administration › Integrations'})});
  }
  build();
  // ── 요약 띠 · 탭
  const tabs=$('div',{class:'tabs',role:'tablist'}),body=$('div');
  const setTab=k=>{ST.tab=k;keep();tabs.querySelectorAll('button').forEach(b=>{const on=b.dataset.k===k;b.classList.toggle('on',on);b.setAttribute('aria-selected',on)});({certs:vCerts,csrs:vCsrs,trust:vTrust})[k]()};
  [['certs','Certificates'],['csrs','CSRs'],['trust','Trusted CA Bundles']].forEach(([k,t])=>tabs.append($('button',{type:'button',role:'tab','data-k':k,'data-noib':true,onclick:()=>setTab(k)},t,k==='csrs'&&c.pending?$('span',{class:'crt-sub'},'(1)'):k==='trust'&&(c.trust||[]).length?$('span',{class:'crt-sub'},`(${c.trust.length})`):null)));
  const ban=c.state==='expired'||c.state==='notyet'||c.state==='expiring'?$('div',{class:'bar crt-ban',style:c.state==='expiring'?'':'background:var(--badb);color:var(--bad)'},c.state==='expiring'?'The web certificate expires soon. Generate a CSR and import the new certificate before it expires.':c.state==='notyet'?'The web certificate is not valid yet. Check the appliance clock (NTP).':'The web certificate has expired. Browsers block or warn on every connection. Replace it now.'):null;
  const rvB=$('div');d.replaceChildren($('div',{class:'crt'},ban,rvB,tabs,body));
  // 검토 대기 장비 인증서 · SSH 호스트 키(/api/pins): 바뀐 지문 · 시작할 때 자동 고정 · 고정 안 됨. 받아들이는 곳은 이 화면 한 곳(옛 Home 확인 필요 표를 대신)
  api('/api/pins').then(PN=>{if(!LG.has(g)||!Array.isArray(PN)||!PN.length)return;const adm=can('admin','integration');rvB.replaceChildren($('div',{class:'card crv',style:'margin-bottom:14px'},$('h2',T('Device certificates to review')),$('p',{class:'mut'},T('Lynceus does not send device passwords to these addresses until an administrator verifies and accepts the certificate or host key.')),$('div',{class:'tw'},table(['State','Device','Reason',''],PN.map(z=>[stt(z.changed?['bad','Critical']:['warn','Warning']),z.name,z.kind==='ssh'?(z.changed?T('SSH host key changed — verify it with the device owner and reset the key'):T('SSH host key is waiting for confirmation')):z.changed?T('Certificate changed — verify and accept'):z.auto?T('Pinned automatically at startup — verify the fingerprint'):T('Certificate not verified — review and accept'),adm?$('button',{type:'button',class:'s p',onclick:()=>z.kind==='ssh'?openSetting('accounts','SSH Host Keys'):pinRv(z)},T(z.kind==='ssh'?'Open SSH host keys':'Review and accept')):$('span',{class:'mut'},T('Administrator only'))]))))) }).catch(()=>{});

  // ════ 탭 1: Certificates
  let sumEl,tbEl,catEl,afEl,tblEl,ftEl,qEl,actB;
  function vCerts(){ST.sel=new Set([...ST.sel].filter(k=>R.some(r=>r.k===k)));
   qEl=$('input',{type:'search',class:'crt-q',placeholder:'Filter by Name, Issuer, Fingerprint and more','aria-label':'Filter by Name, Issuer, Fingerprint and more',value:ST.q,oninput:()=>{ST.q=qEl.value;draw()}});
   sumEl=$('div',{class:'crt-sum'});catEl=$('div',{class:'crt-cats'});afEl=$('div',{class:'crt-af',hidden:true});
   actB=dd('Actions',actItems,{disabled:true,title:'Select a certificate first'});
   const allOpen=()=>vis().length&&vis().every(r=>ST.open.has(r.k)),exB=$('button',{type:'button',class:'s','data-noib':true,onclick:()=>{const v=vis();if(allOpen())v.forEach(r=>ST.open.delete(r.k));else v.forEach(r=>ST.open.add(r.k));draw()}},'Expand all');
   tbEl=$('div',{class:'crt-tb tlb'},
    dd('Import',()=>[['Certificate (signed for the pending CSR)',()=>impDlg('csr')],['Certificate with private key',()=>impDlg('key')],['CA certificate',()=>caDlg()]]),
    dd('Generate',()=>[['CSR',()=>csrDlg()],['Self-signed certificate',()=>ssDlg()]]),
    actB,exB,$('span',{class:'grow'}),qEl);
   tbEl._ex=exB;tbEl._open=allOpen;
   tblEl=$('div',{class:'crt-wrap'});ftEl=$('div',{class:'crt-ft'});
   body.replaceChildren(sumEl,tbEl,catEl,afEl,$('div',{class:'crt-box'},tblEl,ftEl),
    $('p',{class:'crt-note'},'SSH host keys are not certificates. They are kept in Administration › Integrations › Credentials.',' ',$('button',{type:'button',class:'l',style:'display:inline;padding:0',onclick:()=>{try{srcTab='cred'}catch{}go('src')}},'Open SSH host keys')));
   draw()}
  const inCat=r=>ST.cats.includes('all')||ST.cats.includes(r.cat);
  const hay=r=>[r.name,r.sub,CAT[r.cat],T(CAT[r.cat]),r.type,r.to,r.by,r.det.subject,r.det.issuer,r.det.fp,r.det.serial,...(r.det.san||[]),...r.used].join(' ').toLowerCase();
  const efOk=r=>!ST.ef||(ST.ef==='expired'?r.state==='expired'||r.state==='notyet':ST.ef==='expiring'?r.state==='expiring':ST.ef==='inuse'?r.used.length>0:r.used.length===0);
  function vis(){const w=ST.q.toLowerCase().split(/\s+/).filter(Boolean);let L=R.filter(r=>inCat(r)&&efOk(r)&&w.every(z=>hay(r).includes(z)));
   if(ST.sc>=0){const f=[r=>r.name,r=>CAT[r.cat],r=>r.type,r=>r.to,r=>r.by,r=>r.used.length,r=>r.until||0,r=>['expired','notyet','expiring','valid','unknown'].indexOf(r.state)][ST.sc];L=[...L].sort((a,b)=>{const p=f(a),q=f(b);return ST.dir*(typeof p==='number'?p-q:String(p).localeCompare(String(q),undefined,{numeric:true}))})}return L}
  function sum(){const n=R.length,ex=R.filter(r=>r.state==='expired'||r.state==='notyet').length,ep=R.filter(r=>r.state==='expiring').length,iu=R.filter(r=>r.used.length).length;
   const k=(f,ic,num,lab,dis)=>$('button',{type:'button',class:'cs-k'+(ST.ef===f?' on':''),disabled:dis||null,'data-why':dis?T('No certificate is in this group'):null,'aria-pressed':ST.ef===f,title:dis?'':T('Show only these certificates'),onclick:()=>{ST.ef=ST.ef===f?'':f;draw()}},ic?$('span',{class:'crt-ic '+ic[0],'aria-hidden':'true'},ic[1]):null,$('b',String(num)),$('span',lab));
   sumEl.replaceChildren($('div',$('small','Total Certificates'),$('span',{class:'cs-n'},String(n))),
    $('div',$('small','Certificate Expiry'),$('span',{class:'cs-r'},k('expired',['bad','!'],ex,'Expired',!ex),k('expiring',['warn','!'],ep,'Expiring within 30 days',!ep))),
    $('div',$('small','Certificate Usage'),$('span',{class:'cs-r'},k('inuse',null,iu,'In Use',!iu),k('unused',null,n-iu,'Unused',!(n-iu)))))}
  function cats(){const cnt=k=>R.filter(r=>r.cat===k).length,all=ST.cats.includes('all');
   const cb=(k,lab,n)=>{const i=$('input',{type:'checkbox',checked:all||ST.cats.includes(k),onchange:()=>{if(k==='all')ST.cats=['all'];else{let s=all?CATK.slice():ST.cats.filter(x=>x!=='all');i.checked?s.push(k):s=s.filter(x=>x!==k);s=[...new Set(s)];ST.cats=!s.length||CATK.every(x=>s.includes(x))?['all']:s}keep();draw()}});return $('label',i,$('span',lab),$('span',{class:'crt-cn'},`(${n})`))};
   catEl.replaceChildren(cb('all','All',R.length),...CATK.map(k=>cb(k,CAT[k],cnt(k))))}
  function af(){const L=[];if(ST.ef)L.push([{expired:'Expired',expiring:'Expiring within 30 days',inuse:'In Use',unused:'Unused'}[ST.ef],()=>{ST.ef='';draw()}]);
   afEl.hidden=!L.length;afEl.replaceChildren($('span',{class:'mut'},'Showing only'),...L.map(([t,f])=>$('span',{class:'chip'},$('span',t),$('button',{type:'button','aria-label':T('Clear filter')+' '+T(t),title:'Clear filter',onclick:f},'×'))))}
  const usedCell=r=>{if(!r.used.length)return $('span',{class:'crt-ub0'},'0');const b=$('button',{type:'button',class:'crt-ub',title:'Show where it is used',onclick:e=>{e.stopPropagation();menu(b,[[T('Used by'),null],...r.used.map(t=>[t,0])])}},String(r.used.length));return b};
  function rowMenu(r){const it=[[ST.open.has(r.k)?'Hide details':'Show details',()=>{ST.open.has(r.k)?ST.open.delete(r.k):ST.open.add(r.k);draw()}]];
   if(r.bak)it.push(['Replace web certificate with this one',()=>replace(r)]);
   if(r.pemUrl||r.pem)it.push(['Download PEM',()=>dlPem(r)]);
   if(r.det.fp)it.push(['Copy SHA-256 fingerprint',()=>copyT(r.det.fp,'Fingerprint copied')]);
   if(r.dev){it.push(['Open in Integrations',()=>{try{srcTab='acc'}catch{}go('src')}]);if(r.dev.mode==='none')it.push(['Review and accept the certificate',()=>pinRv(r.dev)])}
   if(r.del)it.push([r.delT==='Remove'?'Remove':'Delete',()=>delRows([r]),'dng']);return it}
  const dlPem=r=>r.pem?dlText(r.pem,`${String(r.name).replace(/[^A-Za-z0-9._-]+/g,'_')}.pem`):dl(r.pemUrl);
  function detail(r){const x=r.det,dy=daysOf(x),L=[['Subject',x.subject],['Issuer',x.issuer],['Subject alternative names',x.san&&x.san.length?x.san.join(', '):x.san?T('None'):''],['Serial number',x.serial?mono(x.serial):''],['Valid from',x.from?stamp(x.from*1e3):''],['Valid until',x.until?`${stamp(x.until*1e3)} (${dy<0?T('expired'):T(`${dy} days left`)})`:''],['Key',x.key],['Signature',x.sig],['Certificate role',x.role?T(x.role):''],['Saved',x.saved]];
   const R2=[['SHA-256 fingerprint',fpBox(x.fp)]];
   if(r.dev){const z=r.dev,cx=z.cert||{};R2.unshift(['Connection',`${z.kind==='nsx'?'NSX Manager':'vCenter'} ${z.name}`],['Address',z.addr],['Certificate check',z.mode==='ca'?T('Verify CA (trusted CA certificates and the system CA store)'):z.mode==='pin'?(z.match===false?stt(['bad','Pinned thumbprint differs from the certificate the device presents now']):stt(['ok','Pinned thumbprint'])):stt(['warn','Not pinned · review and accept'])],['Pinned thumbprint',z.pin?fpBox(z.pin):''],['Read from the device',cx.t?`${stamp(cx.t*1e3)}${cx.summary?' · '+T('summary from the hourly check'):''}`:''],['Last error',cx.err||''])}
   const kids=[$('div',{class:'crt-dt'},kv(L),kv(R2))];
   if(r.k==='web'&&r.chain){kids.push($('div',{class:'crt-dh'},'Certificate chain'),table(['Order','Certificate type','Name','Expires','In the certificate file'],r.chain.map((y,i)=>[String(i+1),ROLE[y.role]||y.role,y.cn,y.until?certDay(y.until):'',y.present?badge('ok','Included'):y.where?$('span',badge('info','Not included'),$('small',{class:'mut'},'  ',WH[y.where]||y.where)):badge('warn','Not included')]),[],{dl:false}),$('p',{class:'mut',style:'margin:6px 0 0;font-size:13px'},'Lynceus sends the server certificate and the intermediate CA certificates. Browsers use their own copy of the root CA.'))}
   if(r.dev&&!r.det.fp)kids.push($('p',{class:'mut',style:'margin:8px 0 0'},'The certificate of this device has not been read yet. Select Refresh to read it now.'));
   const acts=[];if(r.pemUrl||r.pem)acts.push($('button',{type:'button',class:'s','data-noib':true,onclick:()=>dlPem(r)},r.k==='web'?'Download certificate chain (PEM)':'Download PEM'));
   if(r.bak)acts.push($('button',{type:'button',class:'s','data-noib':true,onclick:()=>replace(r)},'Replace web certificate with this one'));
   if(r.dev){acts.push($('button',{type:'button',class:'s','data-noib':true,onclick:()=>{try{srcTab='acc'}catch{}go('src')}},'Open in Integrations'));if(r.dev.mode==='none'&&r.dev.cert&&r.dev.cert.fp)acts.push($('button',{type:'button',class:'s p','data-noib':true,onclick:()=>pinRv(r.dev)},'Review and accept'))}
   if(r.del)acts.push($('button',{type:'button',class:'s dng','data-noib':true,onclick:()=>delRows([r])},r.delT==='Remove'?'Remove':'Delete'));
   if(acts.length)kids.push($('div',{class:'crt-dacts tlb'},acts));return kids}
  const COLS=['Name','Category','Type','Issued To','Issued By','Used By','Expire Date','Validity'],CW=['18%','14%','8%','13%','13%','7%','12%','10%'];      /* 만료일 열은 날짜 전체(YYYY-MM-DD)가 보이게 넓힌다(QA c859dc2) */
  function grid(){const V=vis(),sa=$('input',{type:'checkbox','aria-label':'Select all',title:'Select all in this list'});const on=V.filter(r=>ST.sel.has(r.k)).length;sa.checked=!!V.length&&on===V.length;sa.indeterminate=on>0&&on<V.length;sa.onchange=()=>{V.forEach(r=>sa.checked?ST.sel.add(r.k):ST.sel.delete(r.k));draw()};
   const th=COLS.map((t,i)=>$('th',{scope:'col',class:ST.sc===i?(ST.dir<0?'d':'u'):'',style:`width:${CW[i]}`,onclick:()=>{ST.dir=ST.sc===i?-ST.dir:1;ST.sc=i;draw()}},t));
   const tb=$('tbody');
   if(!V.length)tb.append($('tr',$('td',{colspan:11,class:'mut',style:'padding:14px 12px'},R.length?'No certificates match the filter':'No certificates')));
   V.forEach(r=>{const op=ST.open.has(r.k),ck=$('input',{type:'checkbox','aria-label':T('Select')+' '+r.name,checked:ST.sel.has(r.k),onclick:e=>e.stopPropagation(),onchange:()=>{ck.checked?ST.sel.add(r.k):ST.sel.delete(r.k);draw()}});
    const mb=$('button',{type:'button',class:'crt-m','aria-label':T('Actions for')+' '+r.name,title:'Actions','aria-haspopup':'menu',onclick:e=>{e.stopPropagation();menu(mb,rowMenu(r))}},svg(IC.dots));
    const xb=$('button',{type:'button',class:'crt-x','aria-expanded':op,'aria-label':(op?T('Hide details'):T('Show details'))+' '+r.name,title:op?'Hide details':'Show details',onclick:e=>{e.stopPropagation();op?ST.open.delete(r.k):ST.open.add(r.k);draw()}},svg(IC.chev));
    const tr=$('tr',{class:(op?'open ':'')+(ST.sel.has(r.k)?'sel':''),'data-k':r.k},$('td',{class:'c0'},ck),$('td',{class:'c1'},mb),$('td',{class:'c2'},xb),
     $('td',{title:[r.name,r.sub?T(r.sub):''].filter(Boolean).join(' · ')},$('span',{class:'crt-nm'},r.name),r.sub?$('span',{class:'crt-sub'},r.sub):null),$('td',chip(r.cat)),$('td',r.type?T(r.type):'–'),$('td',{title:r.to},r.to||'–'),$('td',{title:r.by},r.by||'–'),$('td',usedCell(r)),$('td',r.until?certDay(r.until):'–'),$('td',vdot(r.state)));
    tr.onclick=e=>{if(e.target.closest('button,input,a'))return;ST.sel.has(r.k)?ST.sel.delete(r.k):ST.sel.add(r.k);draw()};
    tb.append(tr);if(op)tb.append($('tr',{class:'crt-d'},$('td',{colspan:11},detail(r))))});
   tblEl.replaceChildren($('table',{class:'crt-g'},$('thead',$('tr',$('th',{class:'c0 nos',scope:'col'},sa),$('th',{class:'c1 nos','aria-label':'Actions'}),$('th',{class:'c2 nos','aria-label':'Details'}),th)),tb));
   ftEl.replaceChildren(...[$('button',{type:'button',class:'s','data-noib':true,onclick:refresh},'Refresh'),$('span',{class:'grow'}),ST.sel.size?$('span',KO?`${ST.sel.size}개 선택됨`:`${ST.sel.size} selected`):null,$('span',KO?(V.length?`인증서 ${V.length}개 중 1 - ${V.length}`:'인증서 0개'):V.length?`1 - ${V.length} of ${V.length} certificates`:'0 certificates')].filter(Boolean))}
  function actItems(){const S_=R.filter(r=>ST.sel.has(r.k)),one=S_.length===1?S_[0]:null,dz=S_.filter(r=>r.del),no=S_.filter(r=>!r.del),pem=S_.filter(r=>r.pemUrl||r.pem),X=()=>{};
   const it=[[one&&one.bak?'Replace web certificate with selected':'Replace web certificate with selected',one&&one.bak?()=>replace(one):X,one&&one.bak?'':'crt-dis',one&&one.bak?'':'Select one saved web certificate (backup)'],
    [pem.length>1?`${T('Download PEM')} (${pem.length})`:'Download PEM',pem.length?()=>pem.forEach(dlPem):X,pem.length?'':'crt-dis'],
    [dz.length>1?`${T('Delete')} (${dz.length})`:'Delete',dz.length&&!no.length?()=>delRows(dz):X,dz.length&&!no.length?'dng':'crt-dis',no.length?T(no[0].delWhy||''):'']];
   return it}
 function draw(){if(ST.tab!=='certs'||!tblEl)return;sum();cats();af();grid();const n=ST.sel.size;actB.disabled=!n;actB.title=n?'':T('Select a certificate first');if(n)delete actB.dataset.why;else actB.dataset.why=T('Select a certificate first');tbEl._ex.textContent=T(tbEl._open()?'Collapse all':'Expand all')}
  async function refresh(){const b=document.activeElement;try{[c,D]=await Promise.all([api('/api/certs'),api('/api/certs/devices?probe=1').catch(()=>D)]);if(!LG.has(g))return;build();draw();toastOk('Refreshed')}catch(e){toast(e.message)}if(b&&b.isConnected)b.focus()}
  async function replace(r){const b=r.bak;if(!b)return;if(!await cfm('Replace the web certificate',`${T('The web certificate is replaced with this certificate')}: ${b.cn} (${T('Backup')} ${certTs(b.ts)}, ${T('Valid until')} ${certDay(b.until)}). ${T('The current certificate is kept as a backup. New connections use it at once.')}`,'Replace'))return;try{await api('/api/certs/restore',{ts:b.ts});toastOk('Certificate restored. New connections use it now');ST.sel.clear();again()}catch(e){toast(e.message)}}
  async function delRows(Z){Z=Z.filter(r=>r.del);if(!Z.length)return;const rm=Z.every(r=>r.delT==='Remove'),verb=rm?'Remove':'Delete';
   const msg=Z.length===1?[$('p',Z[0].delMsg)]:[$('p',T(`${Z.length} items`)+':'),$('ul',Z.map(r=>$('li',`${r.name}${r.sub?' · '+r.sub:''} (${T(CAT[r.cat])})`))),$('p',{class:'mut'},'This cannot be undone.')];
   if(!await cfm(Z.length===1?`${T(verb)} · ${Z[0].name}`:`${T(verb)} · ${Z.length} ${T('certificates')}`,msg,verb))return;
   let ok=0;for(const r of Z){try{await r.del();ok++;ST.sel.delete(r.k)}catch(e){toast(`${r.name}: ${e.message}`)}}if(ok)toastOk(rm?'CA certificate removed':'Deleted');again()}

  // ════ 탭 2: CSRs(어플라이언스는 대기 CSR 하나를 둔다)
  function vCsrs(){const p=c.pending,op=ST.open.has('csr');
   const tb=$('div',{class:'crt-tb tlb'},$('button',{type:'button',class:'s p','data-noib':true,onclick:()=>csrDlg()},'Generate CSR'),$('button',{type:'button',class:'s','data-noib':true,disabled:!p,title:p?'':'Generate a CSR first','data-why':p?null:'Generate a CSR first',onclick:()=>impDlg('csr')},'Import signed certificate'),$('span',{class:'grow'}));
   const rows=$('tbody');
   if(!p)rows.append($('tr',$('td',{colspan:8,class:'mut',style:'padding:14px 12px'},'No pending CSR. Select Generate CSR to create one.')));
   else{const xb=$('button',{type:'button',class:'crt-x','aria-expanded':op,'aria-label':op?'Hide details':'Show details',title:op?'Hide details':'Show details',onclick:()=>{op?ST.open.delete('csr'):ST.open.add('csr');vCsrs()}},svg(IC.chev)),cn0=(/(?:^|,)CN=([^,]+)/.exec(p.subject||'')||[])[1]||p.subject||'';
    const acts=$('span',{class:'row',style:'gap:2px;flex-wrap:nowrap'},ibtn('ibDl','Download CSR (.csr)',()=>dl('/api/certs/pem/csr')),ibtn('ibCopy','Copy',()=>copyT(p.csr,'CSR copied')),ibtn('ibDel','Delete CSR',()=>delCsr(),{cls:'dngi'}));
    rows.append($('tr',{class:op?'open':''},$('td',{class:'c2'},xb),$('td',$('span',{class:'crt-nm'},cn0)),$('td',{title:p.subject},p.subject||''),$('td',{title:[...(p.dns||[]),...(p.ips||[])].join(', ')},[...(p.dns||[]),...(p.ips||[])].join(', ')),$('td',p.kt||''),$('td',p.t?stamp(p.t*1e3):''),$('td',{title:T('Waiting for the signed certificate')},stt(['info','Pending'])),$('td',acts)));
    if(op){const t_=ta({readonly:true,rows:9,class:'mono crt-pemv'});t_.value=p.csr;rows.append($('tr',{class:'crt-d d1'},$('td',{colspan:8},$('div',{class:'crt-dt'},kv([['Subject',p.subject],['Subject alternative names',[...(p.dns||[]),...(p.ips||[])].join(', ')],['Key',p.kt],['Created',p.t?stamp(p.t*1e3):'']]),kv([['Private key',T('On this appliance only. It never leaves the appliance.')]])),$('div',{class:'crt-dh'},'CSR (PEM)'),t_,$('div',{class:'crt-dacts tlb'},$('button',{type:'button',class:'s','data-noib':true,onclick:()=>dl('/api/certs/pem/csr')},'Download CSR'),$('button',{type:'button',class:'s','data-noib':true,onclick:()=>copyT(p.csr,'CSR copied')},'Copy CSR'),$('button',{type:'button',class:'s p','data-noib':true,onclick:()=>impDlg('csr')},'Import signed certificate'),$('button',{type:'button',class:'s dng','data-noib':true,onclick:()=>delCsr()},'Delete')))))}}
   body.replaceChildren(tb,$('div',{class:'crt-box'},$('div',{class:'crt-wrap'},$('table',{class:'crt-g'},$('thead',$('tr',$('th',{class:'c2 nos','aria-label':'Details'}),...[['Name','18%'],['Subject','22%'],['Subject alternative names','22%'],['Key','9%'],['Created','13%'],['State','8%'],['','8%']].map(([t,w])=>$('th',{class:'nos',scope:'col',style:'width:'+w},t)))),rows)),$('div',{class:'crt-ft'},$('span',{class:'grow'}),$('span',KO?(p?'CSR 1개 중 1 - 1':'CSR 0개'):p?'1 - 1 of 1 CSR':'0 CSRs'))),
    $('p',{class:'crt-note'},'The private key is created on the appliance and never leaves it. Send the CSR to your certificate authority, then import the signed certificate. Lynceus keeps one pending CSR; generating a new one replaces it.'))}
  async function delCsr(){if(!await cfm('Delete the pending CSR',[$('p',`${T('The pending CSR and its private key are deleted')}: ${c.pending&&c.pending.subject||''}`),$('p','A certificate issued for this CSR can no longer be imported.')],'Delete'))return;try{await api('/api/certs/csr',{action:'discard'});toastOk('CSR deleted');again()}catch(e){toast(e.message)}}

  // ════ 탭 3: Trusted CA Bundles
  function vTrust(){const T_=c.trust||[],q=$('input',{type:'search',class:'crt-q',placeholder:'Filter by Name, Issuer, Fingerprint and more','aria-label':'Filter',value:ST.tq||''}),box=$('div',{class:'crt-wrap'}),ft=$('div',{class:'crt-ft'});
   const usedOf=x=>{const r=R.find(z=>z.k==='ca-'+x.id);return r?r.used:[]};
   const dr=()=>{ST.tq=q.value;const w=q.value.toLowerCase().split(/\s+/).filter(Boolean),V=T_.filter(x=>w.every(z=>[x.cn,x.subject,x.issuer,x.fp,x.serial].join(' ').toLowerCase().includes(z))),tb=$('tbody');
    if(!V.length)tb.append($('tr',$('td',{colspan:9,class:'mut',style:'padding:14px 12px'},T_.length?'No CA certificates match the filter':'No CA certificate added. Lynceus uses the system CA store only.')));
    V.forEach(x=>{const k='tca-'+x.id,op=ST.open.has(k),r=R.find(z=>z.k==='ca-'+x.id)||{used:[],det:{}},xb=$('button',{type:'button',class:'crt-x','aria-expanded':op,'aria-label':(op?T('Hide details'):T('Show details'))+' '+x.cn,title:op?'Hide details':'Show details',onclick:()=>{op?ST.open.delete(k):ST.open.add(k);dr()}},svg(IC.chev));
     tb.append($('tr',{class:op?'open':''},$('td',{class:'c2'},xb),$('td',{title:x.subject},$('span',{class:'crt-nm'},x.cn)),$('td',x.self?T('Root CA'):T('Intermediate CA')),$('td',{title:x.issuer},x.self?x.cn:cn_(x.issuer||'')),$('td',usedCell(r)),$('td',certDay(x.until)),$('td',vdot(x.state)),$('td',{title:x.fp},$('code',{class:'mono',style:'font-size:12px'},x.fp.slice(0,23)+'…')),
      $('td',$('span',{class:'row',style:'gap:2px;flex-wrap:nowrap'},ibtn('ibDl','Download (PEM)',()=>dl('/api/certs/pem/'+x.id)),ibtn('ibCopy','Copy fingerprint',()=>copyT(x.fp,'Fingerprint copied')),ibtn('ibDel','Remove CA certificate',()=>R.find(z=>z.k==='ca-'+x.id)&&delRows([R.find(z=>z.k==='ca-'+x.id)]),{cls:'dngi'})))));
     if(op)tb.append($('tr',{class:'crt-d d1'},$('td',{colspan:9},detail(r))))});
    box.replaceChildren($('table',{class:'crt-g'},$('thead',$('tr',$('th',{class:'c2 nos','aria-label':'Details'}),...[['Name','22%'],['Type','11%'],['Issued By','16%'],['Used By','8%'],['Expire Date','10%'],['Validity','10%'],['SHA-256 fingerprint','15%'],['','8%']].map(([t,w])=>$('th',{class:'nos',scope:'col',style:'width:'+w},t)))),tb));
    ft.replaceChildren($('button',{type:'button',class:'s','data-noib':true,onclick:refresh2},'Refresh'),$('span',{class:'grow'}),$('span',KO?(V.length?`CA 인증서 ${V.length}개 중 1 - ${V.length}`:'CA 인증서 0개'):V.length?`1 - ${V.length} of ${V.length} CA certificates`:'0 CA certificates'))};
   q.oninput=dr;
   const tb=$('div',{class:'crt-tb tlb'},$('button',{type:'button',class:'s p','data-noib':true,onclick:()=>caDlg()},'Add CA certificate'),$('span',{class:'grow'}),q);
   body.replaceChildren(tb,$('div',{class:'crt-box'},box,ft),$('p',{class:'crt-note'},'Lynceus trusts these CA certificates, together with the system CA store, when it verifies the certificates of the servers it connects to. Used By counts the registered devices with Verify CA selected whose certificate this CA issued.'),
    $('details',{class:'card',style:'margin-top:12px'},$('summary','Connections that use these CA certificates'),table(['Connection','Applies when'],(c.uses||[]).map(([a,b])=>[a,b]),[],{dl:false}),$('p',{class:'mut',style:'margin-top:8px'},'An option that turns verification off stays as it is. SFTP uploads in Export Requests use SSH host keys, not certificates.')));
   dr()}
  async function refresh2(){try{c=await api('/api/certs');if(!LG.has(g))return;build();vTrust();toastOk('Refreshed')}catch(e){toast(e.message)}}

  // ════ 대화 상자
  const dlgBase=(t,...k)=>{const D_=modal(t,...k);D_.classList.add('crt-dlg');if(typeof dlgFix==='function')dlgFix(D_);return D_};
  function csrDlg(){const df=c.defaults,kp=ls('certForm')||{},pd=c.pending;
   const f={cn:I_(df.cn,{required:true,maxlength:64}),dns:I_(df.dns.join(', ')),ips:I_(df.ips.join(', ')),o:I_(kp.o),ou:I_(kp.ou),l:I_(kp.l),st:I_(kp.st),c:I_(kp.c,{maxlength:2,placeholder:'KR'}),kt:$('select',Object.entries(c.kts).map(([v,t])=>$('option',{value:v,selected:v===(kp.kt||df.kt)},t)))};
   const m=$('span',{role:'status'}),ok=$('button',{class:'p',type:'submit'},'Generate CSR');
   const D_=dlgBase('Generate CSR',$('form',{class:'form',style:'max-width:none',onsubmit:async e=>{e.preventDefault();if(pd&&!await cfm('Replace the pending CSR','A new key and CSR replace the pending ones. A certificate issued for the old CSR can no longer be imported.','Generate CSR'))return;const b=Object.fromEntries(Object.entries(f).map(([k,x])=>[k,x.value.trim()]));ls('certForm',{o:b.o,ou:b.ou,l:b.l,st:b.st,c:b.c,kt:b.kt});ok.disabled=true;m.className='mut';m.textContent='Generating the key';try{await api('/api/certs/csr',b);D_.close();toastOk('CSR generated. Download it and send it to your certificate authority');ST.tab='csrs';ST.open.add('csr');keep();again()}catch(x){m.className='t-bad';m.textContent=x.message}finally{ok.disabled=false}}},
    $('p',{class:'mut',style:'margin-top:0'},'The private key is created on the appliance and never leaves it. Send the CSR to your certificate authority, then import the signed certificate.'),
    pd?$('div',{class:'bar',style:'margin:0 0 12px'},'A pending CSR exists. Generating a new one replaces it.'):null,
    L2('Common Name (CN)',f.cn),L2('SAN: DNS names',f.dns,'Separate with commas. Include every name users type in the browser'),L2('SAN: IP addresses',f.ips,'Separate with commas'),
    $('div',{class:'crt-g2'},L2('Organization (O)',f.o),L2('Organizational Unit (OU)',f.ou),L2('Locality (L)',f.l),L2('State or province (ST)',f.st),L2('Country (C)',f.c),L2('Key type',f.kt)),
    $('div',{class:'row'},ok,$('button',{type:'button',onclick:()=>D_.close()},'Cancel'),m)))}
  function ssDlg(){const df=c.defaults,s={cn:I_(df.cn,{required:true,maxlength:64}),dns:I_(df.dns.join(', ')),ips:I_(df.ips.join(', ')),kt:$('select',Object.entries(c.kts).map(([v,t])=>$('option',{value:v,selected:v===df.kt},t)))},m=$('span',{role:'status'}),ok=$('button',{class:'p',type:'submit'},'Generate and apply');
   const D_=dlgBase('Generate Self-signed Certificate',$('form',{class:'form',style:'max-width:none',onsubmit:async e=>{e.preventDefault();ok.disabled=true;m.className='mut';m.textContent='Generating the key';try{await api('/api/certs/selfsigned',Object.fromEntries(Object.entries(s).map(([k,x])=>[k,x.value.trim()])));D_.close();toastOk('Self-signed certificate applied. Browsers show a warning until users trust it');again()}catch(x){m.className='t-bad';m.textContent=x.message}finally{ok.disabled=false}}},
    $('p',{class:'mut',style:'margin-top:0'},'A new key and a self-signed certificate valid for 825 days replace the current web certificate. The current certificate is kept as a backup.'),L2('Common Name (CN)',s.cn),L2('SAN: DNS names',s.dns),L2('SAN: IP addresses',s.ips),L2('Key type',s.kt),$('div',{class:'row'},ok,$('button',{type:'button',onclick:()=>D_.close()},'Cancel'),m)))}
  // mode 'csr': 대기 CSR 용으로 발급된 인증서(키는 어플라이언스에 있다) · 'key': 인증서와 개인 키(PEM) 또는 PKCS#12
  function impDlg(mode0){let mode='pem',p12=null;const withKey=mode0==='key';
   const crt=ta({placeholder:'-----BEGIN CERTIFICATE-----\n(server certificate)\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\n(intermediate CA)\n-----END CERTIFICATE-----',rows:8}),key=ta({rows:5,placeholder:'-----BEGIN PRIVATE KEY-----'}),pw=$('input',{type:'password',autocomplete:'off'}),pn=$('span',{class:'mut'},'No file selected');
   const [cu,cuB]=upl('.pem,.crt,.cer,.cert,.txt,.p7b',async x=>{crt.value=(crt.value.trim()?crt.value.trim()+'\n':'')+(await filePem(x))}),[pu,puB]=upl('.p12,.pfx',async x=>{p12=await fileB64(x);pn.textContent=x.name});
   const m=$('span',{role:'status'}),ok=$('button',{class:'p',type:'submit'},'Import and apply'),seg=$('div',{class:'seg',style:'display:inline-flex;margin-bottom:12px'});
   const pemB=$('div',L2('Certificate chain (PEM): server certificate first, then intermediate CA certificates',crt),$('div',{class:'row',style:'justify-content:flex-start;margin:-4px 0 12px'},cuB,cu),withKey?L2('Private key (PEM, not encrypted)',key,'Only when the certificate was not issued for a CSR from this appliance'):null),p12B=$('div',{hidden:true},$('div',{class:'row',style:'justify-content:flex-start;margin-bottom:12px'},puB,pu,pn),L2('Password of the PKCS#12 file',pw,'Used only to open the file. It is not stored.'));
   const sm=()=>{seg.replaceChildren(...[['pem',withKey?'PEM certificate and key':'PEM text or file'],['p12','PKCS#12 (.p12, .pfx)']].map(([k,t])=>$('button',{type:'button',class:mode===k?'on':'','data-noib':true,onclick:()=>{mode=k;sm()}},t)));pemB.hidden=mode!=='pem';p12B.hidden=mode!=='p12'};sm();
   const send=async conf=>{const b=mode==='p12'?{p12,pw:pw.value}:{crt:crt.value,key:withKey?key.value:''};if(mode==='p12'&&!p12)throw Error(T('Choose a .p12 or .pfx file'));if(conf)b.confirm=1;return api('/api/certs/import',b)};
   const D_=dlgBase(withKey?'Import Certificate with Private Key':'Import Signed Certificate',$('form',{class:'form',style:'max-width:none',onsubmit:async e=>{e.preventDefault();ok.disabled=true;m.className='mut';m.textContent='Checking the certificate';try{let j=await send(0);if(j.confirm){m.textContent='';const yes=await cfm('Apply this certificate?',[$('p','The certificate is valid and matches the key, but check these points:'),$('ul',j.confirm.map(w=>$('li',w))),...(j.notes||[]).map(n=>$('p',{class:'mut'},n)),$('p',`${j.cert.cn} · ${T('Issuer')} ${j.cert.issuer} · ${T('Valid until')} ${certDay(j.cert.until)}`)],'Apply anyway');if(!yes){m.textContent=T('Not applied');return}j=await send(1)}pw.value='';p12=null;D_.close();toastOk('Certificate applied. New connections use it now; no restart is needed');ST.tab='certs';keep();again()}catch(x){m.className='t-bad';m.textContent=x.message}finally{ok.disabled=false}}},
    $('p',{class:'mut',style:'margin-top:0'},withKey?'Import a certificate and the private key that belongs to it, as PEM or as a PKCS#12 file. It is checked and applied at once as the web certificate, and the current certificate is kept as a backup.':'Import the certificate your certificate authority issued for the pending CSR, with its intermediate CA certificates. It is checked and applied at once as the web certificate, and the current certificate is kept as a backup.'),
    !withKey&&!c.pending?$('div',{class:'bar',style:'margin:0 0 12px'},'There is no pending CSR. A certificate issued for a CSR made elsewhere needs its private key: use Import › Certificate with private key.'):null,
    withKey?seg:null,pemB,p12B,$('div',{class:'row'},ok,$('button',{type:'button',onclick:()=>D_.close()},'Cancel'),m)));D_.classList.add('wide')}
  function caDlg(){const tp=ta({rows:9,placeholder:'-----BEGIN CERTIFICATE-----'}),m=$('span',{role:'status'}),ok=$('button',{class:'p',type:'submit'},'Add'),[tu,tuB]=upl('.pem,.crt,.cer,.cert,.txt',async x=>{tp.value=(tp.value.trim()?tp.value.trim()+'\n':'')+(await filePem(x))});
   const D_=dlgBase('Add CA Certificate',$('form',{class:'form',style:'max-width:none',onsubmit:async e=>{e.preventDefault();ok.disabled=true;m.className='mut';m.textContent='';try{const j=await api('/api/certs/trust',{pem:tp.value});D_.close();toastOk(j.added.length?`${j.added.length} ${T('CA certificate(s) added')}`:'Already in the list');if(j.skipped.length&&j.added.length)toast(`${T('Already in the list')}: ${j.skipped.join(', ')}`);ST.tab='trust';keep();again()}catch(x){m.className='t-bad';m.textContent=x.message}finally{ok.disabled=false}}},
    $('p',{class:'mut',style:'margin-top:0'},'Add the root and intermediate CA certificates of your company. Lynceus trusts them, together with the system CA store, when it verifies the certificates of the servers it connects to.'),
    L2('CA certificates (PEM). You can paste several at once',tp),$('div',{class:'row',style:'justify-content:flex-start;margin:-4px 0 12px'},tuB,tu),$('div',{class:'row'},ok,$('button',{type:'button',onclick:()=>D_.close()},'Cancel'),m)))}

  setTab(ST.tab);
  if(D.length&&Date.now()-ST.probed>60e3)probe()};
})();
