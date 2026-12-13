'use strict';
// Administration › Software Update: NSX 업그레이드 화면처럼 4단계 마법사(1 업로드 · 2 사전 점검 · 3 업그레이드 · 4 사후 점검) + 이전 판으로 되돌리기 + 이력.
// 서버: app/update.py(/api/update*), root 적용기: deploy/lynceus-updater(lynceus-update.service). 관리자 전용, 모든 단계는 감사 로그에 남는다.
// app.js 의 공용 함수($, P, load, err, table, modal, cfm, toast, toastOk, api, fbytes, can, gen, LG, page, ls, ibtn, icon)를 그대로 쓴다.
(()=>{const A=window;if(typeof MENU==='undefined')return;
 const adm=MENU.find(g=>g[0]==='Administration');if(adm&&!adm[1].some(x=>x[0]==='upd'))adm[1].push(['upd','Software Update']);
 if(typeof I!=='undefined'&&!I.upd)I.upd='M12 15V4M7.5 8.5 12 4l4.5 4.5M4.5 14v5.5h15V14'; if(typeof TITLE!=='undefined')TITLE.upd='Software Update';if(typeof ADMIN!=='undefined'&&!ADMIN.includes('upd'))ADMIN.push('upd');
 // app.js render() 의 관리 화면 표에 이 화면을 끼운다(app.js 를 고치지 않는다: render 는 전역 함수라 감쌀 수 있다)
 if(typeof render==='function'&&!render.__upd){const r0=render;A.render=function(){if(page==='upd'&&can('admin','system'))return A.vUpdate();return r0.apply(this,arguments)};A.render.__upd=1}
 if(!document.getElementById('updcss')){const s=document.createElement('style');s.id='updcss';s.textContent=`
.upd-steps{display:flex;gap:0;margin:4px 0 16px;counter-reset:st}.upd-steps>div{flex:1;display:flex;align-items:center;gap:8px;padding:10px 12px;border-bottom:3px solid var(--line);color:var(--mut);font-weight:500;min-width:0}
.upd-steps>div b{display:inline-flex;align-items:center;justify-content:center;width:24px;height:24px;border-radius:50%;border:2px solid var(--line);font-size:12px;flex:none}
.upd-steps>div.on{color:var(--fg);border-bottom-color:var(--ac)}.upd-steps>div.on b{border-color:var(--ac);color:var(--ac)}
.upd-steps>div.done{color:var(--fg);border-bottom-color:var(--ok)}.upd-steps>div.done b{background:var(--okf,var(--ok));border-color:var(--okf,var(--ok));color:#fff}
.upd-sum{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px}.upd-sum>div{border:1px solid var(--line);border-radius:6px;padding:10px 12px;background:var(--soft)}
.upd-sum small{display:block;color:var(--mut);margin-bottom:4px}.upd-sum strong{font-size:20px;font-weight:500}
.upd-chip{display:inline-block;padding:1px 8px;border-radius:10px;font-size:11px;font-weight:600;margin-left:8px;vertical-align:middle;border:1px solid currentColor}
.upd-chip.patch{color:var(--ac)}.upd-chip.upgrade{color:var(--warn)}.upd-chip.rollback{color:var(--mut)}
.upd-st{display:inline-flex;align-items:center;gap:6px;font-weight:600}.upd-st i{width:10px;height:10px;border-radius:50%;display:inline-block;background:var(--mut)}
.upd-st.pass i,.upd-st.done i{background:var(--ok)}.upd-st.warn i,.upd-st.rolled_back i{background:var(--warn)}.upd-st.fail i,.upd-st.failed i{background:var(--bad)}.upd-st.running i{background:var(--ac);animation:updp 1s infinite alternate}
@keyframes updp{from{opacity:1}to{opacity:.25}}
.upd-zone{border:2px dashed var(--line);border-radius:10px;padding:26px;text-align:center;cursor:pointer;margin-top:10px}.upd-zone.over{border-color:var(--ac)}
.upd-ok{border-left:4px solid var(--ok);padding:8px 12px;background:color-mix(in srgb,var(--ok) 12%,transparent);margin:10px 0}.upd-bad{border-left:4px solid var(--bad);padding:8px 12px;background:color-mix(in srgb,var(--bad) 10%,transparent);margin:10px 0}
.upd-warnbox{border-left:4px solid var(--warn);padding:8px 12px;background:color-mix(in srgb,var(--warn) 12%,transparent);margin:10px 0}
.upd-log{max-height:320px;overflow:auto;font:12px/1.45 ui-monospace,Menlo,Consolas,monospace;background:var(--soft);border:1px solid var(--line);border-radius:6px;padding:8px;white-space:pre-wrap;margin:6px 0 0}
.upd-notes{white-space:pre-wrap;border:1px solid var(--line);border-radius:6px;padding:10px 12px;background:var(--soft);margin-top:6px}
.upd-act{display:flex;gap:8px;align-items:center;margin-top:14px;flex-wrap:wrap}`;document.head.append(s)}
 const ko=()=>{try{return(ls('lang')||'en')==='ko'}catch{return false}};
 const tm=t=>t?new Date(t*1e3).toLocaleString('sv-SE'):'',dur=(a,b)=>{if(!a||!b)return'';const s=Math.max(0,Math.round(b-a));return s<60?s+' s':Math.floor(s/60)+' min '+(s%60)+' s'};
 const st=(s,lab)=>$('span',{class:'upd-st '+s},$('i'),lab||({pass:'Pass',warn:'Warning',fail:'Failed',done:'Done',failed:'Failed',rolled_back:'Rolled back',running:'Running',queued:'Queued'}[s]||s));
 const kindL=k=>k==='patch'?'Patch':k==='upgrade'?'Upgrade':k==='rollback'?'Rollback':k||'';
 const chip=k=>$('span',{class:'upd-chip '+(k||'')},kindL(k));
 A.vUpdate=async function(){const g=gen,d=P(load('Loading',1));let O=null,timer=null,off=0,last=null,up=null,openLog=false,ack=false;
  const live=()=>LG.has(g)&&page==='upd';
  const read=async()=>{try{O=await api('/api/update');if(live())draw()}catch(e){if(live())d.replaceChildren(err(e))}};
  const poll=()=>{clearTimeout(timer);if(!live())return;timer=setTimeout(async()=>{if(!live())return;try{const j=await fetch('/api/update/status',{cache:'no-store'});if(j.status===401){off=0;O&&(O.status=Object.assign({},O.status,{_relogin:1}));draw();return}if(!j.ok)throw Error('HTTP '+j.status);const x=await j.json();off=0;O.status=x.status;O.version_now=x.version;O.schema=x.schema;if(x.status&&!['queued','running'].includes(x.status.state)){await read();return}draw()}catch{off++;draw()}poll()},1500)};
  // ---- 단계 판단 ----
  const running=s=>s&&['queued','running'].includes(s.state)&&Date.now()/1e3-(s.t_upd||s.t0||0)<3600;
  const stepOf=()=>{const s=O.status;if(up)return 3;if(running(s))return 3;if(s&&s.id&&s.id!==O.seen&&!running(s)&&s.t1&&Date.now()/1e3-s.t1<7*86400)return 4;if(O.staged)return 2;return 1};
  // ---- 그리기 ----
  const draw=()=>{if(!live())return;const s=stepOf(),pv=O.previous,stg=O.staged,mf=stg&&stg.manifest;
   const sum=$('div',{class:'upd-sum'},
    $('div',$('small','Current version'),$('strong','Lynceus '+(O.version_now||O.version)),$('div',{class:'mut'},`Build ${O.build||'—'} · database schema ${O.schema}`)),
    $('div',$('small','Available bundle'),mf?[$('strong',mf.version),chip(mf.kind),$('div',{class:'mut'},`${stg.name} · ${fbytes(stg.size)}`)]:[$('strong',{class:'mut'},'None'),$('div',{class:'mut'},'Upload a .lup bundle below')]),
    $('div',$('small','Previous version'),pv?[$('strong',pv.version),$('div',{class:'mut'},pv.can_rollback?`Kept since ${tm(pv.t)}`:pv.why)]:[$('strong',{class:'mut'},'None kept'),$('div',{class:'mut'},'Roll back is not available: no previous version is kept on this appliance. One is kept after the next update')]));
   const rb=pv&&pv.can_rollback&&s!==3?$('button',{class:'s dng',title:'Go back to the version that was installed before the last update',onclick:rollback},'Roll back to previous version'):null;
   const steps=$('div',{class:'upd-steps',role:'list'},...[['Upload bundle'],['Pre-check'],['Upgrade'],['Post-check']].map(([t],i)=>$('div',{role:'listitem',class:i+1<s?'done':i+1===s?'on':'','aria-current':i+1===s?'step':null},$('b',i+1<s?'✓':String(i+1)),$('span',t))));
   const noU=!O.updater.installed?$('div',{class:'upd-warnbox'},$('b','Updates from this page are not available. '),$('span',O.updater.why||'')):null;
   const body=s===1?vUpload():s===2?vPre():s===3?vRun():vPost();
   d.replaceChildren($('div',{class:'card'},$('div',{class:'row'},$('h2',{class:'grow',style:'margin:0'},'Software Update'),rb,ibtn('ibRef','Refresh',()=>read())),
     $('p',{class:'lead'},'Upload a signed Lynceus bundle (.lup) to apply a patch or an upgrade. The bundle is verified, pre-checked and applied from this page; Lynceus restarts once and keeps all data. If a step fails, the installed version is restored automatically.'),sum,noU),
    $('div',{class:'card'},steps,body),vHist());
   if(s===3)poll()};
  // 1. 업로드
  const uploader=()=>{const pick=$('input',{type:'file',accept:'.lup',hidden:true,onchange:()=>{const f=pick.files[0];pick.value='';if(f)send(f)}}),q=$('div');
   const zone=$('div',{class:'upd-zone',role:'button',tabindex:0,'aria-label':'Upload bundle',onclick:()=>pick.click(),onkeydown:e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();pick.click()}},ondragover:e=>{e.preventDefault();zone.classList.add('over')},ondragleave:()=>zone.classList.remove('over'),ondrop:e=>{e.preventDefault();zone.classList.remove('over');const f=e.dataTransfer&&e.dataTransfer.files[0];if(f)send(f)}},
     $('b','Drop the bundle file here or select to browse'),$('div',{class:'mut',style:'margin-top:4px'},`Lynceus update bundle (.lup), up to ${fbytes(O.max_upload)}. Free space on the appliance: ${fbytes(O.free)}.`));
   const send=f=>{if(!/\.lup$/i.test(f.name))return toast('Select a Lynceus update bundle (.lup file)');if(f.size>O.max_upload)return toast('The bundle is larger than the upload limit');
    const bar=$('progress',{max:100,value:0,style:'width:260px'}),msg=$('span',{class:'mut'},'Uploading'),cx=$('button',{class:'s',onclick:()=>x.abort()},'Cancel');
    q.replaceChildren($('div',{class:'row',style:'gap:10px;margin-top:12px;align-items:center'},$('b',f.name),$('span',{class:'mut'},fbytes(f.size)),bar,msg,cx));
    const x=new XMLHttpRequest(),fd=new FormData();fd.append('file',f,f.name);x.open('POST','/api/update/upload');
    x.upload.onprogress=e=>{if(e.lengthComputable){const p=Math.round(100*e.loaded/e.total);bar.value=p;msg.textContent=p<100?p+'%':T('Verifying signature and checksums')}};
    x.onload=()=>{let j={};try{j=JSON.parse(x.responseText)}catch{}cx.remove();if(x.status>=200&&x.status<300){bar.value=100;toastOk('Bundle verified');ack=false;read()}else{msg.className='t-bad';msg.textContent=j.error||`Upload failed (HTTP ${x.status})`;const rb_=$('div',{class:'upd-bad'},$('b','The bundle was refused. '),$('span',j.error||''));q.append(rb_);rb_.scrollIntoView({block:'center',behavior:'smooth'})}};
    x.onerror=()=>{cx.remove();msg.className='t-bad';msg.textContent=T('Upload failed: the connection was closed')};x.onabort=()=>{msg.textContent=T('Cancelled');cx.remove()};x.send(fd)};
   return{zone,pick,q}};
  const vUpload=()=>{const u=uploader();return $('div',$('h3','1. Upload bundle'),$('p',{class:'mut'},'Patch bundles (for example 1.0.0.1) and upgrade bundles (for example 1.1.0.0) use the same steps. The signature and every file checksum are checked right after the upload; nothing is installed yet.'),u.zone,u.pick,u.q)};
  const verified=stg=>{const m=stg.manifest;return[$('div',{class:'upd-ok'},$('b','Signed by Lynceus release key · verified'),$('div',{class:'mut'},`Key ${stg.signed.key_id} · ${stg.signed.files} files checked · SHA-256 ${stg.sha256.slice(0,16)}… · uploaded by ${stg.who} at ${tm(stg.t)}`)),
    $('div',{class:'kv',style:'margin:8px 0'},...[['Bundle',[m.version+' ',chip(m.kind)]],['Applies to',(m.min_from?(m.max_from?'Lynceus '+m.min_from+' – '+m.max_from:`Lynceus ${m.min_from} or later`):'—')],['Built',m.created||''],['Database schema',String(m.schema_to)],['Restart of the appliance',m.requires_reboot?'Required':'Not required']].flatMap(([k,v])=>[$('span',k),$('b',v)])),
    $('div',$('b',ko()?'Release notes':'Release notes'),$('div',{class:'upd-notes'},(ko()?m.notes.ko||m.notes.en:m.notes.en||m.notes.ko)||T('No release notes in this bundle')))]};
  // 2. 사전 점검
  const vPre=()=>{const stg=O.staged,pc=stg.precheck,m=stg.manifest,ws=pc.warn||[];
   const rows=pc.checks.map(c=>[st(c.state),c.title,c.detail]);
   const ak=$('input',{type:'checkbox',checked:ack,onchange:()=>{ack=ak.checked;go.disabled=!(pc.ok&&(!ws.length||ack))}});
   const u=uploader();
   const go=$('button',{class:'p',disabled:!(pc.ok&&(!ws.length||ack))||!O.updater.installed,onclick:apply},m.kind==='patch'?'Apply patch':'Upgrade');
   return $('div',$('h3','2. Pre-check'),...verified(stg),
    $('h4',{style:'margin:14px 0 6px'},`Lynceus ${O.version} → ${m.version}`),table(['Result','Check','Details'],rows,[],{noexp:true}),
    !pc.ok?$('div',{class:'upd-bad'},$('b','The update cannot start. '),$('span','Fix the failed checks, then run the pre-check again, or upload another bundle.')):null,
    pc.ok&&ws.length?$('label',{class:'row upd-warnbox',style:'gap:8px;align-items:center'},ak,$('span','I have read the warnings. Continue anyway')):null,
    $('div',{class:'upd-act'},go,$('button',{class:'s',onclick:async e=>{e.target.disabled=true;try{await api('/api/update/precheck',{});ack=false;await read();toastOk('Pre-check finished')}catch(x){toast(x.message);e.target.disabled=false}}},'Run pre-check again'),
     $('button',{class:'s',title:'Replace this bundle with another .lup file',onclick:()=>u.pick.click()},'Upload a different bundle'),u.pick,
     $('button',{class:'s dng',onclick:async()=>{if(!await cfm('Discard bundle',`Bundle ${m.version} is deleted from this appliance. Nothing was installed.`,'Discard'))return;try{await api('/api/update/discard',{});toastOk('Discarded');read()}catch(x){toast(x.message)}}},'Discard bundle')),u.q)};
  const apply=async()=>{const m=O.staged.manifest,pl=O.staged.precheck.plan||{};
   if(!await cfm(m.kind==='patch'?'Apply patch':'Upgrade',[$('p',`Lynceus ${O.version} → ${m.version} (${kindL(m.kind)}).`),$('p',`Lynceus restarts once, for about ${pl.downtime_s||30} seconds. Running tasks stop. Sessions stay signed in and this page reconnects by itself.`),$('p',{class:'mut'},'The installed version is kept so that you can roll back. If a step fails, it is restored automatically.')],m.kind==='patch'?'Apply patch':'Upgrade'))return;
   try{const j=await api('/api/update/apply',{confirm:true,ack:ack?(O.staged.precheck.warn||[]):[]});up={id:j.id,t:Date.now()/1e3,kind:m.kind,to:m.version};toastOk('Update started');draw()}catch(x){toast(x.message);read()}};
  const rollback=async()=>{const pv=O.previous;
   if(!await cfm('Roll back to previous version',[$('p',`Lynceus ${O.version} → ${pv.version}.`),$('p','Lynceus restarts once. The database is taken back to the schema of that version; data is kept where the newer version can undo its changes, otherwise the database backup taken before the update is restored and changes made since then are lost.'),$('p',{class:'mut'},'After the rollback no previous version is kept.')],'Roll back'))return;
   try{const j=await api('/api/update/rollback',{confirm:true});up={id:j.id,t:Date.now()/1e3,kind:'rollback',to:pv.version};toastOk('Rollback started');draw()}catch(x){toast(x.message)}};
  // 3. 진행
  const vRun=()=>{const s=O.status&&(!up||O.status.id===up.id)?O.status:null;
   if(s&&up&&!running(s)&&s.t1){up=null;setTimeout(read,0)}
   const ss=(s&&s.steps)||[],head=s?`${kindL(s.kind||(up&&up.kind)||(s.action==='rollback'?'rollback':''))} · Lynceus ${s.from} → ${s.to||(up&&up.to)||''}`:up?`${kindL(up.kind)} · Lynceus ${O.version} → ${up.to}`:'';
   const N=s&&s.action==='rollback'?7:11,pct=Math.min(98,Math.round(100*ss.filter(x=>x.state==='done').length/N));
   const lg=$('pre',{class:'upd-log'},((s&&s.log)||[]).join('\n'));
   const det=$('details',{open:openLog,ontoggle:()=>{openLog=det.open}},$('summary','Log'),lg);setTimeout(()=>{lg.scrollTop=lg.scrollHeight},0);
   return $('div',$('h3','3. Upgrade'),$('p',$('b',head)),
    $('div',{class:'row',style:'gap:10px;align-items:center'},$('progress',{max:100,value:s?pct:3,style:'width:320px','aria-label':'Progress'}),$('span',{class:'mut'},s?`${pct}% · started ${tm(s.t0)} by ${s.who}`:'Starting the update service')),
    off?$('div',{class:'upd-warnbox'},$('b','Lynceus is restarting. '),$('span',`Reconnecting… (attempt ${off})`)):null,
    O.status&&O.status._relogin?$('div',{class:'upd-warnbox'},'Sign in again to see the result.'):null,
    table(['Step','State','Started','Finished','Duration','Details'],ss.map(x=>[x.title,st(x.state),tm(x.t0),tm(x.t1),dur(x.t0,x.t1),x.detail||'']),[],{noexp:true,empty:'Waiting for the update service'}),det)};
  // 4. 사후 점검 · 요약
  const vPost=()=>{const s=O.status,ok=s.state==='done',pc=s.postcheck||[];
   const cls=ok?'upd-ok':s.state==='rolled_back'?'upd-warnbox':'upd-bad';
   const nb=ok&&O.version!==(window.LYNCEUS_V0||O.version);
   return $('div',$('h3','4. Post-check'),$('div',{class:cls},$('b',{style:'margin-right:6px'},{done:s.action==='rollback'?'Rollback completed.':'Update completed.',rolled_back:'The update failed and was rolled back.',failed:'The update failed.'}[s.state]||s.state),$('span',s.message||'')),
    $('div',{class:'kv',style:'margin:8px 0'},...[['Action',kindL(s.kind||(s.action==='rollback'?'rollback':''))],['From version',s.from],['To version',s.to],['Running now',`Lynceus ${O.version} · database schema ${O.schema}`],['Started',`${tm(s.t0)} · started by ${s.who}`],['Finished',tm(s.t1)],['Duration',dur(s.t0,s.t1)]].flatMap(([k,v])=>[$('span',k),$('b',v||'—')])),
    pc.length?table(['Result','Check','Details'],pc.map(c=>[st(c.state),c.title,c.detail]),[],{noexp:true}):null,
    $('details',$('summary','Log'),$('pre',{class:'upd-log'},(s.log||[]).join('\n'))),
    $('div',{class:'upd-act'},nb?$('button',{class:'p',onclick:async()=>{try{await api('/api/update/ack',{id:s.id})}catch{}location.reload()}},'Reload the page'):null,$('button',{class:nb?'s':'p',onclick:async()=>{try{await api('/api/update/ack',{id:s.id})}catch(x){toast(x.message)}read()}},'Finish')))};
  // 이력
  // 저장 기록 지우기 공용 delKit: 줄 체크 상자 · Delete selected · 줄마다 빨간 휴지통, 확인 창에 항목 이름(감사 로그는 서버가 남기고 지우지 않는다)
  const vHist=()=>{const H=O.history||[],K=delKit({what:'Update history entries',key:h=>h.id,name:h=>`${h.from_v||'?'} → ${h.to_v||'?'} (${tm(h.t0)})`,ok:h=>!(h.result==='running'&&running(O.status)),why:h=>h.result==='running'?'This update is still running':'',run:async Z=>{await api('/api/update/history/delete',{ids:Z.map(z=>z.id)})},after:()=>read()}),R=H.map(h=>[K.ck(h),tm(h.t0),tm(h.t1),chip(h.action==='rollback'?'rollback':h.kind),h.from_v||'',h.to_v||'',h.who||'',st(h.result==='done'?'done':h.result),h.detail||'',K.btn(h)]);
   return $('div',{class:'card'},$('div',{class:'row',style:'margin-bottom:8px'},$('h2',{class:'grow',style:'margin:0'},'Update history'),H.length?K.bar:null),$('p',{class:'mut'},'Deleting an entry removes it from this list only. The audit log keeps every update step.'),table(['','Started','Finished','Type','From version','To version','By','Result','Details',''],R,[],{page:10,noexp:true,empty:'No updates yet'}))};
  window.LYNCEUS_V0=window.LYNCEUS_V0||null;
  await read();if(O&&!window.LYNCEUS_V0)window.LYNCEUS_V0=O.version}
})();
// Administration › Users › Appliance root account: OS root 암호 설정(콘솔 로그인 전용, SSH root 는 꺼진 그대로). 관리자 전용.
// 서버 app/rootpw.py(/api/rootpw), root 쪽은 업데이트 적용기(action rootpw) + lynceus_rootpw.py. 관리자 자신의 Lynceus 암호를 다시 받는다.
(()=>{if(typeof MENU==='undefined')return;let busy=0,q=0;
 const tmf=t=>t?new Date(t*1e3).toLocaleString('sv-SE'):'';
 const dlg=info=>{const cur=$('input',{type:'password',autocomplete:'current-password','aria-label':'Your current Lynceus password',style:'width:100%'}),
   p1=$('input',{type:'password',autocomplete:'new-password','aria-label':'New root password',minlength:10,maxlength:128,style:'width:100%'}),p2=$('input',{type:'password',autocomplete:'new-password','aria-label':'Confirm the new root password',style:'width:100%'}),
   m=$('p',{class:'t-bad',role:'alert'}),go=$('button',{class:'p',type:'button'},'Set root password'),
   chk=()=>{const v=p1.value;return !v?'':v.length<10?'At least 10 characters':v.length>128?'At most 128 characters':v.includes(':')?'No colon (:)':/[\x00-\x1f\x7f]/.test(v)?'No line breaks or tabs':p2.value&&p2.value!==v?'The two root passwords do not match':''},
   upd=()=>{m.textContent=T(chk());go.disabled=!cur.value||!p1.value||!!chk()||p2.value!==p1.value};
   [cur,p1,p2].forEach(i=>i.addEventListener('input',upd));
   const D=modal('Set the appliance root password',$('p',{class:'mut'},'Sets the password of the root account of the appliance operating system. Use it to log in on the VM console for maintenance or recovery. SSH login as root stays off.'),
    $('div',{class:'fr'},$('label','Your current Lynceus password'),cur),$('div',{class:'fr'},$('label','New root password'),p1),$('div',{class:'fr'},$('label','Confirm the new root password'),p2),
    $('p',{class:'mut',style:'font-size:12px'},'10 to 128 characters, no colon (:). The password is not stored by Lynceus and is not written to the audit log.'),m,
    $('div',{class:'ft'},$('span',{class:'grow'}),$('button',{type:'button',onclick:()=>D.close()},'Cancel'),go));
   go.onclick=async()=>{go.disabled=true;m.textContent='';m.className='mut';m.textContent=T('Setting the root password');try{const r=await api('/api/rootpw',{current:cur.value,password:p1.value,confirm:p2.value});cur.value=p1.value=p2.value='';D.close();if(r.state==='confirm'){codeDlg(r);draw(true);return}toastOk(T('Root password set'));draw(true)}catch(e){m.className='t-bad';m.textContent=e.message;upd()}};
   upd();setTimeout(()=>cur.focus(),30)};
 // 2단계(SEC-05): VM 콘솔에 표시된 확인 코드를 넣어야 1단계에서 받은 암호가 적용된다. 웹 서비스는 콘솔의 코드를 읽을 수 없다
 const codeDlg=r=>{const c=$('input',{autocomplete:'off',spellcheck:'false','aria-label':'Confirmation code',placeholder:'XXXX-XXXX',maxlength:9,style:'width:100%;font-family:monospace;letter-spacing:2px'}),
   m=$('p',{class:'t-bad',role:'alert'}),ok=$('button',{class:'p',type:'button'},'Apply'),
   D=modal('Confirm on the VM console',$('p',{class:'mut'},'A confirmation code is shown on the VM console of this appliance (vSphere Client › this VM › Launch Web Console). Enter it here to set the root password. Nothing is changed until then.'),
    $('p',{class:'mut',style:'font-size:12px'},`${T('The code is valid until')} ${tmf(r.exp)}. ${T('If you cannot see the console, cancel: the request expires and nothing is changed.')}`),
    $('div',{class:'fr'},$('label','Confirmation code'),c),m,$('div',{class:'ft'},$('span',{class:'grow'}),$('button',{type:'button',onclick:()=>D.close()},'Cancel'),ok));
   ok.onclick=async()=>{ok.disabled=true;m.className='mut';m.textContent=T('Setting the root password');try{await api('/api/rootpw',{do:'confirm',id:r.id,code:c.value});D.close();toastOk(T('Root password set'));draw(true)}catch(e){m.className='t-bad';m.textContent=e.message;ok.disabled=false}};
   setTimeout(()=>c.focus(),30)};
 const card=$('div',{class:'card rpw-card',style:'margin-top:14px'});
 const draw=async force=>{if(busy&&!force)return;busy=1;let I=null;try{I=await api('/api/rootpw')}catch(e){I={available:false,why:e.message}}busy=0;
   const L=I.last,b=$('button',{class:'s',type:'button',disabled:!I.available,title:I.available?'Set the password of the appliance OS root account (console login)':T(I.why||''),onclick:()=>dlg(I)},'Set root password');if(!I.available)b.dataset.why=T(I.why||'');
   card.replaceChildren($('div',{class:'row',style:'margin-bottom:8px'},$('h2',{class:'grow',style:'margin:0'},'Appliance root account'),b),
    $('p',{class:'mut',style:'margin:0 0 6px'},'The root account of the appliance operating system logs in on the VM console only; SSH login as root is off. The root password is set when the appliance is deployed; set it here to change it, or if root is still locked.'),
    !I.available?$('p',{class:'t-warn',style:'margin:0'},T(I.why||'')):null,
    L&&L.state?$('p',{style:'margin:0'},$('span',{class:'mut'},'Last change: '),`${tmf(L.t1||L.t0)} · ${L.who||''} · `,$('span',{class:L.state==='done'?'t-ok':L.state==='confirm'?'t-warn':'t-bad'},L.state==='done'?'Set':L.state==='confirm'?'Waiting for the console confirmation code':'Not set'),L.state!=='done'&&L.message?$('span',{class:'mut'},' · '+T(L.message)):null,
     L.state==='confirm'&&I.available&&(L.exp||0)*1000>Date.now()?$('button',{class:'s',type:'button',style:'margin-left:8px',onclick:()=>codeDlg(L)},'Enter the confirmation code'):null,
     L.state==='confirm'&&(L.exp||0)*1000<=Date.now()?$('span',{class:'mut'},' · '+T('The confirmation code expired and nothing was changed. Start again with Set root password')):null):null)};
 const fix=()=>{q=0;if(typeof page==='undefined'||page!=='user'||!can('admin','system'))return;const pg=document.querySelector('#root .pg')||document.querySelector('.pg');if(!pg||pg.contains(card)||!pg.querySelector('table'))return;pg.append(card);draw()};
 new MutationObserver(()=>{if(!q)q=requestAnimationFrame(fix)}).observe(document.body,{childList:true,subtree:true})})();
