// RBAC 1단계 화면: Administration › Users 의 Groups 카드, Export Requests 의 결재 규칙 카드(관리자), Settings › Alert delivery 의 추가 웹훅 목적지.
// 서버: app/server.py groups_api · exp_post(op rules) · hooks_post, app/export.py rules · route_for · deciders, app/store.py grp · grp_member.
// 결재 규칙 = 요청자 그룹 → 승인자 그룹(그 그룹의 지금 구성원 중 Operator 이상 · 사용 중인 계정, 요청자 제외) + 웹훅 목적지(비우면 기본).
'use strict';
(()=>{const RNM=r=>r&&r.builtin?(typeof T==='function'?T(r.name):r.name):(r&&r.name||'');window.RBACRNM=RNM;if(typeof MENU==='undefined')return;
Object.assign(AUA,{'group.save':'Saved a group','group.delete':'Deleted a group','export.rules':'Changed export approval rules','export.webhook.fallback':'Export webhook sent to the default destination','alert.webhook.save':'Saved a webhook destination','alert.webhook.delete':'Deleted a webhook destination','user.groups.removed':'Removed a deleted user from groups','rbac.role.save':'Saved a role','rbac.role.delete':'Deleted a role','rbac.perm.add':'Added a permission','rbac.perm.delete':'Removed a permission','alert.hook':'Changed the webhook destination of an alert rule'});
const msg=()=>$('p',{class:'t-bad',role:'alert'});

// ── Groups (Administration › Users): 사용자 표와 같은 모양(아이콘 + 이름 · 구성원 아바타 · ⋮ 메뉴), 구성원은 검색해서 추가하는 칩 방식
const ghue=n=>{let h=0;for(const c of String(n))h=(h*31+c.charCodeAt(0))>>>0;return h%8};
const gav=(n,big)=>$('span',{class:'gav'+(big?' big':''),style:`--uc:var(--s${ghue(n)})`,'aria-hidden':'true'},icon('uUsers'));
const gchip=n=>$('span',{class:'ugc',title:T('Group')+' '+n},gav(n),$('span',{class:'raw'},n));
const uav=n=>window.UAV?UAV({name:n}):$('span',n.slice(0,2));
function memberPicker(users,init){      // users: [{name, role}] · 고른 사람은 칩(아바타 · 이름 · ×), 검색 칸에 치면 아래 목록에서 골라 추가
 const sel=new Set(init||[]),RN={viewer:'Read-only',operator:'Operator',admin:'Administrator'};
 const chips=$('div',{class:'mpk-chips'}),q=$('input',{class:'mpk-q',placeholder:T('Search users to add'),'aria-label':T('Search users to add')}),list=$('div',{class:'mpk-list',role:'listbox'}),cnt=$('span',{class:'mut'});
 const dr=()=>{chips.replaceChildren(...[...sel].sort().map(n=>$('span',{class:'mpk-chip'},uav(n),$('span',{class:'raw'},n),$('span',{class:'mpk-x',role:'button',tabindex:0,'aria-label':T('Remove')+' '+n,title:T('Remove'),onclick:()=>{sel.delete(n);dr()},onkeydown:e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();sel.delete(n);dr()}}},'×'))));
  if(!sel.size)chips.append($('span',{class:'mut'},'No members yet'));
  const k=q.value.trim().toLowerCase(),L=users.filter(u=>!sel.has(u.name)&&(!k||u.name.toLowerCase().includes(k)));
  list.replaceChildren(...L.slice(0,50).map(u=>$('div',{class:'mpk-row',role:'option',tabindex:0,onclick:()=>{sel.add(u.name);q.value='';dr();q.focus()},onkeydown:e=>{if(e.key==='Enter'){e.preventDefault();e.currentTarget.click()}}},uav(u.name),$('span',{class:'raw grow'},u.name),$('span',{class:'mut'},T(RN[u.role]||u.role||'')),$('span',{class:'mpk-add'},T('Add')))));
  if(!L.length)list.append($('div',{class:'mut mpk-none'},k?T('No user matches the search'):T('All users are members')));
  cnt.textContent=sel.size===1?T('1 member'):T(`${sel.size} members`)};
 q.oninput=dr;q.onkeydown=e=>{if(e.key==='Enter'){e.preventDefault();const b=list.querySelector('.mpk-row');b&&b.click()}};dr();
 return {el:$('div',{class:'mpk'},$('div',{class:'row',style:'justify-content:space-between'},$('b','Members'),cnt),chips,q,list),val:()=>[...sel]}}
function groupsCard(){
 const box=$('div',{class:'card ugrp'},$('h2','Groups'),load('Loading',1));let G=null;
 const ld=async()=>{try{G=await api('/api/groups');dr()}catch(e){box.replaceChildren($('h2','Groups'),err(e))}};
 const edit=g=>{g=g||{name:'',descr:'',dn:'',members:[]};const nm=$('input',{value:g.name,maxlength:64}),ds=$('input',{value:g.descr||'',maxlength:200}),dn=$('input',{value:g.dn||'',list:'rbac-ldg',placeholder:T('Optional: cn=…,ou=…,dc=…')}),dl=$('datalist',{id:'rbac-ldg'},...(G.ldap_groups||[]).map(x=>$('option',{value:x}))),m=msg();
  const mp=memberPicker((G.user_rows||G.users.map(n=>({name:n}))),g.members);
  const D=modal(g.name?'Edit group':'Add group',$('div',{class:'form'},$('label',{class:'f'},'Name',nm),$('label',{class:'f'},'Description',ds),$('label',{class:'f'},'Directory group (LDAP / AD)',dn,dl),$('p',{class:'mut'},'Directory users in this group belong to it from their next login. Only groups mapped in External authentication are recorded.'),mp.el),m,
   $('div',{class:'row'},$('button',{class:'p',onclick:async()=>{try{G=await api('/api/groups',{op:'save',name:nm.value,old:g.name||'',descr:ds.value,dn:dn.value,members:mp.val()});D.close();toastOk('Saved');dr();window.dispatchEvent(new Event('lyn-groups'))}catch(e){m.textContent=e.message}}},'Save'),$('button',{class:'s',onclick:()=>D.close()},'Cancel')))};
 const del=g=>sure('Delete group',`Delete the group ${g.name}?`,async()=>{G=await api('/api/groups',{op:'delete',name:g.name});dr();window.dispatchEvent(new Event('lyn-groups'))});
 const mem=g=>{const M=g.members||[];return M.length?$('span',{class:'ugm'},...M.slice(0,6).map(n=>$('span',{class:'ugm1',title:n},uav(n),$('span',{class:'raw'},n))),M.length>6?$('span',{class:'mut'},'+'+(M.length-6)):null):$('span',{class:'mut'},'No members')};
 const row=g=>{const kb=$('button',{class:'keb',title:'Action','aria-label':g.name+' '+T('actions'),onclick:e=>{e.stopPropagation();menu(kb,[['Edit',()=>edit(g)],['Delete',()=>del(g)]])}},'⋮');
  return [{v:g.name,mk:()=>$('span',{class:'unm'},gav(g.name),$('span',{class:'raw'},g.name))},{v:(g.members||[]).length,mk:()=>mem(g)},g.dn||'—',g.descr||'',kb]};
 const dr=()=>box.replaceChildren($('div',{class:'row',style:'margin-bottom:8px'},$('h2',{class:'grow',style:'margin:0'},'Groups'),$('span',{class:'mut'},T(`${G.groups.length} groups`)),$('button',{class:'p',onclick:()=>edit()},'Add Group')),
  $('p',{class:'mut'},'Groups decide who approves whose export requests (Export Requests › Approval rules) and can be given roles in Access control.'),
  table(['Group','Members','Directory group','Description',''],G.groups.map(row),[],{name:'Groups',empty:'No groups yet. Select Add Group.'}));
 ld();return box}

// ── 결재 규칙 (Export Requests, 관리자)
function rulesCard(E,reload){
 const R=(E.rules||[]).map(x=>({...x})),m=msg(),w=$('div'),hk=E.hooks||[],gs=E.groups||[];
 const opt=(v,L,blank)=>[blank!=null?$('option',{value:''},blank):null,...L.map(x=>$('option',{value:x.id??x,selected:(x.id??x)===v},x.name??x))].filter(Boolean);
 const tb=$('div'),dr=()=>tb.replaceChildren(table(['Requester group','Approver groups','Webhook destination',''],R.map((x,i)=>{const q=$('select',{onchange:e=>x.req=e.target.value},...opt(x.req,gs,'Select')),a=$('div',{class:'rbac-appr',style:'display:flex;flex-wrap:wrap;gap:4px 14px'},...gs.map(g=>$('label',{class:'row',style:'gap:6px;white-space:nowrap'},$('input',{type:'checkbox',checked:(x.appr||[]).includes(g),onchange:e=>{const S_=new Set(x.appr||[]);e.target.checked?S_.add(g):S_.delete(g);x.appr=[...S_]}}),$('span',g)))),h=$('select',{onchange:e=>x.hook=e.target.value},...opt(x.hook||'',hk,'Default webhook'));return[q,a,h,$('button',{class:'s dng',onclick:()=>{R.splice(i,1);dr()}},'Remove')]}),[],{empty:'No rules. Every request goes to the users marked as export approvers.'}));
 const save=async()=>{m.textContent='';try{const j=await api('/api/export',{op:'rules',rules:R});w.replaceChildren(...(j.warnings||[]).map(t=>$('p',{class:'t-warn'},t)));toastOk('Saved');reload&&reload()}catch(e){m.textContent=e.message}};
 dr();w.replaceChildren(...(E.rule_warnings||[]).map(t=>$('p',{class:'t-warn'},t)));
 return $('div',{class:'card'},$('h2','Approval rules'),$('p',{class:'lead'},'A request from a member of the requester group goes only to the approver groups. Approvers are the active members with the Operator or Administrator role, never the requester. A user in no rule\'s group goes to the users marked as export approvers.'),
  gs.length?tb:$('p',{class:'mut'},'Add groups first in Administration › Users › Groups.'),w,m,$('div',{class:'row'},$('button',{class:'s',disabled:!gs.length,onclick:()=>{R.push({req:'',appr:[],hook:''});dr()}},'Add rule'),$('button',{class:'p',disabled:!gs.length,onclick:save},'Save rules')))}

// ── 추가 웹훅 목적지 (Settings › Alert delivery)
function hooksDlg(n){
 let L=(n&&n.webhooks)||[];const B=$('div'),D=modal('Webhook destinations',$('p',{class:'lead'},'Named webhooks besides the default one. Export approval rules pick one, so each team gets its own requests. Token and signing secret are kept per destination and sent only to the address they were saved for.'),B);D.classList.add('wide');
 const ed=h=>{h=h||{format:'json'};const f={name:$('input',{value:h.name||''}),url:$('input',{value:h.url||'',placeholder:'https://'}),format:$('select',...[['json','JSON'],['slack','Slack'],['teams','Teams']].map(([v,t])=>$('option',{value:v,selected:h.format===v},t))),header:$('input',{value:h.header||'',placeholder:'Authorization'}),token:$('input',{type:'password',autocomplete:'off',placeholder:h.has_token?T('Saved. Leave empty to keep, - to remove'):''}),secret:$('input',{type:'password',autocomplete:'off',placeholder:h.has_secret?T('Saved. Leave empty to keep, - to remove'):''}),link:$('input',{value:h.link||'',placeholder:'https://lynceus.example.com'})},ins=$('input',{type:'checkbox',checked:!!h.insecure}),px=$('input',{type:'checkbox',checked:!!h.proxy}),m=msg();
  const E_=modal(h.id?'Edit webhook destination':'Add webhook destination',$('div',{class:'form'},...[['Name','name'],['URL','url'],['Format','format'],['Authentication header','header'],['Token','token'],['Signing secret (HMAC-SHA256)','secret'],['Link base','link']].map(([t,k])=>$('label',{class:'f'},t,f[k])),$('label',{class:'row',style:'gap:6px'},ins,$('span','Do not verify the TLS certificate')),$('label',{class:'row',style:'gap:6px'},px,$('span','Use the proxy (Settings › Proxy)'))),m,
   $('div',{class:'row'},$('button',{class:'p',onclick:async()=>{try{const v=Object.fromEntries(Object.entries(f).map(([k,x])=>[k,x.value]));v.insecure=ins.checked?'1':'';v.proxy=px.checked?'1':'';L=(await api('/api/notify/hooks',{op:'save',id:h.id||'',hook:v})).webhooks;E_.close();dr()}catch(e){m.textContent=e.message}}},'Save'),$('button',{class:'s',onclick:()=>E_.close()},'Cancel')));};
 const dr=()=>B.replaceChildren(table(['Name','URL','Format','Signed',''],L.map(h=>[h.name,h.url,h.format||'json',h.has_secret?T('Yes'):T('No'),$('span',{class:'row',style:'gap:6px'},$('button',{class:'s',onclick:async()=>{try{toast((await api('/api/notify/hooks',{op:'test',id:h.id})).result||'Not sent')}catch(e){toast(e.message)}}},'Test'),$('button',{class:'s',onclick:()=>ed(h)},'Edit'),$('button',{class:'s dng',onclick:()=>sure('Delete webhook destination',`Delete the webhook destination ${h.name}?`,async()=>{L=(await api('/api/notify/hooks',{op:'delete',id:h.id})).webhooks;dr()})},'Delete'))]),[],{empty:'No extra destinations. Everything goes to the default webhook.'}),$('div',{class:'row'},$('button',{class:'p',onclick:()=>ed()},'Add destination')));
 dr()}


// ── Access control (2단계): 역할(기능 × 수준) · 권한(사용자 또는 그룹 + 역할 + 대상 NSX 인스턴스)
function accessCard(){
 const box=$('div',{class:'card uacc'},$('h2','Access control'),load('Loading',1));let X=null;
 const LV={none:'None',read:'Read',execute:'Execute',full:'Full'};
 const ld=async()=>{try{X=await api('/api/rbac');dr()}catch(e){box.replaceChildren($('h2','Access control'),err(e))}};
 const post=async(b,D,m)=>{try{X=await api('/api/rbac',b);D&&D.close();toastOk('Saved');dr()}catch(e){if(m)m.textContent=e.message;else toast(e.message)}};
 const roleDlg=ro=>{const ed=!ro||!ro.builtin;ro=ro||{id:'',name:'',descr:'',privs:{}};const nm=$('input',{value:ro.name,maxlength:60,disabled:!ed}),ds=$('input',{value:ro.descr||'',maxlength:200,disabled:!ed}),pv=Object.assign({},ro.privs),m=msg();
  const rows=X.features.map(f=>{const q=$('select',{disabled:!ed,'aria-label':f.name,onchange:e=>pv[f.id]=e.target.value},...X.levels.map(l=>$('option',{value:l},LV[l])));q.value=pv[f.id]||'none';return [f.name,q]});
  const all=l=>()=>{X.features.forEach(f=>pv[f.id]=l);D.close();roleDlg(Object.assign({},ro,{name:nm.value,descr:ds.value,privs:pv}))};
  const D=modal(ro.builtin?ro.name:ro.id?'Edit role':'Add role',$('div',{class:'form'},$('label',{class:'f'},'Name',nm),$('label',{class:'f'},'Description',ds),
   ed?$('div',{class:'row',style:'gap:6px'},$('span',{class:'mut'},'Set all to'),...X.levels.map(l=>$('button',{class:'s',onclick:all(l)},LV[l]))):$('p',{class:'mut'},'Built-in roles cannot be changed. Create a new role to choose other levels.'),
   $('p',{class:'mut'},'Every feature reads NSX, vCenter, Edge and ESX with the registered accounts to show its data. Device commands covers only the commands that the user chooses.'),$('p',{class:'mut'},'None: the feature is not available. Read: view. Execute: view and run (collect, capture, sync, request). Full: also add, change, delete and configure.'),
   table(['Feature','Level'],rows,[],{dl:false}),$('p',{class:'t-warn'},'Full on Users lets the user manage users, groups, roles and permissions, which is the same as an administrator.')),m,
   $('div',{class:'row'},ed?$('button',{class:'p',onclick:()=>post({op:'role_save',id:ro.id,name:nm.value,descr:ds.value,privs:pv},D,m)},'Save'):'',$('button',{class:'s',onclick:()=>D.close()},ed?'Cancel':'Close')))};
 const permDlg=()=>{const kd=$('select',$('option',{value:'user'},'User'),$('option',{value:'group'},'Group')),wh=$('select'),rl=$('select',...X.roles.map(r=>$('option',{value:r.id},RNM(r)))),wd=$('select',$('option',{value:'*'},'All NSX instances'),...X.worlds.map(w=>$('option',{value:w.id},w.name))),m=msg();
  const fill=()=>wh.replaceChildren(...(kd.value==='user'?X.users.map(u=>u.name):X.groups).map(n=>$('option',{value:n},n)));kd.onchange=fill;fill();rl.value='readonly';
  const D=modal('Add permission',$('div',{class:'form'},$('label',{class:'f'},'User or group',kd),$('label',{class:'f'},'Name',wh),$('label',{class:'f'},'Role',rl),$('label',{class:'f'},'Applies to',wd),
   $('p',{class:'mut'},'A permission on one NSX instance replaces the other permissions there. On the same scope a user permission wins over group permissions, and several group permissions add up. On all NSX instances, the higher of the user role and that permission is used. Users, settings, system and AI are not per NSX instance.'),$('p',{class:'t-warn'},'Administrators, and anyone with Full on Users, can change permissions. A permission on one NSX instance is therefore not a security boundary for them.')),m,
   $('div',{class:'row'},$('button',{class:'p',onclick:()=>post({op:'perm_add',kind:kd.value,who:wh.value,role:rl.value,world:wd.value},D,m)},'Add'),$('button',{class:'s',onclick:()=>D.close()},'Cancel')))};
 const rn=id=>{const r=X.roles.find(r=>r.id===id);return r?RNM(r):id},wn=id=>id==='*'?T('All NSX instances'):(X.worlds.find(w=>w.id===id)||{}).name||$('span',{class:'t-warn'},T('Deleted NSX instance')+' ('+id+')');const adminU=p=>p.kind==='user'&&p.world!=='*'&&(X.users.find(u=>u.name===p.who)||{}).role==='admin';
 const dr=()=>box.replaceChildren($('div',{class:'row',style:'margin-bottom:8px'},$('h2',{class:'grow',style:'margin:0'},'Access control'),$('button',{class:'s',onclick:()=>roleDlg()},'Add role'),$('button',{class:'p',onclick:permDlg},'Add permission')),
  $('p',{class:'mut'},'A role is a level for each feature. A permission gives a role to a user or a group, on all NSX instances or on one. Each user keeps the role chosen in User accounts; without permissions nothing else changes.'),
  $('h3','Roles'),table(['Role','Description','Used by','',''],X.roles.map(r=>[$('span',RNM(r)),r.descr||'',r.used?String(r.used):'—',r.builtin?$('span',{class:'mut'},'Built-in'):'',$('span',{class:'row',style:'gap:6px'},$('button',{class:'s',onclick:()=>roleDlg(r)},r.builtin?'View':'Edit'),r.builtin?'':$('button',{class:'s dng',onclick:()=>sure('Delete role',`Delete the role ${r.name}?`,()=>post({op:'role_del',id:r.id}))},'Delete'))]),[],{dl:false}),
  $('h3','Permissions'),table(['User or group','Role','Applies to','Added by',''],X.perms.map(p=>[$('span',(p.kind==='group'?T('Group')+' ':'')+p.who),rn(p.role),$('span',wn(p.world),adminU(p)?$('small',{class:'t-warn',style:'display:block'},T('Administrator: can change permissions')):null),p.by||'',$('button',{class:'s dng',onclick:()=>sure('Remove permission',`Remove the permission of ${p.who}?`,()=>post({op:'perm_del',id:p.id}))},'Remove')]),[],{dl:false,empty:'No permissions. Every user has the role chosen in User accounts.'}));
 ld();return box}
window.RBAC={groupsCard,rulesCard,hooksDlg,accessCard,gchip};
})();
