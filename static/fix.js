// 막힘 · 실패 사유의 조치 안내(공용)와 설정 · 관리 화면의 목적 카드 이동 · 강조.
//
// 1) 이유 객체(why): 화면마다 장비를 고를 수 없거나 쓸 수 없는 이유 {t: 짧은 이름, w: 이유, hard: 고를 수 없음, fix: 조치 종류, h: 로그인할 호스트, after: 로그인 뒤 할 일}
//    fixOf(x, r)      → {say: [조치 문장 …], acts: [[단추 이름, 동작, 필요한 역할] …]}
//    whyNode(x, r, o) → 이유 · 조치 문장 · 단추를 담은 요소(알림 · 칩 아래 · 칸 본문 공용)
//    whyToast(x, r)   → 오른쪽 위 알림에 조치 문장과 단추를 함께 표시
//    fix 종류: root(ESX root 로그인 필요) · rejected(저장한 암호 거부) · vcssh(vCenter 셸 접근 꺼짐) · vcroot(vCenter root 암호 없음)
//              unreach(연결 불가) · down(vCenter에서 연결 끊김) · nsx(NSX 미준비 호스트라 해당 없음) · role(역할 부족)
// 2) openSetting(key, why, field): 관리 › 설정 · 연동 · 사용자 화면의 해당 카드로 이동해 스크롤 · 강조 · 펄스, 카드 위에 이동 이유 한 줄,
//    field가 있으면 그 카드의 편집 창을 열고 켜야 할 스위치 · 입력 칸에 초점과 강조. 주소 해시 #settings-<이름> · #integrations-<탭>도 같은 동작
(function(){
// 모양: 이 파일 안에 둔다(공용 CSS 파일을 다른 작업과 함께 고치지 않도록)
{const st=document.createElement('style');st.textContent=`
.toast.tfix{max-width:min(560px,92vw);align-items:flex-start}.toast.tfix .tbody{display:flex;flex-direction:column;gap:6px;min-width:0;flex:1}
.whyfix{display:flex!important;flex-direction:column;align-items:flex-start!important;gap:4px!important;margin:0!important;font-size:12.5px;line-height:1.5}
.whyfix .whysay{display:block}.whyfix .whyb{gap:6px;flex-wrap:wrap;margin-top:2px}.whyfix .mut{opacity:.9}
p>.whyfix,div>.whyfix{margin-top:6px!important}
.stile.gocard,.card.gocard,table.gocard{outline:2px solid var(--pb);outline-offset:2px;box-shadow:0 0 0 6px color-mix(in srgb,var(--pb) 22%,transparent)!important}
.gopulse{animation:gopulse 0.85s ease-in-out 3}
@keyframes gopulse{0%,100%{box-shadow:0 0 0 0 color-mix(in srgb,var(--pb) 45%,transparent)}50%{box-shadow:0 0 0 10px color-mix(in srgb,var(--pb) 0%,transparent)}}
@media(prefers-reduced-motion:reduce){.gopulse{animation:none}}
.gowhy{align-self:stretch;margin:-6px 0 4px;padding:4px 8px;border-left:3px solid var(--pb);background:color-mix(in srgb,var(--pb) 12%,transparent);color:var(--fg);font-size:12.5px;line-height:1.45;border-radius:2px}
dialog .gowhy{margin:0 0 10px}
.gofld{outline:2px solid var(--pb);outline-offset:3px;border-radius:2px;background:color-mix(in srgb,var(--pb) 8%,transparent)}
.golnk{white-space:nowrap;margin-left:6px}.golnk button{min-height:0;padding:0 2px;font-size:inherit}
.toast.tfix{width:min(560px,92vw)}.toast.tfix .tbody,.toast .whyfix,.toast .whyfix *{white-space:normal;overflow-wrap:anywhere;color:#fff}.toast .whyfix .mut{opacity:.88}.toast:not(.dlt)>button.l{color:#fff!important;text-decoration:underline}.toast{max-width:min(640px,92vw)}.toast>span,.toast .tbody{overflow-wrap:anywhere;min-width:0}.toast>b,.toast>button{white-space:nowrap;flex:none;word-break:keep-all}.toast:not(.dlt):not(.tfix){display:grid;grid-template-columns:auto minmax(0,1fr) auto;column-gap:12px;align-items:start}.toast>.nxt{grid-column:2/-1;order:3;font-size:12.5px;margin-top:4px}.toast:not(.dlt) .nxt button,.toast:not(.dlt) .lgb button{background:#fff!important;color:#222!important;border:0!important;padding:3px 10px!important;text-transform:none!important;letter-spacing:0!important;margin-left:6px}
.toast .whyfix button,.toast .whyfix button.s{background:#fff!important;color:#222!important;border:0!important;padding:4px 10px!important;text-transform:none!important;letter-spacing:0!important;font-weight:600}
`;document.head.append(st)}
const TT=s=>typeof T==='function'?T(s):s,cn=r=>{try{return typeof can==='function'&&!!me&&can(r)}catch(e){return false}};

// ── 목적지 목록: 이름 → [화면, 카드(설정 타일 제목 · 연동 탭), 강조할 칸, 해시 이름]
const DEST={
 terminal:['set','Web SSH terminal','term_on'],
 vclog:['set','vCenter log access','vc_ssh'],
 ai:['set','AI Assistant',true],
 voice:['set','Voice input',true],
 diskguard:['set','Device disk guard',true],
 proxy:['set','Proxy',true],
 autosync:['set','Automatic inventory sync','auto_sync_min'],
 size:['set','Form factor and limits',null],
 live:['set','Live reading and device connections',null],
 session:['user',null,null],      // 로그인 · 세션 · 암호 정책은 Users › Security policy 카드에 있다(설정 타일 없음)
 password:['user',null,null],
 mail:['set','Mail (SMTP)',null],
 syslog:['set','Syslog',null],
 webhook:['set','Webhook',null],
 alertrules:['set','Alert Rules',null],
 export:['set','Export (SR upload)',null],
 feedback:['set','Feedback destination',null],
 bundleret:['set','Support bundle retention',null],
 storlim:['set','Storage limits','bundle_quota_gb'],
 audit:['set','Audit log retention','audit_days'],
 capret:['set','Capture limits and retention',null],
 recret:['set','Collections and records retention','rec_days'],
 certs:['cert',null,null],
 storage:['data',null,null],
 users:['user',null,null],
 update:['set','About',null],
 accounts:['src','acc',null],
 credentials:['src','cred',null],
 hostpw:['src','cred','host_pw'],
 overrides:['src','cred','overrides'],
 vcrootpw:['src','cred','vc_root_pw'],
 status:['src','col',null]
};
const HASH={settings:'set',integrations:'src',users:'user'},SRC={acc:'accounts',cred:'credentials',col:'status'};
const slug=s=>String(s).toLowerCase().replace(/[^a-z0-9]+/g,'-').replace(/^-|-$/g,'');
// 설정 타일 제목으로도 찾는다(#settings-web-ssh-terminal)
const destOf=k=>{if(DEST[k])return[k,DEST[k]];const z=Object.entries(DEST).find(([,d])=>d[0]==='set'&&d[1]&&slug(d[1])===k);return z||null};
const wait=(f,ms=6000)=>new Promise(res=>{const t0=Date.now(),tk=()=>{const v=f();if(v||Date.now()-t0>ms)return res(v||null);setTimeout(tk,80)};tk()});
const calm=()=>matchMedia&&matchMedia('(prefers-reduced-motion: reduce)').matches;

function mark(el,why){if(!el)return;document.querySelectorAll('.gocard').forEach(z=>{z.classList.remove('gocard','gopulse');z.querySelectorAll(':scope>.gowhy').forEach(w=>w.remove())});
 el.classList.add('gocard');if(!calm()){el.classList.add('gopulse');setTimeout(()=>el.classList.remove('gopulse'),2600)}
 if(why){const w=$('div',{class:'gowhy',role:'status'},TT(why));el.prepend(w)}
 el.scrollIntoView({block:'center',behavior:calm()?'auto':'smooth'})}
function markField(root,field,why){if(!root||!field)return null;const e=root.querySelector(`[data-sk="${field}"],#f_${field},[name="s_${field}"]`);if(!e)return null;
 const box=e.closest('.f,.fr,label,fieldset')||e;box.classList.add('gofld');const inp=e.matches('input,textarea,select')?e:e.querySelector('input:checked,input,textarea,select');
 if(why&&!root.querySelector('.gowhy')){const h=root.querySelector(':scope>h2');const w=$('div',{class:'gowhy',role:'status'},TT(why));h?h.after(w):root.prepend(w)}
 box.scrollIntoView({block:'center'});inp&&inp.focus();return box}

// key: DEST 이름 또는 설정 타일 제목. why: 카드 위에 띄울 이동 이유(영문 원문, 화면 언어로 번역). field: 강조할 칸(없으면 DEST 기본값)
// 카드 찾기: data-k가 영어 원문이면 그대로, 번역된 제목(예: AI 도우미 (미리 보기))이면 앞부분으로 맞춘다
const tileOf=c=>{const L=[...document.querySelectorAll('.stile')],k=[c,TT(c)];return L.find(t=>k.includes(t.dataset.k))||L.find(t=>k.some(x=>(t.dataset.k||'').startsWith(x+' ')))||null};
async function openSetting(key,why,field){const d0=destOf(key)||Object.entries(DEST).find(([,d])=>d[1]===key);if(!d0)return go('set');const[name,[pg,card,fd]]=d0;field=field===undefined?fd:field;
 if(['set','src','user','data','cert'].includes(pg)&&!cn('admin')){toast(TT('This setting needs the Admin role. Ask an administrator.'));return}
 document.querySelectorAll('dialog[open]').forEach(z=>z.close());
 if(pg==='set'){try{if(typeof setQ!=='undefined'&&setQ)setQ=''}catch{}}
 if(pg==='src'){try{srcTab=card}catch{}}
 try{history.replaceState(history.state,'','#'+(pg==='set'?'settings-'+name:pg==='src'?'integrations-'+(SRC[card]||card):pg==='user'?'users':pg))}catch{}
 const hh=location.hash;go(pg);setTimeout(()=>{try{if(location.hash!==hh)history.replaceState(history.state,'',hh)}catch{}},50);      // go()가 #set으로 덮어쓰므로 목적지 주소를 다시 둔다(새로 고침 · 공유 시 같은 카드로)
 if(pg==='set'&&card){const t=await wait(()=>tileOf(card));if(!t)return;mark(t,why);
  if(field){await new Promise(r=>setTimeout(r,calm()?150:900));t.click();if(field===true)return;const dl=await wait(()=>{const z=[...document.querySelectorAll('dialog[open]')].pop();return z&&z.querySelector(`[data-sk="${field}"],[name="s_${field}"]`)?z:null},4000);dl&&markField(dl,field,why)}
  return}
 if(pg==='src'){const tab=await wait(()=>document.querySelector('.tabs button.on')&&srcTab===card&&document.querySelector('main .tabs'));if(!tab)return;
  if(field){const eb=await wait(()=>[...document.querySelectorAll('main button')].find(b=>b.textContent.trim()===TT('Edit')||b.textContent.trim()==='Edit'));if(eb){eb.click();const f=await wait(()=>document.getElementById('f_'+field));if(f)markField(f.closest('form')||f.parentElement,field,why)}return}
  const c=await wait(()=>document.querySelector('main table')||document.querySelector('main .card'));c&&mark(c.closest('.card')||c,why);return}
 const c=await wait(()=>document.querySelector('main .card')||document.querySelector('main table'));c&&why&&mark(c.closest('.card')||c,why)}

// 주소 해시: #settings-terminal · #settings-vclog · #settings-web-ssh-terminal · #integrations-credentials · #users
function gotoPeek(h){h=decodeURIComponent(String(h==null?(window.hashBody?hashBody():location.hash):h).replace(/^#/,''));const m=/^(settings|integrations|users)(?:-([a-z0-9-]+))?$/.exec(h);if(!m)return null;
 const k=m[1]==='integrations'?({accounts:'accounts',credentials:'credentials',status:'status',acc:'accounts',cred:'credentials',col:'status'})[m[2]||'accounts']||m[2]:m[1]==='users'?'users':m[2]||'';return{p:HASH[m[1]],h,k}}
function gotoHash(h){const z=gotoPeek(h);if(!z)return false;if(!z.k){go(z.p);return true}if(!destOf(z.k)){toast(TT('This setting does not exist. Showing Settings.'));go('set');return true}openSetting(z.k,null);return true}

// ── 조치 안내
const H_=(x,r)=>r&&r.h||(x&&x.kind==='host'?x:x&&x.kind==='vm'?x.up:null);
function fixOf(x,r){if(!r)return null;const k=r.fix||guess(x,r),h=H_(x,r),ip=h&&h.ip||x&&x.ip||'',A=[],S=[];
 if(k==='root'||k==='rejected'){S.push(k==='rejected'?'The saved password was rejected. Log in again with the current ESX root password.':'Log in with the ESX root account of this host. Lynceus sends only a password entered here or saved in Administration › Integrations › Credentials, logs in only when a host is selected, and does not send a rejected password again for 15 minutes, so the host account is not locked.');
  if(cn('operator')&&h)A.push(['Log in',()=>unlock('host',h,r.after||(()=>{toastOk(`${h.name}: logged in`);typeof render==='function'&&render()}))]);else if(!cn('operator'))S.push('Logging in needs the Operator role. Ask an operator or administrator.');
  if(cn('admin'))A.push(['Credentials',()=>openSetting('hostpw','You came here to save the ESX root password')])}
 else if(k==='vcssh'){S.push('On vCenter: log in to the vCenter Server Management Interface (https://<vCenter>:5480) as root, select Access › Edit, turn on Enable SSH login and Enable Bash Shell, and select OK. Bash Shell stays on only for the minutes entered.');
  S.push('In Lynceus: an administrator turns on vCenter shell access in Administration › Settings › vCenter log access, and saves the vCenter root password in Administration › Integrations › Credentials.');
  if(cn('admin'))A.push(['Open settings',()=>openSetting('vclog','You came here to turn on vCenter shell access for Live Logs')],['vCenter root password',()=>openSetting('vcrootpw','You came here to save the vCenter root password for Live Logs')]);else S.push('Ask an administrator.')}
 else if(k==='vcroot'){S.push('Save the vCenter root password in Administration › Integrations › Credentials (vCenter root password, or a line vcroot <IP> <password> in Per-device passwords). SSH login and Bash Shell must be on in the vCenter Server Management Interface (port 5480) › Access.');
  if(cn('admin'))A.push(['vCenter root password',()=>openSetting('vcrootpw','You came here to save the vCenter root password for Live Logs')]);else S.push('Ask an administrator.')}
 else if(k==='unreach'){const api_=x&&(x.kind==='mgr'||x.kind==='vc'||x.kind==='vcenter');S.push(api_?'Check that the address is correct and reachable from the Lynceus appliance, that TCP port 443 (HTTPS) is open on the NSX Manager or vCenter, and that no firewall between them blocks the connection. Then validate the account in Administration › Integrations.':'Check that the management IP is correct and reachable from the Lynceus appliance, that TCP port 22 (SSH) is open on the device, and that no firewall between them blocks the connection. Then verify the device in Administration › Integrations › Collection status, or run Sync Inventory.');if(ip)S.push(['Management IP',ip]);
  if(cn('admin'))A.push(['Check connection',()=>{openSetting(api_?'accounts':'status','You came here to verify the connection to a device');typeof markFail==='function'&&markFail(ip||x&&x.name)}])}
 else if(k==='down'){S.push('vCenter reports that this host is not connected. In the vSphere Client, check the host connection state (Disconnected or Not responding) and reconnect it, then run Sync Inventory.');
  if(cn('operator')&&typeof syncNow==='function')A.push(['Sync Inventory',()=>syncNow()])}
 else if(k==='nsx'){S.push('Not applicable: host not prepared for NSX. Logs, esxtop and ESX commands that do not need NSX work on this host. Prepare the host for NSX in NSX Manager (System › Fabric › Hosts) only if you need NSX on it.')}
 else if(k==='role'){S.push('Ask an administrator to change your role in Administration › Users.')}
 else if(r.w)return{say:[],acts:[]};
 return{say:S,acts:A}}
// 예전 이유 객체(fix 없음)의 조치 종류: 이름으로 맞춘다
function guess(x,r){const t=r.t||'';if(/rejected/i.test(r.w||''))return'rejected';if(/Root login needed/.test(t))return'root';if(/vCenter shell access/.test(t))return'vcssh';if(/Unreachable/.test(t))return x&&x.kind==='host'&&x.down?'down':'unreach';if(/Not NSX-prepared/.test(t))return'nsx';if(/role/i.test(t))return'role';return''}

function whyNode(x,r,o={}){const f=fixOf(x,r);if(!f)return null;
 const B=f.acts.map(([l,fn])=>$('button',{class:'s',type:'button',onclick:e=>{e.stopPropagation();e.preventDefault();o.close&&o.close();fn()}},l));
 return $('div',{class:'whyfix nxt lgb'+(o.compact?' cmp':'')},o.title===false?null:$('b',TT(r.t)),r.w&&o.w!==false?$('span',{class:'mut'},TT(r.w)):null,...f.say.map(s=>$('span',{class:'whysay'},Array.isArray(s)?TT(s[0])+': '+s[1]:TT(s))),B.length?$('span',{class:'row whyb'},...B):null)}
function whyToast(x,r){let e;const n=whyNode(x,r,{title:false,close:()=>e&&e.remove()});e=toast(`${x.name}: ${TT(r.t)}`,0,n)}
// 트리 · 칩의 마우스 설명: 이유 + 조치 문장
const whyTip=(x,r)=>{const f=fixOf(x,r);return[TT(r.t)+(r.w?'. '+TT(r.w):''),...(f?f.say.map(s=>Array.isArray(s)?TT(s[0])+': '+s[1]:TT(s)):[])].join('\n')};

// ── 글로만 적힌 설정 위치('Administration › Settings › Proxy' 등) 옆에 여는 단추. 관리자에게만, 단추 · 입력 칸 · 제목 안에는 붙이지 않는다
const LOC=[[/Settings › vCenter log access|Settings \(vCenter log access\)/,'vclog'],[/Settings › Proxy/,'proxy'],[/Settings › Support bundle retention|raise the limit in Settings/,'bundleret'],[/Settings › AI Assistant/,'ai'],[/Settings › Voice input/,'voice'],
 [/Settings › Mail\b|Settings › Alert delivery|email, syslog or a webhook in Administration › Settings|delivery set up in Administration › Settings/,'mail'],[/Settings › Feedback destination/,'feedback'],[/live data was stopped \(Administration › Settings\)/,'live'],
 [/idle time set in Settings|Check that it is on in Settings/,'terminal'],[/Change the limits in Administration › Settings/,'capret'],[/Change the rules in Settings/,'recret'],[/(or the time in Settings)/,'live'],
 [/Administration › Integrations › Credentials/,'credentials'],[/Administration › Integrations/,'accounts'],[/Administration › Users/,'users'],[/Administration › Storage & Retention/,'storage'],[/Administration › Certificates/,'certs']];
const enOf=t=>{try{return typeof KOR==='function'&&KOR().get(t)||t}catch{return t}};
const locAdd=n=>{const t=n.data;if(!t||t.length<12||t.length>500||!cn('admin'))return;const p=n.parentElement;if(!p||p.closest('button,option,select,label,textarea,pre,code,h1,h2,h3,nav,.golnk,.nxt,.stile,.gowhy,.tipb,.whyfix,[contenteditable]')||p.querySelector(':scope>.golnk,:scope>.nxt,:scope>.lgb'))return;
 const e=enOf(t.trim()),z=LOC.find(q=>q[0].test(e)||q[0].test(t));if(!z)return;const d=DEST[z[1]];
 p.append($('span',{class:'golnk'},$('button',{class:'l',type:'button',title:TT('Go to this setting'),onclick:ev=>{ev.preventDefault();ev.stopPropagation();openSetting(z[1],LOCWHY[z[1]]||'You came here from a link to this setting')}},'Open')))};
const LOCWHY={vclog:'You came here to turn on vCenter shell access for Live Logs',proxy:'You came here to change the proxy',bundleret:'You came here to change the support bundle limit',ai:'You came here to set up the AI Assistant',voice:'You came here to set up voice input',mail:'You came here to set up alert delivery (Mail, Syslog or Webhook)',feedback:'You came here to set up the feedback destination',live:'You came here to change when live reading stops',terminal:'You came here to turn on the web SSH terminal',capret:'You came here to change the capture limits',recret:'You came here to change how long stored data is kept'};
new MutationObserver(L=>{if(typeof can!=='function')return;for(const m of L){if(m.type==='characterData'){locAdd(m.target);continue}for(const n of m.addedNodes){if(n.nodeType===3)locAdd(n);else if(n.nodeType===1&&n.textContent.length<200000&&/Settings|Administration|설정|관리/.test(n.textContent)){const w=document.createTreeWalker(n,4);let x;const A=[];while(x=w.nextNode())A.push(x);A.forEach(locAdd)}}}}).observe(document.documentElement,{subtree:true,childList:true,characterData:true});

// ── 서버 오류 문장에 붙는 다음 조치(app.js NEXT 표에 더한다. 앞에 둔 것이 먼저 맞는다)
try{NEXT.unshift(
 [/vCenter shell access is off/,'On vCenter, turn on Enable SSH login and Enable Bash Shell in the vCenter Server Management Interface (port 5480) › Access › Edit. In Lynceus, an administrator turns on vCenter log access in Settings.','Open settings',()=>openSetting('vclog','You came here to turn on vCenter shell access for Live Logs'),'admin'],
 [/vCenter root login required/,'Save the vCenter root password in Administration › Integrations › Credentials (vCenter root password).','vCenter root password',()=>openSetting('vcrootpw','You came here to save the vCenter root password for Live Logs'),'admin'],
 [/Not applicable: host not prepared for NSX|is not prepared for NSX\. This command needs NSX/,'Logs, esxtop and ESX commands that do not need NSX still work on this host.',null,null],
 [/Too many failed logins to this device/,'Check the password with the owner of the device, then log in again after the wait.',null,null],
 [/rejected this password in the last/,'Check the current password with the owner of the device. The same password is not sent again, so the device account is not locked.',null,null],
 // 연결 실패(거부 · 경로 없음 · 이름 해석)의 안내는 app.js NETFIX 표가 장치 종류(포트)와 원인으로 고른다(QA SCN-02)
 [/terminal is turned off|Web SSH terminal is off/,'An administrator turns on the web SSH terminal in Administration › Settings.','Open settings',()=>openSetting('terminal','You came here to turn on the web SSH terminal'),'admin'])}catch{}
Object.assign(window,{openSetting,gotoHash,gotoPeek,fixOf,whyNode,whyToast,whyTip,GOTO_DEST:DEST});
})();
