// 설정 › 보안 › 보안 적용 현황: 이 어플라이언스에 적용된 보안 통제를 영역별로 보이고, 지금 상태(자가시험 · 무결성 · 감사 체인 · 정책 값)는 /api/security 에서 읽는다.
// 기준: OWASP ASVS 4.0.3 Level 2, KISA 소프트웨어 보안약점 진단가이드, 국정원 보안기능확인서 보안 요구사항(식별 · 인증, 보안관리, 감사기록, 암호지원, TOE 접근, 자체보호, 안전한 경로)
(function(){
const css=`.secd{min-width:min(980px,92vw)}.secd .sum{display:flex;gap:10px;flex-wrap:wrap;margin:4px 0 14px}
.secd .sum div{flex:1 1 150px;border:1px solid var(--line);border-radius:4px;padding:10px 12px}.secd .sum b{display:block;font-size:20px}.secd .sum small{color:var(--mut,#8a94a6)}
.secd h3{margin:16px 0 6px;font-size:15px}.secd table{width:100%;border-collapse:collapse;font-size:13px}
.secd td,.secd th{white-space:normal!important;border-bottom:1px solid var(--line);padding:6px 8px;text-align:left;vertical-align:top;overflow-wrap:anywhere}
.secd th{color:var(--mut,#8a94a6);font-weight:600}.secd td:first-child{width:24%;font-weight:600}.secd td:nth-child(3){width:20%;color:var(--mut,#8a94a6)}.secd td:last-child{width:15%}
.secd table.fx td:first-child{width:20%}.secd table.fx td:nth-child(2){width:11%}.secd table.fx td:nth-child(3){width:30%;color:inherit}.secd table.fx td:nth-child(4){width:30%}.secd table.fx td:last-child{width:9%}
.secd .ok{color:var(--ok,#3fb950);font-weight:600}.secd .bad{color:var(--bad,#f85149);font-weight:600}.secd .na{color:var(--warn,#d29922);font-weight:600}
.secd .note{color:var(--mut,#8a94a6);font-size:12px;margin-top:12px}.secd .frm{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:8px;align-items:end;margin-top:6px}
.secd .frm input,.secd .frm select{width:100%}`;
document.head.append(Object.assign(document.createElement('style'),{textContent:css}));
const st=(v,a,b)=>v==='n/a'?$('span',{class:'note'},T('Not applicable (development run)')):v===true?$('span',{class:'ok'},T(a||'Applied')):v===false?$('span',{class:'bad'},T(b||'Failed')):$('span',{class:'na'},T(v==null?'Not checked yet':v));
const when=t=>t?ago(t):T('Not checked yet');
function rows(S){const CR=S.creds||{},CK=CR.key||{},CA=CR.accts||[],CS=CR.shared_root||[],CM=CR.mem||{},P=S.policy||{},I=S.integrity||{},A=S.audit_chain,F=S.audit_fwd||{},sf=S.selftest||{};
 // 운영체제 행: root 타이머의 읽기 전용 점검 결과(oscheck). pass 적용됨 · fail/missing 실패 · warn 권장 · stale 검토 · na 해당 없음(개발 실행)
 // 설정 · 환경에 따라 달라지는 행(meas): 실행 중인 서버에서 잰 값. 없으면(옛 서버) 확인 전
 const M=S.meas||{},ms=k=>M[k]?M[k].ok:null,mw=(k,d)=>M[k]&&!M[k].ok?d+' · '+(M[k].why||[]).slice(0,3).join('; '):d;
 const OC=S.oscheck||{},osr=k=>((OC.rows||{})[k])||{st:'missing',why:[]};
 const oss=k=>({pass:true,fail:false,missing:false,warn:'Recommended',stale:'Review: result older than a day',pending:'Review: first check pending',na:'n/a'})[osr(k).st]??false;
 const osd=(k,d)=>{const r=osr(k);return r.st==='na'?d:r.st==='pass'?d+(OC.t?` (${T('OS check')} ${when(OC.t)})`:''):d+' · '+(r.why||[]).slice(0,3).map(osT).join('; ')};
 /* 점검 줄은 'P-17 메시지' 모양 — ID를 떼고 메시지만 번역(결함 25, 앞에 ID가 붙으면 %s 틀이 ID까지 삼킴) */
 const osT=x=>{const m=/^([A-Z]-\d+[a-z]?|N) ([\s\S]+)$/.exec(String(x));return m?m[1]+' '+T(m[2]):T(x)};
 return [
 ['Identification and authentication',[
  ['Password rules',T(`Minimum password length ${P.pw_min} characters`)+'; '+T('three of uppercase, lowercase, numbers and special characters; no three repeated or four sequential characters; must not contain the username'),'ASVS 2.1 · NIS identification and authentication',true],
  ['Password reuse',T(`The last ${S.pw_hist} passwords cannot be reused`),'ASVS 2.1.10 · NIS',true],
  ['Password storage','PBKDF2-HMAC-SHA256, 600,000 iterations, 16-byte random salt per account, constant-time comparison','ASVS 2.4 · KISA',true],
  ['Failed login lockout',T(`${P.lock_n} failures lock the account for ${P.lock_min} min; per address and per account limits`),'ASVS 2.2.1 · NIS',true],
  ['Password change',T(`First login with a deployed password must change it; expiry ${P.pw_days} days`),'NIS identification and authentication',true],
  ['Two-step verification',+P.mfa_admin?T('Required for administrators: password plus a 6-digit code from an authenticator app (TOTP, RFC 6238); a code cannot be used twice'):T('Every account can turn on a 6-digit authenticator app code (TOTP, RFC 6238). Not yet required for administrators: Users > Security policy'),'ASVS 2.8 · NIST SP 800-63B AAL2',+P.mfa_admin?true:'Recommended: require for administrators']]],
 ['Session management',[
  ['Idle and absolute timeout',T(`Idle ${P.idle_min} min, maximum ${P.session_h} hours (cannot be turned off)`),'ASVS 3.3 · NIS TOE access',true],
  ['Concurrent logins',T(`Up to ${P.sess_max} sessions per account`),'NIS TOE access',true],
  ['Directory account sessions',T('Every 15 minutes the service account re-checks signed-in LDAP · AD accounts and ends the sessions of accounts that are disabled, removed or out of their Lynceus group'),'ASVS 3.3 · CWE-613',true],
  ['Session token','256-bit random, stored only as SHA-256; cookie HttpOnly · Secure · SameSite=Strict; cleared at logout','ASVS 3.2 · 3.4',true],
  ['Request forgery (CSRF)','Origin must match and cross-site browser requests are refused','ASVS 4.2.2 · KISA',true]]],
 ['Access control',[
  ['Role-based access',T('Every API (249) needs a login and a role level; the service does not start if any API has no permission rule'),'ASVS 4.1 · NIS security management',true],
  ['No privilege escalation',T('Only an Administrator can create, change or remove Administrator accounts'),'ASVS 4.1.3',true],
  ['Allowed management addresses',S.allow_ips?S.allow_ips:T('All addresses (no list set)'),'NIS TOE access (administrator IP restriction)',S.allow_ips?true:'Recommended'],
  ['Device commands',T('Only read commands from a fixed allow-list; no shell; viewers cannot touch devices; the web terminal is off by default'),'KISA OS command injection',true]]],
 ['Secure communication',[
  ['Web TLS',mw('tls','TLS 1.2 and 1.3 only; TLS 1.2 limited to ECDHE with AES-GCM; compression and renegotiation off; HSTS, CSP, X-Frame-Options DENY'),'ASVS 9.1 · NIS trusted path',ms('tls')],
  ['NSX and vCenter',T('Connected only with a trusted CA or a pinned certificate fingerprint; a changed certificate is refused until an administrator accepts it'),'ASVS 9.2',true],
  ['ESX and Edge SSH',T('A new host key is confirmed by an administrator before any password is sent; a changed key is refused'),'ASVS 9.2 · NIS',S.hk_confirm],
  ['HTTP request parser',S.httpc?T('Compiled llhttp parser (not the pure-Python parser affected by request smuggling issues)'):T('Pure-Python parser in use: AIOHTTP_NO_EXTENSIONS is set or the compiled module is missing'),'ASVS 14.2 · CWE-444',S.httpc==null?null:!!S.httpc],
  ['Connection exhaustion',mw('conn',T('Per address and total connection limits, a 20-second deadline for the first request and a 15-second idle limit stop slow-request (Slowloris) attacks before login')+(M.conn?` (${T('now')}: ${M.conn.per_ip} / ${M.conn.max}, ${M.conn.hdr_s} s, ${M.conn.idle_s} s)`:'')),'ASVS 12.1 · CWE-400',ms('conn')]]],
 ['Stored data protection',[
  ['Device passwords','AES-128-CBC + HMAC-SHA256 (Fernet); the key is kept outside the data folder, so a backup of the data alone cannot reveal passwords','ASVS 6.2 · 6.4 · NIS cryptographic support',true],
  ['Device password key',CK.t?T('Created or last replaced')+': '+when(CK.t)+' · '+T('replace it on the console with sudo lynceus-recover rotate-key')+(CK.audit_sep?' · '+T('audit chain key kept separately'):''):T('Not checked yet'),'ASVS 6.4.2 · NIS cryptographic key management',CK.t==null?null:CK.pending?'Review: key replacement did not finish':(Date.now()/1000-CK.t>365*86400)?'Recommended':true],
  ['Device account privileges',CA.length?CA.map(a=>a.kind+' '+a.name+': '+(a.priv===false?T('read-only'):a.priv?T('can change the device, allowed by')+' '+(a.allowed_by||'?')+' ('+(a.roles||[]).join(', ')+')':T('not checked'))).join('; '):T('No device registered'),'ASVS 1.4.3 least privilege · NIS',!CA.length?null:CA.some(a=>a.priv)?'Review: privileged account in use':CA.some(a=>a.priv==null)?'Review: privilege not checked':true],
  ['Device logins entered on screen',T('ESX and Edge logins entered on screen are kept for')+' '+(P.dev_keep_h||24)+' '+T('h')+(CS.length?' · '+T('shared passwords saved in Integrations')+': '+CS.map(k=>T({host_pw:'ESX root',edge_root_pw:'Edge root',vc_root_pw:'vCenter root',overrides:'per-device list'}[k]||k)).join(', '):''),'ASVS 2.10 · NIS',CS.length?'Recommended':(P.dev_keep_h||24)>24?'Recommended':true],
  ['Process memory',T('No core dumps from the Lynceus service, and other processes cannot read its memory (ptrace limited to administrators)')+(CM.core!=null||CM.ptrace!=null?' · core '+(CM.core==null?'?':CM.core)+', ptrace_scope '+(CM.ptrace==null?'?':CM.ptrace):''),'ASVS 8.3 · CWE-528',CM.core==null&&CM.ptrace==null?null:CM.core==='0'&&CM.ptrace>=2],
  ['Secrets in logs',T('Passwords and keys are masked in logs, audit records and support bundles'),'ASVS 7.1.1',true]]],
 ['Audit records',[
  ['What is recorded',T('Logins and failures, logouts, setting and account changes, device commands, exports, terminal input'),'ASVS 7.1 · NIS audit',true],
  ['Tamper detection',A?(A.ok?T(`Hash chain intact: ${A.checked} records`)+(A.acked?' · '+T('acknowledged changed records')+': '+A.acked:'')+` (${when(A.t)})`:`${T('Changed record found')}${A.bad&&A.bad.why?' ('+T(A.bad.why)+')':''}: ${A.bad&&A.bad.what||''} ${A.bad?new Date(A.bad.t*1000).toLocaleString(KO?'ko-KR':undefined):''}. ${T('Next: export the audit log and keep the file, compare it with the syslog copy, then acknowledge below with the reason')}`):T('HMAC-SHA256 chain over every record'),'NIS audit data protection',A?A.ok:null],
  ['Forwarding to a log server',F.host?`syslog ${F.proto||'udp'} ${F.host}:${F.port} ${F.ok===0?'· '+T('last send failed')+': '+F.err:F.ok?'· '+T('sending'):''}`:T('Not set: records stay on this appliance'),'NIS audit · ASVS 7.3',F.host?(F.ok===0?false:true):'Recommended'],
  ['Storage full',T('When records cannot be saved, changes are blocked until space is freed'),'NIS audit storage failure',true]]],
 ['Self-protection',[
  ['Packet decoder isolation',(S.sandbox||{}).on?T('tshark runs in a Linux Landlock sandbox: it can read only the capture file and its own temporary folder, cannot open the data folder or the password key, and cannot make TCP connections'):T('Not active on this system')+((S.sandbox||{}).why?': '+T((S.sandbox||{}).why):''),'CWE-265 · NIS self-protection',(S.sandbox||{}).on===true?true:(S.sandbox||{}).on===false?(S.appliance?false:'Not active'):null],
  ['Cryptographic self-test',T('Known-answer tests at start (SHA-256, HMAC, PBKDF2, AES, Ed25519, Fernet, TOTP, random source); the service does not start on failure')+` · ${(sf.rows||[]).length||8}`+` (${when(sf.t)})`,'NIS cryptographic support · self-protection',sf.ok==null?null:!!sf.ok],
  ['Program integrity',(I.ok==null||(I.ok===false&&I.note))?T(I.note||'Checked at start, daily and on request'):I.ok?T(`${I.checked} files match the installed baseline`)+` (${when(I.t)})`+(I.rebuilt?' · '+T('baseline rebuilt without a version change')+' '+when(I.rebuilt):''):`${T('Changed files')}: ${[...(I.changed||[]),...(I.missing||[]),...(I.added||[])].slice(0,5).join(', ')}`,'NIS self-protection (integrity)',I.ok==null?(S.appliance?false:null):I.ok===false?false:I.rebuilt?'Review: baseline rebuilt':I.ok],
  ['Updates',mw('upd',T('Only packages signed by the vendor (Ed25519) with a SHA-256 for every file are applied')),'ASVS 10.3 · NIS secure update',ms('upd')]]],
 ['Appliance operating system',[
  ['Service account',osd('service',T('The web service runs as an unprivileged account in a systemd sandbox; AI and voice run in separate locked-down accounts')),'CIS · ASVS 14.1',oss('service')],
  ['Network',osd('network',T('Host firewall allows only HTTPS 443 and SSH 22')),'CIS 3.5',oss('network')],
  ['SSH and OS accounts',osd('ssh',T('No root login, strong ciphers only, idle disconnect, lockout and password quality for OS accounts, login warning banner')),'CIS 5.2 · 5.4',oss('ssh')],
  ['Kernel and audit',osd('kernel',T('Network hardening settings (sysctl) and OS audit (auditd) for account, key and program files')),'CIS 3.3 · 4.1',oss('kernel')],
  ['Other OS checks',osd('other',T('Time synchronization, unneeded network services disabled, deployment passwords not readable by other accounts')),'CIS 2.1 · 2.2 · NIS',oss('other')]]]]}
function open_(){const box=$('div',{class:'secd'},load('Loading',1));const D=modal('Security status',box);if(D){D.style.width='min(1180px,94vw)';D.style.maxWidth='94vw'}if(D&&D.showModal&&!D.open)try{D.showModal()}catch{}
 const draw=S=>{const R=rows(S),all=R.flatMap(x=>x[1]),ok=all.filter(x=>x[3]===true).length,bad=all.filter(x=>x[3]===false).length,rc=all.filter(x=>typeof x[3]==='string'&&x[3]!=='n/a').length;
  const ips=$('input',{value:S.allow_ips||'',placeholder:'10.1.2.0/24, 10.20.30.5'}),fh=$('input',{value:(S.audit_fwd||{}).host||'',placeholder:'syslog.example.com'}),fp=$('input',{value:(S.audit_fwd||{}).port||514,type:'number',min:1,max:65535}),fpr=$('select',$('option',{value:'udp'},'UDP'),$('option',{value:'tcp'},'TCP'));fpr.value=(S.audit_fwd||{}).proto||'udp';
  const save=async b=>{try{await api('/api/settings',b);toastOk('Saved');draw(await api('/api/security'))}catch(e){toast(e.message)}};
  box.replaceChildren(
   $('p',T('Security controls applied in this appliance, and their state now. Reference standards: OWASP ASVS 4.0.3 Level 2, KISA software security weakness guide, and the NIS security function requirements.')),
   $('div',{class:'sum'},$('div',$('b',{class:'ok'},String(ok)),$('small',T('Controls applied'))),$('div',$('b',{class:bad?'bad':'ok'},String(bad)),$('small',T('Checks failing'))),$('div',$('b',{class:rc?'na':'ok'},String(rc)),$('small',T('Recommended settings not set'))),
    $('div',$('b',String(when((S.selftest||{}).t))),$('small',T('Last security check')))),
   ...R.flatMap(([h,L])=>[$('h3',T(h)),$('div',{style:'overflow-x:auto'},$('table',$('thead',$('tr',$('th',T('Control')),$('th',T('How it is applied')),$('th',T('Standard')),$('th',T('State')))),$('tbody',L.map(([n,d,s,v])=>$('tr',$('td',T(n)),$('td',T(d)),$('td',T(s)),$('td',st(v)))))))]),
   $('h3',T('Allowed management addresses')),$('p',{class:'note'},T('Only these addresses or networks can open this appliance. Empty = all. Your own address must be in the list.')),$('div',{class:'frm'},ips,$('button',{onclick:()=>save({allow_ips:ips.value})},'Save')),
   $('h3',T('Forward audit records to a log server')),$('p',{class:'note'},T('Every audit record is also sent to this syslog server (RFC 5424), so a copy exists outside the appliance.')),
   $('div',{class:'frm',style:'grid-template-columns:minmax(0,2fr) minmax(0,1fr) minmax(0,1fr) auto'},fh,fp,fpr,$('button',{onclick:()=>save({audit_fwd:{host:fh.value,port:+fp.value||514,proto:fpr.value}})},'Save')),
   ...((S.integrity||{}).rebuilt?(()=>{const rs=$('input',{placeholder:T('Reason: who rebuilt the baseline and why, how the program files were checked')});return [$('h3',T('Acknowledge rebuilt integrity baseline')),$('p',{class:'note'},T('The program integrity baseline was rebuilt without a version change. Confirm that this was an intended reinstall or repair, then acknowledge with the reason. The flag stays until you do, and the acknowledgement is audited.')),
    $('div',{class:'frm'},rs,$('button',{onclick:async e=>{e.target.disabled=true;try{draw(await api('/api/security/integrity-ack',{reason:rs.value}));toastOk(T('Acknowledged'))}catch(y){e.target.disabled=false;toast(y.message)}}},'Acknowledge'))]})():[]),
   ...((S.audit_chain&&S.audit_chain.ok===false)?(()=>{const rs=$('input',{placeholder:T('Reason: what was checked, where the exported copy is kept')});return [$('h3',T('Acknowledge changed audit records')),$('p',{class:'note'},T('The changed records stay in the audit log. After you acknowledge them they no longer fail the check, and any other record that changes later fails again. The acknowledgement itself is audited.')),
    $('div',{class:'frm'},rs,$('button',{onclick:async e=>{e.target.disabled=true;try{const x=await api('/api/security/audit-ack',{reason:rs.value});toastOk(T('Acknowledged')+': '+x.ack.n);draw(x)}catch(y){e.target.disabled=false;toast(y.message)}}},'Acknowledge'))]})():[]),
   $('div',{class:'row',style:'margin-top:16px;gap:8px'},$('button',{class:'p',onclick:async e=>{e.target.disabled=true;try{draw(await api('/api/security/check',{}))}catch(x){toast(x.message)}}},'Run security check now'),$('button',{onclick:()=>D.close()},'Close')),
   $('p',{class:'note'},T('This is not a certificate. Official certification (for example the NIS security function test or Common Criteria) needs evaluation by an accredited laboratory; KCMVP-validated cryptographic modules are a separate requirement.')))};
 api('/api/security').then(draw).catch(e=>box.replaceChildren(err(e)))}
const SEVC={Critical:'bad',High:'bad',Medium:'na',Low:'ok'};
function fixes_(){const box=$('div',{class:'secd'},load('Loading',1));const D=modal('Vulnerability fixes',box);if(D){D.style.width='min(1180px,94vw)';D.style.maxWidth='94vw'}
 api('/api/security').then(S=>{const L=S.fixes||[],q=$('input',{type:'search',placeholder:T('Filter by ID, component or text'),style:'width:100%;margin:6px 0 10px'}),tb=$('tbody'),cnt=k=>L.filter(x=>x.sev===k).length;
  const tx=(x,k)=>KO?(x[k+'_ko']||x[k==='en'?'ko':k+'_ko']||x[k]):(x[k==='en'?'en':k+'_en']||x[k]);
  const draw=()=>{const f=q.value.trim().toLowerCase();tb.replaceChildren(...L.filter(x=>!f||JSON.stringify(x).toLowerCase().includes(f)).map(x=>$('tr',$('td',$('b',x.id),$('div',{class:'note',style:'margin:2px 0 0'},T(x.comp))),$('td',$('span',{class:SEVC[x.sev]||''},T(x.sev)),$('div',{class:'note',style:'margin:2px 0 0'},x.kind==='cve'?T('Published vulnerability'):T('Security review'))),$('td',KO?x.ko:x.en),$('td',KO?x.fix_ko:x.fix_en),$('td',x.ver||'',$('div',{class:'note',style:'margin:2px 0 0'},/^https?:/.test(x.ref||'')?$('a',{href:x.ref,target:'_blank',rel:'noopener noreferrer'},T('Source')):T(x.ref||''))))))};
  q.oninput=draw;draw();
  box.replaceChildren($('p',T('Vulnerabilities found by security reviews and published vulnerabilities (CVE) in the components this appliance uses, and how each one was fixed in this version.')),
   $('div',{class:'sum'},$('div',$('b',String(L.length)),$('small',T('Fixed in total'))),$('div',$('b',{class:'bad'},String(cnt('Critical')+cnt('High'))),$('small',T('Critical and high'))),$('div',$('b',{class:'na'},String(cnt('Medium'))),$('small',T('Medium'))),$('div',$('b',{class:'ok'},String(cnt('Low'))),$('small',T('Low'))),
    $('div',$('b',String(L.filter(x=>x.kind==='cve').length)),$('small',T('Published vulnerabilities (CVE)')))),
   q,$('div',{style:'overflow-x:auto'},$('table',{class:'fx'},$('thead',$('tr',$('th',T('ID')),$('th',T('Severity')),$('th',T('Problem')),$('th',T('Fix')),$('th',T('Version')))),tb)),
   $('div',{class:'row',style:'margin-top:16px'},$('button',{onclick:()=>D.close()},'Close')))}).catch(e=>box.replaceChildren(err(e)))}
window.LSec={fixes:fixes_,ftile:S=>S?[['Fixed',String((S.fixes||[]).length)],['Critical and high',String((S.fixes||[]).filter(x=>x.sev==='Critical'||x.sev==='High').length)]]:[['State',T('Administrator only')]],open:open_,tile:S=>{if(!S)return[['State',T('Administrator only')]];const sf=S.selftest||{};const f=rows(S).flatMap(x=>x[1]).filter(x=>x[3]===false).length;
 return[['Checks',f?T(`${f} failing`):T('All passing')],['Last check',sf.t?ago(sf.t):T('Not checked yet')]]}};
})();
