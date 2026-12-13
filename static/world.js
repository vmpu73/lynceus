// NSX 인스턴스 전환(세계). 탭마다 한 세계만 본다 — 세계는 주소 해시(#w=키, 경로가 있으면 경로 뒤 !w=키)에 두고,
// 이 탭의 모든 /api 요청에 X-Lyn-W 머리(WebSocket · 내려받기 링크는 ?w=)로 실어 보낸다. 서버가 그 세계 개체만 돌려준다.
// 전환하면 화면 전체를 그 세계로 다시 읽는다(페이지를 다시 연다: 이전 세계의 트리 · 차트 · 실시간 연결이 남지 않는다).
// 세계 키: 첫 NSX '1', 두 번째부터 인스턴스 번호('2' …), NSX 에 연결되지 않은 vCenter 'u'.
(()=>{
const LS='lyn.w';
const rd=()=>{const m=/(?:^#|!)w=([^!&/?#]*)/.exec(location.hash||'');return m?decodeURIComponent(m[1]):null};
const H0=location.hash||'',N0=rd()!=null;      // 처음 연 주소(fix 가 세계 표시를 붙이기 전): 세계 표시 없는 개체 주소인지 ready 가 본다(D-1)
let W=rd();if(W==null){try{W=JSON.parse(localStorage.getItem(LS)||'null')}catch{W=null}}
let WL=null,WT=0,busy=null;      // WL: /api/worlds 응답
const body=h=>String(h==null?location.hash:h).replace(/^#/,'').replace(/^w=[^!]*$/,'').replace(/!w=[^!]*/g,'');
window.hashBody=()=>body();
const withW=u=>{if(W==null||typeof u!=='string')return u;const i=u.indexOf('#');if(i<0)return u;const b=body(u.slice(i));return u.slice(0,i)+'#'+(b?b+'!w='+encodeURIComponent(W):'w='+encodeURIComponent(W))};
for(const k of ['pushState','replaceState']){const o=history[k].bind(history);history[k]=(s,t,u)=>o(s,t,u==null||u===''?(W!=null&&rd()!==W?withW('#'+body()):u):withW(String(u)))}
const fix=()=>{if(W!=null&&rd()!==W)try{history.replaceState(history.state,'',withW('#'+body()))}catch{}};
const apiU=s=>/^(\/api\/|https?:\/\/[^/]+\/api\/|wss?:\/\/[^/]+\/api\/)/.test(s);
const hasW=s=>/[?&](w|world)=/.test(s);
const F=window.fetch.bind(window);
window.fetch=(u,o)=>{try{const s=typeof u==='string'?u:(u&&u.url)||'';if(W!=null&&apiU(s)&&!hasW(s)){o=Object.assign({},o||{});const h=new Headers(o.headers||{});if(!h.has('X-Lyn-W'))h.set('X-Lyn-W',W);o.headers=h}}catch{}return F(u,o)};
const XO=XMLHttpRequest.prototype.open,XS=XMLHttpRequest.prototype.send;      // 올리기(XHR)도 이 탭의 세계로(파일 · 패키지 업로드)
XMLHttpRequest.prototype.open=function(m,u,...r){this.__lw=typeof u==='string'&&apiU(u)&&!hasW(u);return XO.call(this,m,u,...r)};
XMLHttpRequest.prototype.send=function(b){try{if(W!=null&&this.__lw)this.setRequestHeader('X-Lyn-W',W)}catch{}return XS.call(this,b)};
const WS0=window.WebSocket;
function WS(u,p){if(W!=null&&typeof u==='string'&&apiU(u)&&!hasW(u))u+=(u.includes('?')?'&':'?')+'w='+encodeURIComponent(W);return p===undefined?new WS0(u):new WS0(u,p)}
WS.prototype=WS0.prototype;for(const k of ['CONNECTING','OPEN','CLOSING','CLOSED'])WS[k]=WS0[k];window.WebSocket=WS;
const addW=h=>{if(W==null||!h)return h;try{const x=new URL(h,location.href);if(x.origin!==location.origin||!x.pathname.startsWith('/api/')||x.searchParams.has('w'))return h;x.searchParams.set('w',W);return x.pathname+x.search+x.hash}catch{return h}};
document.addEventListener('click',e=>{const a=e.target&&e.target.closest&&e.target.closest('a[href]');if(a){const h=a.getAttribute('href'),n=addW(h);if(n!==h)a.setAttribute('href',n)}},true);
const wo=window.open.bind(window);window.open=(u,...r)=>wo(typeof u==='string'?addW(u):u,...r);
window.addEventListener('hashchange',()=>{const h=rd();if(h!=null&&W!=null&&h!==W){W=h;try{localStorage.setItem(LS,JSON.stringify(W))}catch{}location.reload();return}if(h==null)jump();fix()});
const css=document.createElement('style');css.textContent=`
.wsw{display:flex;align-items:center;gap:10px;margin-left:14px;padding:4px 12px 4px 0;border:1px solid rgba(255,255,255,.32);border-radius:6px;background:rgba(255,255,255,.09);color:#fff;cursor:pointer;max-width:460px;min-width:220px;font:inherit;text-align:left;position:relative;min-height:40px}
.wsw:hover,.wsw:focus-visible{border-color:#fff;background:rgba(255,255,255,.16)}.wsw .wbar{align-self:stretch;width:6px;border-radius:5px 0 0 5px;background:var(--wc,#8a96a3);flex:none}
.wsw .wtx{display:flex;flex-direction:column;min-width:0;line-height:1.2;gap:2px}.wsw .wl1{display:flex;align-items:center;gap:6px;min-width:0}.wsw .wsub .wdot{display:inline-block;margin-right:5px;vertical-align:middle}.wsw .wnm{font-weight:700;font-size:14px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.wsw .wsub{font-size:11.5px;color:rgba(255,255,255,.78);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}.wsw .wcar{color:rgba(255,255,255,.8);font-size:11px;margin-left:2px}
.wenv{display:inline-block;font-size:10.5px;font-weight:700;letter-spacing:.02em;padding:1px 6px;border-radius:3px;color:#fff;background:var(--wc,#8a96a3);white-space:nowrap;flex:none}
.wdot{width:8px;height:8px;border-radius:50%;flex:none;background:#8a96a3}.wdot.ok{background:#2e9e5b}.wdot.bad{background:#d0453a}.wdot.off{background:#b0b7bf}.wdot.unk{background:#d4a017}
.woth{position:absolute;top:2px;right:-9px;min-width:18px;height:18px;border-radius:9px;background:#d0453a;color:#fff;font-size:10.5px;font-weight:700;display:flex;align-items:center;justify-content:center;padding:0 4px;box-shadow:0 0 0 2px var(--bg,#fff)}
.wpop{position:fixed;z-index:1000;width:min(640px,calc(100vw - 24px));background:var(--card);border:1px solid var(--line);border-radius:8px;box-shadow:0 10px 32px rgba(0,0,0,.22);padding:10px}
.wpop input.wq{width:100%;box-sizing:border-box;margin:0 0 8px}.wpop .wls{max-height:min(470px,60vh);overflow:auto}
.wrow{display:grid;grid-template-columns:6px minmax(0,1.6fr) minmax(0,1fr) auto;gap:4px 10px;align-items:center;width:100%;text-align:left;border:1px solid transparent;border-radius:6px;padding:7px 10px 7px 0;background:none;color:inherit;font:inherit;cursor:pointer}
.wrow:hover,.wrow:focus{background:var(--hov,rgba(58,123,213,.08));border-color:var(--line)}.wrow.cur{border-color:var(--acc,#3a7bd5);background:var(--hov,rgba(58,123,213,.08))}
.wrow .wbar{width:6px;align-self:stretch;border-radius:3px;background:var(--wc,#8a96a3)}.wrow .wa{min-width:0}.wrow .wa b{display:block;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.wrow .wa small,.wrow .wb small{color:var(--mut);display:block;font-size:11.5px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}.wrow .wb{min-width:0;font-size:12px}
.wrow .wc{display:flex;gap:6px;align-items:center;justify-content:flex-end;font-size:12px;white-space:nowrap}.wal{color:#d0453a;font-weight:600}
.wft{display:flex;gap:8px;justify-content:space-between;align-items:center;margin-top:8px;border-top:1px solid var(--line);padding-top:8px;font-size:12px}
.wprod{margin:8px 0 0;padding:10px 14px;border-radius:6px;border:2px solid #c0392b;background:rgba(192,57,43,.08);color:#a93226;font-weight:700;font-size:14px;display:flex;gap:10px;align-items:center}
.wprod .wenv{font-size:12px;padding:3px 8px}
nav button.capoff{opacity:.45}nav button.capoff span:after{content:' ⊘';font-size:11px}
.wcap{max-width:680px;margin:24px 0;padding:18px 20px;border:1px dashed var(--line);border-radius:8px;background:var(--card);color:var(--mut)}.wcap h3{margin:0 0 6px;color:inherit}
.wcards{display:grid;grid-template-columns:repeat(auto-fill,minmax(260px,1fr));gap:10px}.wcard{border:1px solid var(--line);border-left:6px solid var(--wc,#8a96a3);border-radius:6px;padding:10px 12px;background:var(--card)}
.wcard h4{margin:0 0 4px;display:flex;gap:8px;align-items:center}.wcard dl{display:grid;grid-template-columns:auto 1fr;gap:2px 10px;margin:6px 0 0;font-size:12.5px}.wcard dt{color:var(--mut)}.wcard dd{margin:0}
.wenvt td{vertical-align:middle}.wenvt input[type=text]{width:100%;min-width:90px;box-sizing:border-box}.wenvt select{min-width:120px}
@media (max-width:760px){.wsw{max-width:200px;margin-left:6px}.wsw .wsub{display:none}}`;
document.head.append(css);
const ENV={prod:['Production','#c0392b'],dev:['Development','#2e86c1'],stage:['Staging','#8e44ad'],dr:['DR','#d68910'],test:['Test','#16a085']};
const envOf=z=>{const e=(z&&z.env)||'';return e?(ENV[e]?ENV[e][0]:e):''};
const colOf=z=>(z&&z.color)||(z&&ENV[z.env]?ENV[z.env][1]:'#8a96a3');
const stOf=z=>z.un?['unk','Unassigned']:z.state==='synced'?['ok','Synced']:z.state==='failed'?['bad','Sync failed']:z.state==='off'?['off','Stopped']:['unk','Not synced'];
const tt=s=>typeof T==='function'?T(s):s,agoT=t=>t&&typeof ago==='function'?tt(ago(t)):'–',oth=n=>tt(`Other instances: ${n} alarms`);
const cur=()=>WL&&WL.worlds?WL.worlds.find(z=>z.id===WL.current)||null:null;
const others=()=>WL&&WL.worlds?WL.worlds.filter(z=>z.id!==WL.current).reduce((n,z)=>n+(z.alarms||0)+(z.alerts||0),0):0;
async function load(force){if(!force&&WL&&Date.now()-WT<60000)return WL;if(busy)return busy;busy=(async()=>{try{const r=await fetch('/api/worlds',{headers:{'Accept':'application/json'}});if(!r.ok)return WL;const j=await r.json();WL=j;WT=Date.now();if(j.active&&j.current!=null&&W!==j.current){W=j.current;try{localStorage.setItem(LS,JSON.stringify(W))}catch{}}if(j.active)fix();paint();return WL}catch{return WL}finally{busy=null}})();return busy}
const BTN=new Set();      // 세계 전환 버튼의 WeakRef — 버튼을 직접 들고 있으면 떠난 화면 전체가 해제되지 않는다(TP-2 누수: 왕복마다 노드 +2,700)
function paint(){for(const r of [...BTN]){const b=r.deref();if(!b){BTN.delete(r);continue}if(b.isConnected)fill(b)}document.querySelectorAll('nav button[data-k]').forEach(capMark)}
function fill(b){const z=cur();if(!z){b.hidden=!(WL&&WL.worlds&&WL.worlds.length);return}b.hidden=false;const s=stOf(z),n=others(),c=colOf(z);b.style.setProperty('--wc',c);
 const sub=z.un?tt('vCenter not linked to any NSX Manager'):[z.nsx_host,z.nsx_version?'NSX '+z.nsx_version.split('.').slice(0,4).join('.'):''].filter(Boolean).join(' · ');
 b.replaceChildren($('span',{class:'wbar'}),$('span',{class:'wtx'},$('span',{class:'wl1'},envOf(z)?$('span',{class:'wenv'},envOf(z)):null,$('span',{class:'wnm'},z.name)),$('span',{class:'wsub'},$('i',{class:'wdot '+s[0]}),sub,' · ',s[1])),$('span',{class:'wcar'},'▾'),n?$('span',{class:'woth',title:oth(n)},String(n)):null);
 b.title=tt('NSX instance')+': '+z.name+(z.site?' · '+z.site:'')+'\n'+sub+'\n'+tt(s[1])+(z.t?' · '+tt('Last sync')+' '+agoT(z.t):'')+(n?'\n'+oth(n):'');b.setAttribute('aria-label',tt('NSX instance')+': '+z.name)}
function button(){const b=$('button',{class:'wsw',type:'button','aria-haspopup':'listbox',hidden:true,onclick:e=>{e.stopPropagation();open(b)}});for(const r of [...BTN])if(!r.deref())BTN.delete(r);BTN.add(new WeakRef(b));if(WL)fill(b);load();return b}
function closeP(){document.querySelectorAll('.wpop').forEach(p=>p.remove())}
document.addEventListener('pointerdown',e=>{if(!(e.target.closest&&(e.target.closest('.wpop')||e.target.closest('.wsw'))))closeP()},true);
document.addEventListener('keydown',e=>{if(e.key==='Escape'&&document.querySelector('.wpop'))closeP()});
async function open(b){if(document.querySelector('.wpop')){closeP();return}await load(true);const L=(WL&&WL.worlds)||[],q=$('input',{class:'wq',type:'search',placeholder:'Search instances by name, address, environment or site','aria-label':'Search instances'}),ls=$('div',{class:'wls',role:'listbox'});
 const row=z=>{const s=stOf(z),al=(z.alarms||0)+(z.alerts||0);return $('button',{class:'wrow'+(z.id===WL.current?' cur':''),role:'option','aria-selected':z.id===WL.current?'true':'false',style:'--wc:'+colOf(z),onclick:()=>{closeP();go(z.id)}},$('span',{class:'wbar'}),
  $('span',{class:'wa'},$('b',z.name),$('small',z.un?tt('vCenter not linked to any NSX Manager'):z.nsx_host+(z.nsx_version?' · NSX '+z.nsx_version.split('.').slice(0,4).join('.'):''))),
  $('span',{class:'wb'},envOf(z)?$('span',{class:'wenv'},envOf(z)):$('small','–'),$('small',z.site||(z.vcenters||[]).map(v=>v.name).join(', ')||'')),
  $('span',{class:'wc'},$('i',{class:'wdot '+s[0]}),$('span',s[1]),al?$('span',{class:'wal',title:tt('Open NSX alarms and active Lynceus alerts')},'⚠ '+al):null,$('span',{class:'mut',title:tt('Last sync')},z.t?agoT(z.t):'–')))};
 const draw=()=>{const k=q.value.trim().toLowerCase(),M=L.filter(z=>!k||[z.name,z.nsx_host,envOf(z),z.site,z.nsx_version,...(z.vcenters||[]).map(v=>v.name)].join(' ').toLowerCase().includes(k));ls.replaceChildren(...(M.length?M.map(row):[$('p',{class:'mut'},'No instance matches')]))};q.oninput=draw;draw();
 const n=others(),p=$('div',{class:'wpop'},q,ls,$('div',{class:'wft'},$('span',{class:'mut'},n?oth(n):tt('Each instance is a separate world. Pick one to see only its objects.')),$('span',{class:'row',style:'gap:6px'},$('button',{class:'s',onclick:()=>{closeP();overview()}},'All instances overview'),typeof can==='function'&&can('admin','integration')?$('button',{class:'s',onclick:()=>{closeP();window.go('src')}},'Manage in Integrations'):null)));
 document.body.append(p);const r=b.getBoundingClientRect();p.style.left=Math.max(12,Math.min(r.left,innerWidth-p.offsetWidth-12))+'px';p.style.top=(r.bottom+6)+'px';q.focus()}
const liveOn=()=>{try{return (typeof isLive==='function'&&isLive())||(typeof KA!=='undefined'&&KA.size>0)||(typeof socks!=='undefined'&&socks.some(s=>s.readyState<2))}catch{return false}};
function ask(from,to){return new Promise(ok=>{let done=false;const fin=v=>{if(done)return;done=true;try{d.close()}catch{}ok(v)};const d=modal(tt('Switch NSX instance?'),$('p',tt(`Live reading is running in ${from}. Switching to ${to} stops it, because live readers belong to the instance they were started in.`)),$('div',{class:'row',style:'gap:8px;justify-content:flex-end;margin-top:12px'},$('button',{class:'s',onclick:()=>fin(false)},'Stay here'),$('button',{class:'p',onclick:()=>fin(true)},'Stop live reading and switch')));d.addEventListener('close',()=>fin(false))})}
async function go(k){if(!WL)await load(true);const z=(WL.worlds||[]).find(x=>x.id===k);if(!z||k===WL.current)return;const c=cur();if(liveOn()&&!await ask(c?c.name:'',z.name))return;
 try{sessionStorage.setItem('lyn.wt0',String(performance.now()+performance.timeOrigin))}catch{}
 try{await F('/api/world',{method:'POST',headers:{'Content-Type':'application/json','X-Client-Build':(typeof build0!=='undefined'&&build0)||''},body:JSON.stringify({id:k})})}catch{}
 W=k;try{localStorage.setItem(LS,JSON.stringify(W))}catch{}const pg=body().split(/[/?]/)[0];const keep=['home','alerts','act','inv','board','core','esx','coll','health','chg','cmp','diag','tools','tool','drops','evt','clk','cap','pk','tail','dcmd','devapi','rec','files','bundles','exp','sync','search'];
 history.replaceState(null,'',withW('#'+(keep.includes(pg)&&pg!=='search'?pg:'home')));location.reload()}
// 버전별 기능 표(서버 nsxcaps.py): 쓸 수 없는 도구는 메뉴에서 흐리게, 화면은 이유 한 줄
const cap=k=>{const c=WL&&WL.caps&&WL.caps[k];return c||null},capWhy=c=>tt(c.why)+(c.min&&c.cur?' '+tt(`Needs NSX ${c.min}; this instance runs ${c.cur}.`):'');
function capMark(b){const k=b.dataset.k,c=cap(k);b.classList.toggle('capoff',!!(c&&c.st==='off'));if(c&&c.st==='off')b.title=tt(c.name||k)+' — '+capWhy(c)}
function block(pg){const c=cap(pg);if(!c||c.st!=='off'||typeof P!=='function')return false;const z=cur();P($('div',{class:'wcap',role:'note'},$('h3',tt(`${tt(c.name||pg)}: not available for this NSX instance`)),$('p',capWhy(c)),z?$('p',{class:'mut'},tt('NSX instance')+': '+z.name+' · NSX '+(z.nsx_version||'?')):null));return true}
function note(pg){const c=cap(pg);return c&&c.st==='note'?$('p',{class:'mut wcapn',role:'note'},'ⓘ ',capWhy(c)):null}
function prodFlag(pg){const z=cur();if(!z||z.env!=='prod'||!['term','dcmd','devapi'].includes(pg))return null;return $('div',{class:'wprod',role:'alert',style:'--wc:'+colOf(z)},$('span',{class:'wenv'},envOf(z)),tt(`Production instance: ${z.name}. Commands here can change production devices. Every line is written to the Audit Log.`))}
function overview(){const L=(WL&&WL.worlds)||[];const d=modal(tt('All NSX instances'),$('p',{class:'mut'},tt('Each instance is a separate world: objects of one instance are never shown with another. Pick an instance to work in it.')),$('div',{class:'wcards'},L.map(z=>{const s=stOf(z),c=z.cnt||{};return $('div',{class:'wcard',style:'--wc:'+colOf(z)},$('h4',$('i',{class:'wdot '+s[0]}),z.name,envOf(z)?$('span',{class:'wenv'},envOf(z)):null),
 $('dl',$('dt','NSX Manager'),$('dd',z.nsx_host||'–'),$('dt','Version'),$('dd',z.nsx_version||'–'),$('dt','Site'),$('dd',z.site||'–'),$('dt','vCenter'),$('dd',(z.vcenters||[]).map(v=>v.name).join(', ')||'–'),$('dt','State'),$('dd',tt(s[1])+(z.err?' — '+z.err:'')),$('dt','Last sync'),$('dd',z.t?agoT(z.t):'–'),$('dt','Objects'),$('dd',c.hosts!=null?'Edge '+(c.edges||0)+' · '+tt('Hosts')+' '+(c.hosts||0).toLocaleString()+' · VM '+(c.vms||0).toLocaleString()+' · T1 '+(c.t1||0).toLocaleString():'–'),$('dt','Alarms'),$('dd',String((z.alarms||0)+(z.alerts||0)))),
 $('div',{class:'row',style:'justify-content:flex-end;margin-top:8px'},z.id===WL.current?$('span',{class:'mut'},'You are here'):$('button',{class:'p',onclick:()=>{d.close();go(z.id)}},'Switch to this instance')))})))}
// 통합 화면 › 인스턴스와 환경: 환경 표식 · 사이트 · 색(관리자), 소속 없는 vCenter 지정
function adminTab(conf){const box=$('div',$('p',{class:'mut'},'Loading'));(async()=>{await load(true);const L=(WL&&WL.worlds)||[];const rows=L.map(z=>{const e=$('select',{'aria-label':tt('Environment')},[['','None'],['prod','Production'],['dev','Development'],['stage','Staging'],['dr','DR'],['test','Test'],['custom','Custom']].map(([v,t])=>$('option',{value:v},t))),cu=$('input',{type:'text',placeholder:'Custom label',maxlength:24}),si=$('input',{type:'text',placeholder:'Site',maxlength:60,value:z.site||''}),co=$('input',{type:'color',value:colOf(z),'aria-label':tt('Colour')}),ok=$('button',{class:'s'},'Save');
  if(z.env&&!ENV[z.env]){e.value='custom';cu.value=z.env}else e.value=z.env||'';const sh=()=>{cu.hidden=e.value!=='custom'};sh();e.onchange=()=>{sh();if(ENV[e.value])co.value=ENV[e.value][1]};
  ok.onclick=async()=>{ok.disabled=true;try{await api('/api/worldmeta',{id:z.id,env:e.value==='custom'?cu.value.trim():e.value,site:si.value.trim(),color:co.value});toastOk('Saved');await load(true)}catch(x){toast(x.message)}ok.disabled=false};
  return [$('span',{class:'row',style:'gap:8px;flex-wrap:nowrap'},$('i',{class:'wdot '+stOf(z)[0]}),$('b',z.name)),z.un?$('span',{class:'mut'},'—'):z.nsx_host+(z.nsx_version?' · NSX '+z.nsx_version.split('.').slice(0,4).join('.'):''),$('span',{class:'row',style:'gap:6px;flex-wrap:nowrap'},e,cu),si,co,ok]});
 const un=(conf.vcenters||[]).filter(v=>!(conf.vcmap||{}).hasOwnProperty(v.id)),pin=conf.vcpin||{};const ins=L.filter(z=>!z.un);
 const vrow=v=>{const s=$('select',{'aria-label':tt('NSX instance')},[$('option',{value:''},'Not assigned'),...ins.map(z=>$('option',{value:z.id},z.name))]);const px=pin[v.id];s.value=px===undefined?'':px===''?'1':String(px).replace(/^n|~$/g,'');const b=$('button',{class:'s',onclick:async()=>{b.disabled=true;try{await api('/api/vcworld',{id:v.id,w:s.value});toastOk('Saved');await load(true)}catch(x){toast(x.message)}b.disabled=false}},'Save');return[v.name||v.addr,v.addr,s,b]};
 box.replaceChildren($('p',{class:'mut'},tt('Each NSX instance is a separate world. The environment label, site and colour are shown in the instance switcher at the top of every page, so that operators always see which instance they are working in.')),
  $('div',{class:'wenvt'},table(['Instance','NSX Manager','Environment','Site','Colour',''],rows)),
  $('h3',{style:'margin-top:18px'},'vCenters not linked to an NSX Manager'),$('p',{class:'mut'},tt('A vCenter that no NSX Manager lists as a compute manager is shown in the Unassigned vCenter world until you assign it to an instance here.')),
  (conf.vcenters||[]).some(v=>!(conf.vcmap||{}).hasOwnProperty(v.id)||pin[v.id]!==undefined)?table(['vCenter','Address','NSX instance',''],(conf.vcenters||[]).filter(v=>!(conf.vcmap||{}).hasOwnProperty(v.id)||pin[v.id]!==undefined).map(vrow)):$('p',{class:'mut'},'Every vCenter is linked to an NSX Manager.'))})().catch(x=>box.replaceChildren(err(x)));return box}
const vcsum=id=>{const z=WL&&(WL.vcsum||[]).find(x=>x.id===id);return z?{nh:z.error?null:z.hosts,nvm:z.nvm,nds:z.nds,ver:z.ver,error:z.error}:null};      // 통합 화면: 모든 세계의 vCenter 요약(서버 /api/worlds vcsum)
const inst=px=>{const L=(WL&&WL.worlds)||[];return L.find(z=>!z.un&&z.px===px)||null};
// 세계 표시 없는 주소(북마크 · 알림 메일 · 옛 링크)의 개체가 이 세계에 없으면, 그 개체가 있는 세계를 서버에 물어 그 세계로 연다(app.js boot 가 기다린다)
let RDY=null;const oid=h=>{const m=/^(?:obj|coll)\/([^/?!]+)/.exec(body(h));if(!m)return null;try{return decodeURIComponent(m[1])}catch{return m[1]}};
function ready(){if(RDY)return RDY;RDY=(async()=>{const i=oid(H0);if(N0||!i)return;try{const r=await F('/api/world/of?id='+encodeURIComponent(i),{headers:W!=null?{'X-Lyn-W':W}:{}});if(!r.ok)return;const j=await r.json();if(!j||j.w==null||j.w===W||j.here)return;
 W=j.w;try{localStorage.setItem(LS,JSON.stringify(W))}catch{}history.replaceState(history.state,'',withW('#'+body()));jtoast(j.name||j.w)}catch{}})();return RDY}
const jtoast=nm=>setTimeout(()=>{if(typeof toast==='function')toast(tt(`Opened in NSX instance ${nm}, where this object is. The link did not name an instance.`),1)},900);
try{const n=sessionStorage.getItem('lyn.wjump');if(n){sessionStorage.removeItem('lyn.wjump');jtoast(n)}}catch{}
// 이미 열린 탭에 세계 표시 없는 개체 주소를 붙여 넣은 경우(hashchange, fix 가 표시를 붙이기 전): 이 세계 목록에 없으면 서버에 물어 그 세계로 다시 연다
function jump(){const i=oid(),b0=body();if(!i)return;try{if(typeof idx!=='undefined'&&idx&&idx[i])return}catch{}
 (async()=>{try{const r=await F('/api/world/of?id='+encodeURIComponent(i),{headers:W!=null?{'X-Lyn-W':W}:{}});if(!r.ok)return;const j=await r.json();if(!j||j.w==null||j.w===W||j.here)return;
  W=j.w;try{localStorage.setItem(LS,JSON.stringify(W));sessionStorage.setItem('lyn.wjump',String(j.name||j.w))}catch{}history.replaceState(null,'',withW('#'+b0));location.reload()}catch{}})()}
const url=u=>addW(u),link=h=>withW(String(h||''));      // 내려받기 주소(location.href) · 공유 링크에 세계 표시
window.LWorld={capWhy,button,load,go,cap,block,note,prodFlag,overview,adminTab,inst,vcsum,ready,url,link,cur:()=>cur(),key:()=>W,list:()=>(WL&&WL.worlds)||[],t0:()=>{try{return +sessionStorage.getItem('lyn.wt0')||0}catch{return 0}}};
if(W!=null)fix();
})();
