'use strict';
// Voice input: 마이크로 말하면 어플라이언스 안의 whisper.cpp가 받아 적어 입력 칸에 넣는다(인터넷 없음, Web Speech API 쓰지 않음).
// app.js의 공용 함수($, T, can, modal, ls)를 그대로 쓴다. app.js 연결 지점은 하나뿐이다(통합 적용기가 넣는다):
//   LynceusVoice.settingsTile()   Settings 타일 하나([제목, 설명, 아이콘, 값, 열기, 단추 이름])
// 마이크 단추는 스스로 붙는다: 상단 검색 칸(input.gs)과 AI 서랍 입력 칸(textarea.aiin)을 MutationObserver로 찾는다.
// 동작(VS Code 받아쓰기와 같은 흐름): 키(기본 Alt/Option+Space) 또는 마이크 단추로 시작 → 말하는 동안 입력 칸에 회색 미리보기
// (부분 변환, 약 2~3초마다) → 키 · 단추를 다시 누르면 최종 변환으로 확정(보내지 않음) / Enter = 확정 뒤 바로 보내기 / Esc = 취소(미리보기 삭제).
// 미리보기 중 사용자가 친 글자는 보존한다(미리보기 앞 · 뒤 글자로 나눠 기억하고, 미리보기 구간만 바꾼다).
(()=>{
const tr=s=>typeof T==='function'?T(s):s,txt=s=>document.createTextNode(String(s??'')),rc=(el,...k)=>el.replaceChildren(...k.flat().filter(x=>x!=null&&x!==false));
const RM=matchMedia('(prefers-reduced-motion: reduce)'),NS='http://www.w3.org/2000/svg',SEL='input.gs,textarea.aiin';
const uiLang=()=>{try{return(typeof ls==='function'?ls('lang'):JSON.parse(localStorage.getItem('lang')))==='ko'?'ko':'en'}catch{return 'en'}};
const lsGet=k=>{try{return localStorage.getItem(k)}catch{return null}},lsSet=(k,v)=>{try{localStorage.setItem(k,v)}catch{}};
const fsz=n=>n>=2**30?(n/2**30).toFixed(1)+' GB':n>=2**20?(n/2**20).toFixed(0)+' MB':Math.round(n/1024)+' KB';
const post=(u,b,h)=>fetch(u,{method:'POST',credentials:'same-origin',headers:h||{'Content-Type':'application/json'},body:b instanceof Blob||b instanceof ArrayBuffer?b:JSON.stringify(b||{})});
let C=null,CL=null,R=null,MO=null,KT=null;
// ── 음성 입력 키 ── 'mod' = macOS Command(⌘), 그 밖 Ctrl. mod+i · mod+alt+v 는 VS Code 받아쓰기(Chat · Editor) 키와 같다. custom: = Settings에서 눌러 기록한 조합
const MAC=/Mac|iPhone|iPad/.test(((navigator.userAgentData&&navigator.userAgentData.platform)||'')+' '+(navigator.platform||''));
const PRE={'alt+space':{alt:1,code:'Space'},'ctrl+shift+space':{ctrl:1,shift:1,code:'Space'},'mod+i':{mod:1,code:'KeyI'},'mod+alt+v':{mod:1,alt:1,code:'KeyV'}};
const parseHk=h=>{const p=PRE[h];if(p)return{ctrl:!!(p.ctrl||(p.mod&&!MAC)),alt:!!p.alt,shift:!!p.shift,meta:!!(p.mod&&MAC),code:p.code};
 const m=/^custom:(ctrl\+)?(alt\+)?(shift\+)?(meta\+)?([A-Za-z0-9]+)$/.exec(h||'');return m?{ctrl:!!m[1],alt:!!m[2],shift:!!m[3],meta:!!m[4],code:m[5]}:parseHk('alt+space')};
const keyLabel=c=>c==='Space'?'Space':/^Key[A-Z]$/.test(c)?c.slice(3):/^Digit\d$/.test(c)?c.slice(5):({Backquote:'`',Period:'.',Comma:',',Slash:'/',Semicolon:';',Quote:"'",BracketLeft:'[',BracketRight:']',Minus:'-',Equal:'=',Backslash:'\\'})[c]||c;
const comboName=k=>[...(MAC?[k.ctrl&&'Control(⌃)',k.alt&&'Option(⌥)',k.shift&&'Shift(⇧)',k.meta&&'Command(⌘)']:[k.ctrl&&'Ctrl',k.alt&&'Alt',k.shift&&'Shift',k.meta&&'Win']).filter(Boolean),keyLabel(k.code)].join('+');
const hkName=h=>comboName(parseHk(h)),keyName=()=>hkName((C&&C.hotkey)||'alt+space');
// IME(한국어 입력기) 조합 중에는 keydown이 key 'Process' · keyCode 229로 오고, macOS Option+Space는 key가 NBSP(U+00A0)다. 물리 키(code)로 판정한다
const codeOf=e=>e.code||(e.keyCode===32||e.key===' '||e.key===' '?'Space':/^[a-z]$/i.test(e.key||'')?'Key'+e.key.toUpperCase():'');
const comboOf=e=>({ctrl:e.ctrlKey,alt:e.altKey,shift:e.shiftKey,meta:e.metaKey,code:codeOf(e)});
const same=(a,b)=>a.code===b.code&&a.ctrl===b.ctrl&&a.alt===b.alt&&a.shift===b.shift&&a.meta===b.meta;
const match=(e,h)=>same(comboOf(e),parseHk(h||(C&&C.hotkey)||'alt+space'));
const hkSpec=k=>'custom:'+(k.ctrl?'ctrl+':'')+(k.alt?'alt+':'')+(k.shift?'shift+':'')+(k.meta?'meta+':'')+k.code;
// 운영체제 · 브라우저가 먼저 가져가는 조합(기록할 때 경고)
const RESV=MAC?{'meta+Space':'Spotlight','ctrl+Space':'input source switching','ctrl+meta+Space':'Emoji & Symbols','alt+meta+Space':'Finder search','meta+Tab':'app switching','meta+KeyQ':'quitting the browser','meta+KeyW':'closing the tab','meta+KeyT':'a new tab','meta+KeyN':'a new window','meta+KeyL':'the address bar','meta+KeyR':'reloading the page','meta+KeyH':'hiding the browser','meta+KeyM':'minimising the window'}
 :{'ctrl+Space':'input method switching','alt+Tab':'window switching','alt+F4':'closing the window','ctrl+KeyW':'closing the tab','ctrl+KeyT':'a new tab','ctrl+KeyN':'a new window','ctrl+KeyL':'the address bar','ctrl+KeyR':'reloading the page','ctrl+shift+KeyN':'a private window','ctrl+KeyP':'printing','ctrl+KeyS':'saving the page'};
const resvOf=k=>{if(k.meta&&!MAC)return 'the Windows key';const s=(k.ctrl?'ctrl+':'')+(k.alt?'alt+':'')+(k.shift?'shift+':'')+(k.meta?'meta+':'')+k.code;return RESV[s]||''};
const tipText=()=>uiLang()==='ko'?`${keyName()}를 눌러 시작 · 다시 눌러 확정 · Enter 보내기 · Esc 취소`:`Press ${keyName()} to start, again to insert · Enter sends · Esc cancels`;
// ── 설정 읽기: 로그인 전 401은 조용히 넘어간다(api()는 401에 로그인 화면을 다시 띄우므로 쓰지 않는다) ──
const conf=async f=>{if(C&&!f)return C;if(!CL||f)CL=(async()=>{try{const r=await fetch('/api/voice/conf',{credentials:'same-origin'});C=r.ok?await r.json():null}catch{C=null}CL=null;sync();return C})();return CL};
// ── 화면 ──
const CSS=`.vcw{position:relative;--vcrec:#e5484d}.vcw>textarea.aiin{padding-right:48px;padding-bottom:32px}.vcw>input.gs{padding-right:36px;transition:padding-right .18s ease}
.vcw[data-vs=rec]>input.gs,.vcw[data-vs=busy]>input.gs{padding-right:122px}.gsw.vcw{transition:min-width .18s ease}.gsw.vcw[data-vs=rec],.gsw.vcw[data-vs=busy]{min-width:290px}
.sbox>.vcw{flex:1;min-width:0;display:flex;align-items:center;align-self:stretch}.sbox>.vcw>input.sq{width:100%}.srow .vcw>input.sq{padding-right:36px!important}.srow .vcw[data-vs=rec]>input.sq{padding-right:122px!important}.srow .vcw[data-vs=busy]>input.sq{padding-right:200px!important}
.vcw[data-vs=rec]>input,.vcw[data-vs=rec]>textarea{border-color:var(--vcrec)!important;box-shadow:0 0 0 2px color-mix(in srgb,var(--vcrec) 45%,transparent)!important}
.vcw[data-vs=busy]>input,.vcw[data-vs=busy]>textarea{box-shadow:0 0 0 2px color-mix(in srgb,var(--vca,var(--ac)) 40%,transparent)!important}
.vcx{position:absolute;right:5px;display:flex;align-items:center;gap:6px;pointer-events:none;z-index:2}.vcx>*{pointer-events:auto}
.vcw>textarea~.vcx{bottom:9px;right:16px}.vcw>input~.vcx{top:50%;transform:translateY(-50%)}
.vcb{position:relative;width:26px;height:26px;min-width:0;min-height:0;flex:none;line-height:1;padding:0;border:0;border-radius:50%;background:transparent;color:var(--vci,var(--mut));display:grid;place-items:center;cursor:pointer;transition:background-color .18s ease,color .18s ease,transform .18s ease}
.vcb:hover{color:var(--vca,var(--ac));background:color-mix(in srgb,var(--vca,var(--ac)) 14%,transparent)}.vcb:focus-visible{outline:2px solid var(--vca,var(--ac));outline-offset:1px}
.vcw>input~.vcx .vcb{width:24px;height:24px}.vcb svg{width:16px;height:16px;fill:none;stroke:currentColor;stroke-width:2;stroke-linecap:round;stroke-linejoin:round;position:relative;z-index:1;transition:opacity .18s ease,transform .18s ease}
.vcb .vcr{position:absolute;inset:0;border-radius:50%;background:var(--vcrec);opacity:0;transform:scale(1);transition:opacity .18s ease}
.vcb .vcr::after{content:'';position:absolute;inset:-2px;border-radius:50%;border:2px solid var(--vcrec);opacity:0}
.vcb .vcs{position:absolute;inset:4px;border-radius:50%;border:2px solid color-mix(in srgb,var(--vca,var(--ac)) 25%,transparent);border-top-color:var(--vca,var(--ac));opacity:0;transition:opacity .18s ease}
.vcw[data-vs=rec] .vcb{color:#fff}.vcw[data-vs=rec] .vcb .vcr{opacity:1}.vcw[data-vs=rec] .vcb .vcr::after{animation:vcpulse 1.4s ease-out infinite}
.vcw[data-vs=busy] .vcb svg{opacity:0;transform:scale(.6)}.vcw[data-vs=busy] .vcb .vcs{opacity:1;animation:vcspin .8s linear infinite}
.vcw[data-vs=err] .vcb{color:var(--bad);animation:vcshake .36s ease}
.vcm{display:flex;align-items:center;gap:2px;height:18px;width:0;opacity:0;overflow:hidden;transition:width .18s ease,opacity .18s ease}.vcm i{display:block;width:3px;height:3px;border-radius:2px;background:var(--vcrec);transition:height 60ms linear}
.vcw[data-vs=rec] .vcm{width:23px;opacity:1}
.vcw[data-vs=busy] .vcm{width:23px;opacity:1}.vcw[data-vs=busy] .vcm i{background:var(--vca,var(--ac));height:3px!important;animation:vcshim 1s ease-in-out infinite}.vcw[data-vs=busy] .vcm i:nth-child(2){animation-delay:.1s}.vcw[data-vs=busy] .vcm i:nth-child(3){animation-delay:.2s}.vcw[data-vs=busy] .vcm i:nth-child(4){animation-delay:.3s}.vcw[data-vs=busy] .vcm i:nth-child(5){animation-delay:.4s}
.vct{font:600 11px/1 var(--mono,ui-monospace,SFMono-Regular,Menlo,Consolas,monospace);color:var(--vca,var(--ac));white-space:nowrap;max-width:0;opacity:0;overflow:hidden;transition:max-width .18s ease,opacity .18s ease}
.vcw[data-vs=rec] .vct{color:var(--vcrec)}.vcw[data-vs=rec] .vct::before{content:'';display:inline-block;width:7px;height:7px;border-radius:50%;background:var(--vcrec);margin-right:5px;vertical-align:1px;animation:vcblink 1s steps(2,start) infinite}
.vcw[data-vs=rec] .vct,.vcw[data-vs=busy] .vct{max-width:130px;opacity:1}.vcw[data-vs=busy] .vct{font-family:inherit;font-weight:500}
.vctip{position:absolute;right:0;bottom:calc(100% + 6px);z-index:70;max-width:340px;padding:6px 9px;border-radius:4px;background:var(--fg);color:var(--bg);font-size:12px;line-height:1.4;box-shadow:0 4px 14px #0003;opacity:0;transform:translateY(3px);pointer-events:none;transition:opacity .18s ease,transform .18s ease}
.vcw>input~.vctip{bottom:auto;top:calc(100% + 6px)}.vctip.on{opacity:1;transform:none}.vctip.bad{background:var(--badf,var(--bad));color:#fff}.vctip.warn{background:#b5651d;color:#fff}
.vcw.vcnew>textarea,.vcw.vcnew>input{animation:vcfade .6s ease}
.vcg{position:absolute;z-index:1;pointer-events:none;overflow:hidden;box-sizing:border-box;border-style:solid;border-color:transparent!important;background:transparent!important;margin:0}
.vcg .vcpv{color:color-mix(in srgb,currentColor 58%,transparent);text-decoration:underline dotted color-mix(in srgb,currentColor 45%,transparent);text-underline-offset:3px}
.vcw.vcgh>input,.vcw.vcgh>textarea{color:transparent!important;-webkit-text-fill-color:transparent}
.gsw.vcw{--vci:#c0ccd4;--vca:#8cc4f5;--vcf:#10202d}
@keyframes vcpulse{0%{opacity:.55;transform:scale(1)}100%{opacity:0;transform:scale(1.4)}}@keyframes vcspin{to{transform:rotate(360deg)}}@keyframes vcblink{to{visibility:hidden}}
@keyframes vcshake{0%,100%{transform:none}20%{transform:translateX(-3px)}40%{transform:translateX(3px)}60%{transform:translateX(-2px)}80%{transform:translateX(2px)}}
@keyframes vcshim{0%,100%{height:3px;opacity:.45}50%{height:10px;opacity:1}}@keyframes vcfade{0%{background-color:color-mix(in srgb,var(--vca,var(--ac)) 22%,transparent)}100%{}}
@media(prefers-reduced-motion:reduce){.vcw *,.vcw>input{transition:none!important;animation:none!important}.vcw[data-vs=busy] .vcm i{height:6px!important;opacity:.7}.vcw[data-vs=busy] .vcb .vcs{border-color:var(--vca,var(--ac));border-style:dotted}.vcw.vcnew>textarea,.vcw.vcnew>input{animation:none}}
.vcf2 .row{gap:8px;flex-wrap:wrap}.vcf2 label.f{margin-top:12px}.vcf2 td code{white-space:normal;word-break:break-all;overflow-wrap:anywhere}.vcf2 label.f small{margin-top:3px}.vcf2 h3{margin:18px 0 6px}
.vcf2.form{max-width:none!important}.vcf2 table.aitr{width:calc(100% - 2px);margin:8px 1px 2px;table-layout:fixed;border-collapse:collapse}.vcf2 table.aitr th{width:120px;text-align:left;font-weight:600;padding:3px 12px 3px 0;vertical-align:top;white-space:nowrap}.vcf2 table.aitr td{padding:3px 8px}.vcf2 table.aitr{max-width:100%;box-sizing:border-box}.vcf2 .vcres{margin-top:8px;padding:8px;border:1px solid var(--line);border-radius:3px;background:var(--soft)}
.vcf2 .vckt{width:100%;box-sizing:border-box;text-align:center;caret-color:transparent;cursor:pointer}.vcf2 .vckt:focus{outline:2px solid var(--ac);outline-offset:1px}.vcf2 .vcks{display:block;margin-top:4px;min-height:1.4em}`;
const style=()=>{if(!document.getElementById('vcss'))document.head.append(Object.assign(document.createElement('style'),{id:'vcss',textContent:CSS}))};
const MIC='M12 3a3 3 0 0 1 3 3v5a3 3 0 0 1-6 0V6a3 3 0 0 1 3-3zM5.5 11a6.5 6.5 0 0 0 13 0M12 17.5V21M8.5 21h7';
const svg=d=>{const s=document.createElementNS(NS,'svg'),p=document.createElementNS(NS,'path');s.setAttribute('viewBox','0 0 24 24');s.setAttribute('aria-hidden','true');p.setAttribute('d',d);s.append(p);return s};
try{if(typeof I==='object'&&I&&!I.mic)I.mic=MIC}catch{}      // 메뉴 아이콘 모음(24 격자 · 둥근 끝)
try{if(typeof SIC==='object'&&SIC&&!SIC.mic)SIC.mic='M24 6a6 6 0 0 1 6 6v10a6 6 0 0 1-12 0V12a6 6 0 0 1 6-6zM12 22a12 12 0 0 0 24 0M24 34v7M17 41h14'}catch{}      // Settings 타일 아이콘(48 격자)
const el=(t,a,...k)=>{const e=document.createElement(t);for(const[n,v]of Object.entries(a||{}))n.startsWith('on')?e[n]=v:e.setAttribute(n,v);e.append(...k.filter(x=>x!=null));return e};
function attach(inp){
 if(inp._vc)return;const ta=inp.tagName==='TEXTAREA';let w=inp.parentNode;
 if(!w)return;if(ta||!w.classList.contains('gsw')){const x=el('div',{class:'vcw'});w.insertBefore(x,inp);x.append(inp);w=x}else w.classList.add('vcw');
 const bars=el('span',{class:'vcm','aria-hidden':'true'},...[0,1,2,3,4].map(()=>el('i'))),lab=el('span',{class:'vct','aria-live':'polite'}),tip=el('span',{class:'vctip',role:'status'});
 const b=el('button',{type:'button',class:'vcb'},el('span',{class:'vcr'}),svg(MIC),el('span',{class:'vcs'}));
 b.onmousedown=e=>e.preventDefault();      // 입력 칸의 포커스(커서 위치)를 지킨다
 b.onclick=e=>{e.preventDefault();e.stopPropagation();R?(R.inp===inp&&!R.stopped?stop():null):start(inp,'click')};
 const x=el('span',{class:'vcx'},bars,lab,b);w.append(x,tip);w.dataset.vs='idle';
 inp.addEventListener('input',e=>onUserInput(inp,e));inp.addEventListener('scroll',()=>{if(R&&R.inp===inp)paint(R)});
 inp._vc={w,b,bars:[...bars.children],lab,tip,ph:null,x,g:null};label(inp);w.hidden=false;x.hidden=!(C&&C.can_use)}
const label=inp=>{const v=inp._vc,t=tipText();v.b.title=t;v.b.setAttribute('aria-label',(uiLang()==='ko'?'음성 입력':'Voice input')+' ('+keyName()+')')};
const sync=()=>{document.querySelectorAll(SEL).forEach(i=>{if(!(C&&C.can_use)){if(i._vc)i._vc.x.hidden=true;return}attach(i);i._vc.x.hidden=false;label(i)})};
const watch=()=>{if(MO)return;MO=new MutationObserver(m=>{if(!m.some(r=>r.addedNodes.length))return;const L=document.querySelectorAll(SEL);if(!L.length)return;if(!C&&!CL){conf();return}for(const i of L)if(!i._vc&&C&&C.can_use)attach(i)});MO.observe(document.body,{childList:true,subtree:true})};
const setVs=(inp,s)=>{inp._vc.w.dataset.vs=s};
let tipT=0;const tip=(inp,msg,kind,ms)=>{const t=inp._vc.tip;clearTimeout(tipT);t.textContent=tr(msg);const k=kind===true?'bad':kind||'';t.className='vctip on'+(k?' '+k:'');tipT=setTimeout(()=>t.className='vctip'+(k?' '+k:''),ms||(k==='bad'?5000:2800))};
const fail=(inp,msg)=>{setVs(inp,'err');tip(inp,msg,true);setTimeout(()=>{if(inp._vc.w.dataset.vs==='err')setVs(inp,'idle')},1600)};
// ── 미리보기 구간: 입력 칸 = pre + (사이 띄움) + 미리보기 + post. pre · post는 사용자 글자다 ──
const joinTxt=(pre,t)=>t?(pre&&!/\s$/.test(pre)?' ':'')+t:'';
function setLive(me,t){
 const inp=me.inp,old=inp.value,a=me.pre.length,foc=document.activeElement===inp,cs=inp.selectionStart,ce=inp.selectionEnd,oldB=old.length-me.post.length;
 me.live=String(t||'').trim();const mid=joinTxt(me.pre,me.live);inp.value=me.pre+mid+me.post;me.last=inp.value;const b=a+mid.length;
 if(foc&&cs!=null){let s=cs,z=ce;const map=c=>c<a?c:c>=oldB?c-oldB+b:b;/* 미리보기 자리에 있던 커서는 미리보기 끝으로 */try{inp.setSelectionRange(map(s),map(z))}catch{}}
 paint(me)}
function onUserInput(inp,e){
 // 사용자가 녹음 · 변환 중에 입력 칸을 고쳤다: 바뀐 곳이 미리보기 앞이면 pre, 뒤면 post. 미리보기 안을 고치면 친 글자만 남기고 미리보기를 지운다(최종 글자는 그 자리에 들어간다)
 if(NB.until>performance.now()&&inp.value.includes(' ')){const c=inp.selectionStart,n=inp.value.length;inp.value=inp.value.replace(/ /g,'');try{inp.setSelectionRange(Math.max(0,c-(n-inp.value.length)),Math.max(0,c-(n-inp.value.length)))}catch{}}
 const me=R;if(!me||me.inp!==inp||me.cancel)return;const old=me.last,nw=inp.value;if(old===nw)return;
 const A=me.pre.length,B=old.length-me.post.length;let p=0;while(p<old.length&&p<nw.length&&old[p]===nw[p])p++;let s=0;while(s<old.length-p&&s<nw.length-p&&old[old.length-1-s]===nw[nw.length-1-s])s++;
 const oe=old.length-s,ins=nw.slice(p,nw.length-s);
 if(oe<=A){me.pre=nw.slice(0,nw.length-(old.length-A));me.post=nw.slice(nw.length-me.post.length)}
 else if(p>=B){me.post=nw.slice(B)}
 else{me.pre=(p>=A?me.pre:nw.slice(0,p))+ins;me.post=oe<=B?me.post:nw.slice(nw.length-s);me.live='';const c=me.pre.length;inp.value=me.pre+me.post;try{inp.setSelectionRange(c,c)}catch{}}
 me.last=inp.value;paint(me)}
// 입력 칸 위에 같은 글꼴 · 여백으로 겹친 층: 사용자 글자는 원래 색, 미리보기는 흐린 색 + 점선 밑줄. 입력 칸 자체의 글자는 그동안 투명(커서는 보임)
const GS=['fontFamily','fontSize','fontWeight','fontStyle','letterSpacing','wordSpacing','lineHeight','textAlign','textIndent','textTransform','paddingTop','paddingRight','paddingBottom','paddingLeft','borderTopWidth','borderRightWidth','borderBottomWidth','borderLeftWidth','boxSizing','tabSize'];
function paint(me){
 const inp=me.inp,v=inp._vc;if(!me.live){if(v.g){v.g.remove();v.g=null;v.w.classList.remove('vcgh');inp.style.caretColor=''}return}
 const cs=getComputedStyle(inp);if(!v.g){v.g=el('div',{class:'vcg','aria-hidden':'true'});v.w.insertBefore(v.g,inp.nextSibling);inp.style.caretColor=cs.color}
 const g=v.g;for(const k of GS)g.style[k]=cs[k];g.style.color=inp.style.caretColor||cs.color;
 g.style.left=inp.offsetLeft+'px';g.style.top=inp.offsetTop+'px';g.style.width=inp.offsetWidth+'px';g.style.height=inp.offsetHeight+'px';
 const ta=inp.tagName==='TEXTAREA';g.style.whiteSpace=ta?'pre-wrap':'pre';g.style.overflowWrap=ta?'break-word':'normal';
 if(!ta){const h=inp.clientHeight-parseFloat(cs.paddingTop)-parseFloat(cs.paddingBottom);g.style.lineHeight=Math.max(0,h)+'px'}
 const mid=joinTxt(me.pre,me.live);rc(g,txt(me.pre),el('span',{class:'vcpv'},mid),txt(me.post+(ta?'\n':'')));
 v.w.classList.add('vcgh');g.scrollTop=inp.scrollTop;g.scrollLeft=inp.scrollLeft}
// ── 소리 분석: 20 ms 프레임 RMS. 말소리 프레임 = 0.006(-44 dBFS) 초과이면서 바닥 잡음(하위 10%)의 2.5배(+8 dB) 초과 ──
function analyze(chunks,sr){
 const F=Math.max(1,Math.round(sr*.02)),E=[];let acc=0,k=0,pk=0;
 for(const c of chunks)for(let i=0;i<c.length;i++){const x=c[i];acc+=x*x;const ax=x<0?-x:x;if(ax>pk)pk=ax;if(++k===F){E.push(Math.sqrt(acc/F));acc=0;k=0}}
 if(!E.length)return{voicedMs:0,peak:pk,floor:0,p95:0};const S=[...E].sort((a,b)=>a-b),floor=S[Math.floor(S.length*.1)],th=Math.max(.006,floor*2.5),V=E.filter(e=>e>th).sort((a,b)=>a-b);
 return{voicedMs:V.length*20,peak:pk,floor,p95:V.length?V[Math.floor(V.length*.95)]:0}}
// 작은 소리 키우기: 말소리 크기(상위 5%)를 약 0.3에 맞추되 최대 4배, 말소리가 잡음보다 12 dB 이상 크지 않으면 최대 1.5배(잡음을 키워 Whisper가 지어내지 않게)
const gainOf=a=>{if(!a.p95||!a.peak)return 1;const snr=a.floor>0?a.p95/a.floor:99;return Math.max(1,Math.min(snr>=4?4:1.5,.3/a.p95,.95/a.peak))};
const SPEECH_MS=250;
// ── 녹음 ──
async function start(inp,via){
 if(R)return;if(!window.isSecureContext||!navigator.mediaDevices||!navigator.mediaDevices.getUserMedia)return fail(inp,'Voice input needs HTTPS and a browser with microphone access');
 if(!(C&&C.can_use))return;const a=inp.selectionStart??inp.value.length,z=inp.selectionEnd??a;
 const me={inp,via,t0:performance.now(),chunks:[],peak:0,any:0,cancel:false,h:[3,3,3,3,3],pre:inp.value.slice(0,a),post:inp.value.slice(z),live:'',last:inp.value,pp:null,pEnd:0,pMs:0,pn:0,det:'',send:false};R=me;
 post('/api/voice/warm',{}).catch(()=>{});      // 말하는 동안 모델을 읽어 둔다
 let st;try{st=await navigator.mediaDevices.getUserMedia({audio:{channelCount:1,echoCancellation:true,noiseSuppression:true,autoGainControl:true}})}catch(e){R=null;return fail(inp,e&&e.name==='NotAllowedError'?'Microphone access is blocked. Allow the microphone for this site in the browser, then try again':e&&e.name==='NotFoundError'?'No microphone was found on this PC':'Could not open the microphone')}
 if(R!==me||me.cancel){st.getTracks().forEach(t=>t.stop());return}
 const ac=new(window.AudioContext||window.webkitAudioContext)(),src=ac.createMediaStreamSource(st),an=ac.createAnalyser(),sp=ac.createScriptProcessor(4096,1,1);
 an.fftSize=256;an.smoothingTimeConstant=.6;src.connect(an);src.connect(sp);sp.connect(ac.destination);sp.onaudioprocess=e=>{if(R===me&&!me.stopped)me.chunks.push(new Float32Array(e.inputBuffer.getChannelData(0)))};
 Object.assign(me,{st,ac,src,an,sp,sr:ac.sampleRate,t0:performance.now(),pEnd:performance.now()});const v=inp._vc;v.ph=inp.getAttribute('placeholder');setVs(inp,'rec');
 if(!lsGet('vc.hint1')){lsSet('vc.hint1','1');tip(inp,uiLang()==='ko'?`말한 뒤 ${keyName()}(또는 마이크 단추)를 다시 누르면 글자가 들어갑니다. Enter로 보냅니다. Esc는 취소합니다`:`Speak, then press ${keyName()} (or the microphone button) again to insert the text. Enter sends. Esc cancels`,'',7000)}
 const fb=new Uint8Array(an.frequencyBinCount),td=new Float32Array(an.fftSize),BAND=[[1,3],[3,6],[6,10],[10,16],[16,26]],ORD=[3,1,0,2,4];let lastDraw=0,dots=0,lastDot=0;
 const LISTEN=tr('Listening…').replace(/[.…]+$/,'');
 const frame=t=>{if(R!==me||me.stopped)return;const slow=RM.matches;
  if(!slow||t-lastDraw>100){lastDraw=t;an.getFloatTimeDomainData(td);let s=0;for(const x of td)s+=x*x;const rms=Math.sqrt(s/td.length),db=20*Math.log10(rms+1e-9),lv=Math.max(0,Math.min(1,(db+62)/46));me.peak=Math.max(me.peak,rms);if(rms>.002)me.any++;
   // 막대: 전체 높이는 소리 크기(RMS), 막대끼리의 차이는 말소리 대역(약 0.2~4.5 kHz)의 실제 주파수 분포. 조용하면 낮은 기본 높이로 내려간다
   an.getByteFrequencyData(fb);const E=BAND.map(([a,z])=>{let m=0;for(let k=a;k<z;k++)m+=fb[k];return m/(z-a)}),mx=Math.max(1,...E);
   v.bars.forEach((b,i)=>{const q=E[ORD[i]]/mx,h=3+15*lv*(.22+.78*q*q);me.h[i]=me.h[i]*.35+h*.65;b.style.height=me.h[i].toFixed(1)+'px'});
   const r=v.b.firstChild;r.style.transform=slow?'':'scale('+(1+.18*lv).toFixed(3)+')';
   const sec=Math.floor((t-me.t0)/1000);v.lab.textContent=Math.floor(sec/60)+':'+String(sec%60).padStart(2,'0');
   // 3초 동안 마이크 신호가 거의 없으면(-54 dBFS 이하) 장치 확인 안내(한 번)
   if(!me.warned&&t-me.t0>3000&&me.any<3){me.warned=true;tip(inp,'No sound is coming from the microphone. Check the microphone device in the browser','warn',6000)}
   if(t-me.t0>(C.max_s||30)*1000){tip(inp,'Stopped at the 30-second limit');stop();return}
   // 실시간 미리보기: 직전 부분 변환이 끝나야 다음 요청(큐 없음). 쉬는 간격 = 1초와 직전 처리 시간의 절반 중 긴 쪽
   // (실행기가 녹음 시간의 2/3 이하만 일한다. 근거와 측정은 docs/voice-input.md 5-3절)
   if(!me.pp&&me.chunks.length&&t-me.t0>=1000&&t-me.pEnd>=Math.max(PGAP,me.pMs*.5))partial(me)}
  if(t-lastDot>380&&!slow){lastDot=t;dots=(dots+1)%4}inp.setAttribute('placeholder',LISTEN+(slow?'…':'.'.repeat(dots)));
  requestAnimationFrame(frame)};
 requestAnimationFrame(frame)}
const PGAP=1000;
function partial(me){
 const t0=performance.now(),ch=me.chunks.slice();
 me.pp=(async()=>{await null;try{const a=analyze(ch,me.sr);      // await: me.pp가 정해진 뒤에 finally가 돈다
   if(a.voicedMs<SPEECH_MS)return;const wav=await toWav(ch,me.sr,gainOf(a));if(R!==me||me.stopped)return;
   const r=await post('/api/voice/transcribe?partial=1&lang='+uiLang()+(me.det?'&det='+me.det:''),wav,{'Content-Type':'audio/wav'});let j={};try{j=await r.json()}catch{}
   if(!r.ok||j.skipped)return;if(j.lang)me.det=j.lang;if(R===me&&!me.cancel&&!me.final&&j.text)setLive(me,j.text)}
  catch{}finally{me.pMs=performance.now()-t0;me.pEnd=performance.now();me.pp=null;me.pn++}})();
 return me.pp}
function release(me){me.stopped=true;try{me.sp.disconnect();me.src.disconnect()}catch{}try{me.st.getTracks().forEach(t=>t.stop())}catch{}try{me.ac.close()}catch{}const v=me.inp._vc;v.bars.forEach(b=>b.style.height='');v.b.firstChild.style.transform='';if(v.ph==null)me.inp.removeAttribute('placeholder');else me.inp.setAttribute('placeholder',v.ph)}
const restore=me=>{const inp=me.inp;me.live='';inp.value=me.pre+me.post;me.last=inp.value;paint(me);try{if(document.activeElement===inp)inp.setSelectionRange(me.pre.length,me.pre.length)}catch{}};
function cancel(){const me=R;if(!me)return;me.cancel=true;R=null;if(me.st&&!me.stopped)release(me);restore(me);setVs(me.inp,'idle');me.inp._vc.lab.textContent=''}
async function stop(){
 const me=R;if(!me||me.stopped)return;if(!me.st){me.cancel=true;R=null;setVs(me.inp,'idle');return}
 const inp=me.inp,v=inp._vc,dur=(performance.now()-me.t0)/1000;release(me);
 const end=()=>{if(R===me)R=null;v.lab.textContent='';if(v.ph==null)inp.removeAttribute('placeholder');else inp.setAttribute('placeholder',v.ph)};
 if(dur<.4){restore(me);end();setVs(inp,'idle');return tip(inp,tipText())}
 const a=analyze(me.chunks,me.sr);
 if(me.peak<.006||a.voicedMs<SPEECH_MS){restore(me);end();setVs(inp,'idle');return tip(inp,'No speech was recognised. Check the microphone device and the input level',true,6000)}
 setVs(inp,'busy');v.lab.textContent=tr('Transcribing…');inp.setAttribute('placeholder','');
 try{if(me.pp)await me.pp;me.final=true;      // 진행 중인 미리보기가 끝난 뒤 최종 변환(사용자마다 동시에 1건)
  const wav=await toWav(me.chunks,me.sr,gainOf(a));me.chunks=null;
  const r=await post('/api/voice/transcribe?lang='+uiLang(),wav,{'Content-Type':'audio/wav'});let j={};try{j=await r.json()}catch{}
  if(me.cancel)return;if(!r.ok)throw Error(j.error||'HTTP '+r.status);
  if(!j.text){restore(me);setVs(inp,'idle');tip(inp,'No speech was recognised. Check the microphone device and the input level',true,6000)}else{setVs(inp,'idle');commit(me,j.text)}}
 catch(e){if(!me.cancel){restore(me);fail(inp,e.message||String(e))}}finally{end()}}
async function toWav(chunks,sr,g){
 let n=0;for(const c of chunks)n+=c.length;const all=new Float32Array(n);let o=0;for(const c of chunks){all.set(c,o);o+=c.length}g=g||1;
 const L=Math.ceil(n*16000/sr),oc=new OfflineAudioContext(1,Math.max(1,L),16000),b=oc.createBuffer(1,Math.max(1,n),sr);b.copyToChannel(all,0);const s=oc.createBufferSource();s.buffer=b;s.connect(oc.destination);s.start();
 const d=(await oc.startRendering()).getChannelData(0),buf=new ArrayBuffer(44+d.length*2),w=new DataView(buf),S=(p,t)=>{for(let i=0;i<t.length;i++)w.setUint8(p+i,t.charCodeAt(i))};
 S(0,'RIFF');w.setUint32(4,36+d.length*2,true);S(8,'WAVE');S(12,'fmt ');w.setUint32(16,16,true);w.setUint16(20,1,true);w.setUint16(22,1,true);w.setUint32(24,16000,true);w.setUint32(28,32000,true);w.setUint16(32,2,true);w.setUint16(34,16,true);S(36,'data');w.setUint32(40,d.length*2,true);
 for(let i=0;i<d.length;i++)w.setInt16(44+i*2,Math.max(-1,Math.min(1,d[i]*g))*32767,true);return new Blob([buf],{type:'audio/wav'})}
function commit(me,t){
 // 미리보기를 최종 글자로 바꾼다. 사용자가 친 글자(pre · post)는 그대로. Enter로 멈췄으면 바로 보낸다
 const inp=me.inp,v=inp._vc;me.live='';paint(me);const add=joinTxt(me.pre,String(t).trim());inp.value=me.pre+add+me.post;const c=me.pre.length+add.length;
 inp.focus();try{inp.setSelectionRange(c,c)}catch{}
 v.w.classList.remove('vcnew');void v.w.offsetWidth;v.w.classList.add('vcnew');setTimeout(()=>v.w.classList.remove('vcnew'),700);
 if(R===me)R=null;inp.dispatchEvent(new Event('input',{bubbles:true}));
 if(me.send)setTimeout(()=>inp.dispatchEvent(new KeyboardEvent('keydown',{key:'Enter',code:'Enter',keyCode:13,which:13,bubbles:true,cancelable:true})),0)}
// ── 음성 입력 키: 한 번 누르면 시작, 다시 누르면 확정(누르고 있을 필요 없음). Enter = 확정 뒤 보내기, Esc = 취소 ──
const vis=e=>e&&e.isConnected&&e.offsetParent!==null&&e._vc&&!e._vc.x.hidden;
const target=()=>{const a=document.activeElement;if(vis(a))return a;const d=document.querySelector('.aidr textarea.aiin');if(vis(d))return d;const g=document.querySelector('input.gs');return vis(g)?g:null};
const NB={until:0};      // macOS Option+Space가 넣는 NBSP를 지우는 시간 창
addEventListener('keydown',e=>{
 if(KT&&KT(e))return;      // Settings의 키 기록 · 키 시험 칸이 먼저 받는다
 if(R&&e.key==='Escape'){e.preventDefault();e.stopPropagation();cancel();return}
 if(R&&e.key==='Enter'&&!e.isComposing&&e.keyCode!==229&&!e.shiftKey&&!e.altKey&&!e.ctrlKey&&!e.metaKey&&e.target===R.inp){
  e.preventDefault();e.stopImmediatePropagation();R.send=true;if(!R.stopped)stop();return}
 if(!C||!C.can_use||!match(e))return;e.preventDefault();e.stopPropagation();NB.until=performance.now()+600;if(e.repeat)return;
 if(R){if(!R.stopped)stop();return}const t=target();if(!t)return;start(t,'key')},true);
// IME 조합 중에는 keydown의 preventDefault가 NBSP 입력을 막지 못할 수 있다: beforeinput에서 막고, 못 막으면 input에서 지운다
addEventListener('beforeinput',e=>{if(NB.until>performance.now()&&e.data&&e.data.includes(' ')&&e.cancelable)e.preventDefault()},true);
// ── Settings › Voice input ──
const RSN={running:'Running',loading:'Loading',stopped:'Stopped (starts when someone speaks)',not_installed:'Not installed'};let RS=null;
const rstat=async()=>{try{const r=await fetch('/api/voice/runtime',{credentials:'same-origin'});RS=r.ok?await r.json():RS}catch{}return RS};
function settingsTile(){style();if(!C)conf();const c=C||{};if(!RS&&typeof can==='function'&&can('admin','ai'))rstat();
 return['Voice input','Speak instead of typing. Speech is transcribed on this appliance without the internet.','mic',[['Voice input',tr(c.enabled?'On':'Off')],['Voice model',c.pack?[c.pack.name,c.pack.license].filter(Boolean).join(' · '):tr('None')],['Voice input key',keyName()]],()=>form(),'Edit']}
async function licShow(){const B=el('pre',{style:'white-space:pre-wrap;max-height:60vh;overflow:auto'}),D=modal('Voice model licence',B);D.classList.add('wide');try{const r=await fetch('/api/voice/model/license');B.append(txt(r.ok?await r.text():tr('No licence file is attached to the installed voice model')))}catch(x){B.append(txt(x.message))}}
async function form(){
 await conf(true);await rstat();const c=C||{};let R_=RS||{};
 const m=el('p',{class:'t-bad',role:'alert'}),on=el('input',{type:'checkbox','aria-label':tr('Turn on voice input')});on.checked=!!c.enabled;
 const opt=(L,cur)=>L.map(([v,t])=>{const o=el('option',{value:v},txt(tr(t)));o.selected=cur===v;return o});
 const lg=el('select',{},...opt([['ui','Same as the screen language'],['auto','Detect automatically (Korean or English)'],['en','English'],['ko','Korean']],c.lang||'ui'));
 const HKL=h=>[h,h==='mod+i'?hkName(h)+' · '+tr('same as VS Code chat dictation'):h==='mod+alt+v'?hkName(h)+' · '+tr('same as VS Code editor dictation'):h.startsWith('custom:')?hkName(h)+' · '+tr('recorded'):hkName(h)];
 const cur=c.hotkey||'alt+space',hk=el('select',{style:'width:100%'},...opt([...['alt+space','ctrl+shift+space','mod+i','mod+alt+v'].map(HKL),...(cur.startsWith('custom:')?[HKL(cur)]:[])],cur));

 const im=el('input',{type:'number',min:1,max:240,value:c.idle_min||10}),pr=el('textarea',{rows:2,style:'width:100%',placeholder:'NSX, NSX Edge, DPDK, Tier-0, Tier-1, vMotion, DFW, ESX, vCenter, BGP, BFD, Geneve, VIP, Pool'});pr.value=c.prompt||'';
 const row=(l,e,h)=>el('label',{class:'f'},el('span',{class:'lbt'},txt(tr(l))),e,h?el('small',{class:'mut',style:'display:block'},txt(tr(h))):null);
 const pk=el('div',{class:'aipk'}),pick=el('input',{type:'file',accept:'.bin,.zip,.tar',hidden:''}),sha=el('input',{placeholder:tr('Optional: SHA-256 from the voice pack documentation'),style:'width:100%',spellcheck:'false'}),bar=el('progress',{max:100,value:0,hidden:'',style:'width:100%'}),upm=el('p',{class:'mut',role:'status'});
 pick.onchange=()=>{const f=pick.files[0];pick.value='';if(f)up(f)};
 const B=(t,f,cl)=>el('button',{type:'button',class:cl||'s',onclick:f},txt(tr(t)));
 // 키 기록: 다음에 누른 조합(Ctrl · Alt · Command 중 하나 이상 + Space · 글자 · 숫자 · F1~F12)을 음성 입력 키로. 운영체제 · 브라우저 예약 조합은 경고
 const kst=el('small',{class:'mut vcks',role:'status'}),rec=B('Record a key',()=>{if(KT){KT=null;rc(rec,txt(tr('Record a key')));return}rc(rec,txt(tr('Press the keys now (Esc cancels)')));kst.className='mut vcks';kst.textContent='';
  KT=e=>{if(['Shift','Control','Alt','Meta','CapsLock','Process'].includes(e.key)&&!e.code.startsWith('Key'))return true;e.preventDefault();e.stopPropagation();
   if(e.key==='Escape'){KT=null;rc(rec,txt(tr('Record a key')));return true}
   const k=comboOf(e);if(!/^(Space|Key[A-Z]|Digit\d|F\d{1,2}|Backquote|Period|Comma|Slash|Semicolon|Quote|BracketLeft|BracketRight|Minus|Equal|Backslash)$/.test(k.code)){kst.className='t-warn vcks';kst.textContent=tr('Use Space, a letter, a digit or F1-F12 with a modifier key');return true}
   if(!(k.ctrl||k.alt||k.meta)&&!/^F\d/.test(k.code)){kst.className='t-warn vcks';kst.textContent=tr('Hold Ctrl, Alt (Option) or Command together with the key');return true}
   KT=null;rc(rec,txt(tr('Record a key')));const s=hkSpec(k),o=[...hk.options].find(x=>x.value===s)||(()=>{const[v_,l_]=HKL(s);const x=el('option',{value:v_},txt(l_));hk.append(x);return x})();hk.value=s;
   const w=resvOf(k);kst.className=w?'t-warn vcks':'t-ok vcks';kst.textContent=w?tr('This key is usually taken by the operating system or the browser for: ')+tr(w)+'. '+tr('Choose another key if it does not work'):tr('Recorded: ')+comboName(k)+'. '+tr('Select Save to use it');return true}});
 // 키 시험: 칸을 선택하고 고른 키를 누르면 이 페이지가 받았는지 즉시 표시. 6초 안에 받지 못하면 다른 프로그램이 가로챈 것으로 안내
 let ktT=0,ktH=null;const kt=el('input',{class:'vckt',readonly:'',value:'','aria-label':tr('Key test')}),ktS=el('small',{class:'mut vcks',role:'status'});
 const ktIdle=()=>{kt.value=tr('Select here, then press the voice input key')};ktIdle();
 kt.onfocus=()=>{const want=hk.value;kt.value=tr('Press ')+hkName(want);ktS.className='mut vcks';ktS.textContent='';clearTimeout(ktT);
  ktT=setTimeout(()=>{if(document.activeElement===kt){ktS.className='t-warn vcks';ktS.textContent=tr('The key did not reach this page. Another program may be using it (for example Alfred or Raycast). Choose another key')}},6000);
  KT=ktH=e=>{if(document.activeElement!==kt)return false;if(['Shift','Control','Alt','Meta','CapsLock'].includes(e.key))return true;e.preventDefault();e.stopPropagation();NB.until=performance.now()+600;
   if(match(e,hk.value)){clearTimeout(ktT);ktS.className='t-ok vcks';ktS.textContent=tr('Recognised: ')+hkName(hk.value)+(e.isComposing||e.keyCode===229?' ('+tr('while the input method was composing')+')':'')}
   else{ktS.className='t-warn vcks';ktS.textContent=tr('This page received a different key: ')+comboName(comboOf(e))+' · '+tr('Chosen key: ')+hkName(hk.value)}return true}};
 kt.onblur=()=>{clearTimeout(ktT);if(KT===ktH)KT=null;ktIdle()};hk.onchange=()=>{ktS.textContent='';kst.textContent=''};
 const drawPk=()=>{const p=R_.pack,rt=R_.runtime||{};rc(pk,
  el('table',{class:'aitr'},
   el('tr',{},el('th',{},txt(tr('Voice model'))),el('td',{},...(p?[el('b',{},txt(p.name)),el('small',{class:'mut',style:'display:block'},txt(`${p.file} · ${fsz(p.size)} · ${p.size_label}${p.multilingual?' · '+tr('multilingual'):' · '+tr('English only')}`))]:[el('span',{class:'mut'},txt(tr('None installed')))]))),
   p?el('tr',{},el('th',{},txt(tr('Licence'))),el('td',{},p.license?txt(p.license):el('span',{class:'t-warn'},txt(tr('Not stated. Check the licence in the voice pack documentation'))),p.license_file?el('button',{type:'button',class:'l',style:'margin-left:10px',onclick:licShow},txt(tr('Licence text'))):el('small',{class:'t-warn',style:'display:block'},txt(tr('No licence file is attached. Check the licence of this model before you use it'))))):null,
   p&&p.source_url?el('tr',{},el('th',{},txt(tr('Model source'))),el('td',{},el('code',{style:'font-size:11px;word-break:break-all'},txt(p.source_url)))):null,
   p?el('tr',{},el('th',{},txt('SHA-256')),el('td',{},el('code',{style:'font-size:11px;word-break:break-all'},txt(p.sha256)),el('small',{class:p.sha_checked?'t-ok':'mut',style:'display:block'},txt(tr(p.sha_checked?'Matches the voice pack documentation':'Computed at upload. Compare it with the voice pack documentation'))))):null,
   el('tr',{},el('th',{},txt(tr('Runtime'))),el('td',{},el('b',{class:rt.state==='running'?'t-ok':rt.state==='not_installed'&&(C||{}).enabled?'t-bad':''},txt(tr(RSN[rt.state]||rt.state||'—'))),rt.ram_mb?txt(` · ${tr('Memory')} ${rt.ram_mb} MB`):null,rt.error?el('small',{class:'t-bad',style:'display:block'},txt(rt.error)):null))),
  el('div',{class:'row',style:'margin-top:8px'},B(p?'Replace voice pack':'Upload voice pack',()=>pick.click()),p?B('Remove voice model',rmv):null,rt.state==='running'||rt.state==='loading'?B('Stop runtime',()=>ctl('stop')):null,(typeof ibtn==='function'?(t,f)=>ibtn('ibRef',t,f):B)('Refresh',async()=>{R_=await rstat()||R_;drawPk()})),
  row('Expected SHA-256 (optional)',sha),bar,upm,pick)};
 const up=f=>{if(!/\.(bin|zip|tar)$/i.test(f.name)){upm.textContent=tr('Select a Whisper ggml model (.bin) or a voice pack (.zip or .tar)');return}const x=new XMLHttpRequest();bar.hidden=false;bar.value=0;upm.className='mut';upm.textContent=tr('Uploading');
  x.open('POST','/api/voice/model?name='+encodeURIComponent(f.name)+'&sha='+encodeURIComponent(sha.value.trim()));
  x.upload.onprogress=e=>{if(e.lengthComputable){const q=Math.round(100*e.loaded/e.total);bar.value=q;upm.textContent=q<100?`${tr('Uploading')} ${q}% · ${fsz(e.loaded)} / ${fsz(e.total)}`:tr('Checking the file and computing SHA-256')}};
  x.onload=async()=>{let j={};try{j=JSON.parse(x.responseText)}catch{}bar.hidden=true;if(x.status>=200&&x.status<300){upm.className=j.warn?'t-warn':'t-ok';upm.textContent=`${tr('Voice pack installed')}: ${j.name} · SHA-256 ${String(j.sha256||'').slice(0,16)}…`+(j.warn?` · ${tr(j.warn)}`:'');await conf(true);R_=await rstat()||R_;drawPk()}else{upm.className='t-bad';upm.textContent=(j.error?tr(j.error):'')||'HTTP '+x.status}};
  x.onerror=()=>{bar.hidden=true;upm.className='t-bad';upm.textContent=tr('The upload failed')};x.send(f)};
 const ctl=async op=>{try{const r=await post('/api/voice/runtime',{op});const j=await r.json();if(!r.ok)throw Error(j.error);R_=j}catch(e){m.textContent=e.message}drawPk()};
 const rmv=async()=>{if(!confirm(tr('Remove the voice model? Voice input is turned off.')))return;await ctl('remove');await conf(true);on.checked=false};
 // 시험: WAV 파일 하나로 받아 적기 · 시간 · 메모리 확인
 const tres=el('div',{class:'vcres',hidden:''}),tf=el('input',{type:'file',accept:'.wav,audio/wav',hidden:''});
 tf.onchange=async()=>{const f=tf.files[0];tf.value='';if(!f)return;tres.hidden=false;rc(tres,el('span',{class:'mut'},txt(tr('Transcribing…'))));
  try{const r=await post('/api/voice/test?lang='+uiLang(),f,{'Content-Type':'audio/wav'});const j=await r.json();if(!r.ok||!j.ok)throw Error(j.error||'HTTP '+r.status);
   rc(tres,el('div',{},el('b',{},txt(j.text||tr('(no speech recognised)')))),el('small',{class:'mut',style:'display:block;margin-top:4px'},txt(`${tr('Audio')} ${j.secs} s · ${tr('Transcription')} ${(j.ms/1000).toFixed(1)} s`+(j.load_s?` · ${tr('Model load')} ${j.load_s} s`:'')+(j.ram_mb?` · ${tr('Memory')} ${j.ram_mb} MB`:'')+` · ${tr('Language')} ${j.lang}`)));R_=await rstat()||R_;drawPk()}
  catch(e){rc(tres,el('span',{class:'t-bad'},txt(e.message)))}};
 const save=async()=>{m.textContent='';try{const r=await post('/api/voice/conf',{enabled:on.checked?1:0,lang:lg.value,hotkey:hk.value,idle_min:im.value,prompt:pr.value});const j=await r.json();if(!r.ok)throw Error(j.error);C=j;sync();D.close();if(typeof toastOk==='function')toastOk(tr('Saved'));if(typeof page!=='undefined'&&page==='set'&&typeof render==='function')render()}catch(e){m.textContent=e.message}};
 const D=modal('Voice input',el('div',{class:'vcf2 form'},
  el('p',{class:'mut'},txt(tr('Speech is recorded in the browser and transcribed by whisper.cpp on this appliance. Nothing is sent to the internet. Recordings and transcripts are not stored; the audit log records only the length of each recording.'))),
  el('label',{class:'row',style:'gap:8px;margin:6px 0 10px'},on,el('b',{},txt(tr('Turn on voice input')))),
  el('h3',{},txt(tr('Voice pack'))),pk,
  el('h3',{},txt(tr('Voice input options'))),row('Recognition language',lg,'Same as the screen language: Korean screens transcribe Korean, English screens English.'),row('Voice input key',el('div',{},hk,el('small',{class:'mut',style:'display:block;margin-top:3px'},txt(tr('Press once to start, press again to insert the text. Enter inserts and sends, Esc cancels. You do not need to hold the key.'))),el('div',{class:'row',style:'margin-top:4px;align-items:center'},rec),kst)),
  row('Key test',el('div',{},kt,ktS)),
  row('Stop the voice runtime after idle (minutes)',im,'1-240. It starts again when someone speaks.'),row('Recognition hints',pr,'Product and feature names that help recognition. Leave empty to use the default list.'),
  el('h3',{},txt(tr('Test'))),el('div',{class:'row'},B('Test with a WAV file',()=>tf.click()),el('small',{class:'mut'},txt(tr('16 kHz, 16-bit, mono WAV, up to 30 seconds')))),tf,tres,
  m,el('div',{class:'row',style:'margin-top:12px;justify-content:flex-end'},B('Cancel',()=>D.close()),B('Save',save,'p'))));
 D.classList.add('wide');D.addEventListener('close',()=>{KT=null});drawPk();return D}      // AI Assistant 설정과 같은 폭 · 같은 라벨 배치(라벨 왼쪽, 입력 오른쪽)
// ── 시작 ──
const boot=()=>{style();watch();if(document.querySelector(SEL))conf()};
document.readyState==='loading'?document.addEventListener('DOMContentLoaded',boot):boot();
window.LynceusVoice={settingsTile,form,conf,sync,start:i=>start(i,'api'),stop,cancel,match,hkName,version:2,_analyze:analyze,_gainOf:gainOf};
})();
