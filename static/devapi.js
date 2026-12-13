'use strict';
// Device API: NSX Manager · Edge · vCenter · ESXi의 읽기 전용 API를 Device Commands처럼 고르고 실행한다.
// 화면 틀은 app.js의 공용 부품을 그대로 쓴다 — devLay(왼쪽 인벤토리 트리 + Quick find) · paneGrid(작업 칸 1 · 2 나란히 · 2 위아래 · 4, 활성 칸 강조).
// 서버: app/devapi.py (/api/devapi/cat · args · spec · run). 실행은 GET만, 경로 검증과 차단 목록은 서버가 한다.
Object.assign(I,{devapi:'M3.5 5h17v14h-17zM3.5 9h17M7 12.5l2.5 2-2.5 2M12 16.5h5M16 6.9h.01M18.5 6.9h.01'});
Object.assign(HELP,{devapi:['Run read-only REST APIs of NSX Manager, Edges, vCenter and ESXi hosts, and see the answer as a table or as JSON.',['Choose the source: NSX Manager, Edge, vCenter or ESXi.','Select the device in the tree on the left, then pick an API from the curated list (grouped by symptom) or from All GET APIs, which is read from the device itself.','Values marked with { } are filled from the inventory. Select Run. Use the layout buttons to work in up to four panes at once.'],'Only GET requests are sent. Paths that return passwords, keys, tokens, license keys or large dumps (support bundles, core dumps, log contents) are blocked, responses over 5 MB are not shown, and every call is written to the audit log without the response.']});
try{Object.assign(AUA,{'devapi.get':'Read a device API','devapi.blocked':'A device API request was blocked'})}catch{}
let DA=null;const DAS=new Map(),DAV=new Map();
const DASRC=[['nsx','NSX Manager','NSX Manager API and Policy API, through the management cluster address'],['edge','Edge','NSX Edge node APIs, through NSX Manager'],['vc','vCenter','vCenter REST API (/api)'],['esx','ESXi','ESXi host properties, read through vCenter (vSphere Web Services)']];
const DAK={nsx:['mgr'],edge:['edge'],vc:['host'],esx:['host']},DAMULTI=new Set(['edge','esx']),DAPAR=4,DAOWN=new Set(['eif']);
// 명세 경로의 인자 이름 → 인벤토리 값(마지막 칸만 쓰는 정책 ID는 'last')
const DAMAP={'transport-node-id':['tn'],'node-id':['tn'],'edge-node-id':['tn'],'edge-cluster-id':['ecl'],'tier-0-id':['t0','last'],'tier-1-id':['t1','last'],'segment-id':['seg','last'],'lb-service-id':['lbs','last'],'group-id':['group','last'],'security-policy-id':['dfwpol','last'],'locale-services-id':['t0ls','last'],'logical-router-id':['lr'],'compute-manager-id':['cm'],'cluster-node-id':['node'],'interface-id':['eif'],'physical-port':['pport'],vm:['vm'],host:['host'],cluster:['cluster'],datastore:['ds']};
const daWhy=(x,src)=>src==='esx'||src==='vc'?(!x.vc||!x.mo?{t:'Not in a registered vCenter',w:'ESXi and vCenter APIs are read through a vCenter registered in Integrations',hard:1}:null):null;
const daSw=(cur,set)=>$('div',{class:'row dcsrc'},$('span',{class:'mut'},'API source'),$('div',{class:'seg',role:'group','aria-label':'API source'},DASRC.map(([k,t,d])=>$('button',{type:'button',class:cur===k?'on':'',title:d,'aria-pressed':String(cur===k),onclick:()=>{if(cur!==k)set(k)}},t))));
const daSave=(t,n,ty='application/json')=>{const a=$('a',{href:URL.createObjectURL(new Blob([t],{type:ty})),download:n});a.click();setTimeout(()=>URL.revokeObjectURL(a.href),4000)};
const daCopy=t=>{const ok=()=>toast(T('Copied to the clipboard'));if(navigator.clipboard&&window.isSecureContext)navigator.clipboard.writeText(t).then(ok).catch(()=>fb());else fb();function fb(){const a=$('textarea',{style:'position:fixed;left:-9999px'});a.value=t;document.body.append(a);a.select();try{document.execCommand('copy');ok()}catch{toast(T('Could not copy'))}a.remove()}};
const daSlug=p=>(p||'api').split('?')[0].replace(/^\/(policy\/)?api\/(v1\/)?/,'').replace(/\{[^}]+\}/g,'x').replace(/[^\w.-]+/g,'_').slice(0,60)||'api';
// ── 응답 보기: 표(중첩은 펼치기) · JSON(접기) · 복사 · 내려받기
const daIsO=v=>v&&typeof v==='object'&&!Array.isArray(v);
function daList(j){if(Array.isArray(j))return{rows:j,meta:null};if(daIsO(j)){for(const k of['results','value','items','data'])if(Array.isArray(j[k])){const m={...j};delete m[k];return{rows:j[k],meta:m,key:k}}}return{rows:null,meta:null}}
function daFlat(o){const r={};const f=(v,p,d)=>{if(daIsO(v)&&Object.keys(v).length&&(d===0||d<2&&Object.keys(v).length<=12))Object.entries(v).forEach(([k,x])=>f(x,p?p+'.'+k:k,d+1));else r[p||'value']=v};f(o,'',0);return r}
const daNest=v=>{const n=Array.isArray(v)?v.length:Object.keys(v).length,d=$('details',{class:'danest'}),s=$('summary',Array.isArray(v)?T(`${n} items`):T(`${n} fields`));d.append(s);let done=false;d.ontoggle=()=>{if(d.open&&!done){done=true;d.append(daTable(v,1))}};return d};
const daCell=v=>v==null?'':typeof v==='object'?(Array.isArray(v)&&!v.length||daIsO(v)&&!Object.keys(v).length?$('span',{class:'mut'},Array.isArray(v)?'[ ]':'{ }'):Array.isArray(v)&&v.every(z=>z==null||typeof z!=='object')&&v.length<=6?v.join(', '):daNest(v)):typeof v==='boolean'?String(v):v;
function daTable(j,nested){const{rows}=daList(j);
 if(rows&&rows.length&&rows.every(daIsO)){const F=rows.map(daFlat),cols=[...new Set(F.flatMap(Object.keys))].slice(0,60),num=cols.map((c,i)=>F.every(r=>r[c]==null||typeof r[c]==='number')?i:-1).filter(i=>i>=0);return table(cols,F.map(r=>cols.map(c=>daCell(r[c]))),num,{page:nested?10:50})}
 if(rows)return rows.length?table(['#','Value'],rows.map((v,i)=>[i+1,daCell(v)]),[0],{page:nested?10:50}):$('p',{class:'mut'},'No items');
 if(daIsO(j)){const E=Object.entries(j);return E.length?table(['Field','Value'],E.map(([k,v])=>[k,daCell(v)]),[],{page:nested?20:100}):$('p',{class:'mut'},'No fields')}
 return $('pre',{class:'term'},String(j))}
function daCsv(j){const{rows}=daList(j),L=rows||(daIsO(j)?[j]:[{value:j}]),F=L.map(v=>daIsO(v)?daFlat(v):{value:v}),cols=[...new Set(F.flatMap(Object.keys))],q=v=>{let s=v==null?'':typeof v==='object'?JSON.stringify(v):String(v);if(/^[=+\-@\t\r]/.test(s))s="'"+s;return/[",\n\r]/.test(s)||s[0]==="'"?'"'+s.replace(/"/g,'""')+'"':s};return '﻿'+[cols.map(q).join(','),...F.map(r=>cols.map(c=>q(r[c])).join(','))].join('\r\n')}
// JSON: 접고 펼 수 있는 나무. 아주 크면 들여 쓴 글자로
function daJson(j){const txt=JSON.stringify(j,null,2);if(txt.length>1500000)return $('pre',{class:'term dajr'},txt);let n=0;
 const node=(k,v,d)=>{const key=k===null?null:$('span',{class:'dajk'},JSON.stringify(k)+': ');if(v&&typeof v==='object'){const A=Array.isArray(v),E=A?v.map((z,i)=>[i,z]):Object.entries(v),dt=$('details',{class:'dajd',open:d<2&&E.length<=200&&n<3000}),sm=$('summary',key,$('span',{class:'dajb'},A?'[':'{'),$('span',{class:'mut dajn'},A?` ${E.length} items `:` ${E.length} fields `),$('span',{class:'dajb'},A?']':'}'));dt.append(sm);let done=false;const fill=()=>{if(done)return;done=true;dt.append($('div',{class:'dajc'},E.map(([a,b])=>node(A?null:a,b,d+1))))};n+=E.length;if(dt.open)fill();dt.addEventListener('toggle',()=>dt.open&&fill());return dt}
  return $('div',{class:'dajl'},key,$('span',{class:'dajv '+(v===null?'n':typeof v)},JSON.stringify(v)))};
 return $('div',{class:'daj',tabindex:0},node(null,j,0))}
// 결과 하나: 머리줄(HTTP · 시간 · 크기) + 단추 + 본문. more(): 다음 쪽
function daView(r,name,o={}){const box=$('div',{class:'daview'}),body=$('div',{class:'dabody'});let vw=o.vw||'table';const j=r.json,has=j!==undefined;
 const st=r.status,cls=st>=200&&st<300?'ok':st>=400&&st<500?'warn':'bad';
 const tg=$('div',{class:'seg dav',role:'group','aria-label':'View'},[['table','Table'],['json','JSON']].map(([k,t])=>$('button',{type:'button',class:vw===k?'on':'','aria-pressed':String(vw===k),onclick:()=>{vw=k;o.onvw&&o.onvw(k);paint();tg.querySelectorAll('button').forEach(b=>{const on=b.textContent===T(t)||b.dataset.k===vw;b.classList.toggle('on',b.dataset.k===vw);b.setAttribute('aria-pressed',String(b.dataset.k===vw))})},'data-k':k},t)));
 const paint=()=>{if(r.error&&!has){body.replaceChildren($('p',{class:'t-bad'},r.error));return}if(!has){body.replaceChildren($('pre',{class:'term'},r.text||T('(empty response)')));return}body.replaceChildren(vw==='table'?daTable(j):daJson(j))};
 const meta=has?daList(j).meta:null,cnt=has?daList(j).rows:null;
 const hd=$('div',{class:'row dahd'},$('span',{class:'b '+cls},'HTTP '+st),$('span',{class:'mut'},`${r.ms.toLocaleString()} ms`),$('span',{class:'mut'},fbytes(r.bytes||0)),cnt?$('span',{class:'mut'},T(`${cnt.length} items`)+(meta&&meta.result_count!=null&&meta.result_count!==cnt.length?' / '+meta.result_count.toLocaleString():'')):null,o.page>1?$('span',{class:'mut'},T(`Page ${o.page}`)):null,$('span',{class:'grow'}),
  has?tg:null,
  has?$('button',{class:'s',title:'Copy the JSON to the clipboard',onclick:()=>daCopy(JSON.stringify(j,null,2))},'Copy'):r.text?$('button',{class:'s',onclick:()=>daCopy(r.text)},'Copy'):null,
  has?ibtn('ibDl','Download JSON',()=>daSave(JSON.stringify(j,null,2),`${name}-${daSlug(r.path)}.json`)):null,
  has?ibtn('ibDl','Download CSV',()=>daSave(daCsv(j),`${name}-${daSlug(r.path)}.csv`,'text/csv')):null,
  r.next&&o.more?$('button',{class:'s p2',title:'Read the next page with the cursor the device returned',onclick:o.more},'Next page ›'):null);
 box.append(...[hd,$('div',{class:'mut dapath',title:r.path},'GET ',r.path),meta&&Object.keys(meta).length?$('div',{class:'mut dameta'},Object.entries(meta).filter(([k,v])=>v==null||typeof v!=='object').slice(0,8).map(([k,v])=>`${k}: ${v}`).join(' · ')):null,body].filter(Boolean));paint();return box}
// ── 칸 하나
function vDevApi(){const cx_=ctxTake('devapi');let G=null,lay=null;const A=()=>G.act().S,X={redraw:()=>lay&&lay.redraw()};
 G=paneGrid('devapi',{init:i=>({src:i===0?(ls('da:src')||'nsx'):(G?A().src:'nsx'),sel:[],multi:false,tab:'cur',vals:{},path:'',cleared:0}),render:(S,c)=>{c.isAct=()=>G&&G.act()===c;daPane(S,c,X)},onact:()=>X.redraw()});
 if(cx_&&cx_.obj){const y=idx[cx_.obj];const src=y&&(y.kind==='edge'?'edge':y.kind==='host'?'esx':y.kind==='mgr'?'nsx':y.kind==='vm'?'vc':null);if(src){const h=y.kind==='vm'?(y.up&&y.up.kind==='host'?y.up:idx[y.host]||null):null;Object.assign(A(),{src,sel:y.kind==='vm'?(h?[h.id]:[]):[y.id],multi:false,cleared:0,path:'',item:null,vals:y.kind==='vm'?{vm:y.mo}:{},vc:y.vc||(h&&h.vc)||A().vc});G.act().re()}}
 lay=devLay({kinds:()=>DAK[A().src],multi:()=>DAMULTI.has(A().src)&&A().multi,max:DPMAX,sel:()=>A().sel,why:x=>daWhy(x,A().src),pick:ids=>{const c=G.act(),S=c.S;S.sel=ids.slice(0,DAMULTI.has(S.src)&&S.multi?DPMAX:1);S.cleared=!S.sel.length;const h=idx[S.sel[0]];if(S.src==='vc'&&h&&h.vc){S.vc=h.vc;S.vals={...S.vals,host:h.mo}}c.sync?c.sync():c.re()}});
 lay.dropTo&&lay.dropTo(G,{kinds:['mgr','edge','host'],kindWhy:'Device API reads NSX Managers, Edges and ESXi hosts (for vCenter, drag a host of that vCenter)',adapt:(x,c)=>{const S=c.S,want=x.kind==='mgr'?'nsx':x.kind==='edge'?'edge':S.src==='vc'?'vc':'esx';if(S.src!==want){Object.assign(S,{src:want,sel:[],multi:false,cleared:0,item:null,path:'',vals:{},tab:'cur'});ls('da:src',want);c.re();X.redraw()}}});
 lay.sec.replaceChildren(typeof toolHead==='function'?toolHead('devapi'):'',$('div',{class:'row pgtop'},G.bar,$('span',{class:'mut pgk'},'Ctrl+1–4 moves between panes'),$('span',{class:'grow'}),lay.qf),G.el)}
function daPane(S,c,X){const ok=c.live(),sw=daSw(S.src,k=>{Object.assign(S,{src:k,sel:[],multi:false,cleared:0,item:null,path:'',vals:{},tab:'cur'});ls('da:src',k);c.re();X.redraw()});
 if(!DA){c.body.append(sw,load('Loading',1));api('/api/devapi/cat').then(r=>{DA=r;if(ok()){c.re();c.isAct()&&X.redraw()}}).catch(e=>ok()&&c.body.replaceChildren(sw,err(e)));return}
 const src=S.src,K=DAK[src][0],D=K==='mgr'?(tree.mgr||[]):K==='edge'?tree.edges:tree.hosts,VC=DA.devs.vc||[];
 if(src==='vc'){if(!VC.length)return c.body.append(sw,err(Error('No vCenter is registered. Add one in Administration › Integrations.')));if(!S.vc||!VC.some(v=>v.id==='vc:'+S.vc))S.vc=VC[0].id.slice(3)}
 if(src==='esx'&&!VC.length)return c.body.append(sw,err(Error('ESXi properties are read through vCenter. Add the vCenter in Administration › Integrations.')));
 if(src==='edge'&&!D.length)return c.body.append(sw,err(Error('The inventory has no Edges. Sync the inventory or check the NSX integration.')));
 S.sel=S.sel.filter(i=>D.some(x=>x.id===i));if(!(DAMULTI.has(src)&&S.multi))S.sel=S.sel.slice(0,1);
 if(!S.sel.length&&!S.cleared&&src!=='vc'){const F=typeof fdev==='function'?fdev(K):[],y=F.find(e=>D.includes(e)&&!daWhy(e,src))||D.find(x=>!x.error&&!daWhy(x,src))||D.find(x=>!daWhy(x,src));if(y)S.sel=[y.id]}
 const L=DA.cat.filter(z=>z.src===src),auto=DA.auto[src],Z=()=>S.sel.map(i=>idx[i]||dvX(i)).filter(Boolean),
  devs=()=>src==='vc'?['vc:'+S.vc]:src==='nsx'?(S.sel.length?S.sel.slice(0,1):[(DA.devs.nsx[0]||{}).id].filter(Boolean)):S.sel.slice(),
  devName=id=>src==='vc'?((VC.find(v=>v.id===id)||{}).name||id):(dvX(id)||{}).name||((DA.devs.nsx.find(v=>v.id===id)||{}).name)||id,
  mode=DAMULTI.has(src)?$('div',{class:'seg dcmode',role:'group','aria-label':'Run on'},[[0,'One device','Run on one device'],[1,'Several devices',`Run the same API on up to ${DPMAX} devices, ${DAPAR} at a time`]].map(([v,t,d])=>$('button',{type:'button',class:!!S.multi===!!v?'on':'',title:d,'aria-pressed':String(!!S.multi===!!v),onclick:()=>{if(!!S.multi===!!v)return;S.multi=!!v;if(!v)S.sel=S.sel.slice(0,1);c.re();X.redraw()}},t))):null,
  tabs=$('div',{class:'seg datab',role:'tablist','aria-label':'API list'}),q=$('input',{'data-noenter':true,placeholder:'Filter the list',value:S.q||'',style:'width:100%;margin:10px 0 4px',oninput:()=>{S.q=q.value;drawL()}}),list=$('div',{class:'dcl dal'}),
  cc=$('input',{class:'mono',spellcheck:'false',autocomplete:'off',style:'width:100%','aria-label':'API path',value:S.path||'',placeholder:'Pick an API from the list, or type a path such as /api/v1/cluster/status'}),
  b=$('button',{class:'p',disabled:!can('operator','devcmd')},'Run'),pf=$('div',{class:'row dapf'}),qh=$('div',{class:'daqh'}),gw=$('div',{class:'dcgw'}),st=$('span',{class:'mut'}),out=$('div',{class:'daout'}),ds=$('p',{class:'mut',style:'margin:8px 0 0'},S.desc||T(DASRC.find(z=>z[0]===src)[2])+'. '+T('Only GET requests are sent.'));
 let busy=false,stopR=false;
 // 머리 칩: 선택한 장비(vCenter는 등록한 vCenter 고르기)
 const chips=()=>{if(src==='vc'){const s_=$('select',{'aria-label':'vCenter',onchange:()=>{S.vc=s_.value.slice(3);DAV.clear();c.sync()}},VC.map(v=>$('option',{value:v.id,selected:v.id==='vc:'+S.vc},`${v.name}${v.ver?' · '+v.ver:''}`)));c.chips($('span',{class:'chip dvch'},$('u',{class:'dt ok'}),$('small',{class:'mut'},'vCenter'),VC.length>1?s_:$('b',(VC.find(v=>v.id==='vc:'+S.vc)||{}).name||'')));return}
  if(src==='nsx'&&!S.sel.length){const n=DA.devs.nsx[0];c.chips(n?$('span',{class:'chip dvch'},$('u',{class:'dt ok'}),$('small',{class:'mut'},'NSX Manager'),$('b',n.name)):$('span',{class:'mut dvnone'},'Select a device in the tree on the left, or drag it onto this pane'));return}
  c.chips(...dvChips(S.sel,x=>daWhy(x,src),DAMULTI.has(src)&&S.multi?id=>{S.sel=S.sel.filter(i=>i!==id);S.cleared=!S.sel.length;c.sync();c.isAct()&&X.redraw()}:null))};
 const note=()=>src==='nsx'?$('p',{class:'mut',style:'margin:6px 0 0'},'Calls go to the NSX Manager cluster address. /api/v1/node/… answers for the manager node that received the call; use One manager node status for a specific node.'):src==='esx'?$('p',{class:'mut',style:'margin:6px 0 0'},'ESXi has no general REST API. Host properties are read from vCenter with the vSphere API, so lockdown mode and host passwords do not matter.'):null;
 // 목록: 고른 API · 전체 GET API(장비 명세)
 const drawT=()=>tabs.replaceChildren(...[['cur','Curated',`${L.length}`],['all','All GET APIs',DAS.get(src+'|'+devs()[0])?String(DAS.get(src+'|'+devs()[0]).rows.length):'']].map(([k,t,n])=>$('button',{type:'button',role:'tab',class:S.tab===k?'on':'','aria-selected':String(S.tab===k),onclick:()=>{S.tab=k;drawT();drawL()}},t,n?$('small',{class:'mut'},' '+Number(n).toLocaleString()):null)));
 const pickC=z=>{S.item={k:'c',id:z.id};S.path=cc.value=z.path;S.desc=T(z.d);ds.textContent=S.desc;qh.replaceChildren();params();drawL();gate();cc.focus()};
 const pickS=(z,sp)=>{if(z.deny){toast(T('Blocked')+': '+T(z.deny));return}S.item={k:'s',p:z.p};S.path=cc.value=z.p;S.desc=z.s+(z.dep?' ('+T('deprecated')+')':'');ds.textContent=S.desc;qh.replaceChildren(...(z.q&&z.q.length?[$('span',{class:'mut'},'Query parameters'),...z.q.map(n=>$('button',{type:'button',class:'chip daq',title:T('Add to the path'),onclick:()=>{const v=cc.value;if(new RegExp('[?&]'+n.replace(/[.*+?^${}()|[\]\\]/g,'\\$&')+'=').test(v))return;cc.value=v+(v.includes('?')?'&':'?')+n+'=';S.path=cc.value;cc.focus()}},n))]:[]));params();drawL();gate();cc.focus()};
 const drawCur=v=>{const G_=new Map();L.filter(z=>!v||(z.path+' '+T(z.t)+' '+T(z.d)+' '+T(z.grp)).toLowerCase().includes(v)).forEach(z=>{G_.has(z.grp)||G_.set(z.grp,[]);G_.get(z.grp).push(z)});list.replaceChildren(...[...G_].map(([n,a])=>$('div',$('h3',{class:'dch'},n),...a.map(z=>$('button',{type:'button',class:'dci'+(S.item&&S.item.k==='c'&&S.item.id===z.id?' on':''),title:T(z.d)+'\nGET '+z.path,onclick:()=>pickC(z)},$('b',z.t),$('code',z.path.replace(/^\/vim25\/HostSystem\/\{host\}\?props=/,'HostSystem · ')))))),G_.size?'':$('p',{class:'mut'},'No items found'))};
 const specRow=z=>$('button',{type:'button',class:'dci'+(z.deny?' dis':'')+(S.item&&S.item.k==='s'&&S.item.p===z.p?' on':''),title:(z.deny?T('Blocked')+': '+T(z.deny)+'\n':'')+z.s+'\nGET '+z.p,onclick:()=>pickS(z)},$('b',z.s||z.p,z.dep?$('small',{class:'dcnsx',title:'Deprecated in this version'},'DEP'):null,z.deny?$('small',{class:'dcnsx dablk',title:T(z.deny)},'BLOCKED'):null),$('code',z.p));
 const drawAll=v=>{const k=src+'|'+devs()[0],sp=DAS.get(k);
  if(!sp){if(!devs()[0]){list.replaceChildren($('p',{class:'mut'},'Select a device in the tree on the left, or drag it onto this pane'));return}list.replaceChildren(load('Reading the API list from the device',1));api('/api/devapi/spec?src='+enc(src)+'&dev='+enc(devs()[0])).then(r=>{DAS.set(k,r);if(ok()&&S.tab==='all'){drawT();drawL()}}).catch(e=>ok()&&list.replaceChildren(err(e)));return}
  const hd=$('p',{class:'mut dasrcn'},T(sp.from)+(sp.ver?' · '+sp.ver:'')+' · '+T(`${sp.rows.length} GET APIs`));
  if(v){const W=v.split(/\s+/).filter(Boolean),hit=sp.rows.filter(z=>{const h=(z.p+' '+z.s+' '+z.t).toLowerCase();return W.every(w=>h.includes(w))});const G_=new Map();hit.slice(0,400).forEach(z=>{G_.has(z.t)||G_.set(z.t,[]);G_.get(z.t).push(z)});list.replaceChildren(hd,...[...G_].map(([n,a])=>$('div',$('h3',{class:'dch'},n),...a.map(specRow))),hit.length>400?$('p',{class:'mut'},T(`Showing 400 of ${hit.length}. Add words to narrow the list.`)):hit.length?'':$('p',{class:'mut'},'No items found'));return}
  // 분류 나무(첫 두 단계): 펼칠 때 그린다
  const T1=new Map();sp.rows.forEach(z=>{const p=z.t.split(' › '),a=p[0]||'Other',b_=p.slice(1).join(' › ')||'';T1.has(a)||T1.set(a,new Map());const m=T1.get(a);m.has(b_)||m.set(b_,[]);m.get(b_).push(z)});
  list.replaceChildren(hd,...[...T1].sort((x,y)=>x[0].localeCompare(y[0])).map(([a,m])=>{const n=[...m.values()].reduce((s,l)=>s+l.length,0),d=$('details',{class:'datr'},$('summary',$('b',a),$('small',{class:'mut'},' '+n)));let done=false;d.ontoggle=()=>{if(!d.open||done)return;done=true;d.append(...[...m].sort((x,y)=>x[0].localeCompare(y[0])).map(([b_,l])=>{if(!b_)return $('div',{class:'datrl'},...l.map(specRow));const e=$('details',{class:'datr datr2'},$('summary',b_,$('small',{class:'mut'},' '+l.length)));let dn=false;e.ontoggle=()=>{if(e.open&&!dn){dn=true;e.append($('div',{class:'datrl'},...l.map(specRow)))}};return e}))};return d}))};
 const drawL=()=>{const v=q.value.trim().toLowerCase();if(S.tab==='all')drawAll(v);else drawCur(v)};
 // { } 값 채우기: 장비가 정하는 값은 자동, 나머지는 인벤토리 목록(명세 인자는 이름으로 맞추고, 없으면 직접 입력)
 const phs=()=>[...new Set([...cc.value.matchAll(/\{([A-Za-z0-9_-]+)\}/g)].map(m=>m[1]))];
 async function params(){const ph=phs();pf.replaceChildren();gate();if(!ph.length)return;const id=devs()[0];if(!id)return;const multi=devs().length>1;
  for(const p of ph){if(p===auto||p==='epath'&&src==='edge'){pf.append($('span',{class:'chip daauto',title:T('Filled from the selected device')},$('small',{class:'mut'},'{'+p+'}'),' ',T(p==='epath'?'This Edge (found automatically)':multi?'Each selected device':'The selected device')));continue}
   const mp=DA.params[p]?[p]:DAMAP[p]||null,ty=mp&&mp[0],lab=DA.params[p]||(ty?DA.params[ty]+' ('+p+')':p);
   if(multi&&DAOWN.has(ty||p)){pf.append($('div',{class:'bar info',style:'flex:1 1 100%'},$('span',T(`${lab} differs on each device. Select one device to choose it.`))));continue}
   const inp=$('input',{class:'mono',spellcheck:'false',autocomplete:'off',value:S.vals[p]||'','aria-label':lab,placeholder:T('Type a value'),oninput:()=>{S.vals[p]=inp.value.trim();gate()}}),sel=$('select',{'aria-label':lab,onchange:()=>{if(sel.value){S.vals[p]=inp.value=sel.value;gate()}}},$('option',{value:''},'Choose'));
   const f=$('label',{class:'f dapar'},lab,ty?sel:null,inp);pf.append(f);
   if(ty){const k=src+'|'+id+'|'+ty;let o=DAV.get(k);if(!o){sel.disabled=true;sel.firstChild.textContent=T('Reading values');try{o=(await api(`/api/devapi/args?src=${enc(src)}&dev=${enc(id)}&p=${enc(ty)}`)).values;DAV.set(k,o)}catch(e){o=[];if(ok())f.append($('small',{class:'t-bad'},e.message))}if(!ok()||!f.isConnected)return;sel.disabled=false;sel.firstChild.textContent=T(o.length?'Choose':'No values found. Type the value')}
    const val=v=>mp[1]==='last'?String(v).split('/').pop():v;o.forEach(([v,n])=>sel.append($('option',{value:val(v),selected:S.vals[p]===val(v)},n&&n!==v?`${n} · ${val(v)}`:val(v))));if(!S.vals[p]&&o.length===1){S.vals[p]=inp.value=val(o[0][0]);sel.value=S.vals[p]}}}
  gate()}
 const gate=()=>{const Z_=devs(),ph=phs().filter(p=>p!==auto&&!(p==='epath'&&src==='edge'));let why='';
  if(!Z_.length)why=T('Select a device in the tree on the left, or drag it onto this pane');else if(!cc.value.trim())why='';else if(ph.some(p=>!S.vals[p]))why=T('Choose a value for each { } field below the path');else if(Z_.length>1&&ph.some(p=>DAOWN.has((DAMAP[p]||[p])[0])))why=T('Select one device to fill in the value marked with { }');
  b.disabled=!can('operator','devcmd')||busy||!!why||!cc.value.trim();b.dataset.why=why;gw.replaceChildren(...(why&&Z_.length&&cc.value.trim()?[$('div',{class:'bar warn'},$('span',why))]:[]))};
 const valsFor=()=>{const o={};phs().forEach(p=>{if(S.vals[p]!=null&&S.vals[p]!=='')o[p]=S.vals[p]});return o};
 async function call1(dev,cursor){return api('/api/devapi/run',{src,dev,path:cc.value.trim(),vals:valsFor(),cursor:cursor||''})}
 async function runOne(dev){let page=1;const nm=devName(dev);
  const show=(r,cursor)=>{out.replaceChildren(daView(r,nm,{page,vw:S.vw,onvw:v=>S.vw=v,more:r.next?async()=>{st.className='mut';st.textContent=T('Reading the next page');try{const z=await call1(dev,r.next);if(!ok())return;page++;show(z);st.textContent=''}catch(e){if(ok()){st.className='t-bad';st.textContent=e.message}}}:null}))};
  try{const r=await call1(dev);if(!ok())return;show(r);st.className='mut';st.textContent=`${nm}`;dpRecAdd&&src!=='vc'&&src!=='nsx'&&dpRecAdd(K,[dev])}catch(e){if(!ok())return;out.replaceChildren();st.className='t-bad';st.textContent=e.message}}
 // 여러 장비: 같은 API를 장비마다 한 번(동시 4개), 장비마다 접을 수 있는 결과
 async function runMany(Z_){const R=Z_.map(d=>({d,st:'wait'})),sm=$('b'),sb=$('button',{class:'s',onclick:()=>{stopR=true;sb.disabled=true}},'Stop'),ex=v_=>$('button',{class:'s',onclick:()=>R.forEach(r=>r.el.open=v_)},v_?'Expand all':'Collapse all'),
   da=$('button',{class:'s',hidden:true,onclick:()=>daSave(JSON.stringify(Object.fromEntries(R.map(r=>[devName(r.d),r.st==='ok'?r.r.json??r.r.text:{error:r.err||'Not run'}])),null,2),`${daSlug(cc.value)}-${R.length}-devices.json`)},'Download all (JSON)'),
   dc=$('button',{class:'s',hidden:true,onclick:()=>{const rows=[];R.forEach(r=>{if(r.st!=='ok'||r.r.json===undefined)return;const{rows:L_}=daList(r.r.json);(L_||[r.r.json]).forEach(v=>rows.push({device:devName(r.d),...(daIsO(v)?daFlat(v):{value:v})}))});daSave(daCsv(rows),`${daSlug(cc.value)}-${R.length}-devices.csv`,'text/csv')}},'Download all (CSV)'),box=$('div',{class:'dcres'});
  const sec=r=>{const d=$('details',{class:'card dcr',open:Z_.length<=3}),bd=$('div',{class:'dcrb'});r.el=d;r.paint=()=>{const sc={wait:['off','Waiting'],run:['run','Running'],ok:[r.r&&r.r.status<300?'ok':'bad','Done'],bad:['bad','Failed'],skip:['off','Not run']}[r.st];d.replaceChildren($('summary',$('u',{class:'dt '+sc[0]}),$('b',devName(r.d)),$('span',{class:'grow'}),$('span',{class:r.st==='bad'?'t-bad':'mut'},T(sc[1])+(r.r?` · HTTP ${r.r.status} · ${r.r.ms} ms`:''))),bd);
    if(r.st==='ok')bd.replaceChildren(daView(r.r,devName(r.d),{vw:S.vw,onvw:v=>S.vw=v}));else if(r.st==='bad')bd.replaceChildren($('p',{class:'t-bad',style:'margin:0 0 8px'},r.err));else bd.replaceChildren($('p',{class:'mut',style:'margin:0'},r.st==='skip'?'Stopped before this device was run.':r.st==='run'?'Running':'Waiting for a free slot'))};r.paint();return d};
  const sum=()=>{const dn=R.filter(r=>r.st==='ok'||r.st==='bad').length,f=R.filter(r=>r.st==='bad'||r.st==='ok'&&r.r.status>=300).length;sm.textContent=f?T(`${dn} of ${R.length} done, ${f} failed`):T(`${dn} of ${R.length} done`)};
  out.replaceChildren($('div',{class:'row dcsum'},sm,$('span',{class:'mut'},'GET '+cc.value.trim()),$('span',{class:'grow'}),sb,ex(true),ex(false),da,dc),box);box.replaceChildren(...R.map(sec));sum();let i=0;
  const work=async()=>{while(i<R.length&&!stopR&&ok()){const r=R[i++];r.st='run';r.paint();try{r.r=await call1(r.d);r.st='ok'}catch(e){r.st='bad';r.err=e.message;r.el.open=true}if(!ok())return;r.paint();sum()}};
  await Promise.all(Array.from({length:Math.min(DAPAR,R.length)},work));if(!ok())return;R.filter(r=>r.st==='wait').forEach(r=>{r.st='skip';r.paint()});sb.hidden=true;da.hidden=dc.hidden=false;sum();st.textContent=''}
 async function run(){const v=cc.value.trim(),Z_=devs();if(!v){st.className='t-bad';st.textContent=T('Pick an API from the list or type a path');return}gate();if(b.disabled){st.className='t-bad';st.textContent=b.dataset.why||'';return}
  busy=true;stopR=false;b.disabled=true;st.className='mut';st.textContent=T('Running');out.replaceChildren();S.path=v;
  try{if(Z_.length>1)await runMany(Z_);else await runOne(Z_[0])}finally{busy=false;if(ok())gate()}}
 cc.addEventListener('input',()=>{S.path=cc.value;S.item=null;params()});c.on(()=>{stopR=true});
 let first=true;c.sync=()=>{if(!first&&S.tab==='all')drawT();first=false;chips();drawT();drawL();params();gate()};
 c.body.append(sw,$('div',{class:'dcg'},$('div',{class:'card dcpk'},mode?$('div',{class:'row',style:'gap:8px;margin-bottom:8px'},$('span',{class:'mut'},'Run on'),mode):null,tabs,q,list),
  $('div',{class:'card',style:'min-width:0'},$('form',{class:'row',onsubmit:e=>{e.preventDefault();run()}},$('span',{class:'b info dam'},'GET'),$('span',{style:'flex:1;min-width:240px'},cc),b),ds,note(),pf,qh,gw,$('p',st),out)));c.sync()}
// 이 화면 전용 모양(app.css는 건드리지 않는다): VCF Operations 체계 — 옅은 테두리 · 촘촘한 표 · 회색 보조 글자
(()=>{const st=document.createElement('style');st.textContent=`
.dam{font-family:var(--mono,monospace);font-weight:700;letter-spacing:.04em;align-self:center}
.datab{margin:0 0 2px}.datab button small{font-weight:400}
.dal .datr>summary{cursor:pointer;padding:5px 6px;border-radius:4px;list-style:none}.dal .datr>summary::-webkit-details-marker{display:none}
.dal .datr>summary::before{content:'›';display:inline-block;width:12px;color:var(--mut);transition:transform .15s}.dal .datr[open]>summary::before{transform:rotate(90deg)}
.dal .datr>summary:hover{background:var(--soft)}.dal .datr2{margin-left:12px;font-size:13px}.dal .datrl{margin-left:12px}
.dasrcn{font-size:12px;margin:4px 0 6px}.dablk{color:var(--bad)!important;border-color:var(--bad)!important}
.dapf{flex-wrap:wrap;gap:10px;margin-top:8px}.dapar{min-width:240px;flex:1}.dapar select{margin-bottom:4px}.daauto{align-self:flex-end}
.daqh:not(:empty){display:flex;flex-wrap:wrap;gap:6px;align-items:center;margin-top:8px}.daq{cursor:pointer;font-family:var(--mono,monospace);font-size:11.5px}
.daout{margin-top:10px}.daview{min-width:0}.dahd{gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:6px}
.dapath{font-family:var(--mono,monospace);font-size:12px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;margin-bottom:4px}
.dameta{font-size:12px;margin-bottom:6px}.dabody{overflow:auto;max-height:70vh}
.danest>summary{cursor:pointer;color:var(--ac);font-size:12.5px}.danest[open]{padding:4px 0 4px 8px;border-left:2px solid var(--line)}
.daj{font-family:var(--mono,monospace);font-size:12.5px;line-height:1.55;padding:8px 10px;border:1px solid var(--line);border-radius:3px;background:var(--card);overflow:auto}
.daj details>summary{cursor:pointer;list-style:none}.daj details>summary::-webkit-details-marker{display:none}
.daj details>summary::before{content:'▸';display:inline-block;width:12px;color:var(--mut)}.daj details[open]>summary::before{content:'▾'}
.daj details[open]>summary .dajn,.daj details[open]>summary .dajb:last-child{display:none}
.dajc{padding-left:16px;border-left:1px dotted var(--line);margin-left:5px}.dajl{padding-left:12px;white-space:pre-wrap;word-break:break-all}
.dajk{color:var(--ac)}.dajv.string{color:var(--ok)}.dajv.number{color:var(--warn)}.dajv.boolean,.dajv.n{color:var(--inf,var(--ac))}
.dajr{max-height:70vh}
.pgd:not(.pl1) .dal{max-height:280px;overflow:auto}.pgd:not(.pl1) .dabody{max-height:50vh}`;document.head.append(st)})();
// app.js보다 늦게 읽혀(defer) 이미 이 화면이 열려 있으면 다시 그린다
try{if(typeof page!=='undefined'&&page==='devapi'&&typeof tree!=='undefined'&&tree&&typeof render==='function')render()}catch{}
