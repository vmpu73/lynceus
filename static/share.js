'use strict';
// 링크로 나누기: 경로 진단 입력 링크, 전후 비교 → 현황 점검 대상 채우기.
// 링크는 입력란만 채운다. 진단 · 점검은 사람이 단추를 눌러야 실행한다(링크만으로 장비를 읽지 않는다).
// 주소에는 # 뒤 해시만 쓰고 자격 정보 · 세션 값은 넣지 않는다. 순수 함수는 node 로 시험한다(tests/qa/test_wed_scope.py).
(()=>{
const KEYS=['src','dst','port','proto'];
// 주소(IP · 이름)와 포트만 통과시킨다: 다른 키 · 이상한 글자는 버린다
const okAddr=v=>/^[A-Za-z0-9][A-Za-z0-9.:_\-]{0,252}$/.test(v),okPort=v=>/^\d{1,5}(-\d{1,5})?$/.test(v)&&+String(v).split('-')[0]<=65535;
// diagParts: 링크 해시와 링크에 넣지 못한 값({키: 값}) — 넣지 못한 값을 조용히 버리지 않고 화면이 알린다(WED-11)
function diagParts(q){q=q||{};const o=new URLSearchParams(),bad={};
 for(const k of KEYS){const v=String(q[k]==null?'':q[k]).trim();if(!v)continue;
  if((k==='src'||k==='dst')&&!okAddr(v)){bad[k]=v;continue}if(k==='port'&&!okPort(v)){bad[k]=v;continue}if(k==='proto'&&!['tcp','udp','icmp'].includes(v.toLowerCase())){bad[k]=v;continue}
  o.set(k,k==='proto'?v.toLowerCase():v)}
 if(!o.get('src')||!o.get('dst'))return{h:'',bad};
 if(o.get('proto')==='icmp')o.delete('port');
 return{h:'#diag?'+o.toString(),bad}}
function diagHash(q){return diagParts(q).h}
function diagLink(q,base){const h=diagHash(q);return h?String(base||'').replace(/#.*$/,'')+h:''}
// 전후 비교의 두 상태가 읽은 장비 → 현황 점검 대상(Edge 20 · 호스트 40 까지, 현황 점검 화면의 한도와 같다)
function hcPick(ids,idx,lim){lim=lim||{edge:20,host:40};const out=[],skip={missing:0,over:0,other:0},n={edge:0,host:0};
 for(const i of [...new Set(ids||[])]){const x=idx&&idx[i];if(!x){skip.missing++;continue}if(!(x.kind in n)){skip.other++;continue}if(n[x.kind]>=lim[x.kind]){skip.over++;continue}n[x.kind]++;out.push(i)}
 return{ids:out,skip,n}}
async function copy(t){try{await navigator.clipboard.writeText(t);return true}catch{return false}}
const BADN={src:'Source',dst:'Destination',port:'Port',proto:'Protocol'};
const badMsg=b=>Object.keys(b).map(k=>`${T(BADN[k])} '${b[k].slice(0,60)}'`).join(', ');
async function copyDiag(q){const P=diagParts(q),L=P.h?String(location.origin+location.pathname)+(window.LWorld?LWorld.link(P.h):P.h):'';
 if(!L){const a=['src','dst'].filter(k=>P.bad[k]);toast(a.length?`${T('These values cannot be put in a link')}: ${badMsg(Object.fromEntries(a.map(k=>[k,P.bad[k]])))}. ${T('Use an IP address or a name without spaces.')}`:T('Enter the Source IP and the Destination IP first.'));return ''}
 const lost=Object.keys(P.bad).length?` ${T('Not in the link')}: ${badMsg(P.bad)}. ${T('Use a port from 1 to 65535 and TCP, UDP or ICMP.')}`:'';
 if(await copy(L))(lost?toast:toastOk)(T('Link copied. It fills in the addresses only; the diagnosis runs when someone selects Run diagnosis.')+lost);else toast(L);return L}
const api_={diagHash,diagParts,diagLink,hcPick,copyDiag};
if(typeof window!=='undefined')window.LShare=api_;
if(typeof module!=='undefined')module.exports=api_;
})();
