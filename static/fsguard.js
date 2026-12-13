// 장비 디스크 보호(fsguard, 1.0.0.1): 장비 파티션 사용률이 한도에 닿아 작업을 시작하지 않았거나 중지했거나(터미널은) 경고한 일이 있으면
// 화면 아래에 사라지지 않는 경고 띠를 띄운다. 닫기(Dismiss)는 이 브라우저에서 그 건만 숨긴다. 서버: GET /api/fsguard(app/fsguard.py Guard.state)
(()=>{let E=null,seen=new Set(),last=[];try{seen=new Set(JSON.parse(localStorage.getItem('fsgSeen')||'[]'))}catch{}
 const save=()=>{try{localStorage.setItem('fsgSeen',JSON.stringify([...seen].slice(-100)))}catch{}};
 const draw=L=>{last=L;const N=L.filter(e=>!seen.has(e.id)&&Date.now()/1e3-e.t<3600);if(!N.length){if(E){E.remove();E=null}return}
  if(!E||!E.isConnected){E=$('div',{class:'bar bad fsgb',role:'alert',style:'position:fixed;left:50%;transform:translateX(-50%);bottom:64px;z-index:70;max-width:min(980px,calc(100vw - 32px));margin:0;box-shadow:0 4px 14px rgba(0,0,0,.35);border-radius:4px'});document.body.append(E)}
  const e=N[N.length-1],more=N.length>1?` (+${N.length-1})`:'';
  E.replaceChildren($('span',`${T('Device disk guard')}: ${T(e.msg)}${more}`),$('button',{class:'s',onclick:()=>go('act')},'Open Running Tasks'),$('button',{class:'s',onclick:()=>{N.forEach(z=>seen.add(z.id));save();draw(last)}},'Dismiss'))};
 const poll=async()=>{if(document.hidden||typeof me==='undefined'||!me)return;try{const r=await api('/api/fsguard');draw(r.events||[])}catch{}};
 setInterval(poll,10000);setTimeout(poll,2000)})();
