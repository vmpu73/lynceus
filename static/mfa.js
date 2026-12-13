/* 2단계 인증(TOTP, RFC 6238) 등록 · 해제. 관리자 역할은 보안 정책(mfa_admin)이 켜져 있으면 로그인 직후 이 화면만 쓸 수 있다(forced).
   인증 앱(Google Authenticator · Microsoft Authenticator · FreeOTP 등)에 키를 직접 입력하거나 otpauth 주소를 쓴다 */
(function(){
  const grp=s=>s.replace(/(.{4})/g,'$1 ').trim();
  async function setup(forced){
    let st={on:false,required:forced};try{st=await api('/api/mfa')}catch{}
    const m=$('p',{class:'t-bad',role:'alert'}),code=$('input',{inputmode:'numeric',autocomplete:'one-time-code',maxlength:7,placeholder:'123456'});
    const body=$('div',{class:'form'});let done=()=>{};
    const begin=async()=>{m.textContent='';let k;try{k=await api('/api/mfa',{do:'begin'})}catch(x){return m.textContent=x.message}
      const key=$('code',{class:'mfa-key',style:'font-size:18px;letter-spacing:.08em;user-select:all'},grp(k.secret));
      const uri=$('code',{style:'word-break:break-all;user-select:all;font-size:12px'},k.uri);
      body.replaceChildren(
        $('p',{class:'lead'},T('1. Open an authenticator app on your phone (Google Authenticator, Microsoft Authenticator, FreeOTP or similar) and add an account by entering this key manually. Type: time based, 6 digits, 30 seconds.')),
        $('label',{class:'f'},'Key',key),
        $('details',$('summary','otpauth address (for apps and password managers that accept it)'),uri),
        $('p',{class:'lead'},T('2. Enter the 6-digit code the app shows now.')),
        $('label',{class:'f'},'Verification code',code),
        $('p',{class:'muted'},T('Keep the key private. If the phone is lost, an administrator resets two-step verification for your account.')),
        $('button',{class:'p',type:'submit'},'Turn on'),m);
      code.focus()};
    const confirm=async e=>{e&&e.preventDefault();m.textContent='';try{await api('/api/mfa',{do:'confirm',code:code.value});toastOk('Two-step verification is on');done()}catch(x){m.textContent=x.message;code.value='';code.focus()}};
    const off=async()=>{m.textContent='';try{await api('/api/mfa',{do:'off',code:code.value});toastOk('Two-step verification is off');done()}catch(x){m.textContent=x.message}};
    const intro=$('p',{class:'lead'},forced?T('The security policy requires two-step verification for administrators. Set it up to continue. From the next login, Lynceus asks for the code from your authenticator app after the password.'):T('After the password, Lynceus also asks for a 6-digit code from an authenticator app on your phone. A stolen password alone is then not enough to log in.'));
    if(st.on&&!forced){body.replaceChildren($('p',{class:'t-ok'},T('Two-step verification is on for your account.')),st.required?$('p',{class:'muted'},T('Your role requires it, so it cannot be turned off. An administrator can reset it if the phone is lost.')):$('div',$('label',{class:'f'},'Current code (to turn it off)',code),$('button',{class:'s',type:'button',onclick:off},'Turn off')),m)}
    else body.replaceChildren($('button',{class:'p',type:'button',onclick:begin},'Start setup'),m);
    const form=$('form',{class:forced?'login solo':'',onsubmit:confirm,...(forced?{'data-mfa':'1'}:{})},forced?$('h1','Set Up Two-step Verification'):null,intro,body);
    if(forced){done=()=>boot();root.replaceChildren(form)}
    else{const D=modal('Two-step Verification',form);D.style.width='min(640px,94vw)';done=()=>D.close()}
  }
  window.mfaSetup=setup;
})();
