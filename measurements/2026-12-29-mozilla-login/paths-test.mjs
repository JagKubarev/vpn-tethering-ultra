import fs from 'fs';import {webcrypto} from 'crypto';import vm from 'vm';import assert from 'assert';
let s=fs.readFileSync('app/src/main/java/io/github/jagkubarev/vpntether/LoginActivity.java','utf8');
s=s.slice(s.indexOf('web.evaluateJavascript("(function(n,T)'));s=s.slice(0,s.indexOf('+ nonce +')).replace(/^\s*\/\/.*$/mg,'').replaceAll('" + HOST + "','accounts.firefox.com').replaceAll('" + CLIENT + "','X');
const src=[...s.matchAll(/"((?:[^"\\]|\\.)*)"/g)].map(m=>JSON.parse('"'+m[1]+'"')).join('');
const U='a'.repeat(32),T='a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf',ID='c0a29dcf46174973da1378696e4c82ae10f723cf4f4d9f75e39f4ae3851595ab',A='https://api.accounts.firefox.com/v1';
const J=(o,c=200)=>new Response(JSON.stringify(o),{status:c}),H=()=>new Response('<html>',{status:406});
const st=(v,aal=true)=>()=>J({details:{verified:v,sessionVerificationMeetsMinimumAAL:aal}});
async function run(name,want,steps,status,{evt,tok='',step=5000}={}){
 const log=[];let now=1e12,sess=tok?1:0,done=false,tick,L={},auth,asks=0;const q=steps.map(x=>x[1]);
 const g={location:{host:'accounts.firefox.com'},crypto:webcrypto,TextEncoder,Uint8Array,Array,Date:{now:()=>now},JSON,String,CustomEvent:class{},setTimeout,setInterval:f=>{tick=f},addEventListener:(n,f)=>L[n]=f,dispatchEvent(){},
 vtlogin:{login:(n,u,t,ok)=>{if(!/^[0-9a-f]{32}$/.test(u))return;sess=1;log.push('login:'+ok);if(ok)done=true},verified:()=>{log.push('verified');if(sess)done=true},refused:(n,c,e)=>log.push('refused'+c),failed:(n,p,c,e)=>log.push(p+':'+c+'/'+e)},
 fetch:async(u,o)=>{if(String(u).endsWith('/session/status')){asks++;auth=o.headers.authorization;return status()}return q.shift()()}};
 g.window=g;vm.createContext(g);vm.runInContext(src+"N','"+tok+"')",g);
 const w=()=>new Promise(z=>setTimeout(z,15));
 for(const [p] of steps){const r=await g.fetch(A+p);await r.text();await w()}
 if(evt){L.WebChannelMessageToChrome({detail:JSON.stringify({id:'account_updates',message:{command:'fxaccounts:login',data:{uid:U,sessionToken:T,verified:false}}})})}
 const before=done;for(let i=0;i<3;i++){tick();await w();now+=step}
 if(auth)assert.equal(auth,'Bearer fxs_'+ID);
 console.log(done===want?'OK  ':'FAIL',name,'| done',done,before?'(сразу)':'','| опросов',asks,'|',log.join(' '));if(done!==want)process.exitCode=1}
const S={uid:U,sessionToken:T},no=st(false),yes=st(true);
await run('без пароля: код верный',true,[['/account/passwordless/confirm_code',()=>J({...S,verified:true})],['/oauth/authorization',H]],no);
await run('без пароля: код неверный',false,[['/account/passwordless/confirm_code',()=>J({errno:105},400)]],yes);
await run('без пароля: 406 на код',false,[['/account/passwordless/confirm_code',H]],yes);
await run('без пароля + 2FA, 2FA не введена',false,[['/account/passwordless/confirm_code',()=>J({...S,verified:true,verificationMethod:'totp-2fa'})]],st(true,false));
await run('без пароля + 2FA введена, 406',true,[['/account/passwordless/confirm_code',()=>J({...S,verified:false,verificationMethod:'totp-2fa'})],['/session/verify/totp',()=>J({success:true})],['/oauth/authorization',H]],no);
await run('пароль: регистрация, кода ещё нет',false,[['/account/create',()=>J(S)]],no);
await run('пароль: регистрация, код, 406',true,[['/account/create',()=>J(S)],['/session/verify_code',()=>J({})],['/oauth/authorization',H]],no);
await run('пароль: подтвердил в другом месте',true,[['/account/create',()=>J(S)]],yes);
await run('вход сразу подтверждён',true,[['/account/login?keys=true',()=>J({...S,verified:true})]],no);
await run('вход: неверный пароль',false,[['/account/login',()=>J({errno:103},400)]],yes);
await run('вход + резервный код',true,[['/account/login',()=>J({...S,verified:false,verificationMethod:'totp-2fa'})],['/session/verify/recoveryCode',()=>J({remaining:3})],['/oauth/authorization',H]],no);
await run('SMS-код 2FA (опрос)',true,[['/account/login',()=>J({...S,verified:false,verificationMethod:'totp-2fa'})],['/recovery_phone/signin/confirm',()=>J({status:'success'})]],yes);
await run('сброс пароля',true,[['/account/reset',()=>J({...S,verified:true})]],no);
await run('passkey',true,[['/passkey/authentication/finish',()=>J({...S,verified:true})]],no);
await run('только событие страницы + опрос',true,[],yes,{evt:1});
await run('страница перезагрузилась',true,[],yes,{tok:T});
await run('опрос получает 406 — пауза',false,[['/account/create',()=>J(S)]],H);
let hung=0;await run('первый опрос завис, второй ответил',true,[['/account/create',()=>J(S)]],()=>hung++?yes():new Promise(()=>{}),{step:21000});
hung=0;await run('опрос завис, 20 с не прошло',false,[['/account/create',()=>J(S)]],()=>hung++?yes():new Promise(()=>{}),{step:5000});
