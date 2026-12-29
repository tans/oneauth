import {test} from 'node:test';
import assert from 'node:assert/strict';
import {runInNewContext} from 'node:vm';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createApp,safeTarget} from './server.mjs';
import {verifyIdentity} from './verify.mjs';
import {verifyBrowserIdentity} from './verify-browser.mjs';
const decode=s=>JSON.parse(Buffer.from(s,'base64url'));
const check=(token,pem,aud,iss,at=Math.floor(Date.now()/1000))=>verifyIdentity(token,{publicKey:pem,issuer:iss,callback:aud,now:at}).email;
test('zero config, verification, signed handoff and persisted audit',async()=>{
 const dir=mkdtempSync(join(tmpdir(),'oneauth-')),dbPath=join(dir,'db.sqlite'),sent=[];
 let A=createApp({dbPath,announce(){},deliver:async(c,e,code)=>sent.push({e,code})});
 const start=async()=>{await new Promise(resolve=>A.server.listen(0,'127.0.0.1',resolve));return 'http://127.0.0.1:'+A.server.address().port};
 let base=await start();
 const req=(p,o={})=>fetch(base+p,{...o,redirect:'manual'});const get=(p,cookie)=>req(p,{headers:cookie?{cookie}:{}});
 const post=(p,fields,cookie,origin=base)=>req(p,{method:'POST',headers:{origin,'content-type':'application/x-www-form-urlencoded',...(cookie?{cookie}:{})},body:new URLSearchParams(fields)});
 const take=r=>r.headers.get('set-cookie').split(';')[0];
 const close=async()=>{await new Promise(resolve=>A.server.close(resolve));A.db.close()};
 try{
  const home=await get('/');const homeText=await home.text();assert.equal(home.status,200);
  assert.match(homeText,/data-theme="light"/);assert.match(homeText,/href="\/assets\/daisyui\.css"/);assert.match(homeText,/href="\/assets\/oneauth\.css"/);assert.match(homeText,/btn btn-primary/);assert.match(homeText,/v0\.3\.0/);
  assert.match(home.headers.get('content-security-policy'),/style-src 'self'/);assert(!home.headers.get('content-security-policy').includes('unsafe-inline'));
  assert(!homeText.includes('<script'));assert(!homeText.includes('<style'));
  assert.match(homeText,/href="\/login"/);assert.match(homeText,/href="\/llms.txt"/);assert.match(homeText,/href="\/guide"/);
  assert.doesNotMatch(homeText,/href="\/admin|href="\/public-key|href="\/\.well-known|独立身份验证中心/);
  const humanGuide=await get('/guide');assert.equal(humanGuide.status,200);const humanGuideText=await humanGuide.text();
  assert.match(humanGuideText,/第三方接入指南/);assert.match(humanGuideText,/return_to/);assert.match(humanGuideText,/href="\/public-key.pem"/);assert.match(humanGuideText,/href="\/\.well-known\/jwks.json"/);assert.match(humanGuideText,/href="\/llms.txt"/);assert.doesNotMatch(humanGuideText,/href="\/admin|BEGIN PRIVATE KEY/);
  for(const p of ['/assets/daisyui.css','/assets/oneauth.css']){const css=await get(p);assert.equal(css.status,200);assert.match(css.headers.get('content-type'),/^text\/css/);assert((await css.text()).length>1000);}
  const daisy=await(await get('/assets/daisyui.css')).text();assert.match(daisy,/daisyUI 5\.7\.0/);assert.match(daisy,/\.btn-primary\{/);
  const custom=await(await get('/assets/oneauth.css')).text();assert.match(custom,/--color-primary:#176bff/);
  const login=await(await get('/login')).text();assert.match(login,/method="post" action="\/password\/login"/);assert.match(await(await get('/login?mode=otp')).text(),/method="post" action="\/otp"/);assert.match(login,/class="input input-sm" name="email"/);
  const pem=await(await get('/public-key.pem')).text();assert(pem.includes('PUBLIC KEY'));assert(!pem.includes('PRIVATE KEY'));
  assert.equal((await get('/.well-known/jwks.json')).status,200);
  const guide=await get('/llms.txt');assert.equal(guide.status,200);assert.match(guide.headers.get('content-type'),/^text\/plain/);const guideText=await guide.text();assert.match(guideText,/return_to/);assert.match(guideText,/publisher\/oneauth\.mjs/);assert.doesNotMatch(guideText,/BEGIN PRIVATE KEY/);
  assert.equal((await post('/otp',{email:'tester@example.test'})).status,503);
  assert.equal((await post('/admin/smtp',{host:'x',port:'465',from:'x@example.test'})).status,401);
  const adminForm=await(await get('/admin')).text();assert.match(adminForm,/name="password"/);assert.doesNotMatch(adminForm,/name="setup"/);
  assert.equal((await post('/admin/password',{password:'123456'})).status,401);
  const adminRes=await post('/admin/login',{password:'000000'});assert.equal(adminRes.status,303);const oldAdmin=take(adminRes);
  assert.equal((await post('/admin/password',{password:'abc'},oldAdmin)).status,400);
  const change=await post('/admin/password',{password:'123456'},oldAdmin);assert.equal(change.status,303);const admin=take(change);
  assert.equal((await post('/admin/login',{password:'000000'})).status,403);
  assert.equal((await post('/admin/smtp',{host:'x',port:'465',from:'x@example.test'},oldAdmin)).status,401);
  assert.equal((await post('/admin/login',{password:'123456'})).status,303);
  assert.equal((await post('/admin/smtp',{host:'mail.example.test',port:'465',from:'auth@example.test'},admin)).status,303);
  const dest='https://example.test/callback',dest2='https://another.example.test/callback?from=demo&state=a+b';
  assert.equal((await post('/issue',{return_to:dest})).status,401);
  assert.equal((await post('/otp',{email:'tester@example.test',return_to:dest},null,'https://evil.test')).status,403);
  const otp=await post('/otp',{email:'tester@example.test',return_to:dest});assert.equal(otp.status,200);const otpText=await otp.text();assert.match(otpText,/id="resend-otp" data-seconds="(?:5[0-9]|60)"/);assert.match(otpText,/src="\/assets\/otp.js"/);
  assert.match(otp.headers.get('content-security-policy'),/script-src 'self'/);
  const early=await post('/otp',{email:'tester@example.test',return_to:dest});assert.equal(early.status,429);assert.match(await early.text(),/resend-otp/);assert.equal(sent.length,1);
  const js=await get('/assets/otp.js');assert.equal(js.status,200);let millis=0,tick;const button={dataset:{seconds:'60'},form:{addEventListener(){}}};runInNewContext(await js.text(),{document:{getElementById:()=>button},performance:{now:()=>millis},setInterval:f=>{tick=f;return 1},clearInterval(){}});
  assert.equal(button.disabled,true);assert.match(button.textContent,/60/);millis=60000;tick();assert.equal(button.disabled,false);assert.equal(button.textContent,'重新发送验证码');
  const code=sent[0].code;assert.equal(sent[0].e,'tester@example.test');
  assert.equal((await post('/verify',{email:sent[0].e,code:code==='000000'?'111111':'000000',return_to:dest})).status,400);
  const vr=await post('/verify',{email:sent[0].e,code,return_to:dest});assert.equal(vr.status,303);const user=take(vr);
  assert.equal((await post('/verify',{email:sent[0].e,code,return_to:dest})).status,400);
  assert.match(await(await get('/login?return_to='+encodeURIComponent(dest),user)).text(),/example.test/);
  const handoff=await post('/issue',{return_to:dest},user);assert.equal(handoff.status,303);
  assert.equal(handoff.headers.get('referrer-policy'),'no-referrer');
  const to=new URL(handoff.headers.get('location'));assert.equal(to.origin,'https://example.test');assert.equal(to.hash,'');
  const token=to.searchParams.get('token');assert.equal(check(token,pem,dest,base),sent[0].e);
  assert.equal((await verifyBrowserIdentity(token,{publicKey:pem,issuer:base,callback:dest})).email,sent[0].e);
  assert.equal((await get('/public-key.pem')).headers.get('access-control-allow-origin'),'*');
  assert.equal((await get('/.well-known/jwks.json')).headers.get('access-control-allow-origin'),'*');
  assert.throws(()=>check(token,pem,dest2,base));assert.throws(()=>check(token,pem,dest,base,Math.floor(Date.now()/1000)+61));
  const parts=token.split('.');parts[1]=Buffer.from(JSON.stringify({...decode(parts[1]),email:'attacker@example.test'})).toString('base64url');assert.throws(()=>check(parts.join('.'),pem,dest,base));
  const h2=await post('/issue',{return_to:dest2},user);assert.equal(h2.status,303);const next=new URL(h2.headers.get('location'));
  assert.equal(next.searchParams.get('from'),'demo');assert.equal(next.searchParams.get('state'),'a b');const nextToken=next.searchParams.get('token');next.searchParams.delete('token');assert.equal(next.href,dest2);assert.equal(check(nextToken,pem,dest2,base),sent[0].e);
  await assert.rejects(verifyBrowserIdentity(nextToken,{publicKey:pem,issuer:base,callback:dest}));assert.throws(()=>safeTarget('https://example.test/?token=wrong'));
  assert.equal((await post('/issue',{return_to:'https://example.test/another-callback'},user)).status,303);
  const history=await(await get('/login',user)).text();assert.match(history,/我的应用/);assert.equal((history.match(/href="https:\/\/example.test\/"/g)||[]).length,1);assert.match(history,/href="https:\/\/another.example.test\/"/);assert.doesNotMatch(history,/token=|another-callback/);
  for(const [host,name,description,icon] of [
    ['team.minapp.xin','Multica','编程 Agent','multica'],
    ['skillhub.minapp.xin','jie-skills','安装 Agent 技能','jie-skills'],
    ['taibu.minapp.xin','太卜','八字排盘','taibu'],
    ['m.minapp.xin','MIAO','发布静态网页',null]
  ]){
    assert.equal((await post('/issue',{return_to:'https://'+host+'/sensitive-callback'},user)).status,303);
    const page=await get('/',user);
    assert.match(page.headers.get('content-security-policy'),/img-src 'self'/);
    const html=await page.text();
    const row=html.split('<li>').find(part=>part.startsWith('<a href="https://'+host+'/"'));
    assert(row?.includes(name));assert(row.includes(description));assert(row.includes('<time datetime='));
    if(icon){
      const path='/assets/app-icons/'+icon+'.png';
      assert(row.includes('<img src="'+path+'"'));
      const asset=await get(path);
      assert.equal(asset.status,200);assert.equal(asset.headers.get('content-type'),'image/png');
    }else assert(row.includes('app-mark-miao'));
    assert.doesNotMatch(html,/sensitive-callback/);
  }
  assert.equal((await post('/issue',{return_to:'https://team.minapp.xin:444/callback'},user)).status,303);
  const differentOrigin=(await(await get('/',user)).text()).split('<li>').find(part=>part.startsWith('<a href="https://team.minapp.xin:444/"'));
  assert(differentOrigin?.split('</li>')[0].includes('>team.minapp.xin:444</strong>'));
  assert.match(await(await get('/',user)).text(),/我的应用/);assert.doesNotMatch(await(await get('/')).text(),/example.test/);
  assert.equal((await post('/otp',{email:'another-user@example.test'})).status,200);const other=take(await post('/verify',{email:'another-user@example.test',code:sent[1].code}));const otherHistory=await(await get('/login',other)).text();assert.match(otherHistory,/暂无记录/);assert.doesNotMatch(otherHistory,/href="https:\/\/example.test\/"/);
  const dash=await(await get('/admin',admin)).text();assert.match(dash,/tester@example.test/);assert.match(dash,/another.example.test/);assert.match(dash,/shell wide/);assert.match(dash,/table table-sm/);assert.match(dash,/action="\/admin\/smtp"/);
  assert(!((await(await get('/admin')).text()).includes('tester@example.test')));
  assert.throws(()=>safeTarget('javascript:alert(1)'));assert.throws(()=>safeTarget('http://example.test'));
  await close();A=createApp({dbPath,announce(){},deliver:async()=>{throw Error('not expected')}});base=await start();
  assert.equal((await post('/admin/login',{password:'123456'})).status,303);
  assert.equal((await post('/admin/login',{password:'000000'})).status,403);
  assert.equal(await(await get('/public-key.pem')).text(),pem);assert.equal(A.db.prepare('SELECT count(*) n FROM users').get().n,2);assert.equal(A.db.prepare("SELECT count(*) n FROM audit WHERE kind='issued'").get().n,8);
 }finally{await close();rmSync(dir,{recursive:true,force:true})}
});


test('password enrollment and recovery require email proof; password login persists and issues the same identity',async()=>{
 const dir=mkdtempSync(join(tmpdir(),'oneauth-password-')),dbPath=join(dir,'db.sqlite'),sent=[];
 let A=createApp({dbPath,deliver:async(c,e,code)=>sent.push({e,code})});
 const start=async()=>{await new Promise(resolve=>A.server.listen(0,'127.0.0.1',resolve));return 'http://127.0.0.1:'+A.server.address().port};
 let base=await start();
 const get=(p,cookie)=>fetch(base+p,{redirect:'manual',headers:cookie?{cookie}:{}});
 const post=(p,fields,cookie,origin=base)=>fetch(base+p,{redirect:'manual',method:'POST',headers:{origin,'content-type':'application/x-www-form-urlencoded',...(cookie?{cookie}:{})},body:new URLSearchParams(fields)});
 const take=r=>r.headers.get('set-cookie').split(';')[0];
 const close=async()=>{await new Promise(resolve=>A.server.close(resolve));A.db.close()};
 const email='password-test@example.test',password='OneAuth-test-password-1',password2='OneAuth-test-password-2',dest='https://app.example.test/callback?state=example';
 try{
  const admin=take(await post('/admin/login',{password:'000000'}));
  assert.equal((await post('/admin/smtp',{host:'mail.example.test',port:'465',from:'auth@example.test'},admin)).status,303);
  const login=await(await get('/login?return_to='+encodeURIComponent(dest))).text();
  assert.match(login,/密码登录/);assert.match(login,/验证码登录/);assert.match(login,/autocomplete="current-password"/);
  assert.match(login,/return_to=https%3A%2F%2Fapp.example.test%2Fcallback%3Fstate%3Dexample/);
  assert.equal((await post('/password/login',{email,password})).status,403);
  assert.equal((await post('/verify',{email,password,code:'123456'})).status,400);
  assert.equal(A.db.prepare('SELECT count(*) n FROM user_passwords').get().n,0);
  assert.equal((await post('/otp',{email,return_to:dest})).status,200);
  const otpOnly=await post('/verify',{email,code:sent[0].code,return_to:dest});
  assert.equal(otpOnly.status,303);const existing=take(otpOnly);
  assert.equal(A.db.prepare('SELECT count(*) n FROM user_passwords').get().n,0);
  assert.match(await(await get('/login?mode=otp',existing)).text(),/password-test@example.test/);
  assert.equal((await post('/otp',{email,return_to:dest})).status,429);
  A.db.prepare("UPDATE rate SET start=start-61 WHERE bucket=?").run('otp-cooldown:email:'+email);
  const otpSetup=await post('/otp',{email,return_to:dest});assert.match(await otpSetup.text(),/设置或重置密码/);
  const code=sent[1].code;
  assert.equal((await post('/verify',{email,code,password:'short'})).status,400);
  assert.equal((await post('/verify',{email,code:code==='111111'?'222222':'111111',password})).status,400);
  assert.equal(A.db.prepare('SELECT count(*) n FROM user_passwords').get().n,0);
  const setup=await post('/verify',{email,code,password,return_to:dest});assert.equal(setup.status,303);
  const first=take(setup);const stored=A.db.prepare('SELECT digest FROM user_passwords WHERE email=?').get(email).digest;
  assert.match(stored,/^[A-Za-z0-9_-]+:[a-f0-9]{64}$/);assert(!stored.includes(password));
  assert.equal((await post('/issue',{return_to:dest},existing)).status,401);
  assert.equal((await post('/verify',{email,code,password:password2})).status,400);
  assert.equal((await post('/password/login',{email,password},null,'https://evil.test')).status,403);
  assert.equal((await post('/password/login',{email,password:'wrong-password'})).status,403);
  const logged=await post('/password/login',{email:email.toUpperCase(),password,return_to:dest});
  assert.equal(logged.status,303);const second=take(logged);assert.equal(logged.headers.get('location'),'/login?return_to='+encodeURIComponent(dest));
  const issue=await post('/issue',{return_to:dest},second);assert.equal(issue.status,303);
  const pem=await(await get('/public-key.pem')).text();
  assert.equal(check(new URL(issue.headers.get('location')).searchParams.get('token'),pem,dest,base),email);
  assert.equal(sent.length,2); // no email on password login
  for(let i=0;i<8;i++)assert.equal((await post('/password/login',{email,password:'wrong-password'})).status,403);
  assert.equal((await post('/password/login',{email,password})).status,429);
  const settings='/settings/password';
  assert.equal((await get(settings)).headers.get('location'),'/login');
  assert.equal((await post(settings+'/send',{email})).status,401);
  assert.equal((await post(settings,{email,password:password2})).status,401);
  assert.equal((await post(settings+'/send',{},second,'https://evil.test')).status,403);
  const account=await(await get('/',second)).text();
  assert.match(account,/<details class="account-menu"/);
  assert.match(account,/action="\/settings\/password\/start"/);
  A.db.prepare("UPDATE rate SET start=start-61 WHERE bucket=?").run('otp-cooldown:email:'+email);
  const settingsStart=await(await get(settings,second)).text();
  assert.match(settingsStart,/<h1>设置 \/ 重置密码<\/h1>/);
  assert.match(settingsStart,/发送验证码/);
  assert.doesNotMatch(settingsStart,/密码登录|验证码登录/);
  const sentCode=await post(settings+'/start',{email:'ignored@example.test'},second);
  assert.equal(sentCode.status,303);
  assert.equal(sentCode.headers.get('location'),settings);
  assert.equal(sent[2].e,email);
  assert.equal((await post(settings+'/send',{},second)).status,429);
  assert.equal((await post(settings+'/start',{},second)).status,303);
  assert.equal(sent.length,3);
  const settingsCode=await(await get(settings,second)).text();
  assert.match(settingsCode,/name="code" required/);
  assert.match(settingsCode,/name="password"[^>]* required autocomplete="new-password"/);
  assert.match(settingsCode,/保存密码/);
  assert.match(settingsCode,/id="resend-otp"[^>]* disabled/);
  const resetCode=sent[2].code;
  assert.equal((await post(settings,{code:resetCode},second)).status,400);
  const wrong=await post(settings,{code:resetCode==='111111'?'222222':'111111',password:password2},second);
  assert.equal(wrong.status,400);
  assert.match(await wrong.text(),/验证码不正确[\s\S]*保存密码/);
  const reset=await post(settings,{email:'ignored@example.test',code:resetCode,password:password2,return_to:dest},second);
  assert.equal(reset.status,303);
  assert.equal(reset.headers.get('location'),'/?password=updated');
  assert.equal((await post('/issue',{return_to:dest},first)).status,401);
  assert.equal((await post('/issue',{return_to:dest},second)).status,401);
  assert.equal((await post('/password/login',{email,password})).status,403);
  const resetCookie=take(reset);
  assert.match(await(await get('/?password=updated',resetCookie)).text(),/密码已保存/);
  await close();A=createApp({dbPath,deliver:async()=>{throw Error('not expected')}});base=await start();
  assert.equal((await post('/password/login',{email,password:password2})).status,303);
  assert.match(await(await get('/',resetCookie)).text(),/password-test@example.test/);
  assert.equal(A.db.prepare('SELECT count(*) n FROM users').get().n,1);
 }finally{await close();rmSync(dir,{recursive:true,force:true})}
});

test('WeChat server handoff binds a verified email and preserves the original OneAuth identity',async()=>{
 const dir=mkdtempSync(join(tmpdir(),'oneauth-wechat-')),dbPath=join(dir,'db.sqlite'),sent=[];
 const origin='https://oneauth.example.test';
 const wechat={appId:'wx0000000000000000',appSecret:'0'.repeat(32)};
 const email='wechat-test@example.test',dest='https://miao.example.test/callback?state=demo';
 let exchanges=0,openId='wechat-app-user',nickname='微信昵称 & <测试>',app,base;
 const start=async()=>{
  app=createApp({dbPath,publicUrl:origin,wechat,deliver:async(c,e,code,purpose)=>sent.push({e,code,purpose}),
   wechatFetch:async(url,options)=>{
    assert.equal(url.origin,'https://api.weixin.qq.com');
    if(url.pathname==='/sns/userinfo'){
     assert.equal(url.searchParams.get('openid'),openId);
     return Response.json({openid:openId,nickname,headimgurl:'http://thirdwx.qlogo.cn/avatar/demo/132'});
    }
    exchanges++;
    assert.equal(url.pathname,'/sns/oauth2/access_token');
    assert.equal(url.searchParams.get('grant_type'),'authorization_code');
    assert.equal(options.redirect,'error');
    return Response.json({access_token:'provider-test-token',openid:openId});
   }});
  await new Promise(resolve=>app.server.listen(0,'127.0.0.1',resolve));
  base='http://127.0.0.1:'+app.server.address().port;
 };
 const stop=async()=>{if(!app)return;await new Promise(resolve=>app.server.close(resolve));app.db.close();app=null};
 const request=(path,options={})=>fetch(base+path,{...options,redirect:'manual'});
 const get=(path,cookies)=>request(path,{headers:{cookie:cookies??''}});
 const post=(path,values,cookies,requestOrigin=origin)=>request(path,{method:'POST',headers:{origin:requestOrigin,cookie:cookies??'', 'content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams(values)});
 const take=(res,name)=>res.headers.getSetCookie().find(value=>value.startsWith(name+'=')).split(';')[0];
 async function scanStart(values,cookies){
  const start=await post('/auth/wechat/start',values,cookies);
  assert.equal(start.status,303);
  const qr=new URL(start.headers.get('location'));
  assert.equal(qr.origin,'https://open.weixin.qq.com');
  assert.equal(qr.searchParams.get('scope'),'snsapi_login');
  const callback=new URL(qr.searchParams.get('redirect_uri'));
  assert.equal(callback.href,origin+'/auth/wechat/callback');
  assert(!qr.searchParams.has('secret'));
  callback.searchParams.set('state',qr.searchParams.get('state'));
  callback.searchParams.set('code','code-from-provider');
  return {path:callback.pathname+callback.search,cookie:take(start,'oa_wechat')};
 }
 try{
  await start();
  assert.match(await(await get('/login')).text(),/微信扫码登录/);
  assert.equal((await post('/auth/wechat/start',{},'', 'https://foreign.example.test')).status,403);
  assert.equal((await post('/auth/wechat/start',{intent:'link'})).status,401);
  const initial=await scanStart({return_to:dest});
  assert.match((await get(initial.path)).headers.get('location'),/wechat=retry/);
  assert.match((await get(initial.path+'&state=ignored',initial.cookie)).headers.get('location'),/wechat=retry/);
  assert.equal(exchanges,0);
  const unlinked=await get(initial.path,initial.cookie);
  assert.equal(unlinked.headers.get('location'),'/auth/wechat/email');
  assert(!unlinked.headers.getSetCookie().some(cookie=>cookie.startsWith('oa_user=')));
  const bindForm=take(unlinked,'oa_wechat');
  const firstForm=await(await get('/auth/wechat/email',bindForm)).text();
  assert.match(firstForm,/绑定邮箱/);
  assert.match(firstForm,/微信昵称 &amp; &lt;测试&gt;/);
  assert.equal((await get('/auth/wechat/email')).headers.get('location'),'/login?return_to=&wechat=expired');
  assert.equal((await post('/auth/wechat/email/verify',{email,code:'123456'},bindForm)).status,400);
  assert.match((await get(initial.path,initial.cookie)).headers.get('location'),/wechat=retry/);
  assert.equal(exchanges,1);

  const admin=take(await post('/admin/login',{password:'000000'}),'oa_admin');
  assert.equal((await post('/admin/smtp',{host:'smtp.example.test',port:'465',from:'auth@example.test'},admin)).status,303);
  assert.equal((await post('/otp',{email})).status,200);
  const user=take(await post('/verify',{email,code:sent[0].code}),'oa_user');
  const scan=await scanStart({intent:'link'},user);
  const linkedScan=await get(scan.path,user+'; '+scan.cookie);
  assert.equal(linkedScan.headers.get('location'),'/settings/wechat');
  const flow=take(linkedScan,'oa_wechat');
  assert.equal((await post('/settings/wechat/bind',{code:'123456'},user)).status,409);
  assert.equal(sent.length,2);
  assert.equal(sent[1].e,email);
  const pendingForm=await(await get('/settings/wechat',user+'; '+flow)).text();
  assert.match(pendingForm,/验证码已发送/);
  assert.match(pendingForm,/id="resend-otp"[^>]* disabled/);
  assert.match(pendingForm,/src="https:\/\/thirdwx\.qlogo\.cn\/avatar\/demo\/132"/);
  assert.equal((await post('/settings/wechat/send',{email:'ignored@example.test'},user+'; '+flow)).status,429);
  assert.equal(sent.length,2);
  assert.equal((await post('/settings/wechat/bind',{code:sent[1].code==='111111'?'222222':'111111'},user+'; '+flow)).status,400);
  const bind=await post('/settings/wechat/bind',{code:sent[1].code,email:'ignored@example.test'},user+'; '+flow);
  assert.equal(bind.status,303);
  assert.match(await(await get('/settings/wechat',user)).text(),/已绑定/);
  assert.equal(app.db.prepare('SELECT count(*) n FROM wechat_links').get().n,1);
  assert.equal((await post('/settings/wechat/bind',{code:sent[1].code},user+'; '+flow)).status,409);
  // Bindings from earlier releases can refresh their profile without unlinking.
  app.db.prepare('DELETE FROM wechat_profiles').run();
  assert.match(await(await get('/settings/wechat',user)).text(),/未获取微信昵称/);
  nickname='新微信昵称';
  const refresh=await scanStart({intent:'link'},user);
  assert.equal((await get(refresh.path,user+'; '+refresh.cookie)).headers.get('location'),'/settings/wechat');
  assert.match(await(await get('/settings/wechat',user)).text(),/新微信昵称/);
  assert.equal(sent.length,2);

  await stop();await start();
  const login=await scanStart({return_to:dest});
  const callback=await get(login.path,login.cookie);
  assert.equal(callback.headers.get('location'),'/login?return_to='+encodeURIComponent(dest));
  const session=take(callback,'oa_user');
  const consent=await get(callback.headers.get('location'),session);
  assert.match(await consent.text(),/确认并继续/);
  const issue=await post('/issue',{return_to:dest},session);
  const pem=await(await get('/public-key.pem')).text();
  assert.equal(check(new URL(issue.headers.get('location')).searchParams.get('token'),pem,dest,origin),email);
  assert.equal((await post('/settings/wechat/unlink',{},session)).status,303);
  assert.equal(app.db.prepare('SELECT count(*) n FROM wechat_profiles').get().n,0);
  const removed=await scanStart({return_to:dest});
  const emailPage=await get(removed.path,removed.cookie);
  assert.equal(emailPage.headers.get('location'),'/auth/wechat/email');
  const anonymous=take(emailPage,'oa_wechat');
  assert.equal((await post('/auth/wechat/email/send',{email},anonymous,'https://foreign.example.test')).status,403);
  const blocked=await post('/auth/wechat/email/send',{email},anonymous);
  assert.equal(blocked.status,429);
  assert.match(await blocked.text(),/id="resend-otp"[^>]* disabled/);
  assert.equal(sent.length,2);
  app.db.prepare("UPDATE rate SET start=start-61 WHERE bucket IN (?,?)")
    .run('otp-cooldown:email:'+email,'otp-cooldown:wechat:'+email);
  assert.equal((await post('/otp',{email})).status,200);
  const genericCode=sent.at(-1).code;
  assert.equal((await post('/auth/wechat/email/verify',{email,code:genericCode},anonymous)).status,400);
  assert.equal((await post('/auth/wechat/email/send',{email},anonymous)).status,200);
  assert.equal(sent.at(-1).purpose,'wechat-binding');
  const otpForm=await(await get('/auth/wechat/email',anonymous)).text();
  assert.match(otpForm,/id="resend-otp"[^>]* disabled/);
  assert.equal((await post('/auth/wechat/email/verify',{code:sent.at(-1).code},session+'; '+anonymous)).headers.get('location'),'/settings/wechat');
  const signup=await post('/auth/wechat/email/verify',{email:'ignored@example.test',code:sent.at(-1).code,return_to:'https://ignored.example.test'},anonymous);
  assert.equal(signup.headers.get('location'),'/login?return_to='+encodeURIComponent(dest));
  const signupCookie=take(signup,'oa_user');
  const newIssue=await post('/issue',{return_to:dest},signupCookie);
  assert.equal(check(new URL(newIssue.headers.get('location')).searchParams.get('token'),pem,dest,origin),email);
  assert.equal(app.db.prepare('SELECT count(*) n FROM users').get().n,1);
  assert.equal((await post('/auth/wechat/email/verify',{code:sent.at(-1).code},anonymous)).headers.get('location'),'/login?return_to=&wechat=expired');

  openId='wechat-new-user';
  const newScan=await scanStart({return_to:dest});
  const newFlow=take(await get(newScan.path,newScan.cookie),'oa_wechat');
  const freshEmail='new-wechat@example.test';
  assert.equal((await post('/auth/wechat/email/send',{email:'wrong-address@example.test'},newFlow)).status,200);
  const wrongAddressCode=sent.at(-1).code;
  assert.equal((await post('/auth/wechat/email/change',{},newFlow)).headers.get('location'),'/auth/wechat/email');
  assert.equal((await post('/auth/wechat/email/verify',{code:wrongAddressCode},newFlow)).status,400);
  assert.equal((await post('/auth/wechat/email/send',{email:freshEmail},newFlow)).status,200);
  assert.equal((await post('/auth/wechat/email/verify',{code:sent.at(-1).code},newFlow)).status,303);
  assert.equal(app.db.prepare('SELECT count(*) n FROM users').get().n,2);
  assert.equal(app.db.prepare('SELECT count(*) n FROM wechat_links').get().n,2);
 }finally{await stop();rmSync(dir,{recursive:true,force:true});}
});
