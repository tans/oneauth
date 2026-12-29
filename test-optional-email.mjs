import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {randomBytes} from 'node:crypto';
import {createApp} from './server.mjs';
import {verifyIdentity} from './verify.mjs';
import {verifyBrowserIdentity} from './verify-browser.mjs';
const take=(r,k)=>r.headers.getSetCookie().find(s=>s.startsWith(k+'='))?.split(';')[0];
const tokenClaims=t=>JSON.parse(Buffer.from(t.split('.')[1],'base64url'));
test('optional email, verified upgrade, required per-app, conflict, restart and old subject migration',async()=>{
 const dir=mkdtempSync(join(tmpdir(),'oneauth-optional-')),dbPath=join(dir,'db.sqlite'),sent=[];
 const issuer='https://oneauth.example.test',optional='https://optional.example.test/cb',legacy='https://legacy.example.test/cb';
 const oldEmail='existing@example.test',oldSub=randomBytes(32).toString('base64url');
 // Start with the previous schema and an already-issued OIDC subject.
 const old=new DatabaseSync(dbPath);
 old.exec("CREATE TABLE users(email TEXT PRIMARY KEY,created INTEGER NOT NULL,last_login INTEGER NOT NULL);CREATE TABLE oidc_subjects(email TEXT PRIMARY KEY,sub TEXT UNIQUE NOT NULL);CREATE TABLE oidc_clients(id TEXT PRIMARY KEY,name TEXT NOT NULL,secret_digest TEXT NOT NULL,redirects TEXT NOT NULL,enabled INTEGER NOT NULL,created INTEGER NOT NULL)");
 old.prepare('INSERT INTO users VALUES(?,?,?)').run(oldEmail,1,1);
 old.prepare('INSERT INTO oidc_subjects VALUES(?,?)').run(oldEmail,oldSub);
 old.prepare('INSERT INTO oidc_clients VALUES(?,?,?,?,1,?)').run('old','Old','unused',JSON.stringify([legacy]),1);
 old.close();
 let A,base,openid='first-wechat';
 async function start(){
  A=createApp({dbPath,publicUrl:issuer,adminEmails:oldEmail,wechat:{appId:'wx0000000000000000',appSecret:'0'.repeat(32)},deliver:async(c,e,code)=>sent.push({e,code}),wechatFetch:async u=>u.pathname==='/sns/userinfo'?Response.json({openid,nickname:'Test',headimgurl:''}):Response.json({openid,access_token:'mock'})});
  await new Promise(resolve=>A.server.listen(0,'127.0.0.1',resolve));base='http://127.0.0.1:'+A.server.address().port;
 }
 async function stop(){if(A){await new Promise(resolve=>A.server.close(resolve));A.db.close();A=null;}}
 const get=(p,cookie='',auth='')=>fetch(base+p,{redirect:'manual',headers:{cookie,authorization:auth,Connection:'close'}});
 const post=(p,v,cookie='',auth='')=>fetch(base+p,{redirect:'manual',method:'POST',headers:{origin:issuer,cookie,authorization:auth,Connection:'close','content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams(v)});
 async function scan(target='',cookies=''){
  const r=await post('/auth/wechat/start',{return_to:target},cookies);
  const qr=new URL(r.headers.get('location')),cb=new URL(qr.searchParams.get('redirect_uri'));
  cb.searchParams.set('state',qr.searchParams.get('state'));cb.searchParams.set('code','mock-code');
  return get(cb.pathname+cb.search,[cookies,take(r,'oa_wechat')].filter(Boolean).join('; '));
 }
 async function register(admin,id,target,requireEmail){
  const r=await post('/admin/oidc/create',{client_id:id,name:id,redirect_uri:target,require_email:requireEmail},admin);
  assert.equal(r.status,200);return (await r.text()).match(/<pre><code>([^<]+)<\/code><\/pre>/)[1];
 }
 async function begin(id,target,session='',scope='openid email profile'){
  const r=await get('/oidc/authorize?'+new URLSearchParams({client_id:id,redirect_uri:target,response_type:'code',scope,state:'test-state'}),session);
  const loc=new URL(r.headers.get('location'),issuer);
  return {browser:take(r,'oa_oidc_browser'),target:loc.pathname==='/login'?loc.searchParams.get('return_to'):loc.href};
 }
 async function exchange(id,target,secret,flow,user){
  const r=await post('/oidc/consent',{request:new URL(flow.target).searchParams.get('request'),decision:'allow'},flow.browser+'; '+user);
  assert.equal(r.status,303);
  const code=new URL(r.headers.get('location')).searchParams.get('code');assert(code);
  const t=await post('/oidc/token',{client_id:id,client_secret:secret,grant_type:'authorization_code',code,redirect_uri:target});assert.equal(t.status,200);return t.json();
 }
 async function bind(user,email,target=''){
  const start=await post('/bind-email',{return_to:target},user);assert.equal(start.status,303);
  const cookies=user+'; '+take(start,'oa_wechat');
  assert.equal((await post('/auth/wechat/email/send',{email},cookies)).status,200);
  return post('/auth/wechat/email/verify',{code:sent.at(-1).code},cookies);
 }
 try {
  await start();
  assert.equal(A.db.prepare('SELECT id FROM accounts WHERE email=?').get(oldEmail).id,oldSub);
  assert.equal(A.db.prepare('SELECT require_email FROM oidc_clients WHERE id=?').get('old').require_email,1);
  const admin=take(await post('/admin/login',{password:'000000'}),'oa_admin');
  assert.equal((await post('/admin/smtp',{host:'smtp.test',port:'465',from:'auth@example.test'},admin)).status,303);
  assert.equal((await post('/admin/legacy-policy',{origin:new URL(optional).origin,require_email:'0'},admin)).status,303);
  const optSecret=await register(admin,'optional',optional,'0'),requiredSecret=await register(admin,'required',legacy,'1');
  let r=await scan(),user=take(r,'oa_user');assert(user);assert.equal(sent.length,0);
  assert.match(await(await get('/',user)).text(),/未绑定邮箱/);
  assert.equal((await get('/manage',user)).status,303);
  assert.equal((await post('/settings/wechat/unlink',{},user)).status,403);
  assert.equal((await post('/issue',{return_to:legacy},user)).status,403);
  const legacyToken=new URL((await post('/issue',{return_to:optional},user)).headers.get('location')).searchParams.get('token');
  const claims=tokenClaims(legacyToken);assert(claims.sub);assert.equal(claims.email,undefined);
  const pem=await(await get('/public-key.pem')).text(),options={publicKey:pem,issuer,callback:optional};
  assert.throws(()=>verifyIdentity(legacyToken,options));
  assert.deepEqual(verifyIdentity(legacyToken,{...options,requireEmail:false}),{sub:claims.sub});
  assert.deepEqual(await verifyBrowserIdentity(legacyToken,{...options,requireEmail:false}),{sub:claims.sub});
  let flow=await begin('optional',optional,user);
  assert.equal((await get(new URL(flow.target).pathname+new URL(flow.target).search,flow.browser+'; '+user)).status,200);
  const tokens=await exchange('optional',optional,optSecret,flow,user);
  assert.equal(tokenClaims(tokens.id_token).sub,claims.sub);
  assert.equal(tokenClaims(tokens.id_token).email,undefined);
  assert.equal((await(await get('/oidc/userinfo','','Bearer '+tokens.access_token)).json()).email,undefined);
  flow=await begin('required',legacy,user);
  assert.match((await get(new URL(flow.target).pathname+new URL(flow.target).search,flow.browser+'; '+user)).headers.get('location'),/^\/bind-email/);
  assert.equal((await post('/oidc/consent',{request:new URL(flow.target).searchParams.get('request'),decision:'allow'},flow.browser+'; '+user)).status,403);
  // Published standalone identity cannot silently absorb an existing account even with OTP.
  assert.equal((await bind(user,oldEmail)).status,409);
  assert.equal(A.db.prepare('SELECT id FROM accounts WHERE email=?').get(oldEmail).id,oldSub);
  const attached=await bind(user,'new@example.test',flow.target);assert.equal(attached.status,303);
  user=take(attached,'oa_user');assert(user);
  const token2=await exchange('required',legacy,requiredSecret,flow,user);
  assert.equal(tokenClaims(token2.id_token).sub,claims.sub);
  assert.equal(tokenClaims(token2.id_token).email,'new@example.test');
  assert.equal(tokenClaims(token2.id_token).email_verified,true);
  assert.equal(A.db.prepare('SELECT id FROM accounts WHERE email=?').get('new@example.test').id,claims.sub);
  await stop();await start();
  r=await scan();user=take(r,'oa_user');assert(user);
  const tk=new URL((await post('/issue',{return_to:legacy},user)).headers.get('location')).searchParams.get('token');
  assert.equal(tokenClaims(tk).sub,claims.sub);assert.equal(tokenClaims(tk).email,'new@example.test');
  // First-time direct OIDC login into optional app needs no email at all.
  openid='second-wechat';flow=await begin('optional',optional);
  r=await scan(flow.target,flow.browser);assert(take(r,'oa_user'));
  const anonymous=take(r,'oa_user');
  assert.equal(tokenClaims((await exchange('optional',optional,optSecret,flow,anonymous)).id_token).email,undefined);
  // New user entering a required app follows old pending binding flow: no anonymous session is issued.
  openid='third-wechat';flow=await begin('required',legacy);
  r=await scan(flow.target,flow.browser);assert.equal(r.headers.get('location'),'/auth/wechat/email');assert.equal(take(r,'oa_user'),undefined);
 }finally{await stop();rmSync(dir,{recursive:true,force:true});}
});
