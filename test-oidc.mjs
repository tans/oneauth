import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createHash,createPublicKey,verify,randomBytes} from 'node:crypto';
import {createApp} from './server.mjs';
const decode=s=>JSON.parse(Buffer.from(s,'base64url').toString());
const take=(res,key)=>res.headers.getSetCookie().find(s=>s.startsWith(key+'='))?.split(';')[0];
const random=()=>randomBytes(32).toString('base64url');
test('OIDC + allowlisted account administration: real HTTP, legacy compatibility and persisted identity',async()=>{
 const dir=mkdtempSync(join(tmpdir(),'oneauth-oidc-')),dbPath=join(dir,'db.sqlite'),sent=[];
 const admin='owner@example.test',ordinary='ordinary@example.test',callback='https://newapi.example.test/oauth/oidc';
 let A=createApp({dbPath,adminEmails:admin,deliver:async(c,e,code)=>sent.push({e,code})});
 const start=async(port=0)=>{await new Promise(resolve=>A.server.listen(port,'127.0.0.1',resolve));return 'http://127.0.0.1:'+A.server.address().port};
 let base=await start(),port=A.server.address().port;
 const req=async(p,o={})=>{try{return await fetch(new URL(p,base),{...o,headers:{...o.headers,Connection:'close'},redirect:'manual'})}catch(e){throw Error('request failed: '+new URL(p,base).pathname,{cause:e});}};
 const get=(p,cookie='',authorization='')=>req(p,{headers:{...(cookie?{cookie}:{}),...(authorization?{authorization}:{})}});
 const post=(p,fields,cookie='',origin=base,authorization='')=>req(p,{method:'POST',headers:{'content-type':'application/x-www-form-urlencoded',...(origin?{origin}:{}),...(cookie?{cookie}:{}),...(authorization?{authorization}:{})},body:new URLSearchParams(fields)});
 const close=async()=>{await new Promise(resolve=>A.server.close(resolve));A.db.close()};
 const signIn=async(email,t='')=>{
   const otp=await post('/otp',{email,return_to:t});assert.equal(otp.status,200);
   const code=sent.at(-1).code;assert.equal(sent.at(-1).e,email);
   const r=await post('/verify',{email,code,return_to:t});assert.equal(r.status,303);return {cookie:take(r,'oa_user'),location:r.headers.get('location')};
 };
 const makeURL=(extra={})=>'/oidc/authorize?'+new URLSearchParams({client_id:'newapi',redirect_uri:callback,response_type:'code',scope:'openid profile email',state:'state-safe',nonce:'nonce-safe',...extra});
 const begin=async(cookie,extra={})=>{
   const r=await get(makeURL(extra),cookie);assert.equal(r.status,303);
   const browser=take(r,'oa_oidc_browser'),loc=r.headers.get('location');
   assert(browser);return {browser,loc};
 };
 const approve=async(browser,loc,userCookie,decision='allow')=>{
   const request=new URL(loc,base).searchParams.get('request');
   const res=await post('/oidc/consent',{request,decision},browser+'; '+userCookie);
   return {res,request,params:res.status===303?new URL(res.headers.get('location')).searchParams:null};
 };
 try {
   const anonymous=await get('/manage');assert.equal(anonymous.status,303);assert.match(anonymous.headers.get('location'),/^\/login\?/);
   const recovery=await post('/admin/login',{password:'000000'});assert.equal(recovery.status,303);
   assert.equal((await post('/admin/smtp',{host:'smtp.example.test',port:'465',from:'auth@example.test'},take(recovery,'oa_admin'))).status,303);
   const legacyPem=await(await get('/public-key.pem')).text();
   const legacy=await(await get('/.well-known/jwks.json')).json();assert.equal(legacy.keys[0].alg,'EdDSA');
   const discoveryRes=await get('/.well-known/openid-configuration');assert.equal(discoveryRes.status,200);assert.equal(discoveryRes.headers.get('access-control-allow-origin'),'*');
   const discovery=await discoveryRes.json();assert.equal(discovery.issuer,base);assert.equal(discovery.authorization_endpoint,base+'/oidc/authorize');assert.deepEqual(discovery.id_token_signing_alg_values_supported,['RS256']);
   const jwks=await(await get('/oidc/jwks.json')).json();assert.equal(jwks.keys[0].kty,'RSA');assert.equal(jwks.keys[0].d,undefined);
   const au=await signIn(admin),ou=await signIn(ordinary);
   const dashboard=await get('/manage',au.cookie);assert.equal(dashboard.status,200);const adminHtml=await dashboard.text();assert.match(adminHtml,/OIDC 应用/);assert.doesNotMatch(adminHtml,/修改本机恢复密码/);
   assert.match(await(await get('/',au.cookie)).text(),/href="\/manage"/);
   assert.equal((await get('/manage',ou.cookie)).status,403);assert.doesNotMatch(await(await get('/',ou.cookie)).text(),/href="\/manage"/);
   assert.equal((await post('/manage/oidc/create',{client_id:'newapi',name:'NewAPI',redirect_uri:callback},ou.cookie)).status,403);
   assert.equal((await post('/manage/oidc/create',{client_id:'newapi',name:'NewAPI',redirect_uri:callback},au.cookie,'https://evil.test')).status,403);
   assert.equal((await post('/manage/oidc/create',{client_id:'newapi',name:'NewAPI',redirect_uri:'http://external.example.test/cb'},au.cookie)).status,400);
   const created=await post('/manage/oidc/create',{client_id:'newapi',name:'NewAPI',redirect_uri:callback},au.cookie);assert.equal(created.status,200);
   assert.equal(created.headers.get('cache-control'),'no-store');
   const secret=(await created.text()).match(/<pre><code>([A-Za-z0-9_-]{43})<\/code><\/pre>/)?.[1];assert(secret);
   assert.notEqual(A.db.prepare('SELECT secret_digest FROM oidc_clients WHERE id=?').get('newapi').secret_digest,secret);
   assert(!(await(await get('/manage',au.cookie)).text()).includes(secret));
   const badTarget=await get(makeURL({redirect_uri:callback+'/wrong'}));assert.equal(badTarget.status,400);assert.equal(badTarget.headers.get('location'),null);
   const otherClient=await get(makeURL({client_id:'unknown'}));assert.equal(otherClient.status,400);assert.equal(otherClient.headers.get('location'),null);
   const noScope=await get(makeURL({scope:'email'}));assert.equal(new URL(noScope.headers.get('location')).searchParams.get('error'),'invalid_scope');
   const badPkce=await get(makeURL({code_challenge:'abc',code_challenge_method:'plain'}));assert.equal(new URL(badPkce.headers.get('location')).searchParams.get('error'),'invalid_request');
   const silent=await get(makeURL({prompt:'none'}));assert.equal(new URL(silent.headers.get('location')).searchParams.get('error'),'login_required');
   // Fresh browser must carry the same browser-bound request through real OneAuth email verification.
   const freshFlow=await begin('');
   const freshTarget=new URL(freshFlow.loc,base).searchParams.get('return_to');
   const fresh=await signIn('fresh@example.test',freshTarget);
   const freshReturn=await get(fresh.location,fresh.cookie+'; '+freshFlow.browser);
   assert.equal(freshReturn.status,303);assert.equal(freshReturn.headers.get('location'),new URL(freshTarget).pathname+new URL(freshTarget).search);
   const freshConsent=await get(freshTarget,fresh.cookie+'; '+freshFlow.browser);assert.equal(freshConsent.status,200);
   const freshApproved=await approve(freshFlow.browser,freshTarget,fresh.cookie);assert(freshApproved.params.get('code'));
   const freshToken=await post('/oidc/token',{grant_type:'authorization_code',code:freshApproved.params.get('code'),redirect_uri:callback,client_id:'newapi',client_secret:secret},'','');
   assert.equal(freshToken.status,200);assert.equal(decode((await freshToken.json()).id_token.split('.')[1]).email,'fresh@example.test');
   // NewAPI-style confidential code flow without PKCE. A fresh browser returns through normal login.
   let flow=await begin('');
   const internal=new URL(flow.loc,base).searchParams.get('return_to');
   assert.equal(new URL(internal).pathname,'/oidc/continue');
   // Existing signed session may resume the internal continuation without another OTP.
   const resumed=await get(flow.loc,ou.cookie+'; '+flow.browser);
   assert.equal(resumed.status,303);assert.equal(resumed.headers.get('location'),new URL(internal).pathname+new URL(internal).search);
   const approvalPage=await get(internal,ou.cookie+'; '+flow.browser);assert.equal(approvalPage.status,200);assert.match(await approvalPage.text(),/NewAPI/);
   assert.equal((await get(internal,ou.cookie)).status,400);
   assert.equal((await post('/issue',{return_to:internal},ou.cookie)).status,400);
   const badOrigin=await post('/oidc/consent',{request:new URL(internal).searchParams.get('request'),decision:'allow'},ou.cookie+'; '+flow.browser,'https://evil.test');assert.equal(badOrigin.status,403);
   const approve1=await approve(flow.browser,internal,ou.cookie);assert.equal(approve1.res.status,303);
   const code=approve1.params.get('code');assert(code);assert.equal(approve1.params.get('state'),'state-safe');assert(!approve1.params.has('token'));
   assert.equal((await approve(flow.browser,internal,ou.cookie)).res.status,401);
   const grant={grant_type:'authorization_code',code,redirect_uri:callback,client_id:'newapi',client_secret:secret};
   assert.equal((await post('/oidc/token',{...grant,client_secret:random()},'','')).status,401);
   assert.equal((await post('/oidc/token',{...grant,redirect_uri:callback+'/wrong'},'','')).status,400);
   const reply=await post('/oidc/token',grant,'','');assert.equal(reply.status,200);assert.equal(reply.headers.get('cache-control'),'no-store');
   const tokens=await reply.json();assert.equal(tokens.token_type,'Bearer');assert.equal(tokens.expires_in,900);
   const [h,p,sig]=tokens.id_token.split('.'),claims=decode(p),header=decode(h);assert.equal(header.alg,'RS256');assert.equal(header.kid,jwks.keys[0].kid);
   assert.equal(verify('RSA-SHA256',Buffer.from(h+'.'+p),createPublicKey({key:jwks.keys[0],format:'jwk'}),Buffer.from(sig,'base64url')),true);
   assert.equal(claims.iss,base);assert.equal(claims.aud,'newapi');assert.equal(claims.nonce,'nonce-safe');assert.equal(claims.email,ordinary);assert.equal(claims.email_verified,true);assert.equal(claims.at_hash,createHash('sha256').update(tokens.access_token).digest().subarray(0,16).toString('base64url'));
   const info=await(await get('/oidc/userinfo','','Bearer '+tokens.access_token)).json();assert.equal(info.email,ordinary);assert.equal(info.sub,claims.sub);
   assert.equal((await post('/oidc/token',grant,'','')).status,400);
   assert.equal((await get('/oidc/userinfo')).status,401);
   assert.equal((await post('/oidc/userinfo',{},'','', 'Bearer '+tokens.access_token)).status,200);
   // Standard confidential flow with PKCE S256 and HTTP Basic secret authentication.
   const verifier=random(),challenge=createHash('sha256').update(verifier).digest('base64url');
   flow=await begin(ou.cookie,{scope:'openid',code_challenge:challenge,code_challenge_method:'S256'});
   const a2=await approve(flow.browser,flow.loc,ou.cookie);assert(a2.params.get('code'));
   const pkceGrant={grant_type:'authorization_code',code:a2.params.get('code'),redirect_uri:callback,code_verifier:verifier};
   const basic='Basic '+Buffer.from('newapi:'+secret).toString('base64');
   assert.equal((await post('/oidc/token',{...pkceGrant,code_verifier:random()},'','',basic)).status,400);
   const pkceReply=await post('/oidc/token',pkceGrant,'','',basic);assert.equal(pkceReply.status,200);
   const tokens2=await pkceReply.json();assert.equal(decode(tokens2.id_token.split('.')[1]).sub,claims.sub);assert.equal(decode(tokens2.id_token.split('.')[1]).email,undefined);
   assert.deepEqual(await(await get('/oidc/userinfo','','Bearer '+tokens2.access_token)).json(),{sub:claims.sub});
   // Denial returns the original state but never issues a code.
   flow=await begin(ou.cookie);const denied=await approve(flow.browser,flow.loc,ou.cookie,'deny');assert.equal(denied.params.get('error'),'access_denied');assert.equal(denied.params.get('state'),'state-safe');assert(!denied.params.has('code'));
   // Restart retains stable ID, key, client, and grants; allowlist changes take effect independently.
   await close();A=createApp({dbPath,adminEmails:'',deliver:async(c,e,code)=>sent.push({e,code})});base=await start(port);
   assert.deepEqual(await(await get('/oidc/jwks.json')).json(),jwks);assert.equal(await(await get('/public-key.pem')).text(),legacyPem);
   assert.equal((await get('/manage',au.cookie)).status,403);
   assert.equal((await get('/oidc/userinfo','','Bearer '+tokens.access_token)).status,200);
   assert.equal(A.db.prepare('SELECT sub FROM oidc_subjects WHERE email=?').get(ordinary).sub,claims.sub);
   // Local recovery can revoke access or rotate client secrets without exposing them publicly.
   const local=await post('/admin/login',{password:'000000'});const localCookie=take(local,'oa_admin');
   assert.equal((await post('/admin/oidc/toggle',{client_id:'newapi',enabled:'0',confirm:'yes'},localCookie)).status,303);
   assert.equal((await get('/oidc/userinfo','','Bearer '+tokens.access_token)).status,401);
   assert.equal((await post('/admin/oidc/toggle',{client_id:'newapi',enabled:'1',confirm:'yes'},localCookie)).status,303);
   assert.equal((await get('/oidc/userinfo','','Bearer '+tokens.access_token)).status,401);
   const rotated=await post('/admin/oidc/rotate',{client_id:'newapi',confirm:'yes'},localCookie);assert.equal(rotated.status,200);
   const secret2=(await rotated.text()).match(/<pre><code>([A-Za-z0-9_-]{43})<\/code><\/pre>/)?.[1];assert(secret2);assert.notEqual(secret2,secret);
   flow=await begin(ou.cookie);const rotatedCode=(await approve(flow.browser,flow.loc,ou.cookie)).params.get('code');
   const rotatedGrant={grant_type:'authorization_code',code:rotatedCode,redirect_uri:callback,client_id:'newapi',client_secret:secret};
   assert.equal((await post('/oidc/token',rotatedGrant,'','')).status,401);
   assert.equal((await post('/oidc/token',{...rotatedGrant,client_secret:secret2},'','')).status,200);
   flow=await begin(ou.cookie);const expiredCode=(await approve(flow.browser,flow.loc,ou.cookie)).params.get('code');
   A.db.prepare('UPDATE oidc_codes SET expires=0 WHERE digest=?').run(createHash('sha256').update(expiredCode).digest('hex'));
   assert.equal((await post('/oidc/token',{...rotatedGrant,client_secret:secret2,code:expiredCode},'','')).status,400);
 } finally {await close();rmSync(dir,{recursive:true,force:true});}
});
