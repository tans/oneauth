import {randomBytes,createHash,createPrivateKey,createPublicKey,generateKeyPairSync,sign,timingSafeEqual} from 'node:crypto';
const rand=()=>randomBytes(32).toString('base64url');
const hash=s=>createHash('sha256').update(s).digest('hex');
const now=()=>Math.floor(Date.now()/1000);
const b64=s=>Buffer.from(JSON.stringify(s)).toString('base64url');
const tokenShape=s=>typeof s==='string'&&/^[A-Za-z0-9_-]{43}$/.test(s);
const equal=(a,b)=>typeof a==='string'&&typeof b==='string'&&a.length===b.length&&timingSafeEqual(Buffer.from(a),Buffer.from(b));
const loopback=h=>['localhost','127.0.0.1','[::1]'].includes(h);
const single=p=>new Set(p.keys()).size===Array.from(p.keys()).length;
const scopesSupported=['openid','email','profile'];
export function exactRedirect(raw){
  if(typeof raw!=='string'||!raw||raw.length>2048)throw Error('回调地址错误');
  const u=new URL(raw);
  if(u.username||u.password||u.hash||!(u.protocol==='https:'||(u.protocol==='http:'&&loopback(u.hostname)))||
    ['code','state','error','error_description','iss','id_token','access_token','token'].some(k=>u.searchParams.has(k)))throw Error('回调必须是 HTTPS，不能包含授权保留参数（本机 HTTP 除外）');
  if(raw!==u.href)throw Error('请填写完整、规范的回调地址');
  return u.href;
}
function stableIssuer(issuer){const u=new URL(issuer);return issuer===u.origin&&(u.protocol==='https:'||(u.protocol==='http:'&&loopback(u.hostname)));}
export function internalDestination(target,issuer){
  if(!target)return '';
  const u=new URL(target);
  if(u.origin!==issuer)return '';
  if(u.pathname==='/manage'&&!u.search)return '/manage';
  if(u.pathname==='/oidc/continue'&&Array.from(u.searchParams.keys()).length===1&&tokenShape(u.searchParams.get('request')))return u.pathname+u.search;
  return '';
}
export function createOidc({db,get,set,session,readCookie,cookie,send,redirect,form,page,panel,formStart,field,primary,ghost,hidden,esc,audit,rate,loginURL,error}){
  db.exec(`
  CREATE TABLE IF NOT EXISTS oidc_clients(id TEXT PRIMARY KEY,name TEXT NOT NULL,secret_digest TEXT NOT NULL,redirects TEXT NOT NULL,enabled INTEGER NOT NULL,created INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS oidc_subjects(email TEXT PRIMARY KEY,sub TEXT UNIQUE NOT NULL);
  CREATE TABLE IF NOT EXISTS oidc_requests(digest TEXT PRIMARY KEY,browser TEXT NOT NULL,client TEXT NOT NULL,target TEXT NOT NULL,state TEXT NOT NULL,nonce TEXT NOT NULL,scope TEXT NOT NULL,challenge TEXT NOT NULL,expires INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS oidc_codes(digest TEXT PRIMARY KEY,client TEXT NOT NULL,target TEXT NOT NULL,email TEXT NOT NULL,sub TEXT NOT NULL,nonce TEXT NOT NULL,scope TEXT NOT NULL,challenge TEXT NOT NULL,expires INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS oidc_access(digest TEXT PRIMARY KEY,client TEXT NOT NULL,email TEXT NOT NULL,sub TEXT NOT NULL,scope TEXT NOT NULL,expires INTEGER NOT NULL);
  `);
  if(!db.prepare('PRAGMA table_info(oidc_clients)').all().some(c=>c.name==='require_email'))db.exec('ALTER TABLE oidc_clients ADD COLUMN require_email INTEGER NOT NULL DEFAULT 1');
  const ck='oa_oidc_browser';
  const client=id=>db.prepare('SELECT * FROM oidc_clients WHERE id=?').get(id);
  const active=id=>{const c=client(id);return c?.enabled===1?c:null;};
  function cleanup(){for(const t of ['oidc_requests','oidc_codes','oidc_access'])db.prepare('DELETE FROM '+t+' WHERE expires<=?').run(now());}
  function revoke(id){for(const t of ['oidc_requests','oidc_codes','oidc_access'])db.prepare('DELETE FROM '+t+' WHERE client=?').run(id);}
  // Separate standard OIDC signing key. Legacy Ed25519 key/JWKS remain unchanged.
  let key;
  function keys(){
    if(key)return key;
    let privatePem=get('oidc_private_key');
    if(!privatePem){
      privatePem=generateKeyPairSync('rsa',{modulusLength:2048}).privateKey.export({type:'pkcs8',format:'pem'});
      set('oidc_private_key',privatePem);
    }
    const privateKey=createPrivateKey(privatePem),publicKey=createPublicKey(privateKey);
    const kid=hash(publicKey.export({type:'spki',format:'der'})).slice(0,24);
    key={privateKey,kid,jwk:{...publicKey.export({format:'jwk'}),use:'sig',alg:'RS256',kid}};
    return key;
  }
  const json=(res,status,data,headers={})=>send(res,status,JSON.stringify(data),'application/json; charset=utf-8',headers);
  const oauthError=(res,status,code,description,headers={})=>json(res,status,{error:code,error_description:description},headers);
  function responseURL(flow,params){
    const u=new URL(flow.target);for(const [k,v] of Object.entries(params))u.searchParams.set(k,v);
    if(flow.state)u.searchParams.set('state',flow.state);
    return u.href;
  }
  function profile(email,sub,scope){
    const allowed=new Set(scope.split(' ')),data={sub};
    if(email&&allowed.has('email'))Object.assign(data,{email,email_verified:true});
    if(allowed.has('profile'))Object.assign(data,{name:email?email.split('@')[0]:'微信用户',preferred_username:email?email.split('@')[0]:'user_'+sub.slice(0,12)});
    return data;
  }
  function discovery(issuer){return {issuer,authorization_endpoint:issuer+'/oidc/authorize',token_endpoint:issuer+'/oidc/token',userinfo_endpoint:issuer+'/oidc/userinfo',jwks_uri:issuer+'/oidc/jwks.json',scopes_supported:scopesSupported,response_types_supported:['code'],response_modes_supported:['query'],grant_types_supported:['authorization_code'],subject_types_supported:['public'],id_token_signing_alg_values_supported:['RS256'],token_endpoint_auth_methods_supported:['client_secret_basic','client_secret_post'],code_challenge_methods_supported:['S256'],claims_supported:['iss','sub','aud','exp','iat','nonce','at_hash','email','email_verified','name','preferred_username'],request_parameter_supported:false,request_uri_parameter_supported:false,claims_parameter_supported:false};}
  function authorize(req,res,url,issuer,secure){
    const p=url.searchParams,id=p.get('client_id')||'',target=p.get('redirect_uri')||'',c=active(id);
    if(!c||p.getAll('client_id').length!==1||p.getAll('redirect_uri').length!==1||!JSON.parse(c.redirects).includes(target))return error(res,'未登记的 OIDC 客户端或回调地址',400);
    const state=p.get('state')||'',flow={target,state};
    const fail=(code,description)=>redirect(res,responseURL(flow,{error:code,error_description:description}));
    if(!single(p)||state.length>1024||(p.get('nonce')||'').length>512)return error(res,'OIDC 请求参数无效',400);
    if(p.get('response_type')!=='code')return fail('unsupported_response_type','Only authorization code is supported');
    if(p.get('response_mode')&&!['query'].includes(p.get('response_mode')))return fail('invalid_request','Only query response mode is supported');
    const scope=[...new Set((p.get('scope')||'').split(/\s+/).filter(Boolean))];
    if(!scope.includes('openid')||scope.some(v=>!scopesSupported.includes(v)))return fail('invalid_scope','Use openid, email, profile');
    if(p.has('request')||p.has('request_uri')||p.has('claims')||p.has('max_age')||p.has('resource'))return fail('invalid_request','Unsupported authorization request parameter');
    if(p.get('prompt')==='none')return fail(session(req,'user')?'consent_required':'login_required','Interactive consent is required');
    if(p.get('prompt')&&!['consent'].includes(p.get('prompt')))return fail('invalid_request','Unsupported prompt');
    const challenge=p.get('code_challenge')||'';
    if((challenge&&!tokenShape(challenge))||(challenge&&p.get('code_challenge_method')!=='S256')||(!challenge&&p.has('code_challenge_method')))return fail('invalid_request','Use PKCE S256');
    if(!rate('oidc-auth:'+req.socket.remoteAddress,300,60))return fail('temporarily_unavailable','Try again later');
    cleanup();
    let browser=readCookie(req,ck);
    if(!tokenShape(browser))browser=rand();
    const idReq=rand();
    db.prepare('INSERT INTO oidc_requests VALUES(?,?,?,?,?,?,?,?,?)').run(hash(idReq),hash(browser),id,target,state,p.get('nonce')||'',scope.join(' '),challenge,now()+600);
    const continuation=issuer+'/oidc/continue?request='+idReq;
    return redirect(res,session(req,'user')?continuation:loginURL(continuation),{'Set-Cookie':cookie(ck,browser,secure,600)});
  }
  const flowFor=(req,id)=>tokenShape(id)&&tokenShape(readCookie(req,ck))?db.prepare('SELECT * FROM oidc_requests WHERE digest=? AND browser=? AND expires>?').get(hash(id),hash(readCookie(req,ck)),now()):null;
  function requiresEmail(req,id){const flow=flowFor(req,id),c=flow&&active(flow.client);return !c||c.require_email!==0;}
  function consentView(req,res,url,issuer){
    const id=url.searchParams.get('request'),flow=flowFor(req,id),c=flow&&active(flow.client);
    if(url.searchParams.getAll('request').length!==1||!flow||!c)return error(res,'OIDC 请求已失效，请返回原应用重新登录',400);
    const user=session(req,'user');
    if(!user)return redirect(res,loginURL(issuer+'/oidc/continue?request='+id));
    if(c.require_email&&!user.email)return redirect(res,'/bind-email?return_to='+encodeURIComponent(issuer+'/oidc/continue?request='+id));
    return send(res,200,page('应用授权',panel('<p class="identity">'+esc(user.email||'微信账号（未绑定邮箱）')+'</p><div class="confirm-box">允许 <strong>'+esc(c.name)+'</strong>（'+esc(new URL(flow.target).host)+'）获取你的身份'+(user.email&&flow.scope.includes('email')?'及已验证邮箱':'')+'？</div>'+
      formStart('/oidc/consent')+hidden('request',id)+hidden('decision','allow')+primary('确认并继续')+'</form>'+
      formStart('/oidc/consent')+hidden('request',id)+hidden('decision','deny')+ghost('取消')+'</form>')));
  }
  async function consent(req,res,issuer){
    const f=await form(req),id=f.get('request'),decision=f.get('decision'),user=session(req,'user'),flow=flowFor(req,id);
    if(!single(f)||!user||!flow||!active(flow.client)||!['allow','deny'].includes(decision))return error(res,'OIDC 授权已失效，请重新开始',401);
    if(decision==='allow'&&requiresEmail(req,id)&&!user.email)return error(res,'此应用需要已验证邮箱，请先绑定邮箱',403);
    if(!rate('oidc-consent:'+user.account_id,100,600))return error(res,'授权过于频繁',429);
    db.exec('BEGIN IMMEDIATE');
    let code;
    try{
      if(!db.prepare('DELETE FROM oidc_requests WHERE digest=? AND browser=? AND expires>?').run(hash(id),hash(readCookie(req,ck)),now()).changes)throw Error('used');
      if(decision==='allow'){
        const sub=user.account_id;
        if(user.email)db.prepare('INSERT OR IGNORE INTO oidc_subjects(email,sub) VALUES(?,?)').run(user.email,sub);
        code=rand();db.prepare('INSERT INTO oidc_codes VALUES(?,?,?,?,?,?,?,?,?)').run(hash(code),flow.client,flow.target,user.email,sub,flow.nonce,flow.scope,flow.challenge,now()+120);
        audit(user.email,'issued',new URL(flow.target).origin,sub);
      }
      db.exec('COMMIT');
    }catch(e){db.exec('ROLLBACK');throw e;}
    return redirect(res,responseURL(flow,decision==='allow'?{code}:{error:'access_denied',error_description:'User declined'}));
  }
  function credentials(req,f){
    const auth=req.headers.authorization||'';
    let id=f.get('client_id')||'',secret=f.get('client_secret')||'';
    if(auth){
      if(!/^Basic [A-Za-z0-9+/=]+$/i.test(auth)||f.has('client_secret'))return null;
      try{
        const value=Buffer.from(auth.slice(6),'base64').toString(),at=value.indexOf(':');
        if(at<0)return null;
        const bid=decodeURIComponent(value.slice(0,at).replaceAll('+',' '));
        if(id&&id!==bid)return null;
        id=bid;secret=decodeURIComponent(value.slice(at+1).replaceAll('+',' '));
      }catch{return null;}
    }
    if(!id||!tokenShape(secret))return null;
    const c=active(id);
    return c&&equal(c.secret_digest,hash(secret))?c:null;
  }
  async function token(req,res,issuer){
    let f;try{f=await form(req);}catch{return oauthError(res,400,'invalid_request','Expected URL-encoded form');}
    if(!single(f))return oauthError(res,400,'invalid_request','Duplicate parameter');
    if(!rate('oidc-token:'+req.socket.remoteAddress,600,60))return oauthError(res,429,'temporarily_unavailable','Try later');
    const c=credentials(req,f);
    if(!c)return oauthError(res,401,'invalid_client','Client authentication failed',{'WWW-Authenticate':'Basic realm="OneAuth"'});
    if(f.get('grant_type')!=='authorization_code')return oauthError(res,400,'unsupported_grant_type','Only authorization_code is supported');
    const code=f.get('code'),target=f.get('redirect_uri'),verifier=f.get('code_verifier')||'';
    if(!tokenShape(code)||!target)return oauthError(res,400,'invalid_grant','Authorization code or redirect invalid');
    const row=db.prepare('SELECT * FROM oidc_codes WHERE digest=? AND expires>?').get(hash(code),now());
    if(!row||row.client!==c.id||row.target!==target||!JSON.parse(c.redirects).includes(target)||
       (row.challenge&&(!/^[A-Za-z0-9._~-]{43,128}$/.test(verifier)||!equal(row.challenge,createHash('sha256').update(verifier).digest('base64url'))))||
       (!row.challenge&&verifier))return oauthError(res,400,'invalid_grant','Authorization code invalid or expired');
    const access=rand(),issued=now(),k=keys();
    const claims={iss:issuer,aud:c.id,iat:issued,exp:issued+300,...profile(row.email,row.sub,row.scope),at_hash:createHash('sha256').update(access).digest().subarray(0,16).toString('base64url')};
    if(row.nonce)claims.nonce=row.nonce;
    const data=b64({alg:'RS256',typ:'JWT',kid:k.kid})+'.'+b64(claims);
    const idToken=data+'.'+sign('RSA-SHA256',Buffer.from(data),k.privateKey).toString('base64url');
    db.exec('BEGIN IMMEDIATE');
    try{
      if(!db.prepare('DELETE FROM oidc_codes WHERE digest=? AND client=? AND expires>?').run(hash(code),c.id,now()).changes){db.exec('ROLLBACK');return oauthError(res,400,'invalid_grant','Code already used');}
      db.prepare('INSERT INTO oidc_access VALUES(?,?,?,?,?,?)').run(hash(access),c.id,row.email,row.sub,row.scope,issued+900);
      db.exec('COMMIT');
    }catch(e){db.exec('ROLLBACK');throw e;}
    cleanup();
    return json(res,200,{access_token:access,token_type:'Bearer',expires_in:900,id_token:idToken,scope:row.scope},{Pragma:'no-cache'});
  }
  function userinfo(req,res){
    const m=/^Bearer ([A-Za-z0-9_-]{43})$/i.exec(req.headers.authorization||'');
    const row=m&&db.prepare('SELECT * FROM oidc_access WHERE digest=? AND expires>?').get(hash(m[1]),now());
    if(!row||!active(row.client))return oauthError(res,401,'invalid_token','Access token invalid or expired',{'WWW-Authenticate':'Bearer error="invalid_token"'});
    return json(res,200,profile(row.email,row.sub,row.scope));
  }
  async function handle(req,res,url,issuer,secure){
    const p=url.pathname;
    if(!stableIssuer(issuer))return error(res,'OIDC 需要固定 HTTPS 发行方',400);
    if(p==='/.well-known/openid-configuration'&&req.method==='GET')return json(res,200,discovery(issuer),{'Access-Control-Allow-Origin':'*'});
    if(p==='/oidc/jwks.json'&&req.method==='GET')return json(res,200,{keys:[keys().jwk]},{'Access-Control-Allow-Origin':'*'});
    if(p==='/oidc/authorize'&&req.method==='GET')return authorize(req,res,url,issuer,secure);
    if(p==='/oidc/continue'&&req.method==='GET')return consentView(req,res,url,issuer);
    if(p==='/oidc/consent'&&req.method==='POST')return await consent(req,res,issuer);
    if(p==='/oidc/token'&&req.method==='POST')return await token(req,res,issuer);
    if(p==='/oidc/userinfo'&&['GET','POST'].includes(req.method))return userinfo(req,res);
    return error(res,'OIDC 接口或方法不存在',404);
  }
  const panelFor=base=>{
    const rows=db.prepare('SELECT id,name,redirects,enabled,require_email FROM oidc_clients ORDER BY created DESC,id').all();
    const confirmation='<label><input type="checkbox" name="confirm" value="yes" required> 确认操作（会使旧授权失效）</label>';
    return panel('<h2>OIDC 应用</h2><p class="subtle">为 NewAPI 等标准 OIDC 客户端登记精确回调地址。<a href="/.well-known/openid-configuration">Discovery</a> · <a href="/guide#oidc">接入指南</a></p>'+
      formStart(base+'/oidc/create')+field('客户端 ID（例如 newapi）','name="client_id" required pattern="[a-z][a-z0-9_-]{1,63}" maxlength="64"')+
      field('应用名称','name="name" required maxlength="80"')+field('回调地址（完整 URL）','name="redirect_uri" type="url" required maxlength="2048"')+
      '<label>邮箱要求 <select class="select select-sm" name="require_email"><option value="0">可选</option><option value="1">必须</option></select></label>'+primary('创建客户端')+'</form>'+
      '<div class="scroll-table"><table class="table table-sm"><thead><tr><th>客户端</th><th>回调地址</th><th>状态</th><th>邮箱</th><th>操作</th></tr></thead><tbody>'+
      rows.map(c=>'<tr><td>'+esc(c.name)+'<br><code>'+esc(c.id)+'</code></td><td>'+JSON.parse(c.redirects).map(esc).join('<br>')+'</td><td>'+(c.enabled?'启用':'停用')+'</td><td>'+(c.require_email?'必须':'可选')+'</td><td>'+
        formStart(base+'/oidc/email-policy')+hidden('client_id',c.id)+hidden('require_email',c.require_email?'0':'1')+confirmation+ghost(c.require_email?'改为可选':'改为必须')+'</form>'+
        formStart(base+'/oidc/toggle')+hidden('client_id',c.id)+hidden('enabled',c.enabled?'0':'1')+confirmation+ghost(c.enabled?'停用':'启用')+'</form>'+
        formStart(base+'/oidc/rotate')+hidden('client_id',c.id)+confirmation+ghost('轮换密钥')+'</form></td></tr>').join('')+'</tbody></table></div>');
  };
  const secretPage=(res,id,secret,base)=>send(res,200,page('客户端已准备好',panel('<p>Client ID：<code>'+esc(id)+'</code></p><p>Client Secret（仅此一次显示，请保存到目标服务端安全配置）：</p><pre><code>'+esc(secret)+'</code></pre><p class="subtle">不要把密钥写入仓库或分享给普通用户。</p><a class="btn btn-primary btn-block" href="'+base+'">返回管理后台</a>')));
  function manage(req,res,p,f,base){
    if(!single(f))return error(res,'请求参数错误',400);
    const id=f.get('client_id')||'';
    if(!/^[a-z][a-z0-9_-]{1,63}$/.test(id))return error(res,'客户端 ID 格式错误',400);
    if(p===base+'/oidc/create'){
      const name=(f.get('name')||'').trim();let target;
      try{target=exactRedirect(f.get('redirect_uri'));}catch(e){return error(res,e.message,400);}
      if(!name||name.length>80)return error(res,'应用名称错误',400);
      if(client(id))return error(res,'此客户端已存在',409);
      const secret=rand();
      const policy=f.get('require_email')??'0';
      if(!['0','1'].includes(policy))return error(res,'邮箱要求无效',400);
      db.prepare('INSERT INTO oidc_clients(id,name,secret_digest,redirects,enabled,created,require_email) VALUES(?,?,?,?,1,?,?)').run(id,name,hash(secret),JSON.stringify([target]),now(),Number(policy));
      return secretPage(res,id,secret,base);
    }
    if(!client(id))return error(res,'客户端不存在',404);
    if(f.get('confirm')!=='yes')return error(res,'请明确确认此操作',400);
    if(p===base+'/oidc/email-policy'&&['0','1'].includes(f.get('require_email'))){
      db.exec('BEGIN IMMEDIATE');try{db.prepare('UPDATE oidc_clients SET require_email=? WHERE id=?').run(Number(f.get('require_email')),id);revoke(id);db.exec('COMMIT');}catch(e){db.exec('ROLLBACK');throw e;}
      return redirect(res,base);
    }
    if(p===base+'/oidc/toggle'&&['0','1'].includes(f.get('enabled'))){
      db.exec('BEGIN IMMEDIATE');try{db.prepare('UPDATE oidc_clients SET enabled=? WHERE id=?').run(Number(f.get('enabled')),id);revoke(id);db.exec('COMMIT');}catch(e){db.exec('ROLLBACK');throw e;}
      return redirect(res,base);
    }
    if(p===base+'/oidc/rotate'){
      const secret=rand();
      db.exec('BEGIN IMMEDIATE');try{db.prepare('UPDATE oidc_clients SET secret_digest=? WHERE id=?').run(hash(secret),id);revoke(id);db.exec('COMMIT');}catch(e){db.exec('ROLLBACK');throw e;}
      return secretPage(res,id,secret,base);
    }
    return error(res,'操作不存在',404);
  }
  return {handle,panelFor,manage,requiresEmail};
}
