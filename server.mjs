import http from 'node:http';
import { DatabaseSync } from 'node:sqlite';
import { randomBytes, randomInt, generateKeyPairSync, createPrivateKey, createPublicKey, sign, createHash, createHmac, timingSafeEqual, scryptSync } from 'node:crypto';
import { mkdirSync, chmodSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { sendMail } from './smtp.mjs';
import { authorizeWechat, exchangeWechat, loadWechatCredentials } from './wechat.mjs';
import {createOidc,internalDestination} from './oidc.mjs';
import packageInfo from './package.json' with { type: 'json' };

const revision = process.env.ONEAUTH_REVISION || '';

const rand=()=>randomBytes(32).toString('base64url');
const hash=x=>createHash('sha256').update(x).digest('hex');
const equal=(a,b)=>typeof a==='string'&&typeof b==='string'&&a.length===b.length&&timingSafeEqual(Buffer.from(a),Buffer.from(b));
const esc=x=>String(x??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const b64=x=>Buffer.from(JSON.stringify(x)).toString('base64url');
const emailOK=x=>typeof x==='string'&&x.length<=254&&/^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9.-]+\.[a-z]{2,}$/i.test(x);
const validPassword=p=>typeof p==='string'&&p.length>=8&&p.length<=128&&Buffer.byteLength(p)<=512;
const now=()=>Math.floor(Date.now()/1000);
const loopback=x=>['localhost','127.0.0.1','[::1]'].includes(x);
export function safeTarget(raw){
  if(!raw)return '';
  if(raw.length>2048)throw Error('回调地址过长');
  const u=new URL(raw);
  if(u.username||u.password||u.hash||!(u.protocol==='https:'||(u.protocol==='http:'&&loopback(u.hostname))))throw Error('回调地址必须为 HTTPS，本地开发可用 HTTP');
  if(u.searchParams.has('token'))throw Error('回调地址不能包含保留参数 token');
  u.search=u.searchParams.toString();
  return u.href;
}
const build = /^[a-f0-9]{40}$/.test(revision)
  ? ' · <code title="'+revision+'">'+revision.slice(0,12)+'</code>'
  : '';
const footer = '<footer><small>OneAuth · 统一身份认证 · v'+esc(packageInfo.version)+build+'</small></footer>';
const assets = {
  '/assets/daisyui.css': readFileSync(new URL('./public/daisyui.css',import.meta.url),'utf8'),
  '/assets/oneauth.css': readFileSync(new URL('./public/oneauth.css',import.meta.url),'utf8')
};
const appDirectory = new Map([
  ['https://team.minapp.xin', {name:'Multica', description:'在同一个看板上协调团队与编程 Agent。', icon:'multica'}],
  ['https://skillhub.minapp.xin', {name:'jie-skills', description:'发现、分享和安装 Agent 技能。', icon:'jie-skills'}],
  ['https://taibu.minapp.xin', {name:'太卜', description:'八字排盘、紫微斗数与 AI 命理咨询。', icon:'taibu'}],
  ['https://m.minapp.xin', {name:'MIAO', description:'发布静态网页和文件，生成可分享的链接。', mark:'m'}]
]);
const appIcons = new Map([...appDirectory.values()].filter(app=>app.icon).map(({icon})=>[
  '/assets/app-icons/'+icon+'.png', readFileSync(new URL('./public/app-icons/'+icon+'.png',import.meta.url))
]));

function recentAppLink(address,lastUsed){
  const app=appDirectory.get(address.origin);
  const date=new Date(lastUsed*1000);
  const time=date.toLocaleString('zh-CN',{timeZone:'Asia/Shanghai',hour12:false});
  const icon=app?.icon
    ? '<img src="/assets/app-icons/'+esc(app.icon)+'.png" width="32" height="32" alt="">'
    : '<span class="app-mark'+(app?.mark?' app-mark-miao':'')+'" aria-hidden="true">'+esc(app?.mark??address.hostname[0].toUpperCase())+'</span>';
  return '<li><a href="'+esc(address.origin+'/')+'" rel="noreferrer">'+icon+'<span class="app-info">'+
    '<strong class="app-name">'+esc(app?.name??address.host)+'</strong>'+
    (app?'<span class="app-description">'+esc(app.description)+'</span>':'')+
    '<span class="app-meta">'+(app?'<small>'+esc(address.host)+'</small>':'')+
    '<time datetime="'+date.toISOString()+'" title="北京时间">'+esc(time)+'</time></span>'+
    '</span><span class="app-arrow" aria-hidden="true">↗</span></a></li>';
}
const panel=body=>'<section class="card card-border card-sm panel"><div class="card-body">'+body+'</div></section>';
const formStart=(action,cls='stack')=>'<form class="'+cls+'" method="post" action="'+action+'">';
const field=(title,attrs,cls='')=>'<label class="field '+cls+'">'+title+'<input class="input input-sm" '+attrs+'></label>';
const primary=title=>'<button class="btn btn-primary btn-block" type="submit">'+title+'</button>';
const settingsPath='/settings/password';
const wechatSettings='/settings/wechat';
const wechatStart='/auth/wechat/start';
const wechatCallback='/auth/wechat/callback';
const wechatEmail='/auth/wechat/email';
const wechatCookie='oa_wechat';
const wechatDuration=600;
const wechatNotices={
  retry:'微信授权未完成，请重新扫码。',
  account:'当前邮箱会话已更换，请重新开始。',
  taken:'该微信已绑定到另一个 OneAuth 账号。',
  expired:'微信验证已过期，请重新扫码。',
  profile:'请用当前已绑定的微信扫码。'
};
const scriptPolicy="default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";
const wechatPagePolicy=scriptPolicy
  .replace("img-src 'self'","img-src 'self' https://qlogo.cn https://*.qlogo.cn")
  .replace("form-action 'self'","form-action 'self' https://open.weixin.qq.com");
const otpScript='<script src="/assets/otp.js" defer></script>';
const ghost=title=>'<button class="btn btn-ghost btn-block btn-sm" type="submit">'+title+'</button>';
function page(title,body,{wide=false,guide=false,kicker='统一身份'}={}){
  return '<!doctype html><html lang="zh-CN" data-theme="light"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>'+esc(title)+' · OneAuth</title><link rel="stylesheet" href="/assets/daisyui.css"><link rel="stylesheet" href="/assets/oneauth.css"></head><body><header class="header"><div class="header-inner"><a class="brand" href="/"><span class="brand-icon" aria-hidden="true"></span>OneAuth</a></div></header><main class="shell'+(wide?' wide':guide?' guide':'')+'"><div class="page-heading">'+(kicker?'<small class="kicker">'+esc(kicker)+'</small>':'')+'<h1>'+esc(title)+'</h1></div><div class="stack">'+body+'</div>'+footer+'</main></body></html>';
}
function integrationGuide(){
  const code=value=>'<pre><code>'+esc(value)+'</code></pre>';
  const step=(n,title,body)=>panel('<h2><span class="step-number">'+n+'</span> '+title+'</h2>'+body);
  const issuer='https://oneauth.minapp.xin';
  const begin='const callback = new URL("/auth/callback", APP_ORIGIN);\ncallback.searchParams.set("state", state);\nconst login = new URL("/login", "'+issuer+'");\nlogin.searchParams.set("return_to", callback.href);\n// 在浏览器跳转至 login.href';
  const verifyExample='import { verifyIdentity } from "./verify.mjs";\nconst publicKey = await (await fetch("'+issuer+'/public-key.pem")).text();\nconst { email } = verifyIdentity(token, {\n  publicKey, issuer: "'+issuer+'",\n  callback: originalCallback\n});';
  return page('第三方接入指南',
    '<p class="subtle">快速接入使用 OneAuth 轻量签名，不需要 Client ID / Secret；支持 OIDC 的应用可使用标准接入。</p>'+
    step('01','发起登录','<p>在应用内生成随机 state，短时保存并绑定浏览器会话。将包含 state 的 HTTPS 回调地址作为 <code>return_to</code>，编码后跳转。</p>'+code(begin))+
    step('02','接收回调','<p>用户完成登录并确认目标网站后，OneAuth 通过 GET 跳回你的应用，保留原有查询参数并追加 <code>token</code>。已有 OneAuth 会话可免重复邮箱验证码。</p>'+code('https://app.example.com/auth/callback?state=STATE&token=JWT'))+
    step('03','验证身份','<p>回调核对并消费 state，从可信 OneAuth 源获取公钥，使用 Ed25519 验签；同时检查 <code>iss</code>、<code>aud</code>（原始完整回调 URL，含 state、不含 token）、<code>iat</code>、<code>exp</code>（60 秒）。下面是服务端 Node.js 示例：</p>'+code(verifyExample)+'<p class="subtle">实际代码见 <a href="https://github.com/tans/oneauth/blob/main/verify.mjs" rel="noreferrer">verify.mjs</a>。纯静态网页可使用 <a href="https://github.com/tans/oneauth/blob/main/verify-browser.mjs" rel="noreferrer">浏览器示例</a> 验签用于界面展示，不用于保护业务数据。</p>')+
    step('04','建立自己的登录状态','<p>既有应用依据已验证邮箱，新应用在管理员明确设为邮箱可选后以 issuer + sub 建立独立用户身份、业务权限和安全会话，随即重定向到不含 token 的页面。禁止把 token 写入日志、长期存储或第三方分析；回调页设置 no-referrer。OneAuth 只证明身份，不决定应用权限。邮箱可选应用使用 requireEmail:false，不能将空邮箱当作账号。</p>')+
    panel('<h2 id="oidc">标准 OIDC 接入（NewAPI 等）</h2><p>管理员先在后台登记客户端和精确回调地址，保存 Client ID / Secret。应用端配置 <code>'+issuer+'/.well-known/openid-configuration</code>，使用授权码流程和 <code>openid profile email</code>。NewAPI 内置 OIDC 需要邮箱；免邮箱请使用自定义 OAuth 并映射 sub。旧用户先登录原应用再绑定第三方身份，不自动合并账号。</p><p><a href="/.well-known/openid-configuration">OIDC Discovery</a> · <a href="/oidc/jwks.json">OIDC JWKS</a></p>')+
    panel('<h2>接入资源</h2><div class="resource-links"><a href="/public-key.pem">公钥 PEM</a><a href="/.well-known/jwks.json">JWKS</a><a href="/llms.txt">Agent 接入（llms.txt）</a><a href="https://github.com/tans/miao/blob/main/publisher/oneauth.mjs" rel="noreferrer">实际接入示例</a></div>'),
    {guide:true,kicker:''});
}
const hidden=(name,value)=>'<input type="hidden" name="'+esc(name)+'" value="'+esc(value)+'">';
function send(res,status,body,type='text/html; charset=utf-8',additional={}){
  // HTML forms need their same-origin Origin header for the POST check below.
  const referrerPolicy=type.startsWith('text/html')?'same-origin':'no-referrer';
  res.writeHead(status,{'Content-Type':type,'Cache-Control':'no-store','Referrer-Policy':referrerPolicy,'X-Content-Type-Options':'nosniff','Content-Security-Policy':"default-src 'none'; style-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self' https: http://localhost:* http://127.0.0.1:* http://[::1]:*",...additional});
  res.end(body);
}
const redirect=(res,to,headers={})=>send(res,303,'','text/plain',{'Location':to,...headers});
async function form(req){if(!req.headers['content-type']?.startsWith('application/x-www-form-urlencoded'))throw Error('请求格式不正确');let bytes=0,buf=[];for await(const c of req){bytes+=c.length;if(bytes>16384)throw Error('请求过大');buf.push(c)}return new URLSearchParams(Buffer.concat(buf).toString())}
const cookie=(name,value,secure,age)=>name+'='+value+'; HttpOnly; SameSite=Lax; Path=/; Max-Age='+age+(secure?'; Secure':'');
function readCookie(req,name){return (req.headers.cookie||'').split(';').map(x=>x.trim()).find(x=>x.startsWith(name+'='))?.slice(name.length+1)||''}

export function createApp({dbPath='data/oneauth.sqlite',publicUrl='',deliver=sendMail,initialAdminPassword=process.env.ONEAUTH_ADMIN_PASSWORD||'',wechat=null,wechatFetch=fetch,adminEmails=process.env.ONEAUTH_ADMIN_EMAILS||''}={}){
  if(publicUrl){const u=new URL(publicUrl);if(u.origin!==publicUrl||!(u.protocol==='https:'||(u.protocol==='http:'&&loopback(u.hostname))))throw Error('PUBLIC_URL must be an HTTPS origin or loopback HTTP origin');}
  if(wechat&&!publicUrl)throw Error('微信扫码登录需要固定的 PUBLIC_URL');
  const managedEmails=new Set(String(adminEmails).split(',').map(s=>s.trim().toLowerCase()).filter(Boolean));
  if([...managedEmails].some(e=>!emailOK(e)))throw Error('ONEAUTH_ADMIN_EMAILS 必须为逗号分隔的有效邮箱');
  const isManagedAdmin=user=>!!user&&managedEmails.has(user.email);
  if(dbPath!==':memory:'){mkdirSync(path.dirname(dbPath),{recursive:true,mode:0o700});}
  const db=new DatabaseSync(dbPath);
  if(dbPath!==':memory:')chmodSync(dbPath,0o600);
  db.exec(`PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000;
  CREATE TABLE IF NOT EXISTS config(k TEXT PRIMARY KEY,v TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS users(email TEXT PRIMARY KEY, created INTEGER NOT NULL,last_login INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS user_passwords(email TEXT PRIMARY KEY,digest TEXT NOT NULL,updated INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS otp(email TEXT PRIMARY KEY,digest TEXT NOT NULL,expires INTEGER NOT NULL,created INTEGER NOT NULL,tries INTEGER DEFAULT 0);
  CREATE TABLE IF NOT EXISTS sessions(digest TEXT PRIMARY KEY,email TEXT NOT NULL,role TEXT NOT NULL,expires INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, email TEXT NOT NULL, kind TEXT NOT NULL,target TEXT NOT NULL,at INTEGER NOT NULL);
  CREATE INDEX IF NOT EXISTS audit_email_kind_target ON audit(email,kind,target);
  CREATE TABLE IF NOT EXISTS rate(bucket TEXT PRIMARY KEY, start INTEGER NOT NULL,count INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS wechat_links(app_id TEXT NOT NULL, subject TEXT NOT NULL, email TEXT NOT NULL,
    PRIMARY KEY(app_id,subject), UNIQUE(app_id,email));
  CREATE TABLE IF NOT EXISTS wechat_profiles(app_id TEXT NOT NULL, subject TEXT NOT NULL,
    nickname TEXT NOT NULL, avatar TEXT NOT NULL, PRIMARY KEY(app_id,subject),
    FOREIGN KEY(app_id,subject) REFERENCES wechat_links(app_id,subject) ON DELETE CASCADE);`);
  db.exec(`CREATE TABLE IF NOT EXISTS oidc_subjects(email TEXT PRIMARY KEY,sub TEXT UNIQUE NOT NULL);
    CREATE TABLE IF NOT EXISTS accounts(id TEXT PRIMARY KEY,email TEXT UNIQUE,created INTEGER NOT NULL,last_login INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS wechat_accounts(app_id TEXT NOT NULL,subject TEXT NOT NULL,account_id TEXT UNIQUE NOT NULL,nickname TEXT NOT NULL,avatar TEXT NOT NULL,PRIMARY KEY(app_id,subject));
    CREATE TABLE IF NOT EXISTS legacy_app_policies(origin TEXT PRIMARY KEY,require_email INTEGER NOT NULL);`);
  for(const [table,column] of [['sessions','account_id'],['audit','account_id']]){
    if(!db.prepare('PRAGMA table_info('+table+')').all().some(c=>c.name===column))db.exec('ALTER TABLE '+table+' ADD COLUMN '+column+' TEXT');
  }
  // Existing published OIDC subjects take precedence over newly generated IDs.
  for(const u of db.prepare('SELECT u.*,s.sub FROM users u LEFT JOIN oidc_subjects s ON s.email=u.email WHERE NOT EXISTS(SELECT 1 FROM accounts a WHERE a.email=u.email)').all())
    db.prepare('INSERT INTO accounts VALUES(?,?,?,?)').run(u.sub||rand(),u.email,u.created,u.last_login);
  // Legacy sub values are 43 base64url characters; new ones use the same format.
  function accountFor(email){
    let row=db.prepare('SELECT * FROM accounts WHERE email=?').get(email);
    if(!row){
      const id=db.prepare('SELECT sub FROM oidc_subjects WHERE email=?').get(email)?.sub||rand();
      db.prepare('INSERT INTO accounts VALUES(?,?,?,?)').run(id,email,now(),now());
      row=db.prepare('SELECT * FROM accounts WHERE id=?').get(id);
    }
    db.prepare('INSERT OR IGNORE INTO oidc_subjects VALUES(?,?)').run(email,row.id);
    return row;
  }
  const legacyRequiresEmail=target=>!target?false:db.prepare('SELECT require_email FROM legacy_app_policies WHERE origin=?').get(new URL(target).origin)?.require_email!==0;
  const get=k=>db.prepare('SELECT v FROM config WHERE k=?').get(k)?.v;
  const set=(k,v)=>db.prepare('INSERT INTO config VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v').run(k,v);
  if(!get('private_key')){const {privateKey,publicKey}=generateKeyPairSync('ed25519');set('private_key',privateKey.export({format:'pem',type:'pkcs8'}));set('public_key',publicKey.export({format:'pem',type:'spki'}));}
  if(!get('otp_key'))set('otp_key',rand());
  const passwordHash=password=>{const salt=rand();return salt+':'+scryptSync(password,salt,32).toString('hex');};
  const dummyPasswordHash=passwordHash(rand());
  function checkPassword(password,stored){const [salt,digest]=stored.split(':');return equal(digest,scryptSync(password,salt,32).toString('hex'));}
  if(!get('admin_password')){
    const initial=initialAdminPassword||'000000';
    if(!/^\d{6}$/.test(initial))throw Error('首次管理员密码须为六位数字');
    set('admin_password',passwordHash(initial));
  }
  db.prepare("DELETE FROM config WHERE k='setup_hash'").run();
  const key=createPrivateKey(get('private_key')),pub=createPublicKey(key),jwk=pub.export({format:'jwk'}),kid=hash(pub.export({format:'der',type:'spki'})).slice(0,24);
  const pem=pub.export({format:'pem',type:'spki'});
  function mint(user,target,issuer){const issued=now();const data=b64({alg:'EdDSA',typ:'JWT',kid})+'.'+b64({iss:issuer,aud:target,sub:user.account_id,...(user.email?{email:user.email,email_verified:true}:{}),iat:issued,exp:issued+60});return data+'.'+sign(null,Buffer.from(data),key).toString('base64url');}
  const audit=(email,kind,target='',accountId=null)=>db.prepare('INSERT INTO audit(email,kind,target,at,account_id) VALUES(?,?,?,?,?)').run(email||'',kind,target,now(),accountId);
  function session(req,role){
    const name=role==='admin'?'oa_admin':'oa_user',row=db.prepare('SELECT * FROM sessions WHERE digest=? AND role=? AND expires>?').get(hash(readCookie(req,name)),role,now());
    if(!row||role==='admin')return row;
    const account=row.account_id?db.prepare('SELECT * FROM accounts WHERE id=?').get(row.account_id):emailOK(row.email)?accountFor(row.email):null;
    return account?{...row,email:account.email||'',account_id:account.id}:null;
  }
  function createSession(email,role,accountId=null){db.prepare('DELETE FROM sessions WHERE expires<=?').run(now());const token=rand();db.prepare('INSERT INTO sessions(digest,email,role,expires,account_id) VALUES(?,?,?,?,?)').run(hash(token),email||'',role,now()+(role==='admin'?43200:604800),accountId);return token;}
  function rate(bucket,limit,period){const t=now();const r=db.prepare('SELECT * FROM rate WHERE bucket=?').get(bucket);if(!r||r.start+period<=t){db.prepare('INSERT INTO rate VALUES(?,?,1) ON CONFLICT(bucket) DO UPDATE SET start=excluded.start,count=1').run(bucket,t);return true}if(r.count>=limit)return false;db.prepare('UPDATE rate SET count=count+1 WHERE bucket=?').run(bucket);return true;}
  const otpDigest=(email,code)=>createHmac('sha256',get('otp_key')).update(email+'\0'+code).digest('hex');
  const loginURL=(target,mode='')=>'/login?return_to='+encodeURIComponent(target)+(mode?'&mode='+mode:'');
  function completeLogin(res,e,t,secure,location=loginURL(t),additionalCookies=[]){
    db.prepare('INSERT INTO users VALUES(?,?,?) ON CONFLICT(email) DO UPDATE SET last_login=excluded.last_login').run(e,now(),now());
    const account=accountFor(e);
    return completeAccount(res,account,t,secure,location,additionalCookies);
  }
  function completeAccount(res,account,t,secure,location=loginURL(t),additionalCookies=[]){
    db.prepare('UPDATE accounts SET last_login=? WHERE id=?').run(now(),account.id);
    audit(account.email,'login','',account.id);
    return redirect(res,location,{'Set-Cookie':[cookie('oa_user',createSession(account.email,'user',account.id),secure,604800),...additionalCookies]});
  }
  const error=(res,msg,status=400)=>send(res,status,page('无法完成',panel('<div class="alert alert-error alert-soft native-alert" role="alert">'+esc(msg)+'</div><a class="btn btn-ghost btn-block" href="/">返回首页</a>')));
  const wechatFlows=new Map();
  const wechatLinkFor=email=>db.prepare(`SELECT links.subject, profiles.nickname, profiles.avatar
    FROM wechat_links links LEFT JOIN wechat_profiles profiles USING(app_id,subject)
    WHERE links.app_id=? AND links.email=?`).get(wechat.appId,email);
  function saveWechatProfile(subject,profile){
    if(profile)db.prepare(`INSERT INTO wechat_profiles(app_id,subject,nickname,avatar) VALUES(?,?,?,?)
      ON CONFLICT(app_id,subject) DO UPDATE SET nickname=excluded.nickname,avatar=excluded.avatar`)
      .run(wechat.appId,subject,profile.nickname,profile.avatar);
  }
  function wechatProfile(profile){
    return '<div class="wechat-profile">'+
      (profile?.avatar?'<img src="'+esc(profile.avatar)+'" width="40" height="40" alt="" referrerpolicy="no-referrer">':
        '<span class="wechat-avatar" aria-hidden="true">微</span>')+
      '<strong>'+esc(profile?.nickname||'未获取微信昵称')+'</strong></div>';
  }
  const standaloneWechat=subject=>db.prepare('SELECT * FROM wechat_accounts WHERE app_id=? AND subject=?').get(wechat.appId,subject);
  const standaloneFor=user=>user&&!user.email?db.prepare('SELECT * FROM wechat_accounts WHERE account_id=?').get(user.account_id):null;
  function beginEmailBinding(req,res,user,target,secure){
    const linked=standaloneFor(user);
    if(!linked)return error(res,'没有可绑定邮箱的微信身份',403);
    for(const [k,v] of wechatFlows)if(v.expires<=now())wechatFlows.delete(k);
    if(wechatFlows.size>=1000)return error(res,'请求较多，请稍后再试',429);
    wechatFlows.delete(readCookie(req,wechatCookie));
    const browser=rand();
    wechatFlows.set(browser,{subject:linked.subject,profile:{nickname:linked.nickname,avatar:linked.avatar},session:user.digest,accountId:user.account_id,target,expires:now()+wechatDuration});
    return redirect(res,wechatEmail,{'Set-Cookie':cookie(wechatCookie,browser,secure,wechatDuration)});
  }
  const wechatOwner=subject=>db.prepare('SELECT email FROM wechat_links WHERE app_id=? AND subject=?').get(wechat.appId,subject)?.email;
  function wechatButton(target,linking=false,label='前往微信扫码'){
    return formStart(wechatStart)+hidden('return_to',target)+
      (linking?hidden('intent','link')+primary(label):ghost('微信扫码登录'))+'</form>';
  }
  function pendingLink(req,user){
    const browser=readCookie(req,wechatCookie),flow=wechatFlows.get(browser);
    if(flow?.subject&&flow.expires>now()&&flow.session===(user?.digest??null))return {browser,flow};
  }
  async function continueWechat(req,res,flow,subject,profile,user,secure){
    const browser=rand();
    const waiting={subject,profile,session:flow.session,target:flow.target,expires:now()+wechatDuration};
    wechatFlows.set(browser,waiting);
    if(user){
      const result=await requestOtp(req,user.email,{browser,flow:waiting});
      if(result.status!==200)waiting.notice=result.notice;
    }
    return redirect(res,user?wechatSettings:wechatEmail,{'Set-Cookie':cookie(wechatCookie,browser,secure,wechatDuration)});
  }
  function startWechat(req,res,user,target,linking,secure){
    for(const [browser,flow] of wechatFlows)if(flow.expires<=now())wechatFlows.delete(browser);
    if(wechatFlows.size>=1000||!rate('wechat-start:'+req.socket.remoteAddress,120,600))return error(res,'扫码请求较多，请稍后再试',429);
    wechatFlows.delete(readCookie(req,wechatCookie));
    const browser=rand(),state=randomBytes(24).toString('hex');
    wechatFlows.set(browser,{state,expires:now()+wechatDuration,target,session:linking?user.digest:null});
    return redirect(res,authorizeWechat(wechat.appId,publicUrl+wechatCallback,state),{'Set-Cookie':cookie(wechatCookie,browser,secure,wechatDuration)});
  }
  async function finishWechat(req,res,url,secure){
    const browser=readCookie(req,wechatCookie),flow=wechatFlows.get(browser);
    const clear={'Set-Cookie':cookie(wechatCookie,'',secure,0)};
    const restart=()=>redirect(res,loginURL('')+'&wechat=retry');
    const states=url.searchParams.getAll('state'),codes=url.searchParams.getAll('code');
    if(!flow?.state||flow.expires<=now()||states.length!==1||!equal(flow.state,states[0]))return restart();
    wechatFlows.delete(browser);
    const back=(notice)=>redirect(res,flow.session?wechatSettings+'?wechat='+notice:loginURL(flow.target)+'&wechat='+notice,clear);
    if(codes.length!==1||!/^[A-Za-z0-9_-]{1,256}$/.test(codes[0]))return back('retry');
    if(flow.session&&session(req,'user')?.digest!==flow.session)return back('account');
    let authorized;
    try{authorized=await exchangeWechat(wechat,codes[0],wechatFetch);}catch{return back('retry');}
    const subject=hash(authorized.openid);
    const user=session(req,'user'),owner=wechatOwner(subject),standalone=standaloneWechat(subject);
    if(flow.session){
      if(user?.digest!==flow.session)return back('account');
      if(!user.email||standalone)return back('taken');
      const linked=wechatLinkFor(user.email);
      if(linked){
        if(linked.subject!==subject)return back('profile');
        saveWechatProfile(subject,authorized.profile);
        return redirect(res,wechatSettings,clear);
      }
      if(owner&&owner!==user.email)return back('taken');
      return continueWechat(req,res,flow,subject,authorized.profile,user,secure);
    }
    if(user&&(owner?user.email!==owner:!standalone||user.account_id!==standalone.account_id))return back('account');
    if(standalone){
      const a=db.prepare('SELECT * FROM accounts WHERE id=?').get(standalone.account_id);
      if(!a||a.email)return back('account');
      if(authorized.profile)db.prepare('UPDATE wechat_accounts SET nickname=?,avatar=? WHERE account_id=?').run(authorized.profile.nickname,authorized.profile.avatar,a.id);
      return completeAccount(res,a,flow.target,secure,loginURL(flow.target),[clear['Set-Cookie']]);
    }
    if(!owner){
      // For a legacy or email-required OIDC app, preserve the existing email-first association path.
      const internal=internalDestination(flow.target,publicUrl);
      const requiresEmail=internal?.startsWith('/oidc/continue')?oidc.requiresEmail(req,new URL(flow.target).searchParams.get('request')):internal==='/manage'||legacyRequiresEmail(flow.target);
      if(requiresEmail)return continueWechat(req,res,flow,subject,authorized.profile,null,secure);
      // New home/optional app identity: stable opaque account, no fake email.
      const id=rand(),info=authorized.profile||{nickname:'',avatar:''};
      db.exec('BEGIN IMMEDIATE');
      try{
        db.prepare('INSERT INTO accounts VALUES(?,NULL,?,?)').run(id,now(),now());
        db.prepare('INSERT INTO wechat_accounts VALUES(?,?,?,?,?)').run(wechat.appId,subject,id,info.nickname,info.avatar);
        db.exec('COMMIT');
      }catch(e){db.exec('ROLLBACK');throw e;}
      return completeAccount(res,db.prepare('SELECT * FROM accounts WHERE id=?').get(id),flow.target,secure,loginURL(flow.target),[clear['Set-Cookie']]);
    }
    saveWechatProfile(subject,authorized.profile);
    return completeLogin(res,owner,flow.target,secure,loginURL(flow.target),[clear['Set-Cookie']]);
  }
  const publicLinks='<div class="links home-links"><a class="link link-hover" href="/llms.txt">Agent 接入</a><a class="link link-hover" href="/guide">第三方接入指南</a></div>';
  function loginView(t,mode='password',e='',notice=''){
    const otp=mode==='otp';
    const tabs='<div class="links home-links login-methods"><a class="'+(otp?'':'selected')+'" href="'+esc(loginURL(t))+'"'+(otp?'':' aria-current="page"')+'>密码登录</a><a class="'+(otp?'selected':'')+'" href="'+esc(loginURL(t,'otp'))+'"'+(otp?' aria-current="page"':'')+'>验证码登录</a></div>';
    return page('邮箱登录',panel(tabs+
      (notice?'<div class="alert alert-error alert-soft native-alert" role="alert">'+esc(notice)+'</div>':'')+
      formStart(otp?'/otp':'/password/login')+hidden('return_to',t)+field('邮箱','name="email" type="email" required autocomplete="username" value="'+esc(e)+'"')+
      (otp?'':field('密码','name="password" type="password" required maxlength="128" autocomplete="current-password"'))+
      primary(otp?'发送验证码':'登录')+'</form>'+(wechat?wechatButton(t):'')+
      (otp?'<p class="subtle">验证邮箱时可设置或重置密码。</p>':'<a class="btn btn-ghost btn-block btn-sm" href="'+esc(loginURL(t,'otp'))+'">首次登录 / 忘记密码</a>')),{kicker:''});
  }
  function historyView(user,passwordUpdated=false){
    const rows=db.prepare("SELECT target,MAX(at) last_used,MAX(id) last_id FROM audit WHERE (account_id=? OR (account_id IS NULL AND email=? AND email<>'')) AND kind='issued' AND target<>'' GROUP BY target ORDER BY last_id DESC LIMIT 100").all(user.account_id,user.email);
    const links=[];
    for(const row of rows){
      try{
        const address=new URL(safeTarget(row.target));
        if(address.origin!==row.target)continue;
        links.push(recentAppLink(address,row.last_used));
      }catch{/* Ignore malformed historical data. */}
    }
    const menu='<details class="account-menu" id="account-menu"><summary class="btn btn-ghost" aria-label="账号设置" title="账号设置"><span aria-hidden="true">⚙︎</span></summary>'+
      '<div class="account-options">'+(isManagedAdmin(user)?'<a class="btn btn-ghost" href="/manage">管理后台</a>':'')+(user.email?formStart(settingsPath+'/start')+ghost('设置 / 重置密码')+'</form>':'<a class="btn btn-ghost" href="/bind-email">绑定邮箱</a>')+
      (wechat?'<a class="btn btn-ghost" href="'+wechatSettings+'">微信登录设置</a>':'')+formStart('/logout')+ghost('退出登录')+'</form></div></details>';
    return page('我的应用',panel('<div class="account-row"><p class="identity">'+esc(user.email||'微信账号（未绑定邮箱）')+'</p>'+menu+'</div>'+
      (passwordUpdated?'<p class="account-status" role="status">密码已保存。</p>':'')+'<h2>最近授权的应用</h2>'+
      (links.length?'<ul class="app-history">'+links.join('')+'</ul>':'<p class="subtle">暂无记录</p>')+publicLinks)+
      '<script src="/assets/account-menu.js" defer></script>',{kicker:''});
  }
  const codeField=()=>field('验证码','name="code" required pattern="[0-9]{6}" inputmode="numeric" autocomplete="one-time-code"');
  const resendButton=(seconds,label='重新发送验证码')=>{
    const delay=Math.max(0,Math.min(60,seconds));
    return '<button id="resend-otp" data-seconds="'+delay+'" data-label="'+esc(label)+'"'+
      (delay?' disabled':'')+' class="btn btn-ghost btn-block btn-sm" type="submit">'+
      (delay?delay+' 秒后重发':esc(label))+'</button>';
  };
  const otpPage=(e,t,seconds,notice='')=>page('输入验证码',panel(
    '<p class="subtle">'+(notice?esc(notice):'验证码已发送至 <strong class="identity">'+esc(e)+'</strong>，5 分钟有效。')+'</p>'+
    formStart('/verify')+hidden('email',e)+hidden('return_to',t)+codeField()+field('设置或重置密码（可选）','name="password" type="password" minlength="8" maxlength="128" autocomplete="new-password" placeholder="至少 8 位，留空仅登录"')+primary('登录')+'</form>'+
    formStart('/otp')+hidden('email',e)+hidden('return_to',t)+resendButton(seconds)+'</form><script src="/assets/otp.js" defer></script>'));
  const sendOtpPage=(res,e,t,seconds,status=200,notice='')=>send(res,status,otpPage(e,t,seconds,notice),'text/html; charset=utf-8',{'Content-Security-Policy':scriptPolicy});
  function sendPasswordSettings(res,user,status=200,notice=''){
    const {active:canVerify,seconds}=otpStatus(user.email);
    const inputs=canVerify?formStart(settingsPath)+codeField()+
      field('新密码','name="password" type="password" minlength="8" maxlength="128" required autocomplete="new-password"')+
      '<p class="subtle">密码长度为 8–128 个字符。</p>'+primary('保存密码')+'</form>':'';
    const sendForm=formStart(settingsPath+'/send')+(canVerify||seconds?resendButton(seconds,canVerify?'重新发送验证码':'发送验证码'):primary('发送验证码'))+'</form>';
    const body=panel('<p class="identity">'+esc(user.email)+'</p>'+
      (notice?'<p class="alert alert-error alert-soft native-alert" role="alert">'+esc(notice)+'</p>':'')+
      '<p class="subtle">'+(canVerify?'验证码已发送。请输入邮箱验证码和新密码。':'先向当前邮箱发送验证码，验证后即可保存新密码。')+'</p>'+
      inputs+sendForm+'<a class="btn btn-ghost btn-block btn-sm" href="/">返回我的应用</a>'+
      (canVerify||seconds?'<script src="/assets/otp.js" defer></script>':''));
    return send(res,status,page('设置 / 重置密码',body,{kicker:''}),'text/html; charset=utf-8',{'Content-Security-Policy':scriptPolicy});
  }
  function otpFeedback(notice,status){
    return notice?(status===200?'<p class="account-status" role="status">':'<p class="alert alert-error alert-soft native-alert" role="alert">')+esc(notice)+'</p>':'';
  }
  function sendWechatSettings(req,res,user,status=200,notice=''){
    if(!user.email)return send(res,200,page('微信登录设置',panel(wechatProfile(standaloneFor(user))+'<p>微信是当前唯一登录方式。绑定邮箱后可设置密码。</p><a class="btn btn-primary btn-block" href="/bind-email">绑定邮箱</a><a class="btn btn-ghost btn-block" href="/">返回我的应用</a>')));
    const linked=wechatLinkFor(user.email),pending=pendingLink(req,user);
    let content;
    if(linked){
      content=wechatProfile(linked)+'<p>微信登录已绑定到当前邮箱。</p>'+
        wechatButton('',true,'扫码更新微信资料')+formStart(wechatSettings+'/unlink')+ghost('解除绑定')+'</form>';
    }else if(pending){
      const otp=otpStatus(user.email,pending);
      const message=notice||pending.flow.notice;
      content=wechatProfile(pending.flow.profile)+'<p>请验证邮箱，确认绑定上方微信账号。</p>'+
        otpFeedback(message||(otp.active?'验证码已发送，5 分钟内有效。':''),message&&status===200?400:status)+
        (otp.active?formStart(wechatSettings+'/bind')+codeField()+primary('验证并绑定')+'</form>':'')+
        formStart(wechatSettings+'/send')+resendButton(otp.seconds,otp.active?'重新发送验证码':'发送邮箱验证码')+'</form>'+otpScript;
    }else content='<p>绑定后可用微信登录这个 OneAuth 账号。</p>'+wechatButton('',true);
    return send(res,status,page('微信登录设置',panel('<p class="identity">'+esc(user.email)+'</p>'+
      (pending&&!linked?'':otpFeedback(notice,status))+content+
      '<a class="btn btn-ghost btn-block btn-sm" href="/">返回我的应用</a>'),{kicker:''}),'text/html; charset=utf-8',{'Content-Security-Policy':wechatPagePolicy});
  }
  function sendWechatEmail(res,pending,status=200,notice=''){
    const {flow}=pending;
    let actions;
    if(flow.email){
      const otp=otpStatus(flow.email,pending);
      actions='<p>'+ (otp.active?'验证码已发送至 ':'当前邮箱 ')+'<strong class="identity">'+esc(flow.email)+'</strong>。</p>'+
        (otp.active?formStart(wechatEmail+'/verify')+codeField()+primary('验证邮箱并登录')+'</form>':'')+
        '<div class="links home-links">'+formStart(wechatEmail+'/send')+resendButton(otp.seconds,otp.active?'重新发送验证码':'发送验证码')+'</form>'+
        formStart(wechatEmail+'/change')+ghost('更换邮箱')+'</form></div>'+otpScript;
    }else actions='<p>请验证邮箱来关联 OneAuth 账号。</p>'+
      formStart(wechatEmail+'/send')+field('邮箱','name="email" type="email" required autocomplete="email"')+
      primary('继续')+'</form>';
    return send(res,status,page('绑定邮箱',panel(wechatProfile(flow.profile)+otpFeedback(notice,status)+actions+
      '<a class="btn btn-ghost btn-block btn-sm" href="'+esc(loginURL(flow.target))+'">返回登录</a>'),{kicker:''}),'text/html; charset=utf-8',{'Content-Security-Policy':wechatPagePolicy});
  }
  // Separate binding codes from email login and from other WeChat browser flows.
  const otpAccount=(email,pending)=>pending?'wechat:'+hash(pending.browser)+':'+email:email;
  const otpCooldown=(email,pending)=>'otp-cooldown:'+(pending?'wechat:':'email:')+email;
  function otpStatus(email,pending){
    const otp=db.prepare('SELECT created,expires,tries FROM otp WHERE email=?').get(otpAccount(email,pending));
    const shared=db.prepare('SELECT start FROM rate WHERE bucket=?').get(otpCooldown(email,pending));
    return {active:!!otp&&otp.expires>now()&&otp.tries<5,seconds:Math.max(0,Math.max(otp?.created??0,shared?.start??0)+60-now())};
  }
  function checkOtp(req,e,code,pending){
    if(!emailOK(e)||!/^\d{6}$/.test(code))return {status:400,notice:'邮箱或验证码格式错误'};
    if(!rate('verify-ip:'+req.socket.remoteAddress,100,600))return {status:429,notice:'尝试次数过多'};
    const account=otpAccount(e,pending);
    const otp=db.prepare('SELECT * FROM otp WHERE email=?').get(account);
    if(!otp||otp.expires<=now()||otp.tries>=5)return {status:400,notice:'验证码已过期或尝试次数过多'};
    db.prepare('UPDATE otp SET tries=tries+1 WHERE email=?').run(account);
    if(!equal(otp.digest,otpDigest(account,code)))return {status:400,notice:'验证码不正确'};
  }
  async function requestOtp(req,e,pending){
    const cfg=JSON.parse(get('smtp')||'{}');
    if(!cfg.host)return {status:503,notice:'管理员尚未配置邮件服务'};
    const account=otpAccount(e,pending);
    if(pending)db.prepare("DELETE FROM otp WHERE expires<=? AND email GLOB 'wechat:*'").run(now());
    const {seconds}=otpStatus(e,pending);
    if(seconds)return {status:429,seconds,notice:'请等待倒计时结束后重发。'};
    if(!rate('otp-ip:'+req.socket.remoteAddress,30,3600)||!rate('otp-email:'+e,4,600))return {status:429,notice:'发送过于频繁，请稍后再试'};
    rate(otpCooldown(e,pending),1,60);
    const code=String(randomInt(100000,1000000)),digest=otpDigest(account,code),created=now();
    db.prepare('INSERT INTO otp(email,digest,expires,created,tries) VALUES(?,?,?,?,0) ON CONFLICT(email) DO UPDATE SET digest=excluded.digest,expires=excluded.expires,created=excluded.created,tries=0').run(account,digest,created+300,created);
    try{await deliver(cfg,e,code,pending?'wechat-binding':'');}
    catch{db.prepare('DELETE FROM otp WHERE email=? AND digest=?').run(account,digest);return {status:502,notice:'邮件发送失败，请联系管理员'};}
    return {status:200,seconds:created+60-now()};
  }
  function bindWechat(req,pending,email,code){
    const problem=checkOtp(req,email,code,pending);
    if(problem)return problem;
    db.exec('BEGIN');
    try{
      let chosen=null;
      if(!pending.flow.accountId&&standaloneWechat(pending.flow.subject)){db.exec('ROLLBACK');return {status:409,notice:'微信身份已变化，请重新扫码登录后绑定。'};}
      if(pending.flow.accountId){
        const provisional=db.prepare('SELECT * FROM accounts WHERE id=? AND email IS NULL').get(pending.flow.accountId);
        const standalone=standaloneWechat(pending.flow.subject);
        const existing=db.prepare('SELECT * FROM accounts WHERE email=?').get(email);
        if(!provisional||standalone?.account_id!==provisional.id){db.exec('ROLLBACK');return {status:409,notice:'微信身份已变化，请重新登录。'};}
        if(existing&&db.prepare("SELECT 1 FROM audit WHERE account_id=? AND kind='issued' LIMIT 1").get(provisional.id)){
          db.prepare('DELETE FROM otp WHERE email=?').run(otpAccount(email,pending));db.exec('COMMIT');
          return {status:409,notice:'该邮箱已属于另一个账号，当前微信账号也已授权应用。为保护两边数据，不能自动合并，请使用原邮箱账号或联系管理员。'};
        }
        chosen=existing||provisional;
      }
      const inserted=db.prepare('INSERT INTO wechat_links(app_id,subject,email) VALUES(?,?,?) ON CONFLICT DO NOTHING')
        .run(wechat.appId,pending.flow.subject,email);
      db.prepare('DELETE FROM otp WHERE email=?').run(otpAccount(email,pending));
      if(inserted.changes){
        db.prepare('INSERT INTO users VALUES(?,?,?) ON CONFLICT(email) DO NOTHING').run(email,now(),now());
        saveWechatProfile(pending.flow.subject,pending.flow.profile);
        if(chosen){
          const previous=pending.flow.accountId;
          db.prepare('DELETE FROM wechat_accounts WHERE account_id=?').run(previous);
          if(chosen.id===previous)db.prepare('UPDATE accounts SET email=? WHERE id=?').run(email,previous);
          else{
            db.prepare('DELETE FROM sessions WHERE account_id=?').run(previous);
            db.prepare('UPDATE audit SET account_id=? WHERE account_id=?').run(chosen.id,previous);
            db.prepare('DELETE FROM accounts WHERE id=?').run(previous);
          }
          db.prepare('INSERT OR IGNORE INTO oidc_subjects VALUES(?,?)').run(email,chosen.id);
        }
      }
      db.exec('COMMIT');
      if(!inserted.changes)return {status:409,notice:'这个邮箱或微信已有绑定。请登录原账号查看绑定设置。'};
    }catch(err){db.exec('ROLLBACK');throw err;}
    wechatFlows.delete(pending.browser);
  }
  const oidc=createOidc({db,get,set,session,readCookie,cookie,send,redirect,form,page,panel,formStart,field,primary,ghost,hidden,esc,audit,rate,loginURL,error});
  const adminView=(base='/admin',managedUser=null)=>{
    const users=db.prepare('SELECT * FROM accounts ORDER BY last_login DESC LIMIT 200').all();
    const logs=db.prepare('SELECT * FROM audit ORDER BY id DESC LIMIT 200').all();
    const cfg=JSON.parse(get('smtp')||'{}');
    const time=n=>new Date(n*1000).toLocaleString('zh-CN',{timeZone:'Asia/Shanghai'});
    const metric=(label,value)=>'<div class="metric"><span>'+label+'</span><strong>'+value+'</strong></div>';
    const empty=(n)=>'<tr><td class="empty" colspan="'+n+'">暂无记录</td></tr>';
    const table=(title,head,rows)=>panel('<div class="panel-title"><h2>'+title+'</h2><small>最近 200 条</small></div><div class="scroll-table" tabindex="0" aria-label="'+title+'"><table class="table table-sm"><thead><tr>'+head.map(x=>'<th scope="col">'+x+'</th>').join('')+'</tr></thead><tbody>'+(rows||empty(head.length))+'</tbody></table></div>');
    const metrics='<div class="metrics">'+metric('用户',db.prepare('SELECT count(*) n FROM accounts').get().n)+metric('已签发',db.prepare("SELECT count(*) n FROM audit WHERE kind='issued'").get().n)+'</div>';
    const smtp=panel('<h2>SMTP 设置</h2><p class="subtle">TLS 465 或 STARTTLS 587；口令留空保留原值。</p>'+formStart(base+'/smtp')+'<div class="smtp-fields">'+
      field('主机','required name="host" value="'+esc(cfg.host)+'"')+
      field('端口','required name="port" value="'+esc(cfg.port||465)+'"')+
      field('账号','name="user" value="'+esc(cfg.user)+'"')+
      field('口令','type="password" name="password" autocomplete="new-password"')+
      field('发件邮箱','type="email" required name="from" value="'+esc(cfg.from)+'"','full')+
      '</div>'+primary('保存发信配置')+'</form>');
    const people=table('用户',['邮箱','最近登录'],users.map(u=>'<tr><td>'+esc(u.email||'微信账号 · '+u.id.slice(0,10))+'</td><td>'+time(u.last_login)+'</td></tr>').join(''));
    const auditTable=table('最近登录及签发',['邮箱','事件','目标','时间'],logs.map(l=>'<tr><td>'+esc(l.email||'微信账号 · '+(l.account_id||'').slice(0,10))+'</td><td><span class="badge badge-sm badge-ghost">'+esc(l.kind)+'</span></td><td>'+esc(l.target)+'</td><td>'+time(l.at)+'</td></tr>').join(''));
    return page('管理后台',(managedUser?panel('<p class="identity">'+esc(managedUser.email)+'</p><p class="subtle">通过 OneAuth 管理员邮箱白名单授权。</p>'):'')+metrics+'<div class="admin-grid">'+smtp+people+'</div>'+oidc.panelFor(base)+panel('<h2>轻量接入邮箱要求</h2><p>未登记的网站仍要求邮箱。仅确认已支持 sub 的网站才关闭要求。</p>'+formStart(base+'/legacy-policy')+field('应用 Origin','name="origin" required type="url" placeholder="https://app.example.com"')+'<label>邮箱要求 <select class="select select-sm" name="require_email"><option value="1">必须</option><option value="0">可选</option></select></label>'+primary('保存')+'</form>'+db.prepare('SELECT * FROM legacy_app_policies ORDER BY origin').all().map(x=>'<p>'+esc(x.origin)+' · '+(x.require_email?'必须':'可选')+'</p>').join(''))+auditTable+(base==='/admin'?panel('<h2>修改本机恢复密码</h2>'+formStart('/admin/password')+field('新密码（六位数字）','name="password" type="password" pattern="[0-9]{6}" minlength="6" maxlength="6" inputmode="numeric" required autocomplete="new-password"')+primary('保存密码')+'</form>')+formStart('/admin/logout')+ghost('退出管理后台')+'</form>':'<a class="btn btn-ghost" href="/">返回我的应用</a>'+formStart('/logout')+ghost('退出登录')+'</form>'),{wide:true,kicker:'服务管理'});
  };
  const server=http.createServer(async(req,res)=>{
    try {
      const issuer=publicUrl||'http://'+req.headers.host;
      const url=new URL(req.url,issuer),p=url.pathname,secure=issuer.startsWith('https:');
      // Protocol token/userinfo calls authenticate with client secret or bearer, never browser cookies.
      if(req.method==='POST'&&(p==='/oidc/token'||p==='/oidc/userinfo'))return await oidc.handle(req,res,url,issuer,secure);
      // Cross-site requests cannot initiate credentials, OTP operations, or sign-in handoffs.
      if(req.method==='POST'&&req.headers.origin!==issuer)return error(res,'请求来源不匹配',403);
      if(p==='/.well-known/openid-configuration'||p.startsWith('/oidc/'))return await oidc.handle(req,res,url,issuer,secure);
      if(req.method==='GET'){
        if(Object.hasOwn(assets,p))return send(res,200,assets[p],'text/css; charset=utf-8');
        if(appIcons.has(p))return send(res,200,appIcons.get(p),'image/png');
        if(p==='/assets/otp.js'||p==='/assets/account-menu.js')return send(res,200,readFileSync(new URL('./public/'+p.slice('/assets/'.length),import.meta.url),'utf8'),'text/javascript; charset=utf-8');
        if(p==='/llms.txt')return send(res,200,readFileSync(new URL('./llms.txt',import.meta.url),'utf8'),'text/plain; charset=utf-8',{'Access-Control-Allow-Origin':'*'});
        if(p==='/public-key.pem')return send(res,200,pem,'text/plain; charset=utf-8',{'Access-Control-Allow-Origin':'*'});
        if(p==='/.well-known/jwks.json')return send(res,200,JSON.stringify({keys:[{...jwk,kid,alg:'EdDSA',use:'sig'}]}),'application/json',{'Access-Control-Allow-Origin':'*'});
        if(p==='/health')return send(res,200,'{"ok":true}','application/json');
        if(p==='/'){
          const user=session(req,'user');
          if(user)return send(res,200,historyView(user,url.searchParams.get('password')==='updated'),'text/html; charset=utf-8',{'Content-Security-Policy':scriptPolicy});
          return send(res,200,page('统一登录',panel('<a class="btn btn-primary btn-block" href="/login">邮箱登录</a>'+(wechat?wechatButton(''):'')+publicLinks),{kicker:''}));
        }
        if(p===settingsPath){
          const user=session(req,'user');
          return user?(user.email?sendPasswordSettings(res,user):redirect(res,'/bind-email')):redirect(res,'/login');
        }
        if(wechat&&p===wechatCallback){
          try{return await finishWechat(req,res,url,secure);}catch{return redirect(res,loginURL('')+'&wechat=retry');}
        }
        if(wechat&&p==='/bind-email'){
          const user=session(req,'user');
          if(!user)return redirect(res,'/login');
          if(user.email)return redirect(res,'/');
          return send(res,200,page('绑定邮箱',panel('<p>验证邮箱后可使用需要邮箱的应用或设置密码。</p>'+formStart('/bind-email')+hidden('return_to',safeTarget(url.searchParams.get('return_to')||''))+primary('绑定邮箱')+'</form><a class="btn btn-ghost btn-block" href="/">暂不绑定</a>')));
        }
        if(wechat&&p===wechatEmail){
          const user=session(req,'user');
          if(user?.email)return redirect(res,wechatSettings);
          const pending=pendingLink(req,user);
          return pending?sendWechatEmail(res,pending):redirect(res,loginURL('')+'&wechat=expired');
        }
        if(wechat&&p===wechatSettings){
          const user=session(req,'user');
          if(!user)return redirect(res,'/login');
          const notice=url.searchParams.get('wechat');
          return sendWechatSettings(req,res,user,200,Object.hasOwn(wechatNotices,notice)?wechatNotices[notice]:'');
        }
        if(p==='/guide'){
          // Only the public integration guide is tracked; authentication, callbacks and account pages stay untouched.
          if(url.search)return send(res,200,integrationGuide());
          const tracker='<script defer src="https://umami.minapp.xin/script.js" data-website-id="0d4680c5-cec5-50ae-be64-175267497eca" data-domains="oneauth.minapp.xin" data-exclude-search="true" data-exclude-hash="true" data-do-not-track="true" data-performance="false" data-errors="false"></script>';
          return send(res,200,integrationGuide().replace('</head>',tracker+'</head>'),'text/html; charset=utf-8',{'Referrer-Policy':'no-referrer','Content-Security-Policy':"default-src 'none'; script-src https://umami.minapp.xin; connect-src https://umami.minapp.xin; style-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self' https: http://localhost:* http://127.0.0.1:* http://[::1]:*"});
        }
        if(p==='/login'){
          const target=safeTarget(url.searchParams.get('return_to')||''),s=session(req,'user');
          const code=url.searchParams.get('wechat'),notice=wechat&&Object.hasOwn(wechatNotices,code)?wechatNotices[code]:'';
          if(url.searchParams.get('mode')==='otp')return send(res,200,loginView(target,'otp',s?.email||'',notice));
          if(s&&internalDestination(target,issuer))return redirect(res,internalDestination(target,issuer));
          if(s&&!target)return send(res,200,historyView(s),'text/html; charset=utf-8',{'Content-Security-Policy':scriptPolicy});
          if(s&&!s.email&&legacyRequiresEmail(target))return redirect(res,'/bind-email?return_to='+encodeURIComponent(target));
          if(s)return send(res,200,page('已登录',panel('<div><small>当前身份</small><p class="identity">'+esc(s.email||'微信账号（未绑定邮箱）')+'</p></div>'+(target?'<div class="confirm-box">将向 <strong>'+esc(new URL(target).host)+'</strong> 分享'+(s.email?'已验证的邮箱身份':'用户 ID')+'。</div>'+formStart('/issue')+hidden('return_to',target)+primary('确认并继续')+'</form>':'<p class="subtle">已建立 OneAuth 会话。</p>')+formStart('/logout')+ghost('退出')+'</form>')));
          return send(res,200,loginView(target,'password','',notice));
        }
        if(p==='/manage'){
          if(!managedEmails.size)return error(res,'邮箱管理员未配置',403);
          const user=session(req,'user');
          if(!user)return redirect(res,loginURL(issuer+'/manage'));
          if(!user.email)return redirect(res,'/bind-email?return_to='+encodeURIComponent(issuer+'/manage'));
          if(!isManagedAdmin(user))return error(res,'没有管理员权限',403);
          return send(res,200,adminView('/manage',user));
        }
        if(p==='/admin'){
          if(session(req,'admin'))return send(res,200,adminView());
          return send(res,200,page('管理员登录',panel(formStart('/admin/login')+field('管理员密码','name="password" type="password" required maxlength="256" autocomplete="current-password"')+primary('登录')+'</form>'),{kicker:'服务管理'}));
        }
        return error(res,'页面不存在',404);
      }
      if(req.method!=='POST')return error(res,'不支持此方法',405);
      const f=await form(req),target=()=>safeTarget(f.get('return_to')||''),email=()=>String(f.get('email')||'').trim().toLowerCase();
      if(wechat&&p===wechatStart){
        const linking=f.get('intent')==='link',user=session(req,'user');
        if(linking&&!user)return error(res,'请先登录',401);
        return startWechat(req,res,user,linking?'':target(),linking,secure);
      }
      if(wechat&&p==='/bind-email'){
        const user=session(req,'user');
        if(!user||user.email)return error(res,'请先使用未绑定邮箱的微信账号登录',403);
        return beginEmailBinding(req,res,user,target(),secure);
      }
      if(wechat&&[wechatEmail+'/send',wechatEmail+'/verify',wechatEmail+'/change'].includes(p)){
        const user=session(req,'user');
        if(user?.email)return redirect(res,wechatSettings);
        const pending=pendingLink(req,user);
        if(!pending)return redirect(res,loginURL('')+'&wechat=expired');
        const {flow}=pending;
        if(p===wechatEmail+'/change'){
          if(flow.email)db.prepare('DELETE FROM otp WHERE email=?').run(otpAccount(flow.email,pending));
          delete flow.email;
          return redirect(res,wechatEmail);
        }
        if(p===wechatEmail+'/send'){
          const e=flow.email??email();
          if(!emailOK(e))return sendWechatEmail(res,pending,400,'请输入有效的邮箱地址。');
          flow.email=e;
          const result=await requestOtp(req,e,pending);
          return sendWechatEmail(res,pending,result.status,result.notice??'验证码已发送，5 分钟内有效。');
        }
        if(!flow.email)return sendWechatEmail(res,pending,400,'请先填写邮箱并发送验证码。');
        const problem=bindWechat(req,pending,flow.email,f.get('code')||'');
        if(problem)return sendWechatEmail(res,pending,problem.status,problem.notice);
        return completeLogin(res,flow.email,flow.target,secure,loginURL(flow.target),[cookie(wechatCookie,'',secure,0)]);
      }
      if(wechat&&[wechatSettings+'/send',wechatSettings+'/bind',wechatSettings+'/unlink'].includes(p)){
        const user=session(req,'user');
        if(!user)return error(res,'请先登录',401);
        if(!user.email)return error(res,'请先绑定邮箱，不能解除唯一登录方式',403);
        if(p===wechatSettings+'/unlink'){
          db.prepare('DELETE FROM wechat_links WHERE app_id=? AND email=?').run(wechat.appId,user.email);
          return redirect(res,wechatSettings);
        }
        const pending=pendingLink(req,user);
        if(!pending)return sendWechatSettings(req,res,user,409,'请重新扫码，再验证邮箱。');
        if(p===wechatSettings+'/send'){
          const result=await requestOtp(req,user.email,pending);
          pending.flow.notice=result.notice;
          return sendWechatSettings(req,res,user,result.status,result.notice);
        }
        const problem=bindWechat(req,pending,user.email,f.get('code')||'');
        if(problem)return sendWechatSettings(req,res,user,problem.status,problem.notice);
        return redirect(res,wechatSettings,{'Set-Cookie':cookie(wechatCookie,'',secure,0)});
      }
      if(p==='/password/login'){
        const e=email(),t=target(),password=f.get('password')||'';
        if(!emailOK(e)||!password||password.length>128||Buffer.byteLength(password)>512)return send(res,400,loginView(t,'password',e,'请输入正确的邮箱和密码'));
        if(!rate('password-ip:'+req.socket.remoteAddress,40,600)||!rate('password-email:'+e,8,600))return send(res,429,loginView(t,'password',e,'尝试次数过多，请稍后再试或使用验证码'));
        const stored=db.prepare('SELECT digest FROM user_passwords WHERE email=?').get(e)?.digest;
        const matches=checkPassword(password,stored||dummyPasswordHash);
        if(!stored||!matches)return send(res,403,loginView(t,'password',e,'邮箱或密码不正确，可使用验证码登录'));
        db.prepare('DELETE FROM rate WHERE bucket=?').run('password-email:'+e);
        return completeLogin(res,e,t,secure);
      }
      if(p==='/otp'||p===settingsPath+'/send'||p===settingsPath+'/start'){
        const settings=p!=='/otp';
        const user=settings?session(req,'user'):null;
        if(settings&&!user)return error(res,'请先登录',401);
        if(settings&&!user.email)return error(res,'请先绑定邮箱',403);
        const e=user?.email??email(),t=settings?'':target();
        if(!emailOK(e))return error(res,'邮箱格式错误');
        const {status,seconds,notice}=await requestOtp(req,e);
        if(settings){
          if(status===200||(p===settingsPath+'/start'&&seconds))return redirect(res,settingsPath);
          return sendPasswordSettings(res,user,status,notice);
        }
        return seconds!==undefined?sendOtpPage(res,e,t,seconds,status,notice):error(res,notice,status);
      }
      if(p==='/verify'||p===settingsPath){
        const settings=p===settingsPath;
        const user=settings?session(req,'user'):null;
        if(settings&&!user)return error(res,'请先登录',401);
        if(settings&&!user.email)return error(res,'请先绑定邮箱',403);
        const e=user?.email??email(),t=settings?'':target(),code=f.get('code')||'',password=f.get('password')||'';
        const fail=(message,status=400)=>settings?sendPasswordSettings(res,user,status,message):error(res,message,status);
        if((settings||password)&&!validPassword(password)){
          const notice='密码至少 8 位，最多 128 位，请重新输入验证码和密码。';
          if(settings)return fail(notice);
          const created=db.prepare('SELECT created FROM otp WHERE email=?').get(e)?.created||0;
          return sendOtpPage(res,e,t,Math.max(0,created+60-now()),400,notice);
        }
        const problem=checkOtp(req,e,code);
        if(problem)return fail(problem.notice,problem.status);
        // Password creation/reset requires a fresh successful email proof.
        const digest=password?passwordHash(password):'';
        db.exec('BEGIN');
        try{
          db.prepare('DELETE FROM otp WHERE email=?').run(e);
          if(digest){
            db.prepare('INSERT INTO user_passwords VALUES(?,?,?) ON CONFLICT(email) DO UPDATE SET digest=excluded.digest,updated=excluded.updated').run(e,digest,now());
            db.prepare("DELETE FROM sessions WHERE role='user' AND (email=? OR account_id=(SELECT id FROM accounts WHERE email=?))").run(e,e);
            db.prepare('DELETE FROM rate WHERE bucket=?').run('password-email:'+e);
          }
          db.exec('COMMIT');
        }catch(err){db.exec('ROLLBACK');throw err}
        return completeLogin(res,e,t,secure,settings?'/?password=updated':undefined);
      }
      if(p==='/issue'){
        const s=session(req,'user'),t=target();if(!s)return error(res,'请先登录',401);if(!t)return error(res,'缺少目标网站');
        if(internalDestination(t,issuer))return error(res,'内部授权必须使用对应流程',400);
        if(!s.email&&legacyRequiresEmail(t))return error(res,'此应用需要已验证邮箱，请先绑定邮箱',403);
        if(!rate('issue:'+s.account_id,100,600))return error(res,'签发过于频繁',429);
        const token=mint(s,t,issuer);audit(s.email,'issued',new URL(t).origin,s.account_id);
        const destination=new URL(t);destination.searchParams.set('token',token);
        return redirect(res,destination.href);
      }
      if(p==='/logout'||p==='/admin/logout'){
        const name=p==='/logout'?'oa_user':'oa_admin';db.prepare('DELETE FROM sessions WHERE digest=?').run(hash(readCookie(req,name)));return redirect(res,p==='/logout'?'/':'/admin',{'Set-Cookie':cookie(name,'',secure,0)});
      }
      if(p==='/admin/login'){
        if(!rate('admin:'+req.socket.remoteAddress,10,600))return error(res,'尝试次数过多',429);
        const password=f.get('password')||'';if(!password||password.length>256)return error(res,'请输入管理员密码');
        const stored=get('admin_password');
        const [salt,digest]=stored.split(':');if(!equal(digest,scryptSync(password,salt,32).toString('hex')))return error(res,'登录失败',403);
        return redirect(res,'/admin',{'Set-Cookie':cookie('oa_admin',createSession('admin','admin'),secure,43200)});
      }
      if(p==='/admin/password'){
        if(!session(req,'admin'))return error(res,'请先登录管理后台',401);
        const password=f.get('password')||'';if(!/^\d{6}$/.test(password))return error(res,'密码须为六位数字');
        set('admin_password',passwordHash(password));db.prepare("DELETE FROM sessions WHERE role='admin'").run();
        return redirect(res,'/admin',{'Set-Cookie':cookie('oa_admin',createSession('admin','admin'),secure,43200)});
      }
      if(p==='/admin/legacy-policy'||p==='/manage/legacy-policy'){
        const base=p.startsWith('/manage/')?'/manage':'/admin';
        if(base==='/manage'?!isManagedAdmin(session(req,'user')):!session(req,'admin'))return error(res,'没有管理员权限',403);
        const raw=f.get('origin')||'',u=new URL(raw);
        if(u.origin!==raw||!(u.protocol==='https:'||(u.protocol==='http:'&&loopback(u.hostname)))||!['0','1'].includes(f.get('require_email')))return error(res,'Origin 格式错误',400);
        db.prepare('INSERT INTO legacy_app_policies VALUES(?,?) ON CONFLICT(origin) DO UPDATE SET require_email=excluded.require_email').run(raw,Number(f.get('require_email')));
        return redirect(res,base);
      }
      if(p.startsWith('/admin/oidc/')||p.startsWith('/manage/oidc/')){
        const base=p.startsWith('/manage/')?'/manage':'/admin';
        if(base==='/manage'?!isManagedAdmin(session(req,'user')):!session(req,'admin'))return error(res,'没有管理员权限',403);
        return oidc.manage(req,res,p,f,base);
      }
      if(p==='/admin/smtp'||p==='/manage/smtp'){
        if(p==='/manage/smtp'?!isManagedAdmin(session(req,'user')):!session(req,'admin'))return error(res,'请先登录管理后台',401);
        const old=JSON.parse(get('smtp')||'{}'),host=(f.get('host')||'').trim(),port=Number(f.get('port')),from=emailOK(f.get('from'))?f.get('from'):'';
        if(!/^[a-z0-9.-]+$/i.test(host)||![465,587].includes(port)||!from)return error(res,'SMTP 配置错误');
        set('smtp',JSON.stringify({host,port,from,user:f.get('user')||'',password:f.get('password')||old.password||''}));return redirect(res,p==='/manage/smtp'?'/manage':'/admin');
      }
      return error(res,'页面不存在',404);
    } catch(e){return error(res,'请求无法处理',400)}
  });
  return {server,db};
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
 const host=process.env.HOST||'127.0.0.1',publicUrl=process.env.PUBLIC_URL||'';
 if(!['127.0.0.1','localhost','::1'].includes(host)&&!publicUrl.startsWith('https://'))throw Error('公网监听须配置 HTTPS PUBLIC_URL');
 const {server}=createApp({dbPath:process.env.DB_PATH||'data/oneauth.sqlite',publicUrl,wechat:loadWechatCredentials()});
 server.listen(Number(process.env.PORT||3000),host,()=>console.log('OneAuth listening: '+(publicUrl||'http://'+host+':'+server.address().port)));
}

