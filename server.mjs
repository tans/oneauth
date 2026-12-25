import http from 'node:http';
import { DatabaseSync } from 'node:sqlite';
import { randomBytes, randomInt, generateKeyPairSync, createPrivateKey, createPublicKey, sign, createHash, createHmac, timingSafeEqual, scryptSync } from 'node:crypto';
import { mkdirSync, chmodSync } from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { sendMail } from './smtp.mjs';
import packageInfo from './package.json' with { type: 'json' };

const revision = process.env.ONEAUTH_REVISION || '';

const rand=()=>randomBytes(32).toString('base64url');
const hash=x=>createHash('sha256').update(x).digest('hex');
const equal=(a,b)=>typeof a==='string'&&typeof b==='string'&&a.length===b.length&&timingSafeEqual(Buffer.from(a),Buffer.from(b));
const esc=x=>String(x??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const b64=x=>Buffer.from(JSON.stringify(x)).toString('base64url');
const emailOK=x=>typeof x==='string'&&x.length<=254&&/^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9.-]+\.[a-z]{2,}$/i.test(x);
const now=()=>Math.floor(Date.now()/1000);
const loopback=x=>['localhost','127.0.0.1','[::1]'].includes(x);
export function safeTarget(raw){
  if(!raw)return '';
  if(raw.length>2048)throw Error('回调地址过长');
  const u=new URL(raw);
  if(u.username||u.password||u.hash||!(u.protocol==='https:'||(u.protocol==='http:'&&loopback(u.hostname))))throw Error('回调地址必须为 HTTPS，本地开发可用 HTTP');
  return u.href;
}
const build = /^[a-f0-9]{40}$/.test(revision)
  ? ' · <code title="'+revision+'">'+revision.slice(0,12)+'</code>'
  : '';
const footer = '<footer><small>OneAuth · 邮箱身份签名服务 · v'+esc(packageInfo.version)+build+'</small></footer>';
function page(title,body){return '<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>'+esc(title)+' · OneAuth</title><style>*{box-sizing:border-box}body{margin:0;background:#f7f8f5;color:#172217;font:16px system-ui,sans-serif}main{max-width:760px;margin:9vh auto;padding:24px}section{background:white;padding:26px;border:1px solid #e5e8df;border-radius:20px;margin:14px 0}h1{font-size:30px;margin:0 0 14px}h2{font-size:19px}p{line-height:1.55}label{display:block;margin:12px 0}input,button{width:100%;font:inherit;padding:13px;border-radius:10px;border:1px solid #d5ded0}button{background:#9df000;color:#142000;border:0;font-weight:650;cursor:pointer;margin-top:10px}a{color:#316024}small{color:#657062}table{width:100%;border-collapse:collapse;font-size:14px;overflow-wrap:anywhere}td,th{padding:10px;border-bottom:1px solid #eee;text-align:left}code{overflow-wrap:anywhere}</style></head><body><main><small>ONEAUTH / 统一身份</small><h1>'+esc(title)+'</h1>'+body+footer+'</main></body></html>'}
const hidden=(name,value)=>'<input type="hidden" name="'+esc(name)+'" value="'+esc(value)+'">';
function send(res,status,body,type='text/html; charset=utf-8',additional={}){res.writeHead(status,{'Content-Type':type,'Cache-Control':'no-store','Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff','Content-Security-Policy':"default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self' https: http://localhost:* http://127.0.0.1:* http://[::1]:*",...additional});res.end(body)}
const redirect=(res,to,headers={})=>send(res,303,'','text/plain',{'Location':to,...headers});
async function form(req){if(!req.headers['content-type']?.startsWith('application/x-www-form-urlencoded'))throw Error('请求格式不正确');let bytes=0,buf=[];for await(const c of req){bytes+=c.length;if(bytes>16384)throw Error('请求过大');buf.push(c)}return new URLSearchParams(Buffer.concat(buf).toString())}
const cookie=(name,value,secure,age)=>name+'='+value+'; HttpOnly; SameSite=Lax; Path=/; Max-Age='+age+(secure?'; Secure':'');
function readCookie(req,name){return (req.headers.cookie||'').split(';').map(x=>x.trim()).find(x=>x.startsWith(name+'='))?.slice(name.length+1)||''}

export function createApp({dbPath='data/oneauth.sqlite',publicUrl='',deliver=sendMail,announce=console.log}={}){
  if(publicUrl){const u=new URL(publicUrl);if(u.origin!==publicUrl||!(u.protocol==='https:'||(u.protocol==='http:'&&loopback(u.hostname))))throw Error('PUBLIC_URL must be an HTTPS origin or loopback HTTP origin');}
  if(dbPath!==':memory:'){mkdirSync(path.dirname(dbPath),{recursive:true,mode:0o700});}
  const db=new DatabaseSync(dbPath);
  if(dbPath!==':memory:')chmodSync(dbPath,0o600);
  db.exec(`PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000;
  CREATE TABLE IF NOT EXISTS config(k TEXT PRIMARY KEY,v TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS users(email TEXT PRIMARY KEY, created INTEGER NOT NULL,last_login INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS otp(email TEXT PRIMARY KEY,digest TEXT NOT NULL,expires INTEGER NOT NULL,created INTEGER NOT NULL,tries INTEGER DEFAULT 0);
  CREATE TABLE IF NOT EXISTS sessions(digest TEXT PRIMARY KEY,email TEXT NOT NULL,role TEXT NOT NULL,expires INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, email TEXT NOT NULL, kind TEXT NOT NULL,target TEXT NOT NULL,at INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS rate(bucket TEXT PRIMARY KEY, start INTEGER NOT NULL,count INTEGER NOT NULL);`);
  const get=k=>db.prepare('SELECT v FROM config WHERE k=?').get(k)?.v;
  const set=(k,v)=>db.prepare('INSERT INTO config VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v').run(k,v);
  if(!get('private_key')){const {privateKey,publicKey}=generateKeyPairSync('ed25519');set('private_key',privateKey.export({format:'pem',type:'pkcs8'}));set('public_key',publicKey.export({format:'pem',type:'spki'}));}
  if(!get('otp_key'))set('otp_key',rand());
  let setupToken='';
  if(!get('admin_password')){setupToken=rand();set('setup_hash',hash(setupToken));announce('OneAuth 本次启动管理员初始化口令（仅本机控制台）：'+setupToken);}
  const key=createPrivateKey(get('private_key')),pub=createPublicKey(key),jwk=pub.export({format:'jwk'}),kid=hash(pub.export({format:'der',type:'spki'})).slice(0,24);
  const pem=pub.export({format:'pem',type:'spki'});
  function mint(email,target,issuer){const issued=now();const data=b64({alg:'EdDSA',typ:'JWT',kid})+'.'+b64({iss:issuer,aud:target,email,iat:issued,exp:issued+60});return data+'.'+sign(null,Buffer.from(data),key).toString('base64url');}
  const audit=(email,kind,target='')=>db.prepare('INSERT INTO audit(email,kind,target,at) VALUES(?,?,?,?)').run(email,kind,target,now());
  function session(req,role){const name=role==='admin'?'oa_admin':'oa_user';const row=db.prepare('SELECT * FROM sessions WHERE digest=? AND role=? AND expires>?').get(hash(readCookie(req,name)),role,now());return row;}
  function createSession(email,role){db.prepare('DELETE FROM sessions WHERE expires<=?').run(now());const token=rand();db.prepare('INSERT INTO sessions VALUES(?,?,?,?)').run(hash(token),email,role,now()+(role==='admin'?43200:604800));return token;}
  function rate(bucket,limit,period){const t=now();const r=db.prepare('SELECT * FROM rate WHERE bucket=?').get(bucket);if(!r||r.start+period<=t){db.prepare('INSERT INTO rate VALUES(?,?,1) ON CONFLICT(bucket) DO UPDATE SET start=excluded.start,count=1').run(bucket,t);return true}if(r.count>=limit)return false;db.prepare('UPDATE rate SET count=count+1 WHERE bucket=?').run(bucket);return true;}
  const otpDigest=(email,code)=>createHmac('sha256',get('otp_key')).update(email+'\0'+code).digest('hex');
  const loginURL=target=>'/login?return_to='+encodeURIComponent(target);
  const error=(res,msg,status=400)=>send(res,status,page('无法完成','<section><p>'+esc(msg)+'</p><p><a href="/">返回首页</a></p></section>'));
  const adminView=()=>{
    const users=db.prepare('SELECT * FROM users ORDER BY last_login DESC LIMIT 200').all();
    const logs=db.prepare('SELECT * FROM audit ORDER BY id DESC LIMIT 200').all();
    const cfg=JSON.parse(get('smtp')||'{}');
    const time=n=>new Date(n*1000).toLocaleString('zh-CN',{timeZone:'Asia/Shanghai'});
    return page('管理后台','<section><p>用户 '+db.prepare('SELECT count(*) n FROM users').get().n+' · 已签发 '+db.prepare("SELECT count(*) n FROM audit WHERE kind='issued'").get().n+'</p><form method="post" action="/admin/smtp"><h2>SMTP 设置</h2><p><small>支持 TLS 465 或 STARTTLS 587；口令留空保留旧值。仅服务器使用。</small></p><label>主机<input required name="host" value="'+esc(cfg.host)+'"></label><label>端口<input required name="port" value="'+esc(cfg.port||465)+'"></label><label>账号<input name="user" value="'+esc(cfg.user)+'"></label><label>口令<input type="password" name="password" autocomplete="new-password"></label><label>发件邮箱<input type="email" required name="from" value="'+esc(cfg.from)+'"></label><button>保存发信配置</button></form></section><section><h2>用户</h2><table><tr><th>邮箱</th><th>最近登录</th></tr>'+users.map(u=>'<tr><td>'+esc(u.email)+'</td><td>'+time(u.last_login)+'</td></tr>').join('')+'</table></section><section><h2>最近登录及签发</h2><table><tr><th>邮箱</th><th>事件</th><th>目标</th><th>时间</th></tr>'+logs.map(l=>'<tr><td>'+esc(l.email)+'</td><td>'+esc(l.kind)+'</td><td>'+esc(l.target)+'</td><td>'+time(l.at)+'</td></tr>').join('')+'</table></section><form method="post" action="/admin/logout"><button>退出管理后台</button></form>');
  };
  const server=http.createServer(async(req,res)=>{
    try {
      const issuer=publicUrl||'http://'+req.headers.host;
      const url=new URL(req.url,issuer),p=url.pathname,secure=issuer.startsWith('https:');
      // Cross-site requests cannot initiate credentials, OTP operations, or sign-in handoffs.
      if(req.method==='POST'&&req.headers.origin!==issuer)return error(res,'请求来源不匹配',403);
      if(req.method==='GET'){
        if(p==='/public-key.pem')return send(res,200,pem,'text/plain; charset=utf-8');
        if(p==='/.well-known/jwks.json')return send(res,200,JSON.stringify({keys:[{...jwk,kid,alg:'EdDSA',use:'sig'}]}),'application/json');
        if(p==='/health')return send(res,200,'{"ok":true}','application/json');
        if(p==='/')return send(res,200,page('一个邮箱，连接多个网站','<section><p>OneAuth 是独立身份验证中心。</p><p><a href="/login">邮箱登录</a> · <a href="/admin">管理后台</a></p><p><a href="/public-key.pem">公开公钥 PEM</a> · <a href="/.well-known/jwks.json">JWKS</a></p></section>'));
        if(p==='/login'){
          const target=safeTarget(url.searchParams.get('return_to')||''),s=session(req,'user');
          if(s)return send(res,200,page('已登录','<section><p>'+esc(s.email)+'</p>'+(target?'<p>将向 <strong>'+esc(new URL(target).host)+'</strong> 分享已验证的邮箱身份。</p><form method="post" action="/issue">'+hidden('return_to',target)+'<button>确认并继续</button></form>':'<p>已建立 OneAuth 会话。</p>')+'<form method="post" action="/logout"><button>退出</button></form></section>'));
          return send(res,200,page('邮箱登录','<section><form method="post" action="/otp">'+hidden('return_to',target)+'<label>邮箱<input name="email" type="email" required autocomplete="email"></label><button>发送验证码</button></form></section>'));
        }
        if(p==='/admin'){
          if(session(req,'admin'))return send(res,200,adminView());
          return send(res,200,page(get('admin_password')?'管理员登录':'初始化管理员','<section><form method="post" action="/admin/login">'+(!get('admin_password')?'<label>控制台初始化口令<input name="setup" type="password" required></label>':'')+'<label>管理员密码<input name="password" type="password" required minlength="12" autocomplete="current-password"></label><button>继续</button></form></section>'));
        }
        return error(res,'页面不存在',404);
      }
      if(req.method!=='POST')return error(res,'不支持此方法',405);
      const f=await form(req),target=()=>safeTarget(f.get('return_to')||''),email=()=>String(f.get('email')||'').trim().toLowerCase();
      if(p==='/otp'){
        const e=email(),t=target();if(!emailOK(e))return error(res,'邮箱格式错误');
        const cfg=JSON.parse(get('smtp')||'{}');if(!cfg.host)return error(res,'管理员尚未配置邮件服务',503);
        if(!rate('otp-ip:'+req.socket.remoteAddress,30,3600)||!rate('otp-email:'+e,4,600))return error(res,'发送过于频繁，请稍后再试',429);
        const prior=db.prepare('SELECT created FROM otp WHERE email=?').get(e);if(prior&&prior.created+60>now())return error(res,'请等待一分钟再发送',429);
        const code=String(randomInt(100000,1000000)),digest=otpDigest(e,code);
        db.prepare('INSERT INTO otp(email,digest,expires,created,tries) VALUES(?,?,?,?,0) ON CONFLICT(email) DO UPDATE SET digest=excluded.digest,expires=excluded.expires,created=excluded.created,tries=0').run(e,digest,now()+300,now());
        try{await deliver(cfg,e,code)}catch{db.prepare('DELETE FROM otp WHERE email=? AND digest=?').run(e,digest);return error(res,'邮件发送失败，请联系管理员',502)}
        return send(res,200,page('输入验证码','<section><p>验证码已发送至 '+esc(e)+'，5 分钟有效。</p><form method="post" action="/verify">'+hidden('email',e)+hidden('return_to',t)+'<label>验证码<input name="code" required pattern="[0-9]{6}" inputmode="numeric" autocomplete="one-time-code"></label><button>登录</button></form></section>'));
      }
      if(p==='/verify'){
        const e=email(),t=target(),code=f.get('code')||'';
        if(!emailOK(e)||!/^\d{6}$/.test(code))return error(res,'邮箱或验证码格式错误');
        if(!rate('verify-ip:'+req.socket.remoteAddress,100,600))return error(res,'尝试次数过多',429);
        const r=db.prepare('SELECT * FROM otp WHERE email=?').get(e);
        if(!r||r.expires<=now()||r.tries>=5)return error(res,'验证码已过期或尝试次数过多');
        db.prepare('UPDATE otp SET tries=tries+1 WHERE email=?').run(e);
        if(!equal(r.digest,otpDigest(e,code)))return error(res,'验证码不正确');
        db.prepare('DELETE FROM otp WHERE email=?').run(e);
        db.prepare('INSERT INTO users VALUES(?,?,?) ON CONFLICT(email) DO UPDATE SET last_login=excluded.last_login').run(e,now(),now());
        audit(e,'login');return redirect(res,loginURL(t),{'Set-Cookie':cookie('oa_user',createSession(e,'user'),secure,604800)});
      }
      if(p==='/issue'){
        const s=session(req,'user'),t=target();if(!s)return error(res,'请先登录',401);if(!t)return error(res,'缺少目标网站');
        if(!rate('issue:'+s.email,100,600))return error(res,'签发过于频繁',429);
        const token=mint(s.email,t,issuer);audit(s.email,'issued',new URL(t).origin);const nonce=rand();
        return send(res,200,page('返回目标网站','<section><p>身份已签名，正在返回目标网站。</p><form id="handoff" method="post" action="'+esc(t)+'">'+hidden('token',token)+'<button>前往 '+esc(new URL(t).host)+'</button></form><script nonce="'+nonce+'">document.getElementById("handoff").submit()</script></section>'),'text/html; charset=utf-8',{'Content-Security-Policy':"default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; script-src 'nonce-"+nonce+"'; form-action "+new URL(t).origin});
      }
      if(p==='/logout'||p==='/admin/logout'){
        const name=p==='/logout'?'oa_user':'oa_admin';db.prepare('DELETE FROM sessions WHERE digest=?').run(hash(readCookie(req,name)));return redirect(res,p==='/logout'?'/':'/admin',{'Set-Cookie':cookie(name,'',secure,0)});
      }
      if(p==='/admin/login'){
        if(!rate('admin:'+req.socket.remoteAddress,10,600))return error(res,'尝试次数过多',429);
        const password=f.get('password')||'';if(password.length<12||password.length>256)return error(res,'密码须为 12 至 256 字符');
        let stored=get('admin_password');
        if(!stored){if(!equal(get('setup_hash'),hash(f.get('setup')||'')))return error(res,'初始化口令错误',403);const salt=rand();stored=salt+':'+scryptSync(password,salt,32).toString('hex');set('admin_password',stored);set('setup_hash','');}
        const [salt,digest]=stored.split(':');if(!equal(digest,scryptSync(password,salt,32).toString('hex')))return error(res,'登录失败',403);
        return redirect(res,'/admin',{'Set-Cookie':cookie('oa_admin',createSession('admin','admin'),secure,43200)});
      }
      if(p==='/admin/smtp'){
        if(!session(req,'admin'))return error(res,'请先登录管理后台',401);
        const old=JSON.parse(get('smtp')||'{}'),host=(f.get('host')||'').trim(),port=Number(f.get('port')),from=emailOK(f.get('from'))?f.get('from'):'';
        if(!/^[a-z0-9.-]+$/i.test(host)||![465,587].includes(port)||!from)return error(res,'SMTP 配置错误');
        set('smtp',JSON.stringify({host,port,from,user:f.get('user')||'',password:f.get('password')||old.password||''}));return redirect(res,'/admin');
      }
      return error(res,'页面不存在',404);
    } catch(e){return error(res,'请求无法处理',400)}
  });
  return {server,db,setupToken};
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
 const host=process.env.HOST||'127.0.0.1',publicUrl=process.env.PUBLIC_URL||'';
 if(!['127.0.0.1','localhost','::1'].includes(host)&&!publicUrl.startsWith('https://'))throw Error('公网监听须配置 HTTPS PUBLIC_URL');
 const {server}=createApp({dbPath:process.env.DB_PATH||'data/oneauth.sqlite',publicUrl});
 server.listen(Number(process.env.PORT||3000),host,()=>console.log('OneAuth listening: '+(publicUrl||'http://'+host+':'+server.address().port)));
}
