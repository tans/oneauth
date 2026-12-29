// Static front-end verification only: never use UI state as backend authorization.
const bytes=s=>Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0));
const decode=s=>JSON.parse(new TextDecoder().decode(bytes(s)));
export async function verifyBrowserIdentity(token,{publicKey,issuer,callback,requireEmail=true,now=Math.floor(Date.now()/1000)}){
 if(typeof token!=='string'||token.length>8192)throw Error('invalid identity');
 const parts=token.split('.');if(parts.length!==3||parts.some(x=>!x||!/^[A-Za-z0-9_-]+$/.test(x)))throw Error('invalid identity');
 const [a,b,c]=parts,header=decode(a),claims=decode(b);
 if(header.alg!=='EdDSA'||header.typ!=='JWT')throw Error('invalid algorithm');
 const key=await crypto.subtle.importKey('spki',bytes(publicKey.replace(/-----BEGIN PUBLIC KEY-----|-----END PUBLIC KEY-----|\s/g,'')),{name:'Ed25519'},false,['verify']);
 if(!await crypto.subtle.verify({name:'Ed25519'},key,bytes(c),new TextEncoder().encode(a+'.'+b)))throw Error('invalid signature');
 if(claims.iss!==issuer||claims.aud!==callback||!Number.isSafeInteger(claims.exp)||!Number.isSafeInteger(claims.iat)||claims.exp<=now||claims.iat>now+5||claims.exp<=claims.iat||claims.exp-claims.iat>60||(requireEmail&&(typeof claims.email!=='string'||!claims.email.includes('@')))||(!requireEmail&&(typeof claims.sub!=='string'||!/^[A-Za-z0-9_-]{43}$/.test(claims.sub))))throw Error('invalid claims');
 return requireEmail?{email:claims.email}:{sub:claims.sub,...(typeof claims.email==='string'&&claims.email_verified===true?{email:claims.email,email_verified:true}:{})};
}
