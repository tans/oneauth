import {createPublicKey,verify} from 'node:crypto';
// Copy this file into a trusted Node.js backend. Pin issuer, audience and public key.
// This checks identity only, never membership, business roles or permissions.
export function verifyIdentity(token,{publicKey,issuer,callback,requireEmail=true,now=Math.floor(Date.now()/1000)}){
 if(typeof token!=='string'||token.length>8192)throw Error('invalid identity');
 const parts=token.split('.');if(parts.length!==3||parts.some(x=>!x||!/^[A-Za-z0-9_-]+$/.test(x)))throw Error('invalid identity');
 const [a,b,c]=parts,header=JSON.parse(Buffer.from(a,'base64url')),claims=JSON.parse(Buffer.from(b,'base64url'));
 const key=createPublicKey(publicKey);
 if(key.asymmetricKeyType!=='ed25519'||header.alg!=='EdDSA'||header.typ!=='JWT'||!verify(null,Buffer.from(a+'.'+b),key,Buffer.from(c,'base64url')))throw Error('invalid signature');
 if(claims.iss!==issuer||claims.aud!==callback||!Number.isSafeInteger(claims.exp)||!Number.isSafeInteger(claims.iat)||claims.exp<=now||claims.iat>now+5||claims.exp<=claims.iat||claims.exp-claims.iat>60||(requireEmail&&(typeof claims.email!=='string'||!claims.email.includes('@')))||(!requireEmail&&(typeof claims.sub!=='string'||!/^[A-Za-z0-9_-]{43}$/.test(claims.sub))))throw Error('invalid claims');
 return requireEmail?{email:claims.email}:{sub:claims.sub,...(typeof claims.email==='string'&&claims.email_verified===true?{email:claims.email,email_verified:true}:{})};
}
