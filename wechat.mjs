import {readFileSync} from 'node:fs';
import {join} from 'node:path';

export function loadWechatCredentials(directory=process.env.CREDENTIALS_DIRECTORY){
  if(!directory)return null;
  let raw;
  try{raw=readFileSync(join(directory,'wechat'),'utf8');}
  catch(error){if(error.code==='ENOENT')return null;throw error;}
  let config;
  try{config=JSON.parse(raw);}catch{throw Error('微信登录凭据格式错误');}
  if(!/^wx[a-f0-9]{16}$/i.test(config?.appId??'')||!(/^[a-f0-9]{32}$/i.test(config?.appSecret??''))){
    throw Error('微信登录凭据格式错误');
  }
  return config;
}

export function authorizeWechat(appId,callback,state){
  const url=new URL('https://open.weixin.qq.com/connect/qrconnect');
  url.search=new URLSearchParams({appid:appId,redirect_uri:callback,response_type:'code',scope:'snsapi_login',state});
  url.hash='wechat_redirect';
  return url.href;
}

export async function exchangeWechat(config,code,fetcher=fetch){
  const url=new URL('https://api.weixin.qq.com/sns/oauth2/access_token');
  url.search=new URLSearchParams({appid:config.appId,secret:config.appSecret,code,grant_type:'authorization_code'});
  const response=await fetcher(url,{redirect:'error',signal:AbortSignal.timeout(8000)});
  if(!response.ok)throw Error('微信登录服务不可用');
  const result=await response.json();
  if(result.errcode||typeof result.access_token!=='string'||!result.access_token||
     typeof result.openid!=='string'||!/^[A-Za-z0-9_-]{1,128}$/.test(result.openid))throw Error('微信未确认授权');
  const openid=result.openid;
  let profile;
  try{
    const userinfo=new URL('https://api.weixin.qq.com/sns/userinfo');
    userinfo.search=new URLSearchParams({access_token:result.access_token,openid,lang:'zh_CN'});
    const reply=await fetcher(userinfo,{redirect:'error',signal:AbortSignal.timeout(3500)});
    if(reply.ok){
      const user=await reply.json();
      if(!user.errcode&&user.openid===openid){
        const nickname=typeof user.nickname==='string'?Array.from(user.nickname.trim()).slice(0,80).join(''):'';
        profile={nickname,avatar:wechatAvatar(user.headimgurl)};
      }
    }
  }catch{/* Profile availability does not change the verified WeChat identity. */}
  return {openid,profile};
}

function wechatAvatar(value){
  if(typeof value!=='string'||value.length>2048)return '';
  try{
    const image=new URL(value);
    if(!['http:','https:'].includes(image.protocol)||image.username||image.password||image.port||
       !(image.hostname==='qlogo.cn'||image.hostname.endsWith('.qlogo.cn')))return '';
    image.protocol='https:';
    return image.href;
  }catch{return '';}
}
