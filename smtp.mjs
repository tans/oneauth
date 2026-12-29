import tls from 'node:tls';
import net from 'node:net';

// Minimal SMTP client, requires encrypted transport (implicit TLS or STARTTLS).
function reader(socket) {
  let buffer='', lines=[], wait=null, failure=null;
  const fail=e=>{failure=e;if(wait){wait.reject(e);wait=null;}};
  const onData=b=>{buffer+=b.toString('utf8');if(buffer.length>65536)return fail(Error('SMTP response too large'));
    while(buffer.includes('\n')){const i=buffer.indexOf('\n');const line=buffer.slice(0,i).replace(/\r$/,'');buffer=buffer.slice(i+1);lines.push(line);
      if(/^\d{3} /.test(line)&&wait){const w=wait;wait=null;const out=lines;lines=[];w.resolve(out);}
    }
  };
  socket.on('data',onData);socket.on('error',fail);socket.on('close',()=>fail(Error('SMTP closed')));
  return {next(){if(failure)return Promise.reject(failure);if(lines.some(x=>/^\d{3} /.test(x))){const out=lines;lines=[];return Promise.resolve(out);}return new Promise((resolve,reject)=>{wait={resolve,reject};});},detach(){socket.off('data',onData);socket.off('error',fail);}};
}
const clean=x=>{if(typeof x!=='string'||/[\r\n<>]/.test(x))throw Error('Invalid SMTP value');return x;};
const b64=x=>Buffer.from(x).toString('base64');
export async function sendMail(config,to,code,purpose){
  const host=clean(config.host),from=clean(config.from);clean(to);
  if(!host||!from||![465,587].includes(Number(config.port)))throw Error('SMTP requires port 465 or 587');
  let socket,r;
  const connect=async secure=>{socket=secure?tls.connect({host,port:Number(config.port),servername:host,minVersion:'TLSv1.2'}):net.connect({host,port:Number(config.port)});
    socket.setTimeout(15000,()=>socket.destroy(Error('SMTP timeout')));r=reader(socket);await new Promise((ok,no)=>{socket.once(secure?'secureConnect':'connect',ok);socket.once('error',no);});};
  const expect=async codes=>{const a=await r.next();if(!codes.includes(Number(a.at(-1)?.slice(0,3))))throw Error('SMTP rejected request');return a;};
  const cmd=async(s,codes)=>{socket.write(s+'\r\n');return expect(codes);};
  try {
    await connect(Number(config.port)===465);await expect([220]);await cmd('EHLO oneauth.local',[250]);
    if(Number(config.port)===587){await cmd('STARTTLS',[220]);r.detach();socket=tls.connect({socket,servername:host,minVersion:'TLSv1.2'});socket.setTimeout(15000,()=>socket.destroy(Error('SMTP timeout')));r=reader(socket);await new Promise((ok,no)=>{socket.once('secureConnect',ok);socket.once('error',no);});await cmd('EHLO oneauth.local',[250]);}
    if(config.user){await cmd('AUTH LOGIN',[334]);await cmd(b64(config.user),[334]);await cmd(b64(config.password||''),[235]);}
    await cmd('MAIL FROM:<'+from+'>',[250]);await cmd('RCPT TO:<'+to+'>',[250,251]);await cmd('DATA',[354]);
    const binding=purpose==='wechat-binding';
    const subject=binding?'OneAuth WeChat binding code':'OneAuth verification code';
    const message=binding?'Your OneAuth code for linking a WeChat account: ':'Your OneAuth code: ';
    await cmd('From: '+from+'\r\nTo: '+to+'\r\nSubject: '+subject+'\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n'+message+code+'\r\nExpires in 5 minutes.\r\n.',[250]);
    await cmd('QUIT',[221]);
  } finally {socket?.destroy();}
}
