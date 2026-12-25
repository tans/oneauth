# OneAuth

一个邮箱登录中心，任何网站都能独立验签，不申请 client ID 或 secret。不实现完整 OAuth/OIDC。产品方案见 [docs/PRODUCT.md](docs/PRODUCT.md)。

## 启动

需要 Node.js 24+（使用内置 SQLite、HTTP 和密码库，无 npm 依赖；方案初拟 Koa/DaisyUI，首版改用无依赖单体，便于直接启动）。

```sh
npm start
```

浏览器打开 http://127.0.0.1:3000 。首次启动自动生成数据库、Ed25519 公私钥和一次性管理初始化口令。访问 /admin 输入控制台口令、设置管理员密码（至少12字符）。重启保留已经设置的密码、公钥、用户和历史。初始化未完成时重启生成新的口令。

管理后台配置 SMTP：465（TLS）或 587（STARTTLS）、账号、口令、发件邮箱。支持 AUTH LOGIN，也支持不需要认证的 TLS SMTP 中继。配置真实邮件服务后才能接收验证码；未配置时首页和管理后台仍可运行，发信明确返回不可用，不会伪造已验证身份。接入指南及公钥不需登录。

## 网站接入

1. 跳转：`https://你的认证域名/login?return_to=https%3A%2F%2Fapp.example.com%2Fauth%2Fcallback`。
2. 用户验证邮箱并确认分享给目标站。已有 OneAuth 会话则无需再输验证码。
3. 浏览器自动 POST `token` 到回调地址，失败可手动点击继续。站点无需预登记；目标站必须 HTTPS（本地 loopback HTTP 例外）。不要将 token 放到 URL 或日志。
4. 目标站在可信后端验签并创建自己的用户会话。公钥：`GET /public-key.pem`，JWK：`GET /.well-known/jwks.json`。把公钥从预期的 OneAuth HTTPS 地址获取并可信缓存，不接受 token 内自带密钥。

JWT 为 EdDSA/Ed25519；业务身份只有 `email`。最小传输字段 `iss`、`aud`（完整回调地址）、`iat`、`exp`（60 秒）。见 [verify.mjs](verify.mjs)：

```js
import {verifyIdentity} from './verify.mjs';
const publicKey = await (await fetch('https://auth.example.com/public-key.pem')).text();
// 以下须在目标网站自己的可信后端执行；由表单读取 token。
const {email} = verifyIdentity(token, {
  publicKey, issuer: 'https://auth.example.com',
  callback: 'https://app.example.com/auth/callback'
});
// email 是已验证身份；由目标站决定用户权限，创建自己的安全会话。
```

静态网页也可以公开展示登录 UI，但必须有可信服务器才能保护数据、创建可信会话或执行有权限的操作。签名不加密；接收网站可看到邮箱。当前不存签发令牌的一次性消费记录，60 秒内同一目标可能重放。以后独立迭代防重放和密钥轮换。不要将其当成 OAuth/OIDC 兼容产品。

## 部署

默认仅绑定 127.0.0.1，公网使用可信 HTTPS 反向代理：

```sh
HOST=0.0.0.0 PORT=3000 PUBLIC_URL=https://auth.example.com DB_PATH=/data/oneauth.sqlite npm start
```

保护数据目录和备份（包含私钥、SMTP 配置与用户信息，默认数据目录权限 0700），保持 HTTPS；不要把数据库提交到仓库或暴露为静态文件。代理应限制请求速率，当前进程内 IP 限流不信任转发头。首版单实例，不支持多实例同时初始化。审计只记录实际登录和签发目标域名，不证明外部站完成登录。管理员不能在网页中读取私钥。

## 验收

```sh
npm test
```

本地测试用隔离邮件捕获器，不向真实邮箱发信；通过 HTTP 完成管理员初始化、邮件设置、错误与正确验证码、验证码一次性消费、两目标签发、独立验签、篡改/错误目标/过期拒绝、管理权限和重启持久化。SMTP 真实提供商、浏览器公网跨站及生产部署需在服务器配置后验收。

3 分钟演示：启动 → 初始化后台和配置 SMTP → 从测试站点击登录 → 邮箱验证码 → 确认目标站 → 回调验签 → 第二站登录复用已有会话 → 后台检查两条签发事件。
