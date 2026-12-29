# OneAuth

统一登录中心支持两种接入：旧版轻量邮箱签名（不需 Client ID / Secret）以及标准 OIDC 授权码模式（登记客户端，供 NewAPI 等标准应用使用）。产品方案见 [docs/PRODUCT.md](docs/PRODUCT.md)。

## 启动

需要 Node.js 24+（使用内置 SQLite、HTTP 和密码库，无 npm 依赖；方案初拟 Koa/DaisyUI，首版改用无依赖单体，便于直接启动）。

```sh
npm start
```

浏览器打开 http://127.0.0.1:3000 。首次启动自动生成数据库和 Ed25519 公私钥。访问 /admin，仅输入初始管理员密码（默认六个零）。登录后可在后台修改为任意六位数字，不强制修改、不保留旧密码；更改后失效其他管理员会话。已经设置的密码、公钥和历史在重启、升级时保持不变。公网首次启动建议由部署者通过 ONEAUTH_ADMIN_PASSWORD 环境变量指定另一个六位初始密码，默认密码公开可知，未更改前不要暴露管理入口。

管理后台配置 SMTP：465（TLS）或 587（STARTTLS）、账号、口令、发件邮箱。支持 AUTH LOGIN，也支持不需要认证的 TLS SMTP 中继。配置真实邮件服务后才能接收验证码；未配置时首页和管理后台仍可运行，发信明确返回不可用，不会伪造已验证身份。接入指南及公钥不需登录。

## 邮箱密码登录

默认展示邮箱＋密码登录，也可以切换到验证码登录。首次使用或忘记密码时，选择验证码登录，在输入收到的验证码时填写可选的新密码（8–128 位）；留空仍可仅用验证码登录。登录后，在「我的应用」的账号齿轮菜单选择「设置 / 重置密码」，系统会向当前邮箱发送验证码，再输入验证码和新密码。密码以随机盐和 scrypt 摘要保存，验证邮箱后才能设置或重置，不存明文。重置后旧 OneAuth 用户会话失效，第三方应用自身的会话不受影响。原有邮箱账号和第三方接入无需迁移。

## 微信网站扫码登录

启用后，登录页显示「微信扫码登录」。OneAuth 使用稳定的随机用户 ID（`sub`），邮箱不再全局必填。首页、设置为邮箱可选的 OIDC 应用或轻量接入网站可以直接使用微信身份，无需发送验证码。现有邮箱、密码、微信绑定和历史 OIDC sub 保持不变。

- 未登记的轻量接入网站以及升级前已登记的 OIDC 客户端仍要求已验证邮箱；不需改现有应用。
- 管理后台可为 OIDC 客户端配置邮箱「可选 / 必须」；新登记默认可选。轻量接入需管理员登记应用 Origin，明确选择可选后，应用才可使用 `sub` 而非邮箱识别用户。
- 微信独立账号可在齿轮菜单绑定邮箱；绑定新邮箱后保持同一 sub。若还没向任何应用授权，可在验证邮箱后关联原有账号；若两个身份已分别用于应用，则不自动合并，防止丢失旧数据。第一次从邮箱必填应用扫码仍沿用原邮箱绑定路径。
- 微信是唯一登录方式时不可解除绑定。已绑定邮箱的用户继续在微信设置中扫码更新资料、绑定或解除微信，验证码和重发限制不变。

在微信开放平台网站应用的微信登录设置中填授权回调域 `oneauth.minapp.xin`。应用实际回调为 `https://oneauth.minapp.xin/auth/wechat/callback`。生产配置步骤如下。

1. 在服务器上以 root 创建 `/etc/oneauth/wechat.json`，权限设为 `0600`，键名为 `appId` 和 `appSecret`。凭据保存在服务器，不写入 Git。
2. 将 `deploy/oneauth-wechat.conf` 安装到 `/etc/systemd/system/oneauth.service.d/wechat.conf`，执行 `systemctl daemon-reload`，确认反代对微信回调禁记日志后再部署应用或重启服务。未加载微信凭据时，网页只显示邮箱入口。
3. OpenResty 对 `/auth/wechat/callback` 使用精确匹配并关闭访问日志，避免保存授权码或 state。部署后在浏览器用微信扫码，再确认 OneAuth 已返回原邮箱账号。


## UI

紧凑浅色视觉规范见 [design.md](design.md)。DaisyUI 5.7.0 MIT 所需编译组件随应用同源发布，项目主题在 `public/oneauth.css`。不需要前端构建或 CDN。

## 网站接入

给开发者的网页接入指南：部署后访问 https://oneauth.minapp.xin/guide。

给 Agent 的公开接入指南：[llms.txt](llms.txt)，上线后访问 https://oneauth.minapp.xin/llms.txt。实际 MIAO 样板见 [OneAuth adapter](https://github.com/tans/miao/blob/a5f661c8383c74f7e0ff10d748e9573db01a3bbb/publisher/oneauth.mjs)。

1. 跳转：`https://你的认证域名/login?return_to=https%3A%2F%2Fapp.example.com%2Fauth%2Fcallback`。
2. 用户用密码或邮箱验证码登录并确认分享给目标站。已有 OneAuth 会话则无需重复登录。
3. 浏览器收到 HTTP 303 后直接 GET 回调地址，例如 `https://app.example.com/auth/callback?token=<JWT>`。原有查询参数保留，只追加一个 `token`；回调地址不能预先带 token 或 # 片段。无需接收 POST，无需预登记；目标站必须 HTTPS（本地 loopback HTTP 例外）。
4. 纯静态页面可读取查询参数，用公开公钥验签后管理自身 UI 登录状态；有受保护数据或权限的站点仍必须在可信后端验签并创建自己的安全会话。公钥：`GET /public-key.pem`，JWK：`GET /.well-known/jwks.json`。把公钥从预期的 OneAuth HTTPS 地址获取并可信缓存，不接受 token 内自带密钥。

JWT 为 EdDSA/Ed25519；业务身份只有 `email`。最小传输字段 `iss`、`aud`（完整回调地址）、`iat`、`exp`（60 秒）。见 [verify.mjs](verify.mjs)：

```js
import {verifyIdentity} from './verify.mjs';
const publicKey = await (await fetch('https://auth.example.com/public-key.pem')).text();
// 以下须在目标网站自己的可信后端执行；从回调 GET 查询参数读取 token。
const {email} = verifyIdentity(token, {
  publicKey, issuer: 'https://auth.example.com',
  callback: 'https://app.example.com/auth/callback'
});
// email 是已验证身份；由目标站决定用户权限，创建自己的安全会话。
```

静态接入可复制 [verify-browser.mjs](verify-browser.mjs) 到自己的站点，HTTPS 下使用浏览器 Web Crypto Ed25519 验签（需现代浏览器）：

```js
import {verifyBrowserIdentity} from "./verify-browser.mjs";
const issuer = "https://oneauth.minapp.xin";
const url = new URL(location.href);
const tokens = url.searchParams.getAll("token");
if (tokens.length !== 1) throw Error("Missing or ambiguous token");
const token = tokens[0];
url.searchParams.delete("token");
url.hash = "";
history.replaceState(null, "", url.href);
const publicKey = await (await fetch(issuer + "/public-key.pem", {credentials: "omit", referrerPolicy: "no-referrer"})).text();
const {email} = await verifyBrowserIdentity(token, {publicKey, issuer, callback: url.href});
// 仅设置界面登录状态，不保存原始 token；业务授权必须由可信服务器执行。
```

回调页应设置 Referrer-Policy: no-referrer，第一时间移除 token 查询参数（在加载第三方资源前），代理/访问日志需要排除或脱敏 token。GET URL 仍可能被记录，不保存原始令牌。静态网页必须有可信服务器才能保护数据、创建可信会话或执行有权限的操作。签名不加密；接收网站可看到邮箱。当前不存签发令牌的一次性消费记录，60 秒内同一目标可能重放。以后独立迭代防重放和密钥轮换。此轻量签名接口不等同于 OAuth/OIDC；需要标准协议的应用请使用下方独立 OIDC 接口。

## 标准 OIDC 与管理员邮箱配置

通过部署环境变量 `ONEAUTH_ADMIN_EMAILS`（逗号分隔）指定管理员的正常 OneAuth 已验证邮箱，不在代码中写死。配置以后该账号登录 OneAuth，在齿轮菜单进入 `/manage`，可管理 OIDC 客户端、SMTP、用户和授权记录。未配置时公网管理入口关闭；`/admin` 继续作为服务器回环恢复入口，原有密码和数据不变。

支持登记保密客户端、精确 HTTPS 回调、授权码一次性兑换、可选 PKCE S256、RS256 ID Token、公钥发现及 UserInfo；现有 Ed25519 签名、公钥和应用身份均不变。可选邮箱应用使用 `verifyIdentity(token,{...,requireEmail:false})` 获取稳定 sub；旧默认返回 email，不接收无邮箱令牌。UID 模式以 issuer + sub 建立业务账号，已存在的业务账号先完成显式绑定。详见 [OIDC 接入与 NewAPI 配置](docs/OIDC.md)。

## 部署

默认仅绑定 127.0.0.1，公网使用可信 HTTPS 反向代理：

```sh
HOST=0.0.0.0 PORT=3000 PUBLIC_URL=https://auth.example.com DB_PATH=/data/oneauth.sqlite npm start
```

保护数据目录和备份（包含私钥、SMTP 配置与用户信息，默认数据目录权限 0700），保持 HTTPS；不要把数据库提交到仓库或暴露为静态文件。代理应限制请求速率，当前进程内 IP 限流不信任转发头。首版单实例，不支持多实例同时初始化。审计只记录实际登录和签发目标域名，不证明外部站完成登录。管理员不能在网页中读取私钥。

### oneauth.minapp.xin

两个服务的入口、发布、核对、回滚和持久数据路径见 [OneAuth 与 MIAO 生产部署手册](docs/production-deployment.md)。

[生产站点](https://oneauth.minapp.xin) 的页脚显示 `package.json` 中的版本和当前部署的 Git 提交。将指针悬停在短提交号上可以看到完整 SHA。

生产本机恢复后台 `/admin` 仅接受服务器回环访问。拥有者可通过 SSH 在服务器本机操作后台，使用 `curl --resolve oneauth.minapp.xin:443:127.0.0.1 https://oneauth.minapp.xin/admin` 核对入口。首次对外启用邮件登录前，请修改默认管理员密码并配置 SMTP。

推送到 `tans/oneauth` 的 `main` 后，GitHub 会调用 `/hooks/oneauth`。服务器在 `/data/hook/oneauth` 校验签名并排队，由 systemd 拉取 GitHub 上最新的 `main`，检查健康接口和页脚后确认部署。新版本启动失败时自动切回上一版。发布目录位于 `/data/oneauth/releases`，生产 SQLite 数据位于 `/data/oneauth/state`。

Git 拉取失败时，部署脚本会通过 GitHub API 确认 `main` 的提交，再下载对应的源码归档。如果下载仍失败，`oneauth-deploy-retry.timer` 每两分钟重试，期间继续运行当前版本。

服务器上可用以下命令查看发布结果或重试。

```sh
journalctl -u oneauth-deploy.service -u oneauth-hook.service -n 40 --no-pager
systemctl start oneauth-deploy.service
```

`deploy/` 保存了生产部署脚本、systemd 单元和 OpenResty 配置。Webhook 密钥只保存在服务器及 GitHub 的 Webhook 配置中。服务单元、Hook 本身或代理配置变更需要在服务器上重新安装并重载。

## 验收

```sh
npm test
```

本地测试用隔离邮件捕获器，不向真实邮箱发信；通过 HTTP 完成管理员初始化、邮件设置、错误与正确验证码、验证码一次性消费、两目标 GET 回跳、查询参数保留、浏览器及后端独立验签、篡改/错误目标/过期拒绝、管理权限和重启持久化。SMTP 真实提供商、浏览器公网跨站及生产部署需在服务器配置后验收。

3 分钟演示：启动 → 初始化后台和配置 SMTP → 从测试站点击登录 → 邮箱验证码 → 确认目标站 → 回调验签 → 第二站登录复用已有会话 → 后台检查两条签发事件。

