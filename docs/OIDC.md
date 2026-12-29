# OneAuth 标准 OIDC 接入

## 管理员（部署配置，不写死邮箱）

OneAuth 保留原有 `/admin` 回环恢复入口和数据库。公网正常账号管理通过 `/manage`：

1. 在服务端配置环境变量 `ONEAUTH_ADMIN_EMAILS=owner@example.com`（多个邮箱用逗号隔开，必须与已验证的 OneAuth 登录邮箱一致）。不提交实际邮箱列表和密钥。
2. systemd 部署可用 `sudo systemctl edit oneauth.service` 写入：
   ```ini
   [Service]
   Environment="ONEAUTH_ADMIN_EMAILS=owner@example.com"
   ```
   由操作者保存并按原部署流程重载/重启。现有 OpenResty `/admin` 回环限制不应移除；`/manage` 通过默认反代访问。
3. 打开 OneAuth，使用该邮箱登录，在齿轮菜单进入「管理后台」；也可直接访问 `/manage`。普通用户无管理权限。未配置管理员邮箱时公网管理入口关闭；原回环密码仍可配置 SMTP、恢复操作与登记客户端。
4. 后台「OIDC 应用」登记客户端 ID、显示名称、完整回调 URL，比如 NewAPI 页面实际显示的 `https://newapi.example.com/oauth/oidc`。选择邮箱「可选 / 必须」（新客户端默认可选，现有客户端迁移后默认必须）。系统生成 Client Secret，只在创建/轮换时显示一次，安全保存。更改邮箱策略、轮换和停用均撤销该客户端的待授权请求、授权码和访问令牌，不会回收下游已经建立的本地会话。

## NewAPI 示例（不修改源码）

在 NewAPI 用当前 Root 账号打开「系统设置 → 身份验证 → OAuth 集成」。选择一种路径，不能混用回调：
- **内置 OIDC**：回调一般为 `/oauth/oidc`，必须选择 OneAuth 的邮箱「必须」。当前上游 [oauth/oidc.go](https://github.com/QuantumNous/new-api/blob/main/oauth/oidc.go) 要求 UserInfo 的 sub 和 email 均非空。
- **自定义 OAuth**：选择 slug `oneauth` 时回调一般为 `/oauth/oneauth`；当前上游 [oauth/generic.go](https://github.com/QuantumNous/new-api/blob/main/oauth/generic.go) 仅要求映射后的用户 ID，邮箱可空。想微信免邮箱时优先采用该方式并将 OneAuth 邮箱设为可选。实际部署版本仍需确认；不要覆盖已有的内置 OIDC。

- Discovery / Well-known URL：`https://oneauth.minapp.xin/.well-known/openid-configuration`
- Client ID：刚登记的 ID，例如 `newapi`
- Client Secret：刚生成的客户端密钥（仅服务端配置）
- Scope：`openid profile email`
- 回调 URL：以 NewAPI 界面实际显示的完整地址为准，复制到 OneAuth 登记，不加通配符。使用自定义 Provider 时，从 UserInfo 映射 `sub` 为稳定用户 ID、`email` 为邮箱、`preferred_username` 为用户名、`name` 为显示名称。
- 如果不能自动发现，复制以下端点：授权 `/oidc/authorize`、令牌 `/oidc/token`、用户信息 `/oidc/userinfo`，都基于 OneAuth HTTPS 域名。

当前上游 [controller/oauth.go](https://github.com/QuantumNous/new-api/blob/main/controller/oauth.go) 按 provider user ID 查找账号，不按邮箱自动关联。开启注册时，未绑定、邮箱未占用的新用户完成授权后自动建号，不必再填写注册表；邮箱已被其他账号使用时拒绝注册；关闭注册则不允许新建。先在隔离环境用一个已有 NewAPI 测试账号登录旧入口，再在「个人 → 安全与访问 → 账户绑定」绑定 OneAuth。不要按邮箱自动合并或重复创建。核对原账号 ID、角色、余额、API Key 和消费记录仍一致；再验证获准的新用户注册、拒绝错误回调和过期链接。保持原 Root 恢复入口。没有真实部署验证前不要关闭旧登录方式。

[NewAPI 官方自定义 OAuth 说明](https://docs.newapi.pro/zh/docs/guide/feature-guide/admin/custom-oauth) · [身份验证配置](https://docs.newapi.pro/zh/docs/guide/feature-guide/system-settings/settings-auth)

## 协议范围

保密客户端的 Authorization Code Flow（response_type=code）。使用 `openid`（必需）、`email`、`profile`；授权请求可传 state 与 nonce，客户端必须独立验证它们。可选 PKCE 仅支持 S256。授权请求与浏览器绑定，用户明确同意，每次授权码只能使用一次（120 秒有效）。Token endpoint 支持 client_secret_basic 和 client_secret_post；access_token 为随机不透明令牌，15 分钟有效，数据库仅存摘要；ID Token 使用独立持久 RS256 签名密钥（5 分钟有效），校验 issuer、audience、签名、expiry、nonce 与 at_hash。UserInfo 返回与 ID Token 相同的稳定 sub，邮箱仅在授权 email 范围且已验证时提供；未绑定时完全省略 email 与 email_verified，不能伪造。数据库持久保留 sub，用户绑定新邮箱仍保留已签发过的 sub，旧 OIDC sub 迁移保留。应用自行决定业务权限，以 issuer+sub 绑定，不把第三方用户身份当管理员权限。

Discovery 会指出真实可用端点和算法。不支持公开客户端、refresh token、隐式/混合流程、动态注册、用户交互静默授权、统一退出或完整 OIDC 合规认证。原轻量 GET token 接口、Ed25519 PEM/JWKS、签名算法及用户会话保持不变。部署后给 OneAuth 的 /oidc/ 和下游 OAuth 回调关闭或脱敏访问日志，勿记录令牌、密钥、授权码；保护包含两套私钥及客户端摘要的数据库与备份。

## 验收

`npm test` 运行现有邮箱、密码、微信及签名全套回归，新增真实 HTTP 隔离 OIDC 流程、管理员白名单、首次登录、成功/拒绝授权、精确回调、PKCE、Basic/Post 密钥认证、签名、nonce、UserInfo、撤销与重复兑换拒绝、重启保持。此验证不替代实际 NewAPI 对接，也不代表通过正式 OIDC conformance suite。
