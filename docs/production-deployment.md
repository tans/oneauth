# OneAuth 与 MIAO 生产部署手册

本手册适用于 OneAuth 统一邮箱登录和 MIAO 静态内容发布器。MIAO 旧站 `miao.minapp.xin` 单独运维。生产入口由 OpenResty 终止 HTTPS，Node.js 24 应用和 Hook 接收器均监听回环地址。

## 入口与服务器路径

| 项目 | OneAuth | MIAO |
| --- | --- | --- |
| 生产站点 | [oneauth.minapp.xin](https://oneauth.minapp.xin/) | [m.minapp.xin](https://m.minapp.xin/) |
| 发布源 | [tans/oneauth · main](https://github.com/tans/oneauth/tree/main) | [tans/miao · main](https://github.com/tans/miao/tree/main) 中的 `publisher/` |
| systemd 应用服务 | `oneauth.service` | `miao-publisher.service` |
| 应用上游 | `127.0.0.1:3494` | `127.0.0.1:17670` |
| GitHub Hook | `https://oneauth.minapp.xin/hooks/oneauth` | `https://hook.minapp.xin/hooks/miao` |
| Hook 上游与脚本目录 | `127.0.0.1:3495` · `/data/hook/oneauth` | `127.0.0.1:17672` · `/data/hook/miao` |
| 当前发布 | `/data/oneauth/current` | `/srv/miao-publisher/current` |
| 版本目录 | `/data/oneauth/releases/<SHA>` | `/srv/miao-publisher/releases/<SHA>/publisher` |
| 持久数据 | `/data/oneauth/state/oneauth.sqlite` | `/var/lib/miao-publisher/.v2`，含 `catalog.json` 与 `objects/` |
| 版本核对 | 首页页脚显示版本与短 SHA，悬停显示完整 SHA | 首页页脚及 [`/version`](https://m.minapp.xin/version)，接口返回完整 SHA |

应用目录通过 `current` 软链接切换。发布版本、持久数据和备份分别存放。

## 发布与核对

1. 推送到 GitHub `main`。应用改动更新 OneAuth 的 `package.json`，或 MIAO `publisher/` 下的 `package.json` 和 `package-lock.json`。
2. GitHub 向对应 Hook 投递 `push`。接收器校验签名、仓库和分支后排队，systemd 的 path 单元启动发布服务。HTTP 202 表示已排队，部署结果以服务日志和线上 SHA 为准。
3. OneAuth 优先 Git 拉取，失败时按 GitHub API 解析 SHA 并下载对应源码。MIAO 按 GitHub API 解析 SHA，下载该提交的 `publisher/` 并安装锁定依赖。两个发布服务都写入提交号，切换 `current`，重启应用并检查版本。应用启动或健康检查失败时，脚本尝试切回上一版。
4. 对照 GitHub `main`、线上响应和 systemd 日志。发布后核对 OneAuth 登录入口和公钥，以及 MIAO 的作品页和 Agent 接入页。

```sh
gh api repos/tans/oneauth/commits/main --jq .sha
gh api repos/tans/miao/commits/main --jq .sha

curl -fsS https://oneauth.minapp.xin/ | grep -oE 'v[0-9]+\.[0-9]+\.[0-9]+ · <code title="[0-9a-f]{40}"'
curl -fsS https://oneauth.minapp.xin/health
curl -fsS -o /dev/null https://oneauth.minapp.xin/public-key.pem
curl -fsS -o /dev/null https://oneauth.minapp.xin/.well-known/jwks.json
curl -fsS https://m.minapp.xin/version
curl -fsS -o /dev/null https://m.minapp.xin/works
curl -fsS -o /dev/null https://m.minapp.xin/agent
```

## 发布延迟、失败与回滚

在生产服务器上检查服务、Hook 和上次发布日志。

```sh
systemctl status oneauth.service miao-publisher.service --no-pager
systemctl list-timers oneauth-deploy-retry.timer miao-deploy.timer --no-pager
journalctl -u oneauth-hook.service -u oneauth-deploy.service -n 60 --no-pager
journalctl -u miao-hook.service -u miao-deploy.service -n 60 --no-pager
readlink -f /data/oneauth/current /srv/miao-publisher/current
```

- **GitHub 投递失败或服务器未排队**。在仓库 Webhook 的 Recent Deliveries 查看投递状态。确认入口可达后重新投递原事件，或者在服务器上手动启动对应发布服务。`miao-deploy.timer` 约每五分钟与 `main` 对账。`oneauth-deploy-retry.timer` 每两分钟检查已有失败标记 `/data/oneauth/retry-fetch`，适用于源码拉取中断。
- **发布回滚或健康检查失败**。先查日志和 `current` 的目标，再用页脚或 `/version` 确认实际服务版本。若新版本已上线但业务出现问题，在 `main` 用 `git revert` 提交修复并走常规发布。若涉及持久数据格式，先在隔离副本验证旧代码能读取当前数据。
- **Hook 或 OpenResty 配置变更**。按对应仓库的 `deploy/` 更新安装文件，检查配置后重载。应用代码发布和服务器上的 Hook、systemd 单元、反向代理配置分别维护。

```sh
# 仅执行对应项目的命令
sudo systemctl start oneauth-deploy.service
sudo systemctl start miao-deploy.service
```

## 登录链路、管理与数据

- MIAO 通过 OneAuth 发起登录，回调路径为 `/auth/oneauth/callback`。MIAO 从固定的 [OneAuth PEM 地址](https://oneauth.minapp.xin/public-key.pem) 取公钥并验证回调。核对 HTTPS、应用授权页和回跳后的个人空间。回跳后的地址应去掉 `token`。在实际 MIAO vhost 及监控中禁记或脱敏回调查询参数，使用合成标记验证日志行为。
- OneAuth 生产本机恢复后台 `/admin` 限服务器回环访问。v0.2.0 可在 systemd 服务配置 `ONEAUTH_ADMIN_EMAILS`，经普通 OneAuth 登录后访问 `/manage` 管理 SMTP、用户、OIDC 客户端与审计。参见 [OIDC 接入](OIDC.md)。不要解除原 /admin 反代限制。首次启用时更改初始管理员密码。OneAuth 和 MIAO 的 Hook 密钥通过 systemd 加载，运维记录只应包含路径、状态和提交号等非凭据数据。
- OneAuth SQLite 备份包含签名私钥、SMTP 配置和用户数据。在线备份用 SQLite 的一致性备份功能。恢复到隔离环境后对比公钥指纹并验证样本登录。
- MIAO 备份包括 `.v2/catalog.json` 和 `.v2/objects/`，并与持久配置一起保护。使用一致性快照或在维护窗口暂停写入后备份，确保 catalog 与对象来自同一时间点。恢复时使用隔离目录和端口，核对同邮箱的空间绑定、公开链接和对象内容，再决定是否恢复生产。
- 联调时用已授权测试邮箱和合成文件，分别记录测试环境、版本、HTTP 状态和是否实际收到验证码。部署健康检查覆盖服务启动与版本，真实邮件、登录和发布另外验收。

## 上游资料

- [OneAuth 部署说明](https://github.com/tans/oneauth#部署)
- [MIAO 发布器运维](https://github.com/tans/miao/blob/main/docs/OPERATIONS.md#publisher-auto-deployment)
- [MIAO 发布器配置与验收](https://github.com/tans/miao/blob/main/publisher/README.md)
