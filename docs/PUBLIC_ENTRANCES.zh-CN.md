# 一个研域实例，多个公网入口

同一套 Web/API、PostgreSQL 和附件卷可以同时服务多个预先配置的公网入口。每个入口可以使用自己的域名和 URL 前缀。账号、审批、用户组、资料和资源权限在所有入口共享；浏览器登录状态不共享。不需要开第二套数据库。此项是配置能力，不是已经把任何真实域名接入生产的证明。

## 配置示例

以下均为保留的合成域名，替换成部署方已控制的域名、DNS 和证书后再部署。在部署目录使用同一份配置启动 Web 和 API；正式站点全部使用 HTTPS。

```sh
export PUBLIC_ORIGIN='https://a.example.test'
export PUBLIC_BASE_PATH='/lab'
export PUBLIC_SITES='[{"origin":"https://b.example.test","base_path":"/"}]'
export LAB_COOKIE_SECURE='true'
```

| 设置 | 填写方式 |
| --- | --- |
| `PUBLIC_ORIGIN` | 主入口的 origin：协议、规范小写域名和非默认端口；不填路径、查询、片段或账号信息。 |
| `PUBLIC_BASE_PATH` | 主入口 URL 前缀；根目录用 `/`，子路径如 `/lab` 或 `/team/lab`。每段以字母或数字起始，其余只用字母、数字、短横线或下划线；不加末尾斜杠。 |
| `PUBLIC_SITES` | 附加入口的 JSON 数组；即使部署在根也显式写 `"base_path":"/"`。空数组保留单入口模式；实际入口和 CORS/会话均不是通配符。 |

上例访问地址分别为 `https://a.example.test/lab/` 和 `https://b.example.test/`。自带网关以一个主机名配置一个入口；若 a.example.test 已承载其他网站，只在已有反代增加 `/lab/` 等严格限定前缀的路由：仅将该前缀递交给研域并传递静态 Host/路径组合，保留该域名现有其它 URL 和 vhost，不要整站替换。同域名多个研域前缀不属于自带网关的已验收能力。独立 QA 应使用全新源码目录、隔离 `deploy/.secrets`、专用端口、Compose 项目和卷；仅改项目名不会隔离文件密钥。

## 代理、会话与 SSO

1. 外层代理用明确的虚拟主机和受信任证书接受两个域名，对每个入口把原前缀后的完整 URL 路径交给自带 Web 网关，并设置对应配置的精确 `Host`。不要直接把 API 容器暴露给公网，也不要把公网发来的 `Forwarded` 或 `X-Forwarded-*` 用作门户身份。
2. 如果使用自建网关并绕过交付的 Web 网关，必须先严格核对域名和前缀；再剥离已验证前缀、覆盖 `Host` 和唯一的 `X-Lab-Public-Base-Path`（根用 `/`），禁用或覆盖所有客户端自带的同名值。根目录无前缀的单入口是兼容特例。错误组合返回 421，不兜底到主入口或另站点。
3. 会话 Cookie 不设置 `Domain`，路径绑定入口，HTTPS 使用 Secure。后端也校验对应入口的会话；即使复制 Cookie、改名也不能跨入口使用。浏览器有 `Origin` 的修改请求必须与当前入口精确一致。多入口或前缀更新后，以新入口重新登录。
4. 管理员邀请使用实际创建它的页面地址；登录、验证邮箱和找回等 SMTP 链接统一以主入口（含前缀）生成，不会随着触发邮件的站点改变。
5. 在同一个 OIDC 客户端白名单注册每个入口的完整地址，例如 `https://a.example.test/lab/api/v1/auth/oidc/callback` 和 `https://b.example.test/api/v1/auth/oidc/callback`；不用通配符。发起登录的入口决定一次性 state 和回调，只能在同一入口消费。门户会话不因 IdP 在另一个入口已登录而自动共享。凭据、回调的 query/授权码/state 不应进入访问日志或验收截图。细节见 [SSO 部署说明](../sso/broker/README.zh-CN.md)。
6. Linux PAM/NSS 与 Windows 客户端共用门户 HTTPS 入口。为每台主机分别签发令牌。Linux 客户端的 `endpoint` 包含站点前缀和授权名单路径，Windows 客户端的 `origin` 使用根路径站点，网关按站点前缀转发 `/api/v1/host/` 下的请求。

## 发布前验收

- 两个入口同时访问一个实际 PostgreSQL；在其中之一创建数据，另一个重新登录后可以取得同一资料。测试根、一级和多层前缀的 HTML、静态资源、邀请、邮件、退出和附件。
- 限定 Host、前缀、Cookie Path、跨入口 CSRF、防伪造转发头和错误路由均应验证拒绝；同时复测旧单根入口。SSO 在两个入口各注册精确回调，实测错入口及复用登录事务会被拒绝。
- Compose 配置和离线检查不等同容器守护进程或实际反向代理已启动；按台账中最新实测范围判断。
