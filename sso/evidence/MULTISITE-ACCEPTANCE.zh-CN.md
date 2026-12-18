# 2026-12-18 多入口 SSO 回归验收

本地临时 Chromium、Keycloak 26.8.3、真实 Rust API + PostgreSQL 17。三个不同 loopback 公共入口代理共享同一个 Rust 进程和数据库，分别配置根路径 `/`、一级前缀 `/lab/`、嵌套前缀 `/dept/lab/`。代理抹掉客户端的转发头，用固定 Host 和前缀鉴别入口，后端路径始终不含前缀。测试无生产访问或真实账户。

- 管理设置回报三个已配置门户的确切回调；每个入口授权码请求选择对应回调，浏览器返回该入口，不接受自带外部跳转目标。
- 登录 Cookie 的 Path 对应该入口；错误响应不跳转，含 `Referrer-Policy: no-referrer` / `Cache-Control: no-store`。
- 将源入口一次性状态和 Cookie 值放到另一个入口，即使替换为接收入口预期的 Cookie 名，也返回拒绝且不消费原始事务；成功后重复回调仍拒绝。门户 session 以相同方式验证不能跨入口重用。
- OAuth2 和 SAML ACS 分别采用与门户无关的准确子路径。实际 Keycloak OAuth2 introspection、SAML 签名 Request/Response/Assertion、资源个人与组授权/撤销、同入口反代门禁均通过；使用另一入口会话访问反代门禁被拒绝。
- 另通过 6 项独立 Rust 协议测试；默认单入口根路径单独整组重跑也通过（两组命令均退出 0），不把多入口里的根路径当成默认配置证据。

复现：按 [接入手册](../broker/README.zh-CN.md) 准备临时服务，以 `LAB_SSO_MULTISITE=1` 运行真实协议套件；入口由测试夹具创建，退出即回收。合成入口 HTTP 明确使用本机调试模式；生产可信 Host/TLS/Nginx 配置与外部 IdP 账户由独立发布验收确认，不能以此回归替代。
