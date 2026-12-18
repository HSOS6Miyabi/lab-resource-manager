# 应用管理和接入验收

在**管理空间 → 应用管理**（`#/admin/apps`）中创建或选择应用，直接点该应用的**接入配置**。申请审批是另一个入口，不是应用管理。在资源管理中创建过的应用无须再建；应用目录与资源目录是 PostgreSQL 中的同一条记录。目录支持按名称搜索、按部门和启用状态组合筛选并点表头排序。资源**启用**不代表外部系统已经联通。

| 应用目的 | 在接入配置中选择 | 下一步 |
|---|---|---|
| 用实验室账号登录应用 | OpenID Connect | 填该应用自己的精确回调地址；在对应身份提供方登记客户端。用 Issuer、客户端 ID、机密、授权码和 S256 PKCE 对接；请求 openid scope 并验证 ID token。 |
| 允许客户端调用 API | OAuth 2.0 | 填客户端授权回调，不请求 openid。通过可信端点做 access-token introspection，核对有效性、受众和权限；不把 access token 当作用户登录凭据。 |
| 已有 SAML SP | SAML 2.0 | 提供精确 ACS URL、SP Entity ID 和签名公认证书。导入可信 IdP 元数据；从 SP 发起登录并核对签名、InResponseTo、受众和有效期。 |
| 保留 LDAP 目录账号 | LDAP 目录联邦 | 在 Keycloak 配置只读 LDAP 用户联邦和经校验的 LDAPS/StartTLS，核对用户属性映射，再通过 OIDC 或 SAML 接入应用。**本版本不提供供第三方应用直接 bind 的应用级 LDAP 接口或凭据。** |

OIDC 和纯 OAuth 的导出都是 Keycloak 的 `openid-connect` **客户端类型**，同一个资源对应同一客户端 ID。选项描述的是客户端使用的流程，不是两份彼此独立的凭据。不要为一个现有客户端重复导入带新密钥的配置。SAML 使用应用给出的 Entity ID。资源说明中的 URL 不能代替精确回调。门户子路径不会被加到应用的回调或 ACS 上。

## 角色、注册与授权

- 只对全局管理员显示独立入口。应用的增删改、注册导出、代建状态及令牌轮换均由后端核权。部门管理员只能在已有用户或组管理页授予本部门已分配资源，不能新增应用、读取代建回执或代建客户端。
- 导出 JSON 是手工配置的起点，不会在 Keycloak 创建客户端；仅当该 realm 已启用专用代建服务账号时，界面才提供「直接注册到 Keycloak」。重复同配置不会覆盖已有客户端或再发同一密钥。
- 只有获授权管理员可读取 `GET /api/v1/admin/sso/apps/{id}/status`。它只返回当前 issuer 的代建回执（协议、是否已确认）和门禁令牌是否签发；不返回签发材料、密码、回调或令牌。它不探测外部应用，不把手工导入记作代建，不保证远端仍然存在或可登录。接口读取失败会显示「无法读取」。
- 外部应用服务端验证身份后，按所属站点前缀调用 `POST /api/v1/sso/grants/check`。检查需要此应用的机密令牌，使用可信的 issuer、subject 和已绑定的门户账号。只有 200 且 allowed 为 true 才放行。凭据不会限制目录级 LDAP bind，也不是浏览器可用的口令。
- 配完后至少用获授权、未授权和已撤权的测试成员分别实测。不要截图或粘贴客户端机密、导出 JSON、认证断言或门禁令牌。协议实现、Keycloak 的最小权限设置、注意事项及验收命令见[接入手册](../sso/broker/README.zh-CN.md)。

## 可重复的本地验收

1. 编译前端 `npm ci && npm run build && npm test`；编译默认带 SSO 的 Rust 后端。
2. 设置 `LAB_API_BIN`、`PG_BIN`、`PG_SHARE`、`LAB_CHROME`。运行 `sh e2e/with-postgres.sh python3 e2e/native_runner.py --apps-only --width 390 --out <新目录>`；另以 1440 宽重复。它只初始化一次性的本地数据库，从真实导航检验角色、资源增改、筛选排序、三种协议的后端导出、LDAP 说明不提交注册、签发记录和跨角色拒绝。
3. 设置 `KC_BIN` 后运行 `sh e2e/with-postgres.sh python3 sso/tests/broker_e2e.py`。此测试启动独立 PG 和 Keycloak，对真实 OAuth（不返回 ID token）、OIDC、签名 SAML、代建回执、单应用授权与撤权分别验证。真实组织的目录绑定、第三方生产应用回调与授权仍需在目标环境实测。
