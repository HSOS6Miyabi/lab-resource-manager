# 应用单点登录与真正的资源授权

这套实现分清“证明是谁”和“当前能否使用这项资源”。可接现有兼容 OIDC 的身份提供方。本文以 Keycloak 为例：它负责生成 OAuth/OIDC 令牌或 SAML 签名断言；实验室系统负责本地会话、账号期限以及按组/个人计算的资源权限。SAML XML 签名不在此项目手工解析。

## 管理面板
1. 在可信的 Keycloak realm 中配置应用，创建机密 OIDC 客户端，启用标准授权码流程和 S256 PKCE，回调严格等于系统显示的完整地址，不用通配符。OIDC 必须是 RS256。已有 LDAP 用户可用 Keycloak 自带的 LDAP user federation 连至经过校验的目录，并保留测试账号做同步验证。这里不把邮箱相同视作同一身份。
2. 在本系统管理面板保存 issuer、client ID、client secret 并启用。issuer 的发现文档、JWKS、授权与令牌端点须位于同一可信 HTTPS origin。只有明确的本机调试配置允许 literal loopback HTTP。客户端密钥只写、加密保存在 PG，配置改变使尚未消费的登录事务失效。
3. 管理员把身份提供方稳定的 subject 与指定成员绑定。无绑定、账号停用或到期均不准进入；角色来自本系统，不从声明提升权限。选择“单点登录”进入，授权码+PKCE、state、单次浏览器 cookie、nonce、签名、颁发方、受众、时效等检查通过才签发本系统 HttpOnly 会话。OIDC 会话不意味着本地密码登录自动在 Keycloak 建立会话。
4. 在“应用资源”中输入精确回调，导出客户端注册，把 JSON 通过 Keycloak 管理控制台导入相应 realm。OIDC/OAuth2 客户端使用标准机密授权码和 PKCE，注册中的 secret 仅在导出时展示，不记录到日志。SAML 须输入 SP 的实体标识和公有签名证书，不提供私钥。SP 从可信 realm 元数据取得并锁定 IdP 签名证书，须核对签名、InResponseTo、时限、受众和目标，禁用未经请求的 IdP-initiated 断言。证书轮换需由管理员协调。
   **可选：直接注册到 Keycloak，无需导入 JSON。** 在 realm 中创建专用服务客户端，只开 service account，只授予 realm-management 的 `create-client` 角色，勿授 realm-admin。在**专用 realm** 的已认证客户端注册策略 `Allowed Protocol Mapper Types` 中仅增加两种所需内置映射（`oidc-audience-mapper`、`saml-user-property-mapper`）；26.8.3 还需在专用 realm 的客户端管理员映射白名单（allowedProtocolMapperTypesForClientAdministrators）中只允许这两种。不要改匿名注册策略或给服务账户策略管理权限。有多个非本系统注册方共享此 realm 时，优先用手动导入，不要为了代建放宽这些注册方的权限。应用不会改 realm 的策略。固定验证的 26.8.3 使用官方 client registration 的 default provider；此接口自 26.8 已弃用，未来主版本升级前须重测，撤除时应拒绝操作而非扩大凭据权限（[Keycloak 官方说明](https://www.keycloak.org/securing-apps/client-registration)）。门户的“代建设置”保存其密钥（加密、只写、绑定当前 issuer，关闭后清除）。在应用里点击“直接注册”后服务端只执行创建，不覆盖、不删除现有客户端。重复相同操作不会重复创建，也不会再次返回应用密钥。遇同名的未知客户端或者参数变更时返回冲突；对外请求超时可安全重试同一配置。若服务账号无权读取同名客户端且上次创建结果未知，需管理员到 Keycloak 核对，不会盲目接管。未使用代建时仍可导出 JSON。纯 OAuth2 的 access token 指定本应用作为 audience，资源端应检查受众并通过可信 introspection 校验令牌。
5. **实施授权而非仅限制门户展示**：对每个应用单独取得应用门禁密钥，只分发给该应用服务器。应用/受信网关在每次被保护请求（至少在建立会话并定期再检查）验证用户身份后，以服务端 token 请求 `POST /api/v1/sso/grants/check`，JSON 只有已验证的 `issuer,subject`。SAML 可取签名断言的 `lab_subject`（Keycloak 内部稳定 ID），不能相信浏览器自报标头/用户名。只允许 HTTP 200/allowed，超时、403、身份或授权未知均拒绝。该密钥不能指定/检查其他应用，撤权后下一次检查不通过。OAuth2 **不是**登录协议，不要从未验证的 access_token 直接创建用户会话。
6. 对不好修改的同源 Web 应用，可用 `gateway.nginx.conf.example`：每次请求以 HttpOnly 门户会话和代理私有应用凭据调用 `GET /api/v1/sso/gateway/authorize`，成功才转发。上游只接受受信代理，不允许绕开网关直接访问；不要向上游转发门禁密钥、门户 cookie 或未经验证的身份标头。原有 WebSocket 长连接等需另定断开策略，不能声称单次撤权已经杀掉所有现存连接。

## 验证
- 独立协议测试：`cargo test --manifest-path sso/Cargo.toml --locked`，需要 python3/cryptography；每个测试用独立本机临时签名密钥，不用外部服务。
- 真实服务集成：准备本项目后端二进制、PostgreSQL 17 本地测试工具、Keycloak 26.8.3，以及 Python Playwright/Chromium（可用 LAB_CHROME 指定路径）、python3 的 httpx、python3-saml、lxml、xmlsec、cryptography。设置 KC_BIN 和 LAB_API_BIN 后运行 `e2e/with-postgres.sh python3 sso/tests/broker_e2e.py`。临时 PG 中另开 Keycloak schema。脚本只操作 loopback 新建的合成用户和临时数据库，结束关闭进程并回收。不会导入真实用户、发布、跑公网回调或向生产推送配置。
- 独立复现时：`LAB_SSO_EVIDENCE_DIR=/path/to/private/evidence` 可选保存三个协议在浏览器呈现的登录画面；截图取在填写合成用户名和密码之前，不记录动态授权 URL、令牌或断言。独立测试分开核验纯 OAuth2（无 ID token、受众限定并用 introspection）、OIDC 登录、SAML SP 的签名响应与断言、两个应用的实际放行/拒绝和撤权。
- 真实环境需单独验域名/TLS/DNS、源 LDAP 映射、签名证书轮换、客户端权限、应用端实际门禁以及现存长会话撤销。门户的 OIDC RP 和 SAML 服务提供方是两回事：门户使用 OIDC RP；第三方 SAML 应用在 Keycloak 登录/取签名断言。若已有上游 SAML IdP，可透过 Keycloak 的 SAML identity brokering，未对任意第三方 IdP 作兼容承诺。
