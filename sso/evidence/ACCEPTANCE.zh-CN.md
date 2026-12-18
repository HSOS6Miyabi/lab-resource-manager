# 2026-12-18 本地 SSO 与应用授权验收

环境：可丢弃 PostgreSQL 17 实例、Keycloak 26.8.3（原生 JVM）、真实 Rust 控制面、Chromium、python3-saml/xmlsec 签名验证。用户、密码、证书和密钥均为本次临时生成，无生产连接。测试为本机 loopback；TLS、实际 LDAP/SMB、实际外部应用或宿主机验收不是本清单的测试结论。

| 流程 | 通过条件 |
| --- | --- |
| OIDC | 浏览器完成标准授权码登录，S256 PKCE、state 与浏览器绑定、nonce 和 RSA 签名校验；未绑定用户/错浏览器/回放拒绝，显式绑定后只有成员角色。 |
| 纯 OAuth 2 | 授权码 + PKCE，未请求 openid 不得返回 ID token；指定应用使用机密凭据 introspect，active、client ID 和 subject 对得上。 |
| SAML | SP 生成签名 AuthnRequest、Keycloak 通过浏览器 POST 返回双签名 Response / Assertion；真实 SP 库检查 issuer、request ID、audience、recipient、时间、签名并取得稳定 subject。 |
| 门户代建 | 固定 issuer、专用受限服务账户仅 create-client；OAuth/SAML 新客户端可用，重复提交无副作用，不能接管既有客户端，不能修改已注册的参数，密钥仅首次返回。 |
| 资源授权 | 两个应用的机密校验互相隔离；按用户直接授权、撤销、按用户组授权、移出组，以及基于门户会话的反代门禁均实测；无授权/撤权后拒绝。 |

结果：`cargo test --locked` 6 个测试通过；上述真实 E2E 脚本最终退出码 0。三张对应协议的截图是在 IDP 表单填写凭据之前拍摄，仅供核对页面，不以截图代替协议验签或授权结果。由于使用同一 Keycloak realm 和同一登录主题，三张图的外观相同，此为预期。
