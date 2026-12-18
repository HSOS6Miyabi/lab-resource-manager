# 实验室资源管理系统

Rust 后端、PostgreSQL、Web 管理和成员面板。服务器及应用权限独立核验，部门与用户组分开管理。新账号只接受管理员复制的部门邀请链接；已登录成员可申请延期。

- [系统设计](docs/SYSTEM_DESIGN.zh-CN.md)
- [实施台账](docs/IMPLEMENTATION_STATUS.zh-CN.md)
- [Docker Compose 配置与部署](deploy/README.zh-CN.md)
- [后端 API](backend/API.md)
- [前端开发与测试](frontend/README.md)
- [LDAP、Linux SSH 与 Windows RDP 接入](identity/README.zh-CN.md)
- [自建 S3、头像、SMTP 和邮箱找回](services/README.zh-CN.md)
- [OIDC、OAuth 2.0 和 SAML 接入](sso/broker/README.zh-CN.md)
- [本地端到端验收](e2e/README.zh-CN.md)

这是开发版源码，不是已部署记录。真实 PostgreSQL 和桌面/手机浏览器、模拟 SMTP/S3、隔离 LDAP 及合成身份协议已有本地证据。Docker Compose 已校验；未在本环境实际启动容器守护进程。真实群晖、SMB/RDP 和 Linux 登录验收不冒称完成。家目录全局默认与逐服务器覆盖、自定义 Linux PAM 通过 HTTPS 认证是后续工作，本快照尚不宣称已完成或验收。现有 LDAP/PAM 主机策略不等同于 HTTPS 认证模块。

不要把本地 .env、运行密钥、数据卷、目录导出、真实 SMTP 数据或浏览器截图中的登录信息提交到 Git。

- [实施与验收标准](requirements-and-acceptance.zh-CN.md)
