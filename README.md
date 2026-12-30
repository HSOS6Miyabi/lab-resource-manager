# 实验室资源管理系统

Rust 后端、PostgreSQL、Web 管理和成员面板。服务器及应用权限独立核验，部门与用户组分开管理。新账号只接受管理员复制的部门邀请链接；已登录成员可申请延期。

- [系统设计](docs/SYSTEM_DESIGN.zh-CN.md)
- [维护交接与用户需求台账](docs/MAINTENANCE_HANDOFF.zh-CN.md)
- [实施台账](docs/IMPLEMENTATION_STATUS.zh-CN.md)
- [已确认运行决策与验收边界](docs/OPERATIONS-DECISIONS.zh-CN.md)
- [Docker Compose 配置与部署](deploy/README.zh-CN.md)
- [多域名和子路径部署](docs/PUBLIC_ENTRANCES.zh-CN.md)
- [后端 API](backend/API.md)
- [前端开发与测试](frontend/README.md)
- [LDAP、Linux SSH 与 Windows RDP 接入](identity/README.zh-CN.md)
- [自建 S3、头像、SMTP 和邮箱找回](services/README.zh-CN.md)
- [OIDC、OAuth 2.0 和 SAML 接入](sso/broker/README.zh-CN.md)
- [本地端到端验收](e2e/README.zh-CN.md)
- [LDAP 主备与 SSSD](ldap-ha/README.zh-CN.md)
- [原生 Windows RDP 客户端](windows-rdp/README.zh-CN.md)
- [目录与 Linux 接入台账](identity/docs/worklog.zh-CN.md)
- [后端实施日志](backend/IMPLEMENTATION-LOG.zh-CN.md)

标准 Docker 部署默认拉取 `kenvix/lab-resource-manager:latest`，部署或升级不需要编译源码。按 [部署说明](deploy/README.zh-CN.md) 准备 3 个文件后执行 `./init.sh`（首次）及 `docker compose up -d --pull always --no-build --wait`。

源码仓库不是任意实例的部署记录。发布流程在隔离的真实 PostgreSQL/TimescaleDB、Compose、OIDC/SAML 以及 Linux SSH/PAM/NSS 中验收；本地浏览器、合成 SMTP/S3 和隔离 LDAP 证据另见实施台账。隔离验收不能代证真实群晖、SMB、Windows RDP 或各台服务器现有配置。

不要把本地 .env、运行密钥、数据卷、目录导出、真实 SMTP 数据或浏览器截图中的登录信息提交到 Git。

- [实施与验收标准](requirements-and-acceptance.zh-CN.md)

### GitHub Release 二进制

[Releases](https://github.com/HSOS6Miyabi/lab-resource-manager/releases) 提供与已测试镜像同提交的 Linux amd64（Debian 13）服务端工具包及 PAM/NSS 主机客户端包。请先用 `sha256sum -c SHA256SUMS` 校验附件。服务端包不含网页和依赖服务，完整部署仍使用上面的 Docker Compose；安装主机认证模块请先参考部署说明。
