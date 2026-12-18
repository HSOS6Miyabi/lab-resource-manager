# Docker Compose 部署

PostgreSQL 是唯一应用数据库。Web 与 API 同源；宿主机默认只开放回环地址 18080。请先确保仓库含 backend、frontend、services、sso 目录与 Cargo.lock、package-lock.json。

```sh
cd deploy
./init.sh
docker compose up -d --build --wait
```

打开 **http://127.0.0.1:18080**，使用 `.secrets/bootstrap-token` 初始化管理员。不要把令牌、真实密码或 LDAP 哈希发到聊天、日志或截图。部署脚本不会回显或覆盖已有密钥。**不要删除已有卷的密钥，也不要用 `down -v` 升级**。数据库和附件使用独立命名卷；重建 Web/API 不应清除资料。服务的 SMTP、存储与身份提供商从网页设置；系统级部署凭据不从管理面板读回。

- PostgreSQL 超级用户只用于建库；API 在自己的数据库使用无超级权限的 `lab_app`。
- `.secrets` 目录仅当前宿主用户可访问。文件作为 Compose secrets 分别挂载进必要容器；Web 不挂任何数据库密钥。
- 本机 HTTP 验收使用非 Secure cookie。**对外服务必须先配置 HTTPS 反向代理**，并以 `PUBLIC_ORIGIN=https://你的域名 LAB_COOKIE_SECURE=true docker compose up -d` 启动。管理初始化令牌不应通过明文远程网络提交。
- Windows 宿主可在 WSL2/Linux shell 内运行本目录命令，容器运行 Linux。Windows RDP 主机授权是独立的主机接入验收，不因容器成功启动而自动通过。
- 宿主没有 Docker 或不支持某内核 I/O 接口时不要增设 privileged 权限；容器应记录可验证的实际执行模式。
- 镜像标签用于明确版本线，不是不可变 digest。正式发布前须记录/核验实际拉取、构建的架构和摘要。

## 独立验收栈（禁止用于生产）
使用**单独项目名、端口、全新的卷**运行，避免命中工作系统。不要把任何真实 SMTP、LDAP、S3 账户或数据导入此套环境。
```sh
./init.sh
LAB_HTTP_PORT=19080 PUBLIC_ORIGIN=http://127.0.0.1:19080 \
 docker compose -p lab-acceptance -f compose.yaml -f qa.compose.yaml up -d --build
```
集成后台的合成配置：SMTP 主机 `mailpit`、端口 1025（隔离环境无加密、无凭据）；邮件收件箱 `http://127.0.0.1:18025`。测试 S3 端点 `http://s3:9000`、合成桶 `fixture`、path-style；仅用 S3rver 固定合成凭据 S3RVER/S3RVER（启用签名校验）。LDAP 测试域 `dc=qa,dc=invalid`；验收任何 TLS 信任前先安装合成 CA，不允许通过关闭生产验证来通过。域中的账号、NT 哈希与 UID/GID 一律合成。不要把验收用容器端口对外开放。


## 可选 LDAPS 身份桥
普通独立运行不启用身份桥。要接入真实目录，先用合成目录验收；连接采用 CA 校验的 LDAPS，敏感操作只使用 API 与身份桥共用的 Unix socket（0600/0660，父目录不对外可写），没有公开的绑定凭据入口。
- 在 deploy 目录执行 `./init.sh --directory`。提供 `LAB_IDENTITY_BASE`、`LAB_IDENTITY_USERS_DN`、`LAB_IDENTITY_TARGET_URI`（ldaps://）、`LAB_IDENTITY_MATERIAL`（单独受保护目录），其中 `ca.pem`、`staged/<id>.ldif` 和 `target.ldif` 只读挂入。敏感 LDIF 由服务用户 10001 所有，0600。不要把真实材料放入仓库、镜像或聊天。
- `docker compose -f compose.yaml -f identity.compose.yaml up -d --build --wait`。默认没有管理目录写入凭据。该健康检查只表示 IPC 已创建，不代表真实 LDAP/PAM/SMB/RDP 验收通过。
- 需要**在外部目录写入**时，额外附上 `-f identity-write.compose.yaml`；配置独立、最小权限的迁移服务 DN（`LAB_IDENTITY_BIND_DN`）和开通服务 DN（`LAB_IDENTITY_PROVISION_DN`）及各自受保护的宿主凭据文件路径（`LAB_IDENTITY_APPLY_FILE`、`LAB_IDENTITY_PROVISION_FILE`），不把密码本身放入环境变量。不需要的管理权限不要分配给这两个服务。
- LDAP-only 改密不代表 Windows SMB 或 RDP 已同步。请分别核实对应目录同步机制、用户授权和旧密码登录；不得为了通过测试关闭 TLS 校验。

为目录账号写回 Shell/SSH 公钥使用独立的 `identity-profile.compose.yaml`，按文件内变量提供仅可修改这两项的 profile writer。为目录账号开放已验证邮箱的找回密码，另加 `identity-recovery.compose.yaml`：reset writer 只允许对授权用户 OU 重置密码；恢复用的随机 service token 至少 32 字符，**不得复用**通用 IPC token。导入、开通、profile、reset 必须使用不同的目录服务 DN。敏感凭据文件（包括恢复 token）由容器映射的 UID 10001 可读、0400 或 0600，用只读挂载。不要因权限错误改成全局可读。未授权时不加这些叠加文件。


## 可选 Linux PAM／NSS 专用 HTTPS
门户默认不启用 PAM 密码验证 API，不把它接到普通 Web 网关。仅在一台专用或明确授权的 Linux 访问组件需要使用时添加 `-f pam-https.compose.yaml`：`LAB_PAM_TLS_CERT` 是匹配客户端所用 DNS 名称（证书 SAN）的 PEM 链，`LAB_PAM_TLS_KEY` 是 API UID 10001 可读的 0400/0600 私钥。均从宿主机**只读**挂入。默认只绑定宿主回环 18443；若目标 Linux 主机需要联网，通过部署方明确限定的私有接口和网络 ACL 可达，配置正确的 CA 和 DNS。不得关闭 TLS 证书或主机名验证。每台服务器使用自己独立的、能轮换的主机接入令牌，不能共用。
```sh
LAB_PAM_TLS_CERT=/secure/path/host-access-chain.pem LAB_PAM_TLS_KEY=/secure/path/host-access-key.pem \
 docker compose -f compose.yaml -f pam-https.compose.yaml up -d --build --wait
```
PAM/NSS 只配置在单独验收的目标 Linux 机器，避免修改部署 API 的宿主机账户。他人已创建的家目录不自动迁移；全局和逐主机策略只影响该用户在主机上的有效路径。请保留本地应急 SSH/控制台接入，不把 PAM 配置覆盖到全系统。容器启动、真正的目标主机 NSS/PAM 集成应分别执行验收。

## 隔离测试与 Windows 主机登记

运行合成验收前，先签出到一个全新的测试目录，再生成该目录专用的 `deploy/.secrets`，使用专用 Compose 项目和数据卷。**仅修改 Compose 项目名不会把现有目录里的文件式 secrets 隔离开**。不要在已有生产部署目录运行合成测试，也不要复用生产 LDAP、SMTP、S3、Keycloak 或主机凭据。

[Windows 原生 RDP 客户端](../windows-rdp/README.zh-CN.md)和 Linux PAM 可使用同一个专用 HTTPS 服务地址，但每台资源主机都必须独立登记、使用自己的令牌；不要把同一个主机令牌复制给多台机器。
