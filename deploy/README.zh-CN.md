# Docker Compose 部署

PostgreSQL 是唯一应用数据库。Web 与 API 同源；宿主机默认只开放回环地址 18080。标准部署从 Docker Hub 拉取 `kenvix/lab-resource-manager:latest`，不需要克隆项目、安装 Rust/Node 或在部署主机构建。只需从本项目取得 **`deploy/compose.yaml`、`deploy/init.sh`、`deploy/pg-init.sh`** 三个部署文件（保留原名，放在同一目录；两个脚本保留可执行权限）。额外功能只需取得对应的 Compose 叠加文件与其要求的目录材料。

```sh
cd deploy
./init.sh
docker compose up -d --pull always --no-build --wait
```

打开 **http://127.0.0.1:18080**，使用 `.secrets/bootstrap-token` 初始化管理员。不要把令牌、真实密码或 LDAP 哈希发到聊天、日志或截图。部署脚本不会回显或覆盖已有密钥。**不要删除已有卷的密钥，也不要用 `down -v` 升级**。数据库和附件使用独立命名卷；重建 Web/API 不应清除资料。服务的 SMTP、存储与身份提供商从网页设置；系统级部署凭据不从管理面板读回。

- PostgreSQL 超级用户只用于建库；API 在自己的数据库使用无超级权限的 `lab_app`。
- `.secrets` 目录仅当前宿主用户可访问。文件作为 Compose secrets 分别挂载进必要容器；Web 不挂任何数据库密钥。
- 本机 HTTP 验收使用非 Secure cookie。**对外服务必须先配置 HTTPS 反向代理**，并以 `PUBLIC_ORIGIN=https://你的域名 LAB_COOKIE_SECURE=true docker compose up -d --pull always --no-build --wait` 启动。管理初始化令牌不应通过明文远程网络提交。
- Windows 宿主可在 WSL2/Linux shell 内运行本目录命令，容器运行 Linux。Windows RDP 主机授权是独立的主机接入验收，不因容器成功启动而自动通过。
- 宿主没有 Docker 或不支持某内核 I/O 接口时不要增设 privileged 权限；容器应记录可验证的实际执行模式。
- API、Web、可选 LDAP 身份桥和独立 LDAP 备用节点均使用同一个项目镜像，各自独立启动，只挂载本服务所需的数据和凭据。PostgreSQL 等上游依赖继续使用原先选定的版本线。
- 以后升级仍在原目录、保留原项目名及原来的叠加文件和启动配置，执行同一条 `docker compose up -d --pull always --no-build --wait` 即可。不要删卷，也不要重跑初始化来换密钥。可用 `docker image inspect --format '{{json .RepoDigests}}' kenvix/lab-resource-manager:latest` 记录实际使用的摘要。

## 从源码构建（仅用于开发或隔离验收）

完整源码目录中执行：

```sh
cd deploy
./init.sh
docker compose -f compose.yaml -f local-build.compose.yaml build api
docker compose -f compose.yaml -f local-build.compose.yaml up -d --no-build --wait
```

该叠加文件用 `lab-resource-manager:local`，不同于正式部署的 Docker Hub 标签。API 与 Web 共用这份本地构建，只需构建一次。

## 独立验收栈（禁止用于生产）
使用**单独源码目录、独立 .secrets、项目名、端口和全新卷**运行；不能只修改项目名而继续使用正式部署的同一 `deploy/.secrets`。不要把任何真实 SMTP、LDAP、S3 账户或数据导入此套环境。
```sh
./init.sh
export LAB_HTTP_PORT=19080 PUBLIC_ORIGIN=http://127.0.0.1:19080
docker compose -p lab-acceptance -f compose.yaml -f local-build.compose.yaml -f qa.compose.yaml build api s3
docker compose -p lab-acceptance -f compose.yaml -f local-build.compose.yaml -f qa.compose.yaml up -d --no-build --wait
```
集成后台的合成配置：SMTP 主机 `mailpit`、端口 1025（隔离环境无加密、无凭据）；邮件收件箱 `http://127.0.0.1:18025`。测试 S3 端点 `http://s3:9000`、合成桶 `fixture`、path-style；仅用 S3rver 固定合成凭据 S3RVER/S3RVER（启用签名校验）。LDAP 测试域 `dc=qa,dc=invalid`；验收任何 TLS 信任前先安装合成 CA，不允许通过关闭生产验证来通过。域中的账号、NT 哈希与 UID/GID 一律合成。不要把验收用容器端口对外开放。


## 可选 LDAPS 身份桥
普通独立运行不启用身份桥。要接入真实目录，先用合成目录验收；连接采用 CA 校验的 LDAPS，敏感操作只使用 API 与身份桥共用的 Unix socket（0600/0660，父目录不对外可写），没有公开的绑定凭据入口。
- 在 deploy 目录执行 `./init.sh --directory`。提供 `LAB_IDENTITY_BASE`、`LAB_IDENTITY_USERS_DN`、`LAB_IDENTITY_TARGET_URI`（ldaps://）、`LAB_IDENTITY_MATERIAL`（单独受保护目录），其中 `ca.pem`、`staged/<id>.ldif` 和 `target.ldif` 只读挂入。敏感 LDIF 由服务用户 10001 所有，0600。不要把真实材料放入仓库、镜像或聊天。
- `docker compose -f compose.yaml -f identity.compose.yaml up -d --pull always --no-build --wait`。默认没有管理目录写入凭据。该健康检查只表示 IPC 已创建，不代表真实 LDAP/PAM/SMB/RDP 验收通过。
- 需要**在外部目录写入**时，额外附上 `-f identity-write.compose.yaml`；配置独立、最小权限的迁移服务 DN（`LAB_IDENTITY_BIND_DN`）和开通服务 DN（`LAB_IDENTITY_PROVISION_DN`）及各自受保护的宿主凭据文件路径（`LAB_IDENTITY_APPLY_FILE`、`LAB_IDENTITY_PROVISION_FILE`），不把密码本身放入环境变量。不需要的管理权限不要分配给这两个服务。
- LDAP-only 改密不代表 Windows SMB 或 RDP 已同步。请分别核实对应目录同步机制、用户授权和旧密码登录；不得为了通过测试关闭 TLS 校验。

为目录账号写回 Shell/SSH 公钥使用独立的 `identity-profile.compose.yaml`，按文件内变量提供仅可修改这两项的 profile writer。为目录账号开放已验证邮箱的找回密码，另加 `identity-recovery.compose.yaml`：reset writer 只允许对授权用户 OU 重置密码；恢复用的随机 service token 至少 32 字符，**不得复用**通用 IPC token。导入、开通、profile、reset 必须使用不同的目录服务 DN。敏感凭据文件（包括恢复 token）由容器映射的 UID 10001 可读、0400 或 0600，用只读挂载。不要因权限错误改成全局可读。未授权时不加这些叠加文件。

为门户用户组同步补充 POSIX GID，另加 `-f identity-group.compose.yaml`。预建专用 LDAP OU，提供 `LAB_IDENTITY_GROUP_CONTAINER_DN`、独立 writer DN 和可由 UID 10001 读取的凭据文件路径 `LAB_IDENTITY_GROUP_FILE`。writer 只写专用 OU 内的受管组和版本记录，只读核对必要的 UID/GID 和冲突，不能改已有外部组、用户主组、密码、Shell 或公钥。CA 校验的 LDAPS 与私有 IPC 保持启用。选用没有被目标主机本地用户或组占用的 GID，先用隔离目录与测试账号验证 `gidNumber`、`memberUid` 和实际的 `id` 输出。目录补充组身份是 LDAP 域的共同属性，不替代每台服务器的准入检查。


## Linux PAM、NSS 与 Windows RDP 接入

主机认证、授权名单和登录事件由门户 API 统一处理。沿用现有 Web 网关和 HTTPS 证书。将 API 置于私有网络，仅由可信网关转发请求。网关必须在接收主机请求前完成 TLS 握手，并按站点配置设置 Host 和路径前缀。

在每台服务器上单独配置主机令牌。Linux 客户端按[主备配置](../identity/docs/https-failover.zh-CN.md)填写完整的 `endpoint`。Windows 客户端的 `origin` 填写根路径站点的地址，例如 `https://sso.example.org`。直接调用 API 时也可以使用带前缀的站点，例如 `https://a.example.org/lab/api/v1/host/pam/account`。

PAM/NSS 只配置在单独验收的目标 Linux 机器，避免修改部署 API 的宿主机账户。他人已创建的家目录不自动迁移；全局和逐主机策略只影响该用户在主机上的有效路径。请保留本地应急 SSH/控制台接入，不把 PAM 配置覆盖到全系统。容器启动、真正的目标主机 NSS/PAM 集成应分别执行验收。


## 同时对外提供两个站点：路径挂载与根目录

同一个 Web/API/PostgreSQL 栈可以同时服务主站 `https://a.example.invalid/lab/` 和另一站 `https://b.example.invalid/`。两个站点共用业务数据，但登录会话按当前域名和路径隔离。事务邮件（邮箱验证、找回密码）始终从主站环境配置生成有效地址；在另一站复制的邀请链接、SSO 往返仍使用当前站点。环境变量只填写自己的正式域名，不能把示例域名直接用于生产：

```sh
cd deploy
./init.sh
export PUBLIC_ORIGIN=https://a.example.invalid
export PUBLIC_BASE_PATH=/lab
export PUBLIC_SITES='[{"origin":"https://b.example.invalid","base_path":""}]'
export LAB_COOKIE_SECURE=true
docker compose config --quiet
docker compose up -d --pull always --no-build --wait
```

- `PUBLIC_ORIGIN` 总是仅协议、确切域名及必要端口，不含路径。前缀必须为绝对路径、不带尾斜杠，例如 `/lab` 或 `/team/lab`；留空或 `/` 表示根路径。控制门户使用确切的域名清单，Compose 的一个 Web 网关实例默认需为每个额外入口提供不同的主机名，不接受通配域名。前缀裸地址 308 转到目录形式，原查询及浏览器自己的 fragment 不被服务端移除。
- 若已有 TLS 入口，把 A **只匹配** `/lab` 与 `/lab/` 子树，B 根路由交给本服务。外部入口保留**原域名和前缀**送至回环 `127.0.0.1:18080`，由项目自带 Web 网关剥离前缀。不要在外部入口先改写路径，不要误拦截 A 站的其它应用。下面只示例 A 站的两条反代规则，B 根站把相同配置用于 `location /` 并改用 B 的确切域名。牢记配置 TLS 证书和域名解析。
```nginx
location = /lab {
    proxy_set_header Host a.example.invalid;
    proxy_pass http://127.0.0.1:18080;
}
location ^~ /lab/ {
    proxy_set_header Host a.example.invalid;
    proxy_pass http://127.0.0.1:18080;
}
```
- 不公开 Rust API 的容器端口，不让用户能绕过 Web 网关自行指定内部 Host/路径标记。自带网关按固定 vhost 配置重写 Host 与 `X-Lab-Public-Base-Path`，不信任客户端的 Forwarded/主机/路径提示；不记录包含验证码的查询字符串。
- 为每个实际要开放 OIDC 登录的站点在身份提供方严格列出准确回调地址：`https://a.example.invalid/lab/api/v1/auth/oidc/callback` 与 `https://b.example.invalid/api/v1/auth/oidc/callback`。不要用通配。专用主机 TLS（下文模块），仍使用自己的独立地址与根路径，不套用此 Web 前缀。Windows 独立客户端见 [Windows RDP 部署](../windows-rdp/README.zh-CN.md)。

## 实际宿主机验收剩余项

先在经管理员指定的可丢弃 Linux VM 上验收；当前云端没有已暴露的 KVM/容器守护进程，真实 SSH/PAM 建家不能由本地组装/浏览器回归替代。使用官方带校验值的发行版镜像，独立临时网卡/卷、合成账号与端口，不接生产 LDAP、邮箱、S3 或目标主机，不改变云端/日常工作站的 /etc。

1. 从单独测试目录执行 `docker compose config --quiet`，再执行 `docker compose -p lab-smoke up -d --pull always --no-build --wait` 与 `docker compose -p lab-smoke ps`。实际浏览器完成初始化、退出重登、资源授权。重建 Web/API 后点开原数据，确认数据库持久化。
2. 依 [Linux 主机的 NSS/PAM 配置](../identity/README.zh-CN.md) 在**隔离目标 VM**安装发布模块和精确的主机授权，保留现有主机入口；新建专用测试 sshd 配置，用 `sshd -t -f <合成测试配置>` 验证后，只监听仅用于测试的回环/专网端口。先查 `getent -s lab passwd <合成用户>` 和 `getent -s lab initgroups <合成用户>`，确认 UID/GID、shell 和有效家目录。
3. 用交互提示输入合成密码（不写 argv 或日志）：`ssh -p <测试端口> <合成用户>@<测试地址>`。核对首次登录实际创建 0700 家目录、预置文件和所有者一致；退出后创建文件并二次登录核对原内容完整。错密、错误主机、撤权、禁用分别做新连接的拒绝验证。不要强断其他会话。回收此次启动的测试容器和虚拟机；不要对正式 Compose 卷使用 `down -v`。
4. Windows NLA 验收需要另一台独立的可销毁测试机；按 [Windows 的验收矩阵](../windows-rdp/README.zh-CN.md) 核对已授权账号、错误密码、未授权账号、换密重绑、撤权以及失联绝对到期。PE 链接成功不是原生远程桌面登录成功。

## 隔离测试与 Windows 主机登记

运行合成验收前，先签出到一个全新的测试目录，再生成该目录专用的 `deploy/.secrets`，使用专用 Compose 项目和数据卷。**仅修改 Compose 项目名不会把现有目录里的文件式 secrets 隔离开**。不要在已有生产部署目录运行合成测试，也不要复用生产 LDAP、SMTP、S3 或主机凭据。

[Windows 原生 RDP 客户端](../windows-rdp/README.zh-CN.md)和 Linux PAM 可使用同一个门户 HTTPS 地址，但每台资源主机都必须独立登记、使用自己的令牌；不要把同一个主机令牌复制给多台机器。

详细入口配置见 [多入口部署说明](../docs/PUBLIC_ENTRANCES.zh-CN.md)。

## 本机 PostgreSQL 和 OpenLDAP

复用本机 PostgreSQL 时，依次加载 `compose.yaml` 和 `external-pg-unix.compose.yaml`，再加载其他服务配置。应用以 `lab_app` 身份连接 `lab` 数据库，套接字目录为 `/run/postgresql`。数据库管理员应先配置本机身份验证和数据库访问范围，避免向容器共享采用 `trust` 的套接字。

使用 `directory-editor.compose.yaml` 时，目录编辑器和身份服务通过专用卷中的 `/run/lab-ldapi/directory.sock` 连接 OpenLDAP。目录配置需包含 `localSSF 128`。外部客户端继续使用 LDAPS。

在系统设置的通用设置中配置 Samba 域 SID 前缀和用户 RID 起始值。留空域 SID 时，开户程序从 LDAP 主组读取域 SID。新账号使用主组 SID 和自动分配的用户 SID。管理员可在创建时指定同域内未占用的用户 SID。系统通过 OpenLDAP 的 smbk5pwd 同步密码，并在开户时检查密码设置时间和用户绑定结果。`initialized` 表示目录已初始化，实际共享访问还需 Samba 服务和共享权限。

## 已启用独立 OIDC/SAML 提供方时的 SQL 升级

本轮把独立提供方应用覆盖配置的密文列从 Base64 文本改为 PostgreSQL BYTEA，密文内容、密钥、OIDC/SAML协议和应用设置不变。必须先停仍按旧文本格式写入的 provider，再执行对应版本 provider.sql；不能混跑新旧 provider。迁移遇到无效的旧编码会原子失败，不丢掉记录。运维应按现有授权处理该项，不要删除原记录绕过迁移。

只有已经部署独立提供方时才执行，不因此新增服务。先停旧提供方实例及同库写入，按原配置让新 API 完成其自身数据库迁移并确认健康。API **不会**运行提供方 SQL。若为新启用的独立提供方，先核该数据库已通过正式目录资料准备步骤具备 `deploy/directory_profiles.sql` 所定义的联系人分类和索引；缺失时应由授权库管理员按完整目录方案准备，不得在提供方脚本里只补一个默认值来绕过邮箱共享限制。人工从已核对发布 SHA 的镜像取出 `/opt/provider/provider.sql`，或使用相同 Git 提交的 `sso/provider/provider.sql`；用已有安全连接配置及授权数据库管理员对**实际门户库**执行：

```sh
psql -X -v ON_ERROR_STOP=1 -f /受保护路径/provider.sql
```

不在命令参数里放密码或访问令牌；不要把脚本指向共享数据库中的其他库，不重建原角色或卷。脚本自带事务；正常完成后启动同版提供方并检查其已有健康信号和经过授权的 OIDC/SAML 合成验收。不要让同库旧实例在升级窗口继续签发。

应用登录时，门户会检查账号状态、有效期以及个人和用户组授权。首次安装应用身份表时，系统会保留同一签发地址下已有的应用标识。其他成员使用门户生成的唯一标识。后续更改外部登录绑定不影响应用账号。

### 使用 Unix socket 连接反向代理

在 Compose 项目目录创建 api-sockets（属主 10001:10001，权限 0750）。通过 systemd-tmpfiles 在 Docker 启动前创建 /run/nginx/lab-web（属主 101:101，权限 0700）。将 http-unix.compose.yaml 作为最后一个覆盖文件加载。外层 Nginx 以 root 身份访问该目录，在原有 location 中保留 Host 并设置以下指令。

```nginx
proxy_set_header X-Forwarded-For $remote_addr;
proxy_pass http://unix:/run/nginx/lab-web/http.sock;
```

API 的 BIND_ADDR 可填 IP:端口或 unix:/绝对路径。Web 的 LAB_UI_LISTEN、LAB_UI_HEALTH_LISTEN 和 LAB_UI_UPSTREAM 可分别选择 TCP 或 Unix socket。使用上述覆盖文件时，API 和 Web 均只监听 Unix socket。仅在受信任的代理独占套接字访问权限时启用转发地址信任。
部署 provider 服务时，同时加载 provider-unix.compose.yaml。身份服务通过 LAB_PORTAL_SOCKET 指定的 API 套接字查询登录状态、SSH 用户资料和应用管理权限。

### 全局 Nginx 与内置身份提供方

在 PostgreSQL Unix socket 部署中，准备 provider-keys，执行 sso/provider/provider.sql 并设置 LAB_ISSUER 为主站 HTTPS 地址加 /realms/lab。加载 global-nginx.compose.yaml，API 启动时将前端发布至 /home/wwwroot/lab-ui/current。将 /home/wwwroot/lab-ui 和 /run/nginx/lab-api 的属主设为 10001:10001，后者通过 systemd-tmpfiles 创建，权限 0750。Nginx 工作进程需要套接字访问权限。

在全局 Nginx 的 http 中定义 upstream lab_api { server unix:/run/nginx/lab-api/http.sock; }。执行 docker compose exec -T api lab-global-nginx 主机名，将输出包含在对应的 server 中。另将主站 /realms/lab/ 转发至 http://lab_api，覆盖 Host 和 X-Forwarded-For，禁用访问日志。保留子路径入口的尾斜杠重定向。检查 nginx -t 后重新加载。
