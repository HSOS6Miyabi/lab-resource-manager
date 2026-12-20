# 目录迁移与服务器登录

本组件不访问现网，不要求把 LDAP 密码资料提交给网页。**LDAP 识别了用户，并不等于允许登录任何服务器。** 每台 Linux/Windows 服务器只接收自己的有效授权；单次认证、门户身份及目标主机准入分别验收。

## 管理员操作

1. 在隔离环境导出目录和目标元数据快照。源 LDIF 放在只读挂载的 staging 目录，例如 `pilot.ldif`；所有数据/凭据文件仅服务 UID 可读（0600/0400），不要通过聊天、命令行参数或工单传输。先以合成样本做预检。目录产品或套件备份不一定本身就是 LDIF；不直接解包未知私有结构。不要修改生产 LDAP。
2. 后台填写 staging ID，例如 `pilot`，先看按类别的记录数和冲突。原始密码散列、NT 校验值、服务绑定密钥不会进入数据库导入清单、浏览器响应或日志。若缺密码资料、未知属性/对象类、UID/GID/SID 冲突、成员关系缺失、家目录映射待定，就不放行。**保留存量身份标识，不按新用户的拼音规则重命名。**
3. 在预检通过的五分钟内，明确提交一次性导入计划。应用再次核对源文件指纹、目标候选 DN、用户名、数字 UID、组 ID、SID。要求可信的 LDAPS 目标支持事务并安装匹配的 schema，使用仅能添加和回读目标身份的委托账号；不覆盖已有账号。提交后，可见的“已验证”只表示与导入条目逐项回读匹配，不表示 SMB 或 RDP 已实登。超时/回读不明时检查目标后重新生成计划，不能盲重试。目录必须使用唯一性约束或专属迁移窗口，避免另一个外部写入者恰在核对和提交之间写入重复 UID。
4. 首次迁移的已有用户通过 TLS 绑定验证原密码。新建账号与迁移不是同一条路径：新建 POSIX 客户会产生个人主组、用户及唯一管理标记，执行目录原生改密，并通过用户绑定验收。相同请求可重试，不能接管同名账户或意外重设密码。目录禁用/未知、不支持校验算法或 UID 冲突时显示未开通，不以本地口令替代。
5. 自助改密为目录账户本人绑定后的 RFC 3062。邮箱找回先由 API 验证一次性邮件令牌，再由独立恢复密钥和只具备限定人员子树改密权限的服务 DN 执行；实际改密后须用新密码再绑定。面板更新 Shell/SSH 公钥后，目录写入者按用户名、数字 UID、条目 UUID 和密钥基线检查，成功后回读。迁移来的未知类型、带限制选项或他处新增的密钥不被自动删除。更新 LDAP 密码不等于已更新 Samba/Windows，除非目标目录有专用同步机制且已单独实测。

### 数据契约

| 类型 | 保留/限制 |
| --- | --- |
| Linux 身份 | `uid`、`uidNumber`、`gidNumber`、`homeDirectory`、`loginShell`。家目录必须在受信任前缀下并以独占用户名结尾；群晖部署可显式配 `LAB_IDENTITY_ALLOWED_HOME_ROOTS=/home,/var/services/homes`。不重写冲突。 |
| 组关系 | `posixGroup`、`memberUid`；有相应 schema 时保留 DN 形式的 `member`、`uniqueMember`。辅组与主组保持独立。 |
| 凭据/SMB | 只接受散列形式 `userPassword`；仅作为不透明值迁移 `sambaNTPassword`，同时保留 `sambaSID`、`sambaPrimaryGroupSID`／合规组映射。明文/不支持的属性必须先处理。 |
| SSH | 只接收 SSH **公钥**，不是私钥；`ldapPublicKey/sshPublicKey` 需要目标 schema 支持。单值 shell、受准入策略控制的 key set 均须回读后才能报成功。 |

资料：群晖 [LDAP 映射及 SMB 要求](https://kb.synology.com/en-global/DSM/help/DSM/AdminCenter/file_directory_service_ldap)、[组成员类型](https://kb.synology.com/en-global/DSM/help/DSM/AdminCenter/file_directory_service_configuration)、[RFC 3062 改密](https://www.rfc-editor.org/rfc/rfc3062)、[RFC 5805 事务](https://www.rfc-editor.org/rfc/rfc5805)。

## 服务接线（安装边界，仅供运维）

Rust sidecar 的常规 API 应用走私有 Unix stream，凭据路径**不对 TCP 开放**；loopback 辅助路由只支持健康检查和有内部认证的 staging 操作，不要发布其端口。默认 UID/GID 10001:10001，共用 0750 socket 目录/0660 socket。应用使用相同的服务 token 文件（至少 32 字节），不向成员签发此 token。

| 设置 | 用途 |
| --- | --- |
| `LAB_IDENTITY_BASE`、`LAB_IDENTITY_USERS_DN`、`LAB_IDENTITY_GROUPS_DN` | 根 DN、默认 `cn=users,<base>` 与 `cn=groups,<base>`。当前仅兼容固定目录 DN；别名/其他 RDN 须显式映射，不猜密码。 |
| `LAB_IDENTITY_TARGET_URI`、`LAB_IDENTITY_CA` | 可信 LDAPS 地址与 CA，主机名要匹配，不降级到明文。 |
| `LAB_IDENTITY_STAGE`、`LAB_IDENTITY_TARGET_SNAPSHOT` | 只读来源目录及目标快照。配置应只允许可信操作员准备，勿暴露可写网站共享卷。 |
| `LAB_IDENTITY_BIND_DN`、`LAB_IDENTITY_PASSWORD_FILE` | 仅用于导入事务及本次导入的校验值回读。这个 DN 必须由目录 ACL 限制，不能用目录超级管理员。 |
| `LAB_IDENTITY_SOCKET`、`LAB_IDENTITY_TOKEN_FILE` | API ↔ sidecar 的受保护本机 UDS 和服务认证。 |
| `LAB_IDENTITY_PROVISION_DN`、`LAB_IDENTITY_PROVISION_PASSWORD_FILE` | 专用创建人员/个人组、设初始密码服务；限制子树与保留 ID 段。 |
| `LAB_IDENTITY_PROFILE_DN`、`LAB_IDENTITY_PROFILE_PASSWORD_FILE` | 仅可在允许的用户对象更新 shell、公钥及需要的 SSH 辅助对象类；不得读改密码。 |
| `LAB_IDENTITY_RESET_DN`、`LAB_IDENTITY_RESET_PASSWORD_FILE`、`LAB_IDENTITY_RECOVERY_TOKEN_FILE` | 独立邮箱恢复授权。只覆盖被管理普通用户，不复用导入/建户/资料更新或管理员账户。失败时不退回特权账户。 |
| `LAB_IDENTITY_PASSWORD_CHANGE_MODE`、`LAB_IDENTITY_ALLOWED_SHELLS` | `ldap-only` 或部署确认的 `directory-managed-smb`（不冒称 SMB 已验），合法 shell 如 `/bin/sh,/bin/bash`。 |

## Linux / Windows

Linux 安装 `lab-host-policy` 时需 root 保护二进制和 `/etc/lab-resource-manager`；服务账号只读取本服务器 token、写该机授权缓存。按发行版配置 SSSD/NSS 通过可信 LDAPS 解析同一用户名/UID/GID/shell（Linux 上用 `getent passwd` 与 `id` 实测），不得启用 ID shifting。将 `host/sshd.lab.example` 及 `host/pam.sshd.example` 送入**仅管理目标服务器登录**的 sshd/PAM 路径，并保留独立控制台救援入口；不可直接覆盖系统 PAM 栈。服务名称默认为 `sshd`，使用分离 PAM 服务时在 host.json 设置同名 `pam_service`。在测试机先验证密码/公钥两路均经过 PAM account 门，再启用。授权检查在答应登录前执行，不以浏览器返回值替代；每 20 秒刷新、最多五分钟租约，超时离线一律禁止新登录。授权撤销不代表已经断开现存会话。首次登录在 session 阶段用 `pam_mkhomedir.so` 按指定骨架和 0077 掩码初始化已解析的家目录；不在 API 主机提前创建。见 [Linux-PAM 文档](https://www.man7.org/linux/man-pages/man8/pam_mkhomedir.8.html)。

Windows 交付 `host/Sync-LabRdp.ps1`，依赖受保护 ProgramData 配置与 SYSTEM/管理员 ACL，仅管理外部 ID 映射且自己创建的本地非管理员 SID；首次预配使用 SecureString，不接管同名账户，不导入 NT 哈希到 SAM。定时执行 `Sync` 更新“远程桌面用户”组，过期后移除既有管理成员；它不自动安装计划任务、不代替 NLA/本机远程登录策略。实际生产 Windows 上的 SMB/原生 RDP 登录、断网续租、移组生效必须以独立验证结果为准，不能仅凭有 NT 哈希保证。当前目录应用未提供从旧 NT 哈希直接开通本地 RDP 的路径。这个 PowerShell 文件是历史部署参考，不作为原生正式 Windows 客户端的验收或发布件。

## 重跑验收

- `cargo test --locked --all-targets` 验证原生解析/导入规划及 Linux 家目录保护。临时目录以外不写入。发布构建从 sidecar 内调用 Rust 规划与 LDAP 客户端，不依赖 Python 或 ldap-utils；随包 `lab-ldif-preflight preflight --source <受保护LDIF> --base <Base DN>` 只预检。源 LDIF / 快照须由 service EUID 拥有，拒绝符号链接和硬链接，权限不应向其他账号共享。Python 文件仅为测试对照。
- `python3 tests/live_directory.py --package-root <Debian 解压根或 />`：实际临时 slapd、LDAPS、Samba schema、两个合成人员、三条导入；无生产连接。需 slapd、ldap-utils、Samba 的 samba.schema、openssl 和 ssh-keygen。支持 UDS 的环境可加 `--run <命令及参数>`：提供测试成员的原密码文件/ID 和调用凭证，准备尚未导入的 staging，执行联合验收后清场。见 [`services/tests/directory_mail_e2e.py`](../services/tests/directory_mail_e2e.py)。
- 禁止 AF_UNIX 的环境可用 `--bind-test-bin <cargo test --no-run 产生的 lab-identity 测试二进制>` 验证同一凭据处理代码到真实 LDAPS，**不算 HTTP→UDS 全链路**。云端该模式已通过。未真实使用 NAS、Windows，不生成真实截图或凭据。
- `python3 tests/pam_homedir.py --nss-wrapper <libnss_wrapper.so>` 可在非特权进程私有 NSS/PAM 测试首次家目录，无法创建返回 77（跳过，不是通过）。当前环境 PAM 的 session 返回 4，真实家目录建立、交互式 SSH 尚待可运行的授权环境。详见 `docs/validation.json`。

## 每台 Linux 服务器的家目录与 HTTPS+NSS 接入

面板配置优先级是**该服务器覆盖值 → 全局值 → LDAP 原家目录**；新账号未指定默认 `/home/用户名`。全局和逐机选项均为绝对父目录加唯一末尾占位符，例如 `/srv/lab-homes/{username}`。母路径必须显式列在这台服务器的 `home_roots` 中，且必须由 root 预先创建，并从 `/` 开始每级均无符号链接、不允许普通账号写。用户家目录不可逃逸到系统路径。已有目录必须对应同一 UID/GID；发现所有者错误、符号链接、目录被多人可写，停止新会话，不纠正、不清空、不搬迁。原目录数据不迁；改用新路径可能是空家目录，须由运维先决策。每次 PAM account 和 session 都核对 NSS 的用户名、UID/GID 和 home 路径；session 守卫成功后才调用发行版的 `pam_mkhomedir`。父目录要能由 `lab-policy` 穿越。

两种接入方式是各自独立的部署选项。管理机不向主机推任意 NSS 配置或远程执行命令。

- **LDAP+SSSD**：(不启用 native NSS 发布)。让 SSSD 按 LDAP 解析已有身份；有逐机或全局覆写时，在隔离目标机使用 `lab-host-policy home-policy <SSSD域名>` 生成只影响指定 SSSD 域的 `override_homedir = /批准路径/%u`；root 审核后放到发行版支持的 SSSD 0600 片段。无覆写时删掉*曾安装的此项目专用片段*，不得删除其他配置。按发行版检验配置/刷新该域缓存，再用 `lab-host-policy home-check <已授权合成账号>` 核对真实 NSS。管理员修改配置后，旧 SSSD 缓存未同步会拒绝登录，而不是在错误位置创建目录。见 [Debian SSSD 配置手册](https://manpages.debian.org/trixie/sssd-common/sssd.conf.5.en.html)。
- **HTTPS+原生 NSS**：Linux 主机可以不连接 LDAP。将 `endpoint` 设为门户完整的 HTTPS 授权名单地址，详见[主备配置](docs/https-failover.zh-CN.md)。先从经过认证的 HTTPS 入口管理员领取**只属于该服务器**的短期可轮换令牌，确认证书主机名和 CA。将 `/etc/lab-resource-manager/host.json` 设为 root 拥有、不可由普通用户修改，明确 `pam_https_enabled: true`，`nss_cache_writer_uid` 为独立 `lab-policy` 服务账户的数字 UID（≥1000）；主机 token 文件为 root 保护的密钥时可由 root PAM 读取，而非 root 的定时任务也要可读取其自己的单独副本。可用 `pam_token_file` 指向 root 专用的同值 0600 令牌文件，`token_file` 则由 `lab-policy` 拥有且为 0600。CA 证书和配置由 root 持有。安装仅限带 glibc 的目标机：把发布件 `libnss_lab.so.2` 放入系统 NSS 标准动态库路径、`pam_lab_https.so` 放入发行版 PAM 模块目录；用 `host/lab-nss.tmpfiles.example` 在开机准备专用元数据目录。启用现有定时刷新。系统配置仅由目标机管理员在隔离验收后改动；示例 `passwd: files lab`、`group: files lab`、`initgroups: files [SUCCESS=continue] lab`，不是替换其他 LDAP/SSSD 域的通用方案。不要在同一域同时开启两个 NSS 提供者，使用 NSCD 时请配置[身份缓存与主动失效](docs/nscd.zh-CN.md)。
- NSS 只发布该服务器授权的用户名/UID/GID、家目录、shell 和真实 Unix 组；不包含密码、令牌、SSH 私钥、系统影子库或权限组。用户及组名冲突、已有 GID、低位特权组、未知主组没有猜测回退；本地 `files` 优先。用 `getent -s lab passwd <用户>`、`getent -s lab initgroups <用户>` 核对。PAM 认证通过隐藏输入获取口令，在严格的 HTTPS 连接组装请求，不经 argv、环境变量或日志；`/api/v1/host/pam/account` 还在没有密码的公钥场景检查实时授权。禁止 HTTP、重定向、代理回退、证书忽略或离线口令登录。使用 `host/pam.sshd.https.example` 构建专用 PAM 链并保留独立的本机控制台救援账户。HTTPS API 的服务端仍决定该账号当前密码由内部库或已接入的目录校验。
- HTTPS 已做真实 Linux-PAM conversation 调用，验证客户端 TLS、正反账号/密码及服务不可达行为。**本云的** `pam_authenticate()/pam_acct_mgmt()` 与发行版 `pam_permit` 对照均返回 system error 4，属于验证边界；不能算交互式 SSH 登录。NSS 已以真实 glibc `getent -s lab` 验证双向用户解析、主/辅助组和缓存失败关闭。实验使用 `--features pam-fixture` 独立编译模块；该功能不会进入发布镜像，生产也不支持环境变量指定缓存。

Windows 正式对接候选代码见 [Rust 原生 Windows 客户端](../windows-rdp/README.zh-CN.md)；上述 PowerShell 只用于历史对照，不是候选正常运行流程。

### 门户用户组的 LDAP POSIX 映射

- 这种映射独立于导入的 LDAP/Samba 组和每位用户的主组。门户管理的 POSIX 授权组用稳定的 `cn=lab-g-<组编号>`；修改 GID 不改它的 CN，不改任何用户的主 GID，也不会推导或修改 Samba SID。没有设置 POSIX GID 的组在 LDAP 中不暴露为 POSIX 组。
- 显式配置 `LAB_IDENTITY_GROUP_CONTAINER_DN`（已建好的专用 `ou=portal-groups,cn=groups,...`，应在 LDAP 客户端组查询范围内）、`LAB_IDENTITY_GROUP_DN` 和仅该服务可读的 `LAB_IDENTITY_GROUP_PASSWORD_FILE`。授权组专用凭据应可读实际用户的 uid/uidNumber 和目录的 POSIX GID（用于检查冲突），只可写专用组分支，不可写用户、主组、原来导入的组、密码或 Samba 字段。不要复用迁移管理员、建户、邮箱找回或资料同步凭据。
- 中央后台通过已有 Unix socket 和门户认证密钥提交单组版本。仅在验证服务器证书的 LDAPS 连接、目录支持 RFC 5805 事务、组和版本记录一起提交、并成功读回验证后，报告已同步。版本记录使用 `organizationalRole`，不带 GID/成员。删除实际 POSIX 组时保留版本记录，过期任务不能复活已撤销的访问。冲突和不可确认结果保留待处理，不覆盖他人条目或盲目重试非幂等写入。专用分支只允许该写入者操作。
- UID/GID 范围 1000–4294967294（不包括 65534）。上限为每组 1000 名且单请求 JSON 不超过 64 KiB；用户名和 UID 均需与 LDAP 实际记录匹配。更改 GID **不会**改存量文件的所属 GID；已有会话和客户端缓存按各自主机策略更新。
- 正常集成需要实机 Unix socket。隔离环境可用 `python3 identity/tests/group_sync_ldap.py --package-root <解包的 slapd 与 ldap-utils 根目录> --test-bin <cargo test --no-run 生成的 lab_identity 测试二进制>` 直接验收受保护处理函数：真实、证书验证的 OpenLDAP 2.6 和独立 ldapsearch，查 LDAPS 正反例、改号、撤权、版本回放、UID/CN 冲突和不改主组。再用 `identity/tests/nss_https.py` 验收 glibc 用数字 GID 查询和补充组更新。不等同于群晖实机或 SMB 验收。

### Samba SID 迁移边界

对旧版 Samba LDAP 账号和组，Linux 的 `gidNumber` 与 SMB 的 `sambaSID`是两套标识。迁移保持已有组的 `sambaGroupMapping`、`sambaSID`、`sambaGroupType`，也保留用户的 `sambaSID` 和已有的 `sambaPrimaryGroupSID` 引用。没有该引用时不根据 GID 补造。新建的门户 POSIX 授权组不自动成为 Samba 组，不生成群晖、域、SAM 或 AD SID；Windows 本地用户/组的 SID 由该主机分配。

`tests/live_directory.py` 从合成 LDIF 执行真实事务后，用证书验证的 LDAPS 分别读回用户与组，检查 Samba 主组 SID 与实际组 SID 对应、POSIX 主组编号及成员不变、缺少引用不补造。该项证明 LDAP 条目保真，不证明 DSM 上的 SMB 身份映射或共享 ACL，亦不证明 Windows 远程桌面登录。

### HTTPS 主备和超时

参阅[主备与故障切换](docs/https-failover.zh-CN.md)；NSS 查询不在登录路径内访问网络。

### 可选：SSH/PAM 资源登录日志

仅在托管主机的专用 PAM 栈启用。安装本架构的 `lab-login-forwarder` 和 `host/lab-login-forwarder.service`，先在隔离 VM 测试；启用服务后，在全部必需的 session 检查及 `pam_mkhomedir` **之后**追加 `session optional pam_lab_https.so`。要把观察事件当作会话成功证据，前面的关键 session 项须使用失败立即终止的控制项（例如 `requisite`）；`required` 失败后仍可执行后续模块，不能让它触发成功日志。其他发行版栈需先检查语义，并将观察模块放到最后。标准 LDAP/SSSD 与 HTTPS PAM 方式均可加此会话观察项；不要把 LDAP 绑定成功当作成功登录。

PAM 会话观察器只向本机 root 专用 socket 非阻塞送出用户名、服务名、发生时间和可解析的来访 IP；不读口令，不解析 NSS，不等网络返回。中继在登录路径之外查 UID/GID，最多保留 1,024 条本地待送记录及 24 小时，按注册主机凭据使用专用 TLS 入口；上传不经过网页反代。发送失败保留有界队列并重试，主机端只记录通用错误，不打印事件内容或令牌。队列满、监听未启动或崩溃极短窗口允许丢遥测：这不会阻断用户登录，日志空缺也不代表无登录。只有事件进入这个 PAM 会话阶段才会显示「PAM 会话建立」；未部署采集器的 Windows RDP、DSM/SMB 或第三方应用不能由目录验证日志代证。

专用 HTTPS SSH 服务的交互式控制台默认显示 `[MoePAM]` 诊断；安装入口、只读成功阶段、关闭开关及失败排查见 [交互登录状态](docs/moepam-tty.zh-CN.md)。
