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

Windows 交付 `host/Sync-LabRdp.ps1`，依赖受保护 ProgramData 配置与 SYSTEM/管理员 ACL，仅管理外部 ID 映射且自己创建的本地非管理员 SID；首次预配使用 SecureString，不接管同名账户，不导入 NT 哈希到 SAM。定时执行 `Sync` 更新“远程桌面用户”组，过期后移除既有管理成员；它不自动安装计划任务、不代替 NLA/本机远程登录策略。实际生产 Windows 上的 SMB/原生 RDP 登录、断网续租、移组生效必须以独立验证结果为准，不能仅凭有 NT 哈希保证。当前未提供从旧 NT 哈希直接开通本地 RDP 的路径，也未实现自动跨 Windows 主机同步成员新密码。

## 重跑验收

- `cargo test --locked --bins`；`python3 -m unittest discover -s tests -p test_identity.py`。
- `python3 tests/live_directory.py --package-root <Debian 解压根或 />`：实际临时 slapd、LDAPS、Samba schema、两个合成人员、三条导入；无生产连接。需 slapd、ldap-utils、Samba 的 samba.schema、openssl 和 ssh-keygen。支持 UDS 的环境可加 `--run <命令及参数>`：提供测试成员的原密码文件/ID 和调用凭证，准备尚未导入的 staging，执行联合验收后清场。见 `services/tests/directory_mail_e2e.py`。
- 禁止 AF_UNIX 的环境可用 `--bind-test-bin <cargo test --no-run 产生的 lab-identity 测试二进制>` 验证同一凭据处理代码到真实 LDAPS，**不算 HTTP→UDS 全链路**。云端该模式已通过。未真实使用 NAS、Windows，不生成真实截图或凭据。
- `python3 tests/pam_homedir.py --nss-wrapper <libnss_wrapper.so>` 可在非特权进程私有 NSS/PAM 测试首次家目录，无法创建返回 77（跳过，不是通过）。当前环境 PAM 的 session 返回 4，真实家目录建立、交互式 SSH 尚待可运行的授权环境。详见 `docs/validation.json`。
