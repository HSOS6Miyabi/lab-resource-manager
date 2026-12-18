# 参考群晖：目录身份与 SMB 文件权限分开

本项目的「用户或用户组可访问某台服务器」是第一层准入；SMB 共享或文件的实际读写由 NAS/Samba 的原生 Windows ACL 判定。前者不覆盖后者，不应把「可访问服务器」变成整个共享的完全控制。群晖的共用文件夹也可以为 LDAP、域或本机账户配置权限，显示是直接设置还是从父目录继承；文件夹所有者与授权条目是两个概念。

## 实施边界

- **Linux**：保留迁移账号的数字 UID、主 GID。新设置的门户 POSIX 用户组是补充组，不改用户主组；目录侧以 `gidNumber` 和组成员呈现，Linux 主机另检查本机的访问授权。
- **SMB**：旧目录用户 SID、组 SID、用户指向原组的主组 SID、域来源以及已存在的 SID 到 UID/GID 映射要保持一致。Windows ACL 要原样保留所有者、允许或拒绝、适用对象和继承标记；不要用同名账户、同一个数字 GID 或门户的资源标签重建这些条目。新 POSIX 组不会自动获得 SMB SID；没有可信映射时明确提示不可用于 SMB ACL，不尝试猜测，也不启用 CIFS 明文口令兼容模式。
- **本机 RDP**：工作站本机账户由 Windows 分配该机器的本机 SID。程序固定绑定这个 SID，不接管同名用户，不尝试把它替换成目录 SID。需要沿用域身份直接登录 SMB 或 RDP 时，须接入受支持的目录/域，不能用同步本机账号冒充域账号。
- **已有群晖共享**：不更改目录/共享 ACL、继承、文件属主或本机组。若以后要从门户显示文件权限，应以服务器回读为准，单独标示本机、目录和未知 SID、直接或继承、显式允许或拒绝；不把只读预检当成有写权限，不把不可解析 SID 替换成同名主体。

## 系统设置：Samba SID 前缀

- 全局管理员可以在「系统设置 → 认证接入」查看和填写 `S-1-5-21-A-B-C`，首次启动默认生成并保存一个合法前缀，重启不会重新生成。默认值不是通过留空提交来刷新。这里填写的是**前缀**，不是形如 `S-1-5-21-A-B-C-RID` 的主体完整 SID，也不是 Linux GID。域内用户和组共享前缀，以各自的 RID 区分；完整 SID 才是 ACL 指向的安全主体。Windows 本机 SAM 的 SID 与门户设置无关。[Microsoft SID 架构](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-identifiers)
- **迁移既有 Samba 目录**：仅当确认对应同一 Samba 颁发域时，才在前缀仍可编辑的阶段填入原域前缀。查受信任导出中相应 `sambaDomain` 条目的 `sambaSID`，比对正确的域名、现有用户/组 SID 和 Samba 实际生效的域 SID。标准 Samba 环境可在单独获准的只读检查中用 `net getdomainsid` 区分机器 SID 和当前域 SID；不要把不带参数的 `net getlocalsid` 输出当作目录域，或随便从一个对象截取前缀。多域、无明确权威前缀或观测不一致时先不启用，不猜值。LDAP 导入保持原有域、用户、组、主组 SID、POSIX UID/GID 及源中已有属性，不因为门户前缀不同而改写，也不将缺失 SID 补造。[Samba net 手册](https://www.samba.org/samba/docs/current/man-html/net.8.html) · [Samba LDAP 配置手册](https://www.samba.org/samba/docs/current/man-html/smb.conf.5)
- **新的独立系统**：可以保留默认前缀作为配置，但它不是已注册的域、也不表示 Samba 实际在用此值。不要复制带有同一前缀的数据库模板来开另一套独立的身份颁发域。将来若接入实际发行者，首次发行前要核对权威端、分配不复用且无冲突的 RID、锁定前缀，并验证域/账户/组映射和 ACL。此设置本身不创建 `sambaDomain`，不发账户或组 SID，不开/重配 SMB，不改 Windows SAM、原文件 ACL、目录密码验证数据或已有映射。也不通过修改 NAS/Samba 本机 SID 来强制与门户值一致。
- NAS 作为 LDAP 客户端时，仍需单独核对 DSM 采用的 SMB 认证方式与目录能力。群晖支持的 LDAP/Samba 路线涉及 Samba 架构及对应验证数据；能登录门户、能通过 LDAP bind、或能读出完整 SID 均不能替代 SMB 登录和共享 ACL 的实测。不启用 SMB1 或 CIFS 明文兼容来绕过验收。[群晖 LDAP 用户的 SMB 认证](https://kb.synology.com/en-ca/DSM/tutorial/smb_authentication_for_ldap_users)

### 前缀设置的验收清单

| 验收层 | 通过条件 |
|---|---|
| 设置与持久化 | 在独立空库中只生成一次有效前缀；刷新和重启后不变。第二套独立空库不复用已生成值。全局管理员能查看和保存；普通用户、部门管理员或未登录均不能读写设置。拒绝带 RID、越界、非标准字符和全零的值；无效保存不得改动原值。 |
| 权限与无副作用 | 一次有效保存只改门户全局配置并留审计，不写 LDAP、主机、Windows SAM 或共享 ACL；更改失败或启用前核验失败须保留原值。导入旧数据不会改变前缀设置或改写导入 SID。 |
| 迁移与发行边界 | 用真实 LDAPS 独立读回源 `sambaDomain`、域 SID、组/账户完整 SID、旧主组引用和 UID/GID。若未来引入发行者，首次发行前必须锁定并实测变更被拒绝；当前仅保存配置不代表已开启发行，也不代表已对 SMB 验收。 |
| SMB 实机（单独） | 在隔离的已授权 DSM/Samba 测试环境验证服务器实际颁发/映射域与账户 SID；用有权、无权账户实测共享和嵌套目录的读取、创建、修改及拒绝；记录继承、所有者和撤权后的新会话。没有对应环境或证据时明确记为未验收。 |

## 验收顺序

1. 先用隔离数据回读 UID/GID 与用户、组和主组的 SID，验证映射指向同一个旧安全主体。不能用 LDAP 可绑定推出 SMB ACL 已生效。
2. 在授权测试 NAS/Samba 上放置合成共享与子目录，保留两类权限主体（目录与本机）、一个允许项和一个拒绝项。在 Windows 的高级安全设置对照「所有者、继承自、应用于」，用已授权和未授权测试账号验证读取、创建、修改和拒绝，并检查撤权后新连接。不得拿生产文件做测试。
3. 与独立的 Windows RDP 测试分开记录：用户实际用哪个 SID、Windows 本机账号是否只具备授予的组权限，以及撤权后是否拒绝新的登录。没有真实目标环境时报告尚未验收，不视为成功。

参考：[Synology 共用文件夹权限](https://kb.synology.com/en-af/DSM/help/DSM/AdminCenter/file_share_privilege)、[Synology LDAP／SMB](https://kb.synology.com/en-global/DSM/help/DSM/AdminCenter/file_directory_service_ldap)、[Samba Windows ACL 与 SID 映射](https://www.samba.org/samba/docs/current/man-html/vfs_acl_xattr.8.html)。

## 隔离实测证据

[用户 ACL](https://github.com/HSOS6Miyabi/lab-resource-manager/actions/runs/50364370060/job/155374481435)和[补充组 ACL](https://github.com/HSOS6Miyabi/lab-resource-manager/actions/runs/50381661751/job/155435784633)通过真实 Samba 4.19.5 / LDAPS，迁移后原密码、原文件数字 ACL、精确 SID、成员读写及非成员/撤权拒绝均通过。ACL/xattr 和同一文件均未替换；新端 UID/GID 由 LDAP NSS 解析。用例使用 Samba 自身的文件 ACL，不覆盖 DSM 原生 ACL、继承或底层 POSIX 拒绝。备份、对账与回退见[迁移台账](../deploy/MIGRATION_AND_RESTORE.zh-CN.md)。
