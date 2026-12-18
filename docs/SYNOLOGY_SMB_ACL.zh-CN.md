# 参考群晖：目录身份与 SMB 文件权限分开

本项目的「用户或用户组可访问某台服务器」是第一层准入；SMB 共享或文件的实际读写由 NAS/Samba 的原生 Windows ACL 判定。前者不覆盖后者，不应把「可访问服务器」变成整个共享的完全控制。群晖的共用文件夹也可以为 LDAP、域或本机账户配置权限，显示是直接设置还是从父目录继承；文件夹所有者与授权条目是两个概念。

## 实施边界

- **Linux**：保留迁移账号的数字 UID、主 GID。新设置的门户 POSIX 用户组是补充组，不改用户主组；目录侧以 `gidNumber` 和组成员呈现，Linux 主机另检查本机的访问授权。
- **SMB**：旧目录用户 SID、组 SID、用户指向原组的主组 SID、域来源以及已存在的 SID 到 UID/GID 映射要保持一致。Windows ACL 要原样保留所有者、允许或拒绝、适用对象和继承标记；不要用同名账户、同一个数字 GID 或门户的资源标签重建这些条目。新 POSIX 组不会自动获得 SMB SID；没有可信映射时明确提示不可用于 SMB ACL，不尝试猜测，也不启用 CIFS 明文口令兼容模式。
- **本机 RDP**：工作站本机账户由 Windows 分配该机器的本机 SID。程序固定绑定这个 SID，不接管同名用户，不尝试把它替换成目录 SID。需要沿用域身份直接登录 SMB 或 RDP 时，须接入受支持的目录/域，不能用同步本机账号冒充域账号。
- **已有群晖共享**：不更改目录/共享 ACL、继承、文件属主或本机组。若以后要从门户显示文件权限，应以服务器回读为准，单独标示本机、目录和未知 SID、直接或继承、显式允许或拒绝；不把只读预检当成有写权限，不把不可解析 SID 替换成同名主体。

## 验收顺序

1. 先用隔离数据回读 UID/GID 与用户、组和主组的 SID，验证映射指向同一个旧安全主体。不能用 LDAP 可绑定推出 SMB ACL 已生效。
2. 在授权测试 NAS/Samba 上放置合成共享与子目录，保留两类权限主体（目录与本机）、一个允许项和一个拒绝项。在 Windows 的高级安全设置对照「所有者、继承自、应用于」，用已授权和未授权测试账号验证读取、创建、修改和拒绝，并检查撤权后新连接。不得拿生产文件做测试。
3. 与独立的 Windows RDP 测试分开记录：用户实际用哪个 SID、Windows 本机账号是否只具备授予的组权限，以及撤权后是否拒绝新的登录。没有真实目标环境时报告尚未验收，不视为成功。

参考：[Synology 共用文件夹权限](https://kb.synology.com/en-af/DSM/help/DSM/AdminCenter/file_share_privilege)、[Synology LDAP／SMB](https://kb.synology.com/en-global/DSM/help/DSM/AdminCenter/file_directory_service_ldap)、[Samba Windows ACL 与 SID 映射](https://www.samba.org/samba/docs/current/man-html/vfs_acl_xattr.8.html)。
