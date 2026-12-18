# 实验室资源管理 · 目录与 Linux 接入台账

## 已实现与验收

| 工作 | 交付与验收 |
| --- | --- |
| Synology/OpenLDAP 导入 | Rust 直接解析和规划 LDIF（DN、UID/GID/SID、用户/组、home/shell、SSH 公钥、LDAP 原密码校验值和 NT 哈希）；合成 OpenLDAP 2.6.10 / Samba schema 走真实 LDAPS、RFC 5805 事务和逐条回读。路径、密封、重复目标 DN/UID、结构完整性和单次提交有效性有合成回归。生产镜像不安装 Python 或 LDAP CLI；旧参考脚本仅供迁移对照。 |
| 管理与资料同步 | 委托建号确认 POSIX 私有组 / LDAP 原生密码，重复请求不重设；邮箱找回使用与业务隔离的授权并验证生效；Shell 和密钥仅针对固定 UID、按基线和条目版本保护，写后逐字段回读。 |
| 每台主机家目录 | 服务器覆盖 > 全局 > 已有目录值。LDAP/SSSD 使用限定域所需的配置片段；HTTPS/NSS 从租约自动解析生效路径。账号和会话阶段核对真实 UID/GID 与路径，符号链接、不可接受范围/权限/所有权、防写逃逸已有回归。不搬迁或改写旧目录内容。 |
| Linux HTTPS 原生客户端 | 独立管理的 SSH 登录服务使用经校验的 HTTPS 进行密码和实时准入；PAM 隐藏式输入，不写入命令行参数/环境变量/日志。本地 Rust NSS 从短时原子无秘密缓存给 glibc 提供 UID/GID、主/辅助组、Shell、home；现有系统账号、同名/同 ID 组和特权组不由此插件接管。真实 glibc `getent -s lab` 查询、过期复撤、符号链接拒绝均通过。 |
| Linux 系统完整验收 | **未通过环境验证**（不是功能全验）：云端原生 PAM 的顶层结果为 system error 4，`pam_permit.so` 阳性对照亦为 4；Rust 模块阶段及 loopback TLS 测试已过。尚未在真正已加入的 Linux 主机验证 SSH 登录、首次创建家目录、发行版 PAM/SSSD 安装。 |
| 外部目录、SMB 和 RDP | 隔离 Samba 4.19.5 的合成用户、补充组 ACL 已走真实 SMB 登录、文件读写和撤权；原生组同步 UDS 也在隔离 runner 实调。真实 DSM、Windows RDP、完整门户界面到 sidecar 和现场迁移未验收。见[实施台账](../../docs/IMPLEMENTATION_STATUS.zh-CN.md#2026-12-19隔离-samba-文件-acl-与迁移台账)。 |

测试结果见 `validation.json`、`pam-https-validation.json`、`nss-validation.json`。具体部署参数、限制与复跑见 [README](../README.zh-CN.md)。

## 已暂停 · Linux 个性化登录公告

暂不实现、不发版。需求记录：后台按用户、课题组和服务器配置通知；主机经已验证的 HTTPS 拉取短时、按用户隔离的离线缓存；只有**真实交互式 SSH shell（PTY、没有命令请求）**在认证并取得 shell 后展示，程序执行、SSH 带参数的命令、SFTP、SCP 都不应出现内容。登录不在线读取公告，不影响准入，缓存不可用或过期省略。后续可研究仅在专用受管 SSH 服务里通过受控 shell 会话分发实现，不能以“有 tty”代替判断；不取代既有受限命令，不在用户确认前接入正式接口。
