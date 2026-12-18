# Linux LDAP 容灾备节点

这是给通过 LDAP/SSSD 登录的 Linux 服务器使用的可选组件。**原有 LDAP 主库继续负责写入，备库只负责短时的查询和认证。** 不必把 Linux 主机换成 HTTPS PAM/NSS 客户端，也不会自动提升备节点为主库。业务面板、SMTP、数据库及凭据写入不经本组件。

```text
Linux 主机 / SSSD
  ├─ ldap_uri         → LDAPS 主库（唯一写入端）
  └─ ldap_backup_uri  → 备机对外的 1636 → Rust 水位门禁 → 该容器内只读 slapd
                                        ↑          ↖ syncrepl 经 LDAPS 从主库拉取
                               两端同一 DIT 的 contextCSN
```

## Docker 部署（预先准备一台独立的备机）

1. 核对主库确实为支持 LDAP Sync 的 OpenLDAP，具有同一后缀、schema、TLS SAN、正确时间和允许的复制 ACL。群晖 DSM 或已定制的 LDAP **不能直接覆盖配置**。先用一次性数据验证实际后缀、属性、目录策略和复制支持。本目录的 provider 模板适用于新的独立 Linux POSIX 目录，不是覆盖现网主库或复制整个群晖/Windows 密码库的命令。
2. 为 `cn=replicator,<后缀>` 建**只读、仅此后缀**的服务身份，生成至少 32 字符的随机 hex/base64url 密钥。不要用管理员凭据。复制账号必须能读允许的用户密码校验值、组、锁定状态和所需的操作属性。提供单独的 `cn=nss-lookup,<后缀>` 查询身份；它不能读取任何密码校验值。同步需主库开启 `syncprov`。只在 suffix 根允许 TLS 匿名查询版本水位（entry/contextCSN；objectClass 仅供过滤），不开放匿名全目录查询。
3. 在备机准备独立 TLS 证书和密钥，证书 SAN 包含客户端使用的备机 DNS 名。将 `ca.crt`、`replica.crt`、`replica.key`、`replication.secret` 放在源码外的专用 secrets 目录。Compose 的本地文件 secret 通常是只读 bind mount；原文件 ACL 应允许容器内 UID 10001 读取，但不对其他用户开放。不要随镜像构建、提交或在命令行传入明文。备库 MDB 有用户密码校验值，数据卷也按机密数据管理。文件 ACL 不符合要求应安全失败，不能用 chmod 777 解决。
4. 在本模块目录设置非敏感部署参数（示例域名不可直接使用）：

   ```sh
   export PRIMARY_URI=ldaps://ldap-a.lab.example:636
   export REPLICA_DNS=ldap-b.lab.example
   export BASE_DN=dc=lab,dc=example
   export LDAP_SECRET_DIR=/srv/lab-ldap-secrets
   export LDAP_LISTEN_IP=10.0.2.18   # 备机的受控内网地址；默认只对本机开放
   export GRACE_SECONDS=30
   docker compose config --quiet
   docker compose up -d --pull always --no-build --wait
   # standby 拉取 kenvix/lab-resource-manager:latest；启动独立 standby 进程，不在本机编译
   docker compose exec standby lab-ldap-ha health
   ```

5. 确认输出 `ready in_sync` 后，再将 `ldaps://ldap-b.lab.example:1636` 加入客户端 `ldap_backup_uri`。主备应是**独立故障域**；将两者放在同一台物理机上不能应对主机故障。部署默认不用 privileged、host network、Docker socket、系统 PAM 写入或主机挂载；drop 所有 capabilities，只读根文件系统，tmpfs 保存运行配置。容器只发布门禁端口，原始 slapd 只监听容器回环 1637。网络策略不应另行公开这个原始端口。更新/撤销、注册和改密继续发送到指定的主库；不双写，无自动回切写主。

### 已有主库 / 扩展 schema

`templates/common.conf`、`provider.conf`、`consumer.conf`、`acl.conf` 提供可审查的完整独立模板。可使用 `lab-ldap-ha render provider|consumer NEW_FILE` 生成模式 0600 的新配置。提供者示例需要设置 `PROVIDER_ROOT_HASH_FILE`（管理员**校验值**），备库只需要复制服务凭据。`render` 不覆盖现有文件。测试展示 synthetic LDIF 建库：后缀根、`cn=users`、`cn=policy`（ppolicy）、独立复制和查询服务身份。模板不自动创建账号、不启动现网写操作。不要把它直接用作群晖 Samba/AD 镜像；带有更多 MUST 属性、密码策略或 SMB/SSH 辅助对象类的现有 DIT 需先补齐相同 schema、allowlist 和受限读权限，再单独验收。为了认证绕过防护，启用账号锁定依赖复制的目录策略和 `pwdAccountLockedTime`；仅在网页上停用不等于目录已禁用。

## 什么情况下切换

* **两个 LDAP 节点可验证且每个 SID 的复制水位均相等**：允许访问备库，按这次探测开始时间发放短租约。水位异常、备库无响应、明确的 TLS/ACL 错误、可达而落后，都立即判不可用；绝不按端口“能连通”判定追平。
* **主库确实不可达**：仅当当前备库水位仍等于上次已确认的水位，且上次租约未到期时，继续提供服务。默认 30 秒，可配置 2–120 秒。不会因反复探测失败而重新计时；水位不一致/探针失效从头匹配前不会重开。门禁进程重启后没有旧租约。
* **期限一到**：拒绝新连接，并断开已建立的备用 LDAP TCP 会话。不会踢出已经登录的用户的 SSH shell。主库恢复后，只有重新取得相同水位才开放备用入口。
* **一致性边界**：这是异步复制，网络分区时不能知道主库在最后一次匹配之后发生的更改；短租约内仍可能读到刚失效的授权。控制窗口换取有限可用性，**不是零延迟撤权，也不是支持无限期离线认证的灾备**。如果必须对新撤权“毫秒级零遗漏”，主节点不可达时就应完全拒绝相关登录，或使用另行验证的一致性方案。

## Linux 客户端与不允许离线放行的主机

`templates/sssd.conf.example` 给出 `ldap_uri`、`ldap_backup_uri`、真实 CA、禁止缓存凭据、独立查询身份、服务器资源条件。NSS 查人不代表 PAM 登录授权。不能将同一账号“密码不对、已锁定、没有本机资源”当成网络故障，再找另一台服务器碰运气。禁止用户改写授权标记。示例中 `description=lrmEnabled` 和 `description=rsc-node-01` 是**独立样例的受控标记**，不是对现有 LDAP schema 的假设；两端开通/撤权的 UID、服务器授权组与实际投影需先确认。

只设 `cache_credentials=false` 不足以证明所有 SSH 公钥/离线 account 路径都会失效。提供可选的同一 Rust 程序 `host-account`，通过 `pam_exec` 加到针对**受管 LDAP 账号**的 SSH account 栈，要求实时查询成功。配置时不得跳过原有系统 PAM 检查；本地 break-glass 管理员由现有本地账号策略处理。先在无生产数据的测试机验证，不自动改宿主机。示例下面一行放在 root 拥有的 PAM 配置；每个选项都是管理员写的字面值，不来自用户环境：

```text
account requisite pam_exec.so quiet /usr/local/bin/lab-ldap-ha host-account ldaps://ldap-a.lab.example:636 ldaps://ldap-b.lab.example:1636 dc=lab,dc=example /etc/lab/ca.crt /etc/lab/lookup.secret rsc-node-01 /usr/bin/ldapsearch
```

查询账户是专用 `cn=nss-lookup,<后缀>`，密码来自 root 所有的 0600 文件。该子命令不读用户密码，只用 PAM 提供的账户名。它只在主库 TCP 不可达时查询**经过门禁的**备用地址；主库明确拒绝、证书失败、账号标识重复、已锁定或不具备本机标记，都拒绝，不再尝试备用入口。主备全部失联时，不会用缓存的组决策放行。集成时将 `host-account` 的受管授权条件与 SSSD 配置、实际资源组投影一起调整并实测；本目录不会安装或覆盖主机的 PAM/SSSD 配置。

**与主项目组合**：如果该机采用本项目的签名主机授权清单，保留 [既有的主机授权与家目录检查](../identity/host/pam.sshd.example)，不可用本例的 LDAP 标记替换它。两个 account 检查并列时都必须通过。既有目录没有这些示例标记时，不要原样启用示例过滤器；在隔离主机把受管授权属性/组和两个检查对齐后再启用。

## 验收

```sh
cargo test --locked
cargo build --locked
python3 tests/live.py --binary ./target/debug/lab-ldap-ha
```

只在测试环境安装 openssl、slapd 和 ldap-utils；也可传 `--root /path/to/extracted/debian/root` 使用解包的临时依赖。测试随机生成证书、密钥、端口和账号，在回环使用两个真实 slapd 进程，独立切断复制链路、模拟主库突然退出，结束时清除所有测试数据。Python 仅用于测试，发布镜像只运行 Rust、系统 OpenLDAP 和 stock ldapsearch。

参考：[OpenLDAP syncrepl](https://openldap.org/doc/admin26/replication.html)、[SSSD LDAP 配置手册](https://github.com/SSSD/sssd/blob/master/src/man/sssd-ldap.5.xml)。产品验收须分别记录 Rust 门禁、真实复制链路、临时 PAM 栈的 account 阶段、目标发行版的 SSSD/sshd 完整登录及 Docker 引擎启动，不能互相替代。
