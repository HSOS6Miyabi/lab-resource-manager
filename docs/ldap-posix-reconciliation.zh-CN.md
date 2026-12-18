# POSIX 补充组与 LDAP 的同步

## 默认行为与启用条件

门户中的权限组配置先写入 PostgreSQL。给某个组分配 POSIX GID 不会改变成员的主 GID。Linux 原生客户端仍按目标主机的授权计算补充组；LDAP 的 `posixGroup/memberUid` 是目录全局成员关系，不能当作某台机器的登录许可。LDAP 接入主机仍须独立启用本机登录授权与撤权检查。

默认不向 LDAP 写入。显式给门户配置 `LAB_IDENTITY_GROUP_SYNC_ENABLED=true`，并配置 `LAB_IDENTITY_SOCKET` 和 `LAB_IDENTITY_TOKEN_FILE` 后才处理 PostgreSQL 的队列。只经过 Unix 域套接字、原有门户令牌及内部路由 `POST /v1/group-sync`，不回退到 TCP，不跟随跳转。Identity 侧还需专用的组同步账号、密码文件和受限的 LDAP 组子树，部署说明见 Identity 配置。旧版或不可达的 Identity 不会被门户当成已同步。

LDAP 快照只包含本权限组范围内、未停用且未过 UTC 到期日的 LDAP 已开通/已导入成员。门户独有账号不会阻断其他成员撤权；该账号后续开通 LDAP 时排入新版本。系统保留账号自己的 UID、主 GID 和原有目录组。每次最多 1,000 名成员、65,536 字节 JSON；超过上限整组报错，不截取部分成员当成功。

## 事务与重试

- 用户状态、部门、到期日期、Linux UID、目录开通，组范围、成员和 GID 变更在各自数据库事务中更新同一条队列。回滚时不会产生远程任务。删除 GID 或删除组仍保留注销记录，发送 `gid_number:null,members:[]`。无需等待一次手动保存来撤销自然到期：按最早成员到期日的下一 UTC 日期重新评估。
- 发送前先持久化有序快照摘要；投递或回执失败而重启时，同一版本不能换成另一份成员数据。投递持有该组的队列行锁，相关新变更在投递结果明确或 20 秒请求时限后才可提交；不阻塞普通读取；其他管理变更仍可能等待既有的全局权限图锁。目录端也通过自己的版本记录拒绝旧版本。
- 只有收到 HTTP 200 和精确的 `{"ok":true,"ldap":"applied","group_id":…,"revision":…,"gid_number":…}` 并核对 ID、版本及 GID 才记为已同步。字段多、少、重复、类型或版本错误都不算成功。
- PostgreSQL `directory_group_jobs` 检查当前版本、最后确认版本、最近确认时间、尝试次数和错误分类。失败后限速重试，旧确认记录仍保留用于追溯，但不表示较新的变更已应用。撤权失败应排查 Identity 可用性和目录读回结果；LDAP 已有的旧权限不会因门户写队列就立即撤销。不要改写队列版本或删除注销记录来消警；这会破坏版本保护。
- 门户不把原始响应、令牌、成员清单写日志。状态分类：`unavailable`（传输/服务失败）、`directory_conflict`（目录所有权或身份冲突）、`unexpected_receipt`（回执未获确认）、`member_limit`（列表太大）。

## 可重复验收

`sh e2e/with-postgres.sh cargo test --locked --manifest-path backend/Cargo.toml real_pg_reconcile -- --ignored --nocapture`

真实隔离 PostgreSQL 验证事务回滚、不允许旧请求越过并发变更、部署重启后相同请求重试、目录已开通入组、禁用/跨作用域/时间到期/删除撤权、改 GID 与注销、过大拒绝及原主 GID 不变。该测试以注入的协议回执覆盖异常回执和并发发送；不等于已接真实 LDAP。部署验收必须另以启用事务和专用 ACL 的隔离目录测试读回，之后方能用于生产。

全局管理员编辑用户组时，可查看 LDAP 状态。管理面板区分未配置、待确认、已写入并读回、撤销完成与失败；不返回目录写凭据、队列摘要或底层错误。未启用同步时，数据库中的设置本身不是目录已经更新的证据。
