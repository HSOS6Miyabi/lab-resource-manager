# 实验室资源控制面 HTTP 契约

路径前缀 `/api/v1`。除文件内容外均请求 JSON；带 Cookie 的浏览器客户端须同源，写操作带 `Content-Type: application/json`。成功对象直接返回；错误为 `{"error":{"code":"...","message":"..."}}`。浏览器凭据只用 HttpOnly、SameSite=Strict 会话 Cookie；正式部署启用 HTTPS/Secure；纯 HTTP 仅限本地开发。

## 到期续期与目录密码

账户有效期按 UTC 日期计算，到期日当天仍有效。超过到期日后，登录页的账户到期续期入口可验证原密码。符合条件的本地账户也可使用已登记的通行密钥。停用、删除或身份验证失败的账户无法进入续期页面。

- `POST /account-term/login` 接收 `username` 和 `password`，成功后签发独立的 15 分钟续期 Cookie。
- `GET /account-term/status` 读取本人的到期日期和账户状态。`POST /account-term/renew` 接收 `expires_on` 和 `reason`，个人信息由服务器读取。`POST /account-term/logout` 结束续期会话。
- GET /account-term/renewals 只读本人最近 20 条续期申请（按编号倒序），返回 pending 和 items。pending 表示任意本人待审批续期记录，不限于这 20 条；每项仅有字符串编号、状态、提交/处理时间、申请与核准期限及对应的 *_term_recorded 标记（标记为真且期限为 null 表示明确不限期；标记为假表示未记录）。不含申请快照、理由、其他账号，也不签发普通登录会话。使用相同续期 Cookie 与当前状态校验。
- 续期 Cookie 不能用于常规会话、资源查询、应用登录或账户管理。审批通过后须重新登录。账户状态、身份凭据或期限发生变化后，旧续期会话失效。
- 目录确认密码正确且要求修改时，登录接口返回 HTTP 403 和 `directory_password_change_required`。`POST /auth/directory-reset` 接收 `username`、`current_password`、`new_password`，从到期续期入口提交时另传 `term_recovery=true`。改密成功后需使用新密码重新登录。若目录拒绝过期密码且未提供宽限登录，需请管理员重置密码。

## 个人 API 密钥

在个人设置中创建和撤销密钥。浏览器通过 `GET /me/api-keys` 查看清单，通过 `POST /me/api-keys` 创建，通过 `DELETE /me/api-keys/{id}` 撤销。创建请求示例为 `{"name":"个人工作台","days":30,"scopes":["resources"]}`。有效期为 1 至 90 天，每人最多同时使用 20 个密钥。创建时仅返回一次明文。

客户端发送 `Authorization: Bearer <个人密钥>`。从 `GET /openapi.json` 获取接口定义。MCP 客户端向 `POST /mcp` 发送 JSON-RPC 请求，使用 `initialize`、`tools/list` 和 `tools/call`。每项工具也可通过 `POST /automation/{工具名}` 直接调用。

| 工具 | 用途 | 参数 |
| --- | --- | --- |
| `resources` | 查看本人可用的服务器和应用 | `page`、`page_size`、`q` |
| `applications` | 查看本人管理范围内的申请 | `page`、`page_size`、`q` |
| `approve` | 批准申请 | `id` 和审批参数，新账户需填写用户名与初始密码 |
| `reject` | 拒绝申请 | `id`、`reason` |

普通成员只能选择 `resources`。服务端每次复查密钥所属站点、账户状态、密码策略、权限和管理范围。角色或所属部门、课题组变化后需重新创建密钥。审计记录包含密钥编号和操作名称。

## 启用
- `GET /setup` → `{initialized}`；`POST /setup` → `{bootstrap_token,username,password,email,real_name}` 输入，仅允许一次；部署时通过只读文件提供随机初始化令牌（至少 32 字节）。`POST /auth/login` 接收 username/password，返回本人资料；为兼容客户端，username 字段可填写用户名或非共享邮箱（邮箱不区分大小写，用户名保持原拼写）。登录时无需预先验证邮箱，找回密码仍需已验证的邮箱；登录失败不会说明邮箱是否存在；`POST /auth/logout` 立即作废会话。
- `POST /auth/login` 和 `POST /auth/passkey/verify` 接受可选布尔字段 `remember_me`。默认会话有效期为 12 小时，设为 `true` 后为 30 天。有效期从登录时起算。续期专用会话仍为 15 分钟。
- `GET /healthz` 在前缀外，实际检查 PostgreSQL；PG 不可用时不报 ready。
- 运行可配置 DATABASE_URL、BIND_ADDR、PUBLIC_ORIGIN、LAB_COOKIE_SECURE、LAB_BOOTSTRAP_TOKEN_FILE、LAB_MASTER_KEY_FILE（32 字节随机主密钥或 64 个十六进制字符）、LAB_STORAGE_ROOT。程序不打印密码或 session token。存储、SMTP、通知、Shell 为运行时网页设置；连接库的底层地址/密钥由部署环境引入。

## 申请
- 申请人使用有效邀请调用 `POST /applications`，提交 `invite_token`、`real_name`、`email`、`lab_id`、`student_level`、`expires_on` 和 `reason`。类别可选本科生（`undergraduate`）、研究生（`graduate`）、教师（`teacher`）、外包人员（`contractor`）或其他（`other`）。账号截止日期采用 YYYY-MM-DD 格式，不得早于当天。填入 JSON `null` 表示不限期。可选字段包括文本学号 `student_number` 和四位入学年份 `enrollment_year`。同一邮箱已有待审申请时，系统不重复创建申请，也不向提交人披露已有申请。
- `POST /me/renewals` 同字段，必须已登录；关联会话用户；`GET /me/applications` 仅本人历史，快照记录提交当时申请和课题组名称。续期批准延长现有账号；不替换密码或新建账号；申请中邮箱若编辑保留在快照，不绕过个人邮箱验证覆盖现邮箱。
- `GET /admin/applications` 管理员列表；`GET /admin/applications/:id/defaults` 对首次申请返回小写拼音 username/12 位密码（可编辑，包含四种字符）不写日志。 `POST /admin/applications/:id/approve` 新账号：username,password,resource_ids,group_ids，返回 id,user_id,status,mail_status；续期可空对象，可明确更改授权。未提供授权字段意味着保留，不等于空授权。两类审批均可显式传 expires_on（日期或 null）替代本次请求，省略则按申请值；提交本身不改变现有账号。两个日期间续期须延长；管理员亦可在用户编辑页直接调整期限。 `POST .../:id/reject` 接收 reason。
- 申请快照有 PG 数据库更新保护；新批准记录另存 decision_term.expires_on，不覆盖申请原值；旧批准记录没有 decision_term 时实际期限取原申请值。审批和成员授权同一事务；首次密码经内存交给批准邮件服务；待邮箱确认时是否短期加密暂存见 services 交付说明，不写入用户表或日志。邮件状态与开通分开显示。

## 用户和权限
- `GET /me` 本人资料；`PATCH /me` 仅 real_name、shell；shell:null 使用管理员的默认值。 `GET /me/options` 返回允许使用的 shells、default_shell。 `POST /me/password` 需要 current_password、new_password；本地密码采用 Argon2id，变更撤掉所有会话。
- `GET/POST /me/ssh-keys` 仅个人单行 OpenSSH 公钥（label/public_key）；`DELETE /me/ssh-keys/:id` 仅本人。拒绝私钥、任意 command= 前缀。
- `GET /me/resources` 仅返回本人直接或用户组授权的活动服务器/应用；除管理员外没有完整资源目录。
- `GET/POST /admin/users`，`GET/PATCH/DELETE /admin/users/:id`；创建需 username,password,email,real_name；邮箱在所有未删除账号之间全局唯一，不区分大小写、不按部门划分；停用仍保留，软删除后可重新验证使用。管理员 PATCH 设置 role/state、姓名邮箱、shell、expires_on、lab_id、student_level、student_number 或 enrollment_year（可选字段缺省保持，显式 null 清除）；DELETE 停用标记并撤权，保留历史。不能降权、停用或删除当前管理员。
- `PUT /admin/users/:id/grants` 输入 group_ids, resource_ids，多选授权。 `GET/POST /admin/groups`，`PATCH/DELETE /admin/groups/:id`；`PUT /admin/groups/:id/grants` 输入 user_ids、resource_ids。新建/修改可同时传 `department_ids: [id, ...]`（旧客户端可用单数 `department_id`）、权限列表和 `posix_gid`。返回列表提供部门编号和名称数组、POSIX GID（可空）；兼容的 department_id 只在组属于单个部门时返回部门编号。授权集合为直接和组授权的并集。被禁用或到期用户即使仍在组中也无法取得本人会话/主机授权。
- `GET/POST /admin/labs`，`PATCH/DELETE /admin/labs/:id`，删除仅下线申请选项，不破坏历史。 `GET/POST /admin/resources`，`PATCH/DELETE /admin/resources/:id`；name,kind(server|application),description,instructions,url,active。
- `GET/PATCH /admin/settings` 设置 shells、default_shell。 `GET /admin/audit` 仅管理员只读，默认不含邮件正文、密码、token 或私钥。
- `POST /admin/resources/:id/host-token` 生成或确认后更换单机专属随机身份（只回传一次）；`GET /host/grants` 使用 Authorization: Bearer，返回本机 resource_id、60 秒有效期限、获授权用户 username/uid_number/gid_number/home_directory/shell/ssh_public_keys。生产仅通过 TLS。返回 allowlist 不等同于主机已经落实授权；实际 SSH/Windows 会话由主机组件单独接受测试。
- 全局管理员可 GET `/admin/resources/:id/host-token`（服务器），回应 `{active,name,configured,version}`；GET `/admin/sso/apps/:id/status`（应用）保留 `gate_issued` 等既有状态，并增加 `active,name,version`。不返回令牌或摘要；首次未签发时版本为 null，签发后的版本是仅用于并发确认的非秘密标签。
- POST `/admin/resources/:id/host-token` 或 `/admin/sso/apps/:id/gate-token` 首次仍可提交空正文或 `{}`。**更换会让旧令牌立即对新请求失效，可能中断访问**；先读当前状态，然后提交 `{"confirm_name":"当前资源完整名称","expected_version":"状态中的版本"}`。名称缺失或不匹配返回 409 `resource_token_confirmation_required`，快照已变化或版本不匹配返回 409 `resource_token_state_changed`；这些失败不会更换令牌。历史自动化不得再以空正文执行已配置轮换。仅活跃的正确类型资源可签发；明文只在成功响应中显示一次（`Cache-Control: no-store`），仅保存摘要。

## 列表
上述域数据 GET 列表支持 `page`、`page_size=1..500`、`sort`、`order=asc|desc`、`q` 及任意组合 `filter.<field>`，结果 `{items,total,page,page_size}`。每个列表字段白名单；非白名单字段 422。筛选参数绑定，稳定以 id 破除同值排序。实名、用户名、邮箱、资源名称等文本字段不区分大小写包含；其他字段精确匹配。应用快照可筛学号和入学年份，顺序不合并重复项。

## 外部组件
- 目录 `POST /admin/directory/preflight` 仅接收部署管理员预设来源 ID，返回安全的计数/冲突和临时 plan_id；`POST /admin/directory/apply` 以原管理员的一次性未过期 plan_id 执行。私有 Unix socket 内部 bearer + LDAPS；HTTP 不接收文件路径、目录 URL、LDAP 密码哈希。非确认远端成功的操作不得声称已导入或自动重试。导入不把来源组提升为应用管理员。
- 服务路由由 lab-services 提供，详见 services 组件：SMTP/通知与存储、本人 AVIF 头像、私有资源附件、邮箱修改/验证、忘记及重置密码。 `GET /public/mail-capabilities` 供未登录页面按实际配置显示。
- 联邦身份由独立 sso 组件接入；不能把尚未跑过的 provider/主机组件标作生产通过。

## 本地合成验收
以专用临时数据库运行：`e2e/with-postgres.sh python3 backend/tests/core_e2e.py /absolute/path/to/lab-resource-manager`。该脚本新建一次性管理和成员账号，在独立进程内实际 HTTP 请求，验证数据库事务、不可见资源、同名处理、授权/撤权、审批/续期快照、前导零与字母学号、组合过滤、审计、改密和会话失效。



### 目录认证与资料同步
- 已迁入或已由目录管理的账号只走私有 Unix socket → LDAPS 验证；改密请求成功后撤销门户会话且不落门户本地密码哈希。邮箱找回只有单独的恢复令牌及最小权限 LDAP 写入身份配置妥当时才启用。恢复必须成功修改目录并以新密码读回确认，不会偷偷只改门户密码。
- 新账号向可选目录网关提交单次开通，成功后使用原用户名、已分配 UID/GID。失败显示 pending，下一次合适的身份验证可重试；SMB/RDP 未实测时只显示 unverified。
- 管理目录的 Shell 和 SSH 公钥修改生成限速、可重试的资料同步任务；私有网关核实同一用户名和 UID，拿上一次可信观察值核对后才更新。遇到目录侧被改过、缺少原钥清单或不支持的导入 key 格式时，停在 needs_review 而不覆盖。不会上传或收集 SSH 私钥。
- 列表和本人资料中，directory_profile_sync 显示本地变化传播情况；仅 applied 表示经过实际回读。邮件发信结果、目录开通、用户组授权、受管主机同步和真正 OS 登录是不同的验收项。


## 部门、邀请与管理权限（优先于上文通用管理描述）

- 用户/课题组/授权组是不同实体。账户表使用一个部门列：普通成员或部门管理员时是实际归属；全局管理员时仅是默认界面筛选。成员最多一个部门，部门管理员必须有部门；全局管理员没有“实际归属”。API 对全局管理员返回 `department_id:null,preferred_department_id:<可空显示偏好>`。所有鉴权以实际归属和角色为准，没有将无部门视为全局的路径。
- 全局管理员 `PATCH /me/preferences {preferred_department_id:<id|null>}` 只改本人默认显示，可继续查看所有部门。升为全局管理员或从全局降级均不继承原值作为新的实际归属或显示偏好。全局转部门管理员需显式选择目标部门。
- `GET/POST /admin/departments`、`PATCH/DELETE /admin/departments/:id` 仅全局管理员可操作。与成员/资源等数据仍有关联时拒绝删除。不能通过用户资料编辑或新申请/续期变更所属部门。
- 仅全局管理员可转移已有成员的所属部门。转移中撤销旧的直接授权、用户组成员关系及门户会话，不自动授予新部资源。旧首申/延期记录仍属于提交时的部门；历史快照不随账号转移而改写。
- 本部门普通用户、申请、课题组、权限组、组成员和可发放资源授权可由部门管理员操作；其他部门按记录不存在或无权限处理。不能读全局审计、跨部门账号/申请/关联；本部门审计按事件发生时的部门归档。全局设置、部门定义、认证接入、资源定义和主机凭证均不给部门管理员。
- 两类资源均由全局管理员创建、修改、删除、分配或撤回。使用 `department_ids:[...]` 表达零到多个部门；只分配给部门不等于成员个人已获授权。部门管理员可查看本部门资源池，并为本部门普通成员或权限组授权。共享资源不能由任何部门管理员改元数据。撤掉 A 部门的关联只撤销源自 A 的相应授权；B 的独立授权保持。重新给 A 分配资源不会复活旧授权。
- 未分配部门的资源仅由全局管理员管理；可以直接授予无部门普通成员。新权限组至少选择一个部门，已有历史无部门组保留但不能扩权。跨部门组只有全局管理员可管理、分配；组员必须实际属于其中一个部门，所授权资源须同时分配给该组的每个部门。变更组或资源的部门时，立即撤销不再符合条件的组内授权和成员关系；其他独立授权保留，重新关联不会恢复已撤销授权。 新课题组也必须指定且仅指定一个部门；部门管理员省略 department_id 即由服务端绑定本部门，历史无部门课题组不参与新增分配。
- 调用 `POST /admin/invitations` 生成可重复使用的邀请链接。全局管理员指定 `department_id`，部门管理员默认使用本部门。有效期默认为 7 天。传入正整数 `valid_days` 指定天数，或单独传入 `"permanent": true` 创建永久链接。响应包含 `id`、`token`、`url`、`department_id`、`department_name` 和 `expires_at`。永久链接的 `expires_at` 为 `null`。调用 `DELETE /admin/invitations/:id` 后链接立即失效。邀请有效期和申请的账号使用期限分别设置。
- 未登录访问邀请链接后，前端 `POST /public/invitations/resolve {token}` 获取确定的部门和该部门有效课题组选项。申请必须带匹配的 `invite_token`，不允许提交部门参数、不能改选其他部门的课题组；没有链接的直接提交拒绝。登录成员续期是另一个入口，无需邀请，`GET /me/labs` 仅返回本部门启用的课题组；无部门成员可传 `lab_id: null` 提交延期，任何具体课题组 ID 都不允许。
- 用户名全局唯一且大小写不冲突；不同部门的同名申请依次建议 `litiansuo`、`litiansuo2`、`litiansuo3`。并发抢占同一用户名只会有一个成功，其余返回 `409 username_taken`，不会告诉申请方已有账号属于谁。
- `filter.department_id=<id|unassigned>` 可用于用户、组、课题组、资源等列表；对多部门资源和权限组表示集合包含；`filter.department_ids=1,2` 筛资源匹配全部、筛用户匹配任一实际部门；权限组的 `posix_gid` 支持排序及数字匹配；用户列表可用 `filter.department_id=global_admin` 查询所有全局管理员，`unassigned` 仅列出未分配部门的非全局管理员。部门的 `display_order` 取值为 0 至 999999，默认为 100。列表按该值升序、编号降序排列。Users/Groups/Labs/Applications/Invitations 可按 `department_name` 过滤与排序。没有可见范围的数据不会因为过滤条件变大而显示。

### Linux 家目录、主机清单与 PAM（可选）
- 全局管理员在 `GET/PATCH /admin/settings` 中编辑 `linux_home_template`。可为每个服务器资源的独立同名属性指定例外；应用资源不允许该字段。传 `null` 清除。可输入 `/srv/lab`、`/srv/lab/%u` 或 `/srv/lab/{username}`，写入时统一为最后一种写法；仅受限绝对根、末尾单一用户名占位，拒绝系统目录、遍历和其他占位符。
- 服务器例外 > 全局值 > 目录的已有家目录 > `/home/<username>`。`GET /host/grants` 的顶层 `home_policy` 为合成的服务器/全局模板或 null；每条账号明确返回 `home_directory`、`directory_home`、`home_source`（server/global/directory/default）、`uid_number`、`gid_number`、`shell`、`ssh_public_keys` 及 `unix_groups: [{name,gid_number}]`。Unix 组来自导入的目录、私有 POSIX 主组 `lab-u-<gid>` 或显式配置 POSIX GID 的权限组。仅全局管理员可设置 `posix_gid`（1000–4294967294，排除 65534；传 null 清除），服务端检查已有主组、目录组与其他权限组的冲突；稳定名称为 `lab-g-<group_id>`。仅当权限组授权了该主机时，合格成员的清单才带其补充 GID；原 GID 不变。部署人员需确保选定 GID 未被各主机本机组占用，并避免重新复用仍有文件 ACL 的 GID。不补造迁移账号缺失的组。清单附数字 `credential_epoch` 供已授权主机判定先前凭据状态是否过时。只返回该服务器当前获授权且仍有效的成员。变更路径**不会搬迁或删除数据**，既有 LDAP 家目录保留；NSS/SSSD 和 PAM 会话初始化在主机上共同落实。
- 主机接口与门户共用 API 路由和 HTTPS 入口。仅向可信网关开放内部 API，网关负责终止 TLS 并设置站点前缀。PAM 请求须通过已配置的 HTTPS 站点访问，且不得携带浏览器 Origin。
- 主机专用路由：`POST /api/v1/host/pam/auth` JSON `{username,uid_number,gid_number,password}`，`POST /api/v1/host/pam/account` 不带 password。Authorization 都用注册后只显示一次的本机资源 Bearer。通过 `GET /api/v1/host/grants` 读取授权名单。账号检查成功仅返回 `{"ok":true}`；密码验证成功还包含数字 `user_id`、`resource_id` 和 `credential_epoch`，不创建会话、不返回密钥；同一 401 响应覆盖无授权、未知、UID/GID 不符、停用、过期、密码错误、token 无效。限流返回 429；需要目录但未配置/不可用时 503 且拒绝进入，无 PostgreSQL 密码回退。重复检查授权、账号版本和主机密钥，网络慢时撤权仍生效。仅记录结果和数字标识，不记录请求体或凭据。每次新的登录/账号检查生效，不声称会终止已存在的 OS 会话。

### 一个实例，多个域名或 URL 子路径

`PUBLIC_ORIGIN` 是主入口的浏览器源（协议、域名及必要的非默认端口，不含路径）；`PUBLIC_BASE_PATH` 是主入口的可选前缀（根可写 `/` 或留空）。`PUBLIC_SITES` 是附加入口 JSON 数组，元素为 `{"origin":"https://b.example.test","base_path":"/"}`，最多 15 个附加入口，全部共享 PostgreSQL 和账户、资源、审批。示例：

```env
PUBLIC_ORIGIN=https://a.example.test
PUBLIC_BASE_PATH=/lab
PUBLIC_SITES=[{"origin":"https://b.example.test","base_path":"/"}]
LAB_COOKIE_SECURE=true
```

- 可信网关按真实访问的域名和路径匹配后，剥去前缀再转发后端，并覆盖 `Host` 为配置中的外部 authority、覆盖 `X-Lab-Public-Base-Path` 为规范 `/lab` 或根 `/`。不要直接暴露后端端口，也不要透传用户发来的入站标记。这些配置不是从 `Forwarded` 或任意 `X-Forwarded-*` 请求头解析的。网关必须先校验主机名及路径；错误组合或者多个标记在 API 返回 421。仅当单入口且在根时兼容省略标记。健康检查 `/healthz` 不需要门户标记。
- 所有门户写请求，如有浏览器 `Origin`，须和已匹配入口完全相同。每个入口独立设置 host-only Cookie，Cookie 路径和清除路径相同。不同非根前缀使用不同 Cookie 名；数据库会话另绑定入口身份，修改 Cookie 名复制会话也不能跨入口。旧版无入口会话仅在单入口根模式保持读取兼容；多入口或子路径上线后需重新登录。通过 HTTPS 的入口强制发 Secure Cookie；开发用 HTTP 必须单独设置 `LAB_COOKIE_SECURE=false`。
- 邀请链接用创建请求的有效入口，如在 B 站生成就链接到 B。出站 SMTP 邮件的登录、验证和重置链接统一用主入口（含前缀），与触发请求的域名无关。OIDC 为每个入口注册独立回调，详见 SSO 管理配置。主机 API 沿用站点路径前缀，凭主机令牌鉴权。

## 资源登录记录
- `GET /me/resource-login-logs` 只显示本人。 `GET /admin/resource-login-logs` 仅全局、部门和课题组管理员可访问：全局管理员可看全部；其余范围绑定真实部门／课题组，而非显示偏好。用户须在事件时和查询时均处于可见范围，资源须在该部门连续关联。对转移前后范围无法可靠判断的延迟回执，仅全局管理员和本人可看；未知主体的失败记录仅全局可看。
- 列表返回 `{items,total,page,page_size}`。字段：`id,occurred_at,user_id,username,resource_id,resource_name,resource_kind,source,kind,result,service,source_ip`。支持按这些字段排序，默认 `occurred_at desc`，相同时 id 降序；`page_size` 上限 200。`filter.from`／`filter.to` 为 RFC3339 时间，含边界；其他字段除 `occurred_at` 支持相应 `filter.<字段>`，用户名和资源名为不区分大小写包含，IP 按地址精确匹配。 `q` 可同时搜索用户名和资源名称，组合条件按 AND 叠加。
- 门户 HTTPS 入口的 `POST /api/v1/host/pam/login-events` 接受经主机认证证实打开的本地 Linux 会话。请求提交 `event_id,username,uid_number,gid_number,service,occurred_at,source_ip?`。`event_id` 是 32 个小写十六进制字符或标准带连字符 UUID 格式，可重复提交同一事件；`service` 须为 1–48 位 ASCII 字母、数字、连字符、下划线或点（例如 `sshd`、`sshd-lab`、`login`；不允许主机提交内部保留名 `pam`／`sso_gate`）。事件时间最多落后 24 小时、超前 60 秒；可选 IP 必须是 IPv4/IPv6。返回 `{ok:true,duplicate:boolean}`，无 Cookie。普通网站入口不可用。根据本机 Bearer 推导资源，用户名+UID+GID 必须对应实际账号；主机回执不等于授权，不补授已撤销的权限。源 IP 是可信主机报告值，允许未知，不使用 HTTP 代理头替代。
- 成功打开的 PAM 会话记录为 `pam/session/success`；口令和账号检查分别记录为 `pam/authentication`、`pam/authorization` 的 `allowed/denied`，应用接入检查记录为 `sso_gate/authorization/allowed|denied`，不冒充第三方应用或 Windows 已登录。口令、令牌、未知用户名原文、OAuth subject 和原始请求内容均不入表。验证记录异步按容量写入，不把日志失败变成认证失败。
- `GET/PUT /admin/settings/resource-login-retention` 仅全局管理员可操作；请求 `{days:90}`，1–3650 天，默认 90；响应同时提供 `days` 和 `retention_days`（兼容）。后台分批自动清除过期资源登录记录和旧版两类 PAM 审计记录，不清除其他审计。没有手工删除入口。
