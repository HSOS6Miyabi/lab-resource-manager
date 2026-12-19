# OpenLDAP 主目录与单点登录

主目录使用项目镜像内的 slapd 和 MDB。门户经 Unix socket 调用身份服务，身份服务和 Keycloak 分别通过 LDAPS 访问主目录。现有 PostgreSQL 实例使用独立的 lab、lab_sso 数据库和同名业务范围内的专用角色 lab_app、lab_sso。

## 部署文件

在受保护的部署目录中依次合并 compose.yaml、external-pg.compose.yaml、identity.compose.yaml、primary.compose.yaml 和 broker.compose.yaml。使用 COMPOSE_FILE 保存顺序。外部 PostgreSQL 应当可从 Docker 主机网关访问，使用 SCRAM 认证。主目录配置和证书放在 ldap 目录，MDB 数据放在 data 目录。容器内运行目录服务的 UID 为 10001，Keycloak 的 UID 为 1000。备份、数据和密钥目录只对指定用户开放。

在 .env 中设置 PUBLIC_ORIGIN、LAB_COOKIE_SECURE、LAB_HTTP_PORT、LAB_DIRECTORY_HOST、LAB_IDENTITY_BASE、LAB_IDENTITY_USERS_DN、LAB_IDENTITY_TARGET_URI、LAB_IDENTITY_MATERIAL 和 LAB_SSO_ORIGIN。目录主机名应与内部证书匹配。material/ca.pem 供身份服务和 Keycloak 校验目录证书。LDAP 主库的内部监听端口默认为宿主机回环 1636。门户、目录和单点登录入口均由宿主机提供 TLS。Keycloak 的管理接口只在回环地址提供，外部入口通过 broker-proxy 转发 lab 域和静态资源。

## 目录恢复

1. 将群晖目录的 schema 文件放入 backup/cn=schema，将目录数据库的 olcSuffix、olcRootDN、olcRootPW 和 olcAccess 以 LDIF 格式存入 backup/access.ldif。原始目录数据单独存放。配置和目录导出包含认证信息，须限制读取权限。
2. 在部署目录执行 python3 synology_config.py 生成 ldap/slapd.conf。主目录使用专用访问控制规则。只读查询身份位于独立后缀，使用 .secrets/sso-reader 及对应的 sso-reader-verifier。普通成员无权读取密码验证信息。群晖专用密码检查模块需要单独替代，启用改密前应先完成 LDAP 与 Samba 密码同步配置。
3. 使用 slaptest 检查配置，使用 slapadd -u 试读数据，停机后仅向空的 MDB 目录执行 slapadd。通过 slapcat 导出恢复后的目录。执行 python3 directory_import.py 源文件 恢复文件，按 DN 比较全部属性和多值集合。
4. 先在空门户中创建独立的本地管理员。将 directory_profiles.sql、directory_groups.sql 与 directory_import.py 放在同一目录，在比较命令中添加 `--apply-to-container pgsql --academic-policy .secrets/academic.json --preview`。核对结果后移除 `--preview` 执行导入。门户只导入至少有一名成员能匹配到门户账号的用户组，按原始 GID 记录组的对应关系。重复导入时跳过已创建的组。shadowExpire 表示失效首日，门户的 expires_on 表示最后有效日。
5. 用 docker compose config --quiet 校验配置，执行 docker compose up -d --wait，随后检查登录、主组和补充组。恢复期间只保留一个目录写入端。

## 成员资料

学籍配置文件使用 UTF-8 JSON。`department` 是上级部门名称，`labs` 是导师姓名数组，`default_lab` 指定未注明导师时的归属，`default_level` 可取 `graduate`、`undergraduate` 或 null，`exclude` 列出不分配课题组的系统账号和公用账号。未指定配置文件时只导入目录账号、组和原始资料。

导入时按 UID 和用户名匹配账号。优先使用明确填写的年份，其次使用学号的前四位。学号取自员工编号、备注或符合学号格式的学校邮箱。门户将硕士和博士统一列为研究生。原始姓名备注、单位、类别、联系方式和目录标识保存在 `directory_source_profiles` 中。门户已编辑的资料与导入结果冲突时，事务回滚。

共用地址仅供联系，绑定关系保存在 `directory_shared_contacts` 中。数据库限制该地址的使用范围，不能将它标记为已验证邮箱。多值邮箱保留在原始资料中。目录密码、密码历史和认证策略保存在 OpenLDAP。

## 应用迁移

在部署目录运行 `python3 client_manager.py` 配置客户端管理凭据，再将 `console.compose.yaml` 和 `directory-editor.compose.yaml` 依次追加到 `COMPOSE_FILE`。首次启用目录编辑时，先拉取正式镜像，再运行 `python3 directory_editor_config.py` 生成 `ldap/editor.conf` 和专用凭据。目录服务通过 smbk5pwd 同步 Samba 密码。

GitHub Actions 在 main 分支更新后构建并测试 `kenvix/lab-resource-manager:latest`。发布成功后，在部署目录执行 `docker compose pull api web identity directory broker-proxy`，再执行 `docker compose up -d --no-build --pull never --wait`。第二条命令使用刚拉取的镜像。升级前备份目录和数据库，并保留上一个版本的镜像以便回滚。

管理员在“应用管理”中选择应用的“接入配置”，可查看导入时核对的协议、客户端 ID 或 SAML 实体 ID、回调、签发者和核对时间。OIDC 密钥由 Keycloak 保管，门户只记录核对结果。权限检查令牌由门户独立签发，用于应用服务端调用权限检查接口。

在部署目录加载环境变量，使用 .secrets/sso-admin 管理专用 Keycloak 域。backup/registrations.json 中每一项按顺序包含应用名、应用 ID、回调地址、应用配置对象、原始 app_domain 字符串。只导出 applicationInfo 的注册信息。执行 python3 synology_sso.py --sync --register 完成 LDAP 同步和应用注册，再执行 python3 broker_portal.py 建立门户客户端、账号关联和应用记录。用户通过 uidNumber 和原始登录名关联。应用访问权限由管理员单独分配。

lab-directory-check.timer 每五分钟检查一次门户账号状态。停用或到期的账号会在 Keycloak 中停用并注销会话。恢复账号时需单独确认启用状态。该任务使用本机管理接口，管理凭据轮换时需要同时更新 .secrets/sso-admin。新目录用户与组的导入独立执行。

切换应用时，核对客户端回调、OIDC 的 issuer 和 sub、SAML 的签名证书及 NameID。应用端完成身份关联后再切换原登录入口。保留旧服务和切换前备份，直至 LDAP、OIDC、SAML 及使用 Samba 的客户端均完成实际登录验证。
