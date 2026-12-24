# OpenLDAP 主目录部署

主目录使用项目镜像内的 slapd 和 MDB。门户经 Unix socket 调用身份服务，身份服务通过校验了证书的 LDAPS 访问主目录。门户业务库、LDAP 和主机准入不需要随部署启动身份提供方。

## 部署文件

在受保护的目录中依次合并 compose.yaml、external-pg.compose.yaml、identity.compose.yaml 和 primary.compose.yaml，用 COMPOSE_FILE 固定顺序。外部业务 PostgreSQL 使用 SCRAM；主目录配置和证书放在 ldap，MDB 放在 data，目录服务容器 UID 为 10001。专用身份服务、数据和凭据仍分别保管。新部署不叠加旧 SSO 服务、不初始化独立的旧 SSO 数据库，也不启用旧客户端管理或同步定时任务。

配置 PUBLIC_ORIGIN、LAB_COOKIE_SECURE、LAB_HTTP_PORT、LAB_DIRECTORY_HOST、LAB_IDENTITY_BASE、LAB_IDENTITY_USERS_DN、LAB_IDENTITY_TARGET_URI 和 LAB_IDENTITY_MATERIAL。目录主机名须匹配证书，material/ca.pem 供身份服务验证目录证书。LDAP 主库内部默认监听宿主机回环 1636；对外门户使用 HTTPS，宿主接入继续走各自已核准的地址和凭据。

## 目录恢复

1. 将群晖目录的 schema 文件放入 backup/cn=schema，将目录数据库的 olcSuffix、olcRootDN、olcRootPW 和 olcAccess 以 LDIF 格式存入 backup/access.ldif。原始目录数据单独存放。配置和目录导出包含认证信息，须限制读取权限。
2. 在管理机上使用 Node.js 22 或更高版本，将 ldif.mjs 放在各工具所在目录。在部署目录执行 node synology_config.mjs 生成 ldap/slapd.conf。主目录使用专用访问控制规则。如外部身份提供方确需 LDAP 联邦，另配独立的受限只读查询账号；没有外部联邦时，不需要为旧 SSO 准备查询凭据。普通成员无权读取密码验证信息。群晖专用密码检查模块需要单独替代，启用改密前应先完成 LDAP 与 Samba 密码同步配置。
3. 使用 slaptest 检查配置，使用 slapadd -u 试读数据，停机后仅向空的 MDB 目录执行 slapadd。通过 slapcat 导出恢复后的目录。执行 node directory_import.mjs 源文件 恢复文件，按 DN 比较全部属性和多值集合。
4. 先在空门户中创建独立的本地管理员。将 directory_profiles.sql、directory_groups.sql 与 directory_import.mjs 放在同一目录，在比较命令中添加 `--apply-to-container pgsql --academic-policy .secrets/academic.json --preview`。核对结果后移除 `--preview` 执行导入。门户只导入至少有一名成员能匹配到门户账号的用户组，按原始 GID 记录组的对应关系。重复导入时跳过已创建的组。shadowExpire 表示失效首日，门户的 expires_on 表示最后有效日。
5. 用 docker compose config --quiet 校验配置，执行 docker compose up -d --wait，随后检查登录、主组和补充组。恢复期间只保留一个目录写入端。

## 成员资料

学籍配置文件使用 UTF-8 JSON。`department` 是上级部门名称，`labs` 是导师姓名数组，`default_lab` 指定未注明导师时的归属，`default_level` 可取 `graduate`、`undergraduate` 或 null，`exclude` 列出不分配课题组的系统账号和公用账号。未指定配置文件时只导入目录账号、组和原始资料。

导入时按 UID 和用户名匹配账号。优先使用明确填写的年份，其次使用学号的前四位。学号取自员工编号、备注或符合学号格式的学校邮箱。门户将硕士和博士统一列为研究生。原始姓名备注、单位、类别、联系方式和目录标识保存在 `directory_source_profiles` 中。门户已编辑的资料与导入结果冲突时，事务回滚。

共用地址仅供联系，绑定关系保存在 `directory_shared_contacts` 中。数据库限制该地址的使用范围，不能将它标记为已验证邮箱。多值邮箱保留在原始资料中。目录密码、密码历史和认证策略保存在 OpenLDAP。

## 独立维护与外部身份

需要目录编辑时，另加 directory-editor.compose.yaml。首次启用目录编辑，先拉取正式镜像，再运行 node directory_editor_config.mjs 生成配置。目录服务按已验部署配置通过 smbk5pwd 同步 Samba 密码，和网页登录使用的身份提供方无关。

发布成功后，从所在部署目录执行：

    docker compose pull api web identity directory
    docker compose up -d --no-build --pull never --wait

升级原有部署前先核所选 Compose 叠加文件，不要把旧 SSO 专用模板或定时任务加入新的配置组合。已有目录和门户数据库继续使用原有卷。

需要单点登录时，在“系统设置 → 身份”配置受信外部 OpenID Connect 提供方、精确回调，并将稳定主体绑定到本地用户；无此需求则继续使用本地登录。外部应用手工向自己的身份提供方登记，再按[应用接入](../docs/APPLICATION_CONSOLE.zh-CN.md)使用本门户的资源门禁。

已经上线的旧 SSO 不随本版本自动关闭、删除或卸载。先在“系统设置 → 身份”查看旧单点登录迁移状态，保留原服务直至归档、替代身份和应用验证均通过，且管理员获得明确可卸载提示。迁移期间保留本地应急管理员，核对真实登录、应用授予与撤权；看到已发现或已归档均不代表可以卸载。
