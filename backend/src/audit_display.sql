(
SELECT a.id, a.occurred_at,a.occurrences,a.first_occurred_at, a.actor_id, a.action, a.target, a.department_id,
       d.name AS department_name,host(a.source_ip) AS source_ip,login.service,a.client,
       person.real_name AS actor_name, person.username AS actor_username,
       coalesce(nullif(concat_ws(' ',person.real_name,person.username),''),
                CASE WHEN a.actor_id IS NULL THEN '未记录操作人' ELSE '账号 #' || a.actor_id END) AS actor_display,
       coalesce(event.label,'其他操作') AS action_label,
       CASE WHEN r.kind='application' THEN '应用' WHEN r.kind='server' THEN '服务器'
            ELSE coalesce(event.kind,'对象') END AS target_kind,
       CASE event.kind
         WHEN '账号' THEN nullif(concat_ws(' ',affected.real_name,affected.username),'')
         WHEN '资源' THEN r.name
         WHEN '申请' THEN app.snapshot->>'real_name'
         WHEN '课题组' THEN lab.name
         WHEN 'LDAP 用户组' THEN a.target
         WHEN '用户组' THEN grp.name
         WHEN '部门' THEN dep.name
         WHEN '邀请链接' THEN d.name
         WHEN 'IP 地址' THEN a.target
         WHEN '系统设置' THEN event.setting
         WHEN '服务' THEN CASE a.target WHEN 'smtp' THEN '邮件服务' WHEN 'ldap' THEN 'LDAP 目录' ELSE a.target END
       END AS target_name
FROM audit_history a
LEFT JOIN audit original ON original.id=a.id
LEFT JOIN resource_login_events login ON login.id=original.login_event_id
LEFT JOIN (VALUES
  ('settings.login_protection','更新登录防护策略','系统设置','登录防护'),
  ('settings.login_release','解除 IP 封禁','IP 地址',NULL),
  ('host.session.open','打开主机会话','资源',NULL),
  ('app.check.allowed','应用授权检查通过','资源',NULL),
  ('app.check.denied','应用授权检查被拒绝','资源',NULL),
  ('app.oidc.allowed','签发 OIDC 令牌','资源',NULL),
  ('app.oauth2.allowed','签发 OAuth2 令牌','资源',NULL),
  ('app.saml.allowed','签发 SAML 断言','资源',NULL),
  ('app.oidc.denied','拒绝 OIDC 登录','资源',NULL),
  ('app.oauth2.denied','拒绝 OAuth2 登录','资源',NULL),
  ('app.saml.denied','拒绝 SAML 登录','资源',NULL),
  ('auth.account_term_recovery','登录续期控制台','账号',NULL),
  ('api.key.created','创建个人 API 密钥','API 密钥',NULL),
  ('api.key.revoked','撤销个人 API 密钥','API 密钥',NULL),
  ('api.key.used','使用个人 API 密钥','API 密钥',NULL),
  ('auth.login','使用密码登录','账号',NULL),
  ('auth.passkey.login','使用通行密钥登录','账号',NULL),
  ('auth.passkey.register','添加通行密钥','账号',NULL),
  ('auth.passkey.rename','重命名通行密钥','通行密钥',NULL),
  ('auth.passkey.delete','删除通行密钥','通行密钥',NULL),
  ('host.token_registered','登记主机接入令牌','资源',NULL),
  ('sso.application.granted','授予应用访问权限','资源',NULL),
  ('pilot.grant','授予试用权限','资源',NULL),
  ('pilot.revoke','撤销试用权限','资源',NULL),
  ('auth.password_changed','修改密码','账号',NULL),
  ('setup.completed','完成系统初始化','账号',NULL),
  ('profile.updated','修改个人资料','账号',NULL),
  ('sso.login','通过单点登录进入系统','账号',NULL),
  ('directory.password_changed','修改目录密码','账号',NULL),
  ('directory.password_recovery.applied','重置目录密码','账号',NULL),
  ('directory.password_recovery.unconfirmed','目录密码重置结果待确认','账号',NULL),
  ('user.created','创建账号','账号',NULL),
  ('user.updated','编辑账号','账号',NULL),
  ('user.avatar_updated','修改用户头像','账号',NULL),
  ('user.deleted','删除账号','账号',NULL),
  ('user.grants_updated','调整用户权限','账号',NULL),
  ('lab.admin.assigned','授予课题组管理员权限','账号',NULL),
  ('lab.admin.revoked','撤销课题组管理员权限','账号',NULL),
  ('application.submitted','提交账号申请','申请',NULL),
  ('renewal.submitted','提交延期申请','申请',NULL),
  ('application.approved','批准申请','申请',NULL),
  ('application.rejected','拒绝申请','申请',NULL),
  ('invitation.created','创建邀请链接','邀请链接',NULL),
  ('invitation.revoked','撤销邀请链接','邀请链接',NULL),
  ('resource.created','创建资源','资源',NULL),
  ('resource.updated','编辑资源','资源',NULL),
  ('resource.deleted','删除资源','资源',NULL),
  ('host.token_rotated','更换主机接入令牌','资源',NULL),
  ('host.pam.allowed','主机认证通过','资源',NULL),
  ('host.pam.denied','主机认证被拒绝','资源',NULL),
  ('sso.app.gate.rotated','更换权限检查令牌','资源',NULL),
  ('sso.app.registration.exported','导出客户端配置','资源',NULL),
  ('sso.client.created','创建登录客户端','资源',NULL),
  ('sso.client.updated','修改应用接入配置','资源',NULL),
  ('sso.client.secret.read','读取客户端密钥','资源',NULL),
  ('sso.config.updated','修改单点登录配置','系统设置','身份提供方'),
  ('sso.link.created','绑定单点登录身份','身份绑定',NULL),
  ('sso.link.removed','解除单点登录绑定','身份绑定',NULL),
  ('user.directory.updated','编辑目录属性或 SSH 公钥','账号',NULL),
  ('user.password.reset','重置密码','账号',NULL),
  ('user.password_policy_updated','修改密码策略','账号',NULL),
  ('directory.group.updated','编辑目录组属性','LDAP 用户组',NULL),
  ('group.created','创建用户组','用户组',NULL),
  ('group.updated','编辑用户组','用户组',NULL),
  ('group.deleted','删除用户组','用户组',NULL),
  ('department.created','创建部门','部门',NULL),
  ('department.updated','编辑部门','部门',NULL),
  ('department.deleted','删除部门','部门',NULL),
  ('lab.created','创建课题组','课题组',NULL),
  ('lab.updated','编辑课题组','课题组',NULL),
  ('user.email_verified','确认邮箱已验证','账号',NULL),
  ('user.email_unverified','取消邮箱验证','账号',NULL),
  ('lab.deleted','删除课题组','课题组',NULL),
  ('settings.home_updated','修改默认主目录','系统设置','主目录模板'),
  ('settings.avatar_policy_updated','修改头像策略','系统设置','头像策略'),
  ('settings.shell_updated','修改默认登录终端','系统设置','登录 Shell'),
  ('settings.password_policy_updated','修改密码策略','系统设置','密码有效期'),
  ('system.samba_sid.updated','修改 Samba 域标识','系统设置','Samba SID'),
  ('system.resource_login_retention.updated','修改登录日志保留期限','系统设置','资源登录日志'),
  ('service.setting.changed','修改服务配置','服务',NULL),
  ('service.test','测试服务连接','服务',NULL),
  ('notification.retry','重试发送通知','通知',NULL),
  ('attachment.create','上传附件','附件',NULL),
  ('attachment.delete','删除附件','附件',NULL),
  ('ssh_key.added','添加 SSH 公钥','SSH 公钥',NULL),
  ('ssh_key.deleted','删除 SSH 公钥','SSH 公钥',NULL),
  ('directory.preflight','检查目录迁移条件','目录来源',NULL),
  ('directory.apply.started','开始迁移目录','迁移计划',NULL),
  ('directory.applied','完成目录迁移','迁移计划',NULL),
  ('directory.apply.needs_review','目录迁移待复核','迁移计划',NULL)
) AS event(code,label,kind,setting) ON event.code=a.action
CROSS JOIN LATERAL (SELECT CASE WHEN a.target ~ '^[0-9]{1,18}$' THEN a.target::bigint END AS ref) n
LEFT JOIN departments d ON d.id=a.department_id
LEFT JOIN users person ON person.id=a.actor_id AND (GLOBAL_SCOPE OR person.department_id=a.department_id)
LEFT JOIN users affected ON event.kind='账号' AND affected.id=n.ref AND (GLOBAL_SCOPE OR affected.department_id=a.department_id)
LEFT JOIN resources r ON event.kind='资源' AND r.id=n.ref AND (GLOBAL_SCOPE OR EXISTS (
    SELECT 1 FROM resource_departments rd WHERE rd.resource_id=r.id AND rd.department_id=a.department_id))
LEFT JOIN applications app ON event.kind='申请' AND app.id=n.ref AND (GLOBAL_SCOPE OR app.department_id=a.department_id)
LEFT JOIN labs lab ON event.kind='课题组' AND lab.id=n.ref AND (GLOBAL_SCOPE OR lab.department_id=a.department_id)
LEFT JOIN resource_groups grp ON event.kind='用户组' AND grp.id=n.ref AND (GLOBAL_SCOPE OR grp.department_id=a.department_id)
LEFT JOIN departments dep ON event.kind='部门' AND dep.id=n.ref AND (GLOBAL_SCOPE OR dep.id=a.department_id)
)
