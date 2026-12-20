# 已确认受管的旧 Keycloak：升级预检（候选）

本页适用于使用过本项目旧 Keycloak 部署叠加的实例。新安装不用设置旧发行者。预检、归档与替代登录/应用验收是三件事，任何一项未核实都保留旧服务。不因升级而停止旧服务、清理旧项目或删除卷，不使用 `--remove-orphans`。

## 1. 在替换 Compose 前保留旧发行者

先用原部署目录、原项目名和原 Compose 文件组合核对。以下是 e1 的 OpenLDAP 主目录示例；有其它叠加的实例保留原顺序。仅已启用旧应用管理叠加的实例才在旧命令的 `config` 前按原顺序追加 `-f console.compose.yaml`（如还用了目录编辑器也保留）；不要为检测新启用它。

```sh
docker compose -f compose.yaml -f external-pg.compose.yaml -f identity.compose.yaml -f primary.compose.yaml -f broker.compose.yaml config --quiet
```

用已核实的旧 Compose、旧受管服务记录和门户原 OIDC 配置对照完整的 HTTPS 发行者。e1 旧 broker 使用 `LAB_SSO_ORIGIN`；旧 console 才把它加上 `/realms/lab` 写成 API 的 `LAB_CLIENT_ISSUER`。未启用 console 时，旧安装可能只留下通用 OIDC/已导入应用记录；看到 `/realms/` 或 `not_detected` 不足以判断。来源没核实就不要猜，也不要卸载。

在**新部署文件副本**创建仅覆盖 API 环境的本地 `legacy-migration.override.yaml`，保留已核实的旧 issuer。在受保护的部署环境给 `LAB_LEGACY_KEYCLOAK_ISSUER` 赋值（例如格式 `https://old-sso.example.invalid/realms/lab`）。仅写到 `.env` 未必会传入容器；候选默认 Compose 未映射该变量。

```yaml
services:
  api:
    environment:
      LAB_LEGACY_KEYCLOAK_ISSUER: "${LAB_LEGACY_KEYCLOAK_ISSUER:?set confirmed legacy issuer}"
```

```sh
docker compose -f compose.yaml -f external-pg.compose.yaml -f identity.compose.yaml -f primary.compose.yaml -f legacy-migration.override.yaml config --quiet
```

新配置不叠加旧 broker 或 console 文件，但校验新配置不等于停旧服务，也不等于可以启动升级。保留仍需使用的目录叠加。若有经过核对的去密清单，可另外用只读挂载提供，`LAB_LEGACY_KEYCLOAK_METADATA_FILE` 指向 API 容器内的普通文件；首次演练宜先只设置 issuer，单独验证检测与归档。不要把旧凭据或全量 realm 导出放进新容器。

## 2. 去密清单与管理员预检

全局管理员在“系统设置 → 身份”查看状态，或读取 `GET /api/v1/admin/sso/legacy-migration`。单一有效来源、尚未归档且本地记录一致时，应为 `awaiting_inventory`；非管理员、读取失败、未检测或无可信清单时，不作卸载决定，也不开放替代入口跳过检查。

从原实例经授权导出后，在受保护处生成 `keycloak-admin-metadata-v1` 清单。只保留 `format`、`issuer`、`realm`、`users[].id` 与 `clients[].{id,clientId,protocol,redirectUris,acsUrl?,ownerTagSha256?}`。`ownerTagSha256` 仅在要核旧代建所有权时使用原 `lab.management.owner` 的 UTF-8 SHA-256，不传原值。保留所有客户端，包括门户、管理、基础设施与不认识的记录；不要为消除未匹配而省略条目，更不要改写回调假装相同。不要把密码、客户端密钥、令牌、哈希凭据、邮箱或原始导出放进清单、日志和工单。

有权限且材料可信时，以原清单提交 `POST /api/v1/admin/sso/legacy-migration/preflight`；核对返回计数和 `fingerprint` 后，才将同一清单作为 `snapshot`、连同该 `fingerprint` 交给 `POST /api/v1/admin/sso/legacy-migration/apply`。预检成功不是已归档，`data_verified=true` 也不是可卸载。重复 ID 或未匹配时向已有来源逐项复核，保留原服务。仅文件或指纹不一致可用正确原件重做预检；本地账户、角色或授权相对基线确实已有变更时会阻断，重试或重启不会对齐，也不要清空基线。

待替代的门户和应用使用受信新发行者，逐项核对稳定的 `issuer + sub` 与精确回调、真实登录、准入及撤权。客户端、门户或基础设施仍不匹配，或 SAML、OAuth、多个回调等尚不能实证时，继续保留旧服务。只有状态明确为 `removal_ready`（`data_verified` 和 `removal_ready` 为 true、清单与验证计数一致、无未匹配或阻断），以及目标环境实测无旧依赖，才进入管理员另行确认的卸载环节。

## 3. 合并前的 CI／升级验收（待执行）

- 配置：在隔离、非生产副本用合成值运行上面的旧版和新版两组 `config --quiet`；确认旧组合可读取原发行者设置，新组合仅给 API 映射旧标记且不声明旧 broker/console，默认新装不传旧标记。正式 CI 在新库上的打包及容器 smoke 不代替已用数据库升级。
- 用过的数据库：从旧版合成安装保留同一项目、库和卷，用**没有 console 标记但有真实旧关联**的正常配置升级演练。核对手工保留标记后进入 `awaiting_inventory`、旧服务仍在；全局管理员可查看，普通账号无权；缺清单、脏清单和未匹配项不出现卸载提示，不覆盖已归档记录。
- 兼容性：独立演练通用 OIDC 新发行者登录和会话、应用准入/撤权、LDAP 与 PAM。若只能验证预检/归档，记录为未验替代应用，不把现有语法检查、新装 smoke 或后台计数当作卸载依据。
