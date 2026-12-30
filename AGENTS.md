# AGENTS.md — 实验室资源管理系统

## 维护入口

- [维护交接与用户需求台账](docs/MAINTENANCE_HANDOFF.zh-CN.md)：用户决策、修复历史、实际证据、当前版本与待办。每次需求、代码、验收、部署或交接状态变化，同步更新该详细台账及本 AGENTS.md 速查。
- [实施台账](docs/IMPLEMENTATION_STATUS.zh-CN.md) · [系统设计](docs/SYSTEM_DESIGN.zh-CN.md) · [运维决策](docs/OPERATIONS-DECISIONS.zh-CN.md) · [验收标准](requirements-and-acceptance.zh-CN.md)
- [API 与后端](backend/API.md) · [前端](frontend/README.md) · [端到端测试](e2e/README.zh-CN.md) · [部署](deploy/README.zh-CN.md)
- [课题组管理范围](docs/LAB_ADMIN_SCOPE.zh-CN.md) · [部门归属](docs/LAB_DEPARTMENT_SCOPE.zh-CN.md) · [头像策略](docs/AVATAR_POLICY.zh-CN.md) · [邀请链接预填](docs/INVITATION_PREFILL.zh-CN.md)
- [身份与主机接入](identity/README.zh-CN.md) · [应用接入](docs/APPLICATION_CONSOLE.zh-CN.md) · [公开入口](docs/PUBLIC_ENTRANCES.zh-CN.md)

## 速查：需求及验收口径

- 保存后同视图刷新恢复旧位置；局部保存和用户主动滚动不得冲突。管理员头像独立编辑，与自助头像策略区分。
- 同部门列表可读不等于编辑或写权限，本课题组可管理普通成员；权限按后端当前实际组织与角色判定。课题组、授权用户组、个人授权独立；保持隐藏组成员和其他授权来源。
- 符合条件的普通成员独立显示“设为课题组管理员”入口，保留角色选择和服务端校验。学工号是字符串，可能包含字母。
- 涉及 UI 的修改同时验证桌面/窄屏真实页面；隔离 PG/HTTP 验收覆盖角色矩阵、失败、回读及生命周期。旧验收以确切提交/范围为准，不能代替新版本生产证明。
- 先核对当前分支、远端与工作树；只提交本次任务范围，保留他人变更。同步文档时不必重新发布或改变生产服务。
