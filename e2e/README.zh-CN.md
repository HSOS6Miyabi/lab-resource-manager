# 本地端到端验收（仅合成数据）
这些脚本并不访问生产、真实用户、群晖或真实邮箱。浏览器请求经过回环同源代理到当前实际 Rust 二进制和新建 PostgreSQL 数据库，页面来自实际 Vite 构建；代理不伪造 API。Docker Nginx、容器启动与真实外部设备要另行验收。不要对已有部署运行初始化场景。

## 准备
- PostgreSQL 17 的 initdb、pg_ctl、postgres、psql 及相应 share 目录；Python 3.11+、OpenSSL、Node 22、ffmpeg/ffprobe。以非 root 用户运行。
- 先在项目根构建：`(cd frontend && npm ci && npm run build)`、`(cd backend && cargo build --locked)`。增强测试用默认功能，不能用 `--no-default-features` 取代。
- 独立 Python 虚拟环境内安装 `pip install -r e2e/requirements.txt`、`python -m playwright install chromium`。可设 `LAB_CHROME` 指向已安装的适配 Chromium。请勿通过关闭操作系统安全机制解决安装问题。
- 设置 PostgreSQL 位置。例如 Debian：`export PG_BIN=/usr/lib/postgresql/17/bin PG_SHARE=/usr/share/postgresql/17`。可选 `LAB_API_BIN` 指向实际构建的二进制；默认 backend/target/debug/lab-resource-manager。

## 执行
在项目根（执行成品时，此目录需包含 frontend/dist 和已编译后端）：
```sh
stamp=$(date +%s)
e2e/with-postgres.sh python3 e2e/native_runner.py --departments --width 390 --out "e2e/artifacts/mobile-$stamp"
(cd deploy/fixtures/s3 && npm ci)
export NODE_PATH="$PWD/deploy/fixtures/s3/node_modules"
for width in 1440 390 360; do
  LAB_TEST_SERVICES=1 e2e/with-postgres.sh node e2e/with-s3.cjs \
    python3 e2e/native_runner.py --departments --width "$width" --out "e2e/artifacts/services-$width-$stamp" || exit 1
done
```
每轮创建单独的 PostgreSQL、回环服务和合成账号。完整模式加入本地只收不转的 SMTP，真实签名 S3 兼容测试端点，和浏览器本地裁剪、AVIF 编码、上传与读取。在该模式中确认新成员邮件、延期、权限撤销和找回密码等都会产生可验证的状态变化。请勿把真实凭据写进仓库、样例、日志或截图。

## 如何认定结果
- 输出目录必须是新目录。逐步截图有 SHA-256；密码与令牌输入被遮蔽。初始化完成邮件亦在截图前单独遮蔽密码。每个动作检查页面整体无横向溢出；表格区域可以内部滚动。
- `manifest.json` 记录前序截图，不是单凭这个文件就代表通过。只有进程退出码为 0 **且** `build.json` 存在才算该流程通过。其绑定后端二进制与前端 index SHA；`public-benchmark.json` 是基线使用公开课题组选项读取；新版使用实际成员的授权资源读取，均为本地样本，不代表生产 SLA。
- 初始管理、复制部门邀请、受邀申请／审批／延期、个人资料、组授权与撤权、审核、三张管理表的 AND 过滤及升降序都在核心脚本。旧申请快照、包含字母和前导零的学号也核验。主流程之外的 LDAP/PAM/SMB/RDP/SSO 外部兼容性要参照各自的集成测试；请勿用截图单独证明主机登录控制。
- Compose 配置和密钥文件生成：`python3 e2e/verify_packaging.py`；在 deploy 目录执行 `docker compose config --quiet`、`docker compose -f compose.yaml -f qa.compose.yaml config --quiet`。配置通过不是容器已经启动。启动以 deploy/README.zh-CN.md 为准。

可选实际 Nginx：用环境变量 `LAB_NGINX` 指定可直接运行的 nginx，`LAB_NGINX_MIME` 指定该发行版的 mime.types。此时真实 Nginx 应用 deploy/nginx.conf 的 CSP、静态资源和转发规则，仅把监听、根目录和 upstream 替换为一次性回环栈。API 上传字节记录器仅保存 SHA-256 和字节长度，不改请求或响应。应用和邮件都检查布局视口恰好等于 360/390/1440，而非仅检查没有横向滚动。在浏览器原生 dialog 内截图时先临时清空敏感控件值，再叠加 CSS 和像素遮罩；立即无事件恢复。邮件中的随机密码在截图前单独替换，实际收件和登录断言不被替换。


## 邀请与部门边界
新版首申只能打开管理员手动复制的带令牌链接。独立回归验证匿名缺失/无效令牌、剪贴板确实包含可用链接但不发送邮件、两处入口（用户管理与部门列表）、部门只读、单链接复用、已提交历史在撤销后保留，以及短期合成记录在模拟到期后不能使用。邀请码/含令牌的链接不会出现在示例截图中。
部门管理员可审批和管理本部门人员、课题组/用户组及给本部门授权，不可设置其他部门或更改资源定义。最新版资源两类都可指定零、一个或多个部门，登记不等于已授权。附加测试确认 A/B 两个部门对共享资源独立授予、独立撤销、不泄漏其他部门数据，以及默认查看部门不是全局管理员成员身份。基线不含上述改动；引用时须明确版本。

用 `python3 e2e/publish_evidence.py --destination <新目录> --cohorts <360px通过目录> <390px通过目录> <1440px通过目录> --expected <每组截图数>` 验证三个视口使用同一冻结构建，校验截图 SHA-256 和性能记录，并生成能离线浏览的 `index.html`。不要把不完整、失败或未脱敏的输出发布给他人。
