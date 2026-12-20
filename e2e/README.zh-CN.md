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

## Linux 家目录与原生 HTTPS 验证
增加 `--home-only` 可独立比较全局、服务器覆盖、原目录属性及默认路径；验证应用无家目录字段、越权/非法路径拒绝，以及两个服务器仅对各自授权成员输出 UID/GID 和有效路径。测试仅构造临时 PostgreSQL 中的合成用户，不在本机创建实际家目录。
在其上增加 `--pam-tls` 时，验收脚本生成两个一次性本机 CA，通过 Nginx 将门户和主机请求转发至同一 Rust API，验证正确主机密码、错误密码、正确密码但未获该主机授权、数字 ID 不匹配、禁用/撤权、证书 CA 与主机名校验等。在配置为 HTTP 的站点上，密码验证接口返回 404。结果见同轮 `pam-tls-receipt.json`。该结果不是本机操作系统 NSS/PAM 登录、sshd 真实登录或 Linux 家目录物理创建的证据，此三项由目标主机独立验收。

为验证实际 TLS 授权名册可被 glibc NSS 使用，额外设置 `LAB_NSS_FIXTURE_MODULE` 为使用测试特性 `pam-fixture` 构建的独立 PAM/NSS 模块。脚本把真实 TLS 响应转换为测试进程私有的一次性租约，并用 `getent -s lab` 检查 UID/GID、家目录、Shell、主组、失效租约与撤权后的账号不可见；不写 /etc、/run 或真实账户。测试模块不得用于生产，实际常驻同步进程仍须在目标机安装并验收。

## 多站点实际入口
`ingress_multisite.py` 使用真实 Nginx、编译 Rust、全新 PG17、仅回环的两个站点名、合成 CA/证书和本地邮件转储。用 `with-postgres.sh` 启动，指定 `--prefix /lab` 或 `--prefix /team/lab`（`/` 双根），另需 `--dist` 指向实际 Vite bundle、`--api` 指向编译二进制、`--out` 新目录；沿用 `LAB_NGINX`、`LAB_NGINX_MIME`、`LAB_CHROME` 环境。只在合成 Chromium 任务的 IP 范围内信任临时测试证书所用 SPKI，普通用法不关闭客户端验签。门户通用 OIDC 协议用 `cargo test --manifest-path sso/Cargo.toml --locked --test oidc` 验证，仅使用本机环回的合成身份提供方（需 Python 3 和 cryptography）。旧实例去密归档与稳定标识一致性用 `cargo test --manifest-path sso/Cargo.toml --locked --test legacy_metadata` 做合成验证。它们不证明真实 SAML SP、旧身份提供方或生产应用已完成切换；替代接入和撤权须在获准的隔离环境另行验证。
