# 专用 SSH/PAM 登录状态（不是公告）

**操作：** 在受管 Linux 客户端安装发布镜像中的 `/usr/local/share/lab/moepam-tty.sh` 至 `/etc/profile.d/moepam-tty.sh`（root:root，0644），使用 `host/pam.sshd.https.example` 的专用 sshd PAM 栈；不修改整机 PAM。该栈在所有必要的策略/家目录步骤之后运行 `session optional pam_lab_https.so tty-status-only`。这行不发送登录日志；日志转发仍由单独的可选条目控制。

**默认开启。** 管理员可在现有 root 管控的 `/etc/lab-resource-manager/host.json` 添加布尔值 `"tty_diagnostics": false`，下次登录不再导出展示标记，无需停用 HTTPS 授权或会话日志。不要在 sshd 的 AcceptEnv 或用户环境白名单放开 `MOEPAM_*`。展示标记不是授权证据。

- 密码验证和本机访问授权实际成功后，原生模块分别在当前 PAM 环境中记录已尝试节点的有限结果及阶段耗时（包括 NSS/凭据阶段；不单指网关 RTT）。仅在家目录前置检查成功、sshd 启动交互登录 shell 后显示。公钥路径没有执行密码认证，就不会显示密码认证成功。家目录已存在不等于新建，此处只表示该部署的必要步骤已通过。
- 每行固定前缀 `[MoePAM]`。只显示主/备序号、已观测到的 HTTP 502/503/504、超时或网络不可达及毫秒数；不显示地址、用户名、口令、令牌、远端报错正文。输出是成功登录后的摘要，不是提前推送、不是登录公告，不增加网络访问。
- Debian 系统登录 profile 的 sh/bash 适用；其他 shell 须使用对应的交互登录钩子，不能承诺不执行该 profile 的 shell 有输出。远程命令即使强制分配 PTY 也不应输出，SFTP、SCP 不插入文字。
- 完全失败不会开 shell，客户端仍收到常规认证拒绝。运维在本机 syslog/journald 搜索 `[MoePAM]`，查看 `phase`、`step`、失败类别和有界节点结果。输出通过 authpriv 的本地非阻塞套接字尽力投递；日志不可用不更改授权判定。NSS 模块不向进程标准流打印。
- 验收：`python3 identity/tests/moepam_tty.py` 检查实际 PTY/非 TTY 与不可信标记；`identity/tests/pam_https.py` 用真实 libpam 和合成 HTTPS 节点核对 marker；最终以针对同一镜像的 `e2e/linux-ssh/run.sh` 私有 SSH/PAM/门户/PG 旅程为准，未跑通不能标为整体验收。
