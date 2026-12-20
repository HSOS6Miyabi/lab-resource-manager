# Linux 主机的身份缓存与主动失效

使用原生 `libnss_lab.so.2` 的主机可以通过 NSCD 缓存用户和组信息。登录时，PAM 仍会向[认证服务](https-failover.zh-CN.md)核实身份和权限。

## 部署

确认 `lab-grants.timer` 正在更新 `/run/lab-resource-manager-nss/lease.json`，且 `getent -s lab passwd` 和 `getent -s lab group` 能返回预期结果。安装带有 `watch-nscd` 子命令的 `/usr/libexec/lab-host-policy`，将 [lab-nscd.service](../host/lab-nscd.service) 安装到 `/etc/systemd/system/`。执行 `systemctl daemon-reload` 和 `systemctl enable --now lab-nscd.service`，确认日志中有两条清除缓存的记录，再延长缓存时间。

修改 `/etc/nscd.conf` 中对应的配置项，时间单位为秒。保留其他数据库的配置。

```text
enable-cache            passwd  yes
positive-time-to-live   passwd  3600
negative-time-to-live   passwd  5
check-files             passwd  yes
persistent              passwd  no
shared                  passwd  yes
enable-cache            group   yes
positive-time-to-live   group   1800
negative-time-to-live   group   5
check-files             group   yes
persistent              group   no
shared                  group   yes
```

执行 `systemctl restart nscd`，再执行 `nscd -i passwd` 和 `nscd -i group`。通过 `nscd -g` 查看生效的缓存时间。用同一用户名分别执行 `getent passwd 用户名` 和 `getent -s lab passwd 用户名`，检查两次查询结果是否一致。组查询同理。

## 运行机制

`lab-grants.service` 以 `lab-policy` 身份定时获取授权。独立的 `lab-nscd.service` 以 root 身份运行，每秒检查一次本机租约，只能使用 Unix 套接字。它与 NSS 模块共用读取和校验逻辑。上游变更需先同步到本机，默认每 20 秒刷新一次。

- 服务启动、租约过期、租约失效或恢复时，清除本机的 `passwd` 和 `group` 缓存，包括未查到记录的缓存。
- 新增、删除或重命名用户以及变更主组时，清除两类缓存。仅修改 UID、主目录或登录 Shell 时，清除 `passwd` 缓存。仅修改附加组或组名时，清除 `group` 缓存。
- 续期和记录顺序变化不触发清除。NSCD 按数据库清除缓存，同一数据库中的本地记录也会在下次查询时重新加载。
- 清除命令超时或失败时，systemd 在两秒后重启服务，重新清除两类缓存。可通过 `journalctl -u lab-nscd.service` 检查运行情况。服务长期停用前应先恢复短缓存时间并重启 NSCD。

缓存失效仅影响后续身份查询。已经运行的进程会保留原有的附加组。
