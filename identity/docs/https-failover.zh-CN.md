# Linux PAM 认证和 NSS 身份刷新：HTTPS 主备

管理员在 Linux 主机现有的 `/etc/lab-resource-manager/host.json` 中添加可选字段。以下仅为 URL 配置片段，原有主机资源标识、凭据及信任的 CA 配置保持不变。

```json
{
  "endpoint": "https://lab-a.example.org/lab/api/v1/host/grants",
  "fallback_endpoints": ["https://lab-b.example.org/api/v1/host/grants"]
}
```

- 每个地址都要包含完整的站点前缀和 `/api/v1/host/grants`。例如，客户端访问上例主站时会向 `/lab/api/v1/host/pam/account` 提交账号检查请求，访问备站时使用 `/api/v1/host/pam/account`。
- 如果本机组与目录组同名且 GID 不同，可在 `host.json` 添加 `"nss_group_aliases": {"1000001": "lab-users"}`。别名只影响本机 NSS 显示的组名，原 GID 保持不变。
- 不配备用地址时继续支持单节点。最多配置两个备用地址，按顺序尝试，不并发广播密码。地址不能重复，须为固定的 HTTPS 主机授权 API，不能有用户信息、查询或片段。整份地址列表先验证后使用。不开代理，不跟随重定向，所有节点都验证证书和主机名。指定的备节点会收到本机凭据，PAM 密码认证时也会收到本次登录密码：只能填写同等可信的认证服务，不能填普通 LDAP 副本或第三方 URL。
- **切换条件**：解析失败、连接拒绝、网络不可达、连接重置、连接/等待响应头超时，以及 HTTP 502、503、504。401、403、`ok:false`、TLS 校验失败、其余异常状态和格式错误均不作为切备依据。已收到 200 时，如响应体随后超时，不再换服务器，直接失败。全部失效时，受管登录拒绝，不查离线密码，不放松主机授权；本地独立应急账号应使用独立的管理策略。
- **等待预算**：每个地址最多 2 秒（含 DNS、TCP、TLS、请求及响应体），一次 PAM 调用的所有地址合计最多 5 秒。502、503 和 504 到达后立即切换，不必等满 2 秒。NSS 后台同步每次刷新、登录日志转发每条记录也使用这组网络预算；二者均不阻塞 PAM。数字不是整次 SSH 登录上限；密码输入、本机 NSS 身份解析、其他 PAM 模块以及分别执行的 auth/account 阶段另计。故障时只试一轮；高延迟链路、慢密码验证和大授权清单需要实测。主机名沿用系统 NSS 解析，但以可取消子进程运行，避免解析器卡住时等待其退出。
- **NSS 不联网**：`getent` 查用户名、UID、GID 等只读本地未过期的租约缓存。仅 `lab-host-policy refresh` 后台同步使用主备 API。未拉到新租约不会重置旧租约时钟，过期必须拒绝。有效的旧身份记录不会代替 PAM 在线认证/账号授权。
- 所有端点须使用同一资源标识、主机及 PAM 凭据、共享或强一致的密码验证/账号状态、撤权和限速数据。客户端不验证副本数据是否已同步；不要把状态滞后的恢复节点当作在线认证副本。等待响应头超时不代表服务端没处理请求，后台不得将一次认证请求用于非幂等开通等操作。

## HTTPS 协议和压缩

PAM 登录检查、NSS 后台刷新和登录日志转发均通过 HTTPS 的 ALPN 优先协商 HTTP/2；仅支持 HTTP/1.1 的反代和旧服务无需改配置。不使用明文 h2c，不因协议协商重发认证。所有这些请求均发送 `Accept-Encoding: gzip, br`，可接收 gzip、Brotli 或未压缩响应。客户端不压缩请求体。PAM 响应及日志回执在解压后限制为 1 KiB，授权清单为 4 MiB；即使压缩报文本身很小也不能越过限额。

PAM 每阶段重建短生命周期客户端，HTTP/2 不会省掉冷启动 TLS 握手；NSS 的单次同步也没有并发请求。常驻登录日志转发可以复用连接，HTTP/2 更适合持久连接；若要优化跨网认证首开时延，应优先验证网络 RTT 和 TLS/密码校验耗时，而不是预期切换协议就能减少任意一次登录耗时。

## 隔离验证

在 Linux 上使用临时证书、合成账号和 localhost HTTPS 服务；不安装测试 PAM 策略，不改主机 NSS 或真实账号。

```bash
cd identity
cargo test --locked --lib --bin lab-host-policy --features pam-fixture
cargo test --locked --bin lab-host-policy two_actual_tls_roster_replicas -- --ignored
cargo test --locked --test https_protocols
cargo build --locked --features pam-fixture --lib
python3 tests/pam_https.py target/debug/libpam_lab_https.so
python3 tests/nss_https.py target/debug/libpam_lab_https.so
```

使用自定义 Cargo target 时替换以上模块路径；部署版本勿启用 fixture feature。区别验证范围：PAM 测试使用真实 libpam 和模块入口、合成 HTTPS 服务；同时记录发行版 `pam_permit` 正控，如果正控失败，仅可认定模块返回值。NSS 通过真实 glibc `getent -s lab` 验证过期身份不可见。以上不代表生产 sshd 或全套后端已经验收。
