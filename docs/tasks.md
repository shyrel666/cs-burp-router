# CS-Burp-Router 架构演进任务清单 (tasks.md)

> **依据文档**：[docs/SPEC.md](./SPEC.md)  
> **执行原则**：按单次提交粒度（1–2 小时/任务）分阶段推进；每完成一个阶段并通过阶段验收门禁后，再进入下一阶段。严守零第三方 Go 运行时依赖、零前端构建链与本地安全基线。

## 已确认决策基线

1. **实施节奏**：分阶段执行与验收（Phase 1 → Phase 2 → Phase 3）。
2. **配置持久化默认策略（Phase 2）**：默认便携自动持久化，无 `-config` 参数时读写可执行文件同目录 `cs-burp-router.json`；支持 `-config <path>` 自定义路径与 `-no-config` 禁用磁盘读写。
3. **环形缓冲区默认容量（Phase 1）**：提升至 `500` 条，并支持后续通过配置文件调整。
4. **ProxyBridge 日志模式（Phase 1）**：默认改为 `--verbose 1`，引擎日志抽屉仅保留干净的启动/状态/报错诊断日志。
5. **带 SNI / HTTP Host 的裸 IP 连接覆盖交互（Phase 2）**：操作列双入口清晰呈现，默认一键优先按域名（SNI / HTTP Host）覆盖，次入口支持按 `IP:端口` 覆盖。

---

## 任务依赖总览

```mermaid
flowchart LR
    subgraph P1["Phase 1: 止血与基础可观测性"]
        T1_1["T1.1 detector 早退/EOF/Host"]
        T1_2["T1.2 forwarder 池化/统计/半关闭"]
        T1_3["T1.3 tracker 500容量/字段/统计"]
        T1_4["T1.4 socks5 & main 指标透传/限流"]
        T1_5["T1.5 bridge 缓存Admin/--verbose 1"]
        T1_6["T1.6 SSE 80ms 合并节流"]
        T1_7["T1.7 前端增量DOM & 事件委托"]
        T1_1 --> T1_4
        T1_2 --> T1_4
        T1_3 --> T1_4
        T1_3 --> T1_6
        T1_4 --> T1_7
        T1_6 --> T1_7
    end

    subgraph P2["Phase 2: 控制面收敛与两段式路由"]
        T2_1["T2.1 netutil 统一地址校验"]
        T2_2["T2.2 policy 无锁快照仓储"]
        T2_3["T2.3 override-burp 先连后回+被动嗅探"]
        T2_4["T2.4 Stage 2 SNI/Host 覆盖与UI双入口"]
        T2_5["T2.5 便携配置原子持久化"]
        T2_6["T2.6 证书SHA-256/降级提示/Burp探测"]
        T2_7["T2.7 前端ESM收尾拆分与JS单测"]
        T2_8["T2.8 app装配单测与构建卫生"]
        T2_1 --> T2_2
        T2_2 --> T2_3 --> T2_4
        T2_2 --> T2_5
        T2_2 --> T2_6
        T2_4 --> T2_7
        T2_6 --> T2_7
        T2_5 --> T2_8
        T2_6 --> T2_8
        T2_7 --> T2_8
    end

    subgraph P3["Phase 3: 进程归属与事件总线"]
        T3_1["T3.1 普通SOCKS5 进程反查"]
        T3_2["T3.2 ProxyBridge 多Config Spike"]
        T3_3["T3.3 透明接管进程归属与前端展示"]
        T3_4["T3.4 统一SSE事件总线去轮询"]
        T3_1 --> T3_3
        T3_2 --> T3_3
        T3_3 --> T3_4
    end

    P1 --> P2 --> P3
```

---

## Phase 1：数据面止血、实时流防抖与基础可观测性

- [x] **T1.1 实现 `detector` 增量早退状态机、`io.EOF` 短路与 HTTP `Host` 零额外 I/O 提取**
  - **前置依赖**：无
  - **具体改动目标**：
    1. 将 `detector.Peek` 从固定 `br.Peek(8)` 改造为增量早退读取：仅在已读字节仍可能是 TLS (`0x16 0x03`) 或 HTTP/h2c/WebDAV 方法前缀时继续读，一旦前 1–N 字节失去匹配可能立即返回 `ProtoUnknown` 与完整 `Buffered`（消除 `<8` 字节二进制首包的 200ms 延迟）；
    2. 新增哨兵错误 `ErrClientClosedBeforeData`：当 `io.EOF` 且 `len(buffered) == 0` 时返回该错误，避免下游空拨号；保留 `len(buffered) > 0` 后遇到 `io.EOF` 的正常分类行为；
    3. 扩展 HTTP 方法识别集合（补全 `PRI `、`TRACE ` 及常见 WebDAV 方法 `PROPFIND `、`PROPPATCH `、`MKCOL `、`COPY `、`MOVE `、`LOCK `、`UNLOCK `、`REPORT `、`MERGE `）；
    4. 新增 `Result.HTTPHost` 与只读 `ParseHTTPHost(buf []byte)`，对明文 HTTP 首包零额外阻塞提取并规范化 `Host:` 主机名。
  - **涉及的主要文件/模块**：
    - `internal/detector/detector.go`
    - `internal/detector/http.go`（新增）
    - `internal/detector/detector_test.go`
  - **可验证的完成标准**：
    - 运行 `go test -race -v ./internal/detector/...` 全部通过；
    - 新增测试验证发送 `"PING\r\n"` 或 3 字节 `{0x00, 0x01, 0x02}` 并保持连接不关写端时，`Detect` 耗时 `< 50ms` 即返回 `ProtoUnknown` 且 `Buffered` 字节零丢失；
    - 新增测试验证客户端建连后直接关闭（0 字节 `io.EOF`）返回 `ErrClientClosedBeforeData`；
    - 新增测试验证 `PRI `、`TRACE`、`PROPFIND` 命中 `ProtoHTTP`，且能从裸 IP HTTP 请求正确提取 `HTTPHost`（去除端口并转小写）。

- [x] **T1.2 升级 `forwarder`：协程减负、32KB 缓冲池化、流量/耗时统计与半关闭排空超时**
  - **前置依赖**：无
  - **具体改动目标**：
    1. 新增 `RelayStats{BytesUp, BytesDown, Duration}`、`RelayOptions{HalfCloseTimeout}` 及 `RelayWithStats` / `DirectWithStats` / `BurpAtWithStats`（保留原 `Relay` / `Direct` / `Burp` / `BurpAt` 签名向后兼容）；
    2. 在 `RelayWithStats` 中用 `context.AfterFunc` 替换每连接 `ctx.Done()` watcher 协程（单连接协程数降低 25%）；
    3. 引入全局 `sync.Pool` 复用 32KB `io.CopyBuffer` 缓冲区，准确计入 `clientPeeked`/`upstreamPeeked` 与双向 `io.CopyBuffer` 字节数；
    4. 增加默认 `DefaultHalfCloseTimeout = 30s`：当一侧正常 EOF 并触发 `closeWriteOrConn` 后，为另一侧设置读超时防止异常对端造成僵尸连接永久驻留。
  - **涉及的主要文件/模块**：
    - `internal/forwarder/forwarder.go`
    - `internal/forwarder/forwarder_test.go`
  - **可验证的完成标准**：
    - 运行 `go test -race -v ./internal/forwarder/...` 全部通过；
    - 新增测试验证 `DirectWithStats` 与 `BurpAtWithStats` 的 `BytesUp`（含 `peeked`）、`BytesDown`（含 `burpBuffered`）与 `Duration > 0` 精确无误；
    - 新增测试验证客户端半关闭写端、服务端永不关闭场景下，在短 `HalfCloseTimeout`（如 `100ms`）内稳定返回且不泄漏协程。

- [x] **T1.3 扩展 `tracker` 诊断字段、全局累计统计器并将默认容量提升至 `500`**
  - **前置依赖**：无
  - **具体改动目标**：
    1. 将 `tracker.DefaultCapacity` 从 `200` 调整为 `500`；
    2. 在 `Record` 与 `StartEntry` 新增 `Reason`、`HTTPHost`、`DurationMs`、`BytesUp`、`BytesDown` 字段（均带 `omitempty`）；
    3. 新增 `FinishStats`、`FinishWithStats(id, stats, err)`（保留 `Finish(id, err)` 兼容）与 `UpdateMeta(id, MetaPatch)`（供连接建立后原地补写协议/SNI/TLS/HTTPHost 元数据）；
    4. 新增并发安全的全局累计统计 `Stats{TotalSeen, Active, BurpTotal, DirectTotal, ErrorTotal}` 与 `Tracker.Stats()` 方法（`Clear()` 时同步重置），并在 `web.ConnectionsResponse` 增加 `Stats *tracker.Stats`。
  - **涉及的主要文件/模块**：
    - `internal/tracker/tracker.go`
    - `internal/tracker/tracker_test.go`
    - `internal/web/server.go`
    - `internal/web/server_test.go`
  - **可验证的完成标准**：
    - 运行 `go test -race -v ./internal/tracker/... ./internal/web/...` 全部通过；
    - 单测验证 `New(0).Capacity() == 500`；写入超过容量条数发生环形淘汰后，`Stats().TotalSeen` 仍准确累计；`UpdateMeta` 对已淘汰 ID 安全忽略；`GET /api/connections` 响应包含 `stats` 对象且 `capacity` 为 `500`。

- [x] **T1.4 在 `socks5` 与 `cmd/router` 贯通 EOF 短路、`MaxConns` 限流与完整诊断字段透传**
  - **前置依赖**：`T1.1`, `T1.2`, `T1.3`
  - **具体改动目标**：
    1. `socks5.Config` 新增 `MaxConns`（默认 `1024`），在 `trackConn` 超限时直接拒绝连接并记录日志；
    2. `socks5.handleConn` 在 `detector.Peek` 返回 `detector.ErrClientClosedBeforeData` 时直接返回关闭，不发起上游 `Direct` 拨号且不向 `tracker` 写入幽灵错误/直连记录；
    3. `DecisionEvent` / `ConnStartEvent` 增加 `HTTPHost`；`LifecycleHooks` 增加 `OnConnEndStats func(id uint64, stats ConnEndStats)`（保留 `OnConnEnd` 兼容）；
    4. `socks5` 转发改调 `DirectWithStats` / `BurpAtWithStats` / `RelayWithStats` 上报字节与耗时；`cmd/router/main.go` 补全 `ev.Reason`、`ev.HTTPHost` 与结束统计透传至 `connTracker`。
  - **涉及的主要文件/模块**：
    - `internal/socks5/server.go`
    - `internal/socks5/server_test.go`
    - `cmd/router/main.go`
  - **可验证的完成标准**：
    - 运行 `go test -race -v ./internal/socks5/...` 全部通过；
    - 新增测试验证 SOCKS5 握手后客户端 0 字节 `EOF` 不会触发 `DialContext`，且 `OnConnStart` 调用次数为 `0`；
    - 新增测试验证达到 `MaxConns` 上限时新连接被安全拒接、释放后恢复正常；
    - 新增测试验证 `OnConnStart` 收到非空 `Reason`/`HTTPHost`，`OnConnEndStats` 收到准确 `BytesUp`/`BytesDown`/`Duration`。

- [x] **T1.5 实施 `bridge` 运维降噪：`IsProcessAdmin` 缓存、`--verbose 1`、健壮就绪探测与取消检查**
  - **前置依赖**：无
  - **具体改动目标**：
    1. 在 `admin_windows.go` 中用 `sync.Once` 缓存当前进程的管理员提权检测结果，避免高频 `Status()` 重复触发 Win32 Token 系统调用；
    2. 在 `bridge.ManagerConfig` 新增可选 `VerboseLevel *int`（默认 `1`），默认以 `--verbose 1` 启动 `ProxyBridge_CLI.exe`，防止每条连接流水冲刷 200 行引擎诊断日志；
    3. 放宽 `captureStream` 的就绪行判定：将连续空白折叠为单空格后做大小写不敏感子串匹配（`proxybridge started` 或 `proxybridge is running`）；
    4. 在 `processes_windows.go` 遍历进程与读取 PE `FileVersionInfo` 循环中检查 `ctx.Err()`，及时响应取消请求。
  - **涉及的主要文件/模块**：
    - `internal/bridge/admin_windows.go`
    - `internal/bridge/manager.go`
    - `internal/bridge/processes_windows.go`
    - `internal/bridge/bridge_test.go`
  - **可验证的完成标准**：
    - 运行 `go test -race -v ./internal/bridge/...` 全部通过；
    - 更新并新增单测验证默认启动参数包含 `"--verbose", "1"`、单空格/不同大小写就绪输出均可触发进入 `StateRunning`、`IsProcessAdmin()` 多次调用结果一致、取消的 `ctx` 可快速中断进程扫描。

- [x] **T1.6 实现 Web SSE 80ms Leading+Trailing 合并推送节流**
  - **前置依赖**：`T1.3`
  - **具体改动目标**：
    1. 在 `web.Config` 增加可选 `StreamCoalesceWindow time.Duration`（默认 `80ms`）；
    2. 改造 `handleConnectionsStream`：建连立即推送首帧；收到 `notifyCh` 时若距上次推送 `>= coalesceWindow` 则立即推送（0ms 延迟），否则合并并在剩余窗口结束时触发一次补推；
    3. SSE 载荷同步携带 `Stats` 累计统计，并确保在 `r.Context().Done()` 或 `s.ctx.Done()` 时立即停止并释放 timer。
  - **涉及的主要文件/模块**：
    - `internal/web/server.go`
    - `internal/web/server_test.go`
  - **可验证的完成标准**：
    - 运行 `go test -race -v -run TestConnections ./internal/web/...` 全部通过；
    - 既有 `TestConnectionsListClearAndSSEStream` 无回归且响应迅速；
    - 新增突发压测单测：在 20ms 内连续触发 150 次 `tracker.Start`/`Finish`，SSE 仅推送极少量合并帧（≤3 帧），且最后一帧完整收敛到最终 150 条状态与正确 `Stats`。

- [x] **T1.7 改造前端连接表为按 `rec.id` 增量 DOM 更新、`tbody` 事件委托与健壮 SSE 解析**
  - **前置依赖**：`T1.4`, `T1.6`
  - **具体改动目标**：
    1. 改造 `renderConnections`：引入 `rowMap (id -> { tr, sig })`，仅插入新增行、原地更新状态/字节/耗时变化的单元格、移除消失行并维持倒序，**严禁每帧 `replaceChildren` 整表重建**；
    2. 将表格内复制地址/域名、强制直连、强制进 Burp、取消覆盖事件统一收敛为 `connTableBody` 单个事件委托处理器（通过 `data-action`/`data-target`/`data-copy` 派发）；
    3. 表格补充展示 `HTTPHost`（与 `SNI` 一致的双行展示逻辑）、连接耗时/上下行字节数紧凑副标、`Reason` 悬停说明与累计连接总数提示（更新默认容量文案至 `0 / 500`）；
    4. 加固 `connectStream` 的 SSE 帧解析，兼容 `\r\n\r\n` 与多行 `data:` 边界。
  - **涉及的主要文件/模块**：
    - `internal/web/static/index.html`
    - `internal/web/static/app.js`
    - `internal/web/static/overrides.js`
    - `internal/web/static/style.css`
    - `internal/web/server_test.go`
  - **可验证的完成标准**：
    - 运行 `go test -race ./...` 全部通过（含 `TestOfflineEmbeddedAssetsHaveNoExternalLinks`）；
    - 本地启动后模拟每秒 50+ 并发连接刷新，人工/控制台检查同一 `rec.id` 的 `<tr>` DOM 引用不变、点击行内「强制直连/进 Burp」零断触、错误文本选区不被打断；
    - 表格正确展示 `HTTPHost`、耗时、流量与 `Stats` 累计总数。

#### Phase 1 阶段验收条件
- [x] `go vet ./...` 零警告；
- [x] `go test -race -cover ./...` 全部包 100% 通过，且无新增竞态或协程泄漏；
- [x] 短首包二进制协议探测耗时 `< 50ms`、空连接 `EOF` 不再产生幽灵直连；
- [x] 高频连接下 SSE 推送频率受控（≤ ~12.5 帧/秒），前端连接表按钮可稳定点击不丢事件；
- [x] 引擎日志抽屉默认仅显示干净引擎日志（`--verbose 1`）。

---

## Phase 2：控制面收敛、两段式 SNI/Host 路由、持久化与证书/工程加固

- [ ] **T2.1 新建 `internal/netutil` 统一收拢地址规范化、校验与回环等价判定**
  - **前置依赖**：Phase 1 验收通过
  - **具体改动目标**：
    1. 创建 `internal/netutil`，统一实现并导出：`NormalizeHost`、`ValidateHostPort`、`ValidateConnectTarget`、`NormalizeOverrideTarget`、`IsLoopbackOrUnspecified`、`IsSameEndpoint`、`SameLocalEndpoint`、`ListenLoopback`；
    2. 将 `cmd/router/main.go`、`internal/socks5/server.go`、`internal/socks5/overrides.go`、`internal/forwarder/forwarder.go`、`internal/web/server.go` 中 5 处重复地址工具函数替换为调用 `netutil`，消除 `localhost.:port` / 末尾点 `.` / IPv6 格式在不同模块间的行为漂移。
  - **涉及的主要文件/模块**：
    - `internal/netutil/addr.go`（新增）
    - `internal/netutil/addr_test.go`（新增）
    - `cmd/router/main.go`
    - `internal/socks5/server.go`、`internal/socks5/overrides.go`
    - `internal/forwarder/forwarder.go`
    - `internal/web/server.go`
  - **可验证的完成标准**：
    - 运行 `go test -race -v ./internal/netutil/... ./internal/socks5/... ./internal/forwarder/... ./internal/web/...` 全部通过；
    - `netutil` 覆盖 IPv4、压缩/非压缩 IPv6、带/不带方括号、末尾点域名、zone ID 拒绝、控制字符拒绝与回环等价用例。

- [ ] **T2.2 新建 `internal/policy` 无锁快照策略仓储并消除 `web.Server` 双轨状态分支**
  - **前置依赖**：`T2.1`
  - **具体改动目标**：
    1. 创建 `internal/policy`，定义不可变 `Snapshot`（含 `BurpAddr`、`DirectPorts` map、`SortedPorts`、`BypassAll`、`Overrides` map、`SortedRules`）与并发安全 `Store`（写互斥 + COW + `atomic.Pointer[Snapshot]` 读完全无锁）；
    2. 提供统一查询与变更 API：`Snapshot()`、`Update(Update)`、`SetOverride`、`DeleteOverride`、`ClearOverrides`、`MatchOverride(host, port)`、`Subscribe()`（供 Phase 3 与持久化钩子复用）；
    3. 让 `socks5.Server` 与 `web.Server` 共享同一 `*policy.Store`；彻底删除 `web.Server` 中的 `standaloneBypassAll`、`standaloneOverrides`、`configMu` 双轨代码；`web.Server.burpAddr()` 改为直接零分配读取 `s.policy.Snapshot().BurpAddr`；保持 `socks5.Server` 既有外部方法（`RoutingConfig`、`UpdateRoutingConfig`、`SetOverride` 等）委托到 `policy.Store` 以兼容现有测试。
  - **涉及的主要文件/模块**：
    - `internal/policy/store.go`（新增）
    - `internal/policy/store_test.go`（新增）
    - `internal/socks5/server.go`、`internal/socks5/overrides.go`
    - `internal/detector/detector.go`、`internal/forwarder/forwarder.go`
    - `internal/web/server.go`、`internal/web/server_test.go`
    - `cmd/router/main.go`
  - **可验证的完成标准**：
    - 运行 `go test -race -v ./internal/policy/... ./internal/socks5/... ./internal/web/...` 全部通过；
    - `policy` 并发读写基准/竞态测试通过；
    - 检索 `internal/web/server.go` 确认已完全移除 `standaloneBypassAll` 与 `standaloneOverrides`。

- [ ] **T2.3 实现 `override-burp` 先拨号后应答与 `Relay` 零延迟首包被动元数据嗅探**
  - **前置依赖**：`T2.2`
  - **具体改动目标**：
    1. 在 `forwarder` 新增 `DialBurpConnect(ctx, burpAddr, targetAddr) (net.Conn, []byte, error)`，拆分“拨号+CONNECT 握手”与“双向中继”；
    2. 新增 `internal/forwarder/sniffer.go`（轻量 `firstChunkSniffer` 包装 `net.Conn`）：仅在第一次客户端 `Read` 时以零额外延迟、零额外超时拷贝首个数据块，调用回调解析 `Protocol`/`SNI`/`HTTPHost`/`TLSVersion`/`WeakTLS` 并立刻摘除包装进入直通拷贝；
    3. 改造 `socks5.handleConn` 的 `override-burp` 分支：不再提前回复 `repSuccess`，改为先调 `DialBurpConnect`，失败则通过 `directFailureReply` 返回标准 SOCKS5 错误码（如 `repConnectionRefused`）；成功后再回 `repSuccess`，并通过 `firstChunkSniffer` 异步调用 `LifecycleHooks.OnConnMetaUpdate`（写入 `tracker.UpdateMeta`）补齐看板 TLS/SNI/弱加密信息。
  - **涉及的主要文件/模块**：
    - `internal/forwarder/forwarder.go`
    - `internal/forwarder/sniffer.go`（新增）
    - `internal/forwarder/forwarder_test.go`
    - `internal/socks5/server.go`
    - `internal/socks5/overrides_test.go`
    - `cmd/router/main.go`
  - **可验证的完成标准**：
    - 运行 `go test -race -v ./internal/forwarder/... ./internal/socks5/...` 全部通过；
    - 新增测试验证 `override-burp` 在 Burp 未监听时，SOCKS5 客户端直接收到 `repConnectionRefused`（`0x05`）而非 `repSuccess`；
    - 新增测试验证 `override-burp` 走 TLS 时，连接建立后 `tracker.Record` 仍完整记录 `SNI`、`TLSVersion`、`WeakTLS` 且首包无额外超时阻塞。

- [ ] **T2.4 实现 Stage 2 Post-Peek 路由（按 SNI / HTTP Host 匹配覆盖）与前端双入口覆盖交互**
  - **前置依赖**：`T2.3`
  - **具体改动目标**：
    1. 在 `socks5.handleConn` 完成 `detector.Peek` 后，若提取出非空 `SNI` 或 `HTTPHost` 且不同于 `targetHost`，按优先级 `sni:port > sni > httpHost:port > httpHost` 查询 `snap.MatchOverride`；
    2. 命中时覆盖路由动作并标记 `Pinned = true`、`Reason = "override-sni-direct" / "override-sni-burp" / "override-host-direct" / "override-host-burp"`；
    3. 前端 `overrides.js` / `app.js` 升级：当行内存在与裸 IP 不同的 `SNI` 或 `HTTPHost` 时，`findMatch` 同时检测逻辑域名与 `target`；未覆盖状态的操作列默认一键按域名（如 `api.corp.local`）执行「强制直连 / 强制进 Burp」，并提供清晰的次入口（或切换标签）按 `IP:端口` 覆盖；已覆盖状态准确标明命中的规则目标。
  - **涉及的主要文件/模块**：
    - `internal/socks5/server.go`
    - `internal/socks5/overrides_test.go`
    - `internal/web/server_test.go`
    - `internal/web/static/overrides.js`
    - `internal/web/static/app.js`
    - `internal/web/static/style.css`
  - **可验证的完成标准**：
    - 运行 `go test -race -v ./internal/socks5/... ./internal/web/...` 全部通过；
    - 新增端到端测试：同一裸 IP `10.88.0.245:443`，当配置 `a.corp.local -> Direct` 时，`SNI=a.corp.local` 直连（`Pinned=true`），而 `SNI=b.corp.local` 仍正常进入 Burp；明文 HTTP 同 IP 不同 `Host` 验证同理；
    - 既有 `TestSNIBareIPOverrideEndToEnd`（按裸 IP 覆盖直连跳过 200ms Peek）继续 100% 通过。

- [ ] **T2.5 实现便携式配置原子持久化（默认 `cs-burp-router.json`、`-config` / `-no-config`）**
  - **前置依赖**：`T2.2`
  - **具体改动目标**：
    1. 新增 `internal/policy/persist.go`，定义 `FileConfig`（`version: 1`、`burpAddr`、`directPorts`、`overrides`、`capacity`、`bridge.processes`、`bridge.targetDomains`），实现加载与 `.tmp -> Sync -> Close -> Rename` 原子落盘；
    2. 明确不持久化 `bypassAll`、`sessionToken`、运行态 PID 与日志；
    3. 在 `cmd/router/main.go` 增加 `-config`（空时默认使用可执行文件同目录 `cs-burp-router.json`）与 `-no-config`（禁用读写）；用 `flag.Visit` 保证显式 CLI 参数（如 `-burp`）覆盖配置文件，配置文件覆盖代码默认值；损坏 JSON 记录清晰告警并安全回退默认值；
    4. 在 `POST /api/config`、`POST/DELETE /api/overrides`、`POST /api/bridge/start` 成功变更后异步/同步安全落盘最新配置。
  - **涉及的主要文件/模块**：
    - `internal/policy/persist.go`（新增）
    - `internal/policy/persist_test.go`（新增）
    - `internal/web/server.go`
    - `internal/web/server_test.go`
    - `cmd/router/main.go`
  - **可验证的完成标准**：
    - 运行 `go test -race -v ./internal/policy/... ./internal/web/...` 全部通过；
    - 单测覆盖：首次无文件正常启动、更新配置后原子落盘并重启准确恢复、`bypassAll` 重启后恒为 `false`、显式 `-burp` 优先于文件、损坏 JSON 降级不崩溃、`-no-config` 绝不创建或修改磁盘文件。

- [ ] **T2.6 证书模块全链路 SHA-256 统一、安装降级显式告警、拉取独立超时与 Burp 健康探测**
  - **前置依赖**：`T2.2`
  - **具体改动目标**：
    1. `cert.Store` 的 `Inspect` 与 `RemoveBurpCAs` 参数统一切换为 `fingerprintSHA256`，`store_windows.go` 对 `EncodedCert` 直接做 SHA-256 比对（`Status` 保留 `fingerprint` SHA-1 展示字段兼容 UI）；
    2. `InstallRootCA` 返回 `(scope, warning string, err error)`：管理员写入 `LocalMachine\Root` 失败降级 `CurrentUser\Root` 时将具体错误填入 `warning` 返回并透出到日志与前端反馈；
    3. `cert.FetchCA` 为 `/cert` 与 `http://burp/cert` 分别创建独立子超时上下文（避免首个尝试耗尽全部预算）；
    4. 新增轻量 `GET /api/health`（带 3s 服务端探测缓存的 Burp TCP 连通性检查），前端在顶部 Burp 地址摘要旁显示状态小圆点，Burp 不可达时给温和视觉提示。
  - **涉及的主要文件/模块**：
    - `internal/cert/cert.go`
    - `internal/cert/store_windows.go`、`internal/cert/store_other.go`
    - `internal/cert/cert_test.go`
    - `internal/web/server.go`、`internal/web/server_test.go`
    - `internal/web/static/index.html`、`internal/web/static/app.js`、`internal/web/static/style.css`
  - **可验证的完成标准**：
    - 运行 `go test -race -v ./internal/cert/... ./internal/web/...` 全部通过；
    - 新增单测验证：`/cert` 阻塞超时时仍能成功回退到 `http://burp/cert`；`LocalMachine` 写入失败降级返回非空 `Warning`；SHA-256 查删匹配精确无误；`GET /api/health` 正确反映 Burp 可达/不可达且具备缓存防风暴。

- [ ] **T2.7 前端 `app.js` 原生 ES Modules 收尾拆分与零依赖 `node:test` 纯函数单测**
  - **前置依赖**：`T2.4`, `T2.6`
  - **具体改动目标**：
    1. 将 `internal/web/static/app.js`（1,445 行）按职责拆分为：`api.js`（会话/请求/剪贴板/Toast）、`stream.js`（SSE 解析与降级轮询）、`table.js`（筛选/统计/增量 DOM/事件委托）、`cert.js`（证书工作流）、`config.js`（设置抽屉与端口编辑），`app.js` 精简为 ≤250 行装配入口；
    2. 统一 `processes.js` 与 `overrides.js` 的控制器契约（消除共享可变全局 `state`/`els`）；对齐 `overrides.js` 中 IPv6 压缩规范化（或消费后端返回的规范化 key）；
    3. 在 `internal/web/js_test/`（位于 `static/` 目录之外，确保 `//go:embed static/*` 不把测试文件打进 `.exe`）编写零依赖 `node:test` 单测，覆盖端口解析、IPv6 `splitTargetHostPort`/`normalizeTargetKey`、SSE 帧解析与覆盖匹配逻辑。
  - **涉及的主要文件/模块**：
    - `internal/web/static/api.js`、`stream.js`、`table.js`、`cert.js`、`config.js`（新增）
    - `internal/web/static/app.js`、`processes.js`、`overrides.js`
    - `internal/web/js_test/frontend.test.mjs`（新增）
    - `internal/web/server_test.go`
  - **可验证的完成标准**：
    - 运行 `go test -race -v ./internal/web/...` 全部通过（确保新增 `.js` 均在离线资源检查下通过、无外链，且 `embed` 不包含测试文件）；
    - 运行 `node --test internal/web/js_test/frontend.test.mjs` 全部通过（若环境未装 Node，标注可选门禁）；
    - `app.js` 行数 ≤ 250 行，Web 控制台全功能交互无回归。

- [ ] **T2.8 抽离 `cmd/router` 装配层补齐端到端冒烟测试与构建/仓库卫生治理**
  - **前置依赖**：`T2.5`, `T2.6`, `T2.7`
  - **具体改动目标**：
    1. 将 `cmd/router/main.go` 的核心装配与优雅退出逻辑抽离到 `cmd/router/app.go`（`Run(ctx, Options)`），编写 `cmd/router/app_test.go` 端到端冒烟测试（覆盖配置加载、SOCKS5+Web 联动路由、优雅停止）；
    2. 新增单点版本文件 `packaging/version.txt`（如 `1.2.0.0`），改造 `scripts/build.ps1` 自动读取并同步注入 `genrsrc`、manifest 与 `-ldflags "-X main.version=..."`；
    3. 删除仓库中未使用的 `third_party/proxybridge/ProxyBridge.exe`（550KB GUI 二进制，保留 `ProxyBridge_CLI.exe` 及全部 DLL/SYS/LICENSE）；
    4. 同步更新根目录 `SPEC.md` 与 `README.md` 反映 v1.2 架构、新增 `-config`/`-no-config` 参数、SNI 覆盖与便携持久化说明。
  - **涉及的主要文件/模块**：
    - `cmd/router/app.go`（新增）、`cmd/router/app_test.go`（新增）、`cmd/router/main.go`
    - `packaging/version.txt`（新增）、`packaging/cs-burp-router.exe.manifest`
    - `scripts/build.ps1`、`cmd/genrsrc/main.go`
    - `third_party/proxybridge/ProxyBridge.exe`（删除）
    - `SPEC.md`、`README.md`
  - **可验证的完成标准**：
    - 运行 `go test -race -cover ./...` 全部通过，且 `cmd/router` 覆盖率从 `0.0%` 提升至 `≥ 60%`；
    - 运行 `.\scripts\build.ps1` 成功构建并通过 ZIP SHA-256 校验，生成的 `.exe` PE 版本属性与 `packaging/version.txt` 一致。

#### Phase 2 阶段验收条件
- [ ] `go vet ./...` 与 `go test -race -cover ./...` 100% 通过，`cmd/router` 覆盖率 `≥ 60%`；
- [ ] 控制面已完全收敛至无锁 `internal/policy`，`web` 中零 `standalone*` 双轨代码，地址工具已统一至 `internal/netutil`；
- [ ] 内网同 IP 多域名反代场景下可独立按 SNI / HTTP Host 覆盖分流，`override-burp` 正确传递 Burp 失败错误码且保留 TLS/SNI 展示；
- [ ] 默认便携配置文件 `cs-burp-router.json` 原子读写正常、重启配置不丢、`-no-config` 零落盘；
- [ ] 证书全链路 SHA-256、降级告警与独立拉取超时生效；
- [ ] `.\scripts\build.ps1` 打包验证通过，且 `app.js` 已完成模块化拆分。

---

## Phase 3：进程归属透视与统一事件总线

- [ ] **T3.1 实现普通 SOCKS5 模式下的本机客户端进程反查（`GetExtendedTcpTable` + 短 TTL 缓存）**
  - **前置依赖**：Phase 2 验收通过
  - **具体改动目标**：
    1. 复用 `internal/bridge` 的 `iphlpapi.dll` TCP 表查询能力，新增 `ResolveLocalTCPClient(clientAddr, serverAddr string) (pid uint32, procName string)`（非 Windows 返回空）；
    2. 为 `pid -> procName` 增加短 TTL（如 3s）内存缓存降低 `OpenProcess` 开销，避免对每个短连接重复做句柄查询；
    3. 在 `tracker.Record` / `socks5.ConnStartEvent` 新增 `ProcessName string` 与 `PID uint32`（`omitempty`），在普通 SOCKS5 模式（且发起方不是当前活跃 `ProxyBridge_CLI.exe` PID）自动标注来源进程。
  - **涉及的主要文件/模块**：
    - `internal/bridge/client_lookup_windows.go`（新增）
    - `internal/bridge/client_lookup_other.go`（新增）
    - `internal/bridge/client_lookup_test.go`（新增）
    - `internal/tracker/tracker.go`
    - `internal/socks5/server.go`
    - `cmd/router/app.go`
  - **可验证的完成标准**：
    - 运行 `go test -race -v ./internal/bridge/... ./internal/socks5/... ./internal/tracker/...` 全部通过；
    - Windows 环境下由测试进程直接拨号本地 SOCKS5 监听端口，断言 `tracker.Record.PID == uint32(os.Getpid())` 且 `ProcessName` 匹配当前测试可执行文件名。

- [ ] **T3.2 执行 ProxyBridge 多 `ProxyConfigs` + SOCKS5 RFC 1929 透传进程名实证 Spike**
  - **前置依赖**：Phase 2 验收通过
  - **具体改动目标**：
    1. 编写临时测试 Profile（含 2 个指向本地 mock SOCKS5 的 `ProxyConfigs`，各自携带不同 `Username`/`Password`，2 条 `ProxyRules` 分别绑定 `ProxyConfigId: 1` 与 `2`）；
    2. 使用仓库内 `third_party/proxybridge/ProxyBridge_CLI.exe v4.3.0` 实测验证 ProxyBridge 是否完整支持多 `ProxyConfig` 并按规则在 SOCKS5 握手中携带对应 RFC 1929 `Username`/`Password`；
    3. 将实测过程、日志证据与明确的 **Go / No-Go 路线结论**（路径 A：RFC 1929 无损透传 vs 路径 B：单进程直标 + 多进程独立连接事件解析兜底）记录到 `docs/proxybridge/spike-multi-proxyconfig.md`。
  - **涉及的主要文件/模块**：
    - `docs/proxybridge/spike-multi-proxyconfig.md`（新增）
  - **可验证的完成标准**：
    - `docs/proxybridge/spike-multi-proxyconfig.md` 包含可复现的验证步骤、实测抓包/握手输出与明确的 `T3.3` 实现方案裁决（不改动业务代码）。

- [ ] **T3.3 落地透明接管模式进程归属透传与前端来源进程展示/筛选**
  - **前置依赖**：`T3.1`, `T3.2`
  - **具体改动目标**：
    1. 按 `T3.2` 实证结论落地对应方案：
       - **若路径 A 通过**：`socks5.Server` 同时支持 `0x00`（普通 SOCKS5 客户端）与可选 `0x02` RFC 1929 鉴权（校验进程内随机密钥并提取 `Username` 作为 `ProcessName`）；`bridge.BuildProfile` 为每个目标进程生成携带对应 `Username` 的 `ProxyConfig`；
       - **若路径 B 兜底**：单目标进程接管时直接标注该进程名；多进程接管时在独立于诊断日志的轻量解析器中关联来源进程并优雅降级；
    2. 前端连接表支持紧凑展示来源进程名徽标（仅当记录含 `processName` 时显示，保持极简观感），并允许搜索框直接按进程名筛选连接。
  - **涉及的主要文件/模块**：
    - `internal/socks5/server.go`、`internal/socks5/server_test.go`
    - `internal/bridge/profile.go`、`internal/bridge/manager.go`、`internal/bridge/bridge_test.go`
    - `internal/web/static/table.js`、`internal/web/static/style.css`
  - **可验证的完成标准**：
    - 运行 `go test -race -v ./internal/socks5/... ./internal/bridge/... ./internal/web/...` 全部通过；
    - 单测覆盖 RFC 1929 合法/非法凭证与无认证兼容（路径 A）或单/多进程归属标注（路径 B），前端搜索关键词可按进程名过滤记录。

- [ ] **T3.4 升级统一 SSE 事件总线（`connections` / `bridge` / `policy` / `health`）并移除前端 2s 轮询**
  - **前置依赖**：`T2.7`, `T3.3`
  - **具体改动目标**：
    1. 为 `bridge.Manager` 增加轻量状态/日志变更订阅机制（`Subscribe()`，非阻塞单槽通知，同 `tracker` 模式）；
    2. 扩展 `GET /api/connections/stream` 为多事件 SSE 通道：完全保留 `event: connections` 兼容，同时按 100ms 合并推送 `event: bridge`（状态与日志变化）及 `event: policy`（配置与覆盖规则热变更，支持多标签即时同步）；
    3. 前端 `stream.js` / `app.js` 消费多事件流，**彻底删除 `window.setInterval(fetchBridgeStatus, 2000)`**，并监听 `document.visibilitychange` 在页面重新可见时执行一次轻量状态对齐。
  - **涉及的主要文件/模块**：
    - `internal/bridge/manager.go`、`internal/bridge/bridge_test.go`
    - `internal/web/server.go`、`internal/web/server_test.go`
    - `internal/web/static/stream.js`、`internal/web/static/app.js`
  - **可验证的完成标准**：
    - 运行 `go test -race -v ./internal/bridge/... ./internal/web/...` 全部通过；
    - 新增 SSE 集成测试：启动/停止 Bridge 或修改覆盖规则后，已连接的 SSE 客户端在 `< 300ms` 内收到对应 `event: bridge` / `event: policy` 帧；
    - 前端空闲状态下（无流量、无状态变更）除 15s SSE 心跳外不再产生任何周期性 HTTP 轮询请求。

#### Phase 3 阶段验收条件
- [ ] `go vet ./...` 与 `go test -race -cover ./...` 100% 通过；
- [ ] 普通 SOCKS5 模式与透明接管模式下均可正确展示连接来源进程并支持按进程名搜索；
- [ ] 前端彻底移除 2 秒固定轮询，Bridge 状态/日志/配置变更通过统一 SSE 实时推送且空闲零额外 HTTP 请求；
- [ ] `.\scripts\build.ps1` 构建、测试与便携包校验全链路通过，发布文档与 `SPEC.md` 同步完毕。
