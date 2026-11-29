# 架构与实现

本文解释 atomnet 是怎么写出来的：分了几层、每层在哪个文件、一次通信在代码里走了哪些函数、为什么这样设计。

配套阅读：[protocol.md](protocol.md)（线格式）、[crypto.md](crypto.md)（密钥与威胁模型）、[federation.md](federation.md)（多中继，尚未实现）。

---

## 1. 角色与分层

系统里只有三种角色：

| 角色 | 进程 | 职责 |
|---|---|---|
| 设备 | `atomnet-cli`（未来是 Win/Android App） | 持有身份密钥、发起/接受会话、端到端加解密 |
| 中继 | `relayd` | DTLS 接入、在线表、查找、路由钉住、盲转发 |
| 对等中继 | `relayd` | 拓扑同步与跨服务器转发（v1：一跳直连） |

协议栈自下而上：

```
┌──────────────────────────────────────────┐
│ 应用     文字 / 文件 / RTP                │  core/client
├──────────────────────────────────────────┤
│ 端到端   Noise IK 握手 + AEAD 数据        │  core/secure
├──────────────────────────────────────────┤
│ 身份     Ed25519 / X25519 / device_id     │  core/identity, internal/id
├──────────────────────────────────────────┤
│ 跳间     DTLS 1.2 + 证书指纹固定           │  core/link, relayd/internal/server
├──────────────────────────────────────────┤
│ 传输     UDP（单报文 ≤1200B）              │  pion/dtls 内部
└──────────────────────────────────────────┘
```

**中继只解到第 4 层**：它能看到 20 字节头、`route_id`、包大小和时间，但 `DATA` 的载荷在第 2 层就被加密，中继没有任何密钥。

---

## 2. 代码地图

```
atomnet/
├─ internal/                 跨端共享，不含业务
│  ├─ id/                    device_id 派生、base32+校验和
│  ├─ wire/                  20 字节头、全部消息编解码
│  ├─ certs/                 自签证书、指纹、指纹固定校验
│  └─ ratelimit/             内存令牌桶
│
├─ relayd/                   中继
│  ├─ cmd/relayd/            入口：读配置、生成证书、信号处理
│  └─ internal/
│     ├─ config/             JSON 配置与默认值
│     ├─ registry/           在线表（device_id → 连接）
│     ├─ route/              路由表（route_id → 两个 device_id）
│     └─ server/             DTLS 监听、消息分发、转发、限速
│
├─ core/                     设备端
│  ├─ identity/              密钥生成/存储、联系人卡片
│  ├─ link/                  DTLS 客户端，指纹校验
│  ├─ secure/                Noise IK、会话、重放窗口
│  └─ client/                注册、查找、建会话、收发文字
│
└─ cmd/atomnet-cli/          命令行客户端
```

每个文件的职责：

| 文件 | 内容 |
|---|---|
| `internal/wire/wire.go` | `Header`、`Build`、`ParseHeader`、各消息的 `Marshal`/`Parse` |
| `internal/id/id.go` | `blake2b256(ed_pub)[:16]`，`Encode`/`Decode`/`Group` |
| `internal/certs/certs.go` | `Generate`/`Load`/`Ensure`、`Fingerprint`、`VerifyPinned` |
| `relayd/internal/server/server.go` | 全部中继逻辑，约 350 行 |
| `relayd/internal/registry/registry.go` | 在线表 + 连接写串行化 |
| `relayd/internal/route/route.go` | 双向路由表 |
| `core/identity/identity.go` | 密钥、联系人卡片二进制格式与 JSON 编解码 |
| `core/link/link.go` | `dtls.Dial` + `HandshakeContext` + 固定指纹 |
| `core/secure/secure.go` | Noise IK 握手、`Session.Seal/Open`、重放窗口 |
| `core/client/client.go` | 单连接客户端：读循环、等待通道、会话表 |
| `core/client/file.go` | 文件拉块：发送端分块、接收端窗口/重试/SHA-256 校验 |
| `cmd/atomnet-cli/main.go` | 全部子命令 |
| `cmd/atomnet-cli/ui.go` | 本地 HTTP API + 内嵌 Web UI（SSE 推送消息/文件事件） |
| `cmd/atomnet-cli/doctor.go` | 诊断检查（身份、配置、数据目录、握手） |

---

## 3. 一次通信的完整路径

### 3.1 启动与注册

```
atomnet-cli                     relayd
    │                              │
    │──── DTLS ClientHello ───────►│  WithOnConnectionAttempt 先过限速
    │◄─── Certificate(自签) ───────│
    │  校验 SHA-256 == 配置指纹     │
    │──── REGISTER ───────────────►│  handleRegister
    │                              │   1. id.FromEd25519(ed_pub) == device_id
    │                              │   2. ed25519.Verify(sig)
    │                              │   3. |now-ts| ≤ 10min
    │                              │   4. registry.Register
    │◄─── REGISTERED ──────────────│
    │                              │
    │──── KEEPALIVE 每 10s ───────►│  registry.Touch
```

代码路径：

- 客户端：`client.Dial` → `link.Dial` → `dtls.Dial` + `HandshakeContext` → `client.register` → `send(TypeRegister)`。
- 中继：`Server.Serve` → `ln.Accept()`（DTLS 握手在此完成）→ `go s.handle(conn)` → `handleRegister`。

注册失败时中继**直接关闭连接、不回错误**，避免把校验结果变成探测信号。

### 3.2 查找

```
A ── LOOKUP{target=B, id=r1} ──► Relay
Relay: registry.Get(B) 命中？
   命中 → route.Install(r1, A, B); 回 FOUND
   未命中 → 回 NOT_FOUND
```

代码：`client.Lookup` 生成随机 `r1`，把 `chan bool` 放进 `lookupWait[r1]`；读循环收到 `FOUND`/`NOT_FOUND` 后调用 `resolveLookup`，把结果送回等待者。

`LOOKUP` 里的 `id` 只用一次；路由真正建立发生在 `OPEN` 或 `LOOKUP` 命中时。

### 3.3 建立会话（最关键的一段）

```
A                                          B
│── OPEN{from=A, ed=A.pub, target=B,       │
│        sig=Sign(...), body=noise_msg1} ─►│
│                                          │ 1. 校验 target == 自己
│                                          │ 2. 校验 id.FromEd25519(ed) == from
│                                          │ 3. 校验 ed25519.Verify(sig, SignedData)
│                                          │ 4. Noise IK responder: Read(msg1)
│                                          │ 5. 从握手取出 A 的 X25519 公钥
│                                          │ 6. Write → msg2 + 会话密钥
│◄──── OPEN_ACK{body=noise_msg2} ──────────│
│ 7. Noise IK initiator: Read(msg2)        │
│ 8. 得到会话密钥                           │
```

**为什么 `OPEN` 里要带签名**：中继不可信。如果 `from` 只由中继填写，中继可以把任意人伪造成呼叫者。签名把 `from / ed_pub / target / noise_msg1` 绑在一起，中继改任何一个字节都会验签失败。

**为什么用 Noise IK**：发起方知道接收方的静态公钥（联系人卡片里有 X25519 公钥），接收方在第一条消息里学到发起方身份。这正是"公开公钥即地址"的模型。KK 要求双方预先互知，不能满足"陌生人凭公钥发消息"。

**prologue**：`"atomnet/v1" || route_id(8) || from(16) || to(16)`。它把握手绑定到这一次具体的路由和双方身份，防止跨会话重放。

代码：`client.OpenSession`（发起方）与 `client.handleOpen`（接收方），底层是 `secure.NewInitiator` / `secure.NewResponder`。

### 3.4 发送与接收

```
A: plaintext = kind(1) ‖ msg_id(8) ‖ text
   seq, ct = session.Seal(plaintext)
   DATA{id=r1, seq=seq, payload=ct} ──► Relay ──► B
B: pt = session.Open(seq, ct)
   校验重放窗口 → 解出 text → 回调 OnMessage
```

`secure.Seal`：

```go
s.seq++
s.tx.SetNonce(uint64(s.seq))   // 显式 nonce = 报文头里的 seq
ct, _ := s.tx.Encrypt(nil, nil, plaintext)
```

`secure.Open` 先过 64 位滑动窗口，再 `SetNonce(seq)` 解密。

**为什么要显式 nonce**：Noise 的 `CipherState` 默认每加密一次就把 nonce 加一。UDP 会丢包、乱序，如果依赖隐式递增，丢一个包之后所有后续包都解不开。用报文头里的 `seq` 作为 nonce，接收方可以按任意顺序解密，同时用窗口拒绝重放。

### 3.5 保活与回收

| 事件 | 客户端 | 中继 |
|---|---|---|
| 每 10s | `KEEPALIVE` | `registry.Touch` 刷新 `LastSeen` |
| 30s 无心跳 | — | `registry.GC` 删除在线表项 |
| 45s 无任何报文 | — | 读超时，关闭连接 |
| 60s 无数据 | — | `route.GC` 删除路由 |
| 主动关闭 | `Close()` | 读错误 → `registry.Remove` |

### 3.6 跨中继转发

每台中继有两个 UDP 监听：

- `listen`：设备接入，DTLS 单向认证（设备校验中继指纹）。
- `peer_listen`：中继互连，同样是 DTLS 单向认证，**拨号方**校验接受方指纹，接受方再用挑战-应答验证拨号方（见 [protocol.md §4.10](protocol.md)）。

路由表里的 `Side` 有两种：

```go
type Side struct {
    Device [16]byte   // 本机设备
    Peer   [32]byte   // 对等体中继的证书指纹
    IsPeer bool
}
```

一次跨中继的查找：

```
A ──LOOKUP(id=r1,ttl=1)──► R1 ──LOOKUP(id=r1,ttl=0)──► R2
                                                      │ 本地命中
A ◄────────FOUND────────── R1 ◄────────FOUND──────────┘
R1: route(r1) = {A, R2}      R2: route(r1) = {R1, B}
```

之后 `OPEN`/`DATA` 只带 `r1`，每跳用 `route.Other(r1, from)` 找到另一侧。`pending` 表用 `r1` 关联"等待中的查找"、上游、`target`/`nonce` 以及本次转发给了哪些对端。只有被转发的对端、且 `target`/`nonce` 完全匹配的应答才有效；所有对端都回 `NOT_FOUND` 或 1.5 秒超时才向上游回 `NOT_FOUND`。这样快的"未命中"不会覆盖另一个对端的"命中"。

中继互连的认证没有用 mTLS：`pion/dtls` 的客户端证书路径在本地复现时握手不收敛，因此改成应用层的 `PEER_CHALLENGE` + `PEER_AUTH`（证书 + ECDSA-SHA256 签名），复用已经验证可用的服务器认证路径。接受方要求应答中的 nonce 与本连接发出的挑战一致，且只有拨号方应答挑战；签名同时绑定拨号方和接受方的证书指纹，因此既能防止跨连接重放，也能防止被信任的恶意对等体借道签名预言机冒充其他中继。

### 3.7 文件传输

文件不经过中继的特殊处理，全部是 `DATA` 里的应用层消息（kind 2–5）。接收方驱动：

```
发送方                         接收方
  │── FILE_OFFER(size,sha256) ─►│
  │◄─ FILE_GET(0) ──────────────│  窗口 8
  │── FILE_CHUNK(0) ───────────►│
  │◄─ FILE_GET(1) ... ──────────│
  │                              │  丢块 500ms 后重发 GET
  │◄─ FILE_DONE ────────────────│  收齐 + sha256 通过后
```

- 块大小 1000 字节，单包明文 `1+8+4+1000`，加密后仍在 1200 字节内。
- 发送端只做 `ReadAt(index*chunk)`，不缓存整个文件；接收端写临时文件 `.part`，校验通过后 rename。
- 状态分别在 `Client.sends` / `Client.recvs`，按 64 位 `file_id` 索引，读循环里直接分发，不阻塞。
- 任一端退出，传输自然中断；没有断点续传。

### 3.8 音视频透传

RTP 走 `DATA` 的 kind 6：一个 RTP 包 = 一个端到端 AEAD 报文，最大 1100 字节。中继和客户端都不重组、不缓存、不重传；抖动缓冲、丢帧恢复、编解码都在端点。

`atomnet-cli rtp` 是一个 UDP 隧道：本地 `local` 端口收到的包 → 会话；会话收到的包 → 本地 `deliver-to` 地址。这样可以直接用 ffmpeg/gstreamer 验证链路，而不需要先写一个完整的媒体栈。

### 3.9 本地 UI 与 HTTP API

`atomnet-cli ui` 启动一个只监听 `127.0.0.1` 的 HTTP 服务，内嵌一份单页应用：

| 端点 | 作用 |
|---|---|
| `GET /` | 内嵌 HTML |
| `GET /api/state` | 身份、中继、联系人、连接状态、统计、下载列表 |
| `POST /api/relay` | 保存中继并重连 |
| `POST /api/contacts` | 解析并保存联系人卡片 |
| `POST /api/send` | 发文字 |
| `POST /api/sendfile` | 上传并发送文件 |
| `GET /api/events` | SSE：消息、文件、会话、状态 |
| `GET /api/doctor` | 诊断结果 |
| `GET /downloads/…` | 已接收文件 |

UI 进程自己持有一个 `client.Client`，回调里把事件广播给所有 SSE 订阅者。没有登录，所以默认只绑定回环地址；这是有意的取舍——本机用户本来就能读取 `identity.json`。

Windows 桌面版（`apps/desktop`）复用同一套配置、身份与诊断代码，但把服务方法直接绑定给 Wails，前端用 `window.go.main.App.*` 调用、用 Wails 事件接收消息，不再经过 HTTP。Android 不能用 Wails（官方无支持），可行路线见 [android.md](android.md)。

---

## 4. 并发模型

### 4.1 中继

- 每个 DTLS 连接一个 goroutine：`Serve` 里 `go s.handle(conn)`。
- 连接内串行读；转发写是并发安全的，因为 `registry.Conn.WritePacket` 用互斥锁包住 `dtls.Conn.Write`。
- 三张表各自加锁：`registry` 用 `RWMutex`，`route` 用 `Mutex`。
- GC 由一个 5s 的 ticker goroutine 驱动。
- 没有任何跨连接的共享队列，也不缓冲数据包——转发是"读到就写"，写失败就丢。

### 4.2 客户端

- 一个读循环 goroutine（`readLoop`），唯一的 `Recv` 调用者。
- 一个保活 goroutine（`keepaliveLoop`）。
- 调用方（`Lookup`、`OpenSession`）通过 map + channel 等结果：
  - `lookupWait[routeID] chan bool`
  - `ackWait[routeID] chan []byte`
- 会话表 `sessions[routeID]`、`byPeer[deviceID]` 由 `Client.mu` 保护。
- 回调（`OnMessage`/`OnSession`）在读循环里调用，回调里不要阻塞太久，否则会卡住收包。

### 4.3 连接与关闭

`Client.Close` 用 `sync.Once` 保证只关一次：先 `close(closed)`，再关 DTLS。读循环出错时调用 `fail`，同样走 `closeOnce`，并把错误存进 `err` 供 `Wait()` 返回。

---

## 5. 密码学实现细节

### 5.1 跳间 DTLS

```go
conn, err := dtls.Dial("udp", raddr, &dtls.Config{
    InsecureSkipVerify:    true,
    VerifyPeerCertificate: certs.VerifyPinned(fingerprint),
    MTU:                   wire.MaxPacket,
})
conn.HandshakeContext(ctx)
```

- `InsecureSkipVerify` 关闭的是 X.509 链校验（自签证书没有链可校），**不是**关闭身份校验；真正的校验在 `VerifyPeerCertificate` 里做指纹比对。
- 注意 `pion/dtls` 的握手是懒执行的：`Dial` 返回后必须调用 `HandshakeContext`，否则错误会延迟到第一次读写才出现。`link.Dial` 已经处理。
- 中继证书用 ECDSA P-256 自签，`relay_id` 取证书 SHA-256 的前 8 字节，放进 `FOUND` 给客户端做提示。

### 5.2 端到端 Noise

```go
noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashSHA256)
noise.NewHandshakeState(noise.Config{
    Pattern:       noise.HandshakeIK,
    StaticKeypair: noise.DHKey{Private: xPriv[:], Public: xPub[:]},
    PeerStatic:    peerXPub[:],   // 仅发起方
    Prologue:      prologue,
})
```

握手结束后返回两个 `CipherState`：第一个是发起方→接收方，第二个是接收方→发起方。`secure.session` 按角色交换：

```go
if h.initiator { s.tx, s.rx = first, second } else { s.tx, s.rx = second, first }
```

### 5.3 重放窗口

64 位位图 + 最大序号：

```
seq > rxMax:  窗口左移 (seq-rxMax)，置 bit0，rxMax = seq
seq ≤ rxMax:  diff = rxMax-seq
              diff ≥ 64        → 拒绝
              bit(diff) 已置位  → 拒绝
              否则置位并接受
```

实现在 `secure.Session.accept`，有单测覆盖乱序、重放、篡改。

### 5.4 身份绑定

`device_id = blake2b256(ed_pub)[:16]`。注册、`OPEN` 两处都会重新派生并比对，所以：

- 不能拿别人的 `device_id` 注册（没有对应 Ed25519 私钥签不出 `REGISTER`）；
- 不能伪造 `OPEN` 的呼叫者（签名覆盖全部字段）。

X25519 公钥不参与 `device_id` 派生，但通过联系人卡片分发，并在 Noise IK 中作为静态密钥使用。

---

## 6. 设计取舍

| 决定 | 原因 | 代价 |
|---|---|---|
| 纯 UDP，不用 QUIC | 产品要求；实时媒体不能有队头阻塞 | 自己处理分片、非可靠语义；部分网络不可用 |
| 全部经中继，不打洞 | 砍掉 NAT 穿透这个最大的不确定性 | 延迟 +1 跳，带宽成本在运营者 |
| 无 ACK、无重传 | 状态最少，中继零缓存 | 用户无法知道是否送达 |
| 公钥即地址、无账号 | 无中心身份库，部署简单 | 无找回、无撤销、可被骚扰 |
| 自签证书 + 指纹固定 | 不依赖 CA，适合自建 | 换证书要改所有配置 |
| 中继只做盲转发 | 内容安全不依赖中继 | 元数据仍暴露 |
| 内存表 + TTL | 重启即清空，符合"不存储" | 重启后所有会话失效 |

---

## 7. 测试与代码阅读建议

```
go test ./...
```

| 测试 | 覆盖 |
|---|---|
| `internal/id` | 派生确定性、编码往返、校验和 |
| `internal/wire` | 头/各消息编解码、超长拒绝 |
| `core/secure` | 握手、双向加密、乱序、重放、篡改 |
| `relayd/internal/server` | 真实 DTLS 注册/查找/转发、伪造签名、指纹不匹配 |
| `relayd/internal/server/client_test.go` | 两个客户端经中继端到端收发 |

建议阅读顺序：

1. `internal/wire/wire.go` — 先看懂报文长什么样。
2. `docs/protocol.md` — 对照字段看流程。
3. `relayd/internal/server/server.go` — 中继如何路由。
4. `core/secure/secure.go` + 测试 — 加密与重放。
5. `core/client/client.go` — 客户端如何把上面拼起来。
6. `cmd/atomnet-cli/main.go` — 用户看到的样子。

---

## 8. 尚未实现

| 模块 | 说明 |
|---|---|
| 多跳联邦 | v1 只支持直连对等体一跳；三台链式拓扑不转发 |
| 原生界面 | 当前是浏览器 UI；Windows/Android 原生壳可复用同一套 HTTP API |
| 系统密钥库 | 目前 CLI 明文私钥文件（0600），桌面/移动端接入 DPAPI / Keystore |
| 重连与续传 | 客户端断线不自动重连；文件不支持断点续传 |
| 指标端点 | 只有日志与 `doctor`，没有 Prometheus 之类的指标 |
