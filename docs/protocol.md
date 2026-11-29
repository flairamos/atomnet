# 线协议 v1

## 1. 传输约定

- 所有报文封装在 DTLS 1.2 记录中，走 UDP。
- 一次 `Write` 恰好产生一个报文；接收方一次 `Read` 恰好得到一个报文。应用层不做流式拼接。
- 单个报文（含头）**不得超过 1200 字节**。超出的报文一律丢弃，不回复错误。
- 字节序一律为大端。

## 2. 固定头（20 字节）

| 偏移 | 字段 | 类型 | 说明 |
|---|---|---|---|
| 0 | ver | u8 | 当前为 1；不匹配直接丢弃 |
| 1 | type | u8 | 见下表 |
| 2 | flags | u8 | 保留，必须为 0 |
| 3 | ttl | u8 | 剩余跳数；中继每转发一次减 1，为 0 丢弃 |
| 4 | id | u64 | 路由/会话标识，由发起方随机生成 |
| 12 | seq | u32 | 会话内序号，每个方向独立递增 |
| 16 | reserved | u32 | 必须为 0 |

`id` 同时承担"路由钉住"和"会话标识"两个作用：`LOOKUP` 建立它，`OPEN`/`DATA` 复用它。

## 3. 类型

| 值 | 名称 | 方向 | 说明 |
|---|---|---|---|
| 0x01 | REGISTER | 客户端→中继 | 注册设备身份 |
| 0x02 | REGISTERED | 中继→客户端 | 注册成功，返回 TTL |
| 0x03 | KEEPALIVE | 客户端→中继 | 续期在线状态 |
| 0x10 | LOOKUP | 客户端→中继 | 查询目标是否在线 |
| 0x11 | FOUND | 中继→客户端 | 目标在线 |
| 0x12 | NOT_FOUND | 中继→客户端 | 目标不在线 |
| 0x20 | OPEN | 客户端→中继→客户端 | 端到端握手首包 |
| 0x21 | OPEN_ACK | 客户端→中继→客户端 | 端到端握手应答 |
| 0x22 | DATA | 双向 | 端到端密文 |
| 0x23 | REJECT | 客户端→中继→客户端 | 拒收 |
| 0x30 | PEER_PING | 中继↔中继 | 心跳 |
| 0x31 | PEER_PONG | 中继↔中继 | 心跳应答 |
| 0x32 | PEER_BYE | 中继↔中继 | 优雅下线 |
| 0x36 | PEER_HELLO | 中继↔中继 | 通告自身地址 |
| 0x37 | PEER_REF | 中继↔中继 | 通告已知的其他中继 |
| 0x38 | PEER_CHALLENGE | 接受方→拨号方 | 认证挑战 |
| 0x39 | PEER_AUTH | 拨号方→接受方 | 证书 + 签名应答 |
| 0x40–0x42 | FILE_* | 双向 | 保留类型；文件传输实际走 DATA 内的应用层消息，见 §4.11 |

## 4. 消息定义

### 4.1 REGISTER

```
device_id  [16]
ed_pub     [32]   Ed25519 公钥
x_pub      [32]   X25519 公钥
ts          i64   Unix 秒
sig        [64]   Ed25519( device_id ‖ ed_pub ‖ x_pub ‖ ts )
```

中继校验：

1. `device_id == blake2b256(ed_pub)[:16]`；
2. 签名有效；
3. `|now - ts| ≤ 10 分钟`。

任一失败：关闭连接，不回错误（避免被用作探测反馈）。

成功后回复 `REGISTERED{ttl:u16}`，并用报文头里的 `id` 回显。

### 4.2 KEEPALIVE

无载荷。中继刷新该连接的在线状态。发送周期 10s，注册 TTL 30s。

### 4.3 LOOKUP

```
target [16]
nonce  [8]
```

中继在本地表中命中：安装 `route(id) = (发起方, 目标)`，回 `FOUND`。

未命中且报文头 `ttl > 0` 且存在对等体：把 `ttl-1` 后转发给所有已验证的对等体（不回发给来源），并登记 `pending[id]` 等待应答。
`pending` 保存原查询的 `target`、`nonce` 和接收转发的对端集合；只有集合内的对端才能应答，且 `FOUND`/`NOT_FOUND` 的 `target` 与 `nonce` 必须和原查询一致。
收到一个 `FOUND` 立即安装路由并回传；只有所有对端都回了 `NOT_FOUND`，或 1.5s 超时，才回 `NOT_FOUND`。一个快的"未命中"不能覆盖另一个对端的"命中"。
未命中且无处可转：回 `NOT_FOUND`。

客户端发起的查询固定 `ttl = 1`，因此最多允许一跳中继转发。中继收到查询后会把这个值收敛到 1，防止伪造的超大 TTL 在联邦中递归扩散。路径上的中继通过"不回发给来源"避免两台中继之间来回反弹。

### 4.4 FOUND

```
target    [16]
relay_id  [8]    证书指纹前 8 字节
next_hop  [8]    下一跳标识（本机时为自身）
nonce     [8]    原样回显
```

### 4.5 NOT_FOUND

```
target [16]
nonce  [8]
```

### 4.6 OPEN

```
from    [16]     发起方 device_id
ed_pub  [32]     发起方 Ed25519 公钥
target  [16]     接收方 device_id
sig     [64]     Ed25519( from ‖ ed_pub ‖ target ‖ body )
body    [...]    第一段 Noise IK 报文，中继不解析
```

中继行为：

- 若 `target` 是本机在线设备：安装路由并把**原始报文**转发给它；
- 若已有该 `id` 的路由：按路由转发；
- 否则丢弃。

接收方必须校验（中继不可信，不能由它决定"谁在呼叫"）：

1. `target == 自己的 device_id`；
2. `blake2b256(ed_pub)[:16] == from`；
3. `sig` 有效。

任一失败即静默丢弃。校验通过后进入 Noise IK responder 握手，检查本地黑名单：命中则回 `REJECT`（或静默丢弃），否则回 `OPEN_ACK`。

### 4.7 OPEN_ACK

载荷为第二段 Noise IK 报文，中继按 `id` 原样转发。

### 4.8 DATA

载荷为端到端密文。中继只按 `id` 查路由并转发，不解析、不改写、不缓存。

### 4.9 REJECT

```
reason [1]
```

中继收到后转发给会话对端，并删除该 `id` 的路由。

### 4.10 中继间消息

中继之间的连接也是 DTLS，但**不启用客户端证书**：DTLS 只用来加密和让拨号方验证接受方的证书指纹；拨号方的身份由下面的挑战-应答证明。

| 消息 | 载荷 | 说明 |
|---|---|---|
| PEER_CHALLENGE | `nonce [8]` | 接受方在连接建立后立即发送 |
| PEER_AUTH | `cert_len u16 ‖ cert_der ‖ nonce [8] ‖ sig_len u16 ‖ sig` | 拨号方用自己的证书私钥对 `nonce ‖ 自己的指纹 ‖ 接受方指纹` 做 ECDSA-SHA256 签名 |
| PEER_HELLO | `device_addr ‖ peer_addr ‖ epoch u64` | 通告自己两个监听地址 |
| PEER_REF | `relay_id [32] ‖ device_addr ‖ peer_addr ‖ hops u8` | 通告已知的其他中继（仅用于发现，不自动建链） |
| PEER_PING / PONG | `nonce u64 [‖ load u8]` | 10s 心跳 |
| PEER_BYE | `relay_id [32]` | 优雅下线 |

认证流程：

```
接受方                         拨号方
  │── PEER_CHALLENGE(nonce) ──►│
  │◄─ PEER_AUTH(cert, nonce,   │
  │             sig) ──────────│
  │ 校验 nonce 与本连接发出的一致 │
  │ 校验指纹在配置中             │
  │ 校验签名 = nonce‖拨号方指纹  │
  │            ‖接受方指纹       │
  │ 标记 verified               │
  │── PEER_HELLO + PEER_REF ──►│
  │◄─ PEER_HELLO + PEER_REF ───│  拨号方已由 DTLS 指纹认证，收到后回送通告
```

两边的 `verified` 都置位后才允许转发业务报文；10s 内未完成认证的连接会被关闭。

补充约束：

- 只有**拨号方**应答 `PEER_CHALLENGE`，**接受方**只校验 `PEER_AUTH`。接受方不应答挑战，否则会变成任意 nonce 的签名预言机。
- `PEER_AUTH.nonce` 必须等于本连接刚发出的 challenge；仅校验签名不足以阻止重放。
- 签名必须同时绑定**接受方指纹**。否则一个被信任的恶意对等体可以先向目标中继索取 challenge，再让被冒充者在一条发往自己的链路上签同一个 nonce，从而跨中继重放。
- 认证完成前，`PEER_HELLO`、`PEER_REF`、查找和转发报文一律丢弃。

### 4.11 应用层消息（DATA 内）

`DATA` 的明文以 1 字节 `kind` 开头：

| kind | 名称 | 载荷 |
|---|---|---|
| 1 | 文字 | `msg_id u64 ‖ utf8` |
| 2 | FILE_OFFER | `file_id u64 ‖ size u64 ‖ chunk u16 ‖ sha256 [32] ‖ name_len u8 ‖ name` |
| 3 | FILE_GET | `file_id u64 ‖ index u32` |
| 4 | FILE_CHUNK | `file_id u64 ‖ index u32 ‖ data` |
| 5 | FILE_DONE | `file_id u64` |
| 6 | RTP | 一个完整的 RTP 包（≤1100 字节），不重组、不解码、不缓存 |

文件传输是接收方驱动的拉块：接收方按窗口 8 发 `FILE_GET`，500ms 未收到就重发；收齐后校验 SHA-256，再发 `FILE_DONE`。中继只转发这些 DATA，不缓存、不落盘。

## 5. 流程

### 5.1 上线

```
Client          Relay
  │── DTLS 握手 ──►│
  │◄─ Certificate ─│  客户端比对指纹
  │── REGISTER ───►│
  │◄─ REGISTERED ──│
  │── KEEPALIVE ──►│  每 10s
```

### 5.2 查找并建立会话

```
A                R1               R2               B
│── LOOKUP(B) ──►│                │                │
│                │── LOOKUP ─────►│                │
│                │◄─ FOUND ───────│                │
│◄─ FOUND ───────│                │                │
│── OPEN(B, n1) ►│── OPEN ───────►│── OPEN ───────►│
│                │                │◄─ OPEN_ACK ────│
│◄─ OPEN_ACK ────│◄─ OPEN_ACK ────│                │
│── DATA ───────►│── DATA ───────►│── DATA ───────►│
```

`LOOKUP` 与 `OPEN` 可以背靠背发送：中继在收到 `OPEN` 时若本地命中也会安装路由。

### 5.3 断开

- 客户端主动关闭 DTLS 连接 → 中继立即删除在线表项。
- 心跳停止超过 30s → 在线表 GC 删除。
- 连接空闲 45s → 中继关闭连接。
- 路由 60s 无流量 → 自动过期。

## 6. 大小预算

```
UDP 载荷上限                 1200
− DTLS 1.2 AES-GCM 记录开销    37
− atomnet 固定头               20
− Noise AEAD tag               16
= 1127 字节可用
```

因此：文字与文件块取 1000 字节，RTP 整包取 1100 字节。

## 7. 校验与错误处理

| 情况 | 处理 |
|---|---|
| 版本不匹配 | 丢弃 |
| 报文超过 1200 字节 | 丢弃 |
| 未知类型 | 忽略 |
| 未注册连接发送 REGISTER 之外的报文 | 忽略 |
| REGISTER 校验失败 | 关闭连接 |
| 路由不存在 | 丢弃（不回错误，符合无保证语义） |
| 目标不在线 | LOOKUP 回 NOT_FOUND |

中继不产生任何内容相关的日志：不记录载荷、不记录公钥、不记录 `device_id` 明文（debug 级别除外，生产环境应关闭）。

## 8. 版本演进

- `ver` 不匹配即丢弃，不做协商。
- 新类型只增不改；旧实现忽略未知类型。
- 字段只追加到载荷尾部，不改变已有偏移。
