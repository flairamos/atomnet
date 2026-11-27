# 联邦：拓扑同步与在线目录

> 状态：**设计完成，尚未实现**（M3）。M1 的中继只处理单机内的注册、查找和转发。

联邦要回答两个完全不同的问题，必须用两套机制，不能合并：

| | 同步 A：拓扑 | 同步 B：在线目录 |
|---|---|---|
| 问题 | 有哪些中继、怎么连、还活着吗 | 设备 X 当前挂在哪台中继 |
| 变化频率 | 分钟级 | 秒级 |
| 数据量 | 几十条 | 每次一个查询 |
| 谁改 | 运营者（签名） | 设备自己注册 |
| 出错后果 | 路由黑洞、环路 | 误判在线/离线 |

把"服务器地址"当成"在线状态"广播，会同时泄露在线状态并让流量随设备数线性增长。

---

## 1. 拓扑同步

### 1.1 PeerEntry

```
PeerEntry {
  relay_id  : [32]  中继证书指纹（SHA-256）
  addrs     : [ip:port]  至少一个
  next_hop  : [32]  直连时为自身
  hops      : u8    1 = 直连，2 = 经一跳
  epoch     : u64   配置版本，单调递增
  ttl       : u16   秒
  sig       : [64]  Ed25519(条目序列化内容)
}
```

### 1.2 来源

- **直连对等体**：写在配置文件 `peers` 里，带证书指纹。`epoch = ∞`，永不被自动条目覆盖。
- **传递对等体**：从 `PEER_ANNOUNCE` 学到，`hops ≤ 2`，仅在没有直连路径时使用。

### 1.3 消息（都走中继间的 DTLS mTLS 连接）

```
PEER_ANNOUNCE { relay_id, addrs[], epoch, path[], hops, ttl, sig }
PEER_SYNC_REQ { from_epoch, nonce }
PEER_SYNC_RSP { entries[], epoch, nonce }
PEER_PING     { nonce }
PEER_PONG     { nonce, load }     // load: 0-100，用于避开过载节点
PEER_BYE      { relay_id }
```

### 1.4 触发

| 事件 | 动作 |
|---|---|
| 启动 | 向每个直连对等体发 `PEER_SYNC_REQ(from_epoch=0)` |
| 每 5 分钟 | 增量同步 |
| 配置变更 | `epoch+1`，广播 `PEER_ANNOUNCE` |
| 心跳连续 3 次失败 | 标记 DOWN，向其余节点拉增量 |
| 优雅下线 | 广播 `PEER_BYE` |

### 1.5 防投毒

1. 只接受能验签的条目；签名公钥必须等于 `relay_id`。
2. `epoch` 必须严格大于本地已知值；回退条目丢弃。
3. `path` 中出现自身 → 丢弃（环路）。
4. `hops > 2` → 丢弃。
5. 条目上限 64，地址上限 4。
6. 手工配置优先级最高；自动条目不能降级手工条目。
7. 运营者可拉黑 `relay_id`，拉黑列表同样参与签名。

### 1.6 失效检测

- 10s 一次 `PEER_PING`，连续 3 次无 `PEER_PONG` → DOWN。
- DOWN 后保留配置、停止转发、每 30s 重试一次。
- 恢复后先做增量同步，再重新启用。

---

## 2. 在线目录

### 2.1 中继内存中的三张表

```
LocalReg : device_id -> { conn, last_seen }        TTL 30s
DirCache : device_id -> { relay_id, expires }      TTL 30s
NegCache : device_id -> { expires }                TTL 10s
```

### 2.2 多跳查找

```
A → R1 : LOOKUP{target, id, ttl=2, path=[R1]}
R1 本地命中          → FOUND
R1 命中 DirCache     → FOUND{relay_id=缓存, next_hop=缓存}
R1 未命中            → 转发给所有直连对等体（path 中已有的跳过），ttl-1
R2 命中              → FOUND，沿途安装 id → {fwd, rev}
ttl=0 或 400ms 超时  → NOT_FOUND
```

- `path` 是转发路径向量，用来防环；只在 `LOOKUP` 里出现，`DATA` 里不出现。
- 返回路径：每跳记录 `nonce → prev_hop`（5s），`FOUND` 沿原路返回，不做源路由。
- 支持 2 跳；超过 2 跳的中继拓扑不在本版本范围内。

### 2.3 路由钉住

- `FOUND` 沿途安装 `id → next_hop`（正向）与 `prev_hop`（反向），TTL 60s。
- 之后 `OPEN` / `DATA` 只带 `id`，中继查表转发，不再查询。
- 最后一跳剥离路由字段，只把端到端密文交给接收方。

### 2.4 缓存

| 结果 | TTL | 失效条件 |
|---|---|---|
| 在线 | 30s | 目标断开、发送失败、到期 |
| 不在线 | 10s | 目标重新注册（本机注册时清 NegCache） |
| 路由 | 60s | 到期、目标断开 |

### 2.5 防放大与限速

- `LOOKUP`/`FOUND` 定长小包，响应不大于请求。
- 每源 IP 的 `LOOKUP` 速率单独限制（建议 50/s）。
- 未完成 DTLS 握手的来源不处理任何请求；DTLS 的 cookie 机制已经完成地址验证。

---

## 3. 分区与失败

- 中继之间断链 → 跨区查找返回 `NOT_FOUND` → 按设计丢弃，不做本地兜底。
- 目标在中继故障瞬间下线 → 最长 15s（注册 TTL）内仍可能被判定在线，这段时间的数据会被白发，属于已接受的语义。
- 中继重启 → 在线表、路由表、缓存全部清空；客户端重连后重新注册，会话需要重新建立。

---

## 4. 代码落点

| 文件 | 内容 |
|---|---|
| `relayd/internal/peer` | PeerEntry、签名、同步状态机 |
| `relayd/internal/lookup` | 多跳查找、path、反向路由 |
| `relayd/internal/route` | 已有，扩展为双向 `next_hop` |
| `relayd/internal/config` | `peers` 已支持配置与校验 |
