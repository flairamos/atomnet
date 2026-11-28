# 使用手册

本文覆盖：构建、部署中继、配置客户端、两台机器互发消息、常见故障排查。

当前可用的是命令行客户端 `atomnet-cli`；Windows / Android 图形界面尚未实现。

---

## 1. 环境要求

- Go 1.27 及以上（构建用）
- 中继：一台有公网 IPv4 的机器，开放一个 UDP 端口
- 客户端：能访问中继的 Windows / Linux / macOS 机器

---

## 2. 构建

```sh
git clone <repo>
cd atomnet
go build -o bin/relayd ./relayd/cmd/relayd
go build -o bin/atomnet-cli ./cmd/atomnet-cli
go test ./...
```

Windows 下二进制为 `relayd.exe` / `atomnet-cli.exe`。

---

## 3. 部署中继

### 3.1 首次启动

```sh
./bin/relayd -listen 0.0.0.0:4433
```

首次启动会在当前目录生成 `relay.crt` / `relay.key`，并打印指纹：

```
level=INFO msg="generated relay certificate" path=relay.crt fingerprint=5F:6C:39:96:...:43:B5
level=INFO msg="relay listening" addr=0.0.0.0:4433
```

**把这个指纹抄下来。** 客户端和上游对等体靠它确认"连的是不是你的中继"。没有指纹，任何人搭一台假中继都能收走你的元数据。

再次启动会复用已有证书，指纹不变。删除证书文件等于换身份，所有客户端都要改配置。

### 3.2 配置文件

复制示例：

```sh
cp relayd.example.json relayd.json
```

```json
{
  "listen": "0.0.0.0:4433",
  "peer_listen": "0.0.0.0:4434",
  "cert_file": "relay.crt",
  "key_file": "relay.key",
  "peers": [],
  "limits": {
    "register_ttl_seconds": 30,
    "route_ttl_seconds": 60,
    "idle_timeout_seconds": 45,
    "max_conns_per_ip": 8,
    "max_conns_total": 10000,
    "handshake_per_second_per_ip": 2,
    "handshake_burst_per_ip": 4,
    "packets_per_second_per_ip": 500,
    "packets_burst_per_ip": 1000
  }
}
```

**两个端口要分开：** `listen` 面向设备（UDP），`peer_listen` 面向其他中继（UDP）。两者都要放行。

启动：

```sh
./bin/relayd -config relayd.json
```

参数：

| 参数 | 说明 |
|---|---|
| `-config` | 配置文件路径，默认 `relayd.json`；不存在时用内置默认值 |
| `-listen` | 覆盖配置里的监听地址 |
| `-debug` | 输出调试日志（会打印 `device_id`，生产环境不要开） |

`peers` 目前只做解析与校验，跨中继转发在 M3 实现。

### 3.3 防火墙

只需要放行 UDP：

```sh
ufw allow 4433/udp
```

云厂商的安全组同样要放行 UDP 4433。**UDP 没有握手，放行失败的表现是客户端一直超时**，不是连接被拒绝。

### 3.4 以 systemd 运行

```ini
# /etc/systemd/system/atomnet-relay.service
[Unit]
Description=atomnet relay
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=atomnet
WorkingDirectory=/var/lib/atomnet
ExecStart=/usr/local/bin/relayd -config /etc/atomnet/relayd.json
Restart=always
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
LimitCORE=0
ReadWritePaths=/var/lib/atomnet

[Install]
WantedBy=multi-user.target
```

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now atomnet-relay
journalctl -u atomnet-relay -f
```

`/var/lib/atomnet` 存放 `relay.crt` / `relay.key`，属主必须是运行用户，私钥权限 0600。

Windows 可以用 `nssm` 或 `sc.exe create` 把 `relayd.exe` 注册为服务，工作目录指向存放证书的目录。

### 3.5 两台中继互联

两台机器各自生成证书、各自拿到对方指纹后，配置成对等体：

**relay1.json**

```json
{
  "listen": "0.0.0.0:4433",
  "peer_listen": "0.0.0.0:4434",
  "cert_file": "relay.crt",
  "key_file": "relay.key",
  "peers": [
    {
      "addr": "relay2.example.com:4434",
      "device_addr": "relay2.example.com:4433",
      "fingerprint": "<relay2 的证书指纹>"
    }
  ]
}
```

**relay2.json**

```json
{
  "listen": "0.0.0.0:4433",
  "peer_listen": "0.0.0.0:4434",
  "cert_file": "relay.crt",
  "key_file": "relay.key",
  "peers": [
    {
      "addr": "relay1.example.com:4434",
      "device_addr": "relay1.example.com:4433",
      "fingerprint": "<relay1 的证书指纹>"
    }
  ]
}
```

要点：

- 双方都要配对方，缺一不可。
- 指纹必须完全一致；不一致时日志会出现 `peer auth: bad signature` 或直接连不上。
- 只有证书指纹字节序较小的一方会主动拨号，这是故意的，避免双向重复连接。
- 连上后日志出现 `peer verified`，此时跨中继查找才生效。
- 客户端仍然只连自己那台中继；跨中继由中继之间转发。

两台中继上的设备互发消息的步骤不变（见 §4.8），只是 A 和 B 的 `relay` 指向不同服务器。

### 3.6 中继的资源占用

- 每连接约一个 goroutine + 一个 DTLS 会话。
- 在线表、路由表、限速桶全部在内存，条目数受 `max_conns_total` 约束。
- **不写任何会话数据到磁盘**；只有证书/私钥文件。
- 建议关闭 core dump（`LimitCORE=0`），避免崩溃时把内存写到盘上。

---

## 4. 客户端

### 4.1 数据目录

默认位置：

| 平台 | 路径 |
|---|---|
| Windows | `%AppData%\atomnet` |
| Linux | `~/.config/atomnet` |
| macOS | `~/Library/Application Support/atomnet` |

可以用 `ATOMNET_HOME` 覆盖，便于多身份测试：

```sh
export ATOMNET_HOME=/tmp/alice
```

目录里有两个文件：

| 文件 | 内容 |
|---|---|
| `identity.json` | Ed25519 + X25519 私钥，权限 0600 |
| `config.json` | 中继地址、指纹、联系人 |

### 4.2 生成身份

```sh
atomnet-cli init
```

```
new identity created at /home/alice/.config/atomnet/identity.json
device id : UKJNR-4RE3G-YLHJE-JIODA-WRRUX-IUSMG
contact   : atomnet:NZUXG...（很长）
```

- `device id` 是给人看的短标识。
- `contact` 是完整联系人卡片，包含 Ed25519 与 X25519 公钥，**发给对方才能通信**。
- 私钥只在本机。重装/删除数据目录 = 新身份，旧联系人无法再找到你。

查看：

```sh
atomnet-cli whoami
```

### 4.3 配置中继

```sh
atomnet-cli relay relay.example.com:4433 5F:6C:39:96:...:43:B5
```

指纹必须与中继启动日志完全一致。不一致时客户端会直接握手失败，不会"先连上再说"。

### 4.4 添加联系人

把对方给你的 `atomnet:...` 整串复制过来：

```sh
atomnet-cli add atomnet:NZUXG... bob
atomnet-cli contacts
```

`bob` 是本地昵称，只影响显示，不参与加密。

### 4.5 接收消息

```sh
atomnet-cli listen
```

```
listening as UKJNR-4RE3G-YLHJE-JIODA-WRRUX-IUSMG on relay.example.com:4433 (Ctrl+C to stop)
* session established with alice
[alice] hello
```

- 只有在这个命令运行期间才能收到消息。
- 退出、断网、锁屏都会断开；期间到达的数据直接丢弃，不补发。
- 发送前可以用 `lookup` 看对方在不在线。

### 4.6 查看在线状态

```sh
atomnet-cli lookup bob
```

```
bob is online
```

### 4.7 发送消息

```sh
atomnet-cli send bob "hello from alice"
```

```
sent 16 bytes to bob (no delivery confirmation by design)
```

发送流程是：连接中继 → 查找 bob → 建立 Noise 会话 → 发一个 DATA 报文 → 退出。

如果 bob 不在线：

```
error: bob is offline; message dropped
```

如果 bob 在线但 `listen` 没有运行（例如程序卡住），`send` 会等到超时：

```
error: open session: context deadline exceeded
```

### 4.8 发送文件

```sh
atomnet-cli sendfile bob ./payload.bin
```

```
sent payload.bin (200000 bytes, sha256 8623f57e097d) to bob
```

规则：

- 文件传输是**接收方拉块**，每块 1000 字节，窗口 8 块，丢块 500ms 后自动重发。
- 传完接收方校验整个文件的 SHA-256，不一致会删除临时文件并报错。
- 单文件上限 1 GiB。
- 中继不缓存、不落盘；任一端退出传输即中断，下次重新发。
- `listen` 会自动接收文件，保存到 `<数据目录>/downloads/<时间戳>-<文件名>`，并打印 `[file] ...`。

### 4.9 两台机器互通的最小步骤

机器 B：

```sh
atomnet-cli init
# 复制输出的 contact 给 A
atomnet-cli relay <中继地址> <指纹>
atomnet-cli add <A 的 contact> alice
atomnet-cli listen
```

机器 A：

```sh
atomnet-cli init
# 复制输出的 contact 给 B
atomnet-cli relay <中继地址> <指纹>
atomnet-cli add <B 的 contact> bob
atomnet-cli lookup bob
atomnet-cli send bob "hello"
```

### 4.10 浏览器界面

```sh
atomnet-cli ui -addr 127.0.0.1:8787
```

```
atomnet ui: http://127.0.0.1:8787
```

用 Windows 或 Android 的浏览器打开这个地址即可。界面提供：

- 联系人列表与添加（粘贴 `atomnet:` 卡片）
- 文字聊天
- 文件发送（浏览器上传）与接收（自动保存到 `downloads/`，可点击下载）
- 中继设置与"诊断"按钮（直接显示 `doctor` 的检查结果）

说明：

- 这是本地 Web UI，不是原生 App；同一套 HTTP API 之后可以给原生壳复用。
- Windows 用户也可以用原生桌面版（[apps/desktop](../apps/desktop)，Wails 构建），功能相同、不用开浏览器。
- Android 版是 WebView + 设备内 Go 后端，构建与安装见 [apps/android/README.md](../apps/android/README.md)。
- 默认只监听 `127.0.0.1`，**不要**改成 `0.0.0.0` 暴露到公网——UI 没有登录，能访问就能用你的身份。
- 同一设备不要同时跑 `ui` 和 `listen`：两者会用同一个身份注册，后连上的会把前一个顶掉。

### 4.11 实时音视频（RTP 隧道）

`rtp` 把本地 UDP 包原样送进会话，把对端的包原样写到本地地址，可以直接接 ffmpeg / gstreamer / 摄像头工具：

```sh
# B 侧：监听本地 5004，收到的对端包写到 5006
atomnet-cli rtp alice 127.0.0.1:5004 127.0.0.1:5006

# A 侧：监听本地 5006，收到的对端包写到 5004
atomnet-cli rtp bob 127.0.0.1:5006 127.0.0.1:5004
```

之后把本地的媒体发送端指向自己的 `local` 端口，接收端监听自己的 `deliver-to` 端口即可。

规则：

- 一个 RTP 包 = 一个报文，**不重组、不解码、不缓存**。
- 单包上限 1100 字节；超过会被丢弃。
- 丢包不重传；解码端需要自己处理抖动和丢帧。
- 编码端建议固定 GOP（约 2 秒一个 I 帧），否则丢一个关键帧会花屏很久。
- 会话建立后每 5 秒打印 `sent=… received=…`，Ctrl+C 退出。

### 4.12 诊断

```sh
atomnet-cli doctor
```

```
✓ identity           UKJNR-4RE3G-YLHJE-JIODA-WRRUX-IUSMG
✓ relay config       relay.example.com:4433
✓ relay fingerprint  well formed SHA-256
✓ data directory     /home/alice/.config/atomnet/downloads
✓ relay handshake    DTLS + registration succeeded
✓ contacts           1 saved: bob

all checks passed
```

它会真正做一次 DTLS 握手 + 注册，所以能区分"配置错"和"网络不通"。

### 4.13 版本

```sh
atomnet-cli version
relayd -version
```

---

## 5. 命令速查

| 命令 | 作用 |
|---|---|
| `atomnet-cli init` | 生成身份（已存在则只打印） |
| `atomnet-cli whoami` | 打印 device id 与 contact |
| `atomnet-cli relay <addr> <fp>` | 设置中继 |
| `atomnet-cli add <contact> [name]` | 保存联系人 |
| `atomnet-cli contacts` | 列出联系人 |
| `atomnet-cli lookup <peer>` | 查询在线 |
| `atomnet-cli send <peer> <text>` | 发一条文字消息 |
| `atomnet-cli sendfile <peer> <path>` | 发送文件 |
| `atomnet-cli rtp <peer> <local> <dest>` | RTP/UDP 隧道 |
| `atomnet-cli ui [-addr]` | 启动浏览器界面 |
| `atomnet-cli doctor` | 诊断 |
| `atomnet-cli version` | 版本 |
| `atomnet-cli listen` | 持续接收文字与文件 |
| `relayd -version` | 中继版本 |

`<peer>` 可以是昵称、device id 或完整 `atomnet:` 卡片。

---

## 6. 故障排查

| 现象 | 原因 | 处理 |
|---|---|---|
| `relay not configured` | 没执行 `relay` | 先配置中继地址和指纹 |
| `certificate fingerprint mismatch` | 指纹抄错，或中继换了证书 | 核对中继日志里的指纹 |
| `handshake with ... timeout` | UDP 被拦、端口没开、地址错 | 检查安全组/防火墙；换网络试；确认中继在监听 |
| `peer is offline` | 对方没运行 `listen`，或连的是另一台中继 | 让对方先 `listen`；确认双方 `relay` 一致 |
| `open session: context deadline exceeded` | 对方在线但没响应（进程卡住/被杀） | 让对方重启 `listen` |
| 收到消息但顺序乱了 | UDP 乱序，按到达显示 | 设计如此，不保证顺序 |
| 偶尔丢消息 | 无 ACK、无重传 | 设计如此，重要内容请对方确认 |
| 重装后联系不上 | 重新生成了身份 | 重新交换 contact |
| 中继重启后全掉线 | 在线表在内存，重启即清空 | 客户端重新连接注册 |
| 跨中继查不到对方 | 两台服务器没连上，或只有一边配了 peers | 看两台日志是否有 `peer verified`；补全双边配置 |
| 日志出现 `peer auth: bad signature` | 指纹抄错，或对方证书换过 | 重新抓取对方指纹并更新配置 |
| `sendfile` 报 `sha256 mismatch` | 传输过程中断或数据损坏 | 重发；检查两端是否中途退出 |
| 文件一直不开始 | 对方 `listen` 没运行，或文件超过 1 GiB | 让对方先 `listen`；减小文件 |
| `ui` 打不开 | 端口被占用，或只监听了 `127.0.0.1` 却从别的机器访问 | 换 `-addr`；在浏览器所在机器访问本机地址 |
| `ui` 和 `listen` 互相顶掉 | 同一身份同时注册两次 | 只保留一个 |
| RTP 没声音 | 端口填反、包超过 1100 字节、丢关键帧 | 核对 local/deliver 两端；调小编码包；固定 GOP |

### 判断 UDP 是否可用

在本机向中继端口发一个 UDP 包，能收到 DTLS 响应就说明通。最直接的办法是运行 `atomnet-cli lookup <peer>`：

- 立刻报 `handshake ... timeout` → UDP 被拦；
- 报 `peer is offline` → 链路正常，是对方没在线。

企业网、校园网、酒店 Wi-Fi 经常只放行 DNS 和 HTTP(S)。本产品没有 TCP 回退，这些网络下无法使用。

---

## 7. 安全建议

1. **指纹要带外核对。** 通过聊天工具发指纹和通过聊天工具发公钥一样，都可能被中间人替换。理想做法是当面/电话核对前 8 位。
2. **不要公开运营中继。** 一旦对陌生人开放，你会成为滥用流量的出口。至少配置 `max_conns_total`、每 IP 限额，并准备封禁手段。
3. **私钥文件不要备份到云盘。** `identity.json` 是明文私钥（CLI 阶段），泄露即身份被完全接管。
4. **`-debug` 不要常开。** 它会打印 `device_id`，削弱元数据保护。
5. **重装前想清楚。** 身份没有找回机制，换机只能重新交换联系人。
6. **中继日志不要记录源 IP 与 device id。** 默认只输出级别和错误；部署时也不要加反向代理日志。

---

## 8. 当前能力边界

已实现：身份、DTLS 接入、注册、在线查询、单中继与两台中继（一跳）会话、文字、文件传输。

未实现：三台及以上的链式中继（多跳）、音视频、图形界面、系统密钥库、断线重连、离线消息、断点续传。

完整列表见 [design.md](design.md) 与 [architecture.md](architecture.md) 的"尚未实现"。
