# atomnet

一个开源的、一对一、端到端加密的通信工具。中继只做盲转发：不存储内容、不缓存数据、不保证送达。

- 平台：Windows、Android（前台运行，关闭即断开）
- 传输：纯 UDP
- 身份：安装时生成的 Ed25519 公钥，公钥即地址
- 中继：可自建、可联邦、可替换，客户端不内置任何服务器
- 许可：AGPL-3.0

> **本项目只提供软件。** 仓库内不包含、也不会内置任何可用的中继服务器地址。中继由使用者自行部署并承担全部责任。使用前请阅读 [DISCLAIMER.md](DISCLAIMER.md)。

## 当前状态

| 模块 | 状态 |
|---|---|
| 线协议（头、注册、查找、会话、数据） | 完成 |
| 中继：DTLS、注册验签、在线表、路由钉住、转发、限速 | 完成（M1） |
| 客户端核心：身份、DTLS、Noise IK、会话、文字、CLI | 完成（M2） |
| 中继联邦：对等体认证、跨服务器查找与转发、地址通告 | 完成（M3，一跳直连） |
| 文件传输：接收方拉块、窗口重试、SHA-256 校验 | 完成（M4） |
| 音视频：RTP 一包一报文、不重组不缓存、UDP 隧道命令 | 完成（M5） |
| 界面：本地 Web UI（Windows/Android 浏览器）+ HTTP API | 完成（M6） |
| Windows 桌面版：Wails 原生窗口，绑定 Go 核心 | 完成（M6+） |
| 运维：doctor 诊断、版本、systemd 单元、运维手册 | 完成（M7） |
| Android：WebView + 设备内 Go 后端，APK 构建流程 | 完成构建（arm64，未真机验证，见 [apps/android](apps/android)） |

## 快速开始（中继）

```sh
go build -o bin/relayd ./relayd/cmd/relayd
./bin/relayd -listen 0.0.0.0:4433
```

首次启动会在当前目录生成 `relay.crt` / `relay.key`，并打印证书指纹：

```
level=INFO msg="generated relay certificate" path=relay.crt fingerprint=5F:6C:...:B5
level=INFO msg="relay listening" addr=0.0.0.0:4433
```

把这个指纹抄下来，填进客户端配置和上游对等体的配置。**指纹就是中继的身份**，没有它客户端无法判断自己连的是不是你的中继。

### 配置文件

复制 [relayd.example.json](relayd.example.json) 为 `relayd.json` 后修改：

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
      "fingerprint": "7D:2E:...:08",
      "relay_id": "relay2"
    }
  ],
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

`peers` 配置后中继会与对等体建立认证链路并互相转发查找与数据，具体见 [docs/federation.md](docs/federation.md)。

## 文档

- [docs/usage.md](docs/usage.md)：**使用手册**（部署中继、配置客户端、双机互通、文件/UI/RTP、排障）
- [docs/operations.md](docs/operations.md)：**运维手册**（端口、配置、容量、监控、升级、事故处理）
- [docs/android.md](docs/android.md)：**Android 方案**（WebView + Go 可执行，构建与安全设计）
- [apps/android/README.md](apps/android/README.md)：**Android 工程**（构建脚本、安装、限制）
- [apps/desktop/README.md](apps/desktop/README.md)：**Windows 桌面版**（Wails 构建说明）
- [docs/architecture.md](docs/architecture.md)：**架构与实现**（分层、代码地图、一次通信的完整路径、并发与密码学细节）
- [docs/design.md](docs/design.md)：产品边界、分层、已知限制
- [docs/protocol.md](docs/protocol.md)：线协议（头、消息、流程、大小预算）
- [docs/federation.md](docs/federation.md)：拓扑同步与在线目录（M3 设计）
- [docs/crypto.md](docs/crypto.md)：DTLS、Noise IK、密钥管理、威胁模型
- [docs/legal.md](docs/legal.md)：许可证、免责、出口管制

## 客户端（命令行）

```sh
go build -o bin/atomnet-cli ./cmd/atomnet-cli

./bin/atomnet-cli init                      # 生成身份，打印 contact
./bin/atomnet-cli relay <host:port> <指纹>   # 配置中继
./bin/atomnet-cli add <对方 contact> bob     # 保存联系人
./bin/atomnet-cli listen                    # 接收
./bin/atomnet-cli send bob "hello"          # 发送文字
./bin/atomnet-cli sendfile bob ./file.bin   # 发送文件
./bin/atomnet-cli ui                        # 浏览器界面 http://127.0.0.1:8787
./bin/atomnet-cli doctor                    # 诊断
```

Windows 桌面版（Wails）：

```sh
go install github.com/wailsapp/wails/v2/cmd/wails@latest
cd apps/desktop && wails build
# 产物：apps/desktop/build/bin/atomnet.exe
```

Android（WebView + 设备内 Go 后端，需 JDK 17 + Android SDK）：

```powershell
.\apps\android\build.ps1 -Jdk "C:\path\to\jdk-17"
# 产物：apps\android\build\atomnet.apk
```

完整流程与排障见 [docs/usage.md](docs/usage.md)。

## 设计要点

1. **纯 UDP**：不用 QUIC/TCP，链路层安全用 DTLS 1.2，端到端用 Noise IK。
2. **发现与数据分离**：先 `LOOKUP` 查对方是否在线，查到后钉住 `route_id`，后续数据包只带 `route_id`，不再查询。
3. **中继不可信**：中继能看到"谁找谁、什么时候、多大"，但看不到内容——内容在端到端层加密。
4. **无送达保证**：不做 ACK、不做重传、不做离线消息；对方不在线期间的数据直接丢弃。
5. **零落盘**：中继只保留内存表（在线设备、路由、限速桶），不写会话数据，日志不写载荷和公钥。

## 开发

```sh
go test ./...
go vet ./...
```

## 许可

AGPL-3.0，见 [LICENSE](LICENSE)。
