# atomnet desktop (Windows)

Windows 桌面客户端，基于 [Wails v2](https://wails.io)（Go + WebView2）。界面与 `atomnet-cli ui` 功能一致，但通过 Wails 绑定直接调用 Go 核心，不需要本地 HTTP 端口。

## 构建

前置：

- Go 1.27+
- Wails CLI v2：`go install github.com/wailsapp/wails/v2/cmd/wails@latest`
- WebView2 Runtime（Windows 10/11 通常已内置）

```sh
cd apps/desktop
wails build
```

产物：`build/bin/atomnet.exe`（单文件，约 13 MB）。

开发模式（热重载）：

```sh
wails dev
```

## 使用

- 身份、配置、下载文件与 CLI 共用同一目录：`%AppData%\atomnet`（可用 `ATOMNET_HOME` 覆盖）。
- 首次启动在"设置"里填中继地址与证书指纹，保存后自动连接。
- 支持：联系人、文字、文件（原生文件选择框）、接收文件列表（点击用系统默认程序打开）、诊断。
- **不要**在同一台机器同时运行桌面版和 `atomnet-cli listen`：同一身份重复注册会互相顶掉。

## 安全说明

- 私钥保存在 `%AppData%\atomnet\identity.json`（当前未接 DPAPI，后续可加）。
- 桌面版不监听任何端口；所有流量只发往你配置的中继。
- 中继只做盲转发，内容端到端加密。

## 为什么没有 Android 版

Wails 官方只支持 Windows / macOS / Linux。核对过 Wails v3.1.0 的模块内容：只有 `examples/ios-poc` 和 `internal/templates/ios`，**没有 Android 支持**。

Android 的可行路线见 [docs/android.md](../../docs/android.md)。
