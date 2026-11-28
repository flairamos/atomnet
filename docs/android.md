# Android：WebView + Go 可执行

> 状态：**已实现并可构建 APK**（arm64-v8a，debug 签名，约 8 MB）。尚未在真机/模拟器上运行验证——当前开发环境没有 Android 设备。
>
> 工程与构建说明见 [apps/android/README.md](../apps/android/README.md)。

---

## 1. 为什么不是 Wails

Wails 官方只支持 Windows / macOS / Linux。核对 Wails v3.1.0 模块内容：只有 `examples/ios-poc` 与 `internal/templates/ios`，没有 Android 支持。因此 Android 走"Go 后端 + WebView 前端"的混合方案。

---

## 2. 结构

```
APK
├─ classes.dex                     MainActivity（WebView、进程、文件选择、下载）
├─ lib/arm64-v8a/libatomnet.so     atomnet-cli 的 android/arm64 构建
└─ AndroidManifest.xml             INTERNET、extractNativeLibs、cleartext

运行时：
MainActivity ──spawn──► libatomnet.so ui -addr 127.0.0.1:0 -token <随机> -data <filesDir>/atomnet
     │                          │
     │  读 stdout 拿端口         ├─ identity / config / DTLS / Noise
     └──WebView.loadUrl(127.0.0.1:port?token=...)──► 同一套 Web UI
```

Go 用 `CGO_ENABLED=0 GOOS=android GOARCH=arm64` 编译，**不需要 NDK**。二进制命名为 `libatomnet.so` 放进 `jniLibs`，配合 `android:extractNativeLibs="true"`，由系统解压到 `nativeLibraryDir` 并获得可执行权限。

---

## 3. 安全设计

| 项 | 做法 |
|---|---|
| 回环端口隔离 | 每次启动随机 24 字节 token；首次请求 `?token=` 换 HttpOnly Cookie，之后 API/SSE 都校验 Cookie |
| 外部导航 | `WebViewClient` 只允许 `127.0.0.1`，其它 URL 一律拦截 |
| 文件访问 | `setAllowFileAccess(false)`、`setAllowContentAccess(false)` |
| 明文 HTTP | 只访问本机回环；manifest 当前用 `usesCleartextTraffic="true"`，后续可收窄为 network security config |
| 进程回收 | `onDestroy` 里 `destroy()` Go 进程 |
| 权限 | 仅 `INTERNET` |

---

## 4. 构建

前置：Go 1.27+、JDK 17、Android SDK（`platforms;android-33`、`build-tools;33.0.1`）、Python 3。

```powershell
.\apps\android\build.ps1 -Jdk "C:\path\to\jdk-17"
```

产物：`apps/android/build/atomnet.apk`。

已校验：

- `aapt2 dump badging`：包名 `com.atomnet.app`、minSdk 26、targetSdk 33、`native-code: arm64-v8a`
- `apksigner verify`：签名有效
- ELF `e_type=3`（PIE），满足 Android 10+ 对可执行文件的要求
- token 流程在桌面版上验证：无 token 401，带 token 200 并下发 Cookie

---

## 5. 未验证与后续

| 项 | 说明 |
|---|---|
| 真机运行 | 需要一台 Android 8.0+ arm64 设备，`adb install` 后走完整流程 |
| 32 位设备 | 目前只有 arm64；要支持需补 `GOARCH=arm` 的 `libatomnet.so` |
| 发布签名 | 当前是 debug keystore；上架需要 release keystore |
| 文件选择/下载 | 已实现 `onShowFileChooser` 与 `DownloadManager`，但未真机验证 |
| 前台服务 | 目前跟随 Activity 生命周期；如果要锁屏继续，需要前台服务 + 通知 |
| 明文策略 | 建议改为 network security config，仅放行 `127.0.0.1` |

---

## 6. 与 Fyne 的取舍

| | WebView + Go（当前） | Fyne |
|---|---|---|
| UI 复用 | 100%（现有 HTML/JS） | 需重写 widget |
| 工具链 | SDK，无 NDK | SDK + NDK |
| 产物 | 8 MB APK | 更大（原生渲染依赖） |
| 体验 | WebView | 原生控件 |
| 风险 | exec、明文、WebView 兼容 | 移动端生态与文件 API |

当前选择 WebView 路线是为了最大化复用已有客户端与 UI；如果后续要求原生手感，再评估 Fyne。
