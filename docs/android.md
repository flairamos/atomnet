# Android 方案与当前状态

## 结论先说

**Wails 不能做 Android。** 已核对 Wails v3.1.0 的模块内容：只有 `examples/ios-poc` 和 `internal/templates/ios`，没有任何 Android 目录或模板；Wails v2 官方支持范围也只有 Windows / macOS / Linux。

同时，这台开发机**没有安装 Android SDK / NDK**（`ANDROID_HOME` 为空，没有 `adb`、`sdkmanager`），所以本轮无法构建 APK。

Windows 桌面版已经用 Wails 做完并实机验证（[apps/desktop](../apps/desktop)）。Android 需要走下面的路线之一。

---

## 路线 A：Go 核心 + WebView（推荐，无需 NDK）

### 结构

```
Android App (Kotlin)
├─ assets/index.html            复用现有 Web UI
├─ jniLibs/arm64-v8a/libatomnet.so   Go 编译出的可执行文件
└─ MainActivity
   ├─ 启动 libatomnet.so ui -addr 127.0.0.1:8787
   └─ WebView.loadUrl("http://127.0.0.1:8787")
```

关键点：

- `CGO_ENABLED=0 GOOS=android GOARCH=arm64 go build` 可以产出 Android 可执行文件，**不需要 NDK**。
- 把可执行文件命名为 `libatomnet.so` 放进 `jniLibs`，并在 manifest 里设置 `android:extractNativeLibs="true"`，Android 允许从 `nativeLibraryDir` 执行它。
- Go 进程就是现有的 `atomnet-cli ui`，复用同一套 HTTP API 与前端。
- WebView 只需要 `setJavaScriptEnabled(true)` 与 `setDomStorageEnabled(true)`；SSE 在 WebView 里可用。

### 需要改的东西

1. 新增 `cmd/atomnetd`（或直接用 `atomnet-cli` 二进制改名），只做三件事：加载身份、连中继、启动 UI 服务。
2. UI 加一个启动 token（随机字符串），Kotlin 启动时通过参数传给 Go，WebView 首次请求带上；避免同机其他应用访问 `127.0.0.1`。
3. Android 前台服务/Activity 生命周期：锁屏或切后台就断开（符合产品"只在前台通信"的定位）。
4. 权限：`INTERNET`；如果要长期保持，需要前台服务与通知（可选）。

### 构建步骤

```sh
# 1. 安装 SDK（约 300 MB）
#    下载 commandline-tools，然后：
sdkmanager "platform-tools" "platforms;android-34" "build-tools;34.0.0"

# 2. 交叉编译 Go 核心
GOOS=android GOARCH=arm64 CGO_ENABLED=0 \
  go build -trimpath -ldflags "-s -w" -o libatomnet.so ./cmd/atomnetd

# 3. 放进 Android 工程
cp libatomnet.so app/src/main/jniLibs/arm64-v8a/

# 4. Gradle 构建
./gradlew assembleDebug
```

工作量估计：1–2 天（不含真机适配）。

---

## 路线 B：PWA（最快，但不是独立应用）

给现有 Web UI 加 `manifest.json` 与 service worker，Android 浏览器"添加到主屏幕"即可全屏运行。

限制：仍需一台机器运行 `atomnet-cli ui`，手机通过局域网访问；不是独立 App，且 UI 没有登录，局域网内谁都能访问。

适合"先在自己局域网里用起来"，不适合作为最终产品。

---

## 路线 C：Kotlin 原生 + gomobile AAR（不推荐当前阶段）

`gomobile bind` 把 `core/client` 编成 AAR，Kotlin 侧用 JS/Native 桥接。

- 需要 SDK + NDK（约 1.5 GB）。
- 需要重写一套 Android UI（或继续用 WebView 承载 HTML）。
- 相比路线 A 没有明显收益，只是把 HTTP 换成了 JNI 调用。

---

## 建议顺序

1. 先把路线 A 跑通（Go 可执行 + WebView），验证真机上的前台会话与文件传输。
2. 再决定是否做原生 UI（路线 C）。
3. 路线 B 可以作为一个零成本的过渡方案。

如果决定继续，我需要你先确认两件事：

- 是否允许下载安装 Android SDK（约 300 MB）与 Gradle 依赖；
- 目标最低 Android 版本（建议 8.0 / API 26）。
