# atomnet for Android（WebView + Go）

Android 客户端：Kotlin/Java 外壳 + **设备内运行的 Go 后端**。不是远程网站套壳。

```
APK
├─ classes.dex                     MainActivity（WebView + 进程管理）
├─ lib/arm64-v8a/libatomnet.so     atomnet-cli 的 Android 交叉编译产物
└─ AndroidManifest.xml             INTERNET、extractNativeLibs、cleartext
```

启动流程：

1. `MainActivity` 生成随机 token，启动 `nativeLibraryDir/libatomnet.so ui -addr 127.0.0.1:0 -token <token> -data <filesDir>/atomnet`。
2. Go 进程绑定回环端口，打印 `atomnet ui: http://127.0.0.1:<port>`。
3. Activity 读到端口，WebView 打开 `http://127.0.0.1:<port>?token=<token>`。
4. 服务端校验 token 后下发 HttpOnly Cookie，之后页面/API/SSE 都靠 Cookie；同机其他应用访问回环端口会得到 401。

## 前置

- Go 1.27+
- JDK 17（用于 javac / d8 / apksigner）
- Android SDK：`platforms;android-33`、`build-tools;33.0.1`
- Python 3（打包 zip）

**不需要 NDK**：Go 用 `CGO_ENABLED=0` 交叉编译，纯 Go 依赖（pion/dtls、noise）都能编到 Android。

## 构建

```powershell
# SDK 默认从 %LOCALAPPDATA%\Android\Sdk 或 ANDROID_HOME 查找
.\build.ps1 -Jdk "C:\path\to\jdk-17"
```

产物：`build\atomnet.apk`（约 8 MB，debug 签名，arm64-v8a）。

脚本做的事：`GOOS=android GOARCH=arm64 go build` → `javac` → `d8` → `aapt2 link` → 打包 `classes.dex` 与 `lib*.so` → `zipalign` → `apksigner`。

## 安装

```sh
adb install -r build/atomnet.apk
```

要求 Android 8.0+（API 26），arm64 设备。首次启动后进入"设置"填中继地址与指纹。

## 已实现

- 联系人、文字、文件上传（系统文件选择器）、文件下载（系统 DownloadManager）
- 中继设置、诊断
- 启动 token + Cookie，回环端口不对其他应用开放
- 进程随 Activity 销毁而结束

## 已知限制

- 仅 `arm64-v8a`；32 位设备需在脚本里补 `GOARCH=arm`。
- debug 签名；发布需要自己的 keystore 与 `apksigner` 参数。
- 未在真机/模拟器上运行验证（当前环境没有设备），只完成构建与 APK/签名校验。
- 明文 HTTP 仅用于 `127.0.0.1`，但 manifest 里是 `usesCleartextTraffic="true"`（全应用）。如果要更严格，改成 network security config 只放行 `127.0.0.1`。
- 锁屏/切后台可能被系统冻结，符合"只在前台通信"的产品定位。
