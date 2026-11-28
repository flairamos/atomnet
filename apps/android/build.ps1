param(
    [string]$Sdk = "",
    [string]$Jdk = "",
    [string]$BuildTools = "33.0.1",
    [string]$Platform = "android-33",
    [string]$Out = ""
)

$ErrorActionPreference = "Stop"

function Run([string]$Exe, [string[]]$Arguments) {
    $previous = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    & $Exe @Arguments 2>&1 | Out-Host
    $code = $LASTEXITCODE
    $ErrorActionPreference = $previous
    if ($code -ne 0) {
        throw "command failed ($code): $Exe $($Arguments -join ' ')"
    }
}

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$Repo = (Resolve-Path (Join-Path $Root "..\..")).Path

if (-not $Sdk) {
    if ($env:ANDROID_HOME) { $Sdk = $env:ANDROID_HOME }
    elseif ($env:ANDROID_SDK_ROOT) { $Sdk = $env:ANDROID_SDK_ROOT }
    else { $Sdk = Join-Path $env:LOCALAPPDATA "Android\Sdk" }
}
if (-not (Test-Path $Sdk)) { throw "Android SDK not found at $Sdk" }

if (-not $Jdk) {
    $candidates = @($env:JAVA_HOME, (Join-Path $env:LOCALAPPDATA "Android\jdk17"))
    foreach ($candidate in $candidates) {
        if (-not $candidate -or -not (Test-Path $candidate)) { continue }
        if (Test-Path (Join-Path $candidate "bin\javac.exe")) { $Jdk = $candidate; break }
        $inner = Get-ChildItem $candidate -Directory -ErrorAction SilentlyContinue |
            Where-Object { Test-Path (Join-Path $_.FullName "bin\javac.exe") } |
            Select-Object -First 1
        if ($inner) { $Jdk = $inner.FullName; break }
    }
}
if (-not $Jdk) { throw "JDK 17 not found; pass -Jdk <path>" }

$BuildToolsDir = Join-Path $Sdk "build-tools\$BuildTools"
$AndroidJar = Join-Path $Sdk "platforms\$Platform\android.jar"
if (-not (Test-Path $AndroidJar)) { throw "android.jar not found: $AndroidJar" }
if (-not (Test-Path (Join-Path $BuildToolsDir "aapt2.exe"))) { throw "build-tools not found: $BuildToolsDir" }

$Build = Join-Path $Root "build"
Remove-Item -Recurse -Force $Build -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force (Join-Path $Build "classes"),
    (Join-Path $Build "dex"), (Join-Path $Build "jni\arm64-v8a") | Out-Null
if (-not $Out) { $Out = Join-Path $Build "atomnet.apk" }

$env:JAVA_HOME = $Jdk
$env:ANDROID_HOME = $Sdk
$env:ANDROID_SDK_ROOT = $Sdk

# 1. Cross compile the Go client for Android.
Push-Location $Repo
try {
    Write-Host "building Go backend (android/arm64)"
    $env:GOOS = "android"
    $env:GOARCH = "arm64"
    $env:CGO_ENABLED = "0"
    Run "go" @("build", "-trimpath", "-ldflags", "-s -w",
        "-o", (Join-Path $Build "jni\arm64-v8a\libatomnet.so"), "./cmd/atomnet-cli")
} finally {
    Remove-Item Env:GOOS, Env:GOARCH, Env:CGO_ENABLED -ErrorAction SilentlyContinue
    Pop-Location
}

# 2. Compile the Java shell.
Write-Host "compiling Java"
$sources = Get-ChildItem (Join-Path $Root "src") -Recurse -Filter *.java |
    Select-Object -ExpandProperty FullName
Run (Join-Path $Jdk "bin\javac.exe") (@(
        "-encoding", "UTF-8", "-source", "8", "-target", "8", "-bootclasspath", $AndroidJar,
        "-d", (Join-Path $Build "classes")
    ) + $sources)

# 3. Dex.
Write-Host "dexing"
$classes = Get-ChildItem (Join-Path $Build "classes") -Recurse -Filter *.class |
    Select-Object -ExpandProperty FullName
Run (Join-Path $Jdk "bin\java.exe") (@(
        "-cp", (Join-Path $BuildToolsDir "lib\d8.jar"),
        "com.android.tools.r8.D8",
        "--lib", $AndroidJar, "--min-api", "26",
        "--output", (Join-Path $Build "dex")
    ) + $classes)

# 4. Link resources/manifest.
Write-Host "linking apk"
Run (Join-Path $BuildToolsDir "aapt2.exe") @(
    "link", "-o", (Join-Path $Build "base.apk"),
    "-I", $AndroidJar,
    "--manifest", (Join-Path $Root "AndroidManifest.xml"),
    "--min-sdk-version", "26", "--target-sdk-version", "33"
)

# 5. Add classes.dex and the native library.
Write-Host "packaging"
Run "python" @(
    (Join-Path $Root "build_apk.py"),
    (Join-Path $Build "base.apk"),
    (Join-Path $Build "unsigned.apk"),
    "$(Join-Path $Build 'dex\classes.dex')=classes.dex",
    "$(Join-Path $Build 'jni\arm64-v8a\libatomnet.so')=lib/arm64-v8a/libatomnet.so"
)

# 6. Align.
Run (Join-Path $BuildToolsDir "zipalign.exe") @(
    "-f", "-p", "4",
    (Join-Path $Build "unsigned.apk"),
    (Join-Path $Build "aligned.apk")
)

# 7. Sign with a local debug key.
$keystore = Join-Path $Build "debug.keystore"
if (-not (Test-Path $keystore)) {
    Run (Join-Path $Jdk "bin\keytool.exe") @(
        "-genkeypair", "-keystore", $keystore, "-storetype", "JKS",
        "-storepass", "android", "-keypass", "android",
        "-alias", "androiddebugkey", "-keyalg", "RSA", "-keysize", "2048",
        "-validity", "10000", "-dname", "CN=Android Debug,O=Android,C=US"
    )
}
Run (Join-Path $Jdk "bin\java.exe") @(
    "-cp", (Join-Path $BuildToolsDir "lib\apksigner.jar"),
    "com.android.apksigner.ApkSignerTool",
    "sign", "--ks", $keystore, "--ks-key-alias", "androiddebugkey",
    "--ks-pass", "pass:android", "--key-pass", "pass:android",
    "--out", $Out, (Join-Path $Build "aligned.apk")
)

Run (Join-Path $Jdk "bin\java.exe") @(
    "-cp", (Join-Path $BuildToolsDir "lib\apksigner.jar"),
    "com.android.apksigner.ApkSignerTool",
    "verify", "--print-certs", $Out
)

$size = [math]::Round((Get-Item $Out).Length / 1MB, 2)
Write-Host ""
Write-Host "APK: $Out ($size MB)"
