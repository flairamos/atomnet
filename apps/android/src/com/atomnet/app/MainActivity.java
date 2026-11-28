package com.atomnet.app;

import android.app.Activity;
import android.app.DownloadManager;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.os.Environment;
import android.util.Log;
import android.webkit.CookieManager;
import android.webkit.DownloadListener;
import android.webkit.URLUtil;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Toast;

import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;
import java.security.SecureRandom;
import java.util.Locale;

/**
 * WebView shell around the on-device Go binary.
 *
 * The binary is packaged as jniLibs/arm64-v8a/libatomnet.so, which Android
 * extracts to nativeLibraryDir with the executable bit set. It serves the UI
 * on 127.0.0.1 only, protected by a per-launch token exchanged for a cookie.
 */
public class MainActivity extends Activity {
    private static final String TAG = "atomnet";
    private static final int REQ_FILE = 1001;

    private WebView webView;
    private Process backend;
    private ValueCallback<Uri[]> pendingFiles;
    private String token;
    private final SecureRandom random = new SecureRandom();

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        webView = new WebView(this);
        setContentView(webView);

        WebSettings settings = webView.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setDomStorageEnabled(true);
        settings.setAllowFileAccess(false);
        settings.setAllowContentAccess(false);
        settings.setMediaPlaybackRequiresUserGesture(false);
        settings.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);

        webView.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                Uri uri = request.getUrl();
                return !"127.0.0.1".equals(uri.getHost());
            }
        });

        webView.setWebChromeClient(new WebChromeClient() {
            @Override
            public boolean onShowFileChooser(WebView view, ValueCallback<Uri[]> callback,
                                             FileChooserParams params) {
                if (pendingFiles != null) {
                    pendingFiles.onReceiveValue(null);
                }
                pendingFiles = callback;

                Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
                intent.addCategory(Intent.CATEGORY_OPENABLE);
                intent.setType("*/*");
                if (params.getMode() == FileChooserParams.MODE_OPEN_MULTIPLE) {
                    intent.putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true);
                }
                try {
                    startActivityForResult(Intent.createChooser(intent, "选择文件"), REQ_FILE);
                } catch (Exception e) {
                    pendingFiles = null;
                    Log.e(TAG, "file chooser failed", e);
                    return false;
                }
                return true;
            }
        });

        webView.setDownloadListener(new DownloadListener() {
            @Override
            public void onDownloadStart(String url, String userAgent, String contentDisposition,
                                        String mimeType, long contentLength) {
                download(url, contentDisposition, mimeType);
            }
        });

        startBackend();
    }

    private String newToken() {
        byte[] bytes = new byte[24];
        random.nextBytes(bytes);
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) {
            sb.append(String.format(Locale.US, "%02x", b));
        }
        return sb.toString();
    }

    private void startBackend() {
        token = newToken();
        new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    File data = new File(getFilesDir(), "atomnet");
                    if (!data.mkdirs() && !data.isDirectory()) {
                        throw new IllegalStateException("cannot create data directory");
                    }

                    String lib = getApplicationInfo().nativeLibraryDir + "/libatomnet.so";
                    ProcessBuilder builder = new ProcessBuilder(
                            lib, "ui",
                            "-addr", "127.0.0.1:0",
                            "-token", token,
                            "-data", data.getAbsolutePath());
                    builder.redirectError(new File(data, "backend.log"));
                    backend = builder.start();

                    BufferedReader reader = new BufferedReader(
                            new InputStreamReader(backend.getInputStream()));
                    String url = null;
                    String line;
                    while ((line = reader.readLine()) != null) {
                        Log.i(TAG, line);
                        int idx = line.indexOf("http://127.0.0.1:");
                        if (idx >= 0) {
                            url = line.substring(idx).trim();
                            break;
                        }
                    }
                    if (url == null) {
                        toast("后端启动失败，请查看 backend.log");
                        return;
                    }
                    final String target = url + "?token=" + token;
                    runOnUiThread(new Runnable() {
                        @Override
                        public void run() {
                            webView.loadUrl(target);
                        }
                    });
                } catch (Exception e) {
                    Log.e(TAG, "backend failed", e);
                    toast("后端启动失败: " + e.getMessage());
                }
            }
        }, "atomnet-backend").start();
    }

    private void download(String url, String contentDisposition, String mimeType) {
        try {
            String name = URLUtil.guessFileName(url, contentDisposition, mimeType);
            DownloadManager.Request request = new DownloadManager.Request(Uri.parse(url));
            String cookie = CookieManager.getInstance().getCookie(url);
            if (cookie != null) {
                request.addRequestHeader("Cookie", cookie);
            }
            if (mimeType != null && !mimeType.isEmpty()) {
                request.setMimeType(mimeType);
            }
            request.setNotificationVisibility(
                    DownloadManager.Request.VISIBILITY_VISIBLE_NOTIFY_COMPLETED);
            request.setDestinationInExternalPublicDir(Environment.DIRECTORY_DOWNLOADS, name);

            DownloadManager manager = (DownloadManager) getSystemService(Context.DOWNLOAD_SERVICE);
            manager.enqueue(request);
            toast("已开始下载: " + name);
        } catch (Exception e) {
            Log.e(TAG, "download failed", e);
            toast("下载失败: " + e.getMessage());
        }
    }

    private void toast(final String message) {
        runOnUiThread(new Runnable() {
            @Override
            public void run() {
                Toast.makeText(MainActivity.this, message, Toast.LENGTH_LONG).show();
            }
        });
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        if (requestCode == REQ_FILE) {
            if (pendingFiles != null) {
                pendingFiles.onReceiveValue(
                        WebChromeClient.FileChooserParams.parseResult(resultCode, data));
                pendingFiles = null;
            }
            return;
        }
        super.onActivityResult(requestCode, resultCode, data);
    }

    @Override
    public void onBackPressed() {
        if (webView != null && webView.canGoBack()) {
            webView.goBack();
            return;
        }
        super.onBackPressed();
    }

    @Override
    protected void onDestroy() {
        if (webView != null) {
            webView.destroy();
            webView = null;
        }
        if (backend != null) {
            backend.destroy();
            backend = null;
        }
        super.onDestroy();
    }
}
