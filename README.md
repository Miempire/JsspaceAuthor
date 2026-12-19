# JSSpace 登录器 SDK

类似 QQ 登录的「客户端协助网页登录」SDK：客户端把用户带到网页完成一次站点账号登录，网页登录态（Cookie）不受影响，
客户端拿到一次性票据换取自己的访问令牌。仓库同时提供 **Windows/.NET** 与 **Android/Kotlin** 两套实现。

- 浏览器授权登录：客户端用浏览器打开授权页，用户在网页确认后跳回客户端，凭票据换取令牌。
- 扫码登录：一台设备（如 Windows）展示二维码，**已登录的手机客户端**扫码并用自己的令牌确认，展示端轮询取票。
  手机浏览器不参与、也不被视为可信授权来源。
- 令牌：访问令牌 2 小时、刷新令牌 30 天滑动，刷新时轮换；服务端只保存令牌哈希，可随时吊销。

## 目录结构

```
src/dotnet/Jsspace.Auth.Client    .NET（netstandard2.0）客户端 SDK
src/android/jsspace-auth          Android（Kotlin，minSdk 24）客户端 SDK
samples/dotnet-console            .NET 控制台示例
tests/Jsspace.Auth.Client.Tests   .NET 单元测试
.github/workflows/build.yml       GitHub Actions：构建、测试、打包、发版
```

## 服务端接口（已在本仓库对应的站点实现）

| 接口 | 方法 | 说明 |
| --- | --- | --- |
| `/auth/authorize` | GET | 授权确认页；未登录会跳转 `/login`，确认后 302 到回调地址并带 `ticket` |
| `/api/auth/qr/create` | POST | 创建扫码会话，返回 `id`、`secret`、`scanUrl`（内容为 `jsspace://qr?id=…`）、`expiresIn` |
| `/api/auth/qr/{id}/status?secret=` | GET | 轮询扫码状态：`pending` / `confirmed`（含 `ticket`）/ `expired` |
| `/api/auth/qr/{id}/confirm` | POST | **手机客户端**用自己的 Bearer 令牌确认本次扫码登录；Cookie 会话一律拒绝 |
| `/api/auth/token` | POST | 票据换令牌：浏览器流程传 `codeVerifier`，扫码流程传 `secret` |
| `/api/auth/refresh` | POST | 刷新令牌（轮换，旧刷新令牌立即失效） |
| `/api/auth/revoke` | POST | 吊销访问令牌或刷新令牌 |
| `/api/auth/userinfo` | GET | Bearer 令牌查询当前账号 |

约束与安全设计：

- 授权页只接受 `jsspace://` 自定义协议或 `http://127.0.0.1|localhost` 回环回调，避免开放跳转。
- 浏览器流程强制 PKCE（S256），票据 120 秒一次性；扫码会话 3 分钟，`secret` 只返回给展示二维码的那台设备。
- 扫码确认只接受 `Authorization: Bearer`，且令牌所属账号必须可用；网页 Cookie 登录态不能用来确认扫码，
  避免把「手机浏览器的登录状态」当成授权依据。
- `client_id` 只允许字母、数字、`.`、`-`、`_`，最长 64 字符。
- 令牌与账号安全戳绑定：改密码/停用账号后旧令牌立即失效。
- 返回给接入方的账号信息只有三项：`id`（服务端生成的虚拟 ID，`u_` 开头，同一账号稳定）、`displayName`、`disabled`。
  不下发用户名、角色和站长标识，客户端不要据此做权限判断，权限一律由服务端接口判定。

## .NET（Windows 客户端）

```csharp
using Jsspace.Auth;

var options = new JsspaceAuthOptions
{
    BaseUrl = "https://你的站点",
    ClientId = "jsspace.windows",
    Platform = "windows"
};

using var client = new JsspaceAuthClient(options, new FileTokenStore());

// 1) 扫码登录
var qr = await client.StartQrLoginAsync();
Console.WriteLine($"二维码内容：{qr.ScanUrl}");
var tokens = await qr.WaitAsync();

// 2) 或浏览器授权登录（默认回环回调，无需注册协议）
var session = client.StartBrowserLogin();
await client.OpenBrowserAsync(session);   // 打不开时把 session.AuthorizeUrl 展示给用户
var tokens2 = await session.Completion;

// 业务请求：自动刷新快过期的访问令牌
var request = new HttpRequestMessage(HttpMethod.Get, "https://你的站点/api/push/pending");
if (await request.ApplyJsspaceAuthorizationAsync(client))
{
    var response = await httpClient.SendAsync(request);
}

// 退出
await client.SignOutAsync();
```

自定义协议回调（`jsspace://auth`）需要在系统注册协议，把收到的完整 URL 传给 `client.HandleCallbackAsync(url)` 即可。

安装包：`dotnet add package Jsspace.Auth.Client`（源指向 GitHub Packages，见下文）。

## Android 客户端

```kotlin
val config = JsspaceAuthConfig(baseUrl = "https://你的站点", clientId = "jsspace.android")
val store = EncryptedTokenStore(context)
val auth = JsspaceAuthClient(config, store)

// 扫码登录
lifecycleScope.launch {
    val session = auth.startQrLogin()
    qrImageView.setImageBitmap(JsspaceQrCode.create(session.scanUrl, 720))
    val tokens = auth.awaitQrLogin(session)
}

// 手机客户端扫到别的设备（如 Windows 客户端）的二维码后确认：
// 用本机令牌调用 /api/auth/qr/{id}/confirm，不需要浏览器
lifecycleScope.launch {
    auth.confirmQrLogin(scannedText)   // scannedText 为二维码原始内容 jsspace://qr?id=...
}

// 浏览器登录：Custom Tabs + 自定义协议
val request = auth.createBrowserLogin()
JsspaceBrowser.open(context, request.authorizeUrl)

// 在接收 deep link 的 Activity 中
lifecycleScope.launch {
    val tokens = auth.handleCallback(intent.data.toString(), request)
}
```

`AndroidManifest.xml` 中给回调 Activity 注册协议（与 `redirectUri` 一致）：

```xml
<activity android:name=".AuthCallbackActivity" android:exported="true">
    <intent-filter>
        <action android:name="android.intent.action.VIEW" />
        <category android:name="android.intent.category.DEFAULT" />
        <category android:name="android.intent.category.BROWSABLE" />
        <data android:scheme="jsspace" android:host="auth" />
    </intent-filter>
</activity>
```

## 构建与发布

GitHub Actions（[build.yml](.github/workflows/build.yml)）在每次 push / PR 时：

1. 还原并构建 `Jsspace.Auth.Client`（netstandard2.0）、跑单元测试、构建示例；
2. 用 Gradle 构建 Android AAR；
3. 打 tag（`v0.1.0` 形式）时把 NuGet 包与 Maven 包发布到 GitHub Packages：
   - NuGet：`https://nuget.pkg.github.com/Miempire/index.json`
   - Maven：`https://maven.pkg.github.com/Miempire/JsspaceAuthor`（groupId `com.jsspace`，artifactId `jsspace-auth`）

本地验证：

```bash
dotnet build src/dotnet/Jsspace.Auth.Client/Jsspace.Auth.Client.csproj -c Release
dotnet test tests/Jsspace.Auth.Client.Tests/Jsspace.Auth.Client.Tests.csproj -c Release
dotnet run --project samples/dotnet-console -- --base=https://你的站点 --qr
```

## 已知限制

- 二维码目前由调用方渲染（`ScanUrl` 就是二维码内容），SDK 不内置扫码界面。
- Android 库只提供登录与令牌能力，不包含业务 UI；界面由接入方实现。
- 令牌存储：桌面端默认明文 JSON（`%LOCALAPPDATA%\JsspaceAuth\tokens.json`），需要更强保护时实现自己的 `ITokenStore`；
  Android 端默认使用 EncryptedSharedPreferences。
