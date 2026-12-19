using System;
using System.Threading.Tasks;
using Jsspace.Auth;

// 示例：支持扫码登录与浏览器授权登录两种方式。
// 用法：dotnet run -- --base=https://你的站点 [--browser|--qr] [--logout]

var baseUrl = "";
var mode = "qr";
foreach (var arg in args)
{
    if (arg.StartsWith("--base=", StringComparison.OrdinalIgnoreCase))
    {
        baseUrl = arg.Substring("--base=".Length);
    }
    else if (arg.Equals("--browser", StringComparison.OrdinalIgnoreCase))
    {
        mode = "browser";
    }
    else if (arg.Equals("--qr", StringComparison.OrdinalIgnoreCase))
    {
        mode = "qr";
    }
    else if (arg.Equals("--logout", StringComparison.OrdinalIgnoreCase))
    {
        mode = "logout";
    }
}

if (string.IsNullOrWhiteSpace(baseUrl))
{
    Console.WriteLine("请用 --base=https://你的站点 指定服务端地址");
    return 1;
}

var options = new JsspaceAuthOptions
{
    BaseUrl = baseUrl,
    ClientId = "jsspace.sample",
    Platform = "windows"
};

using var client = new JsspaceAuthClient(options, new FileTokenStore());

if (mode == "logout")
{
    await client.SignOutAsync();
    Console.WriteLine("已退出登录");
    return 0;
}

var user = await client.GetUserInfoAsync();
if (user != null)
{
    Console.WriteLine($"已登录：{user.DisplayName}（{user.UserName}），角色：{string.Join(",", user.Roles)}");
    return 0;
}

if (mode == "browser")
{
    var session = client.StartBrowserLogin();
    Console.WriteLine("如果浏览器没有自动打开，请手动访问：");
    Console.WriteLine(session.AuthorizeUrl);
    await client.OpenBrowserAsync(session);
    var tokens = await session.Completion;
    Console.WriteLine($"登录成功：{tokens.User?.DisplayName}（{tokens.User?.UserName}）");
}
else
{
    var session = await client.StartQrLoginAsync();
    Console.WriteLine("请用手机扫码（或直接打开下面的地址）：");
    Console.WriteLine(session.ScanUrl);
    var tokens = await session.WaitAsync();
    Console.WriteLine($"登录成功：{tokens.User?.DisplayName}（{tokens.User?.UserName}）");
}

var current = await client.GetUserInfoAsync();
Console.WriteLine(current == null
    ? "令牌已保存，但读取账号信息失败"
    : $"当前账号：{current.DisplayName}，角色：{string.Join(",", current.Roles)}");
return 0;
