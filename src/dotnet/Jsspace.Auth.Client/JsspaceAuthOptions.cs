using System;
using System.Net.Http;

namespace Jsspace.Auth
{
    /// <summary>浏览器授权时使用的回调方式。</summary>
    public enum BrowserRedirectMode
    {
        /// <summary>本机回环地址（http://127.0.0.1:随机端口），无需注册协议，推荐默认使用。</summary>
        Loopback,

        /// <summary>自定义协议（jsspace://auth），需要客户端在系统里注册协议并自行把回调转给 SDK。</summary>
        CustomScheme
    }

    /// <summary>登录器 SDK 配置。BaseUrl 必须指向站点根地址。</summary>
    public sealed class JsspaceAuthOptions
    {
        /// <summary>站点根地址，例如 https://blog.example.com 。</summary>
        public string BaseUrl { get; set; } = "";

        /// <summary>客户端标识，建议用反向域名 + 端，例如 jsspace.windows 。</summary>
        public string ClientId { get; set; } = "jsspace.windows";

        /// <summary>设备名称，默认取计算机名，展示在网页授权确认页。</summary>
        public string DeviceName { get; set; } = "";

        /// <summary>平台标识，默认 windows。</summary>
        public string Platform { get; set; } = "windows";

        /// <summary>自定义协议回调地址，仅在 CustomScheme 模式下使用。</summary>
        public string RedirectUri { get; set; } = "jsspace://auth";

        /// <summary>等待用户在网页确认的时长。</summary>
        public TimeSpan LoginTimeout { get; set; } = TimeSpan.FromMinutes(3);

        /// <summary>扫码轮询间隔。</summary>
        public TimeSpan PollInterval { get; set; } = TimeSpan.FromSeconds(2);

        /// <summary>访问令牌到期前多久开始自动刷新。</summary>
        public TimeSpan RefreshAhead { get; set; } = TimeSpan.FromMinutes(5);

        /// <summary>校验配置并补全默认值；构造客户端时会自动调用。</summary>
        public void Validate()
        {
            if (string.IsNullOrWhiteSpace(BaseUrl))
            {
                throw new ArgumentException("BaseUrl 不能为空", nameof(BaseUrl));
            }
            if (!Uri.TryCreate(BaseUrl, UriKind.Absolute, out var uri)
                || (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
            {
                throw new ArgumentException("BaseUrl 必须是 http/https 绝对地址", nameof(BaseUrl));
            }
            if (string.IsNullOrWhiteSpace(ClientId))
            {
                throw new ArgumentException("ClientId 不能为空", nameof(ClientId));
            }
            if (LoginTimeout <= TimeSpan.Zero)
            {
                throw new ArgumentOutOfRangeException(nameof(LoginTimeout));
            }
            if (PollInterval <= TimeSpan.Zero)
            {
                throw new ArgumentOutOfRangeException(nameof(PollInterval));
            }
            if (string.IsNullOrWhiteSpace(DeviceName))
            {
                try
                {
                    DeviceName = Environment.MachineName;
                }
                catch (InvalidOperationException)
                {
                    DeviceName = "Windows PC";
                }
            }
            if (DeviceName.Length > 64)
            {
                DeviceName = DeviceName.Substring(0, 64);
            }
            BaseUrl = BaseUrl.TrimEnd('/');
        }

        internal Uri Resolve(string pathAndQuery)
        {
            return new Uri(BaseUrl + pathAndQuery, UriKind.Absolute);
        }
    }

    /// <summary>令牌存取抽象。桌面端默认用文件，移动端可换成系统安全存储。</summary>
    public interface ITokenStore
    {
        System.Threading.Tasks.Task<JsspaceTokens?> LoadAsync(System.Threading.CancellationToken cancellationToken = default);

        System.Threading.Tasks.Task SaveAsync(JsspaceTokens tokens, System.Threading.CancellationToken cancellationToken = default);

        System.Threading.Tasks.Task ClearAsync(System.Threading.CancellationToken cancellationToken = default);
    }

    /// <summary>把当前令牌附加到业务请求上的扩展方法。</summary>
    public static class HttpRequestExtensions
    {
        /// <summary>给请求加上 Authorization: Bearer 头；令牌不可用时返回 false，不会抛出异常。</summary>
        public static async System.Threading.Tasks.Task<bool> ApplyJsspaceAuthorizationAsync(
            this HttpRequestMessage request,
            JsspaceAuthClient client,
            System.Threading.CancellationToken cancellationToken = default)
        {
            if (request == null)
            {
                throw new ArgumentNullException(nameof(request));
            }
            if (client == null)
            {
                throw new ArgumentNullException(nameof(client));
            }
            var token = await client.GetAccessTokenAsync(false, cancellationToken).ConfigureAwait(false);
            if (string.IsNullOrEmpty(token))
            {
                return false;
            }
            request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", token);
            return true;
        }
    }
}
