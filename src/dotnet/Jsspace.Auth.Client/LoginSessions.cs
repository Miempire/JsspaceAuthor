using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace Jsspace.Auth
{
    /// <summary>一次浏览器登录会话：把 AuthorizeUrl 交给浏览器，等待 Completion 即可。</summary>
    public sealed class BrowserLoginSession
    {
        private readonly PendingLogin _pending;

        internal BrowserLoginSession(string authorizeUrl, string state, string redirectUri, PendingLogin pending)
        {
            AuthorizeUrl = authorizeUrl;
            State = state;
            RedirectUri = redirectUri;
            _pending = pending;
        }

        /// <summary>需要用户在浏览器里打开的授权地址。</summary>
        public string AuthorizeUrl { get; }

        /// <summary>本次登录的 state，用于校验回调来源。</summary>
        public string State { get; }

        /// <summary>实际使用的回调地址（回环地址或自定义协议）。</summary>
        public string RedirectUri { get; }

        /// <summary>等待登录结果；取消、超时或票据失败都会抛出 <see cref="JsspaceAuthException"/>。</summary>
        public Task<JsspaceTokens> Completion => _pending.Completion.Task;

        /// <summary>取消本次登录，等待中的 Completion 会以 access_denied 结束。</summary>
        public void Cancel()
        {
            _pending.Cancel();
        }
    }

    /// <summary>
    /// 扫码登录会话：把 ScanUrl 画成二维码，调用 WaitAsync 等待另一台已登录的手机客户端确认。
    /// 确认动作由手机客户端用自己的令牌完成，不依赖手机浏览器的登录态。
    /// </summary>
    public sealed class QrLoginSession
    {
        private readonly JsspaceAuthClient _client;

        internal QrLoginSession(JsspaceAuthClient client, string id, string secret, string scanUrl, DateTimeOffset expiresAt)
        {
            _client = client;
            Id = id;
            Secret = secret;
            ScanUrl = scanUrl;
            ExpiresAt = expiresAt;
        }

        /// <summary>二维码内容（jsspace://qr?id=...），交给二维码生成库绘制即可。</summary>
        public string ScanUrl { get; }

        public string Id { get; }

        internal string Secret { get; }

        public DateTimeOffset ExpiresAt { get; }

        /// <summary>轮询直到用户在手机上确认，返回令牌；超时/取消会抛异常。</summary>
        public Task<JsspaceTokens> WaitAsync(CancellationToken cancellationToken = default)
        {
            return _client.CompleteQrLoginAsync(this, cancellationToken);
        }
    }

    /// <summary>正在等待回调的一次登录。</summary>
    internal sealed class PendingLogin
    {
        public PendingLogin(string codeVerifier, string redirectUri, LoopbackListener? listener)
        {
            CodeVerifier = codeVerifier;
            RedirectUri = redirectUri;
            Listener = listener;
            Completion = new TaskCompletionSource<JsspaceTokens>(TaskCreationOptions.RunContinuationsAsynchronously);
        }

        public string CodeVerifier { get; }

        public string RedirectUri { get; }

        public LoopbackListener? Listener { get; }

        public TaskCompletionSource<JsspaceTokens> Completion { get; }

        public CancellationTokenSource Cancellation { get; } = new CancellationTokenSource();

        public bool Canceled { get; set; }

        public void Cancel()
        {
            Canceled = true;
            Cancellation.Cancel();
        }
    }
}
