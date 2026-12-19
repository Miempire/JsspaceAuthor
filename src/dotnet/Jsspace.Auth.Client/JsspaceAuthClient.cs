using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace Jsspace.Auth
{
    /// <summary>
    /// JSSpace 登录器客户端：负责发起浏览器授权/扫码登录、换取与刷新令牌，并把令牌交给业务请求使用。
    /// 一个进程只创建一个实例即可，实例内部线程安全。
    /// </summary>
    public sealed class JsspaceAuthClient : IDisposable
    {
        private static readonly JsonSerializerOptions JsonOptions = new JsonSerializerOptions
        {
            PropertyNameCaseInsensitive = true
        };

        private readonly JsspaceAuthOptions _options;
        private readonly ITokenStore _store;
        private readonly HttpClient _http;
        private readonly bool _ownsHttp;
        private readonly SemaphoreSlim _refreshGate = new SemaphoreSlim(1, 1);
        private readonly Dictionary<string, PendingLogin> _pending = new Dictionary<string, PendingLogin>(StringComparer.Ordinal);
        private readonly object _sync = new object();
        private bool _disposed;

        public JsspaceAuthClient(JsspaceAuthOptions options, ITokenStore? store = null, HttpClient? httpClient = null)
        {
            if (options == null)
            {
                throw new ArgumentNullException(nameof(options));
            }
            options.Validate();
            _options = options;
            _store = store ?? new MemoryTokenStore();
            _ownsHttp = httpClient == null;
            _http = httpClient ?? new HttpClient { Timeout = TimeSpan.FromSeconds(30) };
        }

        public JsspaceAuthOptions Options => _options;

        // ---------- 浏览器授权 ----------

        /// <summary>
        /// 发起浏览器授权登录，返回会话对象。把 AuthorizeUrl 交给浏览器后等待 Completion。
        /// 默认使用本机回环回调，不需要注册自定义协议。
        /// </summary>
        public BrowserLoginSession StartBrowserLogin(BrowserRedirectMode mode = BrowserRedirectMode.Loopback)
        {
            ThrowIfDisposed();
            var verifier = Pkce.CreateVerifier();
            var challenge = Pkce.Challenge(verifier);
            var state = Pkce.CreateState();
            var listener = mode == BrowserRedirectMode.Loopback ? new LoopbackListener() : null;
            var redirect = listener != null ? listener.RedirectUri : _options.RedirectUri;
            var pending = new PendingLogin(verifier, redirect, listener);

            lock (_sync)
            {
                _pending[state] = pending;
            }

            pending.Cancellation.Token.Register(() =>
            {
                var code = pending.Canceled ? "access_denied" : "timeout";
                var message = pending.Canceled ? "已取消登录" : "登录超时，请重试";
                pending.Completion.TrySetException(new JsspaceAuthException(code, message));
                Cleanup(state, pending);
            });
            pending.Cancellation.CancelAfter(_options.LoginTimeout);

            var authorizeUrl = BuildAuthorizeUrl(challenge, state, redirect);
            if (listener != null)
            {
                _ = RunLoopbackAsync(state, pending);
            }
            return new BrowserLoginSession(authorizeUrl, state, redirect, pending);
        }

        /// <summary>用系统默认浏览器打开授权地址。</summary>
        public Task<bool> OpenBrowserAsync(BrowserLoginSession session)
        {
            if (session == null)
            {
                throw new ArgumentNullException(nameof(session));
            }
            return Task.FromResult(SystemBrowser.Open(session.AuthorizeUrl));
        }

        /// <summary>
        /// 处理自定义协议回调（jsspace://auth?ticket=...&amp;state=...）。
        /// 客户端注册协议后，把收到的完整 URL 原样传进来即可，返回的任务与 session.Completion 相同。
        /// </summary>
        public Task<JsspaceTokens> HandleCallbackAsync(string callbackUrl, CancellationToken cancellationToken = default)
        {
            ThrowIfDisposed();
            if (string.IsNullOrWhiteSpace(callbackUrl))
            {
                return Task.FromException<JsspaceTokens>(new JsspaceAuthException("invalid_request", "回调地址为空"));
            }

            var query = ParseQuery(callbackUrl);
            query.TryGetValue("state", out var state);
            PendingLogin? pending = null;
            if (!string.IsNullOrEmpty(state))
            {
                lock (_sync)
                {
                    if (_pending.TryGetValue(state!, out pending))
                    {
                        _pending.Remove(state!);
                    }
                }
            }
            if (pending == null)
            {
                return Task.FromException<JsspaceTokens>(
                    new JsspaceAuthException("invalid_state", "回调 state 不匹配，可能已过期或不是本机发起的登录"));
            }

            query.TryGetValue("error", out var error);
            query.TryGetValue("ticket", out var ticket);
            if (!string.IsNullOrEmpty(error))
            {
                pending.Completion.TrySetException(new JsspaceAuthException(error!, "用户取消或授权失败"));
                Cleanup(state!, pending);
                return pending.Completion.Task;
            }
            if (string.IsNullOrEmpty(ticket))
            {
                pending.Completion.TrySetException(new JsspaceAuthException("invalid_request", "回调缺少登录票据"));
                Cleanup(state!, pending);
                return pending.Completion.Task;
            }

            _ = ExchangeForPendingAsync(state!, pending, ticket!);
            return pending.Completion.Task;
        }

        private async Task RunLoopbackAsync(string state, PendingLogin pending)
        {
            try
            {
                var result = await pending.Listener!.WaitAsync(_options.LoginTimeout, pending.Cancellation.Token)
                    .ConfigureAwait(false);
                if (result.Error.Length > 0)
                {
                    pending.Completion.TrySetException(new JsspaceAuthException(result.Error, "用户取消或授权失败"));
                    return;
                }
                if (!string.Equals(result.State, state, StringComparison.Ordinal))
                {
                    pending.Completion.TrySetException(new JsspaceAuthException("invalid_state", "回调 state 不匹配"));
                    return;
                }
                var tokens = await ExchangeTicketAsync(result.Ticket, pending.CodeVerifier, null, CancellationToken.None)
                    .ConfigureAwait(false);
                pending.Completion.TrySetResult(tokens);
            }
            catch (OperationCanceledException)
            {
                pending.Completion.TrySetException(new JsspaceAuthException("timeout", "登录超时，请重试"));
            }
            catch (JsspaceAuthException ex)
            {
                pending.Completion.TrySetException(ex);
            }
            catch (Exception ex)
            {
                pending.Completion.TrySetException(new JsspaceAuthException("network", ex.Message, 0, ex));
            }
            finally
            {
                Cleanup(state, pending);
            }
        }

        private async Task ExchangeForPendingAsync(string state, PendingLogin pending, string ticket)
        {
            try
            {
                var tokens = await ExchangeTicketAsync(ticket, pending.CodeVerifier, null, CancellationToken.None)
                    .ConfigureAwait(false);
                pending.Completion.TrySetResult(tokens);
            }
            catch (JsspaceAuthException ex)
            {
                pending.Completion.TrySetException(ex);
            }
            catch (Exception ex)
            {
                pending.Completion.TrySetException(new JsspaceAuthException("network", ex.Message, 0, ex));
            }
            finally
            {
                Cleanup(state, pending);
            }
        }

        private void Cleanup(string state, PendingLogin pending)
        {
            lock (_sync)
            {
                PendingLogin? current;
                if (_pending.TryGetValue(state, out current) && ReferenceEquals(current, pending))
                {
                    _pending.Remove(state);
                }
            }
            if (pending.Listener != null)
            {
                pending.Listener.Dispose();
            }
        }

        private string BuildAuthorizeUrl(string challenge, string state, string redirect)
        {
            var builder = new StringBuilder(_options.BaseUrl);
            builder.Append("/auth/authorize?client_id=").Append(Uri.EscapeDataString(_options.ClientId));
            builder.Append("&state=").Append(Uri.EscapeDataString(state));
            builder.Append("&redirect_uri=").Append(Uri.EscapeDataString(redirect));
            builder.Append("&code_challenge=").Append(Uri.EscapeDataString(challenge));
            builder.Append("&code_challenge_method=S256");
            builder.Append("&device_name=").Append(Uri.EscapeDataString(_options.DeviceName));
            builder.Append("&platform=").Append(Uri.EscapeDataString(_options.Platform));
            return builder.ToString();
        }

        // ---------- 扫码登录 ----------

        /// <summary>创建扫码登录会话，把 ScanUrl 画成二维码给手机扫。</summary>
        public async Task<QrLoginSession> StartQrLoginAsync(CancellationToken cancellationToken = default)
        {
            ThrowIfDisposed();
            var payload = new Dictionary<string, object?>
            {
                ["clientId"] = _options.ClientId,
                ["deviceName"] = _options.DeviceName,
                ["platform"] = _options.Platform
            };
            using (var doc = await PostJsonAsync("/api/auth/qr/create", payload, cancellationToken).ConfigureAwait(false))
            {
                var root = doc!.RootElement;
                var id = ReadString(root, "id");
                var secret = ReadString(root, "secret");
                var scanUrl = ReadString(root, "scanUrl");
                var expiresIn = ReadInt(root, "expiresIn", 180);
                if (id.Length == 0 || secret.Length == 0 || scanUrl.Length == 0)
                {
                    throw new JsspaceAuthException("protocol", "服务端返回的扫码信息不完整");
                }
                return new QrLoginSession(this, id, secret, scanUrl, DateTimeOffset.UtcNow.AddSeconds(expiresIn));
            }
        }

        internal async Task<JsspaceTokens> CompleteQrLoginAsync(QrLoginSession session, CancellationToken cancellationToken)
        {
            if (session == null)
            {
                throw new ArgumentNullException(nameof(session));
            }
            ThrowIfDisposed();
            while (true)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (DateTimeOffset.UtcNow >= session.ExpiresAt)
                {
                    throw new JsspaceAuthException("expired", "二维码已失效，请重新获取");
                }
                var path = "/api/auth/qr/" + Uri.EscapeDataString(session.Id) + "/status?secret=" +
                           Uri.EscapeDataString(session.Secret);
                using (var doc = await GetJsonAsync(path, null, cancellationToken).ConfigureAwait(false))
                {
                    var root = doc!.RootElement;
                    var status = ReadString(root, "status");
                    if (string.Equals(status, "confirmed", StringComparison.OrdinalIgnoreCase))
                    {
                        var ticket = ReadString(root, "ticket");
                        if (ticket.Length == 0)
                        {
                            throw new JsspaceAuthException("protocol", "扫码已确认但没有返回票据");
                        }
                        return await ExchangeTicketAsync(ticket, null, session.Secret, cancellationToken)
                            .ConfigureAwait(false);
                    }
                    if (string.Equals(status, "expired", StringComparison.OrdinalIgnoreCase))
                    {
                        throw new JsspaceAuthException("expired", "二维码已失效或已被取消，请重新获取");
                    }
                }
                await Task.Delay(_options.PollInterval, cancellationToken).ConfigureAwait(false);
            }
        }

        // ---------- 令牌 ----------

        /// <summary>用一次性票据换令牌。浏览器流程传 codeVerifier，扫码流程传 qrSecret。</summary>
        public async Task<JsspaceTokens> ExchangeTicketAsync(
            string ticket,
            string? codeVerifier,
            string? qrSecret = null,
            CancellationToken cancellationToken = default)
        {
            if (string.IsNullOrWhiteSpace(ticket))
            {
                throw new ArgumentException("登录票据不能为空", nameof(ticket));
            }
            ThrowIfDisposed();
            var payload = new Dictionary<string, object?>
            {
                ["ticket"] = ticket,
                ["clientId"] = _options.ClientId
            };
            if (!string.IsNullOrEmpty(codeVerifier))
            {
                payload["codeVerifier"] = codeVerifier;
            }
            if (!string.IsNullOrEmpty(qrSecret))
            {
                payload["secret"] = qrSecret;
            }
            using (var doc = await PostJsonAsync("/api/auth/token", payload, cancellationToken).ConfigureAwait(false))
            {
                var tokens = ParseTokens(doc!.RootElement);
                await _store.SaveAsync(tokens, cancellationToken).ConfigureAwait(false);
                return tokens;
            }
        }

        /// <summary>刷新令牌（会轮换刷新令牌，旧令牌立即失效）。</summary>
        public async Task<JsspaceTokens> RefreshAsync(string refreshToken, CancellationToken cancellationToken = default)
        {
            if (string.IsNullOrWhiteSpace(refreshToken))
            {
                throw new ArgumentException("刷新令牌不能为空", nameof(refreshToken));
            }
            ThrowIfDisposed();
            var payload = new Dictionary<string, object?>
            {
                ["refreshToken"] = refreshToken
            };
            using (var doc = await PostJsonAsync("/api/auth/refresh", payload, cancellationToken).ConfigureAwait(false))
            {
                var tokens = ParseTokens(doc!.RootElement);
                await _store.SaveAsync(tokens, cancellationToken).ConfigureAwait(false);
                return tokens;
            }
        }

        /// <summary>吊销令牌（访问令牌或刷新令牌都可以），重复调用不会失败。</summary>
        public async Task<bool> RevokeAsync(string token, CancellationToken cancellationToken = default)
        {
            if (string.IsNullOrWhiteSpace(token))
            {
                return false;
            }
            ThrowIfDisposed();
            var payload = new Dictionary<string, object?>
            {
                ["token"] = token
            };
            using (await PostJsonAsync("/api/auth/revoke", payload, cancellationToken).ConfigureAwait(false))
            {
                return true;
            }
        }

        /// <summary>读取本地保存的令牌。</summary>
        public Task<JsspaceTokens?> GetStoredTokensAsync(CancellationToken cancellationToken = default)
        {
            return _store.LoadAsync(cancellationToken);
        }

        /// <summary>
        /// 取可用的访问令牌：未过期直接返回，快过期时自动刷新。
        /// 没有登录或刷新失败时返回 null（不会抛异常），调用方据此跳登录。
        /// </summary>
        public async Task<string?> GetAccessTokenAsync(bool forceRefresh = false, CancellationToken cancellationToken = default)
        {
            ThrowIfDisposed();
            var stored = await _store.LoadAsync(cancellationToken).ConfigureAwait(false);
            if (stored == null)
            {
                return null;
            }
            if (!forceRefresh && stored.ExpiresAtUtc - _options.RefreshAhead > DateTimeOffset.UtcNow)
            {
                return stored.AccessToken;
            }

            await _refreshGate.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                stored = await _store.LoadAsync(cancellationToken).ConfigureAwait(false);
                if (stored == null)
                {
                    return null;
                }
                if (!forceRefresh && stored.ExpiresAtUtc - _options.RefreshAhead > DateTimeOffset.UtcNow)
                {
                    return stored.AccessToken;
                }
                if (stored.IsRefreshTokenExpired)
                {
                    await _store.ClearAsync(cancellationToken).ConfigureAwait(false);
                    return null;
                }
                try
                {
                    var refreshed = await RefreshAsync(stored.RefreshToken, cancellationToken).ConfigureAwait(false);
                    return refreshed.AccessToken;
                }
                catch (JsspaceAuthException ex) when (ex.IsExpired)
                {
                    await _store.ClearAsync(cancellationToken).ConfigureAwait(false);
                    return null;
                }
            }
            finally
            {
                _refreshGate.Release();
            }
        }

        /// <summary>用当前令牌查询账号信息；未登录或令牌失效返回 null。</summary>
        public async Task<JsspaceUser?> GetUserInfoAsync(CancellationToken cancellationToken = default)
        {
            ThrowIfDisposed();
            var token = await GetAccessTokenAsync(false, cancellationToken).ConfigureAwait(false);
            if (string.IsNullOrEmpty(token))
            {
                return null;
            }
            try
            {
                using (var doc = await GetJsonAsync("/api/auth/userinfo", token, cancellationToken).ConfigureAwait(false))
                {
                    if (doc!.RootElement.TryGetProperty("client", out var client))
                    {
                        return JsonSerializer.Deserialize<JsspaceUser>(client.GetRawText(), JsonOptions);
                    }
                    return null;
                }
            }
            catch (JsspaceAuthException ex) when (ex.StatusCode == 401)
            {
                return null;
            }
        }

        /// <summary>退出登录：吊销刷新令牌并清空本地令牌。</summary>
        public async Task SignOutAsync(CancellationToken cancellationToken = default)
        {
            var stored = await _store.LoadAsync(cancellationToken).ConfigureAwait(false);
            if (stored != null && !string.IsNullOrEmpty(stored.RefreshToken))
            {
                try
                {
                    await RevokeAsync(stored.RefreshToken, cancellationToken).ConfigureAwait(false);
                }
                catch (JsspaceAuthException)
                {
                    // 网络异常或令牌已失效都不影响本地退出。
                }
            }
            await _store.ClearAsync(cancellationToken).ConfigureAwait(false);
        }

        // ---------- 内部工具 ----------

        private JsspaceTokens ParseTokens(JsonElement root)
        {
            var tokens = JsonSerializer.Deserialize<JsspaceTokens>(root.GetRawText(), JsonOptions);
            if (tokens == null || string.IsNullOrEmpty(tokens.AccessToken) || string.IsNullOrEmpty(tokens.RefreshToken))
            {
                throw new JsspaceAuthException("protocol", "服务端没有返回完整的令牌");
            }
            var now = DateTimeOffset.UtcNow;
            if (tokens.IssuedAtUtc == default(DateTimeOffset))
            {
                tokens.IssuedAtUtc = now;
            }
            tokens.ExpiresAtUtc = tokens.IssuedAtUtc.AddSeconds(tokens.ExpiresIn);
            tokens.RefreshExpiresAtUtc = tokens.IssuedAtUtc.AddSeconds(tokens.RefreshExpiresIn);
            if (tokens.ExpiresAtUtc < now)
            {
                tokens.ExpiresAtUtc = now.AddSeconds(Math.Max(1, tokens.ExpiresIn));
            }
            return tokens;
        }

        private async Task<JsonDocument?> PostJsonAsync(string path, object payload, CancellationToken cancellationToken)
        {
            var json = JsonSerializer.Serialize(payload, JsonOptions);
            using (var content = new StringContent(json, Encoding.UTF8, "application/json"))
            using (var response = await _http.PostAsync(_options.Resolve(path), content, cancellationToken).ConfigureAwait(false))
            {
                var body = await response.Content.ReadAsStringAsync().ConfigureAwait(false);
                if (!response.IsSuccessStatusCode)
                {
                    throw ToError(response.StatusCode, body);
                }
                return ParseBody(body);
            }
        }

        private async Task<JsonDocument?> GetJsonAsync(string path, string? bearerToken, CancellationToken cancellationToken)
        {
            using (var request = new HttpRequestMessage(HttpMethod.Get, _options.Resolve(path)))
            {
                if (!string.IsNullOrEmpty(bearerToken))
                {
                    request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearerToken);
                }
                using (var response = await _http.SendAsync(request, cancellationToken).ConfigureAwait(false))
                {
                    var body = await response.Content.ReadAsStringAsync().ConfigureAwait(false);
                    if (!response.IsSuccessStatusCode)
                    {
                        throw ToError(response.StatusCode, body);
                    }
                    return ParseBody(body);
                }
            }
        }

        private static JsonDocument ParseBody(string body)
        {
            try
            {
                return JsonDocument.Parse(string.IsNullOrWhiteSpace(body) ? "{}" : body);
            }
            catch (JsonException ex)
            {
                throw new JsspaceAuthException("protocol", "服务端返回内容无法解析", 0, ex);
            }
        }

        private static JsspaceAuthException ToError(System.Net.HttpStatusCode status, string body)
        {
            var code = "http_" + (int)status;
            var message = "";
            try
            {
                using (var doc = JsonDocument.Parse(body))
                {
                    var root = doc.RootElement;
                    if (root.TryGetProperty("error", out var error) && error.ValueKind == JsonValueKind.String)
                    {
                        code = error.GetString() ?? code;
                    }
                    if (root.TryGetProperty("message", out var detail) && detail.ValueKind == JsonValueKind.String)
                    {
                        message = detail.GetString() ?? "";
                    }
                }
            }
            catch (JsonException)
            {
            }
            if (string.IsNullOrWhiteSpace(message))
            {
                message = "登录服务返回错误：" + code;
            }
            return new JsspaceAuthException(code, message, (int)status);
        }

        private static string ReadString(JsonElement root, string name)
        {
            JsonElement value;
            if (root.TryGetProperty(name, out value) && value.ValueKind == JsonValueKind.String)
            {
                return value.GetString() ?? "";
            }
            return "";
        }

        private static int ReadInt(JsonElement root, string name, int fallback)
        {
            JsonElement value;
            if (root.TryGetProperty(name, out value) && value.ValueKind == JsonValueKind.Number &&
                value.TryGetInt32(out var number))
            {
                return number;
            }
            return fallback;
        }

        private static Dictionary<string, string> ParseQuery(string url)
        {
            var result = new Dictionary<string, string>(StringComparer.Ordinal);
            var question = url.IndexOf('?');
            if (question < 0)
            {
                return result;
            }
            var query = url.Substring(question + 1);
            var hash = query.IndexOf('#');
            if (hash >= 0)
            {
                query = query.Substring(0, hash);
            }
            foreach (var pair in query.Split('&'))
            {
                if (pair.Length == 0)
                {
                    continue;
                }
                var index = pair.IndexOf('=');
                var key = index < 0 ? pair : pair.Substring(0, index);
                var value = index < 0 ? "" : pair.Substring(index + 1);
                result[Uri.UnescapeDataString(key)] = Uri.UnescapeDataString(value.Replace('+', ' '));
            }
            return result;
        }

        private void ThrowIfDisposed()
        {
            if (_disposed)
            {
                throw new ObjectDisposedException(nameof(JsspaceAuthClient));
            }
        }

        public void Dispose()
        {
            if (_disposed)
            {
                return;
            }
            _disposed = true;
            List<PendingLogin> pending;
            lock (_sync)
            {
                pending = new List<PendingLogin>(_pending.Values);
                _pending.Clear();
            }
            foreach (var item in pending)
            {
                item.Cancel();
            }
            if (_ownsHttp)
            {
                _http.Dispose();
            }
            _refreshGate.Dispose();
        }
    }
}
