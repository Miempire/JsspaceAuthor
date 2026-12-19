using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Jsspace.Auth
{
    /// <summary>浏览器回调解析结果。</summary>
    internal sealed class CallbackResult
    {
        public string Ticket { get; set; } = "";
        public string State { get; set; } = "";
        public string Error { get; set; } = "";
    }

    /// <summary>
    /// 本机回环回调监听：在 127.0.0.1 的随机端口上等一次 HTTP 回调。
    /// 用 TcpListener 手写最小 HTTP 响应，避免依赖框架的 HttpListener。
    /// </summary>
    internal sealed class LoopbackListener : IDisposable
    {
        private readonly TcpListener _listener;
        private bool _disposed;

        public LoopbackListener()
        {
            _listener = new TcpListener(IPAddress.Loopback, 0);
            _listener.Start();
            var endpoint = (IPEndPoint)_listener.LocalEndpoint;
            Port = endpoint.Port;
        }

        public int Port { get; }

        public string RedirectUri => "http://127.0.0.1:" + Port + "/callback/";

        public async Task<CallbackResult> WaitAsync(TimeSpan timeout, CancellationToken cancellationToken)
        {
            using (var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
            {
                cts.CancelAfter(timeout);
                using (cts.Token.Register(Stop))
                {
                    TcpClient client;
                    try
                    {
                        client = await _listener.AcceptTcpClientAsync().ConfigureAwait(false);
                    }
                    catch (Exception ex) when (ex is ObjectDisposedException || ex is SocketException || ex is InvalidOperationException)
                    {
                        if (cancellationToken.IsCancellationRequested)
                        {
                            throw new OperationCanceledException(cancellationToken);
                        }
                        throw new JsspaceAuthException("timeout", "等待浏览器回调超时，请重试", 0, ex);
                    }

                    using (client)
                    using (var stream = client.GetStream())
                    {
                        var request = await ReadRequestAsync(stream).ConfigureAwait(false);
                        var result = Parse(request);
                        var html = result.Error.Length > 0
                            ? "<h2>登录未完成</h2><p>" + WebUtility.HtmlEncode(ErrorText(result.Error)) + "</p>"
                            : "<h2>登录成功</h2><p>可以回到客户端了，本页面可以关闭。</p>";
                        await WriteResponseAsync(stream, html).ConfigureAwait(false);
                        return result;
                    }
                }
            }
        }

        private static string ErrorText(string code)
        {
            if (code == "access_denied")
            {
                return "你取消了本次授权。";
            }
            return "登录未通过校验：" + code;
        }

        private static CallbackResult Parse(string requestLine)
        {
            var result = new CallbackResult();
            var parts = requestLine.Split(' ');
            if (parts.Length < 2)
            {
                result.Error = "invalid_request";
                return result;
            }
            var target = parts[1];
            var question = target.IndexOf('?');
            if (question < 0)
            {
                result.Error = "invalid_request";
                return result;
            }
            var query = target.Substring(question + 1);
            foreach (var pair in query.Split('&'))
            {
                if (pair.Length == 0)
                {
                    continue;
                }
                var index = pair.IndexOf('=');
                var key = index < 0 ? pair : pair.Substring(0, index);
                var value = index < 0 ? "" : pair.Substring(index + 1);
                key = Uri.UnescapeDataString(key);
                value = Uri.UnescapeDataString(value.Replace('+', ' '));
                if (string.Equals(key, "ticket", StringComparison.Ordinal))
                {
                    result.Ticket = value;
                }
                else if (string.Equals(key, "state", StringComparison.Ordinal))
                {
                    result.State = value;
                }
                else if (string.Equals(key, "error", StringComparison.Ordinal))
                {
                    result.Error = value;
                }
            }
            if (result.Error.Length == 0 && result.Ticket.Length == 0)
            {
                result.Error = "invalid_request";
            }
            return result;
        }

        private static async Task<string> ReadRequestAsync(NetworkStream stream)
        {
            var buffer = new byte[4096];
            var builder = new StringBuilder();
            var total = 0;
            while (total < 16384)
            {
                var read = await stream.ReadAsync(buffer, 0, buffer.Length).ConfigureAwait(false);
                if (read <= 0)
                {
                    break;
                }
                builder.Append(Encoding.ASCII.GetString(buffer, 0, read));
                total += read;
                if (builder.ToString().IndexOf("\r\n\r\n", StringComparison.Ordinal) >= 0)
                {
                    break;
                }
            }
            var text = builder.ToString();
            var end = text.IndexOf("\r\n", StringComparison.Ordinal);
            return end < 0 ? text : text.Substring(0, end);
        }

        private static async Task WriteResponseAsync(NetworkStream stream, string html)
        {
            var body = Encoding.UTF8.GetBytes(
                "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\"><title>JSSpace 登录</title>" +
                "<style>body{font-family:system-ui,-apple-system,\"Segoe UI\",sans-serif;background:#0a0f14;color:#e7eef5;" +
                "display:flex;align-items:center;justify-content:center;height:100vh;margin:0}" +
                "main{max-width:420px;padding:32px;background:#111821;border-radius:14px;text-align:center}" +
                "h2{margin:0 0 12px;color:#5eead4}p{color:#90a4b5;line-height:1.7;margin:0}</style></head>" +
                "<body><main>" + html + "</main></body></html>");
            var header = "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: " +
                         body.Length + "\r\nConnection: close\r\n\r\n";
            var head = Encoding.ASCII.GetBytes(header);
            await stream.WriteAsync(head, 0, head.Length).ConfigureAwait(false);
            await stream.WriteAsync(body, 0, body.Length).ConfigureAwait(false);
            await stream.FlushAsync().ConfigureAwait(false);
        }

        private void Stop()
        {
            try
            {
                _listener.Stop();
            }
            catch (SocketException)
            {
            }
            catch (ObjectDisposedException)
            {
            }
        }

        public void Dispose()
        {
            if (_disposed)
            {
                return;
            }
            _disposed = true;
            Stop();
        }
    }

    /// <summary>默认用系统默认浏览器打开授权地址；失败时调用方可把地址展示给用户手动打开。</summary>
    public static class SystemBrowser
    {
        /// <summary>打开链接，返回是否成功拉起浏览器。</summary>
        public static bool Open(string url)
        {
            if (string.IsNullOrWhiteSpace(url))
            {
                return false;
            }
            try
            {
                if (Environment.OSVersion.Platform == PlatformID.Win32NT)
                {
                    Process.Start(new ProcessStartInfo("cmd", "/c start \"\" \"" + url.Replace("\"", "%22") + "\"")
                    {
                        CreateNoWindow = true,
                        UseShellExecute = false
                    });
                    return true;
                }
                var command = Environment.OSVersion.Platform == PlatformID.MacOSX ? "open" : "xdg-open";
                Process.Start(new ProcessStartInfo(command, "\"" + url + "\"")
                {
                    UseShellExecute = false
                });
                return true;
            }
            catch (Exception ex) when (ex is InvalidOperationException || ex is System.ComponentModel.Win32Exception)
            {
                return false;
            }
        }
    }
}
