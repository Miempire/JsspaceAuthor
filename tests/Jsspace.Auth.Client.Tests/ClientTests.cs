using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Jsspace.Auth;
using Xunit;

namespace Jsspace.Auth.Tests
{
    public class PkceTests
    {
        [Fact]
        public void VerifierAndChallenge_AreUrlSafe()
        {
            var verifier = Pkce.CreateVerifier();
            Assert.Equal(43, verifier.Length);
            Assert.Matches("^[A-Za-z0-9_-]+$", verifier);

            var challenge = Pkce.Challenge(verifier);
            Assert.Equal(43, challenge.Length);
            Assert.Matches("^[A-Za-z0-9_-]+$", challenge);
            Assert.NotEqual(verifier, challenge);
        }

        [Fact]
        public void Challenge_IsStable()
        {
            Assert.Equal(Pkce.Challenge("abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJ"),
                Pkce.Challenge("abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJ"));
        }
    }

    public class TokenStoreTests
    {
        [Fact]
        public async Task FileStore_RoundTrips()
        {
            var path = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "jsspace-test-" + Guid.NewGuid().ToString("N") + ".json");
            var store = new FileTokenStore(path);
            var tokens = new JsspaceTokens
            {
                AccessToken = "a",
                RefreshToken = "r",
                ExpiresIn = 7200,
                RefreshExpiresIn = 100,
                ExpiresAtUtc = DateTimeOffset.UtcNow.AddHours(1),
                RefreshExpiresAtUtc = DateTimeOffset.UtcNow.AddDays(1)
            };
            await store.SaveAsync(tokens);
            var loaded = await store.LoadAsync();
            Assert.NotNull(loaded);
            Assert.Equal("a", loaded!.AccessToken);
            Assert.Equal("r", loaded.RefreshToken);

            await store.ClearAsync();
            Assert.Null(await store.LoadAsync());
        }
    }

    public class ClientFlowTests
    {
        [Fact]
        public async Task QrLogin_PollsAndExchangesTicket()
        {
            var handler = new StubHandler(request =>
            {
                var path = request.RequestUri!.AbsolutePath;
                if (path == "/api/auth/qr/create")
                {
                    return Json("{\"id\":\"qr1\",\"secret\":\"s1\",\"scanUrl\":\"http://x/auth/scan?id=qr1\",\"expiresIn\":180}");
                }
                if (path == "/api/auth/qr/qr1/status")
                {
                    return Json("{\"status\":\"confirmed\",\"ticket\":\"t1\",\"user\":null}");
                }
                if (path == "/api/auth/token")
                {
                    return Json("{\"accessToken\":\"at\",\"refreshToken\":\"rt\",\"expiresIn\":7200,\"refreshExpiresIn\":2592000,\"user\":{\"id\":\"u1\",\"userName\":\"bob\",\"roles\":[\"member\"]}}");
                }
                return new HttpResponseMessage(HttpStatusCode.NotFound);
            });

            var store = new MemoryTokenStore();
            using var http = new HttpClient(handler);
            using var client = new JsspaceAuthClient(Options(), store, http);

            var session = await client.StartQrLoginAsync();
            Assert.Equal("http://x/auth/scan?id=qr1", session.ScanUrl);

            var tokens = await session.WaitAsync();
            Assert.Equal("at", tokens.AccessToken);
            Assert.False(tokens.IsAccessTokenExpired);

            var stored = await store.LoadAsync();
            Assert.NotNull(stored);
            Assert.Equal("rt", stored!.RefreshToken);
        }

        [Fact]
        public async Task GetAccessToken_RefreshesNearExpiry()
        {
            var handler = new StubHandler(request =>
            {
                if (request.RequestUri!.AbsolutePath == "/api/auth/refresh")
                {
                    return Json("{\"accessToken\":\"new-at\",\"refreshToken\":\"new-rt\",\"expiresIn\":7200,\"refreshExpiresIn\":2592000}");
                }
                return new HttpResponseMessage(HttpStatusCode.NotFound);
            });

            var store = new MemoryTokenStore();
            await store.SaveAsync(new JsspaceTokens
            {
                AccessToken = "old-at",
                RefreshToken = "old-rt",
                ExpiresIn = 60,
                RefreshExpiresIn = 2592000,
                ExpiresAtUtc = DateTimeOffset.UtcNow.AddMinutes(1),
                RefreshExpiresAtUtc = DateTimeOffset.UtcNow.AddDays(30)
            });

            using var http = new HttpClient(handler);
            using var client = new JsspaceAuthClient(Options(), store, http);
            var token = await client.GetAccessTokenAsync();
            Assert.Equal("new-at", token);
        }

        [Fact]
        public async Task GetAccessToken_ReturnsNullWhenNoLogin()
        {
            using var http = new HttpClient(new StubHandler(_ => new HttpResponseMessage(HttpStatusCode.NotFound)));
            using var client = new JsspaceAuthClient(Options(), new MemoryTokenStore(), http);
            Assert.Null(await client.GetAccessTokenAsync());
        }

        [Fact]
        public async Task HandleCallback_RejectsUnknownState()
        {
            using var http = new HttpClient(new StubHandler(_ => new HttpResponseMessage(HttpStatusCode.NotFound)));
            using var client = new JsspaceAuthClient(Options(), new MemoryTokenStore(), http);
            await Assert.ThrowsAsync<JsspaceAuthException>(
                () => client.HandleCallbackAsync("jsspace://auth?ticket=t&state=nope"));
        }

        [Fact]
        public void Options_AreValidated()
        {
            Assert.Throws<ArgumentException>(() => new JsspaceAuthOptions { BaseUrl = "" }.Validate());
            Assert.Throws<ArgumentException>(() => new JsspaceAuthOptions { BaseUrl = "ftp://x" }.Validate());
        }

        private static JsspaceAuthOptions Options()
        {
            return new JsspaceAuthOptions
            {
                BaseUrl = "https://auth.test",
                ClientId = "jsspace.test",
                DeviceName = "unit-test",
                Platform = "test",
                PollInterval = TimeSpan.FromMilliseconds(10)
            };
        }

        private static HttpResponseMessage Json(string body)
        {
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(body, Encoding.UTF8, "application/json")
            };
        }
    }

    internal sealed class StubHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, HttpResponseMessage> _responder;

        public StubHandler(Func<HttpRequestMessage, HttpResponseMessage> responder)
        {
            _responder = responder;
        }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            return Task.FromResult(_responder(request));
        }
    }
}
