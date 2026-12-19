using System;
using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace Jsspace.Auth
{
    /// <summary>登录成功后返回的账号信息。</summary>
    public sealed class JsspaceUser
    {
        [JsonPropertyName("id")]
        public string Id { get; set; } = "";

        [JsonPropertyName("userName")]
        public string UserName { get; set; } = "";

        [JsonPropertyName("displayName")]
        public string DisplayName { get; set; } = "";

        [JsonPropertyName("roles")]
        public List<string> Roles { get; set; } = new List<string>();

        [JsonPropertyName("isOwner")]
        public bool IsOwner { get; set; }

        [JsonPropertyName("disabled")]
        public bool Disabled { get; set; }
    }

    /// <summary>一次登录得到的令牌对，同时记录本地过期时间，方便提前刷新。</summary>
    public sealed class JsspaceTokens
    {
        [JsonPropertyName("accessToken")]
        public string AccessToken { get; set; } = "";

        [JsonPropertyName("refreshToken")]
        public string RefreshToken { get; set; } = "";

        [JsonPropertyName("tokenType")]
        public string TokenType { get; set; } = "Bearer";

        [JsonPropertyName("expiresIn")]
        public int ExpiresIn { get; set; }

        [JsonPropertyName("refreshExpiresIn")]
        public int RefreshExpiresIn { get; set; }

        [JsonPropertyName("clientId")]
        public string ClientId { get; set; } = "";

        [JsonPropertyName("user")]
        public JsspaceUser? User { get; set; }

        /// <summary>访问令牌的本地绝对过期时间。</summary>
        [JsonPropertyName("expiresAtUtc")]
        public DateTimeOffset ExpiresAtUtc { get; set; }

        /// <summary>刷新令牌的本地绝对过期时间。</summary>
        [JsonPropertyName("refreshExpiresAtUtc")]
        public DateTimeOffset RefreshExpiresAtUtc { get; set; }

        /// <summary>签发时间。</summary>
        [JsonPropertyName("issuedAtUtc")]
        public DateTimeOffset IssuedAtUtc { get; set; }

        public bool IsAccessTokenExpired => ExpiresAtUtc <= DateTimeOffset.UtcNow;

        public bool IsRefreshTokenExpired => RefreshExpiresAtUtc <= DateTimeOffset.UtcNow;
    }

    /// <summary>登录流程中的可预期失败，带服务端错误码，便于调用方区分处理。</summary>
    public sealed class JsspaceAuthException : Exception
    {
        public JsspaceAuthException(string code, string message, int statusCode = 0, Exception? inner = null)
            : base(message, inner)
        {
            Code = code;
            StatusCode = statusCode;
        }

        /// <summary>服务端错误码，例如 invalid_grant / access_denied / timeout / network。</summary>
        public string Code { get; }

        public int StatusCode { get; }

        public bool IsCanceled => Code == "access_denied";

        public bool IsExpired => Code == "invalid_grant";
    }
}
