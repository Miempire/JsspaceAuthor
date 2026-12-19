using System;
using System.Text.Json.Serialization;

namespace Jsspace.Auth
{
    /// <summary>
    /// 登录成功后返回的账号信息。
    /// 只包含服务端分配的虚拟 ID、显示名与是否被禁用：不提供用户名、角色和站长标识，
    /// 客户端不要根据这些信息做权限判断，权限始终由服务端接口决定。
    /// </summary>
    public sealed class JsspaceUser
    {
        /// <summary>对外虚拟 ID（u_ 开头，同一账号稳定不变），不是服务器内部账号 ID。</summary>
        [JsonPropertyName("id")]
        public string Id { get; set; } = "";

        /// <summary>显示名，可直接用于界面问候。</summary>
        [JsonPropertyName("displayName")]
        public string DisplayName { get; set; } = "";

        /// <summary>账号是否已被停用；正常登录应为 false，为 true 时界面应提示并清理令牌。</summary>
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
