using System;
using System.Security.Cryptography;
using System.Text;

namespace Jsspace.Auth
{
    /// <summary>PKCE 工具：登录票据只能被发起登录的进程换取，避免回调地址被截获后重放。</summary>
    public static class Pkce
    {
        /// <summary>生成 code_verifier（43 位 base64url，符合 RFC 7636）。</summary>
        public static string CreateVerifier()
        {
            var bytes = new byte[32];
            using (var rng = RandomNumberGenerator.Create())
            {
                rng.GetBytes(bytes);
            }
            return Base64Url(bytes);
        }

        /// <summary>生成 state，用于校验回调确实属于本次登录。</summary>
        public static string CreateState()
        {
            var bytes = new byte[16];
            using (var rng = RandomNumberGenerator.Create())
            {
                rng.GetBytes(bytes);
            }
            return Base64Url(bytes);
        }

        /// <summary>计算 S256 code_challenge。</summary>
        public static string Challenge(string verifier)
        {
            if (string.IsNullOrEmpty(verifier))
            {
                throw new ArgumentNullException(nameof(verifier));
            }
            using (var sha = SHA256.Create())
            {
                return Base64Url(sha.ComputeHash(Encoding.ASCII.GetBytes(verifier)));
            }
        }

        /// <summary>base64url 编码，去掉填充。</summary>
        public static string Base64Url(byte[] data)
        {
            return Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        }
    }
}
