using System;
using System.IO;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace Jsspace.Auth
{
    /// <summary>进程内令牌存储，适合临时使用或配合自定义持久化方案。</summary>
    public sealed class MemoryTokenStore : ITokenStore
    {
        private readonly object _sync = new object();
        private JsspaceTokens? _tokens;

        public Task<JsspaceTokens?> LoadAsync(CancellationToken cancellationToken = default)
        {
            lock (_sync)
            {
                return Task.FromResult(_tokens);
            }
        }

        public Task SaveAsync(JsspaceTokens tokens, CancellationToken cancellationToken = default)
        {
            lock (_sync)
            {
                _tokens = tokens;
            }
            return Task.CompletedTask;
        }

        public Task ClearAsync(CancellationToken cancellationToken = default)
        {
            lock (_sync)
            {
                _tokens = null;
            }
            return Task.CompletedTask;
        }
    }

    /// <summary>
    /// 把令牌保存在用户目录的 JSON 文件里（默认 %LOCALAPPDATA%\JsspaceAuth\tokens.json）。
    /// 需要更高安全性时请自行实现 ITokenStore 并接入系统凭据保护。
    /// </summary>
    public sealed class FileTokenStore : ITokenStore
    {
        private static readonly JsonSerializerOptions Options = new JsonSerializerOptions
        {
            WriteIndented = true,
            PropertyNameCaseInsensitive = true
        };

        private readonly object _sync = new object();
        private readonly string _path;

        public FileTokenStore(string? filePath = null)
        {
            _path = string.IsNullOrWhiteSpace(filePath) ? DefaultPath() : filePath!;
        }

        public string FilePath => _path;

        public static string DefaultPath()
        {
            var root = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (string.IsNullOrEmpty(root))
            {
                root = Path.GetTempPath();
            }
            return Path.Combine(root, "JsspaceAuth", "tokens.json");
        }

        public Task<JsspaceTokens?> LoadAsync(CancellationToken cancellationToken = default)
        {
            lock (_sync)
            {
                try
                {
                    if (!File.Exists(_path))
                    {
                        return Task.FromResult<JsspaceTokens?>(null);
                    }
                    var json = File.ReadAllText(_path);
                    return Task.FromResult(JsonSerializer.Deserialize<JsspaceTokens>(json, Options));
                }
                catch (IOException)
                {
                    return Task.FromResult<JsspaceTokens?>(null);
                }
                catch (JsonException)
                {
                    return Task.FromResult<JsspaceTokens?>(null);
                }
            }
        }

        public Task SaveAsync(JsspaceTokens tokens, CancellationToken cancellationToken = default)
        {
            if (tokens == null)
            {
                throw new ArgumentNullException(nameof(tokens));
            }
            lock (_sync)
            {
                var directory = Path.GetDirectoryName(_path);
                if (!string.IsNullOrEmpty(directory))
                {
                    Directory.CreateDirectory(directory!);
                }
                var temp = _path + ".tmp";
                File.WriteAllText(temp, JsonSerializer.Serialize(tokens, Options));
                if (File.Exists(_path))
                {
                    File.Delete(_path);
                }
                File.Move(temp, _path);
            }
            return Task.CompletedTask;
        }

        public Task ClearAsync(CancellationToken cancellationToken = default)
        {
            lock (_sync)
            {
                if (File.Exists(_path))
                {
                    File.Delete(_path);
                }
            }
            return Task.CompletedTask;
        }
    }
}
