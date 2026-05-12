using System.Security.Cryptography;

namespace StealerShield.Core.Security;

public interface IFileHasher { Task<string?> TrySha256Async(string? path, CancellationToken cancellationToken = default); }

public sealed class FileHasher : IFileHasher
{
    public async Task<string?> TrySha256Async(string? path, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path)) return null;
        try
        {
            await using var stream = File.OpenRead(path);
            var hash = await SHA256.HashDataAsync(stream, cancellationToken).ConfigureAwait(false);
            return Convert.ToHexString(hash).ToLowerInvariant();
        }
        catch { return null; }
    }
}
