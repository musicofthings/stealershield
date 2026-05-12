using System.Security.Cryptography.X509Certificates;
using StealerShield.Core.Models;

namespace StealerShield.Core.Security;

public interface ISignerVerifier { SignerStatus GetSignerStatus(string? filePath); }

public sealed class SignerVerifier : ISignerVerifier
{
    public SignerStatus GetSignerStatus(string? filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath)) return SignerStatus.Unknown;
        try
        {
            var cert = X509Certificate.CreateFromSignedFile(filePath);
            var subject = cert.Subject ?? string.Empty;
            if (subject.Contains("Microsoft", StringComparison.OrdinalIgnoreCase)) return SignerStatus.MicrosoftSigned;
            return SignerStatus.Valid;
        }
        catch { return SignerStatus.Unsigned; }
    }
}
