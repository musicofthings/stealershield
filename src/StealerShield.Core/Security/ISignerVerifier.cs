using StealerShield.Core.Models;

namespace StealerShield.Core.Security;

/// <summary>
/// Abstraction over OS code-signature verification. Implementations must distinguish
/// "a signature is present" from "the signature was actually verified" — see
/// docs/code-review.md #1. Windows: Authenticode. macOS: codesign/spctl.
/// </summary>
public interface ISignerVerifier
{
    SignerStatus GetSignerStatus(string? filePath);
}
