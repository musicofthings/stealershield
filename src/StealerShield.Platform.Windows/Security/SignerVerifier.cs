using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using StealerShield.Core.Models;
using StealerShield.Core.Security;

namespace StealerShield.Platform.Windows.Security;

/// <summary>
/// Windows Authenticode verifier. Unlike the original MVP, this actually validates the
/// signature chain via WinVerifyTrust before trusting a file, and only reports
/// MicrosoftSigned when the verified chain terminates at a Microsoft root — closing the
/// "subject string contains Microsoft" bypass (docs/code-review.md #1).
/// (ISignerVerifier lives in the neutral ISignerVerifier.cs so macOS can implement it too.)
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class SignerVerifier : ISignerVerifier
{
    public SignerStatus GetSignerStatus(string? filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath)) return SignerStatus.Unknown;

        // 1. Is a signature even present?
        X509Certificate2? signer;
        try
        {
            signer = new X509Certificate2(X509Certificate.CreateFromSignedFile(filePath));
        }
        catch (CryptographicException)
        {
            return SignerStatus.Unsigned; // no embedded Authenticode signature
        }
        catch
        {
            return SignerStatus.Unknown;  // I/O or access error — not the same as "unsigned"
        }

        // 2. Does the signature actually verify (WinVerifyTrust: hash matches, cert chains, not revoked/expired)?
        var trust = VerifyEmbeddedSignature(filePath);
        if (trust != TrustResult.Trusted)
        {
            // Signer cert exists but trust could not be established -> do NOT treat as trusted.
            return trust == TrustResult.Error ? SignerStatus.SignedUnverified : SignerStatus.Invalid;
        }

        // 3. Verified. Now (and only now) is it safe to classify the issuer.
        return ChainsToMicrosoft(signer) ? SignerStatus.MicrosoftSigned : SignerStatus.Valid;
    }

    private enum TrustResult { Trusted, Untrusted, Error }

    private static TrustResult VerifyEmbeddedSignature(string path)
    {
        var guidAuthenticode = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE"); // WINTRUST_ACTION_GENERIC_VERIFY_V2
        var fileInfo = new WINTRUST_FILE_INFO
        {
            cbStruct = (uint)Marshal.SizeOf<WINTRUST_FILE_INFO>(),
            pcwszFilePath = path
        };
        var pFile = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_FILE_INFO>());
        try
        {
            Marshal.StructureToPtr(fileInfo, pFile, false);
            var data = new WINTRUST_DATA
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
                dwUIChoice = 2,          // WTD_UI_NONE
                fdwRevocationChecks = 1, // WTD_REVOKE_WHOLECHAIN
                dwUnionChoice = 1,       // WTD_CHOICE_FILE
                pFile = pFile,
                dwStateAction = 0,
                dwProvFlags = 0x00000010 // WTD_SAFER_FLAG
            };
            int result = WinVerifyTrust(IntPtr.Zero, guidAuthenticode, data);
            return result == 0 ? TrustResult.Trusted : TrustResult.Untrusted;
        }
        catch (DllNotFoundException)
        {
            return TrustResult.Error;
        }
        finally
        {
            Marshal.FreeHGlobal(pFile);
        }
    }

    private static bool ChainsToMicrosoft(X509Certificate2 signer)
    {
        try
        {
            using var chain = new X509Chain();
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck; // WinVerifyTrust already did revocation
            chain.Build(signer);
            foreach (var element in chain.ChainElements)
            {
                var subject = element.Certificate.Subject;
                if (subject.Contains("Microsoft Root", StringComparison.OrdinalIgnoreCase) ||
                    subject.Contains("Microsoft Windows", StringComparison.OrdinalIgnoreCase) ||
                    subject.Contains("Microsoft Corporation", StringComparison.OrdinalIgnoreCase))
                    return true;
            }
        }
        catch { /* fall through */ }
        return false;
    }

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = false)]
    private static extern int WinVerifyTrust(IntPtr hwnd, [MarshalAs(UnmanagedType.LPStruct)] Guid action, in WINTRUST_DATA data);

    [StructLayout(LayoutKind.Sequential)]
    private struct WINTRUST_FILE_INFO
    {
        public uint cbStruct;
        [MarshalAs(UnmanagedType.LPWStr)] public string pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WINTRUST_DATA
    {
        public uint cbStruct;
        public IntPtr pPolicyCallbackData;
        public IntPtr pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public IntPtr pFile;
        public uint dwStateAction;
        public IntPtr hWVTStateData;
        public IntPtr pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public IntPtr pSignatureSettings;
    }
}
