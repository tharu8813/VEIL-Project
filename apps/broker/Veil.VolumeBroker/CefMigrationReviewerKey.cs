// SPDX-License-Identifier: MPL-2.0
using System.Security.Cryptography;
using System.Security.Principal;

namespace Veil.VolumeBroker;

// Existing user-scoped non-exportable CNG key only. No generation, import,
// deletion, fallback provider, or machine-key access in the installed path.
internal static class CefMigrationReviewerKey
{
    internal const string KeyName = "VEIL.LibraryMigration.Reviewer.P256.v1";

    internal static CefMigrationReviewSignature? SignInstalled(ReadOnlySpan<byte> package,
        ClientIdentity owner, Guid generation, Func<byte[]> observePin, Func<bool> current,
        Func<CefMigrationApprovalReview, bool> review, CancellationToken cancellation)
    {
        using var impersonated = WindowsIdentity.GetCurrent(true);
        using var identity = WindowsIdentity.GetCurrent();
        if (impersonated is not null || identity.IsSystem ||
            !new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator) ||
            string.Equals(identity.User?.Value, owner.UserSid, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(Environment.ProcessPath, CefMigrationReviewPeerLease.InstalledReviewerPath,
                StringComparison.OrdinalIgnoreCase)) return null;
        return SignCore(KeyName, package, owner, generation, observePin, current, review, cancellation);
    }

#if VEIL_CEF_PROFILE_ACCESS_TEST
    internal static CefMigrationReviewSignature? SignFixture(string name, ReadOnlySpan<byte> package,
        ClientIdentity owner, Guid generation, Func<byte[]> observePin, Func<bool> current,
        Func<CefMigrationApprovalReview, bool> review, CancellationToken cancellation) =>
        SignCore(name, package, owner, generation, observePin, current, review, cancellation);
#endif

    private static CefMigrationReviewSignature? SignCore(string name, ReadOnlySpan<byte> package,
        ClientIdentity owner, Guid generation, Func<byte[]> observePin, Func<bool> current,
        Func<CefMigrationApprovalReview, bool> review, CancellationToken cancellation)
    {
        try
        {
            if (cancellation.IsCancellationRequested || !current()) return null;
            using var key = CngKey.Open(name, CngProvider.MicrosoftSoftwareKeyStorageProvider, CngKeyOpenOptions.None);
            if (key.IsMachineKey || key.IsEphemeral || key.KeyName != name ||
                key.Provider != CngProvider.MicrosoftSoftwareKeyStorageProvider ||
                key.Algorithm != CngAlgorithm.ECDsaP256 || key.KeySize != 256 ||
                key.ExportPolicy != CngExportPolicies.None || key.KeyUsage != CngKeyUsages.Signing)
                return null;
            using var signer = new ECDsaCng(key);
            return new CefMigrationReviewSigner().Sign(package, owner, generation, signer, observePin,
                current, review, cancellation);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or InvalidOperationException or
            ArgumentException or OperationCanceledException or CryptographicException or
            System.ComponentModel.Win32Exception or System.Security.SecurityException)
        { return null; }
    }
}
