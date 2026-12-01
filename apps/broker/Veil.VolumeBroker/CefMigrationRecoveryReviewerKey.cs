// SPDX-License-Identifier: MPL-2.0
using System.Security.Cryptography;
using System.Security.Principal;

namespace Veil.VolumeBroker;

#if VEIL_CEF_BROKER || VEIL_CEF_PROFILE_ACCESS_TEST
// Dormant installed adapter. Existing user-scoped non-exportable key only.
// Future authenticated caller supplies the broker request and explicit review.
internal static class CefMigrationRecoveryReviewerKey
{
    internal const string KeyName = "VEIL.LibraryMigration.RecoveryReviewer.P256.v1";

    internal static CefMigrationRecoveryReviewSignature? SignInstalled(ReadOnlySpan<byte> package,
        ClientIdentity owner, Func<bool> current, Func<CefMigrationRecoveryReviewRequest, bool> approve,
        CancellationToken cancellation)
    {
        try
        {
            using var process = System.Diagnostics.Process.GetCurrentProcess();
            var identity = Native.ObserveProcess(process.SafeHandle);
            var administrator = CefProcessTokenObserver.ObserveReviewAdministratorPrimary(process.SafeHandle, identity);
            bool Current()
            {
                if (cancellation.IsCancellationRequested || !current()) return false;
                using var impersonated = WindowsIdentity.GetCurrent(true);
                using var user = WindowsIdentity.GetCurrent();
                if (impersonated is not null || user.IsSystem ||
                    !string.Equals(Environment.ProcessPath, CefMigrationReviewPeerLease.InstalledReviewerPath,
                        StringComparison.OrdinalIgnoreCase)) return false;
                CefRecoveryAdministratorPolicy.RequireSame(administrator,
                    CefProcessTokenObserver.ObserveReviewAdministratorPrimary(process.SafeHandle, identity), owner);
                return current() && !cancellation.IsCancellationRequested;
            }
            if (!Current()) return null;
            // Open and dispose the thread-bound trust lease for each sample.
            // No registry mutex remains held while the administrator reviews.
            byte[] Pin()
            {
                using var trust = CefLibraryAnchorRegistryReader.RecoveryReviewerTrustLease
                    .OpenMigrationRecoveryReviewerInstalled(owner, administrator, Current);
                return trust.ReadTrustedDigest();
            }
            _ = Pin();
            using var key = CngKey.Open(KeyName, CngProvider.MicrosoftSoftwareKeyStorageProvider, CngKeyOpenOptions.None);
            if (key.IsMachineKey || key.IsEphemeral || key.KeyName != KeyName ||
                key.Provider != CngProvider.MicrosoftSoftwareKeyStorageProvider ||
                key.Algorithm != CngAlgorithm.ECDsaP256 || key.KeySize != 256 ||
                key.ExportPolicy != CngExportPolicies.None || key.KeyUsage != CngKeyUsages.Signing) return null;
            using var signer = new ECDsaCng(key);
            return new CefMigrationRecoveryReviewSigner().Sign(package, signer, Pin, Current, approve, cancellation);
        }
        catch (Exception error) when (error is not OutOfMemoryException) { return null; }
    }

    internal static CefMigrationRecoveryResumeSignature? SignResumeInstalled(ReadOnlySpan<byte> package,
        ClientIdentity owner, Guid expectedStore, Guid expectedGeneration, Func<bool> current,
        Func<CefMigrationRecoveryResumeReview, bool> approve,
        CancellationToken cancellation)
    {
        try
        {
            using var process = System.Diagnostics.Process.GetCurrentProcess();
            var identity = Native.ObserveProcess(process.SafeHandle);
            var administrator = CefProcessTokenObserver.ObserveReviewAdministratorPrimary(process.SafeHandle, identity);
            bool Current()
            {
                if (cancellation.IsCancellationRequested || !current()) return false;
                using var impersonated = WindowsIdentity.GetCurrent(true);
                using var user = WindowsIdentity.GetCurrent();
                if (impersonated is not null || user.IsSystem ||
                    !string.Equals(Environment.ProcessPath, CefMigrationReviewPeerLease.InstalledReviewerPath,
                        StringComparison.OrdinalIgnoreCase)) return false;
                CefRecoveryAdministratorPolicy.RequireSame(administrator,
                    CefProcessTokenObserver.ObserveReviewAdministratorPrimary(process.SafeHandle, identity), owner);
                return current() && !cancellation.IsCancellationRequested;
            }
            if (!Current()) return null;
            // Open and dispose the thread-bound trust lease for each sample.
            // No registry mutex remains held while the administrator reviews.
            byte[] Pin()
            {
                using var trust = CefLibraryAnchorRegistryReader.RecoveryReviewerTrustLease
                    .OpenMigrationRecoveryReviewerInstalled(owner, administrator, Current);
                return trust.ReadTrustedDigest();
            }
            _ = Pin();
            using var key = CngKey.Open(KeyName, CngProvider.MicrosoftSoftwareKeyStorageProvider, CngKeyOpenOptions.None);
            if (key.IsMachineKey || key.IsEphemeral || key.KeyName != KeyName ||
                key.Provider != CngProvider.MicrosoftSoftwareKeyStorageProvider ||
                key.Algorithm != CngAlgorithm.ECDsaP256 || key.KeySize != 256 ||
                key.ExportPolicy != CngExportPolicies.None || key.KeyUsage != CngKeyUsages.Signing) return null;
            using var signer = new ECDsaCng(key);
            return new CefMigrationRecoveryResumeSigner().Sign(package, expectedStore, expectedGeneration, signer,
                Pin, Current, approve, cancellation);
        }
        catch (Exception error) when (error is not OutOfMemoryException) { return null; }
    }

    internal static CefMigrationRecoveryResumeSignature? SignCompletionInstalled(ReadOnlySpan<byte> package,
        ClientIdentity owner, Guid expectedStore, Guid expectedGeneration, Func<bool> current,
        Func<CefMigrationCompletionReview, bool> approve,
        CancellationToken cancellation)
    {
        try
        {
            using var process = System.Diagnostics.Process.GetCurrentProcess();
            var identity = Native.ObserveProcess(process.SafeHandle);
            var administrator = CefProcessTokenObserver.ObserveReviewAdministratorPrimary(process.SafeHandle, identity);
            bool Current()
            {
                if (cancellation.IsCancellationRequested || !current()) return false;
                using var impersonated = WindowsIdentity.GetCurrent(true);
                using var user = WindowsIdentity.GetCurrent();
                if (impersonated is not null || user.IsSystem ||
                    !string.Equals(Environment.ProcessPath, CefMigrationReviewPeerLease.InstalledReviewerPath,
                        StringComparison.OrdinalIgnoreCase)) return false;
                CefRecoveryAdministratorPolicy.RequireSame(administrator,
                    CefProcessTokenObserver.ObserveReviewAdministratorPrimary(process.SafeHandle, identity), owner);
                return current() && !cancellation.IsCancellationRequested;
            }
            if (!Current()) return null;
            // Open and dispose the thread-bound trust lease for each sample.
            // No registry mutex remains held while the administrator reviews.
            byte[] Pin()
            {
                using var trust = CefLibraryAnchorRegistryReader.RecoveryReviewerTrustLease
                    .OpenMigrationRecoveryReviewerInstalled(owner, administrator, Current);
                return trust.ReadTrustedDigest();
            }
            _ = Pin();
            using var key = CngKey.Open(KeyName, CngProvider.MicrosoftSoftwareKeyStorageProvider, CngKeyOpenOptions.None);
            if (key.IsMachineKey || key.IsEphemeral || key.KeyName != KeyName ||
                key.Provider != CngProvider.MicrosoftSoftwareKeyStorageProvider ||
                key.Algorithm != CngAlgorithm.ECDsaP256 || key.KeySize != 256 ||
                key.ExportPolicy != CngExportPolicies.None || key.KeyUsage != CngKeyUsages.Signing) return null;
            using var signer = new ECDsaCng(key);
            return new CefMigrationCompletionSigner().Sign(package, expectedStore, expectedGeneration, signer,
                Pin, Current, approve, cancellation);
        }
        catch (Exception error) when (error is not OutOfMemoryException) { return null; }
    }
}
#endif
