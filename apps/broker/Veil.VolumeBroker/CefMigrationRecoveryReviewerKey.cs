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

// Operation-local client, not a CLI or normal owner command. The trusted
// caller must supply authenticated broker context and independently retain
// the reviewer executable and process identity. No arbitrary record import.
internal sealed class CefInstalledMigrationCompletionClient
{
    private readonly ClientIdentity owner;
    private readonly ClientIdentity reviewer;
    private readonly CefRecoveryAdministratorObservation administrator;
    private readonly CefMigrationCompletionClientContext context;

    private CefInstalledMigrationCompletionClient(ClientIdentity owner, ClientIdentity reviewer,
        CefRecoveryAdministratorObservation administrator, CefMigrationCompletionClientContext context)
    {
        this.owner = owner;
        this.reviewer = reviewer;
        this.administrator = administrator;
        this.context = context;
    }

    private static bool RequireCurrent(ClientIdentity owner, ClientIdentity reviewer,
        CefRecoveryAdministratorObservation administrator, Func<bool> current, CancellationToken cancellation)
    {
        if (cancellation.IsCancellationRequested || !current()) return false;
        using var process = System.Diagnostics.Process.GetCurrentProcess();
        using var impersonated = WindowsIdentity.GetCurrent(true);
        if (impersonated is not null || Native.ObserveProcess(process.SafeHandle) != reviewer ||
            !string.Equals(Environment.ProcessPath, CefMigrationReviewPeerLease.InstalledReviewerPath,
                StringComparison.OrdinalIgnoreCase)) return false;
        CefRecoveryAdministratorPolicy.RequireSame(administrator,
            CefProcessTokenObserver.ObserveReviewAdministratorPrimary(process.SafeHandle, reviewer), owner);
        return current() && !cancellation.IsCancellationRequested;
    }

    private static byte[] ReadPin(ClientIdentity owner, CefRecoveryAdministratorObservation administrator,
        Func<bool> current)
    {
        using var trust = CefLibraryAnchorRegistryReader.RecoveryReviewerTrustLease
            .OpenMigrationRecoveryReviewerInstalled(owner, administrator, current);
        return trust.ReadTrustedDigest();
    }

    internal static CefInstalledMigrationCompletionClient? SignForResultInstalled(ReadOnlyMemory<byte> package,
        ClientIdentity owner, Guid expectedStore, Guid expectedGeneration, Func<bool> reviewerCurrent,
        Func<CefMigrationCompletionReview, bool> approve, CancellationToken cancellation)
    {
        try
        {
            if (package.Length != CefMigrationCompletionReview.Size) return null;
            byte[] owned = package.ToArray();
            using var process = System.Diagnostics.Process.GetCurrentProcess();
            var reviewer = Native.ObserveProcess(process.SafeHandle);
            var administrator = CefProcessTokenObserver.ObserveReviewAdministratorPrimary(process.SafeHandle, reviewer);
            bool Current() => RequireCurrent(owner, reviewer, administrator, reviewerCurrent, cancellation);
            if (!Current()) return null;
            var signed = CefMigrationRecoveryReviewerKey.SignCompletionInstalled(owned, owner, expectedStore,
                expectedGeneration, Current, approve, cancellation);
            if (signed is null || !Current()) return null;
            var context = CefMigrationCompletionClientContext.Capture(owned, expectedStore, expectedGeneration,
                signed, () => ReadPin(owner, administrator, Current), Current, cancellation);
            return context is null ? null : new(owner, reviewer, administrator, context);
        }
        catch (Exception error) when (error is not OutOfMemoryException) { return null; }
    }

    internal CefMigrationRecoveryResumeSignature CopySigned() => context.CopySigned();

    internal Task<CefMigrationCompletionResultReport?> QueryOnceInstalledAsync(Func<bool> reviewerCurrent,
        CancellationToken cancellation)
    {
        bool Current() => RequireCurrent(owner, reviewer, administrator, reviewerCurrent, cancellation);
        return context.QueryOnceAsync(CefRecoveryMaintenanceClient.QueryResultInstalledAsync,
            () => ReadPin(owner, administrator, Current), Current, cancellation);
    }
}
#endif
