// SPDX-License-Identifier: MPL-2.0
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;

namespace Veil.VolumeBroker;

// Exact paired observations, not a causal link between a claim and a
// journal transaction. Neither this record nor its digest permits recovery.
internal sealed class CefMigrationJointRecoveryEvidence
{
    private readonly byte[] record;
    private CefMigrationJointRecoveryEvidence(byte[] record) => this.record = record;
    internal const int Size = 8 + CefMigrationRecoveryEvidence.Size + CefLibraryRecoveryReviewExport.Size;
    internal byte[] CopyRecord() => record.ToArray();
    internal Guid Store => Library.Store;
    internal CefMigrationRecoveryEvidence Migration =>
        CefMigrationRecoveryEvidence.Parse(record.AsSpan(8, CefMigrationRecoveryEvidence.Size));
    internal CefLibraryRecoveryReviewExport Library =>
        CefLibraryRecoveryReviewExport.Parse(record.AsSpan(8 + CefMigrationRecoveryEvidence.Size));

    internal static CefMigrationJointRecoveryEvidence Create(CefMigrationRecoveryEvidence migration,
        CefLibraryRecoveryReviewExport library)
    {
        byte[] bytes = new byte[Size];
        "VEILMJR1"u8.CopyTo(bytes);
        migration.CopyRecord().CopyTo(bytes, 8);
        library.CopyRecord().CopyTo(bytes, 8 + CefMigrationRecoveryEvidence.Size);
        return Parse(bytes);
    }

    internal static CefMigrationJointRecoveryEvidence Parse(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != Size || !bytes[..8].SequenceEqual("VEILMJR1"u8))
            throw new InvalidDataException("Invalid joint recovery evidence.");
        _ = CefMigrationRecoveryEvidence.Parse(bytes.Slice(8, CefMigrationRecoveryEvidence.Size));
        _ = CefLibraryRecoveryReviewExport.Parse(bytes[(8 + CefMigrationRecoveryEvidence.Size)..]);
        return new(bytes.ToArray());
    }
}

// Distinct wire domain for exact transaction correlation. A parsed record
// is still untrusted detached data; only the retained installed observation
// can supply the fresh record for signature verification.
internal sealed class CefMigrationMatchedRecoveryEvidence
{
    private readonly byte[] record;
    private CefMigrationMatchedRecoveryEvidence(byte[] record) => this.record = record;
    internal const int Size = CefMigrationJointRecoveryEvidence.Size;
    internal byte[] CopyRecord() => record.ToArray();
    internal Guid Store => CefLibraryRecoveryReviewExport.Parse(
        record.AsSpan(8 + CefMigrationRecoveryEvidence.Size)).Store;

    internal static CefMigrationMatchedRecoveryEvidence Create(CefMigrationRecoveryEvidence migration,
        CefLibraryRecoveryReviewExport library)
    {
        byte[] bytes = new byte[Size];
        "VEILMMR1"u8.CopyTo(bytes);
        migration.CopyRecord().CopyTo(bytes, 8);
        library.CopyRecord().CopyTo(bytes, 8 + CefMigrationRecoveryEvidence.Size);
        return Parse(bytes);
    }

    internal static CefMigrationMatchedRecoveryEvidence Parse(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != Size || !bytes[..8].SequenceEqual("VEILMMR1"u8))
            throw new InvalidDataException("Invalid matched recovery evidence.");
        var migration = CefMigrationRecoveryEvidence.Parse(bytes.Slice(8, CefMigrationRecoveryEvidence.Size));
        var library = CefLibraryRecoveryReviewExport.Parse(bytes[(8 + CefMigrationRecoveryEvidence.Size)..]);
        if (migration.Disposition != CefMigrationRecoveryDisposition.BoundClaimed || !library.EligibleForReview)
            throw new InvalidDataException("Exact anchored migration evidence required.");
        return new(bytes.ToArray());
    }
}

#if VEIL_CEF_BROKER || VEIL_CEF_PROFILE_ACCESS_TEST
// Dormant read-only coordinator. Trusted caller holds broker serial and
// retained owner/administrator custody throughout. Fresh profile leases
// are required because the existing library recovery export is terminal.
internal static class CefMigrationJointRecoveryObservation
{
    internal static CefMigrationJointRecoveryEvidence? ReadInstalled(Guid expectedStore, ClientIdentity owner,
        CefProcessTokenObserver.LaunchTokenLease token, SafeProcessHandle administratorProcess,
        CefRecoveryAdministratorObservation administrator, Func<bool> ownerCurrent,
        Func<bool> administratorCurrent, Func<Func<bool>, CefRegisteredProfileLease> openProfile,
        CancellationToken cancellation = default)
    {
        CefMigrationApprovalLease.RequireService();
        bool Current()
        {
            if (cancellation.IsCancellationRequested || !ownerCurrent() || !administratorCurrent()) return false;
            token.RequireCurrent();
            if (token.VerifiedMigrationOwner() != owner) return false;
            CefRecoveryAdministratorPolicy.RequireSame(administrator,
                CefProcessTokenObserver.ObserveReviewAdministratorPrimary(administratorProcess, administrator.Identity), owner);
            return ownerCurrent() && administratorCurrent() && !cancellation.IsCancellationRequested;
        }

        CefLibraryRecoveryReviewExport? Library()
        {
            if (!Current()) return null;
            using var profile = openProfile(Current);
            var evidence = profile.ExportLibraryRecoveryReview(token, Current);
            return Current() ? evidence : null;
        }

        return Observe(expectedStore,
            () => CefMigrationRecoveryObservation.ReadInstalled(owner, administratorProcess, administrator, Current),
            Library, Current, cancellation);
    }

    // Stronger bound-claim route: retain both handles throughout library
    // correlation. The returned record remains review evidence only.
    internal static CefMigrationMatchedRecoveryEvidence? ReadMatchedInstalled(Guid expectedStore, ClientIdentity owner,
        CefProcessTokenObserver.LaunchTokenLease token, SafeProcessHandle administratorProcess,
        CefRecoveryAdministratorObservation administrator, Func<bool> ownerCurrent,
        Func<bool> administratorCurrent, Func<Func<bool>, CefRegisteredProfileLease> openProfile,
        CancellationToken cancellation = default)
    {
        CefMigrationApprovalLease.RequireService();
        try
        {
            bool Current()
            {
                if (cancellation.IsCancellationRequested || !ownerCurrent() || !administratorCurrent()) return false;
                token.RequireCurrent();
                if (token.VerifiedMigrationOwner() != owner) return false;
                CefRecoveryAdministratorPolicy.RequireSame(administrator,
                    CefProcessTokenObserver.ObserveReviewAdministratorPrimary(administratorProcess, administrator.Identity), owner);
                return ownerCurrent() && administratorCurrent() && !cancellation.IsCancellationRequested;
            }
            if (expectedStore == Guid.Empty || !Current()) return null;
            CefLibraryRecoveryReviewExport? library = null;
            var migration = CefMigrationRecoveryObservation.WithConsumedEvidenceInstalled(owner, administratorProcess,
                administrator, Current, (claim, evidenceCurrent) =>
                {
                    if (claim.Request.StoreId != expectedStore || !evidenceCurrent()) return false;
                    using var profile = openProfile(evidenceCurrent);
                    library = profile.ExportLibraryRecoveryReview(token, evidenceCurrent, claim);
                    return library is not null && library.Store == expectedStore && library.EligibleForReview &&
                        evidenceCurrent();
                });
            if (migration?.Disposition != CefMigrationRecoveryDisposition.BoundClaimed || library is null ||
                !Current()) return null;
            return CefMigrationMatchedRecoveryEvidence.Create(migration, library);
        }
        catch (Exception error) when (error is not OutOfMemoryException) { return null; }
    }

    internal static CefMigrationCompletionObservation? ReadCompletionInstalled(Guid expectedStore, ClientIdentity owner,
        CefProcessTokenObserver.LaunchTokenLease token, SafeProcessHandle administratorProcess,
        CefRecoveryAdministratorObservation administrator, Func<bool> ownerCurrent,
        Func<bool> administratorCurrent, Func<Func<bool>, CefRegisteredProfileLease> openProfile,
        CancellationToken cancellation = default)
    {
        CefMigrationApprovalLease.RequireService();
        try
        {
            bool Current()
            {
                if (cancellation.IsCancellationRequested || !ownerCurrent() || !administratorCurrent()) return false;
                token.RequireCurrent();
                if (token.VerifiedMigrationOwner() != owner) return false;
                CefRecoveryAdministratorPolicy.RequireSame(administrator,
                    CefProcessTokenObserver.ObserveReviewAdministratorPrimary(administratorProcess, administrator.Identity), owner);
                return ownerCurrent() && administratorCurrent() && !cancellation.IsCancellationRequested;
            }
            if (expectedStore == Guid.Empty || !Current()) return null;
            (CefLibraryRecoveryReviewExport Library, CefMigrationTransactionMatch.CompletionPlan Plan)? observed = null;
            var migration = CefMigrationRecoveryObservation.WithConsumedEvidenceInstalled(owner, administratorProcess,
                administrator, Current, (claim, evidenceCurrent) =>
                {
                    if (claim.Request.StoreId != expectedStore || !evidenceCurrent()) return false;
                    using var profile = openProfile(evidenceCurrent);
                    observed = profile.ExportMigrationCompletion(token, evidenceCurrent, claim);
                    return observed is { } pair && pair.Library.Store == expectedStore && pair.Library.EligibleForReview &&
                        evidenceCurrent();
                });
            if (migration?.Disposition != CefMigrationRecoveryDisposition.BoundClaimed || observed is not { } result ||
                !Current()) return null;
            var completion = new CefMigrationCompletionObservation(CefMigrationMatchedRecoveryEvidence.Create(migration, result.Library), result.Plan);
            _ = CefMigrationCompletionAuthorization.DigestPlan(completion, expectedStore);
            return Current() ? completion : null;
        }
        catch (Exception error) when (error is not OutOfMemoryException) { return null; }
    }

    internal static CefMigrationCompletionRestartEvidence? ReadRestartInstalled(Guid expectedStore, ClientIdentity owner,
        CefProcessTokenObserver.LaunchTokenLease token, SafeProcessHandle administratorProcess,
        CefRecoveryAdministratorObservation administrator, Func<bool> ownerCurrent,
        Func<bool> administratorCurrent, Func<Func<bool>, CefRegisteredProfileLease> openProfile,
        CefMigrationTransactionMatch.CompletionPlan reviewed, CancellationToken cancellation = default)
    {
        CefMigrationApprovalLease.RequireService();
        try
        {
            bool Current()
            {
                if (cancellation.IsCancellationRequested || !ownerCurrent() || !administratorCurrent()) return false;
                token.RequireCurrent();
                if (token.VerifiedMigrationOwner() != owner) return false;
                CefRecoveryAdministratorPolicy.RequireSame(administrator,
                    CefProcessTokenObserver.ObserveReviewAdministratorPrimary(administratorProcess, administrator.Identity), owner);
                return ownerCurrent() && administratorCurrent() && !cancellation.IsCancellationRequested;
            }
            if (expectedStore == Guid.Empty || !Current()) return null;
            (CefLibraryRecoveryReviewExport Library, CefMigrationCompletionRestartObservation Restart)? observed = null;
            var migration = CefMigrationRecoveryObservation.WithConsumedEvidenceInstalled(owner, administratorProcess,
                administrator, Current, (claim, evidenceCurrent) =>
                {
                    if (claim.Request.StoreId != expectedStore || !evidenceCurrent()) return false;
                    using var profile = openProfile(evidenceCurrent);
                    observed = profile.ExportMigrationRestart(token, evidenceCurrent, claim, reviewed);
                    return observed is { } pair && pair.Library.Store == expectedStore && pair.Library.EligibleForReview &&
                        evidenceCurrent();
                });
            if (migration?.Disposition != CefMigrationRecoveryDisposition.BoundClaimed || observed is not { } result ||
                !Current()) return null;
            var completion = new CefMigrationCompletionObservation(CefMigrationMatchedRecoveryEvidence.Create(migration, result.Library), result.Restart.Plan);
            _ = CefMigrationCompletionAuthorization.DigestPlan(completion, expectedStore);
            return Current() ? new CefMigrationCompletionRestartEvidence(result.Restart.State, completion) : null;
        }
        catch (Exception error) when (error is not OutOfMemoryException) { return null; }
    }

    // Sandwich each library observation between approval observations.
    // This detects sampled changes, not undetectable ABA or future writes.
    internal static CefMigrationJointRecoveryEvidence? Observe(Guid expectedStore,
        Func<CefMigrationRecoveryEvidence?> observeMigration, Func<CefLibraryRecoveryReviewExport?> observeLibrary,
        Func<bool> current, CancellationToken cancellation = default)
    {
        try
        {
            bool Current() => !cancellation.IsCancellationRequested && current() && !cancellation.IsCancellationRequested;
            if (expectedStore == Guid.Empty || !Current()) return null;
            var m1 = observeMigration();
            if (m1 is null || !Current()) return null;
            var l1 = observeLibrary();
            if (l1 is null || l1.Store != expectedStore || !Current()) return null;
            var m2 = observeMigration();
            if (m2 is null || !Current() || !Same(m1.CopyRecord(), m2.CopyRecord())) return null;
            var l2 = observeLibrary();
            if (l2 is null || l2.Store != expectedStore || !Current() || !Same(l1.CopyRecord(), l2.CopyRecord()))
                return null;
            var m3 = observeMigration();
            if (m3 is null || !Current() || !Same(m2.CopyRecord(), m3.CopyRecord())) return null;
            var result = CefMigrationJointRecoveryEvidence.Create(m3, l2);
            return Current() ? result : null;
        }
        catch (Exception error) when (error is not OutOfMemoryException) { return null; }
    }

    private static bool Same(byte[] a, byte[] b) => CryptographicOperations.FixedTimeEquals(a, b);
}

#endif
