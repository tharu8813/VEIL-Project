// SPDX-License-Identifier: MPL-2.0
using System.Security.Cryptography;

namespace Veil.VolumeBroker;

internal enum CefLibraryRecoveryFinalizationResult
{
    Refused, RecoveryRequired, CompletionUncertain, Finalized
}

// Synchronous, one-shot and deliberately narrow: the only permitted
// mutation is the journal's armed -> clean exact already-anchored successor.
// The caller must continuously retain the exclusive protected profile,
// root/key, native generation snapshot, registration, independent trust,
// package, claim and machine writer exclusion across the entire attempt.
// No adapter may reopen a new mutable evidence lifetime between checks.
internal sealed class CefLibraryRecoveryFinalization
{
    private int attempted;

    internal CefLibraryRecoveryFinalizationResult Run(CefLibraryKeyLease key, Guid store,
        ReadOnlySpan<byte> protectedRoot, ReadOnlySpan<byte> registration,
        ICefLibraryRecoveryEvidenceStorage evidenceStorage, ICefLibraryRecoveryJournalStorage journal,
        ICefLibraryRecoveryApprovalPackageSource source, ICefLibraryRecoveryClaimStorage claims,
        Func<bool> current)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(evidenceStorage);
        ArgumentNullException.ThrowIfNull(journal);
        ArgumentNullException.ThrowIfNull(source);
        ArgumentNullException.ThrowIfNull(claims);
        ArgumentNullException.ThrowIfNull(current);
        if (Interlocked.Exchange(ref attempted, 1) != 0)
            return CefLibraryRecoveryFinalizationResult.Refused;
        bool claimed = false, journalAttempted = false;
        try
        {
            if (store == Guid.Empty || protectedRoot.Length is <= 0 or > 16384 ||
                registration.Length is <= 0 or > 16384)
                return CefLibraryRecoveryFinalizationResult.Refused;
            byte[] root = protectedRoot.ToArray(), registered = registration.ToArray();
            bool Authority() => !key.IsRevoked && current() && !key.IsRevoked;
            if (!Authority()) return CefLibraryRecoveryFinalizationResult.Refused;
            var reviewed = CefLibraryRecoveryInspector.Inspect(key, store, root, evidenceStorage, Authority);
            if (reviewed?.Disposition != CefLibraryRecoveryDisposition.ArmedAnchored)
                return CefLibraryRecoveryFinalizationResult.Refused;

            var package = CefLibraryRecoveryApprovalPackage.Parse(source.ReadPackage());
            byte[] packageBytes = package.CopyRecord(), pin = source.ReadTrustedDigest().ToArray();
            package.Require(pin, registered, reviewed);
            string slot = CefLibraryRecoveryClaimRecord.Slot(reviewed);
            byte[] claim = CefLibraryRecoveryClaimRecord.Create(reviewed, package.CopyApproval(), pin);

            bool Current() => Authority() &&
                CryptographicOperations.FixedTimeEquals(packageBytes, source.ReadPackage()) &&
                CryptographicOperations.FixedTimeEquals(pin, source.ReadTrustedDigest()) && Authority();
            bool Same(CefLibraryRecoveryEvidence? observed, CefLibraryRecoveryEvidence expected) =>
                observed is not null && observed.Store == expected.Store &&
                observed.Disposition == expected.Disposition &&
                CryptographicOperations.FixedTimeEquals(observed.CopyFingerprint(), expected.CopyFingerprint());

            var anchor = evidenceStorage.ReadAnchor();
            anchor.RequireRoot(store, root);
            var armed = CefLibraryRecoveryJournalRecord.Parse(journal.ReadRecord() ??
                throw new InvalidDataException("Missing recovery journal."));
            armed.Anchor.RequireRoot(store, root);
            if (!armed.Armed || !armed.Anchor.IsImmediateSuccessor(anchor))
                return CefLibraryRecoveryFinalizationResult.Refused;
            byte[] before = armed.CopyRecord(), after = armed.Complete(anchor).CopyRecord();
            bool JournalMatches(ReadOnlySpan<byte> bytes) =>
                bytes.SequenceEqual(journal.ReadRecord()) &&
                bytes.SequenceEqual(evidenceStorage.ReadJournal()) &&
                anchor.Matches(evidenceStorage.ReadAnchor());
            CefLibraryRecoveryEvidence? Observe() =>
                JournalMatches(before) ? CefLibraryRecoveryInspector.Inspect(key, store, root, evidenceStorage, Current) : null;

            // Predict the exact clean fingerprint from the same retained
            // bytes, using a read-only projection of the intended journal.
            // The projection cannot write and must see the actual armed
            // journal and exact anchor on every projected read.
            var projected = CefLibraryRecoveryInspector.Inspect(key, store, root,
                new CleanProjection(evidenceStorage, journal, anchor, before, after), Current);
            if (projected?.Disposition != CefLibraryRecoveryDisposition.Clean ||
                !Same(Observe(), reviewed) || !Current())
                return CefLibraryRecoveryFinalizationResult.Refused;

            // Consume the reviewed evidence before touching the journal.
            var receipt = new CefLibraryPackagedRecoveryClaim().Claim(source, registered, reviewed,
                Observe, claims, Current);
            if (receipt == CefLibraryRecoveryClaimResult.RecoveryRequired)
                return CefLibraryRecoveryFinalizationResult.RecoveryRequired;
            if (receipt != CefLibraryRecoveryClaimResult.Claimed)
                return CefLibraryRecoveryFinalizationResult.Refused;
            claimed = true;
            if (!claim.AsSpan().SequenceEqual(claims.ReadRecord(slot)) ||
                !Same(Observe(), reviewed) || !JournalMatches(before) || !Current())
                return CefLibraryRecoveryFinalizationResult.RecoveryRequired;

            // No file or anchor writes. Once attempted, never retry even
            // if the adapter throws after persisting the exact clean value.
            journalAttempted = true;
            if (!journal.ReplaceFlushed(before, after) || !JournalMatches(after) || !Current())
                return CefLibraryRecoveryFinalizationResult.CompletionUncertain;
            var observedClean = CefLibraryRecoveryInspector.Inspect(key, store, root, evidenceStorage, Current);
            if (!Same(observedClean, projected) || !JournalMatches(after) ||
                !claim.AsSpan().SequenceEqual(claims.ReadRecord(slot)) || !Current())
                return CefLibraryRecoveryFinalizationResult.CompletionUncertain;
            return CefLibraryRecoveryFinalizationResult.Finalized;
        }
        catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or
            InvalidOperationException or System.Security.SecurityException or System.ComponentModel.Win32Exception or
            CryptographicException or ArgumentException or OperationCanceledException)
        {
            return journalAttempted ? CefLibraryRecoveryFinalizationResult.CompletionUncertain :
                claimed ? CefLibraryRecoveryFinalizationResult.RecoveryRequired : CefLibraryRecoveryFinalizationResult.Refused;
        }
        finally { key.Revoke(); }
    }

    private sealed class CleanProjection(ICefLibraryRecoveryEvidenceStorage inner,
        ICefLibraryRecoveryJournalStorage journal, CefLibraryAnchorState anchor, byte[] before, byte[] after)
        : ICefLibraryRecoveryEvidenceStorage
    {
        public CefLibraryAnchorState ReadAnchor()
        {
            var actual = inner.ReadAnchor();
            if (!anchor.Matches(actual)) throw new InvalidDataException("Projected anchor changed.");
            return actual;
        }

        public byte[]? ReadJournal()
        {
            if (!before.AsSpan().SequenceEqual(inner.ReadJournal()) ||
                !before.AsSpan().SequenceEqual(journal.ReadRecord()))
                throw new InvalidDataException("Projected journal changed.");
            _ = ReadAnchor();
            return after.ToArray();
        }

        public IEnumerable<string> ReadNames() => inner.ReadNames();
        public byte[]? ReadOwnedEntry(string canonicalName) => inner.ReadOwnedEntry(canonicalName);
    }
}
