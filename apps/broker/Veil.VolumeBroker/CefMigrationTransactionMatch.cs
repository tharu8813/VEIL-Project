// SPDX-License-Identifier: MPL-2.0
using System.Security.Cryptography;
using Veil.Desktop;
using Veil.Shared;

namespace Veil.VolumeBroker;

// Detached read-only correlation. Caller retains the protected claim,
// registered root, journal/anchor and writer exclusion for the entire call.
// Equality of content does not prove which process performed a commit.
// Never restores approval, changes a journal or authorizes cleanup.
internal static class CefMigrationTransactionMatch
{
    internal static CefLibraryRecoveryEvidence? Inspect(CefMigrationBoundClaim claim, CefLibraryKeyLease key,
        Guid expectedStore, ReadOnlySpan<byte> protectedRoot, ICefLibraryRecoveryEvidenceStorage storage,
        Func<bool> current)
    {
        byte[]? previous = null, candidate = null;
        bool accepted = false;
        try
        {
            bool Current() => !key.IsRevoked && current() && !key.IsRevoked;
            var request = claim.Request;
            if (expectedStore == Guid.Empty || request.StoreId != expectedStore || !Current()) return null;
            // Pin observed bytes logically across all repeated reads, not
            // just the individual recovery inspector passes.
            var observed = new StableStorage(storage);
            var evidence = CefLibraryRecoveryInspector.Inspect(key, expectedStore, protectedRoot, observed, Current);
            if (evidence is null || evidence.Disposition != CefLibraryRecoveryDisposition.ArmedAnchored || !Current())
                return null;
            var journal = CefLibraryRecoveryJournalRecord.Parse(observed.ReadJournal() ??
                throw new InvalidDataException("Missing migration journal."));
            var prior = journal.Anchor;
            var successor = observed.ReadAnchor();
            if (!journal.Armed || !prior.IsImmediateSuccessor(successor) ||
                prior.Generation != request.Generation || !Current()) return null;
            // Both payloads must be authenticated against independently
            // retained anchors. The full namespace was already inspected;
            // use its exact canonical prefix for the prior generation only.
            string[] names = observed.ReadNames().ToArray();
            string[] prefix = Enumerable.Range(1, prior.Generation)
                .Select(generation => CefLibraryGenerationCatalog.Name(generation)).ToArray();
            previous = key.ReadAnchoredPayload(prior, protectedRoot, prefix,
                generation => observed.ReadOwnedEntry(CefLibraryGenerationCatalog.Name(generation)));
            var baseline = CefMigrationBaseline.FromAuthenticated(expectedStore, prior.CopyRecord(), previous);
            if (!request.MatchesDestination(expectedStore, prior.Generation, baseline.Binding.Snapshot.Revision,
                    prior.CopyRecord()) || !Current()) return null;
            candidate = key.ReadAnchoredPayload(successor, protectedRoot, names,
                generation => observed.ReadOwnedEntry(CefLibraryGenerationCatalog.Name(generation)));
            if (candidate is null || !request.MatchesPayload(candidate) ||
                !CefMigrationCandidatePolicy.IsAppend(baseline.Binding.Snapshot, candidate, CefMigrationUrlPolicy.Allowed) ||
                !Current()) return null;
            var fresh = CefLibraryRecoveryInspector.Inspect(key, expectedStore, protectedRoot, observed, Current);
            if (fresh is null || fresh.Disposition != CefLibraryRecoveryDisposition.ArmedAnchored ||
                !CryptographicOperations.FixedTimeEquals(evidence.CopyFingerprint(), fresh.CopyFingerprint()) ||
                !Current()) return null;
            accepted = true;
            return fresh;
        }
        catch (Exception error) when (error is not OutOfMemoryException) { return null; }
        finally
        {
            if (previous is not null) CryptographicOperations.ZeroMemory(previous);
            if (candidate is not null) CryptographicOperations.ZeroMemory(candidate);
            if (!accepted) key.Revoke();
        }
    }

    // Detached prediction only: the caller must retain real custody across
    // the entire observation, and obtain separate fresh execution authority.
    // The projected journal is never written and is not a completion receipt.
    internal sealed record CompletionPlan(Guid Store, byte[] ArmedFingerprint, byte[] CleanFingerprint,
        byte[] Anchor, byte[] BeforeJournal, byte[] AfterJournal);

    internal static CompletionPlan? PlanCompletion(CefMigrationBoundClaim claim, CefLibraryKeyLease key,
        Guid expectedStore, ReadOnlySpan<byte> protectedRoot, ICefLibraryRecoveryEvidenceStorage storage,
        Func<bool> current)
    {
        bool accepted = false;
        try
        {
            bool Current() => !key.IsRevoked && current() && !key.IsRevoked;
            var stable = new StableStorage(storage);
            var matched = Inspect(claim, key, expectedStore, protectedRoot, stable, Current);
            if (matched is null || !Current()) return null;
            var anchor = stable.ReadAnchor();
            var armed = CefLibraryRecoveryJournalRecord.Parse(stable.ReadJournal() ??
                throw new InvalidDataException("Missing migration journal."));
            if (!armed.Armed || !armed.Anchor.IsImmediateSuccessor(anchor)) return null;
            byte[] before = armed.CopyRecord(), after = armed.Complete(anchor).CopyRecord();
            var projected = CefLibraryRecoveryInspector.Inspect(key, expectedStore, protectedRoot,
                new CompletionProjection(stable, anchor, before, after), Current);
            if (projected?.Disposition != CefLibraryRecoveryDisposition.Clean ||
                projected.Store != expectedStore || !Current()) return null;
            var fresh = Inspect(claim, key, expectedStore, protectedRoot, stable, Current);
            if (fresh is null || !CryptographicOperations.FixedTimeEquals(matched.CopyFingerprint(), fresh.CopyFingerprint()) ||
                !before.AsSpan().SequenceEqual(stable.ReadJournal()) || !anchor.Matches(stable.ReadAnchor()) ||
                !Current()) return null;
            var again = CefLibraryRecoveryInspector.Inspect(key, expectedStore, protectedRoot,
                new CompletionProjection(stable, anchor, before, after), Current);
            if (again?.Disposition != CefLibraryRecoveryDisposition.Clean || again.Store != expectedStore ||
                !CryptographicOperations.FixedTimeEquals(projected.CopyFingerprint(), again.CopyFingerprint()) ||
                !before.AsSpan().SequenceEqual(stable.ReadJournal()) || !anchor.Matches(stable.ReadAnchor()) ||
                !Current()) return null;
            accepted = true;
            return new(expectedStore, matched.CopyFingerprint(), projected.CopyFingerprint(), anchor.CopyRecord(),
                before.ToArray(), after.ToArray());
        }
        catch (Exception error) when (error is not OutOfMemoryException) { return null; }
        finally { if (!accepted) key.Revoke(); }
    }


    // Read actual state, then reconstruct the exact historical armed view
    // only in memory. Both branches authenticate the actual generation
    // chain and correlate the original bound claim; no journal is changed.
    internal static CefMigrationCompletionRestartObservation? ObserveRestart(CefMigrationBoundClaim claim,
        CefLibraryKeyLease key, Guid expectedStore, ReadOnlySpan<byte> protectedRoot,
        ICefLibraryRecoveryEvidenceStorage storage, CompletionPlan reviewed, Func<bool> current)
    {
        bool accepted = false;
        try
        {
            bool Current() => !key.IsRevoked && current() && !key.IsRevoked;
            if (reviewed.Store != expectedStore || claim.Request.StoreId != expectedStore || !Current()) return null;
            byte[] before = reviewed.BeforeJournal.ToArray(), after = reviewed.AfterJournal.ToArray(),
                anchorBytes = reviewed.Anchor.ToArray(), armed = reviewed.ArmedFingerprint.ToArray(),
                clean = reviewed.CleanFingerprint.ToArray();
            var stable = new StableStorage(storage);
            var anchor = stable.ReadAnchor();
            if (!anchorBytes.AsSpan().SequenceEqual(anchor.CopyRecord())) return null;
            var actual = stable.ReadJournal();
            bool isArmed = before.AsSpan().SequenceEqual(actual);
            if (!isArmed && !after.AsSpan().SequenceEqual(actual)) return null;
            var expectedDisposition = isArmed ? CefLibraryRecoveryDisposition.ArmedAnchored : CefLibraryRecoveryDisposition.Clean;
            byte[] expectedFingerprint = isArmed ? armed : clean;
            var observed = CefLibraryRecoveryInspector.Inspect(key, expectedStore, protectedRoot, stable, Current);
            if (observed is null || observed.Disposition != expectedDisposition ||
                !CryptographicOperations.FixedTimeEquals(expectedFingerprint, observed.CopyFingerprint()) || !Current()) return null;
            var historic = isArmed ? (ICefLibraryRecoveryEvidenceStorage)stable :
                new CompletionProjection(stable, anchor, after, before);
            var reconstructed = PlanCompletion(claim, key, expectedStore, protectedRoot, historic, Current);
            if (reconstructed is null ||
                !armed.AsSpan().SequenceEqual(reconstructed.ArmedFingerprint) ||
                !clean.AsSpan().SequenceEqual(reconstructed.CleanFingerprint) ||
                !anchorBytes.AsSpan().SequenceEqual(reconstructed.Anchor) ||
                !before.AsSpan().SequenceEqual(reconstructed.BeforeJournal) ||
                !after.AsSpan().SequenceEqual(reconstructed.AfterJournal)) return null;
            var fresh = CefLibraryRecoveryInspector.Inspect(key, expectedStore, protectedRoot, stable, Current);
            if (fresh is null || fresh.Disposition != expectedDisposition ||
                !CryptographicOperations.FixedTimeEquals(expectedFingerprint, fresh.CopyFingerprint()) ||
                !actual.AsSpan().SequenceEqual(stable.ReadJournal()) || !anchor.Matches(stable.ReadAnchor()) || !Current()) return null;
            accepted = true;
            return new(isArmed ? CefMigrationCompletionRestartState.ArmedObserved : CefMigrationCompletionRestartState.CleanObserved,
                reconstructed);
        }
        catch (Exception error) when (error is not OutOfMemoryException) { return null; }
        finally { if (!accepted) key.Revoke(); }
    }

    private sealed class CompletionProjection(ICefLibraryRecoveryEvidenceStorage inner,
        CefLibraryAnchorState anchor, byte[] before, byte[] after) : ICefLibraryRecoveryEvidenceStorage
    {
        public CefLibraryAnchorState ReadAnchor()
        {
            var observed = inner.ReadAnchor();
            if (!anchor.Matches(observed)) throw new InvalidDataException("Migration completion anchor changed.");
            return observed;
        }
        public byte[]? ReadJournal()
        {
            if (!before.AsSpan().SequenceEqual(inner.ReadJournal()))
                throw new InvalidDataException("Migration completion journal changed.");
            _ = ReadAnchor();
            return after.ToArray();
        }
        public IEnumerable<string> ReadNames() => inner.ReadNames();
        public byte[]? ReadOwnedEntry(string name) => inner.ReadOwnedEntry(name);
    }

    // The real adapter owns retained namespace custody. This wrapper
    // rejects any differing sampled observation, including a changed
    // authenticated envelope during the correlation-only reads.
    private sealed class StableStorage(ICefLibraryRecoveryEvidenceStorage inner) : ICefLibraryRecoveryEvidenceStorage
    {
        private byte[]? anchor, journal;
        private string[]? names;
        private readonly Dictionary<string, byte[]> digests = new(StringComparer.Ordinal);
        private static void RequireSame(ref byte[]? initial, byte[] value)
        {
            if (initial is null) initial = value.ToArray();
            else if (!CryptographicOperations.FixedTimeEquals(initial, value))
                throw new InvalidDataException("Migration recovery observation changed.");
        }
        public CefLibraryAnchorState ReadAnchor()
        {
            var value = inner.ReadAnchor();
            RequireSame(ref anchor, value.CopyRecord());
            return value;
        }
        public byte[]? ReadJournal()
        {
            var value = inner.ReadJournal() ?? throw new InvalidDataException("Missing migration journal.");
            RequireSame(ref journal, value);
            return value;
        }
        public IEnumerable<string> ReadNames()
        {
            var value = inner.ReadNames().Take(CefLibraryGenerationCatalog.MaximumGenerations + 2)
                .OrderBy(name => name, StringComparer.Ordinal).ToArray();
            if (names is null) names = value.ToArray();
            else if (!names.SequenceEqual(value, StringComparer.Ordinal))
                throw new InvalidDataException("Migration recovery namespace changed.");
            return value;
        }
        public byte[]? ReadOwnedEntry(string name)
        {
            var value = inner.ReadOwnedEntry(name) ?? throw new InvalidDataException("Missing migration generation.");
            try
            {
                if (value.Length > CefLibraryGenerationEnvelope.MaximumEncodedBytes)
                    throw new InvalidDataException("Migration generation exceeds bound.");
                byte[] digest = SHA256.HashData(value);
                if (digests.TryGetValue(name, out var initial))
                {
                    if (!CryptographicOperations.FixedTimeEquals(initial, digest))
                        throw new InvalidDataException("Migration generation changed.");
                }
                else digests.Add(name, digest);
                return value;
            }
            catch { CryptographicOperations.ZeroMemory(value); throw; }
        }
    }
}
