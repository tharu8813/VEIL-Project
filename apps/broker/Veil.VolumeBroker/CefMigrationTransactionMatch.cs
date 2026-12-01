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
