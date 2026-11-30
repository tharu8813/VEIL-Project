// SPDX-License-Identifier: MPL-2.0
using System.Security.Cryptography;
using Veil.Desktop;
using Veil.Shared;

namespace Veil.VolumeBroker;

// Detached broker-owned semantic policy. The URL predicate must come from
// the broker's own policy, never the requesting client. No filesystem authority.
internal static class CefMigrationCandidatePolicy
{
    private static bool Prefix(IReadOnlyList<PageEntry> baseline, IReadOnlyList<PageEntry> candidate) =>
        candidate.Count >= baseline.Count && baseline.Zip(candidate).All(pair =>
            pair.First == pair.Second && pair.First.Visited.EqualsExact(pair.Second.Visited));

    internal static bool IsAppend(CefLibraryMigrationSnapshot baseline, ReadOnlySpan<byte> candidate,
        Func<string, bool> allowedUrl)
    {
        if (baseline.Revision == ulong.MaxValue || candidate.Length is <= 0 or > CefMigrationWireRequest.MaximumPayloadBytes)
            return false;
        byte[] bytes = candidate.ToArray();
        try
        {
            if (!CefLibraryMigrationPayload.TryDecode(bytes, allowedUrl, out var decoded) ||
                decoded is null || decoded.Revision != baseline.Revision + 1) return false;
            var old = baseline.Data;
            var next = decoded.Data;
            if (!Prefix(old.Bookmarks, next.Bookmarks) || !Prefix(old.History, next.History) ||
                next.Folders.Count < old.Folders.Count || !old.Folders.SequenceEqual(next.Folders.Take(old.Folders.Count)))
                return false;
            var bookmarks = next.Bookmarks.Skip(old.Bookmarks.Count).ToArray();
            var history = next.History.Skip(old.History.Count).ToArray();
            var folders = next.Folders.Skip(old.Folders.Count).ToArray();
            // The appended source must itself be valid and nonempty. In
            // particular, it cannot reference pre-existing destination folders.
            return (bookmarks.Length != 0 || history.Length != 0 || folders.Length != 0) &&
                CefLibraryMigrationProjection.TryPlan(bookmarks, history, folders, allowedUrl, out _);
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }
}

// One retained coordinator per broker owner lifetime. Caller must ALREADY
// own the same broker gate and authenticated root/key/storage custody.
// Inputs from the client are request and candidate only. No installed pipe,
// OS admission, installed journal adapter or dispatch is activated here.
internal sealed class CefMigrationOwnedCommit(CefLibraryCommitCoordinator coordinator,
    Func<string, bool> allowedUrl)
{
    internal byte[] ExecuteUnderGate(CefMigrationWireRequest request, byte[] candidate,
        CefLibraryKeyLease key, CefLibraryAnchorState expected, byte[] protectedRoot,
        ICefLibraryCommitStorage storage, ICefLibraryRecoveryJournalStorage journal,
        Func<bool> ownerCurrent, CancellationToken cancellation = default)
    {
        ArgumentNullException.ThrowIfNull(journal);
        CefLibraryCommitResult result;
        try
        {
            result = coordinator.CommitOwnedUnderGate(
                () => !key.IsRevoked && ownerCurrent(),
                current => CommitBound(request, candidate, key, expected, protectedRoot, storage,
                    journal, allowedUrl, current), cancellation);
        }
        catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or
            InvalidOperationException or ArgumentException or CryptographicException or OperationCanceledException or
            System.ComponentModel.Win32Exception or System.Security.SecurityException)
        {
            coordinator.Revoke();
            result = CefLibraryCommitResult.RecoveryRequired;
        }
        if (result is CefLibraryCommitResult.RecoveryRequired or CefLibraryCommitResult.CommittedRecoveryRequired)
            key.Revoke();
        var reply = result switch
        {
            CefLibraryCommitResult.Refused => new CefMigrationWireReply(CefMigrationWireStatus.Refused, request.Generation),
            CefLibraryCommitResult.Committed => new CefMigrationWireReply(CefMigrationWireStatus.Committed, request.Generation + 1),
            CefLibraryCommitResult.CommittedRecoveryRequired =>
                new CefMigrationWireReply(CefMigrationWireStatus.CommittedRecoveryRequired, request.Generation + 1),
            _ => new CefMigrationWireReply(CefMigrationWireStatus.RecoveryRequired, -1)
        };
        return reply.Encode(request);
    }

    // For a caller already inside the retained owner coordinator. In
    // particular, installed profile custody must not enter a second gate.
    internal static CefLibraryCommitResult CommitBound(CefMigrationWireRequest request,
        ReadOnlySpan<byte> candidate, CefLibraryKeyLease key, CefLibraryAnchorState expected,
        ReadOnlySpan<byte> protectedRoot, ICefLibraryCommitStorage storage,
        ICefLibraryRecoveryJournalStorage journal, Func<string, bool> allowedUrl, Func<bool> current)
    {
        byte[]? payload = null;
        try
        {
            if (!current() || key.IsRevoked) return CefLibraryCommitResult.Refused;
            // Compare against independent broker observations before
            // decoding any baseline or requesting a write.
            if (!expected.Matches(storage.ReadAnchor()))
                return CefLibraryCommitResult.RecoveryRequired;
            // A missing, armed or foreign journal is never a clean baseline.
            var journalBytes = journal.ReadRecord();
            if (journalBytes is null) return CefLibraryCommitResult.RecoveryRequired;
            var clean = CefLibraryRecoveryJournalRecord.Parse(journalBytes);
            if (clean.Armed || !expected.Matches(clean.Anchor))
                return CefLibraryCommitResult.RecoveryRequired;
            if (!current()) return CefLibraryCommitResult.Refused;
            payload = key.ReadAnchoredPayload(expected, protectedRoot,
                storage.ReadNames(), storage.ReadOwnedGeneration);
            CefLibraryMigrationSnapshot baseline;
            if (expected.Generation == 0)
            {
                if (payload is not null) return CefLibraryCommitResult.RecoveryRequired;
                baseline = new(0, new([], [], []));
            }
            else
            {
                if (payload is null ||
                    !CefLibraryMigrationPayload.TryDecode(payload, allowedUrl, out var decoded) ||
                    decoded is null) return CefLibraryCommitResult.RecoveryRequired;
                baseline = decoded;
            }
            if (!expected.Matches(storage.ReadAnchor()))
                return CefLibraryCommitResult.RecoveryRequired;
            if (!current()) return CefLibraryCommitResult.Refused;
            var replyBytes = new CefMigrationWireCommit().ExecuteJournaled(request, candidate, key,
                expected, baseline.Revision, protectedRoot, storage, journal,
                (bytes, revision) => revision == baseline.Revision &&
                    CefMigrationCandidatePolicy.IsAppend(baseline, bytes, allowedUrl), current);
            return CefMigrationWireReply.Parse(request, replyBytes).Status switch
            {
                CefMigrationWireStatus.Refused => CefLibraryCommitResult.Refused,
                CefMigrationWireStatus.Committed => CefLibraryCommitResult.Committed,
                CefMigrationWireStatus.CommittedRecoveryRequired => CefLibraryCommitResult.CommittedRecoveryRequired,
                _ => CefLibraryCommitResult.RecoveryRequired
            };
        }
        finally
        {
            if (payload is not null) CryptographicOperations.ZeroMemory(payload);
        }
    }
}
