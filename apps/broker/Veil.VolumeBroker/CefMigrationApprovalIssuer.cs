// SPDX-License-Identifier: MPL-2.0
using System.IO;
using System.Security.Cryptography;
using Veil.Desktop;
using Veil.Shared;

namespace Veil.VolumeBroker;

// Trusted review receives the exact independently checked metadata, not
// client-selected counts or an approval flag. No filesystem or IPC authority.
internal sealed record CefMigrationApprovalReview(Guid StoreId, int Generation,
    CefLibraryMigrationSnapshot Baseline, CefLibraryProjection Source,
    CefLibraryMigrationSnapshot Candidate, ClientIdentity Owner);

// Detached issuer rehearsal. All observations and the review callback must
// originate in a separate trusted authority, never the requesting desktop.
// No installed approval-file publication, reviewer UI or listener.
internal sealed class CefMigrationApprovalIssuer(ClientIdentity owner, Guid generation,
    Func<bool> authorityCurrent, Func<CefMigrationBaseline?> observeBaseline,
    Func<CefLibraryProjection?> observeSource)
{
    private int consumed;

    private static bool SameEntries(IReadOnlyList<PageEntry> a, IReadOnlyList<PageEntry> b) =>
        a.Count == b.Count && a.Zip(b).All(pair => pair.First == pair.Second &&
            pair.First.Visited.EqualsExact(pair.Second.Visited));

    private static bool SameProjection(CefLibraryProjection a, CefLibraryProjection b) =>
        SameEntries(a.Bookmarks, b.Bookmarks) && SameEntries(a.History, b.History) &&
        a.Folders.SequenceEqual(b.Folders);

    private static CefLibraryProjection? Detach(CefLibraryProjection? source)
    {
        if (source is null || !CefLibraryMigrationProjection.TryPlan(source.Bookmarks, source.History,
            source.Folders, CefMigrationUrlPolicy.Allowed, out var plan)) return null;
        return plan;
    }

    internal CefMigrationApproval? Issue(CefMigrationWireRequest request, ReadOnlySpan<byte> candidate,
        Func<CefMigrationApprovalReview, bool> review, CancellationToken cancellation = default) =>
        IssueCore(request, candidate, review, null, cancellation);

    internal CefMigrationApproval? IssueSigned(CefMigrationWireRequest request, ReadOnlySpan<byte> candidate,
        CefMigrationSignedReview signed, CancellationToken cancellation = default) =>
        IssueCore(request, candidate, ignored => { _ = signed.Require(request, owner, generation); return true; },
            signed, cancellation);

    private CefMigrationApproval? IssueCore(CefMigrationWireRequest request, ReadOnlySpan<byte> candidate,
        Func<CefMigrationApprovalReview, bool> review, CefMigrationSignedReview? signed, CancellationToken cancellation)
    {
        // Refusal, exception, cancellation and success all consume this issuer.
        if (Interlocked.Exchange(ref consumed, 1) != 0) return null;
        byte[]? owned = null;
        try
        {
            bool Current() => !cancellation.IsCancellationRequested && authorityCurrent() &&
                !cancellation.IsCancellationRequested;
            if (generation == Guid.Empty || !Current() ||
                candidate.Length is <= 0 or > CefMigrationWireRequest.MaximumPayloadBytes) return null;
            owned = candidate.ToArray();
            if (!request.MatchesPayload(owned)) return null;
            var baseline = observeBaseline();
            if (baseline is null || !Current() ||
                !request.MatchesDestination(baseline.StoreId, baseline.Binding.Generation,
                    baseline.Binding.Snapshot.Revision, baseline.CopyAnchor())) return null;
            var source = Detach(observeSource());
            if (source is null || !Current()) return null;
            var old = baseline.Binding.Snapshot;
            if (!CefMigrationCandidatePolicy.IsAppend(old, owned, CefMigrationUrlPolicy.Allowed) ||
                !CefLibraryMigrationPayload.TryDecode(owned, CefMigrationUrlPolicy.Allowed, out var decoded) ||
                decoded is null) return null;
            var next = decoded.Data;
            var added = new CefLibraryProjection(
                next.Bookmarks.Skip(old.Data.Bookmarks.Count).ToArray(),
                next.History.Skip(old.Data.History.Count).ToArray(),
                next.Folders.Skip(old.Data.Folders.Count).ToArray());
            if (!SameProjection(source, added)) return null;

            bool StillExact()
            {
                if (!Current()) return false;
                var fresh = observeBaseline();
                if (fresh is null || !Current() ||
                    !request.MatchesDestination(fresh.StoreId, fresh.Binding.Generation,
                        fresh.Binding.Snapshot.Revision, fresh.CopyAnchor()) ||
                    !SameProjection(old.Data, fresh.Binding.Snapshot.Data)) return false;
                var freshSource = Detach(observeSource());
                return freshSource is not null && SameProjection(source, freshSource) && Current();
            }

            // The reviewer sees both the exact retained baseline and the
            // independently observed append. No review occurs on mismatch.
            if (!StillExact() || !review(new(baseline.StoreId, baseline.Binding.Generation,
                old, source, decoded, owner)) || !StillExact()) return null;
            // The independent issuer chooses the ID and short expiry. The
            // client nonce is excluded by the existing approval contract.
            var approval = signed is null
                ? CefMigrationApproval.Create(Guid.NewGuid(), request, owner, generation, DateTimeOffset.UtcNow.AddMinutes(2))
                : signed.Require(request, owner, generation);
            return Current() ? approval : null;
        }
        catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or
            InvalidOperationException or ArgumentException or OperationCanceledException or CryptographicException or
            System.ComponentModel.Win32Exception or System.Security.SecurityException)
        { return null; }
        finally { if (owned is not null) CryptographicOperations.ZeroMemory(owned); }
    }
}
