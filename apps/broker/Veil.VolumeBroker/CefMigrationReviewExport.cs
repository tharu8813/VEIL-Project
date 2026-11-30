// SPDX-License-Identifier: MPL-2.0
using System.Buffers.Binary;
using System.Security.Cryptography;
using Veil.Desktop;
using Veil.Shared;

namespace Veil.VolumeBroker;

internal sealed record CefMigrationReviewMaterial(CefMigrationWireRequest Request,
    CefMigrationApproval Approval, CefMigrationApprovalReview Review);

// Sensitive detached unsigned review material, not an authenticated transport.
// Never persist or log these metadata bytes. An independent reviewer must
// receive them from the trusted broker, not the requesting desktop.
internal static class CefMigrationReviewExport
{
    internal const int HeaderSize = 328;
    internal const int MaximumBytes = HeaderSize + 3 * CefMigrationWireRequest.MaximumPayloadBytes;

    internal static byte[]? Create(CefMigrationWireRequest request, ReadOnlySpan<byte> candidate,
        ClientIdentity owner, Guid generation, Func<CefMigrationObservedPair> observe,
        Func<bool> current, CancellationToken cancellation = default)
    {
        if (candidate.Length is <= 0 or > CefMigrationWireRequest.MaximumPayloadBytes) return null;
        byte[] owned = candidate.ToArray();
        byte[]? baseline = null, source = null, package = null;
        bool returned = false;
        try
        {
            bool Current() => !cancellation.IsCancellationRequested && current() && !cancellation.IsCancellationRequested;
            if (!Current() || !request.MatchesPayload(owned)) return null;
            var first = observe();
            CefMigrationApprovalReview? checkedReview = null;
            // This issuer creates ONLY the unsigned proposal. The callback
            // captures checked metadata; it does not represent human approval.
            var issuer = new CefMigrationApprovalIssuer(owner, generation, Current,
                () => observe().Baseline, () => observe().Source);
            var approval = issuer.Issue(request, owned, review => { checkedReview = review; return true; }, cancellation);
            if (approval is null || checkedReview is null || !Current()) return null;
            baseline = checkedReview.Generation == 0 ? [] :
                CefLibraryMigrationPayload.Encode(checkedReview.Baseline, CefMigrationUrlPolicy.Allowed);
            source = CefLibraryMigrationPayload.Encode(new(0, checkedReview.Source), CefMigrationUrlPolicy.Allowed);
            package = new byte[HeaderSize + baseline.Length + source.Length + owned.Length];
            "VEILMEX1"u8.CopyTo(package);
            request.CopyRecord().CopyTo(package, 8);
            approval.CopyRecord().CopyTo(package, 128);
            first.Baseline.CopyAnchor().CopyTo(package, 224);
            BinaryPrimitives.WriteInt32LittleEndian(package.AsSpan(316, 4), baseline.Length);
            BinaryPrimitives.WriteInt32LittleEndian(package.AsSpan(320, 4), source.Length);
            BinaryPrimitives.WriteInt32LittleEndian(package.AsSpan(324, 4), owned.Length);
            baseline.CopyTo(package, HeaderSize);
            source.CopyTo(package, HeaderSize + baseline.Length);
            owned.CopyTo(package, HeaderSize + baseline.Length + source.Length);
            _ = Read(package, owner, generation, DateTimeOffset.UtcNow);
            if (!Current()) return null;
            returned = true;
            return package;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(owned);
            if (baseline is not null) CryptographicOperations.ZeroMemory(baseline);
            if (source is not null) CryptographicOperations.ZeroMemory(source);
            if (!returned && package is not null) CryptographicOperations.ZeroMemory(package);
        }
    }

    internal static CefMigrationReviewMaterial Read(ReadOnlySpan<byte> bytes, ClientIdentity owner,
        Guid generation, DateTimeOffset now)
    {
        if (bytes.Length is < HeaderSize or > MaximumBytes || !bytes[..8].SequenceEqual("VEILMEX1"u8))
            throw new InvalidDataException("Invalid migration review export.");
        int baselineLength = BinaryPrimitives.ReadInt32LittleEndian(bytes.Slice(316, 4));
        int sourceLength = BinaryPrimitives.ReadInt32LittleEndian(bytes.Slice(320, 4));
        int candidateLength = BinaryPrimitives.ReadInt32LittleEndian(bytes.Slice(324, 4));
        const int max = CefMigrationWireRequest.MaximumPayloadBytes;
        if (baselineLength is < 0 or > max || sourceLength is <= 0 or > max ||
            candidateLength is <= 0 or > max || bytes.Length != HeaderSize + baselineLength + sourceLength + candidateLength)
            throw new InvalidDataException("Invalid migration review lengths.");
        var request = CefMigrationWireRequest.Parse(bytes.Slice(8, 120));
        var approval = CefMigrationApproval.Parse(bytes.Slice(128, 96));
        long expiry = BinaryPrimitives.ReadInt64LittleEndian(bytes.Slice(216, 8));
        if (!approval.Matches(request, owner, generation, now) ||
            expiry - now.UtcTicks > TimeSpan.FromMinutes(2).Ticks ||
            (request.Generation == 0) != (baselineLength == 0))
            throw new UnauthorizedAccessException("Migration review owner, expiry or baseline refused.");
        byte[]? baseline = null, source = null, candidate = null, expectedSource = null;
        try
        {
            baseline = baselineLength == 0 ? null : bytes.Slice(HeaderSize, baselineLength).ToArray();
            source = bytes.Slice(HeaderSize + baselineLength, sourceLength).ToArray();
            candidate = bytes.Slice(HeaderSize + baselineLength + sourceLength, candidateLength).ToArray();
            var destination = CefMigrationBaseline.FromAuthenticated(request.StoreId, bytes.Slice(224, 92), baseline);
            if (!request.MatchesDestination(destination.StoreId, destination.Binding.Generation,
                destination.Binding.Snapshot.Revision, destination.CopyAnchor()) || !request.MatchesPayload(candidate))
                throw new InvalidDataException("Migration review request mismatch.");
            var old = destination.Binding.Snapshot;
            if (!CefMigrationCandidatePolicy.IsAppend(old, candidate, CefMigrationUrlPolicy.Allowed) ||
                !CefLibraryMigrationPayload.TryDecode(candidate, CefMigrationUrlPolicy.Allowed, out var next) || next is null ||
                !CefLibraryMigrationPayload.TryDecode(source, CefMigrationUrlPolicy.Allowed, out var incoming) ||
                incoming is null || incoming.Revision != 0)
                throw new InvalidDataException("Migration review metadata refused.");
            var appended = new CefLibraryProjection(
                next.Data.Bookmarks.Skip(old.Data.Bookmarks.Count).ToArray(),
                next.Data.History.Skip(old.Data.History.Count).ToArray(),
                next.Data.Folders.Skip(old.Data.Folders.Count).ToArray());
            expectedSource = CefLibraryMigrationPayload.Encode(new(0, appended), CefMigrationUrlPolicy.Allowed);
            if (!CryptographicOperations.FixedTimeEquals(source, expectedSource))
                throw new InvalidDataException("Migration review source does not match append.");
            return new(request, approval, new(destination.StoreId, destination.Binding.Generation,
                old, incoming.Data, next, owner));
        }
        finally
        {
            if (baseline is not null) CryptographicOperations.ZeroMemory(baseline);
            if (source is not null) CryptographicOperations.ZeroMemory(source);
            if (candidate is not null) CryptographicOperations.ZeroMemory(candidate);
            if (expectedSource is not null) CryptographicOperations.ZeroMemory(expectedSource);
        }
    }
}
