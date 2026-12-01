// SPDX-License-Identifier: MPL-2.0
using System.Security.Cryptography;
using Veil.Desktop;
using Veil.Shared;

namespace Veil.VolumeBroker;

internal enum CefMigrationApprovalPublicationResult { Refused, Published, PublicationUncertain }

// Trusted synchronous integration seam. The installed adapter supplies a
// freshly opened joint observation scope and the protected signed publisher.
// No thread-bound lease crosses an await or survives this operation.
internal sealed class CefMigrationReviewPublication
{
    private int attempted;

    internal delegate CefMigrationApprovalPublicationResult ObservationScope(
        Func<Func<CefMigrationObservedPair>, CefMigrationApprovalPublicationResult> inspect);
    internal delegate CefMigrationApprovalPublicationResult Publisher(
        CefMigrationApprovalIssuer issuer, ReadOnlyMemory<byte> candidate,
        CefMigrationReviewSignature proof, Func<bool> current);

    internal CefMigrationApprovalPublicationResult Run(CefMigrationWireRequest request,
        ReadOnlyMemory<byte> candidate, ReadOnlyMemory<byte> package,
        CefMigrationReviewSignature proof, ClientIdentity owner, Guid generation,
        Func<bool> current, ObservationScope observeFresh, Publisher publish,
        CancellationToken cancellation = default)
    {
        var refused = CefMigrationApprovalPublicationResult.Refused;
        var uncertain = CefMigrationApprovalPublicationResult.PublicationUncertain;
        if (Interlocked.Exchange(ref attempted, 1) != 0 ||
            candidate.Length is <= 0 or > CefMigrationWireRequest.MaximumPayloadBytes ||
            package.Length is < CefMigrationReviewExport.HeaderSize or > CefMigrationReviewExport.MaximumBytes)
            return refused;
        byte[]? owned = null, review = null;
        bool entered = false, invoked = false;
        var receipt = refused;
        try
        {
            bool Current() => !cancellation.IsCancellationRequested && current() && !cancellation.IsCancellationRequested;
            if (!Current() || proof.Approval.Length != CefMigrationApproval.Size ||
                proof.Signature.Length != CefMigrationSignedReview.SignatureSize ||
                proof.PublicKey.Length != CefMigrationSignedReview.PublicKeySize) return refused;
            owned = candidate.ToArray();
            review = package.ToArray();
            var exactProof = new CefMigrationReviewSignature(proof.Approval.ToArray(),
                proof.Signature.ToArray(), proof.PublicKey.ToArray());
            var material = CefMigrationReviewExport.Read(review, owner, generation, DateTimeOffset.UtcNow);
            if (!request.CopyRecord().AsSpan().SequenceEqual(material.Request.CopyRecord()) ||
                !request.MatchesPayload(owned) ||
                !exactProof.Approval.AsSpan().SequenceEqual(material.Approval.CopyRecord()) || !Current())
                return refused;
            // Match the exact reviewed data, not just a new valid proposal.
            var result = observeFresh(observe =>
            {
                if (entered) throw new InvalidOperationException("Review publication scope reused.");
                entered = true;
                if (!Current() || !Matches(material, observe())) return refused;
                bool Exact()
                {
                    if (!Current()) return false;
                    // The joint scope also rejects any changed fingerprint.
                    _ = observe();
                    return Current() && material.Approval.Matches(request, owner, generation, DateTimeOffset.UtcNow);
                }
                if (!Exact()) return refused;
                var issuer = new CefMigrationApprovalIssuer(owner, generation, Exact,
                    () => observe().Baseline, () => observe().Source);
                invoked = true;
                // Unknown if a throwing publisher crossed the rename boundary.
                receipt = uncertain;
                receipt = publish(issuer, owned, exactProof, Exact);
                return receipt;
            });
            // An exception in final observation/disposal after a published
            // receipt cannot be reinterpreted as a clean refusal.
            if (result != receipt) return invoked ? uncertain : refused;
            return receipt;
        }
        catch (Exception error) when (error is not OutOfMemoryException)
        {
            return receipt == refused ? refused : uncertain;
        }
        finally
        {
            if (owned is not null) CryptographicOperations.ZeroMemory(owned);
            if (review is not null) CryptographicOperations.ZeroMemory(review);
        }
    }

    private static bool Matches(CefMigrationReviewMaterial material, CefMigrationObservedPair fresh)
    {
        var reviewed = material.Review;
        var baseline = fresh.Baseline;
        if (!material.Request.MatchesDestination(baseline.StoreId, baseline.Binding.Generation,
                baseline.Binding.Snapshot.Revision, baseline.CopyAnchor()) ||
            reviewed.StoreId != baseline.StoreId || reviewed.Generation != baseline.Binding.Generation)
            return false;
        return Same(reviewed.Baseline, baseline.Binding.Snapshot) &&
            Same(new(0, reviewed.Source), new(0, fresh.Source));
    }

    private static bool Same(CefLibraryMigrationSnapshot a, CefLibraryMigrationSnapshot b)
    {
        byte[]? left = null, right = null;
        try
        {
            left = CefLibraryMigrationPayload.Encode(a, CefMigrationUrlPolicy.Allowed);
            right = CefLibraryMigrationPayload.Encode(b, CefMigrationUrlPolicy.Allowed);
            return CryptographicOperations.FixedTimeEquals(left, right);
        }
        finally
        {
            if (left is not null) CryptographicOperations.ZeroMemory(left);
            if (right is not null) CryptographicOperations.ZeroMemory(right);
        }
    }
}
