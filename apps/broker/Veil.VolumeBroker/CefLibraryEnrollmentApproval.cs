// SPDX-License-Identifier: MPL-2.0
using System.Security.Cryptography;

namespace Veil.VolumeBroker;

// An administrator's independently documented fresh-volume attestation.
// The evidence digest binds an external reviewed record; it does not by
// itself prove that a volume has no history. No producer is enabled yet.
internal static class CefLibraryEnrollmentApproval
{
    internal const int Size = 88;
    internal static void Require(ReadOnlySpan<byte> approval, Guid store, ReadOnlySpan<byte> registration)
    {
        if (approval.Length != Size || store == Guid.Empty || registration.Length is <= 0 or > 16384 ||
            !approval[..8].SequenceEqual("VEILNEW1"u8) || new Guid(approval.Slice(8, 16)) != store ||
            !CryptographicOperations.FixedTimeEquals(approval.Slice(24, 32), SHA256.HashData(registration)) ||
            approval[56..].IndexOfAnyExcept((byte)0) < 0)
            throw new InvalidDataException("Invalid independent library enrollment approval.");
    }

    // The reviewed record is retained alongside the administrator-issued
    // approval. This is byte binding, not a substitute for freshness authority.
    internal const int ReviewSize = 120;
    internal static void RequireReview(ReadOnlySpan<byte> approval, ReadOnlySpan<byte> review,
        Guid store, ReadOnlySpan<byte> registration)
    {
        Require(approval, store, registration);
        if (review.Length != ReviewSize || !review[..8].SequenceEqual("VEILREV1"u8) ||
            !review.Slice(8, 48).SequenceEqual(approval.Slice(8, 48)) ||
            review.Slice(56, 32).IndexOfAnyExcept((byte)0) < 0 ||
            review.Slice(88, 32).IndexOfAnyExcept((byte)0) < 0 ||
            !CryptographicOperations.FixedTimeEquals(approval[56..], SHA256.HashData(review)))
            throw new InvalidDataException("Enrollment review does not match approval.");
    }

    // Detached image observation only. Never use this result as a live
    // owner or historical-freshness callback after attachment.
    internal static void RequireDetachedImage(ReadOnlySpan<byte> approval, ReadOnlySpan<byte> review,
        Guid store, ReadOnlySpan<byte> registration, ReadOnlySpan<byte> observedDigest)
    {
        RequireReview(approval, review, store, registration);
        if (observedDigest.Length != 32 ||
            !CryptographicOperations.FixedTimeEquals(review.Slice(56, 32), observedDigest))
            throw new InvalidDataException("Detached image does not match reviewed image.");
    }

    // The claim is a durable tombstone, not an enrollment success receipt.
    // It is never deleted or reset by this subsystem.
    internal static byte[] Claim(ReadOnlySpan<byte> approval)
    {
        if (approval.Length != Size) throw new InvalidDataException("Invalid approval size.");
        byte[] claim = new byte[40];
        "VEILUSE1"u8.CopyTo(claim);
        SHA256.HashData(approval, claim.AsSpan(8));
        return claim;
    }
}
