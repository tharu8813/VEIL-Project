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
