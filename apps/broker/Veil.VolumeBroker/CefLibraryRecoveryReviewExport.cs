// SPDX-License-Identifier: MPL-2.0
using System.Security.Cryptography;

namespace Veil.VolumeBroker;

// Detached review evidence, NOT an approval or an attestation of the
// origin of the bytes. Deliver over an independently authenticated channel.
// No payload, key, root blob, registration bytes or paths in this record.
internal sealed class CefLibraryRecoveryReviewExport
{
    internal const int Size = 89;
    private readonly byte[] record;

    private CefLibraryRecoveryReviewExport(byte[] record) => this.record = record;

    internal static CefLibraryRecoveryReviewExport Create(CefLibraryRecoveryEvidence evidence,
        ReadOnlySpan<byte> registration)
    {
        ArgumentNullException.ThrowIfNull(evidence);
        if (registration.Length is <= 0 or > 16384)
            throw new InvalidDataException("Invalid recovery export registration.");
        byte[] bytes = new byte[Size];
        "VEILREX1"u8.CopyTo(bytes);
        if (!evidence.Store.TryWriteBytes(bytes.AsSpan(8, 16)))
            throw new InvalidDataException("Invalid export store.");
        bytes[24] = evidence.Disposition switch
        {
            CefLibraryRecoveryDisposition.Clean => 0,
            CefLibraryRecoveryDisposition.ArmedUnchanged => 1,
            CefLibraryRecoveryDisposition.ArmedStage => 2,
            CefLibraryRecoveryDisposition.ArmedPublished => 3,
            CefLibraryRecoveryDisposition.ArmedAnchored => 4,
            _ => throw new InvalidDataException("Invalid export disposition.")
        };
        byte[] fingerprint = evidence.CopyFingerprint();
        if (fingerprint.Length != 32) throw new InvalidDataException("Invalid export fingerprint.");
        SHA256.HashData(registration, bytes.AsSpan(25, 32));
        fingerprint.CopyTo(bytes, 57);
        return Parse(bytes);
    }

    internal static CefLibraryRecoveryReviewExport Parse(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != Size || !bytes[..8].SequenceEqual("VEILREX1"u8) ||
            new Guid(bytes.Slice(8, 16)) == Guid.Empty || bytes[24] > 4 ||
            bytes.Slice(25, 32).IndexOfAnyExcept((byte)0) < 0 ||
            bytes.Slice(57, 32).IndexOfAnyExcept((byte)0) < 0)
            throw new InvalidDataException("Invalid detached review evidence.");
        return new(bytes.ToArray());
    }

    internal byte[] CopyRecord() => record.ToArray();
    internal Guid Store => new(record.AsSpan(8, 16));
    internal bool EligibleForReview => record[24] == 4;

    // The independent reviewer supplies a digest of their separate review
    // record. The unsigned export alone can never be used as an approval.
    internal byte[] BuildUnsignedApproval(ReadOnlySpan<byte> independentReviewDigest)
    {
        if (!EligibleForReview || independentReviewDigest.Length != 32 ||
            independentReviewDigest.IndexOfAnyExcept((byte)0) < 0)
            throw new InvalidDataException("Independent anchored review required.");
        byte[] approval = new byte[CefLibraryRecoveryApproval.Size];
        "VEILREC1"u8.CopyTo(approval);
        record.AsSpan(8, 16).CopyTo(approval.AsSpan(8, 16));
        record.AsSpan(25, 32).CopyTo(approval.AsSpan(24, 32));
        record.AsSpan(57, 32).CopyTo(approval.AsSpan(56, 32));
        independentReviewDigest.CopyTo(approval.AsSpan(88, 32));
        return approval;
    }
}
