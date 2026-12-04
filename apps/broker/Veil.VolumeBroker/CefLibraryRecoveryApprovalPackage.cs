// SPDX-License-Identifier: MPL-2.0
using System.Security.Cryptography;

namespace Veil.VolumeBroker;

// A fixed detached approval package. No private keys, trust pin, paths,
// executable instructions, or mutable metadata can travel in this format.
internal sealed class CefLibraryRecoveryApprovalPackage
{
    internal const int Size = 8 + CefLibraryRecoveryApproval.Size +
        CefLibrarySignedRecoveryReview.SignatureSize + CefLibrarySignedRecoveryReview.PublicKeySize;
    private readonly byte[] bytes;

    private CefLibraryRecoveryApprovalPackage(byte[] bytes) => this.bytes = bytes;

    internal static CefLibraryRecoveryApprovalPackage Parse(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != Size || !bytes[..8].SequenceEqual("VEILRPK1"u8))
            throw new InvalidDataException("Invalid recovery approval package.");
        return new(bytes.ToArray());
    }

    internal byte[] CopyRecord() => bytes.ToArray();
    internal byte[] CopyApproval() => bytes.AsSpan(8, CefLibraryRecoveryApproval.Size).ToArray();
    internal byte[] CopySignature() => bytes.AsSpan(8 + CefLibraryRecoveryApproval.Size,
        CefLibrarySignedRecoveryReview.SignatureSize).ToArray();
    internal byte[] CopyPublicKey() => bytes.AsSpan(8 + CefLibraryRecoveryApproval.Size +
        CefLibrarySignedRecoveryReview.SignatureSize, CefLibrarySignedRecoveryReview.PublicKeySize).ToArray();

    // The reviewer signs the exact domain-separated approval, outside the
    // service. Review digest must bind a separately retained review record.
    internal static byte[] ReviewRecord(CefLibraryRecoveryEvidence evidence, ReadOnlySpan<byte> registration,
        ReadOnlySpan<byte> reviewDigest)
    {
        ArgumentNullException.ThrowIfNull(evidence);
        if (registration.Length is <= 0 or > 16384 || reviewDigest.Length != 32)
            throw new InvalidDataException("Invalid recovery review context.");
        _ = CefLibraryRecoveryClaimRecord.Slot(evidence);
        byte[] approval = new byte[CefLibraryRecoveryApproval.Size];
        "VEILREC1"u8.CopyTo(approval);
        if (!evidence.Store.TryWriteBytes(approval.AsSpan(8, 16)))
            throw new InvalidOperationException("Cannot encode review identity.");
        SHA256.HashData(registration, approval.AsSpan(24, 32));
        evidence.CopyFingerprint().CopyTo(approval, 56);
        reviewDigest.CopyTo(approval.AsSpan(88, 32));
        CefLibraryRecoveryApproval.Require(approval, registration, evidence);
        return approval;
    }

    internal static CefLibraryRecoveryApprovalPackage Assemble(ReadOnlySpan<byte> approval,
        ReadOnlySpan<byte> signature, ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> trustedPin,
        ReadOnlySpan<byte> registration, CefLibraryRecoveryEvidence evidence)
    {
        if (approval.Length != CefLibraryRecoveryApproval.Size ||
            signature.Length != CefLibrarySignedRecoveryReview.SignatureSize ||
            publicKey.Length != CefLibrarySignedRecoveryReview.PublicKeySize)
            throw new InvalidDataException("Invalid detached recovery inputs.");
        byte[] record = new byte[Size];
        "VEILRPK1"u8.CopyTo(record);
        approval.CopyTo(record.AsSpan(8));
        signature.CopyTo(record.AsSpan(8 + CefLibraryRecoveryApproval.Size));
        publicKey.CopyTo(record.AsSpan(8 + CefLibraryRecoveryApproval.Size + CefLibrarySignedRecoveryReview.SignatureSize));
        var package = Parse(record);
        package.Require(trustedPin, registration, evidence);
        return package;
    }

    internal void Require(ReadOnlySpan<byte> trustedPin, ReadOnlySpan<byte> registration,
        CefLibraryRecoveryEvidence evidence) =>
        CefLibrarySignedRecoveryReview.Require(CopyApproval(), CopySignature(), CopyPublicKey(),
            trustedPin, registration, evidence);
}

// Continuous package/trust custody belongs to the caller. The adapter
// exposes no issuance or repair authority; Claim is still one-shot.
internal interface ICefLibraryRecoveryApprovalPackageSource
{
    byte[] ReadPackage();
    byte[] ReadTrustedDigest();
}

internal sealed class CefLibraryPackagedRecoveryClaim
{
    private int attempted;

    internal CefLibraryRecoveryClaimResult Claim(ICefLibraryRecoveryApprovalPackageSource source,
        ReadOnlySpan<byte> registration, CefLibraryRecoveryEvidence reviewed,
        Func<CefLibraryRecoveryEvidence?> observe, ICefLibraryRecoveryClaimStorage storage, Func<bool> current)
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentNullException.ThrowIfNull(reviewed);
        ArgumentNullException.ThrowIfNull(observe);
        ArgumentNullException.ThrowIfNull(storage);
        ArgumentNullException.ThrowIfNull(current);
        if (Interlocked.Exchange(ref attempted, 1) != 0 ||
            registration.Length is <= 0 or > 16384)
            return CefLibraryRecoveryClaimResult.Refused;
        try
        {
            if (!current()) return CefLibraryRecoveryClaimResult.Refused;
            byte[] registered = registration.ToArray();
            var package = CefLibraryRecoveryApprovalPackage.Parse(source.ReadPackage());
            byte[] expected = package.CopyRecord(), pin = source.ReadTrustedDigest().ToArray();
            package.Require(pin, registered, reviewed);
            bool Current()
            {
                if (!current()) return false;
                return CryptographicOperations.FixedTimeEquals(expected, source.ReadPackage()) &&
                    CryptographicOperations.FixedTimeEquals(pin, source.ReadTrustedDigest()) && current();
            }
            return new CefLibraryRecoveryClaimTransaction().Claim(package.CopyApproval(),
                package.CopySignature(), package.CopyPublicKey(), pin, registered,
                reviewed, observe, storage, Current);
        }
        catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or
            InvalidOperationException or System.Security.SecurityException or System.ComponentModel.Win32Exception or
            CryptographicException or ArgumentException or OperationCanceledException)
        {
            return CefLibraryRecoveryClaimResult.Refused;
        }
    }
}
