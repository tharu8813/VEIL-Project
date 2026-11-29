// SPDX-License-Identifier: MPL-2.0
using System.Security.Cryptography;

namespace Veil.VolumeBroker;

// A dedicated recovery review trust key, not a key supplied by the request.
// Caller must independently authenticate its exact SPKI digest and custody.
// No installed trust provider, issuer, key generation or repair caller yet.
internal static class CefLibrarySignedRecoveryReview
{
    internal const int SignatureSize = 64;
    internal const int PublicKeySize = 91;

    internal static byte[] SigningMessage(ReadOnlySpan<byte> approval)
    {
        if (approval.Length != CefLibraryRecoveryApproval.Size)
            throw new InvalidDataException("Invalid recovery approval size.");
        ReadOnlySpan<byte> domain = "VEIL-CEF-RECOVERY-REVIEW-SIGNATURE-v1"u8;
        byte[] message = new byte[domain.Length + approval.Length];
        domain.CopyTo(message);
        approval.CopyTo(message.AsSpan(domain.Length));
        return message;
    }

    internal static void Require(ReadOnlySpan<byte> approval, ReadOnlySpan<byte> signature,
        ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> independentlyTrustedKeyDigest,
        ReadOnlySpan<byte> registration, CefLibraryRecoveryEvidence evidence)
    {
        CefLibraryRecoveryApproval.Require(approval, registration, evidence);
        if (signature.Length != SignatureSize || publicKey.Length != PublicKeySize ||
            independentlyTrustedKeyDigest.Length != 32 ||
            !CryptographicOperations.FixedTimeEquals(SHA256.HashData(publicKey), independentlyTrustedKeyDigest))
            throw new UnauthorizedAccessException("Recovery reviewer trust mismatch.");
        using var verifier = ECDsa.Create();
        verifier.ImportSubjectPublicKeyInfo(publicKey, out int consumed);
        var parameters = verifier.ExportParameters(false);
        if (consumed != publicKey.Length || parameters.Curve.Oid.Value != "1.2.840.10045.3.1.7" ||
            verifier.KeySize != 256 || !publicKey.SequenceEqual(verifier.ExportSubjectPublicKeyInfo()) ||
            !verifier.VerifyData(SigningMessage(approval), signature, HashAlgorithmName.SHA256,
                DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
            throw new UnauthorizedAccessException("Recovery review signature refused.");
    }
}

// Claim slot is keyed by STORE + EVIDENCE, not by signature, approval digest
// or review ID. Re-signing or changing the reviewer cannot reset consumption.
internal static class CefLibraryRecoveryClaimRecord
{
    internal const int Size = 120;

    internal static string Slot(CefLibraryRecoveryEvidence evidence)
    {
        if (evidence.Store == Guid.Empty || evidence.Disposition != CefLibraryRecoveryDisposition.ArmedAnchored ||
            evidence.CopyFingerprint().Length != 32)
            throw new InvalidDataException("Invalid recovery claim identity.");
        return evidence.Store.ToString("N") + "-" + Convert.ToHexString(evidence.CopyFingerprint()).ToLowerInvariant();
    }

    internal static byte[] Create(CefLibraryRecoveryEvidence evidence, ReadOnlySpan<byte> approval,
        ReadOnlySpan<byte> reviewerDigest)
    {
        _ = Slot(evidence);
        if (approval.Length != CefLibraryRecoveryApproval.Size || reviewerDigest.Length != 32)
            throw new InvalidDataException("Invalid recovery claim binding.");
        byte[] bytes = new byte[Size];
        "VEILRCU1"u8.CopyTo(bytes);
        if (!evidence.Store.TryWriteBytes(bytes.AsSpan(8, 16)))
            throw new InvalidOperationException("Invalid recovery claim store.");
        evidence.CopyFingerprint().CopyTo(bytes, 24);
        SHA256.HashData(approval, bytes.AsSpan(56, 32));
        reviewerDigest.CopyTo(bytes.AsSpan(88, 32));
        return bytes;
    }
}

// Caller owns retained evidence, independent trust, approval custody and
// cross-process exclusion for the whole attempt. A create attempt MUST
// never overwrite, delete, reset or reuse a slot, even if empty or partial.
// True requires flush and independent exact readback. No repair API.
internal interface ICefLibraryRecoveryClaimStorage
{
    bool Exists(string slot);
    bool CreateNewFlushed(string slot, ReadOnlySpan<byte> claim);
    byte[]? ReadRecord(string slot);
}

internal enum CefLibraryRecoveryClaimResult { Refused, Claimed, RecoveryRequired }

internal sealed class CefLibraryRecoveryClaimTransaction
{
    private int attempted;

    internal CefLibraryRecoveryClaimResult Claim(ReadOnlySpan<byte> approval, ReadOnlySpan<byte> signature,
        ReadOnlySpan<byte> reviewer, ReadOnlySpan<byte> trustedReviewerDigest, ReadOnlySpan<byte> registration,
        CefLibraryRecoveryEvidence reviewed, Func<CefLibraryRecoveryEvidence?> observe,
        ICefLibraryRecoveryClaimStorage storage, Func<bool> current)
    {
        ArgumentNullException.ThrowIfNull(reviewed);
        ArgumentNullException.ThrowIfNull(observe);
        ArgumentNullException.ThrowIfNull(storage);
        ArgumentNullException.ThrowIfNull(current);
        if (Interlocked.Exchange(ref attempted, 1) != 0)
            return CefLibraryRecoveryClaimResult.Refused;

        if (approval.Length != CefLibraryRecoveryApproval.Size ||
            signature.Length != CefLibrarySignedRecoveryReview.SignatureSize ||
            reviewer.Length != CefLibrarySignedRecoveryReview.PublicKeySize ||
            trustedReviewerDigest.Length != 32 || registration.Length is <= 0 or > 16384)
            return CefLibraryRecoveryClaimResult.Refused;

        // Own detached bytes; authority callbacks cannot swap the signed
        // approval or trust digest midway through verification.
        byte[] approved = approval.ToArray(), signed = signature.ToArray(), key = reviewer.ToArray(),
            trusted = trustedReviewerDigest.ToArray(), registered = registration.ToArray();
        bool mutationAttempted = false;
        bool Same(CefLibraryRecoveryEvidence? observed) => observed is not null &&
            observed.Store == reviewed.Store && observed.Disposition == reviewed.Disposition &&
            CryptographicOperations.FixedTimeEquals(observed.CopyFingerprint(), reviewed.CopyFingerprint());
        try
        {
            if (!current()) return CefLibraryRecoveryClaimResult.Refused;
            CefLibrarySignedRecoveryReview.Require(approved, signed, key, trusted, registered, reviewed);
            string slot = CefLibraryRecoveryClaimRecord.Slot(reviewed);
            byte[] claim = CefLibraryRecoveryClaimRecord.Create(reviewed, approved, trusted);
            if (storage.Exists(slot)) return CefLibraryRecoveryClaimResult.RecoveryRequired;
            if (!Same(observe()) || !current()) return CefLibraryRecoveryClaimResult.Refused;
            if (storage.Exists(slot)) return CefLibraryRecoveryClaimResult.RecoveryRequired;
            if (!current()) return CefLibraryRecoveryClaimResult.Refused;
            mutationAttempted = true;
            if (!storage.CreateNewFlushed(slot, claim) ||
                !claim.AsSpan().SequenceEqual(storage.ReadRecord(slot)) ||
                !current() || !Same(observe()) || !current() ||
                !claim.AsSpan().SequenceEqual(storage.ReadRecord(slot)))
                return CefLibraryRecoveryClaimResult.RecoveryRequired;
            // Only a claim receipt, not permission to mutate the journal.
            return CefLibraryRecoveryClaimResult.Claimed;
        }
        catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or
            InvalidOperationException or System.Security.SecurityException or System.ComponentModel.Win32Exception or
            CryptographicException or ArgumentException or OperationCanceledException)
        {
            return mutationAttempted ? CefLibraryRecoveryClaimResult.RecoveryRequired : CefLibraryRecoveryClaimResult.Refused;
        }
    }
}
