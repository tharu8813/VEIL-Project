// SPDX-License-Identifier: MPL-2.0
using System.Security.Cryptography;
using Veil.Shared;

namespace Veil.VolumeBroker;

// Detached signing helper. The independent reviewer supplies an existing
// P-256 key, independently trusted pin and authenticated review material.
// No key generation, key export, file write, IPC or automatic approval.
internal sealed record CefMigrationReviewSignature(byte[] Approval, byte[] Signature, byte[] PublicKey);

internal sealed class CefMigrationReviewSigner
{
    private int attempted;

    internal CefMigrationReviewSignature? Sign(ReadOnlySpan<byte> package, ClientIdentity owner,
        Guid generation, ECDsa signer, Func<byte[]> observePin, Func<bool> current,
        Func<CefMigrationApprovalReview, bool> review, CancellationToken cancellation = default)
    {
        if (Interlocked.Exchange(ref attempted, 1) != 0 ||
            package.Length is < CefMigrationReviewExport.HeaderSize or > CefMigrationReviewExport.MaximumBytes)
            return null;
        byte[] owned = package.ToArray();
        try
        {
            bool Current() => !cancellation.IsCancellationRequested && current() && !cancellation.IsCancellationRequested;
            if (!Current()) return null;
            var material = CefMigrationReviewExport.Read(owned, owner, generation, DateTimeOffset.UtcNow);
            byte[] key = signer.ExportSubjectPublicKeyInfo();
            byte[] pin = SHA256.HashData(key);
            bool Trusted() => Current() && CryptographicOperations.FixedTimeEquals(pin, observePin()) && Current();
            if (signer.KeySize != 256 || signer.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7" ||
                key.Length != CefMigrationSignedReview.PublicKeySize || !Trusted() ||
                !review(material.Review) || !Trusted()) return null;
            // Recheck exact expiry and candidate before any signing call.
            var verified = CefMigrationReviewExport.Read(owned, owner, generation, DateTimeOffset.UtcNow);
            byte[] record = verified.Approval.CopyRecord();
            if (!Trusted()) return null;
            byte[] signature = signer.SignData(CefMigrationSignedReview.SigningMessage(record),
                HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            var signed = new CefMigrationSignedReview(record, signature, key, observePin);
            _ = signed.Require(verified.Request, owner, generation);
            return Trusted() ? new(record, signature, key) : null;
        }
        catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or
            InvalidOperationException or ArgumentException or CryptographicException or OperationCanceledException or
            System.ComponentModel.Win32Exception or System.Security.SecurityException)
        { return null; }
        finally { CryptographicOperations.ZeroMemory(owned); }
    }
}
