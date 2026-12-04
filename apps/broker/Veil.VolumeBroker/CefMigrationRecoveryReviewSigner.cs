// SPDX-License-Identifier: MPL-2.0
using System.Security.Cryptography;

namespace Veil.VolumeBroker;

internal sealed record CefMigrationRecoveryReviewSignature(byte[] Decision, byte[] Signature, byte[] PublicKey);

// The caller must authenticate the broker challenge before invoking this
// dormant signer. Approval is explicit and scoped to the immutable request.
// No repair, key provisioning, or automatic approval is provided here.
internal sealed class CefMigrationRecoveryReviewSigner
{
    private int attempted;

    internal CefMigrationRecoveryReviewSignature? Sign(ReadOnlySpan<byte> package, ECDsa signer,
        Func<byte[]> observePin, Func<bool> current, Func<CefMigrationRecoveryReviewRequest, bool> approve,
        CancellationToken cancellation = default, TimeProvider? clock = null)
    {
        if (Interlocked.Exchange(ref attempted, 1) != 0 || package.Length != CefMigrationRecoveryReviewRequest.Size)
            return null;
        try
        {
            clock ??= TimeProvider.System;
            long started = clock.GetTimestamp();
            var reviewed = CefMigrationRecoveryReviewRequest.Parse(package);
            bool Current() => !cancellation.IsCancellationRequested &&
                clock.GetElapsedTime(started) < TimeSpan.FromMinutes(2) &&
                reviewed.Fresh(clock.GetUtcNow()) && current() &&
                !cancellation.IsCancellationRequested && reviewed.Fresh(clock.GetUtcNow());
            if (!Current() || signer.KeySize != 256 ||
                signer.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7") return null;
            byte[] key = signer.ExportSubjectPublicKeyInfo();
            if (key.Length != CefMigrationSignedRecoveryDecision.PublicKeySize) return null;
            byte[] pin = SHA256.HashData(key);
            bool Trusted() => Current() && CryptographicOperations.FixedTimeEquals(pin, observePin()) && Current() &&
                key.AsSpan().SequenceEqual(signer.ExportSubjectPublicKeyInfo());
            if (!Trusted() || !approve(reviewed) || !Trusted()) return null;
            byte[] decision = reviewed.CreateDecision();
            if (!Trusted()) return null;
            byte[] message = CefMigrationSignedRecoveryDecision.SigningMessage(decision);
            byte[] signature = signer.SignData(message, HashAlgorithmName.SHA256,
                DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            // Self-check against the original public key, not a new key
            // supplied after confirmation. The broker must separately verify
            // against fresh protected matched evidence and retained challenge.
            using var verifier = ECDsa.Create();
            verifier.ImportSubjectPublicKeyInfo(key, out int consumed);
            if (consumed != key.Length || signature.Length != CefMigrationSignedRecoveryDecision.SignatureSize ||
                !key.AsSpan().SequenceEqual(verifier.ExportSubjectPublicKeyInfo()) ||
                !verifier.VerifyData(message, signature, HashAlgorithmName.SHA256,
                    DSASignatureFormat.IeeeP1363FixedFieldConcatenation) || !Trusted()) return null;
            return new(decision, signature, key);
        }
        catch (Exception error) when (error is not OutOfMemoryException) { return null; }
    }
}
