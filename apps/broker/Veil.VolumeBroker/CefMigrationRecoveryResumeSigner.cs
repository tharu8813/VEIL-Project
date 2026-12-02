// SPDX-License-Identifier: MPL-2.0
using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Veil.VolumeBroker;

// Detached review package. Only an authenticated broker channel can establish
// origin; neither a valid historical signature nor parsing proves current
// installed evidence. The broker independently checks fresh custody.
internal sealed class CefMigrationRecoveryResumeReview
{
    internal const int Size = 8 + CefMigrationRecoveryResumeSession.Size + CefMigrationRecoveryConsumedRecord.Size;
    private readonly byte[] record;
    private CefMigrationRecoveryResumeReview(byte[] record) => this.record = record;

    internal byte[] CopyRecord() => record.ToArray();
    internal byte[] CopyRequest() => record.AsSpan(8, CefMigrationRecoveryResumeSession.Size).ToArray();
    internal CefMigrationRecoveryConsumedRecord Proof =>
        CefMigrationRecoveryConsumedRecord.Parse(record.AsSpan(8 + CefMigrationRecoveryResumeSession.Size));
    internal Guid Store => new(record.AsSpan(16, 16));
    internal Guid Generation => new(record.AsSpan(32, 16));
    internal DateTimeOffset Expires => new(BinaryPrimitives.ReadInt64LittleEndian(record.AsSpan(112, 8)), TimeSpan.Zero);
    internal bool Fresh(DateTimeOffset now) => Expires > now && Expires - now <= TimeSpan.FromMinutes(2);

    internal static CefMigrationRecoveryResumeReview Create(ReadOnlySpan<byte> request, CefMigrationRecoveryConsumedRecord proof)
    {
        if (request.Length != CefMigrationRecoveryResumeSession.Size)
            throw new InvalidDataException("Invalid resumption challenge size.");
        byte[] bytes = new byte[Size];
        "VEILMRP1"u8.CopyTo(bytes);
        request.CopyTo(bytes.AsSpan(8));
        proof.CopyRecord().CopyTo(bytes, 8 + CefMigrationRecoveryResumeSession.Size);
        return Parse(bytes);
    }

    internal static CefMigrationRecoveryResumeReview Parse(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != Size) throw new InvalidDataException("Invalid resumption package size.");
        byte[] owned = bytes.ToArray();
        if (!owned.AsSpan(0, 8).SequenceEqual("VEILMRP1"u8) ||
            !owned.AsSpan(8, 8).SequenceEqual("VEILMRS1"u8) ||
            new Guid(owned.AsSpan(16, 16)) == Guid.Empty || new Guid(owned.AsSpan(32, 16)) == Guid.Empty ||
            owned.AsSpan(80, 32).IndexOfAnyExcept((byte)0) < 0)
            throw new InvalidDataException("Invalid resumption package domain or challenge.");
        long expiry = BinaryPrimitives.ReadInt64LittleEndian(owned.AsSpan(112, 8));
        if (expiry <= 0 || expiry > DateTimeOffset.MaxValue.UtcTicks)
            throw new InvalidDataException("Invalid resumption expiry.");
        var result = new CefMigrationRecoveryResumeReview(owned);
        var proof = result.Proof;
        if (proof.Request.Store != result.Store ||
            !CryptographicOperations.FixedTimeEquals(owned.AsSpan(48, 32), SHA256.HashData(proof.CopyRecord())))
            throw new InvalidDataException("Resumption package proof mismatch.");
        return result;
    }
}

internal sealed record CefMigrationRecoveryResumeSignature(byte[] Request, byte[] Signature, byte[] PublicKey);

// Explicitly approve the exact historical proof and new challenge. This
// signer cannot observe the installed journal and never claims to do so.
internal sealed class CefMigrationRecoveryResumeSigner
{
    private int attempted;

    internal CefMigrationRecoveryResumeSignature? Sign(ReadOnlySpan<byte> package, Guid expectedStore,
        Guid expectedGeneration, ECDsa signer, Func<byte[]> observePin, Func<bool> current,
        Func<CefMigrationRecoveryResumeReview, bool> approve, CancellationToken cancellation = default,
        TimeProvider? clock = null)
    {
        if (Interlocked.Exchange(ref attempted, 1) != 0 || package.Length != CefMigrationRecoveryResumeReview.Size)
            return null;
        try
        {
            clock ??= TimeProvider.System;
            long started = clock.GetTimestamp();
            var reviewed = CefMigrationRecoveryResumeReview.Parse(package);
            bool Current() => !cancellation.IsCancellationRequested && reviewed.Store == expectedStore &&
                reviewed.Generation == expectedGeneration && reviewed.Fresh(clock.GetUtcNow()) &&
                clock.GetElapsedTime(started) < TimeSpan.FromMinutes(2) && current() &&
                !cancellation.IsCancellationRequested && reviewed.Fresh(clock.GetUtcNow());
            if (!Current() || signer.KeySize != 256 ||
                signer.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7") return null;
            byte[] key = signer.ExportSubjectPublicKeyInfo(), pin = SHA256.HashData(key);
            bool Trusted() => Current() && CryptographicOperations.FixedTimeEquals(pin, observePin()) && Current() &&
                key.AsSpan().SequenceEqual(signer.ExportSubjectPublicKeyInfo());
            if (key.Length != CefMigrationSignedRecoveryDecision.PublicKeySize || !Trusted()) return null;
            var proof = reviewed.Proof;
            using var verifier = ECDsa.Create();
            verifier.ImportSubjectPublicKeyInfo(key, out int consumed);
            if (consumed != key.Length || !key.AsSpan().SequenceEqual(verifier.ExportSubjectPublicKeyInfo()) ||
                !CryptographicOperations.FixedTimeEquals(key, proof.CopyPublicKey()) ||
                !verifier.VerifyData(CefMigrationSignedRecoveryDecision.SigningMessage(proof.CopyDecision()),
                    proof.CopySignature(), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation) ||
                !Trusted() || !approve(reviewed) || !Trusted()) return null;
            byte[] request = reviewed.CopyRequest();
            byte[] message = CefMigrationRecoveryResumeSession.SigningMessage(request);
            if (!Trusted()) return null;
            byte[] signature = signer.SignData(message, HashAlgorithmName.SHA256,
                DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            if (signature.Length != CefMigrationSignedRecoveryDecision.SignatureSize ||
                !verifier.VerifyData(message, signature, HashAlgorithmName.SHA256,
                    DSASignatureFormat.IeeeP1363FixedFieldConcatenation) || !Trusted()) return null;
            return new(request, signature, key);
        }
        catch (Exception error) when (error is not OutOfMemoryException) { return null; }
    }
}

// Detached completion reviewer: authenticate both historical signatures,
// inspect the owned exact plan and require explicit independent consent.
internal sealed class CefMigrationCompletionSigner
{
    private int attempted;

    internal CefMigrationRecoveryResumeSignature? Sign(ReadOnlySpan<byte> package, Guid expectedStore,
        Guid expectedGeneration, ECDsa signer, Func<byte[]> observePin, Func<bool> current,
        Func<CefMigrationCompletionReview, bool> approve, CancellationToken cancellation = default,
        TimeProvider? clock = null)
    {
        if (Interlocked.Exchange(ref attempted, 1) != 0 || package.Length != CefMigrationCompletionReview.Size)
            return null;
        try
        {
            clock ??= TimeProvider.System;
            long started = clock.GetTimestamp();
            var reviewed = CefMigrationCompletionReview.Parse(package);
            bool Current() => !cancellation.IsCancellationRequested && reviewed.Store == expectedStore &&
                reviewed.Generation == expectedGeneration && reviewed.Fresh(clock.GetUtcNow()) &&
                clock.GetElapsedTime(started) < TimeSpan.FromMinutes(2) && current() &&
                !cancellation.IsCancellationRequested && reviewed.Fresh(clock.GetUtcNow());
            if (!Current() || signer.KeySize != 256 ||
                signer.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7") return null;
            byte[] key = signer.ExportSubjectPublicKeyInfo(), pin = SHA256.HashData(key);
            bool Trusted() => Current() && CryptographicOperations.FixedTimeEquals(pin, observePin()) && Current() &&
                key.AsSpan().SequenceEqual(signer.ExportSubjectPublicKeyInfo());
            if (key.Length != CefMigrationSignedRecoveryDecision.PublicKeySize || !Trusted()) return null;
            var intent = reviewed.Intent;
            var proof = intent.Review.Proof;
            using var verifier = ECDsa.Create();
            verifier.ImportSubjectPublicKeyInfo(key, out int consumed);
            if (consumed != key.Length || !key.AsSpan().SequenceEqual(verifier.ExportSubjectPublicKeyInfo()) ||
                !CryptographicOperations.FixedTimeEquals(key, proof.CopyPublicKey()) ||
                !CryptographicOperations.FixedTimeEquals(key, intent.CopyPublicKey()) ||
                !verifier.VerifyData(CefMigrationSignedRecoveryDecision.SigningMessage(proof.CopyDecision()),
                    proof.CopySignature(), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation) ||
                !verifier.VerifyData(CefMigrationRecoveryResumeSession.SigningMessage(intent.Review.CopyRequest()),
                    intent.CopySignature(), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation) ||
                !Trusted() || !approve(reviewed) || !Trusted()) return null;
            byte[] request = reviewed.CopyRequest();
            byte[] message = CefMigrationCompletionAuthorization.SigningMessage(request);
            if (!Trusted()) return null;
            byte[] signature = signer.SignData(message, HashAlgorithmName.SHA256,
                DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            if (signature.Length != CefMigrationSignedRecoveryDecision.SignatureSize ||
                !verifier.VerifyData(message, signature, HashAlgorithmName.SHA256,
                    DSASignatureFormat.IeeeP1363FixedFieldConcatenation) || !Trusted()) return null;
            return new(request, signature, key);
        }
        catch (Exception error) when (error is not OutOfMemoryException) { return null; }
    }
}

// Retain the exact locally signed review, not an execution record supplied
// by a response or file. This context is diagnostic only. It cannot prove
// execution, renew approval, or authenticate a response by itself.
internal sealed class CefMigrationCompletionClientContext
{
    private readonly CefMigrationCompletionExecutionRecord expected;
    private readonly byte[] pin;
    private int queried;
    private CefMigrationCompletionClientContext(CefMigrationCompletionExecutionRecord expected, byte[] pin)
    {
        this.expected = expected;
        this.pin = pin;
    }

    internal static CefMigrationCompletionClientContext? Capture(ReadOnlySpan<byte> package,
        Guid expectedStore, Guid expectedGeneration, CefMigrationRecoveryResumeSignature signed,
        Func<byte[]> observePin, Func<bool> current, CancellationToken cancellation = default,
        TimeProvider? clock = null)
    {
        try
        {
            if (package.Length != CefMigrationCompletionReview.Size ||
                signed.Request.Length != CefMigrationCompletionAuthorization.Size ||
                signed.Signature.Length != CefMigrationSignedRecoveryDecision.SignatureSize ||
                signed.PublicKey.Length != CefMigrationSignedRecoveryDecision.PublicKeySize) return null;
            var review = CefMigrationCompletionReview.Parse(package);
            byte[] request = signed.Request.ToArray(), signature = signed.Signature.ToArray(), key = signed.PublicKey.ToArray();
            byte[] pin = SHA256.HashData(key);
            clock ??= TimeProvider.System;
            bool Current() => !cancellation.IsCancellationRequested && current() &&
                review.Fresh(clock.GetUtcNow()) && CryptographicOperations.FixedTimeEquals(pin, observePin()) &&
                current() && !cancellation.IsCancellationRequested;
            if (review.Store != expectedStore || review.Generation != expectedGeneration ||
                !CryptographicOperations.FixedTimeEquals(review.CopyRequest(), request) || !Current()) return null;
            var marker = CefMigrationCompletionExecutionRecord.Create(review.CopyRecord(), signature, key);
            using var verifier = ECDsa.Create();
            verifier.ImportSubjectPublicKeyInfo(key, out int consumed);
            if (consumed != key.Length || verifier.KeySize != 256 ||
                verifier.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7" ||
                !key.AsSpan().SequenceEqual(verifier.ExportSubjectPublicKeyInfo()) ||
                !verifier.VerifyData(CefMigrationCompletionAuthorization.SigningMessage(request), signature,
                    HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation) || !Current()) return null;
            return new(marker, pin);
        }
        catch (Exception error) when (error is not OutOfMemoryException) { return null; }
    }

    // Copies for a separately authenticated, not-yet-wired signed handoff.
    internal CefMigrationRecoveryResumeSignature CopySigned() =>
        new(expected.Review.CopyRequest(), expected.CopySignature(), expected.CopyPublicKey());

    // Freshness was required at capture, not at diagnosis after execution.
    // Never retry even after cancellation or missing response. The callback
    // must be the authenticated broker exchange, not an arbitrary file read.
    internal async Task<CefMigrationCompletionResultReport?> QueryOnceAsync(
        Func<CefMigrationCompletionExecutionRecord, CancellationToken, Task<CefMigrationCompletionResultReport?>> exchange,
        Func<byte[]> observePin, Func<bool> current, CancellationToken cancellation)
    {
        if (Interlocked.Exchange(ref queried, 1) != 0) return null;
        try
        {
            bool Current() => !cancellation.IsCancellationRequested && current() &&
                CryptographicOperations.FixedTimeEquals(pin, observePin()) &&
                current() && !cancellation.IsCancellationRequested;
            if (!Current()) return null;
            var report = await exchange(expected, cancellation).ConfigureAwait(false);
            return report is not null && Current() ? report : null;
        }
        catch (Exception error) when (error is not OutOfMemoryException) { return null; }
    }
}
