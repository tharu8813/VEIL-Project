// SPDX-License-Identifier: MPL-2.0
using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Veil.VolumeBroker;

// Separate signature domain and one-review challenge. A matching signature
// is not an execution permit: installed custody, one-shot consumption and
// another exact observation at the write boundary are still required.
internal static class CefMigrationSignedRecoveryDecision
{
    internal const int Size = 96, ChallengeSize = 32, SignatureSize = 64, PublicKeySize = 91;

    internal static byte[] Create(CefMigrationMatchedRecoveryEvidence reviewed,
        ReadOnlySpan<byte> challenge, DateTimeOffset expires)
    {
        if (challenge.Length != ChallengeSize || challenge.IndexOfAnyExcept((byte)0) < 0)
            throw new InvalidDataException("Invalid recovery challenge.");
        byte[] bytes = new byte[Size];
        "VEILMRD1"u8.CopyTo(bytes);
        reviewed.Store.TryWriteBytes(bytes.AsSpan(8, 16));
        SHA256.HashData(reviewed.CopyRecord(), bytes.AsSpan(24, 32));
        challenge.CopyTo(bytes.AsSpan(56, ChallengeSize));
        BinaryPrimitives.WriteInt64LittleEndian(bytes.AsSpan(88), expires.UtcTicks);
        return bytes;
    }

    internal static byte[] SigningMessage(ReadOnlySpan<byte> decision)
    {
        if (decision.Length != Size || !decision[..8].SequenceEqual("VEILMRD1"u8))
            throw new InvalidDataException("Invalid migration recovery decision domain.");
        ReadOnlySpan<byte> domain = "VEIL-CEF-MIGRATION-RECOVERY-DECISION-SIGNATURE-v1"u8;
        byte[] message = new byte[domain.Length + Size];
        domain.CopyTo(message);
        decision.CopyTo(message.AsSpan(domain.Length));
        return message;
    }

    // All callbacks are trusted, synchronous operation-local observations.
    // The challenge is retained by the broker, not selected by the signer.
    // This verifier cannot itself authenticate an arbitrary parsed record.
    internal static bool Verify(ReadOnlySpan<byte> decision, ReadOnlySpan<byte> signature,
        ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> expectedChallenge,
        CefMigrationMatchedRecoveryEvidence reviewed, Func<CefMigrationMatchedRecoveryEvidence?> observeMatched,
        Func<byte[]> observePin, Func<bool> current, TimeProvider? clock = null)
    {
        if (decision.Length != Size || signature.Length != SignatureSize || publicKey.Length != PublicKeySize ||
            expectedChallenge.Length != ChallengeSize || expectedChallenge.IndexOfAnyExcept((byte)0) < 0)
            return false;
        byte[] owned = decision.ToArray(), signed = signature.ToArray(), key = publicKey.ToArray(),
            challenge = expectedChallenge.ToArray(), evidence = reviewed.CopyRecord();
        clock ??= TimeProvider.System;
        bool Fresh()
        {
            long now = clock.GetUtcNow().UtcTicks;
            long expiry = BinaryPrimitives.ReadInt64LittleEndian(owned.AsSpan(88));
            return expiry > now && expiry <= DateTimeOffset.MaxValue.UtcTicks &&
                expiry - now <= TimeSpan.FromMinutes(2).Ticks;
        }
        try
        {
            if (!current() || !owned.AsSpan(0, 8).SequenceEqual("VEILMRD1"u8) ||
                new Guid(owned.AsSpan(8, 16)) != reviewed.Store ||
                !CryptographicOperations.FixedTimeEquals(owned.AsSpan(24, 32), SHA256.HashData(evidence)) ||
                !CryptographicOperations.FixedTimeEquals(owned.AsSpan(56, 32), challenge) || !Fresh()) return false;
            byte[] pin = observePin().ToArray();
            bool Trusted() => pin.Length == 32 && pin.AsSpan().IndexOfAnyExcept((byte)0) >= 0 &&
                CryptographicOperations.FixedTimeEquals(pin, SHA256.HashData(key)) &&
                CryptographicOperations.FixedTimeEquals(pin, observePin());
            bool Same() => observeMatched() is { } fresh &&
                CryptographicOperations.FixedTimeEquals(evidence, fresh.CopyRecord());
            if (!Trusted() || !current() || !Same() || !current()) return false;
            using var verifier = ECDsa.Create();
            verifier.ImportSubjectPublicKeyInfo(key, out int consumed);
            if (consumed != key.Length || verifier.KeySize != 256 ||
                verifier.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7" ||
                !key.AsSpan().SequenceEqual(verifier.ExportSubjectPublicKeyInfo()) ||
                !verifier.VerifyData(SigningMessage(owned), signed, HashAlgorithmName.SHA256,
                    DSASignatureFormat.IeeeP1363FixedFieldConcatenation)) return false;
            return current() && Trusted() && Same() && current() && Trusted() && Fresh() && current();
        }
        catch (Exception error) when (error is not OutOfMemoryException) { return false; }
    }
}
