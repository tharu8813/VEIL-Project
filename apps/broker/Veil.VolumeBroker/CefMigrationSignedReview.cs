// SPDX-License-Identifier: MPL-2.0
using System.IO;
using System.Buffers.Binary;
using System.Security.Cryptography;
using Veil.Shared;

namespace Veil.VolumeBroker;

// A migration-only signature on the exact approval record, including the
// independent approval ID, owner/unlock digest, candidate digest and expiry.
// The key digest must come from a separate protected trust lease.
internal sealed class CefMigrationSignedReview
{
    internal const int SignatureSize = 64;
    internal const int PublicKeySize = 91;
    private readonly byte[] record, signature, publicKey, pin;
    private readonly Func<byte[]> observePin;

    internal CefMigrationSignedReview(ReadOnlySpan<byte> record, ReadOnlySpan<byte> signature,
        ReadOnlySpan<byte> publicKey, Func<byte[]> observePin)
    {
        if (record.Length != CefMigrationApproval.Size || signature.Length != SignatureSize ||
            publicKey.Length != PublicKeySize)
            throw new InvalidDataException("Invalid signed migration review size.");
        this.record = record.ToArray();
        this.signature = signature.ToArray();
        this.publicKey = publicKey.ToArray();
        this.observePin = observePin;
        byte[] observed = observePin();
        if (observed.Length != 32 || observed.All(b => b == 0))
            throw new UnauthorizedAccessException("Migration reviewer trust unavailable.");
        pin = observed.ToArray();
    }

    internal static byte[] SigningMessage(ReadOnlySpan<byte> approval)
    {
        if (approval.Length != CefMigrationApproval.Size)
            throw new InvalidDataException("Invalid migration approval size.");
        ReadOnlySpan<byte> domain = "VEIL-CEF-MIGRATION-REVIEW-SIGNATURE-v1"u8;
        byte[] message = new byte[domain.Length + approval.Length];
        domain.CopyTo(message);
        approval.CopyTo(message.AsSpan(domain.Length));
        return message;
    }

    private void RequirePin()
    {
        if (!CryptographicOperations.FixedTimeEquals(pin, observePin()) ||
            !CryptographicOperations.FixedTimeEquals(pin, SHA256.HashData(publicKey)))
            throw new UnauthorizedAccessException("Migration reviewer trust changed.");
    }

    internal CefMigrationApproval Require(CefMigrationWireRequest request, ClientIdentity owner, Guid generation)
    {
        RequirePin();
        var approval = CefMigrationApproval.Parse(record);
        var now = DateTimeOffset.UtcNow;
        long expiry = BinaryPrimitives.ReadInt64LittleEndian(record.AsSpan(88, 8));
        if (!approval.Matches(request, owner, generation, now) ||
            expiry - now.UtcTicks > TimeSpan.FromMinutes(2).Ticks)
            throw new UnauthorizedAccessException("Signed migration review does not match the current request.");
        using var verifier = ECDsa.Create();
        verifier.ImportSubjectPublicKeyInfo(publicKey, out int consumed);
        if (consumed != publicKey.Length || verifier.KeySize != 256 ||
            verifier.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7" ||
            !publicKey.AsSpan().SequenceEqual(verifier.ExportSubjectPublicKeyInfo()) ||
            !verifier.VerifyData(SigningMessage(record), signature, HashAlgorithmName.SHA256,
                DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
            throw new UnauthorizedAccessException("Migration reviewer signature refused.");
        RequirePin();
        if (!approval.Matches(request, owner, generation, DateTimeOffset.UtcNow))
            throw new UnauthorizedAccessException("Signed migration review expired.");
        return approval;
    }
}
