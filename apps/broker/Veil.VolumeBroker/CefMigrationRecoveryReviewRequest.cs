// SPDX-License-Identifier: MPL-2.0
using System.Buffers.Binary;

namespace Veil.VolumeBroker;

// Detached broker challenge and exact matched review bytes. The future
// authenticated channel must bind this request to its retained broker session.
// Parsing alone is not attestation or authorization to recover.
internal sealed class CefMigrationRecoveryReviewRequest
{
    internal const int Size = 8 + CefMigrationMatchedRecoveryEvidence.Size +
        CefMigrationSignedRecoveryDecision.ChallengeSize + 8;
    private const int ChallengeOffset = 8 + CefMigrationMatchedRecoveryEvidence.Size;
    private const int ExpiryOffset = ChallengeOffset + CefMigrationSignedRecoveryDecision.ChallengeSize;
    private readonly byte[] record;

    private CefMigrationRecoveryReviewRequest(byte[] record) => this.record = record;
    internal CefMigrationMatchedRecoveryEvidence Evidence =>
        CefMigrationMatchedRecoveryEvidence.Parse(record.AsSpan(8, CefMigrationMatchedRecoveryEvidence.Size));
    internal Guid Store => Evidence.Store;
    internal DateTimeOffset Expires => new(BinaryPrimitives.ReadInt64LittleEndian(record.AsSpan(ExpiryOffset)), TimeSpan.Zero);
    internal byte[] CopyChallenge() => record.AsSpan(ChallengeOffset, CefMigrationSignedRecoveryDecision.ChallengeSize).ToArray();
    internal byte[] CopyRecord() => record.ToArray();

    internal static CefMigrationRecoveryReviewRequest Create(CefMigrationMatchedRecoveryEvidence evidence,
        ReadOnlySpan<byte> challenge, DateTimeOffset expires)
    {
        if (challenge.Length != CefMigrationSignedRecoveryDecision.ChallengeSize)
            throw new InvalidDataException("Invalid recovery review challenge length.");
        byte[] bytes = new byte[Size];
        "VEILMRQ1"u8.CopyTo(bytes);
        evidence.CopyRecord().CopyTo(bytes, 8);
        challenge.CopyTo(bytes.AsSpan(ChallengeOffset));
        BinaryPrimitives.WriteInt64LittleEndian(bytes.AsSpan(ExpiryOffset), expires.UtcTicks);
        return Parse(bytes);
    }

    internal static CefMigrationRecoveryReviewRequest Parse(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != Size)
            throw new InvalidDataException("Invalid recovery review request size.");
        byte[] owned = bytes.ToArray();
        if (!owned.AsSpan(0, 8).SequenceEqual("VEILMRQ1"u8) ||
            owned.AsSpan(ChallengeOffset, CefMigrationSignedRecoveryDecision.ChallengeSize).IndexOfAnyExcept((byte)0) < 0)
            throw new InvalidDataException("Invalid recovery review request.");
        long expiry = BinaryPrimitives.ReadInt64LittleEndian(owned.AsSpan(ExpiryOffset));
        if (expiry <= 0 || expiry > DateTimeOffset.MaxValue.UtcTicks)
            throw new InvalidDataException("Invalid recovery review expiry.");
        _ = CefMigrationMatchedRecoveryEvidence.Parse(owned.AsSpan(8, CefMigrationMatchedRecoveryEvidence.Size));
        return new(owned);
    }

    internal bool Fresh(DateTimeOffset now) => Expires > now && Expires - now <= TimeSpan.FromMinutes(2);
    internal byte[] CreateDecision() => CefMigrationSignedRecoveryDecision.Create(Evidence, CopyChallenge(), Expires);
}
