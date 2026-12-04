// SPDX-License-Identifier: MPL-2.0
using System.Security.Cryptography;

namespace Veil.VolumeBroker;

internal enum CefMigrationRecoveryConsumptionResult { Refused, Consumed, ConsumptionUncertain }

// Exact reviewed request and signed decision, not an execution permit.
// Persist the complete public proof for independent reconciliation.
internal sealed class CefMigrationRecoveryConsumedRecord
{
    private const int DecisionOffset = 8 + CefMigrationRecoveryReviewRequest.Size;
    private const int SignatureOffset = DecisionOffset + CefMigrationSignedRecoveryDecision.Size;
    private const int KeyOffset = SignatureOffset + CefMigrationSignedRecoveryDecision.SignatureSize;
    internal const int Size = KeyOffset + CefMigrationSignedRecoveryDecision.PublicKeySize;
    private readonly byte[] record;

    private CefMigrationRecoveryConsumedRecord(byte[] record) => this.record = record;

    internal byte[] CopyRecord() => record.ToArray();
    internal CefMigrationRecoveryReviewRequest Request =>
        CefMigrationRecoveryReviewRequest.Parse(record.AsSpan(8, CefMigrationRecoveryReviewRequest.Size));
    internal byte[] CopyDecision() => record.AsSpan(DecisionOffset, CefMigrationSignedRecoveryDecision.Size).ToArray();
    internal byte[] CopySignature() => record.AsSpan(SignatureOffset, CefMigrationSignedRecoveryDecision.SignatureSize).ToArray();
    internal byte[] CopyPublicKey() => record.AsSpan(KeyOffset).ToArray();

    internal static CefMigrationRecoveryConsumedRecord Create(ReadOnlySpan<byte> request, ReadOnlySpan<byte> decision,
        ReadOnlySpan<byte> signature, ReadOnlySpan<byte> publicKey)
    {
        if (request.Length != CefMigrationRecoveryReviewRequest.Size ||
            decision.Length != CefMigrationSignedRecoveryDecision.Size ||
            signature.Length != CefMigrationSignedRecoveryDecision.SignatureSize ||
            publicKey.Length != CefMigrationSignedRecoveryDecision.PublicKeySize)
            throw new InvalidDataException("Invalid recovery consumption proof size.");
        byte[] bytes = new byte[Size];
        "VEILMRC1"u8.CopyTo(bytes);
        request.CopyTo(bytes.AsSpan(8));
        decision.CopyTo(bytes.AsSpan(DecisionOffset));
        signature.CopyTo(bytes.AsSpan(SignatureOffset));
        publicKey.CopyTo(bytes.AsSpan(KeyOffset));
        return Parse(bytes);
    }

    internal static CefMigrationRecoveryConsumedRecord Parse(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != Size) throw new InvalidDataException("Invalid recovery consumption record size.");
        byte[] owned = bytes.ToArray();
        if (!owned.AsSpan(0, 8).SequenceEqual("VEILMRC1"u8))
            throw new InvalidDataException("Invalid recovery consumption domain.");
        var result = new CefMigrationRecoveryConsumedRecord(owned);
        if (!CryptographicOperations.FixedTimeEquals(result.Request.CreateDecision(), result.CopyDecision()))
            throw new InvalidDataException("Recovery consumption decision mismatch.");
        // A record alone cannot authenticate its signer or prove a repair.
        return result;
    }
}

// Synchronous trusted seams. Never retry after invoking a durable writer;
// a thrown or ambiguous write is not a clean refusal.
internal sealed class CefMigrationRecoveryConsumption
{
    private int attempted;

    internal CefMigrationRecoveryConsumptionResult Run(ReadOnlyMemory<byte> request, ReadOnlyMemory<byte> decision,
        ReadOnlyMemory<byte> signature, ReadOnlyMemory<byte> publicKey,
        Func<CefMigrationRecoveryConsumedRecord, bool> verify,
        Func<CefMigrationRecoveryConsumedRecord, bool> fresh,
        Func<CefMigrationRecoveryConsumedRecord, Func<bool>, CefMigrationRecoveryConsumptionResult> write)
    {
        var receipt = CefMigrationRecoveryConsumptionResult.Refused;
        if (Interlocked.Exchange(ref attempted, 1) != 0) return receipt;
        try
        {
            var proof = CefMigrationRecoveryConsumedRecord.Create(request.Span, decision.Span, signature.Span, publicKey.Span);
            bool Current() => fresh(proof);
            if (!verify(proof) || !Current()) return receipt;
            receipt = CefMigrationRecoveryConsumptionResult.ConsumptionUncertain;
            receipt = write(proof, Current);
            if (receipt == CefMigrationRecoveryConsumptionResult.Consumed && !Current())
                return CefMigrationRecoveryConsumptionResult.ConsumptionUncertain;
            return receipt;
        }
        catch (Exception error) when (error is not OutOfMemoryException)
        { return receipt == CefMigrationRecoveryConsumptionResult.Refused ? receipt : CefMigrationRecoveryConsumptionResult.ConsumptionUncertain; }
    }
}
