// SPDX-License-Identifier: MPL-2.0
using System.IO;
using System.Security.Cryptography;
using Veil.Shared;

namespace Veil.Desktop;

// Prospective synchronous adapter for the detached migration publication
// model. A real transport must establish broker identity and serialize the
// session; the supplied callback is not an installed pipe or security proof.
internal delegate byte[]? CefMigrationDetachedTransport(ReadOnlySpan<byte> request,
    ReadOnlySpan<byte> payload, Func<bool> current);

internal sealed class CefMigrationWirePublisher
{
    private readonly Guid storeId;
    private readonly byte[] anchor;
    private readonly CefMigrationDestinationBinding expected;
    private readonly CefMigrationDetachedTransport transport;
    private int attempted;

    internal CefMigrationWirePublisher(Guid storeId, ReadOnlySpan<byte> anchor,
        CefMigrationDestinationBinding expected, CefMigrationDetachedTransport transport)
    {
        if (storeId == Guid.Empty || anchor.Length != 92)
            throw new InvalidDataException("Missing migration destination identity.");
        this.storeId = storeId;
        this.anchor = anchor.ToArray();
        this.expected = expected;
        this.transport = transport;
    }

    internal CefMigrationPublicationReceipt Publish(CefMigrationDestinationBinding binding,
        ReadOnlySpan<byte> payload, Func<bool> current)
    {
        if (!ReferenceEquals(binding, expected) || Interlocked.Exchange(ref attempted, 1) != 0)
            return new(binding, binding.Generation, CefMigrationPublicationResult.Refused);
        bool enteredTransport = false;
        try
        {
            if (!current())
                return new(binding, binding.Generation, CefMigrationPublicationResult.Refused);
            var request = CefMigrationWireRequest.Create(Guid.NewGuid(), storeId, binding.Generation,
                binding.Snapshot.Revision, anchor, payload);
            var bytes = request.CopyRecord();
            if (!current())
                return new(binding, binding.Generation, CefMigrationPublicationResult.Refused);
            enteredTransport = true;
            var response = transport(bytes, payload, current);
            if (response is null) return new(binding, -1, CefMigrationPublicationResult.RecoveryRequired);
            var reply = CefMigrationWireReply.Parse(request, response);
            var result = reply.Status switch
            {
                CefMigrationWireStatus.Refused => CefMigrationPublicationResult.Refused,
                CefMigrationWireStatus.Committed => CefMigrationPublicationResult.Committed,
                CefMigrationWireStatus.CommittedRecoveryRequired => CefMigrationPublicationResult.CommittedRecoveryRequired,
                _ => CefMigrationPublicationResult.RecoveryRequired
            };
            return new(binding, reply.Generation, result);
        }
        catch (Exception error) when (RecoverableFailure.Is(error) || error is CryptographicException)
        {
            return enteredTransport
                ? new(binding, -1, CefMigrationPublicationResult.RecoveryRequired)
                : new(binding, binding.Generation, CefMigrationPublicationResult.Refused);
        }
    }
}
