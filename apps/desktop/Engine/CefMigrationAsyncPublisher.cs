// SPDX-License-Identifier: MPL-2.0
using System.IO;
using System.Security.Cryptography;
using Veil.Shared;

namespace Veil.Desktop;

internal delegate Task<CefMigrationExchangeResult> CefMigrationAsyncTransport(
    CefMigrationWireRequest request, ReadOnlyMemory<byte> payload, CancellationToken cancellation, Func<bool> beforeSend);

// One authenticated destination and one attempt, with distinct pre-send
// refusal and post-send uncertainty. The caller provides a freshly observed
// binding, not a new store identity or authority derived from the wire.
internal sealed class CefMigrationAsyncPublisher
{
    private readonly Guid store;
    private readonly byte[] anchor;
    private readonly CefMigrationDestinationBinding expected;
    private readonly CefMigrationAsyncTransport transport;
    private int attempted;

    internal CefMigrationAsyncPublisher(Guid store, ReadOnlySpan<byte> anchor,
        CefMigrationDestinationBinding expected, CefMigrationAsyncTransport transport)
    {
        if (store == Guid.Empty || anchor.Length != 92)
            throw new InvalidDataException("Missing migration destination identity.");
        ArgumentNullException.ThrowIfNull(expected);
        ArgumentNullException.ThrowIfNull(transport);
        this.store = store;
        this.anchor = anchor.ToArray();
        this.expected = expected;
        this.transport = transport;
    }

    internal async Task<CefMigrationPublicationReceipt> PublishAsync(CefMigrationDestinationBinding binding,
        ReadOnlyMemory<byte> payload, Func<bool> current, CancellationToken cancellation)
    {
        CefMigrationPublicationReceipt Refused() => new(binding, binding.Generation, CefMigrationPublicationResult.Refused);
        CefMigrationPublicationReceipt Uncertain() => new(binding, -1, CefMigrationPublicationResult.RecoveryRequired);
        if (!ReferenceEquals(binding, expected)) return Refused();
        if (Interlocked.Exchange(ref attempted, 1) != 0) return Uncertain();
        bool entered = false;
        try
        {
            bool BeforeSend() => !cancellation.IsCancellationRequested && current() && !cancellation.IsCancellationRequested;
            if (!BeforeSend()) return Refused();
            var request = CefMigrationWireRequest.Create(Guid.NewGuid(), store, binding.Generation,
                binding.Snapshot.Revision, anchor, payload.Span);
            if (!BeforeSend()) return Refused();
            entered = true;
            var result = await transport(request, payload, cancellation, BeforeSend).ConfigureAwait(false);
            if (result.Reply is not { } reply)
                return result.RequestAttempted ? Uncertain() : Refused();
            if (!result.RequestAttempted) return Uncertain();
            // Validate the status and generation even if a detached fixture
            // returned an object rather than a parsed authenticated receipt.
            _ = reply.Encode(request);
            return new(binding, reply.Generation, reply.Status switch
            {
                CefMigrationWireStatus.Refused => CefMigrationPublicationResult.Refused,
                CefMigrationWireStatus.Committed => CefMigrationPublicationResult.Committed,
                CefMigrationWireStatus.CommittedRecoveryRequired => CefMigrationPublicationResult.CommittedRecoveryRequired,
                _ => CefMigrationPublicationResult.RecoveryRequired
            });
        }
        catch (Exception error) when (RecoverableFailure.Is(error) || error is CryptographicException or System.Security.SecurityException)
        {
            return entered ? Uncertain() : Refused();
        }
    }
}
