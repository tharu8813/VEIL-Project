// SPDX-License-Identifier: MPL-2.0
using System.Security.Cryptography;
using Veil.Shared;

namespace Veil.VolumeBroker;

// One instance per broker. All state and synchronous export/publication
// callbacks use that broker's existing gate. Only detached bytes and the
// interactive reviewer cross the asynchronous gap. Not a transport.
internal sealed class CefMigrationReviewOrchestration
{
    internal bool Active { get; private set; }
    internal bool PublicationUncertain { get; private set; }
    internal bool BlocksMigration => Active || PublicationUncertain;

    // Caller holds the broker gate; an unexpected dispatch failure is sticky.
    internal void MarkPublicationUncertain() => PublicationUncertain = true;

    internal async Task<CefMigrationApprovalPublicationResult> RunAsync(
        CefBrokerOperationGate serial, ReadOnlyMemory<byte> candidate,
        Func<byte[], Action<byte[]>, bool> export, Func<bool> current,
        Func<byte[], CancellationToken, Task<CefMigrationReviewSignature?>> review,
        Func<byte[], byte[], CefMigrationReviewSignature, Action, CefMigrationApprovalPublicationResult> publish,
        CancellationToken cancellation)
    {
        var refused = CefMigrationApprovalPublicationResult.Refused;
        var uncertain = CefMigrationApprovalPublicationResult.PublicationUncertain;
        var receipt = refused;
        if (candidate.Length is <= 0 or > CefMigrationWireRequest.MaximumPayloadBytes ||
            cancellation.IsCancellationRequested) return refused;
        byte[] owned = candidate.ToArray();
        byte[]? package = null;
        bool reserved = false;
        try
        {
            await serial.WaitAsync(cancellation).ConfigureAwait(false);
            try
            {
                if (cancellation.IsCancellationRequested || BlocksMigration) return refused;
                Active = reserved = true;
                if (!export(owned, bytes =>
                {
                    if (package is not null)
                    {
                        if (!ReferenceEquals(package, bytes)) CryptographicOperations.ZeroMemory(bytes);
                        throw new InvalidOperationException("Review package already retained.");
                    }
                    package = bytes;
                }) || package is null || !current() || cancellation.IsCancellationRequested)
                    return refused;
            }
            finally { serial.Release(); }

            // Never hold the broker gate across interactive review.
            var proof = await review(package!, cancellation).ConfigureAwait(false);
            if (proof is null) return refused;
            await serial.WaitAsync(cancellation).ConfigureAwait(false);
            try
            {
                if (cancellation.IsCancellationRequested || !current()) return refused;
                bool publicationStarted = false;
                var outcome = publish(owned, package!, proof, () =>
                {
                    if (publicationStarted) throw new InvalidOperationException("Publication already started.");
                    publicationStarted = true;
                    receipt = uncertain;
                });
                // A claimed success must have crossed the explicit boundary.
                receipt = outcome switch
                {
                    CefMigrationApprovalPublicationResult.Refused => refused,
                    CefMigrationApprovalPublicationResult.Published when publicationStarted => outcome,
                    _ => uncertain
                };
            }
            catch (Exception error) when (error is not OutOfMemoryException)
            {
                if (receipt != refused) receipt = uncertain;
            }
            finally
            {
                if (receipt == uncertain) PublicationUncertain = true;
                serial.Release();
            }
            return receipt;
        }
        catch (Exception error) when (error is not OutOfMemoryException)
        {
            return receipt == refused ? refused : uncertain;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(owned);
            if (package is not null) CryptographicOperations.ZeroMemory(package);
            if (reserved)
            {
                // Cancellation cannot strand the operation reservation.
                await serial.WaitAsync().ConfigureAwait(false);
                try { Active = false; }
                finally { serial.Release(); }
            }
        }
    }
}
