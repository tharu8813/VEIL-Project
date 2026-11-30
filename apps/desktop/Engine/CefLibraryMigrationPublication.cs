// SPDX-License-Identifier: MPL-2.0
using System.IO;
using System.Security.Cryptography;

namespace Veil.Desktop;

// Detached publication rehearsal only. An installed adapter must independently
// authenticate the anchor, snapshot, owner and exact successor under its broker gate.
internal sealed record CefMigrationDestinationBinding(int Generation, CefLibraryMigrationSnapshot Snapshot);
internal enum CefMigrationPublicationResult { Refused, Committed, RecoveryRequired, CommittedRecoveryRequired }
internal sealed record CefMigrationPublicationReceipt(CefMigrationDestinationBinding Expected,
    int Generation, CefMigrationPublicationResult Result);
internal delegate CefMigrationPublicationReceipt CefMigrationPublisher(CefMigrationDestinationBinding expected,
    ReadOnlySpan<byte> candidate, Func<bool> current);
internal delegate Task<CefMigrationPublicationReceipt> CefMigrationAsyncPublish(CefMigrationDestinationBinding expected,
    ReadOnlyMemory<byte> candidate, Func<bool> current, CancellationToken cancellation);

// One destination and one confirmation attempt. Candidate data is never
// exposed as a committed snapshot; callers must reopen authenticated storage.
// The callback is a trusted synchronous fixture boundary, not an IPC protocol.
internal sealed class CefLibraryMigrationPublication
{
    private readonly int ownerThread = Environment.CurrentManagedThreadId;
    private readonly CefMigrationDestinationBinding binding;
    private readonly CefLibraryMigrationSnapshot baseline;
    private readonly CefLibraryMigrationStore scratch;
    private readonly Func<string, bool> allowedUrl;
    private readonly Func<CefMigrationDestinationBinding?> observe;
    private readonly Func<bool> authorized;
    private CefMigrationPreview? issued;
    private CefLibraryProjection? source;
    private int retired;
    private bool busy;

    internal CefLibraryMigrationPublication(CefMigrationDestinationBinding binding,
        Func<string, bool> allowedUrl, Func<CefMigrationDestinationBinding?> observe, Func<bool> authorized)
    {
        if (binding.Generation < 0 || binding.Generation == int.MaxValue)
            throw new InvalidDataException("Invalid migration destination generation.");
        this.binding = binding;
        this.allowedUrl = allowedUrl;
        this.observe = observe;
        this.authorized = authorized;
        scratch = new(allowedUrl, binding.Snapshot);
        baseline = scratch.Read();
        if (binding.Generation == 0 && (baseline.Revision != 0 || baseline.Data.Bookmarks.Count != 0 ||
            baseline.Data.History.Count != 0 || baseline.Data.Folders.Count != 0))
            throw new InvalidDataException("Nonempty migration genesis.");
    }

    private bool Active => Environment.CurrentManagedThreadId == ownerThread && Volatile.Read(ref retired) == 0;

    internal void Retire()
    {
        Interlocked.Exchange(ref retired, 1);
        scratch.Retire();
    }

    private bool CurrentDestination()
    {
        if (!Active || !authorized() || !ReferenceEquals(binding, observe()) || !Active) return false;
        var data = binding.Snapshot.Data;
        return binding.Snapshot.Revision == baseline.Revision &&
            CefLibraryMigrationProjection.TryPlan(data.Bookmarks, data.History, data.Folders,
                allowedUrl, out var observed) && observed is not null &&
            CefLibraryMigrationStore.SameProjection(baseline.Data, observed) && Active;
    }

    internal CefMigrationPreviewStatus Preview(CefLibraryProjection input, out CefMigrationPreview? preview)
    {
        preview = null;
        if (!Active || busy) return CefMigrationPreviewStatus.Unavailable;
        busy = true;
        try
        {
            if (issued is { } old) scratch.Cancel(old);
            issued = null;
            source = null;
            if (!CurrentDestination()) return CefMigrationPreviewStatus.Unavailable;
            if (!CefLibraryMigrationProjection.TryPlan(input.Bookmarks, input.History, input.Folders,
                    allowedUrl, out var detached) || detached is null) return CefMigrationPreviewStatus.Invalid;
            var status = scratch.Preview(detached, CurrentDestination, out var token);
            if (status != CefMigrationPreviewStatus.Ready || token is null) return status;
            issued = preview = token;
            source = detached;
            return status;
        }
        catch (Exception error) when (RecoverableFailure.Is(error)) { return CefMigrationPreviewStatus.Unavailable; }
        finally { busy = false; }
    }

    internal bool Cancel(CefMigrationPreview preview)
    {
        if (!Active || busy || preview is null || !ReferenceEquals(issued, preview)) return false;
        issued = null;
        source = null;
        return scratch.Cancel(preview);
    }

    internal CefMigrationPublicationResult Confirm(CefMigrationPreview preview,
        Func<CefLibraryProjection> freshSource, CefMigrationPublisher publish) =>
        ConfirmAsync(preview, freshSource, (binding, candidate, current, _) =>
            Task.FromResult(publish(binding, candidate.Span, current))).GetAwaiter().GetResult();

    // Preparation and the last pre-send check stay on the owner thread.
    // After asynchronous IPC, preserve exact receipts; authority loss then
    // cannot imply rollback. Never publish the scratch snapshot to the UI.
    internal async Task<CefMigrationPublicationResult> ConfirmAsync(CefMigrationPreview preview,
        Func<CefLibraryProjection> freshSource, CefMigrationAsyncPublish publish,
        CancellationToken cancellation = default)
    {
        if (!Active || busy || preview is null || !ReferenceEquals(issued, preview) || source is null)
            return CefMigrationPublicationResult.Refused;
        busy = true;
        var expectedSource = source;
        issued = null;
        source = null;
        byte[]? payload = null;
        bool enteredWriter = false;
        bool Current()
        {
            if (cancellation.IsCancellationRequested || !CurrentDestination()) return false;
            var fresh = freshSource();
            return CefLibraryMigrationProjection.TryPlan(fresh.Bookmarks, fresh.History, fresh.Folders,
                allowedUrl, out var plan) && plan is not null &&
                CefLibraryMigrationStore.SameProjection(expectedSource, plan) && CurrentDestination();
        }
        try
        {
            if (!Current() || !scratch.Confirm(preview, expectedSource, Current))
                return CefMigrationPublicationResult.Refused;
            payload = CefLibraryMigrationPayload.Encode(scratch.Read(), allowedUrl);
            if (!Current()) return CefMigrationPublicationResult.Refused;
            enteredWriter = true;
            var receipt = await publish(binding, payload, Current, cancellation);
            // A lost, foreign or inconsistent receipt cannot establish refusal or success.
            if (receipt is null || !ReferenceEquals(receipt.Expected, binding))
                return CefMigrationPublicationResult.RecoveryRequired;
            return receipt.Result switch
            {
                CefMigrationPublicationResult.Refused when receipt.Generation == binding.Generation =>
                    CefMigrationPublicationResult.Refused,
                CefMigrationPublicationResult.Committed when receipt.Generation == binding.Generation + 1 =>
                    CefMigrationPublicationResult.Committed,
                CefMigrationPublicationResult.CommittedRecoveryRequired when receipt.Generation == binding.Generation + 1 =>
                    CefMigrationPublicationResult.CommittedRecoveryRequired,
                _ => CefMigrationPublicationResult.RecoveryRequired
            };
        }
        catch (Exception error) when (RecoverableFailure.Is(error) || error is CryptographicException)
        {
            return enteredWriter ? CefMigrationPublicationResult.RecoveryRequired : CefMigrationPublicationResult.Refused;
        }
        finally
        {
            if (payload is not null) CryptographicOperations.ZeroMemory(payload);
            Retire(); // never retry even if the receipt was a clean refusal
            busy = false;
        }
    }
}
