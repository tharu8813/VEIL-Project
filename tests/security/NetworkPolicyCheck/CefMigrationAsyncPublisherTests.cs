// SPDX-License-Identifier: MPL-2.0
using Veil.Desktop;
using Veil.Shared;

internal static class CefMigrationAsyncPublisherTests
{
    private static void Check(bool value, string message)
    {
        if (!value) throw new InvalidOperationException(message);
    }

    internal static async Task RunAsync()
    {
        foreach (string mode in new[] { "committed", "refused", "recovery", "committed-recovery", "before-send",
            "missing-reply", "late-cancel", "bad-generation", "not-attempted-reply", "transport-error",
            "cancelled", "source-changed" })
        {
            bool Allowed(string url) => Uri.TryCreate(url, UriKind.Absolute, out var uri) &&
                uri.Scheme == "https" && uri.Host == "example.invalid";
            var binding = new CefMigrationDestinationBinding(0, new(0, new([], [], [])));
            var input = new CefLibraryProjection([new("Fixture", "https://example.invalid/1", DateTimeOffset.UnixEpoch)], [], []);
            bool live = true, sourceChanged = false;
            int calls = 0, ownerThread = Environment.CurrentManagedThreadId;
            var publication = new CefLibraryMigrationPublication(binding, Allowed, () => binding, () => live);
            Check(publication.Preview(input, out var preview) == CefMigrationPreviewStatus.Ready && preview is not null,
                "Async migration preview refused.");
            using var cancel = new CancellationTokenSource();
            if (mode == "cancelled") cancel.Cancel();
            var release = new TaskCompletionSource<CefMigrationExchangeResult>(TaskCreationOptions.RunContinuationsAsynchronously);
            ReadOnlyMemory<byte> retained = default;
            Task<CefMigrationExchangeResult> Transport(CefMigrationWireRequest request,
                ReadOnlyMemory<byte> payload, CancellationToken cancellation, Func<bool> beforeSend)
            {
                calls++;
                retained = payload;
                byte[] copy = payload.ToArray();
                try
                {
                    Check(Environment.CurrentManagedThreadId == ownerThread &&
                        request.Generation == 0 && request.Revision == 0 && request.MatchesPayload(payload.Span) &&
                        CefLibraryMigrationPayload.TryDecode(copy, Allowed, out var snapshot) &&
                        snapshot is not null && snapshot.Revision == 1, "Async migration candidate mismatch.");
                }
                finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(copy); }
                if (mode == "before-send") live = false;
                if (mode == "source-changed") sourceChanged = true;
                bool ready = beforeSend();
                if (mode is "before-send" or "source-changed")
                {
                    Check(!ready, "Stale owner/source allowed migration send.");
                    return Task.FromResult(new CefMigrationExchangeResult(null, false));
                }
                Check(ready && !cancellation.IsCancellationRequested, "Async pre-send check refused.");
                if (mode == "transport-error") throw new IOException("Synthetic ambiguous send.");
                return release.Task;
            }
            var publisher = new CefMigrationAsyncPublisher(Guid.NewGuid(), new byte[92], binding, Transport);
            CefLibraryProjection Fresh()
            {
                Check(Environment.CurrentManagedThreadId == ownerThread, "Source observed outside owner thread.");
                return sourceChanged ? input with { Bookmarks = [input.Bookmarks[0] with { Title = "Changed" }] } : input;
            }
            var pending = publication.ConfirmAsync(preview!, Fresh, publisher.PublishAsync, cancel.Token);
            bool asynchronous = mode is not ("before-send" or "source-changed" or "transport-error" or "cancelled");
            if (asynchronous)
            {
                Check(!pending.IsCompleted && calls == 1, "Async migration blocked or completed before receipt.");
                Check(publication.Preview(input, out _) == CefMigrationPreviewStatus.Unavailable, "Concurrent preview admitted.");
                Check(await publication.ConfirmAsync(preview!, Fresh, publisher.PublishAsync) ==
                    CefMigrationPublicationResult.Refused, "Concurrent confirmation admitted.");
                if (mode == "late-cancel") { cancel.Cancel(); publication.Retire(); }
                var reply = mode switch
                {
                    "refused" => new CefMigrationWireReply(CefMigrationWireStatus.Refused, 0),
                    "recovery" => new CefMigrationWireReply(CefMigrationWireStatus.RecoveryRequired, -1),
                    "committed-recovery" => new CefMigrationWireReply(CefMigrationWireStatus.CommittedRecoveryRequired, 1),
                    "bad-generation" => new CefMigrationWireReply(CefMigrationWireStatus.Committed, 2),
                    "missing-reply" => null,
                    _ => new CefMigrationWireReply(CefMigrationWireStatus.Committed, 1)
                };
                release.SetResult(new(reply, mode != "not-attempted-reply"));
            }
            var expected = mode switch
            {
                "committed" or "late-cancel" => CefMigrationPublicationResult.Committed,
                "committed-recovery" => CefMigrationPublicationResult.CommittedRecoveryRequired,
                "recovery" or "missing-reply" or "bad-generation" or "not-attempted-reply" or "transport-error" =>
                    CefMigrationPublicationResult.RecoveryRequired,
                _ => CefMigrationPublicationResult.Refused
            };
            Check(await pending == expected && calls == (mode == "cancelled" ? 0 : 1), "Async migration outcome: " + mode);
            Check(retained.Span.SequenceEqual(new byte[retained.Length]), "Async candidate was not cleared.");
            Check(await publication.ConfirmAsync(preview!, Fresh, publisher.PublishAsync) ==
                CefMigrationPublicationResult.Refused, "Consumed async preview retried.");
        }
        Console.WriteLine("PASS: async migration confirmation, pre-send refusal, exact receipt and no replay");
    }
}
