// SPDX-License-Identifier: MPL-2.0
using Veil.VolumeBroker;

internal static class CefMigrationReviewOrchestrationTests
{
    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    internal static void Run() => RunAsync().WaitAsync(TimeSpan.FromSeconds(30)).GetAwaiter().GetResult();

    private static async Task RunAsync()
    {
        var proof = new CefMigrationReviewSignature([1], [2], [3]);
        var refused = CefMigrationApprovalPublicationResult.Refused;
        var published = CefMigrationApprovalPublicationResult.Published;
        var uncertain = CefMigrationApprovalPublicationResult.PublicationUncertain;
        foreach (string mode in new[] { "success", "export-refused", "export-throws-after-retain",
            "review-refused", "review-throws", "revoked", "cancel-review", "publish-refused",
            "pre-boundary-throw", "post-boundary-throw", "uncertain", "unmarked-success" })
        {
            var gate = new CefBrokerOperationGate();
            var flow = new CefMigrationReviewOrchestration();
            using var cancel = new CancellationTokenSource();
            byte[] input = [4, 5, 6];
            byte[]? owned = null, package = null;
            bool live = true;
            int reviews = 0, publications = 0;
            bool Export(byte[] bytes, Action<byte[]> retain)
            {
                Check(flow.Active && flow.BlocksMigration, "Export without reservation");
                owned = bytes;
                package = [7, 8, 9];
                retain(package);
                if (mode == "export-throws-after-retain") throw new IOException("Export disposal failure");
                return mode != "export-refused";
            }
            async Task<CefMigrationReviewSignature?> Review(byte[] bytes, CancellationToken stop)
            {
                reviews++;
                Check(ReferenceEquals(bytes, package), "Wrong review package");
                // Real gate must be free for competing broker work during review.
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(3));
                await gate.WaitAsync(timeout.Token);
                try
                {
                    Check(flow.Active && flow.BlocksMigration, "Review reservation lost");
                    if (mode == "revoked") live = false;
                }
                finally { gate.Release(); }
                input[0] = 99;
                if (mode == "cancel-review") cancel.Cancel();
                if (mode == "review-throws") throw new IOException("Reviewer failed");
                return mode == "review-refused" ? null : proof;
            }
            CefMigrationApprovalPublicationResult Publish(byte[] bytes, byte[] review,
                CefMigrationReviewSignature signature, Action started)
            {
                publications++;
                Check(ReferenceEquals(bytes, owned) && bytes[0] == 4 &&
                    ReferenceEquals(review, package) && ReferenceEquals(signature, proof),
                    "Exact detached review data changed");
                if (mode == "pre-boundary-throw") throw new IOException("Open failed");
                if (mode == "unmarked-success") return published;
                started();
                if (mode == "post-boundary-throw") throw new IOException("Unknown write outcome");
                if (mode == "uncertain") return uncertain;
                return mode == "publish-refused" ? refused : published;
            }
            var result = await flow.RunAsync(gate, input, Export, () => live, Review, Publish, cancel.Token);
            var expected = mode == "success" ? published :
                mode is "post-boundary-throw" or "uncertain" or "unmarked-success" ? uncertain : refused;
            Check(result == expected, "Unexpected result: " + mode);
            bool reachedReview = mode is not ("export-refused" or "export-throws-after-retain");
            bool reachedPublish = mode is "success" or "publish-refused" or "pre-boundary-throw" or
                "post-boundary-throw" or "uncertain" or "unmarked-success";
            Check(reviews == (reachedReview ? 1 : 0) && publications == (reachedPublish ? 1 : 0),
                "Unexpected phase admission: " + mode);
            Check(owned is not null && owned.All(x => x == 0) &&
                package is not null && package.All(x => x == 0), "Detached buffers not cleared: " + mode);
            await gate.WaitAsync();
            try
            {
                Check(!flow.Active && flow.PublicationUncertain == (expected == uncertain) &&
                    flow.BlocksMigration == (expected == uncertain), "Wrong final custody: " + mode);
            }
            finally { gate.Release(); }
            int retries = 0;
            var retry = await flow.RunAsync(gate, input, (_, _) => { retries++; return false; },
                () => true, (_, _) => throw new InvalidOperationException("Unexpected review"),
                (_, _, _, _) => throw new InvalidOperationException("Unexpected publication"), CancellationToken.None);
            Check(retry == refused && retries == (expected == uncertain ? 0 : 1), "Uncertainty latch: " + mode);
        }

        var shared = new CefBrokerOperationGate();
        var operation = new CefMigrationReviewOrchestration();
        var entered = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var finish = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var first = operation.RunAsync(shared, new byte[] { 1 }, (_, retain) => { retain([2]); return true; },
            () => true, async (_, _) => { entered.SetResult(true); await finish.Task; return proof; },
            (_, _, _, start) => { start(); return published; }, CancellationToken.None);
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(3));
        int duplicate = 0;
        var second = await operation.RunAsync(shared, new byte[] { 3 }, (_, _) => { duplicate++; return false; },
            () => true, (_, _) => throw new InvalidOperationException(), (_, _, _, _) => throw new InvalidOperationException(),
            CancellationToken.None);
        Check(second == refused && duplicate == 0, "Concurrent operation admitted");
        finish.SetResult(true);
        Check(await first == published, "First operation lost custody");

        await shared.WaitAsync();
        using var waitingCancel = new CancellationTokenSource();
        var waiting = operation.RunAsync(shared, new byte[] { 1 }, (_, _) => { duplicate++; return false; },
            () => true, (_, _) => throw new InvalidOperationException(), (_, _, _, _) => throw new InvalidOperationException(),
            waitingCancel.Token);
        waitingCancel.Cancel();
        Check(await waiting.WaitAsync(TimeSpan.FromSeconds(3)) == refused && duplicate == 0,
            "Canceled gate waiter entered export");
        shared.Release();
        Check(!operation.Active && !operation.BlocksMigration, "Canceled waiter stranded state");
        Console.WriteLine("PASS: shared review orchestration (12 failure/success cases and 2 concurrency cases)");
    }
}
