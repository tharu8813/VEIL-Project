// SPDX-License-Identifier: MPL-2.0
using Veil.Desktop;
using Veil.Shared;
using Veil.VolumeBroker;

internal static class CefMigrationJointObservationTests
{
    private static void Check(bool ok, string message)
    {
        if (!ok) throw new InvalidOperationException(message);
    }

    private static void Reject(Action action)
    {
        bool refused = false;
        try { action(); }
        catch (Exception error) when (error is UnauthorizedAccessException or InvalidDataException or InvalidOperationException)
        { refused = true; }
        Check(refused, "Invalid joint observation admitted.");
    }

    internal static void Run()
    {
        var store = Guid.NewGuid();
        var anchor = CefLibraryAnchorState.CreateGenesis(store, "joint-fixture"u8.ToArray());
        var baseline = CefMigrationBaseline.FromAuthenticated(store, anchor.CopyRecord(), null);
        var foreignStore = Guid.NewGuid();
        var foreign = CefMigrationBaseline.FromAuthenticated(foreignStore,
            CefLibraryAnchorState.CreateGenesis(foreignStore, "joint-foreign"u8.ToArray()).CopyRecord(), null);
        var visit = new PageEntry("visit", "https://example.invalid/", new DateTimeOffset(2026, 1, 1, 9, 0, 0, TimeSpan.FromHours(9)));
        var original = new CefLibraryProjection([], new[] { visit }, []);
        foreach (string mode in new[] { "valid", "initial-denied", "revoked", "source-changed", "offset-changed",
            "destination-changed", "read-error", "swallowed-refusal", "foreign-thread", "reentry", "callback-error" })
        {
            bool live = mode != "initial-denied";
            CefMigrationBaseline destination = baseline;
            CefLibraryProjection source = original;
            Func<CefMigrationObservedPair>? escaped = null;
            int callbacks = 0, sourceReads = 0, baselineReads = 0;
            CefMigrationBaseline ReadBaseline()
            {
                baselineReads++;
                if (mode == "read-error" && baselineReads > 1) throw new InvalidDataException("Synthetic read failure.");
                if (mode == "reentry" && escaped is not null) _ = escaped();
                return destination;
            }
            CefLibraryProjection ReadSource() { sourceReads++; return source; }
            int Inspect(Func<CefMigrationObservedPair> observe)
            {
                callbacks++;
                escaped = observe;
                if (mode == "foreign-thread")
                {
                    Exception? failure = null;
                    var worker = new Thread(() =>
                    {
                        try { Reject(() => observe()); }
                        catch (Exception error) { failure = error; }
                    });
                    worker.Start();
                    worker.Join();
                    if (failure is not null) throw new InvalidOperationException("Foreign-thread check failed.", failure);
                }
                if (mode == "revoked") live = false;
                if (mode == "source-changed") source = original with { History = [] };
                if (mode == "offset-changed") source = original with { History = new[] { visit with { Visited = visit.Visited.ToUniversalTime() } } };
                if (mode == "destination-changed") destination = foreign;
                if (mode == "callback-error") throw new InvalidOperationException("Synthetic callback failure.");
                if (mode == "swallowed-refusal")
                {
                    live = false;
                    Reject(() => observe());
                    live = true;
                    return 42;
                }
                var pair = observe();
                Check(pair.Baseline.StoreId == store && pair.Source.History.Single().Visited.EqualsExact(visit.Visited),
                    "Joint observation mismatch.");
                return 42;
            }
            bool success = mode is "valid" or "foreign-thread";
            if (success)
                Check(CefMigrationJointObservation.Run(ReadBaseline, ReadSource, () => live, Inspect) == 42 &&
                    baselineReads == 3 && sourceReads == 3, "Joint review did not reobserve before, during and after.");
            else Reject(() => CefMigrationJointObservation.Run(ReadBaseline, ReadSource, () => live, Inspect));
            Check(callbacks == (mode == "initial-denied" ? 0 : 1), "Unexpected joint review invocation.");
            if (escaped is not null)
            {
                int before = baselineReads;
                Reject(() => escaped());
                Check(baselineReads == before, "Escaped observer accessed retired custody.");
            }
        }
        Console.WriteLine("PASS: synchronous joint migration observation, change and escaped observer refusal (11 scenarios)");
    }
}
