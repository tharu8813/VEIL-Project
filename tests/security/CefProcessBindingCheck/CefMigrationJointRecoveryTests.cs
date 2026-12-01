// SPDX-License-Identifier: MPL-2.0
using Veil.Shared;
using Veil.VolumeBroker;

internal static class CefMigrationJointRecoveryTests
{
    private static void Check(bool ok, string message)
    {
        if (!ok) throw new InvalidOperationException(message);
    }

    internal static void Run()
    {
        Guid store = Guid.NewGuid();
        var owner = new ClientIdentity(101, 1, "S-1-5-21-1-2-3-1001", @"C:\fixture\owner.exe", 123);
        var request = CefMigrationWireRequest.Create(Guid.NewGuid(), store, 0, 0, new byte[92], [1, 2]);
        var approval = CefMigrationApproval.Create(Guid.NewGuid(), request, owner, Guid.NewGuid(), DateTimeOffset.UtcNow.AddMinutes(-1));
        var migration = CefMigrationRecoveryEvidence.Create(CefMigrationRecoveryDisposition.Claimed,
            approval.CopyRecord(), approval.ClaimRecord());
        var empty = CefMigrationRecoveryEvidence.Create(CefMigrationRecoveryDisposition.Empty, [], []);
        var library = CefLibraryRecoveryReviewExport.Create(
            new CefLibraryRecoveryEvidence(store, CefLibraryRecoveryDisposition.ArmedAnchored, Enumerable.Repeat((byte)7, 32).ToArray()), [1]);
        var changedRegistration = CefLibraryRecoveryReviewExport.Create(
            new CefLibraryRecoveryEvidence(store, CefLibraryRecoveryDisposition.ArmedAnchored, Enumerable.Repeat((byte)7, 32).ToArray()), [2]);
        var changedAnchor = CefLibraryRecoveryReviewExport.Create(
            new CefLibraryRecoveryEvidence(store, CefLibraryRecoveryDisposition.ArmedPublished, Enumerable.Repeat((byte)8, 32).ToArray()), [1]);
        var foreign = CefLibraryRecoveryReviewExport.Create(
            new CefLibraryRecoveryEvidence(Guid.NewGuid(), CefLibraryRecoveryDisposition.ArmedAnchored, Enumerable.Repeat((byte)7, 32).ToArray()), [1]);

        foreach (string mode in new[] { "valid", "empty-pair", "first-missing", "middle-change", "last-change",
            "library-missing", "foreign-store", "registration-change", "anchor-change", "revoked", "late-cancel",
            "exception", "empty-store" })
        {
            int m = 0, l = 0;
            var order = new List<char>();
            using var stop = new CancellationTokenSource();
            CefMigrationRecoveryEvidence? Migration()
            {
                order.Add('M');
                m++;
                if (mode == "exception") throw new IOException("fixture observation failure");
                if (mode == "late-cancel" && m == 3) stop.Cancel();
                if (mode == "first-missing") return null;
                return mode == "empty-pair" || (mode == "middle-change" && m == 2) ||
                    (mode == "last-change" && m == 3) ? empty : migration;
            }
            CefLibraryRecoveryReviewExport? Library()
            {
                order.Add('L');
                l++;
                if (mode == "library-missing") return null;
                if (mode == "foreign-store") return foreign;
                if (mode == "registration-change" && l == 2) return changedRegistration;
                if (mode == "anchor-change" && l == 2) return changedAnchor;
                return library;
            }
            var result = CefMigrationJointRecoveryObservation.Observe(mode == "empty-store" ? Guid.Empty : store,
                Migration, Library, () => mode != "revoked" || l == 0, stop.Token);
            Check((result is not null) == (mode is "valid" or "empty-pair"), "Joint evidence: " + mode);
            if (result is null) continue;
            Check(new string(order.ToArray()) == "MLMLM" && result.Store == store, "Joint observation order");
            Check(result.Migration.CopyRecord().SequenceEqual((mode == "empty-pair" ? empty : migration).CopyRecord()) &&
                result.Library.CopyRecord().SequenceEqual(library.CopyRecord()), "Joint evidence binding");
            byte[] exact = result.CopyRecord();
            Check(CefMigrationJointRecoveryEvidence.Parse(exact).CopyRecord().SequenceEqual(exact), "Joint roundtrip");
            foreach (int offset in new[] { 0, 8, 8 + CefMigrationRecoveryEvidence.Size })
            {
                byte[] bad = exact.ToArray(); bad[offset] ^= 1;
                bool denied = false;
                try { _ = CefMigrationJointRecoveryEvidence.Parse(bad); }
                catch (InvalidDataException) { denied = true; }
                Check(denied, "Foreign joint evidence domain accepted");
            }
            exact[0] ^= 1;
            Check(result.CopyRecord()[0] == (byte)'V', "Joint evidence buffer exposed");
        }
        Console.WriteLine("PASS: paired migration/library recovery evidence (13 scenarios)");
    }
}
