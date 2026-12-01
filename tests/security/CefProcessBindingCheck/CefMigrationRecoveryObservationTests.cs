// SPDX-License-Identifier: MPL-2.0
using System.Security.AccessControl;
using System.Security.Principal;
using Veil.Shared;
using Veil.VolumeBroker;

internal static class CefMigrationRecoveryObservationTests
{
    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    internal static void Run()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var sid = identity.User!;
        var owner = new ClientIdentity(101, 1, "S-1-5-21-1-2-3-1001", @"C:\fixture\owner.exe", 123);
        var admin = new ClientIdentity(102, 1, "S-1-5-21-1-2-3-1002", @"C:\fixture\admin.exe", 124);
        var observation = new CefRecoveryAdministratorObservation(admin, 12, 13, 14, 0x3000, true, 2, false, false, true);
        var request = CefMigrationWireRequest.Create(Guid.NewGuid(), Guid.NewGuid(), 0, 0, new byte[92], [1, 2]);
        // Old records remain evidence even when expired, never authorization.
        var approval = CefMigrationApproval.Create(Guid.NewGuid(), request, owner, Guid.NewGuid(), DateTimeOffset.UtcNow.AddMinutes(-1));
        byte[] record = approval.CopyRecord();
        byte[] claim = approval.ClaimRecord();
        byte[] bound = CefMigrationBoundClaim.Create(approval, request).CopyRecord();
        byte[] corrupt = bound.ToArray(); corrupt[8] ^= 1;
        byte[] foreign = bound.ToArray(); foreign[^1] ^= 1;
        string stem = "library-migration-" + approval.Id.ToString("N");
        string extra = sid.Value is "S-1-5-18" or "S-1-5-32-544" ? "" : "(A;OICI;FA;;;" + sid.Value + ")";
        string fileExtra = sid.Value is "S-1-5-18" or "S-1-5-32-544" ? "" : "(A;;FA;;;" + sid.Value + ")";
        foreach (string mode in new[] { "empty", "stage", "published", "claimed", "partial", "wrong-stage",
            "wrong-claim", "orphan-claim", "mixed", "unknown", "same-user", "token-change", "owner-revoked", "inventory-change", "bound-claim", "bound-corrupt", "bound-partial", "bound-foreign", "scope-success", "scope-legacy", "scope-empty",
            "scope-false", "scope-inventory", "scope-revoke", "scope-throw", "scope-approval-success", "scope-approval-empty" })
        {
            string directory = Directory.CreateTempSubdirectory("veil-migration-observation-").FullName;
            var ds = new DirectorySecurity();
            ds.SetSecurityDescriptorSddlForm("O:" + sid.Value + "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)" + extra);
            new DirectoryInfo(directory).SetAccessControl(ds);
            var fs = new FileSecurity();
            fs.SetSecurityDescriptorSddlForm("O:" + sid.Value + "D:P(A;;FA;;;SY)(A;;FA;;;BA)" + fileExtra);
            var expectedFiles = new Dictionary<string, byte[]>();
            void Add(string name, byte[] bytes)
            {
                using var file = new FileInfo(Path.Combine(directory, name)).Create(FileMode.CreateNew,
                    FileSystemRights.FullControl, FileShare.None, 4096, FileOptions.None, fs);
                file.Write(bytes);
                file.Flush(true);
                expectedFiles.Add(name, bytes);
            }
            try
            {
                if (mode is "stage" or "partial" or "wrong-stage" or "mixed")
                    Add(mode == "wrong-stage" ? "library-migration-" + Guid.NewGuid().ToString("N") + ".stage" : stem + ".stage",
                        mode == "partial" ? record[..^1] : record);
                if (mode is not ("empty" or "scope-empty" or "scope-approval-empty" or "stage" or "partial" or "wrong-stage" or "orphan-claim" or "unknown"))
                    Add("library-migration.approval", record);
                if (mode is "claimed" or "wrong-claim" or "orphan-claim")
                    Add(stem + ".claim", mode == "wrong-claim" ? new byte[32] : claim);
                if (mode.StartsWith("bound-", StringComparison.Ordinal))
                    Add(stem + ".claim", mode switch
                    {
                        "bound-claim" => bound,
                        "bound-corrupt" => corrupt,
                        "bound-partial" => bound[..^1],
                        _ => foreign
                    });
                if (mode.StartsWith("scope-", StringComparison.Ordinal) && mode is not ("scope-empty" or "scope-approval-empty"))
                    Add(stem + ".claim", mode == "scope-legacy" ? claim : bound);
                if (mode == "unknown") Add("library-migration-unknown", [1]);
                int samples = 0;
                var initial = mode == "same-user" ? observation with { Identity = admin with { UserSid = owner.UserSid } } : observation;
                CefRecoveryAdministratorObservation Observe()
                {
                    samples++;
                    if (mode == "inventory-change" && samples == 2) Add(stem + ".stage", record);
                    return mode == "token-change" && samples > 1 ? initial with { TokenId = 99 } : initial;
                }
                bool live = true;
                int correlations = 0;
                Func<bool>? retained = null;
                bool Correlate(CefMigrationBoundClaim consumed, Func<bool> current)
                {
                    correlations++;
                    retained = current;
                    Check(current() && consumed.CopyRecord().SequenceEqual(bound), "Bound scope request mismatch");
                    foreach (string name in new[] { "library-migration.approval", stem + ".claim" })
                    {
                        bool denied = false;
                        try { using var write = new FileStream(Path.Combine(directory, name), FileMode.Open, FileAccess.Write); }
                        catch (IOException) { denied = true; }
                        Check(denied, "Bound recovery handle not retained");
                    }
                    if (mode == "scope-inventory") Add(stem + ".stage", record);
                    if (mode == "scope-revoke") live = false;
                    if (mode == "scope-throw") throw new IOException("fixture correlation failure");
                    return mode != "scope-false";
                }
                var result = CefMigrationRecoveryObservation.ReadFixture(directory, owner, initial, Observe,
                    () => live && (mode != "owner-revoked" || samples == 0), sid,
                    mode.StartsWith("scope-", StringComparison.Ordinal) && !mode.StartsWith("scope-approval-", StringComparison.Ordinal) ? Correlate : null,
                    mode.StartsWith("scope-approval-", StringComparison.Ordinal) ? (observedApproval, consumed, check) =>
                    {
                        Check(observedApproval.CopyRecord().SequenceEqual(record), "Retained approval bytes mismatch.");
                        return Correlate(consumed, check);
                    } : null);
                Check(correlations == (mode.StartsWith("scope-", StringComparison.Ordinal) &&
                    mode is not ("scope-legacy" or "scope-empty" or "scope-approval-empty") ? 1 : 0), "Unexpected bound scope dispatch");
                if (retained is not null) Check(!retained(), "Bound scope authority escaped");
                CefMigrationRecoveryDisposition? expected = mode switch
                {
                    "empty" => CefMigrationRecoveryDisposition.Empty,
                    "stage" => CefMigrationRecoveryDisposition.StagedOnly,
                    "published" => CefMigrationRecoveryDisposition.PublishedOnly,
                    "claimed" => CefMigrationRecoveryDisposition.Claimed,
                    "bound-claim" or "scope-success" or "scope-approval-success" => CefMigrationRecoveryDisposition.BoundClaimed,
                    _ => null
                };
                Check(result?.Disposition == expected, "Recovery observation: " + mode);
                if (result is not null)
                {
                    var roundtrip = CefMigrationRecoveryEvidence.Parse(result.CopyRecord());
                    Check(roundtrip.CopyRecord().SequenceEqual(result.CopyRecord()), "Recovery export changed");
                    byte[] changed = result.CopyRecord(); changed[8] = 255;
                    bool denied = false;
                    try { _ = CefMigrationRecoveryEvidence.Parse(changed); }
                    catch (InvalidDataException) { denied = true; }
                    Check(denied, "Unknown recovery status admitted");
                }
                Check(Directory.EnumerateFileSystemEntries(directory).Count() == expectedFiles.Count &&
                    expectedFiles.All(pair => File.ReadAllBytes(Path.Combine(directory, pair.Key)).SequenceEqual(pair.Value)),
                    "Recovery observation altered evidence");
            }
            finally { Directory.Delete(directory, true); }
        }
        Console.WriteLine("PASS: read-only migration recovery evidence (25 scenarios)");
    }
}
