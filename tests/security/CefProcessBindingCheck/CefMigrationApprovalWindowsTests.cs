// SPDX-License-Identifier: MPL-2.0
using System.Security.AccessControl;
using System.Security.Principal;
using Veil.Shared;
using Veil.Desktop;
using Veil.VolumeBroker;

// Disposable filesystem fixture. Never consumes installed approval or touches a profile.
internal static class CefMigrationApprovalWindowsTests
{
    private static void Check(bool ok, string message)
    {
        if (!ok) throw new InvalidOperationException(message);
    }

    private static void Reject(Action action)
    {
        bool denied = false;
        try { action(); }
        catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException)
        { denied = true; }
        Check(denied, "Invalid or consumed migration approval admitted.");
    }

    internal static void Run()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var sid = identity.User!;
        var owner = new ClientIdentity(101, 1, sid.Value, @"C:\fixture\Veil.Desktop.exe", 123456);
        Guid generation = Guid.NewGuid(), store = Guid.NewGuid();
        var request = CefMigrationWireRequest.Create(Guid.NewGuid(), store, 0, 0, new byte[92], "candidate"u8);
        var replay = CefMigrationWireRequest.Create(Guid.NewGuid(), store, 0, 0, new byte[92], "candidate"u8);
        var foreign = CefMigrationWireRequest.Create(Guid.NewGuid(), store, 0, 0, new byte[92], "foreign"u8);
        string extra = sid.Value is "S-1-5-18" or "S-1-5-32-544" ? "" : "(A;;FA;;;" + sid.Value + ")";
        var security = new FileSecurity();
        security.SetSecurityDescriptorSddlForm("O:" + sid.Value + "D:P(A;;FA;;;SY)(A;;FA;;;BA)" + extra);
        foreach (string mode in new[] { "success", "missing", "wrong-candidate", "wrong-generation",
            "expired", "denied", "partial", "revoked", "short", "bad-acl" })
        {
            string directory = Directory.CreateTempSubdirectory("veil-migration-approval-").FullName;
            var approval = CefMigrationApproval.Create(Guid.NewGuid(), request, owner, generation,
                DateTimeOffset.UtcNow.AddMinutes(mode == "expired" ? -1 : 2));
            string source = Path.Combine(directory, "library-migration.approval");
            string claim = Path.Combine(directory, "library-migration-" + approval.Id.ToString("N") + ".claim");
            try
            {
                if (mode != "missing")
                {
                    byte[] record = approval.CopyRecord();
                    if (mode == "bad-acl") File.WriteAllBytes(source, record);
                    else
                    {
                        using var file = new FileInfo(source).Create(FileMode.CreateNew, FileSystemRights.FullControl,
                            FileShare.None, 4096, FileOptions.None, security);
                        file.Write(mode == "short" ? record[..^1] : record);
                        file.Flush(true);
                    }
                }
                if (mode == "partial")
                {
                    using var file = new FileInfo(claim).Create(FileMode.CreateNew, FileSystemRights.FullControl,
                        FileShare.None, 4096, FileOptions.None, security);
                    file.Flush(true);
                }
                bool Current() => mode != "denied" && (mode != "revoked" || !File.Exists(claim));
                if (mode == "success")
                {
                    using var lease = CefMigrationApprovalLease.ClaimFixture(directory, request, owner, generation, Current, sid);
                    lease.RequireCurrent();
                    Reject(() => File.WriteAllBytes(source, approval.CopyRecord()));
                    Reject(() => File.Delete(claim));
                }
                else Reject(() =>
                {
                    using var lease = CefMigrationApprovalLease.ClaimFixture(directory,
                        mode == "wrong-candidate" ? foreign : request, owner,
                        mode == "wrong-generation" ? Guid.NewGuid() : generation, Current, sid);
                });
                Check(File.Exists(claim) == (mode is "success" or "partial" or "revoked"),
                    "Unexpected migration claim evidence: " + mode);
                if (File.Exists(claim))
                {
                    byte[] observed = File.ReadAllBytes(claim);
                    Check(mode == "partial" ? observed.Length == 0 : observed.SequenceEqual(CefMigrationBoundClaim.Create(approval, request).CopyRecord()),
                        "Migration claim changed.");
                    Reject(() =>
                    {
                        using var again = CefMigrationApprovalLease.ClaimFixture(directory, replay, owner, generation, () => true, sid);
                    });
                    Check(File.ReadAllBytes(claim).SequenceEqual(observed), "Consumed migration claim overwritten.");
                }
            }
            finally
            {
                File.Delete(claim);
                File.Delete(source);
                Directory.Delete(directory);
            }
        }
        RunPublisher(sid, owner);
        Console.WriteLine("PASS: protected migration approval and irreversible exact one-shot claim");
    }
    private static void RunPublisher(SecurityIdentifier sid, ClientIdentity owner)
    {
        var generation = Guid.NewGuid();
        var store = Guid.NewGuid();
        var anchor = CefLibraryAnchorState.CreateGenesis(store, "approval-publication-fixture"u8.ToArray());
        var baseline = CefMigrationBaseline.FromAuthenticated(store, anchor.CopyRecord(), null);
        var source = new CefLibraryProjection(new[] { new PageEntry("bookmark", "https://example.invalid/",
            DateTimeOffset.UnixEpoch) }, [], []);
        byte[] candidate = CefLibraryMigrationPayload.Encode(new(1, source), CefMigrationUrlPolicy.Allowed);
        var request = CefMigrationWireRequest.Create(Guid.NewGuid(), store, 0, 0, anchor.CopyRecord(), candidate);
        foreach (string mode in new[] { "success", "existing", "denied-review", "revoked-review",
            "cancelled-review", "revoked-stage", "destination-race", "unprotected-directory",
            "orphan-stage", "orphan-claim", "unknown-evidence", "approval-with-stage" })
        {
            string directory = Directory.CreateTempSubdirectory("veil-approval-publisher-").FullName;
            string destination = Path.Combine(directory, "library-migration.approval");
            string extra = sid.Value is "S-1-5-18" or "S-1-5-32-544" ? "" : "(A;OICI;FA;;;" + sid.Value + ")";
            var security = new DirectorySecurity();
            security.SetSecurityDescriptorSddlForm("O:" + sid.Value + "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)" + extra +
                (mode == "unprotected-directory" ? "(A;OICI;FA;;;BU)" : ""));
            new DirectoryInfo(directory).SetAccessControl(security);
            using var cancellation = new CancellationTokenSource();
            bool live = true;
            int reviews = 0;
            var issuer = new CefMigrationApprovalIssuer(owner, generation, () => live, () => baseline, () => source);
            var publisher = new CefMigrationApprovalPublisher();
            bool Current() => live && (mode != "revoked-stage" ||
                !Directory.EnumerateFiles(directory, "*.stage").Any());
            bool Review(CefMigrationApprovalReview value)
            {
                reviews++;
                Check(value.StoreId == store && value.Candidate.Revision == 1, "Publisher reviewed foreign candidate.");
                if (mode == "revoked-review") live = false;
                if (mode == "cancelled-review") cancellation.Cancel();
                if (mode == "destination-race") File.WriteAllBytes(destination, [42]);
                return mode != "denied-review";
            }
            try
            {
                if (mode is "existing" or "approval-with-stage") File.WriteAllBytes(destination, [42]);
                string? orphan = mode switch
                {
                    "orphan-stage" or "approval-with-stage" => Path.Combine(directory, "library-migration-old.stage"),
                    "orphan-claim" => Path.Combine(directory, "library-migration-old.claim"),
                    "unknown-evidence" => Path.Combine(directory, "library-migration-unrecognized"),
                    _ => null
                };
                if (orphan is not null) File.WriteAllBytes(orphan, [17]);
                var result = publisher.PublishFixture(directory, issuer, request, candidate, owner, generation,
                    Review, Current, sid, cancellation.Token);
                var expected = mode switch
                {
                    "success" => CefMigrationApprovalPublicationResult.Published,
                    "destination-race" or "revoked-stage" or "orphan-stage" or "orphan-claim" or
                        "unknown-evidence" or "approval-with-stage" => CefMigrationApprovalPublicationResult.PublicationUncertain,
                    _ => CefMigrationApprovalPublicationResult.Refused
                };
                Check(result == expected, "Approval publisher outcome: " + mode + " " + result);
                Check(reviews == (mode is "existing" or "unprotected-directory" or "orphan-stage" or
                    "orphan-claim" or "unknown-evidence" or "approval-with-stage" ? 0 : 1), "Unexpected approval review.");
                if (mode != "unprotected-directory")
                {
                    using var pins = CefMigrationApprovalPublisher.DirectoryPins.Open(directory, sid);
                    var evidence = pins.ObservePublicationEvidence();
                    var expectedEvidence = mode switch
                    {
                        "success" or "existing" => CefMigrationPublicationEvidence.ApprovalPresent,
                        "revoked-stage" or "destination-race" or "orphan-stage" or "orphan-claim" or
                            "unknown-evidence" or "approval-with-stage" => CefMigrationPublicationEvidence.Interrupted,
                        _ => CefMigrationPublicationEvidence.Empty
                    };
                    Check(evidence == expectedEvidence, "Restart evidence classification: " + mode);
                }
                if (orphan is not null)
                    Check(File.ReadAllBytes(orphan).SequenceEqual(new byte[] { 17 }), "Restart evidence was modified.");
                if (mode is "revoked-stage" or "destination-race" or "orphan-stage" or "orphan-claim" or
                    "unknown-evidence" or "approval-with-stage")
                {
                    var freshIssuer = new CefMigrationApprovalIssuer(owner, Guid.NewGuid(), () => true, () => baseline, () => source);
                    Check(new CefMigrationApprovalPublisher().PublishFixture(directory, freshIssuer, request, candidate,
                        owner, Guid.NewGuid(), _ => throw new InvalidOperationException("Restart must not review"),
                        () => true, sid) == CefMigrationApprovalPublicationResult.PublicationUncertain,
                        "New publisher admitted unresolved evidence.");
                }
                if (mode == "success")
                {
                    var approval = CefMigrationApproval.Parse(File.ReadAllBytes(destination));
                    Check(approval.Matches(request, owner, generation, DateTimeOffset.UtcNow),
                        "Published record did not match reviewed request.");
                    using (var lease = CefMigrationApprovalLease.ClaimFixture(directory, request, owner, generation,
                        () => true, sid))
                        lease.RequireCurrent();
                    Reject(() =>
                    {
                        using var duplicate = CefMigrationApprovalLease.ClaimFixture(directory, request, owner,
                            generation, () => true, sid);
                    });
                    Check(!Directory.EnumerateFiles(directory, "*.stage").Any(), "Published stage remained.");
                }
                else if (mode is "existing" or "destination-race" or "approval-with-stage")
                    Check(File.ReadAllBytes(destination).SequenceEqual(new byte[] { 42 }), "Existing approval overwritten.");
                else Check(!File.Exists(destination), "Refused review exposed approval.");
                Check(publisher.PublishFixture(directory, issuer, request, candidate, owner, generation,
                    Review, () => true, sid) == CefMigrationApprovalPublicationResult.Refused, "Publisher replay admitted.");
            }
            finally
            {
                foreach (string path in Directory.EnumerateFiles(directory)) File.Delete(path);
                Directory.Delete(directory);
            }
        }
        Console.WriteLine("PASS: protected approval publication and existing claim compatibility (12 scenarios; restart evidence quarantine)");
    }
}
