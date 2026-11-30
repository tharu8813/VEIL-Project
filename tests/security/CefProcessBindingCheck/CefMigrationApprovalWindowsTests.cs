// SPDX-License-Identifier: MPL-2.0
using System.Security.AccessControl;
using System.Security.Principal;
using Veil.Shared;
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
                    Check(mode == "partial" ? observed.Length == 0 : observed.SequenceEqual(approval.ClaimRecord()),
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
        Console.WriteLine("PASS: protected migration approval and irreversible exact one-shot claim");
    }
}
