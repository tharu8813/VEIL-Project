// SPDX-License-Identifier: MPL-2.0
using System.Diagnostics;
using Veil.VolumeBroker;

internal static class CefMigrationReviewerAuthorityTests
{
    private static void Reject(Action action, string mode)
    {
        bool refused = false;
        try { action(); }
        catch (UnauthorizedAccessException) { refused = true; }
        if (!refused) throw new InvalidOperationException("Reviewer launch authority admitted: " + mode);
    }

    internal static void Run()
    {
        var owner = new ClientIdentity(100, 1, "S-1-5-21-1-2-3-1001", @"C:\fixture\Veil.Desktop.exe", 10);
        var admin = new ClientIdentity(101, 1, "S-1-5-21-1-2-3-1002", @"C:\fixture\admin.exe", 20);
        string image = CefMigrationReviewPeerLease.InstalledReviewerPath;
        var source = new CefRecoveryAdministratorObservation(admin, 11, 12, 13, 0x3000,
            true, 2, false, false, true);
        var created = source with { Identity = admin with { ProcessId = 102, ImagePath = image, CreatedFileTime = 30 },
            TokenId = 14 };
        CefMigrationReviewerAuthorityPolicy.RequireCreated(source, created, owner, image);
        foreach (var (mode, candidate) in new (string, CefRecoveryAdministratorObservation)[]
        {
            ("same-process", created with { Identity = created.Identity with { ProcessId = admin.ProcessId } }),
            ("older-process", created with { Identity = created.Identity with { CreatedFileTime = 19 } }),
            ("wrong-logon", created with { AuthenticationId = 99 }),
            ("wrong-account", created with { Identity = created.Identity with { UserSid = "S-1-5-21-1-2-3-1003" } }),
            ("owner-account", created with { Identity = created.Identity with { UserSid = owner.UserSid } }),
            ("wrong-session", created with { Identity = created.Identity with { SessionId = 2 } }),
            ("wrong-image", created with { Identity = created.Identity with { ImagePath = admin.ImagePath } }),
            ("not-elevated", created with { Elevated = false }),
            ("filtered", created with { ElevationType = 3 }),
            ("different-elevation", created with { ElevationType = 1 }),
            ("restricted", created with { Restricted = true }),
            ("app-container", created with { AppContainer = true }),
            ("disabled-admin", created with { EnabledAdministrator = false }),
            ("system", created with { Identity = created.Identity with { UserSid = "S-1-5-18" } })
        })
            Reject(() => CefMigrationReviewerAuthorityPolicy.RequireCreated(source, candidate, owner, image), mode);
        Reject(() => CefMigrationReviewerAuthorityPolicy.RequireCreated(source with { EnabledAdministrator = false },
            created, owner, image), "source-not-admin");

        using var self = Process.GetCurrentProcess();
        var actual = Native.ObserveProcess(self.SafeHandle);
        Guid generation = Guid.NewGuid();
        Reject(() => { using var ignored = CefProcessTokenObserver.ReviewAdministratorLaunchLease.AcquireFixture(
            self.SafeHandle, actual, generation, () => true); }, "actual-owner-as-admin");
        Reject(() => { using var ignored = CefProcessTokenObserver.ReviewAdministratorLaunchLease.AcquireFixture(
            self.SafeHandle, actual, Guid.Empty, () => true); }, "empty-generation");
        Reject(() => { using var ignored = CefProcessTokenObserver.ReviewAdministratorLaunchLease.AcquireFixture(
            self.SafeHandle, actual, generation, () => false); }, "revoked-authorization");
        Console.WriteLine("PASS: exact independent administrator logon binding (16 policy cases, 3 native refusals)");
    }
}
