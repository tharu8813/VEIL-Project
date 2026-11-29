// SPDX-License-Identifier: MPL-2.0
using Veil.VolumeBroker;

internal static class CefRecoveryMaintenanceAdmissionTests
{
    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    private static void Reject(Action action)
    {
        bool refused = false;
        try { action(); }
        catch (Exception error) when (error is InvalidDataException or UnauthorizedAccessException) { refused = true; }
        Check(refused, "Invalid maintenance admission accepted.");
    }

    internal static void Run()
    {
        var owner = new ClientIdentity(10, 1, "S-1-5-21-1-2-3-1001", @"C:\VEIL\Desktop.exe", 100);
        var admin = new ClientIdentity(20, 1, "S-1-5-21-1-2-3-1002", @"C:\Windows\tool.exe", 200);
        var valid = new CefRecoveryAdministratorObservation(admin, 12, 13, 14, 0x3000, true, 2, false, false, true);
        byte[] frame = "VEILMNT1\u0001"u8.ToArray();
        Check(CefRecoveryMaintenanceRequest.Parse(frame) == CefRecoveryMaintenanceOperation.ExportReview, "Export request mismatch.");
        frame[8] = 2;
        Check(CefRecoveryMaintenanceRequest.Parse(frame) == CefRecoveryMaintenanceOperation.Finalize, "Finalize request mismatch.");
        Reject(() => CefRecoveryMaintenanceRequest.Parse(frame[..^1]));
        Reject(() => CefRecoveryMaintenanceRequest.Parse([.. frame, 0]));
        frame[8] = 3;
        Reject(() => CefRecoveryMaintenanceRequest.Parse(frame));
        frame[8] = 1;
        frame[0] ^= 1;
        Reject(() => CefRecoveryMaintenanceRequest.Parse(frame));

        foreach (var invalid in new[]
        {
            valid with { Identity = owner },
            valid with { Identity = admin with { UserSid = owner.UserSid } },
            valid with { Identity = admin with { SessionId = 2 } },
            valid with { Identity = admin with { UserSid = "S-1-5-18" } },
            valid with { AuthenticationId = 0 },
            valid with { TokenId = 0 },
            valid with { IntegrityRid = 0x2000 },
            valid with { Elevated = false },
            valid with { ElevationType = 3 },
            valid with { Restricted = true },
            valid with { AppContainer = true },
            valid with { EnabledAdministrator = false }
        }) Reject(() => CefRecoveryAdministratorPolicy.Require(invalid, owner));

        object generation = new();
        foreach (string fault in new[] { "success", "operation", "generation", "owner", "changed-token", "changed-logon", "changed-modification", "disconnected", "retired" })
        {
            var observed = valid;
            bool disconnected = false;
            var admission = new CefRecoveryMaintenanceAdmission(CefRecoveryMaintenanceOperation.ExportReview,
                generation, owner, valid, () => disconnected ? throw new IOException("Disconnected.") : observed);
            Check(!admission.Current(CefRecoveryMaintenanceOperation.ExportReview, generation, owner), "Unstarted maintenance accepted.");
            Check(admission.Begin(CefRecoveryMaintenanceOperation.ExportReview, generation, owner), "Valid maintenance refused.");
            if (fault == "changed-token") observed = valid with { TokenId = 99 };
            if (fault == "changed-logon") observed = valid with { AuthenticationId = 99 };
            if (fault == "changed-modification") observed = valid with { ModifiedId = 99 };
            if (fault == "disconnected") disconnected = true;
            if (fault == "retired") admission.Retire();
            bool current = admission.Current(
                fault == "operation" ? CefRecoveryMaintenanceOperation.Finalize : CefRecoveryMaintenanceOperation.ExportReview,
                fault == "generation" ? new object() : generation,
                fault == "owner" ? admin : owner);
            Check(current == (fault == "success"), "Maintenance live check mismatch: " + fault);
            observed = valid;
            disconnected = false;
            if (fault != "success")
                Check(!admission.Current(CefRecoveryMaintenanceOperation.ExportReview, generation, owner), "Retired maintenance revived.");
            Check(!admission.Begin(CefRecoveryMaintenanceOperation.ExportReview, generation, owner), "Maintenance admission reused.");
            admission.Retire();
        }
        Console.WriteLine("PASS: fixed maintenance frame, independent administrator and one-shot owner binding");
    }
}
