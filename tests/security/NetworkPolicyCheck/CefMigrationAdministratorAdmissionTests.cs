// SPDX-License-Identifier: MPL-2.0
using Veil.Shared;
using Veil.VolumeBroker;

internal static class CefMigrationAdministratorAdmissionTests
{
    private static void Check(bool ok, string message)
    {
        if (!ok) throw new InvalidOperationException(message);
    }

    internal static void Run()
    {
        var owner = new ClientIdentity(100, 1, "S-1-5-21-1-2-3-1001", @"C:\fixture\owner.exe", 101);
        var admin = new ClientIdentity(200, 1, "S-1-5-21-1-2-3-1002", @"C:\fixture\admin.exe", 201);
        var observed = new CefRecoveryAdministratorObservation(admin, 12, 13, 14, 0x3000, true, 2, false, false, true);
        var generation = new object();
        var approval = Guid.NewGuid();
        var request = CefMigrationWireRequest.Create(Guid.NewGuid(), Guid.NewGuid(), 0, 0, new byte[92], [1, 2]);
        var other = CefMigrationWireRequest.Create(Guid.NewGuid(), request.StoreId, 0, 0, new byte[92], [1, 2]);
        byte[] frame = new byte[CefMigrationAdministratorRequest.Size];
        "VEILMRA1"u8.CopyTo(frame);
        request.CopyRecord().CopyTo(frame, 8);
        Check(CefMigrationAdministratorRequest.Parse(frame).CopyRecord().SequenceEqual(request.CopyRecord()), "Frame changed");
        foreach (byte[] malformed in new[] { frame[..^1], frame.Concat(new byte[1]).ToArray(), request.CopyRecord(), frame.Select((b, i) => i == 0 ? (byte)0 : b).ToArray() })
        {
            try { _ = CefMigrationAdministratorRequest.Parse(malformed); }
            catch (InvalidDataException) { continue; }
            throw new InvalidOperationException("Malformed administrator frame accepted");
        }
        foreach (string mode in new[] { "valid", "foreign-request", "foreign-owner", "foreign-generation",
            "foreign-approval", "empty-approval", "same-account", "wrong-session", "not-elevated",
            "changed-token", "changed-logon", "peer-exit", "retired" })
        {
            var initial = mode switch
            {
                "same-account" => observed with { Identity = admin with { UserSid = owner.UserSid } },
                "wrong-session" => observed with { Identity = admin with { SessionId = 2 } },
                "not-elevated" => observed with { Elevated = false },
                _ => observed
            };
            var live = initial;
            bool failObservation = false;
            var lease = new CefMigrationAdministratorAdmission(request, initial,
                () => failObservation ? throw new IOException("Peer exited") : live);
            Check(!lease.Current(generation, owner, approval, request), "Unbound authorization");
            var startApproval = mode == "empty-approval" ? Guid.Empty : approval;
            bool admitted = lease.Begin(generation, owner, startApproval, request);
            bool expected = mode is not ("empty-approval" or "same-account" or "wrong-session" or "not-elevated");
            Check(admitted == expected, "Admission: " + mode);
            Check(!lease.Begin(generation, owner, approval, request), "Reused administrator admission");
            if (mode == "changed-token") live = live with { TokenId = 22 };
            if (mode == "changed-logon") live = live with { AuthenticationId = 23 };
            if (mode == "peer-exit") failObservation = true;
            if (mode == "retired") lease.Retire();
            bool current = lease.Current(mode == "foreign-generation" ? new object() : generation,
                mode == "foreign-owner" ? owner with { ProcessId = 101 } : owner,
                mode == "foreign-approval" ? Guid.NewGuid() : approval,
                mode == "foreign-request" ? other : request);
            Check(current == (mode == "valid"), "Live proposal authority: " + mode);
            live = initial;
            failObservation = false;
            if (mode != "valid") Check(!lease.Current(generation, owner, approval, request), "Failed admission revived");
            lease.Retire();
            Check(!lease.Current(generation, owner, approval, request), "Retired admission revived");
        }
        Console.WriteLine("PASS: migration administrator proposal admission (13 authority cases and 4 malformed frames)");
    }
}
