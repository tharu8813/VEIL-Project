// SPDX-License-Identifier: MPL-2.0
using Veil.Shared;
using Veil.VolumeBroker;

internal static class CefMigrationApprovalPolicyTests
{
    private static void Check(bool value, string message)
    {
        if (!value) throw new InvalidOperationException(message);
    }

    internal static void Run()
    {
        foreach (string allowed in new[] { "https://example.invalid/", "http://localhost:8080/",
            "https://127.0.0.1/path", "http://[::1]:8080/", "https://example.invalid/a%20b?q=x#part",
            "HTTPS://example.invalid/path" })
            Check(CefMigrationUrlPolicy.Allowed(allowed), "Valid migration metadata URL rejected: " + allowed);
        foreach (string denied in new[] { "", "example.invalid", "https:", "https:///path",
            "file:///C:/private", "javascript:alert(1)", "data:text/html,test", "veil://history",
            "https://user:secret@example.invalid/", "https://@example.invalid/", "https://%65xample.invalid/",
            "https://example.invalid\\other", "https://example.invalid/a b", "https://example.invalid/\u202e",
            "https://example.invalid/%00", "https://example.invalid/%7f", "https://example.invalid/%xy",
            "https://example.invalid:0/", "https://example.invalid:65536/", "https://example.invalid/" + new string('a', 2048) })
            Check(!CefMigrationUrlPolicy.Allowed(denied), "Invalid migration metadata URL accepted.");

        var owner = new ClientIdentity(101, 1, "S-1-5-21-1-2-3-1001", @"C:\Program Files\VEIL\Veil.Desktop.exe", 123456);
        var generation = Guid.NewGuid();
        var store = Guid.NewGuid();
        var now = DateTimeOffset.UnixEpoch.AddDays(20000);
        byte[] anchor = new byte[92], candidate = [1, 2, 3];
        CefMigrationWireRequest Request(Guid? destination = null, int position = 0, ulong revision = 0,
            byte[]? root = null, byte[]? payload = null) =>
            CefMigrationWireRequest.Create(Guid.NewGuid(), destination ?? store, position, revision,
                root ?? anchor, payload ?? candidate);
        var request = Request();
        var approval = CefMigrationApproval.Create(Guid.NewGuid(), request, owner, generation, now.AddMinutes(2));
        var record = approval.CopyRecord();
        var parsed = CefMigrationApproval.Parse(record);
        Check(parsed.Id == approval.Id && parsed.Matches(request, owner, generation, now) &&
            parsed.Matches(Request(), owner, generation, now), "Exact approval or independent request nonce rejected.");
        foreach (var changed in new[] { Request(destination: Guid.NewGuid()), Request(position: 1),
            Request(position: 1, revision: 1), Request(root: [..new byte[91], 1]),
            Request(payload: [1, 2, 4]), Request(payload: [1, 2, 3, 4]) })
            Check(!parsed.Matches(changed, owner, generation, now), "Foreign destination or candidate approved.");
        foreach (var changed in new[] { owner with { ProcessId = 102 }, owner with { SessionId = 2 },
            owner with { UserSid = owner.UserSid + "0" }, owner with { ImagePath = owner.ImagePath + ".old" },
            owner with { CreatedFileTime = 123457 } })
            Check(!parsed.Matches(request, changed, generation, now), "Foreign owner approved.");
        Check(!parsed.Matches(request, owner, Guid.NewGuid(), now), "New unlock reused old approval.");
        Check(!parsed.Matches(request, owner, generation, now.AddMinutes(2)), "Expired approval accepted.");
        Check(!parsed.Matches(request, owner, generation, now.AddMinutes(-4)), "Overlong approval accepted.");
        Check(parsed.ClaimRecord().Length == 32 && parsed.ClaimRecord().SequenceEqual(approval.ClaimRecord()),
            "Claim record mismatch.");

        var bound = CefMigrationBoundClaim.Create(approval, request);
        var boundBytes = bound.CopyRecord();
        Check(boundBytes.Length == 160 &&
            CefMigrationBoundClaim.Parse(approval, boundBytes).Request.CopyRecord().SequenceEqual(request.CopyRecord()),
            "Bound claim lost exact consumed request.");
        var newNonce = Request();
        Check(CefMigrationBoundClaim.Create(approval, newNonce).Request.RequestId == newNonce.RequestId,
            "Claim must retain actual consumed nonce.");
        foreach (var foreign in new[] { Request(destination: Guid.NewGuid()), Request(position: 1),
            Request(position: 1, revision: 1), Request(root: [..new byte[91], 1]), Request(payload: [1, 2, 4]) })
        {
            bool denied = false;
            try { _ = CefMigrationBoundClaim.Create(approval, foreign); }
            catch (InvalidDataException) { denied = true; }
            Check(denied, "Foreign candidate bound to claim.");
        }
        foreach (int offset in new[] { 0, 8, 40, 64, 80, 92, 124, 128, 159 })
        {
            byte[] corrupt = boundBytes.ToArray(); corrupt[offset] ^= 1;
            bool denied = false;
            try { _ = CefMigrationBoundClaim.Parse(approval, corrupt); }
            catch (InvalidDataException) { denied = true; }
            Check(denied, "Corrupt bound claim accepted at " + offset);
        }
        foreach (byte[] invalid in new[] { boundBytes[..^1], [..boundBytes, 0], approval.ClaimRecord() })
        {
            bool denied = false;
            try { _ = CefMigrationBoundClaim.Parse(approval, invalid); }
            catch (InvalidDataException) { denied = true; }
            Check(denied, "Malformed or legacy claim accepted as bound.");
        }
        boundBytes[0] ^= 1;
        Check(bound.CopyRecord()[0] == (byte)'V', "Bound claim buffer exposed.");

        foreach (byte[] invalid in new[] { record[..^1], [..record, 0], new byte[96] })
        {
            bool refused = false;
            try { _ = CefMigrationApproval.Parse(invalid); }
            catch (InvalidDataException) { refused = true; }
            Check(refused, "Malformed approval record accepted.");
        }
        var altered = record.ToArray();
        altered[24] ^= 1;
        Check(!CefMigrationApproval.Parse(altered).Matches(request, owner, generation, now), "Tampered candidate approved.");
        Console.WriteLine("PASS: closed migration URL policy and exact candidate, owner, unlock and expiry approval binding");
    }
}
