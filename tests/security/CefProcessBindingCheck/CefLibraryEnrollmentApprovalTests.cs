// SPDX-License-Identifier: MPL-2.0
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using Veil.VolumeBroker;

internal static class CefLibraryEnrollmentApprovalTests
{
    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    private static void Reject(Action action)
    {
        bool refused = false;
        try { action(); }
        catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException)
        { refused = true; }
        Check(refused, "Invalid or consumed enrollment approval was accepted.");
    }

    internal static void Run()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var sid = identity.User!;
        string extra = sid.Value is "S-1-5-18" or "S-1-5-32-544" ? "" : "(A;;FA;;;" + sid.Value + ")";
        var security = new FileSecurity();
        security.SetSecurityDescriptorSddlForm("O:" + sid.Value + "D:P(A;;FA;;;SY)(A;;FA;;;BA)" + extra);
        var store = Guid.NewGuid();
        byte[] registration = "synthetic registered identity"u8.ToArray();
        byte[] approval = new byte[CefLibraryEnrollmentApproval.Size];
        "VEILNEW1"u8.CopyTo(approval);
        Check(store.TryWriteBytes(approval.AsSpan(8, 16)), "Fixture store encoding failed.");
        SHA256.HashData(registration, approval.AsSpan(24, 32));
        SHA256.HashData("synthetic independent review only"u8, approval.AsSpan(56, 32));
        CefLibraryEnrollmentApproval.Require(approval, store, registration);
        Reject(() => CefLibraryEnrollmentApproval.Require(approval, Guid.NewGuid(), registration));
        Reject(() => CefLibraryEnrollmentApproval.Require(approval, store, "different"u8));
        Reject(() => CefLibraryEnrollmentApproval.Require(approval[..^1], store, registration));
        byte[] missingEvidence = (byte[])approval.Clone();
        Array.Clear(missingEvidence, 56, 32);
        Reject(() => CefLibraryEnrollmentApproval.Require(missingEvidence, store, registration));
        Reject(() => { using var ignored = CefLibraryEnrollmentApprovalLease.ClaimInstalled(store, registration, () => true); });

        foreach (string mode in new[] { "success", "missing", "wrong", "denied", "partial", "revoked" })
        {
            string directory = Directory.CreateTempSubdirectory("veil-approval-").FullName;
            string source = Path.Combine(directory, "library-enrollment.approval");
            string target = Path.Combine(directory, "library-enrollment.claim");
            try
            {
                if (mode != "missing")
                {
                    using var file = new FileInfo(source).Create(FileMode.CreateNew, FileSystemRights.FullControl,
                        FileShare.None, 4096, FileOptions.None, security);
                    file.Write(mode == "wrong" ? missingEvidence : approval);
                    file.Flush(true);
                }
                if (mode == "partial")
                {
                    using var file = new FileInfo(target).Create(FileMode.CreateNew, FileSystemRights.FullControl,
                        FileShare.None, 4096, FileOptions.None, security);
                    file.Flush(true);
                }
                bool Fresh() => mode != "denied" && (mode != "revoked" || !File.Exists(target));
                if (mode == "success")
                {
                    using (var lease = CefLibraryEnrollmentApprovalLease.ClaimFixture(directory, store, registration, Fresh, sid))
                    {
                        lease.RequireCurrent();
                        Reject(() => File.WriteAllBytes(source, approval));
                        Reject(() => File.Delete(target));
                    }
                }
                else Reject(() =>
                {
                    using var lease = CefLibraryEnrollmentApprovalLease.ClaimFixture(directory, store, registration, Fresh, sid);
                });
                Check(File.Exists(target) == (mode is "success" or "partial" or "revoked"),
                    "Unexpected enrollment claim evidence: " + mode);
                if (File.Exists(target))
                {
                    byte[] before = File.ReadAllBytes(target);
                    Check(mode == "partial" ? before.Length == 0 :
                        before.SequenceEqual(CefLibraryEnrollmentApproval.Claim(approval)), "Incorrect claim receipt.");
                    // A new session, with fresh authority, still cannot reuse a consumed claim.
                    Reject(() =>
                    {
                        using var again = CefLibraryEnrollmentApprovalLease.ClaimFixture(directory, store, registration, () => true, sid);
                    });
                    Check(File.ReadAllBytes(target).SequenceEqual(before), "Consumed approval claim was modified.");
                }
            }
            finally
            {
                File.Delete(target);
                File.Delete(source);
                Directory.Delete(directory);
            }
        }
        Console.WriteLine("PASS: independent approval binding and durable one-shot claim");
    }
}
