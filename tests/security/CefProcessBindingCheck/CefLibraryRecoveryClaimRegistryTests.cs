// SPDX-License-Identifier: MPL-2.0
using System.Security.Cryptography;
using System.Security.Principal;
using Microsoft.Win32;
using Veil.VolumeBroker;

internal static class CefLibraryRecoveryClaimRegistryTests
{
    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    internal static void Run()
    {
        using var identity = WindowsIdentity.GetCurrent();
        string sid = identity.User!.Value;
        string descriptor = "O:" + sid + "D:P(A;;KA;;;SY)(A;;KA;;;BA)" +
            (sid is "S-1-5-18" or "S-1-5-32-544" ? "" : "(A;;KA;;;" + sid + ")");
        using var hive = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Registry64);
        using var software = hive.OpenSubKey("SOFTWARE", writable: true)!;
        using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] spki = signer.ExportSubjectPublicKeyInfo(), pin = SHA256.HashData(spki);
        byte[] registration = "synthetic registry registration"u8.ToArray();
        foreach (string fault in new[] { "success", "after-create", "after-write", "bad-signature", "missing-container" })
        {
            Guid fixture = Guid.NewGuid(), store = Guid.NewGuid();
            string name = "VEIL.CefLibraryClaim.AclFixture." + fixture.ToString("N");
            var evidence = new CefLibraryRecoveryEvidence(store, CefLibraryRecoveryDisposition.ArmedAnchored,
                SHA256.HashData("synthetic registry evidence"u8));
            string slot = CefLibraryRecoveryClaimRecord.Slot(evidence);
            byte[] approval = new byte[CefLibraryRecoveryApproval.Size];
            "VEILREC1"u8.CopyTo(approval);
            Check(store.TryWriteBytes(approval.AsSpan(8, 16)), "Store encoding failed.");
            SHA256.HashData(registration, approval.AsSpan(24, 32));
            evidence.CopyFingerprint().CopyTo(approval, 56);
            SHA256.HashData("synthetic review"u8, approval.AsSpan(88, 32));
            byte[] Sign(byte[] bytes) => signer.SignData(CefLibrarySignedRecoveryReview.SigningMessage(bytes),
                HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            try
            {
                if (fault == "missing-container")
                {
                    bool refused = false;
                    try { using var ignored = CefLibraryAnchorRegistryReader.RecoveryClaimLease.OpenFixture(fixture, sid, evidence, () => true); }
                    catch (System.ComponentModel.Win32Exception) { refused = true; }
                    using var absent = software.OpenSubKey(name);
                    Check(refused && absent is null, "Missing claim container was created.");
                    continue;
                }
                using var container = CefLibraryAnchorAclFixture.CreateNew(software, name, descriptor);
                byte[] signature = Sign(approval);
                if (fault == "bad-signature") signature[0] ^= 1;
                using (var lease = CefLibraryAnchorRegistryReader.RecoveryClaimLease.OpenFixture(fixture, sid, evidence,
                    () => true, fault == "after-create", fault == "after-write"))
                {
                    var result = new CefLibraryRecoveryClaimTransaction().Claim(approval, signature, spki, pin,
                        registration, evidence, () => evidence, lease, () => true);
                    Check(result == (fault == "success" ? CefLibraryRecoveryClaimResult.Claimed :
                        fault == "bad-signature" ? CefLibraryRecoveryClaimResult.Refused : CefLibraryRecoveryClaimResult.RecoveryRequired),
                        "Registry claim receipt mismatch: " + fault);
                }
                if (fault == "bad-signature")
                {
                    Check(container.SubKeyCount == 0, "Invalid signature consumed claim.");
                    continue;
                }
                byte[]? before;
                using (var leaf = container.OpenSubKey(slot))
                {
                    Check(leaf is not null, "Interrupted claim slot lost.");
                    before = leaf!.GetValue("Claim") as byte[];
                    Check(fault == "after-create" ? before is null && leaf.ValueCount == 0 :
                        before is not null && before.SequenceEqual(CefLibraryRecoveryClaimRecord.Create(evidence, approval, pin)),
                        "Durable claim bytes mismatch.");
                }
                using (var fresh = CefLibraryAnchorRegistryReader.RecoveryClaimLease.OpenFixture(fixture, sid, evidence, () => true))
                {
                    byte[] renewed = approval.ToArray();
                    SHA256.HashData("different review"u8, renewed.AsSpan(88, 32));
                    Check(new CefLibraryRecoveryClaimTransaction().Claim(renewed, Sign(renewed), spki, pin,
                        registration, evidence, () => evidence, fresh, () => true) == CefLibraryRecoveryClaimResult.RecoveryRequired,
                        "Fresh registry lease reused claim.");
                }
                using (var leaf = container.OpenSubKey(slot))
                {
                    byte[]? after = leaf!.GetValue("Claim") as byte[];
                    Check(before is null ? after is null : after is not null && before.SequenceEqual(after),
                        "Fresh claim attempt altered evidence.");
                }
            }
            finally { software.DeleteSubKeyTree(name, throwOnMissingSubKey: false); }
        }
        Console.WriteLine("PASS: protected recovery claim registry create-only flush and partial replay refusal");
    }
}
