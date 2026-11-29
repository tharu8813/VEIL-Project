// SPDX-License-Identifier: MPL-2.0
using System.Security.Cryptography;
using System.Security.Principal;
using Microsoft.Win32;
using Veil.VolumeBroker;

internal static class CefLibraryRecoveryReviewerTrustTests
{
    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    private static void Reject(Action action)
    {
        bool refused = false;
        try { action(); }
        catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or
            System.ComponentModel.Win32Exception or InvalidOperationException) { refused = true; }
        Check(refused, "Invalid reviewer trust accepted.");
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
        using var untrusted = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] spki = signer.ExportSubjectPublicKeyInfo(), pin = SHA256.HashData(spki);
        foreach (string fault in new[] { "success", "missing", "empty", "partial", "wrong-type", "wrong-length",
            "zero", "extra", "changed", "revoked" })
        {
            Guid fixture = Guid.NewGuid();
            string name = "VEIL.CefLibraryReviewer.AclFixture." + fixture.ToString("N");
            bool live = true;
            CefLibraryAnchorRegistryReader.RecoveryReviewerTrustLease Open() =>
                CefLibraryAnchorRegistryReader.RecoveryReviewerTrustLease.OpenFixture(fixture, sid, () => live);
            try
            {
                if (fault == "missing")
                {
                    Reject(() => { using var ignored = Open(); });
                    using var absent = software.OpenSubKey(name);
                    Check(absent is null, "Missing trust container was created.");
                    continue;
                }
                using var root = CefLibraryAnchorAclFixture.CreateNew(software, name, descriptor);
                using var leaf = fault == "empty" ? null : CefLibraryAnchorAclFixture.CreateNew(root, "Reviewer", descriptor);
                if (leaf is not null && fault != "partial")
                {
                    if (fault == "wrong-type") leaf.SetValue("SpkiSha256", "wrong", RegistryValueKind.String);
                    else leaf.SetValue("SpkiSha256", fault == "wrong-length" ? new byte[31] :
                        fault == "zero" ? new byte[32] : pin, RegistryValueKind.Binary);
                    if (fault == "extra") leaf.SetValue("Extra", 1);
                    leaf.Flush();
                }
                if (fault is "empty" or "partial" or "wrong-type" or "wrong-length" or "zero" or "extra")
                {
                    Reject(() => { using var ignored = Open(); });
                    continue;
                }
                using var trust = Open();
                byte[] detached = trust.ReadTrustedDigest();
                detached[0] ^= 1;
                Check(trust.ReadTrustedDigest().SequenceEqual(pin), "Trust pin was externally mutable.");
                if (fault == "changed" || fault == "revoked")
                {
                    if (fault == "changed") { leaf!.SetValue("SpkiSha256", SHA256.HashData(untrusted.ExportSubjectPublicKeyInfo()), RegistryValueKind.Binary); leaf.Flush(); }
                    else live = false;
                    Reject(() => trust.ReadTrustedDigest());
                    live = true;
                    Reject(() => trust.ReadTrustedDigest());
                    continue;
                }
                var evidence = new CefLibraryRecoveryEvidence(Guid.NewGuid(), CefLibraryRecoveryDisposition.ArmedAnchored,
                    SHA256.HashData("synthetic trust evidence"u8));
                byte[] registration = "synthetic registration"u8.ToArray();
                byte[] approval = new byte[CefLibraryRecoveryApproval.Size];
                "VEILREC1"u8.CopyTo(approval);
                Check(evidence.Store.TryWriteBytes(approval.AsSpan(8, 16)), "Cannot encode store.");
                SHA256.HashData(registration, approval.AsSpan(24, 32));
                evidence.CopyFingerprint().CopyTo(approval, 56);
                SHA256.HashData("independent review"u8, approval.AsSpan(88, 32));
                byte[] Sign(ECDsa key) => key.SignData(CefLibrarySignedRecoveryReview.SigningMessage(approval),
                    HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
                CefLibrarySignedRecoveryReview.Require(approval, Sign(signer), spki, trust.ReadTrustedDigest(), registration, evidence);
                Reject(() => CefLibrarySignedRecoveryReview.Require(approval, Sign(untrusted),
                    untrusted.ExportSubjectPublicKeyInfo(), trust.ReadTrustedDigest(), registration, evidence));
            }
            finally { software.DeleteSubKeyTree(name, throwOnMissingSubKey: false); }
        }
        Console.WriteLine("PASS: protected reviewer trust pin, live rechecks and independent signature trust");
    }
}
