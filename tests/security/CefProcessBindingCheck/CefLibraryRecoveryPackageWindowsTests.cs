// SPDX-License-Identifier: MPL-2.0
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using Veil.VolumeBroker;

internal static class CefLibraryRecoveryPackageWindowsTests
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
        Check(refused, "Invalid recovery package accepted.");
    }

    internal static void Run()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var sid = identity.User!;
        string descriptor = "O:" + sid.Value + "D:P(A;;FA;;;SY)(A;;FA;;;BA)" +
            (sid.Value is "S-1-5-18" or "S-1-5-32-544" ? "" : "(A;;FA;;;" + sid.Value + ")");
        using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] spki = signer.ExportSubjectPublicKeyInfo(), pin = SHA256.HashData(spki);
        byte[] registration = "native package registration"u8.ToArray();
        var evidence = new CefLibraryRecoveryEvidence(Guid.NewGuid(), CefLibraryRecoveryDisposition.ArmedAnchored,
            SHA256.HashData("native package evidence"u8));
        byte[] approval = CefLibraryRecoveryApprovalPackage.ReviewRecord(evidence, registration, SHA256.HashData("review"u8));
        byte[] signature = signer.SignData(CefLibrarySignedRecoveryReview.SigningMessage(approval),
            HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        byte[] package = CefLibraryRecoveryApprovalPackage.Assemble(approval, signature, spki, pin,
            registration, evidence).CopyRecord();
        foreach (string fault in new[] { "success", "missing", "partial", "suffix", "wrong-binding", "bad-acl", "revoked", "pin-changed" })
        {
            string root = Directory.CreateTempSubdirectory("veil-recovery-package-").FullName;
            string path = Path.Combine(root, CefLibraryRecoveryPackageLease.FileName(evidence));
            bool live = true;
            byte[] trusted = pin.ToArray();
            CefLibraryRecoveryPackageLease Open() => CefLibraryRecoveryPackageLease.OpenFixture(root,
                evidence, sid, () => live, () => trusted.ToArray());
            try
            {
                if (fault == "missing")
                {
                    Reject(() => { using var ignored = Open(); });
                    Check(!File.Exists(path), "Missing package was created.");
                    continue;
                }
                byte[] bytes = package.ToArray();
                if (fault == "partial") bytes = bytes[..^1];
                if (fault == "suffix") bytes = [.. bytes, 0];
                if (fault == "wrong-binding") bytes[16] ^= 1;
                var security = new FileSecurity();
                security.SetSecurityDescriptorSddlForm(descriptor, AccessControlSections.Owner | AccessControlSections.Access);
                if (fault == "bad-acl")
                    security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier("S-1-1-0"),
                        FileSystemRights.ReadData, AccessControlType.Allow));
                using (var file = new FileInfo(path).Create(FileMode.CreateNew, FileSystemRights.FullControl,
                    FileShare.Read, 4096, FileOptions.None, security))
                { file.Write(bytes); file.Flush(true); }
                if (fault is "partial" or "suffix" or "wrong-binding" or "bad-acl")
                {
                    Reject(() => { using var ignored = Open(); });
                    Check(File.ReadAllBytes(path).SequenceEqual(bytes), "Invalid package evidence changed.");
                    continue;
                }
                using var lease = Open();
                Check(lease.ReadPackage().SequenceEqual(package) && lease.ReadTrustedDigest().SequenceEqual(pin),
                    "Protected package readback mismatch.");
                Reject(() => { using var denied = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.ReadWrite); });
                Reject(() => File.Delete(path));
                if (fault == "revoked")
                {
                    live = false;
                    Reject(() => lease.ReadPackage());
                    live = true;
                    Reject(() => lease.ReadPackage());
                }
                if (fault == "pin-changed")
                {
                    trusted[0] ^= 1;
                    bool refused = false;
                    try { CefLibraryRecoveryApprovalPackage.Parse(lease.ReadPackage()).Require(
                        lease.ReadTrustedDigest(), registration, evidence); }
                    catch (UnauthorizedAccessException) { refused = true; }
                    Check(refused, "Changed trust accepted package signature.");
                }
                Check(lease is not null && File.ReadAllBytes(path).SequenceEqual(bytes), "Package bytes changed.");
            }
            finally { Directory.Delete(root, recursive: true); }
        }
        Console.WriteLine("PASS: protected fixed recovery package custody, invalid file refusal and write exclusion");
    }
}
