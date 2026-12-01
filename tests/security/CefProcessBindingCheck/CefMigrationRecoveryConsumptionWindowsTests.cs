// SPDX-License-Identifier: MPL-2.0
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using Veil.Shared;
using Veil.VolumeBroker;

internal static class CefMigrationRecoveryConsumptionWindowsTests
{
    private static void Check(bool ok, string message)
    {
        if (!ok) throw new InvalidOperationException(message);
    }

    internal static void Run()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var sid = identity.User ?? throw new InvalidOperationException("Fixture SID missing.");
        Guid store = Guid.NewGuid(), generation = Guid.NewGuid();
        var owner = new ClientIdentity(101, 1, sid.Value, @"C:\fixture\owner.exe", 123);
        var wire = CefMigrationWireRequest.Create(Guid.NewGuid(), store, 0, 0, new byte[92], [1, 2]);
        var approval = CefMigrationApproval.Create(Guid.NewGuid(), wire, owner, generation, DateTimeOffset.UtcNow.AddMinutes(-1));
        var migration = CefMigrationRecoveryEvidence.Create(CefMigrationRecoveryDisposition.BoundClaimed,
            approval.CopyRecord(), CefMigrationBoundClaim.Create(approval, wire).CopyRecord());
        var library = CefLibraryRecoveryReviewExport.Create(new CefLibraryRecoveryEvidence(store,
            CefLibraryRecoveryDisposition.ArmedAnchored, Enumerable.Repeat((byte)7, 32).ToArray()), [1]);
        var matched = CefMigrationMatchedRecoveryEvidence.Create(migration, library);
        using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = CefMigrationRecoveryReviewRequest.Create(matched, RandomNumberGenerator.GetBytes(32), DateTimeOffset.UtcNow.AddMinutes(1));
        byte[] decision = request.CreateDecision();
        byte[] signed = signer.SignData(CefMigrationSignedRecoveryDecision.SigningMessage(decision),
            HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        var proof = CefMigrationRecoveryConsumedRecord.Create(request.CopyRecord(), decision, signed, signer.ExportSubjectPublicKeyInfo());
        var refused = CefMigrationRecoveryConsumptionResult.Refused;
        var uncertain = CefMigrationRecoveryConsumptionResult.ConsumptionUncertain;
        foreach (string mode in new[] { "success", "partial", "unknown", "directory", "revoked-before", "revoked-create", "unprotected" })
        {
            string directory = Directory.CreateTempSubdirectory("veil-recovery-consumption-").FullName;
            string path = Path.Combine(directory, CefMigrationRecoveryConsumptionFile.Name);
            string extra = sid.Value is "S-1-5-18" or "S-1-5-32-544" ? "" : "(A;OICI;FA;;;" + sid.Value + ")";
            var security = new DirectorySecurity();
            security.SetSecurityDescriptorSddlForm("O:" + sid.Value + "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)" + extra +
                (mode == "unprotected" ? "(A;OICI;FA;;;BU)" : ""));
            new DirectoryInfo(directory).SetAccessControl(security);
            try
            {
                if (mode == "partial") File.WriteAllBytes(path, [17]);
                if (mode == "unknown") File.WriteAllBytes(Path.Combine(directory, "migration-recovery-unknown"), [19]);
                if (mode == "directory") Directory.CreateDirectory(path);
                bool Current() => mode != "revoked-before" && (mode != "revoked-create" || !File.Exists(path));
                var result = CefMigrationRecoveryConsumptionFile.WriteFixture(directory, proof, Current, sid);
                var expected = mode switch
                {
                    "success" => CefMigrationRecoveryConsumptionResult.Consumed,
                    "partial" or "unknown" or "directory" or "revoked-create" => uncertain,
                    _ => refused
                };
                Check(result == expected, "Recovery consumption file: " + mode + " " + result);
                if (mode == "success") Check(File.ReadAllBytes(path).SequenceEqual(proof.CopyRecord()), "Exact proof not persisted.");
                if (mode == "partial") Check(File.ReadAllBytes(path).SequenceEqual(new byte[] { 17 }), "Partial proof overwritten.");
                if (mode == "revoked-create") Check(File.Exists(path) && new FileInfo(path).Length == 0, "Interrupted creation lost.");
                if (mode == "unknown") Check(File.ReadAllBytes(Path.Combine(directory, "migration-recovery-unknown")).SequenceEqual(new byte[] { 19 }), "Unknown proof changed.");
                if (expected != refused)
                {
                    Check(CefMigrationRecoveryConsumptionFile.WriteFixture(directory, proof, () => true, sid) == uncertain,
                        "Restart admitted existing recovery consumption evidence.");
                }
                else Check(!File.Exists(path), "Refused write created proof.");
            }
            finally { Directory.Delete(directory, true); }
        }
        Console.WriteLine("PASS: protected recovery consumption and restart quarantine (7 scenarios)");
    }
}
