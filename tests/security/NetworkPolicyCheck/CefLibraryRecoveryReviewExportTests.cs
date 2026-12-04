// SPDX-License-Identifier: MPL-2.0
using System.Security.Cryptography;
using Veil.VolumeBroker;

internal static class CefLibraryRecoveryReviewExportTests
{
    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    private static void Reject(Action action)
    {
        bool refused = false;
        try { action(); }
        catch (InvalidDataException) { refused = true; }
        Check(refused, "Invalid review export accepted.");
    }

    internal static void Run()
    {
        Guid store = Guid.NewGuid();
        byte[] registration = "synthetic registration"u8.ToArray();
        byte[] digest = SHA256.HashData("evidence"u8), review = SHA256.HashData("review"u8);
        foreach (var disposition in Enum.GetValues<CefLibraryRecoveryDisposition>())
        {
            var evidence = new CefLibraryRecoveryEvidence(store, disposition, digest);
            var export = CefLibraryRecoveryReviewExport.Create(evidence, registration);
            byte[] bytes = export.CopyRecord();
            Check(bytes.Length == 89 && bytes[24] == (byte)disposition &&
                bytes.AsSpan(25, 32).SequenceEqual(SHA256.HashData(registration)) &&
                bytes.AsSpan(57, 32).SequenceEqual(digest), "Export layout mismatch.");
            var parsed = CefLibraryRecoveryReviewExport.Parse(bytes);
            bytes[0] ^= 1;
            Check(parsed.CopyRecord().SequenceEqual(export.CopyRecord()) && parsed.Store == store,
                "Export was externally mutable.");
            if (disposition != CefLibraryRecoveryDisposition.ArmedAnchored)
            {
                Check(!parsed.EligibleForReview, "Nonanchored evidence eligible.");
                Reject(() => parsed.BuildUnsignedApproval(review));
                continue;
            }
            Check(parsed.EligibleForReview, "Anchored evidence not eligible.");
            byte[] approval = parsed.BuildUnsignedApproval(review);
            Check(approval.SequenceEqual(CefLibraryRecoveryApprovalPackage.ReviewRecord(evidence, registration, review)),
                "Export approval differs from live binding.");
            using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            byte[] spki = signer.ExportSubjectPublicKeyInfo();
            byte[] signature = signer.SignData(CefLibrarySignedRecoveryReview.SigningMessage(approval),
                HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            CefLibraryRecoveryApprovalPackage.Assemble(approval, signature, spki, SHA256.HashData(spki),
                registration, evidence).Require(SHA256.HashData(spki), registration, evidence);
            Reject(() => parsed.BuildUnsignedApproval(new byte[32]));
            Reject(() => parsed.BuildUnsignedApproval(new byte[31]));
            Reject(() => CefLibraryRecoveryReviewExport.Parse(bytes));
            foreach (int offset in new[] { 8, 25, 57 })
            {
                byte[] corrupted = export.CopyRecord();
                Array.Clear(corrupted, offset, offset == 8 ? 16 : 32);
                Reject(() => CefLibraryRecoveryReviewExport.Parse(corrupted));
            }
            byte[] badState = export.CopyRecord();
            badState[24] = 5;
            Reject(() => CefLibraryRecoveryReviewExport.Parse(badState));
            Reject(() => CefLibraryRecoveryReviewExport.Parse(export.CopyRecord()[..^1]));
            Reject(() => CefLibraryRecoveryReviewExport.Parse([.. export.CopyRecord(), 0]));
        }
        Reject(() => CefLibraryRecoveryReviewExport.Create(new CefLibraryRecoveryEvidence(store,
            CefLibraryRecoveryDisposition.ArmedAnchored, digest), []));
        Console.WriteLine("PASS: detached review export layout, anchored-only unsigned approval and signature compatibility");
    }
}
