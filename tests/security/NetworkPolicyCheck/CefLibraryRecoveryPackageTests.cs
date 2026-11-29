// SPDX-License-Identifier: MPL-2.0
using System.Security.Cryptography;
using Veil.VolumeBroker;

internal static class CefLibraryRecoveryPackageTests
{
    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    private sealed class Source(byte[] package, byte[] pin) : ICefLibraryRecoveryApprovalPackageSource
    {
        internal byte[] Package = package, Pin = pin;
        public byte[] ReadPackage() => Package.ToArray();
        public byte[] ReadTrustedDigest() => Pin.ToArray();
    }

    private sealed class Claims : ICefLibraryRecoveryClaimStorage
    {
        internal byte[]? Record;
        internal Action? AfterCreate;
        public bool Exists(string slot) => Record is not null;
        public bool CreateNewFlushed(string slot, ReadOnlySpan<byte> claim)
        {
            if (Record is not null) return false;
            Record = claim.ToArray();
            AfterCreate?.Invoke();
            return true;
        }
        public byte[]? ReadRecord(string slot) => Record?.ToArray();
    }

    internal static void Run()
    {
        using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] spki = signer.ExportSubjectPublicKeyInfo(), pin = SHA256.HashData(spki);
        byte[] registration = "package registration"u8.ToArray();
        var evidence = new CefLibraryRecoveryEvidence(Guid.NewGuid(), CefLibraryRecoveryDisposition.ArmedAnchored,
            SHA256.HashData("package evidence"u8));
        byte[] review = CefLibraryRecoveryApprovalPackage.ReviewRecord(evidence, registration, SHA256.HashData("review"u8));
        byte[] signature = signer.SignData(CefLibrarySignedRecoveryReview.SigningMessage(review),
            HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        var package = CefLibraryRecoveryApprovalPackage.Assemble(review, signature, spki, pin, registration, evidence);
        Check(package.CopyRecord().Length == 283, "Invalid fixed package size.");
        byte[] detached = package.CopyRecord();
        detached[0] ^= 1;
        package.Require(pin, registration, evidence);
        foreach (string fault in new[] { "success", "header", "truncated", "suffix", "signature", "pin",
            "registration", "evidence", "before-claim-package-change", "after-claim-package-change", "after-claim-pin-change" })
        {
            var source = new Source(package.CopyRecord(), pin.ToArray());
            var claims = new Claims();
            byte[] registered = registration.ToArray();
            var reviewed = evidence;
            if (fault == "header") source.Package[0] ^= 1;
            if (fault == "truncated") source.Package = source.Package[..^1];
            if (fault == "suffix") source.Package = [.. source.Package, 0];
            if (fault == "signature") source.Package[128] ^= 1;
            if (fault == "pin") source.Pin[0] ^= 1;
            if (fault == "registration") registered[0] ^= 1;
            if (fault == "evidence") reviewed = new CefLibraryRecoveryEvidence(evidence.Store,
                evidence.Disposition, SHA256.HashData("different"u8));
            if (fault == "after-claim-package-change") claims.AfterCreate = () => source.Package[0] ^= 1;
            if (fault == "after-claim-pin-change") claims.AfterCreate = () => source.Pin[0] ^= 1;
            CefLibraryRecoveryEvidence Observe()
            {
                if (fault == "before-claim-package-change") source.Package[0] ^= 1;
                return evidence;
            }
            var tx = new CefLibraryPackagedRecoveryClaim();
            var result = tx.Claim(source, registered, reviewed, Observe, claims, () => true);
            bool consumed = fault is "success" or "after-claim-package-change" or "after-claim-pin-change";
            Check(result == (fault == "success" ? CefLibraryRecoveryClaimResult.Claimed :
                consumed ? CefLibraryRecoveryClaimResult.RecoveryRequired : CefLibraryRecoveryClaimResult.Refused)
                && (claims.Record is not null) == consumed, "Packaged claim mismatch: " + fault);
            Check(tx.Claim(source, registration, evidence, () => evidence, claims, () => true) ==
                CefLibraryRecoveryClaimResult.Refused, "Packaged transaction reused.");
            if (consumed)
                Check(new CefLibraryPackagedRecoveryClaim().Claim(new Source(package.CopyRecord(), pin),
                    registration, evidence, () => evidence, claims, () => true) ==
                    CefLibraryRecoveryClaimResult.RecoveryRequired, "Restored package bypassed consumed slot.");
        }
        Console.WriteLine("PASS: fixed recovery package, live trust and approval checks, one-shot claim");
    }
}
