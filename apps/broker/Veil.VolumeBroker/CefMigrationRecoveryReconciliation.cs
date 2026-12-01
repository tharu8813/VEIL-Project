// SPDX-License-Identifier: MPL-2.0
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;

namespace Veil.VolumeBroker;

// Diagnostic classification only. Even a matching historical signature
// cannot establish past timeliness, grant a new permit or prove repair.
internal enum CefMigrationRecoveryReconciliationResult
{
    Unresolved, Empty, MatchedHistoricalSignature
}

internal static class CefMigrationRecoveryReconciliation
{
    internal static bool MatchesHistoricalSignature(CefMigrationRecoveryConsumedRecord proof, Guid expectedStore,
        Func<CefMigrationMatchedRecoveryEvidence?> observeMatched, Func<byte[]> observePin, Func<bool> current)
    {
        try
        {
            if (expectedStore == Guid.Empty || !current()) return false;
            var request = proof.Request;
            if (request.Store != expectedStore) return false;
            byte[] evidence = request.Evidence.CopyRecord(), decision = proof.CopyDecision(),
                signature = proof.CopySignature(), key = proof.CopyPublicKey();
            if (!CryptographicOperations.FixedTimeEquals(request.CreateDecision(), decision)) return false;
            byte[] pin = SHA256.HashData(key);
            bool Trusted() => current() && CryptographicOperations.FixedTimeEquals(pin, observePin()) && current();
            bool Same() => current() && observeMatched() is { } observed && observed.Store == expectedStore &&
                CryptographicOperations.FixedTimeEquals(evidence, observed.CopyRecord()) && current();
            if (!Trusted() || !Same()) return false;
            using var verifier = ECDsa.Create();
            verifier.ImportSubjectPublicKeyInfo(key, out int consumed);
            if (consumed != key.Length || verifier.KeySize != 256 ||
                verifier.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7" ||
                !key.AsSpan().SequenceEqual(verifier.ExportSubjectPublicKeyInfo()) ||
                !verifier.VerifyData(CefMigrationSignedRecoveryDecision.SigningMessage(decision), signature,
                    HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)) return false;
            // No clock substitution or call to the live verification session.
            // An expired decision can match historical evidence only.
            return Trusted() && Same() && Trusted() && current();
        }
        catch (Exception error) when (error is not OutOfMemoryException) { return false; }
    }


    // Historical matching is diagnostic even when both signatures are valid.
    // The historical generation/expiry are signed evidence, not live authority.
    internal static bool MatchesHistoricalIntent(CefMigrationRecoveryResumeIntent intent,
        CefMigrationRecoveryConsumedRecord original, Guid expectedStore,
        Func<CefMigrationMatchedRecoveryEvidence?> observeMatched, Func<byte[]> observePin, Func<bool> current)
    {
        try
        {
            if (expectedStore == Guid.Empty || !current()) return false;
            var review = intent.Review;
            byte[] key = intent.CopyPublicKey(), pin = SHA256.HashData(key);
            if (review.Store != expectedStore || original.Request.Store != expectedStore ||
                !CryptographicOperations.FixedTimeEquals(review.Proof.CopyRecord(), original.CopyRecord()) ||
                !CryptographicOperations.FixedTimeEquals(key, original.CopyPublicKey())) return false;
            bool Trusted() => current() && CryptographicOperations.FixedTimeEquals(pin, observePin()) && current();
            bool Historical() => MatchesHistoricalSignature(original, expectedStore, observeMatched, observePin, current);
            if (!Trusted() || !Historical() || !Trusted()) return false;
            using var verifier = ECDsa.Create();
            verifier.ImportSubjectPublicKeyInfo(key, out int consumed);
            if (consumed != key.Length || verifier.KeySize != 256 ||
                verifier.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7" ||
                !key.AsSpan().SequenceEqual(verifier.ExportSubjectPublicKeyInfo()) ||
                !verifier.VerifyData(CefMigrationRecoveryResumeSession.SigningMessage(review.CopyRequest()),
                    intent.CopySignature(), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)) return false;
            return Trusted() && Historical() && Trusted() && current();
        }
        catch (Exception error) when (error is not OutOfMemoryException) { return false; }
    }

#if VEIL_CEF_BROKER || VEIL_CEF_PROFILE_ACCESS_TEST
    // Dormant diagnostic adapter. Caller holds broker serial and retained
    // authenticated owner and independent administrator custody.
    internal static CefMigrationRecoveryReconciliationResult InspectInstalled(Guid expectedStore, ClientIdentity owner,
        CefProcessTokenObserver.LaunchTokenLease token, SafeProcessHandle administratorProcess,
        CefRecoveryAdministratorObservation administrator, Func<bool> ownerCurrent,
        Func<bool> administratorCurrent, Func<Func<bool>, CefRegisteredProfileLease> openProfile,
        CancellationToken cancellation = default,
        Func<CefMigrationRecoveryConsumedRecord, Func<bool>, bool>? inspectVerified = null)
    {
        try
        {
            bool Current()
            {
                if (cancellation.IsCancellationRequested || !ownerCurrent() || !administratorCurrent()) return false;
                CefMigrationApprovalLease.RequireService();
                token.RequireCurrent();
                if (token.VerifiedMigrationOwner() != owner) return false;
                CefRecoveryAdministratorPolicy.RequireSame(administrator,
                    CefProcessTokenObserver.ObserveReviewAdministratorPrimary(administratorProcess, administrator.Identity), owner);
                return ownerCurrent() && administratorCurrent() && !cancellation.IsCancellationRequested;
            }
            if (expectedStore == Guid.Empty || !Current()) return CefMigrationRecoveryReconciliationResult.Unresolved;
            using var trust = CefLibraryAnchorRegistryReader.RecoveryReviewerTrustLease.OpenMigrationRecoveryInstalled(Current);
            return CefMigrationRecoveryConsumptionFile.InspectInstalled(Current, (proof, retained) =>
                MatchesHistoricalSignature(proof, expectedStore,
                    () => CefMigrationJointRecoveryObservation.ReadMatchedInstalled(expectedStore, owner, token,
                        administratorProcess, administrator, retained, administratorCurrent, openProfile, cancellation),
                    trust.ReadTrustedDigest, retained) &&
                (inspectVerified is null || (retained() && inspectVerified(proof, retained) && retained())));
        }
        catch (Exception error) when (error is not OutOfMemoryException)
        { return CefMigrationRecoveryReconciliationResult.Unresolved; }
    }
    // Both records stay open through the fresh evidence and pin checks.
    // No detached record can resume a live session or clear quarantine.
    internal static CefMigrationRecoveryReconciliationResult InspectIntentInstalled(Guid expectedStore, ClientIdentity owner,
        CefProcessTokenObserver.LaunchTokenLease token, SafeProcessHandle administratorProcess,
        CefRecoveryAdministratorObservation administrator, Func<bool> ownerCurrent,
        Func<bool> administratorCurrent, Func<Func<bool>, CefRegisteredProfileLease> openProfile,
        CancellationToken cancellation = default)
    {
        try
        {
            bool Current()
            {
                if (cancellation.IsCancellationRequested || !ownerCurrent() || !administratorCurrent()) return false;
                CefMigrationApprovalLease.RequireService();
                token.RequireCurrent();
                if (token.VerifiedMigrationOwner() != owner) return false;
                CefRecoveryAdministratorPolicy.RequireSame(administrator,
                    CefProcessTokenObserver.ObserveReviewAdministratorPrimary(administratorProcess, administrator.Identity), owner);
                return ownerCurrent() && administratorCurrent() && !cancellation.IsCancellationRequested;
            }
            if (expectedStore == Guid.Empty || !Current()) return CefMigrationRecoveryReconciliationResult.Unresolved;
            using var trust = CefLibraryAnchorRegistryReader.RecoveryReviewerTrustLease.OpenMigrationRecoveryInstalled(Current);
            return CefMigrationRecoveryResumeIntentFile.InspectIntentInstalled(Current, (intent, retainedIntent) =>
                CefMigrationRecoveryConsumptionFile.InspectInstalled(retainedIntent, (proof, retainedBoth) =>
                    MatchesHistoricalIntent(intent, proof, expectedStore,
                        () => CefMigrationJointRecoveryObservation.ReadMatchedInstalled(expectedStore, owner, token,
                            administratorProcess, administrator, retainedBoth, administratorCurrent, openProfile, cancellation),
                        trust.ReadTrustedDigest, retainedBoth))
                == CefMigrationRecoveryReconciliationResult.MatchedHistoricalSignature);
        }
        catch (Exception error) when (error is not OutOfMemoryException)
        { return CefMigrationRecoveryReconciliationResult.Unresolved; }
    }

#endif
}
