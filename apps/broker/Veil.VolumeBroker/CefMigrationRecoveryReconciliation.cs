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

// Observed states only. Neither state proves the marker caused the journal
// change, past timeliness, or physical durability; neither grants authority.
internal enum CefMigrationCompletionRestartState
{
    Unresolved, ArmedObserved, CleanObserved
}

internal sealed record CefMigrationCompletionRestartObservation(CefMigrationCompletionRestartState State,
    CefMigrationTransactionMatch.CompletionPlan Plan);

internal sealed record CefMigrationCompletionRestartEvidence(CefMigrationCompletionRestartState State,
    CefMigrationCompletionObservation Observation);

internal static class CefMigrationCompletionReconciliation
{
    // Each sample must independently derive the historical armed evidence
    // from retained claim, registration and actual authenticated chain,
    // not simply return the evidence supplied by the signed package.
    internal static CefMigrationCompletionRestartState Classify(CefMigrationCompletionExecutionRecord execution,
        CefMigrationRecoveryResumeIntent intent, CefMigrationRecoveryConsumedRecord original, Guid expectedStore,
        Func<CefMigrationCompletionRestartEvidence?> observe, Func<byte[]> observePin, Func<bool> current,
        CefMigrationCompletionExecutionRecord? expectedExecution = null)
    {
        var unresolved = CefMigrationCompletionRestartState.Unresolved;
        try
        {
            if (expectedStore == Guid.Empty || !current()) return unresolved;
            // A result query for a particular attempt must match every byte
            // of its marker, not merely the store or the same clean plan.
            if (expectedExecution is not null && !MatchesExpectedExecution(execution, expectedExecution))
                return unresolved;
            var review = execution.Review;
            byte[] key = execution.CopyPublicKey(), pin = SHA256.HashData(key);
            if (review.Store != expectedStore ||
                !CryptographicOperations.FixedTimeEquals(review.Intent.CopyRecord(), intent.CopyRecord()) ||
                !CryptographicOperations.FixedTimeEquals(key, intent.CopyPublicKey())) return unresolved;
            byte[] expectedPlan = CefMigrationCompletionAuthorization.DigestPlan(review.Observation, expectedStore);
            var state = unresolved;
            bool Trusted() => current() && CryptographicOperations.FixedTimeEquals(pin, observePin()) && current();
            CefMigrationMatchedRecoveryEvidence? Evidence()
            {
                if (!current() || observe() is not { } fresh ||
                    fresh.State is not (CefMigrationCompletionRestartState.ArmedObserved or CefMigrationCompletionRestartState.CleanObserved) ||
                    !CryptographicOperations.FixedTimeEquals(expectedPlan,
                        CefMigrationCompletionAuthorization.DigestPlan(fresh.Observation, expectedStore)) || !current()) return null;
                if (state == unresolved) state = fresh.State;
                if (state != fresh.State) return null;
                return fresh.Observation.Evidence;
            }
            bool History() => CefMigrationRecoveryReconciliation.MatchesHistoricalIntent(intent, original, expectedStore,
                Evidence, observePin, current);
            if (!Trusted() || !History() || !Trusted()) return unresolved;
            using var verifier = ECDsa.Create();
            verifier.ImportSubjectPublicKeyInfo(key, out int consumed);
            if (consumed != key.Length || verifier.KeySize != 256 ||
                verifier.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7" ||
                !key.AsSpan().SequenceEqual(verifier.ExportSubjectPublicKeyInfo()) ||
                !verifier.VerifyData(CefMigrationCompletionAuthorization.SigningMessage(review.CopyRequest()),
                    execution.CopySignature(), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
                return unresolved;
            return Trusted() && History() && Trusted() && current() ? state : unresolved;
        }
        catch (Exception error) when (error is not OutOfMemoryException) { return unresolved; }
    }

    internal static bool MatchesExpectedExecution(CefMigrationCompletionExecutionRecord actual,
        CefMigrationCompletionExecutionRecord expected) =>
        CryptographicOperations.FixedTimeEquals(actual.CopyRecord(), expected.CopyRecord());

#if VEIL_CEF_BROKER || VEIL_CEF_PROFILE_ACCESS_TEST
    // All three protected files stay retained through repeated installed
    // observations. Caller retains broker serialization and owner/admin
    // custody; this adapter does not expose a product endpoint.
    internal static CefMigrationCompletionRestartState ClassifyInstalled(Guid expectedStore, ClientIdentity owner,
        CefProcessTokenObserver.LaunchTokenLease token, SafeProcessHandle administratorProcess,
        CefRecoveryAdministratorObservation administrator, Func<bool> ownerCurrent,
        Func<bool> administratorCurrent, Func<Func<bool>, CefRegisteredProfileLease> openProfile,
        CancellationToken cancellation = default, CefMigrationCompletionExecutionRecord? expectedExecution = null)
    {
        var unresolved = CefMigrationCompletionRestartState.Unresolved;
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
            if (expectedStore == Guid.Empty || !Current()) return unresolved;
            using var trust = CefLibraryAnchorRegistryReader.RecoveryReviewerTrustLease.OpenMigrationRecoveryInstalled(Current);
            var result = unresolved;
            var read = CefMigrationCompletionExecutionFile.InspectExecutionInstalled(Current, (execution, retainedExecution) =>
                (expectedExecution is null || MatchesExpectedExecution(execution, expectedExecution)) &&
                retainedExecution() && CefMigrationRecoveryResumeIntentFile.InspectIntentInstalled(retainedExecution, (intent, retainedIntent) =>
                    CefMigrationRecoveryConsumptionFile.InspectInstalled(retainedIntent, (proof, retainedAll) =>
                    {
                        result = Classify(execution, intent, proof, expectedStore,
                            () => CefMigrationJointRecoveryObservation.ReadRestartInstalled(expectedStore, owner, token,
                                administratorProcess, administrator, retainedAll, administratorCurrent, openProfile,
                                execution.Review.Observation.Plan, cancellation), trust.ReadTrustedDigest, retainedAll, expectedExecution);
                        return result != unresolved && retainedAll();
                    }) == CefMigrationRecoveryReconciliationResult.MatchedHistoricalSignature)
                == CefMigrationRecoveryReconciliationResult.MatchedHistoricalSignature);
            return read == CefMigrationRecoveryReconciliationResult.MatchedHistoricalSignature && Current() ? result : unresolved;
        }
        catch (Exception error) when (error is not OutOfMemoryException) { return unresolved; }
    }
#endif
}

// Fixed, unsigned diagnostic report for an authenticated administrator
// channel. Matching request bytes correlate a response; they do not
// authenticate its sender or grant cleanup, replay or activation authority.
internal sealed class CefMigrationCompletionResultReport
{
    internal const int ChallengeSize = 32;
    internal const int Size = 73;
    private readonly byte[] record;
    private CefMigrationCompletionResultReport(byte[] record) => this.record = record;

    internal CefMigrationCompletionRestartState State => record[8] == 1
        ? CefMigrationCompletionRestartState.ArmedObserved : CefMigrationCompletionRestartState.CleanObserved;
    internal byte[] CopyRecord() => record.ToArray();

    internal static bool ValidChallenge(ReadOnlySpan<byte> challenge) =>
        challenge.Length == ChallengeSize && challenge.IndexOfAnyExcept((byte)0) >= 0;

    // Trusted synchronous classifier must independently verify the exact
    // marker and current storage. No report for unresolved/unknown state.
    // Caller must retain broker serialization through delivery preparation.
    internal static CefMigrationCompletionResultReport? Observe(CefMigrationCompletionExecutionRecord expected,
        ReadOnlyMemory<byte> challenge, Func<CefMigrationCompletionRestartState> classify, Func<bool> current)
    {
        try
        {
            if (!ValidChallenge(challenge.Span)) return null;
            byte[] nonce = challenge.ToArray();
            if (!ValidChallenge(nonce) || !current()) return null;
            var state = classify();
            if (state is not (CefMigrationCompletionRestartState.ArmedObserved or
                CefMigrationCompletionRestartState.CleanObserved) || !current()) return null;
            byte[] bytes = new byte[Size];
            "VEILMFR1"u8.CopyTo(bytes);
            bytes[8] = state == CefMigrationCompletionRestartState.ArmedObserved ? (byte)1 : (byte)2;
            nonce.CopyTo(bytes, 9);
            SHA256.HashData(expected.CopyRecord(), bytes.AsSpan(41, 32));
            return current() ? ParseExpected(bytes, nonce, expected) : null;
        }
        catch (Exception error) when (error is not OutOfMemoryException) { return null; }
    }

    // Context validation ONLY. Accept reports solely from the independently
    // authenticated broker response to a fresh, one-request challenge.
    // A forged report with matching fields is not detectable by parsing.
    internal static CefMigrationCompletionResultReport ParseExpected(ReadOnlySpan<byte> bytes,
        ReadOnlySpan<byte> challenge, CefMigrationCompletionExecutionRecord expected)
    {
        if (bytes.Length != Size || !ValidChallenge(challenge))
            throw new InvalidDataException("Invalid completion result length or challenge.");
        byte[] owned = bytes.ToArray();
        if (!owned.AsSpan(0, 8).SequenceEqual("VEILMFR1"u8) ||
            owned[8] is not (1 or 2) ||
            !CryptographicOperations.FixedTimeEquals(owned.AsSpan(9, 32), challenge) ||
            !CryptographicOperations.FixedTimeEquals(owned.AsSpan(41, 32), SHA256.HashData(expected.CopyRecord())))
            throw new InvalidDataException("Invalid completion result binding.");
        return new(owned);
    }
}

// One read-only query, bound to a fresh random challenge and the exact
// execution marker digest. No raw signed record or mutation opcode travels.
internal sealed class CefMigrationCompletionResultQuery
{
    internal const int Size = 72;
    private readonly byte[] record;
    private CefMigrationCompletionResultQuery(byte[] record) => this.record = record;
    internal byte[] CopyRecord() => record.ToArray();
    internal byte[] CopyChallenge() => record.AsSpan(8, 32).ToArray();

    internal static CefMigrationCompletionResultQuery Create(CefMigrationCompletionExecutionRecord expected)
    {
        byte[] bytes = new byte[Size];
        "VEILMFQ1"u8.CopyTo(bytes);
        RandomNumberGenerator.Fill(bytes.AsSpan(8, 32));
        SHA256.HashData(expected.CopyRecord(), bytes.AsSpan(40, 32));
        return Parse(bytes);
    }

    internal static CefMigrationCompletionResultQuery Parse(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != Size) throw new InvalidDataException("Invalid result query size.");
        byte[] owned = bytes.ToArray();
        if (!owned.AsSpan(0, 8).SequenceEqual("VEILMFQ1"u8) ||
            !CefMigrationCompletionResultReport.ValidChallenge(owned.AsSpan(8, 32)) ||
            owned.AsSpan(40, 32).IndexOfAnyExcept((byte)0) < 0)
            throw new InvalidDataException("Invalid result query binding.");
        return new(owned);
    }

    internal bool Matches(CefMigrationCompletionExecutionRecord expected) =>
        CryptographicOperations.FixedTimeEquals(record.AsSpan(40, 32), SHA256.HashData(expected.CopyRecord()));

    internal CefMigrationCompletionResultReport ParseResponse(ReadOnlySpan<byte> bytes,
        CefMigrationCompletionExecutionRecord expected)
    {
        if (!Matches(expected)) throw new InvalidDataException("Unexpected result query context.");
        return CefMigrationCompletionResultReport.ParseExpected(bytes, CopyChallenge(), expected);
    }
}

// One operation-local listener per exact attempt. This reservation is not
// authority: the broker must recheck its original owner under serialization
// after connection and throughout response delivery.
internal sealed class CefMigrationCompletionResultAdmission(ClientIdentity owner, Guid generation)
{
    private int reserved;
    internal bool TryReserve(ClientIdentity actualOwner, Guid actualGeneration, CancellationToken cancellation)
    {
        if (generation == Guid.Empty || actualOwner != owner || actualGeneration != generation ||
            cancellation.IsCancellationRequested) return false;
        return Interlocked.CompareExchange(ref reserved, 1, 0) == 0 &&
            !cancellation.IsCancellationRequested;
    }
}

// Caller owns serialization across the complete admitted operation.
// Observation is diagnostic only and never upgrades an execution receipt.
// Even a refused attempt retires the current owner; no same-session retry.
internal static class CefMigrationCompletionWorkflow
{
    internal static async Task<CefLibraryRecoveryFinalizationResult> RunAsync(
        Func<CefLibraryRecoveryFinalizationResult> execute, Func<Task> observe, Action retire)
    {
        var receipt = CefLibraryRecoveryFinalizationResult.CompletionUncertain;
        try
        {
            try
            {
                receipt = execute() switch
                {
                    CefLibraryRecoveryFinalizationResult.Refused => CefLibraryRecoveryFinalizationResult.Refused,
                    CefLibraryRecoveryFinalizationResult.Finalized => CefLibraryRecoveryFinalizationResult.Finalized,
                    CefLibraryRecoveryFinalizationResult.RecoveryRequired => CefLibraryRecoveryFinalizationResult.RecoveryRequired,
                    _ => CefLibraryRecoveryFinalizationResult.CompletionUncertain
                };
            }
            catch (Exception error) when (error is not OutOfMemoryException)
            {
                // An exception cannot prove the protected write did not occur.
            }
            if (receipt != CefLibraryRecoveryFinalizationResult.Refused)
            {
                try { await observe().ConfigureAwait(false); }
                catch (Exception error) when (error is not OutOfMemoryException)
                {
                    // A missing or invalid diagnostic response cannot change
                    // an execution receipt or authorize a fresh attempt.
                }
            }
            return receipt;
        }
        finally { retire(); }
    }
}
