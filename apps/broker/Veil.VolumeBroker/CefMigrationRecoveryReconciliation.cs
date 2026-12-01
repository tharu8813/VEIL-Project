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

// Trusted observation must derive both records from the same retained
// claim, registered root, authenticated journal and writer exclusion.
internal sealed record CefMigrationCompletionObservation(CefMigrationMatchedRecoveryEvidence Evidence,
    CefMigrationTransactionMatch.CompletionPlan Plan);

// A new domain for explicit review of the exact completion plan. A successful
// one-shot verification is not a mutation permit, nor a durable receipt.
internal sealed class CefMigrationCompletionAuthorization
{
    internal const int Size = 144;
    private readonly ClientIdentity owner;
    private readonly Guid generation, store;
    private readonly byte[] request, pin, intentDigest, planDigest;
    private readonly TimeProvider clock;
    private readonly long started;
    private readonly DateTimeOffset expires;
    private int attempted;

    private CefMigrationCompletionAuthorization(ClientIdentity owner, Guid generation, Guid store,
        byte[] intentDigest, byte[] planDigest, byte[] pin, TimeProvider clock)
    {
        this.owner = owner;
        this.generation = generation;
        this.store = store;
        this.intentDigest = intentDigest;
        this.planDigest = planDigest;
        this.pin = pin;
        this.clock = clock;
        started = clock.GetTimestamp();
        expires = clock.GetUtcNow().AddMinutes(2);
        request = new byte[Size];
        "VEILMFA1"u8.CopyTo(request);
        store.TryWriteBytes(request.AsSpan(8, 16));
        generation.TryWriteBytes(request.AsSpan(24, 16));
        intentDigest.CopyTo(request, 40);
        planDigest.CopyTo(request, 72);
        RandomNumberGenerator.Fill(request.AsSpan(104, 32));
        System.Buffers.Binary.BinaryPrimitives.WriteInt64LittleEndian(request.AsSpan(136), expires.UtcTicks);
    }

    internal byte[] CopyRequest() => request.ToArray();

    internal static byte[] SigningMessage(ReadOnlySpan<byte> request)
    {
        if (request.Length != Size || !request[..8].SequenceEqual("VEILMFA1"u8))
            throw new InvalidDataException("Invalid completion authorization domain.");
        ReadOnlySpan<byte> domain = "VEIL-CEF-MIGRATION-COMPLETION-AUTHORIZATION-v1"u8;
        byte[] bytes = new byte[domain.Length + Size];
        domain.CopyTo(bytes);
        request.CopyTo(bytes.AsSpan(domain.Length));
        return bytes;
    }

    // Copy all mutable plan fields before validating and hashing. The plan
    // is independently re-derived; parsing a caller's plan cannot attest it.
    internal static byte[] DigestPlan(CefMigrationCompletionObservation observation, Guid store)
    {
        var plan = observation.Plan;
        byte[] armed = plan.ArmedFingerprint.ToArray(), clean = plan.CleanFingerprint.ToArray(),
            anchor = plan.Anchor.ToArray(), before = plan.BeforeJournal.ToArray(), after = plan.AfterJournal.ToArray();
        byte[] evidence = observation.Evidence.CopyRecord();
        var library = CefLibraryRecoveryReviewExport.Parse(evidence.AsSpan(8 + CefMigrationRecoveryEvidence.Size));
        if (store == Guid.Empty || plan.Store != store || library.Store != store || !library.EligibleForReview ||
            armed.Length != 32 || clean.Length != 32 || clean.AsSpan().IndexOfAnyExcept((byte)0) < 0 ||
            !CryptographicOperations.FixedTimeEquals(armed, library.CopyRecord().AsSpan(57, 32)) ||
            CryptographicOperations.FixedTimeEquals(armed, clean))
            throw new InvalidDataException("Completion plan evidence mismatch.");
        var old = CefLibraryRecoveryJournalRecord.Parse(before);
        var next = CefLibraryRecoveryJournalRecord.Parse(after);
        if (!old.Armed || next.Armed || !old.Anchor.IsImmediateSuccessor(next.Anchor) ||
            !anchor.AsSpan().SequenceEqual(next.Anchor.CopyRecord()) ||
            !before.AsSpan().SequenceEqual(old.CopyRecord()) ||
            !after.AsSpan().SequenceEqual(old.Complete(next.Anchor).CopyRecord()))
            throw new InvalidDataException("Invalid completion journal transition.");
        using var digest = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        digest.AppendData("VEIL-CEF-MIGRATION-COMPLETION-PLAN-v1"u8);
        digest.AppendData(evidence);
        digest.AppendData(armed);
        digest.AppendData(clean);
        digest.AppendData(anchor);
        digest.AppendData(before);
        digest.AppendData(after);
        return digest.GetHashAndReset();
    }

    private static bool Match(CefMigrationRecoveryResumeIntent intent, CefMigrationRecoveryConsumedRecord original,
        Guid store, byte[] expectedPlan, Func<CefMigrationCompletionObservation?> observe, Func<byte[]> observePin,
        Func<bool> current)
    {
        CefMigrationMatchedRecoveryEvidence? Evidence()
        {
            if (!current() || observe() is not { } fresh ||
                !CryptographicOperations.FixedTimeEquals(expectedPlan, DigestPlan(fresh, store)) || !current()) return null;
            return fresh.Evidence;
        }
        return CefMigrationRecoveryReconciliation.MatchesHistoricalIntent(intent, original, store, Evidence, observePin, current);
    }

    internal static CefMigrationCompletionAuthorization? Begin(ClientIdentity owner, Guid generation, Guid store,
        CefMigrationRecoveryResumeIntent intent, CefMigrationRecoveryConsumedRecord original,
        Func<CefMigrationCompletionObservation?> observe, Func<byte[]> observePin, Func<bool> current,
        TimeProvider? clock = null)
    {
        try
        {
            if (generation == Guid.Empty || store == Guid.Empty || !current() || observe() is not { } initial) return null;
            byte[] plan = DigestPlan(initial, store), pin = SHA256.HashData(intent.CopyPublicKey());
            bool Trusted() => current() && CryptographicOperations.FixedTimeEquals(pin, observePin()) && current();
            if (!Trusted() || !Match(intent, original, store, plan, observe, observePin, Trusted) || !Trusted()) return null;
            return new(owner, generation, store, SHA256.HashData(intent.CopyRecord()), plan, pin, clock ?? TimeProvider.System);
        }
        catch (Exception error) when (error is not OutOfMemoryException) { return null; }
    }

    internal bool VerifyOnce(ClientIdentity expectedOwner, Guid expectedGeneration,
        CefMigrationRecoveryResumeIntent intent, CefMigrationRecoveryConsumedRecord original,
        ReadOnlyMemory<byte> reviewed, ReadOnlyMemory<byte> signature, ReadOnlyMemory<byte> publicKey,
        Func<CefMigrationCompletionObservation?> observe, Func<byte[]> observePin, Func<bool> current)
    {
        if (Interlocked.Exchange(ref attempted, 1) != 0) return false;
        try
        {
            bool Current() => owner == expectedOwner && generation == expectedGeneration &&
                clock.GetUtcNow() < expires && clock.GetElapsedTime(started) < TimeSpan.FromMinutes(2) && current();
            if (!Current() || reviewed.Length != Size ||
                signature.Length != CefMigrationSignedRecoveryDecision.SignatureSize ||
                publicKey.Length != CefMigrationSignedRecoveryDecision.PublicKeySize) return false;
            byte[] exact = reviewed.ToArray(), signed = signature.ToArray(), key = publicKey.ToArray();
            if (!CryptographicOperations.FixedTimeEquals(request, exact) ||
                !CryptographicOperations.FixedTimeEquals(intentDigest, SHA256.HashData(intent.CopyRecord())) ||
                !CryptographicOperations.FixedTimeEquals(key, intent.CopyPublicKey())) return false;
            bool Trusted() => Current() && CryptographicOperations.FixedTimeEquals(pin, SHA256.HashData(key)) &&
                CryptographicOperations.FixedTimeEquals(pin, observePin()) && Current();
            bool Same() => Match(intent, original, store, planDigest, observe, observePin, Trusted);
            if (!Trusted() || !Same() || !Trusted()) return false;
            using var verifier = ECDsa.Create();
            verifier.ImportSubjectPublicKeyInfo(key, out int consumed);
            if (consumed != key.Length || verifier.KeySize != 256 ||
                verifier.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7" ||
                !key.AsSpan().SequenceEqual(verifier.ExportSubjectPublicKeyInfo()) ||
                !verifier.VerifyData(SigningMessage(exact), signed, HashAlgorithmName.SHA256,
                    DSASignatureFormat.IeeeP1363FixedFieldConcatenation)) return false;
            return Trusted() && Same() && Trusted() && Current();
        }
        catch (Exception error) when (error is not OutOfMemoryException) { return false; }
    }
}
