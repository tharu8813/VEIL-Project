// SPDX-License-Identifier: MPL-2.0
using System.Security.Cryptography;

namespace Veil.VolumeBroker;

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
    private readonly byte[] request, pin, intentDigest, planDigest, reviewPackage;
    private readonly TimeProvider clock;
    private readonly long started;
    private readonly DateTimeOffset expires;
    private int attempted;

    private CefMigrationCompletionAuthorization(ClientIdentity owner, Guid generation, Guid store,
        byte[] intentDigest, byte[] planDigest, byte[] pin, TimeProvider clock,
        CefMigrationRecoveryResumeIntent intent, CefMigrationCompletionObservation observation)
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
        reviewPackage = CefMigrationCompletionReview.Create(request, intent, observation).CopyRecord();
    }

    internal byte[] CopyRequest() => request.ToArray();
    internal byte[] CopyReviewPackage() => reviewPackage.ToArray();

    // Freshness predicate only, not proof of verification or an execution
    // capability. The journal coordinator consumes RecordOnce first.
    internal bool IsLive(ClientIdentity expectedOwner, Guid expectedGeneration) =>
        owner == expectedOwner && generation == expectedGeneration &&
        clock.GetUtcNow() < expires && clock.GetElapsedTime(started) < TimeSpan.FromMinutes(2);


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
            old.Anchor.StoreId != store || next.Anchor.StoreId != store ||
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
            return new(owner, generation, store, SHA256.HashData(intent.CopyRecord()), plan, pin, clock ?? TimeProvider.System, intent, initial);
        }
        catch (Exception error) when (error is not OutOfMemoryException) { return null; }
    }

    internal bool VerifyOnce(ClientIdentity expectedOwner, Guid expectedGeneration,
        CefMigrationRecoveryResumeIntent intent, CefMigrationRecoveryConsumedRecord original,
        ReadOnlyMemory<byte> reviewed, ReadOnlyMemory<byte> signature, ReadOnlyMemory<byte> publicKey,
        Func<CefMigrationCompletionObservation?> observe, Func<byte[]> observePin, Func<bool> current,
        Func<CefMigrationCompletionExecutionRecord, Func<bool>, bool>? persist = null, bool retainedNativeEvidence = false)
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
            // The exact historical records are immutable, and the caller
            // retains their custody. Verify their signatures once, then
            // independently resample the full bound observation on each
            // guard rather than recursively repeating four observations.
            bool historyVerified = false;
            bool Same()
            {
                if (!historyVerified)
                {
                    if (retainedNativeEvidence)
                    {
                        // Historical signatures are over immutable retained
                        // records. Sample the exact plan before verification,
                        // verify both historical signatures against that
                        // sample, then independently resample the real plan.
                        if (!Trusted() || observe() is not { } first || !Trusted()) return false;
                        historyVerified = Match(intent, original, store, planDigest, () => first, observePin, Trusted) &&
                            Trusted() && observe() is { } after &&
                            CryptographicOperations.FixedTimeEquals(planDigest, DigestPlan(after, store)) &&
                            CryptographicOperations.FixedTimeEquals(original.Request.Evidence.CopyRecord(), after.Evidence.CopyRecord()) &&
                            Trusted();
                    }
                    else
                        historyVerified = Match(intent, original, store, planDigest, observe, observePin, Trusted);
                    return historyVerified;
                }
                return Trusted() && observe() is { } fresh &&
                    CryptographicOperations.FixedTimeEquals(planDigest, DigestPlan(fresh, store)) &&
                    CryptographicOperations.FixedTimeEquals(original.Request.Evidence.CopyRecord(), fresh.Evidence.CopyRecord()) &&
                    Trusted();
            }
            if (!Trusted()) return false;
            using var verifier = ECDsa.Create();
            verifier.ImportSubjectPublicKeyInfo(key, out int consumed);
            if (consumed != key.Length || verifier.KeySize != 256 ||
                verifier.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7" ||
                !key.AsSpan().SequenceEqual(verifier.ExportSubjectPublicKeyInfo()) ||
                !verifier.VerifyData(SigningMessage(exact), signed, HashAlgorithmName.SHA256,
                    DSASignatureFormat.IeeeP1363FixedFieldConcatenation)) return false;
            // Reject malformed or foreign signatures before expensive native reads.
            if (!Trusted() || !Same() || !Trusted()) return false;
            if (persist is null) return Trusted() && Same() && Trusted() && Current();
            int thread = Environment.CurrentManagedThreadId;
            bool active = true, failed = false;
            bool Guard()
            {
                if (!active || failed || Environment.CurrentManagedThreadId != thread) return false;
                try
                {
                    if (Trusted() && Same() && Trusted() && Current()) return true;
                }
                catch (Exception error) when (error is not OutOfMemoryException) { }
                failed = true;
                return false;
            }
            try
            {
                if (!Guard()) return false;
                var record = CefMigrationCompletionExecutionRecord.Create(CopyReviewPackage(), signed, key);
                return Guard() && persist(record, Guard) && Guard();
            }
            finally { active = false; }
        }
        catch (Exception error) when (error is not OutOfMemoryException) { return false; }
    }
    // A durable execution marker is evidence of a consumed authorization,
    // never a write permit or proof that the journal was changed.
    internal CefMigrationRecoveryConsumptionResult RecordOnce(ClientIdentity expectedOwner, Guid expectedGeneration,
        CefMigrationRecoveryResumeIntent intent, CefMigrationRecoveryConsumedRecord original,
        ReadOnlyMemory<byte> reviewed, ReadOnlyMemory<byte> signature, ReadOnlyMemory<byte> publicKey,
        Func<CefMigrationCompletionObservation?> observe, Func<byte[]> observePin, Func<bool> current,
        Func<CefMigrationCompletionExecutionRecord, Func<bool>, CefMigrationRecoveryConsumptionResult> writer,
        bool retainedNativeEvidence = false)
    {
        var receipt = CefMigrationRecoveryConsumptionResult.Refused;
        bool accepted = VerifyOnce(expectedOwner, expectedGeneration, intent, original, reviewed, signature, publicKey,
            observe, observePin, current, (record, guard) =>
            {
                receipt = CefMigrationRecoveryConsumptionResult.ConsumptionUncertain;
                receipt = writer(record, guard);
                return receipt == CefMigrationRecoveryConsumptionResult.Consumed;
            }, retainedNativeEvidence);
        return receipt == CefMigrationRecoveryConsumptionResult.Consumed && !accepted
            ? CefMigrationRecoveryConsumptionResult.ConsumptionUncertain : receipt;
    }

}

// Detached review package contains the exact plan, not just its digest.
// The reviewer cannot authenticate live protected storage from these bytes.
internal sealed class CefMigrationCompletionReview
{
    private const int IntentOffset = 8 + CefMigrationCompletionAuthorization.Size;
    private const int PlanOffset = IntentOffset + CefMigrationRecoveryResumeIntent.Size;
    internal const int Size = PlanOffset + 64 + CefLibraryAnchorState.Size + 2 * CefLibraryRecoveryJournalRecord.Size;
    private readonly byte[] record;
    private CefMigrationCompletionReview(byte[] record) => this.record = record;
    internal Guid Store => new(record.AsSpan(16, 16));
    internal Guid Generation => new(record.AsSpan(32, 16));
    internal DateTimeOffset Expires => new(System.Buffers.Binary.BinaryPrimitives.ReadInt64LittleEndian(record.AsSpan(144, 8)), TimeSpan.Zero);
    internal bool Fresh(DateTimeOffset now) => Expires > now && Expires - now <= TimeSpan.FromMinutes(2);
    internal byte[] CopyRecord() => record.ToArray();
    internal byte[] CopyRequest() => record.AsSpan(8, CefMigrationCompletionAuthorization.Size).ToArray();
    internal CefMigrationRecoveryResumeIntent Intent => CefMigrationRecoveryResumeIntent.Parse(
        record.AsSpan(IntentOffset, CefMigrationRecoveryResumeIntent.Size));
    internal CefMigrationCompletionObservation Observation => new(Intent.Review.Proof.Request.Evidence,
        new(Store, record.AsSpan(PlanOffset, 32).ToArray(), record.AsSpan(PlanOffset + 32, 32).ToArray(),
            record.AsSpan(PlanOffset + 64, CefLibraryAnchorState.Size).ToArray(),
            record.AsSpan(PlanOffset + 64 + CefLibraryAnchorState.Size, CefLibraryRecoveryJournalRecord.Size).ToArray(),
            record.AsSpan(PlanOffset + 64 + CefLibraryAnchorState.Size + CefLibraryRecoveryJournalRecord.Size,
                CefLibraryRecoveryJournalRecord.Size).ToArray()));

    internal static CefMigrationCompletionReview Create(ReadOnlySpan<byte> request,
        CefMigrationRecoveryResumeIntent intent, CefMigrationCompletionObservation observation)
    {
        if (request.Length != CefMigrationCompletionAuthorization.Size)
            throw new InvalidDataException("Invalid completion request length.");
        byte[] bytes = new byte[Size];
        "VEILMFP1"u8.CopyTo(bytes);
        request.CopyTo(bytes.AsSpan(8));
        intent.CopyRecord().CopyTo(bytes, IntentOffset);
        var plan = observation.Plan;
        int offset = PlanOffset;
        void Append(byte[] field, int length)
        {
            if (field.Length != length) throw new InvalidDataException("Invalid completion plan field size.");
            field.CopyTo(bytes, offset);
            offset += length;
        }
        Append(plan.ArmedFingerprint, 32);
        Append(plan.CleanFingerprint, 32);
        Append(plan.Anchor, CefLibraryAnchorState.Size);
        Append(plan.BeforeJournal, CefLibraryRecoveryJournalRecord.Size);
        Append(plan.AfterJournal, CefLibraryRecoveryJournalRecord.Size);
        var result = Parse(bytes);
        if (observation.Plan.Store != result.Store ||
            !CryptographicOperations.FixedTimeEquals(observation.Evidence.CopyRecord(), result.Observation.Evidence.CopyRecord()))
            throw new InvalidDataException("Completion observation mismatch.");
        return result;
    }

    internal static CefMigrationCompletionReview Parse(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != Size) throw new InvalidDataException("Invalid completion review size.");
        byte[] owned = bytes.ToArray();
        if (!owned.AsSpan(0, 8).SequenceEqual("VEILMFP1"u8) ||
            !owned.AsSpan(8, 8).SequenceEqual("VEILMFA1"u8) ||
            new Guid(owned.AsSpan(16, 16)) == Guid.Empty || new Guid(owned.AsSpan(32, 16)) == Guid.Empty ||
            owned.AsSpan(112, 32).IndexOfAnyExcept((byte)0) < 0)
            throw new InvalidDataException("Invalid completion review domain or challenge.");
        long expiry = System.Buffers.Binary.BinaryPrimitives.ReadInt64LittleEndian(owned.AsSpan(144, 8));
        if (expiry <= 0 || expiry > DateTimeOffset.MaxValue.UtcTicks)
            throw new InvalidDataException("Invalid completion expiry.");
        var result = new CefMigrationCompletionReview(owned);
        var intent = result.Intent;
        if (intent.Review.Store != result.Store ||
            !CryptographicOperations.FixedTimeEquals(owned.AsSpan(48, 32), SHA256.HashData(intent.CopyRecord())) ||
            !CryptographicOperations.FixedTimeEquals(owned.AsSpan(80, 32),
                CefMigrationCompletionAuthorization.DigestPlan(result.Observation, result.Store)))
            throw new InvalidDataException("Completion review binding mismatch.");
        return result;
    }
}

// Structural parsing only; exact historical authorization for diagnostics.
internal sealed class CefMigrationCompletionExecutionRecord
{
    private const int SignatureOffset = 8 + CefMigrationCompletionReview.Size;
    private const int KeyOffset = SignatureOffset + CefMigrationSignedRecoveryDecision.SignatureSize;
    internal const int Size = KeyOffset + CefMigrationSignedRecoveryDecision.PublicKeySize;
    private readonly byte[] record;
    private CefMigrationCompletionExecutionRecord(byte[] record) => this.record = record;
    internal byte[] CopyRecord() => record.ToArray();
    internal CefMigrationCompletionReview Review => CefMigrationCompletionReview.Parse(record.AsSpan(8, CefMigrationCompletionReview.Size));
    internal byte[] CopySignature() => record.AsSpan(SignatureOffset, CefMigrationSignedRecoveryDecision.SignatureSize).ToArray();
    internal byte[] CopyPublicKey() => record.AsSpan(KeyOffset).ToArray();

    internal static CefMigrationCompletionExecutionRecord Create(ReadOnlySpan<byte> review, ReadOnlySpan<byte> signature,
        ReadOnlySpan<byte> key)
    {
        if (review.Length != CefMigrationCompletionReview.Size || signature.Length != CefMigrationSignedRecoveryDecision.SignatureSize ||
            key.Length != CefMigrationSignedRecoveryDecision.PublicKeySize)
            throw new InvalidDataException("Invalid completion execution record size.");
        byte[] bytes = new byte[Size];
        "VEILMFE1"u8.CopyTo(bytes);
        review.CopyTo(bytes.AsSpan(8));
        signature.CopyTo(bytes.AsSpan(SignatureOffset));
        key.CopyTo(bytes.AsSpan(KeyOffset));
        return Parse(bytes);
    }

    internal static CefMigrationCompletionExecutionRecord Parse(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != Size || !bytes[..8].SequenceEqual("VEILMFE1"u8))
            throw new InvalidDataException("Invalid completion execution record domain.");
        var result = new CefMigrationCompletionExecutionRecord(bytes.ToArray());
        if (!CryptographicOperations.FixedTimeEquals(result.Review.Intent.CopyPublicKey(), result.CopyPublicKey()))
            throw new InvalidDataException("Completion execution key mismatch.");
        return result;
    }
}

#if VEIL_CEF_BROKER || VEIL_CEF_PROFILE_ACCESS_TEST
// Dormant installed read-only adapter. The trusted caller owns broker serial
// and the authenticated owner/admin process handles throughout each call.
// Never retain an observation or authority callback beyond its file scope.
internal sealed class CefInstalledMigrationCompletionAuthorization
{
    private readonly CefMigrationCompletionAuthorization session;
    private readonly Guid store;
    private readonly CefRecoveryAdministratorObservation administrator;
    private int attempted;
    private sealed record ExecutionAttempt(ClientIdentity Owner, Guid Generation, CefMigrationCompletionExecutionRecord Marker)
    {
        internal CefMigrationCompletionResultAdmission Admission { get; } = new(Owner, Generation);
    }
    private ExecutionAttempt? executionAttempt;

    private CefInstalledMigrationCompletionAuthorization(CefMigrationCompletionAuthorization session,
        Guid store, CefRecoveryAdministratorObservation administrator)
    {
        this.session = session;
        this.store = store;
        this.administrator = administrator;
    }

    internal byte[] CopyReviewPackage() => session.CopyReviewPackage();

    private static bool WithEvidence(Guid store, ClientIdentity owner, CefProcessTokenObserver.LaunchTokenLease token,
        Microsoft.Win32.SafeHandles.SafeProcessHandle administratorProcess, CefRecoveryAdministratorObservation administrator,
        Func<bool> ownerCurrent, Func<bool> administratorCurrent, Func<Func<bool>, CefRegisteredProfileLease> openProfile,
        CancellationToken cancellation,
        Func<CefMigrationRecoveryResumeIntent, CefMigrationRecoveryConsumedRecord,
            Func<CefMigrationCompletionObservation?>, Func<byte[]>, Func<bool>, bool> inspect)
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
            if (store == Guid.Empty || !Current()) return false;
            using var trust = CefLibraryAnchorRegistryReader.RecoveryReviewerTrustLease.OpenMigrationRecoveryInstalled(Current);
            return CefMigrationRecoveryResumeIntentFile.InspectIntentInstalled(Current, (intent, retainedIntent) =>
                CefMigrationRecoveryConsumptionFile.InspectInstalled(retainedIntent, (proof, retainedBoth) =>
                {
                    CefMigrationCompletionObservation? Observe() => retainedBoth()
                        ? CefMigrationJointRecoveryObservation.ReadCompletionInstalled(store, owner, token,
                            administratorProcess, administrator, retainedBoth, administratorCurrent, openProfile, cancellation)
                        : null;
                    return retainedBoth() && inspect(intent, proof, Observe, trust.ReadTrustedDigest, retainedBoth) &&
                        retainedBoth();
                }) == CefMigrationRecoveryReconciliationResult.MatchedHistoricalSignature)
                == CefMigrationRecoveryReconciliationResult.MatchedHistoricalSignature;
        }
        catch (Exception error) when (error is not OutOfMemoryException) { return false; }
    }

    internal static CefInstalledMigrationCompletionAuthorization? BeginInstalled(Guid store, ClientIdentity owner,
        Guid generation, CefProcessTokenObserver.LaunchTokenLease token,
        Microsoft.Win32.SafeHandles.SafeProcessHandle administratorProcess, CefRecoveryAdministratorObservation administrator,
        Func<bool> ownerCurrent, Func<bool> administratorCurrent, Func<Func<bool>, CefRegisteredProfileLease> openProfile,
        CancellationToken cancellation = default)
    {
        CefMigrationCompletionAuthorization? session = null;
        bool matched = WithEvidence(store, owner, token, administratorProcess, administrator, ownerCurrent,
            administratorCurrent, openProfile, cancellation, (intent, proof, observe, pin, retained) =>
            {
                if (!CefMigrationCompletionExecutionFile.EmptyInstalled()) return false;
                session = CefMigrationCompletionAuthorization.Begin(owner, generation, store, intent, proof, observe, pin, retained);
                return session is not null;
            });
        return matched && session is not null ? new(session, store, administrator) : null;
    }

    internal bool VerifyInstalled(ClientIdentity owner, Guid generation, ReadOnlyMemory<byte> reviewed,
        ReadOnlyMemory<byte> signature, ReadOnlyMemory<byte> publicKey, CefProcessTokenObserver.LaunchTokenLease token,
        Microsoft.Win32.SafeHandles.SafeProcessHandle administratorProcess, Func<bool> ownerCurrent,
        Func<bool> administratorCurrent, Func<Func<bool>, CefRegisteredProfileLease> openProfile,
        CancellationToken cancellation = default)
    {
        // Consume even when opening the protected evidence or trust fails.
        if (Interlocked.Exchange(ref attempted, 1) != 0) return false;
        return WithEvidence(store, owner, token, administratorProcess, administrator, ownerCurrent, administratorCurrent,
            openProfile, cancellation, (intent, proof, observe, pin, retained) =>
                CefMigrationCompletionExecutionFile.EmptyInstalled() &&
                session.VerifyOnce(owner, generation, intent, proof, reviewed, signature, publicKey, observe, pin, retained));
    }
    internal CefMigrationRecoveryConsumptionResult RecordInstalledExecution(ClientIdentity owner, Guid generation,
        ReadOnlyMemory<byte> reviewed, ReadOnlyMemory<byte> signature, ReadOnlyMemory<byte> publicKey,
        CefProcessTokenObserver.LaunchTokenLease token,
        Microsoft.Win32.SafeHandles.SafeProcessHandle administratorProcess, Func<bool> ownerCurrent,
        Func<bool> administratorCurrent, Func<Func<bool>, CefRegisteredProfileLease> openProfile,
        CancellationToken cancellation = default)
    {
        if (Interlocked.Exchange(ref attempted, 1) != 0) return CefMigrationRecoveryConsumptionResult.Refused;
        var receipt = CefMigrationRecoveryConsumptionResult.Refused;
        bool matched = WithEvidence(store, owner, token, administratorProcess, administrator, ownerCurrent,
            administratorCurrent, openProfile, cancellation, (intent, proof, observe, pin, retained) =>
            {
                if (!CefMigrationCompletionExecutionFile.EmptyInstalled())
                {
                    receipt = CefMigrationRecoveryConsumptionResult.ConsumptionUncertain;
                    return false;
                }
                receipt = session.RecordOnce(owner, generation, intent, proof, reviewed, signature, publicKey,
                    observe, pin, retained, CefMigrationCompletionExecutionFile.Persist);
                return receipt == CefMigrationRecoveryConsumptionResult.Consumed;
            });
        return receipt == CefMigrationRecoveryConsumptionResult.Consumed && !matched
            ? CefMigrationRecoveryConsumptionResult.ConsumptionUncertain : receipt;
    }

    // Fresh live session only. Both historical records, the independent
    // trust lease and exact approval/claim remain open across the mutation.
    // The caller must hold broker serialization for this whole operation.
    internal CefLibraryRecoveryFinalizationResult CompleteInstalledExecution(ClientIdentity owner, Guid generation,
        ReadOnlyMemory<byte> reviewed, ReadOnlyMemory<byte> signature, ReadOnlyMemory<byte> publicKey,
        CefProcessTokenObserver.LaunchTokenLease token,
        Microsoft.Win32.SafeHandles.SafeProcessHandle administratorProcess, Func<bool> ownerCurrent,
        Func<bool> administratorCurrent, Func<Func<bool>, CefRegisteredProfileLease> openProfile,
        CancellationToken cancellation = default)
    {
        if (Interlocked.Exchange(ref attempted, 1) != 0) return CefLibraryRecoveryFinalizationResult.Refused;
        var receipt = CefLibraryRecoveryFinalizationResult.Refused;
        try
        {
            bool Current()
            {
                if (cancellation.IsCancellationRequested || !session.IsLive(owner, generation) ||
                    !ownerCurrent() || !administratorCurrent()) return false;
                CefMigrationApprovalLease.RequireService();
                token.RequireCurrent();
                if (token.VerifiedMigrationOwner() != owner) return false;
                CefRecoveryAdministratorPolicy.RequireSame(administrator,
                    CefProcessTokenObserver.ObserveReviewAdministratorPrimary(administratorProcess, administrator.Identity), owner);
                return ownerCurrent() && administratorCurrent() && !cancellation.IsCancellationRequested &&
                    session.IsLive(owner, generation);
            }
            if (store == Guid.Empty || !Current()) return receipt;
            if (!CefMigrationCompletionExecutionFile.EmptyInstalled())
                return CefLibraryRecoveryFinalizationResult.RecoveryRequired;
            using var trust = CefLibraryAnchorRegistryReader.RecoveryReviewerTrustLease.OpenMigrationRecoveryInstalled(Current);
            var result = CefMigrationRecoveryResumeIntentFile.InspectIntentInstalled(Current, (intent, retainedIntent) =>
                CefMigrationRecoveryConsumptionFile.InspectInstalled(retainedIntent, (proof, retainedBoth) =>
                {
                    var migration = CefMigrationRecoveryObservation.WithConsumedApprovalInstalled(owner, administratorProcess,
                        administrator, retainedBoth, (approval, claim, retainedClaim) =>
                        {
                            if (!retainedClaim() || claim.Request.StoreId != store) return false;
                            using var profile = openProfile(retainedClaim);
                            if (reviewed.Length != CefMigrationCompletionAuthorization.Size ||
                                signature.Length != CefMigrationSignedRecoveryDecision.SignatureSize ||
                                publicKey.Length != CefMigrationSignedRecoveryDecision.PublicKeySize) return false;
                            byte[] exactRequest = reviewed.ToArray(), exactSignature = signature.ToArray(),
                                exactKey = publicKey.ToArray();
                            if (!CryptographicOperations.FixedTimeEquals(session.CopyRequest(), exactRequest))
                                return false;
                            var expected = CefMigrationCompletionExecutionRecord.Create(session.CopyReviewPackage(),
                                exactSignature, exactKey);
                            // Remember only this exact attempted execution, not
                            // the result of a detached or historical verification.
                            Volatile.Write(ref executionAttempt, new ExecutionAttempt(owner, generation, expected));
                            receipt = profile.CompleteMigration(token, session, owner, generation, intent, proof,
                                exactRequest, exactSignature, exactKey, approval, claim, trust.ReadTrustedDigest, retainedClaim);
                            return receipt == CefLibraryRecoveryFinalizationResult.Finalized && retainedClaim();
                        });
                    return migration?.Disposition == CefMigrationRecoveryDisposition.BoundClaimed &&
                        receipt == CefLibraryRecoveryFinalizationResult.Finalized && retainedBoth();
                }) == CefMigrationRecoveryReconciliationResult.MatchedHistoricalSignature);
            if (receipt == CefLibraryRecoveryFinalizationResult.Finalized &&
                (result != CefMigrationRecoveryReconciliationResult.MatchedHistoricalSignature || !Current()))
                return CefLibraryRecoveryFinalizationResult.CompletionUncertain;
            return receipt;
        }
        catch (Exception error) when (error is not OutOfMemoryException)
        {
            return receipt == CefLibraryRecoveryFinalizationResult.Finalized
                ? CefLibraryRecoveryFinalizationResult.CompletionUncertain : receipt;
        }
    }

    // Reserve only for the exact already captured attempt, never from
    // request bytes. A failed or cancelled listener is not retried.
    internal bool TryReserveResultListener(ClientIdentity owner, Guid generation, CancellationToken cancellation)
    {
        var attempt = Volatile.Read(ref executionAttempt);
        return attempt is not null && attempt.Admission.TryReserve(owner, generation, cancellation);
    }

    // Dormant report preparation only. The future transport must generate
    // a fresh challenge, authenticate the peer, and retain serialization
    // through sending. No authorization is conveyed by the report bytes.
    internal CefMigrationCompletionResultReport? ObserveInstalledExecutionReport(ClientIdentity owner, Guid generation,
        ReadOnlyMemory<byte> challenge, CefProcessTokenObserver.LaunchTokenLease token,
        Microsoft.Win32.SafeHandles.SafeProcessHandle administratorProcess, Func<bool> ownerCurrent,
        Func<bool> administratorCurrent, Func<Func<bool>, CefRegisteredProfileLease> openProfile,
        CancellationToken cancellation = default)
    {
        var attempt = Volatile.Read(ref executionAttempt);
        if (attempt is null || attempt.Owner != owner || attempt.Generation != generation ||
            !CefMigrationCompletionResultReport.ValidChallenge(challenge.Span)) return null;
        int thread = Environment.CurrentManagedThreadId;
        bool failed = false;
        bool Current()
        {
            if (failed || Environment.CurrentManagedThreadId != thread) return false;
            try
            {
                if (!cancellation.IsCancellationRequested && ownerCurrent() && administratorCurrent())
                {
                    CefMigrationApprovalLease.RequireService();
                    token.RequireCurrent();
                    CefRecoveryAdministratorPolicy.RequireSame(administrator,
                        CefProcessTokenObserver.ObserveReviewAdministratorPrimary(administratorProcess, administrator.Identity), owner);
                    if (token.VerifiedMigrationOwner() == owner && ownerCurrent() && administratorCurrent() &&
                        !cancellation.IsCancellationRequested && ReferenceEquals(attempt, Volatile.Read(ref executionAttempt)))
                        return true;
                }
            }
            catch (Exception error) when (error is not OutOfMemoryException) { }
            failed = true;
            return false;
        }
        return CefMigrationCompletionResultReport.Observe(attempt.Marker, challenge,
            () => CefMigrationCompletionReconciliation.ClassifyInstalled(store, owner, token, administratorProcess,
                administrator, Current, administratorCurrent, openProfile, cancellation, attempt.Marker), Current);
    }

    // Dormant one-connection server. Caller owns the broker serialization
    // and captured owner/token for the entire exchange; never register this
    // as a normal owner command. Own and close the connected pipe, even on
    // refusal, and never dispatch a second request on it.
    internal async Task ServeInstalledExecutionReportAsync(System.IO.Pipes.NamedPipeServerStream pipe,
        ClientIdentity owner, Guid generation, CefProcessTokenObserver.LaunchTokenLease token,
        Func<bool> ownerCurrent, Func<Func<bool>, CefRegisteredProfileLease> openProfile,
        CancellationToken cancellation = default)
    {
        using (pipe)
        {
            try
            {
                CefMigrationApprovalLease.RequireService();
                var query = await CefRecoveryMaintenanceTransport.ReadResultQueryAsync(pipe, cancellation).ConfigureAwait(false);
                var attempt = Volatile.Read(ref executionAttempt);
                if (attempt is null || attempt.Owner != owner || attempt.Generation != generation ||
                    !query.Matches(attempt.Marker)) return;
                var (identity, process) = Native.Identify(pipe);
                using (process)
                {
                    CefRecoveryAdministratorPolicy.RequireSame(administrator,
                        CefProcessTokenObserver.ObserveRecoveryAdministrator(pipe, process, identity), owner);
                    bool failed = false;
                    bool Current()
                    {
                        if (failed) return false;
                        try
                        {
                            CefMigrationApprovalLease.RequireService();
                            token.RequireCurrent();
                            if (!cancellation.IsCancellationRequested && ownerCurrent() &&
                                token.VerifiedMigrationOwner() == owner &&
                                ReferenceEquals(attempt, Volatile.Read(ref executionAttempt)) &&
                                Native.MatchesPipeClient(pipe, process, identity))
                            {
                                CefRecoveryAdministratorPolicy.RequireSame(administrator,
                                    CefProcessTokenObserver.ObserveReviewAdministratorPrimary(process, identity), owner);
                                if (Native.MatchesPipeClient(pipe, process, identity) &&
                                    ownerCurrent() && !cancellation.IsCancellationRequested) return true;
                            }
                        }
                        catch (Exception error) when (error is not OutOfMemoryException) { }
                        failed = true;
                        return false;
                    }
                    if (!Current()) return;
                    var report = ObserveInstalledExecutionReport(owner, generation, query.CopyChallenge(), token,
                        process, ownerCurrent, Current, openProfile, cancellation);
                    if (report is null || !Current()) return;
                    await CefRecoveryMaintenanceTransport.WriteResultReportAsync(pipe, report, cancellation).ConfigureAwait(false);
                    // Delivery is observational, not an atomic authority
                    // guarantee. Keep the pipe/process open while the peer
                    // verifies the broker and discard any second message.
                    await CefRecoveryMaintenanceTransport.AwaitClientCloseAsync(pipe, cancellation).ConfigureAwait(false);
                }
            }
            catch (Exception error) when (error is not OutOfMemoryException) { }
        }
    }

    // Read-only post-attempt diagnosis under a new retained observation.
    // The original session may have expired; this never restores authority.
    // The caller must continue to serialize broker operations and preserve
    // quarantine irrespective of the returned state.
    internal CefMigrationCompletionRestartState ObserveInstalledExecutionResult(ClientIdentity owner, Guid generation,
        CefProcessTokenObserver.LaunchTokenLease token,
        Microsoft.Win32.SafeHandles.SafeProcessHandle administratorProcess, Func<bool> ownerCurrent,
        Func<bool> administratorCurrent, Func<Func<bool>, CefRegisteredProfileLease> openProfile,
        CancellationToken cancellation = default)
    {
        var attempt = Volatile.Read(ref executionAttempt);
        if (attempt is null || attempt.Owner != owner || attempt.Generation != generation ||
            cancellation.IsCancellationRequested)
            return CefMigrationCompletionRestartState.Unresolved;
        return CefMigrationCompletionReconciliation.ClassifyInstalled(store, owner, token, administratorProcess,
            administrator, ownerCurrent, administratorCurrent, openProfile, cancellation, attempt.Marker);
    }

}
#endif
