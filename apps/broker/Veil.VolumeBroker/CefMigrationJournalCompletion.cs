// SPDX-License-Identifier: MPL-2.0
using System.Security.Cryptography;

namespace Veil.VolumeBroker;

// Disconnected synchronous execution boundary. The trusted adapter must
// retain owner/admin, approval and intent/proof handles, registration,
// exclusive native snapshot, root/key and cross-process journal exclusion
// for the ENTIRE call, including marker creation and retained readback.
// No parsed historical marker or restart classification can enter alone.
internal sealed class CefMigrationJournalCompletion
{
    private int attempted;

    internal CefLibraryRecoveryFinalizationResult Run(CefMigrationCompletionAuthorization session,
        ClientIdentity owner, Guid generation, CefMigrationRecoveryResumeIntent intent,
        CefMigrationRecoveryConsumedRecord original, ReadOnlyMemory<byte> request,
        ReadOnlyMemory<byte> signature, ReadOnlyMemory<byte> publicKey,
        CefMigrationApproval approval, CefMigrationBoundClaim claim, CefLibraryKeyLease key, Guid store,
        ReadOnlySpan<byte> protectedRoot, ReadOnlySpan<byte> registration,
        ICefLibraryRecoveryEvidenceStorage storage, ICefLibraryRecoveryJournalStorage journal,
        Func<CefMigrationCompletionExecutionRecord, Func<bool>, CefMigrationRecoveryConsumptionResult> persist,
        Func<Func<CefMigrationCompletionExecutionRecord, Func<bool>, bool>, bool> inspectMarker,
        Func<byte[]> observePin, Func<bool> current, bool retainedNativeMarkerCustody = false)
    {
        if (Interlocked.Exchange(ref attempted, 1) != 0) return CefLibraryRecoveryFinalizationResult.Refused;
        bool markerPossible = false, journalAttempted = false, finished = false;
        try
        {
            if (store == Guid.Empty || protectedRoot.Length is <= 0 or > 16384 ||
                registration.Length is <= 0 or > 16384) return CefLibraryRecoveryFinalizationResult.Refused;
            byte[] root = protectedRoot.ToArray(), registered = registration.ToArray();
            var migration = CefMigrationRecoveryEvidence.Create(CefMigrationRecoveryDisposition.BoundClaimed,
                approval.CopyRecord(), claim.CopyRecord());
            var review = CefMigrationCompletionReview.Parse(session.CopyReviewPackage());
            var plan = review.Observation.Plan;
            byte[] expected = CefMigrationCompletionAuthorization.DigestPlan(review.Observation, store);
            byte[] pin = SHA256.HashData(intent.CopyPublicKey());
            int thread = Environment.CurrentManagedThreadId;
            bool failed = false;
            bool Current()
            {
                if (failed || Environment.CurrentManagedThreadId != thread) return false;
                try
                {
                    if (!key.IsRevoked && session.IsLive(owner, generation) && current() &&
                        CryptographicOperations.FixedTimeEquals(pin, observePin()) && current() &&
                        session.IsLive(owner, generation) && !key.IsRevoked) return true;
                }
                catch (Exception error) when (error is not OutOfMemoryException) { }
                failed = true;
                return false;
            }
            // Native storage and the root key independently revalidate their
            // retained handles on every access. Avoid recursively re-running
            // the complete outer custody graph from each read-only scan step.
            // This guard is never used for marker or journal mutation. All
            // scans are bracketed by the full Current/Retained checks.
            bool ScanCurrent() => retainedNativeMarkerCustody
                ? !failed && Environment.CurrentManagedThreadId == thread &&
                    !key.IsRevoked && session.IsLive(owner, generation)
                : Current();

            bool JournalMatches(byte[] bytes) => bytes.AsSpan().SequenceEqual(journal.ReadRecord()) &&
                bytes.AsSpan().SequenceEqual(storage.ReadJournal()) &&
                plan.Anchor.AsSpan().SequenceEqual(storage.ReadAnchor().CopyRecord());

            // A full projection authenticates the original claim and both
            // journal states. Subsequent guards reauthenticate the real
            // armed chain and compare its exact fingerprint (anchor,
            // journal, namespace and every generation's encoded digest).
            // No cached bytes can substitute for a live storage read.
            CefMigrationTransactionMatch.CompletionPlan? authenticatedPlan = null;
            CefMigrationCompletionObservation? Observe()
            {
                if (!Current() || !JournalMatches(plan.BeforeJournal)) return null;
                if (authenticatedPlan is null)
                {
                    var actual = retainedNativeMarkerCustody
                        ? CefMigrationTransactionMatch.PlanCompletion(claim, key, store, root, storage, ScanCurrent)
                        : CefMigrationTransactionMatch.PlanCompletion(claim, key, store, root, storage, Current);
                    if (actual is null || !JournalMatches(plan.BeforeJournal) || !Current()) return null;
                    var library = CefLibraryRecoveryReviewExport.Create(new CefLibraryRecoveryEvidence(store,
                        CefLibraryRecoveryDisposition.ArmedAnchored, actual.ArmedFingerprint), registered);
                    var observation = new CefMigrationCompletionObservation(CefMigrationMatchedRecoveryEvidence.Create(migration, library), actual);
                    if (!CryptographicOperations.FixedTimeEquals(expected,
                        CefMigrationCompletionAuthorization.DigestPlan(observation, store))) return null;
                    authenticatedPlan = actual;
                    return observation;
                }
                var evidence = retainedNativeMarkerCustody
                    ? CefLibraryRecoveryInspector.Inspect(key, store, root, storage, ScanCurrent)
                    : CefLibraryRecoveryInspector.Inspect(key, store, root, storage, Current);
                if (evidence?.Disposition != CefLibraryRecoveryDisposition.ArmedAnchored ||
                    !CryptographicOperations.FixedTimeEquals(authenticatedPlan.ArmedFingerprint, evidence.CopyFingerprint()) ||
                    !JournalMatches(plan.BeforeJournal) || !Current()) return null;
                return new(CefMigrationMatchedRecoveryEvidence.Create(migration,
                    CefLibraryRecoveryReviewExport.Create(evidence, registered)), authenticatedPlan);
            }
            bool SameArmed() => Observe() is { } actual &&
                CryptographicOperations.FixedTimeEquals(expected,
                    CefMigrationCompletionAuthorization.DigestPlan(actual, store)) && Current();

            byte[]? marker = null;
            var receipt = session.RecordOnce(owner, generation, intent, original, request, signature, publicKey,
                Observe, observePin, Current, (record, guard) =>
                {
                    markerPossible = true;
                    marker = record.CopyRecord();
                    // VerifyOnce brackets this callback with full authenticated
                    // evidence checks. In the retained native adapter, the
                    // immutable generation handles and journal mutex remain
                    // held: each marker I/O boundary needs live authority,
                    // pinned trust and the exact armed journal, not another
                    // complete generation decryption. The generic adapter
                    // still receives the full evidence guard.
                    CefMigrationRecoveryConsumptionResult result;
                    if (!retainedNativeMarkerCustody)
                        result = persist(record, guard);
                    else
                    {
                        bool activeMarker = true, markerFailed = false;
                        bool MarkerCurrent()
                        {
                            if (!activeMarker || markerFailed || Environment.CurrentManagedThreadId != thread)
                                return false;
                            try
                            {
                                if (Current() && JournalMatches(plan.BeforeJournal) && Current()) return true;
                            }
                            catch (Exception error) when (error is not OutOfMemoryException) { }
                            markerFailed = true;
                            return false;
                        }
                        try
                        {
                            result = persist(record, MarkerCurrent);
                            if (markerFailed || (result == CefMigrationRecoveryConsumptionResult.Consumed && !MarkerCurrent()))
                                result = CefMigrationRecoveryConsumptionResult.ConsumptionUncertain;
                        }
                        finally { activeMarker = false; }
                    }
                    if (result == CefMigrationRecoveryConsumptionResult.Refused) markerPossible = false;
                    return result;
                }, retainedNativeMarkerCustody);
            if (receipt != CefMigrationRecoveryConsumptionResult.Consumed)
                return markerPossible || receipt == CefMigrationRecoveryConsumptionResult.ConsumptionUncertain
                    ? CefLibraryRecoveryFinalizationResult.RecoveryRequired : CefLibraryRecoveryFinalizationResult.Refused;
            if (marker is null || !Current()) return CefLibraryRecoveryFinalizationResult.RecoveryRequired;

            // Reopen the exact marker under a retained read-only scope.
            // Continuous external writer exclusion covers the handle handoff.
            // The old armed guard is no longer used after journal mutation.
            bool entered = false, active = true, scopeViolation = false;
            try
            {
                bool retained = inspectMarker((record, markerCurrent) =>
                {
                    if (!active || entered || Environment.CurrentManagedThreadId != thread)
                    {
                        scopeViolation = true;
                        return false;
                    }
                    entered = true;
                    bool retainedFailed = false;
                    bool Retained()
                    {
                        if (!active || scopeViolation || retainedFailed || Environment.CurrentManagedThreadId != thread) return false;
                        if (Current() && markerCurrent() && Current()) return true;
                        retainedFailed = true;
                        return false;
                    }
                    if (!Retained() || !CryptographicOperations.FixedTimeEquals(marker, record.CopyRecord()) ||
                        !SameArmed() || !JournalMatches(plan.BeforeJournal) || !Retained()) return false;
                    journalAttempted = true;
                    if (!journal.ReplaceFlushed(plan.BeforeJournal, plan.AfterJournal) ||
                        !JournalMatches(plan.AfterJournal) || !Retained()) return false;
                    // The actual clean chain is still fully authenticated.
                    // Retained brackets the scan and is required for success.
                    var clean = retainedNativeMarkerCustody
                        ? CefMigrationTransactionMatch.ObserveRestart(claim, key, store, root, storage, plan, ScanCurrent)
                        : CefMigrationTransactionMatch.ObserveRestart(claim, key, store, root, storage, plan, Retained);
                    finished = clean?.State == CefMigrationCompletionRestartState.CleanObserved &&
                        JournalMatches(plan.AfterJournal) && Retained();
                    return finished;
                });
                if (retained && !scopeViolation && finished && journalAttempted && Current())
                    return CefLibraryRecoveryFinalizationResult.Finalized;
            }
            finally { active = false; }
            return journalAttempted ? CefLibraryRecoveryFinalizationResult.CompletionUncertain :
                CefLibraryRecoveryFinalizationResult.RecoveryRequired;
        }
        catch (Exception error) when (error is not OutOfMemoryException)
        {
            return journalAttempted ? CefLibraryRecoveryFinalizationResult.CompletionUncertain :
                markerPossible ? CefLibraryRecoveryFinalizationResult.RecoveryRequired : CefLibraryRecoveryFinalizationResult.Refused;
        }
        finally { key.Revoke(); }
    }
}
