// SPDX-License-Identifier: MPL-2.0
using System.Security.Cryptography;

namespace Veil.VolumeBroker;

// Disconnected transaction contract, NOT an installed filesystem adapter.
// Every operation is synchronous under the caller's real broker gate and
// independently retained root/directory/anchor identity. Storage callbacks
// must not reenter, retain input buffers, overwrite or delete existing data.
internal interface ICefLibraryCommitStorage
{
    CefLibraryAnchorState? ReadAnchor();
    IEnumerable<string> ReadNames();
    byte[]? ReadOwnedGeneration(int generation);
    // Create-new stage, flush contents; publish by same-directory no-overwrite
    // rename and establish required durability before returning.
    void StageNew(int generation, ReadOnlySpan<byte> encoded);
    void PublishNew(int generation);
    // True only for a flushed and independently observed exact successor.
    bool AdvanceAnchor(CefLibraryAnchorState expected, ReadOnlySpan<byte> published);
}

internal enum CefLibraryCommitResult { Refused, Committed, RecoveryRequired, CommittedRecoveryRequired }

// One attempt only. Any uncertain or partial write requires independent
// recovery, even if the next open happens to find a consistent store.
internal sealed class CefLibraryCommitTransaction
{
    private int attempted;

    internal CefLibraryCommitResult Commit(CefLibraryKeyLease key,
        CefLibraryAnchorState expected, ReadOnlySpan<byte> protectedRoot,
        ReadOnlySpan<byte> payload, ICefLibraryCommitStorage storage, Func<bool> current)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(expected);
        ArgumentNullException.ThrowIfNull(storage);
        ArgumentNullException.ThrowIfNull(current);
        if (Interlocked.Exchange(ref attempted, 1) != 0)
            return CefLibraryCommitResult.Refused;
        byte[]? encoded = null;
        byte[]? published = null;
        bool mutationAttempted = false;
        bool committed = false;
        bool recovery = false;
        CefLibraryCommitResult RequireRecovery()
        {
            recovery = true;
            return CefLibraryCommitResult.RecoveryRequired;
        }
        bool Current() => !key.IsRevoked && current() && !key.IsRevoked;
        try
        {
            if (!Current() || payload.Length is <= 0 or > CefLibraryGenerationChain.MaximumPayloadBytes)
                return CefLibraryCommitResult.Refused;
            if (!expected.Matches(storage.ReadAnchor()))
                return RequireRecovery();
            var observation = key.InspectRecovery(expected, protectedRoot,
                storage.ReadNames(), storage.ReadOwnedGeneration);
            if (observation.RecoveryRequired)
                return RequireRecovery();
            if (expected.Generation == CefLibraryGenerationCatalog.MaximumGenerations ||
                observation.AuthenticatedBytes + payload.Length > CefLibraryGenerationChain.MaximumChainBytes || !Current())
                return CefLibraryCommitResult.Refused;
            int generation = expected.Generation + 1;
            encoded = key.Encode(generation, expected.CopyAnchor().Tag, payload);
            var candidate = key.ProposeAnchor(expected, encoded);
            if (!expected.Matches(storage.ReadAnchor()))
                return RequireRecovery();
            if (!Current()) return CefLibraryCommitResult.Refused;

            // Stage creation may leave evidence even if the callback throws.
            mutationAttempted = true;
            storage.StageNew(generation, encoded);
            var staged = CefLibraryGenerationCatalog.Inspect(storage.ReadNames(),
                expected.Generation, allowEmpty: expected.Generation == 0);
            if (staged.Committed != expected.Generation || staged.Pending != generation ||
                !expected.Matches(storage.ReadAnchor()) || !Current())
                return RequireRecovery();

            storage.PublishNew(generation);
            var final = CefLibraryGenerationCatalog.Inspect(storage.ReadNames(),
                generation, allowEmpty: false);
            if (final.Committed != generation || final.Pending is not null || !Current())
                return RequireRecovery();
            published = storage.ReadOwnedGeneration(generation);
            if (published is null || !CryptographicOperations.FixedTimeEquals(encoded, published) ||
                !candidate.Matches(key.ProposeAnchor(expected, published)) ||
                !expected.Matches(storage.ReadAnchor()) || !Current())
                return RequireRecovery();

            if (!storage.AdvanceAnchor(expected, published) || !candidate.Matches(storage.ReadAnchor()))
                return RequireRecovery();
            // The irreversible commit was observed. Later authority loss
            // cannot turn it into a refusal or permit a retry.
            committed = true;
            return CefLibraryCommitResult.Committed;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or
            InvalidDataException or InvalidOperationException or System.Security.SecurityException or
            System.ComponentModel.Win32Exception or CryptographicException)
        {
            return RequireRecovery();
        }
        finally
        {
            if (encoded is not null) CryptographicOperations.ZeroMemory(encoded);
            if (published is not null) CryptographicOperations.ZeroMemory(published);
            // Never clean up, overwrite, roll back or retry partial state here.
            if (recovery || (mutationAttempted && !committed)) key.Revoke();
        }
    }
}


// One coordinator per retained library lifetime; share the existing broker
// serialization gate with lock/revocation, never enter it recursively.
// The trusted synchronous callback acquires and releases all operation-local
// custody inside the gate and calls the one-shot transaction. A recovery
// receipt is terminal for this coordinator; no reset or automatic retry.
internal sealed class CefLibraryCommitCoordinator(CefBrokerOperationGate gate, Func<bool>? ownerCurrent = null)
{
    private bool recoveryRequired;
    private bool retired;

    // Only the broker's serialized owner-clear path may call this. It can
    // also be reentered synchronously by a failed owner observation.
    // Never wait for the gate here; no reset or replacement of this lifetime.
    internal void Revoke() => retired = true;

    private bool OwnerCurrent()
    {
        if (retired) return false;
        try
        {
            if ((ownerCurrent?.Invoke() ?? true) && !retired) return true;
            Revoke();
            return false;
        }
        catch { Revoke(); throw; }
    }

    // The installed path acquires key/profile custody only AFTER entering
    // the gate. Caller must already own that same gate; never await it here.
    internal CefLibraryCommitResult CommitOwnedUnderGate(Func<bool> current,
        Func<Func<bool>, CefLibraryCommitResult> commit, CancellationToken cancellation)
    {
        ArgumentNullException.ThrowIfNull(current);
        ArgumentNullException.ThrowIfNull(commit);
        if (recoveryRequired) return CefLibraryCommitResult.RecoveryRequired;
        bool Current() => OwnerCurrent() && !cancellation.IsCancellationRequested &&
            current() && !retired && !cancellation.IsCancellationRequested;
        if (!Current()) return CefLibraryCommitResult.Refused;
        try
        {
            var result = commit(Current);
            if (result is CefLibraryCommitResult.RecoveryRequired or CefLibraryCommitResult.CommittedRecoveryRequired) recoveryRequired = true;
            return result;
        }
        catch { recoveryRequired = true; throw; }
    }

    internal async Task<CefLibraryCommitResult> CommitAsync(
        CefLibraryKeyLease key, Func<bool> current,
        Func<Func<bool>, CefLibraryCommitResult> commit,
        CancellationToken cancellation = default)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(current);
        ArgumentNullException.ThrowIfNull(commit);
        try { await gate.WaitAsync(cancellation).ConfigureAwait(false); }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested)
        { return CefLibraryCommitResult.Refused; }
        try
        {
            if (recoveryRequired)
            {
                key.Revoke();
                return CefLibraryCommitResult.RecoveryRequired;
            }
            bool Current() => OwnerCurrent() && !cancellation.IsCancellationRequested && !key.IsRevoked &&
                current() && !retired && !key.IsRevoked && !cancellation.IsCancellationRequested;
            if (!Current()) return CefLibraryCommitResult.Refused;
            try
            {
                var result = commit(Current);
                if (result is CefLibraryCommitResult.RecoveryRequired or CefLibraryCommitResult.CommittedRecoveryRequired)
                {
                    recoveryRequired = true;
                    key.Revoke();
                }
                // An exact committed receipt is irreversible. Never use
                // post-commit cancellation or revocation to invite retry.
                return result;
            }
            catch
            {
                // Callback may have mutated storage before throwing, including
                // during disposal. Quarantine the lifetime and propagate.
                recoveryRequired = true;
                key.Revoke();
                throw;
            }
        }
        finally
        {
            try { if (retired) key.Revoke(); }
            finally { gate.Release(); }
        }
    }
}
