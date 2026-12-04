// SPDX-License-Identifier: MPL-2.0
using System.Security.Cryptography;

namespace Veil.VolumeBroker;

// Presence must be established by trusted retained namespace observations.
// Missing/inaccessible/ambiguous observations must throw, not report absent.
// The caller serializes the entire explicit fresh-store operation and binds
// the registered store ID, root location and protected generation namespace.
internal readonly record struct CefLibraryEnrollmentPresence(bool Root, bool Anchor, bool Generations)
{
    internal bool Empty => !Root && !Anchor && !Generations;
    internal bool RootOnly => Root && !Anchor && !Generations;
    internal bool Enrolled => Root && Anchor && !Generations;
}

internal interface ICefLibraryEnrollmentStorage
{
    CefLibraryEnrollmentPresence Observe();
    // Return newly protected root bytes, never plaintext or existing root.
    byte[] CreateProtectedRoot(Guid store);
    // Create-new with final ACL, flush, retain file identity through enrollment.
    void CreateRootNew(ReadOnlySpan<byte> protectedRoot);
    byte[] ReadOwnedRoot();
    // True only for an exact new, flushed, independently observed genesis.
    // The callback must be checked immediately before irreversible changes.
    bool EnrollAnchor(Guid store, ReadOnlySpan<byte> protectedRoot, ReadOnlySpan<byte> digest, Func<bool> fresh);
    CefLibraryAnchorState ReadAnchor(Guid store, ReadOnlySpan<byte> protectedRoot);
}

internal enum CefLibraryEnrollmentResult { Refused, Enrolled, RecoveryRequired }

// Explicit one-shot enrollment, NOT startup repair. No delete/reset/retry.
// If either store has been mutated or any evidence already exists, a fresh
// call must not generate a replacement root. Provisioning the outer
// directories, trusted registration and installed service remain separate.
internal sealed class CefLibraryEnrollmentTransaction
{
    private int attempted;

    internal CefLibraryEnrollmentResult Enroll(Guid store, ICefLibraryEnrollmentStorage storage, Func<bool> freshAuthority)
    {
        ArgumentNullException.ThrowIfNull(storage);
        ArgumentNullException.ThrowIfNull(freshAuthority);
        if (Interlocked.Exchange(ref attempted, 1) != 0 || store == Guid.Empty)
            return CefLibraryEnrollmentResult.Refused;

        byte[]? protectedRoot = null, observedRoot = null, digest = null;
        bool mutationAttempted = false;
        try
        {
            if (!freshAuthority()) return CefLibraryEnrollmentResult.Refused;
            if (!storage.Observe().Empty) return CefLibraryEnrollmentResult.RecoveryRequired;
            protectedRoot = storage.CreateProtectedRoot(store);
            if (protectedRoot.Length is <= 0 or > 16384)
                return CefLibraryEnrollmentResult.RecoveryRequired;
            if (!storage.Observe().Empty) return CefLibraryEnrollmentResult.RecoveryRequired;
            if (!freshAuthority()) return CefLibraryEnrollmentResult.Refused;

            // A create may leave a partial file even when it throws.
            mutationAttempted = true;
            storage.CreateRootNew(protectedRoot);
            if (!storage.Observe().RootOnly || !freshAuthority())
                return CefLibraryEnrollmentResult.RecoveryRequired;
            observedRoot = storage.ReadOwnedRoot();
            if (!CryptographicOperations.FixedTimeEquals(protectedRoot, observedRoot))
                return CefLibraryEnrollmentResult.RecoveryRequired;
            digest = SHA256.HashData(observedRoot);
            var genesis = CefLibraryAnchorState.CreateGenesis(store, observedRoot);

            bool Fresh()
            {
                if (!freshAuthority()) return false;
                // Registry enrollment creates its leaf before the final
                // value write. Do not demand anchor absence inside that
                // callback: the native create disposition owns that check.
                var presence = storage.Observe();
                if (!presence.Root || presence.Generations) return false;
                byte[] retained = storage.ReadOwnedRoot();
                try { return CryptographicOperations.FixedTimeEquals(observedRoot, retained) && freshAuthority(); }
                finally { CryptographicOperations.ZeroMemory(retained); }
            }

            if (!storage.Observe().RootOnly || !Fresh() ||
                !storage.EnrollAnchor(store, observedRoot, digest, Fresh) ||
                !storage.Observe().Enrolled ||
                !genesis.Matches(storage.ReadAnchor(store, observedRoot)))
                return CefLibraryEnrollmentResult.RecoveryRequired;

            byte[] finalRoot = storage.ReadOwnedRoot();
            try
            {
                return CryptographicOperations.FixedTimeEquals(observedRoot, finalRoot)
                    ? CefLibraryEnrollmentResult.Enrolled : CefLibraryEnrollmentResult.RecoveryRequired;
            }
            finally { CryptographicOperations.ZeroMemory(finalRoot); }
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or
            InvalidDataException or InvalidOperationException or System.Security.SecurityException or
            System.ComponentModel.Win32Exception or CryptographicException or OperationCanceledException)
        {
            // An ambiguous observation is not evidence of absence, even
            // before mutation. A pre-mutation cancellation may be refused.
            return error is OperationCanceledException && !mutationAttempted
                ? CefLibraryEnrollmentResult.Refused : CefLibraryEnrollmentResult.RecoveryRequired;
        }
        finally
        {
            if (protectedRoot is not null) CryptographicOperations.ZeroMemory(protectedRoot);
            if (observedRoot is not null) CryptographicOperations.ZeroMemory(observedRoot);
            if (digest is not null) CryptographicOperations.ZeroMemory(digest);
        }
    }
}


// One coordinator per authenticated owner. Every call (including Revoke)
// is under the broker's existing serial gate; a synchronous observation
// may reenter Revoke. The external freshness proof is never synthesized.
internal sealed class CefLibraryEnrollmentCoordinator(Func<bool> ownerCurrent)
{
    private bool retired, attempted, recoveryRequired;

    internal void Revoke() => retired = true;

    internal CefLibraryEnrollmentResult EnrollUnderGate(Func<bool> independentlyFresh,
        Func<Func<bool>, CefLibraryEnrollmentResult> enroll, CancellationToken cancellation = default)
    {
        ArgumentNullException.ThrowIfNull(independentlyFresh);
        ArgumentNullException.ThrowIfNull(enroll);
        if (recoveryRequired) return CefLibraryEnrollmentResult.RecoveryRequired;
        if (retired || attempted || cancellation.IsCancellationRequested)
            return CefLibraryEnrollmentResult.Refused;

        bool Current()
        {
            if (retired || cancellation.IsCancellationRequested) return false;
            if (!ownerCurrent() || retired) { Revoke(); return false; }
            return !cancellation.IsCancellationRequested && independentlyFresh() &&
                !retired && !cancellation.IsCancellationRequested && ownerCurrent() && !retired;
        }

        // Consume the attempt even if the fresh-authority check refuses.
        // Reopening a session is not permission to forget durable evidence.
        attempted = true;
        try
        {
            if (!Current()) return CefLibraryEnrollmentResult.Refused;
            var result = enroll(Current);
            if (result == CefLibraryEnrollmentResult.RecoveryRequired) recoveryRequired = true;
            return result; // never downgrade an exact enrollment receipt
        }
        catch
        {
            recoveryRequired = true;
            throw;
        }
        finally { Revoke(); }
    }
}


// One explicit initialization owns one durable approval claim across
// namespace creation and root/anchor enrollment. Preflight is read-only;
// after attempting the claim, even a refusal requires recovery review.
internal sealed class CefLibraryInitializationTransaction
{
    private int attempted;

    internal CefLibraryEnrollmentResult Run<TApproval>(Func<bool> fresh, Action preflight,
        Func<Func<bool>, TApproval> claim, Action<TApproval> requireApproval,
        Action<Func<bool>> provision, Action requireEmpty, Func<Func<bool>, CefLibraryEnrollmentResult> enroll)
        where TApproval : IDisposable
    {
        ArgumentNullException.ThrowIfNull(fresh);
        ArgumentNullException.ThrowIfNull(preflight);
        ArgumentNullException.ThrowIfNull(claim);
        ArgumentNullException.ThrowIfNull(requireApproval);
        ArgumentNullException.ThrowIfNull(provision);
        ArgumentNullException.ThrowIfNull(requireEmpty);
        ArgumentNullException.ThrowIfNull(enroll);
        if (Interlocked.Exchange(ref attempted, 1) != 0)
            return CefLibraryEnrollmentResult.Refused;
        bool claimAttempted = false;
        try
        {
            if (!fresh()) return CefLibraryEnrollmentResult.Refused;
            preflight();
            if (!fresh()) return CefLibraryEnrollmentResult.Refused;

            claimAttempted = true;
            using var approval = claim(fresh);
            bool Approved()
            {
                if (!fresh()) return false;
                requireApproval(approval);
                return fresh();
            }
            if (!Approved()) return CefLibraryEnrollmentResult.RecoveryRequired;
            // Do not require an existing generation directory before
            // provisioning, or demand its absence after creating it.
            preflight();
            if (!Approved()) return CefLibraryEnrollmentResult.RecoveryRequired;
            provision(Approved);
            bool Ready()
            {
                if (!Approved()) return false;
                requireEmpty();
                return Approved();
            }
            if (!Ready()) return CefLibraryEnrollmentResult.RecoveryRequired;
            var result = enroll(Ready);
            // Exact independently observed success is irreversible.
            return result == CefLibraryEnrollmentResult.Enrolled
                ? result : CefLibraryEnrollmentResult.RecoveryRequired;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or
            InvalidDataException or InvalidOperationException or System.Security.SecurityException or
            System.ComponentModel.Win32Exception or CryptographicException or OperationCanceledException)
        {
            return !claimAttempted && error is OperationCanceledException
                ? CefLibraryEnrollmentResult.Refused : CefLibraryEnrollmentResult.RecoveryRequired;
        }
    }
}
