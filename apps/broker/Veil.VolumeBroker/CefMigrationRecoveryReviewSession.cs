// SPDX-License-Identifier: MPL-2.0
using System.Buffers.Binary;
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;

namespace Veil.VolumeBroker;

// One broker-generated challenge and exact reviewed evidence. This is
// volatile verification custody only, never a durable recovery permit.
internal sealed class CefMigrationRecoveryReviewSession
{
    private readonly ClientIdentity owner;
    private readonly Guid generation;
    private readonly CefMigrationMatchedRecoveryEvidence reviewed;
    private readonly byte[] challenge, pin;
    private readonly TimeProvider clock;
    private readonly long started;
    private readonly DateTimeOffset expires;
    private int attempted;

    private CefMigrationRecoveryReviewSession(ClientIdentity owner, Guid generation,
        CefMigrationMatchedRecoveryEvidence reviewed, byte[] pin, TimeProvider clock)
    {
        this.owner = owner;
        this.generation = generation;
        this.reviewed = reviewed;
        this.pin = pin;
        this.clock = clock;
        started = clock.GetTimestamp();
        expires = clock.GetUtcNow().AddMinutes(2);
        challenge = RandomNumberGenerator.GetBytes(CefMigrationSignedRecoveryDecision.ChallengeSize);
    }

    internal byte[] CopyChallenge() => challenge.ToArray();
    internal byte[] CopyEvidence() => reviewed.CopyRecord();
    internal byte[] CopyReviewRequest() => CefMigrationRecoveryReviewRequest.Create(reviewed, challenge, expires).CopyRecord();
    internal DateTimeOffset Expires => expires;

    internal static CefMigrationRecoveryReviewSession? Begin(ClientIdentity owner, Guid generation, Guid store,
        Func<CefMigrationMatchedRecoveryEvidence?> observeMatched, Func<byte[]> observePin,
        Func<bool> current, TimeProvider? clock = null)
    {
        try
        {
            if (generation == Guid.Empty || store == Guid.Empty || !current()) return null;
            byte[] pin = observePin().ToArray();
            if (pin.Length != 32 || pin.AsSpan().IndexOfAnyExcept((byte)0) < 0 || !current() ||
                observeMatched() is not { } first || first.Store != store || !current() ||
                observeMatched() is not { } second ||
                !CryptographicOperations.FixedTimeEquals(first.CopyRecord(), second.CopyRecord()) ||
                !CryptographicOperations.FixedTimeEquals(pin, observePin()) || !current()) return null;
            return new(owner, generation, first, pin, clock ?? TimeProvider.System);
        }
        catch (Exception error) when (error is not OutOfMemoryException) { return null; }
    }

    // Consume before trust acquisition or any supplied input checks, including
    // refusal, cancellation and exceptions. The trust callback is synchronous.
    internal bool VerifyOnce(ClientIdentity expectedOwner, Guid expectedGeneration,
        ReadOnlyMemory<byte> decision, ReadOnlyMemory<byte> signature, ReadOnlyMemory<byte> publicKey,
        Func<CefMigrationMatchedRecoveryEvidence?> observeMatched,
        Func<Func<Func<byte[]>, bool>, bool> withTrust, Func<bool> current)
    {
        if (Interlocked.Exchange(ref attempted, 1) != 0) return false;
        try
        {
            bool Current() => owner == expectedOwner && generation == expectedGeneration &&
                clock.GetUtcNow() < expires && clock.GetElapsedTime(started) < TimeSpan.FromMinutes(2) && current();
            if (!Current() || decision.Length != CefMigrationSignedRecoveryDecision.Size ||
                signature.Length != CefMigrationSignedRecoveryDecision.SignatureSize ||
                publicKey.Length != CefMigrationSignedRecoveryDecision.PublicKeySize) return false;
            byte[] exact = decision.ToArray(), signed = signature.ToArray(), key = publicKey.ToArray();
            if (BinaryPrimitives.ReadInt64LittleEndian(exact.AsSpan(88)) > expires.UtcTicks) return false;
            bool invoked = false, verified = false, repeated = false;
            bool result = withTrust(observePin =>
            {
                if (invoked) { repeated = true; return false; }
                invoked = true;
                byte[] Pin()
                {
                    byte[] fresh = observePin();
                    if (!CryptographicOperations.FixedTimeEquals(pin, fresh))
                        throw new UnauthorizedAccessException("Recovery reviewer trust changed.");
                    return fresh;
                }
                verified = CefMigrationSignedRecoveryDecision.Verify(exact, signed, key, challenge, reviewed,
                    observeMatched, Pin, Current, clock);
                return verified;
            });
            return result && invoked && verified && !repeated && Current();
        }
        catch (Exception error) when (error is not OutOfMemoryException) { return false; }
    }
}

#if VEIL_CEF_BROKER || VEIL_CEF_PROFILE_ACCESS_TEST
// Installed adapter binds the exact independent administrator observation
// and reopens protected trust and matched evidence on each synchronous call.
// Caller retains the broker generation, serial gate and actual process handle.
internal sealed class CefInstalledMigrationRecoveryReviewSession
{
    private readonly CefMigrationRecoveryReviewSession session;
    private readonly Guid store;
    private readonly CefRecoveryAdministratorObservation administrator;

    private CefInstalledMigrationRecoveryReviewSession(CefMigrationRecoveryReviewSession session,
        Guid store, CefRecoveryAdministratorObservation administrator)
    {
        this.session = session;
        this.store = store;
        this.administrator = administrator;
    }

    internal byte[] CopyChallenge() => session.CopyChallenge();
    internal byte[] CopyEvidence() => session.CopyEvidence();
    internal byte[] CopyReviewRequest() => session.CopyReviewRequest();
    internal DateTimeOffset Expires => session.Expires;

    private static bool Bound(ClientIdentity owner, CefProcessTokenObserver.LaunchTokenLease token,
        SafeProcessHandle administratorProcess, CefRecoveryAdministratorObservation administrator,
        Func<bool> ownerCurrent, Func<bool> administratorCurrent, CancellationToken cancellation)
    {
        if (cancellation.IsCancellationRequested || !ownerCurrent() || !administratorCurrent()) return false;
        CefMigrationApprovalLease.RequireService();
        token.RequireCurrent();
        if (token.VerifiedMigrationOwner() != owner) return false;
        CefRecoveryAdministratorPolicy.RequireSame(administrator,
            CefProcessTokenObserver.ObserveReviewAdministratorPrimary(administratorProcess, administrator.Identity), owner);
        return ownerCurrent() && administratorCurrent() && !cancellation.IsCancellationRequested;
    }

    internal static CefInstalledMigrationRecoveryReviewSession? BeginInstalled(Guid store, ClientIdentity owner,
        Guid generation, CefProcessTokenObserver.LaunchTokenLease token, SafeProcessHandle administratorProcess,
        CefRecoveryAdministratorObservation administrator, Func<bool> ownerCurrent, Func<bool> administratorCurrent,
        Func<Func<bool>, CefRegisteredProfileLease> openProfile, CancellationToken cancellation = default)
    {
        try
        {
            bool Current() => Bound(owner, token, administratorProcess, administrator, ownerCurrent, administratorCurrent, cancellation);
            if (!Current()) return null;
            using var trust = CefLibraryAnchorRegistryReader.RecoveryReviewerTrustLease.OpenMigrationRecoveryInstalled(Current);
            var result = CefMigrationRecoveryReviewSession.Begin(owner, generation, store,
                () => CefMigrationJointRecoveryObservation.ReadMatchedInstalled(store, owner, token, administratorProcess,
                    administrator, Current, administratorCurrent, openProfile, cancellation),
                trust.ReadTrustedDigest, Current);
            return result is not null && Current() ? new(result, store, administrator) : null;
        }
        catch (Exception error) when (error is not OutOfMemoryException) { return null; }
    }

    internal bool VerifyInstalled(ClientIdentity owner, Guid generation, ReadOnlyMemory<byte> decision,
        ReadOnlyMemory<byte> signature, ReadOnlyMemory<byte> publicKey,
        CefProcessTokenObserver.LaunchTokenLease token, SafeProcessHandle administratorProcess,
        Func<bool> ownerCurrent, Func<bool> administratorCurrent,
        Func<Func<bool>, CefRegisteredProfileLease> openProfile, CancellationToken cancellation = default)
    {
        bool Current() => Bound(owner, token, administratorProcess, administrator, ownerCurrent, administratorCurrent, cancellation);
        return session.VerifyOnce(owner, generation, decision, signature, publicKey,
            () => CefMigrationJointRecoveryObservation.ReadMatchedInstalled(store, owner, token, administratorProcess,
                administrator, Current, administratorCurrent, openProfile, cancellation),
            verify =>
            {
                using var trust = CefLibraryAnchorRegistryReader.RecoveryReviewerTrustLease.OpenMigrationRecoveryInstalled(Current);
                return verify(trust.ReadTrustedDigest);
            }, Current);
    }
}
#endif
