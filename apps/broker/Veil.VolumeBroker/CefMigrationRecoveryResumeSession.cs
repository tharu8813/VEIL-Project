// SPDX-License-Identifier: MPL-2.0
using System.Buffers.Binary;
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;

namespace Veil.VolumeBroker;

// Public, detached resumption intent. Parsing is not authorization and the
// record cannot grant a recovery write permit after a restart.
internal sealed class CefMigrationRecoveryResumeIntent
{
    private const int SignatureOffset = 8 + CefMigrationRecoveryResumeReview.Size;
    private const int KeyOffset = SignatureOffset + CefMigrationSignedRecoveryDecision.SignatureSize;
    internal const int Size = KeyOffset + CefMigrationSignedRecoveryDecision.PublicKeySize;
    private readonly byte[] record;
    private CefMigrationRecoveryResumeIntent(byte[] record) => this.record = record;
    internal byte[] CopyRecord() => record.ToArray();
    internal CefMigrationRecoveryResumeReview Review =>
        CefMigrationRecoveryResumeReview.Parse(record.AsSpan(8, CefMigrationRecoveryResumeReview.Size));
    internal byte[] CopySignature() => record.AsSpan(SignatureOffset, CefMigrationSignedRecoveryDecision.SignatureSize).ToArray();
    internal byte[] CopyPublicKey() => record.AsSpan(KeyOffset).ToArray();

    internal static CefMigrationRecoveryResumeIntent Create(ReadOnlySpan<byte> package,
        ReadOnlySpan<byte> signature, ReadOnlySpan<byte> key)
    {
        if (package.Length != CefMigrationRecoveryResumeReview.Size ||
            signature.Length != CefMigrationSignedRecoveryDecision.SignatureSize ||
            key.Length != CefMigrationSignedRecoveryDecision.PublicKeySize)
            throw new InvalidDataException("Invalid resumption intent size.");
        byte[] bytes = new byte[Size];
        "VEILMRI1"u8.CopyTo(bytes);
        package.CopyTo(bytes.AsSpan(8));
        signature.CopyTo(bytes.AsSpan(SignatureOffset));
        key.CopyTo(bytes.AsSpan(KeyOffset));
        return Parse(bytes);
    }

    internal static CefMigrationRecoveryResumeIntent Parse(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != Size) throw new InvalidDataException("Invalid resumption intent size.");
        byte[] owned = bytes.ToArray();
        if (!owned.AsSpan(0, 8).SequenceEqual("VEILMRI1"u8))
            throw new InvalidDataException("Invalid resumption intent domain.");
        var result = new CefMigrationRecoveryResumeIntent(owned);
        if (!CryptographicOperations.FixedTimeEquals(result.Review.Proof.CopyPublicKey(), result.CopyPublicKey()))
            throw new InvalidDataException("Resumption key differs from historical proof.");
        return result;
    }
}

// A separate, fresh authorization to plan resumption of an already anchored
// recovery. It is not a write permit and cannot clear the consumed slot.
internal sealed class CefMigrationRecoveryResumeSession
{
    internal const int Size = 112;
    private readonly ClientIdentity owner;
    private readonly Guid generation, store;
    private readonly byte[] proofDigest, pin, request;
    private readonly CefMigrationRecoveryConsumedRecord proof;
    private readonly TimeProvider clock;
    private readonly long started;
    private readonly DateTimeOffset expires;
    private int attempted;

    private CefMigrationRecoveryResumeSession(ClientIdentity owner, Guid generation, Guid store,
        CefMigrationRecoveryConsumedRecord proof, byte[] pin, TimeProvider clock)
    {
        this.owner = owner;
        this.generation = generation;
        this.store = store;
        this.proof = CefMigrationRecoveryConsumedRecord.Parse(proof.CopyRecord());
        proofDigest = SHA256.HashData(this.proof.CopyRecord());
        this.pin = pin;
        this.clock = clock;
        started = clock.GetTimestamp();
        expires = clock.GetUtcNow().AddMinutes(2);
        request = new byte[Size];
        "VEILMRS1"u8.CopyTo(request);
        store.TryWriteBytes(request.AsSpan(8, 16));
        generation.TryWriteBytes(request.AsSpan(24, 16));
        proofDigest.CopyTo(request, 40);
        RandomNumberGenerator.Fill(request.AsSpan(72, 32));
        BinaryPrimitives.WriteInt64LittleEndian(request.AsSpan(104), expires.UtcTicks);
    }

    internal byte[] CopyRequest() => request.ToArray();
    internal byte[] CopyReviewPackage() => CefMigrationRecoveryResumeReview.Create(request, proof).CopyRecord();

    internal static byte[] SigningMessage(ReadOnlySpan<byte> request)
    {
        if (request.Length != Size || !request[..8].SequenceEqual("VEILMRS1"u8))
            throw new InvalidDataException("Invalid recovery resumption domain.");
        ReadOnlySpan<byte> domain = "VEIL-CEF-MIGRATION-RECOVERY-RESUMPTION-SIGNATURE-v1"u8;
        byte[] message = new byte[domain.Length + Size];
        domain.CopyTo(message);
        request.CopyTo(message.AsSpan(domain.Length));
        return message;
    }

    // The trusted observation must independently authenticate historical
    // proof AND fresh matched evidence. Parsed records alone do not qualify.
    internal static CefMigrationRecoveryResumeSession? Begin(ClientIdentity owner, Guid generation, Guid store,
        Func<CefMigrationRecoveryConsumedRecord?> observeVerified, Func<byte[]> observePin,
        Func<bool> current, TimeProvider? clock = null)
    {
        try
        {
            if (generation == Guid.Empty || store == Guid.Empty || !current()) return null;
            byte[] pin = observePin().ToArray();
            if (pin.Length != 32 || pin.AsSpan().IndexOfAnyExcept((byte)0) < 0 || !current() ||
                observeVerified() is not { } first || first.Request.Store != store || !current() ||
                observeVerified() is not { } second || second.Request.Store != store ||
                !CryptographicOperations.FixedTimeEquals(first.CopyRecord(), second.CopyRecord()) ||
                !CryptographicOperations.FixedTimeEquals(pin, observePin()) || !current()) return null;
            return new(owner, generation, store, first, pin, clock ?? TimeProvider.System);
        }
        catch (Exception error) when (error is not OutOfMemoryException) { return null; }
    }

    internal bool VerifyOnce(ClientIdentity expectedOwner, Guid expectedGeneration,
        ReadOnlyMemory<byte> reviewed, ReadOnlyMemory<byte> signature, ReadOnlyMemory<byte> publicKey,
        Func<CefMigrationRecoveryConsumedRecord?> observeVerified, Func<byte[]> observePin, Func<bool> current,
        Func<CefMigrationRecoveryResumeIntent, Func<bool>, bool>? persist = null)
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
            if (!CryptographicOperations.FixedTimeEquals(request, exact)) return false;
            bool Trusted() => Current() && CryptographicOperations.FixedTimeEquals(pin, SHA256.HashData(key)) &&
                CryptographicOperations.FixedTimeEquals(pin, observePin()) && Current();
            bool Same() => Current() && observeVerified() is { } fresh && fresh.Request.Store == store &&
                CryptographicOperations.FixedTimeEquals(proofDigest, SHA256.HashData(fresh.CopyRecord())) && Current();
            if (!Trusted() || !Same() || !Trusted()) return false;
            using var verifier = ECDsa.Create();
            verifier.ImportSubjectPublicKeyInfo(key, out int consumed);
            if (consumed != key.Length || verifier.KeySize != 256 ||
                verifier.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7" ||
                !key.AsSpan().SequenceEqual(verifier.ExportSubjectPublicKeyInfo()) ||
                !verifier.VerifyData(SigningMessage(exact), signed, HashAlgorithmName.SHA256,
                    DSASignatureFormat.IeeeP1363FixedFieldConcatenation)) return false;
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
                var intent = CefMigrationRecoveryResumeIntent.Create(CopyReviewPackage(), signed, key);
                return Guard() && persist(intent, Guard) && Guard();
            }
            finally { active = false; }
        }
        catch (Exception error) when (error is not OutOfMemoryException) { return false; }
    }
    // Any ambiguous persistence outcome remains quarantined. A successful
    // receipt describes only the intent, never authorization to mutate data.
    internal CefMigrationRecoveryConsumptionResult RecordOnce(ClientIdentity expectedOwner, Guid expectedGeneration,
        ReadOnlyMemory<byte> reviewed, ReadOnlyMemory<byte> signature, ReadOnlyMemory<byte> publicKey,
        Func<CefMigrationRecoveryConsumedRecord?> observeVerified, Func<byte[]> observePin, Func<bool> current,
        Func<CefMigrationRecoveryResumeIntent, Func<bool>, CefMigrationRecoveryConsumptionResult> writer)
    {
        var receipt = CefMigrationRecoveryConsumptionResult.Refused;
        bool accepted = VerifyOnce(expectedOwner, expectedGeneration, reviewed, signature, publicKey,
            observeVerified, observePin, current, (intent, guard) =>
            {
                receipt = CefMigrationRecoveryConsumptionResult.ConsumptionUncertain;
                receipt = writer(intent, guard);
                return receipt == CefMigrationRecoveryConsumptionResult.Consumed;
            });
        if (receipt == CefMigrationRecoveryConsumptionResult.Consumed && !accepted)
            return CefMigrationRecoveryConsumptionResult.ConsumptionUncertain;
        return receipt;
    }
}

#if VEIL_CEF_BROKER || VEIL_CEF_PROFILE_ACCESS_TEST
// Dormant adapter. All calls are synchronous under retained broker serial;
// actual signing UI/transport and recovery execution remain absent.
internal sealed class CefInstalledMigrationRecoveryResumeSession
{
    private readonly CefMigrationRecoveryResumeSession session;
    private readonly Guid store;
    private readonly CefRecoveryAdministratorObservation administrator;

    private CefInstalledMigrationRecoveryResumeSession(CefMigrationRecoveryResumeSession session,
        Guid store, CefRecoveryAdministratorObservation administrator)
    {
        this.session = session;
        this.store = store;
        this.administrator = administrator;
    }

    internal byte[] CopyRequest() => session.CopyRequest();
    internal byte[] CopyReviewPackage() => session.CopyReviewPackage();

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

    private static CefMigrationRecoveryConsumedRecord? Observe(Guid store, ClientIdentity owner,
        CefProcessTokenObserver.LaunchTokenLease token, SafeProcessHandle administratorProcess,
        CefRecoveryAdministratorObservation administrator, Func<bool> current, Func<bool> administratorCurrent,
        Func<Func<bool>, CefRegisteredProfileLease> openProfile, CancellationToken cancellation)
    {
        CefMigrationRecoveryConsumedRecord? observed = null;
        var result = CefMigrationRecoveryReconciliation.InspectInstalled(store, owner, token,
            administratorProcess, administrator, current, administratorCurrent, openProfile, cancellation,
            (proof, retained) =>
            {
                if (!retained()) return false;
                observed = CefMigrationRecoveryConsumedRecord.Parse(proof.CopyRecord());
                return retained();
            });
        return result == CefMigrationRecoveryReconciliationResult.MatchedHistoricalSignature && current() ? observed : null;
    }

    internal static CefInstalledMigrationRecoveryResumeSession? BeginInstalled(Guid store, ClientIdentity owner,
        Guid generation, CefProcessTokenObserver.LaunchTokenLease token, SafeProcessHandle administratorProcess,
        CefRecoveryAdministratorObservation administrator, Func<bool> ownerCurrent, Func<bool> administratorCurrent,
        Func<Func<bool>, CefRegisteredProfileLease> openProfile, CancellationToken cancellation = default)
    {
        try
        {
            bool Current() => Bound(owner, token, administratorProcess, administrator, ownerCurrent, administratorCurrent, cancellation);
            if (!Current()) return null;
            using var trust = CefLibraryAnchorRegistryReader.RecoveryReviewerTrustLease.OpenMigrationRecoveryInstalled(Current);
            var result = CefMigrationRecoveryResumeSession.Begin(owner, generation, store,
                () => Observe(store, owner, token, administratorProcess, administrator, Current, administratorCurrent, openProfile, cancellation),
                trust.ReadTrustedDigest, Current);
            return result is not null && Current() ? new(result, store, administrator) : null;
        }
        catch (Exception error) when (error is not OutOfMemoryException) { return null; }
    }

    internal bool VerifyInstalled(ClientIdentity owner, Guid generation, ReadOnlyMemory<byte> reviewed,
        ReadOnlyMemory<byte> signature, ReadOnlyMemory<byte> publicKey,
        CefProcessTokenObserver.LaunchTokenLease token, SafeProcessHandle administratorProcess,
        Func<bool> ownerCurrent, Func<bool> administratorCurrent,
        Func<Func<bool>, CefRegisteredProfileLease> openProfile, CancellationToken cancellation = default)
    {
        bool Current() => Bound(owner, token, administratorProcess, administrator, ownerCurrent, administratorCurrent, cancellation);
        // Trust acquisition is inside the one-shot verifier callback, so a
        // failed pin read or revoked authority also consumes the attempt.
        byte[] Pin()
        {
            using var trust = CefLibraryAnchorRegistryReader.RecoveryReviewerTrustLease.OpenMigrationRecoveryInstalled(Current);
            return trust.ReadTrustedDigest();
        }
        return session.VerifyOnce(owner, generation, reviewed, signature, publicKey,
            () => Observe(store, owner, token, administratorProcess, administrator, Current, administratorCurrent, openProfile, cancellation),
            Pin, Current);
    }
    internal CefMigrationRecoveryConsumptionResult RecordInstalledIntent(ClientIdentity owner, Guid generation,
        ReadOnlyMemory<byte> reviewed, ReadOnlyMemory<byte> signature, ReadOnlyMemory<byte> publicKey,
        CefProcessTokenObserver.LaunchTokenLease token, SafeProcessHandle administratorProcess,
        Func<bool> ownerCurrent, Func<bool> administratorCurrent,
        Func<Func<bool>, CefRegisteredProfileLease> openProfile, CancellationToken cancellation = default)
    {
        bool Current() => Bound(owner, token, administratorProcess, administrator, ownerCurrent, administratorCurrent, cancellation);
        byte[] Pin()
        {
            using var trust = CefLibraryAnchorRegistryReader.RecoveryReviewerTrustLease.OpenMigrationRecoveryInstalled(Current);
            return trust.ReadTrustedDigest();
        }
        return session.RecordOnce(owner, generation, reviewed, signature, publicKey,
            () => Observe(store, owner, token, administratorProcess, administrator, Current, administratorCurrent, openProfile, cancellation),
            Pin, Current, CefMigrationRecoveryResumeIntentFile.Persist);
    }

}
#endif
