// SPDX-License-Identifier: MPL-2.0
using System.Text.Json;
using Veil.Desktop;
using Veil.Shared;

namespace Veil.VolumeBroker;

// Broker-side installed registration authority. The profile path comes
// only from the fixed administrator-controlled client registration, not
// IPC, environment, command line or a nominated process. No launch permit.
internal sealed class CefRegisteredProfileLease : IDisposable
{
    private const int MaxBytes = 64 * 1024;
    private readonly FileStream registration;
    private readonly string registrationPath;
    private readonly byte[] original;
    private readonly CefProtectedProfileLease profile;
    private readonly string volumeId, volumeGuid, registeredRoot;
    private bool retired;
    private bool disposed;

    private CefRegisteredProfileLease(FileStream registration, string registrationPath,
        byte[] original, CefProtectedProfileLease profile, string volumeId, string volumeGuid, string registeredRoot)
    {
        this.registration = registration;
        this.registrationPath = registrationPath;
        this.original = original;
        this.profile = profile;
        this.volumeId = volumeId;
        this.volumeGuid = volumeGuid;
        this.registeredRoot = registeredRoot;
    }

    internal static CefRegisteredProfileLease OpenInstalled(string volumeId, string volumeGuid,
        string pipeName, Func<BackendStatus> readStatus, Func<bool> authorityCurrent)
    {
        ArgumentNullException.ThrowIfNull(readStatus);
        ArgumentNullException.ThrowIfNull(authorityCurrent);
        if (!authorityCurrent())
            throw new UnauthorizedAccessException("CEF profile registration generation unavailable.");
        string expectedBroker = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            "VEIL", "Broker", "Veil.VolumeBroker.exe");
        if (!string.Equals(Environment.ProcessPath, expectedBroker, StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException("CEF profile registration requires installed broker.");
        string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (string.IsNullOrWhiteSpace(windows) ||
            !string.Equals(Path.Combine(windows, "System32"), Environment.SystemDirectory,
                StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException("CEF Windows directory unavailable.");
        string path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "VEIL", "client.json");
        AdminOnlyFile.RequireProtectedExecutable(path);
        var registration = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        CefProtectedProfileLease? profile = null;
        try
        {
            byte[] original = ReadPinned(registration, path);
            string root = Parse(original, volumeId, pipeName, expectedBroker, windows);
            if (!authorityCurrent())
                throw new UnauthorizedAccessException("CEF profile registration generation changed.");
            profile = CefProtectedProfileLease.OpenExclusive(root, volumeGuid, windows, readStatus, authorityCurrent);
            var lease = new CefRegisteredProfileLease(registration, path, original, profile, volumeId, volumeGuid, root);
            lease.RequireCurrent();
            return lease;
        }
        catch
        {
            try { profile?.Dispose(); }
            finally { registration.Dispose(); }
            throw;
        }
    }

    private static byte[] ReadPinned(FileStream file, string path)
    {
        AdminOnlyFile.RequireProtectedExecutable(path);
        Native.RequireCanonicalSingleLinkImage(file.SafeFileHandle, path);
        if (file.Length is <= 0 or > MaxBytes)
            throw new InvalidDataException("Invalid CEF client registration length.");
        file.Position = 0;
        byte[] bytes = new byte[checked((int)file.Length)];
        file.ReadExactly(bytes);
        if (file.Length != bytes.Length)
            throw new InvalidDataException("CEF client registration length changed.");
        AdminOnlyFile.RequireProtectedExecutable(path);
        Native.RequireCanonicalSingleLinkImage(file.SafeFileHandle, path);
        return bytes;
    }

    // Strict parser compatible with the six fields written by the existing
    // preflight installer. Unknown, repeated or wrongly typed fields refuse.
    // Pure parser tests do not assert installed ACL or BitLocker evidence.
    internal static string Parse(ReadOnlyMemory<byte> bytes, string volumeId,
        string pipeName, string expectedBroker, string windowsDirectory)
    {
        if (bytes.Length is <= 0 or > MaxBytes || string.IsNullOrWhiteSpace(volumeId) ||
            volumeId.Length > 64 || pipeName != "VEIL.VolumeBroker" ||
            !Path.IsPathFullyQualified(expectedBroker))
            throw new InvalidDataException("Invalid CEF client registration context.");
        using var document = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 3 });
        var root = document.RootElement;
        var remaining = new HashSet<string>(["volumeId", "pipeName", "brokerImage",
            "profilePath", "requireWindowsService", "development"], StringComparer.Ordinal);
        if (root.ValueKind != JsonValueKind.Object)
            throw new InvalidDataException("Invalid CEF client registration object.");
        foreach (var property in root.EnumerateObject())
            if (!remaining.Remove(property.Name))
                throw new InvalidDataException("Unknown or duplicate CEF client registration field.");
        if (remaining.Count != 0 || !TextEquals(root.GetProperty("volumeId"), volumeId, StringComparison.Ordinal) ||
            !TextEquals(root.GetProperty("pipeName"), pipeName, StringComparison.Ordinal) ||
            !TextEquals(root.GetProperty("brokerImage"), expectedBroker, StringComparison.OrdinalIgnoreCase) ||
            root.GetProperty("requireWindowsService").ValueKind != JsonValueKind.True ||
            root.GetProperty("development").ValueKind != JsonValueKind.False ||
            root.GetProperty("profilePath").ValueKind != JsonValueKind.String)
            throw new InvalidDataException("CEF client registration does not match broker.");
        string path = root.GetProperty("profilePath").GetString()!;
        _ = CefChildEnvironmentPlan.BuildBrokerProtected(path, windowsDirectory);
        return path;
    }

    private static bool TextEquals(JsonElement field, string expected, StringComparison comparison) =>
        field.ValueKind == JsonValueKind.String && string.Equals(field.GetString(), expected, comparison);

    internal void RequireCurrent()
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        if (retired)
            throw new UnauthorizedAccessException("CEF registered profile lifetime retired.");
        try
        {
            if (!ReadPinned(registration, registrationPath).AsSpan().SequenceEqual(original))
                throw new UnauthorizedAccessException("CEF client registration changed.");
            profile.RequireCurrent();
            if (!ReadPinned(registration, registrationPath).AsSpan().SequenceEqual(original))
                throw new UnauthorizedAccessException("CEF client registration changed.");
        }
        catch
        {
            retired = true;
            throw;
        }
    }

#if VEIL_CEF_BROKER || VEIL_CEF_PROFILE_ACCESS_TEST
    internal IReadOnlyDictionary<string, string?> GetEnvironmentSnapshot(
        CefProcessTokenObserver.LaunchTokenLease token)
    {
        ArgumentNullException.ThrowIfNull(token);
        RequireCurrent();
        try
        {
            token.RequireProfileAccess(profile);
            var environment = profile.VerifiedExclusiveEnvironment();
            RequireCurrent();
            token.RequireCurrent();
            return environment;
        }
        catch
        {
            retired = true;
            throw;
        }
    }
    // Not invoked by broker startup or enrollment yet. A future caller
    // must retain an independently claimed approval across this mutation.
    internal void ProvisionLibraryGenerationRoot(CefProcessTokenObserver.LaunchTokenLease token, Func<bool> approved)
    {
        ArgumentNullException.ThrowIfNull(token);
        ArgumentNullException.ThrowIfNull(approved);
        RequireCurrent();
        try
        {
            token.ProvisionLibraryGenerationRoot(profile, () =>
            {
                RequireCurrent();
                return approved();
            });
            RequireCurrent();
            token.RequireCurrent();
        }
        catch { retired = true; throw; }
    }

    // Operation-local existing-store commit. Switch from full profile
    // inspection to the retained append snapshot only while it owns the
    // generation namespace; both registrations remain pinned throughout.
    internal CefLibraryCommitResult CommitLibrary(CefProcessTokenObserver.LaunchTokenLease token,
        ReadOnlyMemory<byte> payload, Func<bool> transactionCurrent) =>
        CommitLibraryCore(token, payload, transactionCurrent, null, null);

    // Dormant migration-specific path. The broker must retain the same
    // authenticated owner, token and operation gate throughout this call.
    internal CefLibraryCommitResult CommitMigration(CefProcessTokenObserver.LaunchTokenLease token,
        CefMigrationWireRequest request, ReadOnlyMemory<byte> payload,
        Func<string, bool> allowedUrl, Func<bool> transactionCurrent)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(allowedUrl);
        return CommitLibraryCore(token, payload, transactionCurrent, request, allowedUrl);
    }

    private CefLibraryCommitResult CommitLibraryCore(CefProcessTokenObserver.LaunchTokenLease token,
        ReadOnlyMemory<byte> payload, Func<bool> transactionCurrent,
        CefMigrationWireRequest? migration, Func<string, bool>? allowedUrl)
    {
        ArgumentNullException.ThrowIfNull(token);
        ArgumentNullException.ThrowIfNull(transactionCurrent);
        RequireCurrent();
        CefProtectedProfileLease.LibraryAppendAccess? append = null;
        Func<bool>? tokenCurrent = null;
        bool Current()
        {
            if (!transactionCurrent()) return false;
            ObjectDisposedException.ThrowIf(disposed, this);
            if (retired) throw new UnauthorizedAccessException("Registered append lifetime retired.");
            token.RequireCurrent();
            if (append is null)
                RequireCurrent();
            else
            {
                if (!ReadPinned(registration, registrationPath).AsSpan().SequenceEqual(original))
                    throw new UnauthorizedAccessException("CEF client registration changed.");
                if (tokenCurrent is null || !tokenCurrent() || !append.RequireCurrent())
                    return false;
                if (!ReadPinned(registration, registrationPath).AsSpan().SequenceEqual(original))
                    throw new UnauthorizedAccessException("CEF client registration changed.");
            }
            return transactionCurrent();
        }
        var receipt = CefLibraryCommitResult.RecoveryRequired;
        try
        {
            if (!Current()) return CefLibraryCommitResult.Refused;
            using var library = CefLibraryRegistrationLease.OpenInstalled(volumeId, volumeGuid, registeredRoot, Current);
            using var root = library.OpenExistingRoot();
            return token.WithLibraryAppendAccess(profile, root.ReadAnchor(), (owned, checkToken) =>
            {
                append = owned;
                tokenCurrent = checkToken;
                if (migration is null)
                    receipt = root.CommitInstalled(owned, payload.Span, Current);
                else
                    receipt = root.CommitMigrationInstalled(owned, migration, payload.Span, allowedUrl!, Current);
                return receipt;
            });
        }
        catch when (receipt is CefLibraryCommitResult.Committed or CefLibraryCommitResult.CommittedRecoveryRequired)
        {
            return CefLibraryCommitResult.CommittedRecoveryRequired;
        }
        finally { retired = true; }
    }

    // Independently authenticate the actual destination, not client claims.
    // Both registrations, the user access token and the exclusive profile
    // remain pinned until the complete detached snapshot has been verified.
    internal Veil.Desktop.CefMigrationBaseline? ReadMigrationBaseline(
        CefProcessTokenObserver.LaunchTokenLease token, Func<bool> transactionCurrent)
    {
        ArgumentNullException.ThrowIfNull(token);
        ArgumentNullException.ThrowIfNull(transactionCurrent);
        try
        {
            bool Current()
            {
                if (!transactionCurrent()) return false;
                RequireCurrent();
                token.RequireCurrent();
                return transactionCurrent();
            }
            if (!Current()) return null;
            using var library = CefLibraryRegistrationLease.OpenInstalled(volumeId, volumeGuid, registeredRoot, Current);
            using var root = library.OpenExistingRoot();
            return token.WithLibraryRecoveryToken<Veil.Desktop.CefMigrationBaseline?>((access, checkToken) =>
            {
                bool Bound()
                {
                    if (!Current() || !checkToken()) return false;
                    library.RequireCurrent();
                    return Current() && checkToken();
                }
                var baseline = root.ReadMigrationBaselineInstalled(profile, access, Bound);
                return Bound() ? baseline : null;
            });
        }
        finally { retired = true; }
    }

    // Separate source-only operation. No path or token selected by a wire
    // client. Joint source/destination review and publication are future work.
    internal T WithLegacyMigrationSource<T>(CefProcessTokenObserver.LaunchTokenLease token,
        Func<bool> transactionCurrent, Func<Func<Veil.Desktop.CefLibraryProjection>, T> inspect)
    {
        try
        {
            bool Current()
            {
                if (!transactionCurrent()) return false;
                RequireCurrent();
                token.RequireCurrent();
                return transactionCurrent();
            }
            return token.WithLibraryRecoveryToken<T>((access, checkToken) =>
                profile.WithLegacyMigrationSource(access, () => Current() && checkToken(), inspect));
        }
        finally { retired = true; }
    }

    // Read-only joint review preparation; both registrations, owner token,
    // protected profile and journal are retained for the synchronous scope.
    internal T WithMigrationObservations<T>(CefProcessTokenObserver.LaunchTokenLease token,
        Func<bool> transactionCurrent, Func<Func<CefMigrationObservedPair>, T> inspect)
    {
        try
        {
            bool Current()
            {
                if (!transactionCurrent()) return false;
                RequireCurrent();
                token.RequireCurrent();
                return transactionCurrent();
            }
            if (!Current()) throw new UnauthorizedAccessException("Joint migration authority unavailable.");
            using var library = CefLibraryRegistrationLease.OpenInstalled(volumeId, volumeGuid, registeredRoot, Current);
            using var root = library.OpenExistingRoot();
            return token.WithLibraryRecoveryToken<T>((access, checkToken) =>
            {
                bool Bound()
                {
                    if (!Current() || !checkToken()) return false;
                    library.RequireCurrent();
                    return Current() && checkToken();
                }
                var result = root.WithMigrationObservationsInstalled(profile, access, Bound, inspect);
                if (!Bound()) throw new UnauthorizedAccessException("Joint migration authority changed.");
                return result;
            });
        }
        finally { retired = true; }
    }

    // Dormant review export. The generation must come from the broker's
    // retained unlock gate, never from the client. No material leaves on
    // a failed final source, destination, registration or owner check.
    internal byte[]? ExportMigrationReview(CefProcessTokenObserver.LaunchTokenLease token,
        Guid generation, Veil.Shared.CefMigrationWireRequest request, ReadOnlyMemory<byte> candidate,
        Func<bool> transactionCurrent, CancellationToken cancellation = default)
    {
        if (candidate.Length is <= 0 or > Veil.Shared.CefMigrationWireRequest.MaximumPayloadBytes)
            return null;
        byte[] owned = candidate.ToArray();
        byte[]? package = null;
        bool returned = false;
        try
        {
            bool Current() => !cancellation.IsCancellationRequested && transactionCurrent() &&
                !cancellation.IsCancellationRequested;
            var owner = token.VerifiedMigrationOwner();
            var result = WithMigrationObservations(token, Current, observe =>
            {
                package = CefMigrationReviewExport.Create(request, owned, owner, generation, observe, Current, cancellation);
                return package;
            });
            if (!Current()) return null;
            returned = true;
            return result;
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(owned);
            if (!returned && package is not null)
                System.Security.Cryptography.CryptographicOperations.ZeroMemory(package);
            retired = true;
        }
    }

    // Dormant synchronous final publication. The caller opens a NEW
    // registered profile/token scope after the independent review, under
    // the broker serialization boundary. No reviewer wait under these leases.
    internal CefMigrationApprovalPublicationResult PublishReviewedMigration(
        CefProcessTokenObserver.LaunchTokenLease token, Guid generation,
        CefMigrationWireRequest request, ReadOnlyMemory<byte> candidate, ReadOnlyMemory<byte> package,
        CefMigrationReviewSignature proof, Func<bool> transactionCurrent,
        CancellationToken cancellation = default)
    {
        try
        {
            CefMigrationApprovalLease.RequireService();
            bool Current() => !cancellation.IsCancellationRequested && transactionCurrent() &&
                !cancellation.IsCancellationRequested;
            var owner = token.VerifiedMigrationOwner();
            return new CefMigrationReviewPublication().Run(request, candidate, package, proof,
                owner, generation, Current,
                inspect => WithMigrationObservations(token, Current, inspect),
                (issuer, payload, signed, exact) => new CefMigrationApprovalPublisher().PublishInstalled(
                    issuer, request, payload.Span, owner, generation, signed.Approval,
                    signed.Signature, signed.PublicKey, exact, cancellation), cancellation);
        }
        finally { retired = true; }
    }

    // Detached, read-only evidence export. The registered profile and
    // root remain operation-local; no key or registration bytes escape.
    internal CefLibraryRecoveryReviewExport? ExportLibraryRecoveryReview(
        CefProcessTokenObserver.LaunchTokenLease token, Func<bool> transactionCurrent,
        CefMigrationBoundClaim? claim = null)
    {
        ArgumentNullException.ThrowIfNull(token);
        ArgumentNullException.ThrowIfNull(transactionCurrent);
        try
        {
            bool Current()
            {
                if (!transactionCurrent()) return false;
                RequireCurrent();
                token.RequireCurrent();
                return transactionCurrent();
            }
            if (!Current()) return null;
            using var library = CefLibraryRegistrationLease.OpenInstalled(volumeId, volumeGuid, registeredRoot, Current);
            using var root = library.OpenExistingRoot();
            byte[] registrationBytes = library.CopyRecoveryRegistration();
            return token.WithLibraryRecoveryToken<CefLibraryRecoveryReviewExport?>((access, checkToken) =>
            {
                bool Bound()
                {
                    if (!Current() || !checkToken()) return false;
                    library.RequireCurrent();
                    return Current() && checkToken();
                }
                var observed = claim is null ? root.InspectRecoveryEvidenceInstalled(profile, access, Bound)
                    : root.InspectRecoveryEvidenceInstalled(profile, access, Bound, claim);
                if (observed is null || !Bound()) return null;
                var record = CefLibraryRecoveryReviewExport.Create(observed, registrationBytes);
                return Bound() ? record : null;
            });
        }
        finally { retired = true; }
    }


    // Evidence and prediction are derived from one protected observation.
    // Only detached public bytes leave the terminal profile/root lifetime.
    internal (CefLibraryRecoveryReviewExport Library, CefMigrationTransactionMatch.CompletionPlan Plan)? ExportMigrationCompletion(
        CefProcessTokenObserver.LaunchTokenLease token, Func<bool> transactionCurrent, CefMigrationBoundClaim claim)
    {
        try
        {
            bool Current()
            {
                if (!transactionCurrent()) return false;
                RequireCurrent();
                token.RequireCurrent();
                return transactionCurrent();
            }
            if (!Current()) return null;
            using var library = CefLibraryRegistrationLease.OpenInstalled(volumeId, volumeGuid, registeredRoot, Current);
            using var root = library.OpenExistingRoot();
            byte[] registrationBytes = library.CopyRecoveryRegistration();
            return token.WithLibraryRecoveryToken<(CefLibraryRecoveryReviewExport Library, CefMigrationTransactionMatch.CompletionPlan Plan)?>((access, checkToken) =>
            {
                bool Bound()
                {
                    if (!Current() || !checkToken()) return false;
                    library.RequireCurrent();
                    return Current() && checkToken();
                }
                var plan = root.InspectMigrationCompletionInstalled(profile, access, Bound, claim);
                if (plan is null || !Bound()) return null;
                var evidence = new CefLibraryRecoveryEvidence(plan.Store, CefLibraryRecoveryDisposition.ArmedAnchored, plan.ArmedFingerprint);
                var record = CefLibraryRecoveryReviewExport.Create(evidence, registrationBytes);
                return Bound() ? (record, plan) : null;
            });
        }
        finally { retired = true; }
    }

    internal (CefLibraryRecoveryReviewExport Library, CefMigrationCompletionRestartObservation Restart)? ExportMigrationRestart(
        CefProcessTokenObserver.LaunchTokenLease token, Func<bool> transactionCurrent, CefMigrationBoundClaim claim, CefMigrationTransactionMatch.CompletionPlan reviewed)
    {
        try
        {
            bool Current()
            {
                if (!transactionCurrent()) return false;
                RequireCurrent();
                token.RequireCurrent();
                return transactionCurrent();
            }
            if (!Current()) return null;
            using var library = CefLibraryRegistrationLease.OpenInstalled(volumeId, volumeGuid, registeredRoot, Current);
            using var root = library.OpenExistingRoot();
            byte[] registrationBytes = library.CopyRecoveryRegistration();
            return token.WithLibraryRecoveryToken<(CefLibraryRecoveryReviewExport Library, CefMigrationCompletionRestartObservation Restart)?>((access, checkToken) =>
            {
                bool Bound()
                {
                    if (!Current() || !checkToken()) return false;
                    library.RequireCurrent();
                    return Current() && checkToken();
                }
                var restart = root.InspectMigrationRestartInstalled(profile, access, Bound, claim, reviewed);
                if (restart is null || !Bound()) return null;
                var evidence = new CefLibraryRecoveryEvidence(restart.Plan.Store, CefLibraryRecoveryDisposition.ArmedAnchored, restart.Plan.ArmedFingerprint);
                var record = CefLibraryRecoveryReviewExport.Create(evidence, registrationBytes);
                return Bound() ? (record, restart) : null;
            });
        }
        finally { retired = true; }
    }

    // Registered recovery is terminal for this profile lifetime, including
    // refusal. Both registrations and the duplicate token remain pinned.
    internal CefLibraryRecoveryFinalizationResult FinalizeLibraryRecovery(
        CefProcessTokenObserver.LaunchTokenLease token, Func<bool> transactionCurrent)
    {
        ArgumentNullException.ThrowIfNull(token);
        ArgumentNullException.ThrowIfNull(transactionCurrent);
        var receipt = CefLibraryRecoveryFinalizationResult.Refused;
        try
        {
            bool Current()
            {
                if (!transactionCurrent()) return false;
                RequireCurrent();
                token.RequireCurrent();
                return transactionCurrent();
            }
            if (!Current()) return receipt;
            using var library = CefLibraryRegistrationLease.OpenInstalled(volumeId, volumeGuid, registeredRoot, Current);
            using var root = library.OpenExistingRoot();
            byte[] registrationBytes = library.CopyRecoveryRegistration();
            return token.WithLibraryRecoveryToken((access, checkToken) =>
            {
                bool Bound()
                {
                    if (!Current() || !checkToken()) return false;
                    library.RequireCurrent();
                    return Current() && checkToken();
                }
                receipt = root.FinalizeRecoveryInstalled(profile, access, registrationBytes, Bound);
                return receipt;
            });
        }
        catch when (receipt is CefLibraryRecoveryFinalizationResult.Finalized or
            CefLibraryRecoveryFinalizationResult.CompletionUncertain or CefLibraryRecoveryFinalizationResult.RecoveryRequired)
        {
            return receipt;
        }
        finally { retired = true; }
    }


    // The registered owner/profile and duplicated access token stay bound
    // while the root owns the journal writer and terminal native inspection.
    internal CefLibraryRecoveryFinalizationResult CompleteMigration(
        CefProcessTokenObserver.LaunchTokenLease token, CefMigrationCompletionAuthorization session,
        ClientIdentity owner, Guid generation, CefMigrationRecoveryResumeIntent intent,
        CefMigrationRecoveryConsumedRecord original, ReadOnlyMemory<byte> request, ReadOnlyMemory<byte> signature,
        ReadOnlyMemory<byte> publicKey, CefMigrationApproval approval, CefMigrationBoundClaim claim,
        Func<byte[]> observePin, Func<bool> transactionCurrent)
    {
        var receipt = CefLibraryRecoveryFinalizationResult.Refused;
        try
        {
            bool Current()
            {
                if (!transactionCurrent() || !session.IsLive(owner, generation)) return false;
                RequireCurrent();
                token.RequireCurrent();
                return token.VerifiedMigrationOwner() == owner && transactionCurrent();
            }
            if (!Current()) return receipt;
            using var library = CefLibraryRegistrationLease.OpenInstalled(volumeId, volumeGuid, registeredRoot, Current);
            using var root = library.OpenExistingRoot();
            byte[] registrationBytes = library.CopyRecoveryRegistration();
            return token.WithLibraryRecoveryToken((access, checkToken) =>
            {
                bool Bound()
                {
                    if (!Current() || !checkToken()) return false;
                    library.RequireCurrent();
                    return Current() && checkToken();
                }
                receipt = root.CompleteMigrationInstalled(profile, access, registrationBytes, session, owner,
                    generation, intent, original, request, signature, publicKey, approval, claim, observePin, Bound);
                return receipt;
            });
        }
        catch when (receipt is CefLibraryRecoveryFinalizationResult.Finalized or
            CefLibraryRecoveryFinalizationResult.CompletionUncertain or CefLibraryRecoveryFinalizationResult.RecoveryRequired)
        {
            return receipt == CefLibraryRecoveryFinalizationResult.Finalized
                ? CefLibraryRecoveryFinalizationResult.CompletionUncertain : receipt;
        }
        finally { retired = true; }
    }

    // Disconnected read-only bridge. Caller supplies independently trusted
    // root-bound anchor/key and serializes with broker ownership changes.
    internal CefLibraryRecoveryObservation ObserveLibraryRecovery(
        CefProcessTokenObserver.LaunchTokenLease token, CefLibraryKeyLease key,
        CefLibraryAnchorState anchor, ReadOnlySpan<byte> protectedRoot)
    {
        ArgumentNullException.ThrowIfNull(key);
        try
        {
            ArgumentNullException.ThrowIfNull(token);
            RequireCurrent();
            using var inspection = profile.InspectLibraryRecovery(anchor);
            token.RequireLibraryRecoveryAccess(inspection);
            RequireCurrent();
            token.RequireCurrent();
            var result = inspection.Inspect(key, protectedRoot);
            RequireCurrent();
            token.RequireCurrent();
            return result;
        }
        catch
        {
            retired = true;
            key.Revoke();
            throw;
        }
    }
#endif

    // Separate existing-store identity, bound to this retained profile.
    // Missing registration is not permission to generate a replacement key.
    internal CefLibraryRegistrationLease OpenLibraryRegistration()
    {
        RequireCurrent();
        try
        {
            return CefLibraryRegistrationLease.OpenInstalled(volumeId, volumeGuid, registeredRoot,
                () => { RequireCurrent(); return true; });
        }
        catch { retired = true; throw; }
    }

    // A negative-only preflight, not a fresh-store enrollment permit.
    internal void RequireEmptyLibraryForEnrollment()
    {
        RequireCurrent();
        try { profile.RequireEmptyLibraryForEnrollment(); RequireCurrent(); }
        catch { retired = true; throw; }
    }

    // Explicit disconnected entry. The caller must hold the broker gate,
    // independently authorize historical freshness and retain the profile.
    // No startup, unlock or IPC path calls this method.
#if VEIL_CEF_BROKER || VEIL_CEF_PROFILE_ACCESS_TEST
    internal CefLibraryEnrollmentResult EnrollLibraryExplicitly(CefProcessTokenObserver.LaunchTokenLease token,
        Func<bool> independentlyFresh)
    {
        ArgumentNullException.ThrowIfNull(token);
        ArgumentNullException.ThrowIfNull(independentlyFresh);
        RequireCurrent();
        try
        {
            if (!independentlyFresh()) return CefLibraryEnrollmentResult.Refused;
            using var registration = OpenLibraryRegistration();
            return registration.EnrollExplicitly(profile.RequireUnprovisionedLibraryForEnrollment,
                approved => ProvisionLibraryGenerationRoot(token, approved),
                RequireEmptyLibraryForEnrollment, independentlyFresh);
        }
        finally { retired = true; }
    }
#endif

    public void Dispose()
    {
        if (disposed) return;
        retired = disposed = true;
        try { profile.Dispose(); }
        finally { registration.Dispose(); }
    }
}
