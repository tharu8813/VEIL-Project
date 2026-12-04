// SPDX-License-Identifier: MPL-2.0
using System.Security.Cryptography;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace Veil.VolumeBroker;

internal enum CefMigrationRecoveryDisposition : byte
{
    Empty, StagedOnly, PublishedOnly, Claimed, BoundClaimed
}

// Detached evidence only. A claimed approval does NOT prove the library
// commit succeeded. No original request, owner data, file paths or authority.
internal sealed class CefMigrationRecoveryEvidence
{
    private readonly byte[] record;
    private CefMigrationRecoveryEvidence(byte[] record) => this.record = record;
    internal const int Size = 41;
    internal CefMigrationRecoveryDisposition Disposition => (CefMigrationRecoveryDisposition)record[8];
    internal byte[] CopyRecord() => record.ToArray();

    internal static CefMigrationRecoveryEvidence Create(CefMigrationRecoveryDisposition disposition,
        ReadOnlySpan<byte> approval, ReadOnlySpan<byte> claim)
    {
        if (!Enum.IsDefined(disposition) ||
            (disposition == CefMigrationRecoveryDisposition.Empty
                ? approval.Length != 0 || claim.Length != 0
                : approval.Length != CefMigrationApproval.Size ||
                  claim.Length != (disposition == CefMigrationRecoveryDisposition.BoundClaimed ? CefMigrationBoundClaim.Size :
                      disposition == CefMigrationRecoveryDisposition.Claimed ? 32 : 0)))
            throw new InvalidDataException("Invalid migration recovery evidence.");
        if (disposition == CefMigrationRecoveryDisposition.BoundClaimed)
            _ = CefMigrationBoundClaim.Parse(CefMigrationApproval.Parse(approval), claim);
        else if (disposition == CefMigrationRecoveryDisposition.Claimed &&
            !CryptographicOperations.FixedTimeEquals(claim, CefMigrationApproval.Parse(approval).ClaimRecord()))
            throw new InvalidDataException("Legacy claim digest mismatch.");
        byte[] bytes = new byte[Size];
        "VEILMRE1"u8.CopyTo(bytes);
        bytes[8] = (byte)disposition;
        using var digest = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        digest.AppendData(bytes.AsSpan(0, 9));
        digest.AppendData(approval);
        digest.AppendData(claim);
        digest.GetHashAndReset().CopyTo(bytes, 9);
        return Parse(bytes);
    }

    internal static CefMigrationRecoveryEvidence Parse(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != Size || !bytes[..8].SequenceEqual("VEILMRE1"u8) ||
            bytes[8] > (byte)CefMigrationRecoveryDisposition.BoundClaimed ||
            bytes[9..].IndexOfAnyExcept((byte)0) < 0)
            throw new InvalidDataException("Invalid migration recovery evidence record.");
        return new(bytes.ToArray());
    }
}

#if VEIL_CEF_BROKER || VEIL_CEF_PROFILE_ACCESS_TEST
// Dormant service-side read-only observation. Trusted caller must retain
// exact owner generation and independently authenticated administrator.
// No listener, repair, approval issuance or migration mutation.
internal static class CefMigrationRecoveryObservation
{
    internal static CefMigrationRecoveryEvidence? ReadInstalled(ClientIdentity owner,
        SafeProcessHandle administratorProcess, CefRecoveryAdministratorObservation administrator,
        Func<bool> ownerCurrent)
    {
        CefMigrationApprovalLease.RequireService();
        return ReadCore(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "VEIL"),
            owner, administrator, () => CefProcessTokenObserver.ObserveReviewAdministratorPrimary(
                administratorProcess, administrator.Identity), ownerCurrent, CefMigrationApprovalLease.RequireService, null);
    }

    // Keep both read handles and protected directory pinned throughout
    // the synchronous read-only correlation.
    internal static CefMigrationRecoveryEvidence? WithConsumedEvidenceInstalled(ClientIdentity owner,
        SafeProcessHandle administratorProcess, CefRecoveryAdministratorObservation administrator,
        Func<bool> ownerCurrent, Func<CefMigrationBoundClaim, Func<bool>, bool> correlate)
    {
        ArgumentNullException.ThrowIfNull(correlate);
        CefMigrationApprovalLease.RequireService();
        return ReadCore(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "VEIL"),
            owner, administrator, () => CefProcessTokenObserver.ObserveReviewAdministratorPrimary(
                administratorProcess, administrator.Identity), ownerCurrent, CefMigrationApprovalLease.RequireService, null, correlate);
    }

    // Installed execution needs the exact approval as well as its claim.
    // Both files remain read-only and retained throughout the callback.
    internal static CefMigrationRecoveryEvidence? WithConsumedApprovalInstalled(ClientIdentity owner,
        SafeProcessHandle administratorProcess, CefRecoveryAdministratorObservation administrator,
        Func<bool> ownerCurrent, Func<CefMigrationApproval, CefMigrationBoundClaim, Func<bool>, bool> correlate)
    {
        ArgumentNullException.ThrowIfNull(correlate);
        CefMigrationApprovalLease.RequireService();
        return ReadCore(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "VEIL"),
            owner, administrator, () => CefProcessTokenObserver.ObserveReviewAdministratorPrimary(
                administratorProcess, administrator.Identity), ownerCurrent, CefMigrationApprovalLease.RequireService, null,
                correlateApproval: correlate);
    }

#if VEIL_CEF_PROFILE_ACCESS_TEST
    internal static CefMigrationRecoveryEvidence? ReadFixture(string directory, ClientIdentity owner,
        CefRecoveryAdministratorObservation administrator, Func<CefRecoveryAdministratorObservation> observe,
        Func<bool> ownerCurrent, SecurityIdentifier sid,
        Func<CefMigrationBoundClaim, Func<bool>, bool>? correlate = null,
        Func<CefMigrationApproval, CefMigrationBoundClaim, Func<bool>, bool>? correlateApproval = null)
    {
        void Identity()
        {
            using var impersonated = WindowsIdentity.GetCurrent(true);
            using var identity = WindowsIdentity.GetCurrent();
            if (impersonated is not null || !sid.Equals(identity.User))
                throw new UnauthorizedAccessException("Fixture recovery observation identity required.");
        }
        return ReadCore(directory, owner, administrator, observe, ownerCurrent, Identity, sid, correlate, correlateApproval);
    }
#endif

    private static CefMigrationRecoveryEvidence? ReadCore(string directory, ClientIdentity owner,
        CefRecoveryAdministratorObservation administrator, Func<CefRecoveryAdministratorObservation> observe,
        Func<bool> ownerCurrent, Action identity, SecurityIdentifier? sid,
        Func<CefMigrationBoundClaim, Func<bool>, bool>? correlate = null,
        Func<CefMigrationApproval, CefMigrationBoundClaim, Func<bool>, bool>? correlateApproval = null)
    {
        try
        {
            void Require()
            {
                identity();
                if (!ownerCurrent()) throw new UnauthorizedAccessException("Recovery owner unavailable.");
                CefRecoveryAdministratorPolicy.RequireSame(administrator, observe(), owner);
                if (!ownerCurrent()) throw new UnauthorizedAccessException("Recovery owner changed.");
                identity();
            }
            Require();
            using var pins = CefMigrationApprovalPublisher.DirectoryPins.Open(directory, sid);
            string[] Inventory()
            {
                pins.RequireCurrent();
                var names = Directory.EnumerateFileSystemEntries(directory, "library-migration*", SearchOption.TopDirectoryOnly)
                    .Take(3).Select(path => Path.GetFileName(path)!).OrderBy(name => name, StringComparer.Ordinal).ToArray();
                if (names.Length > 2) throw new InvalidDataException("Too many migration recovery entries.");
                pins.RequireCurrent();
                return names;
            }
            string[] names = Inventory();
            const string published = "library-migration.approval";
            string? approvalName = names.SingleOrDefault(name => name == published);
            bool stage = approvalName is null && names.Length == 1 &&
                names[0].StartsWith("library-migration-", StringComparison.Ordinal) &&
                names[0].EndsWith(".stage", StringComparison.Ordinal);
            if (stage) approvalName = names[0];
            if (names.Length == 0)
            {
                Require();
                if (Inventory().Length != 0) return null;
                return correlate is null && correlateApproval is null ? CefMigrationRecoveryEvidence.Create(CefMigrationRecoveryDisposition.Empty, [], []) : null;
            }
            if (approvalName is null || (stage && names.Length != 1)) return null;
            string approvalPath = Path.Combine(directory, approvalName);
            using var approvalFile = new FileStream(approvalPath, FileMode.Open, FileAccess.Read, FileShare.Read);
            byte[] record = CefMigrationApprovalLease.ReadExact(approvalFile, approvalPath, CefMigrationApproval.Size, sid);
            var approval = CefMigrationApproval.Parse(record);
            if (correlateApproval is not null)
            {
                if (correlate is not null) return null;
                correlate = (boundClaim, check) => correlateApproval(approval, boundClaim, check);
            }
            string stem = "library-migration-" + approval.Id.ToString("N");
            if (stage && approvalName != stem + ".stage") return null;
            string? claimName = names.Length == 2 ? names.Single(name => name != approvalName) : null;
            if (claimName is not null && (stage || claimName != stem + ".claim")) return null;
            string? claimPath = claimName is null ? null : Path.Combine(directory, claimName);
            using var claimFile = claimPath is null ? null :
                new FileStream(claimPath, FileMode.Open, FileAccess.Read, FileShare.Read);
            byte[] claim = [];
            bool bound = false;
            if (claimFile is not null)
            {
                long length = claimFile.Length;
                if (length != 32 && length != CefMigrationBoundClaim.Size) return null;
                claim = CefMigrationApprovalLease.ReadExact(claimFile, claimPath!, (int)length, sid);
                bound = length == CefMigrationBoundClaim.Size;
                if (bound) _ = CefMigrationBoundClaim.Parse(approval, claim);
                else if (!CryptographicOperations.FixedTimeEquals(claim, approval.ClaimRecord())) return null;
            }
            Require();
            if (!Inventory().SequenceEqual(names, StringComparer.Ordinal) ||
                !CefMigrationApprovalLease.ReadExact(approvalFile, approvalPath, record.Length, sid).AsSpan().SequenceEqual(record) ||
                (claimFile is not null && !CefMigrationApprovalLease.ReadExact(claimFile, claimPath!, claim.Length, sid)
                    .AsSpan().SequenceEqual(claim))) return null;
            Require();
            if (!Inventory().SequenceEqual(names, StringComparer.Ordinal)) return null;
            if (correlate is not null)
            {
                if (!bound || claimFile is null) return null;
                int thread = Environment.CurrentManagedThreadId;
                bool active = true, failed = false;
                bool EvidenceCurrent()
                {
                    if (Environment.CurrentManagedThreadId != thread) return false;
                    if (!active || failed) return false;
                    try
                    {
                        Require();
                        if (Inventory().SequenceEqual(names, StringComparer.Ordinal) &&
                            CefMigrationApprovalLease.ReadExact(approvalFile, approvalPath, record.Length, sid).AsSpan().SequenceEqual(record) &&
                            CefMigrationApprovalLease.ReadExact(claimFile, claimPath!, claim.Length, sid).AsSpan().SequenceEqual(claim))
                        {
                            Require();
                            if (Inventory().SequenceEqual(names, StringComparer.Ordinal)) return true;
                        }
                    }
                    catch (Exception error) when (error is not OutOfMemoryException) { }
                    failed = true;
                    return false;
                }
                try
                {
                    if (!EvidenceCurrent() ||
                        !correlate(CefMigrationBoundClaim.Parse(approval, claim), EvidenceCurrent) ||
                        !EvidenceCurrent()) return null;
                }
                finally { active = false; }
            }
            return CefMigrationRecoveryEvidence.Create(bound ? CefMigrationRecoveryDisposition.BoundClaimed :
                claimFile is not null ? CefMigrationRecoveryDisposition.Claimed :
                stage ? CefMigrationRecoveryDisposition.StagedOnly : CefMigrationRecoveryDisposition.PublishedOnly, record, claim);
        }
        catch (Exception error) when (error is not OutOfMemoryException) { return null; }
    }
}

#endif
