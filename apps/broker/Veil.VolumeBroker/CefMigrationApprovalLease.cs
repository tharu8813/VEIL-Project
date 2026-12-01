// SPDX-License-Identifier: MPL-2.0
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using Veil.Shared;

namespace Veil.VolumeBroker;

// Existing-only independently provisioned approval, consumed durably before
// a profile write. An interrupted claim is never erased or retried.
// The issuer is deliberately not implemented by this class.
internal sealed class CefMigrationApprovalLease : IDisposable
{
    private readonly FileStream approval, claim;
    private readonly string approvalPath, claimPath;
    private readonly CefMigrationApproval record;
    private readonly byte[] claimed;
    private readonly CefMigrationWireRequest request;
    private readonly ClientIdentity owner;
    private readonly Guid generation;
    private readonly Action requireIdentity;
    private readonly SecurityIdentifier? fixtureSid;
    private bool retired;

    private CefMigrationApprovalLease(FileStream approval, FileStream claim, string approvalPath,
        string claimPath, CefMigrationApproval record, byte[] claimed, CefMigrationWireRequest request,
        ClientIdentity owner, Guid generation, Action requireIdentity, SecurityIdentifier? fixtureSid)
    {
        this.approval = approval; this.claim = claim;
        this.approvalPath = approvalPath; this.claimPath = claimPath;
        this.record = record; this.claimed = claimed; this.request = request;
        this.owner = owner; this.generation = generation; this.requireIdentity = requireIdentity; this.fixtureSid = fixtureSid;
    }

    internal static void RequireService()
    {
        using var impersonated = WindowsIdentity.GetCurrent(true);
        using var identity = WindowsIdentity.GetCurrent();
        string installed = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            "VEIL", "Broker", "Veil.VolumeBroker.exe");
        if (!OperatingSystem.IsWindows() || RuntimeInformation.ProcessArchitecture != Architecture.X64 ||
            impersonated is not null || !identity.IsSystem ||
            !string.Equals(Environment.ProcessPath, installed, StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException("Installed migration approval identity required.");
    }

    internal static CefMigrationApprovalLease ClaimInstalled(CefMigrationWireRequest request,
        ClientIdentity owner, Guid generation, Func<bool> current)
    {
        RequireService();
        using var pins = CefMigrationApprovalPublisher.DirectoryPins.Open(
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "VEIL"), null);
        if (pins.ObservePublicationEvidence() != CefMigrationPublicationEvidence.ApprovalPresent)
            throw new UnauthorizedAccessException("Migration publication evidence requires reconciliation.");
        return ClaimCore(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "VEIL"), request, owner, generation, current, RequireService, null);
    }

#if VEIL_CEF_PROFILE_ACCESS_TEST
    internal static CefMigrationApprovalLease ClaimFixture(string directory, CefMigrationWireRequest request,
        ClientIdentity owner, Guid generation, Func<bool> current, SecurityIdentifier sid)
    {
        void Identity()
        {
            using var impersonated = WindowsIdentity.GetCurrent(true);
            using var identity = WindowsIdentity.GetCurrent();
            if (impersonated is not null || !sid.Equals(identity.User))
                throw new UnauthorizedAccessException("Fixture migration approval identity required.");
        }
        return ClaimCore(directory, request, owner, generation, current, Identity, sid);
    }
#endif

    private static CefMigrationApprovalLease ClaimCore(string directory, CefMigrationWireRequest request,
        ClientIdentity owner, Guid generation, Func<bool> current, Action identity, SecurityIdentifier? sid)
    {
        ArgumentNullException.ThrowIfNull(current);
        identity();
        if (!current()) throw new UnauthorizedAccessException("Migration owner unavailable.");
        string approvalPath = Path.Combine(directory, "library-migration.approval");
        FileStream? approval = null, claim = null;
        try
        {
            if (sid is null) AdminOnlyFile.RequireProtectedExecutable(approvalPath);
            approval = new FileStream(approvalPath, FileMode.Open, FileAccess.Read, FileShare.Read);
            byte[] exact = ReadExact(approval, approvalPath, CefMigrationApproval.Size, sid);
            var record = CefMigrationApproval.Parse(exact);
            if (!record.Matches(request, owner, generation, DateTimeOffset.UtcNow) || !current())
                throw new UnauthorizedAccessException("Migration approval mismatch.");
            identity();
            if (!ReadExact(approval, approvalPath, exact.Length, sid).AsSpan().SequenceEqual(exact))
                throw new UnauthorizedAccessException("Migration approval changed.");
            string claimPath = Path.Combine(directory, "library-migration-" + record.Id.ToString("N") + ".claim");
            byte[] claimed = CefMigrationBoundClaim.Create(record, request).CopyRecord();
            var security = new FileSecurity();
            string fileOwner = sid?.Value ?? "BA";
            string extra = sid is null || sid.Value is "S-1-5-18" or "S-1-5-32-544" ? "" : "(A;;FA;;;" + sid.Value + ")";
            security.SetSecurityDescriptorSddlForm("O:" + fileOwner + "D:P(A;;FA;;;SY)(A;;FA;;;BA)" + extra,
                AccessControlSections.Owner | AccessControlSections.Access);
            if (!current() || !record.Matches(request, owner, generation, DateTimeOffset.UtcNow))
                throw new UnauthorizedAccessException("Migration approval expired or owner changed.");
            identity();
            // Claim ID is issued independently, not chosen by the IPC peer.
            claim = new FileInfo(claimPath).Create(FileMode.CreateNew, FileSystemRights.FullControl,
                FileShare.Read, 4096, FileOptions.None, security);
            claim.Write(claimed);
            claim.Flush(flushToDisk: true);
            var lease = new CefMigrationApprovalLease(approval, claim, approvalPath, claimPath,
                record, claimed, request, owner, generation, identity, sid);
            lease.RequireCurrent();
            if (!current()) throw new UnauthorizedAccessException("Migration owner changed after claim.");
            return lease;
        }
        catch
        {
            try { claim?.Dispose(); }
            finally { approval?.Dispose(); }
            throw;
        }
    }

    internal static byte[] ReadExact(FileStream file, string path, int length, SecurityIdentifier? sid)
    {
        void Verify()
        {
            if (sid is null) AdminOnlyFile.RequireProtectedExecutable(path);
            Native.RequireCanonicalSingleLinkImage(file.SafeFileHandle, path);
            var raw = new RawSecurityDescriptor(file.GetAccessControl().GetSecurityDescriptorBinaryForm(), 0);
            var allowed = new HashSet<string>(StringComparer.Ordinal) { "S-1-5-18", "S-1-5-32-544" };
            if (sid is not null) allowed.Add(sid.Value);
            if (raw.Owner is null || !allowed.Contains(raw.Owner.Value) ||
                !raw.ControlFlags.HasFlag(ControlFlags.DiscretionaryAclProtected) ||
                raw.DiscretionaryAcl is not { } dacl || dacl.Count != allowed.Count)
                throw new UnauthorizedAccessException("Invalid migration approval ACL.");
            foreach (GenericAce ace in dacl)
                if (ace is not CommonAce common || common.IsCallback || common.AceFlags != AceFlags.None ||
                    common.AceQualifier != AceQualifier.AccessAllowed || common.AccessMask != 0x1f01ff ||
                    !allowed.Remove(common.SecurityIdentifier.Value))
                    throw new UnauthorizedAccessException("Invalid migration approval ACE.");
        }
        Verify();
        if (file.Length != length) throw new InvalidDataException("Invalid migration approval length.");
        byte[] exact = new byte[length];
        file.Position = 0;
        file.ReadExactly(exact);
        if (file.ReadByte() != -1 || file.Length != length)
            throw new InvalidDataException("Migration approval length changed.");
        Verify();
        return exact;
    }

    internal void RequireCurrent()
    {
        if (retired) throw new UnauthorizedAccessException("Migration approval retired.");
        try
        {
            requireIdentity();
            if (!record.Matches(request, owner, generation, DateTimeOffset.UtcNow) ||
                !ReadExact(approval, approvalPath, CefMigrationApproval.Size, fixtureSid).AsSpan().SequenceEqual(record.CopyRecord()) ||
                !ReadExact(claim, claimPath, claimed.Length, fixtureSid).AsSpan().SequenceEqual(claimed))
                throw new UnauthorizedAccessException("Migration approval or claim changed.");
            requireIdentity();
        }
        catch { retired = true; throw; }
    }

    public void Dispose()
    {
        retired = true;
        try { claim.Dispose(); }
        finally { approval.Dispose(); }
    }
}
