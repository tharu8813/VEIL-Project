// SPDX-License-Identifier: MPL-2.0
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using Veil.Shared;

namespace Veil.VolumeBroker;

// Retain the independently issued approval and create an irreversible
// claim before any root creation. A partial claim is also consumed.
// Administrators/SYSTEM are trusted; no hardware anti-rollback claim.
internal sealed class CefLibraryEnrollmentApprovalLease : IDisposable
{
    private readonly FileStream approval, claim, review;
    private readonly string approvalPath, claimPath, reviewPath;
    private readonly byte[] approved, claimed, reviewed;
    private readonly Action identity;
    private readonly SecurityIdentifier? fixtureSid;
    private bool retired, disposed;

    private CefLibraryEnrollmentApprovalLease(FileStream approval, FileStream claim,
        string approvalPath, string claimPath, byte[] approved, byte[] claimed,
        Action identity, SecurityIdentifier? fixtureSid, FileStream review, string reviewPath, byte[] reviewed)
    {
        this.approval = approval;
        this.claim = claim;
        this.review = review;
        this.reviewPath = reviewPath;
        this.reviewed = reviewed;
        this.approvalPath = approvalPath;
        this.claimPath = claimPath;
        this.approved = approved;
        this.claimed = claimed;
        this.identity = identity;
        this.fixtureSid = fixtureSid;
    }

    private static void RequireService()
    {
        using var impersonated = WindowsIdentity.GetCurrent(true);
        using var user = WindowsIdentity.GetCurrent();
        string expected = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            "VEIL", "Broker", "Veil.VolumeBroker.exe");
        if (impersonated is not null || !user.IsSystem ||
            !string.Equals(Environment.ProcessPath, expected, StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException("Installed enrollment approval identity unavailable.");
    }

    internal static CefLibraryEnrollmentApprovalLease ClaimInstalled(Guid store,
        ReadOnlySpan<byte> registration, Func<bool> fresh)
    {
        RequireService();
        string directory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "VEIL");
        return ClaimCore(directory, store, registration, fresh, RequireService, null);
    }

#if VEIL_CEF_PROFILE_ACCESS_TEST
    internal static CefLibraryEnrollmentApprovalLease ClaimFixture(string directory, Guid store,
        ReadOnlySpan<byte> registration, Func<bool> fresh, SecurityIdentifier sid)
    {
        void Identity()
        {
            using var impersonated = WindowsIdentity.GetCurrent(true);
            using var user = WindowsIdentity.GetCurrent();
            if (impersonated is not null || !sid.Equals(user.User))
                throw new UnauthorizedAccessException("Fixture approval identity unavailable.");
        }
        return ClaimCore(directory, store, registration, fresh, Identity, sid);
    }
#endif

    private static CefLibraryEnrollmentApprovalLease ClaimCore(string directory, Guid store,
        ReadOnlySpan<byte> registration, Func<bool> fresh, Action identity, SecurityIdentifier? sid)
    {
        ArgumentNullException.ThrowIfNull(fresh);
        if (!OperatingSystem.IsWindows() || RuntimeInformation.OSArchitecture != Architecture.X64 ||
            RuntimeInformation.ProcessArchitecture != Architecture.X64 ||
            !Path.IsPathFullyQualified(directory) || directory.StartsWith(@"\\", StringComparison.Ordinal) ||
            !string.Equals(directory, Path.TrimEndingDirectorySeparator(Path.GetFullPath(directory)), StringComparison.Ordinal))
            throw new UnauthorizedAccessException("Invalid approval location.");
        identity();
        if (!fresh()) throw new UnauthorizedAccessException("Independent enrollment authority unavailable.");
        identity();
        string approvalPath = Path.Combine(directory, "library-enrollment.approval");
        string claimPath = Path.Combine(directory, "library-enrollment.claim");
        if (sid is null) AdminOnlyFile.RequireProtectedExecutable(approvalPath);
        string reviewPath = Path.Combine(directory, "library-enrollment.review");
        if (sid is null) AdminOnlyFile.RequireProtectedExecutable(reviewPath);
        FileStream? approval = null, claim = null, review = null;
        try
        {
            approval = new FileStream(approvalPath, FileMode.Open, FileAccess.Read, FileShare.Read);
            byte[] approved = ReadExact(approval, approvalPath, CefLibraryEnrollmentApproval.Size, sid);
            CefLibraryEnrollmentApproval.Require(approved, store, registration);
            review = new FileStream(reviewPath, FileMode.Open, FileAccess.Read, FileShare.Read);
            byte[] reviewed = ReadExact(review, reviewPath, CefLibraryEnrollmentApproval.ReviewSize, sid);
            CefLibraryEnrollmentApproval.RequireReview(approved, reviewed, store, registration);
            byte[] claimed = CefLibraryEnrollmentApproval.Claim(approved);
            if (!fresh()) throw new UnauthorizedAccessException("Enrollment approval authority changed.");
            identity();
            if (!ReadExact(approval, approvalPath, approved.Length, sid).AsSpan().SequenceEqual(approved))
                throw new UnauthorizedAccessException("Enrollment approval changed.");
            if (!ReadExact(review, reviewPath, reviewed.Length, sid).AsSpan().SequenceEqual(reviewed))
                throw new UnauthorizedAccessException("Enrollment review changed.");
            var security = new FileSecurity();
            string owner = sid?.Value ?? "BA";
            string extra = sid is null || sid.Value is "S-1-5-18" or "S-1-5-32-544" ? "" : "(A;;FA;;;" + sid.Value + ")";
            security.SetSecurityDescriptorSddlForm("O:" + owner + "D:P(A;;FA;;;SY)(A;;FA;;;BA)" + extra,
                AccessControlSections.Owner | AccessControlSections.Access);
            // CreateNew is the irreversible one-shot boundary. Even a
            // zero-length claim following interruption blocks every retry.
            claim = new FileInfo(claimPath).Create(FileMode.CreateNew, FileSystemRights.FullControl,
                FileShare.Read, 4096, FileOptions.None, security);
            claim.Write(claimed);
            claim.Flush(flushToDisk: true);
            var lease = new CefLibraryEnrollmentApprovalLease(approval, claim, approvalPath, claimPath,
                approved, claimed, identity, sid, review, reviewPath, reviewed);
            lease.RequireCurrent();
            if (!fresh()) throw new UnauthorizedAccessException("Enrollment authority lost after claim.");
            lease.RequireCurrent();
            return lease;
        }
        catch
        {
            try { claim?.Dispose(); }
            finally { try { approval?.Dispose(); } finally { review?.Dispose(); } }
            throw;
        }
    }

    private static byte[] ReadExact(FileStream file, string path, int size, SecurityIdentifier? sid)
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
                throw new UnauthorizedAccessException("Invalid enrollment approval ACL.");
            foreach (GenericAce ace in dacl)
                if (ace is not CommonAce common || common.IsCallback || common.AceFlags != AceFlags.None ||
                    common.AceQualifier != AceQualifier.AccessAllowed || common.AccessMask != 0x1f01ff ||
                    !allowed.Remove(common.SecurityIdentifier.Value))
                    throw new UnauthorizedAccessException("Invalid enrollment approval ACE.");
        }
        Verify();
        if (file.Length != size) throw new InvalidDataException("Invalid enrollment approval record length.");
        var bytes = new byte[size];
        file.Position = 0;
        file.ReadExactly(bytes);
        if (file.ReadByte() != -1 || file.Length != size)
            throw new InvalidDataException("Enrollment approval record changed.");
        Verify();
        return bytes;
    }

    internal void RequireCurrent()
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        if (retired) throw new UnauthorizedAccessException("Enrollment approval retired.");
        try
        {
            identity();
            if (!ReadExact(approval, approvalPath, approved.Length, fixtureSid).AsSpan().SequenceEqual(approved) ||
                !ReadExact(claim, claimPath, claimed.Length, fixtureSid).AsSpan().SequenceEqual(claimed) ||
                !ReadExact(review, reviewPath, reviewed.Length, fixtureSid).AsSpan().SequenceEqual(reviewed))
                throw new UnauthorizedAccessException("Enrollment approval or claim changed.");
            identity();
        }
        catch { retired = true; throw; }
    }

    public void Dispose()
    {
        if (disposed) return;
        disposed = retired = true;
        try { claim.Dispose(); }
        finally { try { approval.Dispose(); } finally { review.Dispose(); } }
    }
}
