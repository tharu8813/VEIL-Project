// SPDX-License-Identifier: MPL-2.0
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;
using Veil.Shared;
using Veil.Desktop;

namespace Veil.VolumeBroker;

// Dormant protected publisher. Trusted callers must retain the independent
// reviewer/source and the exact owner generation through publication. No
// installed command, desktop callback, cleanup or replacement is provided.
internal enum CefMigrationPublicationEvidence { Empty, ApprovalPresent, Interrupted }

internal sealed class CefMigrationApprovalPublisher
{
    private int attempted;

    internal CefMigrationApprovalPublicationResult PublishInstalled(
        CefMigrationApprovalIssuer issuer, CefMigrationWireRequest request, ReadOnlySpan<byte> candidate,
        ClientIdentity owner, Guid generation, ReadOnlySpan<byte> reviewedRecord,
        ReadOnlySpan<byte> signature, ReadOnlySpan<byte> reviewerKey,
        Func<bool> current, CancellationToken cancellation = default)
    {
        if (Interlocked.Exchange(ref attempted, 1) != 0) return CefMigrationApprovalPublicationResult.Refused;
        var observed = CefMigrationApprovalPublicationResult.Refused;
        try
        {
            CefMigrationApprovalLease.RequireService();
            using var trust = CefLibraryAnchorRegistryReader.RecoveryReviewerTrustLease.OpenMigrationInstalled(
                () => !cancellation.IsCancellationRequested && current());
            var signed = new CefMigrationSignedReview(reviewedRecord, signature, reviewerKey, trust.ReadTrustedDigest);
            observed = PublishCore(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "VEIL"),
                issuer, request, candidate, owner, generation, _ => false, current,
                CefMigrationApprovalLease.RequireService, null, cancellation, signed, alreadyConsumed: true);
            return observed;
        }
        catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or
            InvalidOperationException or ArgumentException or OperationCanceledException or
            System.Security.Cryptography.CryptographicException or Win32Exception or System.Security.SecurityException)
        {
            return observed == CefMigrationApprovalPublicationResult.Refused ? observed :
                CefMigrationApprovalPublicationResult.PublicationUncertain;
        }
    }

#if VEIL_CEF_PROFILE_ACCESS_TEST
    internal CefMigrationApprovalPublicationResult PublishFixture(string directory,
        CefMigrationApprovalIssuer issuer, CefMigrationWireRequest request, ReadOnlySpan<byte> candidate,
        ClientIdentity owner, Guid generation, Func<CefMigrationApprovalReview, bool> review,
        Func<bool> current, SecurityIdentifier sid, CancellationToken cancellation = default)
    {
        void Identity()
        {
            using var impersonated = WindowsIdentity.GetCurrent(true);
            using var identity = WindowsIdentity.GetCurrent();
            if (impersonated is not null || !sid.Equals(identity.User))
                throw new UnauthorizedAccessException("Fixture publisher identity required.");
        }
        return PublishCore(directory, issuer, request, candidate, owner, generation,
            review, current, Identity, sid, cancellation);
    }
#endif

    private CefMigrationApprovalPublicationResult PublishCore(string directory,
        CefMigrationApprovalIssuer issuer, CefMigrationWireRequest request, ReadOnlySpan<byte> candidate,
        ClientIdentity owner, Guid generation, Func<CefMigrationApprovalReview, bool> review,
        Func<bool> current, Action identity, SecurityIdentifier? sid, CancellationToken cancellation,
        CefMigrationSignedReview? signed = null, bool alreadyConsumed = false)
    {
        if (!alreadyConsumed && Interlocked.Exchange(ref attempted, 1) != 0) return CefMigrationApprovalPublicationResult.Refused;
        bool publicationAttempted = false;
        try
        {
            bool Current() => !cancellation.IsCancellationRequested && current() && !cancellation.IsCancellationRequested;
            identity();
            if (!Current()) return CefMigrationApprovalPublicationResult.Refused;
            using var pins = DirectoryPins.Open(directory, sid);
            string destination = Path.Combine(directory, "library-migration.approval");
            // Existing durable evidence survives broker restart. Do not
            // discard, repair, reuse or overwrite it in a new publication.
            var evidence = pins.ObservePublicationEvidence();
            if (evidence == CefMigrationPublicationEvidence.Interrupted)
                return CefMigrationApprovalPublicationResult.PublicationUncertain;
            if (evidence != CefMigrationPublicationEvidence.Empty)
                return CefMigrationApprovalPublicationResult.Refused;
            var approval = signed is null ? issuer.Issue(request, candidate, review, cancellation) :
                issuer.IssueSigned(request, candidate, signed, cancellation);
            if (approval is null) return CefMigrationApprovalPublicationResult.Refused;
            bool Authorized() => Current() && approval.Matches(request, owner, generation, DateTimeOffset.UtcNow) &&
                (signed is null || signed.Require(request, owner, generation).CopyRecord().AsSpan().SequenceEqual(approval.CopyRecord())) &&
                Current();
            void Require()
            {
                identity();
                pins.RequireCurrent();
                if (!Authorized()) throw new UnauthorizedAccessException("Migration publication authority changed.");
            }
            Require();
            string stage = Path.Combine(directory, "library-migration-" + approval.Id.ToString("N") + ".stage");
            string claim = Path.Combine(directory, "library-migration-" + approval.Id.ToString("N") + ".claim");
            if (File.Exists(claim) || Directory.Exists(claim)) return CefMigrationApprovalPublicationResult.Refused;
            byte[] record = approval.CopyRecord();
            var security = new FileSecurity();
            string extra = sid is null || sid.Value is "S-1-5-18" or "S-1-5-32-544" ? "" : "(A;;FA;;;" + sid.Value + ")";
            security.SetSecurityDescriptorSddlForm("O:" + (sid?.Value ?? "BA") + "D:P(A;;FA;;;SY)(A;;FA;;;BA)" + extra,
                AccessControlSections.Owner | AccessControlSections.Access);
            // Creation itself can leave a partial durable stage. From
            // this point an exception is not a clean refusal.
            publicationAttempted = true;
            using (var file = new FileInfo(stage).Create(FileMode.CreateNew, FileSystemRights.FullControl,
                FileShare.None, 4096, FileOptions.None, security))
            {
                Require();
                file.Write(record);
                file.Flush(flushToDisk: true);
                if (!CefMigrationApprovalLease.ReadExact(file, stage, record.Length, sid).AsSpan().SequenceEqual(record))
                    throw new InvalidDataException("Migration approval stage mismatch.");
                Require();
            }
            Require();
            // Only privileged directory writers can race this path-based
            // rename. No replacement or cleanup, even after interruption.
            File.Move(stage, destination, overwrite: false);
            using var published = new FileStream(destination, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (!CefMigrationApprovalLease.ReadExact(published, destination, record.Length, sid).AsSpan().SequenceEqual(record))
                throw new InvalidDataException("Migration approval publication mismatch.");
            Require();
            return CefMigrationApprovalPublicationResult.Published;
        }
        catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or
            InvalidOperationException or ArgumentException or OperationCanceledException or
            System.Security.Cryptography.CryptographicException or Win32Exception or System.Security.SecurityException)
        {
            return publicationAttempted ? CefMigrationApprovalPublicationResult.PublicationUncertain :
                CefMigrationApprovalPublicationResult.Refused;
        }
    }

    // Pin every ancestor against rename/delete. The leaf must be writable
    // only by the privileged identities (or the disposable fixture SID).
    internal sealed class DirectoryPins(SecurityIdentifier? sid) : IDisposable
    {
        private readonly List<(string Path, SafeFileHandle Handle)> pins = new();

        internal static DirectoryPins Open(string directory, SecurityIdentifier? sid)
        {
            var result = new DirectoryPins(sid);
            try
            {
                var paths = new Stack<string>();
                for (var item = new DirectoryInfo(Path.GetFullPath(directory)); item is not null; item = item.Parent)
                {
                    if (paths.Count >= 64) throw new UnauthorizedAccessException("Approval directory depth.");
                    paths.Push(item.FullName);
                }
                foreach (string path in paths)
                {
                    var handle = CreateFileW(path, 0x80, FileShare.ReadWrite, IntPtr.Zero,
                        FileMode.Open, 0x02200000, IntPtr.Zero);
                    result.pins.Add((path, handle));
                    if (handle.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
                }
                result.RequireCurrent();
                return result;
            }
            catch { result.Dispose(); throw; }
        }

        internal void RequireCurrent()
        {
            foreach (var (path, handle) in pins)
            {
                var resolved = new StringBuilder(32768);
                uint length = GetFinalPathNameByHandleW(handle, resolved, (uint)resolved.Capacity, 0);
                if (length == 0 || length >= resolved.Capacity ||
                    !string.Equals(resolved.ToString(), @"\\?\" + path, StringComparison.OrdinalIgnoreCase) ||
                    !GetFileInformationByHandle(handle, out var info) ||
                    (info.Attributes & (uint)FileAttributes.Directory) == 0 ||
                    (info.Attributes & (uint)FileAttributes.ReparsePoint) != 0)
                    throw new UnauthorizedAccessException("Approval directory identity changed.");
            }
            var security = new DirectoryInfo(pins[^1].Path).GetAccessControl();
            var allowed = new HashSet<string>(StringComparer.Ordinal) { "S-1-5-18", "S-1-5-32-544" };
            if (sid is not null) allowed.Add(sid.Value);
            const FileSystemRights changes = FileSystemRights.WriteData | FileSystemRights.AppendData |
                FileSystemRights.WriteExtendedAttributes | FileSystemRights.WriteAttributes | FileSystemRights.Delete |
                FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;
            if (security.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner || !allowed.Contains(owner.Value))
                throw new UnauthorizedAccessException("Approval directory owner invalid.");
            foreach (FileSystemAccessRule rule in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
                if (rule.AccessControlType == AccessControlType.Allow && (rule.FileSystemRights & changes) != 0 &&
                    !allowed.Contains(rule.IdentityReference.Value))
                    throw new UnauthorizedAccessException("Approval directory is not protected.");
        }

        // A reserved-name entry of any kind (including a directory,
        // partial stage, claim or unexpected suffix) is quarantine evidence.
        // An approval alone still needs full ACL/record/owner validation.
        internal CefMigrationPublicationEvidence ObservePublicationEvidence()
        {
            RequireCurrent();
            var result = CefMigrationPublicationEvidence.Empty;
            foreach (string path in Directory.EnumerateFileSystemEntries(pins[^1].Path, "library-migration*",
                SearchOption.TopDirectoryOnly))
            {
                if (result != CefMigrationPublicationEvidence.Empty ||
                    !string.Equals(Path.GetFileName(path), "library-migration.approval", StringComparison.OrdinalIgnoreCase))
                {
                    result = CefMigrationPublicationEvidence.Interrupted;
                    break;
                }
                result = CefMigrationPublicationEvidence.ApprovalPresent;
            }
            RequireCurrent();
            return result;
        }

        public void Dispose()
        {
            for (int i = pins.Count - 1; i >= 0; i--) pins[i].Handle.Dispose();
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FileInformation
    {
        public uint Attributes;
        public System.Runtime.InteropServices.ComTypes.FILETIME Creation, Access, Write;
        public uint VolumeSerial, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string path, uint access, FileShare share,
        IntPtr security, FileMode mode, uint flags, IntPtr template);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandleW(SafeFileHandle handle, StringBuilder path, uint length, uint flags);
    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandle(SafeFileHandle handle, out FileInformation info);
}
