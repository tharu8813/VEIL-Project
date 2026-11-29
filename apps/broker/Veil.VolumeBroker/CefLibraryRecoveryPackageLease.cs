// SPDX-License-Identifier: MPL-2.0
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using Veil.Shared;

namespace Veil.VolumeBroker;

// Existing-only file custody; the trusted issuer must publish through a
// separate explicit create-new operation. No package path from client IPC.
internal sealed class CefLibraryRecoveryPackageLease : ICefLibraryRecoveryApprovalPackageSource, IDisposable
{
    private readonly FileStream file;
    private readonly string path;
    private readonly byte[] expected;
    private readonly SecurityIdentifier? sid;
    private readonly Action identity;
    private readonly Func<bool> current;
    private readonly Func<byte[]> readTrust;
    private readonly int thread = Environment.CurrentManagedThreadId;
    private bool disposed, retired;

    private CefLibraryRecoveryPackageLease(FileStream file, string path, byte[] expected,
        SecurityIdentifier? sid, Action identity, Func<bool> current, Func<byte[]> readTrust)
    {
        this.file = file; this.path = path; this.expected = expected; this.sid = sid;
        this.identity = identity; this.current = current; this.readTrust = readTrust;
    }

    private static void RequireService()
    {
        using var impersonated = WindowsIdentity.GetCurrent(true);
        using var user = WindowsIdentity.GetCurrent();
        string installed = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            "VEIL", "Broker", "Veil.VolumeBroker.exe");
        if (impersonated is not null || !user.IsSystem ||
            !string.Equals(Environment.ProcessPath, installed, StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException("Installed recovery package identity unavailable.");
    }

    internal static CefLibraryRecoveryPackageLease OpenInstalled(CefLibraryRecoveryEvidence evidence,
        CefLibraryAnchorRegistryReader.RecoveryReviewerTrustLease trust, Func<bool> current)
    {
        RequireService();
        return OpenCore(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "VEIL"),
            evidence, null, RequireService, current, trust.ReadTrustedDigest);
    }

#if VEIL_CEF_PROFILE_ACCESS_TEST
    internal static CefLibraryRecoveryPackageLease OpenFixture(string directory, CefLibraryRecoveryEvidence evidence,
        SecurityIdentifier sid, Func<bool> current, Func<byte[]> readTrust)
    {
        void Identity()
        {
            using var impersonated = WindowsIdentity.GetCurrent(true);
            using var user = WindowsIdentity.GetCurrent();
            if (impersonated is not null || !sid.Equals(user.User))
                throw new UnauthorizedAccessException("Fixture package identity unavailable.");
        }
        return OpenCore(directory, evidence, sid, Identity, current, readTrust);
    }
#endif

    internal static string FileName(CefLibraryRecoveryEvidence evidence) =>
        "library-recovery-" + CefLibraryRecoveryClaimRecord.Slot(evidence) + ".approval";

    private static CefLibraryRecoveryPackageLease OpenCore(string directory, CefLibraryRecoveryEvidence evidence,
        SecurityIdentifier? sid, Action identity, Func<bool> current, Func<byte[]> readTrust)
    {
        if (!OperatingSystem.IsWindows() || RuntimeInformation.OSArchitecture != Architecture.X64 ||
            RuntimeInformation.ProcessArchitecture != Architecture.X64 ||
            !Path.IsPathFullyQualified(directory) || directory.StartsWith(@"\\", StringComparison.Ordinal) ||
            directory != Path.TrimEndingDirectorySeparator(Path.GetFullPath(directory)))
            throw new UnauthorizedAccessException("Invalid recovery package location.");
        identity();
        if (!current()) throw new UnauthorizedAccessException("Recovery package authority unavailable.");
        string path = Path.Combine(directory, FileName(evidence));
        if (sid is null) AdminOnlyFile.RequireProtectedExecutable(path);
        var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        try
        {
            byte[] bytes = ReadExact(file, path, sid);
            var package = CefLibraryRecoveryApprovalPackage.Parse(bytes);
            byte[] approval = package.CopyApproval();
            if (new Guid(approval.AsSpan(8, 16)) != evidence.Store ||
                !CryptographicOperations.FixedTimeEquals(approval.AsSpan(56, 32), evidence.CopyFingerprint()))
                throw new InvalidDataException("Recovery package file binding mismatch.");
            var lease = new CefLibraryRecoveryPackageLease(file, path, bytes, sid, identity, current, readTrust);
            _ = lease.ReadPackage();
            _ = lease.ReadTrustedDigest();
            return lease;
        }
        catch { file.Dispose(); throw; }
    }

    private static byte[] ReadExact(FileStream file, string path, SecurityIdentifier? sid)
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
                throw new UnauthorizedAccessException("Invalid recovery package ACL.");
            foreach (GenericAce ace in dacl)
                if (ace is not CommonAce common || common.IsCallback || common.AceFlags != AceFlags.None ||
                    common.AceQualifier != AceQualifier.AccessAllowed || common.AccessMask != 0x1f01ff ||
                    !allowed.Remove(common.SecurityIdentifier.Value))
                    throw new UnauthorizedAccessException("Invalid recovery package ACE.");
        }
        Verify();
        if (file.Length != CefLibraryRecoveryApprovalPackage.Size)
            throw new InvalidDataException("Invalid recovery package length.");
        byte[] bytes = new byte[CefLibraryRecoveryApprovalPackage.Size];
        file.Position = 0;
        file.ReadExactly(bytes);
        if (file.ReadByte() != -1 || file.Length != bytes.Length)
            throw new InvalidDataException("Recovery package changed.");
        Verify();
        return bytes;
    }

    public byte[] ReadPackage()
    {
        try
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            if (retired || thread != Environment.CurrentManagedThreadId)
                throw new UnauthorizedAccessException("Recovery package lease retired.");
            identity();
            if (!current()) throw new UnauthorizedAccessException("Recovery package authority changed.");
            byte[] bytes = ReadExact(file, path, sid);
            if (!CryptographicOperations.FixedTimeEquals(expected, bytes) || !current())
                throw new UnauthorizedAccessException("Recovery package changed.");
            identity();
            return bytes;
        }
        catch { retired = true; throw; }
    }

    public byte[] ReadTrustedDigest()
    {
        try
        {
            _ = ReadPackage();
            byte[] pin = readTrust();
            if (pin.Length != 32) throw new InvalidDataException("Invalid recovery trust digest.");
            _ = ReadPackage();
            return pin.ToArray();
        }
        catch { retired = true; throw; }
    }

    public void Dispose()
    {
        if (thread != Environment.CurrentManagedThreadId)
            throw new InvalidOperationException("Recovery package lease is thread-bound.");
        if (disposed) return;
        disposed = retired = true;
        file.Dispose();
    }
}
