// SPDX-License-Identifier: MPL-2.0
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Veil.VolumeBroker;

// Disposable Windows fixture only. Not a registered installed root store.
// The optional fixture SID permits tests under the runner account; the
// strict descriptor policy without it accepts SYSTEM/Administrators only.
// Actual installed service and complete ancestor custody remain unproven.
internal sealed class CefLibraryRootFileFixture : IDisposable
{
    private const string SystemSid = "S-1-5-18", AdminSid = "S-1-5-32-544";
    private const int FullAccess = 0x1f01ff;
    private readonly string directoryPath, filePath;
    private readonly SecurityIdentifier fixtureSid;
    private readonly SafeFileHandle directory;
    private readonly FileStream file;
    private readonly Func<bool> current;
    private bool retired, disposed;

    private CefLibraryRootFileFixture(string root, SecurityIdentifier fixtureSid,
        SafeFileHandle directory, FileStream file, Func<bool> current)
    {
        directoryPath = root;
        filePath = Path.Combine(root, "root.dpapi");
        this.fixtureSid = fixtureSid;
        this.directory = directory;
        this.file = file;
        this.current = current;
    }

    internal static void RequireDescriptor(byte[] descriptor, SecurityIdentifier? fixtureSid = null)
    {
        var raw = new RawSecurityDescriptor(descriptor, 0);
        var allowed = new HashSet<string>(StringComparer.Ordinal) { SystemSid, AdminSid };
        if (fixtureSid is not null) allowed.Add(fixtureSid.Value);
        if (raw.Owner is null || !allowed.Contains(raw.Owner.Value) ||
            !raw.ControlFlags.HasFlag(ControlFlags.DiscretionaryAclProtected) ||
            !raw.ControlFlags.HasFlag(ControlFlags.DiscretionaryAclPresent) ||
            raw.DiscretionaryAcl is not { } dacl || dacl.Count != allowed.Count)
            throw new UnauthorizedAccessException("Unexpected fixture root owner or DACL.");
        foreach (GenericAce ace in dacl)
        {
            if (ace is not CommonAce common || common.IsCallback ||
                common.AceQualifier != AceQualifier.AccessAllowed ||
                common.AceFlags != AceFlags.None || common.AccessMask != FullAccess ||
                !allowed.Remove(common.SecurityIdentifier.Value))
                throw new UnauthorizedAccessException("Unexpected fixture root ACE.");
        }
        if (allowed.Count != 0)
            throw new UnauthorizedAccessException("Incomplete fixture root DACL.");
    }

    internal static CefLibraryRootFileFixture Open(string root, SecurityIdentifier fixtureSid, Func<bool> current)
    {
        ArgumentNullException.ThrowIfNull(fixtureSid);
        ArgumentNullException.ThrowIfNull(current);
        if (!current() || !Path.IsPathFullyQualified(root) || root.StartsWith(@"\\", StringComparison.Ordinal) ||
            !string.Equals(root, Path.TrimEndingDirectorySeparator(Path.GetFullPath(root)), StringComparison.Ordinal) ||
            string.Equals(root, Path.GetPathRoot(root), StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException("Fixture root unavailable.");
        // OPEN_EXISTING, no reparse traversal at the leaf, no delete sharing.
        var directory = CreateFileW(root, 0x20080, FileShare.ReadWrite, IntPtr.Zero,
            FileMode.Open, 0x02000000 | 0x00200000, IntPtr.Zero);
        FileStream? file = null;
        try
        {
            if (directory.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
            RequireDirectory(directory, root);
            RequireDescriptor(ReadDescriptor(directory), fixtureSid);
            string path = Path.Combine(root, "root.dpapi");
            var handle = CreateFileW(path, 0x80000000, FileShare.Read, IntPtr.Zero,
                FileMode.Open, 0x00200000, IntPtr.Zero);
            try
            {
                if (handle.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
                Native.RequireCanonicalSingleLinkImage(handle, path);
                RequireDescriptor(ReadDescriptor(handle), fixtureSid);
                file = new FileStream(handle, FileAccess.Read);
            }
            catch { handle.Dispose(); throw; }
            var lease = new CefLibraryRootFileFixture(root, fixtureSid, directory, file, current);
            lease.RequireCurrent();
            return lease;
        }
        catch
        {
            try { file?.Dispose(); }
            finally { directory.Dispose(); }
            throw;
        }
    }

    private void RequireCurrent()
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        if (retired) throw new UnauthorizedAccessException("Fixture root file retired.");
        try
        {
            if (!current()) throw new UnauthorizedAccessException("Fixture root authority changed.");
            RequireDirectory(directory, directoryPath);
            RequireDescriptor(ReadDescriptor(directory), fixtureSid);
            Native.RequireCanonicalSingleLinkImage(file.SafeFileHandle, filePath);
            RequireDescriptor(ReadDescriptor(file.SafeFileHandle), fixtureSid);
            if (!current()) throw new UnauthorizedAccessException("Fixture root authority changed.");
        }
        catch { retired = true; throw; }
    }

    internal CefLibraryKeyLease OpenKey(Guid store)
    {
        RequireCurrent();
        long length = file.Length;
        if (length <= 0 || length > CefLibraryRootProtectionFixture.MaximumBlobBytes)
            throw new InvalidDataException("Invalid fixture root file length.");
        byte[] blob = new byte[(int)length];
        file.Position = 0;
        file.ReadExactly(blob);
        if (file.ReadByte() != -1)
            throw new InvalidDataException("Unexpected fixture root suffix.");
        RequireCurrent();
        return CefLibraryRootProtectionFixture.Open(store, blob, () =>
        {
            RequireCurrent();
            return true;
        });
    }

    private static void RequireDirectory(SafeFileHandle handle, string path)
    {
        var resolved = new StringBuilder(32768);
        uint length = GetFinalPathNameByHandleW(handle, resolved, (uint)resolved.Capacity, 0);
        if (length == 0 || length >= resolved.Capacity ||
            !string.Equals(resolved.ToString(), @"\\?\" + path, StringComparison.OrdinalIgnoreCase) ||
            !GetFileInformationByHandle(handle, out var info) ||
            (info.Attributes & (uint)FileAttributes.Directory) == 0 ||
            (info.Attributes & (uint)FileAttributes.ReparsePoint) != 0)
            throw new UnauthorizedAccessException("Fixture root directory identity invalid.");
    }

    private static byte[] ReadDescriptor(SafeFileHandle handle)
    {
        IntPtr descriptor = IntPtr.Zero;
        try
        {
            uint error = GetSecurityInfo(handle, 1, 5, out _, out _, out _, out _, out descriptor);
            if (error != 0) throw new Win32Exception((int)error);
            uint size = GetSecurityDescriptorLength(descriptor);
            if (size is 0 or > 65536) throw new UnauthorizedAccessException("Fixture root descriptor unavailable.");
            byte[] bytes = new byte[(int)size];
            Marshal.Copy(descriptor, bytes, 0, bytes.Length);
            return bytes;
        }
        finally { if (descriptor != IntPtr.Zero) _ = LocalFree(descriptor); }
    }

    public void Dispose()
    {
        if (disposed) return;
        disposed = retired = true;
        try { file.Dispose(); }
        finally { directory.Dispose(); }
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
    [DllImport("advapi32.dll", ExactSpelling = true)]
    private static extern uint GetSecurityInfo(SafeFileHandle handle, uint type, uint information,
        out IntPtr owner, out IntPtr group, out IntPtr dacl, out IntPtr sacl, out IntPtr descriptor);
    [DllImport("advapi32.dll", ExactSpelling = true)]
    private static extern uint GetSecurityDescriptorLength(IntPtr descriptor);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern IntPtr LocalFree(IntPtr memory);
}
