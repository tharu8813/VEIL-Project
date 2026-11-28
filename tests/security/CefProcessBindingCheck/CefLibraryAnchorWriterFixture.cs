// SPDX-License-Identifier: MPL-2.0
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace Veil.VolumeBroker;

// Test-only cooperative exclusion, local Windows session and runner SID.
// Retain the object across child exit so abandoned ownership is observable.
// Not the installed machine-wide administrator-only writer lock.
internal sealed class CefLibraryAnchorWriterFixture : IDisposable
{
    private const uint Rights = 0x00120001; // SYNCHRONIZE | READ_CONTROL | MUTEX_MODIFY_STATE
    private readonly SafeWaitHandle handle;
    private readonly string descriptor;
    private CefLibraryAnchorWriterFixture(SafeWaitHandle handle, string descriptor)
    {
        this.handle = handle;
        this.descriptor = descriptor;
    }

    private static string Name(Guid id)
    {
        if (id == Guid.Empty) throw new ArgumentException("Invalid fixture identity.");
        return @"Local\VEIL.CefLibraryAnchor.Fixture." + id.ToString("N");
    }

    private static string Descriptor()
    {
        using var identity = WindowsIdentity.GetCurrent();
        string sid = identity.User?.Value ?? throw new UnauthorizedAccessException("Fixture SID unavailable.");
        return "O:" + sid + "D:P(A;;0x1f0001;;;SY)(A;;0x1f0001;;;BA)" +
            (sid is "S-1-5-18" or "S-1-5-32-544" ? "" : "(A;;0x1f0001;;;" + sid + ")");
    }

    internal static CefLibraryAnchorWriterFixture Create(Guid id)
    {
        string descriptor = Descriptor();
        var raw = new RawSecurityDescriptor(descriptor);
        byte[] bytes = new byte[raw.BinaryLength];
        raw.GetBinaryForm(bytes, 0);
        IntPtr pointer = Marshal.AllocHGlobal(bytes.Length);
        try
        {
            Marshal.Copy(bytes, 0, pointer, bytes.Length);
            var security = new SecurityAttributes { Length = Marshal.SizeOf<SecurityAttributes>(), Descriptor = pointer };
            var handle = CreateMutexExW(ref security, Name(id), 0, Rights);
            int error = Marshal.GetLastWin32Error();
            if (handle.IsInvalid || error == 183)
            {
                handle.Dispose();
                throw new Win32Exception(error, "Fixture mutex creation refused.");
            }
            return Verify(handle, descriptor);
        }
        finally { Marshal.FreeHGlobal(pointer); }
    }

    internal static CefLibraryAnchorWriterFixture Open(Guid id) =>
        Verify(OpenMutexW(Rights, false, Name(id)), Descriptor());

    private static CefLibraryAnchorWriterFixture Verify(SafeWaitHandle handle, string descriptor)
    {
        try
        {
            if (handle.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
            var result = new CefLibraryAnchorWriterFixture(handle, descriptor);
            result.RequireSecurity();
            return result;
        }
        catch { handle.Dispose(); throw; }
    }

    private void RequireSecurity()
    {
        _ = GetKernelObjectSecurity(handle, 5, null, 0, out uint size);
        if (size is 0 or > 65536) throw new UnauthorizedAccessException("Fixture mutex security unavailable.");
        byte[] bytes = new byte[(int)size];
        if (!GetKernelObjectSecurity(handle, 5, bytes, size, out uint actual) || actual == 0 || actual > size)
            throw new UnauthorizedAccessException("Fixture mutex security unavailable.");
        var expected = new RawSecurityDescriptor(descriptor);
        var observed = new RawSecurityDescriptor(bytes, 0);
        var sections = AccessControlSections.Owner | AccessControlSections.Access;
        if (expected.GetSddlForm(sections) != observed.GetSddlForm(sections))
            throw new UnauthorizedAccessException("Unexpected fixture mutex owner or DACL.");
    }

    internal IDisposable? TryEnter(uint waitMilliseconds = 0)
    {
        // Default contention remains nonblocking. Only the child-exit
        // regression uses a bounded wait for native abandonment delivery.
        if (waitMilliseconds > 5000)
            throw new ArgumentOutOfRangeException(nameof(waitMilliseconds));
        RequireSecurity();
        uint status = WaitForSingleObject(handle, waitMilliseconds);
        if (status == 258) return null; // occupied, no write attempted
        if (status is not (0 or 0x80)) throw new IOException("Fixture mutex wait failed.");
        try
        {
            if (status == 0x80)
                throw new IOException("Abandoned fixture writer; recovery required.");
            RequireSecurity();
            return new Ownership(handle);
        }
        catch
        {
            _ = ReleaseMutex(handle);
            throw;
        }
    }

    // Ownership is synchronous and must be released on the acquiring thread.
    private sealed class Ownership(SafeWaitHandle handle) : IDisposable
    {
        private bool disposed;
        public void Dispose()
        {
            if (disposed) return;
            disposed = true;
            if (!ReleaseMutex(handle)) throw new Win32Exception(Marshal.GetLastWin32Error());
        }
    }

    public void Dispose() => handle.Dispose();

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes { public int Length; public IntPtr Descriptor; public int Inherit; }
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern SafeWaitHandle CreateMutexExW(ref SecurityAttributes attributes, string name, uint flags, uint access);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern SafeWaitHandle OpenMutexW(uint access, [MarshalAs(UnmanagedType.Bool)] bool inherit, string name);
    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern uint WaitForSingleObject(SafeWaitHandle handle, uint milliseconds);
    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ReleaseMutex(SafeWaitHandle handle);
    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetKernelObjectSecurity(SafeWaitHandle handle, uint information,
        [Out] byte[]? bytes, uint size, out uint needed);
}
