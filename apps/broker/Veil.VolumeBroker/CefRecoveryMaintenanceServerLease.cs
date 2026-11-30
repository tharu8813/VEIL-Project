// SPDX-License-Identifier: MPL-2.0
using System.ComponentModel;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using Veil.Shared;

namespace Veil.VolumeBroker;

// Client-side service identity. Retain the process object, SCM service
// handle and protected executable throughout one exchange.
internal sealed class CefRecoveryMaintenanceServerLease : IDisposable
{
    private readonly NamedPipeClientStream pipe;
    private readonly SafeServiceHandle manager, service;
    private readonly SafeProcessHandle process;
    private readonly FileStream image;
    private readonly string path;
    private readonly ClientIdentity identity;
    private readonly CefRuntimeTokenSnapshot token;
    private bool disposed;

    private CefRecoveryMaintenanceServerLease(NamedPipeClientStream pipe, SafeServiceHandle manager,
        SafeServiceHandle service, SafeProcessHandle process, FileStream image, string path,
        ClientIdentity identity, CefRuntimeTokenSnapshot token)
    {
        this.pipe = pipe; this.manager = manager; this.service = service; this.process = process;
        this.image = image; this.path = path; this.identity = identity; this.token = token;
    }

    internal static CefRecoveryMaintenanceServerLease Open(NamedPipeClientStream pipe)
    {
        string path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            "VEIL", "Broker", "Veil.VolumeBroker.exe");
        var manager = OpenSCManagerW(null, null, 1); // CONNECT
        SafeServiceHandle? service = null;
        SafeProcessHandle? process = null;
        FileStream? image = null;
        try
        {
            if (manager.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
            service = OpenServiceW(manager, "Veil.VolumeBroker", 5); // QUERY_CONFIG | QUERY_STATUS
            if (service.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
            RequireConfiguration(service, path);
            uint pid = ReadRunningPid(service);
            RequirePipeServer(pipe, pid);
            process = OpenProcess(0x00101000, false, pid);
            if (process.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
            var identity = Native.ObserveProcess(process);
            var token = CefProcessTokenObserver.ObserveRuntimeToken(process, identity);
            RequireSystem(identity, token, pid, path);
            AdminOnlyFile.RequireProtectedExecutable(path);
            image = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            Native.RequireCanonicalSingleLinkImage(image.SafeFileHandle, path);
            var lease = new CefRecoveryMaintenanceServerLease(pipe, manager, service, process, image, path, identity, token);
            lease.RequireCurrent();
            return lease;
        }
        catch { image?.Dispose(); process?.Dispose(); service?.Dispose(); manager.Dispose(); throw; }
    }

    internal void RequireCurrent()
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        RequireConfiguration(service, path);
        uint pid = ReadRunningPid(service);
        RequirePipeServer(pipe, pid);
        using var fresh = OpenProcess(0x00101000, false, pid);
        if (fresh.IsInvalid || !Native.SameLiveProcess(process, fresh) ||
            Native.ObserveProcess(process) != identity)
            throw new UnauthorizedAccessException("Maintenance server process changed.");
        var actual = CefProcessTokenObserver.ObserveRuntimeToken(process, identity);
        CefRuntimeTokenSnapshot.RequireSame(token, actual);
        RequireSystem(identity, actual, pid, path);
        AdminOnlyFile.RequireProtectedExecutable(path);
        Native.RequireCanonicalSingleLinkImage(image.SafeFileHandle, path);
        if (ReadRunningPid(service) != pid) throw new UnauthorizedAccessException("Maintenance service changed.");
        RequirePipeServer(pipe, pid);
    }

    internal static void RequireSystem(ClientIdentity identity, CefRuntimeTokenSnapshot token, uint pid, string path)
    {
        if (pid == 0 || identity.ProcessId != (int)pid || identity.SessionId != 0 ||
            identity.UserSid != "S-1-5-18" || !string.Equals(identity.ImagePath, path, StringComparison.OrdinalIgnoreCase) ||
            token.Token.Identity != identity || token.AuthenticationId == 0 || token.TokenId == 0 ||
            token.Token.IntegrityRid != 0x4000 || token.Token.Restricted || token.Token.AppContainer)
            throw new UnauthorizedAccessException("Maintenance server is not the installed LocalSystem service.");
    }

    private static void RequirePipeServer(NamedPipeClientStream pipe, uint pid)
    {
        if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle, out uint observed) || observed != pid ||
            !GetNamedPipeServerSessionId(pipe.SafePipeHandle, out uint session) || session != 0)
            throw new UnauthorizedAccessException("Maintenance pipe server identity mismatch.");
    }

    private static uint ReadRunningPid(SafeServiceHandle service)
    {
        if (!QueryServiceStatusEx(service, 0, out var status, (uint)Marshal.SizeOf<ServiceStatus>(), out _) ||
            status.Type != 0x10 || status.State != 4 || status.Pid == 0)
            throw new UnauthorizedAccessException("Maintenance service is not running.");
        return status.Pid;
    }

    private static void RequireConfiguration(SafeServiceHandle service, string path)
    {
        if (QueryServiceConfigW(service, IntPtr.Zero, 0, out uint size) ||
            Marshal.GetLastWin32Error() != 122 || size < Marshal.SizeOf<ServiceConfig>() || size > 65536)
            throw new UnauthorizedAccessException("Maintenance service configuration unavailable.");
        IntPtr buffer = Marshal.AllocHGlobal((int)size);
        try
        {
            if (!QueryServiceConfigW(service, buffer, size, out _))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            var config = Marshal.PtrToStructure<ServiceConfig>(buffer);
            if (config.Type != 0x10 || Marshal.PtrToStringUni(config.BinaryPath) != "\"" + path + "\" --service" ||
                Marshal.PtrToStringUni(config.Account) != "LocalSystem")
                throw new UnauthorizedAccessException("Maintenance service registration mismatch.");
        }
        finally { Marshal.FreeHGlobal(buffer); }
    }

    public void Dispose()
    {
        if (disposed) return;
        disposed = true;
        try { image.Dispose(); }
        finally { process.Dispose(); service.Dispose(); manager.Dispose(); }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatus
    {
        internal uint Type, State, Accepted, Win32Exit, ServiceExit, CheckPoint, WaitHint, Pid, Flags;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceConfig
    {
        internal uint Type, Start, Error;
        internal IntPtr BinaryPath, LoadOrder;
        internal uint Tag;
        internal IntPtr Dependencies, Account, DisplayName;
    }

    private sealed class SafeServiceHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        public SafeServiceHandle() : base(true) { }
        protected override bool ReleaseHandle() => CloseServiceHandle(handle);
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern SafeServiceHandle OpenSCManagerW(string? machine, string? database, uint access);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern SafeServiceHandle OpenServiceW(SafeServiceHandle manager, string name, uint access);
    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseServiceHandle(IntPtr handle);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceConfigW(SafeServiceHandle service, IntPtr buffer, uint size, out uint needed);
    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceStatusEx(SafeServiceHandle service, int level, out ServiceStatus status, uint size, out uint needed);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern SafeProcessHandle OpenProcess(uint access, bool inherit, uint pid);
    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint pid);
    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNamedPipeServerSessionId(SafePipeHandle pipe, out uint session);
}
