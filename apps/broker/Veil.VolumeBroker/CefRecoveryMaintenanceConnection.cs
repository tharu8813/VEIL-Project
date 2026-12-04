// SPDX-License-Identifier: MPL-2.0
using System.IO.Pipes;
using Microsoft.Win32.SafeHandles;

namespace Veil.VolumeBroker;

// The separately secured maintenance transport must have read the exact
// request before opening this lease. This class never creates a listener.
internal sealed class CefRecoveryMaintenanceConnection : IDisposable
{
    private readonly NamedPipeServerStream pipe;
    private readonly SafeProcessHandle process;
    private readonly ClientIdentity identity;
    private readonly CefRecoveryAdministratorObservation administrator;
    private readonly CefRecoveryMaintenanceOperation operation;
    private int used, disposed;

    private CefRecoveryMaintenanceConnection(NamedPipeServerStream pipe, SafeProcessHandle process,
        ClientIdentity identity, CefRecoveryAdministratorObservation administrator,
        CefRecoveryMaintenanceOperation operation)
    {
        this.pipe = pipe; this.process = process; this.identity = identity;
        this.administrator = administrator; this.operation = operation;
    }

    internal static CefRecoveryMaintenanceConnection Open(NamedPipeServerStream pipe, ReadOnlySpan<byte> frame)
    {
        ArgumentNullException.ThrowIfNull(pipe);
        var operation = CefRecoveryMaintenanceRequest.Parse(frame);
        var (identity, process) = Native.Identify(pipe);
        try
        {
            var administrator = CefProcessTokenObserver.ObserveRecoveryAdministrator(pipe, process, identity);
            return new(pipe, process, identity, administrator, operation);
        }
        catch { process.Dispose(); throw; }
    }

    internal CefRecoveryMaintenanceOperation Operation => operation;

    internal CefRecoveryMaintenanceAdmission Bind(object generation, ClientIdentity owner)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);
        if (Interlocked.Exchange(ref used, 1) != 0)
            throw new UnauthorizedAccessException("Maintenance connection already consumed.");
        return new(operation, generation, owner, administrator, Observe);
    }

    private CefRecoveryAdministratorObservation Observe()
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);
        return CefProcessTokenObserver.ObserveRecoveryAdministrator(pipe, process, identity);
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref disposed, 1) == 0) process.Dispose();
    }
}
