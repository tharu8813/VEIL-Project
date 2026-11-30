// SPDX-License-Identifier: MPL-2.0
using System.IO.Pipes;
using Microsoft.Win32.SafeHandles;
using Veil.Shared;

namespace Veil.VolumeBroker;

// Detached connected-pipe lease, not a listener. The caller must supply
// the independently retained unlock owner/process and generation; no
// identity, process handle or authority is accepted from the wire record.
internal sealed class CefMigrationPeerLease : IDisposable
{
    private readonly NamedPipeServerStream pipe;
    private readonly SafeProcessHandle peer;
    private readonly ClientIdentity owner;
    private readonly CefRuntimeTokenSnapshot token;
    private readonly object generation;
    private readonly CefMigrationMessageExchange exchange = new();
    private int disposed;

    private CefMigrationPeerLease(NamedPipeServerStream pipe, SafeProcessHandle peer,
        ClientIdentity owner, CefRuntimeTokenSnapshot token, object generation)
    {
        this.pipe = pipe;
        this.peer = peer;
        this.owner = owner;
        this.token = token;
        this.generation = generation;
    }

    internal static CefMigrationPeerLease Open(NamedPipeServerStream pipe, ClientIdentity owner,
        SafeProcessHandle ownerProcess, object generation)
    {
        ArgumentNullException.ThrowIfNull(generation);
        var (actual, peer) = Native.Identify(pipe);
        try
        {
            if (actual != owner || !Native.SameLiveProcess(peer, ownerProcess))
                throw new UnauthorizedAccessException("Migration peer is not the retained owner.");
            var token = CefProcessTokenObserver.ObserveRuntimeToken(peer, owner);
            CefRuntimeTokenSnapshot.RequireSame(token,
                CefProcessTokenObserver.ObserveRuntimeToken(ownerProcess, owner));
            if (token.Token.Restricted || token.Token.AppContainer)
                throw new UnauthorizedAccessException("Migration owner token is restricted.");
            return new(pipe, peer, owner, token, generation);
        }
        catch { peer.Dispose(); throw; }
    }

    // All live observations are from retained kernel handles, not request
    // claims. This must also be called INSIDE the existing owner gate.
    internal bool Current(object expectedGeneration, ClientIdentity expectedOwner,
        SafeProcessHandle ownerProcess)
    {
        if (Volatile.Read(ref disposed) != 0 ||
            !ReferenceEquals(generation, expectedGeneration) || owner != expectedOwner) return false;
        try
        {
            if (!Native.MatchesPipeClient(pipe, peer, owner) ||
                !Native.SameLiveProcess(peer, ownerProcess)) return false;
            CefRuntimeTokenSnapshot.RequireSame(token, CefProcessTokenObserver.ObserveRuntimeToken(peer, owner));
            CefRuntimeTokenSnapshot.RequireSame(token, CefProcessTokenObserver.ObserveRuntimeToken(ownerProcess, owner));
            return Volatile.Read(ref disposed) == 0 && Native.MatchesPipeClient(pipe, peer, owner);
        }
        catch (Exception error) when (error is not OutOfMemoryException) { return false; }
    }

    internal Task<bool> ReceiveAsync(object expectedGeneration, ClientIdentity expectedOwner,
        SafeProcessHandle ownerProcess, Func<bool> ownerCurrent,
        Func<CefMigrationWireRequest, ReadOnlyMemory<byte>, Func<bool>, CancellationToken, Task<byte[]>> dispatch,
        CancellationToken cancellation) =>
        exchange.ReceiveAsync(CefMigrationPipeChannel.Open(pipe),
            () => ownerCurrent() && Current(expectedGeneration, expectedOwner, ownerProcess) && ownerCurrent(),
            (request, payload, current, stop) =>
            {
                // RunAsClient is valid only after the full message arrived.
                // The dispatch must use this callback under the owner gate.
                bool MessageCurrent()
                {
                    if (!current()) return false;
                    try
                    {
                        CefProcessTokenObserver.RequireMigrationPipeToken(pipe, peer, owner, token);
                        return current();
                    }
                    catch (Exception error) when (error is not OutOfMemoryException) { return false; }
                }
                if (!MessageCurrent())
                    return Task.FromResult(new CefMigrationWireReply(CefMigrationWireStatus.Refused,
                        request.Generation).Encode(request));
                return dispatch(request, payload, MessageCurrent, stop);
            }, cancellation);

    public void Dispose()
    {
        if (Interlocked.Exchange(ref disposed, 1) == 0) peer.Dispose();
    }
}
