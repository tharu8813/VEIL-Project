// SPDX-License-Identifier: MPL-2.0
using System.ComponentModel;
using System.Diagnostics;
using System.IO.Pipes;
using System.Security.Cryptography;
using System.Security.Principal;
using Veil.Shared;
using Veil.VolumeBroker;

// Disposable native message-mode endpoints; no installed service or profile.
internal static class CefMigrationLocalEndpointTests
{
    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    internal static async Task Run()
    {
        using var identity = WindowsIdentity.GetCurrent();
        using var process = Process.GetCurrentProcess();
        var owner = Native.ObserveProcess(process.SafeHandle);
        var generation = new object();
        foreach (string mode in new[] { "valid", "split", "oversized", "foreign-generation", "wrong-owner",
            "revoked", "server-denied", "second-message" })
        {
            Guid fixture = Guid.NewGuid();
            using var server = CefMigrationLocalEndpoint.CreateFixture(fixture, identity.User!.Value);
            bool duplicateDenied = false;
            try { using var duplicate = CefMigrationLocalEndpoint.CreateFixture(fixture, identity.User.Value); }
            catch (Win32Exception) { duplicateDenied = true; }
            Check(duplicateDenied, "Migration duplicate endpoint admitted.");
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(12));
            var wait = server.WaitForConnectionAsync(deadline.Token);
            using var client = CefMigrationLocalEndpoint.ConnectFixture(fixture);
            await wait;
            if (mode == "wrong-owner")
            {
                bool denied = false;
                try { using var rejected = CefMigrationPeerLease.Open(server,
                    owner with { CreatedFileTime = owner.CreatedFileTime + 1 }, process.SafeHandle, generation); }
                catch (UnauthorizedAccessException) { denied = true; }
                Check(denied, "Foreign migration owner admitted.");
                continue;
            }
            using var peer = CefMigrationPeerLease.Open(server, owner, process.SafeHandle, generation);
            Check(peer.Current(generation, owner, process.SafeHandle), "Retained migration peer missing.");
            Check(!peer.Current(new object(), owner, process.SafeHandle), "Foreign migration generation admitted.");
            byte[] payload = RandomNumberGenerator.GetBytes(96 * 1024);
            byte[] anchor = RandomNumberGenerator.GetBytes(92);
            var request = CefMigrationWireRequest.Create(Guid.NewGuid(), Guid.NewGuid(), 0, 0, anchor, payload);
            byte[] header = request.CopyRecord();
            byte[] frame = [.. header, .. payload];
            int dispatches = 0;
            bool live = mode != "revoked";
            async Task<byte[]> Dispatch(CefMigrationWireRequest received, ReadOnlyMemory<byte> data,
                Func<bool> current, CancellationToken stop)
            {
                dispatches++;
                Check(current() && received.CopyRecord().SequenceEqual(header) &&
                    data.Span.SequenceEqual(payload), "Migration peer or bytes changed at dispatch.");
                await Task.Yield();
                Check(current() && !stop.IsCancellationRequested, "Migration peer changed across await.");
                return new CefMigrationWireReply(CefMigrationWireStatus.Committed, 1).Encode(received);
            }
            try
            {
                var receive = peer.ReceiveAsync(mode == "foreign-generation" ? new object() : generation,
                    owner, process.SafeHandle, () => live, Dispatch, deadline.Token);
                if (mode is "valid" or "second-message")
                {
                    var exchange = new CefMigrationMessageExchange();
                    var send = exchange.SendAsync(CefMigrationPipeChannel.Open(client), request, payload,
                        () => server.IsConnected, deadline.Token);
                    Check(await receive, "Native migration exchange failed.");
                    var close = CefMigrationLocalEndpoint.AwaitClientCloseAsync(server, deadline.Token);
                    var result = await send;
                    Check(result.RequestAttempted && result.Reply?.Status == CefMigrationWireStatus.Committed &&
                        dispatches == 1, "Native migration receipt or dispatch mismatch.");
                    if (mode == "second-message")
                    {
                        await client.WriteAsync(new byte[] { 1 }, deadline.Token);
                        await close;
                    }
                    else
                    {
                        client.Dispose();
                        await close;
                    }
                    Check(dispatches == 1, "Second migration message reached dispatch.");
                }
                else
                {
                    if (mode == "split")
                    {
                        await client.WriteAsync(header, deadline.Token);
                        // The receiver rejects the first boundary. Do not
                        // block on a large second message that will not be read.
                        await client.WriteAsync(new byte[] { 1 }, deadline.Token);
                    }
                    else if (mode == "oversized")
                        await client.WriteAsync((byte[])[.. frame, 0], deadline.Token);
                    else if (mode == "server-denied")
                    {
                        var refused = await new CefMigrationMessageExchange().SendAsync(
                            CefMigrationPipeChannel.Open(client), request, payload, () => false, deadline.Token);
                        Check(!refused.RequestAttempted && refused.Reply is null, "Unauthenticated migration server received bytes.");
                        client.Dispose();
                    }
                    Check(!await receive && dispatches == 0, "Invalid migration request reached dispatch: " + mode);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(payload);
                CryptographicOperations.ZeroMemory(frame);
            }
        }
        await RunBaselineAsync();
        Console.WriteLine("PASS: native isolated migration endpoint, exact peer and one-message dispatch");
    }
    private static async Task RunBaselineAsync()
    {
        using var identity = WindowsIdentity.GetCurrent();
        using var process = Process.GetCurrentProcess();
        var owner = Native.ObserveProcess(process.SafeHandle);
        var generation = new object();
        var store = Guid.NewGuid();
        var anchor = CefLibraryAnchorState.CreateGenesis(store, "native-baseline-fixture"u8.ToArray());
        var baseline = Veil.Desktop.CefMigrationBaseline.FromAuthenticated(store, anchor.CopyRecord(), null);
        foreach (string mode in new[] { "valid", "foreign-generation", "revoked", "malformed",
            "wrong-protocol", "server-denied", "revoked-under-custody" })
        {
            Guid fixture = Guid.NewGuid();
            using var server = CefMigrationLocalEndpoint.CreateBaselineFixture(fixture, identity.User!.Value);
            using var separate = CefMigrationLocalEndpoint.CreateFixture(fixture, identity.User.Value);
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(12));
            var wait = server.WaitForConnectionAsync(deadline.Token);
            using var client = CefMigrationLocalEndpoint.ConnectBaselineFixture(fixture);
            await wait;
            using var peer = CefMigrationPeerLease.Open(server, owner, process.SafeHandle, generation);
            bool live = mode != "revoked";
            int reads = 0;
            bool inside = false;
            async Task<bool> Dispatch(Func<Veil.Desktop.CefMigrationBaseline, Func<bool>, CancellationToken, Task<bool>> deliver,
                Func<bool> current, CancellationToken stop)
            {
                reads++;
                Check(current(), "Baseline entered with invalid owner.");
                inside = true;
                try
                {
                    if (mode == "revoked-under-custody") live = false;
                    bool result = await deliver(baseline, () => inside && current(), stop);
                    Check(!await deliver(baseline, () => inside && current(), stop), "Baseline delivery replay.");
                    return result;
                }
                finally { inside = false; }
            }
            var receive = peer.RespondBaselineAsync(mode == "foreign-generation" ? new object() : generation,
                owner, process.SafeHandle, () => live, Dispatch, deadline.Token);
            if (mode == "valid" || mode == "revoked-under-custody")
            {
                var send = new Veil.Desktop.CefMigrationBaselineExchange().RequestAsync(
                    CefMigrationPipeChannel.Open(client), () => server.IsConnected, deadline.Token);
                bool sent = await receive;
                Check(sent == (mode == "valid"), "Baseline native response mismatch.");
                if (!sent) server.Dispose();
                var result = await send;
                Check((result is not null) == sent && reads == 1 && !inside, "Baseline native custody mismatch.");
                if (result is not null) Check(result.StoreId == store &&
                    result.CopyAnchor().SequenceEqual(anchor.CopyRecord()), "Baseline native identity mismatch.");
            }
            else
            {
                if (mode is "malformed" or "wrong-protocol")
                {
                    byte[] request = Veil.Desktop.CefMigrationBaselineWire.CreateRequest(Guid.NewGuid());
                    if (mode == "malformed") request[0] ^= 1;
                    else "VEILMIG1"u8.CopyTo(request);
                    await client.WriteAsync(request, deadline.Token);
                }
                else if (mode == "server-denied")
                {
                    var denied = await new Veil.Desktop.CefMigrationBaselineExchange().RequestAsync(
                        CefMigrationPipeChannel.Open(client), () => false, deadline.Token);
                    Check(denied is null, "Denied server returned baseline.");
                    client.Dispose();
                }
                Check(!await receive && reads == 0, "Invalid baseline reached dispatch: " + mode);
            }
            Check(!await peer.RespondBaselineAsync(generation, owner, process.SafeHandle,
                () => true, Dispatch, deadline.Token), "Native baseline peer replay.");
            Check(!await peer.ReceiveAsync(generation, owner, process.SafeHandle, () => true,
                (request, payload, current, stop) => throw new InvalidOperationException("Cross-protocol dispatch."),
                deadline.Token), "Baseline peer reused for writes.");
        }
        Console.WriteLine("PASS: native isolated baseline endpoint (7 scenarios)");
    }
}
