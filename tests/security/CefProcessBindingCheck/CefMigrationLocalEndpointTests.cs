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
        Console.WriteLine("PASS: native isolated migration endpoint, exact peer and one-message dispatch");
    }
}
