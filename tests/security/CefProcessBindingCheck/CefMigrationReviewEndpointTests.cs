// SPDX-License-Identifier: MPL-2.0
using System.ComponentModel;
using System.Diagnostics;
using System.Security.Cryptography;
using Veil.Desktop;
using Veil.Shared;
using Veil.VolumeBroker;

// Real local message pipes, retained process and message-token observations.
// The fixture deliberately bypasses installed administrator/image policy;
// it cannot establish actual separate administrator admission in CI.
internal static class CefMigrationReviewEndpointTests
{
    private static void Check(bool ok, string message)
    {
        if (!ok) throw new InvalidOperationException(message);
    }

    internal static async Task RunAsync()
    {
        using var process = Process.GetCurrentProcess();
        var reviewer = Native.ObserveProcess(process.SafeHandle);
        // CI can run in session zero. The actual pipe peer is retained
        // independently; the detached approval uses a synthetic owner.
        var owner = new ClientIdentity(101, 1, "S-1-5-21-1-2-3-1001",
            @"C:\fixture\Veil.Desktop.exe", 123456);
        var generation = Guid.NewGuid();
        using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] pin = SHA256.HashData(signer.ExportSubjectPublicKeyInfo());
        Guid store = Guid.NewGuid();
        var anchor = CefLibraryAnchorState.CreateGenesis(store, "review-endpoint-fixture"u8.ToArray());
        var baseline = CefMigrationBaseline.FromAuthenticated(store, anchor.CopyRecord(), null);
        var source = new CefLibraryProjection([new PageEntry("fixture", "https://example.invalid/", DateTimeOffset.UnixEpoch)], [], []);
        byte[] candidate = CefLibraryMigrationPayload.Encode(new(1, source), CefMigrationUrlPolicy.Allowed);
        var request = CefMigrationWireRequest.Create(Guid.NewGuid(), store, 0, 0, anchor.CopyRecord(), candidate);
        byte[] package = CefMigrationJointObservation.Run(() => baseline, () => source, () => true,
            observe => CefMigrationReviewExport.Create(request, candidate, owner, generation, observe, () => true))
            ?? throw new InvalidOperationException("Native review fixture export refused.");
        try
        {
            foreach (string mode in new[] { "valid", "wrong-process-identity", "bad-hello", "extra-hello",
                "wrong-generation", "revoked", "review-refused", "pin-changed" })
            {
                Guid fixture = Guid.NewGuid();
                using var server = CefRecoveryMaintenanceTransport.CreateReviewFixture(fixture);
                using var separate = CefRecoveryMaintenanceTransport.CreateFixture(fixture);
                bool duplicateDenied = false;
                try { using var duplicate = CefRecoveryMaintenanceTransport.CreateReviewFixture(fixture); }
                catch (Win32Exception) { duplicateDenied = true; }
                Check(duplicateDenied, "Duplicate review pipe admitted.");
                using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(12));
                var wait = server.WaitForConnectionAsync(deadline.Token);
                using var client = CefRecoveryMaintenanceClient.ConnectReviewFixture(fixture);
                await wait;
                bool live = true;
                byte[] trusted = pin.ToArray();
                var open = CefMigrationReviewPeerLease.OpenFixtureAsync(server, process.SafeHandle,
                    mode == "wrong-process-identity" ? reviewer with { CreatedFileTime = reviewer.CreatedFileTime + 1 } : reviewer,
                    owner, generation, () => live, deadline.Token);
                if (mode is "wrong-process-identity" or "bad-hello" or "extra-hello")
                {
                    byte[] hello = CefMigrationReviewPeerLease.Hello();
                    if (mode == "bad-hello") hello[0] ^= 1;
                    if (mode == "extra-hello") hello = [.. hello, 0];
                    await client.WriteAsync(hello.AsMemory(), deadline.Token);
                    bool refused = false;
                    try { using var rejected = await open; }
                    catch (Exception error) when (error is UnauthorizedAccessException or InvalidDataException) { refused = true; }
                    Check(refused, "Invalid independent review hello admitted: " + mode);
                    continue;
                }

                int reviews = 0;
                Task<CefMigrationReviewSignature?> Review(ReadOnlyMemory<byte> bytes, Func<bool> current, CancellationToken stop)
                {
                    reviews++;
                    Check(current() && bytes.Span.SequenceEqual(package), "Native reviewer received wrong data.");
                    var result = new CefMigrationReviewSigner().Sign(bytes.Span, owner, generation,
                        signer, () => pin, current, _ => mode != "review-refused", stop);
                    if (mode == "pin-changed") trusted = new byte[32];
                    return Task.FromResult(result);
                }
                var endpoint = new CefMigrationReviewClient();
                int contexts = 0;
                var receive = endpoint.ReceiveContextFixtureAsync(client, () => server.IsConnected,
                    async (context, channel, stop) =>
                    {
                        contexts++;
                        Check(context.Owner == owner && context.Generation == generation,
                            "Authenticated review context mismatch.");
                        if (!await new CefMigrationReviewExchange().ReceiveAsync(channel, context.Owner, context.Generation,
                            () => pin, () => server.IsConnected, Review, stop)) return false;
                        return await CefMigrationReviewCompletion.ReadAsync(channel, () => server.IsConnected, stop);
                    }, deadline.Token);
                using var peer = await open;
                if (mode == "revoked") live = false;
                var send = peer.SendAsync(owner, mode == "wrong-generation" ? Guid.NewGuid() : generation,
                    package, () => trusted, deadline.Token);
                // Close promptly on refusal to unblock the other role.
                var completed = await Task.WhenAny(send, receive);
                if (completed == receive && !await receive) client.Dispose();
                var result = await send;
                if (result is null) server.Dispose();
                else await CefMigrationReviewCompletion.WriteAsync(CefMigrationPipeChannel.Open(server),
                    () => live && server.IsConnected, deadline.Token);
                bool received = await receive;
                Check((result is not null) == (mode == "valid"), "Native review send result: " + mode);
                if (mode == "valid") Check(received, "Native reviewer did not complete.");
                Check(contexts == (mode is "wrong-generation" or "revoked" ? 0 : 1),
                    "Unexpected review context: " + mode);
                Check(reviews == (mode is "wrong-generation" or "revoked" ? 0 : 1), "Unexpected review dispatch: " + mode);
                Check(await peer.SendAsync(owner, generation, package, () => pin, deadline.Token) is null,
                    "Native review peer reused.");
                Check(!await endpoint.ReceiveContextFixtureAsync(client, () => true,
                    (_, _, _) => throw new InvalidOperationException("Context client reused."), deadline.Token),
                    "Native review client reused.");
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(package);
            CryptographicOperations.ZeroMemory(candidate);
        }
        Console.WriteLine("PASS: isolated native independent review handshake and exact peer binding (8 scenarios)");
    }
}
