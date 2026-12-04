// SPDX-License-Identifier: MPL-2.0
using Veil.Shared;
using Veil.VolumeBroker;

internal static class CefMigrationAdministratorReceiptTests
{
    internal static void Run()
    {
        var request = CefMigrationWireRequest.Create(Guid.NewGuid(), Guid.NewGuid(), 0, 0, new byte[92], [1]);
        var other = CefMigrationWireRequest.Create(Guid.NewGuid(), request.StoreId, 0, 0, new byte[92], [1]);
        if (!CefMigrationAdministratorRequest.Parse(CefMigrationAdministratorRequest.Encode(request))
            .CopyRecord().SequenceEqual(request.CopyRecord()))
            throw new InvalidOperationException("Administrator request round trip failed");
        foreach (var result in Enum.GetValues<CefMigrationApprovalPublicationResult>())
        {
            byte[] frame = CefMigrationAdministratorReceipt.Encode(request, result);
            if (CefMigrationAdministratorReceipt.Parse(request, frame) != result)
                throw new InvalidOperationException("Wrong approval receipt");
            byte[] badStatus = frame.ToArray();
            badStatus[^1] = 255;
            byte[] badDomain = frame.ToArray();
            badDomain[0] ^= 1;
            foreach (var pair in new[] { (other, frame), (request, frame[..^1]),
                (request, frame.Concat(new byte[1]).ToArray()), (request, badStatus), (request, badDomain) })
            {
                try { _ = CefMigrationAdministratorReceipt.Parse(pair.Item1, pair.Item2); }
                catch (InvalidDataException) { continue; }
                throw new InvalidOperationException("Malformed or foreign approval receipt accepted");
            }
        }
        Console.WriteLine("PASS: exact administrator request and receipt (3 round trips, 15 negative cases)");
    }
}
