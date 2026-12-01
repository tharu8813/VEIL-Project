// SPDX-License-Identifier: MPL-2.0
using System.Security.Cryptography;
using Veil.Shared;

namespace Veil.VolumeBroker;

// A receipt reports approval publication, never migration commit.
internal static class CefMigrationAdministratorReceipt
{
    internal const int Size = 41;

    internal static byte[] Encode(CefMigrationWireRequest request, CefMigrationApprovalPublicationResult result)
    {
        if (!Enum.IsDefined(result)) throw new InvalidDataException("Unknown approval publication result.");
        byte[] frame = new byte[Size];
        "VEILMAR1"u8.CopyTo(frame);
        request.Digest().CopyTo(frame, 8);
        frame[40] = (byte)result;
        return frame;
    }

    internal static CefMigrationApprovalPublicationResult Parse(CefMigrationWireRequest request, ReadOnlySpan<byte> frame)
    {
        if (frame.Length != Size || !frame[..8].SequenceEqual("VEILMAR1"u8) ||
            !CryptographicOperations.FixedTimeEquals(frame.Slice(8, 32), request.Digest()))
            throw new InvalidDataException("Mismatched administrator receipt.");
        var result = (CefMigrationApprovalPublicationResult)frame[40];
        if (!Enum.IsDefined(result)) throw new InvalidDataException("Unknown approval publication result.");
        return result;
    }
}
