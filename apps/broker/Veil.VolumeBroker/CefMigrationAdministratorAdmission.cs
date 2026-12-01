// SPDX-License-Identifier: MPL-2.0
using Veil.Shared;

namespace Veil.VolumeBroker;

// Separate fixed-size administrator proposal authorization, not a reviewer
// handshake or a commit message. The request already binds candidate bytes.
internal static class CefMigrationAdministratorRequest
{
    internal const int Size = 8 + CefMigrationWireRequest.Size;
    internal static byte[] Encode(CefMigrationWireRequest request)
    {
        byte[] frame = new byte[Size];
        "VEILMRA1"u8.CopyTo(frame);
        request.CopyRecord().CopyTo(frame, 8);
        return frame;
    }

    internal static CefMigrationWireRequest Parse(ReadOnlySpan<byte> frame)
    {
        if (frame.Length != Size || !frame[..8].SequenceEqual("VEILMRA1"u8))
            throw new InvalidDataException("Invalid migration administrator request.");
        return CefMigrationWireRequest.Parse(frame[8..]);
    }
}

// The initial observation is from the authenticated pipe message; subsequent
// observations are from the retained peer/primary token, not a caller SID.
internal sealed class CefMigrationAdministratorAdmission
{
    private readonly object gate = new();
    private readonly CefMigrationWireRequest request;
    private readonly CefRecoveryAdministratorObservation administrator;
    private readonly Func<CefRecoveryAdministratorObservation> observe;
    private object? generation;
    private ClientIdentity? owner;
    private Guid approvalGeneration;
    private bool attempted, retired;

    internal CefMigrationAdministratorAdmission(CefMigrationWireRequest request,
        CefRecoveryAdministratorObservation administrator, Func<CefRecoveryAdministratorObservation> observe)
    {
        this.request = request;
        this.administrator = administrator;
        this.observe = observe;
    }

    internal bool Begin(object expectedGeneration, ClientIdentity expectedOwner, Guid expectedApprovalGeneration,
        CefMigrationWireRequest expectedRequest)
    {
        lock (gate)
        {
            if (attempted || retired) return false;
            attempted = true;
            generation = expectedGeneration;
            owner = expectedOwner;
            approvalGeneration = expectedApprovalGeneration;
            return Current(expectedGeneration, expectedOwner, expectedApprovalGeneration, expectedRequest);
        }
    }

    internal bool Current(object expectedGeneration, ClientIdentity expectedOwner, Guid expectedApprovalGeneration,
        CefMigrationWireRequest expectedRequest)
    {
        lock (gate)
        {
            if (!attempted || retired) return false;
            try
            {
                if (generation is null || !ReferenceEquals(generation, expectedGeneration) ||
                    owner is null || owner != expectedOwner || approvalGeneration == Guid.Empty ||
                    approvalGeneration != expectedApprovalGeneration ||
                    !request.CopyRecord().AsSpan().SequenceEqual(expectedRequest.CopyRecord()))
                    throw new UnauthorizedAccessException("Administrator proposal binding changed.");
                CefRecoveryAdministratorPolicy.RequireSame(administrator, observe(), owner);
                return !retired;
            }
            catch (Exception error) when (error is not OutOfMemoryException)
            {
                retired = true;
                return false;
            }
        }
    }

    internal void Retire()
    {
        lock (gate) retired = true;
    }
}
