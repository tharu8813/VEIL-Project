// SPDX-License-Identifier: MPL-2.0
namespace Veil.VolumeBroker;

internal enum CefRecoveryMaintenanceOperation : byte { ExportReview = 1, Finalize = 2 }

// A separate, deliberately tiny command format. No caller-selected paths,
// store ID, PID, token handles, passwords or generic broker command.
internal static class CefRecoveryMaintenanceRequest
{
    internal const int Size = 9;
    internal static CefRecoveryMaintenanceOperation Parse(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != Size || !bytes[..8].SequenceEqual("VEILMNT1"u8))
            throw new InvalidDataException("Invalid recovery maintenance frame.");
        return bytes[8] switch
        {
            1 => CefRecoveryMaintenanceOperation.ExportReview,
            2 => CefRecoveryMaintenanceOperation.Finalize,
            _ => throw new InvalidDataException("Unknown recovery maintenance operation.")
        };
    }
}

internal sealed record CefRecoveryAdministratorObservation(ClientIdentity Identity,
    long AuthenticationId, long TokenId, long ModifiedId, uint IntegrityRid,
    bool Elevated, uint ElevationType, bool Restricted, bool AppContainer, bool EnabledAdministrator);

internal static class CefRecoveryAdministratorPolicy
{
    internal static void Require(CefRecoveryAdministratorObservation administrator, ClientIdentity owner)
    {
        ArgumentNullException.ThrowIfNull(administrator);
        ArgumentNullException.ThrowIfNull(owner);
        var identity = administrator.Identity;
        if (identity.ProcessId <= 0 || identity.CreatedFileTime <= 0 || identity.SessionId <= 0 ||
            identity.SessionId != owner.SessionId || identity.ProcessId == owner.ProcessId ||
            string.IsNullOrWhiteSpace(identity.UserSid) ||
            string.Equals(identity.UserSid, owner.UserSid, StringComparison.OrdinalIgnoreCase) ||
            identity.UserSid is "S-1-5-18" or "S-1-5-19" or "S-1-5-20" ||
            administrator.AuthenticationId == 0 || administrator.TokenId == 0 ||
            administrator.IntegrityRid != 0x3000 || !administrator.Elevated ||
            administrator.ElevationType is not (1 or 2) ||
            administrator.Restricted || administrator.AppContainer || !administrator.EnabledAdministrator)
            throw new UnauthorizedAccessException("Separate elevated maintenance administrator required.");
    }

    internal static void RequireSame(CefRecoveryAdministratorObservation expected,
        CefRecoveryAdministratorObservation observed, ClientIdentity owner)
    {
        Require(observed, owner);
        if (expected != observed)
            throw new UnauthorizedAccessException("Maintenance administrator changed.");
    }
}

// One command per retained authenticated connection and exact owner
// generation. No reusable bearer token or caller-controlled boolean.
internal sealed class CefRecoveryMaintenanceAdmission
{
    private readonly CefRecoveryMaintenanceOperation operation;
    private readonly object generation;
    private readonly ClientIdentity owner;
    private readonly CefRecoveryAdministratorObservation administrator;
    private readonly Func<CefRecoveryAdministratorObservation> observe;
    private int attempted, retired;

    internal CefRecoveryMaintenanceAdmission(CefRecoveryMaintenanceOperation operation, object generation,
        ClientIdentity owner, CefRecoveryAdministratorObservation administrator,
        Func<CefRecoveryAdministratorObservation> observe)
    {
        if (!Enum.IsDefined(operation)) throw new InvalidDataException("Unknown maintenance operation.");
        ArgumentNullException.ThrowIfNull(generation);
        ArgumentNullException.ThrowIfNull(observe);
        CefRecoveryAdministratorPolicy.Require(administrator, owner);
        this.operation = operation;
        this.generation = generation;
        this.owner = owner;
        this.administrator = administrator;
        this.observe = observe;
    }

    internal bool Begin(CefRecoveryMaintenanceOperation requested, object expectedGeneration, ClientIdentity expectedOwner)
    {
        if (Interlocked.Exchange(ref attempted, 1) != 0) return false;
        return Current(requested, expectedGeneration, expectedOwner);
    }

    internal bool Current(CefRecoveryMaintenanceOperation requested, object expectedGeneration, ClientIdentity expectedOwner)
    {
        if (Volatile.Read(ref attempted) == 0 || Volatile.Read(ref retired) != 0) return false;
        try
        {
            if (requested != operation || !ReferenceEquals(generation, expectedGeneration) || owner != expectedOwner)
                throw new UnauthorizedAccessException("Maintenance operation or owner mismatch.");
            CefRecoveryAdministratorPolicy.RequireSame(administrator, observe(), owner);
            return Volatile.Read(ref retired) == 0;
        }
        catch (Exception error) when (error is not OutOfMemoryException)
        {
            Retire();
            return false;
        }
    }

    internal void Retire() => Interlocked.Exchange(ref retired, 1);
}
