// SPDX-License-Identifier: MPL-2.0
using System.Security.Cryptography;
using Veil.Desktop;
using Veil.Shared;

namespace Veil.VolumeBroker;

internal sealed record CefMigrationObservedPair(CefMigrationBaseline Baseline, CefLibraryProjection Source);

// Read-only synchronous scope. The caller retains all actual file, journal,
// registration and token leases. No write receipt or asynchronous work is
// supported; a failed final observation must discard the callback result.
internal sealed class CefMigrationJointObservation
{
    private readonly Func<CefMigrationBaseline> readBaseline;
    private readonly Func<CefLibraryProjection> readSource;
    private readonly Func<bool> current;
    private readonly int thread = Environment.CurrentManagedThreadId;
    private byte[]? fingerprint;
    private bool busy, retired;

    private CefMigrationJointObservation(Func<CefMigrationBaseline> readBaseline,
        Func<CefLibraryProjection> readSource, Func<bool> current)
    {
        this.readBaseline = readBaseline;
        this.readSource = readSource;
        this.current = current;
    }

    private void Require()
    {
        if (retired || !current()) throw new UnauthorizedAccessException("Joint migration observation retired.");
    }

    private static byte[] Digest(CefMigrationBaseline baseline, CefLibraryProjection source)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hash.AppendData("VEIL-CEF-MIGRATION-JOINT-v1"u8);
        hash.AppendData(baseline.CopyAnchor());
        byte[]? destination = null, origin = null;
        try
        {
            destination = CefLibraryMigrationPayload.Encode(baseline.Binding.Snapshot, CefMigrationUrlPolicy.Allowed);
            origin = CefLibraryMigrationPayload.Encode(new(0, source), CefMigrationUrlPolicy.Allowed);
            hash.AppendData(SHA256.HashData(destination));
            hash.AppendData(SHA256.HashData(origin));
            return hash.GetHashAndReset();
        }
        finally
        {
            if (destination is not null) CryptographicOperations.ZeroMemory(destination);
            if (origin is not null) CryptographicOperations.ZeroMemory(origin);
        }
    }

    internal CefMigrationObservedPair Observe()
    {
        if (thread != Environment.CurrentManagedThreadId)
            throw new UnauthorizedAccessException("Joint migration observation is thread-bound.");
        if (busy) { retired = true; throw new InvalidOperationException("Reentrant migration observation."); }
        busy = true;
        try
        {
            Require();
            var baseline = readBaseline();
            Require();
            var source = readSource();
            Require();
            byte[] observed = Digest(baseline, source);
            if (fingerprint is null) fingerprint = observed;
            else if (!CryptographicOperations.FixedTimeEquals(fingerprint, observed))
                throw new InvalidDataException("Joint migration observation changed.");
            Require();
            return new(baseline, source);
        }
        catch { retired = true; throw; }
        finally { busy = false; }
    }

    internal static T Run<T>(Func<CefMigrationBaseline> readBaseline, Func<CefLibraryProjection> readSource,
        Func<bool> current, Func<Func<CefMigrationObservedPair>, T> inspect)
    {
        var scope = new CefMigrationJointObservation(readBaseline, readSource, current);
        try
        {
            _ = scope.Observe();
            T result = inspect(scope.Observe);
            // Never let a stale or swallowed failure produce a review result.
            _ = scope.Observe();
            return result;
        }
        finally { scope.retired = true; }
    }
}
