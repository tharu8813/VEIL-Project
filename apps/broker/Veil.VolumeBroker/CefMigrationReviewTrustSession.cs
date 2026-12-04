// SPDX-License-Identifier: MPL-2.0
using System.Security.Cryptography;

namespace Veil.VolumeBroker;

// Fresh synchronous reads, serialized and permanently retired on failure.
// No registry or thread-owned mutex handle survives a callback or await.
// This detects observed changes, not an administrator's unobserved ABA.
internal sealed class CefMigrationReviewTrustSession : IDisposable
{
    private readonly object gate = new();
    private readonly Func<byte[]> readFresh;
    private readonly Func<bool> current;
    private readonly byte[] pin;
    private bool busy, retired;

    internal CefMigrationReviewTrustSession(Func<byte[]> readFresh, Func<bool> current)
    {
        this.readFresh = readFresh;
        this.current = current;
        if (!current()) throw new UnauthorizedAccessException("Review trust unavailable.");
        pin = readFresh().ToArray();
        if (pin.Length != 32 || pin.All(value => value == 0) || !current())
            throw new UnauthorizedAccessException("Invalid review trust pin.");
    }

    internal byte[] ReadTrustedDigest()
    {
        lock (gate)
        {
            if (retired || busy)
            {
                retired = true;
                throw new UnauthorizedAccessException("Review trust session retired.");
            }
            busy = true;
            try
            {
                if (!current()) throw new UnauthorizedAccessException("Review trust authority changed.");
                byte[] observed = readFresh();
                if (!CryptographicOperations.FixedTimeEquals(pin, observed) || !current() || retired)
                    throw new UnauthorizedAccessException("Review trust changed.");
                return pin.ToArray();
            }
            catch { retired = true; throw; }
            finally { busy = false; }
        }
    }

    public void Dispose()
    {
        lock (gate) { retired = true; }
    }
}
