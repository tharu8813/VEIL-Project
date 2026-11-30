// SPDX-License-Identifier: MPL-2.0
using System.Security.Cryptography;
using Veil.Desktop;

namespace Veil.VolumeBroker;

// Read-only adapter. The caller retains the protected root, key, journal
// writer exclusion, exact namespace and verified owner token under serial.
// No repair, stage, append or key material may escape this method.
internal static class CefMigrationBaselineReader
{
    internal static CefMigrationBaseline Read(CefLibraryKeyLease key, CefLibraryAnchorState expected,
        ReadOnlySpan<byte> protectedRoot, ICefLibraryRecoveryEvidenceStorage storage, Func<bool> current)
    {
        byte[]? payload = null;
        try
        {
            void RequireClean()
            {
                if (key.IsRevoked || !current())
                    throw new UnauthorizedAccessException("Migration baseline owner unavailable.");
                var record = storage.ReadJournal();
                if (record is null) throw new InvalidDataException("Migration baseline journal missing.");
                var journal = CefLibraryRecoveryJournalRecord.Parse(record);
                if (journal.Armed || !expected.Matches(journal.Anchor) || !expected.Matches(storage.ReadAnchor()))
                    throw new InvalidDataException("Migration baseline requires recovery.");
                if (!current()) throw new UnauthorizedAccessException("Migration baseline owner changed.");
            }

            RequireClean();
            expected.RequireRoot(expected.StoreId, protectedRoot);
            var names = storage.ReadNames().Take(CefLibraryGenerationCatalog.MaximumGenerations + 2).ToArray();
            var catalog = CefLibraryGenerationCatalog.Inspect(names, expected.Generation, allowEmpty: expected.Generation == 0);
            if (catalog.Pending is not null || catalog.Committed != expected.Generation)
                throw new InvalidDataException("Migration baseline has unanchored entries.");
            payload = key.ReadAnchoredPayload(expected, protectedRoot, names,
                generation => storage.ReadOwnedEntry(CefLibraryGenerationCatalog.Name(generation)));
            RequireClean();
            var baseline = CefMigrationBaseline.FromAuthenticated(expected.StoreId, expected.CopyRecord(), payload);
            if (!names.SequenceEqual(storage.ReadNames().Take(CefLibraryGenerationCatalog.MaximumGenerations + 2), StringComparer.Ordinal))
                throw new InvalidDataException("Migration baseline namespace changed.");
            RequireClean();
            return baseline;
        }
        catch { key.Revoke(); throw; }
        finally { if (payload is not null) CryptographicOperations.ZeroMemory(payload); }
    }
}
