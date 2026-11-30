// SPDX-License-Identifier: MPL-2.0
using System.Security.Cryptography;
using Veil.Shared;

namespace Veil.VolumeBroker;

// Detached broker-side adapter. Caller must already own the real broker
// serialization gate and retained key/root/storage/anchor authority.
// No dispatch, pipe, request registry, installed semantic validator or IO
// authority is established here. Never use a client-provided baseline.
internal delegate bool CefMigrationCandidateValidator(ReadOnlySpan<byte> payload, ulong expectedRevision);

internal sealed class CefMigrationWireCommit
{
    private int attempted;

    internal byte[] Execute(CefMigrationWireRequest request, ReadOnlySpan<byte> payload,
        CefLibraryKeyLease key, CefLibraryAnchorState expected, ulong expectedRevision,
        ReadOnlySpan<byte> protectedRoot, ICefLibraryCommitStorage storage,
        CefMigrationCandidateValidator validate, Func<bool> current)
    {
        byte[] Reply(CefMigrationWireStatus status, int generation) =>
            new CefMigrationWireReply(status, generation).Encode(request);
        if (Interlocked.Exchange(ref attempted, 1) != 0)
            return Reply(CefMigrationWireStatus.RecoveryRequired, -1);
        if (request.Generation >= CefLibraryGenerationCatalog.MaximumGenerations ||
            !request.MatchesDestination(expected.StoreId, expected.Generation, expectedRevision, expected.CopyRecord()) ||
            !request.MatchesPayload(payload))
            return Reply(CefMigrationWireStatus.Refused, request.Generation);
        byte[] candidate = payload.ToArray();
        bool enteredCommit = false;
        try
        {
            if (!current() || !request.MatchesPayload(candidate) ||
                !validate(candidate, expectedRevision) || !current())
                return Reply(CefMigrationWireStatus.Refused, request.Generation);
            enteredCommit = true;
            var result = new CefLibraryCommitTransaction().Commit(key, expected,
                protectedRoot, candidate, storage, current);
            return result switch
            {
                CefLibraryCommitResult.Refused => Reply(CefMigrationWireStatus.Refused, request.Generation),
                CefLibraryCommitResult.Committed => Reply(CefMigrationWireStatus.Committed, request.Generation + 1),
                CefLibraryCommitResult.CommittedRecoveryRequired =>
                    Reply(CefMigrationWireStatus.CommittedRecoveryRequired, request.Generation + 1),
                _ => Reply(CefMigrationWireStatus.RecoveryRequired, -1)
            };
        }
        catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or
            InvalidOperationException or ArgumentException or CryptographicException or OperationCanceledException)
        {
            return enteredCommit ? Reply(CefMigrationWireStatus.RecoveryRequired, -1) :
                Reply(CefMigrationWireStatus.Refused, request.Generation);
        }
        finally { CryptographicOperations.ZeroMemory(candidate); }
    }
}
