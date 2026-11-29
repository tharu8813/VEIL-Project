// SPDX-License-Identifier: MPL-2.0
using System.Security.Cryptography;

namespace Veil.VolumeBroker;

// Fixed, bounded record for an independently protected store. This is not
// an authentication tag, a storage implementation or a rollback defense.
// Missing records must never be interpreted as clean.
internal sealed class CefLibraryRecoveryJournalRecord
{
    internal const int Size = 9 + CefLibraryAnchorState.Size;
    internal bool Armed { get; }
    internal CefLibraryAnchorState Anchor { get; }

    private CefLibraryRecoveryJournalRecord(bool armed, CefLibraryAnchorState anchor)
    {
        Armed = armed;
        Anchor = anchor;
    }

    // Only an explicit, independently authorized enrollment may persist this.
    internal static CefLibraryRecoveryJournalRecord CleanGenesis(CefLibraryAnchorState anchor)
    {
        if (anchor.Generation != 0) throw new InvalidDataException("Expected genesis journal.");
        return new(false, anchor);
    }

    internal static CefLibraryRecoveryJournalRecord Parse(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != Size || !bytes[..8].SequenceEqual("VEILJRN1"u8) || bytes[8] > 1)
            throw new InvalidDataException("Invalid library recovery journal.");
        return new(bytes[8] == 1, CefLibraryAnchorState.Parse(bytes[9..]));
    }

    internal byte[] CopyRecord()
    {
        byte[] bytes = new byte[Size];
        "VEILJRN1"u8.CopyTo(bytes);
        bytes[8] = Armed ? (byte)1 : (byte)0;
        Anchor.CopyRecord().CopyTo(bytes, 9);
        return bytes;
    }

    internal bool Matches(CefLibraryRecoveryJournalRecord? other) =>
        other is not null && Armed == other.Armed && Anchor.Matches(other.Anchor);

    internal CefLibraryRecoveryJournalRecord Arm()
    {
        if (Armed) throw new InvalidOperationException("Journal already armed.");
        return new(true, Anchor);
    }

    internal CefLibraryRecoveryJournalRecord Complete(CefLibraryAnchorState successor)
    {
        if (!Armed || !Anchor.IsImmediateSuccessor(successor))
            throw new InvalidDataException("Journal successor mismatch.");
        return new(false, successor);
    }
}

// Trusted synchronous adapter contract. The caller MUST retain a protected
// record and hold cross-process writer exclusion for the ENTIRE operation.
// Replace must compare exact existing bytes, never create/reset/delete,
// flush and independently observe replacement before returning true.
internal interface ICefLibraryRecoveryJournalStorage
{
    byte[]? ReadRecord();
    bool ReplaceFlushed(ReadOnlySpan<byte> expected, ReadOnlySpan<byte> replacement);
}

internal enum CefLibraryJournalCommitResult
{
    Refused, Committed, RecoveryRequired, CommittedRecoveryRequired
}

// Disconnected integration model: no installed registry, startup or IPC
// caller. Arm before even attempting the underlying commit. Never clear an
// armed record on a refused/uncertain commit, including after reopening.
internal sealed class CefLibraryJournalCommit
{
    private int attempted;

    internal CefLibraryJournalCommitResult Run(CefLibraryKeyLease key,
        CefLibraryAnchorState expected, ReadOnlySpan<byte> protectedRoot,
        ReadOnlySpan<byte> payload, ICefLibraryCommitStorage storage,
        ICefLibraryRecoveryJournalStorage journal, Func<bool> current)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(expected);
        ArgumentNullException.ThrowIfNull(storage);
        ArgumentNullException.ThrowIfNull(journal);
        ArgumentNullException.ThrowIfNull(current);
        if (Interlocked.Exchange(ref attempted, 1) != 0)
            return CefLibraryJournalCommitResult.Refused;
        bool committed = false, completed = false, quarantine = false;
        bool Current() => !key.IsRevoked && current() && !key.IsRevoked;
        CefLibraryRecoveryJournalRecord? Read()
        {
            var bytes = journal.ReadRecord();
            return bytes is null ? null : CefLibraryRecoveryJournalRecord.Parse(bytes);
        }
        bool Replace(CefLibraryRecoveryJournalRecord before, CefLibraryRecoveryJournalRecord after) =>
            journal.ReplaceFlushed(before.CopyRecord(), after.CopyRecord()) && after.Matches(Read());
        CefLibraryJournalCommitResult Recovery()
        {
            quarantine = true;
            return committed ? CefLibraryJournalCommitResult.CommittedRecoveryRequired :
                CefLibraryJournalCommitResult.RecoveryRequired;
        }
        try
        {
            if (!Current() || payload.Length is <= 0 or > CefLibraryGenerationChain.MaximumPayloadBytes)
                return CefLibraryJournalCommitResult.Refused;
            expected.RequireRoot(expected.StoreId, protectedRoot);
            var clean = Read();
            if (clean is null || clean.Armed || !expected.Matches(clean.Anchor))
                return Recovery();
            if (!Current()) return CefLibraryJournalCommitResult.Refused;
            var armed = clean.Arm();
            quarantine = true; // even a failed arm write is uncertain
            if (!Replace(clean, armed) || !Current()) return Recovery();

            var observed = new ReceiptStorage(storage, key);
            var result = new CefLibraryCommitTransaction().Commit(key, expected, protectedRoot,
                payload, observed, Current);
            if (result != CefLibraryCommitResult.Committed) return Recovery();
            committed = true;
            // Preserve exact commit receipt even if final journal write,
            // readback or authority fails. This is NEVER a retry permit.
            if (observed.Candidate is not { } candidate || !candidate.Matches(storage.ReadAnchor()) ||
                !armed.Matches(Read()) || !Current())
                return Recovery();
            if (!Replace(armed, armed.Complete(candidate))) return Recovery();
            completed = true;
            return CefLibraryJournalCommitResult.Committed;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or
            InvalidDataException or InvalidOperationException or System.Security.SecurityException or
            System.ComponentModel.Win32Exception or CryptographicException)
        {
            return Recovery();
        }
        finally
        {
            if (quarantine && !completed) key.Revoke();
        }
    }

    private sealed class ReceiptStorage(ICefLibraryCommitStorage inner, CefLibraryKeyLease key)
        : ICefLibraryCommitStorage
    {
        internal CefLibraryAnchorState? Candidate { get; private set; }
        public CefLibraryAnchorState? ReadAnchor() => inner.ReadAnchor();
        public IEnumerable<string> ReadNames() => inner.ReadNames();
        public byte[]? ReadOwnedGeneration(int generation) => inner.ReadOwnedGeneration(generation);
        public void StageNew(int generation, ReadOnlySpan<byte> encoded) => inner.StageNew(generation, encoded);
        public void PublishNew(int generation) => inner.PublishNew(generation);
        public bool AdvanceAnchor(CefLibraryAnchorState expected, ReadOnlySpan<byte> published)
        {
            var candidate = key.ProposeAnchor(expected, published);
            if (!inner.AdvanceAnchor(expected, published)) return false;
            Candidate = candidate;
            return true;
        }
    }
}
