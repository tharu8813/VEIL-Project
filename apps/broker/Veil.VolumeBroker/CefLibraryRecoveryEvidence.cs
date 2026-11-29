// SPDX-License-Identifier: MPL-2.0
using System.Security.Cryptography;
using System.Text;

namespace Veil.VolumeBroker;

internal enum CefLibraryRecoveryDisposition
{
    Clean, ArmedUnchanged, ArmedStage, ArmedPublished, ArmedAnchored
}

// Read-only evidence, not a repair permit. Only the already anchored
// successor is eligible for a future non-destructive finalization review.
internal sealed class CefLibraryRecoveryEvidence
{
    private readonly byte[] fingerprint;
    internal CefLibraryRecoveryDisposition Disposition { get; }
    internal Guid Store { get; }
    internal byte[] CopyFingerprint() => fingerprint.ToArray();

    internal CefLibraryRecoveryEvidence(Guid store, CefLibraryRecoveryDisposition disposition, byte[] digest)
    {
        Store = store;
        Disposition = disposition;
        fingerprint = digest.ToArray();
    }
}

// Adapter owns a stable, retained namespace, independently protected
// journal/anchor, root custody and cross-process writer exclusion throughout.
// Each read transfers a fresh owned buffer. No write operation is exposed.
internal interface ICefLibraryRecoveryEvidenceStorage
{
    CefLibraryAnchorState ReadAnchor();
    byte[]? ReadJournal();
    IEnumerable<string> ReadNames();
    byte[]? ReadOwnedEntry(string canonicalName);
}

internal static class CefLibraryRecoveryInspector
{
    // Two complete observations must agree. A digest is a binding to the
    // observed bytes, not proof of independent authority or physical durability.
    internal static CefLibraryRecoveryEvidence? Inspect(CefLibraryKeyLease key, Guid store,
        ReadOnlySpan<byte> protectedRoot, ICefLibraryRecoveryEvidenceStorage storage, Func<bool> current)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(storage);
        ArgumentNullException.ThrowIfNull(current);
        try
        {
            var first = Observe(key, store, protectedRoot, storage, current);
            var second = Observe(key, store, protectedRoot, storage, current);
            RequireCurrent(key, current);
            if (first.Disposition != second.Disposition ||
                !CryptographicOperations.FixedTimeEquals(first.CopyFingerprint(), second.CopyFingerprint()))
                throw new InvalidDataException("Recovery evidence changed.");
            return second;
        }
        catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or
            InvalidOperationException or System.Security.SecurityException or System.ComponentModel.Win32Exception or
            CryptographicException or OperationCanceledException)
        {
            key.Revoke();
            return null;
        }
    }

    private static void RequireCurrent(CefLibraryKeyLease key, Func<bool> current)
    {
        if (key.IsRevoked || !current() || key.IsRevoked)
            throw new UnauthorizedAccessException("Recovery evidence authority changed.");
    }

    private static CefLibraryRecoveryEvidence Observe(CefLibraryKeyLease key, Guid store,
        ReadOnlySpan<byte> protectedRoot, ICefLibraryRecoveryEvidenceStorage storage, Func<bool> current)
    {
        RequireCurrent(key, current);
        var anchor = storage.ReadAnchor();
        anchor.RequireRoot(store, protectedRoot);
        var journal = CefLibraryRecoveryJournalRecord.Parse(storage.ReadJournal() ??
            throw new InvalidDataException("Missing recovery journal."));
        var prior = journal.Anchor;
        prior.RequireRoot(store, protectedRoot);
        if (!prior.Matches(anchor) && (!journal.Armed || !prior.IsImmediateSuccessor(anchor)))
            throw new InvalidDataException("Journal and anchor relationship refused.");

        // Bound enumeration before sorting; never trust arbitrary filenames.
        string[] names = storage.ReadNames().Take(CefLibraryGenerationCatalog.MaximumGenerations + 2).ToArray();
        var catalog = CefLibraryGenerationCatalog.Inspect(names, prior.Generation, prior.Generation == 0);
        if (catalog.Committed > prior.Generation + 1 ||
            (catalog.Pending is not null && catalog.Committed != prior.Generation))
            throw new InvalidDataException("More than one interrupted operation.");
        if (!journal.Armed && (catalog.Committed != prior.Generation || catalog.Pending is not null))
            throw new InvalidDataException("Clean journal contradicts generation namespace.");

        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hash.AppendData("VEIL-CEF-RECOVERY-EVIDENCE-v1"u8);
        hash.AppendData(anchor.CopyRecord());
        hash.AppendData(journal.CopyRecord());
        var digests = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        byte[] Read(string name, bool staged)
        {
            RequireCurrent(key, current);
            byte[] bytes = storage.ReadOwnedEntry(name) ?? throw new InvalidDataException("Missing evidence entry.");
            try
            {
                if (bytes.Length > CefLibraryGenerationEnvelope.MaximumEncodedBytes || (!staged && bytes.Length == 0))
                    throw new InvalidDataException("Evidence entry exceeds bound.");
                byte[] digest = SHA256.HashData(bytes);
                if (digests.TryGetValue(name, out var earlier))
                {
                    if (!CryptographicOperations.FixedTimeEquals(earlier, digest))
                        throw new InvalidDataException("Evidence entry changed.");
                }
                else digests.Add(name, digest);
                RequireCurrent(key, current);
                return bytes;
            }
            catch { CryptographicOperations.ZeroMemory(bytes); throw; }
        }

        // Authenticate the complete published chain against the OLD anchor,
        // including its tag, even when the machine anchor has advanced.
        var verified = key.InspectRecovery(prior, protectedRoot, names,
            generation => Read(CefLibraryGenerationCatalog.Name(generation), false));
        if (verified.AuthenticatedThrough != catalog.Committed || verified.PendingGeneration != catalog.Pending)
            throw new InvalidDataException("Authenticated evidence differs from namespace.");
        CefLibraryRecoveryDisposition disposition;
        if (!journal.Armed) disposition = CefLibraryRecoveryDisposition.Clean;
        else if (catalog.Committed == prior.Generation + 1)
        {
            byte[] candidateBytes = Read(CefLibraryGenerationCatalog.Name(catalog.Committed), false);
            try
            {
                var candidate = key.ProposeAnchor(prior, candidateBytes);
                if (prior.Matches(anchor)) disposition = CefLibraryRecoveryDisposition.ArmedPublished;
                else if (candidate.Matches(anchor)) disposition = CefLibraryRecoveryDisposition.ArmedAnchored;
                else throw new InvalidDataException("Advanced anchor is not authenticated successor.");
            }
            finally { CryptographicOperations.ZeroMemory(candidateBytes); }
        }
        else
        {
            if (!prior.Matches(anchor)) throw new InvalidDataException("Advanced anchor missing generation.");
            if (catalog.Pending is int pending)
            {
                // A stage may be partial. Hash for custody only; do not decode
                // or declare it safe to publish/delete.
                byte[] staged = Read(CefLibraryGenerationCatalog.Name(pending, true), true);
                CryptographicOperations.ZeroMemory(staged);
                disposition = CefLibraryRecoveryDisposition.ArmedStage;
            }
            else disposition = CefLibraryRecoveryDisposition.ArmedUnchanged;
        }
        foreach (string name in names.OrderBy(name => name, StringComparer.Ordinal))
        {
            hash.AppendData(Encoding.ASCII.GetBytes(name));
            hash.AppendData(new byte[] { 0 });
            hash.AppendData(digests[name]);
        }
        RequireCurrent(key, current);
        return new CefLibraryRecoveryEvidence(store, disposition, hash.GetHashAndReset());
    }
}

// Fixed review binding for ONLY finalizing an already anchored successor.
// External independent signature/approval custody and one-shot claim remain
// separate requirements. A matching byte record is NOT signature verification.
internal static class CefLibraryRecoveryApproval
{
    internal const int Size = 120;
    internal static void Require(ReadOnlySpan<byte> approval, ReadOnlySpan<byte> registration,
        CefLibraryRecoveryEvidence evidence)
    {
        ArgumentNullException.ThrowIfNull(evidence);
        if (evidence.Disposition != CefLibraryRecoveryDisposition.ArmedAnchored ||
            evidence.Store == Guid.Empty || approval.Length != Size ||
            registration.Length is <= 0 or > 16384 || !approval[..8].SequenceEqual("VEILREC1"u8) ||
            new Guid(approval.Slice(8, 16)) != evidence.Store ||
            !CryptographicOperations.FixedTimeEquals(approval.Slice(24, 32), SHA256.HashData(registration)) ||
            !CryptographicOperations.FixedTimeEquals(approval.Slice(56, 32), evidence.CopyFingerprint()) ||
            approval[88..].IndexOfAnyExcept((byte)0) < 0)
            throw new InvalidDataException("Invalid independent recovery review binding.");
    }
}
