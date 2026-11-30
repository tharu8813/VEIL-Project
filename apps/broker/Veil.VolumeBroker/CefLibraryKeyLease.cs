// SPDX-License-Identifier: MPL-2.0
using System.Security.Cryptography;

namespace Veil.VolumeBroker;

// Prospective in-memory key custody, not a persisted root key provider.
// Root material must be high-entropy, independently protected and bound to
// the authenticated profile by the caller. Never accept it from client IPC.
// Authority observation must be synchronous and must not wait on other
// operations or disposal. The retained broker gate must serialize actual
// publication/revocation; this lease alone is not a disk commit permit.
internal sealed class CefLibraryKeyLease : IDisposable
{
    private readonly object sync = new();
    private readonly Guid storeId;
    private readonly Func<bool> authorityCurrent;
    private readonly byte[] key = new byte[CefLibraryGenerationChain.TagSize];
    private int revoked;
    private bool busy;

    private CefLibraryKeyLease(Guid storeId, Func<bool> authorityCurrent)
    {
        this.storeId = storeId;
        this.authorityCurrent = authorityCurrent;
    }

    internal static CefLibraryKeyLease Open(Guid storeId, ReadOnlySpan<byte> rootKey,
        Func<bool> authorityCurrent)
    {
        ArgumentNullException.ThrowIfNull(authorityCurrent);
        if (storeId == Guid.Empty || rootKey.Length != CefLibraryGenerationChain.TagSize)
            throw new ArgumentException("Invalid library key context.");
        if (!authorityCurrent())
            throw new UnauthorizedAccessException("Library key authority unavailable.");
        var lease = new CefLibraryKeyLease(storeId, authorityCurrent);
        try
        {
            // HKDF domain separates this key from all other VEIL purposes.
            Span<byte> salt = stackalloc byte[16];
            if (!storeId.TryWriteBytes(salt))
                throw new InvalidOperationException("Cannot encode library store identity.");
            HKDF.DeriveKey(HashAlgorithmName.SHA256, rootKey, lease.key, salt,
                "VEIL-CEF-LIBRARY-HMAC-v1"u8);
            lock (lease.sync)
            {
                lease.busy = true;
                try { lease.RequireCurrent(); }
                finally { lease.busy = false; }
            }
            return lease;
        }
        catch { lease.Dispose(); throw; }
    }

    internal bool IsRevoked => Volatile.Read(ref revoked) != 0;

    private void RetireLocked()
    {
        Interlocked.Exchange(ref revoked, 1);
        CryptographicOperations.ZeroMemory(key);
    }

    private void RequireCurrent()
    {
        if (IsRevoked)
            throw new UnauthorizedAccessException("Library key lease revoked.");
        try
        {
            if (authorityCurrent() && !IsRevoked) return;
        }
        catch
        {
            RetireLocked();
            throw;
        }
        RetireLocked();
        throw new UnauthorizedAccessException("Library key authority changed.");
    }

    private void Begin()
    {
        if (busy || IsRevoked)
            throw new UnauthorizedAccessException("Library key operation unavailable.");
        busy = true;
    }

    // Typed operations only: no generic callback receives raw key material.
    internal byte[] Encode(int generation, ReadOnlySpan<byte> previous, ReadOnlySpan<byte> payload)
    {
        lock (sync)
        {
            Begin();
            byte[]? encoded = null;
            bool accepted = false;
            try
            {
                RequireCurrent();
                encoded = CefLibraryGenerationEnvelope.Encode(storeId, key, generation, previous, payload);
                RequireCurrent();
                accepted = true;
                return encoded;
            }
            finally
            {
                if (!accepted && encoded is not null) CryptographicOperations.ZeroMemory(encoded);
                busy = false;
            }
        }
    }

    internal CefLibraryGenerationRecord Decode(int generation, ReadOnlySpan<byte> previous,
        ReadOnlySpan<byte> encoded)
    {
        lock (sync)
        {
            Begin();
            CefLibraryGenerationRecord? record = null;
            bool accepted = false;
            try
            {
                RequireCurrent();
                record = CefLibraryGenerationEnvelope.Decode(storeId, key, generation, previous, encoded);
                RequireCurrent();
                accepted = true;
                return record;
            }
            finally
            {
                if (!accepted && record is not null) CryptographicOperations.ZeroMemory(record.Payload);
                busy = false;
            }
        }
    }

    // Derive a candidate anchor from authenticated bytes, never from an
    // unauthenticated generation/tag supplied by a request. Publication,
    // independent anchor readback and durability are separate obligations.
    internal CefLibraryAnchorState ProposeAnchor(CefLibraryAnchorState expected, ReadOnlySpan<byte> encoded)
    {
        ArgumentNullException.ThrowIfNull(expected);
        lock (sync)
        {
            Begin();
            CefLibraryGenerationRecord? record = null;
            try
            {
                RequireCurrent();
                if (expected.StoreId != storeId ||
                    expected.Generation >= CefLibraryGenerationCatalog.MaximumGenerations)
                    throw new InvalidDataException("Library anchor context mismatch.");
                var prior = expected.CopyAnchor();
                record = CefLibraryGenerationEnvelope.Decode(storeId, key, prior.Generation + 1, prior.Tag, encoded);
                var candidate = expected.Next(record.Generation, record.PreviousTag, record.Tag);
                RequireCurrent();
                return candidate;
            }
            finally
            {
                if (record is not null) CryptographicOperations.ZeroMemory(record.Payload);
                busy = false;
            }
        }
    }

    // Read-only observation across independently trusted root/anchor and a
    // retained generation namespace. The caller owns storage identity,
    // snapshot stability and broker-gate serialization. No replay, repair,
    // payload return or publication authority is granted by this result.
    // readOwnedEnvelope transfers ownership of each fresh byte buffer.
    internal CefLibraryRecoveryObservation InspectRecovery(CefLibraryAnchorState anchor,
        ReadOnlySpan<byte> protectedRoot, IEnumerable<string> names,
        CefLibraryOwnedEnvelopeReader readOwnedEnvelope) =>
        InspectRecoveryCore(anchor, protectedRoot, names, readOwnedEnvelope, false, out _);

    // Returns only the exact anchored last payload after a complete clean chain
    // observation. Null represents explicit authenticated genesis, never a failed read.
    // Caller owns the returned buffer; caller must retain storage/anchor custody.
    internal byte[]? ReadAnchoredPayload(CefLibraryAnchorState anchor,
        ReadOnlySpan<byte> protectedRoot, IEnumerable<string> names,
        CefLibraryOwnedEnvelopeReader readOwnedEnvelope)
    {
        byte[]? payload = null;
        bool accepted = false;
        try
        {
            var observation = InspectRecoveryCore(anchor, protectedRoot, names,
                readOwnedEnvelope, true, out payload);
            if (observation.RecoveryRequired || (anchor.Generation != 0 && payload is null))
                throw new InvalidDataException("Library baseline requires recovery.");
            accepted = true;
            return payload;
        }
        finally
        {
            if (!accepted && payload is not null) CryptographicOperations.ZeroMemory(payload);
        }
    }

    private CefLibraryRecoveryObservation InspectRecoveryCore(CefLibraryAnchorState anchor,
        ReadOnlySpan<byte> protectedRoot, IEnumerable<string> names,
        CefLibraryOwnedEnvelopeReader readOwnedEnvelope, bool capture, out byte[]? payload)
    {
        payload = null;
        ArgumentNullException.ThrowIfNull(anchor);
        ArgumentNullException.ThrowIfNull(readOwnedEnvelope);
        lock (sync)
        {
            Begin();
            try
            {
                RequireCurrent();
                anchor.RequireRoot(storeId, protectedRoot);
                var catalog = CefLibraryGenerationCatalog.Inspect(names, anchor.Generation,
                    allowEmpty: anchor.Generation == 0);
                RequireCurrent();
                var trusted = anchor.CopyAnchor();
                byte[] previous = new byte[CefLibraryGenerationChain.TagSize];
                long total = 0;
                for (int generation = 1; generation <= catalog.Committed; generation++)
                {
                    RequireCurrent();
                    byte[]? encoded = null;
                    CefLibraryGenerationRecord? record = null;
                    try
                    {
                        encoded = readOwnedEnvelope(generation);
                        RequireCurrent();
                        if (encoded is null)
                            throw new InvalidDataException("Missing library recovery generation.");
                        record = CefLibraryGenerationEnvelope.Decode(storeId, key, generation, previous, encoded);
                        total += record.Payload.Length;
                        if (total > CefLibraryGenerationChain.MaximumChainBytes)
                            throw new InvalidDataException("Library recovery exceeds authentication bound.");
                        if (generation == trusted.Generation &&
                            !CryptographicOperations.FixedTimeEquals(trusted.Tag, record.Tag))
                            throw new InvalidDataException("Library recovery anchor mismatch.");
                        if (capture && generation == trusted.Generation &&
                            catalog.Committed == trusted.Generation && catalog.Pending is null)
                            payload = record.Payload.ToArray();
                        previous = record.Tag;
                    }
                    finally
                    {
                        if (record is not null) CryptographicOperations.ZeroMemory(record.Payload);
                        if (encoded is not null) CryptographicOperations.ZeroMemory(encoded);
                    }
                }
                // Pending files may be partial; do not read or interpret them.
                anchor.RequireRoot(storeId, protectedRoot);
                RequireCurrent();
                return new(catalog.Committed, trusted.Generation, catalog.Pending, total);
            }
            finally { busy = false; }
        }
    }

    // Latch first, then wait for any in-flight crypto to leave the monitor
    // before clearing the owned key. A result already returned cannot be
    // recalled; callers own and must clear their result buffers.
    internal void Revoke()
    {
        Interlocked.Exchange(ref revoked, 1);
        lock (sync) RetireLocked();
    }

    public void Dispose() => Revoke();
}

// Transfers a fresh owned envelope buffer; does not receive key material.
internal delegate byte[]? CefLibraryOwnedEnvelopeReader(int generation);

// Counts only; a consistent observation is not durability or launch proof.
internal sealed record CefLibraryRecoveryObservation(int AuthenticatedThrough, int AnchoredThrough,
    int? PendingGeneration, long AuthenticatedBytes)
{
    internal bool RecoveryRequired => PendingGeneration is not null || AuthenticatedThrough != AnchoredThrough;
}
