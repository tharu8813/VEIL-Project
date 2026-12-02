// SPDX-License-Identifier: MPL-2.0
using System.Buffers.Binary;
using System.Security.Cryptography;
using Veil.Shared;

namespace Veil.VolumeBroker;

// One confidential review exchange on an ALREADY authenticated independent
// reviewer channel. Hashes correlate messages; they do not authenticate a
// peer or encrypt data. Never use the requesting owner's migration pipe.
internal static class CefMigrationReviewWire
{
    internal const int HeaderSize = 60;
    internal const int ReplySize = 8 + 32 + CefMigrationApproval.Size +
        CefMigrationSignedReview.SignatureSize + CefMigrationSignedReview.PublicKeySize;

    internal static byte[] Encode(Guid nonce, ReadOnlySpan<byte> package)
    {
        if (nonce == Guid.Empty || package.Length is < CefMigrationReviewExport.HeaderSize or > CefMigrationReviewExport.MaximumBytes)
            throw new InvalidDataException("Invalid review delivery.");
        byte[] frame = new byte[HeaderSize + package.Length];
        "VEILMRQ1"u8.CopyTo(frame);
        nonce.TryWriteBytes(frame.AsSpan(8, 16));
        BinaryPrimitives.WriteInt32LittleEndian(frame.AsSpan(24, 4), package.Length);
        package.CopyTo(frame.AsSpan(HeaderSize));
        SHA256.HashData(frame.AsSpan(HeaderSize), frame.AsSpan(28, 32));
        return frame;
    }

    internal static int ReadLength(ReadOnlySpan<byte> header)
    {
        if (header.Length != HeaderSize || !header[..8].SequenceEqual("VEILMRQ1"u8) ||
            new Guid(header.Slice(8, 16)) == Guid.Empty)
            throw new InvalidDataException("Invalid review header.");
        int length = BinaryPrimitives.ReadInt32LittleEndian(header.Slice(24, 4));
        if (length is < CefMigrationReviewExport.HeaderSize or > CefMigrationReviewExport.MaximumBytes)
            throw new InvalidDataException("Invalid review length.");
        return length;
    }

    internal static void RequireBody(ReadOnlySpan<byte> header, ReadOnlySpan<byte> body)
    {
        if (ReadLength(header) != body.Length ||
            !CryptographicOperations.FixedTimeEquals(header.Slice(28, 32), SHA256.HashData(body)))
            throw new InvalidDataException("Review delivery body changed.");
    }

    internal static byte[] EncodeReply(ReadOnlySpan<byte> header, CefMigrationReviewSignature signed)
    {
        _ = ReadLength(header);
        if (signed.Approval.Length != CefMigrationApproval.Size ||
            signed.Signature.Length != CefMigrationSignedReview.SignatureSize ||
            signed.PublicKey.Length != CefMigrationSignedReview.PublicKeySize)
            throw new InvalidDataException("Invalid review response size.");
        byte[] reply = new byte[ReplySize];
        "VEILMRP1"u8.CopyTo(reply);
        SHA256.HashData(header, reply.AsSpan(8, 32));
        signed.Approval.CopyTo(reply, 40);
        signed.Signature.CopyTo(reply, 136);
        signed.PublicKey.CopyTo(reply, 200);
        return reply;
    }

    internal static CefMigrationReviewSignature DecodeReply(ReadOnlySpan<byte> header, ReadOnlySpan<byte> reply,
        CefMigrationReviewMaterial material, ClientIdentity owner, Guid generation, Func<byte[]> observePin)
    {
        _ = ReadLength(header);
        if (reply.Length != ReplySize || !reply[..8].SequenceEqual("VEILMRP1"u8) ||
            !CryptographicOperations.FixedTimeEquals(reply.Slice(8, 32), SHA256.HashData(header)) ||
            !CryptographicOperations.FixedTimeEquals(reply.Slice(40, 96), material.Approval.CopyRecord()))
            throw new InvalidDataException("Uncorrelated review response.");
        var signed = new CefMigrationSignedReview(reply.Slice(40, 96), reply.Slice(136, 64),
            reply.Slice(200, 91), observePin);
        _ = signed.Require(material.Request, owner, generation);
        return new(reply.Slice(40, 96).ToArray(), reply.Slice(136, 64).ToArray(), reply.Slice(200, 91).ToArray());
    }
}

// One attempt in either role; caller must retain the independently verified
// peer and owner session through all awaits, and close the connection on
// completion/refusal. This layer never publishes or consumes an approval.
internal sealed class CefMigrationReviewExchange
{
    private int attempted;

    private static bool Expected(Exception error) => error is IOException or InvalidDataException or
        UnauthorizedAccessException or InvalidOperationException or ArgumentException or OperationCanceledException or
        CryptographicException or System.ComponentModel.Win32Exception or System.Security.SecurityException;

    private static void RequireCurrent(Func<bool> current, CancellationToken cancellation)
    {
        cancellation.ThrowIfCancellationRequested();
        if (!current()) throw new UnauthorizedAccessException("Independent review session changed.");
        cancellation.ThrowIfCancellationRequested();
    }

    private static Func<byte[]> RetainPin(Func<byte[]> observePin)
    {
        byte[] pin = observePin().ToArray();
        if (pin.Length != 32 || pin.All(value => value == 0))
            throw new UnauthorizedAccessException("Independent reviewer pin unavailable.");
        return () =>
        {
            if (!CryptographicOperations.FixedTimeEquals(pin, observePin()))
                throw new UnauthorizedAccessException("Independent reviewer pin changed.");
            return pin.ToArray();
        };
    }

    private static async Task ReadAsync(ICefMigrationMessageChannel channel, Memory<byte> target,
        bool final, Func<bool> current, CancellationToken cancellation)
    {
        int offset = 0;
        while (offset < target.Length)
        {
            RequireCurrent(current, cancellation);
            int count = await channel.ReadAsync(target[offset..], cancellation).ConfigureAwait(false);
            if (count <= 0 || count > target.Length - offset)
                throw new InvalidDataException("Invalid review read.");
            offset += count;
            if (channel.IsMessageComplete != (final && offset == target.Length))
                throw new InvalidDataException("Invalid review message boundary.");
        }
        RequireCurrent(current, cancellation);
    }

    internal async Task<CefMigrationReviewSignature?> SendAsync(ICefMigrationMessageChannel channel,
        ReadOnlyMemory<byte> package, ClientIdentity owner, Guid generation, Func<byte[]> observePin,
        Func<bool> reviewerCurrent, CancellationToken cancellation = default)
    {
        if (Interlocked.Exchange(ref attempted, 1) != 0) return null;
        byte[]? frame = null;
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
            timeout.CancelAfter(TimeSpan.FromMinutes(2));
            var token = timeout.Token;
            RequireCurrent(reviewerCurrent, token);
            var pinned = RetainPin(observePin);
            frame = CefMigrationReviewWire.Encode(Guid.NewGuid(), package.Span);
            var material = CefMigrationReviewExport.Read(frame.AsSpan(CefMigrationReviewWire.HeaderSize),
                owner, generation, DateTimeOffset.UtcNow);
            byte[] header = frame.AsSpan(0, CefMigrationReviewWire.HeaderSize).ToArray();
            RequireCurrent(reviewerCurrent, token);
            _ = pinned();
            await channel.WriteAsync(frame, token).ConfigureAwait(false);
            CryptographicOperations.ZeroMemory(frame);
            byte[] reply = new byte[CefMigrationReviewWire.ReplySize];
            await ReadAsync(channel, reply, true, reviewerCurrent, token).ConfigureAwait(false);
            var result = CefMigrationReviewWire.DecodeReply(header, reply, material, owner, generation, pinned);
            _ = pinned();
            RequireCurrent(reviewerCurrent, token);
            return result;
        }
        catch (Exception error) when (Expected(error)) { return null; }
        finally { if (frame is not null) CryptographicOperations.ZeroMemory(frame); }
    }

    // The trusted reviewer dispatcher must marshal to its own UI thread if
    // needed and call the explicit-review signer; no UI is supplied here.
    internal async Task<bool> ReceiveAsync(ICefMigrationMessageChannel channel, ClientIdentity owner,
        Guid generation, Func<byte[]> observePin, Func<bool> brokerCurrent,
        Func<ReadOnlyMemory<byte>, Func<bool>, CancellationToken, Task<CefMigrationReviewSignature?>> review,
        CancellationToken cancellation = default)
    {
        if (Interlocked.Exchange(ref attempted, 1) != 0) return false;
        byte[]? body = null;
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
            timeout.CancelAfter(TimeSpan.FromMinutes(2));
            var token = timeout.Token;
            bool Current() => !token.IsCancellationRequested && brokerCurrent();
            RequireCurrent(Current, token);
            var pinned = RetainPin(observePin);
            byte[] header = new byte[CefMigrationReviewWire.HeaderSize];
            await ReadAsync(channel, header, false, Current, token).ConfigureAwait(false);
            body = new byte[CefMigrationReviewWire.ReadLength(header)];
            await ReadAsync(channel, body, true, Current, token).ConfigureAwait(false);
            CefMigrationReviewWire.RequireBody(header, body);
            var material = CefMigrationReviewExport.Read(body, owner, generation, DateTimeOffset.UtcNow);
            RequireCurrent(Current, token);
            _ = pinned();
            bool ReviewCurrent() { _ = pinned(); return Current(); }
            var signed = await review(body, ReviewCurrent, token).ConfigureAwait(false);
            if (signed is null) return false;
            RequireCurrent(Current, token);
            CefMigrationReviewWire.RequireBody(header, body);
            byte[] reply = CefMigrationReviewWire.EncodeReply(header, signed);
            _ = CefMigrationReviewWire.DecodeReply(header, reply, material, owner, generation, pinned);
            _ = pinned();
            RequireCurrent(Current, token);
            await channel.WriteAsync(reply, token).ConfigureAwait(false);
            _ = pinned();
            RequireCurrent(Current, token);
            return true;
        }
        catch (Exception error) when (Expected(error)) { return false; }
        finally { if (body is not null) CryptographicOperations.ZeroMemory(body); }
    }
}

// Separate completion-review domains. Only an already authenticated
// reviewer channel may carry these messages; hashes are correlation, not
// authentication or a receipt of successful recovery.
internal static class CefMigrationCompletionHandoffWire
{
    internal const int PackageSize = 8 + CefMigrationCompletionReview.Size;
    internal const int SignedSize = 40 + CefMigrationCompletionAuthorization.Size +
        CefMigrationSignedRecoveryDecision.SignatureSize + CefMigrationSignedRecoveryDecision.PublicKeySize;
    internal const int ReadySize = 40;

    internal static byte[] EncodePackage(ReadOnlySpan<byte> package)
    {
        var review = CefMigrationCompletionReview.Parse(package);
        byte[] frame = new byte[PackageSize];
        "VEILMCQ1"u8.CopyTo(frame);
        review.CopyRecord().CopyTo(frame, 8);
        return frame;
    }

    internal static CefMigrationCompletionReview DecodePackage(ReadOnlySpan<byte> frame)
    {
        if (frame.Length != PackageSize || !frame[..8].SequenceEqual("VEILMCQ1"u8))
            throw new InvalidDataException("Invalid completion handoff package.");
        return CefMigrationCompletionReview.Parse(frame[8..]);
    }

    internal static byte[] EncodeSigned(CefMigrationCompletionReview review, CefMigrationRecoveryResumeSignature signed)
    {
        if (signed.Request.Length != CefMigrationCompletionAuthorization.Size ||
            signed.Signature.Length != CefMigrationSignedRecoveryDecision.SignatureSize ||
            signed.PublicKey.Length != CefMigrationSignedRecoveryDecision.PublicKeySize ||
            !CryptographicOperations.FixedTimeEquals(review.CopyRequest(), signed.Request))
            throw new InvalidDataException("Invalid completion handoff signature.");
        byte[] frame = new byte[SignedSize];
        "VEILMCS1"u8.CopyTo(frame);
        SHA256.HashData(review.CopyRecord(), frame.AsSpan(8, 32));
        signed.Request.CopyTo(frame, 40);
        signed.Signature.CopyTo(frame, 40 + CefMigrationCompletionAuthorization.Size);
        signed.PublicKey.CopyTo(frame, 40 + CefMigrationCompletionAuthorization.Size + CefMigrationSignedRecoveryDecision.SignatureSize);
        return frame;
    }

    internal static CefMigrationRecoveryResumeSignature DecodeSigned(CefMigrationCompletionReview review,
        ReadOnlySpan<byte> frame)
    {
        int signatureOffset = 40 + CefMigrationCompletionAuthorization.Size;
        int keyOffset = signatureOffset + CefMigrationSignedRecoveryDecision.SignatureSize;
        if (frame.Length != SignedSize || !frame[..8].SequenceEqual("VEILMCS1"u8) ||
            !CryptographicOperations.FixedTimeEquals(frame.Slice(8, 32), SHA256.HashData(review.CopyRecord())) ||
            !CryptographicOperations.FixedTimeEquals(frame.Slice(40, CefMigrationCompletionAuthorization.Size), review.CopyRequest()))
            throw new InvalidDataException("Uncorrelated completion handoff signature.");
        return new(frame.Slice(40, CefMigrationCompletionAuthorization.Size).ToArray(),
            frame.Slice(signatureOffset, CefMigrationSignedRecoveryDecision.SignatureSize).ToArray(),
            frame[keyOffset..].ToArray());
    }

    internal static byte[] EncodeReady(CefMigrationCompletionExecutionRecord expected)
    {
        byte[] frame = new byte[ReadySize];
        "VEILMCR1"u8.CopyTo(frame);
        SHA256.HashData(expected.CopyRecord(), frame.AsSpan(8, 32));
        return frame;
    }

    internal static bool MatchesReady(ReadOnlySpan<byte> frame, CefMigrationCompletionExecutionRecord expected) =>
        frame.Length == ReadySize && frame[..8].SequenceEqual("VEILMCR1"u8) &&
        CryptographicOperations.FixedTimeEquals(frame[8..], SHA256.HashData(expected.CopyRecord()));
}

// Single role, single signed handoff, then one correlated readiness message.
// No recovery dispatch, file writes, or new authority is provided here.
internal sealed class CefMigrationCompletionHandoff
{
    private int attempted;

    private static void RequireCurrent(Func<bool> current, CancellationToken cancellation)
    {
        cancellation.ThrowIfCancellationRequested();
        if (!current()) throw new UnauthorizedAccessException("Completion handoff authority changed.");
        cancellation.ThrowIfCancellationRequested();
    }

    private static Func<byte[]> RetainPin(Func<byte[]> observePin)
    {
        byte[] pin = observePin().ToArray();
        if (pin.Length != 32 || pin.All(value => value == 0))
            throw new UnauthorizedAccessException("Completion handoff trust unavailable.");
        return () =>
        {
            if (!CryptographicOperations.FixedTimeEquals(pin, observePin()))
                throw new UnauthorizedAccessException("Completion handoff trust changed.");
            return pin.ToArray();
        };
    }

    private static async Task<byte[]> ReadExactAsync(ICefMigrationMessageChannel channel, int size,
        Func<bool> current, CancellationToken cancellation)
    {
        byte[] frame = new byte[size];
        int offset = 0;
        while (offset < size)
        {
            RequireCurrent(current, cancellation);
            int count = await channel.ReadAsync(frame.AsMemory(offset), cancellation).ConfigureAwait(false);
            if (count <= 0 || count > size - offset)
                throw new InvalidDataException("Invalid completion handoff read.");
            offset += count;
            if (channel.IsMessageComplete != (offset == size))
                throw new InvalidDataException("Invalid completion handoff message boundary.");
        }
        RequireCurrent(current, cancellation);
        return frame;
    }

    internal sealed class PendingReady
    {
        private readonly ICefMigrationMessageChannel channel;
        private readonly CefMigrationCompletionExecutionRecord expected;
        private readonly Func<bool> current;
        private readonly Func<byte[]> pinned;
        private int signalled, executed;

        internal PendingReady(ICefMigrationMessageChannel channel, CefMigrationCompletionExecutionRecord expected,
            Func<bool> current, Func<byte[]> pinned)
        {
            this.channel = channel;
            this.expected = expected;
            this.current = current;
            this.pinned = pinned;
        }

        internal CefMigrationRecoveryResumeSignature CopySigned() =>
            new(expected.Review.CopyRequest(), expected.CopySignature(), expected.CopyPublicKey());

        // Bind the execution callback and readiness to this single exact
        // handoff. The callback must reacquire broker serialization and
        // revalidate authority; no owner checks run outside that gate.
        internal async Task<CefLibraryRecoveryFinalizationResult> ExecuteOnceAsync(
            Func<CefMigrationRecoveryResumeSignature, Func<CancellationToken, Task>, Task<CefLibraryRecoveryFinalizationResult>> execute)
        {
            if (Interlocked.Exchange(ref executed, 1) != 0) return CefLibraryRecoveryFinalizationResult.Refused;
            try { return await execute(CopySigned(), SignalReadyAsync).ConfigureAwait(false); }
            catch (Exception error) when (error is not OutOfMemoryException)
            { return CefLibraryRecoveryFinalizationResult.CompletionUncertain; }
        }

        // Trusted broker invokes only after creating the exact result pipe.
        // This is neither execution success nor an authorization receipt.
        internal async Task SignalReadyAsync(CancellationToken cancellation)
        {
            if (Interlocked.Exchange(ref signalled, 1) != 0)
                throw new InvalidOperationException("Completion readiness already attempted.");
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
            timeout.CancelAfter(TimeSpan.FromSeconds(5));
            RequireCurrent(current, timeout.Token);
            _ = pinned();
            await channel.WriteAsync(CefMigrationCompletionHandoffWire.EncodeReady(expected), timeout.Token).ConfigureAwait(false);
            _ = pinned();
            RequireCurrent(current, timeout.Token);
        }
    }

    internal async Task<PendingReady?> SendAsync(ICefMigrationMessageChannel channel, ReadOnlyMemory<byte> package,
        Guid store, Guid generation, Func<byte[]> observePin, Func<bool> current, CancellationToken cancellation)
    {
        if (Interlocked.Exchange(ref attempted, 1) != 0) return null;
        byte[]? frame = null;
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
            timeout.CancelAfter(TimeSpan.FromMinutes(2));
            RequireCurrent(current, timeout.Token);
            var pinned = RetainPin(observePin);
            frame = CefMigrationCompletionHandoffWire.EncodePackage(package.Span);
            var review = CefMigrationCompletionHandoffWire.DecodePackage(frame);
            if (review.Store != store || review.Generation != generation || !review.Fresh(DateTimeOffset.UtcNow))
                return null;
            _ = pinned();
            RequireCurrent(current, timeout.Token);
            await channel.WriteAsync(frame, timeout.Token).ConfigureAwait(false);
            byte[] reply = await ReadExactAsync(channel, CefMigrationCompletionHandoffWire.SignedSize,
                current, timeout.Token).ConfigureAwait(false);
            var signed = CefMigrationCompletionHandoffWire.DecodeSigned(review, reply);
            var validated = CefMigrationCompletionClientContext.Capture(review.CopyRecord(), store, generation,
                signed, pinned, current, timeout.Token);
            if (validated is null) return null;
            var exact = validated.CopySigned();
            var expected = CefMigrationCompletionExecutionRecord.Create(review.CopyRecord(), exact.Signature, exact.PublicKey);
            RequireCurrent(current, timeout.Token);
            return new(channel, expected, current, pinned);
        }
        catch (Exception error) when (error is not OutOfMemoryException) { return null; }
        finally { if (frame is not null) CryptographicOperations.ZeroMemory(frame); }
    }

    internal async Task<bool> ReceiveAsync(ICefMigrationMessageChannel channel, Guid store, Guid generation,
        Func<byte[]> observePin, Func<bool> current,
        Func<ReadOnlyMemory<byte>, Func<bool>, CancellationToken, Task<CefMigrationRecoveryResumeSignature?>> sign,
        CancellationToken cancellation)
    {
        if (Interlocked.Exchange(ref attempted, 1) != 0) return false;
        byte[]? frame = null;
        try
        {
            var pinned = RetainPin(observePin);
            CefMigrationCompletionExecutionRecord expected;
            using (var signing = CancellationTokenSource.CreateLinkedTokenSource(cancellation))
            {
                signing.CancelAfter(TimeSpan.FromMinutes(2));
                frame = await ReadExactAsync(channel, CefMigrationCompletionHandoffWire.PackageSize,
                    current, signing.Token).ConfigureAwait(false);
                var review = CefMigrationCompletionHandoffWire.DecodePackage(frame);
                if (review.Store != store || review.Generation != generation || !review.Fresh(DateTimeOffset.UtcNow)) return false;
                bool Live() { _ = pinned(); return !signing.IsCancellationRequested && current(); }
                var signed = await sign(review.CopyRecord(), Live, signing.Token).ConfigureAwait(false);
                if (signed is null) return false;
                var validated = CefMigrationCompletionClientContext.Capture(review.CopyRecord(), store, generation,
                    signed, pinned, Live, signing.Token);
                if (validated is null) return false;
                var exact = validated.CopySigned();
                expected = CefMigrationCompletionExecutionRecord.Create(review.CopyRecord(), exact.Signature, exact.PublicKey);
                RequireCurrent(Live, signing.Token);
                await channel.WriteAsync(CefMigrationCompletionHandoffWire.EncodeSigned(review, exact),
                    signing.Token).ConfigureAwait(false);
                RequireCurrent(Live, signing.Token);
            }
            using var waiting = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
            waiting.CancelAfter(TimeSpan.FromMinutes(5));
            byte[] ready = await ReadExactAsync(channel, CefMigrationCompletionHandoffWire.ReadySize,
                current, waiting.Token).ConfigureAwait(false);
            _ = pinned();
            RequireCurrent(current, waiting.Token);
            return CefMigrationCompletionHandoffWire.MatchesReady(ready, expected);
        }
        catch (Exception error) when (error is not OutOfMemoryException) { return false; }
        finally { if (frame is not null) CryptographicOperations.ZeroMemory(frame); }
    }
}
