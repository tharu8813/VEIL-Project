// SPDX-License-Identifier: MPL-2.0
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace Veil.VolumeBroker;

// Disposable HKCU registry experiment, not the independent installed
// administrator-only anchor. The fixture owns this unique test leaf;
// its monitor and retained local-session mutex serialize cooperative calls.
// Real registration, registry owner/DACL and machine-wide exclusion are open.
internal sealed class CefLibraryAnchorRegistryFixture : IDisposable
{
    private const string Value = "Anchor";
    private const string Prefix = "VEIL.CefLibraryAnchor.Fixture.";
    private readonly object sync = new();
    private readonly RegistryKey parent, leaf;
    private readonly string name;
    private readonly CefLibraryAnchorWriterFixture writer;
    internal Guid FixtureId => Guid.ParseExact(name[Prefix.Length..], "N");
    private bool retired, disposed, busy;

    internal enum Result { Refused, FlushedAndObserved, RecoveryRequired }
    internal enum Fault { None, BeforeFlush, AfterFlush }

    private CefLibraryAnchorRegistryFixture(RegistryKey parent, RegistryKey leaf, string name,
        CefLibraryAnchorWriterFixture writer)
    {
        this.parent = parent;
        this.leaf = leaf;
        this.name = name;
        this.writer = writer;
    }

    internal static CefLibraryAnchorRegistryFixture Create(CefLibraryAnchorState genesis)
    {
        if (genesis.Generation != 0)
            throw new InvalidDataException("Explicit fixture genesis required.");
        var parent = Registry.CurrentUser.OpenSubKey("Software", writable: true)
            ?? throw new UnauthorizedAccessException("Fixture registry unavailable.");
        string name = Prefix + Guid.NewGuid().ToString("N");
        RegistryKey? leaf = null;
        CefLibraryAnchorWriterFixture? writer = null;
        try
        {
            // Native create disposition distinguishes a new key from an
            // existing object. Never overwrite an existing enrollment.
            int error = RegCreateKeyExW(parent.Handle, name, 0, IntPtr.Zero, 0,
                0x2011F, IntPtr.Zero, out var handle, out uint disposition);
            if (error != 0)
            {
                handle?.Dispose();
                throw new Win32Exception(error);
            }
            if (disposition != 1)
            {
                handle.Dispose();
                throw new UnauthorizedAccessException("Fixture key already exists.");
            }
            try { leaf = RegistryKey.FromHandle(handle); }
            catch { handle.Dispose(); throw; }
            leaf.SetValue(Value, genesis.CopyRecord(), RegistryValueKind.Binary);
            Flush(leaf);
            writer = CefLibraryAnchorWriterFixture.Create(Guid.ParseExact(name[Prefix.Length..], "N"));
            var fixture = new CefLibraryAnchorRegistryFixture(parent, leaf, name, writer);
            if (!genesis.Matches(fixture.ReadStable()))
                throw new InvalidDataException("Fixture genesis readback mismatch.");
            return fixture;
        }
        catch
        {
            // No reset or delete-on-error of an uncertain enrollment.
            writer?.Dispose();
            leaf?.Dispose();
            parent.Dispose();
            throw;
        }
    }

    private static void Flush(RegistryKey key)
    {
        int error = RegFlushKey(key.Handle);
        if (error != 0) throw new Win32Exception(error);
    }

    private RegistryKey OpenFresh()
    {
        // Open the link object itself, never follow a registry link.
        int error = RegOpenKeyExW(parent.Handle, name, 8, 0x20019, out var handle);
        if (error != 0)
        {
            handle?.Dispose();
            throw new Win32Exception(error);
        }
        try { return RegistryKey.FromHandle(handle); }
        catch { handle.Dispose(); throw; }
    }

    private static CefLibraryAnchorState Read(RegistryKey key)
    {
        if (key.SubKeyCount != 0 || key.ValueCount != 1 ||
            !key.GetValueNames().SequenceEqual(new[] { Value }, StringComparer.Ordinal))
            throw new InvalidDataException("Unexpected fixture registry layout.");
        byte[] bytes = new byte[CefLibraryAnchorState.Size];
        uint size = (uint)bytes.Length;
        int error = RegQueryValueExW(key.Handle, Value, IntPtr.Zero, out uint type, bytes, ref size);
        if (error != 0 || type != 3 || size != bytes.Length)
            throw new InvalidDataException("Invalid fixture anchor value.");
        return CefLibraryAnchorState.Parse(bytes);
    }

    internal CefLibraryAnchorState ReadStable()
    {
        lock (sync)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            var retained = Read(leaf);
            using var fresh = OpenFresh();
            if (!retained.Matches(Read(fresh)))
                throw new InvalidDataException("Fixture anchor changed.");
            return retained;
        }
    }

    internal Result Advance(CefLibraryAnchorState expected, CefLibraryAnchorState candidate,
        Func<bool> current, Fault fault = Fault.None, uint waitMilliseconds = 0)
    {
        lock (sync)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            if (retired || busy) return Result.RecoveryRequired;
            busy = true;
            try
            {
                if (!expected.IsImmediateSuccessor(candidate) || !current())
                    return Result.Refused;
                using var ownership = writer.TryEnter(waitMilliseconds);
                if (ownership is null) return Result.Refused;
                if (!expected.Matches(ReadStable()))
                {
                    retired = true;
                    return Result.RecoveryRequired;
                }
                if (!current()) return Result.Refused;
                // Once write is attempted, every exception is ambiguous.
                // No blind retry, rollback or automatic genesis.
                leaf.SetValue(Value, candidate.CopyRecord(), RegistryValueKind.Binary);
                if (fault == Fault.BeforeFlush) throw new IOException("Synthetic interruption before flush.");
                Flush(leaf);
                if (fault == Fault.AfterFlush) throw new IOException("Synthetic interruption after flush.");
                if (CefLibraryAnchorTransition.Observe(expected, candidate, ReadStable()) !=
                    CefLibraryAnchorOutcome.CandidateObserved)
                    throw new InvalidDataException("Fixture anchor readback mismatch.");
                // Do not reinterpret a completed write after authority loss.
                return Result.FlushedAndObserved;
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or
                Win32Exception or InvalidDataException or System.Security.SecurityException)
            {
                retired = true;
                return Result.RecoveryRequired;
            }
            finally { busy = false; }
        }
    }

    // Explicit disposable-fixture cleanup only. No product deletion API.
    public void Dispose()
    {
        lock (sync)
        {
            if (disposed) return;
            disposed = retired = true;
            try
            {
                leaf.Dispose();
                parent.DeleteSubKeyTree(name, throwOnMissingSubKey: false);
            }
            finally
            {
                writer.Dispose();
                parent.Dispose();
            }
        }
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int RegCreateKeyExW(SafeRegistryHandle key, string name, int reserved,
        IntPtr @class, int options, int access, IntPtr security, out SafeRegistryHandle result, out uint disposition);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int RegOpenKeyExW(SafeRegistryHandle key, string name, int options,
        int access, out SafeRegistryHandle result);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int RegQueryValueExW(SafeRegistryHandle key, string name, IntPtr reserved,
        out uint type, [Out] byte[] bytes, ref uint size);
    [DllImport("advapi32.dll", ExactSpelling = true)]
    private static extern int RegFlushKey(SafeRegistryHandle key);
}
