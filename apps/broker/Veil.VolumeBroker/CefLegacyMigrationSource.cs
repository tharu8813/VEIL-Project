// SPDX-License-Identifier: MPL-2.0
using System.Security.Cryptography;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
using Veil.Desktop;

namespace Veil.VolumeBroker;

// Dormant existing-only source lease. The registered profile/ancestor pins,
// exclusive profile lock and owner-token authority must outlive this lease.
// A retained file proves stable bytes, not historical provenance.
internal sealed class CefLegacyMigrationSource : IDisposable
{
    private readonly string root;
    private readonly Func<BackendStatus> status;
    private readonly Func<bool> current;
    private readonly CefProtectedDirectoryLease.RegularFilePin pin;
    private readonly FileStream file;
    private readonly byte[] digest;
    private bool retired;

    private CefLegacyMigrationSource(string root, Func<BackendStatus> status, Func<bool> current,
        CefProtectedDirectoryLease.RegularFilePin pin, FileStream file, byte[] digest)
    {
        this.root = root; this.status = status; this.current = current;
        this.pin = pin; this.file = file; this.digest = digest;
    }

    private static void RequireNoPending(string root)
    {
        if (Directory.EnumerateFileSystemEntries(root).Any(path =>
            string.Equals(Path.GetFileName(path), "browser-state.json.new", StringComparison.OrdinalIgnoreCase)))
            throw new InvalidDataException("Interrupted legacy state save.");
    }

    private static byte[] Read(FileStream file)
    {
        if (file.Length is <= 0 or > CefLegacyMigrationProjection.MaximumBytes)
            throw new InvalidDataException("Legacy source size refused.");
        byte[] bytes = new byte[(int)file.Length];
        try
        {
            file.Position = 0;
            file.ReadExactly(bytes);
            if (file.ReadByte() != -1 || file.Length != bytes.Length)
                throw new InvalidDataException("Legacy source changed.");
            return bytes;
        }
        catch { CryptographicOperations.ZeroMemory(bytes); throw; }
    }

    internal static CefLegacyMigrationSource Open(string registeredRoot, string volume,
        Func<BackendStatus> status, SafeAccessTokenHandle access, Func<bool> current)
    {
        if (!current() || access.IsClosed || access.IsInvalid)
            throw new UnauthorizedAccessException("Legacy source authority unavailable.");
        RequireNoPending(registeredRoot);
        var pin = CefProtectedDirectoryLease.OpenRegularFile(
            Path.Combine(registeredRoot, "browser-state.json"), volume, status);
        FileStream? file = null;
        byte[]? bytes = null;
        try
        {
            file = WindowsIdentity.RunImpersonated(access, pin.OpenReadOnly);
            pin.RequireCurrent(status);
            pin.RequireReadHandle(file);
            bytes = Read(file);
            _ = CefLegacyMigrationProjection.Parse(bytes);
            var source = new CefLegacyMigrationSource(registeredRoot, status, current,
                pin, file, SHA256.HashData(bytes));
            _ = source.Observe();
            return source;
        }
        catch { file?.Dispose(); pin.Dispose(); throw; }
        finally { if (bytes is not null) CryptographicOperations.ZeroMemory(bytes); }
    }

    internal CefLibraryProjection Observe()
    {
        if (retired) throw new UnauthorizedAccessException("Legacy source retired.");
        byte[]? bytes = null;
        try
        {
            void Require()
            {
                if (!current()) throw new UnauthorizedAccessException("Legacy source authority changed.");
                pin.RequireCurrent(status);
                pin.RequireReadHandle(file);
                RequireNoPending(root);
                if (!current()) throw new UnauthorizedAccessException("Legacy source authority changed.");
            }
            Require();
            bytes = Read(file);
            if (!CryptographicOperations.FixedTimeEquals(digest, SHA256.HashData(bytes)))
                throw new InvalidDataException("Legacy source digest changed.");
            var result = CefLegacyMigrationProjection.Parse(bytes);
            Require();
            return result;
        }
        catch { retired = true; throw; }
        finally { if (bytes is not null) CryptographicOperations.ZeroMemory(bytes); }
    }

    public void Dispose()
    {
        retired = true;
        try { file.Dispose(); }
        finally { pin.Dispose(); }
    }
}
