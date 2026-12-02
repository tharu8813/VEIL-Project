// SPDX-License-Identifier: MPL-2.0
using System.Security.Principal;
using System.Text.Json;
using Veil.Shared;

namespace Veil.VolumeBroker;

// Independent administrator-owned store registration. This is identity
// binding only, never proof of freshness or permission to create a root.
internal sealed class CefLibraryRegistrationLease : IDisposable
{
    private const int MaximumBytes = 16384;
    private readonly FileStream registration;
    private readonly string path;
    private readonly byte[] original;
    private readonly Func<bool> current;
    private readonly Guid store;
    private bool retired, disposed;

    private CefLibraryRegistrationLease(FileStream registration, string path,
        byte[] original, Guid store, Func<bool> current)
    {
        this.registration = registration;
        this.path = path;
        this.original = original;
        this.store = store;
        this.current = current;
    }

    private static void RequireService()
    {
        using var impersonated = WindowsIdentity.GetCurrent(true);
        using var identity = WindowsIdentity.GetCurrent();
        string expected = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            "VEIL", "Broker", "Veil.VolumeBroker.exe");
        if (impersonated is not null || !identity.IsSystem ||
            !string.Equals(Environment.ProcessPath, expected, StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException("Installed library registration identity unavailable.");
    }

    internal static CefLibraryRegistrationLease OpenInstalled(string volumeId, string volumeGuid,
        string registeredProfile, Func<bool> current)
    {
        ArgumentNullException.ThrowIfNull(current);
        RequireService();
        if (!current()) throw new UnauthorizedAccessException("Library registration authority unavailable.");
        RequireService();
        string path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "VEIL", "library-registration.json");
        AdminOnlyFile.RequireProtectedExecutable(path);
        var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        try
        {
            byte[] bytes = ReadPinned(file, path);
            Guid store = Parse(bytes, volumeId, volumeGuid, registeredProfile);
            var lease = new CefLibraryRegistrationLease(file, path, bytes, store, current);
            lease.RequireCurrent();
            return lease;
        }
        catch { file.Dispose(); throw; }
    }

    private static byte[] ReadPinned(FileStream file, string path)
    {
        AdminOnlyFile.RequireProtectedExecutable(path);
        Native.RequireCanonicalSingleLinkImage(file.SafeFileHandle, path);
        if (file.Length is <= 0 or > MaximumBytes)
            throw new InvalidDataException("Invalid library registration length.");
        var bytes = new byte[(int)file.Length];
        file.Position = 0;
        file.ReadExactly(bytes);
        if (file.ReadByte() != -1 || file.Length != bytes.Length)
            throw new InvalidDataException("Library registration length changed.");
        AdminOnlyFile.RequireProtectedExecutable(path);
        Native.RequireCanonicalSingleLinkImage(file.SafeFileHandle, path);
        return bytes;
    }

    // No path to a key, freshness flag, alternate registry or provisioning
    // instruction is accepted. Exact identity comes from the retained
    // broker/client registration, not from IPC or this document alone.
    internal static Guid Parse(ReadOnlyMemory<byte> bytes, string volumeId, string volumeGuid,
        string registeredProfile)
    {
        if (bytes.Length is <= 0 or > MaximumBytes || string.IsNullOrWhiteSpace(volumeId) ||
            volumeId.Length > 64 || volumeGuid is not { Length: 49 } ||
            !volumeGuid.StartsWith(@"\\?\Volume{", StringComparison.OrdinalIgnoreCase) ||
            !volumeGuid.EndsWith(@"}\", StringComparison.Ordinal) ||
            !Guid.TryParseExact(volumeGuid[10..^1], "B", out var volume) || volume == Guid.Empty ||
            !Path.IsPathFullyQualified(registeredProfile) || registeredProfile.StartsWith(@"\\", StringComparison.Ordinal) ||
            !string.Equals(registeredProfile, Path.TrimEndingDirectorySeparator(Path.GetFullPath(registeredProfile)), StringComparison.Ordinal) ||
            string.Equals(registeredProfile, Path.GetPathRoot(registeredProfile), StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Invalid library registration context.");
        using var document = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 3 });
        var root = document.RootElement;
        if (root.ValueKind != JsonValueKind.Object)
            throw new InvalidDataException("Invalid library registration object.");
        var remaining = new HashSet<string>(["version", "storeId", "volumeId", "volumeGuid", "profilePath"], StringComparer.Ordinal);
        foreach (var property in root.EnumerateObject())
            if (!remaining.Remove(property.Name))
                throw new InvalidDataException("Unknown or duplicate library registration field.");
        if (remaining.Count != 0 || root.GetProperty("version").ValueKind != JsonValueKind.Number ||
            !root.GetProperty("version").TryGetInt32(out int version) || version != 1 ||
            !TextEquals(root.GetProperty("volumeId"), volumeId, StringComparison.Ordinal) ||
            !TextEquals(root.GetProperty("volumeGuid"), volumeGuid, StringComparison.OrdinalIgnoreCase) ||
            !TextEquals(root.GetProperty("profilePath"), registeredProfile, StringComparison.Ordinal) ||
            root.GetProperty("storeId").ValueKind != JsonValueKind.String ||
            !Guid.TryParseExact(root.GetProperty("storeId").GetString(), "N", out var store) || store == Guid.Empty ||
            !TextEquals(root.GetProperty("storeId"), store.ToString("N"), StringComparison.Ordinal))
            throw new InvalidDataException("Library registration does not match protected profile.");
        return store;
    }

    private static bool TextEquals(JsonElement field, string expected, StringComparison comparison) =>
        field.ValueKind == JsonValueKind.String && string.Equals(field.GetString(), expected, comparison);

    internal void RequireCurrent()
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        if (retired) throw new UnauthorizedAccessException("Library registration retired.");
        try
        {
            RequireService();
            if (!current()) throw new UnauthorizedAccessException("Library registration authority lost.");
            RequireService();
            if (!ReadPinned(registration, path).AsSpan().SequenceEqual(original))
                throw new UnauthorizedAccessException("Library registration changed.");
            if (!current()) throw new UnauthorizedAccessException("Library registration authority changed.");
            RequireService();
        }
        catch { retired = true; throw; }
    }

    // The store is taken only from the protected, bound registration.
    internal Guid ReadStore()
    {
        RequireCurrent();
        return store;
    }

    internal byte[] CopyRecoveryRegistration()
    {
        RequireCurrent();
        return original.ToArray();
    }

    // Existing root reader only, no auto-enrollment. Caller must retain this
    // registration and the exclusive profile for the entire root lifetime.
    internal CefLibraryProtectedRootLease OpenExistingRoot()
    {
        RequireCurrent();
        try
        {
            return CefLibraryProtectedRootLease.OpenInstalled(store, () => { RequireCurrent(); return true; });
        }
        catch { retired = true; throw; }
    }

    // Explicit internal enrollment only. The caller must independently prove
    // historical freshness and hold the shared broker gate throughout.
    // The installed registration and empty namespace are NOT such proof.
    internal CefLibraryEnrollmentResult EnrollExplicitly(Action requireUnprovisionedProfile,
        Action<Func<bool>> provision, Action requireEmptyProfile, Func<bool> freshAuthority)
    {
        ArgumentNullException.ThrowIfNull(requireUnprovisionedProfile);
        ArgumentNullException.ThrowIfNull(provision);
        ArgumentNullException.ThrowIfNull(requireEmptyProfile);
        ArgumentNullException.ThrowIfNull(freshAuthority);
        RequireCurrent();
        bool Fresh()
        {
            RequireCurrent();
            return freshAuthority();
        }
        void Preflight()
        {
            requireUnprovisionedProfile();
            CefLibraryProtectedRootLease.RequireUnusedInstalledRoot(store, Fresh);
            RequireCurrent();
        }
        try
        {
            return new CefLibraryInitializationTransaction().Run(Fresh, Preflight,
                current => CefLibraryEnrollmentApprovalLease.ClaimInstalled(store, original, current),
                approval => approval.RequireCurrent(), provision, requireEmptyProfile,
                current => CefLibraryProtectedRootLease.EnrollInstalled(store, current));
        }
        finally { retired = true; }
    }

    public void Dispose()
    {
        if (disposed) return;
        disposed = retired = true;
        registration.Dispose();
    }
}
