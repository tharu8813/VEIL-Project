// SPDX-License-Identifier: MPL-2.0
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Veil.VolumeBroker;

// Read-only, disconnected single-directory pin. Neither a path supplied
// by a client nor a backend status alone authorizes protected startup.
// A future coordinator must derive the expected path from independently
// registered authority, hold the complete ancestor/profile lifetime and
// verify the authenticated generation. No filesystem mutation here.
internal sealed class CefProtectedDirectoryLease : IDisposable
{
    private readonly string path;
    private readonly string volume;
    private readonly SafeFileHandle handle;
    private bool disposed;

    private CefProtectedDirectoryLease(string path, string volume, SafeFileHandle handle)
    {
        this.path = path;
        this.volume = volume;
        this.handle = handle;
    }

    internal static void RequireRegisteredProtection(string registeredVolume, BackendStatus status)
    {
        ArgumentNullException.ThrowIfNull(status);
        if (!IsVolumeGuid(registeredVolume) || !status.Attached || !status.Unlocked ||
            !status.FullyEncrypted || !status.ProtectionOn || !status.ProtectorPresent ||
            !string.Equals(status.VolumeGuid, registeredVolume, StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException("CEF registered volume protection unavailable.");
    }

    private static bool IsVolumeGuid(string? value) =>
        value is { Length: 49 } && value.StartsWith(@"\\?\Volume{", StringComparison.OrdinalIgnoreCase) &&
        value.EndsWith(@"}\", StringComparison.Ordinal) && Guid.TryParseExact(value[10..^1], "B", out var guid) &&
        guid != Guid.Empty;

    private static void RequireCanonicalPath(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        if (!Path.IsPathFullyQualified(path) || path.StartsWith(@"\\", StringComparison.Ordinal) ||
            !string.Equals(path, Path.TrimEndingDirectorySeparator(Path.GetFullPath(path)), StringComparison.Ordinal) ||
            string.Equals(path, Path.GetPathRoot(path), StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException("CEF directory path is not canonical and local.");
    }

    internal static CefProtectedDirectoryLease Open(string registeredPath, string registeredVolume,
        Func<BackendStatus> readStatus)
    {
        ArgumentNullException.ThrowIfNull(readStatus);
        RequireCanonicalPath(registeredPath);
        RequireRegisteredProtection(registeredVolume, readStatus());
        var handle = OpenDirectory(registeredPath);
        try
        {
            RequireDirectory(handle, registeredPath, registeredVolume);
            RequireRegisteredProtection(registeredVolume, readStatus());
            return new CefProtectedDirectoryLease(registeredPath, registeredVolume, handle);
        }
        catch { handle.Dispose(); throw; }
    }

    internal void RequireCurrent(Func<BackendStatus> readStatus)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        ArgumentNullException.ThrowIfNull(readStatus);
        RequireRegisteredProtection(volume, readStatus());
        RequireDirectory(handle, path, volume);
        using var current = OpenDirectory(path);
        RequireDirectory(current, path, volume);
        if (!CompareObjectHandles(handle, current))
        {
            // Separately opened file handles can refer to different file
            // objects for the same on-disk directory. Use volume/file ID.
            var original = Identity(handle);
            var observed = Identity(current);
            if (original.VolumeSerial != observed.VolumeSerial ||
                original.IndexHigh != observed.IndexHigh || original.IndexLow != observed.IndexLow)
                throw new UnauthorizedAccessException("CEF directory object changed.");
        }
        RequireRegisteredProtection(volume, readStatus());
    }

    // Actual requested access, under the synchronous user token scope.
    // No create, write or delete operations. Compare to the retained pin.
    internal void RequireUserAccess(bool writable)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        using var observed = OpenAccess(path, writable ? 0xA7u : 0xA0u);
        RequireDirectory(observed, path, volume);
        RequireSameIdentity(handle, observed);
    }

    // Check add-file and delete-child directory rights under the real user
    // token. This is an OPEN_EXISTING access probe, not a rename permit.
    internal void RequireLibraryDirectoryAccess()
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        using var observed = OpenAccess(path, 0xE3); // list/add file/traverse/delete child/read attributes
        RequireDirectory(observed, path, volume);
        RequireSameIdentity(handle, observed);
    }

    // Explicit provisioning only, under an already verified impersonation
    // token. The caller retains the profile and observes backend/approval
    // outside impersonation. No arbitrary name, inherited ACL only.
    internal CefProtectedDirectoryLease CreateLibraryGenerationChild()
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        using var impersonated = System.Security.Principal.WindowsIdentity.GetCurrent(true);
        if (impersonated is null)
            throw new UnauthorizedAccessException("Library directory creation requires user impersonation.");
        using var parent = OpenAccess(path, 0xA5); // list/add subdirectory/traverse/read attributes
        RequireDirectory(parent, path, volume);
        RequireSameIdentity(handle, parent);
        const string name = "library-generations";
        string childPath = Path.Combine(path, name);
        IntPtr characters = IntPtr.Zero, unicodePointer = IntPtr.Zero;
        bool retained = false;
        SafeFileHandle? child = null;
        try
        {
            parent.DangerousAddRef(ref retained);
            characters = Marshal.StringToHGlobalUni(name);
            ushort length = checked((ushort)(name.Length * 2));
            var unicode = new ProvisionUnicode
            {
                Length = length, MaximumLength = checked((ushort)(length + 2)), Buffer = characters
            };
            unicodePointer = Marshal.AllocHGlobal(Marshal.SizeOf<ProvisionUnicode>());
            Marshal.StructureToPtr(unicode, unicodePointer, false);
            var attributes = new ProvisionAttributes
            {
                Length = Marshal.SizeOf<ProvisionAttributes>(),
                RootDirectory = parent.DangerousGetHandle(),
                ObjectName = unicodePointer,
                Attributes = 0x1040 // OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE
            };
            // FILE_LIST_DIRECTORY | READ_ATTRIBUTES | SYNCHRONIZE.
            // Metadata-only opens do not necessarily participate in Windows
            // share-access accounting. Retain actual directory read access
            // so omitting FILE_SHARE_DELETE protects the created name.
            // FILE_CREATE, DIRECTORY_FILE, SYNCHRONOUS_IO_NONALERT,
            // OPEN_REPARSE_POINT; no delete sharing.
            int status = NtCreateLibraryDirectory(out child, 0x00100081, ref attributes,
                out var io, IntPtr.Zero, 0x10, 3, 2, 0x00200021, IntPtr.Zero, 0);
            if (status != 0 || child is null || child.IsInvalid || io.Information.ToUInt64() != 2)
                throw new UnauthorizedAccessException("Library generation directory was not newly created.");
            RequireDirectory(child, childPath, volume);
            var result = new CefProtectedDirectoryLease(childPath, volume, child);
            child = null;
            try { result.RequireLibraryDirectoryAccess(); return result; }
            catch { result.Dispose(); throw; }
        }
        finally
        {
            child?.Dispose();
            if (unicodePointer != IntPtr.Zero) Marshal.FreeHGlobal(unicodePointer);
            if (characters != IntPtr.Zero) Marshal.FreeHGlobal(characters);
            if (retained) parent.DangerousRelease();
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProvisionUnicode
    {
        public ushort Length, MaximumLength;
        public IntPtr Buffer;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProvisionAttributes
    {
        public int Length;
        public IntPtr RootDirectory, ObjectName;
        public uint Attributes;
        public IntPtr SecurityDescriptor, SecurityQualityOfService;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProvisionIoStatus
    {
        public IntPtr Status;
        public UIntPtr Information;
    }

    [DllImport("ntdll.dll", EntryPoint = "NtCreateFile", ExactSpelling = true)]
    private static extern int NtCreateLibraryDirectory(out SafeFileHandle file, uint access,
        ref ProvisionAttributes attributes, out ProvisionIoStatus status, IntPtr allocationSize,
        uint fileAttributes, uint share, uint disposition, uint options, IntPtr eaBuffer, uint eaLength);

    private static SafeFileHandle OpenAccess(string path, uint rights)
    {
        var result = CreateFileW(path, rights, FileShare.ReadWrite, IntPtr.Zero,
            FileMode.Open, 0x02000000 | 0x00200000, IntPtr.Zero);
        if (result.IsInvalid)
        {
            int error = Marshal.GetLastWin32Error();
            result.Dispose();
            throw new Win32Exception(error, "CEF user filesystem access refused.");
        }
        return result;
    }

    private static void RequireSameIdentity(SafeFileHandle retained, SafeFileHandle observed)
    {
        var original = Identity(retained);
        var current = Identity(observed);
        if (original.VolumeSerial != current.VolumeSerial ||
            original.IndexHigh != current.IndexHigh || original.IndexLow != current.IndexLow)
            throw new UnauthorizedAccessException("CEF user filesystem object changed.");
    }

    private static SafeFileHandle OpenDirectory(string path)
    {
        // FILE_READ_ATTRIBUTES, OPEN_EXISTING, BACKUP_SEMANTICS and
        // OPEN_REPARSE_POINT. Deny delete sharing while the pin is held.
        var result = CreateFileW(path, 0x80, FileShare.ReadWrite, IntPtr.Zero,
            FileMode.Open, 0x02000000 | 0x00200000, IntPtr.Zero);
        if (result.IsInvalid)
        {
            int error = Marshal.GetLastWin32Error();
            result.Dispose();
            throw new Win32Exception(error, "CEF directory open refused.");
        }
        return result;
    }

    private static FileIdentity Identity(SafeFileHandle handle)
    {
        if (!GetFileInformationByHandle(handle, out var info))
            throw new Win32Exception();
        return info;
    }

    private static void RequireDirectory(SafeFileHandle handle, string path, string volume)
    {
        var info = Identity(handle);
        if ((info.Attributes & (uint)FileAttributes.Directory) == 0 ||
            (info.Attributes & (uint)FileAttributes.ReparsePoint) != 0)
            throw new UnauthorizedAccessException("CEF directory is redirected or not a directory.");
        string dos = FinalPath(handle, 0); // VOLUME_NAME_DOS
        if (!string.Equals(dos, @"\\?\" + path, StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException("CEF directory resolves elsewhere.");
        string guid = FinalPath(handle, 1); // VOLUME_NAME_GUID
        string relative = path[Path.GetPathRoot(path)!.Length..];
        if (!string.Equals(guid, volume + relative, StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException("CEF directory is outside the registered volume.");
    }

    // File opens use the same no-follow, metadata-only, no-delete-sharing
    // flags as directory opens. A log may be written by its future owner,
    // but cannot be replaced through ordinary delete/rename while pinned.
    internal static RegularFilePin OpenRegularFile(string path, string volume, Func<BackendStatus> readStatus)
    {
        RequireCanonicalPath(path);
        RequireRegisteredProtection(volume, readStatus());
        var handle = OpenDirectory(path);
        try
        {
            RequireRegularFile(handle, path, volume);
            RequireRegisteredProtection(volume, readStatus());
            return new RegularFilePin(path, volume, handle);
        }
        catch { handle.Dispose(); throw; }
    }

    private static void RequireRegularFile(SafeFileHandle handle, string path, string volume)
    {
        var info = Identity(handle);
        if ((info.Attributes & ((uint)FileAttributes.Directory | (uint)FileAttributes.ReparsePoint)) != 0 ||
            info.Links != 1)
            throw new UnauthorizedAccessException("CEF file is redirected, linked or not regular.");
        string relative = path[Path.GetPathRoot(path)!.Length..];
        if (!string.Equals(FinalPath(handle, 0), @"\\?\" + path, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(FinalPath(handle, 1), volume + relative, StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException("CEF file resolves outside its expected location.");
    }

    internal sealed class RegularFilePin(string path, string volume, SafeFileHandle handle) : IDisposable
    {
        internal void RequireCurrent(Func<BackendStatus> readStatus)
        {
            RequireRegisteredProtection(volume, readStatus());
            RequireRegularFile(handle, path, volume);
            using var current = OpenDirectory(path);
            RequireRegularFile(current, path, volume);
            var original = Identity(handle);
            var observed = Identity(current);
            if (original.VolumeSerial != observed.VolumeSerial ||
                original.IndexHigh != observed.IndexHigh || original.IndexLow != observed.IndexLow)
                throw new UnauthorizedAccessException("CEF regular file identity changed.");
            RequireRegisteredProtection(volume, readStatus());
        }

        internal void RequireUserAccess()
        {
            // READ_DATA | WRITE_DATA | APPEND_DATA | READ_ATTRIBUTES
            using var observed = OpenAccess(path, 0x87);
            RequireRegularFile(observed, path, volume);
            RequireSameIdentity(handle, observed);
        }

        // Committed data requires read access; staging additionally requires
        // write and append. DELETE itself is intentionally not probed while
        // the no-delete-sharing identity pin is retained.
        internal void RequireLibraryDataAccess(bool staged)
        {
            using var observed = OpenAccess(path, staged ? 0x87u : 0x81u);
            RequireRegularFile(observed, path, volume);
            RequireSameIdentity(handle, observed);
        }

        // Read-only data handle, under the caller's verified user token.
        // No write/delete sharing, no link following, exact retained identity.
        internal FileStream OpenReadOnly()
        {
            var source = CreateFileW(path, 0x80000000, FileShare.Read, IntPtr.Zero,
                FileMode.Open, 0x00200000, IntPtr.Zero);
            if (source.IsInvalid)
            {
                int error = Marshal.GetLastWin32Error();
                source.Dispose();
                throw new Win32Exception(error, "Legacy state read refused.");
            }
            try
            {
                RequireRegularFile(source, path, volume);
                RequireSameIdentity(handle, source);
                return new FileStream(source, FileAccess.Read);
            }
            catch { source.Dispose(); throw; }
        }

        internal void RequireReadHandle(FileStream source)
        {
            RequireRegularFile(source.SafeFileHandle, path, volume);
            RequireSameIdentity(handle, source.SafeFileHandle);
        }

        public void Dispose() => handle.Dispose();
    }

    // Disconnected read-only generation snapshot. The caller still owns
    // registered ancestor/profile custody and broker serialization. The
    // pending stage is namespace evidence only; never open or read it.
    internal sealed class LibraryRecoverySnapshot : IDisposable
    {
        private readonly CefProtectedDirectoryLease directory;
        private readonly Func<BackendStatus> readStatus;
        private readonly Func<bool> current;
        private readonly string[] names;
        private readonly Dictionary<int, FileStream> committed = new();
        private FileStream? pendingFile;
        private int? pendingGeneration;
        private bool retired, disposed;

        private LibraryRecoverySnapshot(CefProtectedDirectoryLease directory,
            Func<BackendStatus> readStatus, Func<bool> current, string[] names)
        {
            this.directory = directory;
            this.readStatus = readStatus;
            this.current = current;
            this.names = names;
        }

        private static string[] ObserveNames(string root)
        {
            // Bound enumeration before allocating a full listing.
            var entries = Directory.EnumerateFileSystemEntries(root)
                .Take(CefLibraryGenerationCatalog.MaximumGenerations + 2)
                .Select(entry => Path.GetFileName(entry)!).ToArray();
            if (entries.Length > CefLibraryGenerationCatalog.MaximumGenerations + 1)
                throw new InvalidDataException("Library recovery namespace exceeds bound.");
            Array.Sort(entries, StringComparer.Ordinal);
            return entries;
        }

        internal static LibraryRecoverySnapshot Open(string root, string volume,
            Func<BackendStatus> readStatus, Func<bool> current, CefLibraryAnchorState anchor, bool retainPending = false)
        {
            ArgumentNullException.ThrowIfNull(anchor);
            ArgumentNullException.ThrowIfNull(current);
            if (!current()) throw new UnauthorizedAccessException("Library recovery authority unavailable.");
            RequireCanonicalPath(root);
            RequireRegisteredProtection(volume, readStatus());
            var handle = OpenAccess(root, 0xA1);
            CefProtectedDirectoryLease directory;
            try
            {
                RequireDirectory(handle, root, volume);
                directory = new CefProtectedDirectoryLease(root, volume, handle);
            }
            catch { handle.Dispose(); throw; }
            LibraryRecoverySnapshot? snapshot = null;
            try
            {
                string[] names = ObserveNames(root);
                var catalog = CefLibraryGenerationCatalog.Inspect(names, anchor.Generation,
                    allowEmpty: anchor.Generation == 0);
                snapshot = new(directory, readStatus, current, names);
                for (int generation = 1; generation <= catalog.Committed; generation++)
                {
                    snapshot.RequireDirectoryCurrent();
                    string filePath = Path.Combine(root, CefLibraryGenerationCatalog.Name(generation));
                    // Real data-read access, no write/delete sharing, no leaf
                    // reparse traversal. Retain each original handle.
                    var fileHandle = CreateFileW(filePath, 0x80000000, FileShare.Read, IntPtr.Zero,
                        FileMode.Open, 0x00200000, IntPtr.Zero);
                    try
                    {
                        if (fileHandle.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
                        RequireRegularFile(fileHandle, filePath, volume);
                        snapshot.committed.Add(generation, new FileStream(fileHandle, FileAccess.Read));
                    }
                    catch { fileHandle.Dispose(); throw; }
                }
                if (retainPending && catalog.Pending is int pending)
                {
                    snapshot.RequireDirectoryCurrent();
                    string filePath = Path.Combine(root, CefLibraryGenerationCatalog.Name(pending, true));
                    var fileHandle = CreateFileW(filePath, 0x80000000, FileShare.Read, IntPtr.Zero,
                        FileMode.Open, 0x00200000, IntPtr.Zero);
                    try
                    {
                        if (fileHandle.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
                        RequireRegularFile(fileHandle, filePath, volume);
                        snapshot.pendingFile = new FileStream(fileHandle, FileAccess.Read);
                        snapshot.pendingGeneration = pending;
                    }
                    catch { fileHandle.Dispose(); throw; }
                }
                snapshot.RequireAllCurrent();
                return snapshot;
            }
            catch
            {
                if (snapshot is not null) snapshot.Dispose();
                else directory.Dispose();
                throw;
            }
        }

        private void RequireDirectoryCurrent()
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            if (retired || !current())
                throw new UnauthorizedAccessException("Library recovery snapshot authority lost.");
            directory.RequireCurrent(readStatus);
            if (!current()) throw new UnauthorizedAccessException("Library recovery authority changed.");
        }

        private void RequireFileCurrent(int generation, FileStream file)
        {
            string filePath = Path.Combine(directory.path, CefLibraryGenerationCatalog.Name(generation));
            RequireRegularFile(file.SafeFileHandle, filePath, directory.volume);
            using var observed = OpenDirectory(filePath);
            RequireRegularFile(observed, filePath, directory.volume);
            RequireSameIdentity(file.SafeFileHandle, observed);
        }

        private void RequireAllCurrent()
        {
            RequireDirectoryCurrent();
            if (!names.SequenceEqual(ObserveNames(directory.path), StringComparer.Ordinal))
                throw new InvalidDataException("Library recovery namespace changed.");
            foreach (var (generation, file) in committed)
                RequireFileCurrent(generation, file);
            RequirePendingCurrent();
            RequireDirectoryCurrent();
        }

        private void RequirePendingCurrent()
        {
            if (pendingFile is null) return;
            string path = Path.Combine(directory.path, CefLibraryGenerationCatalog.Name(pendingGeneration!.Value, true));
            RequireRegularFile(pendingFile.SafeFileHandle, path, directory.volume);
            using var observed = OpenDirectory(path);
            RequireRegularFile(observed, path, directory.volume);
            RequireSameIdentity(pendingFile.SafeFileHandle, observed);
        }

        internal string[] ReadEvidenceNames()
        {
            try { RequireAllCurrent(); return names.ToArray(); }
            catch { retired = true; throw; }
        }

        internal byte[]? ReadEvidenceEntry(string name)
        {
            try
            {
                RequireAllCurrent();
                foreach (int generation in committed.Keys)
                    if (name == CefLibraryGenerationCatalog.Name(generation)) return ReadOwned(generation);
                if (pendingFile is null || name != CefLibraryGenerationCatalog.Name(pendingGeneration!.Value, true))
                    throw new InvalidDataException("Unretained evidence entry.");
                long length = pendingFile.Length;
                if (length < 0 || length > CefLibraryGenerationEnvelope.MaximumEncodedBytes)
                    throw new InvalidDataException("Invalid retained stage size.");
                byte[] bytes = new byte[(int)length];
                try
                {
                    pendingFile.Position = 0;
                    pendingFile.ReadExactly(bytes);
                    if (pendingFile.ReadByte() != -1) throw new InvalidDataException("Unexpected stage suffix.");
                    RequireAllCurrent();
                    return bytes;
                }
                catch { System.Security.Cryptography.CryptographicOperations.ZeroMemory(bytes); throw; }
            }
            catch { retired = true; throw; }
        }

        private byte[]? ReadOwned(int generation)
        {
            RequireDirectoryCurrent();
            if (!committed.TryGetValue(generation, out var file))
                throw new InvalidDataException("Unpinned library generation.");
            RequireFileCurrent(generation, file);
            long length = file.Length;
            if (length is <= 0 or > CefLibraryGenerationEnvelope.MaximumEncodedBytes)
                throw new InvalidDataException("Invalid retained generation size.");
            byte[] bytes = new byte[(int)length];
            try
            {
                file.Position = 0;
                file.ReadExactly(bytes);
                if (file.ReadByte() != -1) throw new InvalidDataException("Unexpected retained generation suffix.");
                RequireFileCurrent(generation, file);
                RequireDirectoryCurrent();
                return bytes;
            }
            catch { System.Security.Cryptography.CryptographicOperations.ZeroMemory(bytes); throw; }
        }

        // Run only under an independently verified impersonation token.
        // No backend/authority callback here, no writes and no handles escape.
        internal void RequireUserReadAccess()
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            if (retired) throw new UnauthorizedAccessException("Library recovery snapshot retired.");
            try
            {
                using var access = OpenAccess(directory.path, 0xA1); // list/traverse/read attributes
                RequireDirectory(access, directory.path, directory.volume);
                RequireSameIdentity(directory.handle, access);
                foreach (var (generation, file) in committed)
                {
                    string filePath = Path.Combine(directory.path, CefLibraryGenerationCatalog.Name(generation));
                    using var observed = OpenAccess(filePath, 0x81); // read data/attributes
                    RequireRegularFile(observed, filePath, directory.volume);
                    RequireSameIdentity(file.SafeFileHandle, observed);
                }
                if (pendingFile is not null)
                {
                    string path = Path.Combine(directory.path, CefLibraryGenerationCatalog.Name(pendingGeneration!.Value, true));
                    using var observed = OpenAccess(path, 0x81);
                    RequireRegularFile(observed, path, directory.volume);
                    RequireSameIdentity(pendingFile.SafeFileHandle, observed);
                }
            }
            catch { retired = true; throw; }
        }

        internal void RequireSnapshotCurrent()
        {
            try { RequireAllCurrent(); }
            catch { retired = true; throw; }
        }

        internal CefLibraryRecoveryObservation Inspect(CefLibraryKeyLease key, CefLibraryAnchorState anchor,
            ReadOnlySpan<byte> protectedRoot)
        {
            ArgumentNullException.ThrowIfNull(key);
            try
            {
                RequireAllCurrent();
                var result = key.InspectRecovery(anchor, protectedRoot, names, ReadOwned);
                RequireAllCurrent();
                return result;
            }
            catch
            {
                retired = true;
                key.Revoke();
                throw;
            }
        }

        public void Dispose()
        {
            if (disposed) return;
            disposed = retired = true;
            try { foreach (var file in committed.Values) file.Dispose(); }
            finally { try { pendingFile?.Dispose(); } finally { directory.Dispose(); } }
        }

        internal void RequireUserAppendAccess()
        {
            RequireUserReadAccess();
            try { directory.RequireLibraryDirectoryAccess(); }
            catch { retired = true; throw; }
        }
        // Test-only append adapter: keep the original authenticated prefix
        // pinned, while allowing exactly the one expected namespace change.
        // Neither this method nor the returned names authorize publication.
        internal string[] ObserveAppend(int baseGeneration, int phase)
        {
            try
            {
                RequireDirectoryCurrent();
                if (baseGeneration != committed.Count || phase is < 0 or > 2 ||
                    names.Length != committed.Count ||
                    (phase != 0 && baseGeneration >= CefLibraryGenerationCatalog.MaximumGenerations))
                    throw new InvalidDataException("Invalid retained append prefix.");
                var expected = names.ToList();
                if (phase != 0)
                    expected.Add(CefLibraryGenerationCatalog.Name(baseGeneration + 1, staged: phase == 1));
                expected.Sort(StringComparer.Ordinal);
                var observed = ObserveNames(directory.path);
                if (!expected.SequenceEqual(observed, StringComparer.Ordinal))
                    throw new InvalidDataException("Retained append namespace changed.");
                foreach (var (generation, file) in committed)
                    RequireFileCurrent(generation, file);
                RequireDirectoryCurrent();
                return observed;
            }
            catch { retired = true; throw; }
        }

        internal byte[]? ReadAppendPrefix(int generation)
        {
            try { return ReadOwned(generation); }
            catch { retired = true; throw; }
        }

    }

    // One-shot stage. Create and rename relative to a retained
    // directory access handle; write, flush and read back the same file.
    // Product callers must retain verified user authority and ancestor custody.
    internal sealed class LibraryStage : IDisposable
    {
        private readonly CefProtectedDirectoryLease directory;
        private readonly SafeFileHandle source, directoryAccess;
        private readonly Func<BackendStatus> readStatus;
        private readonly Func<bool> current;
        private readonly int generation;
        private readonly SafeAccessTokenHandle? userAccess;
        private bool attempted, published, retired, disposed;

        private LibraryStage(CefProtectedDirectoryLease directory, SafeFileHandle directoryAccess, SafeFileHandle source,
            Func<BackendStatus> readStatus, Func<bool> current, int generation, SafeAccessTokenHandle? userAccess)
        {
            this.directory = directory;
            this.source = source;
            this.directoryAccess = directoryAccess;
            this.readStatus = readStatus;
            this.current = current;
            this.generation = generation;
            this.userAccess = userAccess;
        }

        private string ExpectedPath => Path.Combine(directory.path,
            CefLibraryGenerationCatalog.Name(generation, staged: !published));

        private void RequireCurrent()
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            if (retired || !current()) throw new UnauthorizedAccessException("Stage authority lost.");
            directory.RequireCurrent(readStatus);
            RequireDirectory(directoryAccess, directory.path, directory.volume);
            RequireSameIdentity(directory.handle, directoryAccess);
            RequireRegularFile(source, ExpectedPath, directory.volume);
            if (!current()) throw new UnauthorizedAccessException("Stage authority changed.");
        }

        internal static LibraryStage Create(string root, string volume,
            Func<BackendStatus> readStatus, Func<bool> current, int generation, ReadOnlySpan<byte> encoded,
            SafeAccessTokenHandle? userAccess = null)
        {
            if (!OperatingSystem.IsWindows() || RuntimeInformation.ProcessArchitecture != Architecture.X64 || !current() ||
                encoded.Length is <= 0 or > CefLibraryGenerationEnvelope.MaximumEncodedBytes)
                throw new UnauthorizedAccessException("Stage creation unavailable.");
            string name = CefLibraryGenerationCatalog.Name(generation, staged: true);
            var directory = Open(root, volume, readStatus);
            SafeFileHandle? source = null, directoryAccess = null;
            try
            {
                directoryAccess = UnderUser(userAccess, () => OpenAccess(root, 0xA3)); // list/add file/traverse/read attributes
                directory.RequireCurrent(readStatus);
                RequireDirectory(directoryAccess, root, volume);
                RequireSameIdentity(directory.handle, directoryAccess);
                if (!current()) throw new UnauthorizedAccessException("Stage creation authority lost.");
                source = UnderUser(userAccess, () => CreateRelativeStage(directoryAccess, name));
                var stage = new LibraryStage(directory, directoryAccess, source, readStatus, current, generation, userAccess);
                stage.RequireCurrent();
                RandomAccess.Write(source, encoded, 0);
                RandomAccess.FlushToDisk(source);
                stage.RequireCurrent();
                return stage;
            }
            catch
            {
                try { source?.Dispose(); }
                finally { try { directoryAccess?.Dispose(); } finally { directory.Dispose(); } }
                throw; // preserve any created stage; never delete or retry
            }
        }

        private static T UnderUser<T>(SafeAccessTokenHandle? access, Func<T> operation)
        {
#if VEIL_CEF_PROFILE_ACCESS_TEST
            if (access is null) return operation(); // standalone fixture only
#endif
            if (access is null) throw new UnauthorizedAccessException("Stage user token required.");
            if (access.IsClosed || access.IsInvalid) throw new UnauthorizedAccessException("Stage user token unavailable.");
            return System.Security.Principal.WindowsIdentity.RunImpersonated(access, operation);
        }

        // Native FILE_CREATE only. The name is derived from the canonical
        // catalog, never an arbitrary path. No absolute-path fallback.
        private static SafeFileHandle CreateRelativeStage(SafeFileHandle root, string name)
        {
            IntPtr characters = IntPtr.Zero, unicodePointer = IntPtr.Zero;
            bool retained = false;
            try
            {
                root.DangerousAddRef(ref retained);
                characters = Marshal.StringToHGlobalUni(name);
                ushort length = checked((ushort)(name.Length * 2));
                var unicode = new RelativeUnicodeString
                {
                    Length = length, MaximumLength = checked((ushort)(length + 2)), Buffer = characters
                };
                unicodePointer = Marshal.AllocHGlobal(Marshal.SizeOf<RelativeUnicodeString>());
                Marshal.StructureToPtr(unicode, unicodePointer, false);
                var attributes = new RelativeObjectAttributes
                {
                    Length = Marshal.SizeOf<RelativeObjectAttributes>(),
                    RootDirectory = root.DangerousGetHandle(),
                    ObjectName = unicodePointer,
                    Attributes = 0x1040 // OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE
                };
                // GENERIC_READ/WRITE | DELETE | SYNCHRONIZE; FILE_CREATE,
                // FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT |
                // FILE_OPEN_REPARSE_POINT. No sharing, no delete-on-close.
                int status = NtCreateFile(out var file, 0xC0110000, ref attributes,
                    out var io, IntPtr.Zero, 0x80, 0, 2, 0x00200060, IntPtr.Zero, 0);
                if (status != 0 || file is null || file.IsInvalid || io.Information.ToUInt64() != 2)
                {
                    file?.Dispose();
                    if (status != 0)
                        throw new Win32Exception(unchecked((int)RtlNtStatusToDosError(status)), "Relative stage creation refused.");
                    throw new UnauthorizedAccessException("Relative stage was not newly created.");
                }
                return file;
            }
            finally
            {
                if (unicodePointer != IntPtr.Zero) Marshal.FreeHGlobal(unicodePointer);
                if (characters != IntPtr.Zero) Marshal.FreeHGlobal(characters);
                if (retained) root.DangerousRelease();
            }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct RelativeUnicodeString
        {
            public ushort Length, MaximumLength;
            public IntPtr Buffer;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct RelativeObjectAttributes
        {
            public int Length;
            public IntPtr RootDirectory, ObjectName;
            public uint Attributes;
            public IntPtr SecurityDescriptor, SecurityQualityOfService;
        }

        [DllImport("ntdll.dll", ExactSpelling = true)]
        private static extern int NtCreateFile(out SafeFileHandle file, uint access,
            ref RelativeObjectAttributes attributes, out IoStatusBlock status, IntPtr allocationSize,
            uint fileAttributes, uint share, uint disposition, uint options, IntPtr eaBuffer, uint eaLength);

        internal void Publish()
        {
            if (attempted) throw new InvalidOperationException("Stage publication already attempted.");
            attempted = true;
            try
            {
                RequireCurrent();
                byte[] name = Encoding.Unicode.GetBytes(CefLibraryGenerationCatalog.Name(generation));
                byte[] buffer = new byte[24 + name.Length]; // ReplaceIfExists=false
                System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(buffer.AsSpan(16, 4), name.Length);
                name.CopyTo(buffer, 20);
                int status;
                bool retained = false;
                try
                {
                    directoryAccess.DangerousAddRef(ref retained);
                    System.Buffers.Binary.BinaryPrimitives.WriteInt64LittleEndian(buffer.AsSpan(8, 8),
                        directoryAccess.DangerousGetHandle().ToInt64());
                    status = UnderUser(userAccess, () => NtSetInformationFile(source, out _, buffer, (uint)buffer.Length, 10));
                }
                finally { if (retained) directoryAccess.DangerousRelease(); }
                if (status != 0)
                    throw new Win32Exception(unchecked((int)RtlNtStatusToDosError(status)), "Stage publication refused.");
                published = true;
                RequireCurrent();
                RandomAccess.FlushToDisk(source);
                RequireCurrent();
            }
            catch { retired = true; throw; }
        }

        internal byte[] ReadPublished(int expectedGeneration)
        {
            byte[]? bytes = null;
            try
            {
                if (!published || expectedGeneration != generation)
                    throw new InvalidDataException("Unexpected retained publication generation.");
                RequireCurrent();
                long size = RandomAccess.GetLength(source);
                if (size is <= 0 or > CefLibraryGenerationEnvelope.MaximumEncodedBytes)
                    throw new InvalidDataException("Invalid retained publication size.");
                bytes = new byte[(int)size];
                int offset = 0;
                while (offset < bytes.Length)
                {
                    int count = RandomAccess.Read(source, bytes.AsSpan(offset), offset);
                    if (count == 0) throw new EndOfStreamException("Short retained publication.");
                    offset += count;
                }
                if (RandomAccess.GetLength(source) != size)
                    throw new InvalidDataException("Retained publication size changed.");
                RequireCurrent();
                return bytes;
            }
            catch
            {
                retired = true;
                if (bytes is not null) System.Security.Cryptography.CryptographicOperations.ZeroMemory(bytes);
                throw;
            }
        }

        public void Dispose()
        {
            if (disposed) return;
            disposed = retired = true;
            try { source.Dispose(); }
            finally { try { directoryAccess.Dispose(); } finally { directory.Dispose(); } }
        }
    }

#if VEIL_CEF_PROFILE_ACCESS_TEST
    // Synthetic Windows handle experiment only. Not compiled in the broker.
    // This is a first-publication primitive, never a replace-existing API.
    // Retain a data-access directory handle and a DELETE-capable source
    // handle; deny concurrent write/delete opens. Rename by source handle
    // with a simple name in its own directory. No path-based rename fallback.
    internal static bool TryPublishNewLibraryFixture(string engineRoot, string volume,
        Func<BackendStatus> readStatus, Func<bool> current)
    {
        if (!Environment.Is64BitProcess || !current()) return false;
        using var directory = Open(engineRoot, volume, readStatus);
        using var directoryAccess = OpenAccess(engineRoot, 0xA1); // list/traverse/read attributes
        RequireDirectory(directoryAccess, engineRoot, volume);
        RequireSameIdentity(directory.handle, directoryAccess);
        string stagedPath = Path.Combine(engineRoot, "library-state.stage");
        // DELETE | SYNCHRONIZE | READ_ATTRIBUTES | READ_DATA.
        using var source = CreateFileW(stagedPath, 0x00110081, FileShare.Read, IntPtr.Zero,
            FileMode.Open, 0x00200000, IntPtr.Zero);
        if (source.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
        RequireRegularFile(source, stagedPath, volume);
        directory.RequireCurrent(readStatus);
        RequireSameIdentity(directory.handle, directoryAccess);
        RequireRegisteredProtection(volume, readStatus());
        if (!current()) return false;
        RequireRegularFile(source, stagedPath, volume);

        // Native FILE_RENAME_INFORMATION x64: ReplaceIfExists=false,
        // RootDirectory=NULL (same-directory simple name), length at 16,
        // UTF-16 name at 20. No overwrite, stream name, or caller input.
        byte[] name = Encoding.Unicode.GetBytes("library-state.json");
        byte[] buffer = new byte[24 + name.Length];
        System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(buffer.AsSpan(16, 4), name.Length);
        name.CopyTo(buffer, 20);
        int status = NtSetInformationFile(source, out _, buffer, (uint)buffer.Length, 10);
        if (status == 0) return true; // irreversible native success
        if (unchecked((uint)status) == 0xC0000035u) return false; // STATUS_OBJECT_NAME_COLLISION
        throw new Win32Exception(unchecked((int)RtlNtStatusToDosError(status)), "Synthetic CEF rename refused.");
    }

    // Disposable generation experiment. The directory and minimum are fixture
    // inputs, NOT a product registration or authenticated rollback anchor.
    // Unlike legacy overwrite, a competing final name is never replaced.
    internal static bool ProbeLibraryGenerationFixture(string generationRoot, string volume,
        Func<BackendStatus> readStatus, Func<bool> current, int minimumCommitted)
    {
        if (!Environment.Is64BitProcess || !current()) return false;
        using var directory = Open(generationRoot, volume, readStatus);
        var snapshot = CefLibraryGenerationCatalog.Inspect(
            Directory.EnumerateFileSystemEntries(generationRoot).Select(path => Path.GetFileName(path)!),
            minimumCommitted, allowEmpty: minimumCommitted == 0);
        if (snapshot.Pending is not int generation) return false;
        string stagedPath = Path.Combine(generationRoot, CefLibraryGenerationCatalog.Name(generation, staged: true));
        using var source = CreateFileW(stagedPath, 0x00110081, FileShare.Read, IntPtr.Zero,
            FileMode.Open, 0x00200000, IntPtr.Zero);
        if (source.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
        RequireRegularFile(source, stagedPath, volume);
        directory.RequireCurrent(readStatus);
        RequireRegisteredProtection(volume, readStatus());
        if (!current()) return false;
        RequireRegularFile(source, stagedPath, volume);
        byte[] name = Encoding.Unicode.GetBytes(CefLibraryGenerationCatalog.Name(generation));
        byte[] buffer = new byte[24 + name.Length]; // ReplaceIfExists remains zero
        System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(buffer.AsSpan(16, 4), name.Length);
        name.CopyTo(buffer, 20);
        int status = NtSetInformationFile(source, out _, buffer, (uint)buffer.Length, 10);
        if (status == 0) return true;
        if (unchecked((uint)status) == 0xC0000035u) return false;
        throw new Win32Exception(unchecked((int)RtlNtStatusToDosError(status)), "Synthetic generation publication refused.");
    }

    // Disposable fixture only: compare legacy replacement with a retained
    // destination pin and after its release. The second case intentionally
    // has an identity-to-rename gap, and MUST NOT become a product writer.
    internal static bool ProbeLibraryReplacementFixture(string engineRoot, string volume,
        Func<BackendStatus> readStatus, Func<bool> current, bool retainDestination)
    {
        if (!Environment.Is64BitProcess || !current()) return false;
        using var directory = Open(engineRoot, volume, readStatus);
        using var directoryAccess = OpenAccess(engineRoot, 0xA1);
        RequireDirectory(directoryAccess, engineRoot, volume);
        RequireSameIdentity(directory.handle, directoryAccess);
        string stagedPath = Path.Combine(engineRoot, "library-state.stage");
        string destinationPath = Path.Combine(engineRoot, "library-state.json");
        using var source = CreateFileW(stagedPath, 0x00110081, FileShare.Read, IntPtr.Zero,
            FileMode.Open, 0x00200000, IntPtr.Zero);
        if (source.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
        RequireRegularFile(source, stagedPath, volume);
        // Actual data-access handle: unlike a metadata-only handle, it
        // denies delete sharing for the destination while retained.
        using var target = OpenAccess(destinationPath, 0x81);
        RequireRegularFile(target, destinationPath, volume);
        directory.RequireCurrent(readStatus);
        RequireSameIdentity(directory.handle, directoryAccess);
        RequireRegisteredProtection(volume, readStatus());
        if (!current()) return false;
        RequireRegularFile(source, stagedPath, volume);
        RequireRegularFile(target, destinationPath, volume);

        // ONLY the controlled fixture may release this pin before rename.
        // No production fallback, retry, or POSIX sharing override.
        if (!retainDestination) target.Dispose();
        byte[] name = Encoding.Unicode.GetBytes("library-state.json");
        byte[] buffer = new byte[24 + name.Length];
        buffer[0] = 1; // legacy FILE_RENAME_INFORMATION ReplaceIfExists
        System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(buffer.AsSpan(16, 4), name.Length);
        name.CopyTo(buffer, 20);
        int status = NtSetInformationFile(source, out _, buffer, (uint)buffer.Length, 10);
        if (status == 0) return true;
        int error = unchecked((int)RtlNtStatusToDosError(status));
        if (error is 5 or 32 or 33) return false; // access/sharing/lock violation
        throw new Win32Exception(error, "Synthetic CEF legacy replacement refused.");
    }

#endif

    [StructLayout(LayoutKind.Sequential)]
    private struct IoStatusBlock
    {
        public IntPtr Status;
        public UIntPtr Information;
    }

    [DllImport("ntdll.dll", ExactSpelling = true)]
    private static extern int NtSetInformationFile(SafeFileHandle file, out IoStatusBlock status,
        byte[] information, uint length, int informationClass);

    [DllImport("ntdll.dll", ExactSpelling = true)]
    private static extern uint RtlNtStatusToDosError(int status);

    // Acquire the same existing profile.lock used by the desktop. This
    // is a broker-owned exclusive open, not proof of another process's
    // lock and not a claim that all filesystem writers honor the lock.
    // Never create, truncate, write, or take over a busy lock file.
    internal static ExclusiveProfileLock OpenExclusiveProfileLock(string productRoot,
        string volume, Func<BackendStatus> readStatus)
    {
        ArgumentNullException.ThrowIfNull(readStatus);
        RequireCanonicalPath(productRoot);
        string path = Path.Combine(productRoot, "profile.lock");
        RequireRegisteredProtection(volume, readStatus());
        // GENERIC_READ | GENERIC_WRITE, no sharing, OPEN_EXISTING,
        // OPEN_REPARSE_POINT. No handle inheritance or backup access.
        var handle = CreateFileW(path, 0xC0000000, FileShare.None, IntPtr.Zero,
            FileMode.Open, 0x00200000, IntPtr.Zero);
        if (handle.IsInvalid)
        {
            int error = Marshal.GetLastWin32Error();
            handle.Dispose();
            throw new Win32Exception(error, "CEF exclusive profile lock unavailable.");
        }
        try
        {
            RequireRegularFile(handle, path, volume);
            RequireRegisteredProtection(volume, readStatus());
            return new ExclusiveProfileLock(path, volume, handle);
        }
        catch { handle.Dispose(); throw; }
    }

    internal sealed class ExclusiveProfileLock : IDisposable
    {
        private readonly string path;
        private readonly string volume;
        private readonly SafeFileHandle handle;

        internal ExclusiveProfileLock(string path, string volume, SafeFileHandle handle)
        {
            this.path = path;
            this.volume = volume;
            this.handle = handle;
        }

        // Keep the original exclusive handle; never release and reopen it
        // to demonstrate exclusivity. The profile owns the ancestor pins.
        internal void RequireCurrent(Func<BackendStatus> readStatus)
        {
            if (handle.IsClosed || handle.IsInvalid)
                throw new UnauthorizedAccessException("CEF profile lock was lost.");
            RequireRegisteredProtection(volume, readStatus());
            RequireRegularFile(handle, path, volume);
            RequireRegisteredProtection(volume, readStatus());
        }

        public void Dispose() => handle.Dispose();
    }

    private static string FinalPath(SafeFileHandle handle, uint flags)
    {
        var buffer = new StringBuilder(32768);
        uint length = GetFinalPathNameByHandleW(handle, buffer, (uint)buffer.Capacity, flags);
        if (length == 0 || length >= buffer.Capacity)
            throw new Win32Exception(Marshal.GetLastWin32Error(), "CEF directory resolution failed.");
        return buffer.ToString();
    }

    public void Dispose()
    {
        if (disposed) return;
        disposed = true;
        handle.Dispose();
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FileIdentity
    {
        public uint Attributes;
        public System.Runtime.InteropServices.ComTypes.FILETIME Created, Accessed, Written;
        public uint VolumeSerial, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string name, uint access, FileShare share,
        IntPtr security, FileMode mode, uint flags, IntPtr template);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandleW(SafeFileHandle file, StringBuilder path, uint size, uint flags);
    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandle(SafeFileHandle handle, out FileIdentity identity);
    [DllImport("kernelbase.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CompareObjectHandles(SafeFileHandle first, SafeFileHandle second);
}
