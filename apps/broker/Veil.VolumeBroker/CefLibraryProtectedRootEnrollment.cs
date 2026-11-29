// SPDX-License-Identifier: MPL-2.0
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace Veil.VolumeBroker;

// Explicit enrollment is separate from the existing-root reader. No
// installed caller may infer freshness from an absent file or anchor.
internal sealed partial class CefLibraryProtectedRootLease
{
    private delegate bool EnrollRootAnchor(Guid store, ReadOnlySpan<byte> root, ReadOnlySpan<byte> digest, Func<bool> fresh);
    private delegate CefLibraryAnchorState ReadRootAnchor(Guid store, ReadOnlySpan<byte> root);

    // Read-only refusal check before consuming approval or creating a
    // generation directory. The enrollment transaction rechecks later.
    internal static void RequireUnusedInstalledRoot(Guid store, Func<bool> fresh)
    {
        RequireServiceIdentity();
        if (store == Guid.Empty || !fresh())
            throw new UnauthorizedAccessException("Enrollment root authority unavailable.");
        string root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "VEIL", "library-roots", store.ToString("N"));
        using var storage = new EnrollmentStorage(root, store, fresh, RequireServiceIdentity, null, true,
            () => CefLibraryAnchorRegistryReader.EnrollmentAnchorExists(store),
            (id, blob, digest, check) => throw new InvalidOperationException("Read-only preflight."),
            CefLibraryAnchorRegistryReader.ReadStable);
        CefLibraryAnchorRegistryReader.RequireUnusedRecoveryJournal();
        if (!storage.Observe().Empty)
            throw new UnauthorizedAccessException("Existing library root or anchor requires recovery.");
        CefLibraryAnchorRegistryReader.RequireUnusedRecoveryJournal();
    }

    internal static CefLibraryEnrollmentResult EnrollInstalled(Guid store, Func<bool> fresh)
    {
        RequireServiceIdentity();
        string root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "VEIL", "library-roots", store.ToString("N"));
        // Hold the shared native mutex through root creation and both
        // registry publications. Nested anchor/journal writers acquire the
        // same recursive Windows mutex synchronously on this thread.
        try
        {
            using var writer = CefSystemBaselineWriterLock.AcquireLibraryAnchor();
            CefLibraryAnchorRegistryReader.RequireUnusedRecoveryJournal();
            return EnrollCore(root, store, fresh, RequireServiceIdentity, null, true,
                () => CefLibraryAnchorRegistryReader.EnrollmentAnchorExists(store),
                (id, blob, digest, check) => CefLibraryAnchorRegistryReader.EnrollNew(id, blob, digest, check) ==
                    CefLibraryAnchorRegistryReader.WriteResult.FlushedAndObserved && check() &&
                    CefLibraryAnchorRegistryReader.EnrollRecoveryJournal(id, blob, digest, check) ==
                    CefLibraryAnchorRegistryReader.WriteResult.FlushedAndObserved,
                CefLibraryAnchorRegistryReader.ReadStable);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or InvalidDataException or
            InvalidOperationException or Win32Exception or System.Security.SecurityException or CryptographicException)
        { return CefLibraryEnrollmentResult.RecoveryRequired; }
    }

#if VEIL_CEF_PROFILE_ACCESS_TEST
    internal static CefLibraryEnrollmentResult EnrollRootFixture(string root, Guid store,
        Guid fixture, SecurityIdentifier sid, Func<bool> fresh, bool withJournal = false,
        bool interruptJournalAfterCreate = false, bool interruptJournalAfterWrite = false)
    {
        void RequireFixture()
        {
            using var impersonated = WindowsIdentity.GetCurrent(true);
            using var identity = WindowsIdentity.GetCurrent();
            if (impersonated is not null || !sid.Equals(identity.User))
                throw new UnauthorizedAccessException("Enrollment fixture identity unavailable.");
        }
        if (withJournal)
        {
            RequireFixture();
            CefLibraryAnchorRegistryReader.RequireUnusedRecoveryJournalFixture(fixture, sid.Value);
        }
        return EnrollCore(root, store, fresh, RequireFixture, sid, false,
            () => CefLibraryAnchorRegistryReader.EnrollmentAnchorExistsFixture(fixture, sid.Value, store),
            (id, blob, digest, check) => CefLibraryAnchorRegistryReader.EnrollFixture(fixture, sid.Value, id, blob, digest, check) ==
                CefLibraryAnchorRegistryReader.WriteResult.FlushedAndObserved &&
                (!withJournal || (check() &&
                    CefLibraryAnchorRegistryReader.EnrollRecoveryJournalFixture(fixture, sid.Value, id, blob, digest, check,
                        interruptJournalAfterCreate, interruptJournalAfterWrite) ==
                    CefLibraryAnchorRegistryReader.WriteResult.FlushedAndObserved)),
            (id, blob) => CefLibraryAnchorRegistryReader.ReadFixture(fixture, sid.Value, id, blob));
    }
#endif

    private static CefLibraryEnrollmentResult EnrollCore(string root, Guid store, Func<bool> fresh,
        Action identity, SecurityIdentifier? sid, bool strictParent, Func<bool> anchorExists,
        EnrollRootAnchor enroll, ReadRootAnchor read)
    {
        ArgumentNullException.ThrowIfNull(fresh);
        if (!OperatingSystem.IsWindows() || RuntimeInformation.ProcessArchitecture != Architecture.X64 ||
            RuntimeInformation.OSArchitecture != Architecture.X64 || store == Guid.Empty ||
            !Path.IsPathFullyQualified(root) || root.StartsWith(@"\\", StringComparison.Ordinal) ||
            !string.Equals(root, Path.TrimEndingDirectorySeparator(Path.GetFullPath(root)), StringComparison.Ordinal) ||
            string.Equals(root, Path.GetPathRoot(root), StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException("Invalid enrollment root context.");
        identity();
        if (!fresh()) return CefLibraryEnrollmentResult.Refused;
        identity();
        try
        {
            using var storage = new EnrollmentStorage(root, store, fresh, identity, sid, strictParent, anchorExists, enroll, read);
            return new CefLibraryEnrollmentTransaction().Enroll(store, storage, fresh);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or InvalidDataException or
            InvalidOperationException or Win32Exception or System.Security.SecurityException or CryptographicException)
        { return CefLibraryEnrollmentResult.RecoveryRequired; }
    }

    private sealed class EnrollmentStorage : ICefLibraryEnrollmentStorage, IDisposable
    {
        private readonly string root, filePath;
        private readonly Guid store;
        private readonly Func<bool> fresh, anchorExists;
        private readonly Action identity;
        private readonly SecurityIdentifier? sid;
        private readonly EnrollRootAnchor enroll;
        private readonly ReadRootAnchor read;
        private readonly List<(string Path, SafeFileHandle Handle, bool Strict)> pins = [];
        private FileStream? retained;
        private bool disposed;

        internal EnrollmentStorage(string root, Guid store, Func<bool> fresh, Action identity,
            SecurityIdentifier? sid, bool strictParent, Func<bool> anchorExists, EnrollRootAnchor enroll, ReadRootAnchor read)
        {
            this.root = root;
            this.store = store;
            this.fresh = fresh;
            this.identity = identity;
            this.sid = sid;
            this.anchorExists = anchorExists;
            this.enroll = enroll;
            this.read = read;
            filePath = Path.Combine(root, "root.dpapi");
            var ancestors = new Stack<string>();
            for (string? path = root; path is not null && !string.Equals(path, Path.GetPathRoot(path), StringComparison.OrdinalIgnoreCase);
                path = Path.GetDirectoryName(path))
            {
                if (ancestors.Count >= 64) throw new UnauthorizedAccessException("Enrollment root depth exceeds bound.");
                ancestors.Push(path);
            }
            try
            {
                foreach (string path in ancestors)
                {
                    bool strict = path == root || (strictParent && path == Path.GetDirectoryName(root));
                    var handle = CreateFileW(path, strict ? 0x20080u : 0x80u, FileShare.ReadWrite, IntPtr.Zero,
                        FileMode.Open, 0x02000000 | 0x00200000, IntPtr.Zero);
                    pins.Add((path, handle, strict));
                    if (handle.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
                }
                RequireCurrent();
            }
            catch { Dispose(); throw; }
        }

        private void RequireCurrent()
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            identity();
            if (!fresh()) throw new UnauthorizedAccessException("Enrollment freshness authority lost.");
            identity();
            foreach (var (path, handle, strict) in pins)
            {
                RequireDirectory(handle, path);
                if (strict) RequireDescriptor(ReadDescriptor(handle), sid);
            }
            if (retained is not null)
            {
                Native.RequireCanonicalSingleLinkImage(retained.SafeFileHandle, filePath);
                RequireDescriptor(ReadDescriptor(retained.SafeFileHandle), sid);
            }
            if (!fresh()) throw new UnauthorizedAccessException("Enrollment authority changed.");
            identity();
        }

        public CefLibraryEnrollmentPresence Observe()
        {
            RequireCurrent();
            string[] names = Directory.EnumerateFileSystemEntries(root).Select(path => Path.GetFileName(path)!).Take(2).ToArray();
            if (names.Length > 1 || names.Any(name => name != "root.dpapi"))
                throw new InvalidDataException("Unexpected enrollment root namespace.");
            bool anchor = anchorExists();
            RequireCurrent();
            // Fresh authority must also recheck the retained exclusive
            // profile's empty generation namespace and legacy file absence.
            return new(names.Length == 1, anchor, false);
        }

        public byte[] CreateProtectedRoot(Guid id)
        {
            if (id != store || !Observe().Empty)
                throw new UnauthorizedAccessException("Existing enrollment evidence refused.");
            byte[] protectedRoot = ProtectNewRoot(store);
            try
            {
                RequireCurrent();
                return protectedRoot;
            }
            catch { CryptographicOperations.ZeroMemory(protectedRoot); throw; }
        }

        public void CreateRootNew(ReadOnlySpan<byte> protectedRoot)
        {
            if (retained is not null || !Observe().Empty || protectedRoot.Length is <= 0 or > MaximumBlobBytes)
                throw new UnauthorizedAccessException("Root creation refused.");
            string owner = sid?.Value ?? "BA";
            string extra = sid is null || sid.Value is SystemSid or AdminSid ? "" : "(A;;FA;;;" + sid.Value + ")";
            var security = new FileSecurity();
            security.SetSecurityDescriptorSddlForm("O:" + owner + "D:P(A;;FA;;;SY)(A;;FA;;;BA)" + extra,
                AccessControlSections.Owner | AccessControlSections.Access);
            RequireCurrent();
            // Every ancestor is retained; CREATE_NEW with final DACL and
            // no competing write/delete sharing. No path fallback.
            retained = new FileInfo(filePath).Create(FileMode.CreateNew, FileSystemRights.FullControl,
                FileShare.Read, 4096, FileOptions.None, security);
            RequireCurrent();
            retained.Write(protectedRoot);
            retained.Flush(flushToDisk: true);
            RequireCurrent();
        }

        public byte[] ReadOwnedRoot()
        {
            RequireCurrent();
            var file = retained ?? throw new InvalidOperationException("No retained enrollment root.");
            if (file.Length is <= 0 or > MaximumBlobBytes)
                throw new InvalidDataException("Invalid retained enrollment root size.");
            byte[] result = new byte[(int)file.Length];
            try
            {
                file.Position = 0;
                file.ReadExactly(result);
                if (file.ReadByte() != -1) throw new InvalidDataException("Unexpected enrollment root suffix.");
                RequireCurrent();
                return result;
            }
            catch { CryptographicOperations.ZeroMemory(result); throw; }
        }

        public bool EnrollAnchor(Guid id, ReadOnlySpan<byte> rootBytes, ReadOnlySpan<byte> digest, Func<bool> check)
        {
            RequireCurrent();
            return id == store && enroll(id, rootBytes, digest, check);
        }

        public CefLibraryAnchorState ReadAnchor(Guid id, ReadOnlySpan<byte> rootBytes)
        {
            RequireCurrent();
            if (id != store) throw new InvalidDataException("Enrollment store mismatch.");
            var result = read(id, rootBytes);
            RequireCurrent();
            return result;
        }

        public void Dispose()
        {
            if (disposed) return;
            disposed = true;
            try { retained?.Dispose(); }
            finally { for (int i = pins.Count - 1; i >= 0; i--) pins[i].Handle.Dispose(); }
        }
    }

    private static byte[] ProtectNewRoot(Guid store)
    {
        byte[] entropy = new byte[16 + "VEIL-CEF-ROOT-DPAPI-v1"u8.Length];
        if (!store.TryWriteBytes(entropy.AsSpan(0, 16))) throw new InvalidOperationException("Invalid store identity.");
        "VEIL-CEF-ROOT-DPAPI-v1"u8.CopyTo(entropy.AsSpan(16));
        byte[] plaintext = RandomNumberGenerator.GetBytes(CefLibraryGenerationChain.TagSize);
        GCHandle input = default, optional = default;
        DataBlob output = default;
        byte[]? result = null;
        try
        {
            input = GCHandle.Alloc(plaintext, GCHandleType.Pinned);
            optional = GCHandle.Alloc(entropy, GCHandleType.Pinned);
            var data = new DataBlob { Size = plaintext.Length, Data = input.AddrOfPinnedObject() };
            var context = new DataBlob { Size = entropy.Length, Data = optional.AddrOfPinnedObject() };
            if (!CryptProtectData(ref data, null, ref context, IntPtr.Zero, IntPtr.Zero, 1, out output))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Library DPAPI protection refused.");
            if (output.Data == IntPtr.Zero || output.Size is <= 0 or > MaximumBlobBytes)
                throw new InvalidDataException("Invalid protected root output.");
            result = new byte[output.Size];
            Marshal.Copy(output.Data, result, 0, result.Length);
            byte[] roundtrip = Unprotect(store, result);
            try
            {
                if (!CryptographicOperations.FixedTimeEquals(plaintext, roundtrip))
                    throw new CryptographicException("DPAPI root roundtrip mismatch.");
            }
            finally { CryptographicOperations.ZeroMemory(roundtrip); }
            return result;
        }
        catch { if (result is not null) CryptographicOperations.ZeroMemory(result); throw; }
        finally
        {
            if (output.Data != IntPtr.Zero) _ = LocalFree(output.Data);
            if (optional.IsAllocated) optional.Free();
            if (input.IsAllocated) input.Free();
            CryptographicOperations.ZeroMemory(plaintext);
            CryptographicOperations.ZeroMemory(entropy);
        }
    }

    [DllImport("crypt32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptProtectData(ref DataBlob data, string? description,
        ref DataBlob entropy, IntPtr reserved, IntPtr prompt, int flags, out DataBlob output);
}
