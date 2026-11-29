// SPDX-License-Identifier: MPL-2.0
// Explicit fresh installer preparation only. Never enroll a root or anchor.
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace Veil.Install
{
    public static class LibraryPreparation
    {
        private const string RegistryDescriptor = "O:BAG:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)";
        private const string DirectoryDescriptor = "O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)";
        private const string Container = "VEIL.CefLibraryAnchors";
        private const string JournalContainer = "VEIL.CefLibraryRecoveryJournals";
        private const string ClaimContainer = "VEIL.CefLibraryRecoveryClaims";
        private const string TrustContainer = "VEIL.CefLibraryRecoveryTrust";
        private const int Read64 = 0x20119, Full64 = 0xf013f, OpenLink = 8;

        private static void WithDescriptor(string sddl, Action<IntPtr> action)
        {
            var raw = new RawSecurityDescriptor(sddl);
            var bytes = new byte[raw.BinaryLength];
            raw.GetBinaryForm(bytes, 0);
            IntPtr pointer = Marshal.AllocHGlobal(bytes.Length);
            try { Marshal.Copy(bytes, 0, pointer, bytes.Length); action(pointer); }
            finally { Marshal.FreeHGlobal(pointer); }
        }

        public static void ValidateDescriptor(byte[] bytes, bool registry)
        {
            var expected = new RawSecurityDescriptor(registry ? RegistryDescriptor : DirectoryDescriptor);
            var observed = new RawSecurityDescriptor(bytes, 0);
            var sections = AccessControlSections.Owner | AccessControlSections.Access;
            if (!String.Equals(expected.GetSddlForm(sections), observed.GetSddlForm(sections), StringComparison.Ordinal))
                throw new InvalidOperationException("Unexpected library preparation ACL.");
        }

        private static RegistryKey OpenSoftware(RegistryKey machine, int rights)
        {
            SafeRegistryHandle handle;
            int error = RegOpenKeyEx(machine.Handle, "SOFTWARE", OpenLink, rights, out handle);
            if (error != 0) { if (handle != null) handle.Dispose(); throw new Win32Exception(error); }
            try { return RegistryKey.FromHandle(handle, RegistryView.Registry64); }
            catch { handle.Dispose(); throw; }
        }

        private static void Ordinary(RegistryKey key)
        {
            foreach (string name in key.GetValueNames())
                if (String.Equals(name, "SymbolicLinkValue", StringComparison.OrdinalIgnoreCase))
                    throw new InvalidOperationException("Library registry link refused.");
        }

        // Only ERROR_FILE_NOT_FOUND means absent. Access denied, links,
        // malformed or unreadable state must never be treated as absence.
        public static bool AnchorContainerExists()
        {
            if (!Environment.Is64BitProcess) throw new PlatformNotSupportedException("Native x64 installer required.");
            using (var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
            using (var software = OpenSoftware(machine, Read64))
            {
                Ordinary(software);
                SafeRegistryHandle handle;
                int error = RegOpenKeyEx(software.Handle, Container, OpenLink, Read64, out handle);
                if (handle != null) handle.Dispose();
                if (error == 2) return false;
                if (error != 0) throw new Win32Exception(error);
                return true;
            }
        }

        public static void RequireEmptyAnchorContainer()
        {
            using (var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
            using (var software = OpenSoftware(machine, Read64))
            {
                Ordinary(software);
                SafeRegistryHandle handle;
                int error = RegOpenKeyEx(software.Handle, Container, OpenLink, Read64, out handle);
                if (error != 0)
                {
                    if (handle != null) handle.Dispose();
                    throw new Win32Exception(error);
                }
                using (handle)
                using (var key = RegistryKey.FromHandle(handle, RegistryView.Registry64))
                {
                    Ordinary(key);
                    ValidateDescriptor(key.GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access)
                        .GetSecurityDescriptorBinaryForm(), true);
                    if (key.SubKeyCount != 0 || key.ValueCount != 0)
                        throw new InvalidOperationException("Existing anchor evidence prevents approval issuance.");
                }
            }
        }

        public static void CreateAnchorContainer()
        {
            if (AnchorContainerExists()) throw new InvalidOperationException("Existing anchor container refused.");
            using (var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
            using (var software = OpenSoftware(machine, Read64 | 4))
            {
                Ordinary(software);
                WithDescriptor(RegistryDescriptor, pointer =>
                {
                    var attributes = new SecurityAttributes { Length = Marshal.SizeOf(typeof(SecurityAttributes)), Descriptor = pointer };
                    SafeRegistryHandle handle;
                    int disposition;
                    int error = RegCreateKeyEx(software.Handle, Container, 0, null, 0, Full64, ref attributes, out handle, out disposition);
                    if (error != 0 || disposition != 1)
                    {
                        if (handle != null) handle.Dispose();
                        if (error != 0) throw new Win32Exception(error);
                        throw new InvalidOperationException("Existing anchor container refused.");
                    }
                    using (handle)
                    using (var key = RegistryKey.FromHandle(handle, RegistryView.Registry64))
                    {
                        Ordinary(key);
                        ValidateDescriptor(key.GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access)
                            .GetSecurityDescriptorBinaryForm(), true);
                        if (key.SubKeyCount != 0 || key.ValueCount != 0)
                            throw new InvalidOperationException("New anchor container is not empty.");
                        error = RegFlushKey(key.Handle);
                        if (error != 0) throw new Win32Exception(error);
                    }
                });
            }
        }

        public static bool JournalContainerExists()
        {
            if (!Environment.Is64BitProcess) throw new PlatformNotSupportedException("Native x64 installer required.");
            using (var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
            using (var software = OpenSoftware(machine, Read64))
            {
                Ordinary(software);
                SafeRegistryHandle handle;
                int error = RegOpenKeyEx(software.Handle, JournalContainer, OpenLink, Read64, out handle);
                if (handle != null) handle.Dispose();
                if (error == 2) return false;
                if (error != 0) throw new Win32Exception(error);
                return true;
            }
        }

        public static void RequireEmptyJournalContainer()
        {
            using (var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
            using (var software = OpenSoftware(machine, Read64))
            {
                Ordinary(software);
                SafeRegistryHandle handle;
                int error = RegOpenKeyEx(software.Handle, JournalContainer, OpenLink, Read64, out handle);
                if (error != 0)
                {
                    if (handle != null) handle.Dispose();
                    throw new Win32Exception(error);
                }
                using (handle)
                using (var key = RegistryKey.FromHandle(handle, RegistryView.Registry64))
                {
                    Ordinary(key);
                    ValidateDescriptor(key.GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access)
                        .GetSecurityDescriptorBinaryForm(), true);
                    if (key.SubKeyCount != 0 || key.ValueCount != 0)
                        throw new InvalidOperationException("Existing journal evidence prevents approval issuance.");
                }
            }
        }

        public static void CreateJournalContainer()
        {
            if (JournalContainerExists()) throw new InvalidOperationException("Existing journal container refused.");
            using (var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
            using (var software = OpenSoftware(machine, Read64 | 4))
            {
                Ordinary(software);
                WithDescriptor(RegistryDescriptor, pointer =>
                {
                    var attributes = new SecurityAttributes { Length = Marshal.SizeOf(typeof(SecurityAttributes)), Descriptor = pointer };
                    SafeRegistryHandle handle;
                    int disposition;
                    int error = RegCreateKeyEx(software.Handle, JournalContainer, 0, null, 0, Full64, ref attributes, out handle, out disposition);
                    if (error != 0 || disposition != 1)
                    {
                        if (handle != null) handle.Dispose();
                        if (error != 0) throw new Win32Exception(error);
                        throw new InvalidOperationException("Existing journal container refused.");
                    }
                    using (handle)
                    using (var key = RegistryKey.FromHandle(handle, RegistryView.Registry64))
                    {
                        Ordinary(key);
                        ValidateDescriptor(key.GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access)
                            .GetSecurityDescriptorBinaryForm(), true);
                        if (key.SubKeyCount != 0 || key.ValueCount != 0)
                            throw new InvalidOperationException("New journal container is not empty.");
                        error = RegFlushKey(key.Handle);
                        if (error != 0) throw new Win32Exception(error);
                    }
                });
            }
        }

        public static bool ClaimContainerExists()
        {
            if (!Environment.Is64BitProcess) throw new PlatformNotSupportedException("Native x64 installer required.");
            using (var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
            using (var software = OpenSoftware(machine, Read64))
            {
                Ordinary(software);
                SafeRegistryHandle handle;
                int error = RegOpenKeyEx(software.Handle, ClaimContainer, OpenLink, Read64, out handle);
                if (handle != null) handle.Dispose();
                if (error == 2) return false;
                if (error != 0) throw new Win32Exception(error);
                return true;
            }
        }

        public static void RequireEmptyClaimContainer()
        {
            using (var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
            using (var software = OpenSoftware(machine, Read64))
            {
                Ordinary(software);
                SafeRegistryHandle handle;
                int error = RegOpenKeyEx(software.Handle, ClaimContainer, OpenLink, Read64, out handle);
                if (error != 0)
                {
                    if (handle != null) handle.Dispose();
                    throw new Win32Exception(error);
                }
                using (handle)
                using (var key = RegistryKey.FromHandle(handle, RegistryView.Registry64))
                {
                    Ordinary(key);
                    ValidateDescriptor(key.GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access)
                        .GetSecurityDescriptorBinaryForm(), true);
                    if (key.SubKeyCount != 0 || key.ValueCount != 0)
                        throw new InvalidOperationException("Existing claim evidence prevents approval issuance.");
                }
            }
        }

        public static void CreateClaimContainer()
        {
            if (ClaimContainerExists()) throw new InvalidOperationException("Existing claim container refused.");
            using (var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
            using (var software = OpenSoftware(machine, Read64 | 4))
            {
                Ordinary(software);
                WithDescriptor(RegistryDescriptor, pointer =>
                {
                    var attributes = new SecurityAttributes { Length = Marshal.SizeOf(typeof(SecurityAttributes)), Descriptor = pointer };
                    SafeRegistryHandle handle;
                    int disposition;
                    int error = RegCreateKeyEx(software.Handle, ClaimContainer, 0, null, 0, Full64, ref attributes, out handle, out disposition);
                    if (error != 0 || disposition != 1)
                    {
                        if (handle != null) handle.Dispose();
                        if (error != 0) throw new Win32Exception(error);
                        throw new InvalidOperationException("Existing claim container refused.");
                    }
                    using (handle)
                    using (var key = RegistryKey.FromHandle(handle, RegistryView.Registry64))
                    {
                        Ordinary(key);
                        ValidateDescriptor(key.GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access)
                            .GetSecurityDescriptorBinaryForm(), true);
                        if (key.SubKeyCount != 0 || key.ValueCount != 0)
                            throw new InvalidOperationException("New claim container is not empty.");
                        error = RegFlushKey(key.Handle);
                        if (error != 0) throw new Win32Exception(error);
                    }
                });
            }
        }

        public static bool TrustContainerExists()
        {
            if (!Environment.Is64BitProcess) throw new PlatformNotSupportedException("Native x64 installer required.");
            using (var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
            using (var software = OpenSoftware(machine, Read64))
            {
                Ordinary(software);
                SafeRegistryHandle handle;
                int error = RegOpenKeyEx(software.Handle, TrustContainer, OpenLink, Read64, out handle);
                if (handle != null) handle.Dispose();
                if (error == 2) return false;
                if (error != 0) throw new Win32Exception(error);
                return true;
            }
        }

        public static void RequireEmptyTrustContainer()
        {
            using (var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
            using (var software = OpenSoftware(machine, Read64))
            {
                Ordinary(software);
                SafeRegistryHandle handle;
                int error = RegOpenKeyEx(software.Handle, TrustContainer, OpenLink, Read64, out handle);
                if (error != 0)
                {
                    if (handle != null) handle.Dispose();
                    throw new Win32Exception(error);
                }
                using (handle)
                using (var key = RegistryKey.FromHandle(handle, RegistryView.Registry64))
                {
                    Ordinary(key);
                    ValidateDescriptor(key.GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access)
                        .GetSecurityDescriptorBinaryForm(), true);
                    if (key.SubKeyCount != 0 || key.ValueCount != 0)
                        throw new InvalidOperationException("Existing trust evidence prevents approval issuance.");
                }
            }
        }

        public static void CreateTrustContainer()
        {
            if (TrustContainerExists()) throw new InvalidOperationException("Existing trust container refused.");
            using (var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
            using (var software = OpenSoftware(machine, Read64 | 4))
            {
                Ordinary(software);
                WithDescriptor(RegistryDescriptor, pointer =>
                {
                    var attributes = new SecurityAttributes { Length = Marshal.SizeOf(typeof(SecurityAttributes)), Descriptor = pointer };
                    SafeRegistryHandle handle;
                    int disposition;
                    int error = RegCreateKeyEx(software.Handle, TrustContainer, 0, null, 0, Full64, ref attributes, out handle, out disposition);
                    if (error != 0 || disposition != 1)
                    {
                        if (handle != null) handle.Dispose();
                        if (error != 0) throw new Win32Exception(error);
                        throw new InvalidOperationException("Existing trust container refused.");
                    }
                    using (handle)
                    using (var key = RegistryKey.FromHandle(handle, RegistryView.Registry64))
                    {
                        Ordinary(key);
                        ValidateDescriptor(key.GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access)
                            .GetSecurityDescriptorBinaryForm(), true);
                        if (key.SubKeyCount != 0 || key.ValueCount != 0)
                            throw new InvalidOperationException("New trust container is not empty.");
                        error = RegFlushKey(key.Handle);
                        if (error != 0) throw new Win32Exception(error);
                    }
                });
            }
        }

        // Separate explicit trust enrollment. The caller authenticates the
        // reviewer digest out of band; this method never generates a key.
        public static void EnrollRecoveryReviewer(byte[] digest)
        {
            if (digest == null || digest.Length != 32 || Array.TrueForAll(digest, b => b == 0))
                throw new InvalidOperationException("Invalid reviewer digest.");
            RequireEmptyTrustContainer();
            using (var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
            using (var software = OpenSoftware(machine, Read64))
            {
                Ordinary(software);
                SafeRegistryHandle rootHandle;
                int error = RegOpenKeyEx(software.Handle, TrustContainer, OpenLink, Read64 | 4, out rootHandle);
                if (error != 0) { if (rootHandle != null) rootHandle.Dispose(); throw new Win32Exception(error); }
                using (var root = RegistryKey.FromHandle(rootHandle, RegistryView.Registry64))
                {
                    Ordinary(root);
                    ValidateDescriptor(root.GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access)
                        .GetSecurityDescriptorBinaryForm(), true);
                    if (root.SubKeyCount != 0 || root.ValueCount != 0)
                        throw new InvalidOperationException("Existing reviewer trust evidence refused.");
                    WithDescriptor(RegistryDescriptor, pointer =>
                    {
                        var attributes = new SecurityAttributes { Length = Marshal.SizeOf(typeof(SecurityAttributes)), Descriptor = pointer };
                        SafeRegistryHandle handle;
                        int disposition;
                        int status = RegCreateKeyEx(root.Handle, "Reviewer", 0, null, 0, Full64, ref attributes, out handle, out disposition);
                        if (status != 0 || disposition != 1)
                        {
                            if (handle != null) handle.Dispose();
                            if (status != 0) throw new Win32Exception(status);
                            throw new InvalidOperationException("Existing reviewer trust leaf refused.");
                        }
                        using (var leaf = RegistryKey.FromHandle(handle, RegistryView.Registry64))
                        {
                            Ordinary(leaf);
                            ValidateDescriptor(leaf.GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access)
                                .GetSecurityDescriptorBinaryForm(), true);
                            if (leaf.ValueCount != 0 || leaf.SubKeyCount != 0 || root.ValueCount != 0 ||
                                root.SubKeyCount != 1 || root.GetSubKeyNames()[0] != "Reviewer")
                                throw new InvalidOperationException("Unexpected reviewer trust layout.");
                            leaf.SetValue("SpkiSha256", digest, RegistryValueKind.Binary);
                            status = RegFlushKey(leaf.Handle);
                            if (status != 0) throw new Win32Exception(status);
                            status = RegFlushKey(root.Handle);
                            if (status != 0) throw new Win32Exception(status);
                            SafeRegistryHandle freshHandle;
                            status = RegOpenKeyEx(root.Handle, "Reviewer", OpenLink, Read64, out freshHandle);
                            if (status != 0) { if (freshHandle != null) freshHandle.Dispose(); throw new Win32Exception(status); }
                            using (var fresh = RegistryKey.FromHandle(freshHandle, RegistryView.Registry64))
                            {
                                Ordinary(fresh);
                                ValidateDescriptor(fresh.GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access)
                                    .GetSecurityDescriptorBinaryForm(), true);
                                if (fresh.SubKeyCount != 0 || fresh.ValueCount != 1 ||
                                    fresh.GetValueNames()[0] != "SpkiSha256" ||
                                    fresh.GetValueKind("SpkiSha256") != RegistryValueKind.Binary ||
                                    Convert.ToBase64String((byte[])fresh.GetValue("SpkiSha256")) != Convert.ToBase64String(digest))
                                    throw new InvalidOperationException("Reviewer trust readback failed; preserve evidence.");
                            }
                        }
                    });
                }
            }
        }

        // Native create-only directory; Directory.CreateDirectory could
        // silently accept an existing object and its unrelated ACL.
        public static void CreatePrivateDirectory(string path)
        {
            WithDescriptor(DirectoryDescriptor, pointer =>
            {
                var attributes = new SecurityAttributes { Length = Marshal.SizeOf(typeof(SecurityAttributes)), Descriptor = pointer };
                if (!CreateDirectoryW(path, ref attributes))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Library directory creation refused.");
            });
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct SecurityAttributes { public int Length; public IntPtr Descriptor; public int Inherit; }

        [DllImport("advapi32.dll", CharSet=CharSet.Unicode, EntryPoint="RegOpenKeyExW")]
        private static extern int RegOpenKeyEx(SafeRegistryHandle parent, string name, int options, int access, out SafeRegistryHandle key);
        [DllImport("advapi32.dll", CharSet=CharSet.Unicode, EntryPoint="RegCreateKeyExW")]
        private static extern int RegCreateKeyEx(SafeRegistryHandle parent, string name, int reserved, string keyClass, int options,
            int access, ref SecurityAttributes attributes, out SafeRegistryHandle key, out int disposition);
        [DllImport("advapi32.dll")]
        private static extern int RegFlushKey(SafeRegistryHandle key);
        [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CreateDirectoryW(string path, ref SecurityAttributes attributes);
    }
}
