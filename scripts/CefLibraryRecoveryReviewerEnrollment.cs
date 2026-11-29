// SPDX-License-Identifier: MPL-2.0
// Explicit administrator reviewer enrollment only; not compiled by preparation.
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace Veil.Install
{
    public static class RecoveryReviewerEnrollment
    {
        private const string RegistryDescriptor = "O:BAG:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)";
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
            var expected = new RawSecurityDescriptor(RegistryDescriptor);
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

        // Separate explicit trust enrollment. The caller authenticates the
        // reviewer digest out of band; this method never generates a key.
        public static void EnrollRecoveryReviewer(byte[] digest)
        {
            if (digest == null || digest.Length != 32 || Array.TrueForAll(digest, b => b == 0))
                throw new InvalidOperationException("Invalid reviewer digest.");
            if (!Environment.Is64BitProcess) throw new PlatformNotSupportedException("Native x64 installer required.");
            digest = (byte[])digest.Clone();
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

        [StructLayout(LayoutKind.Sequential)]
        private struct SecurityAttributes { public int Length; public IntPtr Descriptor; public int Inherit; }

        [DllImport("advapi32.dll", CharSet=CharSet.Unicode, EntryPoint="RegOpenKeyExW")]
        private static extern int RegOpenKeyEx(SafeRegistryHandle parent, string name, int options, int access, out SafeRegistryHandle key);
        [DllImport("advapi32.dll", CharSet=CharSet.Unicode, EntryPoint="RegCreateKeyExW")]
        private static extern int RegCreateKeyEx(SafeRegistryHandle parent, string name, int reserved, string keyClass, int options,
            int access, ref SecurityAttributes attributes, out SafeRegistryHandle key, out int disposition);
        [DllImport("advapi32.dll")]
        private static extern int RegFlushKey(SafeRegistryHandle key);
    }
}
