// SPDX-License-Identifier: MPL-2.0
// Read-only VM evidence collector. No production reference.
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace Veil.Vm
{
    public static class RecoveryRegistrySnapshot
    {
        private const int Read64 = 0x20119, OpenLink = 8;
        private static readonly string[] Containers = {
            "VEIL.CefLibraryAnchors", "VEIL.CefLibraryRecoveryJournals",
            "VEIL.CefLibraryRecoveryClaims", "VEIL.CefLibraryRecoveryTrust"
        };
        private static readonly string[] Values = { "Anchor", "Journal", "Claim", "SpkiSha256" };

        // Each row records existence, ACL hash and binary value hash, never
        // the binary contents. Missing and empty leaves are distinct.
        public static string[] Capture()
        {
            if (!Environment.Is64BitProcess) throw new PlatformNotSupportedException();
            var rows = new List<string>();
            using (var hive = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
            using (var software = Open(hive, "SOFTWARE", false))
            {
                Ordinary(software);
                for (int i = 0; i < Containers.Length; i++)
                {
                    string name = Containers[i];
                    using (var root = Open(software, name, true))
                    {
                        if (root == null) { rows.Add(name + "|absent"); continue; }
                        Ordinary(root);
                        if (root.ValueCount != 0 || root.SubKeyCount > 1024)
                            throw new InvalidOperationException("Unexpected registry root inventory.");
                        rows.Add(name + "|root|" + Acl(root));
                        string[] leaves = root.GetSubKeyNames();
                        if (leaves.Length > 1024) throw new InvalidOperationException("Too many recovery leaves.");
                        Array.Sort(leaves, StringComparer.Ordinal);
                        foreach (string leafName in leaves)
                        {
                            if (!ValidName(i, leafName)) throw new InvalidOperationException("Unexpected recovery leaf name.");
                            using (var leaf = Open(root, leafName, false))
                            {
                                Ordinary(leaf);
                                if (leaf.SubKeyCount != 0 || leaf.ValueCount > 1)
                                    throw new InvalidOperationException("Unexpected recovery leaf inventory.");
                                string prefix = name + "/" + leafName + "|" + Acl(leaf);
                                if (leaf.ValueCount == 0) rows.Add(prefix + "|empty");
                                else
                                {
                                    string[] names = leaf.GetValueNames();
                                    if (names.Length != 1 || names[0] != Values[i])
                                        throw new InvalidOperationException("Unexpected recovery value name.");
                                    rows.Add(prefix + "|" + Values[i] + "|" + ReadDigest(leaf, Values[i]));
                                }
                            }
                        }
                    }
                }
            }
            return rows.ToArray();
        }

        private static bool ValidName(int container, string name)
        {
            if (container == 3) return name == "Reviewer";
            string store = container == 2 && name.Length == 97 ? name.Substring(0, 32) : name;
            Guid guid;
            if (!Guid.TryParseExact(store, "N", out guid) || guid == Guid.Empty || guid.ToString("N") != store)
                return false;
            if (container != 2) return name.Length == 32;
            if (name.Length != 97 || name[32] != '-') return false;
            for (int i = 33; i < name.Length; i++)
                if ("0123456789abcdef".IndexOf(name[i]) < 0) return false;
            return true;
        }

        private static RegistryKey Open(RegistryKey parent, string name, bool absentAllowed)
        {
            SafeRegistryHandle handle;
            int error = RegOpenKeyExW(parent.Handle, name, OpenLink, Read64, out handle);
            if (error != 0)
            {
                if (handle != null) handle.Dispose();
                if (error == 2 && absentAllowed) return null;
                throw new Win32Exception(error);
            }
            try { return RegistryKey.FromHandle(handle, RegistryView.Registry64); }
            catch { handle.Dispose(); throw; }
        }

        private static void Ordinary(RegistryKey key)
        {
            foreach (string value in key.GetValueNames())
                if (String.Equals(value, "SymbolicLinkValue", StringComparison.OrdinalIgnoreCase))
                    throw new InvalidOperationException("Registry link refused.");
        }

        private static string Acl(RegistryKey key)
        {
            return Digest(key.GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access)
                .GetSecurityDescriptorBinaryForm());
        }

        private static string ReadDigest(RegistryKey key, string name)
        {
            uint type, size = 0;
            int error = RegQueryValueExW(key.Handle, name, IntPtr.Zero, out type, null, ref size);
            if (error != 0 || type != 3 || size > 16384)
                throw new InvalidOperationException("Unexpected recovery binary record.");
            byte[] bytes = new byte[(int)size];
            uint read = size;
            try
            {
                error = RegQueryValueExW(key.Handle, name, IntPtr.Zero, out type, bytes, ref read);
                if (error != 0 || type != 3 || read != size)
                    throw new InvalidOperationException("Recovery record changed.");
                return size.ToString(System.Globalization.CultureInfo.InvariantCulture) + "|" + Digest(bytes);
            }
            finally { Array.Clear(bytes, 0, bytes.Length); }
        }

        private static string Digest(byte[] bytes)
        {
            using (var sha = SHA256.Create())
                return BitConverter.ToString(sha.ComputeHash(bytes)).Replace("-", "").ToLowerInvariant();
        }

        [DllImport("advapi32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
        private static extern int RegOpenKeyExW(SafeRegistryHandle parent, string name, int options, int access, out SafeRegistryHandle key);
        [DllImport("advapi32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
        private static extern int RegQueryValueExW(SafeRegistryHandle key, string name, IntPtr reserved, out uint type,
            [Out] byte[] data, ref uint size);
    }
}
