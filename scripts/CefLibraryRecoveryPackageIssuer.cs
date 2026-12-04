// SPDX-License-Identifier: MPL-2.0
// Explicit administrator publication only. Windows PowerShell .NET Framework.
using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace Veil.Install
{
    public static class RecoveryPackageIssuer
    {
        private const string Descriptor = "O:BAG:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)";
        private const int Read64 = 0x20119, OpenLink = 8;

        private static RegistryKey Open(RegistryKey parent, string name)
        {
            SafeRegistryHandle handle;
            int error = RegOpenKeyExW(parent.Handle, name, OpenLink, Read64, out handle);
            if (error != 0) { if (handle != null) handle.Dispose(); throw new Win32Exception(error); }
            try { return RegistryKey.FromHandle(handle, RegistryView.Registry64); }
            catch { handle.Dispose(); throw; }
        }

        private static void RequireProtected(RegistryKey key)
        {
            var sections = AccessControlSections.Owner | AccessControlSections.Access;
            var actual = new RawSecurityDescriptor(key.GetAccessControl(sections).GetSecurityDescriptorBinaryForm(), 0);
            var expected = new RawSecurityDescriptor(Descriptor);
            if (actual.GetSddlForm(sections) != expected.GetSddlForm(sections))
                throw new UnauthorizedAccessException("Unexpected reviewer trust ACL.");
        }

        private static byte[] ReadPin()
        {
            using (var hive = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
            using (var software = Open(hive, "SOFTWARE"))
            using (var root = Open(software, "VEIL.CefLibraryRecoveryTrust"))
            using (var leaf = Open(root, "Reviewer"))
            {
                foreach (string name in software.GetValueNames())
                    if (String.Equals(name, "SymbolicLinkValue", StringComparison.OrdinalIgnoreCase))
                        throw new InvalidDataException("Registry link refused.");
                RequireProtected(root);
                RequireProtected(leaf);
                if (root.ValueCount != 0 || root.SubKeyCount != 1 || root.GetSubKeyNames()[0] != "Reviewer" ||
                    leaf.SubKeyCount != 0 || leaf.ValueCount != 1 || leaf.GetValueNames()[0] != "SpkiSha256")
                    throw new InvalidDataException("Invalid reviewer trust layout.");
                byte[] pin = new byte[32];
                uint size = 32, type;
                int error = RegQueryValueExW(leaf.Handle, "SpkiSha256", IntPtr.Zero, out type, pin, ref size);
                if (error != 0 || type != 3 || size != 32 || Array.TrueForAll(pin, b => b == 0))
                    throw new InvalidDataException("Invalid reviewer trust pin.");
                RequireProtected(leaf);
                RequireProtected(root);
                return pin;
            }
        }

        private static bool Same(byte[] left, byte[] right)
        {
            if (left.Length != right.Length) return false;
            int different = 0;
            for (int i = 0; i < left.Length; i++) different |= left[i] ^ right[i];
            return different == 0;
        }

        private static byte[] Slice(byte[] bytes, int offset, int count)
        {
            byte[] result = new byte[count];
            Buffer.BlockCopy(bytes, offset, result, 0, count);
            return result;
        }

        private static byte[] Hash(byte[] bytes)
        {
            using (var sha = SHA256.Create()) return sha.ComputeHash(bytes);
        }

        // Portable format check with independently supplied pin. Publication
        // must call AssembleInstalled, never accept a pin from the package.
        public static byte[] AssembleVerified(byte[] approval, byte[] signature, byte[] spki,
            byte[] registration, Guid store, byte[] independentPin)
        {
            if (approval == null || approval.Length != 120 || signature == null || signature.Length != 64 ||
                spki == null || spki.Length != 91 || registration == null || registration.Length < 1 ||
                registration.Length > 16384 || independentPin == null || independentPin.Length != 32 ||
                store == Guid.Empty || !Same(Slice(approval, 0, 8), Encoding.ASCII.GetBytes("VEILREC1")) ||
                new Guid(Slice(approval, 8, 16)) != store || !Same(Slice(approval, 24, 32), Hash(registration)) ||
                Array.TrueForAll(Slice(approval, 56, 32), b => b == 0) ||
                Array.TrueForAll(Slice(approval, 88, 32), b => b == 0) || !Same(Hash(spki), independentPin))
                throw new InvalidDataException("Invalid independent signed recovery context.");
            // Exact DER encoding of id-ecPublicKey / prime256v1 / uncompressed point.
            byte[] prefix = new byte[] { 0x30,0x59,0x30,0x13,0x06,0x07,0x2a,0x86,0x48,0xce,0x3d,0x02,0x01,
                0x06,0x08,0x2a,0x86,0x48,0xce,0x3d,0x03,0x01,0x07,0x03,0x42,0x00,0x04 };
            if (!Same(prefix, Slice(spki, 0, prefix.Length))) throw new InvalidDataException("Invalid canonical P-256 SPKI.");
            byte[] blob = new byte[72];
            Buffer.BlockCopy(Encoding.ASCII.GetBytes("ECS1"), 0, blob, 0, 4);
            blob[4] = 32;
            Buffer.BlockCopy(spki, prefix.Length, blob, 8, 64);
            byte[] domain = Encoding.ASCII.GetBytes("VEIL-CEF-RECOVERY-REVIEW-SIGNATURE-v1");
            byte[] message = new byte[domain.Length + approval.Length];
            Buffer.BlockCopy(domain, 0, message, 0, domain.Length);
            Buffer.BlockCopy(approval, 0, message, domain.Length, approval.Length);
            using (var key = CngKey.Import(blob, CngKeyBlobFormat.EccPublicBlob))
            using (var verifier = new ECDsaCng(key))
            {
                verifier.HashAlgorithm = CngAlgorithm.Sha256;
                if (!verifier.VerifyData(message, signature))
                    throw new UnauthorizedAccessException("Recovery reviewer signature refused.");
            }
            byte[] record = new byte[283];
            Buffer.BlockCopy(Encoding.ASCII.GetBytes("VEILRPK1"), 0, record, 0, 8);
            Buffer.BlockCopy(approval, 0, record, 8, 120);
            Buffer.BlockCopy(signature, 0, record, 128, 64);
            Buffer.BlockCopy(spki, 0, record, 192, 91);
            return record;
        }

        public static byte[] AssembleInstalled(byte[] approval, byte[] signature, byte[] spki, byte[] registration, Guid store)
        {
            if (!Environment.Is64BitProcess) throw new PlatformNotSupportedException("Native x64 required.");
            byte[] pin = ReadPin();
            byte[] record = AssembleVerified(approval, signature, spki, registration, store, pin);
            if (!Same(pin, ReadPin())) throw new UnauthorizedAccessException("Reviewer trust changed.");
            return record;
        }

        [DllImport("advapi32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
        private static extern int RegOpenKeyExW(SafeRegistryHandle parent, string name, int options, int access, out SafeRegistryHandle key);
        [DllImport("advapi32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
        private static extern int RegQueryValueExW(SafeRegistryHandle key, string name, IntPtr reserved,
            out uint type, [Out] byte[] bytes, ref uint size);
    }
}
