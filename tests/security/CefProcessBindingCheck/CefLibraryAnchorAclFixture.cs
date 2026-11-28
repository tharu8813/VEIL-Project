// SPDX-License-Identifier: MPL-2.0
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

// Test-only native registry fixture operations. Create with an explicit
// protected descriptor and FULL_CONTROL handle, not the managed default
// read/write handle which lacks WRITE_DAC/DELETE. No installed keys.
internal static class CefLibraryAnchorAclFixture
{
    private const int Full64 = 0x000f013f;
    internal static RegistryKey CreateNew(RegistryKey parent, string name, string sddl)
    {
        var raw = new RawSecurityDescriptor(sddl);
        byte[] bytes = new byte[raw.BinaryLength];
        raw.GetBinaryForm(bytes, 0);
        IntPtr pointer = Marshal.AllocHGlobal(bytes.Length);
        try
        {
            Marshal.Copy(bytes, 0, pointer, bytes.Length);
            var attributes = new SecurityAttributes { Length = Marshal.SizeOf<SecurityAttributes>(), Descriptor = pointer };
            int error = RegCreateKeyExW(parent.Handle, name, 0, IntPtr.Zero, 0, Full64,
                ref attributes, out var handle, out uint disposition);
            if (error != 0 || disposition != 1)
            {
                handle?.Dispose();
                if (error != 0) throw new Win32Exception(error, "Cannot create protected fixture key.");
                throw new UnauthorizedAccessException("Existing ACL fixture key refused.");
            }
            try { return RegistryKey.FromHandle(handle, RegistryView.Registry64); }
            catch { handle.Dispose(); throw; }
        }
        finally { Marshal.FreeHGlobal(pointer); }
    }

    internal static void SetDacl(RegistryKey key, string sddl)
    {
        var raw = new RawSecurityDescriptor(sddl);
        byte[] bytes = new byte[raw.BinaryLength];
        raw.GetBinaryForm(bytes, 0);
        // DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION.
        // Never change the owner during a mutation experiment.
        int error = RegSetKeySecurity(key.Handle, 0x80000004, bytes);
        if (error != 0) throw new Win32Exception(error, "Cannot change fixture DACL.");
    }

    internal static void DeleteKnownLeaf(RegistryKey parent, string name)
    {
        int error = RegDeleteKeyExW(parent.Handle, name, 0x100, 0);
        if (error != 0) throw new Win32Exception(error, "Cannot delete known fixture key.");
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes { public int Length; public IntPtr Descriptor; public int Inherit; }
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int RegCreateKeyExW(SafeRegistryHandle parent, string name, int reserved,
        IntPtr keyClass, int options, int access, ref SecurityAttributes attributes,
        out SafeRegistryHandle key, out uint disposition);
    [DllImport("advapi32.dll", ExactSpelling = true)]
    private static extern int RegSetKeySecurity(SafeRegistryHandle key, uint information, byte[] descriptor);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int RegDeleteKeyExW(SafeRegistryHandle key, string name, int access, int reserved);
}
