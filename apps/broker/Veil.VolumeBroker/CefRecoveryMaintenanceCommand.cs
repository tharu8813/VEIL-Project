// SPDX-License-Identifier: MPL-2.0
using System.Security.AccessControl;
using Veil.Shared;

namespace Veil.VolumeBroker;

// Explicit administrator CLI. The fixed output is not an approval or
// origin attestation; it must be delivered to the independent reviewer.
internal static class CefRecoveryMaintenanceCommand
{
    internal static async Task<int> RunAsync(CefRecoveryMaintenanceOperation operation)
    {
        try
        {
            var result = await CefRecoveryMaintenanceClient.ExecuteInstalledAsync(operation, CancellationToken.None);
            if (result.Reply is not { } reply)
            {
                Console.Error.WriteLine(result.RequestAttempted
                    ? "Maintenance response unconfirmed. Preserve evidence; do not retry automatically."
                    : "Maintenance request refused before send.");
                return result.RequestAttempted ? 3 : 2;
            }
            switch (reply.Status)
            {
                case CefRecoveryMaintenanceStatus.Review:
                    string path = PublishReview(reply.Export!);
                    Console.WriteLine("Detached unsigned review evidence: " + path);
                    Console.WriteLine("Independently authenticate delivery and review before signing.");
                    return 0;
                case CefRecoveryMaintenanceStatus.Finalized:
                    Console.WriteLine("Recovery journal finalized. A fresh authenticated owner is required.");
                    return 0;
                case CefRecoveryMaintenanceStatus.RecoveryRequired:
                    Console.Error.WriteLine("Recovery remains required. Preserve evidence.");
                    return 4;
                case CefRecoveryMaintenanceStatus.CompletionUncertain:
                    Console.Error.WriteLine("Recovery completion uncertain. Preserve evidence; do not retry automatically.");
                    return 3;
                default:
                    Console.Error.WriteLine("Maintenance refused.");
                    return 2;
            }
        }
        catch (Exception error) when (error is not OutOfMemoryException)
        {
            // No exception detail, secrets, or fallback to starting a service.
            Console.Error.WriteLine("Maintenance or evidence publication unconfirmed. Preserve evidence.");
            return 3;
        }
    }

    private static string PublishReview(CefLibraryRecoveryReviewExport export)
    {
        string root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "VEIL");
        string registration = Path.Combine(root, "library-registration.json");
        AdminOnlyFile.RequireProtectedExecutable(registration);
        return Publish(root, export, () => AdminOnlyFile.RequireProtectedExecutable(registration));
    }

#if VEIL_CEF_PROFILE_ACCESS_TEST
    internal static string PublishFixture(string directory, CefLibraryRecoveryReviewExport export, Action verify) =>
        Publish(directory, export, verify, fixture: true);
#endif

    private static string Publish(string directory, CefLibraryRecoveryReviewExport export, Action verify, bool fixture = false)
    {
        byte[] record = export.CopyRecord();
        string fingerprint = Convert.ToHexString(record.AsSpan(57, 32)).ToLowerInvariant();
        string path = Path.Combine(directory, "library-review-" + export.Store.ToString("N") + "-" + fingerprint + ".evidence");
        verify();
        var acl = new FileSecurity();
        string descriptor = "O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)";
#if VEIL_CEF_PROFILE_ACCESS_TEST
        if (fixture)
        {
            using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
            string sid = identity.User!.Value;
            descriptor = "O:" + sid + "D:P(A;;FA;;;SY)(A;;FA;;;BA)" +
                (sid is "S-1-5-18" or "S-1-5-32-544" ? "" : "(A;;FA;;;" + sid + ")");
        }
#endif
        acl.SetSecurityDescriptorSddlForm(descriptor);
        using var file = new FileInfo(path).Create(FileMode.CreateNew, FileSystemRights.FullControl,
            FileShare.Read, 4096, FileOptions.None, acl);
        Native.RequireCanonicalSingleLinkImage(file.SafeFileHandle, path);
        if (!fixture) AdminOnlyFile.RequireProtectedExecutable(path);
        file.Write(record);
        file.Flush(true);
        file.Position = 0;
        byte[] readback = new byte[CefLibraryRecoveryReviewExport.Size];
        file.ReadExactly(readback);
        if (!record.AsSpan().SequenceEqual(readback) || file.ReadByte() != -1)
            throw new IOException("Evidence output not confirmed.");
        Native.RequireCanonicalSingleLinkImage(file.SafeFileHandle, path);
        if (!fixture) AdminOnlyFile.RequireProtectedExecutable(path);
        verify();
        return path;
    }
}
