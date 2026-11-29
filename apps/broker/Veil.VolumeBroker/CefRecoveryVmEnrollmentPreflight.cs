// SPDX-License-Identifier: MPL-2.0
#if VEIL_CEF_RECOVERY_VM
using System.Security.Cryptography;
using System.Security.Principal;
using Veil.Shared;

namespace Veil.VolumeBroker;

// Read-only observation from the installed VM candidate. No service
// start, owner admission, claim, enrollment or subsequent authorization.
internal static class CefRecoveryVmEnrollmentPreflight
{
    internal static int Run()
    {
        try
        {
            CefRecoveryVmGate.RequireEnvironment();
            using var impersonated = WindowsIdentity.GetCurrent(true);
            using var identity = WindowsIdentity.GetCurrent();
            if (impersonated is not null || identity.IsSystem ||
                !new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
                return 2;
            using var mutex = new Mutex(false, @"Global\VEIL.PackageMaintenance");
            bool held = false;
            try
            {
                try { held = mutex.WaitOne(0); }
                catch (AbandonedMutexException) { held = true; return 2; }
                if (!held) return 2;
                using var configFile = Open(BrokerConfig.DefaultPath);
                byte[] configBytes = Read(configFile, BrokerConfig.DefaultPath, 65536);
                var config = BrokerConfig.Load(BrokerConfig.DefaultPath, development: false);
                var backend = new WindowsBitLockerBackend(config);
                ObserveDetached(config, backend, configFile, configBytes, null);
                Console.WriteLine("Detached reviewed image matched; no enrollment authority or claim granted.");
                return 0;
            }
            finally { if (held) mutex.ReleaseMutex(); }
        }
        catch (Exception error) when (error is not OutOfMemoryException)
        {
            Console.Error.WriteLine("Detached enrollment observation refused.");
            return 2;
        }
    }

    // Called inside the existing VM backend attach path under its broker
    // serial gate. The outer metadata pin is held until native attach.
    // Do not acquire the package mutex here: the VM trial operator holds it
    // while running the service. Only the offline CLI acquires it.
    internal static void CheckBeforeAttach(BrokerConfig config, WindowsBitLockerBackend backend,
        Native.RegisteredImageIdentity expected)
    {
        if (!CefRecoveryVmGate.Current())
            throw new UnauthorizedAccessException("VM attachment gate unavailable.");
        string data = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "VEIL");
        bool Exists(string name)
        {
            try { _ = File.GetAttributes(Path.Combine(data, name)); return true; }
            catch (FileNotFoundException) { return false; }
        }
        // No historical review is needed for ordinary owner trials. Once
        // a claim exists, the old detached digest is not a recovery policy.
        if (Exists("library-enrollment.claim")) return;
        bool approvalPresent = Exists("library-enrollment.approval");
        bool reviewPresent = Exists("library-enrollment.review");
        if (!approvalPresent && !reviewPresent) return;
        if (!approvalPresent || !reviewPresent)
            throw new UnauthorizedAccessException("Incomplete enrollment review publication.");
        using var configFile = Open(BrokerConfig.DefaultPath);
        byte[] configBytes = Read(configFile, BrokerConfig.DefaultPath, 65536);
        var installed = BrokerConfig.Load(BrokerConfig.DefaultPath, development: false);
        if (System.Text.Json.JsonSerializer.Serialize(installed) != System.Text.Json.JsonSerializer.Serialize(config))
            throw new UnauthorizedAccessException("Service registration changed.");
        ObserveDetached(config, backend, configFile, configBytes, expected);
        if (!CefRecoveryVmGate.Current())
            throw new UnauthorizedAccessException("VM attachment gate lost.");
    }

    private static void ObserveDetached(BrokerConfig config, WindowsBitLockerBackend backend,
        FileStream configFile, byte[] configBytes, Native.RegisteredImageIdentity? expectedIdentity)
    {
        string data = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "VEIL");
        string registrationPath = Path.Combine(data, "library-registration.json");
        string approvalPath = Path.Combine(data, "library-enrollment.approval");
        string reviewPath = Path.Combine(data, "library-enrollment.review");
        string claimPath = Path.Combine(data, "library-enrollment.claim");
        string clientPath = Path.Combine(data, "client.json");
        void RequireDetached()
        {
            CefRecoveryVmGate.RequireEnvironment();
            if (backend.Status().Attached)
                throw new UnauthorizedAccessException("Detached image required.");
            try
            {
                _ = File.GetAttributes(claimPath);
                throw new UnauthorizedAccessException("Existing claim refused.");
            }
            catch (FileNotFoundException) { }
        }
        RequireDetached();
        using var client = Open(clientPath);
        using var registration = Open(registrationPath);
        using var approval = Open(approvalPath);
        using var review = Open(reviewPath);
        byte[] clientBytes = Read(client, clientPath, 16384);
        using var doc = System.Text.Json.JsonDocument.Parse(clientBytes.AsMemory(
            clientBytes.AsSpan().StartsWith(new byte[] { 0xef, 0xbb, 0xbf }) ? 3 : 0));
        var root = doc.RootElement;
        if (root.GetProperty("volumeId").GetString() != config.VolumeId ||
            root.GetProperty("pipeName").GetString() != config.PipeName ||
            root.GetProperty("development").GetBoolean() ||
            !root.GetProperty("requireWindowsService").GetBoolean() ||
            !string.Equals(root.GetProperty("brokerImage").GetString(), Environment.ProcessPath, StringComparison.Ordinal))
            throw new InvalidDataException("Client registration mismatch.");
        byte[] registered = Read(registration, registrationPath, 16384);
        Guid store = CefLibraryRegistrationLease.Parse(registered, config.VolumeId, config.VolumeGuid,
            root.GetProperty("profilePath").GetString() ?? "");
        byte[] approved = Read(approval, approvalPath, CefLibraryEnrollmentApproval.Size);
        byte[] reviewed = Read(review, reviewPath, CefLibraryEnrollmentApproval.ReviewSize);
        CefLibraryEnrollmentApproval.RequireReview(approved, reviewed, store, registered);
        RequireDetached();
        using var image = Open(config.ImagePath);
        if (image.Length <= 0 || !string.Equals(Path.GetExtension(config.ImagePath), ".vhdx", StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Invalid registered image.");
        long length = image.Length;
        var observedIdentity = Native.ObserveRegisteredImageIdentity(image.SafeFileHandle, config.ImagePath);
        if (expectedIdentity is { } expected && observedIdentity != expected)
            throw new UnauthorizedAccessException("Reviewed image differs from attachment file.");
        byte[] digest = expectedIdentity is null ? SHA256.HashData(image) :
            CefLibraryEnrollmentApproval.HashDetachedForAttach(image, TimeSpan.FromSeconds(10));
        if (image.Position != length || image.Length != length)
            throw new IOException("Image length changed.");
        Native.RequireCanonicalSingleLinkImage(image.SafeFileHandle, config.ImagePath);
        AdminOnlyFile.RequireProtectedExecutable(config.ImagePath);
        CefLibraryEnrollmentApproval.RequireDetachedImage(approved, reviewed, store, registered, digest);
        RequireDetached();
        if (!Read(registration, registrationPath, 16384).AsSpan().SequenceEqual(registered) ||
            !Read(approval, approvalPath, CefLibraryEnrollmentApproval.Size).AsSpan().SequenceEqual(approved) ||
            !Read(review, reviewPath, CefLibraryEnrollmentApproval.ReviewSize).AsSpan().SequenceEqual(reviewed) ||
            !Read(client, clientPath, 16384).AsSpan().SequenceEqual(clientBytes) ||
            !Read(configFile, BrokerConfig.DefaultPath, 65536).AsSpan().SequenceEqual(configBytes))
            throw new IOException("Enrollment input changed.");
        Native.RequireCanonicalSingleLinkImage(configFile.SafeFileHandle, BrokerConfig.DefaultPath);
    }

    private static FileStream Open(string path)
    {
        AdminOnlyFile.RequireProtectedExecutable(path);
        var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        try
        {
            Native.RequireCanonicalSingleLinkImage(file.SafeFileHandle, path);
            return file;
        }
        catch { file.Dispose(); throw; }
    }

    private static byte[] Read(FileStream file, string path, int maximum)
    {
        AdminOnlyFile.RequireProtectedExecutable(path);
        Native.RequireCanonicalSingleLinkImage(file.SafeFileHandle, path);
        if (file.Length <= 0 || file.Length > maximum) throw new InvalidDataException("Invalid enrollment input size.");
        byte[] bytes = new byte[(int)file.Length];
        file.Position = 0;
        file.ReadExactly(bytes);
        if (file.ReadByte() != -1 || file.Length != bytes.Length) throw new IOException("Enrollment input changed.");
        Native.RequireCanonicalSingleLinkImage(file.SafeFileHandle, path);
        AdminOnlyFile.RequireProtectedExecutable(path);
        return bytes;
    }
}
#endif
