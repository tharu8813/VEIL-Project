// SPDX-License-Identifier: MPL-2.0
#if VEIL_CEF_RECOVERY_VM
using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using Veil.Shared;

namespace Veil.VolumeBroker;

// Observation only. No new IPC, no secret or token export, no grant of authority.
// Only a successful existing AuthenticatedOwner check can call this sink.
internal static class CefRecoveryVmOwnerEvidence
{
    internal static void Observe(ClientIdentity owner, Func<uint> observeDiskNumber)
    {
        const string root = @"C:\VEIL-Batch\recovery-vm-owner-trial";
        string intentPath = Path.Combine(root, "01-intent.json");
        string receiptPath = Path.Combine(root, "broker-owner-observed.json");
        try
        {
            if (!File.Exists(intentPath) || File.Exists(receiptPath)) return;
            CefRecoveryVmGate.RequireEnvironment();
            using var impersonated = WindowsIdentity.GetCurrent(true);
            using var identity = WindowsIdentity.GetCurrent();
            if (impersonated is not null || !identity.IsSystem) return;
            AdminOnlyFile.RequireProtectedExecutable(intentPath);
            using var intent = new FileStream(intentPath, FileMode.Open, FileAccess.Read, FileShare.Read);
            Native.RequireCanonicalSingleLinkImage(intent.SafeFileHandle, intentPath);
            if (intent.Length is <= 0 or > 65536) return;
            byte[] bytes = new byte[(int)intent.Length];
            intent.ReadExactly(bytes);
            if (intent.ReadByte() != -1) return;
            using var document = JsonDocument.Parse(bytes);
            var value = document.RootElement;
            if (value.GetProperty("state").GetString() != "intent" ||
                value.GetProperty("startupEnabled").ValueKind != JsonValueKind.False ||
                value.GetProperty("recoveryTest").GetString() != "NOT RUN") return;
            using var service = Process.GetCurrentProcess();
            byte[] receipt = JsonSerializer.SerializeToUtf8Bytes(new
            {
                kind = "VEIL-CEF-VM-OWNER-OBSERVATION-2",
                intentSha256 = Convert.ToHexStringLower(SHA256.HashData(bytes)),
                brokerPid = service.Id,
                brokerCreatedFileTime = service.StartTime.ToUniversalTime().ToFileTimeUtc(),
                ownerPid = owner.ProcessId,
                ownerCreatedFileTime = owner.CreatedFileTime,
                ownerSessionId = owner.SessionId,
                diskNumber = observeDiskNumber(),
                result = "authenticated-owner-observed",
                startupEnabled = false,
                recoveryTest = "NOT RUN"
            });
            // The protected trial directory is created by the administrator.
            // Never replace an existing or incomplete receipt.
            using (var output = new FileStream(receiptPath, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None))
            {
                Native.RequireCanonicalSingleLinkImage(output.SafeFileHandle, receiptPath);
                output.Write(receipt);
                output.Flush(flushToDisk: true);
                output.Position = 0;
                byte[] observed = new byte[receipt.Length];
                output.ReadExactly(observed);
                if (output.ReadByte() != -1 || !receipt.AsSpan().SequenceEqual(observed))
                    throw new IOException("Owner observation readback mismatch.");
            }
            AdminOnlyFile.RequireProtectedExecutable(receiptPath);
        }
        catch (Exception error) when (error is not OutOfMemoryException)
        {
            // Missing/partial evidence must fail the external trial, not
            // alter the normal authentication or volume cleanup semantics.
        }
    }
}
#endif
