// SPDX-License-Identifier: MPL-2.0
using System.Security.Cryptography;
using System.Security.Principal;
using Microsoft.Win32;
using Veil.Desktop;
using Veil.Shared;
using Veil.VolumeBroker;

internal static class CefMigrationReviewTrustWindowsTests
{
    private static void Check(bool ok, string message)
    {
        if (!ok) throw new InvalidOperationException(message);
    }

    private static void Reject(Action action)
    {
        bool denied = false;
        try { action(); }
        catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or
            InvalidOperationException or System.ComponentModel.Win32Exception) { denied = true; }
        Check(denied, "Invalid migration trust admitted.");
    }

    internal static async Task RunAsync()
    {
        using var identity = WindowsIdentity.GetCurrent();
        string sid = identity.User!.Value;
        string descriptor = "O:" + sid + "D:P(A;;KA;;;SY)(A;;KA;;;BA)" +
            (sid is "S-1-5-18" or "S-1-5-32-544" ? "" : "(A;;KA;;;" + sid + ")");
        using var hive = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Registry64);
        using var software = hive.OpenSubKey("SOFTWARE", writable: true)!;
        byte[] pin = RandomNumberGenerator.GetBytes(32);
        foreach (string mode in new[] { "valid", "missing", "changed", "removed", "revoked", "disposed" })
        {
            Guid fixture = Guid.NewGuid();
            string name = "VEIL.CefLibraryReviewer.AclFixture." + fixture.ToString("N");
            bool live = true;
            CefMigrationReviewTrustSession Open() =>
                CefMigrationInstalledReviewTrust.OpenFixture(fixture, sid, () => live);
            try
            {
                if (mode == "missing")
                {
                    Reject(() => { using var ignored = Open(); });
                    using var absent = software.OpenSubKey(name);
                    Check(absent is null, "Missing trust provisioned.");
                    continue;
                }
                using var root = CefLibraryAnchorAclFixture.CreateNew(software, name, descriptor);
                using var leaf = CefLibraryAnchorAclFixture.CreateNew(root, "Reviewer", descriptor);
                leaf.SetValue("SpkiSha256", pin, RegistryValueKind.Binary);
                leaf.Flush();
                using var session = Open();
                // Dedicated foreign thread proves the registry lease is not
                // reused from the opening thread.
                byte[]? observed = null;
                Exception? failure = null;
                var thread = new Thread(() =>
                {
                    try { observed = session.ReadTrustedDigest(); }
                    catch (Exception error) { failure = error; }
                });
                thread.Start();
                thread.Join();
                Check(failure is null && observed is not null && observed.SequenceEqual(pin),
                    "Cross-thread protected pin read failed.");
                observed![0] ^= 1;
                await Task.Yield();
                Check(session.ReadTrustedDigest().SequenceEqual(pin), "Pin mutated through returned bytes.");
                if (mode == "valid") continue;
                if (mode == "changed") leaf.SetValue("SpkiSha256", RandomNumberGenerator.GetBytes(32), RegistryValueKind.Binary);
                if (mode == "removed") leaf.DeleteValue("SpkiSha256");
                if (mode == "revoked") live = false;
                if (mode == "disposed") session.Dispose();
                leaf.Flush();
                Reject(() => session.ReadTrustedDigest());
                live = true;
                leaf.SetValue("SpkiSha256", pin, RegistryValueKind.Binary);
                leaf.Flush();
                Reject(() => session.ReadTrustedDigest());
            }
            finally { software.DeleteSubKeyTree(name, throwOnMissingSubKey: false); }
        }

        var owner = new ClientIdentity(101, 1, "S-1-5-21-1-2-3-1001", @"C:\fixture\Veil.Desktop.exe", 123456);
        Guid generation = Guid.NewGuid(), store = Guid.NewGuid();
        var anchor = CefLibraryAnchorState.CreateGenesis(store, "review-key-fixture"u8.ToArray());
        var baseline = CefMigrationBaseline.FromAuthenticated(store, anchor.CopyRecord(), null);
        var source = new CefLibraryProjection([new PageEntry("fixture", "https://example.invalid/", DateTimeOffset.UnixEpoch)], [], []);
        byte[] candidate = CefLibraryMigrationPayload.Encode(new(1, source), CefMigrationUrlPolicy.Allowed);
        var request = CefMigrationWireRequest.Create(Guid.NewGuid(), store, 0, 0, anchor.CopyRecord(), candidate);
        byte[] package = CefMigrationJointObservation.Run(() => baseline, () => source, () => true,
            observe => CefMigrationReviewExport.Create(request, candidate, owner, generation, observe, () => true))
            ?? throw new InvalidOperationException("CNG fixture export refused.");
        try
        {
            foreach (string mode in new[] { "valid", "missing", "wrong-pin", "exportable", "refused" })
            {
                string name = "VEIL.Test.MigrationReviewer." + Guid.NewGuid().ToString("N");
                CngKey? key = null;
                try
                {
                    if (mode != "missing")
                    {
                        key = CngKey.Create(CngAlgorithm.ECDsaP256, name, new CngKeyCreationParameters
                        {
                            Provider = CngProvider.MicrosoftSoftwareKeyStorageProvider,
                            KeyUsage = CngKeyUsages.Signing,
                            ExportPolicy = mode == "exportable" ? CngExportPolicies.AllowExport : CngExportPolicies.None
                        });
                    }
                    byte[] trusted = pin;
                    if (key is not null && mode != "wrong-pin")
                    {
                        using var signer = new ECDsaCng(key);
                        trusted = SHA256.HashData(signer.ExportSubjectPublicKeyInfo());
                    }
                    int reviews = 0;
                    var signed = CefMigrationReviewerKey.SignFixture(name, package, owner, generation,
                        () => trusted, () => true, _ => { reviews++; return mode != "refused"; }, CancellationToken.None);
                    Check((signed is not null) == (mode == "valid") &&
                        reviews == (mode is "valid" or "refused" ? 1 : 0), "CNG reviewer key: " + mode);
                    if (signed is not null)
                        _ = new CefMigrationSignedReview(signed.Approval, signed.Signature, signed.PublicKey,
                            () => trusted).Require(request, owner, generation);
                }
                finally
                {
                    if (key is not null) { try { key.Delete(); } finally { key.Dispose(); } }
                }
                Check(!CngKey.Exists(name, CngProvider.MicrosoftSoftwareKeyStorageProvider, CngKeyOpenOptions.None),
                    "Disposable CNG fixture persisted.");
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(package);
            CryptographicOperations.ZeroMemory(candidate);
        }
        Console.WriteLine("PASS: fresh protected review trust across threads and existing CNG signing key (11 scenarios)");
    }
}
