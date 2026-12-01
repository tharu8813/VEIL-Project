// SPDX-License-Identifier: MPL-2.0
using System.Diagnostics;
using Veil.VolumeBroker;
using Veil.Desktop;
using System.Text.Json;
using System.Security.AccessControl;
using System.Security.Principal;

if (args is ["--child"] or ["--child", "--type=renderer"])
{
    Console.WriteLine("ready");
    return Console.ReadLine() == "exit" ? 0 : 1;
}

// Isolated process for the cross-process sharing fixture. No real
// installed profile, broker command or CEF launch is involved.
if (args is ["--profile-lock-fixture", var lockPath])
{
    using var exclusive = new FileStream(lockPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
    Console.WriteLine("ready");
    return Console.ReadLine() == "exit" ? 0 : 1;
}

// Hold only the uniquely named fixture mutex; never touch real registry data.
if (args is ["--anchor-writer-fixture", var writerId, var writerMode] &&
    Guid.TryParseExact(writerId, "N", out var id) && writerMode is "release" or "abandon")
{
    using var writer = CefLibraryAnchorWriterFixture.Open(id);
    using var ownership = writer.TryEnter() ?? throw new IOException("Fixture writer busy.");
    Console.WriteLine("ready");
    Console.Out.Flush();
    if (writerMode == "abandon")
    {
        // Never release through stdin EOF or a normal return. Only the
        // parent forcibly terminates this dedicated synchronous owner.
        Thread.Sleep(Timeout.Infinite);
        throw new InvalidOperationException("Abandonment fixture unexpectedly resumed.");
    }
    return Console.ReadLine() == "exit" ? 0 : 1;
}

// Isolated journal crash worker; only disposable fixture IDs are accepted.
if (args is ["--journal-crash-fixture", var journalFixtureId, var journalStoreId, var journalVolume, var journalMode] &&
    Guid.TryParseExact(journalFixtureId, "N", out var journalFixture) &&
    Guid.TryParseExact(journalStoreId, "N", out var journalStore))
    return CefLibraryJournalCrashFixture.Child(journalFixture, journalStore, journalVolume, journalMode);

// Actual Windows user-scope DPAPI in a disposable fixture directory.
// No installed service, real profile or browser data is touched.
{
    var store = Guid.NewGuid();
    bool current = true;
    byte[] genesis = new byte[32];
    string rootFixture = Path.Combine(Path.GetTempPath(), "veil-cef-root-" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(rootFixture);
    string blobPath = Path.Combine(rootFixture, "root.dpapi");
    void RefuseRoot(Action action)
    {
        bool refused = false;
        try { action(); }
        catch (Exception error) when (error is UnauthorizedAccessException or InvalidDataException or System.ComponentModel.Win32Exception)
        { refused = true; }
        Check(refused, "Invalid fixture root operation accepted.");
    }
    try
    {
        byte[] blob = CefLibraryRootProtectionFixture.Create(store, () => current);
        using (var writer = new FileStream(blobPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
        {
            writer.Write(blob);
            writer.Flush(flushToDisk: true);
        }
        byte[] envelope;
        using (var first = CefLibraryRootProtectionFixture.Open(store, blob, () => current))
            envelope = first.Encode(1, genesis, "dpapi-synthetic"u8);
        byte[] reloaded = File.ReadAllBytes(blobPath);
        using (var second = CefLibraryRootProtectionFixture.Open(store, reloaded, () => current))
            Check(second.Decode(1, genesis, envelope).Payload.AsSpan().SequenceEqual("dpapi-synthetic"u8),
                "Persisted fixture root did not reopen.");
        RefuseRoot(() => CefLibraryRootProtectionFixture.Open(Guid.NewGuid(), reloaded, () => current));
        RefuseRoot(() => CefLibraryRootProtectionFixture.Open(store, reloaded[..(reloaded.Length / 2)], () => current));
        RefuseRoot(() => CefLibraryRootProtectionFixture.Open(store, [], () => current));
        RefuseRoot(() => CefLibraryRootProtectionFixture.Open(store,
            new byte[CefLibraryRootProtectionFixture.MaximumBlobBytes + 1], () => current));
        byte[] independent = CefLibraryRootProtectionFixture.Create(store, () => current);
        using (var unrelated = CefLibraryRootProtectionFixture.Open(store, independent, () => current))
            RefuseRoot(() => unrelated.Decode(1, genesis, envelope));
        using (var user = WindowsIdentity.GetCurrent())
            WindowsIdentity.RunImpersonated(user.AccessToken, () =>
                RefuseRoot(() => CefLibraryRootProtectionFixture.Open(store, reloaded, () => current)));
        using var revoked = CefLibraryRootProtectionFixture.Open(store, reloaded, () => current);
        current = false;
        RefuseRoot(() => revoked.Decode(1, genesis, envelope));
        RefuseRoot(() => CefLibraryRootProtectionFixture.Create(store, () => current));
        RefuseRoot(() => CefLibraryRootProtectionFixture.Open(store, reloaded, () => current));
        current = true;
        RefuseRoot(() => revoked.Decode(1, genesis, envelope));
        Check(File.ReadAllBytes(blobPath).AsSpan().SequenceEqual(blob),
            "Failed fixture root open modified the persisted blob.");
    }
    finally { Directory.Delete(rootFixture, recursive: true); }
    Console.WriteLine("PASS: user-scope DPAPI fixture root reopen, wrong context and revocation refusal");
}

// Root-file fixture checks the actual handle DACL, not just a path string.
{
    static byte[] Descriptor(string sddl)
    {
        var raw = new RawSecurityDescriptor(sddl);
        byte[] bytes = new byte[raw.BinaryLength];
        raw.GetBinaryForm(bytes, 0);
        return bytes;
    }
    void RefuseFile(Action action)
    {
        bool refused = false;
        try { action(); }
        catch (Exception error) when (error is UnauthorizedAccessException or IOException or System.ComponentModel.Win32Exception)
        { refused = true; }
        Check(refused, "Unprotected root file operation accepted.");
    }
    const string strict = "O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)";
    CefLibraryRootFileFixture.RequireDescriptor(Descriptor(strict));
    foreach (string invalid in new[] {
        "O:BUG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)",
        "O:BAG:BAD:(A;;FA;;;SY)(A;;FA;;;BA)",
        strict + "(A;;FR;;;BU)", strict + "(A;;FW;;;WD)",
        "O:BAG:BAD:P(A;;FA;;;SY)", "O:BAG:BAD:P(A;OI;FA;;;SY)(A;;FA;;;BA)" })
        RefuseFile(() => CefLibraryRootFileFixture.RequireDescriptor(Descriptor(invalid)));
    using var user = WindowsIdentity.GetCurrent();
    var sid = user.User!;
    string fixtureSddl = "O:" + sid.Value + "D:P(A;;FA;;;SY)(A;;FA;;;BA)" +
        (sid.Value is "S-1-5-18" or "S-1-5-32-544" ? "" : "(A;;FA;;;" + sid.Value + ")");
    string root = Path.Combine(Path.GetTempPath(), "veil-cef-root-acl-" + Guid.NewGuid().ToString("N"));
    var directory = Directory.CreateDirectory(root);
    var folderSecurity = new DirectorySecurity();
    folderSecurity.SetSecurityDescriptorSddlForm(fixtureSddl, AccessControlSections.Owner | AccessControlSections.Access);
    directory.SetAccessControl(folderSecurity);
    string path = Path.Combine(root, "root.dpapi");
    var store = Guid.NewGuid();
    bool current = true;
    byte[] genesis = new byte[32];
    try
    {
        RefuseFile(() => CefLibraryRootFileFixture.Open(root, sid, () => current));
        byte[] blob = CefLibraryRootProtectionFixture.Create(store, () => current);
        using (var writer = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None))
        {
            writer.Write(blob);
            writer.Flush(flushToDisk: true);
        }
        var info = new FileInfo(path);
        var fileSecurity = new FileSecurity();
        fileSecurity.SetSecurityDescriptorSddlForm(fixtureSddl, AccessControlSections.Owner | AccessControlSections.Access);
        info.SetAccessControl(fileSecurity);
        string alias = Path.Combine(root, "alias.dpapi");
        Check(CreateHardLinkW(alias, path, IntPtr.Zero), "Cannot create fixture root hard link.");
        try { RefuseFile(() => CefLibraryRootFileFixture.Open(root, sid, () => current)); }
        finally { File.Delete(alias); }
        using (var pin = CefLibraryRootFileFixture.Open(root, sid, () => current))
        using (var key = pin.OpenKey(store))
        {
            byte[] envelope = key.Encode(1, genesis, "root-pin"u8);
            Check(key.Decode(1, genesis, envelope).Payload.AsSpan().SequenceEqual("root-pin"u8),
                "Pinned DPAPI root roundtrip failed.");
            RefuseFile(() => File.WriteAllBytes(path, blob));
            RefuseFile(() => File.Move(path, alias));
            // DACL changes can occur even while data writes are excluded.
            // A retained lease must retire instead of trusting its old ACL.
            var live = info.GetAccessControl(AccessControlSections.Access);
            var extra = new FileSystemAccessRule(new SecurityIdentifier("S-1-5-32-545"),
                FileSystemRights.ReadData, AccessControlType.Allow);
            live.AddAccessRule(extra);
            try
            {
                info.SetAccessControl(live);
                RefuseFile(() => key.Decode(1, genesis, envelope));
                Check(key.IsRevoked, "Root ACL change did not revoke derived key.");
            }
            finally
            {
                var restore = info.GetAccessControl(AccessControlSections.Access);
                restore.RemoveAccessRuleSpecific(extra);
                info.SetAccessControl(restore);
            }
            RefuseFile(() => key.Encode(1, genesis, "retired"u8));
        }
        using (var fresh = CefLibraryRootFileFixture.Open(root, sid, () => current))
        using (var key = fresh.OpenKey(store))
        {
            Check(key.Encode(1, genesis, "fresh"u8).Length > 0, "Restored root did not reopen.");
            current = false;
            RefuseFile(() => key.Encode(1, genesis, "revoked"u8));
            current = true;
            RefuseFile(() => fresh.OpenKey(store));
        }
        // Shared installed-reader code with only the identity/path/anchor
        // fixture inputs substituted; no machine root or installed service.
        var rootAnchor = CefLibraryAnchorState.CreateGenesis(store, blob);
        using (var anchorFixture = CefLibraryAnchorRegistryFixture.Create(rootAnchor))
        {
            void RefuseBoundRoot(Action action)
            {
                bool refused = false;
                try { action(); }
                catch (Exception error) when (error is UnauthorizedAccessException or InvalidDataException or IOException or System.ComponentModel.Win32Exception)
                { refused = true; }
                Check(refused, "Invalid bound root operation accepted.");
            }
            CefLibraryProtectedRootLease OpenBound() => CefLibraryProtectedRootLease.OpenFixture(
                root, store, sid, () => current, _ => anchorFixture.ReadStable());
            RefuseBoundRoot(() => CefLibraryProtectedRootLease.OpenInstalled(store, () => true));
            var wrongAnchor = CefLibraryAnchorState.CreateGenesis(store, "wrong protected root"u8);
            RefuseBoundRoot(() => CefLibraryProtectedRootLease.OpenFixture(root, store, sid, () => current, _ => wrongAnchor));
            using (var impersonator = WindowsIdentity.GetCurrent())
                WindowsIdentity.RunImpersonated(impersonator.AccessToken, () => RefuseBoundRoot(() => OpenBound()));
            using (var bound = OpenBound())
            {
                var boundKey = bound.Key;
                var encoded = boundKey.Encode(1, rootAnchor.CopyAnchor().Tag, "bound-root"u8);
                var next = boundKey.ProposeAnchor(rootAnchor, encoded);
                Check(bound.ReadAnchor().Matches(rootAnchor), "Root lease did not bind initial anchor.");
                Check(anchorFixture.Advance(rootAnchor, next, () => true) == CefLibraryAnchorRegistryFixture.Result.FlushedAndObserved &&
                    bound.ReadAnchor().Matches(next), "Bound root failed to observe authenticated anchor advance.");
                RefuseBoundRoot(() => File.WriteAllBytes(path, blob));
                current = false;
                RefuseBoundRoot(() => boundKey.Encode(2, next.CopyAnchor().Tag, "revoked"u8));
                Check(boundKey.IsRevoked, "Bound root authority loss failed to revoke key.");
                current = true;
                RefuseBoundRoot(() => bound.ReadAnchor());
            }
            using (var bound = OpenBound())
            {
                var ownedKey = bound.Key;
                Check(bound.ReadAnchor().Generation == 1, "Fresh bound root did not observe existing generation.");
                bound.Dispose();
                Check(ownedKey.IsRevoked, "Bound root disposal failed to revoke owned key.");
            }
        }
        Console.WriteLine("PASS: protected root and independent anchor binding, authority loss and disposal");
        Check(File.ReadAllBytes(path).AsSpan().SequenceEqual(blob), "Root pin fixture altered stored blob.");
    }
    finally { Directory.Delete(root, recursive: true); }
    Console.WriteLine("PASS: fixture root handle ACL, hard-link, mutation and terminal revocation refusal");
}

// Real registry API fixture: no installed HKLM key or real profile.
{
    var store = Guid.NewGuid();
    byte[] root = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);
    try
    {
        var genesis = CefLibraryAnchorState.CreateGenesis(store, "synthetic-dpapi-blob"u8);
        using var key = CefLibraryKeyLease.Open(store, root, () => true);
        var first = key.ProposeAnchor(genesis, key.Encode(1, genesis.CopyAnchor().Tag, "first"u8));
        var second = key.ProposeAnchor(first, key.Encode(2, first.CopyAnchor().Tag, "second"u8));
        using (var registry = CefLibraryAnchorRegistryFixture.Create(genesis))
        {
            Check(genesis.Matches(registry.ReadStable()), "Registry fixture genesis readback.");
            Check(registry.Advance(genesis, first, () => false) == CefLibraryAnchorRegistryFixture.Result.Refused &&
                genesis.Matches(registry.ReadStable()), "Denied anchor write changed state.");
            int checks = 0;
            Check(registry.Advance(genesis, first, () => ++checks == 1) == CefLibraryAnchorRegistryFixture.Result.Refused &&
                genesis.Matches(registry.ReadStable()), "Pre-write revocation changed anchor.");
            Check(registry.Advance(genesis, second, () => true) == CefLibraryAnchorRegistryFixture.Result.Refused,
                "Skipped anchor generation accepted.");
            Check(registry.Advance(genesis, first, () => true) == CefLibraryAnchorRegistryFixture.Result.FlushedAndObserved &&
                first.Matches(registry.ReadStable()), "Registry anchor flush/readback failed.");
            Check(registry.Advance(first, second, () => true) == CefLibraryAnchorRegistryFixture.Result.FlushedAndObserved &&
                second.Matches(registry.ReadStable()), "Second registry anchor update failed.");
            Check(registry.Advance(genesis, first, () => true) == CefLibraryAnchorRegistryFixture.Result.RecoveryRequired &&
                second.Matches(registry.ReadStable()), "Stale expected anchor overwrote latest.");
            Check(registry.Advance(first, second, () => true) == CefLibraryAnchorRegistryFixture.Result.RecoveryRequired,
                "Retired registry writer accepted retry.");
        }
        // Separate apphost owns the same named mutex. Retain the parent
        // handle across forced child termination to observe abandonment.
        foreach (bool abandon in new[] { false, true })
        {
            using var shared = CefLibraryAnchorRegistryFixture.Create(genesis);
            using var writerChild = Process.Start(new ProcessStartInfo
            {
                FileName = Environment.ProcessPath!,
                ArgumentList = { "--anchor-writer-fixture", shared.FixtureId.ToString("N"), abandon ? "abandon" : "release" },
                UseShellExecute = false, CreateNoWindow = true,
                RedirectStandardInput = true, RedirectStandardOutput = true
            }) ?? throw new InvalidOperationException("Cannot start fixture writer.");
            try
            {
                Check(await writerChild.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(10)) == "ready",
                    "Child writer did not acquire mutex.");
                Check(shared.Advance(genesis, first, () => true) == CefLibraryAnchorRegistryFixture.Result.Refused &&
                    genesis.Matches(shared.ReadStable()), "Cross-process writer contention changed anchor.");
                if (abandon) writerChild.Kill();
                else
                {
                    writerChild.StandardInput.WriteLine("exit");
                    writerChild.StandardInput.Flush();
                }
                await writerChild.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(10));
                if (abandon)
                {
                    Check(writerChild.ExitCode != 0, "Forced writer unexpectedly exited normally.");
                    var abandonedResult = shared.Advance(genesis, first, () => true, waitMilliseconds: 5000);
                    Check(genesis.Matches(shared.ReadStable()),
                        $"Abandoned writer changed anchor bytes: result={abandonedResult}.");
                    Check(abandonedResult == CefLibraryAnchorRegistryFixture.Result.RecoveryRequired,
                        $"Abandoned writer allowed anchor update or remained busy: result={abandonedResult}.");
                    Check(shared.Advance(genesis, first, () => true) == CefLibraryAnchorRegistryFixture.Result.RecoveryRequired,
                        "Abandoned writer silently retried.");
                }
                else
                {
                    Check(writerChild.ExitCode == 0, "Child writer failed.");
                    Check(shared.Advance(genesis, first, () => true, waitMilliseconds: 5000) ==
                        CefLibraryAnchorRegistryFixture.Result.FlushedAndObserved &&
                        first.Matches(shared.ReadStable()), "Released writer blocked normal update.");
                }
            }
            finally
            {
                if (!writerChild.HasExited)
                {
                    writerChild.Kill();
                    await writerChild.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(10));
                }
            }
        }
        Console.WriteLine("PASS: separate process writer contention, release and abandoned mutex refusal");
        foreach (var fault in new[] { CefLibraryAnchorRegistryFixture.Fault.BeforeFlush, CefLibraryAnchorRegistryFixture.Fault.AfterFlush })
        {
            using var interrupted = CefLibraryAnchorRegistryFixture.Create(genesis);
            Check(interrupted.Advance(genesis, first, () => true, fault) == CefLibraryAnchorRegistryFixture.Result.RecoveryRequired,
                "Interrupted registry update reported success.");
            // Visible candidate is evidence only, never proof of durability.
            Check(first.Matches(interrupted.ReadStable()), "Interrupted fixture candidate not observable.");
            Check(interrupted.Advance(first, second, () => true) == CefLibraryAnchorRegistryFixture.Result.RecoveryRequired &&
                first.Matches(interrupted.ReadStable()), "Uncertain registry update silently retried.");
        }
    }
    finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(root); }
    Console.WriteLine("PASS: disposable registry anchor flush/readback, stale and interrupted update refusal");
}

// Machine-reader ACL policy tested on a disposable user hive only.
{
    static byte[] Descriptor(string sddl)
    {
        var raw = new RawSecurityDescriptor(sddl);
        byte[] bytes = new byte[raw.BinaryLength];
        raw.GetBinaryForm(bytes, 0);
        return bytes;
    }
    void RefuseAnchor(Action action)
    {
        bool refused = false;
        try { action(); }
        catch (Exception error) when (error is UnauthorizedAccessException or InvalidDataException or
            System.ComponentModel.Win32Exception or System.Security.SecurityException)
        { refused = true; }
        Check(refused, "Unprotected anchor registry accepted.");
    }
    const string strict = "O:BAG:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)";
    CefLibraryAnchorRegistryReader.RequireDescriptor(Descriptor(strict));
    CefLibraryAnchorRegistryReader.RequireDescriptor(Descriptor("O:SYD:P(A;;KA;;;BA)(A;;KA;;;SY)"));
    foreach (string invalid in new[] {
        "O:BUG:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)",
        "O:BAG:BAD:(A;;KA;;;SY)(A;;KA;;;BA)",
        strict + "(A;;KR;;;BU)", strict + "(A;;KW;;;WD)",
        "O:BAG:BAD:P(A;;KA;;;SY)", "O:BAG:BAD:P(A;CI;KA;;;SY)(A;;KA;;;BA)",
        "O:BAG:BAD:P(A;;KA;;;SY)(A;;KR;;;BA)" })
        RefuseAnchor(() => CefLibraryAnchorRegistryReader.RequireDescriptor(Descriptor(invalid)));

    using var user = WindowsIdentity.GetCurrent();
    string sid = user.User!.Value;
    string fixtureSddl = "O:" + sid + "D:P(A;;KA;;;SY)(A;;KA;;;BA)" +
        (sid is "S-1-5-18" or "S-1-5-32-544" ? "" : "(A;;KA;;;" + sid + ")");
    var fixtureId = Guid.NewGuid();
    var store = Guid.NewGuid();
    byte[] blob = "synthetic-bound-root"u8.ToArray();
    var genesis = CefLibraryAnchorState.CreateGenesis(store, blob);
    string name = "VEIL.CefLibraryAnchor.AclFixture." + fixtureId.ToString("N");
    using var hive = Microsoft.Win32.RegistryKey.OpenBaseKey(Microsoft.Win32.RegistryHive.CurrentUser,
        Microsoft.Win32.RegistryView.Registry64);
    using var software = hive.OpenSubKey("SOFTWARE", writable: true)!;
    Microsoft.Win32.RegistryKey? root = null, leaf = null;
    Exception? trialFailure = null;
    try
    {
        root = CefLibraryAnchorAclFixture.CreateNew(software, name, fixtureSddl);
        leaf = CefLibraryAnchorAclFixture.CreateNew(root, store.ToString("N"), fixtureSddl);
        CefLibraryAnchorState Read() => CefLibraryAnchorRegistryReader.ReadFixture(fixtureId, sid, store, blob);
        RefuseAnchor(() => Read()); // no implicit enrollment
        leaf.SetValue("Anchor", genesis.CopyRecord(), Microsoft.Win32.RegistryValueKind.Binary);
        Check(genesis.Matches(Read()), "Protected anchor fixture did not read.");
        RefuseAnchor(() => CefLibraryAnchorRegistryReader.ReadFixture(fixtureId, sid, store, "wrong-root"u8));
        RefuseAnchor(() => CefLibraryAnchorRegistryReader.ReadFixture(fixtureId, sid, Guid.NewGuid(), blob));
        leaf.SetValue("Unexpected", 1);
        RefuseAnchor(() => Read());
        leaf.DeleteValue("Unexpected");
        root.SetValue("Unexpected", 1);
        RefuseAnchor(() => Read());
        root.DeleteValue("Unexpected");
        leaf.SetValue("Anchor", new byte[CefLibraryAnchorState.Size + 1], Microsoft.Win32.RegistryValueKind.Binary);
        RefuseAnchor(() => Read());
        leaf.SetValue("Anchor", genesis.CopyRecord(), Microsoft.Win32.RegistryValueKind.Binary);
        CefLibraryAnchorAclFixture.SetDacl(leaf, fixtureSddl + "(A;;KR;;;BU)");
        RefuseAnchor(() => Read());
        CefLibraryAnchorAclFixture.SetDacl(leaf, fixtureSddl);
        CefLibraryAnchorAclFixture.SetDacl(root, fixtureSddl + "(A;;KR;;;BU)");
        RefuseAnchor(() => Read());
        CefLibraryAnchorAclFixture.SetDacl(root, fixtureSddl);
        Check(genesis.Matches(Read()), "Restored anchor fixture did not read.");
        byte[] secret = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);
        try
        {
            using var key = CefLibraryKeyLease.Open(store, secret, () => true);
            byte[] envelope = key.Encode(1, genesis.CopyAnchor().Tag, "protected-write"u8);
            var next = key.ProposeAnchor(genesis, envelope);
            byte[] secondEnvelope = key.Encode(2, next.CopyAnchor().Tag, "next-write"u8);
            var second = key.ProposeAnchor(next, secondEnvelope);
            CefLibraryAnchorRegistryReader.WriteResult Advance(CefLibraryAnchorState expected, byte[] bytes,
                Func<bool> current, bool interrupt = false) =>
                CefLibraryAnchorRegistryReader.AdvanceFixture(fixtureId, sid, expected, blob, key, bytes, current, interrupt);
            Check(Advance(genesis, envelope, () => false) == CefLibraryAnchorRegistryReader.WriteResult.Refused &&
                genesis.Matches(Read()), "Denied protected writer changed anchor.");
            Check(Advance(genesis, secondEnvelope, () => true) == CefLibraryAnchorRegistryReader.WriteResult.RecoveryRequired &&
                genesis.Matches(Read()), "Unauthenticated successor changed anchor.");
            CefLibraryAnchorAclFixture.SetDacl(root, fixtureSddl + "(A;;KR;;;BU)");
            Check(Advance(genesis, envelope, () => true) == CefLibraryAnchorRegistryReader.WriteResult.RecoveryRequired,
                "Unprotected container allowed write.");
            CefLibraryAnchorAclFixture.SetDacl(root, fixtureSddl);
            Check(genesis.Matches(Read()), "Unprotected write altered anchor.");
            Check(Advance(genesis, envelope, () => true) == CefLibraryAnchorRegistryReader.WriteResult.FlushedAndObserved &&
                next.Matches(Read()), "Protected writer failed flush and readback.");
            Check(Advance(genesis, envelope, () => true) == CefLibraryAnchorRegistryReader.WriteResult.RecoveryRequired &&
                next.Matches(Read()), "Stale protected writer changed anchor.");
            Check(Advance(next, secondEnvelope, () => true, interrupt: true) == CefLibraryAnchorRegistryReader.WriteResult.RecoveryRequired &&
                second.Matches(Read()), "Interrupted protected writer reported success.");
        }
        finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(secret); }
        Console.WriteLine("PASS: protected existing-anchor write, stale/ACL refusal and interrupted readback");
    }
    catch (Exception error)
    {
        trialFailure = error;
        throw;
    }
    finally
    {
        try
        {
            // Delete only leaves successfully created by this test, not a
            // recursive tree or a pre-existing key on collision.
            if (leaf is not null)
            {
                leaf.Dispose();
                CefLibraryAnchorAclFixture.DeleteKnownLeaf(root!, store.ToString("N"));
            }
            if (root is not null)
            {
                root.Dispose();
                CefLibraryAnchorAclFixture.DeleteKnownLeaf(software, name);
            }
        }
        catch (Exception cleanupError)
        {
            if (trialFailure is not null)
                throw new AggregateException("ACL trial and cleanup both failed.", trialFailure, cleanupError);
            throw;
        }
        finally
        {
            leaf?.Dispose();
            root?.Dispose();
        }
    }
    Console.WriteLine("PASS: protected anchor registry reader descriptor, root binding and malformed layout refusal");
}

// Explicit new enrollment in a separate disposable container only.
{
    using var enrollmentIdentity = WindowsIdentity.GetCurrent();
    string sid = enrollmentIdentity.User!.Value;
    string descriptor = "O:" + sid + "D:P(A;;KA;;;SY)(A;;KA;;;BA)" +
        (sid is "S-1-5-18" or "S-1-5-32-544" ? "" : "(A;;KA;;;" + sid + ")");
    var fixture = Guid.NewGuid();
    var store = Guid.NewGuid();
    var partial = Guid.NewGuid();
    var denied = Guid.NewGuid();
    var revokedAfterCreate = Guid.NewGuid();
    var interruptedWrite = Guid.NewGuid();
    var interruptedFlush = Guid.NewGuid();
    byte[] blob = "synthetic-enrollment-root"u8.ToArray();
    byte[] digest = System.Security.Cryptography.SHA256.HashData(blob);
    string name = "VEIL.CefLibraryAnchor.AclFixture." + fixture.ToString("N");
    using var hive = Microsoft.Win32.RegistryKey.OpenBaseKey(Microsoft.Win32.RegistryHive.CurrentUser,
        Microsoft.Win32.RegistryView.Registry64);
    using var software = hive.OpenSubKey("SOFTWARE", writable: true)!;
    using (var root = CefLibraryAnchorAclFixture.CreateNew(software, name, descriptor))
    {
        try
        {
            CefLibraryAnchorRegistryReader.WriteResult Enroll(Guid enrollmentStoreId, byte[] hash, Func<bool> fresh, bool interrupt = false,
                bool afterWrite = false, bool afterFlush = false) =>
                CefLibraryAnchorRegistryReader.EnrollFixture(fixture, sid, enrollmentStoreId, blob, hash, fresh,
                    interrupt, afterWrite, afterFlush);
            Check(Enroll(denied, new byte[32], () => true) == CefLibraryAnchorRegistryReader.WriteResult.Refused &&
                root.SubKeyCount == 0, "Wrong enrollment digest created key.");
            Check(Enroll(denied, digest, () => false) == CefLibraryAnchorRegistryReader.WriteResult.Refused &&
                root.SubKeyCount == 0, "Denied enrollment created key.");
            int checks = 0;
            Check(Enroll(denied, digest, () => ++checks == 1) == CefLibraryAnchorRegistryReader.WriteResult.Refused &&
                root.SubKeyCount == 0, "Revoked enrollment created key.");
            Check(Enroll(store, digest, () => true) == CefLibraryAnchorRegistryReader.WriteResult.FlushedAndObserved,
                "Explicit enrollment failed.");
            var genesis = CefLibraryAnchorRegistryReader.ReadFixture(fixture, sid, store, blob);
            Check(genesis.Generation == 0 && genesis.Matches(CefLibraryAnchorState.CreateGenesis(store, blob)),
                "Enrollment readback mismatch.");
            Check(Enroll(store, digest, () => true) == CefLibraryAnchorRegistryReader.WriteResult.RecoveryRequired &&
                genesis.Matches(CefLibraryAnchorRegistryReader.ReadFixture(fixture, sid, store, blob)),
                "Existing anchor enrollment overwritten.");
            Check(Enroll(partial, digest, () => true, interrupt: true) == CefLibraryAnchorRegistryReader.WriteResult.RecoveryRequired,
                "Interrupted enrollment reported success.");
            using (var incomplete = root.OpenSubKey(partial.ToString("N")))
                Check(incomplete is not null && incomplete.ValueCount == 0, "Partial enrollment evidence missing.");
            Check(Enroll(partial, digest, () => true) == CefLibraryAnchorRegistryReader.WriteResult.RecoveryRequired,
                "Partial enrollment automatically repaired.");
            int postCreateChecks = 0;
            Check(Enroll(revokedAfterCreate, digest, () => ++postCreateChecks <= 2) ==
                CefLibraryAnchorRegistryReader.WriteResult.RecoveryRequired && postCreateChecks == 3,
                "Post-create revocation was not treated as uncertain.");
            using (var revokedLeaf = root.OpenSubKey(revokedAfterCreate.ToString("N")))
                Check(revokedLeaf is not null && revokedLeaf.ValueCount == 0, "Post-create revocation lost partial evidence.");
            Check(Enroll(revokedAfterCreate, digest, () => true) == CefLibraryAnchorRegistryReader.WriteResult.RecoveryRequired,
                "Post-create revocation allowed re-enrollment.");
            foreach (var interruptedStore in new[] { interruptedWrite, interruptedFlush })
            {
                Check(Enroll(interruptedStore, digest, () => true, afterWrite: interruptedStore == interruptedWrite,
                    afterFlush: interruptedStore == interruptedFlush) == CefLibraryAnchorRegistryReader.WriteResult.RecoveryRequired,
                    "Interrupted value publication reported success.");
                var observedGenesis = CefLibraryAnchorRegistryReader.ReadFixture(fixture, sid, interruptedStore, blob);
                Check(CefLibraryAnchorState.CreateGenesis(interruptedStore, blob).Matches(observedGenesis),
                    "Interrupted value publication lost observed genesis.");
                Check(Enroll(interruptedStore, digest, () => true) == CefLibraryAnchorRegistryReader.WriteResult.RecoveryRequired &&
                    observedGenesis.Matches(CefLibraryAnchorRegistryReader.ReadFixture(fixture, sid, interruptedStore, blob)),
                    "Interrupted value publication allowed overwrite.");
            }
        }
        finally
        {
            // All names belong to this uniquely created disposable container.
            foreach (var enrollmentStoreId in new[] { store, partial, denied, revokedAfterCreate, interruptedWrite, interruptedFlush })
            {
                using var enrollmentLeaf = root.OpenSubKey(enrollmentStoreId.ToString("N"));
                if (enrollmentLeaf is null) continue;
                enrollmentLeaf.Dispose();
                CefLibraryAnchorAclFixture.DeleteKnownLeaf(root, enrollmentStoreId.ToString("N"));
            }
        }
    }
    CefLibraryAnchorAclFixture.DeleteKnownLeaf(software, name);
    Console.WriteLine("PASS: explicit anchor enrollment, digest/authority refusal and partial enrollment preservation");
}

// Same strict parser compiled in both ordinary and diagnostic configurations.
const string probeRequest = """{"command":"ProbeCefSuspended","volumeId":"synthetic"}""";
#if VEIL_CEF_DIAGNOSTIC_IPC
using (var probe = Protocol.Parse(System.Text.Encoding.UTF8.GetBytes(probeRequest)))
    Check(probe.Command == BrokerCommand.ProbeCefSuspended && probe.Secret is null &&
        probe.ChildHandle is null, "Diagnostic command rejected.");
var lockedProbe = new BackendStatus(true, "synthetic-guid", true, true, false, true, ReadyToUnlock: true);
using (var receipt = JsonDocument.Parse(Protocol.CefSuspendedProbeVerified(lockedProbe)))
    Check(receipt.RootElement.GetProperty("cefSuspendedProbeVerified").GetBoolean() &&
        receipt.RootElement.GetProperty("volumeGuid").GetString() == "synthetic-guid",
        "Diagnostic receipt mismatch.");
Reject(() => Protocol.CefSuspendedProbeVerified(lockedProbe with { Unlocked = true }));
#else
RejectProbe(probeRequest);
#endif
foreach (string malformed in new[] {
    """{"command":"ProbeCefSuspended","volumeId":"synthetic","path":"synthetic"}""",
    """{"command":"ProbeCefSuspended","volumeId":"synthetic","childHandle":"1"}""",
    """{"command":"ProbeCefSuspended","volumeId":"synthetic","secret":"synthetic"}""",
    """{"command":"ProbeCefSuspended","volumeId":"synthetic","baseline":"synthetic"}"""
})
    RejectProbe(malformed);
static void RejectProbe(string json)
{
    bool rejected = false;
    try { using var parsed = Protocol.Parse(System.Text.Encoding.UTF8.GetBytes(json)); }
    catch (ProtocolException error) { rejected = error.Code == "BadRequest"; }
    Check(rejected, "Unexpected diagnostic wire request accepted.");
}
Console.WriteLine("PASS: diagnostic IPC configuration boundary and strict request fields");
const string runtimeRequest = """{"command":"CheckCefRuntimeAuthority","volumeId":"synthetic"}""";
#if VEIL_CEF_DIAGNOSTIC_IPC
using (var runtime = Protocol.Parse(System.Text.Encoding.UTF8.GetBytes(runtimeRequest)))
    Check(runtime.Command == BrokerCommand.CheckCefRuntimeAuthority && runtime.Secret is null &&
        runtime.ChildHandle is null, "Invalid runtime authority request.");
Check(System.Text.Encoding.UTF8.GetString(Protocol.CefRuntimeAuthorityCurrent()) ==
    """{"ok":true,"cefRuntimeAuthorityCurrent":true}""", "Runtime authority receipt mismatch.");
#else
RejectProbe(runtimeRequest);
#endif
foreach (string malformed in new[] {
    """{"command":"CheckCefRuntimeAuthority","volumeId":"synthetic","childHandle":"1"}""",
    """{"command":"CheckCefRuntimeAuthority","volumeId":"synthetic","secret":"synthetic"}""",
    """{"command":"CheckCefRuntimeAuthority","volumeId":"synthetic","role":"browser"}""",
    """{"command":"CheckCefRuntimeAuthority","volumeId":"synthetic","pid":"1"}"""
}) RejectProbe(malformed);
if (args is ["--diagnostic-wire-only"]) return 0;

CefRoleTokenPolicyTests.Run();
CefCommandRoleTests.Run();
CefMitigationTests.Run();
CefSystemModuleVerifierTests.Run();

// Refusal before any file open or process creation. The test is independent
// of signed installed runtime, elevation or machine trust provisioning.
foreach (string invalidPath in new[] { "", "relative.exe", @"\\server\share\cef.exe", @"\rooted-not-qualified.exe",
    Path.Combine(Path.GetTempPath(), "cef.dll") })
{
    bool refused = false;
    try { using var invalid = CefPinnedImage.OpenVerifiedBeforeCreation(invalidPath, new CefImageDigest(new string('0', 64))); }
    catch (UnauthorizedAccessException) { refused = true; }
    if (!refused) throw new InvalidOperationException("Invalid pre-creation executable path accepted.");
}
Console.WriteLine("PASS: invalid pre-creation executable paths refused");

// Synthetic protection snapshots; never claim that the CI disk is
// encrypted. Use a deliberately unrelated volume GUID for actual refusal.
string expectedVolume = @"\\?\Volume{" + Guid.NewGuid().ToString("D") + @"}\";
var protectedState = new BackendStatus(true, expectedVolume, true, true, true, true);
CefProtectedDirectoryLease.RequireRegisteredProtection(expectedVolume, protectedState);
foreach (var bad in new[] { protectedState with { Attached = false },
    protectedState with { Unlocked = false }, protectedState with { FullyEncrypted = false },
    protectedState with { ProtectionOn = false }, protectedState with { ProtectorPresent = false },
    protectedState with { VolumeGuid = @"\\?\Volume{" + Guid.NewGuid().ToString("D") + @"}\" } })
{
    bool rejected = false;
    try { CefProtectedDirectoryLease.RequireRegisteredProtection(expectedVolume, bad); }
    catch (UnauthorizedAccessException) { rejected = true; }
    Check(rejected, "Unprotected or unrelated volume snapshot accepted.");
}
string directoryFixture = Path.Combine(Path.GetTempPath(), "veil-cef-directory-" + Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(directoryFixture);
try
{
    bool rejected = false;
    try { using var pin = CefProtectedDirectoryLease.Open(directoryFixture, expectedVolume, () => protectedState); }
    catch (UnauthorizedAccessException) { rejected = true; }
    Check(rejected, "Unrelated actual directory volume accepted.");
}
finally { Directory.Delete(directoryFixture); }
Console.WriteLine("PASS: synthetic protection state and actual wrong-volume directory refusal");

// Real filesystem handles, synthetic backend protection status. The
// actual CI disk is not asserted to be BitLocker protected.
string profileFixture = Path.Combine(Path.GetTempPath(), "veil-cef-profile-" + Guid.NewGuid().ToString("N"));
string driveRoot = Path.GetPathRoot(profileFixture)!;
var volumeBuffer = new System.Text.StringBuilder(64);
Check(GetVolumeNameForVolumeMountPointW(driveRoot, volumeBuffer, (uint)volumeBuffer.Capacity),
    "Cannot identify fixture volume.");
string fixtureVolume = volumeBuffer.ToString();
var fixtureStatus = new BackendStatus(true, fixtureVolume, true, true, true, true);
CefLibraryCommitWindowsFixture.Run(fixtureVolume, fixtureStatus);
CefLibraryEnrollmentWindowsFixture.Run();
CefLibraryEnrollmentApprovalTests.Run();
CefLibraryRecoveryJournalRegistryTests.Run();
CefLibraryRecoveryClaimRegistryTests.Run();
CefLibraryRecoveryReviewerTrustTests.Run();
CefLibraryRecoveryPackageWindowsTests.Run();
await CefRecoveryMaintenanceTransportTests.Run();
await CefMigrationAdministratorTransportTests.Run();
await CefMigrationLocalEndpointTests.Run();
await CefMigrationReviewEndpointTests.RunAsync();
await CefMigrationReviewerLifetimeTests.RunAsync();
CefMigrationReviewerAuthorityTests.Run();
await CefMigrationReviewTrustWindowsTests.RunAsync();
CefMigrationApprovalWindowsTests.Run();
CefMigrationRecoveryObservationTests.Run();
CefMigrationRecoveryConsumptionWindowsTests.Run();
CefMigrationJointRecoveryTests.Run();
CefLegacyMigrationSourceWindowsTests.Run(fixtureVolume, fixtureStatus);
CefMigrationJointWindowsTests.Run(fixtureVolume, fixtureStatus);
CefLibraryJournalCrashFixture.Run(fixtureVolume);
string fixtureWindows = Path.Combine(driveRoot, "veil-synthetic-system-" + Guid.NewGuid().ToString("N"));
CefLibraryInitializationWindowsFixture.Run(fixtureVolume, fixtureStatus, fixtureWindows);
var profileLayout = new CefProfileLayout(profileFixture);
bool authority = true;
Directory.CreateDirectory(profileFixture);
try
{
    foreach (string path in profileLayout.Directories) Directory.CreateDirectory(path);
    using (var profile = CefProtectedProfileLease.Open(profileFixture, fixtureVolume,
        fixtureWindows, () => fixtureStatus, () => authority))
    {
        Reject(() => profile.VerifiedExclusiveEnvironment());
        var plan = profile.VerifiedEnvironment();
        Check(plan.Count == 7 && plan["TEMP"] == profileLayout.Scratch &&
            plan[CefChildEnvironmentPlan.RootKey] == profileLayout.EngineRoot &&
            plan[CefChildEnvironmentPlan.CacheKey] == profileLayout.Cache &&
            plan[CefChildEnvironmentPlan.LogKey] == profileLayout.LogFile,
            "Retained profile environment mismatch.");
        profile.RequireCurrent();
        authority = false;
        Reject(() => profile.RequireCurrent());
        authority = true;
        Reject(() => profile.RequireCurrent());
    }
    using (var profile = CefProtectedProfileLease.Open(profileFixture, fixtureVolume,
        fixtureWindows, () => fixtureStatus, () => authority))
    {
        File.WriteAllText(profileLayout.LogFile, "synthetic");
        Reject(() => profile.VerifiedEnvironment());
        File.Delete(profileLayout.LogFile);
        Reject(() => profile.RequireCurrent());
    }
    // Existing regular log and nested regular files can be observed
    // without modifying their data. A new hard link must retire the lease.
    string nested = Path.Combine(profileLayout.Cache, "nested");
    Directory.CreateDirectory(nested);
    string payload = Path.Combine(nested, "data.bin");
    string alias = Path.Combine(profileLayout.Scratch, "alias.bin");
    File.WriteAllText(payload, "synthetic-data");
    File.WriteAllText(profileLayout.LogFile, "synthetic-log");
    using (var profile = CefProtectedProfileLease.Open(profileFixture, fixtureVolume,
        fixtureWindows, () => fixtureStatus, () => authority))
    {
        profile.RequireCurrent();
        Check(File.ReadAllText(profileLayout.LogFile) == "synthetic-log" &&
            File.ReadAllText(payload) == "synthetic-data", "Profile inspection modified data.");
        Check(CreateHardLinkW(alias, payload, IntPtr.Zero), "Cannot create fixture hard link.");
        Reject(() => profile.RequireCurrent());
        File.Delete(alias);
        Reject(() => profile.RequireCurrent());
    }
    Check(CreateHardLinkW(alias, profileLayout.LogFile, IntPtr.Zero), "Cannot create fixture log hard link.");
    Reject(() =>
    {
        using var linked = CefProtectedProfileLease.Open(profileFixture, fixtureVolume,
            fixtureWindows, () => fixtureStatus, () => authority);
    });
    File.Delete(alias);
    File.Delete(profileLayout.LogFile);
    Directory.Delete(nested, recursive: true);
    // Broker requires an existing regular single-link lock. It must not
    // manufacture one or defeat a desktop's existing FileShare.None open.
    string profileLockPath = Path.Combine(profileFixture, "profile.lock");
    using (var missingLock = CefProtectedProfileLease.Open(profileFixture, fixtureVolume,
        fixtureWindows, () => fixtureStatus, () => authority))
    {
        Reject(() => missingLock.AcquireExclusiveLock());
        Check(!File.Exists(profileLockPath), "Broker created a missing profile lock.");
    }
    File.WriteAllText(profileLockPath, "original-lock");
    // Installed-style broker-first acquisition must refuse a busy lock
    // before inspecting missing CEF descendants. No actual installed
    // broker or encrypted volume is used in this fixture.
    Directory.Delete(profileLayout.Cache);
    using (var busy = new FileStream(profileLockPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
    {
        bool busyRefused = false;
        try
        {
            using var blocked = CefProtectedProfileLease.OpenExclusive(profileFixture, fixtureVolume,
                fixtureWindows, () => fixtureStatus, () => authority);
        }
        catch (System.ComponentModel.Win32Exception error) when (error.NativeErrorCode == 32)
        { busyRefused = true; }
        Check(busyRefused, "Broker-first open inspected missing descendants before refusing busy lock.");
    }
    bool incompleteRefused = false;
    try
    {
        using var incomplete = CefProtectedProfileLease.OpenExclusive(profileFixture, fixtureVolume,
            fixtureWindows, () => fixtureStatus, () => authority);
    }
    catch (System.ComponentModel.Win32Exception) { incompleteRefused = true; }
    Check(incompleteRefused && !Directory.Exists(profileLayout.Cache),
        "Broker-first open accepted or created a missing descendant.");
    // Failed acquisition must release the lock rather than strand it.
    using (var recovered = new FileStream(profileLockPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        Check(recovered.Length > 0, "Failed broker-first acquisition lost lock contents.");
    Directory.CreateDirectory(profileLayout.Cache);
    using (var first = CefProtectedProfileLease.OpenExclusive(profileFixture, fixtureVolume,
        fixtureWindows, () => fixtureStatus, () => authority))
    {
        Check(first.VerifiedExclusiveEnvironment().Count == 7,
            "Broker-first lease did not hold the exclusive lock.");
        Reject(() =>
        {
            using var blocked = CefProtectedProfileLease.OpenExclusive(profileFixture, fixtureVolume,
                fixtureWindows, () => fixtureStatus, () => authority);
        });
        first.RequireCurrent();
    }
    Console.WriteLine("PASS: broker-first profile lock ordering, contention and failed-open release");
    // A fresh generation is required. Once an existing owner is retired,
    // a matching later status must not revive it or release its lock early.
    using (var retiredProfile = CefProtectedProfileLease.OpenExclusive(profileFixture, fixtureVolume,
        fixtureWindows, () => fixtureStatus, () => authority))
    {
        authority = false;
        Reject(() => retiredProfile.VerifiedExclusiveEnvironment());
        authority = true;
        Reject(() => retiredProfile.VerifiedExclusiveEnvironment());
        Reject(() =>
        {
            using var refused = CefProtectedProfileLease.OpenExclusive(profileFixture, fixtureVolume,
                fixtureWindows, () => fixtureStatus, () => authority);
        });
    }
    using (var freshProfile = CefProtectedProfileLease.OpenExclusive(profileFixture, fixtureVolume,
        fixtureWindows, () => fixtureStatus, () => authority))
        Check(freshProfile.VerifiedExclusiveEnvironment().Count == 7,
            "Fresh profile owner could not acquire after retired owner disposal.");
    Console.WriteLine("PASS: retired broker-first profile refuses revival and retains exclusive lock until disposal");
    // Fixed library inspection exercises real Windows file handles on a
    // synthetic directory and fake protected status. It does not write
    // through the broker or establish actual BitLocker protection.
    string libraryPath = profileLayout.LibraryFile;
    string libraryStage = profileLayout.LibraryStageFile;
    Check(libraryPath == Path.Combine(profileLayout.EngineRoot, "library-state.json") &&
        libraryStage == Path.Combine(profileLayout.EngineRoot, "library-state.stage"),
        "Library paths escaped fixed CEF layout.");
    File.WriteAllText(libraryPath, "committed-synthetic");
    File.WriteAllText(libraryStage, "staged-synthetic");
    using (var readOnlyProfile = CefProtectedProfileLease.Open(profileFixture, fixtureVolume,
        fixtureWindows, () => fixtureStatus, () => authority))
        Reject(() => readOnlyProfile.InspectLibraryFiles());
    using (var libraryProfile = CefProtectedProfileLease.OpenExclusive(profileFixture, fixtureVolume,
        fixtureWindows, () => fixtureStatus, () => authority))
    using (var inspection = libraryProfile.InspectLibraryFiles())
    {
        inspection.RequireCurrent();
        bool moveRefused = false;
        try { File.Move(libraryStage, libraryPath, overwrite: true); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException) { moveRefused = true; }
        Check(moveRefused && File.ReadAllText(libraryPath) == "committed-synthetic" &&
            File.ReadAllText(libraryStage) == "staged-synthetic", "Inspection pins allowed replacement.");
        inspection.RequireCurrent();
        authority = false;
        Reject(() => inspection.RequireCurrent());
        authority = true;
        Reject(() => inspection.RequireCurrent());
        Reject(() => libraryProfile.InspectLibraryFiles());
    }
    string libraryAlias = Path.Combine(profileFixture, "library-alias");
    using (var linkedLibrary = CefProtectedProfileLease.OpenExclusive(profileFixture, fixtureVolume,
        fixtureWindows, () => fixtureStatus, () => authority))
    {
        Check(CreateHardLinkW(libraryAlias, libraryStage, IntPtr.Zero), "Cannot create library fixture hard link.");
        Reject(() => linkedLibrary.InspectLibraryFiles());
        File.Delete(libraryAlias);
        Reject(() => linkedLibrary.InspectLibraryFiles());
    }
    File.Delete(libraryStage);
    using (var missingStage = CefProtectedProfileLease.OpenExclusive(profileFixture, fixtureVolume,
        fixtureWindows, () => fixtureStatus, () => authority))
    {
        Reject(() => missingStage.InspectLibraryFiles());
        Check(!File.Exists(libraryStage) && File.ReadAllText(libraryPath) == "committed-synthetic",
            "Inspection manufactured missing staging file or changed committed bytes.");
        Reject(() => missingStage.InspectLibraryFiles());
    }
    File.Delete(libraryPath);
    Console.WriteLine("PASS: fixed CEF library file inspection, replacement refusal and terminal revocation");
    // Native handle-based first publication. Never invoked by installed broker.
    File.WriteAllText(libraryStage, "first-publication-synthetic");
    File.WriteAllText(libraryPath, "existing-synthetic");
    Check(!CefProtectedDirectoryLease.TryPublishNewLibraryFixture(profileLayout.EngineRoot, fixtureVolume,
        () => fixtureStatus, () => authority) && File.ReadAllText(libraryPath) == "existing-synthetic" &&
        File.ReadAllText(libraryStage) == "first-publication-synthetic", "Native rename overwrote existing destination.");
    File.Delete(libraryPath);
    int publicationChecks = 0;
    Check(!CefProtectedDirectoryLease.TryPublishNewLibraryFixture(profileLayout.EngineRoot, fixtureVolume,
        () => fixtureStatus, () => ++publicationChecks == 1) &&
        !File.Exists(libraryPath) && File.Exists(libraryStage), "Revocation did not stop native rename.");
    Check(CreateHardLinkW(libraryAlias, libraryStage, IntPtr.Zero), "Cannot create publication hard link.");
    Reject(() => CefProtectedDirectoryLease.TryPublishNewLibraryFixture(profileLayout.EngineRoot, fixtureVolume,
        () => fixtureStatus, () => authority));
    File.Delete(libraryAlias);
    Check(!File.Exists(libraryPath) && File.ReadAllText(libraryStage) == "first-publication-synthetic",
        "Linked staging file was published.");
    using (var busyStage = new FileStream(libraryStage, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite))
        Reject(() => CefProtectedDirectoryLease.TryPublishNewLibraryFixture(profileLayout.EngineRoot, fixtureVolume,
            () => fixtureStatus, () => authority));
    Check(!File.Exists(libraryPath) && File.Exists(libraryStage), "Busy staging file was published.");
    Check(CefProtectedDirectoryLease.TryPublishNewLibraryFixture(profileLayout.EngineRoot, fixtureVolume,
        () => fixtureStatus, () => authority) && !File.Exists(libraryStage) &&
        File.ReadAllText(libraryPath) == "first-publication-synthetic", "Native handle first publication failed.");
    File.Delete(libraryPath);
    Console.WriteLine("PASS: test-only native CEF first publication, collision and source refusal");
    // Legacy overwrite is intentionally explored only in the disposable
    // fixture. The successful unpinned case is NOT proof of race safety.
    File.WriteAllText(libraryPath, "replacement-original");
    File.WriteAllText(libraryStage, "replacement-next");
    bool OriginalPair() => File.ReadAllText(libraryPath) == "replacement-original" &&
        File.ReadAllText(libraryStage) == "replacement-next";
    bool ProbeReplacement(bool retainDestination, Func<bool>? current = null) =>
        CefProtectedDirectoryLease.ProbeLibraryReplacementFixture(profileLayout.EngineRoot, fixtureVolume,
            () => fixtureStatus, current ?? (() => authority), retainDestination);
    Check(!ProbeReplacement(true) && OriginalPair(), "Pinned destination was overwritten.");
    int replacementChecks = 0;
    Check(!ProbeReplacement(false, () => ++replacementChecks == 1) && OriginalPair(),
        "Revoked replacement modified data.");
    Check(CreateHardLinkW(libraryAlias, libraryPath, IntPtr.Zero), "Cannot link replacement destination.");
    try { Reject(() => ProbeReplacement(false)); }
    finally { File.Delete(libraryAlias); }
    Check(OriginalPair(), "Linked destination was overwritten.");
    using (var busyTarget = new FileStream(libraryPath, FileMode.Open, FileAccess.Read, FileShare.Read))
        Check(!ProbeReplacement(false) && OriginalPair(), "Busy destination was overwritten.");
    Check(ProbeReplacement(false) && !File.Exists(libraryStage) &&
        File.ReadAllText(libraryPath) == "replacement-next", "Controlled unpinned replacement failed.");
    File.Delete(libraryPath);
    Console.WriteLine("PASS: test-only legacy replacement boundary (pinned refusal, unpinned fixture success)");
    // Dedicated disposable namespace: committed generations stay pinned.
    // A colliding final name inserted after observation must remain intact.
    string generationRoot = Path.Combine(profileLayout.EngineRoot, "library-generations-fixture");
    Directory.CreateDirectory(generationRoot);
    string GenerationPath(int n, bool stage = false) =>
        Path.Combine(generationRoot, CefLibraryGenerationCatalog.Name(n, stage));
    bool PublishGeneration(int minimum, Func<bool>? current = null) =>
        CefProtectedDirectoryLease.ProbeLibraryGenerationFixture(generationRoot, fixtureVolume,
            () => fixtureStatus, current ?? (() => authority), minimum);
    File.WriteAllText(GenerationPath(1, true), "generation-one");
    Check(PublishGeneration(0) && !File.Exists(GenerationPath(1, true)) &&
        File.ReadAllText(GenerationPath(1)) == "generation-one", "First immutable generation failed.");
    using (var previous = new FileStream(GenerationPath(1), FileMode.Open, FileAccess.Read, FileShare.Read))
    {
        File.WriteAllText(GenerationPath(2, true), "generation-two");
        Check(PublishGeneration(1) && File.ReadAllText(GenerationPath(1)) == "generation-one" &&
            File.ReadAllText(GenerationPath(2)) == "generation-two", "Pinned previous generation blocked append.");
        File.WriteAllText(GenerationPath(3, true), "generation-three");
        int generationChecks = 0;
        Check(!PublishGeneration(2, () => ++generationChecks == 1) &&
            File.Exists(GenerationPath(3, true)) && !File.Exists(GenerationPath(3)),
            "Revoked generation was published.");
        generationChecks = 0;
        Check(!PublishGeneration(2, () =>
        {
            if (++generationChecks == 2) File.WriteAllText(GenerationPath(3), "competing-final");
            return true;
        }) && File.ReadAllText(GenerationPath(3)) == "competing-final" &&
            File.ReadAllText(GenerationPath(3, true)) == "generation-three",
            "Generation collision overwrote an existing file.");
        File.Delete(GenerationPath(3));
        File.Delete(GenerationPath(3, true));
    }
    var snapshotGenesis = CefLibraryAnchorState.CreateGenesis(Guid.NewGuid(), "synthetic-snapshot-root"u8);
    string linkedGeneration = Path.Combine(profileLayout.EngineRoot, "linked-generation");
    Check(CreateHardLinkW(linkedGeneration, GenerationPath(1), IntPtr.Zero), "Cannot create snapshot hard link.");
    try
    {
        Reject(() => CefProtectedDirectoryLease.LibraryRecoverySnapshot.Open(generationRoot, fixtureVolume,
            () => fixtureStatus, () => authority, snapshotGenesis));
    }
    finally
    {
        File.Delete(linkedGeneration);
    }
    void RejectRepeatedPublication(Action publish)
    {
        try { publish(); }
        catch (InvalidOperationException error) when (error.Message == "Stage publication already attempted.") { return; }
        throw new InvalidOperationException("Repeated stage publication accepted.");
    }
    // A closed existing stage must be refused by FILE_CREATE itself,
    // not merely by the exclusive share mode of another open handle.
    File.WriteAllText(GenerationPath(3, true), "closed-existing-stage");
    Reject(() => CefProtectedDirectoryLease.LibraryStage.Create(generationRoot, fixtureVolume,
        () => fixtureStatus, () => authority, 3, "overwrite-attempt"u8));
    Check(File.ReadAllText(GenerationPath(3, true)) == "closed-existing-stage",
        "Relative create overwrote closed existing stage.");
    File.Delete(GenerationPath(3, true));
    Directory.CreateDirectory(GenerationPath(3, true));
    Reject(() => CefProtectedDirectoryLease.LibraryStage.Create(generationRoot, fixtureVolume,
        () => fixtureStatus, () => authority, 3, "directory-overwrite-attempt"u8));
    Check(Directory.Exists(GenerationPath(3, true)), "Relative create replaced directory.");
    Directory.Delete(GenerationPath(3, true));
    Reject(() => CefProtectedDirectoryLease.LibraryStage.Create(generationRoot, fixtureVolume,
        () => fixtureStatus, () => false, 3, "denied-create"u8));
    Check(!File.Exists(GenerationPath(3, true)), "Denied relative creation left a stage.");
    using (var retainedStage = CefProtectedDirectoryLease.LibraryStage.Create(generationRoot, fixtureVolume,
        () => fixtureStatus, () => authority, 3, "retained-stage"u8))
    {
        Reject(() => CefProtectedDirectoryLease.LibraryStage.Create(generationRoot, fixtureVolume,
            () => fixtureStatus, () => authority, 3, "overwrite-attempt"u8));
        File.WriteAllText(GenerationPath(3), "competing-final");
        Reject(() => retainedStage.Publish());
        RejectRepeatedPublication(retainedStage.Publish);
    }
    Check(File.ReadAllText(GenerationPath(3, true)) == "retained-stage" &&
        File.ReadAllText(GenerationPath(3)) == "competing-final", "Retained stage collision modified evidence.");
    File.Delete(GenerationPath(3, true));
    File.Delete(GenerationPath(3));
    bool stageAuthority = true;
    using (var revokedStage = CefProtectedDirectoryLease.LibraryStage.Create(generationRoot, fixtureVolume,
        () => fixtureStatus, () => stageAuthority, 3, "revoked-stage"u8))
    {
        stageAuthority = false;
        Reject(() => revokedStage.Publish());
        stageAuthority = true;
        RejectRepeatedPublication(revokedStage.Publish);
    }
    Check(File.ReadAllText(GenerationPath(3, true)) == "revoked-stage" &&
        !File.Exists(GenerationPath(3)), "Revoked stage publication modified evidence.");
    File.Delete(GenerationPath(3, true));
    Directory.Delete(generationRoot, recursive: true);
    Console.WriteLine("PASS: test-only immutable generation append with retained prior file and collision refusal");
    using (var desktopLock = new FileStream(profileLockPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
    using (var competing = CefProtectedProfileLease.Open(profileFixture, fixtureVolume,
        fixtureWindows, () => fixtureStatus, () => authority))
    {
        Reject(() => competing.AcquireExclusiveLock());
        desktopLock.Dispose();
        Reject(() => competing.AcquireExclusiveLock());
    }
    using (var owned = CefProtectedProfileLease.Open(profileFixture, fixtureVolume,
        fixtureWindows, () => fixtureStatus, () => authority))
    {
        owned.AcquireExclusiveLock();
        owned.RequireCurrent();
        Check(owned.VerifiedExclusiveEnvironment().Count == 7,
            "Exclusive owner could not obtain protected environment.");
        using var competing = CefProtectedProfileLease.Open(profileFixture, fixtureVolume,
            fixtureWindows, () => fixtureStatus, () => authority);
        Reject(() => competing.AcquireExclusiveLock());
        Reject(() => owned.AcquireExclusiveLock());
        owned.RequireCurrent();
    }
    // Use the actual profile pin as a prerequisite of the shared drain
    // lifetime. Failed exit proof must not release the exclusive handle.
    using (var retainedProfile = CefProtectedProfileLease.Open(profileFixture, fixtureVolume,
        fixtureWindows, () => fixtureStatus, () => authority))
    {
        retainedProfile.AcquireExclusiveLock();
        var retained = new CefRetainedLifetime(retainedProfile);
        Check(!retained.TryRelease(() => false), "Unconfirmed drain released the profile.");
        using (var competing = CefProtectedProfileLease.Open(profileFixture, fixtureVolume,
            fixtureWindows, () => fixtureStatus, () => authority))
            Reject(() => competing.AcquireExclusiveLock());
        retainedProfile.RequireCurrent();
        Check(retained.TryRelease(() => true), "Confirmed synthetic drain did not release profile.");
        using var next = CefProtectedProfileLease.Open(profileFixture, fixtureVolume,
            fixtureWindows, () => fixtureStatus, () => authority);
        next.AcquireExclusiveLock();
        next.RequireCurrent();
    }
    Console.WriteLine("PASS: exclusive profile retained until synthetic exit proof");
    Check(File.ReadAllText(profileLockPath) == "original-lock",
        "Broker modified the profile lock contents.");
    // Put the alias outside the CEF subtree so the assertion specifically
    // exercises the lock-file check, not the earlier subtree refusal.
    string lockAlias = Path.Combine(profileFixture, "profile-lock-alias");
    Check(CreateHardLinkW(lockAlias, profileLockPath, IntPtr.Zero), "Cannot create fixture lock hard link.");
    using (var linkedLock = CefProtectedProfileLease.Open(profileFixture, fixtureVolume,
        fixtureWindows, () => fixtureStatus, () => authority))
        Reject(() => linkedLock.AcquireExclusiveLock());
    File.Delete(lockAlias);

    // Real separate process holding the existing lock. A busy attempt
    // retires permanently; a new lease may acquire only after that owner
    // exits. This is contention behavior, NOT a gapless transfer protocol.
    using (var lockOwner = Process.Start(new ProcessStartInfo
    {
        FileName = Environment.ProcessPath!,
        UseShellExecute = false, RedirectStandardInput = true, RedirectStandardOutput = true,
        CreateNoWindow = true, ArgumentList = { "--profile-lock-fixture", profileLockPath },
    }) ?? throw new InvalidOperationException("Missing profile lock fixture process."))
    {
        try
        {
            Check(await lockOwner.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(10)) == "ready",
                "Profile lock fixture not ready.");
            using var refused = CefProtectedProfileLease.Open(profileFixture, fixtureVolume,
                fixtureWindows, () => fixtureStatus, () => authority);
            Reject(() => refused.AcquireExclusiveLock());
            Reject(() => refused.VerifiedExclusiveEnvironment());
            await lockOwner.StandardInput.WriteLineAsync("exit");
            Check(lockOwner.WaitForExit(10000) && lockOwner.ExitCode == 0, "Profile lock owner did not exit.");
            Reject(() => refused.AcquireExclusiveLock());
            using var fresh = CefProtectedProfileLease.Open(profileFixture, fixtureVolume,
                fixtureWindows, () => fixtureStatus, () => authority);
            fresh.AcquireExclusiveLock();
            Check(fresh.VerifiedExclusiveEnvironment().Count == 7, "Fresh owner could not acquire released lock.");
        }
        finally
        {
            if (!lockOwner.HasExited) { lockOwner.Kill(); lockOwner.WaitForExit(10000); }
        }
    }
    // Actual fixture-token access, with no assertion of standard-user
    // service execution or real BitLocker protection.
    using (var fixtureUser = WindowsIdentity.GetCurrent())
    {
        // Compare access rules rather than SDDL serialization flags, which
        // Windows can normalize when it persists an inherited DACL.
        static string[] AccessRules(FileSystemSecurity acl) =>
            acl.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>()
                .Select(rule => $"{rule.IdentityReference.Value}|{rule.AccessControlType}|{(int)rule.FileSystemRights}|{rule.InheritanceFlags}|{rule.PropagationFlags}|{rule.IsInherited}")
                .OrderBy(rule => rule, StringComparer.Ordinal).ToArray();
        void RequireRestored(FileSystemSecurity original, FileSystemSecurity actual)
        {
            Check(original.AreAccessRulesProtected == actual.AreAccessRulesProtected &&
                AccessRules(original).SequenceEqual(AccessRules(actual)),
                "Fixture access rules not restored.");
        }
        FileSystemAccessRule DenyRule(FileSystemSecurity original, FileSystemRights right)
        {
            var sid = fixtureUser.User!;
            Check(!original.GetAccessRules(true, false, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>()
                .Any(rule => rule.IdentityReference.Equals(sid) && rule.AccessControlType == AccessControlType.Deny),
                "Fixture already contains an explicit user deny rule.");
            return new FileSystemAccessRule(sid, right, AccessControlType.Deny);
        }
        using (var accessProfile = CefProtectedProfileLease.Open(profileFixture, fixtureVolume,
            fixtureWindows, () => fixtureStatus, () => authority))
        {
            accessProfile.AcquireExclusiveLock();
            accessProfile.RequireUserAccess(fixtureUser.AccessToken);
            if (Environment.GetEnvironmentVariable("VEIL_TEST_STANDARD_USER_PROFILE_ACCESS") == "1")
            {
                using var process = Process.GetCurrentProcess();
                using var token = CefProcessTokenObserver.LaunchTokenLease.Acquire(process.SafeHandle,
                    Native.ObserveProcess(process.SafeHandle));
                token.RequireProfileAccess(accessProfile);
                Console.WriteLine("PASS: opt-in standard-user token profile access");
            }
        }
        // Library data access is read-only inspection under the fixture user
        // token. Denied ACLs must not be retried as the service identity.
        File.WriteAllText(libraryPath, "committed-acl-synthetic");
        File.WriteAllText(libraryStage, "staged-acl-synthetic");
        using (var libraryAclProfile = CefProtectedProfileLease.OpenExclusive(profileFixture, fixtureVolume,
            fixtureWindows, () => fixtureStatus, () => authority))
        using (var libraryAclInspection = libraryAclProfile.InspectLibraryFiles())
        {
            libraryAclInspection.RequireUserAccess(fixtureUser.AccessToken);
            if (Environment.GetEnvironmentVariable("VEIL_TEST_STANDARD_USER_PROFILE_ACCESS") == "1")
            {
                using var process = Process.GetCurrentProcess();
                using var token = CefProcessTokenObserver.LaunchTokenLease.Acquire(process.SafeHandle,
                    Native.ObserveProcess(process.SafeHandle));
                token.RequireLibraryAccess(libraryAclInspection);
            }
        }
        foreach (var (file, deniedRight) in new[] {
            (libraryPath, FileSystemRights.ReadData),
            (libraryStage, FileSystemRights.WriteData),
            (libraryStage, FileSystemRights.AppendData) })
        {
            var info = new FileInfo(file);
            var originalFileAcl = info.GetAccessControl(AccessControlSections.Access);
            var deniedFileAcl = info.GetAccessControl(AccessControlSections.Access);
            var fileDeny = DenyRule(originalFileAcl, deniedRight);
            deniedFileAcl.AddAccessRule(fileDeny);
            using var deniedLibraryProfile = CefProtectedProfileLease.OpenExclusive(profileFixture, fixtureVolume,
                fixtureWindows, () => fixtureStatus, () => authority);
            using var deniedInspection = deniedLibraryProfile.InspectLibraryFiles();
            try
            {
                info.SetAccessControl(deniedFileAcl);
                Reject(() => deniedInspection.RequireUserAccess(fixtureUser.AccessToken));
            }
            finally
            {
                // Modify the actual persisted ACL, not an unchanged backup.
                var liveAcl = info.GetAccessControl(AccessControlSections.Access);
                liveAcl.RemoveAccessRuleSpecific(fileDeny);
                info.SetAccessControl(liveAcl);
                RequireRestored(originalFileAcl, info.GetAccessControl(AccessControlSections.Access));
            }
            Reject(() => deniedInspection.RequireUserAccess(fixtureUser.AccessToken));
        }
        foreach (var deniedRight in new[] { FileSystemRights.CreateFiles, FileSystemRights.DeleteSubdirectoriesAndFiles })
        {
            var directory = new DirectoryInfo(profileLayout.EngineRoot);
            var originalDirectoryAcl = directory.GetAccessControl(AccessControlSections.Access);
            var deniedDirectoryAcl = directory.GetAccessControl(AccessControlSections.Access);
            var directoryDeny = DenyRule(originalDirectoryAcl, deniedRight);
            deniedDirectoryAcl.AddAccessRule(directoryDeny);
            using var deniedLibraryProfile = CefProtectedProfileLease.OpenExclusive(profileFixture, fixtureVolume,
                fixtureWindows, () => fixtureStatus, () => authority);
            using var deniedInspection = deniedLibraryProfile.InspectLibraryFiles();
            try
            {
                directory.SetAccessControl(deniedDirectoryAcl);
                Reject(() => deniedInspection.RequireUserAccess(fixtureUser.AccessToken));
            }
            finally
            {
                var liveAcl = directory.GetAccessControl(AccessControlSections.Access);
                liveAcl.RemoveAccessRuleSpecific(directoryDeny);
                directory.SetAccessControl(liveAcl);
                RequireRestored(originalDirectoryAcl, directory.GetAccessControl(AccessControlSections.Access));
            }
            Reject(() => deniedInspection.RequireCurrent());
        }
        // A new exclusive lifetime must succeed after restoration, whereas
        // every earlier refused lifetime remains permanently retired.
        using (var restoredProfile = CefProtectedProfileLease.OpenExclusive(profileFixture, fixtureVolume,
            fixtureWindows, () => fixtureStatus, () => authority))
        using (var restoredInspection = restoredProfile.InspectLibraryFiles())
            restoredInspection.RequireUserAccess(fixtureUser.AccessToken);
        Check(File.ReadAllText(libraryPath) == "committed-acl-synthetic" &&
            File.ReadAllText(libraryStage) == "staged-acl-synthetic", "Library access probes changed data.");
        File.Delete(libraryPath);
        File.Delete(libraryStage);
        Console.WriteLine("PASS: CEF library user-token data and directory ACL refusal (synthetic protection)");
        // Existing fixed namespace only: no product provisioning in this test.
        string recoveryRoot = profileLayout.LibraryGenerationRoot;
        var recoveryStore = Guid.NewGuid();
        byte[] recoveryRootKey = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);
        byte[] recoveryBlob = "synthetic-profile-recovery-root"u8.ToArray();
        var recoveryGenesis = CefLibraryAnchorState.CreateGenesis(recoveryStore, recoveryBlob);
        using (var missing = CefProtectedProfileLease.OpenExclusive(profileFixture, fixtureVolume,
            fixtureWindows, () => fixtureStatus, () => authority))
            Reject(() => missing.InspectLibraryRecovery(recoveryGenesis));
        Check(!Directory.Exists(recoveryRoot), "Missing recovery namespace was created.");
        using (var deniedApproval = CefProtectedProfileLease.OpenExclusive(profileFixture, fixtureVolume,
            fixtureWindows, () => fixtureStatus, () => authority))
            Reject(() => deniedApproval.ProvisionLibraryGenerationRoot(fixtureUser.AccessToken, () => false));
        Check(!Directory.Exists(recoveryRoot), "Denied provisioning created namespace.");
        using (var unownedProvision = CefProtectedProfileLease.Open(profileFixture, fixtureVolume,
            fixtureWindows, () => fixtureStatus, () => authority))
            Reject(() => unownedProvision.ProvisionLibraryGenerationRoot(fixtureUser.AccessToken, () => true));
        Check(!Directory.Exists(recoveryRoot), "Unowned provisioning created namespace.");
        File.WriteAllText(libraryPath, "existing legacy evidence");
        try
        {
            using var legacyProvision = CefProtectedProfileLease.OpenExclusive(profileFixture, fixtureVolume,
                fixtureWindows, () => fixtureStatus, () => authority);
            Reject(() => legacyProvision.ProvisionLibraryGenerationRoot(fixtureUser.AccessToken, () => true));
            Check(!Directory.Exists(recoveryRoot) && File.ReadAllText(libraryPath) == "existing legacy evidence",
                "Legacy evidence changed during provisioning.");
        }
        finally { File.Delete(libraryPath); }
        var provisionParent = new DirectoryInfo(profileLayout.EngineRoot);
        var originalProvisionAcl = provisionParent.GetAccessControl(AccessControlSections.Access);
        var deniedProvisionAcl = provisionParent.GetAccessControl(AccessControlSections.Access);
        var provisionDeny = DenyRule(originalProvisionAcl, FileSystemRights.CreateDirectories);
        deniedProvisionAcl.AddAccessRule(provisionDeny);
        using (var deniedProvision = CefProtectedProfileLease.OpenExclusive(profileFixture, fixtureVolume,
            fixtureWindows, () => fixtureStatus, () => authority))
        {
            try
            {
                provisionParent.SetAccessControl(deniedProvisionAcl);
                Reject(() => deniedProvision.ProvisionLibraryGenerationRoot(fixtureUser.AccessToken, () => true));
                Check(!Directory.Exists(recoveryRoot), "Denied user create-directory access was bypassed.");
            }
            finally
            {
                var liveAcl = provisionParent.GetAccessControl(AccessControlSections.Access);
                liveAcl.RemoveAccessRuleSpecific(provisionDeny);
                provisionParent.SetAccessControl(liveAcl);
                RequireRestored(originalProvisionAcl, provisionParent.GetAccessControl(AccessControlSections.Access));
            }
            Reject(() => deniedProvision.RequireCurrent());
        }
        using (var provision = CefProtectedProfileLease.OpenExclusive(profileFixture, fixtureVolume,
            fixtureWindows, () => fixtureStatus, () => authority))
        {
            provision.ProvisionLibraryGenerationRoot(fixtureUser.AccessToken, () => true);
            provision.RequireEmptyLibraryForEnrollment();
            string movedRoot = recoveryRoot + ".rename-probe";
            bool renameDenied = false;
            try { Directory.Move(recoveryRoot, movedRoot); }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException) { renameDenied = true; }
            if (!renameDenied) Directory.Move(movedRoot, recoveryRoot);
            Check(renameDenied && Directory.Exists(recoveryRoot), "Retained generation directory was renamed.");
            bool deleteDenied = false;
            try { Directory.Delete(recoveryRoot); }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException) { deleteDenied = true; }
            Check(deleteDenied && Directory.Exists(recoveryRoot), "Retained generation directory was deleted.");
            Reject(() => provision.ProvisionLibraryGenerationRoot(fixtureUser.AccessToken, () => true));
        }
        Check(Directory.Exists(recoveryRoot), "Provisioned namespace was lost.");
        // The same ACL must permit rename after releasing custody; this
        // distinguishes share protection from a permanently denied ACL.
        string releasedRoot = recoveryRoot + ".released-probe";
        Directory.Move(recoveryRoot, releasedRoot);
        Directory.Move(releasedRoot, recoveryRoot);
        using (var duplicateProvision = CefProtectedProfileLease.OpenExclusive(profileFixture, fixtureVolume,
            fixtureWindows, () => fixtureStatus, () => authority))
            Reject(() => duplicateProvision.ProvisionLibraryGenerationRoot(fixtureUser.AccessToken, () => true));
        Console.WriteLine("PASS: explicit relative library generation provisioning and retained user access");
        using (var emptyProfile = CefProtectedProfileLease.OpenExclusive(profileFixture, fixtureVolume,
            fixtureWindows, () => fixtureStatus, () => authority))
            emptyProfile.RequireEmptyLibraryForEnrollment();
        using (var unownedEmpty = CefProtectedProfileLease.Open(profileFixture, fixtureVolume,
            fixtureWindows, () => fixtureStatus, () => authority))
            Reject(() => unownedEmpty.RequireEmptyLibraryForEnrollment());
        foreach (string evidence in new[] { profileLayout.LibraryFile, profileLayout.LibraryStageFile,
            Path.Combine(recoveryRoot, CefLibraryGenerationCatalog.Name(1, true)),
            Path.Combine(recoveryRoot, CefLibraryGenerationCatalog.Name(1)) })
        {
            File.WriteAllText(evidence, "existing evidence");
            try
            {
                using var occupied = CefProtectedProfileLease.OpenExclusive(profileFixture, fixtureVolume,
                    fixtureWindows, () => fixtureStatus, () => authority);
                Reject(() => occupied.RequireEmptyLibraryForEnrollment());
                Check(File.ReadAllText(evidence) == "existing evidence", "Enrollment preflight changed existing evidence.");
                File.Delete(evidence);
                Reject(() => occupied.RequireEmptyLibraryForEnrollment());
            }
            finally { File.Delete(evidence); }
        }
        string recoveryFile = Path.Combine(recoveryRoot, CefLibraryGenerationCatalog.Name(1));
        try
        {
            using var seed = CefLibraryKeyLease.Open(recoveryStore, recoveryRootKey, () => true);
            byte[] encodedRecovery = seed.Encode(1, recoveryGenesis.CopyAnchor().Tag, "profile recovery fixture"u8);
            var recoveryAnchor = seed.ProposeAnchor(recoveryGenesis, encodedRecovery);
            File.WriteAllBytes(recoveryFile, encodedRecovery);
            using (var unowned = CefProtectedProfileLease.Open(profileFixture, fixtureVolume,
                fixtureWindows, () => fixtureStatus, () => authority))
                Reject(() => unowned.InspectLibraryRecovery(recoveryAnchor));
            using (var recoveryProfile = CefProtectedProfileLease.OpenExclusive(profileFixture, fixtureVolume,
                fixtureWindows, () => fixtureStatus, () => authority))
            using (var inspection = recoveryProfile.InspectLibraryRecovery(recoveryAnchor))
            using (var recoveryKey = CefLibraryKeyLease.Open(recoveryStore, recoveryRootKey, () => true))
            {
                inspection.RequireUserAccess(fixtureUser.AccessToken);
                Check(!inspection.Inspect(recoveryKey, recoveryBlob).RecoveryRequired,
                    "Profile-bound authenticated recovery failed.");
                Reject(() => inspection.Inspect(recoveryKey, recoveryBlob));
                Check(recoveryKey.IsRevoked, "Unverified repeated observation did not retire key.");
            }
            foreach (bool denyDirectory in new[] { false, true })
            {
                FileSystemInfo target = denyDirectory ? new DirectoryInfo(recoveryRoot) : new FileInfo(recoveryFile);
                FileSystemSecurity ReadAcl() => target is DirectoryInfo dir
                    ? dir.GetAccessControl(AccessControlSections.Access)
                    : ((FileInfo)target).GetAccessControl(AccessControlSections.Access);
                void WriteAcl(FileSystemSecurity acl)
                {
                    if (target is DirectoryInfo dir) dir.SetAccessControl((DirectorySecurity)acl);
                    else ((FileInfo)target).SetAccessControl((FileSecurity)acl);
                }
                var originalRecoveryAcl = ReadAcl();
                var changedAcl = ReadAcl();
                var deny = DenyRule(originalRecoveryAcl, denyDirectory ? FileSystemRights.ListDirectory : FileSystemRights.ReadData);
                changedAcl.AddAccessRule(deny);
                using var recoveryProfile = CefProtectedProfileLease.OpenExclusive(profileFixture, fixtureVolume,
                    fixtureWindows, () => fixtureStatus, () => authority);
                using var inspection = recoveryProfile.InspectLibraryRecovery(recoveryAnchor);
                try
                {
                    WriteAcl(changedAcl);
                    Reject(() => inspection.RequireUserAccess(fixtureUser.AccessToken));
                }
                finally
                {
                    var live = ReadAcl();
                    live.RemoveAccessRuleSpecific(deny);
                    WriteAcl(live);
                    RequireRestored(originalRecoveryAcl, ReadAcl());
                }
                Reject(() => inspection.RequireCurrent());
            }
            using (var freshProfile = CefProtectedProfileLease.OpenExclusive(profileFixture, fixtureVolume,
                fixtureWindows, () => fixtureStatus, () => authority))
            using (var inspection = freshProfile.InspectLibraryRecovery(recoveryAnchor))
            using (var freshKey = CefLibraryKeyLease.Open(recoveryStore, recoveryRootKey, () => true))
            {
                inspection.RequireUserAccess(fixtureUser.AccessToken);
                Check(!inspection.Inspect(freshKey, recoveryBlob).RecoveryRequired,
                    "Restored generation access failed.");
                if (Environment.GetEnvironmentVariable("VEIL_TEST_STANDARD_USER_PROFILE_ACCESS") == "1")
                {
                    using var process = Process.GetCurrentProcess();
                    using var token = CefProcessTokenObserver.LaunchTokenLease.Acquire(process.SafeHandle,
                        Native.ObserveProcess(process.SafeHandle));
                    token.RequireLibraryRecoveryAccess(inspection);
                    Check(!inspection.Inspect(freshKey, recoveryBlob).RecoveryRequired,
                        "Retained launch token recovery failed.");
                }
            }
            Check(File.ReadAllBytes(recoveryFile).SequenceEqual(encodedRecovery), "Recovery access probes changed data.");
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(recoveryRootKey);
            File.Delete(recoveryFile);
            Directory.Delete(recoveryRoot);
        }
        Console.WriteLine("PASS: fixed profile recovery namespace, exclusive lock and user ACL checks");

        var scratch = new DirectoryInfo(profileLayout.Scratch);
        var originalAcl = scratch.GetAccessControl(AccessControlSections.Access);
        var deniedAcl = scratch.GetAccessControl(AccessControlSections.Access);
        var scratchDeny = DenyRule(originalAcl, FileSystemRights.CreateFiles);
        deniedAcl.AddAccessRule(scratchDeny);
        using (var deniedProfile = CefProtectedProfileLease.Open(profileFixture, fixtureVolume,
            fixtureWindows, () => fixtureStatus, () => authority))
        {
            deniedProfile.AcquireExclusiveLock();
            try
            {
                scratch.SetAccessControl(deniedAcl);
                Reject(() => deniedProfile.RequireUserAccess(fixtureUser.AccessToken));
            }
            finally
            {
                var liveAcl = scratch.GetAccessControl(AccessControlSections.Access);
                liveAcl.RemoveAccessRuleSpecific(scratchDeny);
                scratch.SetAccessControl(liveAcl);
                RequireRestored(originalAcl, scratch.GetAccessControl(AccessControlSections.Access));
            }
            Reject(() => deniedProfile.VerifiedExclusiveEnvironment());
        }
        using (var restoredScratch = CefProtectedProfileLease.OpenExclusive(profileFixture, fixtureVolume,
            fixtureWindows, () => fixtureStatus, () => authority))
            restoredScratch.RequireUserAccess(fixtureUser.AccessToken);
    }
    File.Delete(profileLockPath);
    Console.WriteLine("PASS: existing exclusive profile lock, busy/missing/linked refusal and release");
    Console.WriteLine("PASS: fixture-token directory access and denied add-file right (synthetic protection)");
    Directory.Delete(profileLayout.Cache);
    bool missingRefused = false;
    try { using var missing = CefProtectedProfileLease.Open(profileFixture, fixtureVolume,
        fixtureWindows, () => fixtureStatus, () => authority); }
    catch (System.ComponentModel.Win32Exception) { missingRefused = true; }
    Check(missingRefused && !Directory.Exists(profileLayout.Cache),
        "Missing directory was accepted or created.");
    // The failed open must release earlier pins so cleanup can proceed.
}
finally { Directory.Delete(profileFixture, recursive: true); }
Console.WriteLine("PASS: retained profile directory chain, explicit environment and irreversible refusal (synthetic protection)");

// Pure installed-registration schema and broker identity matching. No
// machine registration is published or changed by this fixture.
string registrationBroker = Path.Combine(driveRoot, "veil-fixture", "Broker", "Veil.VolumeBroker.exe");
var registrationFields = new Dictionary<string, object>
{
    ["volumeId"] = "synthetic",
    ["pipeName"] = "VEIL.VolumeBroker",
    ["brokerImage"] = registrationBroker,
    ["profilePath"] = profileFixture,
    ["requireWindowsService"] = true,
    ["development"] = false,
};
string ParseRegistration(byte[] bytes) => CefRegisteredProfileLease.Parse(bytes, "synthetic",
    "VEIL.VolumeBroker", registrationBroker, fixtureWindows);
byte[] validRegistration = JsonSerializer.SerializeToUtf8Bytes(registrationFields);
Check(ParseRegistration(validRegistration) == profileFixture, "Valid registered profile rejected.");
void RejectRegistration(byte[] bytes)
{
    bool rejected = false;
    try { _ = ParseRegistration(bytes); }
    catch (Exception error) when (error is InvalidDataException or ArgumentException or JsonException)
    { rejected = true; }
    Check(rejected, "Invalid installed client registration accepted.");
}
foreach (var change in new (string Key, object Value)[] {
    ("volumeId", "other"), ("pipeName", "other"), ("brokerImage", profileFixture),
    ("profilePath", "relative"), ("profilePath", fixtureWindows), ("development", true),
    ("requireWindowsService", false), ("requireWindowsService", "true"), ("unknown", 1) })
{
    var changed = new Dictionary<string, object>(registrationFields) { [change.Key] = change.Value };
    RejectRegistration(JsonSerializer.SerializeToUtf8Bytes(changed));
}
var missingRegistration = new Dictionary<string, object>(registrationFields);
missingRegistration.Remove("profilePath");
RejectRegistration(JsonSerializer.SerializeToUtf8Bytes(missingRegistration));
string duplicateRegistration = System.Text.Encoding.UTF8.GetString(validRegistration);
RejectRegistration(System.Text.Encoding.UTF8.GetBytes(duplicateRegistration[..^1] + ",\"volumeId\":\"synthetic\"}"));
Console.WriteLine("PASS: installed client registration schema and independent broker binding (pure parser)");

// Independent store identity must match the already retained client and
// volume registration. No actual installed registration file is written.
{
    var libraryStore = Guid.NewGuid();
    var fields = new Dictionary<string, object>
    {
        ["version"] = 1,
        ["storeId"] = libraryStore.ToString("N"),
        ["volumeId"] = "synthetic",
        ["volumeGuid"] = fixtureVolume,
        ["profilePath"] = profileFixture
    };
    Guid ParseLibrary(byte[] bytes) => CefLibraryRegistrationLease.Parse(bytes, "synthetic", fixtureVolume, profileFixture);
    void RejectLibrary(byte[] bytes)
    {
        bool rejected = false;
        try { _ = ParseLibrary(bytes); }
        catch (Exception error) when (error is InvalidDataException or ArgumentException or JsonException)
        { rejected = true; }
        Check(rejected, "Invalid independent library registration accepted.");
    }
    byte[] valid = JsonSerializer.SerializeToUtf8Bytes(fields);
    Check(ParseLibrary(valid) == libraryStore, "Valid independent library registration refused.");
    foreach (var change in new (string Key, object Value)[] {
        ("version", 2), ("version", "1"), ("storeId", Guid.Empty.ToString("N")),
        ("storeId", libraryStore.ToString("D")), ("storeId", libraryStore.ToString("N").ToUpperInvariant()),
        ("volumeId", "different"), ("volumeGuid", @"\\?\Volume{00000000-0000-0000-0000-000000000000}\"),
        ("profilePath", profileFixture + "other"), ("rootPath", "untrusted"), ("fresh", true) })
    {
        // Random GUID can theoretically contain only numeric digits.
        if (change.Key == "storeId" && Equals(change.Value, fields["storeId"])) continue;
        RejectLibrary(JsonSerializer.SerializeToUtf8Bytes(new Dictionary<string, object>(fields) { [change.Key] = change.Value }));
    }
    var missing = new Dictionary<string, object>(fields);
    missing.Remove("storeId");
    RejectLibrary(JsonSerializer.SerializeToUtf8Bytes(missing));
    string duplicate = System.Text.Encoding.UTF8.GetString(valid);
    RejectLibrary(System.Text.Encoding.UTF8.GetBytes(duplicate[..^1] + ",\"version\":1}"));
    RejectLibrary(new byte[16385]);
    Reject(() => CefLibraryRegistrationLease.OpenInstalled("synthetic", fixtureVolume, profileFixture, () => true));
    Console.WriteLine("PASS: independent store registration binding and non-installed refusal");
}


// Exercise the actual production parser with no broker or volume access.
using (var parsed = Protocol.Parse("""{"command":"CheckCefChild","volumeId":"synthetic","childHandle":"123"}"""u8))
{
    Check(parsed.Command == BrokerCommand.CheckCefChild && parsed.ChildHandle == 123 &&
        parsed.Secret is null, "Valid CEF preflight wire request rejected.");
}
using (var staged = Protocol.Parse("""{"command":"StageCefChild","volumeId":"synthetic","childHandle":"123"}"""u8))
    Check(staged.Command == BrokerCommand.StageCefChild && staged.ChildHandle == 123, "Stage request rejected.");
using (var redeemed = Protocol.Parse("""{"command":"RedeemCefChild","volumeId":"synthetic"}"""u8))
    Check(redeemed.Command == BrokerCommand.RedeemCefChild && redeemed.ChildHandle is null &&
        redeemed.Secret is null, "Redemption request rejected.");
foreach (string bad in new[] {
    """{"command":"RedeemCefChild","volumeId":"synthetic","childHandle":"123"}""",
    """{"command":"RedeemCefChild","volumeId":"synthetic","secret":"synthetic"}""",
    """{"command":"RedeemCefChild","volumeId":"synthetic","pid":"123"}""",
    """{"command":"StageCefChild","volumeId":"synthetic"}""",
    """{"command":"StageCefChild","volumeId":"synthetic","childHandle":"1","secret":"synthetic"}""",
    """{"command":"CheckCefChild","volumeId":"synthetic"}""",
    """{"command":"CheckCefChild","volumeId":"synthetic","childHandle":123}""",
    """{"command":"CheckCefChild","volumeId":"synthetic","childHandle":"0"}""",
    """{"command":"CheckCefChild","volumeId":"synthetic","childHandle":"01"}""",
    """{"command":"CheckCefChild","volumeId":"synthetic","childHandle":"-1"}""",
    """{"command":"CheckCefChild","volumeId":"synthetic","childHandle":"9223372036854775808"}""",
    """{"command":"CheckCefChild","volumeId":"synthetic","childHandle":"1","childHandle":"2"}""",
    """{"command":"CheckCefChild","volumeId":"synthetic","childHandle":"1","secret":"synthetic"}""",
    """{"command":"CheckCefChild","volumeId":"synthetic","childHandle":"1","path":"synthetic"}""",
    """{"command":"Status","volumeId":"synthetic","childHandle":"1"}"""
})
{
    bool rejected = false;
    try { using var _ = Protocol.Parse(System.Text.Encoding.UTF8.GetBytes(bad)); }
    catch (ProtocolException error) { rejected = error.Code == "BadRequest"; }
    Check(rejected, "Malformed CEF preflight wire request accepted.");
}
// Real desktop request writer -> real broker parser, with a handle above
// JavaScript's exact integer range. No service or installed profile involved.
using (var buffer = new MemoryStream())
{
    using (var writer = new Utf8JsonWriter(buffer))
        CefStageWire.WriteRequest(writer, "synthetic", 9007199254740993L);
    using var roundtrip = Protocol.Parse(buffer.ToArray());
    Check(roundtrip.Command == BrokerCommand.StageCefChild &&
        roundtrip.VolumeId == "synthetic" && roundtrip.ChildHandle == 9007199254740993L,
        "Desktop staging wire did not match broker parser.");
}
const string protectedReply = """{"ok":true,"status":{"attached":true,"volumeGuid":"synthetic-guid","fullyEncrypted":true,"protectionOn":true,"unlocked":true,"readyToUnlock":false,"protectorPresent":true}}""";
using (var reply = JsonDocument.Parse(protectedReply))
{
    Check(CefStageWire.IsProtectedStageReply(reply.RootElement, "synthetic-guid"), "Valid staging response rejected.");
    Check(!CefStageWire.IsProtectedStageReply(reply.RootElement, "other-guid"), "Wrong volume accepted.");
}
foreach (var invalidReply in new[] {
    """{"ok":false,"error":"CefUnavailable"}""",
    """{"ok":true,"cefChildVerified":true}""",
    protectedReply.Replace("\"ok\":true", "\"ok\":false,\"ok\":true"),
    protectedReply.Replace("\"attached\":true", "\"attached\":false"),
    protectedReply.Replace("\"fullyEncrypted\":true", "\"fullyEncrypted\":false"),
    protectedReply.Replace("\"protectionOn\":true", "\"protectionOn\":false"),
    protectedReply.Replace("\"unlocked\":true", "\"unlocked\":false"),
    protectedReply.Replace("\"protectorPresent\":true", "\"protectorPresent\":false"),
    protectedReply.Replace("\"readyToUnlock\":false", "\"readyToUnlock\":\"false\""),
    protectedReply.Replace("\"attached\":true", "\"attached\":true,\"extra\":true")
})
{
    using var reply = JsonDocument.Parse(invalidReply);
    Check(!CefStageWire.IsProtectedStageReply(reply.RootElement, "synthetic-guid"), "Invalid staging response accepted.");
}
const string suspendedReply = """{"ok":true,"cefSuspendedProbeVerified":true,"volumeGuid":"synthetic-guid"}""";
using (var reply = JsonDocument.Parse(suspendedReply))
{
    Check(CefStageWire.IsSuspendedProbeReply(reply.RootElement, "synthetic-guid"), "Valid suspended probe receipt refused.");
    Check(!CefStageWire.IsSuspendedProbeReply(reply.RootElement, "other-guid"), "Wrong probe volume accepted.");
}
foreach (var badReceipt in new[] {
    protectedReply,
    """{"ok":true,"cefChildVerified":true}""",
    """{"ok":false,"error":"LockRefused"}""",
    suspendedReply.Replace("\"ok\":true", "\"ok\":false,\"ok\":true"),
    suspendedReply.Replace("\"cefSuspendedProbeVerified\":true", "\"cefSuspendedProbeVerified\":false"),
    suspendedReply.Replace("\"volumeGuid\":\"synthetic-guid\"", "\"volumeGuid\":123"),
    suspendedReply.Replace("\"ok\":true", "\"ok\":true,\"extra\":true")
})
{
    using var receipt = JsonDocument.Parse(badReceipt);
    Check(!CefStageWire.IsSuspendedProbeReply(receipt.RootElement, "synthetic-guid"),
        "Invalid terminal probe receipt accepted.");
}
Console.WriteLine("PASS: strict suspended probe receipt parsing");
Console.WriteLine("PASS: strict CEF preflight protocol parsing and desktop staging wire");

using var owner = Process.GetCurrentProcess();
var identity = Native.ObserveProcess(owner.SafeHandle);
using var child = Process.Start(new ProcessStartInfo
{
    FileName = Environment.ProcessPath ?? throw new InvalidOperationException("No test apphost."),
    UseShellExecute = false,
    RedirectStandardInput = true,
    RedirectStandardOutput = true,
    ArgumentList = { "--child", "--type=renderer" },
    CreateNoWindow = true,
}) ?? throw new InvalidOperationException("Test child did not start.");

static void Check(bool condition, string message)
{
    if (!condition) throw new InvalidOperationException(message);
}
static void Reject(Action action)
{
    try { action(); }
    catch (Exception error) when (error is UnauthorizedAccessException or System.ComponentModel.Win32Exception)
    { return; }
    throw new InvalidOperationException("Invalid child nomination accepted.");
}

try
{
    Check(await child.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(10)) == "ready",
        "Test child failed to become ready.");
    var expected = Native.ObserveProcess(child.SafeHandle);
    var modules = Native.SnapshotModulePaths(child.SafeHandle, expected);
    Check(modules.Contains(expected.ImagePath, StringComparer.OrdinalIgnoreCase), "Live module snapshot omitted child image.");
    Check(modules.Length == modules.Distinct(StringComparer.OrdinalIgnoreCase).Count(), "Duplicate module paths.");
    Reject(() => Native.SnapshotModulePaths(owner.SafeHandle, expected));
    var binding = Native.DuplicateNominatedChild(identity, owner.SafeHandle,
        child.SafeHandle.DangerousGetHandle());
    using var retained = binding.Handle;
    Check(binding.Identity == expected && Native.IsRunning(retained), "Child identity not retained.");
    var roleObservation = CefCommandRoleObserver.Observe(retained, expected, identity);
    Check(roleObservation.Identity == expected && roleObservation.Role == CefObservedRole.Renderer,
        "Retained command role observation did not recognize synthetic renderer.");
    Check(roleObservation == CefCommandRoleObserver.Observe(child.SafeHandle, expected, identity),
        "Independent handles returned different command role observations.");
    Check(CefCommandRoleObserver.Observe(retained, expected, expected).Role == CefObservedRole.Unknown,
        "Renderer arguments accepted as browser root.");
    Reject(() => CefCommandRoleObserver.Observe(owner.SafeHandle, expected, identity));
    Reject(() => CefCommandRoleObserver.Observe(retained,
        expected with { CreatedFileTime = expected.CreatedFileTime + 1 }, identity));
    Console.WriteLine("PASS: retained process command role observation");
    var tokenObservation = CefProcessTokenObserver.Observe(retained, expected);
    Check(tokenObservation.Identity == expected &&
        tokenObservation.ElevationType is >= 1 and <= 3, "Retained token observation invalid.");
    Check(tokenObservation == CefProcessTokenObserver.Observe(child.SafeHandle, expected),
        "Independent handles to the same process did not observe the same token fields.");
    var runtimeToken = CefProcessTokenObserver.ObserveRuntimeToken(retained, expected);
    Check(runtimeToken.Token == tokenObservation, "Runtime token summary differs.");
    CefRuntimeTokenSnapshot.RequireSame(runtimeToken,
        CefProcessTokenObserver.ObserveRuntimeToken(child.SafeHandle, expected));
    CefRuntimeTokenSnapshot.RequireLogon(CefProcessTokenObserver.ObserveRuntimeToken(owner.SafeHandle, identity),
        runtimeToken);
    var mitigations = CefProcessMitigationObserver.Observe(retained, expected);
    CefMitigationSnapshot.RequireSame(mitigations,
        CefProcessMitigationObserver.Observe(child.SafeHandle, expected));
    Reject(() => CefProcessMitigationObserver.Observe(owner.SafeHandle, expected));
    Reject(() => CefProcessMitigationObserver.Observe(retained,
        expected with { CreatedFileTime = expected.CreatedFileTime + 1 }));
    Console.WriteLine("PASS: live retained mitigation policy observation");
    Reject(() => CefProcessTokenObserver.Observe(owner.SafeHandle, expected));
    Reject(() => CefProcessTokenObserver.Observe(retained,
        expected with { CreatedFileTime = expected.CreatedFileTime + 1 }));
    Reject(() => CefProcessTokenObserver.Observe(retained,
        expected with { SessionId = expected.SessionId + 1 }));
    var launchToken = CefProcessTokenObserver.ObserveLaunchToken(retained, expected);
    Check(launchToken.Token == tokenObservation &&
        launchToken == CefProcessTokenObserver.ObserveLaunchToken(child.SafeHandle, expected),
        "Independent retained handles disagreed on group/privilege launch snapshot.");
    Reject(() => CefProcessTokenObserver.ObserveLaunchToken(owner.SafeHandle, expected));
    if (launchToken.Token.Elevated || launchToken.Token.ElevationType != 1 ||
        launchToken.AdministratorGroupPresent || !launchToken.OnlyStandardPrivileges)
        Reject(() => CefLaunchTokenPolicy.RequireStandard(launchToken));
    Reject(() => CefProcessTokenObserver.LaunchTokenLease.Acquire(owner.SafeHandle, expected).Dispose());
    bool eligible = true;
    try { CefLaunchTokenPolicy.RequireStandard(launchToken); }
    catch (UnauthorizedAccessException) { eligible = false; }
    if (eligible)
    {
        using var tokenLease = CefProcessTokenObserver.LaunchTokenLease.Acquire(retained, expected);
        tokenLease.RequireCurrent();
        tokenLease.Dispose();
        bool disposedRefused = false;
        try { tokenLease.RequireCurrent(); }
        catch (ObjectDisposedException) { disposedRefused = true; }
        Check(disposedRefused, "Disposed primary token lease accepted.");
        Console.WriteLine("PASS: actual standard-user token duplicate lease (no process creation)");
    }
    else
    {
        Reject(() => CefProcessTokenObserver.LaunchTokenLease.Acquire(retained, expected).Dispose());
        Console.WriteLine("SKIP: positive primary token duplicate requires separate standard-user account; refusal tested");
    }
    Console.WriteLine("PASS: actual retained launch token inventory (not a launch authorization)");
    Console.WriteLine("PASS: retained process token snapshot and wrong-object refusal");
    Check(Native.SameLiveProcess(retained, child.SafeHandle), "Different handles to the same child did not match.");
    Check(!Native.SameLiveProcess(retained, owner.SafeHandle), "Different process objects matched.");
    using (var watch = Native.OpenForWait(identity, owner.SafeHandle))
        Check(Native.SameLiveProcess(watch, owner.SafeHandle), "Owner watch did not retain the observed object.");
    Reject(() => Native.DuplicateNominatedChild(identity, owner.SafeHandle, IntPtr.Zero).Handle.Dispose());
    Reject(() => Native.DuplicateNominatedChild(identity, owner.SafeHandle, owner.SafeHandle.DangerousGetHandle()).Handle.Dispose());
    Reject(() => Native.DuplicateNominatedChild(identity with { CreatedFileTime = identity.CreatedFileTime + 1 },
        owner.SafeHandle, child.SafeHandle.DangerousGetHandle()).Handle.Dispose());
    Reject(() => Native.DuplicateNominatedChild(identity, child.SafeHandle, child.SafeHandle.DangerousGetHandle()).Handle.Dispose());
    // A non-process handle must never be accepted as an executable child.
    using var signal = new EventWaitHandle(false, EventResetMode.ManualReset);
    Reject(() => Native.DuplicateNominatedChild(identity, owner.SafeHandle,
        signal.SafeWaitHandle.DangerousGetHandle()).Handle.Dispose());
    await child.StandardInput.WriteLineAsync("exit");
    await child.StandardInput.FlushAsync();
    // Wait for the exact duplicated kernel object, not only the managed
    // Process exit notification. A timeout/failure is still a test failure.
    uint retainedWait = WaitForSingleObject(retained, 10000);
    Check(retainedWait == 0,
        $"Retained child did not signal: wait=0x{retainedWait:X8}, lastError={System.Runtime.InteropServices.Marshal.GetLastWin32Error()}.");
    await child.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(10));
    Check(child.ExitCode == 0, $"Synthetic child returned unexpected exit code {child.ExitCode}.");
    Check(!Native.IsRunning(retained), "Signaled retained child still considered live.");
    Reject(() => CefCommandRoleObserver.Observe(retained, expected, identity));
    Reject(() => CefProcessTokenObserver.Observe(retained, expected));
    Reject(() => CefProcessTokenObserver.ObserveRuntimeToken(retained, expected));
    Reject(() => CefProcessMitigationObserver.Observe(retained, expected));
    Check(!Native.SameLiveProcess(retained, child.SafeHandle), "Exited process objects matched as live.");
    Reject(() => Native.SnapshotModulePaths(retained, expected));
    Check(Native.MatchesExitedNomination(identity, owner.SafeHandle, child.SafeHandle.DangerousGetHandle().ToInt64(), retained, 0), "Exited nominated object did not match.");
    Check(!Native.MatchesExitedNomination(identity, owner.SafeHandle, child.SafeHandle.DangerousGetHandle().ToInt64(), retained, 29), "Incorrect exit code accepted.");
    Check(!Native.MatchesExitedNomination(identity, owner.SafeHandle, owner.SafeHandle.DangerousGetHandle().ToInt64(), retained, 0), "Different object accepted.");
    Reject(() => Native.DuplicateNominatedChild(identity, owner.SafeHandle, child.SafeHandle.DangerousGetHandle()).Handle.Dispose());
    using var victim = Process.Start(new ProcessStartInfo
    {
        FileName = Environment.ProcessPath!,
        UseShellExecute = false, RedirectStandardInput = true, RedirectStandardOutput = true,
        ArgumentList = { "--child" }, CreateNoWindow = true,
    }) ?? throw new InvalidOperationException("Missing synthetic termination child.");
    try
    {
        Check(await victim.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(10)) == "ready",
            "Synthetic termination child not ready.");
        var nominated = Native.DuplicateNominatedChild(identity, owner.SafeHandle, victim.SafeHandle.DangerousGetHandle());
        using var observed = nominated.Handle;
        Reject(() => Native.OpenCefTerminationHandle(nominated.Identity, owner.SafeHandle).Dispose());
        using var stopHandle = Native.OpenCefTerminationHandle(nominated.Identity, observed);
        Check(Native.SameLiveProcess(observed, stopHandle), "Termination handle object mismatch.");
        Check(Native.TerminateCefChildAndWait(stopHandle), "Retained child exit not confirmed.");
        Check(victim.WaitForExit(2000) && victim.ExitCode == 35 &&
            Native.TerminateCefChildAndWait(stopHandle), "Forced termination failed or used success exit.");
    }
    finally
    {
        if (!victim.HasExited) { victim.Kill(); victim.WaitForExit(10000); }
    }
    // Isolated live test child only. Production must assign atomically at
    // suspended creation; this test exercises the broker-owned object and
    // reduced-access duplicate without an actual service or CEF.
    using (var brokerJob = CefBrokerOwnedJob.CreateDisabledCandidate())
    using (var assignment = new Microsoft.Win32.SafeHandles.SafeFileHandle(
        new IntPtr(brokerJob.IssueAssignmentHandle(identity, owner.SafeHandle)), true))
    using (var jobChild = Process.Start(new ProcessStartInfo
    {
        FileName = Environment.ProcessPath!,
        UseShellExecute = false, RedirectStandardInput = true, RedirectStandardOutput = true,
        ArgumentList = { "--child" }, CreateNoWindow = true,
    }) ?? throw new InvalidOperationException("Missing synthetic job child."))
    {
        try
        {
            Check(await jobChild.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(10)) == "ready",
                "Job child not ready.");
            var jobIdentity = Native.ObserveProcess(jobChild.SafeHandle);
            Reject(() => brokerJob.BindSingleCandidate(identity, owner.SafeHandle, jobIdentity, jobChild.SafeHandle));
            Check(AssignProcessToJobObject(assignment, jobChild.SafeHandle), "Synthetic job assignment failed.");
            brokerJob.BindSingleCandidate(identity, owner.SafeHandle, jobIdentity, jobChild.SafeHandle);
            Check(!brokerJob.HasNoActiveProcesses(), "Live job reported empty.");
            Check(!TerminateJobObject(assignment, 35) && !jobChild.HasExited,
                "Reduced-access assignment handle could terminate the job.");
            Check(brokerJob.TerminateAndDrain(5000) && jobChild.WaitForExit(5000) &&
                jobChild.ExitCode == 35, "Broker-owned job did not drain.");
        }
        finally
        {
            if (!jobChild.HasExited) { jobChild.Kill(); jobChild.WaitForExit(10000); }
        }
    }
    Console.WriteLine("PASS: synthetic Windows child handle duplication, generation binding and exit detection");
    return 0;
}
finally
{
    if (!child.HasExited)
    {
        child.Kill();
        await child.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(10));
    }
}


[System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
static extern uint WaitForSingleObject(Microsoft.Win32.SafeHandles.SafeProcessHandle process, uint milliseconds);

[System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
[return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
static extern bool AssignProcessToJobObject(Microsoft.Win32.SafeHandles.SafeFileHandle job,
    Microsoft.Win32.SafeHandles.SafeProcessHandle process);

[System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
[return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
static extern bool TerminateJobObject(Microsoft.Win32.SafeHandles.SafeFileHandle job, uint code);


[System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode,
    ExactSpelling = true, SetLastError = true)]
[return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
static extern bool GetVolumeNameForVolumeMountPointW(string root, System.Text.StringBuilder name, uint length);


[System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode,
    ExactSpelling = true, SetLastError = true)]
[return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
static extern bool CreateHardLinkW(string newName, string existingName, IntPtr reserved);
