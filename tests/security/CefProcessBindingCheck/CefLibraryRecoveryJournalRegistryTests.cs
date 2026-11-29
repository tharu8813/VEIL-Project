// SPDX-License-Identifier: MPL-2.0
using System.ComponentModel;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using Microsoft.Win32;
using Veil.VolumeBroker;

internal static class CefLibraryRecoveryJournalRegistryTests
{
    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    private static void Reject(Action action)
    {
        bool refused = false;
        try { action(); }
        catch (Exception error) when (error is IOException or InvalidDataException or
            UnauthorizedAccessException or Win32Exception or InvalidOperationException)
        { refused = true; }
        Check(refused, "Invalid journal registry operation accepted.");
    }

    internal static void Run()
    {
        using var identity = WindowsIdentity.GetCurrent();
        string sid = identity.User!.Value;
        string extra = sid is "S-1-5-18" or "S-1-5-32-544" ? "" : "(A;;KA;;;" + sid + ")";
        string sddl = "O:" + sid + "D:P(A;;KA;;;SY)(A;;KA;;;BA)" + extra;
        using var hive = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Registry64);
        using var software = hive.OpenSubKey("SOFTWARE", writable: true)!;
        foreach (string fault in new[] { "success", "missing", "empty", "wrong-type", "bad-root",
            "extra-value", "denied", "stale", "early-clean", "interrupted" })
        {
            Guid fixture = Guid.NewGuid(), store = Guid.NewGuid();
            string anchorName = "VEIL.CefLibraryAnchor.AclFixture." + fixture.ToString("N");
            string journalName = "VEIL.CefLibraryJournal.AclFixture." + fixture.ToString("N");
            byte[] blob = "journal fixture protected root"u8.ToArray();
            byte[] secret = RandomNumberGenerator.GetBytes(32);
            var genesis = CefLibraryAnchorState.CreateGenesis(store, blob);
            var clean = CefLibraryRecoveryJournalRecord.CleanGenesis(genesis);
            var armed = clean.Arm();
            try
            {
                using var anchorRoot = CefLibraryAnchorAclFixture.CreateNew(software, anchorName, sddl);
                using var journalRoot = CefLibraryAnchorAclFixture.CreateNew(software, journalName, sddl);
                Check(CefLibraryAnchorRegistryReader.EnrollFixture(fixture, sid, store, blob,
                    SHA256.HashData(blob), () => true) == CefLibraryAnchorRegistryReader.WriteResult.FlushedAndObserved,
                    "Fixture anchor enrollment failed.");
                if (fault != "missing")
                {
                    using var seed = CefLibraryAnchorAclFixture.CreateNew(journalRoot, store.ToString("N"), sddl);
                    if (fault != "empty")
                    {
                        if (fault == "wrong-type") seed.SetValue("Journal", "bad", RegistryValueKind.String);
                        else seed.SetValue("Journal", fault == "bad-root" ?
                            CefLibraryRecoveryJournalRecord.CleanGenesis(CefLibraryAnchorState.CreateGenesis(store,
                                "different root"u8)).CopyRecord() : clean.CopyRecord(), RegistryValueKind.Binary);
                    }
                    if (fault == "extra-value") seed.SetValue("Extra", 1);
                    seed.Flush();
                }

                CefLibraryAnchorRegistryReader.RecoveryJournalLease Open(bool interrupt = false) =>
                    CefLibraryAnchorRegistryReader.RecoveryJournalLease.OpenFixture(fixture, sid, store,
                        blob, () => fault != "denied", interrupt);
                if (fault is "missing" or "empty" or "wrong-type" or "bad-root" or "extra-value" or "denied")
                {
                    Reject(() => { using var ignored = Open(); });
                    if (fault == "missing")
                        Check(journalRoot.SubKeyCount == 0, "Missing journal was silently created.");
                    continue;
                }

                using var key = CefLibraryKeyLease.Open(store, secret, () => true);
                byte[] envelope = key.Encode(1, genesis.CopyAnchor().Tag, "journal successor"u8);
                var next = key.ProposeAnchor(genesis, envelope);
                using (var journal = Open(fault == "interrupted"))
                {
                    Check(clean.Matches(CefLibraryRecoveryJournalRecord.Parse(journal.ReadRecord()!)), "Initial journal mismatch.");
                    if (fault == "stale")
                    {
                        Check(!journal.ReplaceFlushed(armed.CopyRecord(), clean.CopyRecord()), "Invalid stale transition accepted.");
                        Reject(() => journal.ReadRecord());
                    }
                    else if (fault == "interrupted")
                        Reject(() => journal.ReplaceFlushed(clean.CopyRecord(), armed.CopyRecord()));
                    else
                    {
                        Check(journal.ReplaceFlushed(clean.CopyRecord(), armed.CopyRecord()), "Journal arm failed.");
                        if (fault == "early-clean")
                            Check(!journal.ReplaceFlushed(armed.CopyRecord(), armed.Complete(next).CopyRecord()),
                                "Journal cleared before independent anchor advanced.");
                    }
                }
                using (var reopened = Open())
                {
                    Check((fault == "stale" ? clean : armed).Matches(
                        CefLibraryRecoveryJournalRecord.Parse(reopened.ReadRecord()!)), "Reopened journal lost evidence.");
                    if (fault == "success")
                    {
                        Check(CefLibraryAnchorRegistryReader.AdvanceFixture(fixture, sid, genesis, blob, key,
                            envelope, () => true) == CefLibraryAnchorRegistryReader.WriteResult.FlushedAndObserved,
                            "Fixture anchor advance failed.");
                        Check(reopened.ReplaceFlushed(armed.CopyRecord(), armed.Complete(next).CopyRecord()),
                            "Journal completion failed.");
                    }
                }
                if (fault == "success")
                {
                    using var completed = Open();
                    Check(armed.Complete(next).Matches(CefLibraryRecoveryJournalRecord.Parse(completed.ReadRecord()!)),
                        "Completed journal not retained.");
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(secret);
                software.DeleteSubKeyTree(journalName, throwOnMissingSubKey: false);
                software.DeleteSubKeyTree(anchorName, throwOnMissingSubKey: false);
            }
        }
        Console.WriteLine("PASS: protected journal registry arm, independent anchor completion and reopen evidence");
    }
}
