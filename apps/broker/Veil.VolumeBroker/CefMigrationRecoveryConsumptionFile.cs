// SPDX-License-Identifier: MPL-2.0
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;

namespace Veil.VolumeBroker;

#if VEIL_CEF_BROKER || VEIL_CEF_PROFILE_ACCESS_TEST
// Fixed protected global slot. Any reserved-name evidence quarantines the
// slot, even a partial file or directory. No deletion or replacement.
// Future explicit reconciliation must account for this record before repair.
internal static class CefMigrationRecoveryConsumptionFile
{
    internal const string Name = "migration-recovery.consumed";

    private static string InstalledDirectory => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "VEIL");

    internal static bool EmptyInstalled()
    {
        CefMigrationApprovalLease.RequireService();
        using var pins = CefMigrationApprovalPublisher.DirectoryPins.Open(InstalledDirectory, null);
        return Inventory(InstalledDirectory, pins).Length == 0 &&
            !CefMigrationRecoveryResumeIntentFile.AnyReserved(InstalledDirectory, pins) &&
            !CefMigrationCompletionExecutionFile.AnyReserved(InstalledDirectory, pins);
    }

    internal static CefMigrationRecoveryConsumptionResult WriteInstalled(CefMigrationRecoveryConsumedRecord proof, Func<bool> current)
    {
        CefMigrationApprovalLease.RequireService();
        return WriteCore(InstalledDirectory, proof, current, CefMigrationApprovalLease.RequireService, null);
    }

#if VEIL_CEF_PROFILE_ACCESS_TEST
    internal static CefMigrationRecoveryConsumptionResult WriteFixture(string directory, CefMigrationRecoveryConsumedRecord proof,
        Func<bool> current, SecurityIdentifier sid)
    {
        void Identity()
        {
            using var impersonated = WindowsIdentity.GetCurrent(true);
            using var identity = WindowsIdentity.GetCurrent();
            if (impersonated is not null || !sid.Equals(identity.User))
                throw new UnauthorizedAccessException("Fixture recovery consumption identity required.");
        }
        return WriteCore(directory, proof, current, Identity, sid);
    }
#endif

    internal static CefMigrationRecoveryReconciliationResult InspectInstalled(Func<bool> current,
        Func<CefMigrationRecoveryConsumedRecord, Func<bool>, bool> inspect)
    {
        CefMigrationApprovalLease.RequireService();
        return InspectCore(InstalledDirectory, current, inspect, CefMigrationApprovalLease.RequireService, null);
    }

#if VEIL_CEF_PROFILE_ACCESS_TEST
    internal static CefMigrationRecoveryReconciliationResult InspectFixture(string directory, Func<bool> current,
        Func<CefMigrationRecoveryConsumedRecord, Func<bool>, bool> inspect, SecurityIdentifier sid)
    {
        void Identity()
        {
            using var impersonated = WindowsIdentity.GetCurrent(true);
            using var identity = WindowsIdentity.GetCurrent();
            if (impersonated is not null || !sid.Equals(identity.User))
                throw new UnauthorizedAccessException("Fixture recovery consumption identity required.");
        }
        return InspectCore(directory, current, inspect, Identity, sid);
    }
#endif

    private static CefMigrationRecoveryReconciliationResult InspectCore(string directory, Func<bool> current,
        Func<CefMigrationRecoveryConsumedRecord, Func<bool>, bool> inspect, Action identity, SecurityIdentifier? sid)
    {
        var unresolved = CefMigrationRecoveryReconciliationResult.Unresolved;
        try
        {
            identity();
            if (!current()) return unresolved;
            using var pins = CefMigrationApprovalPublisher.DirectoryPins.Open(directory, sid);
            string[] names = Inventory(directory, pins);
            if (names.Length == 0)
            {
                identity();
                return current() && Inventory(directory, pins).Length == 0 &&
                    !CefMigrationRecoveryResumeIntentFile.AnyReserved(directory, pins) &&
                    !CefMigrationCompletionExecutionFile.AnyReserved(directory, pins) && current()
                    ? CefMigrationRecoveryReconciliationResult.Empty : unresolved;
            }
            if (!names.SequenceEqual(new[] { Name }, StringComparer.Ordinal)) return unresolved;
            string path = Path.Combine(directory, Name);
            using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            byte[] exact = CefMigrationApprovalLease.ReadExact(file, path, CefMigrationRecoveryConsumedRecord.Size, sid);
            var proof = CefMigrationRecoveryConsumedRecord.Parse(exact);
            int thread = Environment.CurrentManagedThreadId;
            bool active = true, failed = false;
            bool Retained()
            {
                if (!active || failed || Environment.CurrentManagedThreadId != thread) return false;
                try
                {
                    identity();
                    if (current() && Inventory(directory, pins).SequenceEqual(names, StringComparer.Ordinal) &&
                        CryptographicOperations.FixedTimeEquals(exact,
                            CefMigrationApprovalLease.ReadExact(file, path, exact.Length, sid)) && current())
                    {
                        identity();
                        if (Inventory(directory, pins).SequenceEqual(names, StringComparer.Ordinal) && current())
                            return true;
                    }
                }
                catch (Exception error) when (error is not OutOfMemoryException) { }
                failed = true;
                return false;
            }
            try
            {
                return Retained() && inspect(proof, Retained) && Retained()
                    ? CefMigrationRecoveryReconciliationResult.MatchedHistoricalSignature : unresolved;
            }
            finally { active = false; }
        }
        catch (Exception error) when (error is not OutOfMemoryException) { return unresolved; }
    }

    private static string[] Inventory(string directory, CefMigrationApprovalPublisher.DirectoryPins pins)
    {
        pins.RequireCurrent();
        var names = Directory.EnumerateFileSystemEntries(directory, "migration-recovery*", SearchOption.TopDirectoryOnly)
            .Take(2).Select(path => Path.GetFileName(path)!).ToArray();
        pins.RequireCurrent();
        return names;
    }

    private static CefMigrationRecoveryConsumptionResult WriteCore(string directory, CefMigrationRecoveryConsumedRecord proof,
        Func<bool> current, Action identity, SecurityIdentifier? sid)
    {
        bool creationAttempted = false;
        try
        {
            identity();
            if (!current()) return CefMigrationRecoveryConsumptionResult.Refused;
            using var pins = CefMigrationApprovalPublisher.DirectoryPins.Open(directory, sid);
            void Require()
            {
                identity();
                pins.RequireCurrent();
                if (!current()) throw new UnauthorizedAccessException("Recovery consumption authority changed.");
                pins.RequireCurrent();
            }
            Require();
            if (Inventory(directory, pins).Length != 0 || CefMigrationRecoveryResumeIntentFile.AnyReserved(directory, pins) ||
                CefMigrationCompletionExecutionFile.AnyReserved(directory, pins))
                return CefMigrationRecoveryConsumptionResult.ConsumptionUncertain;
            byte[] record = proof.CopyRecord();
            string destination = Path.Combine(directory, Name);
            var security = new FileSecurity();
            string extra = sid is null || sid.Value is "S-1-5-18" or "S-1-5-32-544" ? "" : "(A;;FA;;;" + sid.Value + ")";
            security.SetSecurityDescriptorSddlForm("O:" + (sid?.Value ?? "BA") + "D:P(A;;FA;;;SY)(A;;FA;;;BA)" + extra,
                AccessControlSections.Owner | AccessControlSections.Access);
            Require();
            creationAttempted = true;
            using var file = new FileInfo(destination).Create(FileMode.CreateNew, FileSystemRights.FullControl,
                FileShare.None, 4096, FileOptions.WriteThrough, security);
            Require();
            file.Write(record);
            file.Flush(flushToDisk: true);
            if (!CryptographicOperations.FixedTimeEquals(record,
                CefMigrationApprovalLease.ReadExact(file, destination, record.Length, sid)))
                throw new InvalidDataException("Recovery consumption readback mismatch.");
            Require();
            if (!Inventory(directory, pins).SequenceEqual(new[] { Name }, StringComparer.Ordinal) ||
                CefMigrationRecoveryResumeIntentFile.AnyReserved(directory, pins) ||
                CefMigrationCompletionExecutionFile.AnyReserved(directory, pins))
                throw new InvalidDataException("Recovery consumption namespace changed.");
            Require();
            return CefMigrationRecoveryConsumptionResult.Consumed;
        }
        catch (Exception error) when (error is not OutOfMemoryException)
        {
            return creationAttempted ? CefMigrationRecoveryConsumptionResult.ConsumptionUncertain :
                CefMigrationRecoveryConsumptionResult.Refused;
        }
    }
}

// Separate namespace so original consumed proof remains readable while the
// new intent is created. A reserved name, even partial, blocks another write.
// Neither this slot nor its contents clears the original global quarantine.
internal static class CefMigrationRecoveryResumeIntentFile
{
    internal const string Name = "migration-resumption.intent";
    internal static bool AnyReserved(string directory, CefMigrationApprovalPublisher.DirectoryPins pins) =>
        Inventory(directory, pins).Length != 0;
    private static string InstalledDirectory => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "VEIL");

    internal static CefMigrationRecoveryConsumptionResult Persist(CefMigrationRecoveryResumeIntent intent, Func<bool> current)
    {
        CefMigrationApprovalLease.RequireService();
        return WriteCore(InstalledDirectory, intent, current, CefMigrationApprovalLease.RequireService, null);
    }

#if VEIL_CEF_PROFILE_ACCESS_TEST
    internal static CefMigrationRecoveryConsumptionResult PersistFixture(string directory, CefMigrationRecoveryResumeIntent intent,
        Func<bool> current, SecurityIdentifier sid)
    {
        void Identity()
        {
            using var impersonated = WindowsIdentity.GetCurrent(true);
            using var identity = WindowsIdentity.GetCurrent();
            if (impersonated is not null || !sid.Equals(identity.User))
                throw new UnauthorizedAccessException("Fixture resumption intent identity required.");
        }
        return WriteCore(directory, intent, current, Identity, sid);
    }
#endif

    internal static CefMigrationRecoveryReconciliationResult InspectIntentInstalled(Func<bool> current,
        Func<CefMigrationRecoveryResumeIntent, Func<bool>, bool> inspect)
    {
        CefMigrationApprovalLease.RequireService();
        return InspectCore(InstalledDirectory, current, inspect, CefMigrationApprovalLease.RequireService, null);
    }

#if VEIL_CEF_PROFILE_ACCESS_TEST
    internal static CefMigrationRecoveryReconciliationResult InspectIntentFixture(string directory, Func<bool> current,
        Func<CefMigrationRecoveryResumeIntent, Func<bool>, bool> inspect, SecurityIdentifier sid)
    {
        void Identity()
        {
            using var impersonated = WindowsIdentity.GetCurrent(true);
            using var identity = WindowsIdentity.GetCurrent();
            if (impersonated is not null || !sid.Equals(identity.User))
                throw new UnauthorizedAccessException("Fixture resumption intent identity required.");
        }
        return InspectCore(directory, current, inspect, Identity, sid);
    }
#endif

    private static CefMigrationRecoveryReconciliationResult InspectCore(string directory, Func<bool> current,
        Func<CefMigrationRecoveryResumeIntent, Func<bool>, bool> inspect, Action identity, SecurityIdentifier? sid)
    {
        var unresolved = CefMigrationRecoveryReconciliationResult.Unresolved;
        try
        {
            identity();
            if (!current()) return unresolved;
            using var pins = CefMigrationApprovalPublisher.DirectoryPins.Open(directory, sid);
            string[] names = Inventory(directory, pins);
            if (names.Length == 0)
            {
                identity();
                return current() && Inventory(directory, pins).Length == 0 &&
                    !CefMigrationCompletionExecutionFile.AnyReserved(directory, pins) && current()
                    ? CefMigrationRecoveryReconciliationResult.Empty : unresolved;
            }
            if (!names.SequenceEqual(new[] { Name }, StringComparer.Ordinal)) return unresolved;
            string path = Path.Combine(directory, Name);
            using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            byte[] exact = CefMigrationApprovalLease.ReadExact(file, path, CefMigrationRecoveryResumeIntent.Size, sid);
            var proof = CefMigrationRecoveryResumeIntent.Parse(exact);
            int thread = Environment.CurrentManagedThreadId;
            bool active = true, failed = false;
            bool Retained()
            {
                if (!active || failed || Environment.CurrentManagedThreadId != thread) return false;
                try
                {
                    identity();
                    if (current() && Inventory(directory, pins).SequenceEqual(names, StringComparer.Ordinal) &&
                        CryptographicOperations.FixedTimeEquals(exact,
                            CefMigrationApprovalLease.ReadExact(file, path, exact.Length, sid)) && current())
                    {
                        identity();
                        if (Inventory(directory, pins).SequenceEqual(names, StringComparer.Ordinal) && current())
                            return true;
                    }
                }
                catch (Exception error) when (error is not OutOfMemoryException) { }
                failed = true;
                return false;
            }
            try
            {
                return Retained() && inspect(proof, Retained) && Retained()
                    ? CefMigrationRecoveryReconciliationResult.MatchedHistoricalSignature : unresolved;
            }
            finally { active = false; }
        }
        catch (Exception error) when (error is not OutOfMemoryException) { return unresolved; }
    }

    private static string[] Inventory(string directory, CefMigrationApprovalPublisher.DirectoryPins pins)
    {
        pins.RequireCurrent();
        var names = Directory.EnumerateFileSystemEntries(directory, "migration-resumption*", SearchOption.TopDirectoryOnly)
            .Take(2).Select(path => Path.GetFileName(path)!).ToArray();
        pins.RequireCurrent();
        return names;
    }

    private static CefMigrationRecoveryConsumptionResult WriteCore(string directory, CefMigrationRecoveryResumeIntent proof,
        Func<bool> current, Action identity, SecurityIdentifier? sid)
    {
        bool creationAttempted = false;
        try
        {
            identity();
            if (!current()) return CefMigrationRecoveryConsumptionResult.Refused;
            using var pins = CefMigrationApprovalPublisher.DirectoryPins.Open(directory, sid);
            void Require()
            {
                identity();
                pins.RequireCurrent();
                if (!current()) throw new UnauthorizedAccessException("Resumption intent authority changed.");
                pins.RequireCurrent();
            }
            Require();
            if (Inventory(directory, pins).Length != 0 || CefMigrationCompletionExecutionFile.AnyReserved(directory, pins)) return CefMigrationRecoveryConsumptionResult.ConsumptionUncertain;
            byte[] record = proof.CopyRecord();
            string destination = Path.Combine(directory, Name);
            var security = new FileSecurity();
            string extra = sid is null || sid.Value is "S-1-5-18" or "S-1-5-32-544" ? "" : "(A;;FA;;;" + sid.Value + ")";
            security.SetSecurityDescriptorSddlForm("O:" + (sid?.Value ?? "BA") + "D:P(A;;FA;;;SY)(A;;FA;;;BA)" + extra,
                AccessControlSections.Owner | AccessControlSections.Access);
            Require();
            creationAttempted = true;
            using var file = new FileInfo(destination).Create(FileMode.CreateNew, FileSystemRights.FullControl,
                FileShare.None, 4096, FileOptions.WriteThrough, security);
            Require();
            file.Write(record);
            file.Flush(flushToDisk: true);
            if (!CryptographicOperations.FixedTimeEquals(record,
                CefMigrationApprovalLease.ReadExact(file, destination, record.Length, sid)))
                throw new InvalidDataException("Resumption intent readback mismatch.");
            Require();
            if (!Inventory(directory, pins).SequenceEqual(new[] { Name }, StringComparer.Ordinal) ||
                CefMigrationCompletionExecutionFile.AnyReserved(directory, pins))
                throw new InvalidDataException("Resumption intent namespace changed.");
            Require();
            return CefMigrationRecoveryConsumptionResult.Consumed;
        }
        catch (Exception error) when (error is not OutOfMemoryException)
        {
            return creationAttempted ? CefMigrationRecoveryConsumptionResult.ConsumptionUncertain :
                CefMigrationRecoveryConsumptionResult.Refused;
        }
    }
}

// Separate permanent execution namespace. No existing marker, even partial,
// may be overwritten. Historical record parsing does not authorize repair.
internal static class CefMigrationCompletionExecutionFile
{
    internal const string Name = "migration-finalization.execution";
    internal static bool AnyReserved(string directory, CefMigrationApprovalPublisher.DirectoryPins pins) =>
        Inventory(directory, pins).Length != 0;
    internal static bool EmptyInstalled()
    {
        CefMigrationApprovalLease.RequireService();
        using var pins = CefMigrationApprovalPublisher.DirectoryPins.Open(InstalledDirectory, null);
        return !AnyReserved(InstalledDirectory, pins);
    }

    private static string InstalledDirectory => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "VEIL");

    internal static CefMigrationRecoveryConsumptionResult Persist(CefMigrationCompletionExecutionRecord intent, Func<bool> current)
    {
        CefMigrationApprovalLease.RequireService();
        return WriteCore(InstalledDirectory, intent, current, CefMigrationApprovalLease.RequireService, null);
    }

#if VEIL_CEF_PROFILE_ACCESS_TEST
    internal static CefMigrationRecoveryConsumptionResult PersistFixture(string directory, CefMigrationCompletionExecutionRecord intent,
        Func<bool> current, SecurityIdentifier sid)
    {
        void Identity()
        {
            using var impersonated = WindowsIdentity.GetCurrent(true);
            using var identity = WindowsIdentity.GetCurrent();
            if (impersonated is not null || !sid.Equals(identity.User))
                throw new UnauthorizedAccessException("Fixture completion execution identity required.");
        }
        return WriteCore(directory, intent, current, Identity, sid);
    }
#endif

    internal static CefMigrationRecoveryReconciliationResult InspectExecutionInstalled(Func<bool> current,
        Func<CefMigrationCompletionExecutionRecord, Func<bool>, bool> inspect)
    {
        CefMigrationApprovalLease.RequireService();
        return InspectCore(InstalledDirectory, current, inspect, CefMigrationApprovalLease.RequireService, null);
    }

#if VEIL_CEF_PROFILE_ACCESS_TEST
    internal static CefMigrationRecoveryReconciliationResult InspectExecutionFixture(string directory, Func<bool> current,
        Func<CefMigrationCompletionExecutionRecord, Func<bool>, bool> inspect, SecurityIdentifier sid)
    {
        void Identity()
        {
            using var impersonated = WindowsIdentity.GetCurrent(true);
            using var identity = WindowsIdentity.GetCurrent();
            if (impersonated is not null || !sid.Equals(identity.User))
                throw new UnauthorizedAccessException("Fixture completion execution identity required.");
        }
        return InspectCore(directory, current, inspect, Identity, sid);
    }
#endif

    private static CefMigrationRecoveryReconciliationResult InspectCore(string directory, Func<bool> current,
        Func<CefMigrationCompletionExecutionRecord, Func<bool>, bool> inspect, Action identity, SecurityIdentifier? sid)
    {
        var unresolved = CefMigrationRecoveryReconciliationResult.Unresolved;
        try
        {
            identity();
            if (!current()) return unresolved;
            using var pins = CefMigrationApprovalPublisher.DirectoryPins.Open(directory, sid);
            string[] names = Inventory(directory, pins);
            if (names.Length == 0)
            {
                identity();
                return current() && Inventory(directory, pins).Length == 0 && current()
                    ? CefMigrationRecoveryReconciliationResult.Empty : unresolved;
            }
            if (!names.SequenceEqual(new[] { Name }, StringComparer.Ordinal)) return unresolved;
            string path = Path.Combine(directory, Name);
            using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            byte[] exact = CefMigrationApprovalLease.ReadExact(file, path, CefMigrationCompletionExecutionRecord.Size, sid);
            var proof = CefMigrationCompletionExecutionRecord.Parse(exact);
            int thread = Environment.CurrentManagedThreadId;
            bool active = true, failed = false;
            bool Retained()
            {
                if (!active || failed || Environment.CurrentManagedThreadId != thread) return false;
                try
                {
                    identity();
                    if (current() && Inventory(directory, pins).SequenceEqual(names, StringComparer.Ordinal) &&
                        CryptographicOperations.FixedTimeEquals(exact,
                            CefMigrationApprovalLease.ReadExact(file, path, exact.Length, sid)) && current())
                    {
                        identity();
                        if (Inventory(directory, pins).SequenceEqual(names, StringComparer.Ordinal) && current())
                            return true;
                    }
                }
                catch (Exception error) when (error is not OutOfMemoryException) { }
                failed = true;
                return false;
            }
            try
            {
                return Retained() && inspect(proof, Retained) && Retained()
                    ? CefMigrationRecoveryReconciliationResult.MatchedHistoricalSignature : unresolved;
            }
            finally { active = false; }
        }
        catch (Exception error) when (error is not OutOfMemoryException) { return unresolved; }
    }

    private static string[] Inventory(string directory, CefMigrationApprovalPublisher.DirectoryPins pins)
    {
        pins.RequireCurrent();
        var names = Directory.EnumerateFileSystemEntries(directory, "migration-finalization*", SearchOption.TopDirectoryOnly)
            .Take(2).Select(path => Path.GetFileName(path)!).ToArray();
        pins.RequireCurrent();
        return names;
    }

    private static CefMigrationRecoveryConsumptionResult WriteCore(string directory, CefMigrationCompletionExecutionRecord proof,
        Func<bool> current, Action identity, SecurityIdentifier? sid)
    {
        bool creationAttempted = false;
        try
        {
            identity();
            if (!current()) return CefMigrationRecoveryConsumptionResult.Refused;
            using var pins = CefMigrationApprovalPublisher.DirectoryPins.Open(directory, sid);
            void Require()
            {
                identity();
                pins.RequireCurrent();
                if (!current()) throw new UnauthorizedAccessException("Completion execution authority changed.");
                pins.RequireCurrent();
            }
            Require();
            if (Inventory(directory, pins).Length != 0) return CefMigrationRecoveryConsumptionResult.ConsumptionUncertain;
            byte[] record = proof.CopyRecord();
            string destination = Path.Combine(directory, Name);
            var security = new FileSecurity();
            string extra = sid is null || sid.Value is "S-1-5-18" or "S-1-5-32-544" ? "" : "(A;;FA;;;" + sid.Value + ")";
            security.SetSecurityDescriptorSddlForm("O:" + (sid?.Value ?? "BA") + "D:P(A;;FA;;;SY)(A;;FA;;;BA)" + extra,
                AccessControlSections.Owner | AccessControlSections.Access);
            Require();
            creationAttempted = true;
            using var file = new FileInfo(destination).Create(FileMode.CreateNew, FileSystemRights.FullControl,
                FileShare.None, 4096, FileOptions.WriteThrough, security);
            Require();
            file.Write(record);
            file.Flush(flushToDisk: true);
            if (!CryptographicOperations.FixedTimeEquals(record,
                CefMigrationApprovalLease.ReadExact(file, destination, record.Length, sid)))
                throw new InvalidDataException("Completion execution readback mismatch.");
            Require();
            if (!Inventory(directory, pins).SequenceEqual(new[] { Name }, StringComparer.Ordinal))
                throw new InvalidDataException("Completion execution namespace changed.");
            Require();
            return CefMigrationRecoveryConsumptionResult.Consumed;
        }
        catch (Exception error) when (error is not OutOfMemoryException)
        {
            return creationAttempted ? CefMigrationRecoveryConsumptionResult.ConsumptionUncertain :
                CefMigrationRecoveryConsumptionResult.Refused;
        }
    }
}
#endif
