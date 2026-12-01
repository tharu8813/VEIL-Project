// SPDX-License-Identifier: MPL-2.0
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace Veil.VolumeBroker;

// Read-only observation of a retained live Windows process. These fields are
// not a role-specific sandbox verdict or proof of continuous token state.
internal sealed record CefProcessTokenObservation(ClientIdentity Identity, uint IntegrityRid,
    bool Restricted, bool AppContainer, bool Elevated, uint ElevationType);

// Include kernel token identity and modification generation in a runtime
// sample without applying the desktop launch privilege allowlist to children.
// Keep these identifiers internal; they are not IPC claims or logged data.
internal sealed record CefRuntimeTokenSnapshot(CefProcessTokenObservation Token,
    long AuthenticationId, long TokenId, long ModifiedId)
{
    internal static void RequireSame(CefRuntimeTokenSnapshot expected, CefRuntimeTokenSnapshot current)
    {
        if (expected.AuthenticationId == 0 || expected.TokenId == 0 ||
            expected != current)
            throw new UnauthorizedAccessException("CEF runtime token snapshot changed or unavailable.");
    }

    internal static void RequireLogon(CefRuntimeTokenSnapshot root, CefRuntimeTokenSnapshot member)
    {
        if (root.AuthenticationId == 0 || root.TokenId == 0 || member.TokenId == 0 ||
            root.AuthenticationId != member.AuthenticationId ||
            root.Token.Identity.SessionId != member.Token.Identity.SessionId ||
            !string.Equals(root.Token.Identity.UserSid, member.Token.Identity.UserSid,
                StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException("CEF runtime token logon mismatch.");
    }
}

// Launch-source policy is stricter than the provisional role diagnostic.
// The authenticated interactive owner and browser root must be distinct
// process objects in the same non-elevated logon session. Never treat a
// filtered administrator token as a separate standard-user account.
internal sealed record CefLaunchTokenSnapshot(CefProcessTokenObservation Token,
    long AuthenticationId, long TokenId, long ModifiedId,
    bool AdministratorGroupPresent, bool OnlyStandardPrivileges);

#if !VEIL_CEF_MIGRATION_CLIENT
internal static class CefLaunchTokenPolicy
{
    internal static void RequireStandard(CefLaunchTokenSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        var token = snapshot.Token;
        if (CefRoleTokenPolicy.Evaluate(token.Identity, CefObservedRole.Browser, token) !=
            CefRoleTokenDecision.MatchesProvisionalBaseline ||
            snapshot.AuthenticationId == 0 || snapshot.AdministratorGroupPresent ||
            !snapshot.OnlyStandardPrivileges ||
            token.Identity.UserSid is "S-1-5-18" or "S-1-5-19" or "S-1-5-20")
            throw new UnauthorizedAccessException("CEF requires a separate standard-user launch token.");
    }

    internal static void RequirePair(CefLaunchTokenSnapshot owner, CefLaunchTokenSnapshot root)
    {
        RequireStandard(owner);
        RequireStandard(root);
        if (owner.Token.Identity.ProcessId == root.Token.Identity.ProcessId ||
            root.Token.Identity.CreatedFileTime < owner.Token.Identity.CreatedFileTime ||
            owner.Token.Identity.SessionId != root.Token.Identity.SessionId ||
            !string.Equals(owner.Token.Identity.UserSid, root.Token.Identity.UserSid, StringComparison.OrdinalIgnoreCase) ||
            owner.AuthenticationId != root.AuthenticationId)
            throw new UnauthorizedAccessException("CEF root is outside the authenticated owner's logon.");
    }

    // A duplicate primary token has its own object identity. The owner
    // identity in this snapshot is attribution, not a newly created process.
    internal static void RequireDuplicate(CefLaunchTokenSnapshot source, CefLaunchTokenSnapshot duplicate)
    {
        RequireStandard(source);
        RequireStandard(duplicate);
        if (source.Token != duplicate.Token || source.AuthenticationId != duplicate.AuthenticationId ||
            source.TokenId == duplicate.TokenId || duplicate.TokenId == 0)
            throw new UnauthorizedAccessException("CEF primary token duplicate mismatch.");
    }

    internal static void RequireSame(CefLaunchTokenSnapshot expected, CefLaunchTokenSnapshot current)
    {
        RequireStandard(current);
        if (expected != current)
            throw new UnauthorizedAccessException("CEF launch token changed.");
    }
}

#endif
internal static class CefProcessTokenObserver
{
    internal static CefProcessTokenObservation Observe(SafeProcessHandle process, ClientIdentity expected) =>
        ReadSnapshot(process, expected, inspectLaunchPrivileges: false).Token;

    internal static CefRuntimeTokenSnapshot ObserveRuntimeToken(SafeProcessHandle process, ClientIdentity expected)
    {
        var snapshot = ReadSnapshot(process, expected, inspectLaunchPrivileges: false);
        return new(snapshot.Token, snapshot.AuthenticationId, snapshot.TokenId, snapshot.ModifiedId);
    }

    internal static CefLaunchTokenSnapshot ObserveLaunchToken(SafeProcessHandle process, ClientIdentity expected) =>
        ReadSnapshot(process, expected, inspectLaunchPrivileges: true);

    private static CefLaunchTokenSnapshot ReadSnapshot(SafeProcessHandle process, ClientIdentity expected,
        bool inspectLaunchPrivileges)
    {
        ArgumentNullException.ThrowIfNull(process);
        ArgumentNullException.ThrowIfNull(expected);
        if (Native.ObserveProcess(process) != expected)
            throw new UnauthorizedAccessException("CEF token process identity mismatch.");

        using var token = OpenQueryToken(process);
        var snapshot = ReadTokenSnapshot(token, expected, inspectLaunchPrivileges);
        using var current = OpenQueryToken(process);
        var currentStats = ReadFixed<TokenStatistics>(current, 10);
        if (snapshot.TokenId != currentStats.TokenId || snapshot.ModifiedId != currentStats.ModifiedId ||
            snapshot.AuthenticationId != currentStats.AuthenticationId || currentStats.TokenType != 1 ||
            Native.ObserveProcess(process) != expected)
            throw new UnauthorizedAccessException("CEF token changed during observation.");
        return snapshot;
    }

    private static CefLaunchTokenSnapshot ReadTokenSnapshot(SafeAccessTokenHandle token,
        ClientIdentity expected, bool inspectLaunchPrivileges, bool impersonation = false)
    {
        var before = ReadFixed<TokenStatistics>(token, 10); // TokenStatistics
        if (before.TokenType != (impersonation ? 2 : 1) ||
            (impersonation && before.ImpersonationLevel != 2))
            throw new UnauthorizedAccessException("Unexpected CEF token type or impersonation level.");
        using var identity = new WindowsIdentity(token.DangerousGetHandle());
        if (!string.Equals(identity.User?.Value, expected.UserSid, StringComparison.OrdinalIgnoreCase) ||
            ReadFixed<uint>(token, 12) != (uint)expected.SessionId)
            throw new UnauthorizedAccessException("CEF token account or session mismatch.");

        uint integrity = ReadIntegrity(token);
        bool restricted = IsTokenRestricted(token);
        bool appContainer = ReadFlag(token, 29); // TokenIsAppContainer
        bool elevated = ReadFlag(token, 20); // TokenElevation
        uint elevationType = ReadFixed<uint>(token, 18); // TokenElevationType
        if (elevationType is < 1 or > 3)
            throw new UnauthorizedAccessException("Unknown token elevation type.");

        bool administratorGroup = inspectLaunchPrivileges && HasAdministratorGroup(token);
        bool standardPrivileges = inspectLaunchPrivileges && HasOnlyStandardPrivileges(token);
        var after = ReadFixed<TokenStatistics>(token, 10);
        if (!SameToken(before, after) || before.AuthenticationId != after.AuthenticationId ||
            (impersonation && after.ImpersonationLevel != 2))
            throw new UnauthorizedAccessException("CEF token changed during observation.");
        return new(new(expected, integrity, restricted, appContainer, elevated, elevationType),
            after.AuthenticationId, after.TokenId, after.ModifiedId, administratorGroup, standardPrivileges);
    }

#if VEIL_CEF_BROKER || VEIL_CEF_PROFILE_ACCESS_TEST
    // Observe the live primary token and the actual impersonated pipe
    // caller. Both must be elevated enabled administrators of the same
    // logon. PID or a claimed SID alone is never administrator authority.
    internal static CefRecoveryAdministratorObservation ObserveRecoveryAdministrator(
        System.IO.Pipes.NamedPipeServerStream pipe, SafeProcessHandle process, ClientIdentity expected)
    {
        if (!Native.MatchesPipeClient(pipe, process, expected))
            throw new UnauthorizedAccessException("Maintenance pipe identity changed.");
        using var primary = OpenQueryToken(process);
        var before = ReadTokenSnapshot(primary, expected, false);
        // TOKEN_QUERY suffices for raw enabled-group inspection. IsInRole
        // on a primary token can require TOKEN_DUPLICATE; do not widen access.
        bool administrator = HasAdministratorGroup(primary, enabledBuiltinOnly: true);
        pipe.RunAsClient(() =>
        {
            using var caller = WindowsIdentity.GetCurrent(true) ??
                throw new UnauthorizedAccessException("Maintenance impersonation unavailable.");
            var actual = ReadTokenSnapshot(caller.AccessToken, expected, false, impersonation: true);
            if (actual.AuthenticationId != before.AuthenticationId || actual.Token != before.Token ||
                !new WindowsPrincipal(caller).IsInRole(WindowsBuiltInRole.Administrator))
                throw new UnauthorizedAccessException("Maintenance pipe token mismatch.");
        });
        using var fresh = OpenQueryToken(process);
        var after = ReadTokenSnapshot(fresh, expected, false);
        if (before != after || before != ReadTokenSnapshot(primary, expected, false) ||
            !Native.MatchesPipeClient(pipe, process, expected))
            throw new UnauthorizedAccessException("Maintenance primary token changed.");
        return new(expected, before.AuthenticationId, before.TokenId, before.ModifiedId,
            before.Token.IntegrityRid, before.Token.Elevated, before.Token.ElevationType,
            before.Token.Restricted, before.Token.AppContainer, administrator);
    }

    // Initial and live launch-custody checks are independent of the
    // pipe. Message impersonation remains mandatory at peer admission.
    internal static CefRecoveryAdministratorObservation ObserveReviewAdministratorPrimary(
        SafeProcessHandle process, ClientIdentity expected)
    {
        var before = ObserveRuntimeToken(process, expected);
        using var primary = OpenQueryToken(process);
        var inspected = ReadTokenSnapshot(primary, expected, false);
        // TOKEN_QUERY suffices for raw enabled-group inspection. IsInRole
        // on a primary token can require TOKEN_DUPLICATE; do not widen access.
        bool administrator = HasAdministratorGroup(primary, enabledBuiltinOnly: true);
        var observed = new CefRuntimeTokenSnapshot(inspected.Token, inspected.AuthenticationId,
            inspected.TokenId, inspected.ModifiedId);
        CefRuntimeTokenSnapshot.RequireSame(before, observed);
        var after = ReadTokenSnapshot(primary, expected, false);
        CefRuntimeTokenSnapshot.RequireSame(before, new(after.Token, after.AuthenticationId, after.TokenId, after.ModifiedId));
        CefRuntimeTokenSnapshot.RequireSame(before, ObserveRuntimeToken(process, expected));
        return new(expected, before.AuthenticationId, before.TokenId, before.ModifiedId,
            before.Token.IntegrityRid, before.Token.Elevated, before.Token.ElevationType,
            before.Token.Restricted, before.Token.AppContainer, administrator);
    }

    // Only a trusted internal authority can supply the actual administrator
    // process handle and its authorization. No passwords, PID nomination,
    // elevation, linked-token fallback or arbitrary token selection.
    internal sealed class ReviewAdministratorLaunchLease : IDisposable
    {
        private readonly object gate = new();
        private readonly SafeProcessHandle source;
        private readonly SafeAccessTokenHandle duplicate;
        private readonly CefRecoveryAdministratorObservation original;
        private readonly CefLaunchTokenSnapshot copied;
        private readonly ClientIdentity owner;
        private readonly Guid generation;
        private readonly Func<bool> authorized;
        private bool retired, disposed, attempted;

        private ReviewAdministratorLaunchLease(SafeProcessHandle source, SafeAccessTokenHandle duplicate,
            CefRecoveryAdministratorObservation original, CefLaunchTokenSnapshot copied,
            ClientIdentity owner, Guid generation, Func<bool> authorized)
        {
            this.source = source; this.duplicate = duplicate; this.original = original;
            this.copied = copied; this.owner = owner; this.generation = generation; this.authorized = authorized;
        }

        internal static ReviewAdministratorLaunchLease AcquireInstalled(SafeProcessHandle authorizedSource,
            ClientIdentity owner, Guid generation, Func<bool> authorized)
        {
            CefMigrationApprovalLease.RequireService();
            return Acquire(authorizedSource, owner, generation, authorized);
        }

#if VEIL_CEF_PROFILE_ACCESS_TEST
        internal static ReviewAdministratorLaunchLease AcquireFixture(SafeProcessHandle authorizedSource,
            ClientIdentity owner, Guid generation, Func<bool> authorized) =>
            Acquire(authorizedSource, owner, generation, authorized);
#endif

        private static ReviewAdministratorLaunchLease Acquire(SafeProcessHandle authorizedSource,
            ClientIdentity owner, Guid generation, Func<bool> authorized)
        {
            if (generation == Guid.Empty || !authorized())
                throw new UnauthorizedAccessException("Independent launch authorization unavailable.");
            var identity = Native.ObserveProcess(authorizedSource);
            var original = ObserveReviewAdministratorPrimary(authorizedSource, identity);
            CefRecoveryAdministratorPolicy.Require(original, owner);
            var retained = Native.OpenForWait(identity, authorizedSource);
            SafeAccessTokenHandle? copy = null;
            try
            {
                if (retained.IsInvalid || !Native.SameLiveProcess(authorizedSource, retained))
                    throw new UnauthorizedAccessException("Administrator source handle unavailable.");
                CefRecoveryAdministratorPolicy.RequireSame(original,
                    ObserveReviewAdministratorPrimary(retained, identity), owner);
                using var primary = OpenQueryToken(retained, 0x0008 | 0x0002); // QUERY | DUPLICATE
                var before = ReadTokenSnapshot(primary, identity, false);
                if (before.TokenId != original.TokenId || before.ModifiedId != original.ModifiedId ||
                    before.AuthenticationId != original.AuthenticationId ||
                    !HasAdministratorGroup(primary, enabledBuiltinOnly: true) || !authorized())
                    throw new UnauthorizedAccessException("Administrator source token changed.");
                // QUERY | DUPLICATE | ASSIGN_PRIMARY, no adjust or impersonation.
                if (!DuplicateTokenEx(primary, 0x000B, IntPtr.Zero, 2, 1, out var created))
                {
                    int error = Marshal.GetLastWin32Error();
                    created?.Dispose();
                    throw new Win32Exception(error);
                }
                copy = created;
                var copied = ReadTokenSnapshot(copy, identity, false);
                if (copied.Token != before.Token || copied.AuthenticationId != before.AuthenticationId ||
                    copied.TokenId == 0 || copied.TokenId == before.TokenId ||
                    !HasAdministratorGroup(copy, enabledBuiltinOnly: true) ||
                    before != ReadTokenSnapshot(primary, identity, false) ||
                    copied != ReadTokenSnapshot(copy, identity, false))
                    throw new UnauthorizedAccessException("Administrator primary duplicate mismatch.");
                var result = new ReviewAdministratorLaunchLease(retained, copy, original, copied,
                    owner, generation, authorized);
                if (!result.Current(owner, generation))
                    throw new UnauthorizedAccessException("Administrator launch authority changed.");
                return result;
            }
            catch { copy?.Dispose(); retained.Dispose(); throw; }
        }

        internal bool Current(ClientIdentity expectedOwner, Guid expectedGeneration)
        {
            lock (gate)
            {
                if (retired || disposed) return false;
                try
                {
                    if (owner != expectedOwner || generation != expectedGeneration || !authorized())
                        throw new UnauthorizedAccessException("Administrator launch authorization changed.");
                    CefRecoveryAdministratorPolicy.RequireSame(original,
                        ObserveReviewAdministratorPrimary(source, original.Identity), owner);
                    if (copied != ReadTokenSnapshot(duplicate, original.Identity, false) ||
                        !HasAdministratorGroup(duplicate, enabledBuiltinOnly: true) ||
                        copied != ReadTokenSnapshot(duplicate, original.Identity, false) || !authorized() ||
                        retired || disposed)
                        throw new UnauthorizedAccessException("Retained administrator primary token changed.");
                    return true;
                }
                catch (Exception error) when (error is not OutOfMemoryException)
                { retired = true; return false; }
            }
        }

        // The trusted launcher borrows the primary token only synchronously.
        // It must create the exact image using that token, never retain it.
        internal SafeProcessHandle Launch(string fixedImage, string argument,
            Func<SafeAccessTokenHandle, string, string, CancellationToken, SafeProcessHandle> launch,
            CancellationToken cancellation)
        {
            lock (gate)
            {
                if (attempted) throw new InvalidOperationException("Administrator launch already attempted.");
                attempted = true;
                if (!string.Equals(fixedImage, CefMigrationReviewPeerLease.InstalledReviewerPath, StringComparison.OrdinalIgnoreCase) ||
                    argument != "--review-migration" || !Current(owner, generation))
                    throw new UnauthorizedAccessException("Administrator launch refused.");
                cancellation.ThrowIfCancellationRequested();
                SafeProcessHandle? child = null;
                try
                {
                    child = launch(duplicate, fixedImage, argument, cancellation);
                    cancellation.ThrowIfCancellationRequested();
                    if (child is null || child.IsInvalid || !Current(owner, generation))
                        throw new UnauthorizedAccessException("Created reviewer unavailable.");
                    var actual = Native.ObserveProcess(child);
                    CefMigrationReviewerAuthorityPolicy.RequireCreated(original,
                        ObserveReviewAdministratorPrimary(child, actual), owner, fixedImage);
                    if (!Current(owner, generation))
                        throw new UnauthorizedAccessException("Administrator source changed after launch.");
                    cancellation.ThrowIfCancellationRequested();
                    var result = child;
                    child = null;
                    return result;
                }
                catch { retired = true; throw; }
                finally { child?.Dispose(); }
            }
        }

        public void Dispose()
        {
            lock (gate)
            {
                if (disposed) return;
                retired = disposed = true;
                duplicate.Dispose();
                source.Dispose();
            }
        }
    }

    // Only after a complete message has been read: Windows impersonates
    // the security context of the last message, not a claimed PID or SID.
    internal static void RequireMigrationPipeToken(System.IO.Pipes.NamedPipeServerStream pipe,
        SafeProcessHandle process, ClientIdentity expected, CefRuntimeTokenSnapshot retained)
    {
        if (!Native.MatchesPipeClient(pipe, process, expected))
            throw new UnauthorizedAccessException("Migration pipe identity changed.");
        CefRuntimeTokenSnapshot.RequireSame(retained, ObserveRuntimeToken(process, expected));
        pipe.RunAsClient(() =>
        {
            using var caller = WindowsIdentity.GetCurrent(true) ??
                throw new UnauthorizedAccessException("Migration impersonation unavailable.");
            var actual = ReadTokenSnapshot(caller.AccessToken, expected, false, impersonation: true);
            if (actual.AuthenticationId != retained.AuthenticationId || actual.Token != retained.Token)
                throw new UnauthorizedAccessException("Migration pipe token mismatch.");
        });
        CefRuntimeTokenSnapshot.RequireSame(retained, ObserveRuntimeToken(process, expected));
        if (!Native.MatchesPipeClient(pipe, process, expected))
            throw new UnauthorizedAccessException("Migration pipe identity changed.");
    }

#endif

    // Inspect raw TokenGroups, including disabled and deny-only SIDs.
    // WindowsIdentity.Groups alone may omit groups that are not enabled.
    private static bool HasAdministratorGroup(SafeAccessTokenHandle token, bool enabledBuiltinOnly = false)
    {
        var (buffer, length) = ReadVariable(token, 2); // TokenGroups
        try
        {
            int count = Marshal.ReadInt32(buffer);
            int entrySize = IntPtr.Size * 2;
            if (count < 0 || count > 4096 || (long)IntPtr.Size + (long)count * entrySize > length)
                throw new UnauthorizedAccessException("Invalid token group inventory.");
            bool administrator = false;
            for (int i = 0; i < count; i++)
            {
                int entry = IntPtr.Size + i * entrySize;
                IntPtr sid = Marshal.ReadIntPtr(buffer, entry);
                uint attributes = unchecked((uint)Marshal.ReadInt32(buffer, entry + IntPtr.Size));
                long offset = sid.ToInt64() - buffer.ToInt64();
                if (offset < IntPtr.Size + (long)count * entrySize || offset > length - 8L ||
                    Marshal.ReadByte(sid) != 1)
                    throw new UnauthorizedAccessException("Invalid token group SID.");
                int subAuthorities = Marshal.ReadByte(sid, 1);
                int sidLength = 8 + 4 * subAuthorities;
                if (subAuthorities > 15 || offset > length - sidLength)
                    throw new UnauthorizedAccessException("Invalid token group SID length.");
                byte[] bytes = new byte[sidLength];
                Marshal.Copy(sid, bytes, 0, sidLength);
                string value = new SecurityIdentifier(bytes, 0).Value;
                if (enabledBuiltinOnly)
                {
                    administrator |= IsEnabledBuiltinAdministrator(value, attributes);
                    continue;
                }
                // Builtin Administrators, domain Administrators and
                // Enterprise/Schema Admins are refused even if deny-only.
                administrator |= value == "S-1-5-32-544" ||
                    (value.StartsWith("S-1-5-21-", StringComparison.Ordinal) &&
                        (value.EndsWith("-512", StringComparison.Ordinal) ||
                         value.EndsWith("-518", StringComparison.Ordinal) ||
                         value.EndsWith("-519", StringComparison.Ordinal)));
            }
            return administrator;
        }
        finally { Marshal.FreeHGlobal(buffer); }
    }

    // Only an enabled, non-deny-only built-in Administrators SID qualifies.
    // The existing administrator policy separately rejects restricted tokens.
    internal static bool IsEnabledBuiltinAdministrator(string sid, uint attributes) =>
        sid == "S-1-5-32-544" && (attributes & 0x00000004u) != 0 &&
        (attributes & 0x00000010u) == 0;

    private static bool HasOnlyStandardPrivileges(SafeAccessTokenHandle token)
    {
        // Conservative allowlist of ordinary desktop privileges, including
        // disabled privileges. Unknown or additional privileges fail closed.
        var allowed = new HashSet<long>();
        foreach (string name in new[] { "SeChangeNotifyPrivilege", "SeShutdownPrivilege",
            "SeUndockPrivilege", "SeIncreaseWorkingSetPrivilege", "SeTimeZonePrivilege" })
        {
            if (!LookupPrivilegeValueW(null, name, out long luid))
                throw new Win32Exception();
            allowed.Add(luid);
        }
        var (buffer, length) = ReadVariable(token, 3); // TokenPrivileges
        try
        {
            int count = Marshal.ReadInt32(buffer);
            // LUID (8) + attributes (4), DWORD aligned, after count.
            if (count < 0 || count > 1024 || 4L + 12L * count != length)
                throw new UnauthorizedAccessException("Invalid token privilege inventory.");
            var seen = new HashSet<long>();
            bool standard = true;
            for (int i = 0; i < count; i++)
            {
                long luid = Marshal.ReadInt64(buffer, 4 + 12 * i);
                if (!seen.Add(luid))
                    throw new UnauthorizedAccessException("Duplicate token privilege.");
                standard &= allowed.Contains(luid);
            }
            return standard;
        }
        finally { Marshal.FreeHGlobal(buffer); }
    }

    private static (IntPtr Buffer, int Length) ReadVariable(SafeAccessTokenHandle token, int infoClass)
    {
        if (GetTokenInformation(token, infoClass, IntPtr.Zero, 0, out uint needed) ||
            Marshal.GetLastWin32Error() != 122 || needed < 4 || needed > 262144)
            throw new UnauthorizedAccessException("Invalid variable token information size.");
        IntPtr buffer = Marshal.AllocHGlobal((int)needed);
        try
        {
            if (!GetTokenInformation(token, infoClass, buffer, needed, out uint returned))
                throw new Win32Exception();
            if (returned < 4 || returned > needed)
                throw new UnauthorizedAccessException("Invalid returned token information size.");
            return (buffer, (int)returned);
        }
        catch { Marshal.FreeHGlobal(buffer); throw; }
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool LookupPrivilegeValueW(string? system, string name, out long luid);

#if !VEIL_CEF_MIGRATION_CLIENT
    // Disconnected preparation primitive. Borrow the authenticated owner's
    // retained process handle; the caller must keep it alive and serialize
    // access. No process creation, token adjustment, export or IPC.
    internal sealed class LaunchTokenLease : IDisposable
    {
        private readonly SafeProcessHandle owner;
        private readonly CefLaunchTokenSnapshot sourceSnapshot;
        private readonly CefLaunchTokenSnapshot duplicateSnapshot;
        private readonly SafeAccessTokenHandle duplicate;
        private bool disposed;

        private LaunchTokenLease(SafeProcessHandle owner, CefLaunchTokenSnapshot source,
            CefLaunchTokenSnapshot snapshot, SafeAccessTokenHandle duplicate)
        {
            this.owner = owner;
            sourceSnapshot = source;
            duplicateSnapshot = snapshot;
            this.duplicate = duplicate;
        }

        internal static LaunchTokenLease Acquire(SafeProcessHandle owner, ClientIdentity expected)
        {
            // First reject an unsuitable owner without requesting duplicate
            // access. Recheck the exact source object after opening it.
            var observed = ObserveLaunchToken(owner, expected);
            CefLaunchTokenPolicy.RequireStandard(observed);
            using var source = OpenQueryToken(owner, 0x0008 | 0x0002); // QUERY | DUPLICATE
            CefLaunchTokenPolicy.RequireSame(observed, ReadTokenSnapshot(source, expected, true));
            CefLaunchTokenPolicy.RequireSame(observed, ObserveLaunchToken(owner, expected));
            // Only QUERY | DUPLICATE | ASSIGN_PRIMARY, non-inheritable default
            // handle, primary token. Never request adjustment or MAXIMUM_ALLOWED.
            if (!DuplicateTokenEx(source, 0x000B, IntPtr.Zero, 2, 1, out var copy))
            {
                int error = Marshal.GetLastWin32Error();
                copy?.Dispose();
                throw new Win32Exception(error);
            }
            try
            {
                var snapshot = ReadTokenSnapshot(copy, expected, true);
                CefLaunchTokenPolicy.RequireDuplicate(observed, snapshot);
                CefLaunchTokenPolicy.RequireSame(observed, ReadTokenSnapshot(source, expected, true));
                CefLaunchTokenPolicy.RequireSame(observed, ObserveLaunchToken(owner, expected));
                return new LaunchTokenLease(owner, observed, snapshot, copy);
            }
            catch { copy.Dispose(); throw; }
        }

        internal void RequireCurrent()
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            CefLaunchTokenPolicy.RequireSame(sourceSnapshot, ObserveLaunchToken(owner, sourceSnapshot.Token.Identity));
            CefLaunchTokenPolicy.RequireSame(duplicateSnapshot,
                ReadTokenSnapshot(duplicate, sourceSnapshot.Token.Identity, true));
        }

#if VEIL_CEF_BROKER || VEIL_CEF_PROFILE_ACCESS_TEST
        // Owner identity comes from the retained primary-token observation,
        // not from a migration request or an independent review package.
        internal ClientIdentity VerifiedMigrationOwner()
        {
            RequireCurrent();
            return sourceSnapshot.Token.Identity;
        }

        // Synchronous, non-inheritable security-impersonation token.
        // Never export it, adjust privileges or fall back to service access.
        internal void RequireProfileAccess(CefProtectedProfileLease profile)
        {
            ArgumentNullException.ThrowIfNull(profile);
            RequireCurrent();
            if (!DuplicateTokenEx(duplicate, 0x000C, IntPtr.Zero, 2, 2, out var access))
            {
                int error = Marshal.GetLastWin32Error();
                access?.Dispose();
                throw new Win32Exception(error, "CEF profile access token unavailable.");
            }
            using (access)
            {
                var snapshot = ReadTokenSnapshot(access, sourceSnapshot.Token.Identity, true, impersonation: true);
                CefLaunchTokenPolicy.RequireDuplicate(duplicateSnapshot, snapshot);
                RequireCurrent();
                profile.RequireUserAccess(access);
                CefLaunchTokenPolicy.RequireSame(snapshot,
                    ReadTokenSnapshot(access, sourceSnapshot.Token.Identity, true, impersonation: true));
                RequireCurrent();
            }
        }

        // Prospective library access observation using the retained launch
        // token. Not called by startup, IPC, or the diagnostic runtime.
        internal void RequireLibraryAccess(CefProtectedProfileLease.LibraryFileInspection inspection)
        {
            ArgumentNullException.ThrowIfNull(inspection);
            RequireCurrent();
            if (!DuplicateTokenEx(duplicate, 0x000C, IntPtr.Zero, 2, 2, out var access))
            {
                int error = Marshal.GetLastWin32Error();
                access?.Dispose();
                throw new Win32Exception(error, "CEF library access token unavailable.");
            }
            using (access)
            {
                var snapshot = ReadTokenSnapshot(access, sourceSnapshot.Token.Identity, true, impersonation: true);
                CefLaunchTokenPolicy.RequireDuplicate(duplicateSnapshot, snapshot);
                RequireCurrent();
                inspection.RequireUserAccess(access);
                CefLaunchTokenPolicy.RequireSame(snapshot,
                    ReadTokenSnapshot(access, sourceSnapshot.Token.Identity, true, impersonation: true));
                RequireCurrent();
            }
        }
        // Keep the verified impersonation token alive through the entire
        // synchronous commit. Neither the token nor its access lease escapes.
        internal CefLibraryCommitResult WithLibraryAppendAccess(CefProtectedProfileLease profile,
            CefLibraryAnchorState anchor, Func<CefProtectedProfileLease.LibraryAppendAccess, Func<bool>,
                CefLibraryCommitResult> commit)
        {
            ArgumentNullException.ThrowIfNull(profile);
            ArgumentNullException.ThrowIfNull(commit);
            RequireCurrent();
            if (!DuplicateTokenEx(duplicate, 0x000C, IntPtr.Zero, 2, 2, out var access))
            {
                int error = Marshal.GetLastWin32Error();
                access?.Dispose();
                throw new Win32Exception(error, "CEF append token unavailable.");
            }
            using (access)
            {
                var snapshot = ReadTokenSnapshot(access, sourceSnapshot.Token.Identity, true, impersonation: true);
                CefLaunchTokenPolicy.RequireDuplicate(duplicateSnapshot, snapshot);
                bool Current()
                {
                    RequireCurrent();
                    CefLaunchTokenPolicy.RequireSame(snapshot,
                        ReadTokenSnapshot(access, sourceSnapshot.Token.Identity, true, impersonation: true));
                    RequireCurrent();
                    return true;
                }
                _ = Current();
                using var append = profile.AuthorizeLibraryAppend(access, anchor);
                _ = Current();
                // Exact commit receipts are not downgraded by a later check.
                return commit(append, Current);
            }
        }

        // Retain the verified duplicate across the whole synchronous recovery,
        // never impersonate the registry or package operations.
        internal T WithLibraryRecoveryToken<T>(
            Func<SafeAccessTokenHandle, Func<bool>, T> recover)
        {
            ArgumentNullException.ThrowIfNull(recover);
            RequireCurrent();
            if (!DuplicateTokenEx(duplicate, 0x000C, IntPtr.Zero, 2, 2, out var access))
            {
                int error = Marshal.GetLastWin32Error();
                access?.Dispose();
                throw new Win32Exception(error, "CEF recovery token unavailable.");
            }
            using (access)
            {
                var snapshot = ReadTokenSnapshot(access, sourceSnapshot.Token.Identity, true, impersonation: true);
                CefLaunchTokenPolicy.RequireDuplicate(duplicateSnapshot, snapshot);
                bool Current()
                {
                    RequireCurrent();
                    CefLaunchTokenPolicy.RequireSame(snapshot,
                        ReadTokenSnapshot(access, sourceSnapshot.Token.Identity, true, impersonation: true));
                    RequireCurrent();
                    return true;
                }
                _ = Current();
                return recover(access, Current);
            }
        }

        // Dormant provisioning bridge. Only a future serialized caller
        // holding independent approval custody may invoke this operation.
        internal void ProvisionLibraryGenerationRoot(CefProtectedProfileLease profile, Func<bool> approved)
        {
            ArgumentNullException.ThrowIfNull(profile);
            ArgumentNullException.ThrowIfNull(approved);
            RequireCurrent();
            if (!DuplicateTokenEx(duplicate, 0x000C, IntPtr.Zero, 2, 2, out var access))
            {
                int error = Marshal.GetLastWin32Error();
                access?.Dispose();
                throw new Win32Exception(error, "CEF provisioning token unavailable.");
            }
            using (access)
            {
                var snapshot = ReadTokenSnapshot(access, sourceSnapshot.Token.Identity, true, impersonation: true);
                CefLaunchTokenPolicy.RequireDuplicate(duplicateSnapshot, snapshot);
                RequireCurrent();
                bool Approved()
                {
                    RequireCurrent();
                    return approved();
                }
                profile.ProvisionLibraryGenerationRoot(access, Approved);
                CefLaunchTokenPolicy.RequireSame(snapshot,
                    ReadTokenSnapshot(access, sourceSnapshot.Token.Identity, true, impersonation: true));
                RequireCurrent();
            }
        }

        // Read-only fixed generation access; retained launch-token identity
        // must remain unchanged across the narrow impersonation probe.
        internal void RequireLibraryRecoveryAccess(CefProtectedProfileLease.LibraryRecoveryInspection inspection)
        {
            ArgumentNullException.ThrowIfNull(inspection);
            RequireCurrent();
            if (!DuplicateTokenEx(duplicate, 0x000C, IntPtr.Zero, 2, 2, out var access))
            {
                int error = Marshal.GetLastWin32Error();
                access?.Dispose();
                throw new Win32Exception(error, "CEF recovery access token unavailable.");
            }
            using (access)
            {
                var snapshot = ReadTokenSnapshot(access, sourceSnapshot.Token.Identity, true, impersonation: true);
                CefLaunchTokenPolicy.RequireDuplicate(duplicateSnapshot, snapshot);
                RequireCurrent();
                inspection.RequireUserAccess(access);
                CefLaunchTokenPolicy.RequireSame(snapshot,
                    ReadTokenSnapshot(access, sourceSnapshot.Token.Identity, true, impersonation: true));
                RequireCurrent();
            }
        }
#endif

#if VEIL_CEF_BROKER
        // No primary-token handle leaves the lease. Custody must already
        // belong to a serialized caller before this native creation attempt.
        internal void CreateRetainedDiagnosticRoot(string image,
            IReadOnlyDictionary<string, string?> environment, SafeFileHandle outer, SafeFileHandle inner,
            Veil.Desktop.CefContainedProcess.CreationCustody custody)
        {
            RequireCurrent();
            Veil.Desktop.CefContainedProcess.CreateRetainedUserRoot(image, environment, outer, inner,
                duplicate, custody);
        }

        internal ClientIdentity RequireCreatedRoot(SafeProcessHandle root, string image)
        {
            RequireCurrent();
            var identity = Native.ObserveProcess(root);
            var observed = ObserveLaunchToken(root, identity);
            CefLaunchTokenPolicy.RequirePair(sourceSnapshot, observed);
            if (!string.Equals(identity.ImagePath, image, StringComparison.OrdinalIgnoreCase))
                throw new UnauthorizedAccessException("CEF created root image mismatch.");
            RequireCurrent();
            return identity;
        }
#endif

#if VEIL_CEF_CONTAINMENT_TEST
        // Same-user synthetic apphost only; no token export to the caller.
        internal Veil.Desktop.CefContainedProcess CreateUserFixture(string image,
            IReadOnlyDictionary<string, string?> environment, SafeFileHandle outer, SafeFileHandle inner)
        {
            RequireCurrent();
            var child = Veil.Desktop.CefContainedProcess.CreateSuspendedWithUserFixtureJobs(
                image, environment, outer, inner, duplicate);
            try
            {
                using var borrowed = new SafeProcessHandle(new IntPtr(child.NominatedHandle), ownsHandle: false);
                RequireFixtureRoot(borrowed, Native.ObserveProcess(borrowed));
                return child;
            }
            catch { child.Dispose(); throw; }
        }

        internal void RequireFixtureRoot(SafeProcessHandle root, ClientIdentity identity)
        {
            RequireCurrent();
            var observed = ObserveLaunchToken(root, identity);
            CefLaunchTokenPolicy.RequirePair(sourceSnapshot, observed);
            if (!string.Equals(identity.ImagePath, Environment.ProcessPath, StringComparison.OrdinalIgnoreCase))
                throw new UnauthorizedAccessException("Unexpected synthetic root image.");
            RequireCurrent();
        }
#endif

        public void Dispose()
        {
            if (disposed) return;
            disposed = true;
            duplicate.Dispose();
        }
    }

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DuplicateTokenEx(SafeAccessTokenHandle existing, uint desiredAccess,
        IntPtr attributes, int impersonationLevel, int tokenType, out SafeAccessTokenHandle duplicate);

#endif
    private static SafeAccessTokenHandle OpenQueryToken(SafeProcessHandle process, uint access = 8)
    {
        if (!OpenProcessToken(process, access, out var token))
        {
            int error = Marshal.GetLastWin32Error();
            token?.Dispose();
            throw new Win32Exception(error);
        }
        return token;
    }

    private static bool SameToken(TokenStatistics a, TokenStatistics b) =>
        a.TokenId == b.TokenId && a.ModifiedId == b.ModifiedId && a.TokenType == b.TokenType;

    private static T ReadFixed<T>(SafeAccessTokenHandle token, int infoClass) where T : struct
    {
        int bytes = Marshal.SizeOf<T>();
        IntPtr buffer = Marshal.AllocHGlobal(bytes);
        try
        {
            if (!GetTokenInformation(token, infoClass, buffer, (uint)bytes, out uint returned))
                throw new Win32Exception();
            if (returned != (uint)bytes)
                throw new UnauthorizedAccessException("Unexpected token information length.");
            return Marshal.PtrToStructure<T>(buffer);
        }
        finally { Marshal.FreeHGlobal(buffer); }
    }

    private static bool ReadFlag(SafeAccessTokenHandle token, int infoClass) =>
        ReadFixed<uint>(token, infoClass) switch
        {
            0 => false,
            1 => true,
            _ => throw new UnauthorizedAccessException("Unknown token flag value.")
        };

    private static uint ReadIntegrity(SafeAccessTokenHandle token)
    {
        // TokenIntegrityLevel = TOKEN_MANDATORY_LABEL, whose first field is a
        // pointer to the mandatory label SID inside the returned buffer.
        if (GetTokenInformation(token, 25, IntPtr.Zero, 0, out uint needed) ||
            Marshal.GetLastWin32Error() != 122 || needed < (uint)(IntPtr.Size + 4 + 12) || needed > 4096)
            throw new UnauthorizedAccessException("Invalid mandatory label length.");
        IntPtr buffer = Marshal.AllocHGlobal((int)needed);
        try
        {
            if (!GetTokenInformation(token, 25, buffer, needed, out uint returned))
                throw new Win32Exception();
            if (returned < (uint)(IntPtr.Size + 4 + 12) || returned > needed)
                throw new UnauthorizedAccessException("Incomplete mandatory label.");
            IntPtr sid = Marshal.ReadIntPtr(buffer);
            long offset = sid.ToInt64() - buffer.ToInt64();
            // Require one-subauthority S-1-16-<RID>, entirely within the buffer.
            if (offset < IntPtr.Size + 4 || offset > (long)returned - 12 ||
                Marshal.ReadByte(sid, 0) != 1 || Marshal.ReadByte(sid, 1) != 1)
                throw new UnauthorizedAccessException("Invalid mandatory label SID.");
            for (int i = 2; i < 7; i++)
                if (Marshal.ReadByte(sid, i) != 0)
                    throw new UnauthorizedAccessException("Invalid mandatory label authority.");
            if (Marshal.ReadByte(sid, 7) != 16)
                throw new UnauthorizedAccessException("Invalid mandatory label authority.");
            return unchecked((uint)Marshal.ReadInt32(sid, 8));
        }
        finally { Marshal.FreeHGlobal(buffer); }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TokenStatistics
    {
        public long TokenId, AuthenticationId, ExpirationTime;
        public int TokenType, ImpersonationLevel;
        public uint DynamicCharged, DynamicAvailable, GroupCount, PrivilegeCount;
        public long ModifiedId;
    }

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool OpenProcessToken(SafeProcessHandle process, uint access,
        out SafeAccessTokenHandle token);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetTokenInformation(SafeAccessTokenHandle token, int infoClass,
        IntPtr data, uint length, out uint returned);

    [DllImport("advapi32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool IsTokenRestricted(SafeAccessTokenHandle token);
}
