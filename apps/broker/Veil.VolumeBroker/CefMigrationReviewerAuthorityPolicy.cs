// SPDX-License-Identifier: MPL-2.0
namespace Veil.VolumeBroker;

// The source is a separately authorized elevated administrator, not the
// browser owner. The created process must remain in that exact logon.
internal static class CefMigrationReviewerAuthorityPolicy
{
    internal static void RequireCreated(CefRecoveryAdministratorObservation source,
        CefRecoveryAdministratorObservation created, ClientIdentity owner, string fixedImage)
    {
        CefRecoveryAdministratorPolicy.Require(source, owner);
        CefRecoveryAdministratorPolicy.Require(created, owner);
        if (source.Identity.ProcessId == created.Identity.ProcessId ||
            created.Identity.CreatedFileTime < source.Identity.CreatedFileTime ||
            created.AuthenticationId != source.AuthenticationId ||
            !string.Equals(created.Identity.UserSid, source.Identity.UserSid, StringComparison.OrdinalIgnoreCase) ||
            created.Identity.SessionId != source.Identity.SessionId ||
            created.IntegrityRid != source.IntegrityRid || created.Elevated != source.Elevated ||
            created.ElevationType != source.ElevationType ||
            !string.Equals(created.Identity.ImagePath, fixedImage, StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException("Created reviewer is outside the authorized administrator logon.");
    }
}
