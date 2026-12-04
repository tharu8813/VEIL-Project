// SPDX-License-Identifier: MPL-2.0
using System.Security.Cryptography;

namespace Veil.VolumeBroker;

// Each read opens and disposes the existing-only protected registry lease
// on the same thread. No writer mutex or registry handle crosses an await.
internal static class CefMigrationInstalledReviewTrust
{
    internal static CefMigrationReviewTrustSession OpenBroker(Func<bool> current) =>
        new(() =>
        {
            using var trust = CefLibraryAnchorRegistryReader.RecoveryReviewerTrustLease.OpenMigrationInstalled(current);
            return trust.ReadTrustedDigest();
        }, current);

    internal static CefMigrationReviewTrustSession OpenReviewer(ClientIdentity owner, Func<bool> current) =>
        new(() =>
        {
            using var trust = CefLibraryAnchorRegistryReader.RecoveryReviewerTrustLease.OpenMigrationReviewerInstalled(owner, current);
            return trust.ReadTrustedDigest();
        }, current);

#if VEIL_CEF_PROFILE_ACCESS_TEST
    internal static CefMigrationReviewTrustSession OpenFixture(Guid fixture, string sid, Func<bool> current) =>
        new(() =>
        {
            using var trust = CefLibraryAnchorRegistryReader.RecoveryReviewerTrustLease.OpenFixture(fixture, sid, current);
            return trust.ReadTrustedDigest();
        }, current);
#endif
}
