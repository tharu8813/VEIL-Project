// SPDX-License-Identifier: MPL-2.0
using Veil.Shared;
using Veil.VolumeBroker;

namespace Veil.Desktop;

// Dormant factory for an independently authenticated destination/owner.
// No window, command, startup or unlock path invokes it yet.
internal static class CefMigrationDesktopClient
{
    // Preview and commit use the same closed metadata URL boundary as
    // the broker, but only the broker can authorize a durable write.
    internal static CefLibraryMigrationPublication CreatePublication(CefMigrationDestinationBinding binding,
        Func<CefMigrationDestinationBinding?> observe, Func<bool> authorized) =>
        new(binding, CefMigrationUrlPolicy.Allowed, observe, authorized);

    internal static CefMigrationAsyncPublisher Create(Guid store, ReadOnlySpan<byte> anchor,
        CefMigrationDestinationBinding binding) =>
        new(store, anchor, binding, CefMigrationLocalEndpoint.SendInstalledAsync);
}
