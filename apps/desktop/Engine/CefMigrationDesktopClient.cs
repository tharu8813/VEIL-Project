// SPDX-License-Identifier: MPL-2.0
using Veil.Shared;
using Veil.VolumeBroker;

namespace Veil.Desktop;

// Dormant factory for an independently authenticated destination/owner.
// No window, command, startup or unlock path invokes it yet.
internal static class CefMigrationDesktopClient
{
    internal static CefMigrationAsyncPublisher Create(Guid store, ReadOnlySpan<byte> anchor,
        CefMigrationDestinationBinding binding) =>
        new(store, anchor, binding, CefMigrationLocalEndpoint.SendInstalledAsync);
}
