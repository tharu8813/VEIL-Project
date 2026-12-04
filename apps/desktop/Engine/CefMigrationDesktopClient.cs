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

    // The dormant authenticated reader requires a thread-safe live owner observation.
    internal static Task<CefMigrationBaseline?> ReadBaselineAsync(Func<bool> ownerCurrent,
        CancellationToken cancellation) => CefMigrationLocalEndpoint.ReadBaselineInstalledAsync(ownerCurrent, cancellation);

    // The authenticated reader supplies this exact detached baseline.
    // The caller cannot replace its anchor independently of its binding.
    internal static CefMigrationAsyncPublisher Create(CefMigrationBaseline baseline) =>
        Create(baseline.StoreId, baseline.CopyAnchor(), baseline.Binding);

    internal static CefLibraryMigrationPublication CreatePublication(CefMigrationBaseline baseline,
        Func<CefMigrationBaseline?> observe, Func<bool> authorized) =>
        CreatePublication(baseline.Binding,
            () => ReferenceEquals(baseline, observe()) ? baseline.Binding : null, authorized);

    internal static CefMigrationAsyncPublisher Create(Guid store, ReadOnlySpan<byte> anchor,
        CefMigrationDestinationBinding binding) =>
        new(store, anchor, binding, CefMigrationLocalEndpoint.SendInstalledAsync);
}
