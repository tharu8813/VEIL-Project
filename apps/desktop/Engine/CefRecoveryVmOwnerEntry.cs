// SPDX-License-Identifier: MPL-2.0
#if VEIL_CEF_RECOVERY_OWNER_VM
using System.Diagnostics;
using System.IO;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Runtime.CompilerServices;
using System.Security.Principal;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using Microsoft.Win32;
using Veil.Shared;

namespace Veil.Desktop;

// Separate VM-only standard-user entry. It never opens a browser, vault,
// profile directory, runtime, recovery request, or activation listener.
internal static class CefRecoveryVmOwnerEntry
{
    private static readonly TimeSpan HoldLimit = TimeSpan.FromMinutes(10);

    internal static int Run(string[] args)
    {
        if (args is not ["--cef-recovery-hold-owner", "--confirm-disposable-vm"]) return 2;
        // Refuse an uninstalled executable before the WPF/session body is JIT
        // compiled. This is an extra early refusal, not an admission check.
        try
        {
            if (!OperatingSystem.IsWindows() || !ExternalAddress.Installed) return 2;
        }
        catch (Exception error) when (error is not OutOfMemoryException) { return 2; }
        return RunInstalledOwner();
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static int RunInstalledOwner()
    {
        try { RequireEnvironment(); }
        catch (Exception error) when (error is not OutOfMemoryException) { return 2; }
        try
        {
            using var activation = new BrowserActivation();
            if (!activation.Primary) return 1;
            var config = BrokerClientConfig.Load(BrokerClientConfig.ProductPath, development: false);
            string brokerPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                "VEIL", "Broker", "Veil.VolumeBroker.exe");
            if (config.PipeName != "VEIL.VolumeBroker" || !config.RequireWindowsService ||
                !string.Equals(config.BrokerImage, brokerPath, StringComparison.OrdinalIgnoreCase))
                return 2;
            var broker = new NamedPipeVolumeBroker(config);
            var application = new Application { ShutdownMode = ShutdownMode.OnExplicitShutdown };
            using var pump = new CefPreflightNotificationPump(application.Dispatcher, () => application.Shutdown());
            var notifications = pump.Notifications;
            if (notifications.LockRequested || broker.QueryRegisteredVolume() is not null) return 1;
            char[]? password = null;
            ProtectedProfileSession? session = null;
            try
            {
                RequireEnvironment();
                session = ProtectedProfileSession.TryOpen(broker, notifications, out password);
                ProtectedProfileSession.ClearPassword(password);
                password = null;
                if (session is null || notifications.LockRequested) return 1;
                RequireEnvironment();
                session.RequireRecoveryVmOwner();

                var clock = Stopwatch.StartNew();
                bool ownerLost = false;
                var status = new TextBlock
                {
                    Text = "VM 시험 전용 인증 세션이 유지되고 있습니다.\n관리자 검증을 완료한 뒤 이 창을 닫으세요.",
                    TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 16)
                };
                var close = new Button { Content = "인증 종료 및 저장소 잠금", Padding = new Thickness(12) };
                var panel = new StackPanel { Margin = new Thickness(24) };
                panel.Children.Add(status);
                panel.Children.Add(close);
                var window = new Window
                {
                    Title = "VEIL 복구 VM 인증 전용", Width = 440, SizeToContent = SizeToContent.Height,
                    Content = panel, WindowStartupLocation = WindowStartupLocation.CenterScreen
                };
                close.Click += (_, _) => window.Close();
                window.Closed += (_, _) => application.Shutdown();
                var timer = new DispatcherTimer(DispatcherPriority.Background)
                {
                    Interval = TimeSpan.FromSeconds(2)
                };
                timer.Tick += (_, _) =>
                {
                    try
                    {
                        if (clock.Elapsed >= HoldLimit || notifications.LockRequested)
                        { application.Shutdown(); return; }
                        RequireEnvironment();
                        session.RequireRecoveryVmOwner();
                    }
                    catch (Exception error) when (error is not OutOfMemoryException)
                    {
                        ownerLost = true;
                        application.Shutdown();
                    }
                };
                timer.Start();
                try { application.Run(window); }
                finally { timer.Stop(); }
                // Maintenance can consume ownership. Never infer a successful
                // recovery from loss of ownership or a best-effort Dispose.
                session.CompleteRecoveryVmCleanup();
                return ownerLost || notifications.LockRequested ? 1 : 0;
            }
            finally
            {
                ProtectedProfileSession.ClearPassword(password);
                session?.Dispose();
            }
        }
        catch (Exception error) when (error is not OutOfMemoryException) { return 1; }
    }

    private static void RequireEnvironment()
    {
        if (!OperatingSystem.IsWindows() || RuntimeInformation.ProcessArchitecture != Architecture.X64 ||
            !ExternalAddress.Installed)
            throw new UnauthorizedAccessException("Fixed installed native VM owner required.");
        ProfileGate.RejectElevated();
        using var impersonated = WindowsIdentity.GetCurrent(true);
        using var identity = WindowsIdentity.GetCurrent();
        using var process = Process.GetCurrentProcess();
        if (impersonated is not null || identity.IsSystem || process.SessionId <= 0 ||
            identity.Groups is null || identity.Groups.Any(group => group.Value == "S-1-5-32-544"))
            throw new UnauthorizedAccessException("Standard interactive user required.");
        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var bios = machine.OpenSubKey(@"HARDWARE\DESCRIPTION\System\BIOS", writable: false);
        if (bios?.GetValue("SystemProductName") is not string model || model != "VirtualBox")
            throw new UnauthorizedAccessException("VirtualBox required.");
        var adapters = NetworkInterface.GetAllNetworkInterfaces();
        if (adapters.Length == 0 || adapters.Any(adapter =>
            adapter.NetworkInterfaceType != NetworkInterfaceType.Loopback &&
            adapter.OperationalStatus is not (OperationalStatus.Down or OperationalStatus.NotPresent)))
            throw new UnauthorizedAccessException("Offline VM required.");
        string root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "VEIL");
        string exe = Path.Combine(root, "Desktop", "Veil.Desktop.exe");
        string dll = Path.Combine(root, "Desktop", "Veil.Desktop.dll");
        string brokerDll = Path.Combine(root, "Broker", "Veil.VolumeBroker.dll");
        if (!string.Equals(typeof(CefRecoveryVmOwnerEntry).Assembly.Location, dll, StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException("Installed owner assembly required.");
        AdminOnlyFile.RequireProtectedExecutable(exe);
        AdminOnlyFile.RequireProtectedExecutable(dll);
        AdminOnlyFile.RequireProtectedExecutable(brokerDll);
        if (FileVersionInfo.GetVersionInfo(brokerDll).ProductName != "VEIL CEF Recovery VM Validation Only")
            throw new UnauthorizedAccessException("VM broker candidate required.");
    }
}
#endif
