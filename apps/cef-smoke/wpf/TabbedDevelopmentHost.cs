// SPDX-License-Identifier: MPL-2.0
using System.Text;
using System.Text.Json;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Threading;
using Veil.Desktop;

namespace Veil.Cef;

// Explicit opt-in development shell. The product BrowserWindow is unchanged.
internal sealed class TabbedDevelopmentHost
{
    // One application, engine and external message pump per process. Each
    // window retains its own tab/HWND tree and normal asynchronous close path.
    private sealed record ChromePreferences(bool CompactTabs = false, bool ShowZoomControls = true);

    // Prospective settings payload only. Neither a filesystem writer nor
    // a protected-store authorization, encryption or migration mechanism.
    private static class ChromePreferencesCodec
    {
        internal const int MaximumBytes = 256;

        internal static byte[] Encode(ChromePreferences preferences)
        {
            string compact = preferences.CompactTabs ? "true" : "false";
            string zoom = preferences.ShowZoomControls ? "true" : "false";
            return Encoding.UTF8.GetBytes(
                $"{{\"version\":1,\"compactTabs\":{compact},\"showZoomControls\":{zoom}}}");
        }

        internal static bool TryDecode(ReadOnlyMemory<byte> payload, out ChromePreferences? preferences)
        {
            preferences = null;
            if (payload.Length == 0 || payload.Length > MaximumBytes) return false;
            try
            {
                using var document = JsonDocument.Parse(payload, new JsonDocumentOptions { MaxDepth = 2 });
                if (document.RootElement.ValueKind != JsonValueKind.Object) return false;
                bool versionSeen = false;
                bool? compact = null, zoom = null;
                foreach (var property in document.RootElement.EnumerateObject())
                {
                    switch (property.Name)
                    {
                        case "version":
                            if (versionSeen || property.Value.ValueKind != JsonValueKind.Number ||
                                property.Value.GetRawText() != "1") return false;
                            versionSeen = true;
                            break;
                        case "compactTabs":
                            if (compact.HasValue || property.Value.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
                                return false;
                            compact = property.Value.GetBoolean();
                            break;
                        case "showZoomControls":
                            if (zoom.HasValue || property.Value.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
                                return false;
                            zoom = property.Value.GetBoolean();
                            break;
                        default:
                            return false;
                    }
                }
                if (!versionSeen || !compact.HasValue || !zoom.HasValue) return false;
                preferences = new ChromePreferences(compact.Value, zoom.Value);
                return true;
            }
            catch (JsonException)
            {
                return false;
            }
        }
    }

    // Synthetic memory-only store. This is not a durable or authenticated
    // adapter; revisions are process-local conflict detection only.
    private sealed class FixtureChromePreferencesStore
    {
        private byte[] payload;
        private ulong revision;
        private bool retired, writing;
        internal bool RejectWrite { get; set; }

        internal FixtureChromePreferencesStore(ReadOnlyMemory<byte> initial)
        {
            if (initial.Length > ChromePreferencesCodec.MaximumBytes)
                throw new ArgumentOutOfRangeException(nameof(initial));
            payload = initial.ToArray();
        }

        internal (ulong Revision, byte[] Payload) Read() => (revision, (byte[])payload.Clone());
        internal bool IsCurrent(ulong expected) => !retired && revision == expected;
        internal void Retire() => retired = true;

        internal bool TryReplace(ulong expected, ReadOnlyMemory<byte> candidate, Func<bool> authorized)
        {
            if (writing || !IsCurrent(expected) || revision == ulong.MaxValue ||
                candidate.Length > ChromePreferencesCodec.MaximumBytes) return false;
            writing = true;
            try
            {
                byte[] next = candidate.ToArray();
                if (!ChromePreferencesCodec.TryDecode(next, out _) || !authorized() ||
                    !IsCurrent(expected) || RejectWrite) return false;
                payload = next;
                revision++;
                return true;
            }
            catch (InvalidOperationException)
            {
                return false;
            }
            finally { writing = false; }
        }
    }

    // Fixture-only transaction. Require a valid restored baseline before
    // writing, never repair missing/corrupt data by silently saving defaults.
    private sealed class FixtureChromePreferencesTransaction(FixtureChromePreferencesStore store)
    {
        private ulong? observedRevision;
        private bool busy;
        internal ChromePreferences? Current { get; private set; }

        internal bool TryRestore(Func<bool> authorized)
        {
            if (busy) return false;
            busy = true;
            try
            {
                var snapshot = store.Read();
                if (!ChromePreferencesCodec.TryDecode(snapshot.Payload, out var decoded) ||
                    !authorized() || !store.IsCurrent(snapshot.Revision)) return false;
                Current = decoded;
                observedRevision = snapshot.Revision;
                return true;
            }
            catch (InvalidOperationException)
            {
                return false;
            }
            finally { busy = false; }
        }

        internal bool TrySave(ChromePreferences requested, Func<bool> authorized)
        {
            if (busy || observedRevision is not { } expected || !store.IsCurrent(expected)) return false;
            busy = true;
            try
            {
                if (!authorized()) return false;
                if (!store.TryReplace(expected, ChromePreferencesCodec.Encode(requested), authorized)) return false;
                // The synthetic store commits synchronously without callbacks
                // after its final authorization. No durable-write claim.
                Current = requested;
                observedRevision = expected + 1;
                return true;
            }
            catch (InvalidOperationException)
            {
                return false;
            }
            finally { busy = false; }
        }
    }

    private sealed class DevelopmentSession
    {
        private const int WindowLimit = 4;
        private readonly Application app = new() { ShutdownMode = ShutdownMode.OnExplicitShutdown };
        private readonly DispatcherTimer pump = new(DispatcherPriority.Background) { Interval = TimeSpan.FromMilliseconds(10) };
        private readonly List<TabbedDevelopmentHost> hosts = new();
        private readonly List<TabbedDevelopmentHost> tickHosts = new(WindowLimit);
        private bool ticking;
        internal readonly CefDevelopmentEngine Engine = new();
        internal bool IsFixture { get; }
        internal ChromePreferences Preferences { get; private set; } = new();
        internal bool CanAddView
        {
            get
            {
                var limit = CefNative.VeilCefViewLimit();
                int reserved = 0;
                foreach (var host in hosts) reserved += host.tabs.Count + host.retired.Count;
                return reserved < limit && CefNative.VeilCefLiveViewCount() < limit;
            }
        }
        internal bool HasWindowSlot => hosts.Count < WindowLimit;
        internal bool CanOpenWindow => HasWindowSlot && CanAddView;
        private readonly TabbedDevelopmentHost root;

        internal DevelopmentSession(string? fixture)
        {
            IsFixture = fixture is not null;
            Engine.InitializeAsync(CefDevelopmentEngine.FixtureProfile, NetworkSettings.Standard).GetAwaiter().GetResult();
            root = new TabbedDevelopmentHost(this, fixture);
            hosts.Add(root);
            pump.Tick += (_, _) => Tick();
        }

        internal int Run()
        {
            pump.Start();
            app.Run(root.window);
            return root.result;
        }

        internal TabbedDevelopmentHost? OpenWindow(TabbedDevelopmentHost source)
        {
            if (!hosts.Contains(source) || source.shuttingDown || !CanOpenWindow) return null;
            var next = new TabbedDevelopmentHost(this, null);
            hosts.Add(next); // Reserve before Show/Loaded can create a native view.
            next.window.Show();
            return next;
        }

        internal bool Contains(TabbedDevelopmentHost host) => hosts.Contains(host);

        internal bool TrySetChromePreferences(TabbedDevelopmentHost source, Tab tab, object epoch,
            ChromePreferences requested)
        {
            app.Dispatcher.VerifyAccess();
            if (!hosts.Contains(source) || !source.IsCurrentInternalRender(tab, "veil://settings", epoch) ||
                !source.CanShowInternalPage(tab)) return false;
            if (Preferences == requested) return true;
            Preferences = requested;
            foreach (var host in hosts.ToArray())
            {
                if (host.shuttingDown || host.windowClosed) continue;
                host.ApplyChromePreferences();
                if (host.active is { InternalPage: "veil://settings" } selected && host.AcceptTabEvent(selected))
                    host.RenderInternalPage(selected);
            }
            return true;
        }

        internal void CloseFixtureChildren(TabbedDevelopmentHost source)
        {
            if (!IsFixture || !ReferenceEquals(source, root)) return;
            foreach (var host in hosts.ToArray())
                if (!ReferenceEquals(host, source)) host.BeginShutdown();
        }

        private void Tick()
        {
            // A nested dispatcher frame must not reuse an in-flight snapshot
            // or enter the external CEF pump recursively.
            if (ticking) return;
            ticking = true;
            try
            {
                CefNative.VeilCefPump();
                tickHosts.AddRange(hosts);
                foreach (var host in tickHosts)
                    if (!host.windowClosed) host.Tick();
                hosts.RemoveAll(static host => host.windowClosed);
                Engine.ReapReleasedViews();
                if (hosts.Count != 0 || CefNative.VeilCefLiveViewCount() != 0) return;
                root.Log("Tabbed host registry drained");
                pump.Stop();
                app.Shutdown();
            }
            finally
            {
                // Clear references even after an early return or failure.
                tickHosts.Clear();
                ticking = false;
            }
        }
    }

    private sealed class Tab(CefDevelopmentView view, Button header, TabbedDevelopmentHost owner)
    {
        internal TabbedDevelopmentHost? Owner = owner;
        internal readonly CefDevelopmentView View = view;
        internal readonly Button Header = header;
        internal ulong ClosingId;
        internal bool Closing;
        internal string? InternalPage;
        internal readonly List<string> InternalTrail = new();
        internal int InternalIndex = -1; // -1 is the preserved native document.
        internal string InternalAnchorSource = "";
        internal ulong InternalAnchorNavigation;
        internal string LastSource = "";
        internal bool TitleRefreshPending = true;
        internal long NextTitleRefresh;
        internal string Status = "";
        internal NavigationDiagnostic? NetworkDiagnostic;
        internal ulong PendingNavigationId;
        internal ulong LastNavigationId;
        internal string PendingNavigationUrl = "";
    }

    private sealed record NavigationDiagnostic(string Outcome, string Detail, bool ShowNotice);

    private sealed record FindRequest(Tab Tab, ulong ViewId, ulong NavigationId, string Source, string Query);
    private FindRequest? currentFind;
    private bool findInFlight;
    private Task? fixtureFind;
    private readonly DockPanel findBar = new() { Margin = new Thickness(6), Visibility = Visibility.Collapsed };
    private readonly TextBox findQuery = new() { MaxLength = 256, MinWidth = 180 };
    private readonly Button findOpen = new() { Content = "Find" };
    private readonly Button findSearch = new() { Content = "Search" };
    private readonly Button findClose = new() { Content = "Close find" };
    private readonly TextBlock findResult = new() { Margin = new Thickness(8, 0, 8, 0) };

    private readonly DevelopmentSession session;
    private readonly Window window = new() { Width = 1000, Height = 700, Title = "VEIL CEF development tabs" };
    private readonly DockPanel layout = new();
    private readonly StackPanel strip = new() { Orientation = Orientation.Horizontal };
    private readonly ScrollViewer tabViewport = new()
    {
        HorizontalScrollBarVisibility = ScrollBarVisibility.Auto,
        VerticalScrollBarVisibility = ScrollBarVisibility.Disabled,
        CanContentScroll = false, Focusable = false
    };
    private readonly Grid pages = new();
    // Host chrome, not HTML or a web-to-host bridge.
    private readonly StackPanel internalBody = new() { Margin = new Thickness(28) };
    private readonly ScrollViewer internalPanel = new() { Visibility = Visibility.Collapsed, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
    private object internalRenderEpoch = new();
    private const int InternalTrailLimit = 32;
    private static readonly string[] InternalRoutes =
    [
        "veil://settings", "veil://settings/security", "veil://settings/network",
        "veil://settings/search", "veil://settings/site-data", "veil://bookmarks", "veil://history",
        "veil://downloads", "veil://settings/permissions", "veil://about"
    ];
    private readonly Button settingsOpen = new() { Content = "Settings", ToolTip = "veil://settings" };
    private readonly Button downloadsOpen = new() { Content = "Downloads", ToolTip = "veil://downloads" };
    // Development fixture metadata only. Never write to a product profile,
    // plaintext file, or a CEF bookmark database.
    private sealed record FixtureBookmark(string Title, string Url)
    {
        public string Label => $"{Title} ({Url})";
    }
    private const int FixtureBookmarkLimit = 64;
    private readonly List<FixtureBookmark> bookmarks = new();
    private readonly Button bookmarkAdd = new() { Content = "Bookmark" };
    private readonly ComboBox bookmarkList = new() { MinWidth = 180, MaxWidth = 350, DisplayMemberPath = "Label" };
    private readonly Button bookmarkOpen = new() { Content = "Open bookmark" };
    private readonly Button bookmarkRemove = new() { Content = "Remove bookmark" };
    private readonly StackPanel bookmarkBar = new() { Orientation = Orientation.Horizontal, Margin = new Thickness(6) };
    private sealed record FixtureVisit(ulong ViewId, ulong NavigationId, string Url, DateTimeOffset VisitedAt)
    {
        public string Label => $"{VisitedAt:HH:mm:ss} {Url}";
    }
    private const int FixtureHistoryLimit = 128;
    private readonly List<FixtureVisit> visits = new();
    private readonly ComboBox visitList = new() { MinWidth = 180, MaxWidth = 350, DisplayMemberPath = "Label" };
    private readonly Button visitOpen = new() { Content = "Open visit" };
    private readonly Button visitRemove = new() { Content = "Remove visit" };
    private readonly Button visitClear = new() { Content = "Clear history" };
    private readonly StackPanel historyBar = new() { Orientation = Orientation.Horizontal, Margin = new Thickness(6) };
    private readonly WrapPanel toolbar = new() { Margin = new Thickness(6, 6, 6, 0) };
    private readonly DockPanel addressRow = new() { Margin = new Thickness(6, 2, 6, 6) };
    private readonly Button fullscreenToggle = new() { Content = "Full screen (F11)" };
    private readonly Button pageFullscreenExit = new() { Content = "Exit page full screen", Visibility = Visibility.Collapsed };
    private readonly TextBlock fullscreenNotice = new() { Margin = new Thickness(6) };
    private bool browserFullscreen, pageExitPending;
    private WindowStyle savedWindowStyle;
    private WindowState savedWindowState;
    private ResizeMode savedResizeMode;
    private readonly TextBox address = new() { VerticalContentAlignment = VerticalAlignment.Center };
    private readonly TextBlock status = new() { Margin = new Thickness(6) };
    private readonly TextBlock popupNotice = new() { Margin = new Thickness(6), TextWrapping = TextWrapping.Wrap };
    private readonly TextBlock networkNotice = new() { Margin = new Thickness(6), TextWrapping = TextWrapping.Wrap,
        Visibility = Visibility.Collapsed };
    private readonly Button newWindow = new() { Content = "New window", ToolTip = "New window (Ctrl+N)" };
    private readonly Button add = new() { Content = "+" };
    private readonly Button close = new() { Content = "Close tab" };
    private readonly Button back = new() { Content = "Back" };
    private readonly Button forward = new() { Content = "Forward" };
    private readonly Button reload = new() { Content = "Reload", ToolTip = "Reload (F5 / Ctrl+R)" };
    private readonly Button stop = new() { Content = "Stop", ToolTip = "Stop loading (Esc)" };
    private readonly Button go = new() { Content = "Go" };
    private readonly Button zoomOut = new() { Content = "-" };
    private readonly Button zoomIn = new() { Content = "+" };
    private readonly Button zoomReset = new() { Content = "100%" };
    private readonly TextBlock zoomLabel = new() { MinWidth = 48, VerticalAlignment = VerticalAlignment.Center };
    // Presentation-only formatting keys; never used to authorize commands.
    private double? displayedZoomPercent;
    private uint? displayedPopupCount;
    private readonly List<Tab> tabs = new();
    private readonly List<Tab> tickTabs = new();
    private readonly List<ulong> retired = new();
    private CefDevelopmentEngine engine => session.Engine;
    private readonly string? fixture;
    private readonly CefLibraryLifetime libraryLifetime;
    private readonly CefLibraryMigrationStore fixtureMigrationDestination;
    private readonly Guid fixtureMigrationFolder = Guid.NewGuid();
    private Window? fixtureMigrationDialog;
    private readonly bool freshProfileProbe;
    private readonly System.Diagnostics.Stopwatch elapsed = System.Diagnostics.Stopwatch.StartNew();
    private Tab? active;
    private object shortcutEpoch = new();
    private bool nativeShortcutQueued;
    private Tab? first, second;
    private TabbedDevelopmentHost? fixtureChild;
    private ulong fixtureChildId;
    private nint fixtureChildHwnd;
    private ulong firstId, secondId;
    private Task<IReadOnlyList<string>>? emptyDomains, firstDomains, secondDomains;
    private Task? siteDataReadTask;
    private bool siteDataReadInFlight;
    private bool siteDataMutationInFlight;
    private Task<int?>? siteDataMutationTask;
    private Task<bool>? originStorageMutationTask;
    private TextBlock? fixtureStaleSiteDataResult;
    private object? fixtureStaleSiteDataTag;
    private Task<int?>? cookieDeletion;
    private Task<bool>? profileCookieDeletion;
    private Task<double?>? firstUsage, secondUsage, rejectedUsage;
    private Task<bool>? storageClear, httpCacheClear;
    private Task<int>? knownOriginClear;
    private Task<bool?>? loginProbe, duplicateLoginProbe;
    private Tab? loginSpare;
    private int lifetimeAuthorizationChecks;
    private ulong closingLoginId;
    private bool expectLoginRendererFailure;
    private int loginRendererFailures;
    private int loginProbeIndex, loginValuesIndex, loginFillIndex;
    private static readonly string[] LoginFillPaths = ["/tabs-login-fill-empty", "/tabs-login-fill-matching",
        "/tabs-login-fill-existing", "/tabs-login-fill-other", "/tabs-login-fill-denied"];
    private static readonly string[] LoginValuesPaths = ["/tabs-login-read", "/tabs-login-read-empty", "/tabs-login-read-mismatch"];
    private static readonly string[] LoginProbePaths = ["/tabs-login-valid", "/tabs-login-hidden", "/tabs-login-ambiguous", "/tabs-login-cross-origin", "/tabs-login-iframe", "/tabs-login-new"];
    private int deletionAuthorizationChecks;
    private int phase, result;
    private bool shuttingDown, windowClosed, allowWindowClose;

    private TabbedDevelopmentHost(DevelopmentSession session, string? fixture)
    {
        this.session = session;
        this.fixture = fixture;
        freshProfileProbe = fixture is not null && Environment.GetEnvironmentVariable("VEIL_CEF_WPF_TABS_FRESH_PROBE") == "1";
        result = fixture is null ? 0 : 40;
        libraryLifetime = new CefLibraryLifetime(() => this.fixture is not null && !shuttingDown && engine.IsReady);
        fixtureMigrationDestination = new CefLibraryMigrationStore(IsFixtureBookmarkUrl);

        tabViewport.Content = strip;
        DockPanel.SetDock(tabViewport, Dock.Top);
        layout.Children.Add(tabViewport);
        strip.Children.Add(add);
        strip.Children.Add(close);
        DockPanel.SetDock(toolbar, Dock.Top);
        layout.Children.Add(toolbar);
        foreach (var button in new[] { back, forward, reload, stop })
            toolbar.Children.Add(button);
        foreach (var element in new FrameworkElement[] { zoomOut, zoomLabel, zoomIn, zoomReset })
            toolbar.Children.Add(element);
        toolbar.Children.Add(newWindow);
        newWindow.Visibility = session.IsFixture ? Visibility.Collapsed : Visibility.Visible;
        toolbar.Children.Add(findOpen);
        findOpen.Visibility = fixture is null ? Visibility.Collapsed : Visibility.Visible;
        DockPanel.SetDock(addressRow, Dock.Top);
        DockPanel.SetDock(go, Dock.Right);
        addressRow.Children.Add(go);
        addressRow.Children.Add(address);
        layout.Children.Add(addressRow);
        DockPanel.SetDock(bookmarkBar, Dock.Top);
        bookmarkBar.Visibility = fixture is null ? Visibility.Collapsed : Visibility.Visible;
        foreach (var element in new FrameworkElement[] { bookmarkAdd, bookmarkList, bookmarkOpen, bookmarkRemove })
            bookmarkBar.Children.Add(element);
        layout.Children.Add(bookmarkBar);
        DockPanel.SetDock(historyBar, Dock.Top);
        historyBar.Visibility = fixture is null ? Visibility.Collapsed : Visibility.Visible;
        foreach (var element in new FrameworkElement[] { visitList, visitOpen, visitRemove, visitClear })
            historyBar.Children.Add(element);
        layout.Children.Add(historyBar);
        DockPanel.SetDock(findBar, Dock.Top);
        layout.Children.Add(findBar);
        foreach (var element in new FrameworkElement[] { findClose, findSearch, findResult })
        {
            DockPanel.SetDock(element, Dock.Right);
            findBar.Children.Add(element);
        }
        findBar.Children.Add(findQuery);
        DockPanel.SetDock(status, Dock.Bottom);
        layout.Children.Add(status);
        DockPanel.SetDock(popupNotice, Dock.Bottom);
        layout.Children.Add(popupNotice);
        DockPanel.SetDock(networkNotice, Dock.Bottom);
        layout.Children.Add(networkNotice);
        // Always-visible host controls: a native page must never hide the
        // only escape route, even when WPF keyboard focus is unavailable.
        var fullscreenControls = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(6) };
        DockPanel.SetDock(fullscreenControls, Dock.Bottom);
        fullscreenControls.Children.Add(fullscreenToggle);
        fullscreenControls.Children.Add(pageFullscreenExit);
        fullscreenControls.Children.Add(fullscreenNotice);
        layout.Children.Add(fullscreenControls);
        internalPanel.Content = internalBody;
        Panel.SetZIndex(internalPanel, 1);
        pages.Children.Add(internalPanel);
        layout.Children.Add(pages);
        window.Content = layout;
        ConfigureChromeAccessibility();
        toolbar.Children.Add(settingsOpen);
        toolbar.Children.Add(downloadsOpen);
        downloadsOpen.Click += (_, _) =>
        {
            if (active is { } tab) TryShowInternalPage(tab, "veil://downloads");
        };
        settingsOpen.Click += (_, _) =>
        {
            if (active is { } tab) TryShowInternalPage(tab, "veil://settings");
        };

        newWindow.Click += (_, _) => OpenWindowFromUser();
        add.Click += (_, _) => AddTab();
        close.Click += (_, _) => { if (active is { } tab) RequestClose(tab); };
        back.Click += (_, _) => StepActiveHistory(-1);
        forward.Click += (_, _) => StepActiveHistory(1);
        reload.Click += (_, _) => ReloadActivePage();
        stop.Click += (_, _) => StopActiveNavigation();
        go.Click += (_, _) => NavigateAddress();
        bookmarkAdd.Click += (_, _) => AddActiveBookmark();
        bookmarkOpen.Click += (_, _) => OpenSelectedBookmark();
        bookmarkRemove.Click += (_, _) => RemoveSelectedBookmark();
        bookmarkList.SelectionChanged += (_, _) => RefreshBookmarkControls();
        visitList.SelectionChanged += (_, _) => RefreshHistoryControls();
        visitOpen.Click += (_, _) => OpenSelectedVisit();
        visitRemove.Click += (_, _) => RemoveSelectedVisit();
        visitClear.Click += (_, _) => ClearFixtureHistory();
        zoomOut.Click += (_, _) => ChangeZoom(-0.25);
        zoomIn.Click += (_, _) => ChangeZoom(0.25);
        zoomReset.Click += (_, _) => ChangeZoom(0, reset: true);
        fullscreenToggle.Click += (_, _) => SetBrowserFullscreen(!browserFullscreen);
        pageFullscreenExit.Click += async (_, _) => await ExitActivePageFullscreenAsync();
        findOpen.Click += (_, _) => ShowFindBar(true);
        findClose.Click += (_, _) => ShowFindBar(false);
        findSearch.Click += async (_, _) => await SearchPageAsync(false);
        findQuery.TextChanged += (_, _) => InvalidateFindUi();
        findQuery.KeyDown += async (_, e) =>
        {
            if (e.Key != Key.Enter) return;
            e.Handled = true;
            await SearchPageAsync((Keyboard.Modifiers & ModifierKeys.Shift) != 0);
        };
        // WPF-routed keys only; keyboard focus within native CEF HWND still
        // requires separate integration and runtime verification.
        window.PreviewKeyDown += async (_, e) =>
        {
            if (e.Key == Key.F11 && Keyboard.Modifiers == ModifierKeys.None)
            {
                SetBrowserFullscreen(!browserFullscreen);
                e.Handled = true;
            }
            else if (e.Key == Key.Escape && active?.View.IsPageFullScreen == true)
            {
                e.Handled = true;
                await ExitActivePageFullscreenAsync();
            }
            else if (e.Key == Key.Escape && browserFullscreen)
            {
                SetBrowserFullscreen(false);
                e.Handled = true;
            }
            else if (fixture is not null && e.Key == Key.F && Keyboard.Modifiers == ModifierKeys.Control)
            {
                ShowFindBar(true);
                e.Handled = true;
            }
            else if (Keyboard.Modifiers == ModifierKeys.Control &&
                e.Key is Key.OemPlus or Key.Add or Key.OemMinus or Key.Subtract or Key.D0 or Key.NumPad0)
            {
                ChangeZoom(e.Key is Key.OemMinus or Key.Subtract ? -0.25 : 0.25,
                    reset: e.Key is Key.D0 or Key.NumPad0);
                e.Handled = true;
            }
            else if (e.Key == Key.Escape && findBar.Visibility == Visibility.Visible)
            {
                ShowFindBar(false);
                e.Handled = true;
            }
            else if (!shuttingDown && HandleNavigationShortcut(e.Key == Key.System ? e.SystemKey : e.Key, Keyboard.Modifiers))
            {
                e.Handled = true;
            }
        };
        address.KeyDown += (_, e) =>
        {
            if (e.Key == Key.Enter) { NavigateAddress(); e.Handled = true; }
        };
        window.Deactivated += (_, _) => shortcutEpoch = new();
        window.Loaded += (_, _) =>
        {
            if (first is not null || shuttingDown) return;
            first = AddTab();
            if (first is null) BeginShutdown();
        };
        window.Closing += (_, e) =>
        {
            if (allowWindowClose) return;
            e.Cancel = true;
            BeginShutdown();
        };
        window.Closed += (_, _) => windowClosed = true;
        ApplyChromePreferences();
        if (session.IsFixture)
        {
            window.Left = window.Top = -32000;
            window.ShowActivated = window.ShowInTaskbar = false;
        }
    }

    internal static int Run(string? fixture) => new DevelopmentSession(fixture).Run();

    private void Log(string message)
    {
        if (fixture is not null)
            System.IO.File.AppendAllText(System.IO.Path.Combine(CefDevelopmentEngine.FixtureProfile, "tabs.log"), message + Environment.NewLine);
    }

    // Host chrome only: descriptive UI Automation metadata, not an
    // alternate command path, native accessibility bridge or permission grant.
    private void ConfigureChromeAccessibility()
    {
        static void Describe(DependencyObject control, string name, string? shortcut = null)
        {
            AutomationProperties.SetName(control, name);
            if (shortcut is not null) AutomationProperties.SetAcceleratorKey(control, shortcut);
        }

        Describe(address, "Address bar", "Ctrl+L");
        Describe(add, "New tab", "Ctrl+T");
        Describe(close, "Close current tab", "Ctrl+W");
        Describe(back, "Go back", "Alt+Left");
        Describe(forward, "Go forward", "Alt+Right");
        Describe(reload, "Reload current page", "F5 / Ctrl+R");
        Describe(stop, "Stop loading", "Esc");
        Describe(go, "Navigate to address");
        Describe(newWindow, "New browser window", "Ctrl+N");
        Describe(zoomOut, "Zoom out");
        Describe(zoomIn, "Zoom in");
        Describe(zoomReset, "Reset zoom to 100 percent");
        Describe(zoomLabel, "Current zoom");
        Describe(settingsOpen, "Open settings");
        Describe(downloadsOpen, "Open download diagnostics");
        Describe(fullscreenToggle, "Toggle browser full screen", "F11");
        Describe(pageFullscreenExit, "Exit page full screen");
        Describe(findOpen, "Find text in page");
        Describe(findQuery, "Find text");
        Describe(findSearch, "Find next match");
        Describe(findClose, "Close find bar");
        Describe(bookmarkList, "Fixture bookmarks");
        Describe(visitList, "Fixture browsing history");
        Describe(strip, "Browser tabs");
        Describe(tabViewport, "Scrollable browser tabs");
        Describe(toolbar, "Browser navigation controls");
        Describe(addressRow, "Address controls");
        KeyboardNavigation.SetTabNavigation(strip, KeyboardNavigationMode.Continue);
        Describe(internalPanel, "Browser internal page");
    }

    private static void UpdateTabAccessibility(Tab tab, bool selected)
    {
        // Button names retain the visible title; selection and closing state
        // are separate metadata, so identical titles remain navigable.
        string title = tab.Header.Content as string ?? "New tab";
        if (AutomationProperties.GetName(tab.Header) != title)
            AutomationProperties.SetName(tab.Header, title);
        string state = tab.Closing ? "Closing" : selected ? "Selected tab" : "Background tab";
        if (AutomationProperties.GetItemStatus(tab.Header) != state)
            AutomationProperties.SetItemStatus(tab.Header, state);
    }

    private Tab? AddTab()
    {
        if (shuttingDown || !session.CanAddView) return null;
        CefDevelopmentView view;
        try { view = (CefDevelopmentView)engine.CreateView(); }
        catch (InvalidOperationException) { status.Text = "Development view limit reached; wait for closing views."; return null; }
        var header = new Button { Content = "New tab" };
        ApplyTabWidth(header);
        var tab = new Tab(view, header, this);
        AttachTabEvents(tab);
        AttachTabMenu(tab);
        AttachTabDrag(tab);
        tabs.Add(tab);
        strip.Children.Insert(strip.Children.Count - 2, header);
        // Keep every HWND host parented to this Grid. A TabControl that swaps
        // content could destroy the old HwndHost and its native browser.
        pages.Children.Add(view.Element);
        Select(tab);
        return tab;
    }

    // Subscriptions retain the tab, not its original window. Resolve the live
    // owner on the dispatcher at each callback; unowned or closing tabs are inert.
    private static TabbedDevelopmentHost? CurrentTabOwner(Tab tab) =>
        tab.Owner is { } owner && owner.window.Dispatcher.CheckAccess() &&
        owner.AcceptTabEvent(tab) ? owner : null;

    private static void AttachTabEvents(Tab tab)
    {
        var view = tab.View;
        view.BrowserShortcutRequested = command => CurrentTabOwner(tab)?.QueueNativeShortcut(tab, command) == true;
        tab.Header.Click += (_, _) => CurrentTabOwner(tab)?.Select(tab);
        tab.Header.PreviewKeyDown += (_, e) =>
        {
            if (Keyboard.Modifiers != ModifierKeys.None || !tab.Header.IsKeyboardFocused ||
                e.Key is not (Key.Left or Key.Right or Key.Home or Key.End) ||
                CurrentTabOwner(tab) is not { } owner || !owner.window.IsActive) return;
            e.Handled = true;
            if (owner.KeyboardTabTarget(tab, e.Key) is not { } target || !target.Header.Focus()) return;
            if (CurrentTabOwner(target) == owner) owner.Select(target);
        };
        view.NavigationStarting += (_, request) =>
        {
            if (CurrentTabOwner(tab) is { } owner) owner.OnTabNavigationStarting(tab, request);
            else request.Cancel = true;
        };
        view.NavigationCompleted += (_, completed) => CurrentTabOwner(tab)?.OnTabNavigationCompleted(tab, completed);
        view.SourceChanged += (_, _) =>
        {
            if (CurrentTabOwner(tab) is { } owner && ReferenceEquals(owner.active, tab))
                owner.InvalidateFindUi();
        };
        view.TitleChanged += (_, _) =>
        {
            if (CurrentTabOwner(tab) is not null) tab.TitleRefreshPending = true;
        };
        view.ProcessFailed += (_, failure) => CurrentTabOwner(tab)?.OnTabProcessFailed(tab, failure);
    }

    private void OnTabNavigationStarting(Tab tab, EngineNavigationStartingEventArgs request)
    {
        // Native and managed loopback restrictions remain in force.
        request.Cancel = !AcceptTabEvent(tab) || tab.InternalPage is not null;
        if (request.Cancel) return;
        // Redirects retain the current ID; stale callbacks cannot publish
        // a new loading state for a completed or newer request.
        if (request.NavigationId == 0 ||
            (request.IsRedirected && tab.PendingNavigationId != request.NavigationId) ||
            (!request.IsRedirected && request.NavigationId <= tab.LastNavigationId))
        {
            request.Cancel = true;
            return;
        }
        // A new native document owns its own CEF history; never replay a
        // local route that was anchored to the previous document.
        if (!request.IsRedirected) ClearInternalTrail(tab);
        tab.PendingNavigationId = request.NavigationId;
        tab.LastNavigationId = request.NavigationId;
        tab.PendingNavigationUrl = request.Uri;
        tab.NetworkDiagnostic = new NavigationDiagnostic("Loading", "Waiting for the current local HTTP navigation.", false);
        if (ReferenceEquals(active, tab)) InvalidateFindUi();
        SetTabStatus(tab, "Loading...");
    }

    private void OnTabNavigationCompleted(Tab tab, EngineNavigationCompletedEventArgs completed)
    {
        if (!AcceptTabEvent(tab) || completed.NavigationId == 0 ||
            tab.PendingNavigationId != completed.NavigationId) return;
        tab.PendingNavigationId = 0;
        tab.NetworkDiagnostic = DescribeNavigation(completed);
        SetTabStatus(tab, completed.IsCanceled ? "Navigation canceled." :
            completed.IsSuccess ? "Page loaded." : "Page navigation failed.");
        string expectedUrl = tab.PendingNavigationUrl;
        tab.PendingNavigationUrl = "";
        RecordFixtureVisit(tab, completed, expectedUrl);
    }

    private void OnTabProcessFailed(Tab tab, EngineProcessFailedEventArgs failure)
    {
        if (!AcceptTabEvent(tab)) return;
        tab.PendingNavigationId = 0;
        if (tab.InternalPage is null) ClearInternalTrail(tab);
        if (ReferenceEquals(active, tab)) InvalidateFindUi();
        SetTabStatus(tab, "CEF child process failed.");
        // Process exit codes are not CEF network error codes.
        tab.NetworkDiagnostic = new NavigationDiagnostic("Process failure",
            "A browser child process failed. This is not a network diagnosis.", true);
        tab.PendingNavigationUrl = "";
        if (freshProfileProbe && expectLoginRendererFailure && phase == 81 && tab == first &&
            tab.View.NativeHandle == firstId && failure.Scope == EngineFailureScope.PageOrChildProcess &&
            CefNative.VeilCefLoginProbeStatus(firstId) == -1 && loginRendererFailures == 0)
        {
            loginRendererFailures++;
            expectLoginRendererFailure = false;
            Log("Expected renderer failure invalidated the pending login observation");
            return;
        }
        if (fixture is not null) { result = 41; window.Dispatcher.BeginInvoke(new Action(BeginShutdown)); }
    }

    private enum TransferOutcome { Rejected, Moved, RolledBack, RecoveryFailed }

    private bool IsTransferIdle() =>
        !shuttingDown && !windowClosed && window.IsLoaded && !browserFullscreen &&
        !pageExitPending && !findInFlight && !nativeShortcutQueued && retired.Count == 0 &&
        !siteDataReadInFlight && !siteDataMutationInFlight &&
        tabs.All(item => !item.Closing && !item.Header.IsMouseCaptured &&
            item.Header.ContextMenu?.IsOpen != true && item.PendingNavigationId == 0 && item.InternalPage is null &&
            item.View.IsPageFullScreen == false);

    private void RestoreTransferSelection(Tab? selected)
    {
        active = null;
        if (selected is not null && AcceptTabEvent(selected)) Select(selected);
        else
        {
            address.Clear();
            status.Text = "";
            RefreshToolbar();
        }
    }

    // Only the synthetic root may exercise this transaction until the actual
    // HWND/browser runtime and interactive transfer are independently verified.
    private TransferOutcome TryFixtureTabTransfer(TabbedDevelopmentHost source,
        TabbedDevelopmentHost destination, Tab tab, bool forceRollback = false)
    {
        if (fixture is null || !session.IsFixture || !ReferenceEquals(session, source.session) ||
            !ReferenceEquals(session, destination.session) || ReferenceEquals(source, destination) ||
            !session.Contains(source) || !session.Contains(destination) ||
            !source.IsTransferIdle() || !destination.IsTransferIdle() ||
            !source.AcceptTabEvent(tab) || destination.tabs.Contains(tab) ||
            !source.pages.Children.Contains(tab.View.Element) ||
            !source.strip.Children.Contains(tab.Header) ||
            destination.pages.Children.Contains(tab.View.Element) ||
            destination.strip.Children.Contains(tab.Header))
            return TransferOutcome.Rejected;

        ulong id = tab.View.NativeHandle;
        nint hwnd = tab.View.Handle;
        if (!tab.View.HasObservedWindowParent(id, hwnd, source.window)) return TransferOutcome.Rejected;
        var element = tab.View.Element;
        int tabIndex = source.tabs.IndexOf(tab);
        int pageIndex = source.pages.Children.IndexOf(element);
        int headerIndex = source.strip.Children.IndexOf(tab.Header);
        var sourceSelection = source.active;
        var destinationSelection = destination.active;
        var url = tab.View.Source;
        var title = tab.View.DocumentTitle;
        ulong navigation = tab.LastNavigationId;
        uint live = CefNative.VeilCefLiveViewCount();

        bool Preserved(TabbedDevelopmentHost owner) =>
            tab.View.HasObservedWindowParent(id, hwnd, owner.window) &&
            tab.View.Source == url && tab.View.DocumentTitle == title &&
            tab.LastNavigationId == navigation && tab.PendingNavigationId == 0 &&
            CefNative.VeilCefLiveViewCount() == live;

        source.shortcutEpoch = destination.shortcutEpoch = new();
        source.InvalidateFindUi();
        destination.InvalidateFindUi();
        tab.View.InvalidateFixtureLoginContext();
        tab.Owner = null;
        try
        {
            element.Visibility = Visibility.Hidden;
            source.pages.Children.Remove(element);
            source.strip.Children.Remove(tab.Header);
            source.tabs.RemoveAt(tabIndex);
            destination.pages.Children.Add(element);
            destination.strip.Children.Insert(destination.strip.Children.Count - 2, tab.Header);
            destination.tabs.Add(tab);
            if (!Preserved(destination) || forceRollback)
                throw new InvalidOperationException("Fixture transfer not committed.");

            // Publish exactly one owner only after the existing native view
            // has been observed beneath the destination window.
            tab.Owner = destination;
            var remaining = ReferenceEquals(sourceSelection, tab) ? source.AdjacentTab(tabIndex) : sourceSelection;
            source.RestoreTransferSelection(remaining);
            destination.RestoreTransferSelection(tab);
            if (!Preserved(destination) || CurrentTabOwner(tab) != destination)
                throw new InvalidOperationException("Fixture transfer publication failed.");
            return TransferOutcome.Moved;
        }
        catch (Exception error) when (error is InvalidOperationException or ArgumentException or System.ComponentModel.Win32Exception)
        {
            tab.Owner = null;
            // Restore registry ownership first so failure cleanup still has
            // one authoritative owner, even if visual restoration throws.
            destination.tabs.Remove(tab);
            if (!source.tabs.Contains(tab)) source.tabs.Insert(tabIndex, tab);
            try
            {
                if (destination.pages.Children.Contains(element)) destination.pages.Children.Remove(element);
                if (destination.strip.Children.Contains(tab.Header)) destination.strip.Children.Remove(tab.Header);
                if (!source.pages.Children.Contains(element)) source.pages.Children.Insert(pageIndex, element);
                if (!source.strip.Children.Contains(tab.Header)) source.strip.Children.Insert(headerIndex, tab.Header);
                tab.Owner = source;
                source.RestoreTransferSelection(sourceSelection);
                destination.RestoreTransferSelection(destinationSelection);
                if (Preserved(source) && CurrentTabOwner(tab) == source &&
                    source.tabs.IndexOf(tab) == tabIndex &&
                    source.pages.Children.IndexOf(element) == pageIndex &&
                    source.strip.Children.IndexOf(tab.Header) == headerIndex)
                    return TransferOutcome.RolledBack;
            }
            catch (Exception restoreError) when (restoreError is InvalidOperationException or ArgumentException or System.ComponentModel.Win32Exception)
            {
                Log("Fixture transfer restoration failed: " + restoreError.GetType().Name);
            }
            finally
            {
                tab.Owner = source;
                tab.View.InvalidateFixtureLoginContext();
            }
            Log("Fixture transfer recovery could not prove native identity; stopping fixture.");
            return TransferOutcome.RecoveryFailed;
        }
    }

    // Offscreen test only. The source remains the tab/callback owner.
    // No CEF pump or user-facing transfer during this synchronous round trip.
    private bool ProbeFixtureWindowReparent(TabbedDevelopmentHost source, Tab tab)
    {
        if (fixture is null || !session.IsFixture || !session.Contains(this) ||
            !session.Contains(source) || ReferenceEquals(this, source) ||
            source.fixture is not null || active is not { } selectedTab || !AcceptTabEvent(selectedTab) ||
            !source.AcceptTabEvent(tab) || !ReferenceEquals(source.active, tab) ||
            tab.PendingNavigationId != 0 || tab.View.IsPageFullScreen != false ||
            !window.IsLoaded || !source.window.IsLoaded ||
            !source.pages.Children.Contains(tab.View.Element) || pages.Children.Contains(tab.View.Element))
            return false;
        ulong id = tab.View.NativeHandle;
        nint child = tab.View.Handle;
        if (!tab.View.HasObservedWindowParent(id, child, source.window)) return false;
        var element = tab.View.Element;
        var visibility = element.Visibility;
        var selected = active;
        var url = tab.View.Source;
        var title = tab.View.DocumentTitle;
        var navigation = tab.LastNavigationId;
        uint live = CefNative.VeilCefLiveViewCount();
        shortcutEpoch = new();
        source.shortcutEpoch = new();
        tab.View.InvalidateFixtureLoginContext();
        bool observed = false;
        try
        {
            try
            {
                element.Visibility = Visibility.Hidden;
                source.pages.Children.Remove(element);
                pages.Children.Add(element);
                observed = tab.View.HasObservedWindowParent(id, child, window) &&
                    tab.View.Source == url && tab.View.DocumentTitle == title &&
                    tab.LastNavigationId == navigation && tab.PendingNavigationId == 0 &&
                    CefNative.VeilCefLiveViewCount() == live &&
                    ReferenceEquals(active, selected) && ReferenceEquals(source.active, tab) &&
                    !tabs.Contains(tab) && source.tabs.Contains(tab);
            }
            finally
            {
                if (pages.Children.Contains(element)) pages.Children.Remove(element);
                if (!source.pages.Children.Contains(element)) source.pages.Children.Add(element);
                element.Visibility = visibility;
                tab.View.InvalidateFixtureLoginContext();
            }
        }
        catch (Exception error) when (error is InvalidOperationException or ArgumentException)
        {
            Log("Fixture HWND reparent observation failed: " + error.GetType().Name);
            return false;
        }
        return observed && tab.View.HasObservedWindowParent(id, child, source.window) &&
            tab.View.Source == url && tab.View.DocumentTitle == title &&
            tab.LastNavigationId == navigation && tab.PendingNavigationId == 0 &&
            CefNative.VeilCefLiveViewCount() == live &&
            ReferenceEquals(active, selected) && ReferenceEquals(source.active, tab) &&
            !tabs.Contains(tab) && source.tabs.Contains(tab);
    }

    private bool AcceptTabEvent(Tab tab) =>
        !shuttingDown && !tab.Closing && ReferenceEquals(tab.Owner, this) && tabs.Contains(tab);

    private void SetTabStatus(Tab tab, string message)
    {
        if (!AcceptTabEvent(tab)) return;
        tab.Status = message;
        if (ReferenceEquals(active, tab) && tab.InternalPage is null) status.Text = message;
    }

    private static void AttachTabMenu(Tab tab)
    {
        var menu = new ContextMenu();
        var left = new MenuItem { Header = "Move left" };
        var right = new MenuItem { Header = "Move right" };
        var closeThis = new MenuItem { Header = "Close tab" };
        var closeOthers = new MenuItem { Header = "Close other tabs" };
        menu.Items.Add(left);
        menu.Items.Add(right);
        menu.Items.Add(new Separator());
        menu.Items.Add(closeThis);
        menu.Items.Add(closeOthers);
        menu.Opened += (_, _) =>
        {
            var owner = CurrentTabOwner(tab);
            left.IsEnabled = owner?.CanMoveTab(tab, -1) == true;
            right.IsEnabled = owner?.CanMoveTab(tab, 1) == true;
            closeThis.IsEnabled = owner is not null;
            closeOthers.IsEnabled = owner is not null &&
                owner.tabs.Any(other => !ReferenceEquals(other, tab) && !other.Closing);
        };
        left.Click += (_, _) => CurrentTabOwner(tab)?.MoveTab(tab, -1);
        right.Click += (_, _) => CurrentTabOwner(tab)?.MoveTab(tab, 1);
        closeThis.Click += (_, _) => CurrentTabOwner(tab)?.RequestClose(tab);
        closeOthers.Click += (_, _) => CurrentTabOwner(tab)?.CloseOtherTabs(tab);
        tab.Header.ContextMenu = menu;
        tab.Header.PreviewMouseDown += (_, e) =>
        {
            if (e.ChangedButton != MouseButton.Middle || CurrentTabOwner(tab) is not { } owner) return;
            e.Handled = true;
            owner.RequestClose(tab);
        };
    }

    // Use the Button's normal mouse capture. No OS drag/drop payload or nested
    // message loop, and never detach a header while it still owns capture.
    private static void AttachTabDrag(Tab tab)
    {
        TabbedDevelopmentHost? gestureOwner = null;
        object? gestureEpoch = null;
        Point? origin = null;
        bool dragging = false;
        void ResetGesture()
        {
            gestureOwner = null;
            gestureEpoch = null;
            origin = null;
            dragging = false;
        }
        tab.Header.PreviewMouseLeftButtonDown += (_, e) =>
        {
            ResetGesture();
            if (CurrentTabOwner(tab) is not { } owner || !owner.window.IsActive) return;
            gestureOwner = owner;
            gestureEpoch = owner.shortcutEpoch;
            origin = e.GetPosition(owner.strip);
        };
        tab.Header.PreviewMouseMove += (_, e) =>
        {
            if (gestureOwner is not { } owner || origin is not { } start ||
                !tab.Header.IsMouseCaptured || e.LeftButton != MouseButtonState.Pressed) return;
            if (!ReferenceEquals(CurrentTabOwner(tab), owner) || !ReferenceEquals(gestureEpoch, owner.shortcutEpoch))
            {
                dragging = true;
                return;
            }
            dragging |= ExceedsTabDragThreshold(start, e.GetPosition(owner.strip));
        };
        tab.Header.LostMouseCapture += (_, _) => ResetGesture();
        tab.Header.PreviewMouseLeftButtonUp += (_, e) =>
        {
            var owner = gestureOwner;
            bool current = owner is not null && ReferenceEquals(CurrentTabOwner(tab), owner) &&
                ReferenceEquals(gestureEpoch, owner.shortcutEpoch) && owner.window.IsActive;
            Point position = current ? e.GetPosition(owner!.strip) : default;
            bool moved = origin is { } start && tab.Header.IsMouseCaptured &&
                (!current || dragging || ExceedsTabDragThreshold(start, position));
            ResetGesture();
            if (!moved) return; // Normal Button click still selects the tab.
            e.Handled = true;
            tab.Header.ReleaseMouseCapture();
            if (!current || owner is null || !ReferenceEquals(CurrentTabOwner(tab), owner) || !owner.window.IsActive) return;
            if (owner.TabAtDropPosition(position) is { } target) owner.MoveTabTo(tab, target);
        };
    }

    private static bool ExceedsTabDragThreshold(Point start, Point current) =>
        Math.Abs(current.X - start.X) >= SystemParameters.MinimumHorizontalDragDistance ||
        Math.Abs(current.Y - start.Y) >= SystemParameters.MinimumVerticalDragDistance;

    private Tab? TabAtDropPosition(Point point)
    {
        if (!strip.IsVisible || point.Y < 0 || point.Y >= strip.ActualHeight ||
            point.X < 0 || point.X >= strip.ActualWidth) return null;
        // Captured mouse coordinates may refer to clipped content outside
        // the scroll viewport. Never treat that as a visible drop target.
        if (point.X < tabViewport.HorizontalOffset ||
            point.X >= tabViewport.HorizontalOffset + tabViewport.ViewportWidth ||
            point.Y >= tabViewport.ViewportHeight) return null;
        foreach (var candidate in tabs)
        {
            if (!AcceptTabEvent(candidate) || !candidate.Header.IsVisible) continue;
            var topLeft = candidate.Header.TranslatePoint(new Point(0, 0), strip);
            if (point.X >= topLeft.X && point.X < topLeft.X + candidate.Header.ActualWidth &&
                point.Y >= topLeft.Y && point.Y < topLeft.Y + candidate.Header.ActualHeight)
                return candidate;
        }
        return null;
    }

    // Only tab-header key handlers use this target; address and native
    // page editing keys are not intercepted. Skip closing/foreign tabs.
    private Tab? KeyboardTabTarget(Tab tab, Key key)
    {
        if (!AcceptTabEvent(tab) || key is not (Key.Left or Key.Right or Key.Home or Key.End)) return null;
        int index = tabs.IndexOf(tab);
        int start = key switch { Key.Home => 0, Key.End => tabs.Count - 1,
            Key.Left => index - 1, _ => index + 1 };
        int step = key is Key.Left or Key.End ? -1 : 1;
        for (int i = start; i >= 0 && i < tabs.Count; i += step)
            if (AcceptTabEvent(tabs[i])) return tabs[i];
        return null;
    }

    private bool CanMoveTab(Tab tab, int direction)
    {
        if (!AcceptTabEvent(tab) || direction is not (1 or -1)) return false;
        int index = tabs.IndexOf(tab);
        int target = index + direction;
        return target >= 0 && target < tabs.Count && !tabs[target].Closing;
    }

    private bool MoveTab(Tab tab, int direction)
    {
        if (!CanMoveTab(tab, direction)) return false;
        return MoveTabTo(tab, tabs[tabs.IndexOf(tab) + direction]);
    }

    private bool MoveTabTo(Tab tab, Tab destination)
    {
        if (!AcceptTabEvent(tab) || !AcceptTabEvent(destination) || ReferenceEquals(tab, destination))
            return false;
        int index = tabs.IndexOf(tab);
        int target = tabs.IndexOf(destination);
        if (tabs.Skip(Math.Min(index, target)).Take(Math.Abs(target - index) + 1).Any(item => item.Closing))
            return false;
        // Only the tab list and header order change. Keep the existing
        // HwndHost parent, native view, selected tab and navigation state.
        shortcutEpoch = new();
        tabs.RemoveAt(index);
        tabs.Insert(target, tab);
        strip.Children.Remove(tab.Header);
        strip.Children.Insert(target, tab.Header);
        RefreshToolbar();
        return true;
    }

    private void CloseOtherTabs(Tab keep)
    {
        if (!AcceptTabEvent(keep)) return;
        Select(keep);
        foreach (var tab in tabs.ToArray())
            if (!ReferenceEquals(tab, keep) && !tab.Closing) RequestClose(tab);
    }

    private Tab? AdjacentTab(int removedIndex) =>
        tabs.Skip(removedIndex).FirstOrDefault(candidate => !candidate.Closing) ??
        tabs.Take(removedIndex).LastOrDefault(candidate => !candidate.Closing);

    private void Select(Tab tab)
    {
        if (!AcceptTabEvent(tab)) return;
        if (!ReferenceEquals(active, tab))
        {
            shortcutEpoch = new();
            active?.View.InvalidateFixtureLoginContext();
            tab.View.InvalidateFixtureLoginContext();
            InvalidateFindUi();
        }
        active = tab;
        foreach (var item in tabs)
        {
            item.View.Element.Visibility = ReferenceEquals(item, active) && item.InternalPage is null ? Visibility.Visible : Visibility.Hidden;
            item.Header.FontWeight = ReferenceEquals(item, active) ? FontWeights.Bold : FontWeights.Normal;
            UpdateTabAccessibility(item, ReferenceEquals(item, active));
        }
        if (!browserFullscreen) tab.Header.BringIntoView();
        address.Text = tab.InternalPage ?? tab.View.Source;
        tab.LastSource = tab.View.Source;
        status.Text = tab.InternalPage is null ? tab.Status : "Local development page.";
        RenderInternalPage(tab);
        RefreshToolbar();
    }

    private void InvalidateFindUi()
    {
        currentFind = null;
        findResult.Text = "";
    }

    private void ShowFindBar(bool visible, bool focus = true)
    {
        if (visible && (fixture is null || shuttingDown || browserFullscreen || active is not { Closing: false, InternalPage: null })) return;
        InvalidateFindUi();
        findBar.Visibility = visible ? Visibility.Visible : Visibility.Collapsed;
        if (visible && focus)
        {
            findQuery.Focus();
            findQuery.SelectAll();
        }
    }

    private bool CanPublishFind(FindRequest request) =>
        ReferenceEquals(currentFind, request) && findBar.Visibility == Visibility.Visible &&
        AcceptTabEvent(request.Tab) && ReferenceEquals(active, request.Tab) &&
        request.Tab.View.NativeHandle == request.ViewId && request.ViewId != 0 &&
        CefNative.VeilCefClosed(request.ViewId) == 0 && request.Tab.PendingNavigationId == 0 &&
        request.Tab.LastNavigationId == request.NavigationId &&
        request.Tab.View.Source == request.Source && findQuery.Text == request.Query;

    private void PublishFindResult(FindRequest request, bool? found)
    {
        if (!CanPublishFind(request)) return;
        findResult.Text = found switch { true => "Match found.", false => "No match.", _ => "Search unavailable." };
    }

    private async Task SearchPageAsync(bool backwards)
    {
        if (fixture is null || findInFlight || findBar.Visibility != Visibility.Visible ||
            active is not { } tab || !AcceptTabEvent(tab) || tab.View.NativeHandle == 0 ||
            tab.PendingNavigationId != 0 || string.IsNullOrWhiteSpace(findQuery.Text)) return;
        var request = new FindRequest(tab, tab.View.NativeHandle, tab.LastNavigationId,
            tab.View.Source, findQuery.Text);
        currentFind = request;
        if (!CanPublishFind(request)) return;
        findInFlight = true;
        findResult.Text = "Searching...";
        RefreshToolbar();
        try
        {
            bool? found = await tab.View.FindTextAsync(request.Query, backwards);
            PublishFindResult(request, found);
        }
        catch (InvalidOperationException)
        {
            PublishFindResult(request, null);
        }
        finally
        {
            findInFlight = false;
            RefreshToolbar();
        }
    }

    private void WithActive(Action<CefDevelopmentView> operation)
    {
        if (active is not { Closing: false } tab || tab.InternalPage is not null || tab.View.NativeHandle == 0 ||
            CefNative.VeilCefClosed(tab.View.NativeHandle) != 0) return;
        InvalidateFindUi();
        try { operation(tab.View); }
        catch (Exception error) when (error is ArgumentException or InvalidOperationException)
        { SetTabStatus(tab, error.Message); }
    }

    private void SetBrowserFullscreen(bool enabled)
    {
        if (enabled == browserFullscreen || (enabled && shuttingDown)) return;
        if (enabled)
        {
            savedWindowStyle = window.WindowStyle;
            savedWindowState = window.WindowState;
            savedResizeMode = window.ResizeMode;
            ShowFindBar(false);
            window.WindowState = WindowState.Normal;
            window.WindowStyle = WindowStyle.None;
            window.ResizeMode = ResizeMode.NoResize;
            window.WindowState = WindowState.Maximized;
        }
        else
        {
            window.WindowState = WindowState.Normal;
            window.WindowStyle = savedWindowStyle;
            window.ResizeMode = savedResizeMode;
            window.WindowState = savedWindowState;
        }
        browserFullscreen = enabled;
        tabViewport.Visibility = addressRow.Visibility = strip.Visibility = toolbar.Visibility =
            enabled ? Visibility.Collapsed : Visibility.Visible;
        bookmarkBar.Visibility = enabled || fixture is null ? Visibility.Collapsed : Visibility.Visible;
        historyBar.Visibility = bookmarkBar.Visibility;
        fullscreenToggle.Content = enabled ? "Exit full screen (F11)" : "Full screen (F11)";
    }

    private async Task ExitActivePageFullscreenAsync()
    {
        if (pageExitPending || active is not { } tab || !AcceptTabEvent(tab) ||
            tab.View.IsPageFullScreen != true) return;
        ulong id = tab.View.NativeHandle, navigation = tab.LastNavigationId;
        pageExitPending = true;
        RefreshToolbar();
        try
        {
            bool exited = await tab.View.TryExitPageFullScreenAsync();
            if (!exited && AcceptTabEvent(tab) && ReferenceEquals(active, tab) &&
                tab.View.NativeHandle == id && tab.LastNavigationId == navigation &&
                tab.View.IsPageFullScreen == true)
                SetTabStatus(tab, "Page full screen exit not confirmed.");
        }
        finally
        {
            pageExitPending = false;
            RefreshToolbar();
        }
    }

    private void ChangeZoom(double delta, bool reset = false)
    {
        if (shuttingDown || active is not { } tab || !AcceptTabEvent(tab) || tab.InternalPage is not null ||
            tab.View.NativeHandle == 0 || CefNative.VeilCefClosed(tab.View.NativeHandle) != 0) return;
        try
        {
            double factor = tab.View.ZoomFactor;
            if (!double.IsFinite(factor) || factor <= 0) return;
            tab.View.ZoomFactor = reset ? 1.0 : Math.Clamp(factor + delta, 0.5, 3.0);
        }
        catch (InvalidOperationException)
        {
            SetTabStatus(tab, "Zoom unavailable.");
        }
        // Display actual native readback, not the requested value. Chromium
        // may share zoom within an origin; never pretend it is tab-private.
        RefreshToolbar();
    }

    private bool IsFixtureBookmarkUrl(string source)
    {
        if (fixture is null || !Uri.TryCreate(fixture, UriKind.Absolute, out var root) ||
            !Uri.TryCreate(source, UriKind.Absolute, out var url)) return false;
        return url.Scheme == Uri.UriSchemeHttp && url.UserInfo.Length == 0 &&
            url.Port == root.Port && (url.Host == "127.0.0.1" || url.Host == "localhost") &&
            source.Length <= 2048;
    }

    // Detached, synchronous fixture transaction. Both collections become
    // visible together through one snapshot reference; never touch live lists.
    private sealed record FixtureMigrationSnapshot(ulong Revision,
        IReadOnlyList<FixtureBookmark> Bookmarks, IReadOnlyList<MigratedFixtureVisit> Visits);

    private sealed class FixtureMigrationStore
    {
        private FixtureMigrationSnapshot current = new(0, Array.Empty<FixtureBookmark>(),
            Array.Empty<MigratedFixtureVisit>());
        private bool busy;
        private bool retired;

        internal FixtureMigrationSnapshot Read() => current;
        internal void Retire() => retired = true;

        // Only called with detached, validated plans from the fixture planner.
        // Exact bookmark collisions reject the entire append; history repeats
        // are intentionally retained without creating native identities.
        internal bool TryAppend(FixtureMigrationSnapshot expected, FixtureLibraryMigrationPlan incoming,
            Func<bool> authorized, bool rejectWrite = false)
        {
            if (busy || retired || !ReferenceEquals(current, expected) ||
                expected.Revision == ulong.MaxValue ||
                (incoming.Bookmarks.Count == 0 && incoming.Visits.Count == 0) ||
                incoming.Bookmarks.Count > FixtureBookmarkLimit - expected.Bookmarks.Count ||
                incoming.Visits.Count > FixtureHistoryLimit - expected.Visits.Count) return false;
            busy = true;
            try
            {
                if (!authorized()) return false;
                var mergedBookmarks = expected.Bookmarks.Concat(incoming.Bookmarks).ToList();
                if (mergedBookmarks.Select(item => item.Url).Distinct(StringComparer.Ordinal).Count() !=
                    mergedBookmarks.Count) return false;
                var mergedVisits = expected.Visits.Concat(incoming.Visits).ToList();
                var candidate = new FixtureMigrationSnapshot(expected.Revision + 1,
                    mergedBookmarks.AsReadOnly(), mergedVisits.AsReadOnly());
                if (!authorized() || retired || !ReferenceEquals(current, expected) || rejectWrite) return false;
                current = candidate;
                return true;
            }
            catch (InvalidOperationException)
            {
                return false;
            }
            finally { busy = false; }
        }
    }

    // Detached synthetic projection of legacy PageEntry metadata. No
    // BrowserData reader, profile path, native history ID or write authority.
    private sealed record MigratedFixtureVisit(string Title, string Url, DateTimeOffset Visited);
    private sealed record FixtureLibraryMigrationPlan(IReadOnlyList<FixtureBookmark> Bookmarks,
        IReadOnlyList<MigratedFixtureVisit> Visits);

    private bool TryPlanFixtureLibraryMigration(IReadOnlyList<PageEntry> sourceBookmarks,
        IReadOnlyList<PageEntry> sourceHistory, out FixtureLibraryMigrationPlan? plan)
    {
        plan = null;
        if (fixture is null || !session.IsFixture || shuttingDown || windowClosed || !engine.IsReady ||
            !CefLibraryMigrationProjection.TryPlan(sourceBookmarks, sourceHistory, Array.Empty<BookmarkFolder>(),
                IsFixtureBookmarkUrl, out var projected) || projected is null) return false;
        // The development shell still has a flat UI; the shared projection
        // preserves the folder hierarchy for a future destination that supports it.
        var proposedBookmarks = projected.Bookmarks.Select(entry => new FixtureBookmark(entry.Title, entry.Url)).ToList();
        var proposedVisits = projected.History.Select(entry => new MigratedFixtureVisit(entry.Title, entry.Url, entry.Visited)).ToList();
        plan = new FixtureLibraryMigrationPlan(proposedBookmarks.AsReadOnly(), proposedVisits.AsReadOnly());
        return true;
    }

    private bool CanBookmark(Tab tab) =>
        fixture is not null && AcceptTabEvent(tab) && ReferenceEquals(active, tab) && tab.InternalPage is null &&
        tab.View.NativeHandle != 0 && CefNative.VeilCefClosed(tab.View.NativeHandle) == 0 &&
        tab.PendingNavigationId == 0 && tab.Status == "Page loaded." &&
        IsFixtureBookmarkUrl(tab.View.Source);

    private void RefreshBookmarkControls()
    {
        bool live = fixture is not null && !shuttingDown && active is { } tab && CanBookmark(tab);
        // Snapshot once instead of marshaling the same native URL for every entry.
        string source = live ? active!.View.Source : "";
        bookmarkAdd.IsEnabled = live && bookmarks.Count < FixtureBookmarkLimit &&
            bookmarks.All(entry => entry.Url != source);
        bookmarkOpen.IsEnabled = live && bookmarkList.SelectedItem is FixtureBookmark entry &&
            bookmarks.Contains(entry) && IsFixtureBookmarkUrl(entry.Url);
        bookmarkRemove.IsEnabled = !shuttingDown && fixture is not null &&
            bookmarkList.SelectedItem is FixtureBookmark selected && bookmarks.Contains(selected);
    }

    // Explicitly memory-only: never substitute a file writer here. A protected
    // product adapter must be bound to a verified runtime/session lease separately.
    private bool CommitFixtureEdit<T>(List<T> entries, Func<bool> authorized, Action change, Func<bool> valid) =>
        libraryLifetime.TryCommit(entries, authorized, change, valid, static () => true);

    private void AddActiveBookmark()
    {
        if (active is not { } tab || !CanBookmark(tab) || bookmarks.Count >= FixtureBookmarkLimit) return;
        string source = tab.View.Source;
        if (bookmarks.Any(entry => entry.Url == source)) return;
        string title = new string(tab.View.DocumentTitle.Where(c => !char.IsControl(c)).Take(120).ToArray());
        var entry = new FixtureBookmark(title.Length == 0 ? source : title, source);
        if (!CommitFixtureEdit(bookmarks, () => CanBookmark(tab) && tab.View.Source == source,
            () => bookmarks.Add(entry), () => bookmarks.Count <= FixtureBookmarkLimit &&
                bookmarks.Select(item => item.Url).Distinct(StringComparer.Ordinal).Count() == bookmarks.Count &&
                bookmarks.All(item => IsFixtureBookmarkUrl(item.Url)))) return;
        bookmarkList.Items.Add(entry);
        bookmarkList.SelectedItem = entry;
        RefreshBookmarkControls();
        RefreshVisibleLibrary();
    }

    private void OpenSelectedBookmark()
    {
        if (active is not { } tab || !CanBookmark(tab) ||
            bookmarkList.SelectedItem is not FixtureBookmark entry ||
            !bookmarks.Contains(entry) || !IsFixtureBookmarkUrl(entry.Url)) return;
        WithActive(view => view.Navigate(entry.Url));
    }

    private void RemoveSelectedBookmark()
    {
        if (fixture is null || shuttingDown || bookmarkList.SelectedItem is not FixtureBookmark entry ||
            !bookmarks.Contains(entry)) return;
        if (!CommitFixtureEdit(bookmarks, () => ReferenceEquals(bookmarkList.SelectedItem, entry),
            () => bookmarks.Remove(entry), () => !bookmarks.Contains(entry))) return;
        bookmarkList.Items.Remove(entry);
        RefreshBookmarkControls();
        RefreshVisibleLibrary();
    }

    private void RecordFixtureVisit(Tab tab, EngineNavigationCompletedEventArgs completed, string expectedUrl)
    {
        // Completion has consumed the pending ID. Never record a title or
        // address edit, failed load, or unrelated selected tab.
        if (!AcceptTabEvent(tab) || !completed.IsSuccess || completed.IsCanceled ||
            completed.NativeResult.Domain != EngineErrorDomain.Cef ||
            completed.NavigationId == 0 || completed.NavigationId != tab.LastNavigationId ||
            tab.PendingNavigationId != 0 || tab.View.NativeHandle == 0 ||
            CefNative.VeilCefClosed(tab.View.NativeHandle) != 0 ||
            tab.View.Source != expectedUrl || !IsFixtureBookmarkUrl(expectedUrl)) return;
        ulong id = tab.View.NativeHandle;
        if (visits.Any(entry => entry.ViewId == id && entry.NavigationId == completed.NavigationId)) return;
        // URL only: title callbacks have no navigation identity and may lag.
        var visit = new FixtureVisit(id, completed.NavigationId, expectedUrl, DateTimeOffset.Now);
        bool Authorized() => AcceptTabEvent(tab) && tab.View.NativeHandle == id &&
            CefNative.VeilCefClosed(id) == 0 && tab.LastNavigationId == completed.NavigationId &&
            tab.PendingNavigationId == 0 && tab.View.Source == expectedUrl && IsFixtureBookmarkUrl(expectedUrl);
        if (!CommitFixtureEdit(visits, Authorized, () =>
        {
            visits.Insert(0, visit);
            if (visits.Count > FixtureHistoryLimit) visits.RemoveAt(visits.Count - 1);
        }, () => visits.Count <= FixtureHistoryLimit)) return;
        visitList.Items.Insert(0, visit);
        if (visitList.Items.Count > FixtureHistoryLimit)
            visitList.Items.RemoveAt(visitList.Items.Count - 1);
        RefreshHistoryControls();
        RefreshVisibleLibrary();
    }

    private void RefreshHistoryControls()
    {
        bool available = fixture is not null && !shuttingDown;
        bool selected = available && visitList.SelectedItem is FixtureVisit visit &&
            visits.Contains(visit) && IsFixtureBookmarkUrl(visit.Url);
        visitOpen.IsEnabled = selected && active is { } tab && CanBookmark(tab);
        visitRemove.IsEnabled = selected;
        visitClear.IsEnabled = available && visits.Count != 0;
    }

    private void OpenSelectedVisit()
    {
        if (active is not { } tab || !CanBookmark(tab) ||
            visitList.SelectedItem is not FixtureVisit entry ||
            !visits.Contains(entry) || !IsFixtureBookmarkUrl(entry.Url)) return;
        WithActive(view => view.Navigate(entry.Url));
    }

    private void RemoveSelectedVisit()
    {
        if (fixture is null || shuttingDown || visitList.SelectedItem is not FixtureVisit entry ||
            !visits.Contains(entry)) return;
        if (!CommitFixtureEdit(visits, () => ReferenceEquals(visitList.SelectedItem, entry),
            () => visits.Remove(entry), () => !visits.Contains(entry))) return;
        visitList.Items.Remove(entry);
        RefreshHistoryControls();
        RefreshVisibleLibrary();
    }

    private void ClearFixtureHistory()
    {
        // Shutdown disposal is unconditional and never a persistence operation.
        if (shuttingDown) visits.Clear();
        else if (!CommitFixtureEdit(visits, () => true, visits.Clear, () => visits.Count == 0)) return;
        visitList.Items.Clear();
        RefreshHistoryControls();
        RefreshVisibleLibrary();
    }

    // WPF-routed keyboard commands only. Native HWND focus routing remains
    // a separate integration task; visible toolbar controls work without it.
    private bool CanUseWindowShortcut => !session.IsFixture && !shuttingDown && !windowClosed;

    private void OpenWindowFromUser()
    {
        if (!CanUseWindowShortcut) return;
        if (session.OpenWindow(this) is null)
            status.Text = "Development window or view limit reached.";
    }

    private void CloseWindowFromUser()
    {
        if (!CanUseWindowShortcut) return;
        // The normal Closing handler cancels until this window's native views
        // have drained; the shared session keeps the other windows alive.
        window.Close();
    }

    private bool QueueNativeShortcut(Tab tab, CefDevelopmentShortcut command)
    {
        if (!window.IsActive || !AcceptTabEvent(tab) || !ReferenceEquals(active, tab) || tab.InternalPage is not null ||
            tab.View.NativeHandle == 0 || CefNative.VeilCefClosed(tab.View.NativeHandle) != 0) return false;
        if (command is CefDevelopmentShortcut.NewWindow or CefDevelopmentShortcut.CloseWindow &&
            !CanUseWindowShortcut) return false;
        if (command == CefDevelopmentShortcut.Find && (fixture is null || browserFullscreen)) return false;
        if (command == CefDevelopmentShortcut.Escape && tab.View.IsPageFullScreen != true &&
            !browserFullscreen && findBar.Visibility != Visibility.Visible && !CanStopNavigation(tab)) return false;
        // Never call CEF or destroy its HWND synchronously from a keyboard callback.
        if (nativeShortcutQueued) return true;
        nativeShortcutQueued = true;
        var epoch = shortcutEpoch;
        ulong id = tab.View.NativeHandle;
        window.Dispatcher.BeginInvoke(DispatcherPriority.Input, new Action(async () =>
        {
            try
            {
                if (!ReferenceEquals(epoch, shortcutEpoch) || !window.IsActive ||
                    !AcceptTabEvent(tab) || !ReferenceEquals(active, tab) ||
                    tab.View.NativeHandle != id || CefNative.VeilCefClosed(id) != 0) return;
                switch (command)
                {
                    case CefDevelopmentShortcut.Address: HandleNavigationShortcut(Key.L, ModifierKeys.Control); break;
                    case CefDevelopmentShortcut.NewTab: HandleNavigationShortcut(Key.T, ModifierKeys.Control); break;
                    case CefDevelopmentShortcut.NewWindow: HandleNavigationShortcut(Key.N, ModifierKeys.Control); break;
                    case CefDevelopmentShortcut.CloseWindow: HandleNavigationShortcut(Key.W, ModifierKeys.Control | ModifierKeys.Shift); break;
                    case CefDevelopmentShortcut.CloseTab: HandleNavigationShortcut(Key.W, ModifierKeys.Control); break;
                    case CefDevelopmentShortcut.NextTab: SelectRelativeTab(1); break;
                    case CefDevelopmentShortcut.PreviousTab: SelectRelativeTab(-1); break;
                    case CefDevelopmentShortcut.Reload: HandleNavigationShortcut(Key.F5, ModifierKeys.None); break;
                    case CefDevelopmentShortcut.Back: HandleNavigationShortcut(Key.Left, ModifierKeys.Alt); break;
                    case CefDevelopmentShortcut.Forward: HandleNavigationShortcut(Key.Right, ModifierKeys.Alt); break;
                    case CefDevelopmentShortcut.Find: ShowFindBar(true); break;
                    case CefDevelopmentShortcut.Fullscreen: SetBrowserFullscreen(!browserFullscreen); break;
                    case CefDevelopmentShortcut.Escape:
                        if (tab.View.IsPageFullScreen == true) await ExitActivePageFullscreenAsync();
                        else if (browserFullscreen) SetBrowserFullscreen(false);
                        else if (findBar.Visibility == Visibility.Visible) ShowFindBar(false);
                        else StopActiveNavigation();
                        break;
                }
            }
            catch (Exception error) when (error is ArgumentException or InvalidOperationException)
            { SetTabStatus(tab, "Browser shortcut unavailable."); }
            finally { nativeShortcutQueued = false; }
        }));
        return true;
    }

    private bool HandleNavigationShortcut(Key key, ModifierKeys modifiers)
    {
        if (shuttingDown) return false;
        if (modifiers == ModifierKeys.Control)
        {
            switch (key)
            {
                case Key.L:
                    if (browserFullscreen) SetBrowserFullscreen(false);
                    if (address.IsEnabled) { address.Focus(); address.SelectAll(); }
                    return true;
                case Key.T: AddTab(); return true;
                case Key.N:
                    if (!CanUseWindowShortcut) return false;
                    OpenWindowFromUser();
                    return true;
                case Key.W:
                    if (active is { Closing: false } tab) RequestClose(tab);
                    return true;
                case Key.Tab: SelectRelativeTab(1); return true;
                case Key.R: ReloadActivePage(); return true;
            }
        }
        if (modifiers == (ModifierKeys.Control | ModifierKeys.Shift) && key == Key.W)
        {
            if (!CanUseWindowShortcut) return false;
            CloseWindowFromUser();
            return true;
        }
        if (modifiers == (ModifierKeys.Control | ModifierKeys.Shift) && key == Key.Tab)
        {
            SelectRelativeTab(-1);
            return true;
        }
        if (modifiers == ModifierKeys.Alt && key is Key.Left or Key.Right)
        {
            if (key == Key.Left && back.IsEnabled) StepActiveHistory(-1);
            if (key == Key.Right && forward.IsEnabled) StepActiveHistory(1);
            return true;
        }
        if (modifiers == ModifierKeys.None && key == Key.F5)
        {
            ReloadActivePage();
            return true;
        }
        return modifiers == ModifierKeys.None && key == Key.Escape && StopActiveNavigation();
    }

    private bool SelectRelativeTab(int direction)
    {
        if (shuttingDown || direction is not (1 or -1)) return false;
        var available = tabs.Where(candidate => !candidate.Closing).ToList();
        if (available.Count == 0) return false;
        int index = active is null ? -1 : available.IndexOf(active);
        int next = index < 0 ? (direction == 1 ? 0 : available.Count - 1) :
            (index + direction + available.Count) % available.Count;
        Select(available[next]);
        return true;
    }

    private bool StopActiveNavigation()
    {
        if (active is not { } tab || !CanStopNavigation(tab)) return false;
        // A stop request is not a completion. Preserve the pending ID until
        // the matching native callback resolves it.
        WithActive(view => view.Stop());
        return true;
    }

    private bool CanStopNavigation(Tab tab) =>
        AcceptTabEvent(tab) && ReferenceEquals(active, tab) && tab.PendingNavigationId != 0 &&
        tab.View.NativeHandle != 0 && CefNative.VeilCefClosed(tab.View.NativeHandle) == 0;

    private static string? InternalTitle(string url) => url switch
    {
        "veil://settings" => "Settings",
        "veil://settings/security" => "Security",
        "veil://settings/network" => "Network",
        "veil://settings/search" => "Search and address bar",
        "veil://settings/site-data" => "Cookies and site data",
        "veil://bookmarks" => "Bookmarks",
        "veil://history" => "History",
        "veil://downloads" => "Downloads",
        "veil://settings/permissions" => "Site permissions",
        "veil://about" => "About VEIL",
        _ => null
    };

    private bool CanShowInternalPage(Tab tab) =>
        AcceptTabEvent(tab) && ReferenceEquals(active, tab) &&
        tab.PendingNavigationId == 0 && !pageExitPending && !findInFlight &&
        tab.View.NativeHandle != 0 && CefNative.VeilCefClosed(tab.View.NativeHandle) == 0 &&
        tab.View.IsPageFullScreen == false;

    private static void ClearInternalTrail(Tab tab)
    {
        tab.InternalTrail.Clear();
        tab.InternalIndex = -1;
        tab.InternalAnchorSource = "";
        tab.InternalAnchorNavigation = 0;
    }

    private static bool HasCurrentInternalAnchor(Tab tab) =>
        tab.InternalTrail.Count != 0 &&
        tab.InternalAnchorSource == tab.View.Source &&
        tab.InternalAnchorNavigation == tab.LastNavigationId;

    private bool TryShowInternalPage(Tab tab, string url)
    {
        if (InternalTitle(url) is null || !CanShowInternalPage(tab)) return false;
        if (tab.InternalPage == url) return true; // No duplicate entry.
        if (tab.InternalPage is null && !HasCurrentInternalAnchor(tab))
        {
            ClearInternalTrail(tab);
            tab.InternalAnchorSource = tab.View.Source;
            tab.InternalAnchorNavigation = tab.LastNavigationId;
        }
        int next = tab.InternalIndex + 1;
        if (next < tab.InternalTrail.Count)
            tab.InternalTrail.RemoveRange(next, tab.InternalTrail.Count - next);
        tab.InternalTrail.Add(url);
        if (tab.InternalTrail.Count > InternalTrailLimit) tab.InternalTrail.RemoveAt(0);
        tab.InternalIndex = tab.InternalTrail.Count - 1;
        ApplyInternalPage(tab, url);
        return true;
    }

    private void ApplyInternalPage(Tab tab, string? url)
    {
        shortcutEpoch = new();
        tab.View.InvalidateFixtureLoginContext();
        ShowFindBar(false);
        tab.InternalPage = url;
        tab.TitleRefreshPending = true;
        tab.Header.Content = url is not null ? InternalTitle(url) :
            tab.View.DocumentTitle is { Length: > 0 } title ? title : "New tab";
        Select(tab);
    }

    private bool CanStepInternal(Tab tab, int direction)
    {
        if (direction is not (-1 or 1) || !CanShowInternalPage(tab)) return false;
        return CanStepObservedInternalHistory(tab, direction);
    }

    // The caller has already checked the current live internal-page gate.
    private static bool CanStepObservedInternalHistory(Tab tab, int direction)
    {
        if (direction is not (-1 or 1)) return false;
        if (tab.InternalPage is null)
            return direction == 1 && tab.InternalIndex == -1 && HasCurrentInternalAnchor(tab);
        int next = tab.InternalIndex + direction;
        return tab.InternalIndex >= 0 && next >= -1 && next < tab.InternalTrail.Count;
    }

    private void StepActiveHistory(int direction)
    {
        if (direction is not (-1 or 1) || active is not { } tab || !AcceptTabEvent(tab)) return;
        if (CanStepInternal(tab, direction))
        {
            tab.InternalIndex += direction;
            ApplyInternalPage(tab, tab.InternalIndex < 0 ? null : tab.InternalTrail[tab.InternalIndex]);
            return;
        }
        // Do not send native history actions while host chrome is displayed.
        if (tab.InternalPage is not null) return;
        if (direction == -1 && tab.View.CanGoBack) WithActive(view => view.GoBack());
        if (direction == 1 && tab.View.CanGoForward) WithActive(view => view.GoForward());
    }

    private void ReloadActivePage()
    {
        if (active is not { } tab || !AcceptTabEvent(tab)) return;
        if (tab.InternalPage is { } url)
        {
            if (CanShowInternalPage(tab)) ApplyInternalPage(tab, url);
            return;
        }
        WithActive(view => view.Reload());
    }

    private void ReturnFromInternalPage(Tab tab)
    {
        if (!AcceptTabEvent(tab) || !ReferenceEquals(active, tab) || tab.InternalPage is null) return;
        // Explicit return closes this local route trail. Back to the anchor
        // instead retains its forward entries until native navigation starts.
        ClearInternalTrail(tab);
        ApplyInternalPage(tab, null);
    }

    private void ApplyTabWidth(Button header)
    {
        bool compact = session.Preferences.CompactTabs;
        // Set minimum first when shrinking, maximum first when expanding.
        if (compact)
        {
            header.MinWidth = 72;
            header.MaxWidth = 160;
        }
        else
        {
            header.MaxWidth = 240;
            header.MinWidth = 95;
        }
    }

    private void ApplyChromePreferences()
    {
        foreach (var tab in tabs) ApplyTabWidth(tab.Header);
        var visibility = session.Preferences.ShowZoomControls ? Visibility.Visible : Visibility.Collapsed;
        zoomOut.Visibility = zoomIn.Visibility = zoomLabel.Visibility = zoomReset.Visibility = visibility;
    }

    private void RenderChromePreferences(StackPanel details, Tab tab, object epoch)
    {
        var preferences = session.Preferences;
        details.Children.Add(new TextBlock { Text = "Session appearance", FontSize = 18,
            FontWeight = FontWeights.SemiBold, Margin = new Thickness(0, 8, 0, 8) });
        void AddChoice(string label, string key, ChromePreferences next)
        {
            var button = new Button { Content = label, Tag = key, Margin = new Thickness(0, 0, 0, 8),
                HorizontalAlignment = HorizontalAlignment.Left };
            button.Click += (_, _) => session.TrySetChromePreferences(this, tab, epoch, next);
            details.Children.Add(button);
        }
        AddChoice(preferences.CompactTabs ? "Tab width: Compact (switch to normal)" :
            "Tab width: Normal (switch to compact)", "compact-tabs",
            preferences with { CompactTabs = !preferences.CompactTabs });
        AddChoice(preferences.ShowZoomControls ? "Zoom toolbar: Shown (hide)" :
            "Zoom toolbar: Hidden (show)", "zoom-toolbar",
            preferences with { ShowZoomControls = !preferences.ShowZoomControls });
        AddChoice("Reset appearance defaults", "reset-appearance", new ChromePreferences());
        details.Children.Add(new TextBlock
        {
            Text = "Applies to all development windows until the session ends. Keyboard zoom shortcuts remain available. No product settings are saved.",
            TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 4, 0, 12)
        });
    }

    private static bool IsLibraryRoute(string url) => url is "veil://bookmarks" or "veil://history";

    private bool CanUseFixtureLibrary(Tab tab, string url, object epoch) =>
        fixture is not null && engine.IsReady && IsLibraryRoute(url) &&
        IsCurrentInternalRender(tab, url, epoch) && CanShowInternalPage(tab);

    private void RefreshVisibleLibrary()
    {
        if (active is { InternalPage: { } url } tab && IsLibraryRoute(url) && AcceptTabEvent(tab))
            RenderInternalPage(tab);
    }

    private void RenderFixtureLibrary(StackPanel details, Tab tab, string url, object epoch)
    {
        if (fixture is null || !engine.IsReady)
        {
            details.Children.Add(new TextBlock { Text = "Library unavailable outside the authorized synthetic fixture.",
                TextWrapping = TextWrapping.Wrap });
            return;
        }
        bool Authorized() => CanUseFixtureLibrary(tab, url, epoch);
        if (url == "veil://bookmarks")
        {
            RenderFixtureEntries(details, bookmarks, bookmarkList, entry => entry.Label, entry => entry.Url, Authorized);
            var migration = new Button { Content = "데이터 이전 시험", Tag = "fixture-migration-review",
                HorizontalAlignment = HorizontalAlignment.Left, Margin = new Thickness(0,8,0,0) };
            migration.Click += (_, _) => OpenFixtureMigrationDialog(Authorized);
            details.Children.Add(migration);
        }
        else
        {
            RenderFixtureEntries(details, visits, visitList, entry => entry.Label, entry => entry.Url, Authorized);
            var clear = new Button { Content = "Clear fixture history", Tag = "clear-fixture-history",
                IsEnabled = visits.Count != 0, HorizontalAlignment = HorizontalAlignment.Left };
            clear.Click += (_, _) =>
            {
                if (!Authorized() || visits.Count == 0 ||
                    !CommitFixtureEdit(visits, Authorized, visits.Clear, () => visits.Count == 0)) return;
                visitList.Items.Clear();
                RefreshHistoryControls();
                RefreshVisibleLibrary();
            };
            details.Children.Add(clear);
        }
    }

    private void OpenFixtureMigrationDialog(Func<bool> authorized)
    {
        if (fixture is null || !session.IsFixture || !authorized() ||
            shuttingDown || windowClosed || fixtureMigrationDialog is not null) return;
        var root = new Uri(fixture);
        var time = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        CefLibraryProjection Source() => new(
            [new PageEntry("시험 북마크", new Uri(root, "/tabs-first").AbsoluteUri, time, fixtureMigrationFolder)],
            [new PageEntry("시험 방문", new Uri(root, "/tabs-second").AbsoluteUri, time)],
            [new BookmarkFolder(fixtureMigrationFolder, "시험 폴더")]);
        bool Current() => !shuttingDown && !windowClosed && engine.IsReady && authorized();
        var panel = new FixtureMigrationReviewPanel(fixtureMigrationDestination, Source, Current);
        var dialog = new Window
        {
            Title = "VEIL 데이터 이전 시험", Owner = window, Content = panel,
            Width = 480, SizeToContent = SizeToContent.Height,
            ResizeMode = ResizeMode.NoResize, ShowInTaskbar = false,
            WindowStartupLocation = WindowStartupLocation.CenterScreen
        };
        fixtureMigrationDialog = dialog;
        dialog.Closed += (_, _) =>
        {
            panel.Cancel();
            if (ReferenceEquals(fixtureMigrationDialog, dialog)) fixtureMigrationDialog = null;
        };
        dialog.PreviewKeyDown += (_, e) =>
        {
            if (e.Key == Key.Escape) { e.Handled = true; dialog.Close(); }
        };
        try { dialog.Show(); }
        catch (InvalidOperationException)
        {
            panel.Cancel();
            fixtureMigrationDialog = null;
        }
    }

    private void RenderFixtureEntries<T>(StackPanel details, List<T> entries, ItemsControl mirror,
        Func<T, string> label, Func<T, string> source, Func<bool> authorized) where T : class
    {
        if (entries.Count == 0)
            details.Children.Add(new TextBlock { Text = "No fixture entries." });
        foreach (T entry in entries.ToArray())
        {
            string target = source(entry);
            if (!IsFixtureBookmarkUrl(target)) continue;
            var row = new StackPanel { Margin = new Thickness(0, 0, 0, 12) };
            row.Children.Add(new TextBlock { Text = label(entry), TextWrapping = TextWrapping.Wrap });
            var actions = new StackPanel { Orientation = Orientation.Horizontal };
            var open = new Button { Content = "Open", Tag = (Entry: (object)entry, Action: "open"), Margin = new Thickness(0, 4, 8, 0) };
            var remove = new Button { Content = "Remove", Tag = (Entry: (object)entry, Action: "remove"), Margin = new Thickness(0, 4, 0, 0) };
            open.Click += (_, _) =>
            {
                if (!authorized() || !entries.Any(item => ReferenceEquals(item, entry)) ||
                    !IsFixtureBookmarkUrl(target)) return;
                address.Text = target;
                NavigateAddress();
            };
            remove.Click += (_, _) =>
            {
                if (!authorized() || !entries.Any(item => ReferenceEquals(item, entry)) ||
                    !CommitFixtureEdit(entries, authorized, () => entries.Remove(entry),
                        () => !entries.Any(item => ReferenceEquals(item, entry)))) return;
                mirror.Items.Remove(entry);
                RefreshBookmarkControls();
                RefreshHistoryControls();
                RefreshVisibleLibrary();
            };
            actions.Children.Add(open);
            actions.Children.Add(remove);
            row.Children.Add(actions);
            details.Children.Add(row);
        }
    }

    // Native OnLoadEnd reports HTTP status; OnLoadError reports CEF net
    // error codes. Do not interpret process codes or another engine's codes.
    private static NavigationDiagnostic DescribeNavigation(EngineNavigationCompletedEventArgs completed)
    {
        if (completed.IsCanceled)
            return new("Canceled", "Navigation canceled; no automatic retry.", false);
        if (completed.NativeResult.Domain != EngineErrorDomain.Cef)
            return new("Unknown", "Navigation result from an unsupported engine domain.", !completed.IsSuccess);
        int code = completed.NativeErrorCode;
        if (completed.IsSuccess)
            return new("Loaded", code is >= 200 and < 400 ? $"HTTP {code}" : "Navigation completed.", false);
        string detail = code switch
        {
            >= 400 and <= 599 => $"HTTP {code}: server returned an error response.",
            -7 or -118 => "CEF connection or request timed out.",
            -101 => "CEF connection reset.",
            -102 => "CEF connection refused.",
            -105 => "CEF host name could not be resolved.",
            -106 => "CEF reported no network connection.",
            -109 => "CEF address unreachable.",
            _ => "CEF navigation failed; exact cause not established."
        };
        return new("Failed", $"{detail} (native code {code}). Check the local test server or enter another allowed URL.", true);
    }

    private void RenderNetworkDiagnostic(StackPanel details, Tab tab, object epoch)
    {
        details.Children.Add(new TextBlock { Text = "Current tab: latest native navigation result",
            FontWeight = FontWeights.SemiBold, TextWrapping = TextWrapping.Wrap });
        var diagnostic = tab.NetworkDiagnostic;
        details.Children.Add(new TextBlock
        {
            Tag = diagnostic,
            Text = diagnostic is null ? "No navigation result observed." : $"{diagnostic.Outcome}: {diagnostic.Detail}",
            TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 4, 0, 12)
        });
        var refresh = new Button { Content = "Refresh result", Tag = "refresh-network-result",
            HorizontalAlignment = HorizontalAlignment.Left };
        refresh.Click += (_, _) =>
        {
            if (IsCurrentInternalRender(tab, "veil://settings/network", epoch) && CanShowInternalPage(tab))
                RenderInternalPage(tab);
        };
        details.Children.Add(refresh);
    }

    // Read denial callbacks, not unique downloads. Do not retain request
    // URL, file name, payload, destination, or retry token.
    private sealed record DownloadDenials(int TabNumber, bool Selected, uint Total, uint Blob);

    private DownloadDenials[] ReadDownloadDenials()
    {
        if (shuttingDown || windowClosed || !engine.IsReady) return [];
        var rows = new List<DownloadDenials>();
        for (int i = 0; i < tabs.Count; i++)
        {
            var tab = tabs[i];
            if (!AcceptTabEvent(tab)) continue;
            ulong id = tab.View.NativeHandle;
            if (id == 0 || CefNative.VeilCefClosed(id) != 0) continue;
            uint total = CefNative.VeilCefDownloadsBlocked(id);
            uint blob = CefNative.VeilCefBlobDownloadsBlocked(id);
            rows.Add(new DownloadDenials(i + 1, ReferenceEquals(active, tab), total, blob));
        }
        return rows.ToArray();
    }

    private void RenderDownloadDenials(StackPanel details, Tab tab, object epoch)
    {
        var snapshot = ReadDownloadDenials();
        details.Children.Add(new TextBlock
        {
            Text = "Blocked callback counts (Blob is included in total). Multiple callbacks may refer to one request. Closed tabs are excluded on refresh.",
            TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 12)
        });
        if (snapshot.Length == 0)
            details.Children.Add(new TextBlock { Text = "No live tab counters available." });
        foreach (var row in snapshot)
        {
            details.Children.Add(new TextBlock
            {
                Tag = row, Text = $"Tab {row.TabNumber}{(row.Selected ? " (current)" : "")}: {row.Total} blocked callbacks; {row.Blob} Blob callbacks",
                TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 8)
            });
        }
        var refresh = new Button { Content = "Refresh counts", Tag = "refresh-download-counts",
            HorizontalAlignment = HorizontalAlignment.Left };
        refresh.Click += (_, _) =>
        {
            if (IsCurrentInternalRender(tab, "veil://downloads", epoch) && CanShowInternalPage(tab))
                RenderInternalPage(tab);
        };
        details.Children.Add(refresh);
    }

    // Permission prompt callbacks and media access callbacks are separate
    // observations, not a permission database or a count of distinct origins.
    private sealed record PermissionDenials(int TabNumber, bool Selected, uint Prompts, uint Media);

    private PermissionDenials[] ReadPermissionDenials()
    {
        if (shuttingDown || windowClosed || !engine.IsReady) return [];
        var rows = new List<PermissionDenials>();
        for (int i = 0; i < tabs.Count; i++)
        {
            var tab = tabs[i];
            if (!AcceptTabEvent(tab)) continue;
            ulong id = tab.View.NativeHandle;
            if (id == 0 || CefNative.VeilCefClosed(id) != 0) continue;
            uint prompts = CefNative.VeilCefPermissionsDenied(id);
            uint media = CefNative.VeilCefMediaPermissionsDenied(id);
            rows.Add(new PermissionDenials(i + 1, ReferenceEquals(active, tab), prompts, media));
        }
        return rows.ToArray();
    }

    private void RenderPermissionDenials(StackPanel details, Tab tab, object epoch)
    {
        details.Children.Add(new TextBlock
        {
            Text = "Observed denial callbacks for live tabs in this window. Zero does not establish permission availability. Closed tabs are excluded on refresh.",
            TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 12)
        });
        var snapshot = ReadPermissionDenials();
        if (snapshot.Length == 0)
            details.Children.Add(new TextBlock { Text = "No live tab counters available." });
        foreach (var row in snapshot)
        {
            details.Children.Add(new TextBlock
            {
                Tag = row,
                Text = $"Tab {row.TabNumber}{(row.Selected ? " (current)" : "")}: {row.Prompts} denied prompts; {row.Media} denied media requests",
                TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 8)
            });
        }
        var refresh = new Button { Content = "Refresh permission counts", Tag = "refresh-permission-counts",
            HorizontalAlignment = HorizontalAlignment.Left };
        refresh.Click += (_, _) =>
        {
            if (IsCurrentInternalRender(tab, "veil://settings/permissions", epoch) && CanShowInternalPage(tab))
                RenderInternalPage(tab);
        };
        details.Children.Add(refresh);
    }

    // Read-only synthetic metadata; the shared fixture profile is not a
    // per-tab cookie jar. No cookie values or protected profile are exposed.
    private sealed record SiteDataSnapshot(string[] Domains, double? UsageBytes);

    private bool CanReadFixtureSiteData(Tab tab) =>
        fixture is not null && engine.IsReady && CanShowInternalPage(tab) &&
        tab.View.SiteDataSupport == SiteDataCapabilities.CefTabFixture &&
        IsFixtureBookmarkUrl(tab.View.Source);

    private bool CanPublishSiteData(Tab tab, object epoch, ulong id, ulong navigation, string source) =>
        IsCurrentInternalRender(tab, "veil://settings/site-data", epoch) &&
        CanReadFixtureSiteData(tab) && tab.View.NativeHandle == id &&
        tab.LastNavigationId == navigation && tab.View.Source == source;

    private async Task ReadFixtureSiteDataAsync(Tab tab, object epoch, Button scan, TextBlock output, StackPanel actions)
    {
        if (siteDataReadInFlight || siteDataMutationInFlight || !IsCurrentInternalRender(tab, "veil://settings/site-data", epoch) ||
            !CanReadFixtureSiteData(tab)) return;
        ulong id = tab.View.NativeHandle, navigation = tab.LastNavigationId;
        string source = tab.View.Source;
        string origin = new Uri(source).GetLeftPart(UriPartial.Authority);
        bool Current() => CanPublishSiteData(tab, epoch, id, navigation, source);
        siteDataReadInFlight = true;
        scan.IsEnabled = false;
        actions.Children.Clear();
        output.Tag = null;
        output.Text = "Reading synthetic site data...";
        try
        {
            var reader = (IEngineSiteDataReader)tab.View;
            var domains = await reader.GetCookieDomainsAsync();
            if (!Current()) return;
            // Fail closed if the adapter ever returns metadata outside the fixture.
            if (domains.Any(domain => domain is not ("127.0.0.1" or "localhost")))
            {
                output.Text = "Cookie domain result outside the synthetic scope; unavailable.";
                return;
            }
            double? usage = await reader.GetOriginStorageUsageAsync(origin);
            if (!Current()) return;
            var snapshot = new SiteDataSnapshot(domains.Distinct(StringComparer.Ordinal)
                .OrderBy(domain => domain, StringComparer.Ordinal).ToArray(), usage);
            output.Tag = snapshot;
            string domainText = snapshot.Domains.Length == 0 ? "None observed" : string.Join(", ", snapshot.Domains);
            string usageText = snapshot.UsageBytes is { } bytes ? $"{bytes:N0} bytes" : "Unavailable";
            output.Text = $"Shared fixture cookie domains: {domainText}\nCurrent fixture origin storage usage: {usageText}";
            RenderCookieDomainActions(actions, tab, epoch, id, navigation, source, snapshot, scan, output);
        }
        catch (Exception error) when (error is InvalidOperationException or TimeoutException or ArgumentException)
        {
            if (Current()) output.Text = "Site data observation unavailable; retry explicitly.";
        }
        finally
        {
            siteDataReadInFlight = false;
            if (Current()) scan.IsEnabled = true;
        }
    }

    private void RenderFixtureSiteData(StackPanel details, Tab tab, object epoch)
    {
        if (!CanReadFixtureSiteData(tab))
        {
            details.Children.Add(new TextBlock
            {
                Text = "Site data observation unavailable outside a loaded, authorized synthetic fixture.",
                TextWrapping = TextWrapping.Wrap
            });
            return;
        }
        details.Children.Add(new TextBlock
        {
            Text = "Cookie domains are shared within the synthetic profile. Usage is for the preserved current origin. Only observed fixture cookie domains and the preserved origin storage can be cleared; no cookie values are shown.",
            TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 8)
        });
        var output = new TextBlock { Text = "Not yet observed.", Name = "FixtureSiteDataResult",
            TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 8, 0, 12) };
        var scan = new Button { Content = "Read fixture site data", Tag = "read-fixture-site-data",
            HorizontalAlignment = HorizontalAlignment.Left };
        var actions = new StackPanel();
        scan.Click += (_, _) =>
        {
            if (siteDataReadInFlight || siteDataMutationInFlight ||
                !IsCurrentInternalRender(tab, "veil://settings/site-data", epoch)) return;
            siteDataReadTask = ReadFixtureSiteDataAsync(tab, epoch, scan, output, actions);
        };
        details.Children.Add(scan);
        details.Children.Add(output);
        details.Children.Add(actions);
    }

    // Exact domain deletion only. Bind confirmation to the displayed
    // snapshot and revoke it on cancel, a new selection or rerender.
    private void RenderCookieDomainActions(StackPanel actions, Tab tab, object epoch, ulong id,
        ulong navigation, string source, SiteDataSnapshot snapshot, Button scan, TextBlock output)
    {
        actions.Children.Clear();
        var confirmation = new StackPanel();
        object? confirmationToken = null;
        bool CurrentSnapshot() => !siteDataReadInFlight && !siteDataMutationInFlight &&
            ReferenceEquals(output.Tag, snapshot) && CanPublishSiteData(tab, epoch, id, navigation, source);
        foreach (string domain in snapshot.Domains)
        {
            var choose = new Button { Content = $"Delete cookies for {domain}", Tag = $"delete-domain:{domain}",
                HorizontalAlignment = HorizontalAlignment.Left, Margin = new Thickness(0, 0, 0, 6) };
            choose.Click += (_, _) =>
            {
                if (!CurrentSnapshot() || domain is not ("127.0.0.1" or "localhost")) return;
                var token = confirmationToken = new object();
                confirmation.Children.Clear();
                confirmation.Children.Add(new TextBlock
                {
                    Text = $"Delete all synthetic cookies for {domain} in the shared fixture profile? Other tabs may be affected.",
                    TextWrapping = TextWrapping.Wrap
                });
                var confirm = new Button { Content = $"Confirm deletion: {domain}", Tag = "confirm-domain-delete",
                    HorizontalAlignment = HorizontalAlignment.Left };
                var cancel = new Button { Content = "Cancel", Tag = "cancel-domain-delete",
                    HorizontalAlignment = HorizontalAlignment.Left };
                cancel.Click += (_, _) =>
                {
                    if (!CurrentSnapshot() || !ReferenceEquals(confirmationToken, token)) return;
                    confirmationToken = null;
                    confirmation.Children.Clear();
                };
                confirm.Click += (_, _) =>
                {
                    if (!CurrentSnapshot() || !ReferenceEquals(confirmationToken, token)) return;
                    confirmationToken = null;
                    siteDataMutationTask = DeleteFixtureCookieDomainAsync(tab, epoch, id, navigation, source,
                        domain, snapshot, scan, output, actions);
                };
                confirmation.Children.Add(confirm);
                confirmation.Children.Add(cancel);
            };
            actions.Children.Add(choose);
        }
        if (snapshot.UsageBytes is double usage && double.IsFinite(usage) && usage >= 0)
        {
            string origin = new Uri(source).GetLeftPart(UriPartial.Authority);
            var clear = new Button { Content = $"Clear site storage for {origin}", Tag = "clear-origin-storage",
                HorizontalAlignment = HorizontalAlignment.Left, Margin = new Thickness(0, 0, 0, 6) };
            clear.Click += (_, _) =>
            {
                if (!CurrentSnapshot()) return;
                var token = confirmationToken = new object();
                confirmation.Children.Clear();
                confirmation.Children.Add(new TextBlock
                {
                    Text = $"Clear local storage, IndexedDB, Cache Storage and other supported site storage for {origin}? This can affect other tabs on this origin. Cookies and profile HTTP cache are excluded.",
                    TextWrapping = TextWrapping.Wrap
                });
                var confirmStorage = new Button { Content = "Confirm site storage clear", Tag = "confirm-origin-clear",
                    HorizontalAlignment = HorizontalAlignment.Left };
                var cancelStorage = new Button { Content = "Cancel", Tag = "cancel-origin-clear",
                    HorizontalAlignment = HorizontalAlignment.Left };
                cancelStorage.Click += (_, _) =>
                {
                    if (!CurrentSnapshot() || !ReferenceEquals(confirmationToken, token)) return;
                    confirmationToken = null;
                    confirmation.Children.Clear();
                };
                confirmStorage.Click += (_, _) =>
                {
                    if (!CurrentSnapshot() || !ReferenceEquals(confirmationToken, token)) return;
                    confirmationToken = null;
                    originStorageMutationTask = ClearFixtureOriginStorageAsync(tab, epoch, id, navigation,
                        source, snapshot, scan, output, actions);
                };
                confirmation.Children.Add(confirmStorage);
                confirmation.Children.Add(cancelStorage);
            };
            actions.Children.Add(clear);
        }
        actions.Children.Add(confirmation);
    }

    private async Task<int?> DeleteFixtureCookieDomainAsync(Tab tab, object epoch, ulong id, ulong navigation,
        string source, string domain, SiteDataSnapshot snapshot, Button scan, TextBlock output, StackPanel actions)
    {
        bool Current() => CanPublishSiteData(tab, epoch, id, navigation, source);
        if (siteDataReadInFlight || siteDataMutationInFlight || !Current() ||
            !ReferenceEquals(output.Tag, snapshot) || domain is not ("127.0.0.1" or "localhost") ||
            !snapshot.Domains.Contains(domain, StringComparer.Ordinal)) return null;
        siteDataMutationInFlight = true;
        scan.IsEnabled = false;
        // Invalidate snapshot before dispatch; no action can reuse it.
        output.Tag = null;
        actions.Children.Clear();
        output.Text = "Requesting exact fixture cookie deletion...";
        try
        {
            int? count = await ((IEngineSiteDataWriter)tab.View).DeleteCookieDomainAsync(domain, Current);
            if (Current())
                output.Text = count is { } requests
                    ? $"Issued {requests} deletion requests for {domain}. Read again to verify observed state."
                    : "Deletion authorization expired. Read again; completion is not established.";
            return count;
        }
        catch (Exception error) when (error is InvalidOperationException or TimeoutException or ArgumentException)
        {
            if (Current()) output.Text = "Deletion result unavailable; some requests may have been issued. Read again.";
            return null;
        }
        finally
        {
            siteDataMutationInFlight = false;
            if (Current()) scan.IsEnabled = true;
        }
    }

    // Exact preserved-origin storage clear. No user-supplied origin or
    // storage type list. Native authorization is rechecked before CDP dispatch.
    private async Task<bool> ClearFixtureOriginStorageAsync(Tab tab, object epoch, ulong id, ulong navigation,
        string source, SiteDataSnapshot snapshot, Button scan, TextBlock output, StackPanel actions)
    {
        bool Current() => CanPublishSiteData(tab, epoch, id, navigation, source);
        if (siteDataReadInFlight || siteDataMutationInFlight || !Current() ||
            !ReferenceEquals(output.Tag, snapshot) || snapshot.UsageBytes is not double bytes ||
            !double.IsFinite(bytes) || bytes < 0 || !IsFixtureBookmarkUrl(source)) return false;
        string origin = new Uri(source).GetLeftPart(UriPartial.Authority);
        siteDataMutationInFlight = true;
        scan.IsEnabled = false;
        output.Tag = null;
        actions.Children.Clear();
        output.Text = "Requesting exact fixture origin storage clear...";
        try
        {
            bool cleared = await ((IEngineSiteDataWriter)tab.View).ClearOriginStorageAsync(origin, Current);
            if (Current())
                output.Text = cleared
                    ? "Storage clear command completed. Read again to observe remaining usage."
                    : "Storage clear authorization expired; read again to establish state.";
            return cleared;
        }
        catch (Exception error) when (error is InvalidOperationException or TimeoutException or ArgumentException)
        {
            if (Current()) output.Text = "Storage clear result unavailable; changes may already have been applied. Read again.";
            return false;
        }
        finally
        {
            siteDataMutationInFlight = false;
            if (Current()) scan.IsEnabled = true;
        }
    }

    // Static descriptions of implemented development boundaries, not
    // live product policy readback or editable protected settings.
    private static (string Label, string Value)[] InternalRows(string url) => url switch
    {
        "veil://settings" =>
        [
            ("Mode", "CEF development host; settings preview"),
            ("Settings storage", "Product settings are not connected"),
            ("Profile", "Temporary development profile only")
        ],
        "veil://settings/security" =>
        [
            ("Protected profile", "Not connected"),
            ("Product startup", "CEF product activation remains disabled"),
            ("Popups and downloads", "Denied by development policy"),
            ("Private contexts", "Unavailable in this development engine")
        ],
        "veil://settings/network" =>
        [
            ("Navigation", "Local HTTP test URLs only"),
            ("Engine configuration", "Default fixture network settings only"),
            ("DNS over HTTPS / proxy", "Product configuration not connected")
        ],
        "veil://settings/search" =>
        [
            ("Address bar", "Exact internal routes or local HTTP test URLs"),
            ("Search provider", "Not connected; no external search requests"),
            ("Search suggestions", "Not connected")
        ],
        "veil://settings/site-data" =>
        [
            ("Development storage", "Temporary development profile"),
            ("Site-data operations", "Restricted to authorized synthetic fixtures"),
            ("Protected profile data", "Not connected; no data listed or modified here")
        ],
        "veil://bookmarks" => [("Storage", "Synthetic fixture bookmarks; memory only")],
        "veil://history" => [("Storage", "Synthetic fixture visits; memory only")],
        "veil://downloads" =>
        [
            ("Download policy", "Browser downloads denied in the development host"),
            ("Scope", "Live tabs in this window only; counts are not a file history"),
            ("Download vault", "Protected product vault is not connected")
        ],
        "veil://settings/permissions" =>
        [
            ("Site permission prompts", "Denied by development policy"),
            ("Camera and microphone", "Denied by development policy"),
            ("Permission exceptions", "Not connected; no changes permitted here")
        ],
        "veil://about" =>
        [
            ("Engine", "CEF development host"),
            ("Product browser", "Existing WebView2 engine unchanged"),
            ("Runtime verification", "Interactive validation remains required")
        ],
        _ => []
    };

    private bool IsCurrentInternalRender(Tab tab, string url, object epoch) =>
        ReferenceEquals(internalRenderEpoch, epoch) && AcceptTabEvent(tab) &&
        ReferenceEquals(active, tab) && tab.InternalPage == url &&
        internalPanel.Visibility == Visibility.Visible;

    private void RenderInternalPage(Tab tab)
    {
        var epoch = internalRenderEpoch = new();
        internalBody.Children.Clear();
        internalPanel.Visibility = Visibility.Collapsed;
        if (tab.InternalPage is not { } url || InternalTitle(url) is not { } title ||
            !AcceptTabEvent(tab) || !ReferenceEquals(active, tab)) return;

        var heading = new TextBlock { Text = title, FontSize = 26, FontWeight = FontWeights.Bold };
        AutomationProperties.SetHeadingLevel(heading, AutomationHeadingLevel.Level1);
        internalBody.Children.Add(heading);
        internalBody.Children.Add(new TextBlock
        {
            Text = url == "veil://downloads" ? "Development preview • download denial diagnostics" :
                url == "veil://settings" ? "Development preview • session appearance and policy descriptions" :
                IsLibraryRoute(url) ? "Development preview • fixture data only" :
                "Development preview • read-only policy descriptions",
            TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 8, 0, 16)
        });
        var columns = new Grid();
        columns.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(190) });
        columns.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        var navigation = new StackPanel { Margin = new Thickness(0, 0, 16, 0) };
        foreach (string route in InternalRoutes)
        {
            var link = new Button
            {
                Content = InternalTitle(route), Tag = route, ToolTip = route,
                IsEnabled = route != url, HorizontalContentAlignment = HorizontalAlignment.Left,
                Margin = new Thickness(0, 0, 0, 6), Padding = new Thickness(8, 6, 8, 6)
            };
            AutomationProperties.SetItemStatus(link, route == url ? "Current page" : "Other page");
            link.Click += (_, _) =>
            {
                if (IsCurrentInternalRender(tab, url, epoch)) TryShowInternalPage(tab, route);
            };
            navigation.Children.Add(link);
        }
        var details = new StackPanel();
        foreach (var row in InternalRows(url))
        {
            details.Children.Add(new TextBlock { Text = row.Label, FontWeight = FontWeights.SemiBold,
                TextWrapping = TextWrapping.Wrap });
            details.Children.Add(new TextBlock { Text = row.Value, TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 3, 0, 14) });
        }
        if (url == "veil://settings") RenderChromePreferences(details, tab, epoch);
        if (IsLibraryRoute(url)) RenderFixtureLibrary(details, tab, url, epoch);
        if (url == "veil://downloads") RenderDownloadDenials(details, tab, epoch);
        if (url == "veil://settings/network") RenderNetworkDiagnostic(details, tab, epoch);
        if (url == "veil://settings/permissions") RenderPermissionDenials(details, tab, epoch);
        if (url == "veil://settings/site-data") RenderFixtureSiteData(details, tab, epoch);
        Grid.SetColumn(details, 1);
        columns.Children.Add(navigation);
        columns.Children.Add(details);
        internalBody.Children.Add(columns);
        var backToPage = new Button { Content = "Return to web page", HorizontalAlignment = HorizontalAlignment.Left,
            Margin = new Thickness(0, 16, 0, 0) };
        backToPage.Click += (_, _) =>
        {
            if (IsCurrentInternalRender(tab, url, epoch)) ReturnFromInternalPage(tab);
        };
        internalBody.Children.Add(backToPage);
        internalPanel.ScrollToTop();
        internalPanel.Visibility = Visibility.Visible;
    }

    private void NavigateAddress()
    {
        if (active is not { } tab || !AcceptTabEvent(tab)) return;
        string requested = address.Text;
        if (requested.StartsWith("veil:", StringComparison.OrdinalIgnoreCase))
        {
            if (!TryShowInternalPage(tab, requested))
            {
                address.Text = tab.InternalPage ?? tab.View.Source;
                status.Text = "Unknown or unavailable development internal page.";
            }
            return; // Never pass an internal address to CEF.
        }
        if (tab.InternalPage is not { } previous)
        {
            WithActive(view => view.Navigate(requested));
            return;
        }
        // Existing adapter remains the authoritative loopback validator.
        try
        {
            tab.InternalPage = null;
            tab.View.Navigate(requested);
            ClearInternalTrail(tab);
            tab.Header.Content = "New tab";
            tab.TitleRefreshPending = true;
            Select(tab);
        }
        catch (Exception error) when (error is ArgumentException or InvalidOperationException)
        {
            tab.InternalPage = previous;
            Select(tab);
            status.Text = error.Message;
        }
    }

    private void RequestClose(Tab tab)
    {
        if (tab.Closing || !ReferenceEquals(tab.Owner, this) || !tabs.Contains(tab)) return;
        tab.Closing = true;
        tab.View.BrowserShortcutRequested = null;
        tab.View.InvalidateFixtureLoginContext();
        tab.PendingNavigationId = 0;
        tab.PendingNavigationUrl = "";
        if (ReferenceEquals(active, tab)) ShowFindBar(false);
        tab.ClosingId = tab.View.NativeHandle;
        tab.Header.IsEnabled = false;
        UpdateTabAccessibility(tab, ReferenceEquals(active, tab));
        CefNative.VeilCefCancelOwnedAttachment(tab.ClosingId);
        CefNative.VeilCefTryClose(tab.ClosingId);
        RefreshToolbar();
    }

    private void BeginShutdown()
    {
        if (shuttingDown) return;
        libraryLifetime.Revoke();
        shuttingDown = true;
        fixtureMigrationDestination.Retire();
        fixtureMigrationDialog?.Close();
        bookmarks.Clear();
        bookmarkList.Items.Clear();
        ClearFixtureHistory();
        SetBrowserFullscreen(false);
        ShowFindBar(false);
        foreach (var tab in tabs.ToArray()) RequestClose(tab);
        session.CloseFixtureChildren(this);
    }

    private void RefreshToolbar()
    {
        var live = active is { Closing: false } tab && tab.View.NativeHandle != 0 &&
                   CefNative.VeilCefClosed(tab.View.NativeHandle) == 0;
        bool nativeLive = live && active!.InternalPage is null;
        if (active is not { Closing: false, InternalPage: not null } || shuttingDown)
        {
            if (internalPanel.Visibility != Visibility.Collapsed)
            {
                internalRenderEpoch = new();
                internalPanel.Visibility = Visibility.Collapsed;
                internalBody.Children.Clear();
            }
        }
        go.IsEnabled = address.IsEnabled = live && !shuttingDown;
        // This observation is local to this synchronous presentation pass.
        // Command handlers continue to check CanShowInternalPage themselves.
        bool canShowInternal = active is { } settingsTab && CanShowInternalPage(settingsTab);
        reload.IsEnabled = !shuttingDown && (nativeLive || canShowInternal);
        settingsOpen.IsEnabled = downloadsOpen.IsEnabled = canShowInternal;
        stop.IsEnabled = active is { } selected && CanStopNavigation(selected);
        findOpen.IsEnabled = fixture is not null && nativeLive && !shuttingDown;
        findSearch.IsEnabled = findOpen.IsEnabled && !findInFlight && active!.PendingNavigationId == 0;
        back.IsEnabled = !shuttingDown && active is { } historyTab &&
            ((canShowInternal && CanStepObservedInternalHistory(historyTab, -1)) ||
             (nativeLive && historyTab.View.CanGoBack));
        forward.IsEnabled = !shuttingDown && active is { } forwardTab &&
            ((canShowInternal && CanStepObservedInternalHistory(forwardTab, 1)) ||
             (nativeLive && forwardTab.View.CanGoForward));
        close.IsEnabled = active is { Closing: false } && !shuttingDown;
        double zoom = nativeLive && !shuttingDown ? active!.View.ZoomFactor : double.NaN;
        bool zoomKnown = double.IsFinite(zoom) && zoom > 0;
        UpdateZoomPresentation(zoomKnown ? Math.Round(zoom * 100) : null);
        zoomOut.IsEnabled = zoomKnown && zoom > 0.5 + 1e-6;
        zoomIn.IsEnabled = zoomKnown && zoom < 3.0 - 1e-6;
        zoomReset.IsEnabled = zoomKnown;
        bool pageFullscreen = nativeLive && !shuttingDown && active!.View.IsPageFullScreen == true;
        pageFullscreenExit.Visibility = pageFullscreen ? Visibility.Visible : Visibility.Collapsed;
        pageFullscreenExit.IsEnabled = pageFullscreen && !pageExitPending;
        fullscreenNotice.Text = pageFullscreen ? "Page requested full screen; host controls remain available." : "";
        fullscreenToggle.IsEnabled = !shuttingDown;
        RefreshBookmarkControls();
        RefreshHistoryControls();
        // One current capacity observation for both buttons; commands still
        // recheck the authoritative live capacity when invoked.
        bool canAddView = !shuttingDown && session.CanAddView;
        add.IsEnabled = canAddView;
        newWindow.IsEnabled = CanUseWindowShortcut && session.HasWindowSlot && canAddView;
        // Read the selected live view only. A denial is informational, not
        // a deferred popup request or a permission to replay the target URL.
        uint blocked = nativeLive && !shuttingDown ? CefNative.VeilCefPopupsBlocked(active!.View.NativeHandle) : 0;
        UpdatePopupPresentation(blocked);
        var diagnostic = nativeLive && !shuttingDown ? active!.NetworkDiagnostic : null;
        networkNotice.Text = diagnostic is { ShowNotice: true } ? diagnostic.Detail : "";
        networkNotice.Visibility = networkNotice.Text.Length == 0 ? Visibility.Collapsed : Visibility.Visible;
    }

    private bool UpdateZoomPresentation(double? roundedPercent)
    {
        if (displayedZoomPercent == roundedPercent) return false;
        displayedZoomPercent = roundedPercent;
        zoomLabel.Text = roundedPercent is { } percent ? $"{percent}%" : "";
        return true;
    }

    private bool UpdatePopupPresentation(uint blocked)
    {
        if (displayedPopupCount == blocked) return false;
        displayedPopupCount = blocked;
        popupNotice.Text = blocked == 0 ? "" : $"Popups blocked in this tab: {blocked}";
        popupNotice.Visibility = blocked == 0 ? Visibility.Collapsed : Visibility.Visible;
        return true;
    }

    // The CEF pump and close checks still run every tick. Title callbacks
    // only mark the tab dirty, with a bounded fallback for missed callbacks
    // (including those occurring before the HWND is initialized).
    private static readonly long TitleRefreshInterval = Math.Max(1L, System.Diagnostics.Stopwatch.Frequency / 4);

    private bool RefreshTabTitle(Tab tab, long now)
    {
        if (!AcceptTabEvent(tab) || tab.InternalPage is not null || tab.View.NativeHandle == 0 ||
            (!tab.TitleRefreshPending && now < tab.NextTitleRefresh)) return false;
        tab.TitleRefreshPending = false;
        tab.NextTitleRefresh = now + TitleRefreshInterval;
        if (tab.View.DocumentTitle is { Length: > 0 } title && !Equals(tab.Header.Content, title))
        {
            tab.Header.Content = title;
            UpdateTabAccessibility(tab, ReferenceEquals(active, tab));
        }
        return true;
    }

    private void Tick()
    {
        long now = System.Diagnostics.Stopwatch.GetTimestamp();
        // The session serializes ticks. Keep a stable snapshot while closing
        // views, but release the references before running any fixture action.
        tickTabs.AddRange(tabs);
        try
        {
            foreach (var tab in tickTabs)
            {
                if (!ReferenceEquals(tab.Owner, this)) continue;
                if (tab.Closing && CefNative.VeilCefReadyToClose(tab.ClosingId) != 0)
                {
                    tab.View.Dispose();
                    pages.Children.Remove(tab.View.Element);
                    strip.Children.Remove(tab.Header);
                    int removedIndex = tabs.IndexOf(tab);
                    tabs.RemoveAt(removedIndex);
                    tab.Owner = null;
                    if (tab.ClosingId != 0) retired.Add(tab.ClosingId);
                    if (ReferenceEquals(active, tab))
                    {
                        active = null;
                        var next = AdjacentTab(removedIndex);
                        if (next is not null && !shuttingDown) Select(next);
                        else
                        {
                            address.Clear();
                            status.Text = "";
                        }
                    }
                    continue;
                }
                RefreshTabTitle(tab, now);
            }
        }
        finally { tickTabs.Clear(); }
        retired.RemoveAll(static id => CefNative.VeilCefClosed(id) != 0);
        if (shuttingDown && tabs.Count == 0 && retired.Count == 0)
        {
            allowWindowClose = true;
            if (!windowClosed) window.Close();
            return;
        }
        if (active is { Closing: false, InternalPage: null } current)
        {
            var source = current.View.Source;
            if (source != current.LastSource && !address.IsKeyboardFocusWithin)
            {
                address.Text = source;
                current.LastSource = source;
            }
        }
        RefreshToolbar();
        if (fixture is not null && !shuttingDown) RunFixture();
    }

    private static bool ProbeFixtureChromePreferencesCodec()
    {
        foreach (bool compact in new[] { false, true })
        foreach (bool zoom in new[] { false, true })
        {
            var expected = new ChromePreferences(compact, zoom);
            var bytes = ChromePreferencesCodec.Encode(expected);
            if (bytes.Length > ChromePreferencesCodec.MaximumBytes ||
                !ChromePreferencesCodec.TryDecode(bytes, out var decoded) || decoded != expected ||
                !bytes.SequenceEqual(ChromePreferencesCodec.Encode(expected))) return false;
            // All proper prefixes of the emitted canonical object are invalid.
            for (int length = 0; length < bytes.Length; length++)
                if (ChromePreferencesCodec.TryDecode(bytes.AsMemory(0, length), out var truncated) ||
                    truncated is not null) return false;
        }

        string[] invalid =
        [
            "{}",
            "null",
            "[]",
            "{\"version\":2,\"compactTabs\":false,\"showZoomControls\":true}",
            "{\"version\":1.0,\"compactTabs\":false,\"showZoomControls\":true}",
            "{\"version\":\"1\",\"compactTabs\":false,\"showZoomControls\":true}",
            "{\"version\":1,\"compactTabs\":false}",
            "{\"version\":1,\"compactTabs\":0,\"showZoomControls\":true}",
            "{\"version\":1,\"compactTabs\":null,\"showZoomControls\":true}",
            "{\"version\":1,\"compactTabs\":false,\"showZoomControls\":\"true\"}",
            "{\"version\":1,\"version\":1,\"compactTabs\":false,\"showZoomControls\":true}",
            "{\"version\":1,\"compactTabs\":false,\"compactTabs\":true,\"showZoomControls\":true}",
            "{\"version\":1,\"compactTabs\":false,\"showZoomControls\":true,\"showZoomControls\":false}",
            "{\"version\":1,\"compactTabs\":false,\"showZoomControls\":true,\"startupEnabled\":true}",
            "{\"version\":1,\"compactTabs\":false,\"showZoomControls\":true,\"network\":{}}",
            "{\"version\":1,\"compactTabs\":false,\"showZoomControls\":true} {}",
            "{\"version\":1,\"compactTabs\":false,\"showZoomControls\":true,}",
            "{\"version\":1,\"compactTabs\":{\"nested\":true},\"showZoomControls\":true}",
            "{\"version\":1,\"CompactTabs\":false,\"showZoomControls\":true}"
        ];
        foreach (string input in invalid)
            if (ChromePreferencesCodec.TryDecode(Encoding.UTF8.GetBytes(input), out var rejected) ||
                rejected is not null) return false;
        if (ChromePreferencesCodec.TryDecode(new byte[ChromePreferencesCodec.MaximumBytes + 1], out var oversized) ||
            oversized is not null) return false;

        // Valid reordered properties remain supported without accepting extras.
        return ChromePreferencesCodec.TryDecode(
            Encoding.UTF8.GetBytes("{\"showZoomControls\":false,\"version\":1,\"compactTabs\":true}"),
            out var reordered) && reordered == new ChromePreferences(true, false);
    }

    private static bool ProbeFixtureChromePreferencesTransaction()
    {
        var defaults = new ChromePreferences();
        var changed = new ChromePreferences(true, false);
        var initial = ChromePreferencesCodec.Encode(defaults);
        var store = new FixtureChromePreferencesStore(initial);
        // Verify that both constructor and read snapshots own their bytes.
        initial[0] = 0;
        var copy = store.Read();
        copy.Payload[0] = 0;
        var writer = new FixtureChromePreferencesTransaction(store);
        var other = new FixtureChromePreferencesTransaction(store);
        if (writer.TrySave(changed, static () => true) ||
            !writer.TryRestore(static () => true) || writer.Current != defaults ||
            !other.TryRestore(static () => true) || other.Current != defaults) return false;
        var baseline = store.Read();
        bool Unchanged() => writer.Current == defaults && store.Read().Revision == baseline.Revision &&
            store.Read().Payload.SequenceEqual(baseline.Payload);

        if (writer.TrySave(changed, static () => false) || !Unchanged()) return false;
        int checks = 0;
        if (writer.TrySave(changed, () => ++checks == 1) || checks != 2 || !Unchanged()) return false;
        store.RejectWrite = true;
        if (writer.TrySave(changed, static () => true) || !Unchanged()) return false;
        store.RejectWrite = false;
        if (writer.TrySave(changed, static () => throw new InvalidOperationException()) || !Unchanged()) return false;
        bool nestedAccepted = false;
        if (!writer.TrySave(changed, () =>
            {
                nestedAccepted |= writer.TryRestore(static () => true);
                return true;
            }) || nestedAccepted || writer.Current != changed) return false;
        var committed = store.Read();
        if (committed.Revision != baseline.Revision + 1 ||
            !committed.Payload.SequenceEqual(ChromePreferencesCodec.Encode(changed)) ||
            other.TrySave(defaults, static () => true) || other.Current != defaults ||
            other.TryRestore(static () => false) || other.Current != defaults ||
            !other.TryRestore(static () => true) || other.Current != changed) return false;

        var fresh = new FixtureChromePreferencesTransaction(store);
        if (!fresh.TryRestore(static () => true) || fresh.Current != changed) return false;
        int retireChecks = 0;
        if (fresh.TrySave(defaults, () =>
            {
                if (++retireChecks == 2) store.Retire();
                return true;
            }) || retireChecks != 2 || fresh.Current != changed ||
            fresh.TryRestore(static () => true) ||
            store.Read().Revision != committed.Revision ||
            !store.Read().Payload.SequenceEqual(committed.Payload)) return false;

        foreach (byte[] bad in new[] { Array.Empty<byte>(), Encoding.UTF8.GetBytes("{}") })
        {
            var invalid = new FixtureChromePreferencesStore(bad);
            var transaction = new FixtureChromePreferencesTransaction(invalid);
            if (transaction.TryRestore(static () => true) || transaction.Current is not null ||
                transaction.TrySave(defaults, static () => true) ||
                invalid.Read().Revision != 0 || !invalid.Read().Payload.SequenceEqual(bad)) return false;
        }
        return true;
    }

    private bool ProbeFixtureLibraryMigration(string firstUrl, string secondUrl)
    {
        var instant = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        var firstEntry = new PageEntry("First bookmark", firstUrl, instant);
        var secondEntry = new PageEntry("Second bookmark", secondUrl, instant.AddMinutes(1));
        var repeat = firstEntry with { Visited = instant.AddMinutes(2) };
        var originalBookmarks = bookmarks.ToArray();
        var originalVisits = visits.ToArray();
        var originals = new List<PageEntry> { firstEntry, secondEntry };
        if (!TryPlanFixtureLibraryMigration(originals, new[] { firstEntry, repeat, secondEntry }, out var plan) ||
            plan is null || plan.Bookmarks.Count != 2 || plan.Visits.Count != 3 ||
            plan.Bookmarks[0] != new FixtureBookmark(firstEntry.Title, firstUrl) ||
            plan.Bookmarks[1] != new FixtureBookmark(secondEntry.Title, secondUrl) ||
            plan.Visits[0].Visited != instant || plan.Visits[1].Visited != repeat.Visited ||
            plan.Visits[0].Url != plan.Visits[1].Url || plan.Visits[2].Title != secondEntry.Title) return false;
        originals.Clear();
        if (plan.Bookmarks.Count != 2 || plan.Visits.Count != 3) return false;

        PageEntry[] invalid =
        [
            firstEntry with { FolderId = Guid.Empty },
            firstEntry with { Title = "" },
            firstEntry with { Title = new string('x', 121) },
            firstEntry with { Title = "bad\nname" },
            firstEntry with { Url = "https://example.invalid/" },
            firstEntry with { Url = "file:///fixture.txt" },
            firstEntry with { Url = "veil://settings" },
            firstEntry with { Url = "javascript:void(0)" },
            firstEntry with { Url = firstUrl + "\n" },
            firstEntry with { Url = " " + firstUrl },
            firstEntry with { Url = new UriBuilder(firstUrl) { UserName = "fixture" }.Uri.AbsoluteUri },
            firstEntry with { Url = new UriBuilder(firstUrl) { Port = new Uri(firstUrl).Port == 65535 ? 65534 : 65535 }.Uri.AbsoluteUri }
        ];
        foreach (var entry in invalid)
        {
            if (TryPlanFixtureLibraryMigration(new[] { firstEntry, entry }, Array.Empty<PageEntry>(), out var badBookmark) ||
                badBookmark is not null ||
                TryPlanFixtureLibraryMigration(Array.Empty<PageEntry>(), new[] { firstEntry, entry }, out var badVisit) ||
                badVisit is not null) return false;
        }
        if (TryPlanFixtureLibraryMigration(new[] { firstEntry, firstEntry }, Array.Empty<PageEntry>(), out var duplicate) ||
            duplicate is not null ||
            TryPlanFixtureLibraryMigration(Enumerable.Repeat(firstEntry, FixtureBookmarkLimit + 1).ToArray(),
                Array.Empty<PageEntry>(), out var tooManyBookmarks) || tooManyBookmarks is not null ||
            TryPlanFixtureLibraryMigration(Array.Empty<PageEntry>(),
                Enumerable.Repeat(firstEntry, FixtureHistoryLimit + 1).ToArray(), out var tooManyVisits) ||
            tooManyVisits is not null) return false;
        if (!TryPlanFixtureLibraryMigration(Array.Empty<PageEntry>(), Array.Empty<PageEntry>(), out var empty) ||
            empty is null || empty.Bookmarks.Count != 0 || empty.Visits.Count != 0) return false;
        return bookmarks.SequenceEqual(originalBookmarks) && visits.SequenceEqual(originalVisits);
    }

    private bool ProbeFixtureMigrationReviewPanel(string firstUrl, string secondUrl)
    {
        var time = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        var folder = Guid.NewGuid();
        var first = new PageEntry("Fixture bookmark", firstUrl, time, folder);
        var entries = new List<PageEntry> { first };
        CefLibraryProjection Source() => new(entries, [new PageEntry("Visit", secondUrl, time)],
            [new BookmarkFolder(folder, "Fixture")]);
        bool live = true;
        bool Authorized() => live && fixture is not null && session.IsFixture &&
            !shuttingDown && !windowClosed && engine.IsReady;
        var store = new CefLibraryMigrationStore(IsFixtureBookmarkUrl);
        var before = store.Read();
        var canceled = new FixtureMigrationReviewPanel(store, Source, Authorized);
        if (!canceled.ConfirmButton.IsEnabled || !canceled.Summary.Text.Contains("+1")) return false;
        canceled.CancelButton.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        canceled.ConfirmButton.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        if (canceled.Committed || !ReferenceEquals(store.Read(), before)) return false;
        var changed = new FixtureMigrationReviewPanel(store, Source, Authorized);
        entries[0] = first with { Title = "Changed" };
        changed.ConfirmButton.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        if (changed.Committed || !ReferenceEquals(store.Read(), before)) return false;
        entries[0] = first;
        var revoked = new FixtureMigrationReviewPanel(store, Source, Authorized);
        live = false;
        revoked.ConfirmButton.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        if (revoked.Committed || !ReferenceEquals(store.Read(), before)) return false;
        live = true;
        var accepted = new FixtureMigrationReviewPanel(store, Source, Authorized);
        accepted.ConfirmButton.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        var after = store.Read();
        accepted.ConfirmButton.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        if (!accepted.Committed || after.Revision != 1 || !ReferenceEquals(store.Read(), after) ||
            after.Data.Bookmarks.Count != 1 || after.Data.History.Count != 1 || after.Data.Folders.Count != 1) return false;
        var collision = new FixtureMigrationReviewPanel(store, Source, Authorized);
        collision.ConfirmButton.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        collision.Cancel();
        return !collision.ConfirmButton.IsEnabled && !collision.Committed && ReferenceEquals(store.Read(), after);
    }

    private bool ProbeSharedLibraryMigrationStore(string firstUrl, string secondUrl)
    {
        if (!ProbeFixtureMigrationReviewPanel(firstUrl, secondUrl)) return false;
        var root = Guid.NewGuid();
        var child = Guid.NewGuid();
        var other = Guid.NewGuid();
        var time = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        var first = new PageEntry("Folder bookmark", firstUrl, time, child);
        var second = new PageEntry("Second bookmark", secondUrl, time.AddMinutes(1), other);
        var visit = first with { FolderId = null };
        var repeat = visit with { Visited = time.AddMinutes(2) };
        bool Authorized() => fixture is not null && session.IsFixture && !shuttingDown &&
            !windowClosed && engine.IsReady;
        var store = new CefLibraryMigrationStore(IsFixtureBookmarkUrl);
        var initial = new CefLibraryProjection([first], [visit],
            [new BookmarkFolder(root, "Root"), new BookmarkFolder(child, "Child", root)]);
        var addition = new CefLibraryProjection([second], [repeat], [new BookmarkFolder(other, "Other")]);
        if (!store.TryAppend(store.Read(), initial, Authorized)) return false;
        var saved = store.Read();
        var collision = new CefLibraryProjection([], [repeat], [new BookmarkFolder(root, "Root")]);
        if (store.TryAppend(saved, collision, Authorized) || !ReferenceEquals(store.Read(), saved) ||
            !store.TryAppend(saved, addition, Authorized)) return false;
        var committed = store.Read();
        // Separate fixture destination exercises explicit preview/cancel/confirm.
        var reviewStore = new CefLibraryMigrationStore(IsFixtureBookmarkUrl);
        if (!reviewStore.TryAppend(reviewStore.Read(), initial, Authorized)) return false;
        var beforeReview = reviewStore.Read();
        if (reviewStore.Preview(collision, Authorized, out var blocked) != CefMigrationPreviewStatus.FolderCollision ||
            blocked is not null ||
            reviewStore.Preview(addition, Authorized, out var preview) != CefMigrationPreviewStatus.Ready ||
            preview is null || preview.Bookmarks != 1 || preview.Visits != 1 || preview.Folders != 1 ||
            preview.ResultBookmarks != 2 || preview.ResultVisits != 2 || preview.ResultFolders != 3 ||
            !ReferenceEquals(reviewStore.Read(), beforeReview) || !reviewStore.Cancel(preview) ||
            reviewStore.Confirm(preview, addition, Authorized) ||
            reviewStore.Preview(addition, Authorized, out preview) != CefMigrationPreviewStatus.Ready ||
            preview is null || !reviewStore.Confirm(preview, addition, Authorized) ||
            reviewStore.Confirm(preview, addition, Authorized)) return false;
        var reviewed = reviewStore.Read();
        if (reviewed.Revision != committed.Revision || !reviewed.Data.Bookmarks.SequenceEqual(committed.Data.Bookmarks) ||
            !reviewed.Data.History.SequenceEqual(committed.Data.History) ||
            !reviewed.Data.Folders.SequenceEqual(committed.Data.Folders)) return false;
        return committed.Revision == 2 && committed.Data.Bookmarks.SequenceEqual(new[] { first, second }) &&
            committed.Data.History.SequenceEqual(new[] { visit, repeat }) &&
            committed.Data.Folders.Select(folder => folder.Id).SequenceEqual(new[] { root, child, other }) &&
            saved.Data.Folders.Count == 2;
    }

    private bool ProbeFixtureLibraryMigrationTransaction(string firstUrl, string secondUrl)
    {
        if (!ProbeSharedLibraryMigrationStore(firstUrl, secondUrl)) return false;
        var instant = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        var first = new PageEntry("First bookmark", firstUrl, instant);
        var second = new PageEntry("Second bookmark", secondUrl, instant.AddMinutes(1));
        var repeated = first with { Visited = instant.AddMinutes(2) };
        var beforeBookmarks = bookmarks.ToArray();
        var beforeVisits = visits.ToArray();
        bool Authorized() => fixture is not null && session.IsFixture && !shuttingDown &&
            !windowClosed && engine.IsReady;
        if (!TryPlanFixtureLibraryMigration(new[] { first }, new[] { first }, out var initial) ||
            initial is null ||
            !TryPlanFixtureLibraryMigration(new[] { second }, new[] { repeated, second }, out var addition) ||
            addition is null ||
            !TryPlanFixtureLibraryMigration(Array.Empty<PageEntry>(),
                Array.Empty<PageEntry>(), out var empty) || empty is null) return false;

        var store = new FixtureMigrationStore();
        var baseline = store.Read();
        if (store.TryAppend(baseline, empty, Authorized) || !ReferenceEquals(store.Read(), baseline) ||
            !store.TryAppend(baseline, initial, Authorized)) return false;
        var saved = store.Read();
        if (saved.Revision != 1 || saved.Bookmarks.Count != 1 || saved.Visits.Count != 1 ||
            baseline.Bookmarks.Count != 0 || baseline.Visits.Count != 0) return false;
        bool Unchanged() => ReferenceEquals(store.Read(), saved);
        int authorityCalls = 0;
        if (store.TryAppend(baseline, addition, Authorized) || !Unchanged() ||
            store.TryAppend(saved, initial, Authorized) || !Unchanged() ||
            store.TryAppend(saved, addition, static () => false) || !Unchanged() ||
            store.TryAppend(saved, addition, () => ++authorityCalls == 1 && Authorized()) || !Unchanged() ||
            authorityCalls != 2 ||
            store.TryAppend(saved, addition, Authorized, rejectWrite: true) || !Unchanged() ||
            store.TryAppend(saved, addition, static () => throw new InvalidOperationException()) ||
            !Unchanged()) return false;
        bool reentryRejected = false;
        if (!store.TryAppend(saved, addition, () =>
            {
                reentryRejected = !store.TryAppend(saved, addition, Authorized);
                return reentryRejected && Authorized();
            }) || !reentryRejected) return false;
        var committed = store.Read();
        if (committed.Revision != 2 ||
            !committed.Bookmarks.SequenceEqual(initial.Bookmarks.Concat(addition.Bookmarks)) ||
            !committed.Visits.SequenceEqual(initial.Visits.Concat(addition.Visits)) ||
            committed.Visits[0].Visited != instant || committed.Visits[1].Visited != repeated.Visited ||
            committed.Visits[0].Url != committed.Visits[1].Url ||
            saved.Bookmarks.Count != 1 || saved.Visits.Count != 1) return false;

        // Capacity failure in either collection must not publish the other.
        var fullBookmarkRows = Enumerable.Range(0, FixtureBookmarkLimit)
            .Select(index => first with { Url = firstUrl + "?migration=" + index }).ToArray();
        if (!TryPlanFixtureLibraryMigration(fullBookmarkRows, Array.Empty<PageEntry>(),
                out var fullBookmarks) || fullBookmarks is null ||
            !TryPlanFixtureLibraryMigration(Array.Empty<PageEntry>(),
                Enumerable.Repeat(first, FixtureHistoryLimit).ToArray(), out var fullHistory) ||
            fullHistory is null) return false;
        foreach (var full in new[] { fullBookmarks, fullHistory })
        {
            var bounded = new FixtureMigrationStore();
            if (!bounded.TryAppend(bounded.Read(), full, Authorized)) return false;
            var limit = bounded.Read();
            if (bounded.TryAppend(limit, addition, Authorized) ||
                !ReferenceEquals(bounded.Read(), limit)) return false;
        }

        var retiring = new FixtureMigrationStore();
        var retiringBaseline = retiring.Read();
        int retireCalls = 0;
        if (retiring.TryAppend(retiringBaseline, initial, () =>
            {
                if (++retireCalls == 2) retiring.Retire();
                return Authorized();
            }) || retireCalls != 2 || !ReferenceEquals(retiring.Read(), retiringBaseline) ||
            retiring.TryAppend(retiringBaseline, initial, Authorized)) return false;
        return bookmarks.SequenceEqual(beforeBookmarks) && visits.SequenceEqual(beforeVisits);
    }

    private void RunFixture()
    {
        if (elapsed.Elapsed > TimeSpan.FromSeconds(freshProfileProbe ? 105 : 75))
        {
            Log($"Tabbed fixture timeout at phase {phase}");
            BeginShutdown();
            return;
        }
        string Url(string path)
        {
            var url = new Uri(new Uri(fixture!), path);
            return path is "/tabs-second" or "/tabs-preserved" or "/tabs-cleared-second" or "/tabs-storage-kept" or "/tabs-http-cache-first" or "/tabs-http-cache-reused" or "/tabs-http-cache-cleared" or "/tabs-batch-kept" or "/tabs-batch-second-deleted"
                ? new UriBuilder(url) { Host = "localhost" }.Uri.AbsoluteUri : url.AbsoluteUri;
        }
        void Fail() { result = 42; Log($"Tabbed fixture failed at phase {phase}"); BeginShutdown(); }

        if (phase == 0 && first is { } a && a.View.NativeHandle != 0)
        {
            firstId = a.View.NativeHandle;
            emptyDomains = ((IEngineSiteDataReader)a.View).GetCookieDomainsAsync();
            phase = 10;
        }
        else if (phase == 10 && emptyDomains is { IsCompleted: true })
        {
            if (!emptyDomains.IsCompletedSuccessfully || emptyDomains.Result.Count != 0) { Fail(); return; }
            Log("Fresh fixture cookie scan returned an empty list");
            if (freshProfileProbe)
            {
                address.Text = Url("/tabs-fresh-probe");
                NavigateAddress();
                phase = 50;
                return;
            }
            address.Text = Url("/tabs-first");
            NavigateAddress();
            second = AddTab();
            if (second is null) { Fail(); return; }
            phase = 1;
        }
        else if (phase == 1 && second is { } b && b.View.NativeHandle != 0)
        {
            secondId = b.View.NativeHandle;
            if (secondId == firstId || CefNative.VeilCefLiveViewCount() != 2) { Fail(); return; }
            address.Text = Url("/tabs-second");
            NavigateAddress();
            phase = 2;
        }
        else if (phase == 2 && first?.View.DocumentTitle == "TAB_FIRST" && second?.View.DocumentTitle == "TAB_SECOND" &&
                 first.PendingNavigationId == 0 && second.PendingNavigationId == 0 &&
                 first.Status == "Page loaded." && second.Status == "Page loaded." &&
                 CefNative.VeilCefPopupsBlocked(firstId) > 0)
        {
            Select(first);
            if (CefNative.VeilCefPopupsBlocked(firstId) != 1 ||
                CefNative.VeilCefPopupsBlocked(secondId) != 0 ||
                popupNotice.Text != "Popups blocked in this tab: 1" ||
                popupNotice.Visibility != Visibility.Visible ||
                address.Text != Url("/tabs-first") || first.View.NativeHandle != firstId ||
                second.View.NativeHandle != secondId || first.View.Element.Visibility != Visibility.Visible ||
                second.View.Element.Visibility != Visibility.Hidden) { Fail(); return; }
            Select(second);
            if (address.Text != Url("/tabs-second") || first.View.NativeHandle != firstId ||
                second.View.NativeHandle != secondId || popupNotice.Text != "" ||
                popupNotice.Visibility != Visibility.Collapsed ||
                CefNative.VeilCefLiveViewCount() != 2) { Fail(); return; }
            Log("Tab selection preserved both native identities and active address");
            if (AutomationProperties.GetName(add) != "New tab" ||
                AutomationProperties.GetName(zoomIn) != "Zoom in" ||
                AutomationProperties.GetName(zoomOut) != "Zoom out" ||
                AutomationProperties.GetName(zoomReset) != "Reset zoom to 100 percent" ||
                AutomationProperties.GetName(address) != "Address bar" ||
                AutomationProperties.GetAcceleratorKey(address) != "Ctrl+L" ||
                AutomationProperties.GetItemStatus(first.Header) != "Background tab" ||
                AutomationProperties.GetItemStatus(second.Header) != "Selected tab")
            { Fail(); return; }
            Log("Host controls exposed distinct accessible names and selected tab metadata");
            if (!ReferenceEquals(tabViewport.Content, strip) ||
                tabViewport.HorizontalScrollBarVisibility != ScrollBarVisibility.Auto ||
                tabViewport.CanContentScroll || !addressRow.Children.Contains(address) ||
                !addressRow.Children.Contains(go) || toolbar.Children.Contains(address) ||
                KeyboardTabTarget(second, Key.Left) != first || KeyboardTabTarget(first, Key.Right) != second ||
                KeyboardTabTarget(second, Key.Home) != first || KeyboardTabTarget(first, Key.End) != second ||
                KeyboardTabTarget(first, Key.Left) is not null || KeyboardTabTarget(second, Key.Right) is not null ||
                KeyboardTabTarget(second, Key.A) is not null || active != second)
            { Fail(); return; }
            Log("Scrollable tab layout and header keyboard targets preserved the selected native view");
            var previousPreferences = session.Preferences;
            if (!ProbeFixtureChromePreferencesCodec() || session.Preferences != previousPreferences)
            { Fail(); return; }
            Log("Appearance payload roundtripped all four combinations and rejected malformed or foreign settings without publishing");
            if (!ProbeFixtureChromePreferencesTransaction() || session.Preferences != previousPreferences)
            { Fail(); return; }
            Log("Synthetic appearance transaction preserved failed writes and rejected stale revisions and revoked authority");
            if (!ProbeFixtureLibraryMigration(Url("/tabs-first"), Url("/tabs-second")) ||
                session.Preferences != previousPreferences || active != second ||
                second.View.NativeHandle != secondId)
            { Fail(); return; }
            Log("Synthetic library migration planned flat bookmarks and repeated visits without applying or opening data");
            if (!ProbeFixtureLibraryMigrationTransaction(Url("/tabs-first"), Url("/tabs-second")) ||
                session.Preferences != previousPreferences || active != second ||
                second.View.NativeHandle != secondId)
            { Fail(); return; }
            Log("Synthetic library transaction committed both detached collections and refused collisions and stale authority");
            // Formatting helpers consume observations, not command authorization.
            if (UpdatePopupPresentation(0) || popupNotice.Text != "" ||
                popupNotice.Visibility != Visibility.Collapsed ||
                !UpdatePopupPresentation(2) || UpdatePopupPresentation(2) ||
                popupNotice.Text != "Popups blocked in this tab: 2" ||
                !UpdatePopupPresentation(0) || popupNotice.Visibility != Visibility.Collapsed ||
                !UpdateZoomPresentation(137) || UpdateZoomPresentation(137) || zoomLabel.Text != "137%" ||
                !UpdateZoomPresentation(null) || UpdateZoomPresentation(null) || zoomLabel.Text != "")
            { Fail(); return; }
            // Restore actual live observations before continuing the fixture.
            RefreshToolbar();
            if (popupNotice.Text != "" || !zoomReset.IsEnabled ||
                zoomLabel.Text != $"{Math.Round(second.View.ZoomFactor * 100)}%")
            { Fail(); return; }
            Log("Toolbar presentation skipped unchanged formatting and restored live observations");
            // Deterministic scheduling probe, not a CPU benchmark.
            long titleNow = System.Diagnostics.Stopwatch.GetTimestamp();
            first.TitleRefreshPending = true;
            if (!RefreshTabTitle(first, titleNow) || RefreshTabTitle(first, titleNow) ||
                RefreshTabTitle(first, titleNow + TitleRefreshInterval - 1) ||
                !RefreshTabTitle(first, titleNow + TitleRefreshInterval) ||
                !Equals(first.Header.Content, "TAB_FIRST"))
            { Fail(); return; }
            first.TitleRefreshPending = true;
            if (!RefreshTabTitle(first, titleNow) || !Equals(first.Header.Content, "TAB_FIRST"))
            { Fail(); return; }
            Log("Idle title refresh skipped unchanged intervals and retained dirty and fallback reads");
            address.Text = "veil://settings";
            NavigateAddress();
            if (second.InternalPage != "veil://settings" || internalPanel.Visibility != Visibility.Visible ||
                second.View.Element.Visibility != Visibility.Hidden || address.Text != "veil://settings" ||
                !reload.IsEnabled || !back.IsEnabled || forward.IsEnabled || CanBookmark(second) ||
                second.View.NativeHandle != secondId || second.View.Source != Url("/tabs-second"))
            { Fail(); return; }
            second.TitleRefreshPending = true;
            if (RefreshTabTitle(second, titleNow) || !second.TitleRefreshPending ||
                !Equals(second.Header.Content, "Settings"))
            { Fail(); return; }
            Log("Internal route title protected from native title refresh");
            if (AutomationProperties.GetName(second.Header) != "Settings" ||
                AutomationProperties.GetItemStatus(second.Header) != "Selected tab" ||
                internalBody.Children.OfType<TextBlock>().FirstOrDefault() is not { } heading ||
                AutomationProperties.GetHeadingLevel(heading) != AutomationHeadingLevel.Level1)
            { Fail(); return; }
            Log("Internal page exposed accessible title and heading metadata");
            address.Text = "veil://settings?unexpected=1";
            NavigateAddress();
            if (second.InternalPage != "veil://settings" || InternalTitle("VEIL://settings") is not null ||
                InternalTitle("veil://settings/") is not null || InternalTitle("veil://unknown") is not null)
            { Fail(); return; }
            address.Text = "https://example.invalid/";
            NavigateAddress();
            if (second.InternalPage != "veil://settings" || second.View.Source != Url("/tabs-second"))
            { Fail(); return; }
            Select(first);
            if (internalPanel.Visibility != Visibility.Collapsed || address.Text != Url("/tabs-first") ||
                first.View.Element.Visibility != Visibility.Visible) { Fail(); return; }
            Select(second);
            if (address.Text != "veil://settings" || InternalRoutes.Distinct().Count() != 10 ||
                InternalRoutes.Any(route => InternalTitle(route) is null || InternalRows(route).Length == 0))
            { Fail(); return; }
            Button? CategoryButton(string route) =>
                internalBody.Children.OfType<Grid>().SingleOrDefault()?.Children.OfType<StackPanel>()
                    .FirstOrDefault()?.Children.OfType<Button>().SingleOrDefault(button => Equals(button.Tag, route));
            var staleLink = CategoryButton("veil://settings/network");
            if (staleLink is null || CategoryButton("veil://settings") is not { } currentLink ||
                AutomationProperties.GetItemStatus(currentLink) != "Current page" ||
                AutomationProperties.GetItemStatus(staleLink) != "Other page") { Fail(); return; }
            foreach (string route in InternalRoutes.Where(route => route != "veil://settings"))
            {
                var link = CategoryButton(route);
                if (link is null || !link.IsEnabled) { Fail(); return; }
                link.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                if (second.InternalPage != route || address.Text != route ||
                    !Equals(second.Header.Content, InternalTitle(route)) || CategoryButton(route)?.IsEnabled != false ||
                    second.View.NativeHandle != secondId || second.View.Source != Url("/tabs-second"))
                { Fail(); return; }
                if (route == "veil://settings/security")
                {
                    staleLink.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                    if (second.InternalPage != route) { Fail(); return; }
                }
            }
            if (InternalTitle("veil://settings/network/") is not null ||
                InternalTitle("veil://settings/security#x") is not null ||
                InternalTitle("veil://settings/site-data?clear=1") is not null ||
                InternalRows("veil://settings/unknown").Length != 0)
            { Fail(); return; }
            Log("Settings categories used exact read-only routes and refused stale controls");
            StepActiveHistory(-1);
            StepActiveHistory(-1);
            if (second.InternalPage != "veil://downloads") { Fail(); return; }
            StackPanel? DownloadDetails() => internalBody.Children.OfType<Grid>().SingleOrDefault()?.Children
                .OfType<StackPanel>().LastOrDefault();
            DownloadDenials[] DisplayedDenials() => DownloadDetails()?.Children.OfType<TextBlock>()
                .Select(block => block.Tag).OfType<DownloadDenials>().ToArray() ?? [];
            var rows = DisplayedDenials();
            if (rows.Length != 2 || rows[0] != new DownloadDenials(1, false,
                    CefNative.VeilCefDownloadsBlocked(firstId), CefNative.VeilCefBlobDownloadsBlocked(firstId)) ||
                rows[1] != new DownloadDenials(2, true,
                    CefNative.VeilCefDownloadsBlocked(secondId), CefNative.VeilCefBlobDownloadsBlocked(secondId)))
            { Fail(); return; }
            var refreshDownloads = DownloadDetails()?.Children.OfType<Button>()
                .SingleOrDefault(button => Equals(button.Tag, "refresh-download-counts"));
            if (refreshDownloads is null) { Fail(); return; }
            refreshDownloads.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            var refreshedEpoch = internalRenderEpoch;
            refreshDownloads.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            if (!ReferenceEquals(refreshedEpoch, internalRenderEpoch) || !DisplayedDenials().SequenceEqual(rows) ||
                second.View.NativeHandle != secondId || second.View.Source != Url("/tabs-second"))
            { Fail(); return; }
            Log("Download diagnostics read current-window denial counters and refused stale refresh");
            StepActiveHistory(1);
            if (second.InternalPage != "veil://settings/permissions") { Fail(); return; }
            StackPanel? PermissionDetails() => internalBody.Children.OfType<Grid>().SingleOrDefault()?.Children
                .OfType<StackPanel>().LastOrDefault();
            PermissionDenials[] DisplayedPermissions() => PermissionDetails()?.Children.OfType<TextBlock>()
                .Select(block => block.Tag).OfType<PermissionDenials>().ToArray() ?? [];
            var permissions = DisplayedPermissions();
            if (permissions.Length != 2 || permissions[0] != new PermissionDenials(1, false,
                    CefNative.VeilCefPermissionsDenied(firstId), CefNative.VeilCefMediaPermissionsDenied(firstId)) ||
                permissions[1] != new PermissionDenials(2, true,
                    CefNative.VeilCefPermissionsDenied(secondId), CefNative.VeilCefMediaPermissionsDenied(secondId)))
            { Fail(); return; }
            var refreshPermissions = PermissionDetails()?.Children.OfType<Button>()
                .SingleOrDefault(button => Equals(button.Tag, "refresh-permission-counts"));
            if (refreshPermissions is null) { Fail(); return; }
            refreshPermissions.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            var permissionEpoch = internalRenderEpoch;
            refreshPermissions.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            if (!ReferenceEquals(permissionEpoch, internalRenderEpoch) ||
                !DisplayedPermissions().SequenceEqual(permissions) || second.View.NativeHandle != secondId ||
                second.View.Source != Url("/tabs-second"))
            { Fail(); return; }
            StepActiveHistory(1);
            if (second.InternalPage != "veil://about") { Fail(); return; }
            refreshPermissions.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            if (second.InternalPage != "veil://about") { Fail(); return; }
            Log("Permission diagnostics read both live tabs and rejected stale refresh controls");
            ulong historyNavigation = second.LastNavigationId;
            int historyCount = second.InternalTrail.Count;
            if (historyCount != InternalRoutes.Length || !back.IsEnabled || forward.IsEnabled ||
                !HandleNavigationShortcut(Key.Left, ModifierKeys.Alt) ||
                second.InternalPage != "veil://settings/permissions" || !forward.IsEnabled)
            { Fail(); return; }
            if (!HandleNavigationShortcut(Key.Right, ModifierKeys.Alt) ||
                second.InternalPage != "veil://about" || forward.IsEnabled ||
                !HandleNavigationShortcut(Key.F5, ModifierKeys.None) ||
                second.InternalTrail.Count != historyCount || second.LastNavigationId != historyNavigation)
            { Fail(); return; }
            // Reach the preserved web document without replaying CEF history.
            for (int i = 0; i < historyCount; i++) StepActiveHistory(-1);
            if (second.InternalPage is not null || second.InternalIndex != -1 ||
                !forward.IsEnabled || second.View.Source != Url("/tabs-second") ||
                first.InternalTrail.Count != 0 || second.LastNavigationId != historyNavigation)
            { Fail(); return; }
            StepActiveHistory(1);
            if (second.InternalPage != "veil://settings" || !forward.IsEnabled ||
                !TryShowInternalPage(second, "veil://about") || second.InternalTrail.Count != 2 ||
                forward.IsEnabled || !TryShowInternalPage(second, "veil://about") ||
                second.InternalTrail.Count != 2 || second.View.NativeHandle != secondId ||
                second.LastNavigationId != historyNavigation || CefNative.VeilCefLiveViewCount() != 2)
            { Fail(); return; }
            Log("Internal history stepped through local routes and preserved native anchor without replay");
            ReturnFromInternalPage(second);
            if (second.InternalPage is not null || second.InternalTrail.Count != 0 ||
                second.InternalIndex != -1 || internalPanel.Visibility != Visibility.Collapsed ||
                second.View.Element.Visibility != Visibility.Visible || address.Text != Url("/tabs-second") ||
                first.View.NativeHandle != firstId || second.View.NativeHandle != secondId ||
                CefNative.VeilCefLiveViewCount() != 2) { Fail(); return; }
            Log("Host internal pages isolated per tab and returned without replacing native view");
            if (stop.IsEnabled || StopActiveNavigation() ||
                !HandleNavigationShortcut(Key.Tab, ModifierKeys.Control) || active != first ||
                !HandleNavigationShortcut(Key.Tab, ModifierKeys.Control | ModifierKeys.Shift) || active != second ||
                !HandleNavigationShortcut(Key.Tab, ModifierKeys.Control | ModifierKeys.Shift) || active != first ||
                !HandleNavigationShortcut(Key.Tab, ModifierKeys.Control) || active != second ||
                HandleNavigationShortcut(Key.Tab, ModifierKeys.Alt) ||
                first.View.NativeHandle != firstId || second.View.NativeHandle != secondId ||
                address.Text != Url("/tabs-second")) { Fail(); return; }
            Log("Navigation shortcuts cycled live tabs without replacing native views; idle stop refused");
            // Reorder and restore the two live headers without touching their HWNDs.
            if (MoveTab(first, -1) || !MoveTab(second, -1) ||
                tabs[0] != second || tabs[1] != first || strip.Children[0] != second.Header ||
                strip.Children[1] != first.Header || active != second ||
                first.View.NativeHandle != firstId || second.View.NativeHandle != secondId ||
                first.View.Element.Visibility != Visibility.Hidden || second.View.Element.Visibility != Visibility.Visible ||
                !MoveTab(second, 1) || MoveTab(second, 1) ||
                tabs[0] != first || tabs[1] != second || strip.Children[0] != first.Header ||
                strip.Children[1] != second.Header || active != second ||
                AdjacentTab(0) != first || AdjacentTab(1) != second || AdjacentTab(2) != second ||
                address.Text != Url("/tabs-second")) { Fail(); return; }
            Log("Tab header reorder preserved both HWND identities and active navigation");
            // Dispatch the actual header event with no live owner, then restore.
            if (CurrentTabOwner(first) != this || CurrentTabOwner(second) != this) { Fail(); return; }
            first.Owner = null;
            bool refused;
            try
            {
                first.Header.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                refused = CurrentTabOwner(first) is null && !AcceptTabEvent(first) && active == second;
            }
            finally { first.Owner = this; }
            first.Header.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            if (!refused || active != first || first.View.NativeHandle != firstId) { Fail(); return; }
            second.Header.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            if (active != second || second.View.NativeHandle != secondId || address.Text != Url("/tabs-second"))
            { Fail(); return; }
            Log("Tab callbacks refused missing owner and selected through current owner");
            var dragOrigin = new Point(0, 0);
            if (ExceedsTabDragThreshold(dragOrigin, dragOrigin) ||
                !ExceedsTabDragThreshold(dragOrigin, new Point(SystemParameters.MinimumHorizontalDragDistance + 1, 0)) ||
                MoveTabTo(second, second) || !MoveTabTo(second, first) ||
                tabs[0] != second || strip.Children[0] != second.Header ||
                !MoveTabTo(second, first) || tabs[0] != first || strip.Children[0] != first.Header ||
                active != second || first.View.NativeHandle != firstId || second.View.NativeHandle != secondId ||
                first.View.Element.Visibility != Visibility.Hidden || second.View.Element.Visibility != Visibility.Visible ||
                address.Text != Url("/tabs-second") || CefNative.VeilCefLiveViewCount() != 2)
            { Fail(); return; }
            Log("Tab drag reorder target preserved both native views and rejected self drop");
            Log("Blocked popup count visible only for the owning tab; no extra native view");
            // Exercise the same status publication path used by real callbacks.
            // This is a synthetic background status update, not a renderer crash.
            SetTabStatus(first, "Synthetic background status.");
            if (status.Text != "Page loaded." || active != second) { Fail(); return; }
            Select(first);
            if (status.Text != "Synthetic background status.") { Fail(); return; }
            Select(second);
            if (status.Text != "Page loaded.") { Fail(); return; }
            SetTabStatus(first, "Page loaded.");
            Log("Per-tab completion state and synthetic background status remained isolated");
            Select(first);
            ShowFindBar(true, focus: false);
            findQuery.Text = "VEIL-TAB-FIND-ONLY-FIRST";
            fixtureFind = SearchPageAsync(false);
            phase = 90;
        }
        else if (phase == 90 && fixtureFind is { IsCompleted: true })
        {
            if (!fixtureFind.IsCompletedSuccessfully || findResult.Text != "Match found." ||
                currentFind is not { } oldRequest || first is null || second is null) { Fail(); return; }
            Select(second);
            // Synthetic stale UI publication using the real previous request.
            PublishFindResult(oldRequest, true);
            if (findResult.Text != "") { Fail(); return; }
            fixtureFind = SearchPageAsync(false);
            phase = 91;
        }
        else if (phase == 91 && fixtureFind is { IsCompleted: true })
        {
            if (!fixtureFind.IsCompletedSuccessfully || findResult.Text != "No match." ||
                currentFind is not { } oldRequest || first is null || second is null) { Fail(); return; }
            findQuery.Text = "different";
            PublishFindResult(oldRequest, true);
            if (findResult.Text != "") { Fail(); return; }
            ShowFindBar(false);
            PublishFindResult(oldRequest, true);
            if (findResult.Text != "" || findBar.Visibility != Visibility.Collapsed) { Fail(); return; }
            Log("Find UI showed per-tab match results and discarded stale publication on switch, edit and close");
            Select(first);
            if (zoomLabel.Text != "100%" || Math.Abs(first.View.ZoomFactor - 1) > 1e-6 ||
                Math.Abs(second.View.ZoomFactor - 1) > 1e-6) { Fail(); return; }
            ChangeZoom(0.25);
            phase = 92;
        }
        else if (phase == 92 && first is not null && second is not null &&
                 Math.Abs(first.View.ZoomFactor - 1.25) < 1e-6)
        {
            if (zoomLabel.Text != "125%") { Fail(); return; }
            Select(second);
            if (zoomLabel.Text != "100%" || Math.Abs(second.View.ZoomFactor - 1) > 1e-6)
            { Fail(); return; }
            Select(first);
            if (zoomLabel.Text != "125%") { Fail(); return; }
            ChangeZoom(0, reset: true);
            phase = 93;
        }
        else if (phase == 93 && first is not null && second is not null &&
                 Math.Abs(first.View.ZoomFactor - 1) < 1e-6)
        {
            if (zoomLabel.Text != "100%") { Fail(); return; }
            Select(second);
            Log("Zoom readback followed selected distinct-origin view and reset to 100 percent");
            var style = window.WindowStyle;
            var state = window.WindowState;
            var resize = window.ResizeMode;
            SetBrowserFullscreen(true);
            if (!browserFullscreen || window.WindowStyle != WindowStyle.None ||
                window.WindowState != WindowState.Maximized || strip.Visibility != Visibility.Collapsed ||
                tabViewport.Visibility != Visibility.Collapsed || addressRow.Visibility != Visibility.Collapsed ||
                toolbar.Visibility != Visibility.Collapsed || fullscreenToggle.Visibility != Visibility.Visible ||
                second.View.IsPageFullScreen != false) { Fail(); return; }
            SetBrowserFullscreen(false);
            if (browserFullscreen || window.WindowStyle != style || window.WindowState != state ||
                window.ResizeMode != resize || toolbar.Visibility != Visibility.Visible ||
                strip.Visibility != Visibility.Visible || tabViewport.Visibility != Visibility.Visible ||
                addressRow.Visibility != Visibility.Visible || active != second) { Fail(); return; }
            Log("Browser full screen restored host state without changing page full screen");
            Select(first);
            AddActiveBookmark();
            AddActiveBookmark();
            if (bookmarks.Count != 1 || bookmarks[0].Url != Url("/tabs-first") ||
                bookmarks[0].Title != "TAB_FIRST" || bookmarkAdd.IsEnabled ||
                IsFixtureBookmarkUrl("https://example.invalid/") ||
                IsFixtureBookmarkUrl("http://user@localhost:" + new Uri(fixture!).Port + "/"))
            { Fail(); return; }
            // Synthetic refusal exercises the same transaction used by both engines.
            var priorBookmark = bookmarks[0];
            int authorityChecks = 0;
            if (CommitFixtureEdit(bookmarks, () => ++authorityChecks == 1, bookmarks.Clear, () => true) ||
                authorityChecks != 2 || bookmarks.Count != 1 || !ReferenceEquals(bookmarks[0], priorBookmark) ||
                bookmarkList.Items.Count != 1) { Fail(); return; }
            if (CollectionMutation.TryCommit(bookmarks, () => true, bookmarks.Clear, () => true, () => false) ||
                bookmarks.Count != 1 || !ReferenceEquals(bookmarks[0], priorBookmark) ||
                bookmarkList.Items.Count != 1) { Fail(); return; }
            Select(second);
            AddActiveBookmark();
            if (bookmarks.Count != 2 || bookmarks[1].Url != Url("/tabs-second")) { Fail(); return; }
            if (!TryShowInternalPage(second, "veil://bookmarks")) { Fail(); return; }
            Button? LibraryAction(object entry, string action)
            {
                var details = internalBody.Children.OfType<Grid>().SingleOrDefault()?.Children
                    .OfType<StackPanel>().LastOrDefault();
                return details?.Children.OfType<StackPanel>().SelectMany(row => row.Children.OfType<StackPanel>())
                    .SelectMany(row => row.Children.OfType<Button>())
                    .SingleOrDefault(button => button.Tag is ValueTuple<object, string> tag &&
                        ReferenceEquals(tag.Item1, entry) && tag.Item2 == action);
            }
            var removeBookmark = LibraryAction(bookmarks[0], "remove");
            var staleOpen = LibraryAction(bookmarks[1], "open");
            var staleRemove = LibraryAction(bookmarks[1], "remove");
            if (removeBookmark is null || staleOpen is null || staleRemove is null)
            { Fail(); return; }
            removeBookmark.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            staleOpen.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            staleRemove.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            if (bookmarks.Count != 1 || bookmarks[0].Url != Url("/tabs-second") ||
                bookmarkList.Items.Count != 1 || second.InternalPage != "veil://bookmarks" ||
                second.PendingNavigationId != 0 || second.View.NativeHandle != secondId ||
                LibraryAction(bookmarks[0], "remove") is null)
            { Fail(); return; }
            ReturnFromInternalPage(second);
            Log("Fixture bookmark page removed exact entry and refused stale open and remove controls");
            bookmarkList.SelectedItem = bookmarks[0];
            RemoveSelectedBookmark();
            if (bookmarks.Count != 0 || bookmarkList.Items.Count != 0) { Fail(); return; }
            Log("Fixture bookmarks used live committed sources, deduplicated and removed exact entries");
            if (visits.Count != 2 || visits.Count(v => v.ViewId == firstId && v.Url == Url("/tabs-first")) != 1 ||
                visits.Count(v => v.ViewId == secondId && v.Url == Url("/tabs-second")) != 1 ||
                visitList.Items.Count != 2) { Fail(); return; }
            if (!TryShowInternalPage(second, "veil://history")) { Fail(); return; }
            var removeVisit = LibraryAction(visits.Single(v => v.ViewId == secondId), "remove");
            if (removeVisit is null) { Fail(); return; }
            removeVisit.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            if (visits.Count != 1 || visits[0].ViewId != firstId || visitList.Items.Count != 1)
            { Fail(); return; }
            var clearHistory = internalBody.Children.OfType<Grid>().SingleOrDefault()?.Children
                .OfType<StackPanel>().LastOrDefault()?.Children.OfType<Button>()
                .SingleOrDefault(button => Equals(button.Tag, "clear-fixture-history"));
            if (clearHistory is null || !clearHistory.IsEnabled) { Fail(); return; }
            clearHistory.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            if (second.InternalPage != "veil://history" || second.View.NativeHandle != secondId ||
                second.View.Source != Url("/tabs-second") || second.PendingNavigationId != 0)
            { Fail(); return; }
            ReturnFromInternalPage(second);
            Log("Fixture history page removed exact visit and cleared the shared fixture list");
            if (visits.Count != 0 || visitList.Items.Count != 0 || visitClear.IsEnabled) { Fail(); return; }
            Log("Fixture history recorded both live completions and removed exact selected visit then cleared");
            firstDomains = ((IEngineSiteDataReader)first.View).GetCookieDomainsAsync();
            secondDomains = ((IEngineSiteDataReader)second.View).GetCookieDomainsAsync();
            phase = 11;
        }
        else if (phase == 11 && firstDomains is { IsCompleted: true } && secondDomains is { IsCompleted: true })
        {
            if (!firstDomains.IsCompletedSuccessfully || !secondDomains.IsCompletedSuccessfully ||
                firstDomains.Result.Count != 2 || secondDomains.Result.Count != 2 ||
                firstDomains.Result.Count(domain => domain == "127.0.0.1") != 1 ||
                firstDomains.Result.Count(domain => domain == "localhost") != 1 ||
                secondDomains.Result.Count(domain => domain == "127.0.0.1") != 1 ||
                secondDomains.Result.Count(domain => domain == "localhost") != 1)
            { Fail(); return; }
            Log("Both views returned only the two synthetic cookie domains");
            if (!TryShowInternalPage(second!, "veil://settings/site-data")) { Fail(); return; }
            var details = internalBody.Children.OfType<Grid>().SingleOrDefault()?.Children
                .OfType<StackPanel>().LastOrDefault();
            var scan = details?.Children.OfType<Button>().SingleOrDefault(button =>
                Equals(button.Tag, "read-fixture-site-data"));
            if (scan is null) { Fail(); return; }
            scan.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            phase = 110;
        }
        else if (phase == 110 && siteDataReadTask is { IsCompleted: true })
        {
            var details = internalBody.Children.OfType<Grid>().SingleOrDefault()?.Children
                .OfType<StackPanel>().LastOrDefault();
            var output = details?.Children.OfType<TextBlock>().SingleOrDefault(block =>
                block.Name == "FixtureSiteDataResult");
            var scan = details?.Children.OfType<Button>().SingleOrDefault(button =>
                Equals(button.Tag, "read-fixture-site-data"));
            if (!siteDataReadTask.IsCompletedSuccessfully || siteDataReadInFlight ||
                output?.Tag is not SiteDataSnapshot snapshot ||
                !snapshot.Domains.SequenceEqual(new[] { "127.0.0.1", "localhost" }) ||
                snapshot.UsageBytes is not { } usage || !double.IsFinite(usage) || usage < 0 ||
                scan is null || !scan.IsEnabled || active != second)
            { Fail(); return; }
            Log("Site data page read synthetic cookie domains and current origin usage");
            scan.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            fixtureStaleSiteDataResult = output;
            fixtureStaleSiteDataTag = output.Tag;
            Select(first!);
            phase = 111;
        }
        else if (phase == 111 && siteDataReadTask is { IsCompleted: true })
        {
            if (!siteDataReadTask.IsCompletedSuccessfully || siteDataReadInFlight || active != first ||
                fixtureStaleSiteDataResult is null || !ReferenceEquals(fixtureStaleSiteDataResult.Tag, fixtureStaleSiteDataTag) ||
                internalPanel.Visibility != Visibility.Collapsed)
            { Fail(); return; }
            fixtureStaleSiteDataResult = null;
            fixtureStaleSiteDataTag = null;
            Select(second!);
            ReturnFromInternalPage(second!);
            if (second!.InternalPage is not null || second.View.NativeHandle != secondId ||
                second.View.Source != Url("/tabs-second")) { Fail(); return; }
            Log("Site data observation refused stale publication after tab switch");
            // Initial authorization succeeds; the visitor must check it again.
            deletionAuthorizationChecks = 0;
            cookieDeletion = ((IEngineSiteDataWriter)second!.View).DeleteCookieDomainAsync("127.0.0.1",
                () => ++deletionAuthorizationChecks == 1);
            phase = 12;
        }
        else if (phase == 12 && cookieDeletion is { IsCompleted: true })
        {
            if (!cookieDeletion.IsCompletedSuccessfully || cookieDeletion.Result is not null ||
                deletionAuthorizationChecks < 2) { Fail(); return; }
            firstDomains = ((IEngineSiteDataReader)first!.View).GetCookieDomainsAsync();
            phase = 13;
        }
        else if (phase == 13 && firstDomains is { IsCompleted: true })
        {
            if (!firstDomains.IsCompletedSuccessfully || firstDomains.Result.Count != 2 ||
                firstDomains.Result.Count(domain => domain == "127.0.0.1") != 1 ||
                firstDomains.Result.Count(domain => domain == "localhost") != 1) { Fail(); return; }
            Log("Revoked cookie deletion left both domains untouched");
            if (!TryShowInternalPage(second!, "veil://settings/site-data")) { Fail(); return; }
            var details = internalBody.Children.OfType<Grid>().SingleOrDefault()?.Children
                .OfType<StackPanel>().LastOrDefault();
            var scan = details?.Children.OfType<Button>().SingleOrDefault(button =>
                Equals(button.Tag, "read-fixture-site-data"));
            if (scan is null) { Fail(); return; }
            scan.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            phase = 112;
        }
        else if (phase == 112 && siteDataReadTask is { IsCompleted: true })
        {
            var details = internalBody.Children.OfType<Grid>().SingleOrDefault()?.Children
                .OfType<StackPanel>().LastOrDefault();
            var output = details?.Children.OfType<TextBlock>().SingleOrDefault(block =>
                block.Name == "FixtureSiteDataResult");
            var actions = details?.Children.OfType<StackPanel>().SingleOrDefault();
            var choose = actions?.Children.OfType<Button>().SingleOrDefault(button =>
                Equals(button.Tag, "delete-domain:127.0.0.1"));
            if (!siteDataReadTask.IsCompletedSuccessfully || siteDataReadInFlight || actions is null ||
                output?.Tag is not SiteDataSnapshot || choose is null)
            { Fail(); return; }
            Button? ConfirmationButton(string tag) => actions.Children.OfType<StackPanel>().SingleOrDefault()?
                .Children.OfType<Button>().SingleOrDefault(button => Equals(button.Tag, tag));
            choose.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            var staleConfirm = ConfirmationButton("confirm-domain-delete");
            var cancel = ConfirmationButton("cancel-domain-delete");
            if (staleConfirm is null || cancel is null) { Fail(); return; }
            cancel.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            staleConfirm.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            if (siteDataMutationTask is not null || siteDataMutationInFlight ||
                output.Tag is not SiteDataSnapshot) { Fail(); return; }
            choose.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            var confirm = ConfirmationButton("confirm-domain-delete");
            if (confirm is null) { Fail(); return; }
            confirm.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            cookieDeletion = siteDataMutationTask;
            if (cookieDeletion is null) { Fail(); return; }
            confirm.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            if (!ReferenceEquals(cookieDeletion, siteDataMutationTask) || output.Tag is not null)
            { Fail(); return; }
            Log("Cookie domain page required confirmation and rejected canceled and duplicate actions");
            phase = 14;
        }
        else if (phase == 14 && cookieDeletion is { IsCompleted: true })
        {
            if (!cookieDeletion.IsCompletedSuccessfully || cookieDeletion.Result != 1 ||
                siteDataMutationInFlight || second!.InternalPage != "veil://settings/site-data")
            { Fail(); return; }
            ReturnFromInternalPage(second);
            firstDomains = ((IEngineSiteDataReader)first!.View).GetCookieDomainsAsync();
            phase = 15;
        }
        else if (phase == 15 && firstDomains is { IsCompleted: true })
        {
            if (!firstDomains.IsCompletedSuccessfully) { Fail(); return; }
            if (firstDomains.Result.Count == 2 && firstDomains.Result.Contains("127.0.0.1") &&
                firstDomains.Result.Contains("localhost"))
            {
                // CEF issues deletion asynchronously; verify the observed state.
                firstDomains = ((IEngineSiteDataReader)first!.View).GetCookieDomainsAsync();
                return;
            }
            if (firstDomains.Result.Count != 1 || firstDomains.Result[0] != "localhost") { Fail(); return; }
            Log("Exact domain deletion preserved the other domain");
            if (CefNative.VeilCefStartCookieDomainScan(secondId) == 0) { Fail(); return; }
            RequestClose(second!);
            phase = 3;
        }
        else if (phase == 3 && CefNative.VeilCefClosed(secondId) != 0 && tabs.Count == 1)
        {
            if (active != first || first!.View.NativeHandle != firstId || address.Text != Url("/tabs-first") ||
                CefNative.VeilCefLiveViewCount() != 1) { Fail(); return; }
            if (CefNative.VeilCefCookieDomainScanStatus(secondId) != -1 ||
                CefNative.VeilCefStartCookieDomainScan(secondId) != 0 ||
                CefNative.VeilCefCookieDomainAt(secondId, 0) != 0) { Fail(); return; }
            Log("Closed view cookie scan identity rejected");
            CefNative.VeilCefNavigate(secondId, Url("/tabs-stale"));
            address.Text = Url("/tabs-history-error");
            NavigateAddress();
            phase = 94;
        }
        else if (phase == 94 && first is not null && first.PendingNavigationId == 0 &&
                 first.Status == "Page navigation failed.")
        {
            if (visits.Count != 0 || visitList.Items.Count != 0 ||
                first.NetworkDiagnostic is not { Outcome: "Failed", ShowNotice: true } failed ||
                !failed.Detail.StartsWith("HTTP 404:", StringComparison.Ordinal) ||
                networkNotice.Text != failed.Detail || networkNotice.Visibility != Visibility.Visible)
            { Fail(); return; }
            // Reject a duplicate/late completion after the pending ID is consumed.
            OnTabNavigationCompleted(first, new EngineNavigationCompletedEventArgs(first.LastNavigationId,
                true, false, new EngineNavigationError(EngineErrorDomain.Cef, 200, "synthetic stale result")));
            if (!ReferenceEquals(first.NetworkDiagnostic, failed) || first.Status != "Page navigation failed.")
            { Fail(); return; }
            if (!TryShowInternalPage(first, "veil://settings/network") ||
                networkNotice.Visibility != Visibility.Collapsed)
            { Fail(); return; }
            var networkDetails = internalBody.Children.OfType<Grid>().SingleOrDefault()?.Children
                .OfType<StackPanel>().LastOrDefault();
            if (networkDetails is null || !networkDetails.Children.OfType<TextBlock>()
                .Any(block => ReferenceEquals(block.Tag, failed)))
            { Fail(); return; }
            ReturnFromInternalPage(first);
            if (networkNotice.Text != failed.Detail || networkNotice.Visibility != Visibility.Visible)
            { Fail(); return; }
            var refused = DescribeNavigation(new EngineNavigationCompletedEventArgs(1, false, false,
                new EngineNavigationError(EngineErrorDomain.Cef, -102, "synthetic")));
            var canceled = DescribeNavigation(new EngineNavigationCompletedEventArgs(1, false, true,
                new EngineNavigationError(EngineErrorDomain.Cef, -3, "synthetic")));
            var foreign = DescribeNavigation(new EngineNavigationCompletedEventArgs(1, false, false,
                new EngineNavigationError(EngineErrorDomain.WebView2, -102, "synthetic")));
            if (!refused.Detail.Contains("connection refused", StringComparison.Ordinal) ||
                canceled.ShowNotice || foreign.Outcome != "Unknown")
            { Fail(); return; }
            Log("Network diagnostics distinguished HTTP failure, cancellation and foreign codes without stale publication");
            Log("Failed HTTP navigation did not create a fixture visit");
            address.Text = Url("/tabs-after-close");
            NavigateAddress();
            phase = 4;
        }
        else if (phase == 4 && first?.View.DocumentTitle == "TAB_AFTER_CLOSE" && first.PendingNavigationId == 0)
        {
            if (first.View.NativeHandle != firstId || first.View.Source != Url("/tabs-after-close") ||
                !first.View.CanGoBack) { Fail(); return; }
            if (visits.Count != 1 || visits[0].Url != Url("/tabs-after-close") ||
                visits[0].ViewId != firstId || first.NetworkDiagnostic is not { Outcome: "Loaded", ShowNotice: false } ||
                networkNotice.Visibility != Visibility.Collapsed) { Fail(); return; }
            Log("Successful recovery navigation created a new fixture visit");
            Log("Closing active tab preserved surviving view and navigation");
            fixtureChild = session.OpenWindow(this);
            if (fixtureChild is null) { Fail(); return; }
            phase = 104;
        }
        else if (phase == 104 && fixtureChild?.first is { } childTab && childTab.View.NativeHandle != 0)
        {
            fixtureChildId = childTab.View.NativeHandle;
            if (fixtureChildId == firstId || !ReferenceEquals(fixtureChild.engine, engine) ||
                !session.Contains(fixtureChild) || fixtureChild.active != childTab ||
                fixtureChild.tabs.Count != 1 || tabs.Count != 1 || active != first ||
                first!.View.NativeHandle != firstId || first.View.Source != Url("/tabs-after-close") ||
                CefNative.VeilCefLiveViewCount() != 2) { Fail(); return; }
            // Fixture shortcuts must not create or close interactive windows.
            if (HandleNavigationShortcut(Key.N, ModifierKeys.Control) ||
                HandleNavigationShortcut(Key.W, ModifierKeys.Control | ModifierKeys.Shift) ||
                fixtureChild.HandleNavigationShortcut(Key.N, ModifierKeys.Control) ||
                fixtureChild.HandleNavigationShortcut(Key.W, ModifierKeys.Control | ModifierKeys.Shift) ||
                shuttingDown || fixtureChild.shuttingDown || CefNative.VeilCefLiveViewCount() != 2)
            { Fail(); return; }
            Log("Interactive window shortcuts refused in both fixture windows");
            var rootPermissions = ReadPermissionDenials();
            var childPermissions = fixtureChild.ReadPermissionDenials();
            if (rootPermissions.Length != 1 || childPermissions.Length != 1 ||
                rootPermissions[0] != new PermissionDenials(1, true, CefNative.VeilCefPermissionsDenied(firstId),
                    CefNative.VeilCefMediaPermissionsDenied(firstId)) ||
                childPermissions[0] != new PermissionDenials(1, true, CefNative.VeilCefPermissionsDenied(fixtureChildId),
                    CefNative.VeilCefMediaPermissionsDenied(fixtureChildId)))
            { Fail(); return; }
            Log("Permission diagnostics excluded closed tabs and other windows");
            if (!TryShowInternalPage(first, "veil://settings")) { Fail(); return; }
            Button? PreferenceButton(string key) =>
                internalBody.Children.OfType<Grid>().SingleOrDefault()?.Children.OfType<StackPanel>()
                    .LastOrDefault()?.Children.OfType<Button>().SingleOrDefault(button => Equals(button.Tag, key));
            var compactButton = PreferenceButton("compact-tabs");
            var staleZoom = PreferenceButton("zoom-toolbar");
            if (compactButton is null || staleZoom is null) { Fail(); return; }
            compactButton.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            staleZoom.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            if (!session.Preferences.CompactTabs || !session.Preferences.ShowZoomControls ||
                first.Header.MinWidth != 72 || first.Header.MaxWidth != 160 ||
                childTab.Header.MinWidth != 72 || childTab.Header.MaxWidth != 160)
            { Fail(); return; }
            var zoomButton = PreferenceButton("zoom-toolbar");
            if (zoomButton is null) { Fail(); return; }
            zoomButton.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            if (session.Preferences.ShowZoomControls || zoomOut.Visibility != Visibility.Collapsed ||
                fixtureChild.zoomReset.Visibility != Visibility.Collapsed)
            { Fail(); return; }
            var resetButton = PreferenceButton("reset-appearance");
            if (resetButton is null) { Fail(); return; }
            resetButton.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            if (session.Preferences != new ChromePreferences() || first.Header.MinWidth != 95 ||
                childTab.Header.MaxWidth != 240 || zoomOut.Visibility != Visibility.Visible ||
                fixtureChild.zoomReset.Visibility != Visibility.Visible ||
                first.View.NativeHandle != firstId || childTab.View.NativeHandle != fixtureChildId ||
                CefNative.VeilCefLiveViewCount() != 2)
            { Fail(); return; }
            ReturnFromInternalPage(first);
            if (active != first || address.Text != Url("/tabs-after-close") ||
                first.View.Source != Url("/tabs-after-close") || fixtureChild.active != childTab)
            { Fail(); return; }
            Log("Session appearance updated both windows and refused stale controls then reset defaults");
            fixtureChildHwnd = childTab.View.Handle;
            if (!childTab.View.HasObservedWindowParent(fixtureChildId, fixtureChildHwnd, fixtureChild.window))
            { Fail(); return; }
            fixtureChild.address.Text = Url("/tabs-window-reparent");
            fixtureChild.NavigateAddress();
            phase = 106;
        }
        else if (phase == 106 && fixtureChild?.first is { } movingTab &&
                 movingTab.View.DocumentTitle == "TAB_WINDOW_REPARENT" &&
                 movingTab.PendingNavigationId == 0 && movingTab.Status == "Page loaded.")
        {
            if (movingTab.View.Source != Url("/tabs-window-reparent") ||
                CurrentTabOwner(movingTab) != fixtureChild || AcceptTabEvent(movingTab) ||
                fixtureChild.AcceptTabEvent(first!) || !ProbeFixtureWindowReparent(fixtureChild, movingTab) ||
                active != first || first!.View.NativeHandle != firstId ||
                first.View.Source != Url("/tabs-after-close") || tabs.Count != 1 ||
                fixtureChild.tabs.Count != 1 || CefNative.VeilCefLiveViewCount() != 2)
            { Fail(); return; }
            phase = 107;
        }
        else if (phase == 107 && fixtureChild?.first is { } restoredTab)
        {
            // Another shared pump must still observe the original view/page.
            if (!restoredTab.View.HasObservedWindowParent(fixtureChildId, fixtureChildHwnd, fixtureChild.window) ||
                restoredTab.View.Source != Url("/tabs-window-reparent") ||
                restoredTab.View.DocumentTitle != "TAB_WINDOW_REPARENT" ||
                restoredTab.PendingNavigationId != 0 || active != first ||
                first!.View.NativeHandle != firstId || address.Text != Url("/tabs-after-close") ||
                CefNative.VeilCefLiveViewCount() != 2) { Fail(); return; }
            Log("Offscreen HWND reparent round trip preserved native view and loaded page");
            if (TryFixtureTabTransfer(fixtureChild, fixtureChild, restoredTab) != TransferOutcome.Rejected ||
                TryFixtureTabTransfer(fixtureChild, this, restoredTab, forceRollback: true) != TransferOutcome.RolledBack ||
                CurrentTabOwner(restoredTab) != fixtureChild || fixtureChild.active != restoredTab ||
                active != first || tabs.Count != 1 || fixtureChild.tabs.Count != 1 ||
                !restoredTab.View.HasObservedWindowParent(fixtureChildId, fixtureChildHwnd, fixtureChild.window) ||
                fixtureChild.address.Text != Url("/tabs-window-reparent") || address.Text != Url("/tabs-after-close"))
            { Fail(); return; }
            Log("Fixture transfer refusal and forced rollback restored original owner and selection");
            if (TryFixtureTabTransfer(fixtureChild, this, restoredTab) != TransferOutcome.Moved)
            { Fail(); return; }
            phase = 108;
        }
        else if (phase == 108 && fixtureChild?.first is { } transferredTab)
        {
            if (CurrentTabOwner(transferredTab) != this || fixtureChild.AcceptTabEvent(transferredTab) ||
                !transferredTab.View.HasObservedWindowParent(fixtureChildId, fixtureChildHwnd, window) ||
                transferredTab.View.Source != Url("/tabs-window-reparent") ||
                transferredTab.View.DocumentTitle != "TAB_WINDOW_REPARENT" ||
                active != transferredTab || address.Text != Url("/tabs-window-reparent") ||
                tabs.Count != 2 || fixtureChild.tabs.Count != 0 || fixtureChild.active is not null ||
                CefNative.VeilCefLiveViewCount() != 2) { Fail(); return; }
            // The actual header subscription must now select through the new owner.
            Select(first!);
            transferredTab.Header.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            if (active != transferredTab || fixtureChild.active is not null ||
                first!.View.NativeHandle != firstId || address.Text != Url("/tabs-window-reparent"))
            { Fail(); return; }
            Log("Fixture live tab transfer preserved native identity and routed header to destination");
            if (TryFixtureTabTransfer(this, fixtureChild, transferredTab) != TransferOutcome.Moved)
            { Fail(); return; }
            phase = 109;
        }
        else if (phase == 109 && fixtureChild?.first is { } returnedTab)
        {
            if (CurrentTabOwner(returnedTab) != fixtureChild || AcceptTabEvent(returnedTab) ||
                !returnedTab.View.HasObservedWindowParent(fixtureChildId, fixtureChildHwnd, fixtureChild.window) ||
                returnedTab.View.Source != Url("/tabs-window-reparent") ||
                returnedTab.View.DocumentTitle != "TAB_WINDOW_REPARENT" ||
                active != first || first!.View.NativeHandle != firstId || address.Text != Url("/tabs-after-close") ||
                fixtureChild.active != returnedTab || tabs.Count != 1 || fixtureChild.tabs.Count != 1 ||
                CefNative.VeilCefLiveViewCount() != 2) { Fail(); return; }
            Log("Fixture return transfer restored both windows with the same loaded view");
            fixtureChild.window.Close(); // Normal window close, not forced disposal.
            phase = 105;
        }
        else if (phase == 105 && fixtureChild is { windowClosed: true } closedChild &&
                 !session.Contains(closedChild) && CefNative.VeilCefClosed(fixtureChildId) != 0)
        {
            if (windowClosed || shuttingDown || !session.Contains(this) || active != first ||
                first!.View.NativeHandle != firstId || first.View.Source != Url("/tabs-after-close") ||
                address.Text != Url("/tabs-after-close") || CefNative.VeilCefLiveViewCount() != 1)
            { Fail(); return; }
            if (tickTabs.Count != 0 || closedChild.tickTabs.Count != 0 ||
                engine.TrackedViewCount != 1 || !ReferenceEquals(active, first))
            { Fail(); return; }
            fixtureChild = null;
            Log("Released view reservations reaped and reusable tab snapshots cleared after window close");
            Log("Closing a second window drained its native view and preserved the first window");
            address.Text = Url("/tabs-preserved");
            NavigateAddress();
            phase = 5;
        }
        else if (phase == 5 && first?.View.DocumentTitle == "TAB_PRESERVED")
        {
            if (first.View.NativeHandle != firstId || first.View.Source != Url("/tabs-preserved")) { Fail(); return; }
            Log("Preserved domain HTTP check completed");
            address.Text = Url("/tabs-reseed");
            NavigateAddress();
            phase = 6;
        }
        else if (phase == 6 && first?.View.DocumentTitle == "TAB_RESEEDED")
        {
            firstDomains = ((IEngineSiteDataReader)first.View).GetCookieDomainsAsync();
            phase = 16;
        }
        else if (phase == 16 && firstDomains is { IsCompleted: true })
        {
            if (!firstDomains.IsCompletedSuccessfully || firstDomains.Result.Count != 2 ||
                firstDomains.Result.Count(domain => domain == "127.0.0.1") != 1 ||
                firstDomains.Result.Count(domain => domain == "localhost") != 1) { Fail(); return; }
            profileCookieDeletion = ((IEngineSiteDataWriter)first!.View).ClearProfileDataAsync(
                EngineProfileDataKinds.Cookies | EngineProfileDataKinds.DomStorage, () => true);
            phase = 17;
        }
        else if (phase == 17 && profileCookieDeletion is { IsCompleted: true })
        {
            if (profileCookieDeletion.Exception?.GetBaseException() is not NotSupportedException) { Fail(); return; }
            profileCookieDeletion = ((IEngineSiteDataWriter)first!.View).ClearProfileDataAsync(
                EngineProfileDataKinds.Cookies, () => false);
            phase = 18;
        }
        else if (phase == 18 && profileCookieDeletion is { IsCompleted: true })
        {
            if (!profileCookieDeletion.IsCompletedSuccessfully || profileCookieDeletion.Result) { Fail(); return; }
            firstDomains = ((IEngineSiteDataReader)first!.View).GetCookieDomainsAsync();
            phase = 19;
        }
        else if (phase == 19 && firstDomains is { IsCompleted: true })
        {
            if (!firstDomains.IsCompletedSuccessfully || firstDomains.Result.Count != 2 ||
                firstDomains.Result.Count(domain => domain == "127.0.0.1") != 1 ||
                firstDomains.Result.Count(domain => domain == "localhost") != 1) { Fail(); return; }
            Log("Unsupported mixed scope and denied profile clear preserved both cookies");
            profileCookieDeletion = ((IEngineSiteDataWriter)first!.View).ClearProfileDataAsync(
                EngineProfileDataKinds.Cookies, () => active == first && !first.Closing && !shuttingDown);
            phase = 20;
        }
        else if (phase == 20 && profileCookieDeletion is { IsCompleted: true })
        {
            if (!profileCookieDeletion.IsCompletedSuccessfully || !profileCookieDeletion.Result) { Fail(); return; }
            firstDomains = ((IEngineSiteDataReader)first!.View).GetCookieDomainsAsync();
            phase = 21;
        }
        else if (phase == 21 && firstDomains is { IsCompleted: true })
        {
            if (!firstDomains.IsCompletedSuccessfully) { Fail(); return; }
            if (firstDomains.Result.Count != 0)
            {
                firstDomains = ((IEngineSiteDataReader)first!.View).GetCookieDomainsAsync();
                return;
            }
            Log("Explicit profile cookie clear returned an empty cookie scan");
            address.Text = Url("/tabs-cleared-first");
            NavigateAddress();
            phase = 7;
        }
        else if (phase == 7 && first?.View.DocumentTitle == "TAB_CLEARED_FIRST")
        {
            if (first.View.Source != Url("/tabs-cleared-first")) { Fail(); return; }
            address.Text = Url("/tabs-cleared-second");
            NavigateAddress();
            phase = 8;
        }
        else if (phase == 8 && first?.View.DocumentTitle == "TAB_CLEARED_SECOND")
        {
            if (first.View.Source != Url("/tabs-cleared-second") || first.View.NativeHandle != firstId) { Fail(); return; }
            Log("Profile cookie clear preserved both origin localStorage markers");
            var reader = (IEngineSiteDataReader)first.View;
            rejectedUsage = reader.GetOriginStorageUsageAsync("http://example.invalid");
            firstUsage = reader.GetOriginStorageUsageAsync(new Uri(Url("/tabs-first")).GetLeftPart(UriPartial.Authority));
            phase = 22;
        }
        else if (phase == 22 && firstUsage is { IsCompleted: true } && rejectedUsage is { IsCompleted: true })
        {
            if (rejectedUsage.Exception?.GetBaseException() is not InvalidOperationException ||
                !firstUsage.IsCompletedSuccessfully || firstUsage.Result is not double bytes ||
                !double.IsFinite(bytes) || bytes < 65536) { Fail(); return; }
            Log("Storage usage rejected an unapproved origin and observed first fixture cache");
            secondUsage = ((IEngineSiteDataReader)first!.View).GetOriginStorageUsageAsync(
                new Uri(Url("/tabs-second")).GetLeftPart(UriPartial.Authority));
            phase = 23;
        }
        else if (phase == 23 && secondUsage is { IsCompleted: true })
        {
            if (!secondUsage.IsCompletedSuccessfully || secondUsage.Result is not double bytes ||
                !double.IsFinite(bytes) || bytes < 524288 || bytes <= firstUsage!.Result!.Value) { Fail(); return; }
            Log("Distinct fixture origins returned distinct finite storage usage");
            address.Text = Url("/tabs-storage-reseed");
            NavigateAddress();
            phase = 24;
        }
        else if (phase == 24 && first?.View.DocumentTitle == "TAB_STORAGE_RESEEDED")
        {
            storageClear = ((IEngineSiteDataWriter)first.View).ClearOriginStorageAsync(
                "http://example.invalid", () => true);
            phase = 25;
        }
        else if (phase == 25 && storageClear is { IsCompleted: true })
        {
            if (storageClear.Exception?.GetBaseException() is not InvalidOperationException) { Fail(); return; }
            deletionAuthorizationChecks = 0;
            storageClear = ((IEngineSiteDataWriter)first!.View).ClearOriginStorageAsync(
                new Uri(Url("/tabs-first")).GetLeftPart(UriPartial.Authority),
                () => ++deletionAuthorizationChecks == 1);
            phase = 26;
        }
        else if (phase == 26 && storageClear is { IsCompleted: true })
        {
            if (!storageClear.IsCompletedSuccessfully || storageClear.Result ||
                deletionAuthorizationChecks < 2) { Fail(); return; }
            address.Text = Url("/tabs-storage-denied");
            NavigateAddress();
            phase = 27;
        }
        else if (phase == 27 && first?.View.DocumentTitle == "TAB_STORAGE_DENIED")
        {
            Log("Unapproved origin and revoked storage clear left fixture storage untouched");
            if (!TryShowInternalPage(first, "veil://settings/site-data")) { Fail(); return; }
            var details = internalBody.Children.OfType<Grid>().SingleOrDefault()?.Children
                .OfType<StackPanel>().LastOrDefault();
            var scan = details?.Children.OfType<Button>().SingleOrDefault(button =>
                Equals(button.Tag, "read-fixture-site-data"));
            if (scan is null) { Fail(); return; }
            scan.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            phase = 113;
        }
        else if (phase == 113 && siteDataReadTask is { IsCompleted: true })
        {
            var details = internalBody.Children.OfType<Grid>().SingleOrDefault()?.Children
                .OfType<StackPanel>().LastOrDefault();
            var output = details?.Children.OfType<TextBlock>().SingleOrDefault(block =>
                block.Name == "FixtureSiteDataResult");
            var actions = details?.Children.OfType<StackPanel>().SingleOrDefault();
            var clear = actions?.Children.OfType<Button>().SingleOrDefault(button =>
                Equals(button.Tag, "clear-origin-storage"));
            if (!siteDataReadTask.IsCompletedSuccessfully || siteDataReadInFlight || actions is null ||
                output?.Tag is not SiteDataSnapshot snapshot || snapshot.UsageBytes is not double bytes ||
                !double.IsFinite(bytes) || bytes < 0 || clear is null || first is null ||
                first.View.Source != Url("/tabs-storage-denied"))
            { Fail(); return; }
            Button? StorageConfirmation(string tag) => actions.Children.OfType<StackPanel>().SingleOrDefault()
                ?.Children.OfType<Button>().SingleOrDefault(button => Equals(button.Tag, tag));
            clear.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            var stale = StorageConfirmation("confirm-origin-clear");
            var cancel = StorageConfirmation("cancel-origin-clear");
            if (stale is null || cancel is null) { Fail(); return; }
            cancel.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            stale.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            if (originStorageMutationTask is not null || siteDataMutationInFlight ||
                !ReferenceEquals(output.Tag, snapshot)) { Fail(); return; }
            clear.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            var confirm = StorageConfirmation("confirm-origin-clear");
            if (confirm is null) { Fail(); return; }
            confirm.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            storageClear = originStorageMutationTask;
            if (storageClear is null) { Fail(); return; }
            confirm.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            if (!ReferenceEquals(storageClear, originStorageMutationTask) || output.Tag is not null)
            { Fail(); return; }
            Log("Origin storage page required confirmation and rejected canceled and duplicate actions");
            phase = 28;
        }
        else if (phase == 28 && storageClear is { IsCompleted: true })
        {
            if (!storageClear.IsCompletedSuccessfully || !storageClear.Result || siteDataMutationInFlight ||
                first is null || first.InternalPage != "veil://settings/site-data")
            { Fail(); return; }
            ReturnFromInternalPage(first);
            address.Text = Url("/tabs-storage-deleted");
            NavigateAddress();
            phase = 29;
        }
        else if (phase == 29 && first?.View.DocumentTitle == "TAB_STORAGE_DELETED")
        {
            address.Text = Url("/tabs-storage-kept");
            NavigateAddress();
            phase = 30;
        }
        else if (phase == 30 && first?.View.DocumentTitle == "TAB_STORAGE_KEPT")
        {
            if (first.View.NativeHandle != firstId || first.View.Source != Url("/tabs-storage-kept")) { Fail(); return; }
            Log("Exact origin storage clear preserved the other origin and cookie scope");
            address.Text = Url("/tabs-http-cache-first");
            NavigateAddress();
            phase = 31;
        }
        else if (phase == 31 && first?.View.DocumentTitle == "TAB_HTTP_CACHE_FIRST")
        {
            httpCacheClear = ((IEngineSiteDataWriter)first.View).ClearProfileDataAsync(
                EngineProfileDataKinds.Cookies | EngineProfileDataKinds.DiskCache, () => true);
            phase = 32;
        }
        else if (phase == 32 && httpCacheClear is { IsCompleted: true })
        {
            if (httpCacheClear.Exception?.GetBaseException() is not NotSupportedException) { Fail(); return; }
            deletionAuthorizationChecks = 0;
            httpCacheClear = ((IEngineSiteDataWriter)first!.View).ClearProfileDataAsync(
                EngineProfileDataKinds.DiskCache, () => ++deletionAuthorizationChecks == 1);
            phase = 33;
        }
        else if (phase == 33 && httpCacheClear is { IsCompleted: true })
        {
            if (!httpCacheClear.IsCompletedSuccessfully || httpCacheClear.Result || deletionAuthorizationChecks < 2)
            {
                Log($"HTTP cache refusal probe failed after {deletionAuthorizationChecks} authorization checks: " +
                    (httpCacheClear.Exception?.GetBaseException().Message ?? httpCacheClear.Status.ToString()));
                Fail();
                return;
            }
            address.Text = Url("/tabs-http-cache-reused");
            NavigateAddress();
            phase = 34;
        }
        else if (phase == 34 && first?.View.DocumentTitle == "TAB_HTTP_CACHE_REUSED")
        {
            Log("Denied and mixed cache scopes preserved cached HTTP response");
            httpCacheClear = ((IEngineSiteDataWriter)first.View).ClearProfileDataAsync(
                EngineProfileDataKinds.DiskCache, () => active == first && !first.Closing && !shuttingDown);
            phase = 35;
        }
        else if (phase == 35 && httpCacheClear is { IsCompleted: true })
        {
            if (!httpCacheClear.IsCompletedSuccessfully || !httpCacheClear.Result) { Fail(); return; }
            address.Text = Url("/tabs-http-cache-cleared");
            NavigateAddress();
            phase = 36;
        }
        else if (phase == 36 && first?.View.DocumentTitle == "TAB_HTTP_CACHE_CLEARED")
        {
            if (first.View.NativeHandle != firstId || first.View.Source != Url("/tabs-http-cache-cleared")) { Fail(); return; }
            Log("HTTP cache clear refetched resource and preserved origin storage");
            address.Text = Url("/tabs-http-cache-cookie");
            NavigateAddress();
            phase = 37;
        }
        else if (phase == 37 && first?.View.DocumentTitle == "TAB_HTTP_CACHE_COOKIE")
        {
            Log("HTTP cache clear cookie preservation probe completed");
            address.Text = Url("/tabs-batch-seed-first");
            NavigateAddress();
            phase = 38;
        }
        else if (phase == 38 && first?.View.DocumentTitle == "TAB_BATCH_SEED_FIRST")
        {
            storageClear = ((IEngineSiteDataWriter)first.View).ClearProfileDataAsync(
                EngineProfileDataKinds.DomStorage, () => true);
            phase = 39;
        }
        else if (phase == 39 && storageClear is { IsCompleted: true })
        {
            if (storageClear.Exception?.GetBaseException() is not NotSupportedException) { Fail(); return; }
            knownOriginClear = first!.View.ClearKnownFixtureOriginsAsync(() => false);
            phase = 40;
        }
        else if (phase == 40 && knownOriginClear is { IsCompleted: true })
        {
            if (!knownOriginClear.IsCompletedSuccessfully || knownOriginClear.Result != 0) { Fail(); return; }
            address.Text = Url("/tabs-batch-denied");
            NavigateAddress();
            phase = 41;
        }
        else if (phase == 41 && first?.View.DocumentTitle == "TAB_BATCH_DENIED")
        {
            deletionAuthorizationChecks = 0;
            knownOriginClear = first.View.ClearKnownFixtureOriginsAsync(() => ++deletionAuthorizationChecks <= 2);
            phase = 42;
        }
        else if (phase == 42 && knownOriginClear is { IsCompleted: true })
        {
            if (!knownOriginClear.IsCompletedSuccessfully || knownOriginClear.Result != 1 ||
                deletionAuthorizationChecks < 3) { Fail(); return; }
            address.Text = Url("/tabs-batch-first-deleted");
            NavigateAddress();
            phase = 43;
        }
        else if (phase == 43 && first?.View.DocumentTitle == "TAB_BATCH_FIRST_DELETED")
        {
            address.Text = Url("/tabs-batch-kept");
            NavigateAddress();
            phase = 44;
        }
        else if (phase == 44 && first?.View.DocumentTitle == "TAB_BATCH_KEPT")
        {
            Log("Known-origin batch revocation acknowledged one clear and preserved second origin");
            address.Text = Url("/tabs-batch-reseed-first");
            NavigateAddress();
            phase = 45;
        }
        else if (phase == 45 && first?.View.DocumentTitle == "TAB_BATCH_RESEED_FIRST")
        {
            knownOriginClear = first.View.ClearKnownFixtureOriginsAsync(
                () => active == first && !first.Closing && !shuttingDown);
            phase = 46;
        }
        else if (phase == 46 && knownOriginClear is { IsCompleted: true })
        {
            if (!knownOriginClear.IsCompletedSuccessfully || knownOriginClear.Result != 2) { Fail(); return; }
            address.Text = Url("/tabs-batch-final-first");
            NavigateAddress();
            phase = 47;
        }
        else if (phase == 47 && first?.View.DocumentTitle == "TAB_BATCH_FINAL_FIRST")
        {
            address.Text = Url("/tabs-batch-second-deleted");
            NavigateAddress();
            phase = 48;
        }
        else if (phase == 48 && first?.View.DocumentTitle == "TAB_BATCH_SECOND_DELETED")
        {
            if (first.View.NativeHandle != firstId || first.View.Source != Url("/tabs-batch-second-deleted")) { Fail(); return; }
            Log("Known-origin batch cleared both fixture origins without claiming full profile clear");
            address.Text = Url("/tabs-isolation-seed");
            NavigateAddress();
            phase = 49;
        }
        else if (phase == 49 && first?.View.DocumentTitle == "TAB_ISOLATION_SEEDED")
        {
            Log("Seeded persistent synthetic storage for next-process isolation probe");
            firstDomains = ((IEngineSiteDataReader)first.View).GetCookieDomainsAsync();
            phase = 51;
        }
        else if (phase == 51 && firstDomains is { IsCompleted: true })
        {
            if (!firstDomains.IsCompletedSuccessfully || firstDomains.Result.Count != 2 ||
                firstDomains.Result.Any(domain => domain != "127.0.0.1")) { Fail(); return; }
            Log("Persistent synthetic cookie present before shutdown");
            result = 0;
            BeginShutdown();
        }
        else if (phase == 50 && first?.View.DocumentTitle == "TAB_FRESH_PROFILE")
        {
            if (!freshProfileProbe || first.View.NativeHandle != firstId ||
                first.View.Source != Url("/tabs-fresh-probe")) { Fail(); return; }
            Log("Fresh process saw no earlier LocalStorage or CacheStorage");
            if ((IBrowserEngineView)first.View is IEngineLoginForms) { Fail(); return; }
            address.Text = Url(LoginProbePaths[0]);
            NavigateAddress();
            phase = 52;
        }
        else if (phase == 52 && first?.View.DocumentTitle == "TAB_LOGIN_" + loginProbeIndex &&
                 !first.View.IsFixtureLoading)
        {
            var page = Url(LoginProbePaths[loginProbeIndex]);
            if (first.View.Source != page) { Fail(); return; }
            var origin = new Uri(page).GetLeftPart(UriPartial.Authority);
            loginProbe = first.View.ProbeFixtureLoginFormAsync(origin, page,
                () => active == first && !first.Closing && !shuttingDown);
            phase = 53;
        }
        else if (phase == 53 && loginProbe is { IsCompleted: true })
        {
            if (!loginProbe.IsCompletedSuccessfully || loginProbe.Result is null ||
                loginProbe.Result.Value != (loginProbeIndex == 0)) { Fail(); return; }
            if (loginProbeIndex == 0)
            {
                var page = Url(LoginProbePaths[0]);
                var origin = new Uri(page).GetLeftPart(UriPartial.Authority);
                deletionAuthorizationChecks = 0;
                loginProbe = first!.View.ProbeFixtureLoginFormAsync(origin, page, () => ++deletionAuthorizationChecks == 1);
                phase = 54;
                return;
            }
            if (++loginProbeIndex == LoginProbePaths.Length)
            {
                Log("Boolean-only login probe accepted one form and rejected hidden, ambiguous, cross-origin, iframe and new-password forms");
                // Existing detection pages are outside the separate values allowlist.
                var page = Url(LoginProbePaths[^1]);
                loginProbe = first!.View.CheckFixtureLoginValuesAsync(new Uri(page).GetLeftPart(UriPartial.Authority), page, () => true);
                phase = 55;
            }
            else
            {
                address.Text = Url(LoginProbePaths[loginProbeIndex]);
                NavigateAddress();
                phase = 52;
            }
        }
        else if (phase == 54 && loginProbe is { IsCompleted: true })
        {
            if (!loginProbe.IsCompletedSuccessfully || loginProbe.Result is not null || deletionAuthorizationChecks < 2) { Fail(); return; }
            Log("Login probe discarded result after authorization expired");
            loginProbeIndex = 1;
            address.Text = Url(LoginProbePaths[loginProbeIndex]);
            NavigateAddress();
            phase = 52;
        }
        else if (phase == 55 && loginProbe is { IsCompleted: true })
        {
            if (!loginProbe.IsCompletedSuccessfully || loginProbe.Result is not null) { Fail(); return; }
            address.Text = Url(LoginValuesPaths[0]);
            NavigateAddress();
            phase = 56;
        }
        else if (phase == 56 && first?.View.DocumentTitle == "TAB_LOGIN_VALUES_" + loginValuesIndex &&
                 !first.View.IsFixtureLoading)
        {
            var page = Url(LoginValuesPaths[loginValuesIndex]);
            if (first.View.Source != page) { Fail(); return; }
            var origin = new Uri(page).GetLeftPart(UriPartial.Authority);
            if (loginValuesIndex == 0)
            {
                deletionAuthorizationChecks = 0;
                loginProbe = first.View.CheckFixtureLoginValuesAsync(origin, page, () => ++deletionAuthorizationChecks == 1);
                phase = 57;
            }
            else
            {
                loginProbe = first.View.CheckFixtureLoginValuesAsync(origin, page,
                    () => active == first && !first.Closing && !shuttingDown);
                phase = 58;
            }
        }
        else if (phase == 57 && loginProbe is { IsCompleted: true })
        {
            if (!loginProbe.IsCompletedSuccessfully || loginProbe.Result is not null ||
                deletionAuthorizationChecks != 2) { Fail(); return; }
            Log("Synthetic values check rejected authorization at native dispatch");
            var page = Url(LoginValuesPaths[0]);
            loginProbe = first!.View.CheckFixtureLoginValuesAsync(new Uri(page).GetLeftPart(UriPartial.Authority), page,
                () => active == first && !first.Closing && !shuttingDown);
            phase = 58;
        }
        else if (phase == 58 && loginProbe is { IsCompleted: true })
        {
            if (!loginProbe.IsCompletedSuccessfully || loginProbe.Result is null ||
                loginProbe.Result.Value != (loginValuesIndex == 0)) { Fail(); return; }
            if (++loginValuesIndex == LoginValuesPaths.Length)
            {
                Log("Synthetic login values equality accepted matching markers and rejected empty and mismatched markers");
                var page = Url(LoginValuesPaths[^1]);
                loginProbe = first!.View.FillFixtureLoginAsync(new Uri(page).GetLeftPart(UriPartial.Authority), page, () => true);
                phase = 59;
            }
            else
            {
                address.Text = Url(LoginValuesPaths[loginValuesIndex]);
                NavigateAddress();
                phase = 56;
            }
        }
        else if (phase == 59 && loginProbe is { IsCompleted: true })
        {
            if (!loginProbe.IsCompletedSuccessfully || loginProbe.Result is not null) { Fail(); return; }
            address.Text = Url(LoginFillPaths[0]);
            NavigateAddress();
            phase = 60;
        }
        else if (phase == 60 && first?.View.DocumentTitle == "TAB_LOGIN_FILL_" + loginFillIndex &&
                 !first.View.IsFixtureLoading)
        {
            var page = Url(LoginFillPaths[loginFillIndex]);
            if (first.View.Source != page || first.View.NativeHandle != firstId) { Fail(); return; }
            var origin = new Uri(page).GetLeftPart(UriPartial.Authority);
            deletionAuthorizationChecks = 0;
            loginProbe = first.View.FillFixtureLoginAsync(origin, page,
                () => active == first && !first.Closing && !shuttingDown &&
                    (loginFillIndex != 4 || ++deletionAuthorizationChecks == 1));
            phase = 61;
        }
        else if (phase == 61 && loginProbe is { IsCompleted: true })
        {
            bool? expected = loginFillIndex == 4 ? null : loginFillIndex < 2;
            if (!loginProbe.IsCompletedSuccessfully || loginProbe.Result != expected ||
                (loginFillIndex == 4 && deletionAuthorizationChecks != 2)) { Fail(); return; }
            var page = Url(LoginFillPaths[loginFillIndex]);
            loginProbe = first!.View.CheckFixtureLoginFillStateAsync(new Uri(page).GetLeftPart(UriPartial.Authority),
                page, () => active == first && !first.Closing && !shuttingDown);
            phase = 62;
        }
        else if (phase == 62 && loginProbe is { IsCompleted: true })
        {
            if (!loginProbe.IsCompletedSuccessfully || loginProbe.Result != true) { Fail(); return; }
            if (++loginFillIndex == LoginFillPaths.Length)
            {
                Log("Synthetic login fill verified exact markers, input/change events, existing values and revoked dispatch without submission");
                address.Text = Url("/tabs-login-fill-duplicate");
                NavigateAddress();
                phase = 63;
            }
            else
            {
                address.Text = Url(LoginFillPaths[loginFillIndex]);
                NavigateAddress();
                phase = 60;
            }
        }
        else if (phase == 63 && first?.View.DocumentTitle == "TAB_LOGIN_LIFETIME_DUPLICATE" && !first.View.IsFixtureLoading)
        {
            var page = Url("/tabs-login-fill-duplicate");
            var origin = new Uri(page).GetLeftPart(UriPartial.Authority);
            if (first.View.Source != page) { Fail(); return; }
            lifetimeAuthorizationChecks = 0;
            loginProbe = first.View.FillFixtureLoginAsync(origin, page, () =>
            {
                // Reenter during native dispatch authorization, while the
                // original managed/native operation owns its slot.
                if (++lifetimeAuthorizationChecks == 2)
                    duplicateLoginProbe = first.View.FillFixtureLoginAsync(origin, page, () => true);
                return active == first && !first.Closing && !shuttingDown;
            });
            phase = 64;
        }
        else if (phase == 64 && loginProbe is { IsCompleted: true })
        {
            if (!loginProbe.IsCompletedSuccessfully || loginProbe.Result != true ||
                duplicateLoginProbe is not { IsCompletedSuccessfully: true } || duplicateLoginProbe.Result is not null)
            { Fail(); return; }
            var page = Url("/tabs-login-fill-duplicate");
            loginProbe = first!.View.CheckFixtureLoginFillStateAsync(new Uri(page).GetLeftPart(UriPartial.Authority), page, () => true);
            phase = 65;
        }
        else if (phase == 65 && loginProbe is { IsCompleted: true })
        {
            if (!loginProbe.IsCompletedSuccessfully || loginProbe.Result != true) { Fail(); return; }
            Log("Duplicate login operation rejected without releasing original slot");
            loginSpare = AddTab();
            if (loginSpare is null) { Fail(); return; }
            Select(first!);
            address.Text = Url("/tabs-login-fill-switch");
            NavigateAddress();
            phase = 66;
        }
        else if (phase == 66 && first?.View.DocumentTitle == "TAB_LOGIN_LIFETIME_SWITCH" &&
                 loginSpare?.View.NativeHandle > 0 && !first.View.IsFixtureLoading)
        {
            var page = Url("/tabs-login-fill-switch");
            if (first.View.Source != page) { Fail(); return; }
            lifetimeAuthorizationChecks = 0;
            loginProbe = first.View.FillFixtureLoginAsync(new Uri(page).GetLeftPart(UriPartial.Authority), page, () =>
            {
                if (++lifetimeAuthorizationChecks == 2)
                {
                    Select(loginSpare!);
                    Select(first);
                }
                return active == first && !first.Closing && !shuttingDown;
            });
            phase = 67;
        }
        else if (phase == 67 && loginProbe is { IsCompleted: true })
        {
            if (!loginProbe.IsCompletedSuccessfully || loginProbe.Result is not null || lifetimeAuthorizationChecks != 2)
            { Fail(); return; }
            var page = Url("/tabs-login-fill-switch");
            loginProbe = first!.View.CheckFixtureLoginFillStateAsync(new Uri(page).GetLeftPart(UriPartial.Authority), page, () => true);
            phase = 68;
        }
        else if (phase == 68 && loginProbe is { IsCompleted: true })
        {
            if (!loginProbe.IsCompletedSuccessfully || loginProbe.Result != true) { Fail(); return; }
            Log("A-B-A tab switch invalidated login authorization and preserved empty form");
            CloseOtherTabs(first!);
            if (active != first || first!.Closing || first.View.NativeHandle != firstId ||
                loginSpare is not { Closing: true }) { Fail(); return; }
            Log("Close other tabs retained the selected view and requested normal closure");
            address.Text = Url("/tabs-login-fill-navigation");
            NavigateAddress();
            phase = 69;
        }
        else if (phase == 69 && first?.View.DocumentTitle == "TAB_LOGIN_LIFETIME_NAVIGATION" && !first.View.IsFixtureLoading)
        {
            var page = Url("/tabs-login-fill-navigation");
            if (first.View.Source != page) { Fail(); return; }
            lifetimeAuthorizationChecks = 0;
            loginProbe = first.View.FillFixtureLoginAsync(new Uri(page).GetLeftPart(UriPartial.Authority), page, () =>
            {
                if (++lifetimeAuthorizationChecks == 2)
                    first.View.Navigate(Url("/tabs-login-fill-destination"));
                return active == first && !first.Closing && !shuttingDown;
            });
            phase = 70;
        }
        else if (phase == 70 && loginProbe is { IsCompleted: true } &&
                 first?.View.DocumentTitle == "TAB_LOGIN_LIFETIME_DESTINATION" && !first.View.IsFixtureLoading)
        {
            if (!loginProbe.IsCompletedSuccessfully || loginProbe.Result is not null || lifetimeAuthorizationChecks != 2)
            { Fail(); return; }
            var page = Url("/tabs-login-fill-destination");
            if (first.View.Source != page || first.View.NativeHandle != firstId) { Fail(); return; }
            loginProbe = first.View.CheckFixtureLoginFillStateAsync(new Uri(page).GetLeftPart(UriPartial.Authority), page, () => true);
            phase = 71;
        }
        else if (phase == 71 && loginProbe is { IsCompleted: true })
        {
            if (!loginProbe.IsCompletedSuccessfully || loginProbe.Result != true) { Fail(); return; }
            Log("Navigation during native authorization rejected fill and preserved destination form");
            phase = 72;
        }
        else if (phase == 72 && CefNative.VeilCefLiveViewCount() == 1 && retired.Count == 0)
        {
            loginSpare = AddTab();
            if (loginSpare is null) { Fail(); return; }
            phase = 73;
        }
        else if (phase == 73 && loginSpare is { } closingTab && closingTab.View.NativeHandle != 0)
        {
            closingLoginId = closingTab.View.NativeHandle;
            if (closingLoginId == firstId) { Fail(); return; }
            address.Text = Url("/tabs-login-fill-closing");
            NavigateAddress();
            phase = 74;
        }
        else if (phase == 74 && loginSpare is { } closingTarget &&
                 closingTarget.View.DocumentTitle == "TAB_LOGIN_LIFETIME_CLOSING" && !closingTarget.View.IsFixtureLoading)
        {
            var page = Url("/tabs-login-fill-closing");
            if (closingTarget.View.Source != page || closingTarget.View.NativeHandle != closingLoginId) { Fail(); return; }
            lifetimeAuthorizationChecks = 0;
            loginProbe = closingTarget.View.FillFixtureLoginAsync(new Uri(page).GetLeftPart(UriPartial.Authority), page, () =>
            {
                if (++lifetimeAuthorizationChecks == 2) RequestClose(closingTarget);
                // Intentionally return true: closing must invalidate the
                // captured generation even if the caller fails to revoke.
                return true;
            });
            phase = 75;
        }
        else if (phase == 75 && loginProbe is { IsCompleted: true } &&
                 CefNative.VeilCefClosed(closingLoginId) != 0 && retired.Count == 0)
        {
            if (!loginProbe.IsCompletedSuccessfully || loginProbe.Result is not null || lifetimeAuthorizationChecks != 2 ||
                active != first || first!.View.NativeHandle != firstId || CefNative.VeilCefLiveViewCount() != 1)
            { Fail(); return; }
            var page = Url("/tabs-login-fill-closing");
            CefNative.CookieDeleteAuthorization allow = _ => 1;
            if (CefNative.VeilCefStartLoginFill(closingLoginId, new Uri(page).GetLeftPart(UriPartial.Authority), page, allow) != 0 ||
                CefNative.VeilCefLoginProbeStatus(closingLoginId) != -1) { Fail(); return; }
            Log("Closing login target invalidated authorization and retired native identity");
            loginSpare = AddTab();
            if (loginSpare is null) { Fail(); return; }
            phase = 76;
        }
        else if (phase == 76 && loginSpare is { } reopenedTab && reopenedTab.View.NativeHandle != 0)
        {
            if (reopenedTab.View.NativeHandle <= closingLoginId) { Fail(); return; }
            address.Text = Url("/tabs-login-fill-reopened");
            NavigateAddress();
            phase = 77;
        }
        else if (phase == 77 && loginSpare is { } newTarget &&
                 newTarget.View.DocumentTitle == "TAB_LOGIN_LIFETIME_REOPENED" && !newTarget.View.IsFixtureLoading)
        {
            var page = Url("/tabs-login-fill-reopened");
            if (newTarget.View.Source != page) { Fail(); return; }
            loginProbe = newTarget.View.CheckFixtureLoginFillStateAsync(new Uri(page).GetLeftPart(UriPartial.Authority), page,
                () => active == newTarget && !newTarget.Closing && !shuttingDown);
            phase = 78;
        }
        else if (phase == 78 && loginProbe is { IsCompleted: true })
        {
            if (!loginProbe.IsCompletedSuccessfully || loginProbe.Result != true) { Fail(); return; }
            Log("Reopened login view retained new identity and empty form");
            RequestClose(loginSpare!);
            phase = 79;
        }
        else if (phase == 79 && CefNative.VeilCefLiveViewCount() == 1 && retired.Count == 0 && active == first)
        {
            address.Text = Url("/tabs-login-renderer-failure");
            NavigateAddress();
            phase = 80;
        }
        else if (phase == 80 && first?.View.DocumentTitle == "TAB_LOGIN_RENDERER_FAILURE" && !first.View.IsFixtureLoading)
        {
            var page = Url("/tabs-login-renderer-failure");
            if (first.View.Source != page || first.View.NativeHandle != firstId) { Fail(); return; }
            expectLoginRendererFailure = true;
            phase = 81;
            loginProbe = first.View.AwaitFixtureLoginRendererFailureAsync(new Uri(page).GetLeftPart(UriPartial.Authority), page,
                () => active == first && !first.Closing && !shuttingDown);
        }
        else if (phase == 81 && loginRendererFailures == 1 && loginProbe is { IsCompleted: true })
        {
            if (!loginProbe.IsCompletedSuccessfully || loginProbe.Result is not null ||
                first!.View.NativeHandle != firstId || CefNative.VeilCefLiveViewCount() != 1)
            { Fail(); return; }
            var page = Url("/tabs-login-renderer-failure");
            var origin = new Uri(page).GetLeftPart(UriPartial.Authority);
            CefNative.CookieDeleteAuthorization allow = _ => 1;
            if (CefNative.VeilCefStartLoginRendererWait(firstId, origin, page, allow) != 0) { Fail(); return; }
            Log("Failed renderer refused another login observation before recovery");
            address.Text = Url("/tabs-login-fill-renderer-recovered");
            NavigateAddress();
            phase = 82;
        }
        else if (phase == 82 && first?.View.DocumentTitle == "TAB_LOGIN_RENDERER_RECOVERED" && !first.View.IsFixtureLoading)
        {
            var page = Url("/tabs-login-fill-renderer-recovered");
            if (first.View.Source != page || first.View.NativeHandle != firstId) { Fail(); return; }
            loginProbe = first.View.CheckFixtureLoginFillStateAsync(new Uri(page).GetLeftPart(UriPartial.Authority), page,
                () => active == first && !first.Closing && !shuttingDown);
            phase = 83;
        }
        else if (phase == 83 && loginProbe is { IsCompleted: true })
        {
            if (!loginProbe.IsCompletedSuccessfully || loginProbe.Result != true || loginRendererFailures != 1)
            { Fail(); return; }
            Log("Explicit recovery navigation restored login observation on the same view with empty form");
            result = 0;
            BeginShutdown();
        }
    }
}
