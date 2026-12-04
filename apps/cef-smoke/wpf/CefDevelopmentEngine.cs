// SPDX-License-Identifier: MPL-2.0
using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;

namespace Veil.Desktop;

internal sealed class CefDevelopmentEngine : IBrowserEngine
{
    private readonly System.Windows.Threading.Dispatcher dispatcher = System.Windows.Threading.Dispatcher.CurrentDispatcher;
    private readonly List<CefDevelopmentView> views = new();

    public string DisplayName => "CEF development host";
    public string? RuntimeVersion => null;
    public bool IsReady { get; private set; }

    internal static string FixtureProfile => Path.GetFullPath(Path.Combine(Path.GetTempPath(),
        $"veil-cef-wpf-profile-{Environment.ProcessId}"));

    public Task InitializeAsync(string protectedProfileRoot, NetworkSettings network)
    {
        dispatcher.VerifyAccess();
        string? nativeProfile = Marshal.PtrToStringUni(CefNative.VeilCefProfile());
        if (network != NetworkSettings.Standard ||
            !string.Equals(FixtureProfile, Path.GetFullPath(protectedProfileRoot), StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(FixtureProfile, nativeProfile, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("CEF development requires its synthetic profile and default fixture settings.");
        IsReady = true;
        return Task.CompletedTask;
    }

    internal int TrackedViewCount
    {
        get
        {
            dispatcher.VerifyAccess();
            return views.Count;
        }
    }

    internal void ReapReleasedViews()
    {
        dispatcher.VerifyAccess();
        // Keep native callback delegates rooted until OnBeforeClose. An
        // unattached view occupies a reservation until explicitly disposed.
        views.RemoveAll(static view => view.IsSlotReleased);
    }

    public IBrowserEngineView CreateView(string? privateProfileName = null)
    {
        dispatcher.VerifyAccess();
        ReapReleasedViews();
        if (!IsReady || privateProfileName is not null || views.Count >= CefNative.VeilCefViewLimit() ||
            CefNative.VeilCefLiveViewCount() >= CefNative.VeilCefViewLimit())
            throw new InvalidOperationException("The CEF development view limit or profile restriction was reached.");
        var view = new CefDevelopmentView();
        views.Add(view);
        return view;
    }
}

internal enum CefDevelopmentShortcut
{
    Address = 1, NewTab = 2, CloseTab = 3, NextTab = 4, PreviousTab = 5,
    Reload = 6, Back = 7, Forward = 8, Escape = 9, Find = 10, Fullscreen = 11,
    NewWindow = 12, CloseWindow = 13
}

internal sealed class CefDevelopmentView : HwndHost, IBrowserEngineView, IEngineSiteDataReader, IEngineSiteDataWriter, IEngineSiteDataCapabilities
{
    // Conservative metadata only: the native fixture checks remain authoritative.
    public SiteDataCapabilities SiteDataSupport =>
        !disposed && NativeHandle != 0 && CefNative.VeilCefClosed(NativeHandle) == 0 &&
        Environment.GetEnvironmentVariable("VEIL_CEF_WPF_TABS") == "1" &&
        Uri.TryCreate(Environment.GetEnvironmentVariable("VEIL_CEF_WPF_TEST_URL"), UriKind.Absolute, out var fixture) &&
        fixture.Scheme == Uri.UriSchemeHttp && fixture.Host == "127.0.0.1" &&
        !fixture.IsDefaultPort && fixture.UserInfo.Length == 0
            ? SiteDataCapabilities.CefTabFixture : SiteDataCapabilities.Unavailable;
    // Process-lifetime delegate: a native visitor can outlive its initiating Task.
    // Only a current per-view authorization can permit a cookie deletion.
    private static readonly Dictionary<ulong, Func<bool>> cookieDeleteAuthorizations = new();
    private static readonly CefNative.CookieDeleteAuthorization cookieDeleteAuthorization = AuthorizeCookieDelete;
    private static int AuthorizeCookieDelete(ulong id)
    {
        try { return cookieDeleteAuthorizations.TryGetValue(id, out var authorize) && authorize() ? 1 : 0; }
        catch (Exception) { return 0; }
    }
    private nint hwnd;
    private bool disposed;
    private ulong loginContextEpoch;
    private bool loginOperationActive;
    internal void InvalidateFixtureLoginContext()
    {
        Dispatcher.VerifyAccess();
        loginContextEpoch++;
    }
    private ulong retiredHandle;
    internal bool IsSlotReleased => disposed && NativeHandle == 0 &&
        (retiredHandle == 0 || CefNative.VeilCefClosed(retiredHandle) != 0);
    internal ulong NativeHandle { get; private set; }

    // Read-only observation of the existing WPF wrapper HWND and its parent.
    internal bool HasObservedWindowParent(ulong id, nint child, Window expectedWindow)
    {
        Dispatcher.VerifyAccess();
        nint parent = new WindowInteropHelper(expectedWindow).Handle;
        return !disposed && id != 0 && child != 0 && parent != 0 &&
            NativeHandle == id && hwnd == child && Handle == child &&
            CefNative.VeilCefClosed(id) == 0 &&
            CefNative.IsWindow(child) && CefNative.IsWindow(parent) &&
            CefNative.GetParent(child) == parent &&
            PresentationSource.FromVisual(this) is HwndSource source && source.Handle == parent;
    }
    private readonly CefNative.BeforeBrowse onStarting;
    private readonly CefNative.NavigationComplete onCompleted;
    private readonly CefNative.PageStateChanged onPageStateChanged;
    private readonly CefNative.RenderProcessFailed onRenderProcessFailed;
    private readonly CefNative.BrowserShortcut onBrowserShortcut;
    internal Func<CefDevelopmentShortcut, bool>? BrowserShortcutRequested { get; set; }
    public event EventHandler<EngineProcessFailedEventArgs>? ProcessFailed;
    // Native CEF denies popups until multi-view adoption and web-requested close are supported.
    public event Func<EngineNewWindowRequest, Task>? NewWindowRequested { add { } remove { } }
    public event EventHandler? WindowCloseRequested { add { } remove { } }
    public event EventHandler? FullScreenChanged;
    public bool? IsPageFullScreen => hwnd == 0 || CefNative.VeilCefClosed(NativeHandle) != 0
        ? null : CefNative.VeilCefIsPageFullScreen(NativeHandle) != 0;
    private bool fullscreenExitPending;
    public async Task<bool> TryExitPageFullScreenAsync()
    {
        Dispatcher.VerifyAccess();
        if (disposed || fullscreenExitPending || IsPageFullScreen != true) return false;
        RequireView();
        ulong id = NativeHandle, epoch = loginContextEpoch;
        fullscreenExitPending = true;
        try
        {
            if (CefNative.VeilCefExitPageFullscreen(id) == 0) return false;
            var deadline = System.Diagnostics.Stopwatch.StartNew();
            while (!disposed && NativeHandle == id && loginContextEpoch == epoch &&
                   CefNative.VeilCefClosed(id) == 0)
            {
                if (IsPageFullScreen == false) return true;
                if (deadline.Elapsed > TimeSpan.FromSeconds(3)) return false;
                await Task.Delay(10);
            }
            return false;
        }
        finally { fullscreenExitPending = false; }
    }
    public event EventHandler? SourceChanged;
    public event EventHandler? TitleChanged;
    public event EventHandler? HistoryChanged;
    // The development adapter does not yet expose cached favicon image bytes.
    public event EventHandler? FaviconChanged { add { } remove { } }
    public Task<Stream?> GetFaviconPngAsync() => Task.FromResult<Stream?>(null);
    public event EventHandler? AudioStateChanged;
    public bool? IsDocumentPlayingAudio => null;
    public bool? IsMuted => hwnd == 0 || CefNative.VeilCefClosed(NativeHandle) != 0
        ? null : CefNative.VeilCefIsMuted(NativeHandle) != 0;
    public void SetMuted(bool muted)
    {
        RequireView();
        if (IsMuted == muted) return;
        CefNative.VeilCefSetMuted(NativeHandle, muted ? 1 : 0);
        AudioStateChanged?.Invoke(this, EventArgs.Empty);
    }

    public event EventHandler<EngineNavigationStartingEventArgs>? NavigationStarting;
    public event EventHandler<EngineNavigationCompletedEventArgs>? NavigationCompleted;

    internal CefDevelopmentView()
    {
        onBrowserShortcut = (id, command) =>
        {
            if (!Dispatcher.CheckAccess() || disposed || hwnd == 0 || id == 0 || NativeHandle != id ||
                !Enum.IsDefined(typeof(CefDevelopmentShortcut), command)) return 0;
            try { return BrowserShortcutRequested?.Invoke((CefDevelopmentShortcut)command) == true ? 1 : 0; }
            catch (Exception) { return 0; }
        };
        onRenderProcessFailed = code =>
        {
            if (disposed || hwnd == 0) return;
            InvalidateFixtureLoginContext();
            try
            {
                ProcessFailed?.Invoke(this, new EngineProcessFailedEventArgs(EngineFailureScope.PageOrChildProcess, code));
            }
            catch (Exception error)
            {
                System.Diagnostics.Trace.TraceError("CEF process failure handler failed: {0}", error.GetType().Name);
            }
        };
        onPageStateChanged = kind =>
        {
            if (disposed || hwnd == 0) return;
            try
            {
                switch (kind)
                {
                    case 1: InvalidateFixtureLoginContext(); SourceChanged?.Invoke(this, EventArgs.Empty); break;
                    case 2: TitleChanged?.Invoke(this, EventArgs.Empty); break;
                    case 3: HistoryChanged?.Invoke(this, EventArgs.Empty); break;
                    case 4: FullScreenChanged?.Invoke(this, EventArgs.Empty); break;
                }
            }
            catch (Exception error)
            {
                System.Diagnostics.Trace.TraceError("CEF page state handler failed: {0}", error.GetType().Name);
            }
        };
        onStarting = (url, id, redirect) =>
        {
            if (disposed) return 1;
            InvalidateFixtureLoginContext();
            var callback = NavigationStarting;
            if (callback is null) return 1;
            try
            {
                var request = new EngineNavigationStartingEventArgs(url, id, redirect != 0);
                callback(this, request);
                return request.Cancel ? 1 : 0;
            }
            catch (Exception)
            {
                return 1;
            }
        };
        onCompleted = (id, success, canceled, code) =>
        {
            if (disposed) return;
            try
            {
                NavigationCompleted?.Invoke(this,
                    new EngineNavigationCompletedEventArgs(id, success != 0, canceled != 0,
                        new EngineNavigationError(EngineErrorDomain.Cef, code, $"CEF ({code})")));
            }
            catch (Exception error)
            {
                System.Diagnostics.Trace.TraceError("CEF navigation completion handler failed: {0}", error.GetType().Name);
            }
        };
    }

    // Deliberately not IEngineLoginForms: HTTP synthetic detection is not a
    // product credential capability. The native route allowlist is authoritative.
    internal bool IsFixtureLoading => NativeHandle == 0 || CefNative.VeilCefFixtureLoading(NativeHandle) != 0;

    private enum FixtureLoginOperation { Probe, CheckValues, Fill, CheckFillState, AwaitRendererFailure }

    internal Task<bool?> ProbeFixtureLoginFormAsync(string origin, string page, Func<bool> stillAuthorized) =>
        ObserveFixtureLoginAsync(origin, page, stillAuthorized, FixtureLoginOperation.Probe);

    // Synthetic marker equality only. No username/password payload crosses
    // this boundary, and the product credential capability stays absent.
    internal Task<bool?> CheckFixtureLoginValuesAsync(string origin, string page, Func<bool> stillAuthorized) =>
        ObserveFixtureLoginAsync(origin, page, stillAuthorized, FixtureLoginOperation.CheckValues);

    // Fixed test markers only. A null after dispatch cannot imply rollback.
    internal Task<bool?> FillFixtureLoginAsync(string origin, string page, Func<bool> stillAuthorized) =>
        ObserveFixtureLoginAsync(origin, page, stillAuthorized, FixtureLoginOperation.Fill);

    internal Task<bool?> CheckFixtureLoginFillStateAsync(string origin, string page, Func<bool> stillAuthorized) =>
        ObserveFixtureLoginAsync(origin, page, stillAuthorized, FixtureLoginOperation.CheckFillState);

    internal Task<bool?> AwaitFixtureLoginRendererFailureAsync(string origin, string page, Func<bool> stillAuthorized) =>
        ObserveFixtureLoginAsync(origin, page, stillAuthorized, FixtureLoginOperation.AwaitRendererFailure);

    private async Task<bool?> ObserveFixtureLoginAsync(string origin, string page,
        Func<bool> stillAuthorized, FixtureLoginOperation operation)
    {
        Dispatcher.VerifyAccess();
        if (loginOperationActive) return null;
        RequireView();
        ulong id = NativeHandle;
        ulong epoch = loginContextEpoch;
        bool ContextMatches() => !disposed && NativeHandle == id && loginContextEpoch == epoch &&
            CefNative.VeilCefClosed(id) == 0 && SiteDataSupport.Scope == SiteDataScope.SyntheticFixture &&
            SiteDataPolicy.Origin(page) == origin && Source == page && !IsFixtureLoading;
        // The callback may reenter the host, switch away and back, or navigate.
        // A matching URL/active view alone does not revive an expired generation.
        bool Current() => ContextMatches() && stillAuthorized() && ContextMatches();
        loginOperationActive = true;
        bool started = false;
        try
        {
            if (!Current()) return null;
            CefNative.CookieDeleteAuthorization authorize = handle =>
            {
                try { return handle == id && Dispatcher.CheckAccess() && Current() ? 1 : 0; }
                catch (Exception) { return 0; }
            };
            int nativeStart = operation switch
            {
                FixtureLoginOperation.Probe => CefNative.VeilCefStartLoginProbe(id, origin, page),
                FixtureLoginOperation.CheckValues => CefNative.VeilCefStartLoginValuesCheck(id, origin, page, authorize),
                FixtureLoginOperation.Fill => CefNative.VeilCefStartLoginFill(id, origin, page, authorize),
                FixtureLoginOperation.CheckFillState => CefNative.VeilCefStartLoginFillState(id, origin, page, authorize),
                FixtureLoginOperation.AwaitRendererFailure => CefNative.VeilCefStartLoginRendererWait(id, origin, page, authorize),
                _ => 0
            };
            // Native invokes the callback synchronously and never retains it.
            GC.KeepAlive(authorize);
            started = nativeStart == 1;
            if (!started) return null;
            if (operation == FixtureLoginOperation.AwaitRendererFailure &&
                (!Current() || CefNative.VeilCefCrashFixtureLoginRenderer(id, origin, page) != 1))
                return null;
            var deadline = System.Diagnostics.Stopwatch.StartNew();
            int status;
            while ((status = CefNative.VeilCefLoginProbeStatus(id)) == 0)
            {
                if (!Current() || deadline.Elapsed > TimeSpan.FromSeconds(5)) return null;
                await Task.Delay(10);
            }
            if (!Current()) return null;
            return status switch { 1 => true, 2 => false, _ => null };
        }
        finally
        {
            // Only the operation that acquired the native slot can release it.
            if (started) CefNative.VeilCefEndLoginProbe(id);
            loginOperationActive = false;
        }
    }

    public async Task<IReadOnlyList<string>> GetCookieDomainsAsync()
    {
        Dispatcher.VerifyAccess();
        RequireView();
        ulong id = NativeHandle;
        if (CefNative.VeilCefStartCookieDomainScan(id) == 0)
            throw new InvalidOperationException("The fixture cookie scan is unavailable or already active.");
        try
        {
            var deadline = System.Diagnostics.Stopwatch.StartNew();
            while (CefNative.VeilCefCookieDomainScanStatus(id) == 0)
            {
                if (deadline.Elapsed > TimeSpan.FromSeconds(5))
                    throw new TimeoutException("The fixture cookie scan did not complete.");
                await Task.Delay(10);
                RequireView();
                if (NativeHandle != id) throw new InvalidOperationException("The CEF view changed.");
            }
            if (CefNative.VeilCefCookieDomainScanStatus(id) != 1)
                throw new InvalidOperationException("The fixture cookie scan failed.");
            int count = CefNative.VeilCefCookieDomainCount(id);
            if (count is < 0 or > 4096) throw new InvalidOperationException("Invalid cookie domain count.");
            var domains = new List<string>(count);
            for (uint index = 0; index < count; index++)
            {
                string? domain = Marshal.PtrToStringUni(CefNative.VeilCefCookieDomainAt(id, index));
                if (SiteDataPolicy.ValidDomain(domain)) domains.Add(domain!);
            }
            return domains;
        }
        finally { CefNative.VeilCefEndCookieDomainScan(id); }
    }

    public async Task<double?> GetOriginStorageUsageAsync(string origin)
    {
        Dispatcher.VerifyAccess();
        if (string.IsNullOrEmpty(origin) || SiteDataPolicy.Origin(origin) != origin)
            throw new ArgumentException("A canonical HTTP(S) origin is required.", nameof(origin));
        RequireView();
        ulong id = NativeHandle;
        if (CefNative.VeilCefStartStorageUsage(id, origin) == 0)
            throw new InvalidOperationException("The fixture storage usage scan is unavailable or outside its scope.");
        try
        {
            var deadline = System.Diagnostics.Stopwatch.StartNew();
            int status;
            while ((status = CefNative.VeilCefStorageUsageStatus(id)) == 0)
            {
                if (deadline.Elapsed > TimeSpan.FromSeconds(5))
                    throw new TimeoutException("Storage usage scan did not complete.");
                await Task.Delay(10);
                RequireView();
                if (NativeHandle != id) throw new InvalidOperationException("The CEF view changed.");
            }
            if (status != 1) return null;
            double bytes = CefNative.VeilCefStorageUsageBytes(id);
            return double.IsFinite(bytes) && bytes >= 0 ? bytes : null;
        }
        finally { CefNative.VeilCefEndStorageUsage(id); }
    }

    public Task<int?> DeleteCookieDomainAsync(string domain, Func<bool> stillAuthorized)
    {
        Dispatcher.VerifyAccess();
        if (!SiteDataPolicy.ValidDomain(domain) || domain is not ("127.0.0.1" or "localhost"))
            throw new ArgumentException("An exact synthetic loopback domain is required.", nameof(domain));
        return DeleteCookiesAsync(domain, stillAuthorized);
    }

    // Null is an internal explicit profile scope, never accepted by the public domain method.
    private async Task<int?> DeleteCookiesAsync(string? exactDomain, Func<bool> stillAuthorized)
    {
        Dispatcher.VerifyAccess();
        if (!stillAuthorized()) return null;
        RequireView();
        ulong id = NativeHandle;
        if (!cookieDeleteAuthorizations.TryAdd(id,
            () => Dispatcher.CheckAccess() && !disposed && NativeHandle == id &&
                CefNative.VeilCefClosed(id) == 0 && stillAuthorized()))
            throw new InvalidOperationException("A cookie deletion is already active.");
        bool started = false;
        try
        {
            started = (exactDomain is null
                ? CefNative.VeilCefStartProfileCookieDelete(id, cookieDeleteAuthorization)
                : CefNative.VeilCefStartCookieDelete(id, exactDomain, cookieDeleteAuthorization)) != 0;
            if (!started) throw new InvalidOperationException("The fixture cookie deletion is unavailable.");
            var deadline = System.Diagnostics.Stopwatch.StartNew();
            int status;
            while ((status = CefNative.VeilCefCookieDeleteStatus(id)) == 0)
            {
                if (deadline.Elapsed > TimeSpan.FromSeconds(5))
                    throw new TimeoutException("Cookie deletion did not complete; some requests may have been issued.");
                await Task.Delay(10);
                RequireView();
                if (NativeHandle != id) throw new InvalidOperationException("The CEF view changed.");
            }
            if (status == -2) return null;
            if (status != 1) throw new InvalidOperationException("Cookie deletion failed; some requests may have been issued.");
            int count = CefNative.VeilCefCookieDeleteCount(id);
            if (count is < 0 or > 4096) throw new InvalidOperationException("Invalid cookie deletion count.");
            return count;
        }
        finally
        {
            // Invalidate native scan before removing the authorization. A late
            // visitor cannot acquire authorization from a later operation.
            if (started) CefNative.VeilCefEndCookieDelete(id);
            cookieDeleteAuthorizations.Remove(id);
        }
    }

    public async Task<bool> ClearOriginStorageAsync(string origin, Func<bool> stillAuthorized)
    {
        Dispatcher.VerifyAccess();
        if (string.IsNullOrEmpty(origin) || SiteDataPolicy.Origin(origin) != origin)
            throw new ArgumentException("A canonical HTTP(S) origin is required.", nameof(origin));
        if (!stillAuthorized()) return false;
        RequireView();
        ulong id = NativeHandle;
        // Shared per-view mutation authorization prevents overlapping writes.
        if (!cookieDeleteAuthorizations.TryAdd(id,
            () => Dispatcher.CheckAccess() && !disposed && NativeHandle == id &&
                CefNative.VeilCefClosed(id) == 0 && stillAuthorized()))
            throw new InvalidOperationException("A site data mutation is already active.");
        bool started = false;
        try
        {
            int start = CefNative.VeilCefStartStorageClear(id, origin, cookieDeleteAuthorization);
            if (start == -2) return false;
            started = start == 1;
            if (!started) throw new InvalidOperationException("The fixture storage clear is unavailable or outside its scope.");
            var deadline = System.Diagnostics.Stopwatch.StartNew();
            int status;
            while ((status = CefNative.VeilCefStorageClearStatus(id)) == 0)
            {
                if (deadline.Elapsed > TimeSpan.FromSeconds(5))
                    throw new TimeoutException("Storage clear did not complete; changes may already have been applied.");
                await Task.Delay(10);
                RequireView();
                if (NativeHandle != id) throw new InvalidOperationException("The CEF view changed.");
            }
            if (status != 1) throw new InvalidOperationException("Storage clear failed; changes may already have been applied.");
            return true;
        }
        finally
        {
            if (started) CefNative.VeilCefEndStorageClear(id);
            cookieDeleteAuthorizations.Remove(id);
        }
    }
    // This is deliberately not ClearProfileDataAsync(DomStorage). The two known
    // test origins are not a complete inventory of Chromium storage keys.
    internal async Task<int> ClearKnownFixtureOriginsAsync(Func<bool> stillAuthorized)
    {
        Dispatcher.VerifyAccess();
        RequireView();
        if (Environment.GetEnvironmentVariable("VEIL_CEF_WPF_TABS") != "1" ||
            !Uri.TryCreate(Environment.GetEnvironmentVariable("VEIL_CEF_WPF_TEST_URL"), UriKind.Absolute, out var fixture) ||
            fixture.Scheme != Uri.UriSchemeHttp || fixture.Host != "127.0.0.1" ||
            fixture.IsDefaultPort || fixture.UserInfo.Length != 0)
            throw new InvalidOperationException("Known origin clearing requires the synthetic tab fixture.");
        string[] origins = [
            fixture.GetLeftPart(UriPartial.Authority),
            new UriBuilder(fixture) { Host = "localhost" }.Uri.GetLeftPart(UriPartial.Authority)
        ];
        ulong id = NativeHandle;
        int completed = 0;
        foreach (string origin in origins)
        {
            try
            {
                RequireView();
                if (NativeHandle != id) throw new InvalidOperationException("The CEF view changed.");
                // Native scope checks and authorization immediately before dispatch
                // remain mandatory for each separate operation.
                if (!await ClearOriginStorageAsync(origin, stillAuthorized)) return completed;
                completed++;
            }
            catch (Exception error)
            {
                throw new InvalidOperationException(
                    $"Known-origin clear acknowledged {completed} of {origins.Length} requests; other changes may have been applied.", error);
            }
        }
        return completed;
    }

    public async Task<bool> ClearProfileDataAsync(EngineProfileDataKinds kinds, Func<bool> stillAuthorized)
    {
        Dispatcher.VerifyAccess();
        // Reject mixed and unknown flags before any mutation; never silently clear a subset.
        if (kinds == EngineProfileDataKinds.Cookies)
            return await DeleteCookiesAsync(null, stillAuthorized) is not null;
        if (kinds == EngineProfileDataKinds.DiskCache)
            return await ClearHttpCacheAsync(stillAuthorized);
        throw new NotSupportedException("Only individual fixture cookie or HTTP cache clearing is supported.");
    }

    private async Task<bool> ClearHttpCacheAsync(Func<bool> stillAuthorized)
    {
        Dispatcher.VerifyAccess();
        if (!stillAuthorized()) return false;
        RequireView();
        ulong id = NativeHandle;
        if (!cookieDeleteAuthorizations.TryAdd(id,
            () => Dispatcher.CheckAccess() && !disposed && NativeHandle == id &&
                CefNative.VeilCefClosed(id) == 0 && stillAuthorized()))
            throw new InvalidOperationException("A site data mutation is already active.");
        bool started = false;
        try
        {
            int start = CefNative.VeilCefStartHttpCacheClear(id, cookieDeleteAuthorization);
            if (start == -2) return false;
            started = start == 1;
            if (!started) throw new InvalidOperationException("The fixture HTTP cache clear is unavailable.");
            var deadline = System.Diagnostics.Stopwatch.StartNew();
            int status;
            while ((status = CefNative.VeilCefStorageClearStatus(id)) == 0)
            {
                if (deadline.Elapsed > TimeSpan.FromSeconds(5))
                    throw new TimeoutException("HTTP cache clear did not complete; changes may already have been applied.");
                await Task.Delay(10);
                RequireView();
                if (NativeHandle != id) throw new InvalidOperationException("The CEF view changed.");
            }
            if (status != 1) throw new InvalidOperationException("HTTP cache clear failed; changes may already have been applied.");
            return true;
        }
        finally
        {
            if (started) CefNative.VeilCefEndStorageClear(id);
            cookieDeleteAuthorizations.Remove(id);
        }
    }

    public FrameworkElement Element => this;
    public string Source => hwnd == 0 ? "" : Marshal.PtrToStringUni(CefNative.VeilCefSource(NativeHandle)) ?? "";
    public string DocumentTitle => hwnd == 0 ? "" : Marshal.PtrToStringUni(CefNative.VeilCefTitle(NativeHandle)) ?? "";
    public bool CanGoBack => hwnd != 0 && CefNative.VeilCefCanGoBack(NativeHandle) != 0;
    public bool CanGoForward => hwnd != 0 && CefNative.VeilCefCanGoForward(NativeHandle) != 0;
    public double ZoomFactor
    {
        get
        {
            RequireView();
            return Math.Pow(1.2, CefNative.VeilCefZoomLevel(NativeHandle));
        }
        set
        {
            if (!double.IsFinite(value) || value < 0.5 || value > 3.0)
                throw new ArgumentOutOfRangeException(nameof(value));
            RequireView();
            CefNative.VeilCefSetZoomLevel(NativeHandle, Math.Log(value, 1.2));
        }
    }

    public Task InitializeAsync()
    {
        RequireView();
        return Task.CompletedTask;
    }

    public void Navigate(string address)
    {
        if (!Uri.TryCreate(address, UriKind.Absolute, out var url) ||
            url.Scheme != Uri.UriSchemeHttp ||
            url.Host is not ("127.0.0.1" or "[::1]" or "localhost") || url.UserInfo.Length != 0)
            throw new ArgumentException("Enter a local HTTP test URL.", nameof(address));
        RequireView();
        InvalidateFixtureLoginContext();
        CefNative.VeilCefNavigate(NativeHandle, url.AbsoluteUri);
    }

    public void ShowInternalHtml(string trustedHostHtml) => throw new NotSupportedException();
    public void GoBack() { RequireView(); InvalidateFixtureLoginContext(); CefNative.VeilCefGoBack(NativeHandle); }
    public void GoForward() { RequireView(); InvalidateFixtureLoginContext(); CefNative.VeilCefGoForward(NativeHandle); }
    public void Reload() { RequireView(); InvalidateFixtureLoginContext(); CefNative.VeilCefReload(NativeHandle); }
    public Task ReloadIgnoringCacheAsync()
    {
        RequireView();
        InvalidateFixtureLoginContext();
        CefNative.VeilCefReloadIgnoringCache(NativeHandle);
        return Task.CompletedTask;
    }

    private bool findInProgress;
    // Fixture-only fresh search. A missing/expired result is unknown, not "no match".
    public async Task<bool?> FindTextAsync(string query, bool backwards)
    {
        Dispatcher.VerifyAccess();
        if (findInProgress || string.IsNullOrWhiteSpace(query) || query.Length > 256 ||
            query.Contains('\0')) return null;
        RequireView();
        ulong id = NativeHandle, epoch = loginContextEpoch;
        findInProgress = true;
        ulong ticket = 0;
        try
        {
            ticket = CefNative.VeilCefStartFind(id, query, backwards ? 1 : 0);
            if (ticket == 0) return null;
            var deadline = System.Diagnostics.Stopwatch.StartNew();
            while (!disposed && NativeHandle == id && loginContextEpoch == epoch &&
                   CefNative.VeilCefClosed(id) == 0)
            {
                int status = CefNative.VeilCefFindStatus(id, ticket);
                if (status != 0) return status switch { 1 => true, 2 => false, _ => null };
                if (deadline.Elapsed > TimeSpan.FromSeconds(3)) return null;
                await Task.Delay(10);
            }
            return null;
        }
        finally
        {
            if (ticket != 0) CefNative.VeilCefEndFind(id, ticket);
            findInProgress = false;
        }
    }
    public void Stop() { RequireView(); InvalidateFixtureLoginContext(); CefNative.VeilCefStop(NativeHandle); }

    private void RequireView()
    {
        Dispatcher.VerifyAccess();
        if (disposed || hwnd == 0 || NativeHandle == 0 || CefNative.VeilCefClosed(NativeHandle) != 0)
            throw new InvalidOperationException("The CEF view is unavailable.");
    }

    protected override HandleRef BuildWindowCore(HandleRef parent)
    {
        if (disposed || NativeHandle != 0 || (retiredHandle != 0 && CefNative.VeilCefClosed(retiredHandle) == 0))
            throw new InvalidOperationException("The previous CEF view has not closed.");
        const uint childVisible = 0x50000000;
        hwnd = CefNative.CreateWindowExW(0, "STATIC", "", childVisible,
            0, 0, 1, 1, parent.Handle, 0, 0, 0);
        if (hwnd == 0) throw new InvalidOperationException("Cannot create the CEF parent window.");
        NativeHandle = CefNative.VeilCefOpen(hwnd, onStarting, onCompleted, onPageStateChanged, onRenderProcessFailed);
        if (NativeHandle == 0)
        {
            CefNative.DestroyWindow(hwnd);
            hwnd = 0;
            throw new InvalidOperationException("Cannot create the CEF browser.");
        }
        if (BrowserShortcutRequested is not null &&
            CefNative.VeilCefSetBrowserShortcut(NativeHandle, hwnd, onBrowserShortcut) == 0)
        {
            DestroyWindowCore(new HandleRef(this, hwnd));
            throw new InvalidOperationException("Cannot register CEF browser shortcuts.");
        }
        return new HandleRef(this, hwnd);
    }

    protected override void OnWindowPositionChanged(Rect rcBoundingBox)
    {
        base.OnWindowPositionChanged(rcBoundingBox);
        if (hwnd != 0) CefNative.VeilCefResize(NativeHandle, hwnd);
    }

    protected override void DestroyWindowCore(HandleRef window)
    {
        InvalidateFixtureLoginContext();
        if (NativeHandle != 0) retiredHandle = NativeHandle;
        CefNative.VeilCefDetachCallbacks(NativeHandle, window.Handle);
        NativeHandle = 0;
        CefNative.DestroyWindow(window.Handle);
        hwnd = 0;
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            Dispatcher.VerifyAccess();
            disposed = true;
            InvalidateFixtureLoginContext();
        }
        base.Dispose(disposing);
    }
}

internal static class CefNative
{
    private const string Module = "veil-cef-wpf.dll";

    [UnmanagedFunctionPointer(CallingConvention.Cdecl, CharSet = CharSet.Unicode)]
    internal delegate int BeforeBrowse([MarshalAs(UnmanagedType.LPWStr)] string url, ulong id, int redirect);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate void NavigationComplete(ulong id, int success, int canceled, int code);
    [DllImport(Module)]
    internal static extern ulong VeilCefOpen(nint parent, BeforeBrowse starting, NavigationComplete completed,
        PageStateChanged changed, RenderProcessFailed failed);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate int BrowserShortcut(ulong id, int command);
    [DllImport(Module)]
    internal static extern int VeilCefSetBrowserShortcut(ulong id, nint parent, BrowserShortcut callback);
    [DllImport(Module)] internal static extern void VeilCefDetachCallbacks(ulong id, nint parent);
    [DllImport(Module)] internal static extern void VeilCefResize(ulong id, nint parent);
    [DllImport(Module, CharSet = CharSet.Unicode, ExactSpelling = true)]
    internal static extern void VeilCefNavigate(ulong id, string url);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate void PageStateChanged(int kind);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate void RenderProcessFailed(int code);
    [DllImport(Module)] internal static extern int VeilCefIsPageFullScreen(ulong id);
    [DllImport(Module)] internal static extern int VeilCefExitPageFullscreen(ulong id);
    [DllImport(Module)] internal static extern nint VeilCefSource(ulong id);
    [DllImport(Module)] internal static extern nint VeilCefTitle(ulong id);
    [DllImport(Module)] internal static extern nint VeilCefProfile();
    [DllImport(Module)] internal static extern uint VeilCefPopupsBlocked(ulong id);
    [DllImport(Module)] internal static extern uint VeilCefDownloadsBlocked(ulong id);
    [DllImport(Module)] internal static extern uint VeilCefBlobDownloadsBlocked(ulong id);
    [DllImport(Module)] internal static extern uint VeilCefPermissionsDenied(ulong id);
    [DllImport(Module)] internal static extern uint VeilCefMediaPermissionsDenied(ulong id);
    [DllImport(Module)] internal static extern int VeilCefResponseMatches(ulong id);
    [DllImport(Module)] internal static extern int VeilCefAttachmentFilteredBytes(ulong id);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate int OwnedChunk(nint data, int length);
    [DllImport(Module, CharSet = CharSet.Unicode, ExactSpelling = true)]
    internal static extern int VeilCefStartOwnedAttachment(ulong id, string url, OwnedChunk chunk);
    [DllImport(Module, CharSet = CharSet.Unicode, ExactSpelling = true)]
    internal static extern int VeilCefClickFixtureAttachment(ulong id, string url);
    [DllImport(Module)] internal static extern int VeilCefPageAttachmentIntercepted(ulong id);
    [DllImport(Module)] internal static extern int VeilCefOwnedAttachmentResult(ulong id);
    [DllImport(Module)] internal static extern void VeilCefCancelOwnedAttachment(ulong id);
    [DllImport(Module, CharSet = CharSet.Unicode, ExactSpelling = true)]
    internal static extern int VeilCefStartLoginProbe(ulong id, string origin, string page);
    [DllImport(Module, CharSet = CharSet.Unicode, ExactSpelling = true)]
    internal static extern int VeilCefStartLoginValuesCheck(ulong id, string origin, string page, CookieDeleteAuthorization authorize);
    [DllImport(Module, CharSet = CharSet.Unicode, ExactSpelling = true)]
    internal static extern int VeilCefStartLoginFill(ulong id, string origin, string page, CookieDeleteAuthorization authorize);
    [DllImport(Module, CharSet = CharSet.Unicode, ExactSpelling = true)]
    internal static extern int VeilCefStartLoginFillState(ulong id, string origin, string page, CookieDeleteAuthorization authorize);
    [DllImport(Module, CharSet = CharSet.Unicode, ExactSpelling = true)]
    internal static extern int VeilCefStartLoginRendererWait(ulong id, string origin, string page, CookieDeleteAuthorization authorize);
    [DllImport(Module, CharSet = CharSet.Unicode, ExactSpelling = true)]
    internal static extern int VeilCefCrashFixtureLoginRenderer(ulong id, string origin, string page);
    [DllImport(Module)] internal static extern int VeilCefFixtureLoading(ulong id);
    [DllImport(Module)] internal static extern int VeilCefLoginProbeStatus(ulong id);
    [DllImport(Module)] internal static extern void VeilCefEndLoginProbe(ulong id);
    [DllImport(Module)] internal static extern int VeilCefStartCookieDomainScan(ulong id);
    [DllImport(Module)] internal static extern int VeilCefCookieDomainScanStatus(ulong id);
    [DllImport(Module)] internal static extern int VeilCefCookieDomainCount(ulong id);
    [DllImport(Module)] internal static extern nint VeilCefCookieDomainAt(ulong id, uint index);
    [DllImport(Module)] internal static extern void VeilCefEndCookieDomainScan(ulong id);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate int CookieDeleteAuthorization(ulong id);
    [DllImport(Module, CharSet = CharSet.Unicode, ExactSpelling = true)]
    internal static extern int VeilCefStartCookieDelete(ulong id, string domain, CookieDeleteAuthorization authorize);
    [DllImport(Module)] internal static extern int VeilCefStartProfileCookieDelete(ulong id, CookieDeleteAuthorization authorize);
    [DllImport(Module)] internal static extern int VeilCefCookieDeleteStatus(ulong id);
    [DllImport(Module)] internal static extern int VeilCefCookieDeleteCount(ulong id);
    [DllImport(Module)] internal static extern void VeilCefEndCookieDelete(ulong id);
    [DllImport(Module, CharSet = CharSet.Unicode, ExactSpelling = true)]
    internal static extern int VeilCefStartStorageUsage(ulong id, string origin);
    [DllImport(Module)] internal static extern int VeilCefStorageUsageStatus(ulong id);
    [DllImport(Module)] internal static extern double VeilCefStorageUsageBytes(ulong id);
    [DllImport(Module)] internal static extern void VeilCefEndStorageUsage(ulong id);
    [DllImport(Module, CharSet = CharSet.Unicode, ExactSpelling = true)]
    internal static extern int VeilCefStartStorageClear(ulong id, string origin, CookieDeleteAuthorization authorize);
    [DllImport(Module)] internal static extern int VeilCefStartHttpCacheClear(ulong id, CookieDeleteAuthorization authorize);
    [DllImport(Module)] internal static extern int VeilCefStorageClearStatus(ulong id);
    [DllImport(Module)] internal static extern void VeilCefEndStorageClear(ulong id);
    [DllImport(Module)] internal static extern int VeilCefClosed(ulong id);
    [DllImport(Module)] internal static extern uint VeilCefViewLimit();
    [DllImport(Module)] internal static extern uint VeilCefLiveViewCount();
    [DllImport(Module)] internal static extern int VeilCefReadyToClose(ulong id);
    [DllImport(Module)] internal static extern void VeilCefPump();
    [DllImport(Module)] internal static extern int VeilCefTryClose(ulong id);
    [DllImport(Module)] internal static extern int VeilCefIsMuted(ulong id);
    [DllImport(Module)] internal static extern void VeilCefSetMuted(ulong id, int muted);
    [DllImport(Module)] internal static extern int VeilCefCanGoBack(ulong id);
    [DllImport(Module)] internal static extern int VeilCefCanGoForward(ulong id);
    [DllImport(Module)] internal static extern void VeilCefGoBack(ulong id);
    [DllImport(Module)] internal static extern void VeilCefGoForward(ulong id);
    [DllImport(Module)] internal static extern void VeilCefReload(ulong id);
    [DllImport(Module)] internal static extern void VeilCefReloadIgnoringCache(ulong id);
    [DllImport(Module)] internal static extern void VeilCefStop(ulong id);
    [DllImport(Module, CharSet = CharSet.Unicode, ExactSpelling = true)]
    internal static extern ulong VeilCefStartFind(ulong id, string query, int backwards);
    [DllImport(Module)] internal static extern int VeilCefFindStatus(ulong id, ulong ticket);
    [DllImport(Module)] internal static extern void VeilCefEndFind(ulong id, ulong ticket);
    [DllImport(Module)] internal static extern double VeilCefZoomLevel(ulong id);
    [DllImport(Module)] internal static extern void VeilCefSetZoomLevel(ulong id, double level);
    [DllImport("user32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    internal static extern nint CreateWindowExW(uint exStyle, string className, string name,
        uint style, int x, int y, int width, int height, nint parent,
        nint menu, nint instance, nint parameter);
    [DllImport("user32.dll")] internal static extern int DestroyWindow(nint hwnd);
    [DllImport("user32.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool IsWindow(nint hwnd);
    [DllImport("user32.dll", ExactSpelling = true)]
    internal static extern nint GetParent(nint hwnd);
}
