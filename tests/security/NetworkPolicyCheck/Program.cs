using System.Net;
using System.Net.Sockets;
using System.Text;
using Veil.Desktop;

static void Check(bool condition, string message)
{
    if (!condition) throw new InvalidOperationException(message);
}
using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
using var origin = new TcpListener(IPAddress.Loopback, 0);
using var proxy = new TcpListener(IPAddress.Loopback, 0);
origin.Start();
proxy.Start();
int originPort = ((IPEndPoint)origin.LocalEndpoint).Port;
int proxyPort = ((IPEndPoint)proxy.LocalEndpoint).Port;
var target = new Uri($"http://127.0.0.1:{originPort}/synthetic");
var settings = new NetworkSettings(NetworkMode.Proxy, "http", "127.0.0.1", proxyPort);
using var handler = NetworkPolicy.Handler(settings);
foreach (var destination in new[] { target, new Uri("http://localhost/"), new Uri("http://[::1]/"), new Uri("https://example.invalid/") })
{
    Check(handler.Proxy?.IsBypassed(destination) == false, "proxy bypass");
    Check(handler.Proxy?.GetProxy(destination) == settings.ProxyUri, "wrong proxy");
}
using var http = new HttpClient(handler);
var pending = http.GetStringAsync(target, deadline.Token);
using (var peer = await proxy.AcceptTcpClientAsync(deadline.Token))
{
    using var stream = peer.GetStream();
    using var reader = new StreamReader(stream, Encoding.ASCII, leaveOpen: true);
    string? request = await reader.ReadLineAsync(deadline.Token);
    Check(request == $"GET {target.AbsoluteUri} HTTP/1.1", "request not routed to configured proxy");
    while (await reader.ReadLineAsync(deadline.Token) is { Length: > 0 }) { }
    await stream.WriteAsync("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nproxy"u8.ToArray(), deadline.Token);
    await stream.FlushAsync(deadline.Token);
}
Check(await pending == "proxy", "unexpected proxy response");
Check(!origin.Pending(), "direct connection reached origin");

// Keep the origin listening; a fallback would be visible even if it times out.
proxy.Stop();
using var failing = new HttpClient(NetworkPolicy.Handler(settings));
bool refused = false;
try { _ = await failing.GetStringAsync(target, deadline.Token); }
catch (HttpRequestException) { refused = true; }
Check(refused, "unavailable proxy did not fail");
Check(!origin.Pending(), "direct fallback reached origin");
Console.WriteLine("PASS: fixed HTTP proxy routes loopback and refuses fallback");


foreach (string template in new[] {
    "https://resolver.example/dns-query", "https://resolver.example/dns-query{?dns}",
    "https://127.0.0.1:8443/dns-query", "https://[::1]:8443/dns-query",
    "https://resolver.example/dns-query?profile=synthetic" })
    Check(NetworkPolicy.ValidDnsTemplate(template), "valid DoH endpoint refused");
foreach (string template in new[] {
    "", "http://resolver.example/dns-query", "https://user:pass@resolver.example/dns-query",
    "https://resolver.example/dns-query#fragment", "https://resolver.example/dns-query{?dns}extra",
    "https://resolver.example/dns-query{?dns}{?dns}", "https://resolver.example/{other}",
    "https://resolver.example/dns-query?x=1{?dns}", "https://resolver.example\\dns-query",
    "https://resolver.example/dns-query\n", "https://resolver.example:0/dns-query",
    "https://resolver.example:65536/dns-query", "https://one.example https://two.example" })
    Check(!NetworkPolicy.ValidDnsTemplate(template), "invalid DoH endpoint accepted");

string lab = Path.Combine(Path.GetTempPath(), "veil-dns-policy-" + Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(lab);
try
{
    string engine = Path.Combine(lab, "EBWebView");
    Directory.CreateDirectory(engine);
    string state = Path.Combine(engine, "Local State");
    string stale = state + ".veil-new";
    File.WriteAllText(stale, "unowned");
    File.WriteAllText(state, "{\"unrelated\":{\"value\":17},\"dns_over_https\":{\"mode\":\"automatic\"}}");
    var secure = new NetworkSettings(DnsTemplate: "https://resolver.example/dns-query{?dns}");
    NetworkPolicy.ApplyDns(lab, secure);
    var json = System.Text.Json.Nodes.JsonNode.Parse(File.ReadAllText(state))!;
    Check(json["unrelated"]!["value"]!.GetValue<int>() == 17, "unrelated engine state changed");
    Check(json["dns_over_https"]!["mode"]!.GetValue<string>() == "secure" &&
        json["dns_over_https"]!["templates"]!.GetValue<string>() == secure.DnsTemplate, "secure DNS state mismatch");
    string original = File.ReadAllText(state);
    if (OperatingSystem.IsWindows())
    {
        using (File.Open(state, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            bool blocked = false;
            try { NetworkPolicy.ApplyDns(lab, NetworkSettings.Standard); }
            catch (IOException) { blocked = true; }
            catch (UnauthorizedAccessException) { blocked = true; }
            Check(blocked, "locked engine state was replaced");
        }
        Check(File.ReadAllText(state) == original, "failed replacement changed engine state");
    }
    Check(!Directory.EnumerateFiles(engine, "Local State.veil-new-*").Any(), "owned staging not cleaned");
    NetworkPolicy.ApplyDns(lab, NetworkSettings.Standard);
    json = System.Text.Json.Nodes.JsonNode.Parse(File.ReadAllText(state))!;
    Check(json["dns_over_https"] is null && json["unrelated"]!["value"]!.GetValue<int>() == 17, "system DNS reset lost unrelated settings");
    Check(File.ReadAllText(stale) == "unowned", "unowned staging was overwritten");
    File.WriteAllText(state, "{broken");
    foreach (var mode in new[] { secure, NetworkSettings.Standard })
    {
        bool refusedState = false;
        try { NetworkPolicy.ApplyDns(lab, mode); }
        catch (IOException) { refusedState = true; }
        Check(refusedState && File.ReadAllText(state) == "{broken", "malformed Local State was ignored or overwritten");
    }
}
finally { Directory.Delete(lab, recursive: true); }
Console.WriteLine("PASS: DoH template validation and engine state publication");


// The socket guard must fail before dialing any endpoint other than the configured proxy.
using (var guardDeadline = new CancellationTokenSource(TimeSpan.FromSeconds(5)))
{
    bool directRefused = false;
    try
    {
        using var stream = await NetworkPolicy.ConnectProxyAsync(settings.ProxyUri!,
            new DnsEndPoint("127.0.0.1", originPort), guardDeadline.Token);
    }
    catch (HttpRequestException) { directRefused = true; }
    Check(directRefused && !origin.Pending(), "TCP guard did not refuse a direct destination");
}

// A real SOCKS5 negotiation on a synthetic loopback proxy. No public origin is contacted.
using var socksDeadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
using var socks = new TcpListener(IPAddress.Loopback, 0);
socks.Start();
int socksPort = ((IPEndPoint)socks.LocalEndpoint).Port;
var socksSettings = new NetworkSettings(NetworkMode.Proxy, "socks5", "127.0.0.1", socksPort);
using var socksHttp = new HttpClient(NetworkPolicy.Handler(socksSettings));
const string syntheticHost = "veil-socks-dns.invalid";
var socksTarget = new Uri($"http://{syntheticHost}:{originPort}/synthetic");
var socksPending = socksHttp.GetStringAsync(socksTarget, socksDeadline.Token);
using (var peer = await socks.AcceptTcpClientAsync(socksDeadline.Token))
{
    using var stream = peer.GetStream();
    byte[] hello = new byte[2];
    await stream.ReadExactlyAsync(hello, socksDeadline.Token);
    Check(hello[0] == 5 && hello[1] > 0, "invalid SOCKS greeting");
    byte[] methods = new byte[hello[1]];
    await stream.ReadExactlyAsync(methods, socksDeadline.Token);
    Check(methods.SequenceEqual(new byte[] { 0 }), "unexpected SOCKS authentication method");
    await stream.WriteAsync(new byte[] { 5, 0 }, socksDeadline.Token);
    byte[] request = new byte[5];
    await stream.ReadExactlyAsync(request, socksDeadline.Token);
    Check(request[0] == 5 && request[1] == 1 && request[2] == 0 && request[3] == 3 && request[4] > 0,
        "SOCKS destination was not forwarded as a domain name");
    byte[] name = new byte[request[4]];
    byte[] port = new byte[2];
    await stream.ReadExactlyAsync(name, socksDeadline.Token);
    await stream.ReadExactlyAsync(port, socksDeadline.Token);
    Check(Encoding.ASCII.GetString(name) == syntheticHost && (port[0] << 8 | port[1]) == originPort,
        "SOCKS destination authority changed");
    await stream.WriteAsync(new byte[] { 5, 0, 0, 1, 127, 0, 0, 1, 0, 0 }, socksDeadline.Token);
    using var reader = new StreamReader(stream, Encoding.ASCII, leaveOpen: true);
    Check(await reader.ReadLineAsync(socksDeadline.Token) == "GET /synthetic HTTP/1.1", "invalid tunneled HTTP request");
    while (await reader.ReadLineAsync(socksDeadline.Token) is { Length: > 0 }) { }
    await stream.WriteAsync("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nsocks"u8.ToArray(), socksDeadline.Token);
    await stream.FlushAsync(socksDeadline.Token);
}
Check(await socksPending == "socks" && !origin.Pending(), "SOCKS request did not remain on proxy");
socks.Stop();
using var socksFailing = new HttpClient(NetworkPolicy.Handler(socksSettings));
bool socksRefused = false;
try { _ = await socksFailing.GetStringAsync(target, socksDeadline.Token); }
catch (HttpRequestException) { socksRefused = true; }
Check(socksRefused && !origin.Pending(), "SOCKS proxy outage allowed direct fallback");
Console.WriteLine("PASS: proxy socket boundary and SOCKS5 remote hostname forwarding");


// Exercise IPv6 loopback independently of the IPv4 proxy test; no external route is needed.
if (Socket.OSSupportsIPv6)
{
    using var ipv6Deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
    using var ipv6Origin = new TcpListener(IPAddress.IPv6Loopback, 0);
    using var ipv6Proxy = new TcpListener(IPAddress.IPv6Loopback, 0);
    ipv6Origin.Start();
    ipv6Proxy.Start();
    int destinationPort = ((IPEndPoint)ipv6Origin.LocalEndpoint).Port;
    int proxy6Port = ((IPEndPoint)ipv6Proxy.LocalEndpoint).Port;
    var target6 = new Uri($"http://[::1]:{destinationPort}/synthetic-v6");
    var settings6 = new NetworkSettings(NetworkMode.Proxy, "http", "::1", proxy6Port);
    using var http6 = new HttpClient(NetworkPolicy.Handler(settings6));
    var pending6 = http6.GetStringAsync(target6, ipv6Deadline.Token);
    using (var peer = await ipv6Proxy.AcceptTcpClientAsync(ipv6Deadline.Token))
    {
        using var stream = peer.GetStream();
        using var reader = new StreamReader(stream, Encoding.ASCII, leaveOpen: true);
        Check(await reader.ReadLineAsync(ipv6Deadline.Token) == $"GET {target6.AbsoluteUri} HTTP/1.1",
            "IPv6 request did not use configured proxy");
        while (await reader.ReadLineAsync(ipv6Deadline.Token) is { Length: > 0 }) { }
        await stream.WriteAsync("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nipv6!"u8.ToArray(), ipv6Deadline.Token);
    }
    Check(await pending6 == "ipv6!" && !ipv6Origin.Pending(), "IPv6 proxy response or direct route mismatch");
    ipv6Proxy.Stop();
    using var failing6 = new HttpClient(NetworkPolicy.Handler(settings6));
    bool refused6 = false;
    try { _ = await failing6.GetStringAsync(target6, ipv6Deadline.Token); }
    catch (HttpRequestException) { refused6 = true; }
    Check(refused6 && !ipv6Origin.Pending(), "IPv6 proxy failure allowed direct fallback");
    Console.WriteLine("PASS: IPv6 loopback proxy routing and outage refusal");
}
else
{
    Console.WriteLine("NOT RUN: IPv6 unavailable on this host");
}


// Vault re-fetches cannot silently downgrade HTTPS or widen a user's host exception.
var approvedHttp = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "example.com", "other.example.com" };
var publicHttp = new Uri("http://example.com/file");
var publicHttps = new Uri("https://example.com/file");
var localHttp = new Uri("http://127.0.0.1/file");
Check(!NetworkPolicy.DownloadAddressAllowed(publicHttp, null, null), "public HTTP requires explicit exception");
Check(NetworkPolicy.DownloadAddressAllowed(publicHttp, null, approvedHttp), "explicit HTTP exception ignored");
Check(NetworkPolicy.DownloadAddressAllowed(publicHttp, new Uri("http://example.com/start"), approvedHttp), "same-host HTTP redirect refused");
Check(!NetworkPolicy.DownloadAddressAllowed(new Uri("http://other.example.com/file"), publicHttp, approvedHttp), "HTTP exception widened on redirect");
Check(!NetworkPolicy.DownloadAddressAllowed(publicHttp, publicHttps, approvedHttp), "public HTTPS downgrade accepted");
Check(!NetworkPolicy.DownloadAddressAllowed(localHttp, publicHttps, approvedHttp), "HTTPS downgrade to local HTTP accepted");
Check(NetworkPolicy.DownloadAddressAllowed(localHttp, null, null), "local HTTP fixture refused");
Check(NetworkPolicy.DownloadAddressAllowed(publicHttps, publicHttp, null), "HTTP to HTTPS upgrade refused");
Check(!NetworkPolicy.DownloadAddressAllowed(new Uri("https://user:secret@example.com/file"), null, null), "URL credentials accepted");
Check(!NetworkPolicy.DownloadAddressAllowed(new Uri("file:///synthetic"), null, null), "non-HTTP address accepted");
Console.WriteLine("PASS: vault HTTP exceptions and downgrade refusal");


// A TCP-only status check is observational, independent of actual proxy routing.
using var statusListener = new TcpListener(IPAddress.Loopback, 0);
statusListener.Start();
var statusSettings = new NetworkSettings(NetworkMode.Proxy, "http", "127.0.0.1",
    ((IPEndPoint)statusListener.LocalEndpoint).Port);
Check(await NetworkPolicy.ProxyReachableAsync(statusSettings, TimeSpan.FromSeconds(3)), "TCP status did not detect live listener");
statusListener.Stop();
Check(!await NetworkPolicy.ProxyReachableAsync(statusSettings, TimeSpan.FromSeconds(3)), "TCP status did not detect stopped listener");
using var recoveredListener = new TcpListener(IPAddress.Loopback, statusSettings.ProxyPort);
recoveredListener.Start();
Check(await NetworkPolicy.ProxyReachableAsync(statusSettings, TimeSpan.FromSeconds(3)), "TCP status did not detect recovery at the same endpoint");
using var stoppedProbe = new CancellationTokenSource();
stoppedProbe.Cancel();
Check(!await NetworkPolicy.ProxyReachableAsync(statusSettings, TimeSpan.FromSeconds(3), stoppedProbe.Token), "cancelled TCP probe succeeded");
var statusTime = new DateTimeOffset(2026, 11, 25, 12, 34, 56, TimeSpan.Zero);
Check(NetworkPolicy.ProxyStatusText(null, null).Contains("미확인"), "unmeasured status claimed a result");
Check(NetworkPolicy.ProxyStatusText(true, statusTime, statusTime.AddSeconds(10)).Contains("12:34:56") &&
    NetworkPolicy.ProxyStatusText(true, statusTime, statusTime.AddSeconds(10)).Contains("전체 보호 미검증"), "TCP result overclaims protection");
Check(NetworkPolicy.ProxyStatusText(false, statusTime, statusTime).Contains("TCP 연결 실패"), "failed status mislabeled");
Check(NetworkPolicy.ProxyStatusText(true, statusTime, statusTime.AddSeconds(31)).Contains("미확인"), "stale successful probe still advertised");
Check(NetworkPolicy.ProxyStatusText(false, statusTime, statusTime.AddSeconds(31)).Contains("미확인"), "stale failure still advertised");
Check(NetworkPolicy.ProxyStatusText(true, statusTime, statusTime.AddSeconds(-1)).Contains("미확인"), "clock rollback accepted old probe");
Console.WriteLine("PASS: TCP status probe and honest status presentation");


// Even if an invalid URI reaches the TCP guard, two invalid canonical names cannot compare equal.
bool invalidProxyRefused = false;
try
{
    using var invalidStream = await NetworkPolicy.ConnectProxyAsync(new Uri("relative", UriKind.Relative),
        new DnsEndPoint("127.0.0.1", originPort), CancellationToken.None);
}
catch (HttpRequestException) { invalidProxyRefused = true; }
Check(invalidProxyRefused && !origin.Pending(), "invalid proxy identity did not fail closed");


// Address-like mistakes are rejected rather than sent to the default search provider.
foreach (string rejected in new[] {
    "https://user:secret@example.test/", "user@example.test", "example.test:invalid",
    "http:/example.test", "https://", "https://example.test/a b", "file:///C:/private",
    @"C:\private notes\file.txt", "/home/user/private notes", "//example.test",
    "mailto:user@example.test notes", "https://example.test/\nsecret", "example.test\u202E",
})
    Check(AddressInputPolicy.TryResolve(rejected, out var address) && address is null, $"address was not rejected: {rejected}");
foreach (var (input, expected) in new[] {
    ("example.test", "https://example.test/"),
    ("https://example.test/a?b=1", "https://example.test/a?b=1"),
    ("LOCALHOST:8765", "http://localhost:8765/"),
    ("127.0.0.1:8765", "http://127.0.0.1:8765/"),
    ("[::1]:8765", "http://[::1]:8765/"),
})
    Check(AddressInputPolicy.TryResolve(input, out var address) && address?.AbsoluteUri == expected, $"valid address changed: {input}");
foreach (string query in new[] { "한글 브라우저", "reference guide", "why: test", "example.test guide", "browser" })
    Check(!AddressInputPolicy.TryResolve(query, out _), $"ordinary search refused: {query}");
Console.WriteLine("PASS: address routing and rejected URL isolation");


using var progressDownload = new BrowserDownload("synthetic");
int updates = 0;
progressDownload.PropertyChanged += (_, _) => updates++;
Check(progressDownload.IsIndeterminate, "queued transfer must be indeterminate");
progressDownload.WaitForTransfer();
progressDownload.Report(50, 100);
Check(!progressDownload.IsIndeterminate && progressDownload.Percent == 50, "known body progress incorrect");
int beforeComplete = updates;
progressDownload.Report(100, 100);
Check(progressDownload.IsIndeterminate && updates > beforeComplete && progressDownload.StatusText.Contains("수신 완료"),
    "body completion did not immediately switch to authentication state");
progressDownload.Finish();
Check(progressDownload.IsIndeterminate && !progressDownload.CanCancel && progressDownload.Phase == DownloadPhase.Publishing,
    "publishing should not advertise complete file or allow cancellation");
progressDownload.Report(10, 100);
Check(progressDownload.Bytes == 100 && progressDownload.Phase == DownloadPhase.Publishing, "late progress changed publication state");
using var cancelledDownload = new BrowserDownload("synthetic-cancel");
cancelledDownload.Report(1, 10);
cancelledDownload.Cancel();
cancelledDownload.Report(9, 10);
cancelledDownload.WaitForVault();
Check(cancelledDownload.IsCancelling && cancelledDownload.Bytes == 1 && cancelledDownload.StatusText == "취소하는 중" &&
    cancelledDownload.IsIndeterminate, "late report changed cancellation state");
bool cancelledFinish = false;
try { cancelledDownload.Finish(); }
catch (OperationCanceledException) { cancelledFinish = true; }
Check(cancelledFinish, "cancelled transfer crossed publication boundary");
Console.WriteLine("PASS: download progress, authentication, publication and cancellation states");


foreach (var selection in new SiteDataSelection[] {
    new("https://example.test", null, false, false, false),
    new("https://example.test:8443", null, false, false, false, true),
    new(null, ".example.test", false, false, false),
    new(null, null, true, true, false),
})
    Check(SiteDataPolicy.ValidSelection(selection), "valid site-data scope refused");
foreach (var selection in new SiteDataSelection[] {
    new("https://example.test", ".example.test", false, false, false),
    new("https://example.test", null, true, false, false),
    new(null, ".example.test", false, true, false),
    new(null, ".example.test", false, false, false, true),
    new(null, null, false, false, false),
    new(null, null, true, false, false, true),
    new("https://example.test/path", null, false, false, false),
    new(null, "bad/domain", false, false, false),
})
    Check(!SiteDataPolicy.ValidSelection(selection), "ambiguous site-data scope accepted");
Console.WriteLine("PASS: exclusive site-data deletion and inspection scopes");

var productSupport = SiteDataCapabilities.StandardWebView2;
var fixtureSupport = SiteDataCapabilities.CefTabFixture;
var absentSupport = SiteDataCapabilities.Unavailable;
Check(productSupport.Scope == SiteDataScope.Product &&
    fixtureSupport.Scope == SiteDataScope.SyntheticFixture, "fixture advertised as product");
for (int flags = 0; flags <= 15; flags++)
{
    var kinds = (EngineProfileDataKinds)flags;
    Check(productSupport.SupportsProfile(kinds) == (flags >= 1 && flags <= 7),
        "WebView2 profile flags mismatch");
    Check(fixtureSupport.SupportsProfile(kinds) == (flags is 1 or 4),
        "CEF fixture accepted unsupported or mixed flags");
    Check(!absentSupport.SupportsProfile(kinds), "unavailable profile capability accepted");
}
Check(!productSupport.SupportsProfile((EngineProfileDataKinds)(-1)), "unknown negative flags accepted");
Check(fixtureSupport.Supports(new("http://localhost:1234", null, false, false, false)),
    "fixture origin operation not described");
Check(!fixtureSupport.Supports(new(null, null, false, true, false)),
    "fixture falsely advertised all DOM storage");
Check(!fixtureSupport.Supports(new(null, null, true, false, true)),
    "fixture accepted mixed profile scope");
Check(!absentSupport.Supports(new("https://example.test", null, false, false, false, true)),
    "unavailable engine accepted inspection");
Check(!productSupport.Supports(new("https://example.test/path", null, false, false, false)),
    "capability bypassed canonical origin");
Check(!(productSupport with { ReadCookieDomains = false }).Supports(new(null, ".example.test", false, false, false)),
    "cookie deletion accepted without metadata");
Console.WriteLine("PASS: engine site-data capabilities and supported flag combinations");


// A failed diagnostic sink must not interrupt a lock/unlock operation's caller.
var previousOutput = Console.Out;
string logRoot = Path.Combine(Path.GetTempPath(), "veil-log-test-" + Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(logRoot);
try
{
    using var capture = new StringWriter();
    Console.SetOut(capture);
    new Veil.VolumeBroker.BrokerLog(null, console: false).Write("service-test");
    Check(capture.ToString().Length == 0, "production service unexpectedly wrote diagnostics");
    new Veil.VolumeBroker.BrokerLog(Path.Combine(logRoot, "missing", "log.jsonl")).Write("file-error", new { code = "synthetic" });
    Check(capture.ToString().Contains("file-error"), "file sink failure blocked console diagnostics");

    using var closedOutput = new StringWriter();
    closedOutput.Dispose();
    Console.SetOut(closedOutput);
    string file = Path.Combine(logRoot, "events.jsonl");
    new Veil.VolumeBroker.BrokerLog(file).Write("console-error", new { code = "synthetic" });
    Check(File.ReadAllText(file).Contains("console-error"), "console failure blocked file diagnostics");
    new Veil.VolumeBroker.BrokerLog(Path.Combine(logRoot, "missing", "log.jsonl")).Write("both-error");
}
finally
{
    Console.SetOut(previousOutput);
    Directory.Delete(logRoot, recursive: true);
}
Console.WriteLine("PASS: broker diagnostic sink failures do not escape and service output is disabled");

// Metadata admission only. Do not dispatch operations or expose a real account.
var loginCapability = new SyntheticLoginCapability();
foreach (var scope in new[] { LoginFormScope.Unavailable, LoginFormScope.SyntheticFixture,
    LoginFormScope.Product, (LoginFormScope)99 })
{
    loginCapability.LoginScope = scope;
    Check(ReferenceEquals(LoginFormAccess.ProductForms(loginCapability, false), loginCapability) ==
        (scope == LoginFormScope.Product), "login capability scope admitted incorrectly");
    Check(LoginFormAccess.ProductForms(loginCapability, true) is null, "private credential capability admitted");
}
loginCapability.LoginScope = LoginFormScope.Product;
Check(ReferenceEquals(LoginFormAccess.ProductForms(loginCapability, false), loginCapability), "product login capability unavailable");
loginCapability.LoginScope = LoginFormScope.Unavailable;
Check(LoginFormAccess.ProductForms(loginCapability, false) is null, "revoked capability remained admitted");
Check(LoginFormAccess.ProductForms(new object(), false) is null &&
    LoginFormAccess.ProductForms(null, false) is null, "missing login interface admitted");
Console.WriteLine("PASS: product-only login scope admission and revocation");

// Pure layout test: no profile directory or broker is touched.
string layoutRoot = Path.Combine(Path.GetTempPath(), "veil-cef-layout-" + Guid.NewGuid().ToString("N"));
var cefLayout = new CefProfileLayout(layoutRoot + Path.DirectorySeparatorChar);
Check(cefLayout.ProductRoot == layoutRoot && cefLayout.EngineRoot == Path.Combine(layoutRoot, "cef"),
    "CEF layout failed to normalize root");
Check(cefLayout.Cache == Path.Combine(layoutRoot, "cef", "cache") &&
    cefLayout.Scratch == Path.Combine(layoutRoot, "cef", "temp") &&
    cefLayout.Logs == Path.Combine(layoutRoot, "cef", "logs") &&
    cefLayout.LogFile == Path.Combine(cefLayout.Logs, "cef.log"), "unexpected CEF layout");
Check(cefLayout.Directories.Distinct().Count() == 4 &&
    cefLayout.Directories.All(path => path.StartsWith(cefLayout.EngineRoot, StringComparison.Ordinal)),
    "CEF directories overlap or escape engine root");
var steps = cefLayout.PreparationSteps.ToArray();
Check(steps.SequenceEqual(new (string Parent, string Child)[] {
    (cefLayout.ProductRoot, cefLayout.EngineRoot),
    (cefLayout.EngineRoot, cefLayout.Cache),
    (cefLayout.EngineRoot, cefLayout.Scratch),
    (cefLayout.EngineRoot, cefLayout.Logs)
}), "CEF preparation order or immediate parent mismatch");
Check(steps.Select(step => step.Child).SequenceEqual(cefLayout.Directories),
    "CEF preparation steps do not cover exactly the expected directories");
Check(!Directory.Exists(layoutRoot), "layout planning created a profile");
bool relativeRejected = false;
try { _ = new CefProfileLayout("relative-profile"); }
catch (ArgumentException) { relativeRejected = true; }
Check(relativeRejected, "relative CEF root accepted");
Console.WriteLine("PASS: separate CEF profile layout without filesystem side effects");

// Child environment planning is pure; no process or real profile is started.
var inheritedCefEnvironment = new Dictionary<string, string?>(StringComparer.Ordinal) {
    ["TEMP"] = "old-temp", ["temp"] = "old-lower-temp", ["TmP"] = "old-tmp",
    ["veil_cef_wpf_test_url"] = "fixture-url", ["VEIL_CEF_WPF_TABS"] = "1",
    ["VEIL_CEF_PROTECTED_ROOT"] = "old-root", ["Veil_Cef_Protected_Log_File"] = "old-log",
    ["chrome_log_file"] = "outside-log", ["SystemRoot"] = "synthetic-system-root"
};
var childCefEnvironment = CefChildEnvironmentPlan.Build(cefLayout, inheritedCefEnvironment);
Check(childCefEnvironment.Count == 6 &&
    childCefEnvironment["temp"] == cefLayout.Scratch &&
    childCefEnvironment["TMP"] == cefLayout.Scratch &&
    childCefEnvironment[CefChildEnvironmentPlan.RootKey] == cefLayout.EngineRoot &&
    childCefEnvironment[CefChildEnvironmentPlan.CacheKey] == cefLayout.Cache &&
    childCefEnvironment[CefChildEnvironmentPlan.LogKey] == cefLayout.LogFile &&
    childCefEnvironment["SystemRoot"] == "synthetic-system-root",
    "CEF child environment did not replace controlled paths");
Check(!childCefEnvironment.ContainsKey("VEIL_CEF_WPF_TEST_URL") &&
    !childCefEnvironment.ContainsKey("VEIL_CEF_WPF_TABS") &&
    !childCefEnvironment.ContainsKey("CHROME_LOG_FILE"), "CEF fixture/log override inherited");
Check(inheritedCefEnvironment.Count == 9 && inheritedCefEnvironment["TEMP"] == "old-temp" &&
    inheritedCefEnvironment["VEIL_CEF_WPF_TABS"] == "1", "Parent environment input was modified");
bool ambiguousEnvironmentRejected = false;
try {
    _ = CefChildEnvironmentPlan.Build(cefLayout, new Dictionary<string, string?> {
        ["PATH"] = "first", ["Path"] = "second"
    });
}
catch (ArgumentException) { ambiguousEnvironmentRejected = true; }
Check(ambiguousEnvironmentRejected, "Ambiguous unrelated environment accepted");
Check(!Directory.Exists(layoutRoot), "Child environment plan created a profile");
Console.WriteLine("PASS: isolated CEF child environment planning without launch or parent mutation");

// Broker planning has no inherited environment input at all. Use
// synthetic canonical paths; real registered volume and system directory
// checks are deliberately outside this pure fixture.
string systemRoot = Path.Combine(Path.GetTempPath(), "veil-synthetic-system-" + Guid.NewGuid().ToString("N"));
var brokerCefEnvironment = CefChildEnvironmentPlan.BuildBrokerProtected(layoutRoot, systemRoot);
Check(brokerCefEnvironment.Count == 7 &&
    brokerCefEnvironment["SystemRoot"] == systemRoot &&
    brokerCefEnvironment["WINDIR"] == systemRoot &&
    brokerCefEnvironment["TEMP"] == cefLayout.Scratch &&
    brokerCefEnvironment["TMP"] == cefLayout.Scratch &&
    brokerCefEnvironment[CefChildEnvironmentPlan.RootKey] == cefLayout.EngineRoot &&
    brokerCefEnvironment[CefChildEnvironmentPlan.CacheKey] == cefLayout.Cache &&
    brokerCefEnvironment[CefChildEnvironmentPlan.LogKey] == cefLayout.LogFile,
    "Broker CEF environment allowlist mismatch");
foreach (string unexpected in new[] { "PATH", "USERPROFILE", "APPDATA", "LOCALAPPDATA",
    "CHROME_LOG_FILE", "VEIL_CEF_WPF_TEST_URL", "DOTNET_STARTUP_HOOKS", "COR_ENABLE_PROFILING" })
    Check(!brokerCefEnvironment.ContainsKey(unexpected), "Broker CEF inherited an unapproved variable");
foreach (string bad in new[] { "relative-profile", Path.GetPathRoot(layoutRoot)!,
    Path.Combine(layoutRoot, "..", "other"), layoutRoot + Path.DirectorySeparatorChar,
    Path.Combine(layoutRoot, "stream:alternate"), Path.Combine(layoutRoot, "trailing."),
    Path.Combine(layoutRoot, "trailing "), @"\\server\share\profile", systemRoot,
    Path.Combine(systemRoot, "profile") })
{
    bool rejected = false;
    try { _ = CefChildEnvironmentPlan.BuildBrokerProtected(bad, systemRoot); }
    catch (ArgumentException) { rejected = true; }
    Check(rejected, "Broker CEF environment accepted an ambiguous or overlapping directory");
}
Check(!Directory.Exists(layoutRoot) && !Directory.Exists(systemRoot),
    "Broker environment planning created a directory");
Console.WriteLine("PASS: broker CEF explicit protected environment allowlist and path refusal (planning only)");

// Pure child admission model; no OS process, credential or volume access.
var ownerIdentity = new Veil.VolumeBroker.ClientIdentity(100, 1, "S-1-synthetic", "owner.exe", 1000);
var childIdentity = new Veil.VolumeBroker.ClientIdentity(101, 1, "S-1-synthetic", "child.exe", 2000);
var unlockGeneration = new object();
var admissionClock = new SyntheticAdmissionClock();
Veil.VolumeBroker.CefChildAdmission Grant() => new(ownerIdentity, childIdentity, unlockGeneration, admissionClock);
bool Redeem(Veil.VolumeBroker.CefChildAdmission grant,
    Veil.VolumeBroker.ClientIdentity? observedOwner = null,
    Veil.VolumeBroker.ClientIdentity? observedChild = null,
    object? generation = null, bool ownerAlive = true, bool childAlive = true,
    bool imageVerified = true, bool volumeProtected = true) =>
    grant.TryRedeem(observedOwner ?? ownerIdentity, observedChild ?? childIdentity,
        generation ?? unlockGeneration, ownerAlive, childAlive, imageVerified, volumeProtected);
var admittedGrant = Grant();
Check(Redeem(admittedGrant) && !Redeem(admittedGrant), "CEF admission replay accepted");
foreach (var wrongChild in new[] {
    childIdentity with { ProcessId = 102 }, childIdentity with { CreatedFileTime = 3000 },
    childIdentity with { SessionId = 2 }, childIdentity with { UserSid = "other" },
    childIdentity with { ImagePath = "other.exe" }
})
{
    var denied = Grant();
    Check(!Redeem(denied, observedChild: wrongChild) && !Redeem(denied),
        "wrong CEF child accepted or failed grant reusable");
}
Check(!Redeem(Grant(), observedOwner: ownerIdentity with { CreatedFileTime = 3000 }),
    "reused owner PID admitted");
Check(!Redeem(Grant(), generation: new object()), "changed unlock generation admitted");
Check(!Redeem(Grant(), ownerAlive: false) && !Redeem(Grant(), childAlive: false) &&
    !Redeem(Grant(), imageVerified: false) && !Redeem(Grant(), volumeProtected: false),
    "unverified CEF child admission accepted");
var revoked = Grant();
revoked.Revoke();
Check(!Redeem(revoked), "revoked CEF grant admitted");
var expired = Grant();
admissionClock.Advance(TimeSpan.FromSeconds(15));
Check(!Redeem(expired), "expired CEF grant admitted");
var almostExpired = Grant();
admissionClock.Advance(TimeSpan.FromSeconds(14));
Check(Redeem(almostExpired), "live CEF grant unexpectedly rejected");
foreach (var invalidChild in new[] {
    childIdentity with { ProcessId = 100 }, childIdentity with { SessionId = 2 },
    childIdentity with { UserSid = "other" }, childIdentity with { CreatedFileTime = 999 }
})
{
    bool rejected = false;
    try { _ = new Veil.VolumeBroker.CefChildAdmission(ownerIdentity, invalidChild, unlockGeneration, admissionClock); }
    catch (ArgumentException) { rejected = true; }
    Check(rejected, "invalid child binding accepted");
}
Console.WriteLine("PASS: CEF child one-shot admission policy, generation, expiry, revocation and identity");
CefSessionObservationTests.Run();

// Pure digest pin tests use synthetic bytes, not real signed executables.
byte[] syntheticImage = [0, 1, 2, 3, 4, 255];
string syntheticDigest = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(syntheticImage));
var imagePin = new Veil.VolumeBroker.CefImageDigest(syntheticDigest.ToLowerInvariant());
using (var bytes = new MemoryStream(syntheticImage))
    Check(imagePin.Matches(bytes), "matching CEF digest rejected");
using (var bytes = new MemoryStream([0, 1, 2, 3, 4, 254]))
    Check(!imagePin.Matches(bytes), "modified CEF image accepted");
using (var bytes = new MemoryStream(syntheticImage))
{
    bytes.Position = 1;
    bool rejected = false;
    try { _ = imagePin.Matches(bytes); }
    catch (ArgumentException) { rejected = true; }
    Check(rejected, "partial CEF image hash accepted");
}
foreach (string invalidPin in new[] { "", "00", new string('g', 64), new string('0', 65) })
{
    bool rejected = false;
    try { _ = new Veil.VolumeBroker.CefImageDigest(invalidPin); }
    catch (ArgumentException) { rejected = true; }
    Check(rejected, "invalid CEF digest pin accepted");
}
Console.WriteLine("PASS: CEF executable SHA-256 pin and changed bytes refusal");

// Resource ownership is exercised without real process or file handles.
var retainedPolicy = Grant();
var retainedProcess = new SyntheticRetainedResource();
var retainedImage = new SyntheticRetainedResource();
var retainedRuntime = new SyntheticRetainedResource();
using (var stagedChildResource = new Veil.VolumeBroker.CefPendingChild(retainedPolicy, retainedProcess, retainedImage, retainedRuntime))
{
    Check(!stagedChildResource.IsExpired, "new pending child expired immediately");
    admissionClock.Advance(TimeSpan.FromSeconds(15));
    Check(stagedChildResource.IsExpired, "pending child did not expire");
    stagedChildResource.Dispose();
    stagedChildResource.Dispose();
    Check(retainedProcess.Disposals == 1 && retainedImage.Disposals == 1 && retainedRuntime.Disposals == 1 &&
        !Redeem(retainedPolicy), "pending child disposal failed to retire resources");
}
var throwingProcess = new SyntheticRetainedResource();
var throwingImage = new SyntheticRetainedResource { Throw = true };
var throwingRuntime = new SyntheticRetainedResource { Throw = true };
var throwingPending = new Veil.VolumeBroker.CefPendingChild(Grant(), throwingProcess, throwingImage, throwingRuntime);
try { throwingPending.Dispose(); }
catch (IOException) { }
Check(throwingProcess.Disposals == 1 && throwingImage.Disposals == 1 && throwingRuntime.Disposals == 1,
    "image disposal failure leaked the process resource");
var detachedProcess = new SyntheticRetainedResource();
var detachedImage = new SyntheticRetainedResource();
var detachedRuntime = new SyntheticRetainedResource();
var detachedJob = new SyntheticRetainedResource();
var detachedPolicy = Grant();
using (var slot = new Veil.VolumeBroker.CefPendingChild(detachedPolicy, detachedProcess, detachedImage, detachedRuntime, detachedJob))
{
    Check(ReferenceEquals(slot.DetachRevokedProcess(), detachedProcess) &&
        slot.DetachRevokedProcess() is null && ReferenceEquals(slot.DetachJob(), detachedJob) &&
        slot.DetachJob() is null && !slot.MatchesChild(childIdentity) &&
        !Redeem(detachedPolicy), "Detached stop handle remained eligible for redemption.");
    var filePins = slot.DetachFilePins();
    var repeated = slot.DetachFilePins();
    Check(ReferenceEquals(filePins.Image, detachedImage) && ReferenceEquals(filePins.Runtime, detachedRuntime) &&
        repeated.Image is null && repeated.Runtime is null, "File pins transferred more than once.");
}
Check(detachedProcess.Disposals == 0 && detachedJob.Disposals == 0 && detachedImage.Disposals == 0 && detachedRuntime.Disposals == 0,
    "Pending disposal released resources that belong to unresolved stop recovery.");
detachedProcess.Dispose();
detachedJob.Dispose();
detachedImage.Dispose();
detachedRuntime.Dispose();
Check(detachedProcess.Disposals == 1 && detachedJob.Disposals == 1 && detachedImage.Disposals == 1 &&
    detachedRuntime.Disposals == 1, "Transferred resources not released exactly once.");
Console.WriteLine("PASS: pending CEF child resource ownership and retirement");

// The scoped slot can be redeemed only by the designated generation.
var redeemProcess = new SyntheticRetainedResource();
var redeemImage = new SyntheticRetainedResource();
using (var redemptionSlot = new Veil.VolumeBroker.CefPendingChild(Grant(), redeemProcess, redeemImage))
{
    Check(!redemptionSlot.MatchesChild(childIdentity with { CreatedFileTime = 3000 }) &&
        redemptionSlot.MatchesChild(childIdentity), "wrong child consumed or matched a pending slot");
    Check(redemptionSlot.TryRedeem(ownerIdentity, childIdentity, unlockGeneration, true, true, true, true),
        "valid pending child redemption rejected");
    Check(!redemptionSlot.MatchesChild(childIdentity) &&
        !redemptionSlot.TryRedeem(ownerIdentity, childIdentity, unlockGeneration, true, true, true, true),
        "pending child redeemed twice");
}
Check(redeemProcess.Disposals == 1 && redeemImage.Disposals == 1, "redeemed slot leaked resources");
Console.WriteLine("PASS: scoped pending child redemption and replay rejection");

// The preflight cleanup policy runs without a real volume, broker or UI.
var openVolume = new VolumeStatus("synthetic-volume", true, true, true, false, true);
var lockedVolume = openVolume with { Unlocked = false, FullyEncrypted = false, ProtectionOn = false, ReadyToUnlock = true };
void CheckCleanup(bool attachedHere, VolumeStatus?[] observations, bool shouldPass, int expectedLocks, int expectedDetaches,
    bool refuseLock = false, bool refuseDetach = false)
{
    var statuses = new Queue<VolumeStatus?>(observations);
    int locks = 0, detaches = 0;
    bool passed = false;
    try
    {
        CefPreflightCleanup.RequireClosed(openVolume.VolumeGuid, attachedHere, () => statuses.Dequeue(),
            () => { locks++; if (refuseLock) throw new IOException("Synthetic lock refusal"); },
            () => { detaches++; if (refuseDetach) throw new IOException("Synthetic detach refusal"); });
        passed = true;
    }
    catch (Exception error) when (error is IOException or InvalidOperationException) { }
    Check(passed == shouldPass && locks == expectedLocks && detaches == expectedDetaches,
        "Preflight cleanup accepted unsafe state or issued an unexpected command");
}
CheckCleanup(false, [openVolume, lockedVolume], true, 1, 0);
CheckCleanup(true, [openVolume, lockedVolume, null], true, 1, 1);
CheckCleanup(false, [lockedVolume, lockedVolume], true, 1, 0);
CheckCleanup(true, [null], false, 0, 0);
CheckCleanup(true, [openVolume with { VolumeGuid = "other" }], false, 0, 0);
CheckCleanup(true, [openVolume, null], false, 1, 0);
CheckCleanup(true, [openVolume, openVolume], false, 1, 0);
CheckCleanup(true, [openVolume, lockedVolume with { ReadyToUnlock = false }], false, 1, 0);
CheckCleanup(true, [openVolume, lockedVolume with { VolumeGuid = "other" }], false, 1, 0);
CheckCleanup(true, [openVolume, lockedVolume, lockedVolume], false, 1, 1);
CheckCleanup(true, [openVolume], false, 1, 0, refuseLock: true);
CheckCleanup(true, [openVolume, lockedVolume], false, 1, 1, refuseDetach: true);
Console.WriteLine("PASS: exact-volume preflight cleanup, command refusal and detach observation");

// No real profile, engine or filesystem authority is available to this test.
{
    var entries = new List<string> { "original" };
    bool live = true;
    int writes = 0, probes = 0;
    bool Write() { writes++; return true; }
    var lifetime = new CefLibraryLifetime(() => { probes++; return live; });
    Check(!lifetime.TryCommit(entries, () => false, entries.Clear, () => true, Write) &&
        !lifetime.IsRevoked && entries.SequenceEqual(["original"]) && writes == 0,
        "request denial is not session revocation");
    Check(lifetime.TryCommit(entries, () => true, () => entries.Add("second"), () => true, Write) &&
        entries.SequenceEqual(["original", "second"]) && writes == 1, "live edit commits");
    bool foreignAccepted = true;
    int before = probes;
    var worker = new Thread(() => foreignAccepted = lifetime.TryCommit(entries, () => true,
        entries.Clear, () => true, Write));
    worker.Start();
    worker.Join();
    Check(!foreignAccepted && probes == before && writes == 1, "foreign thread cannot edit or probe");
    bool nestedAccepted = true;
    Check(lifetime.TryCommit(entries, () => true, () =>
    {
        nestedAccepted = lifetime.TryCommit(entries, () => true, entries.Clear, () => true, Write);
    }, () => true, Write) && !nestedAccepted && entries.Count == 2 && writes == 2,
        "nested edit cannot enter");
    Check(!lifetime.TryCommit(entries, () => true, () => { entries.Clear(); live = false; }, () => true, Write) &&
        lifetime.IsRevoked && entries.SequenceEqual(["original", "second"]) && writes == 2,
        "session loss rolls back and prevents publication");
    live = true;
    Check(!lifetime.TryCommit(entries, () => true, entries.Clear, () => true, Write) && writes == 2,
        "revoked lifetime cannot be reactivated");
    var lockDuringValidation = new CefLibraryLifetime(() => true);
    Check(!lockDuringValidation.TryCommit(entries, () => true, entries.Clear, () =>
    {
        lockDuringValidation.Revoke();
        return true;
    }, Write) && entries.Count == 2 && writes == 2, "lock notification prevents save");
    int checksBeforeWrite = 0;
    var lostBeforeWrite = new CefLibraryLifetime(() => ++checksBeforeWrite < 3);
    Check(!lostBeforeWrite.TryCommit(entries, () => true, entries.Clear, () => true, Write) &&
        lostBeforeWrite.IsRevoked && entries.Count == 2 && writes == 2,
        "authority rechecked at writer entry");
    var failedProbe = new CefLibraryLifetime(() => throw new IOException("synthetic lost authority"));
    Check(!failedProbe.TryCommit(entries, () => true, entries.Clear, () => true, Write) &&
        failedProbe.IsRevoked && entries.Count == 2 && writes == 2, "failed lifetime probe is terminal");
    Console.WriteLine("PASS: CEF library lifetime revocation, thread ownership, rollback and writer entry");
}

// Prospective protected-library binding: fake observations only, no actual broker or files.
{
    var generation = new object();
    var runtimeLease = new object();
    var profileLease = new object();
    var volume = new VolumeStatus("synthetic-volume", true, true, true, false, true);
    var baseline = new CefLibraryAuthorityObservation(generation, runtimeLease, profileLease,
        volume, true, true, true, true, false);
    CefLibraryAuthorityObservation? current = baseline;
    var entries = new List<string> { "original" };
    int writes = 0;
    bool Write() { writes++; return true; }
    CefProtectedLibraryAuthority New() => new(generation, runtimeLease, profileLease, volume.VolumeGuid, () => current);
    var valid = New();
    Check(valid.TryCommit(entries, () => true, () => entries.Add("second"), () => true, Write) &&
        entries.SequenceEqual(["original", "second"]) && writes == 1, "matching protected authority model commits");
    foreach (var invalid in new CefLibraryAuthorityObservation?[] {
        null,
        baseline with { Generation = new object() },
        baseline with { RuntimeLease = new object() },
        baseline with { ProfileLease = new object() },
        baseline with { AuthenticatedOwner = false },
        baseline with { RuntimeAdmitted = false },
        baseline with { ProfileLeaseCurrent = false },
        baseline with { RuntimeLeaseCurrent = false },
        baseline with { LockRequested = true },
        baseline with { Volume = null },
        baseline with { Volume = volume with { VolumeGuid = "different-volume" } },
        baseline with { Volume = volume with { FullyEncrypted = false } },
        baseline with { Volume = volume with { ProtectionOn = false } },
        baseline with { Volume = volume with { Unlocked = false } },
        baseline with { Volume = volume with { ProtectorPresent = false } }
    })
    {
        current = invalid;
        var before = New();
        bool changed = false;
        Check(!before.TryCommit(entries, () => true, () => { changed = true; entries.Clear(); }, () => true, Write) &&
            before.IsRevoked && !changed && writes == 1, "invalid authority rejected before mutation");
        current = baseline;
        Check(!before.TryCommit(entries, () => true, entries.Clear, () => true, Write),
            "retired authority cannot be reused after recovery");
        var after = New();
        Check(!after.TryCommit(entries, () => true, () => { entries.Clear(); current = invalid; }, () => true, Write) &&
            after.IsRevoked && entries.SequenceEqual(["original", "second"]) && writes == 1,
            "authority change after mutation rolls back without write");
        current = baseline;
        Check(!after.TryCommit(entries, () => true, entries.Clear, () => true, Write),
            "replaced generation or recovered volume cannot resurrect old edit lifetime");
    }
    int probes = 0;
    var writerEntry = new CefProtectedLibraryAuthority(generation, runtimeLease, profileLease,
        volume.VolumeGuid, () => ++probes < 3 ? baseline : baseline with { LockRequested = true });
    Check(!writerEntry.TryCommit(entries, () => true, entries.Clear, () => true, Write) &&
        writerEntry.IsRevoked && entries.Count == 2 && writes == 1, "lock at writer entry prevents publication");
    var failed = new CefProtectedLibraryAuthority(generation, runtimeLease, profileLease,
        volume.VolumeGuid, () => throw new IOException("synthetic broker unavailable"));
    Check(!failed.TryCommit(entries, () => true, entries.Clear, () => true, Write) && failed.IsRevoked,
        "failed authority observation retires binding");
    valid.Revoke();
    Check(!valid.TryCommit(entries, () => true, entries.Clear, () => true, Write) &&
        valid.IsRevoked && entries.Count == 2 && writes == 1, "explicit revocation prevents further writes");
    Console.WriteLine("PASS: prospective protected CEF library authority binding and revocation (synthetic)");
}

// Exercise the staging/commit boundary with real files containing synthetic
// data in a disposable test directory. Never use a product or protected path.
{
    string publicationLab = Path.Combine(Path.GetTempPath(), "veil-library-publication-" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(publicationLab);
    try
    {
        string destination = Path.Combine(publicationLab, "fixture.json");
        var entries = new List<string> { "original" };
        File.WriteAllText(destination, System.Text.Json.JsonSerializer.Serialize(entries));
        string original = File.ReadAllText(destination);
        var generation = new object();
        var runtimeLease = new object();
        var profileLease = new object();
        var volume = new VolumeStatus("synthetic-volume", true, true, true, false, true);
        var baseline = new CefLibraryAuthorityObservation(generation, runtimeLease, profileLease,
            volume, true, true, true, true, false);
        CefLibraryAuthorityObservation current = baseline;
        CefProtectedLibraryAuthority New() => new(generation, runtimeLease, profileLease, volume.VolumeGuid, () => current);
        int publishes = 0, discards = 0;
        string staged = Path.Combine(publicationLab, "fixture.stage");
        bool owned = false;
        void Stage()
        {
            using var stream = new FileStream(staged, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            owned = true;
            System.Text.Json.JsonSerializer.Serialize(stream, entries);
            stream.Flush(flushToDisk: true);
        }
        bool Publish()
        {
            File.Move(staged, destination, overwrite: true);
            owned = false;
            publishes++;
            return true;
        }
        void Discard()
        {
            discards++;
            if (owned) { File.Delete(staged); owned = false; }
        }
        bool Edit(CefProtectedLibraryAuthority authority, Action stage, Func<bool> publish,
            Action discard, Func<bool>? authorized = null) =>
            authority.TryCommitStaged(entries, authorized ?? (() => true), () => entries.Add("new"),
                () => entries.Count <= 2, stage, publish, discard);
        void Unchanged(string message) => Check(File.ReadAllText(destination) == original &&
            entries.SequenceEqual(["original"]) && publishes == 0 && !owned, message);

        var locked = New();
        Check(!Edit(locked, () => { Stage(); current = baseline with { LockRequested = true }; }, Publish, Discard) &&
            locked.IsRevoked && discards == 1 && !File.Exists(staged), "lock after staging discards owned candidate");
        Unchanged("lock preserves committed bytes and memory");
        current = baseline;
        var replaced = New();
        Check(!Edit(replaced, () => { Stage(); current = baseline with { RuntimeLease = new object() }; }, Publish, Discard) &&
            replaced.IsRevoked && discards == 2 && !File.Exists(staged), "changed runtime lease prevents publication");
        Unchanged("changed lease preserves committed bytes and memory");
        current = baseline;
        var failedStage = New();
        Check(!Edit(failedStage, () => { Stage(); throw new IOException("synthetic stage failure"); }, Publish, Discard) &&
            discards == 3 && !File.Exists(staged), "partial staging failure removes owned file");
        Unchanged("stage failure preserves committed bytes and memory");
        var refusedPublish = New();
        Check(!Edit(refusedPublish, Stage, () => false, Discard) && discards == 4 && !File.Exists(staged),
            "publication refusal discards staged data");
        Unchanged("publication refusal preserves committed bytes and memory");
        var failedPublish = New();
        Check(!Edit(failedPublish, Stage, () => throw new IOException("synthetic publish failure"), Discard) &&
            discards == 5 && !File.Exists(staged), "publication exception discards staged data");
        Unchanged("publication exception preserves committed bytes and memory");
        File.WriteAllText(staged, "unowned");
        Check(!Edit(New(), Stage, Publish, Discard) && File.ReadAllText(staged) == "unowned" &&
            discards == 6, "create-new collision never deletes unowned staging file");
        Unchanged("staging collision preserves committed bytes and memory");
        File.Delete(staged);
        bool requestCurrent = true;
        var denied = New();
        Check(!Edit(denied, () => { Stage(); requestCurrent = false; }, Publish, Discard, () => requestCurrent) &&
            !denied.IsRevoked && discards == 7 && !File.Exists(staged), "request revoked after staging is not session loss");
        Unchanged("request denial preserves committed bytes and memory");
        var cleanupFailed = New();
        Check(!Edit(cleanupFailed, Stage, () => false, () => throw new IOException("synthetic cleanup failure")) &&
            cleanupFailed.IsRevoked && owned && File.Exists(staged) && File.ReadAllText(destination) == original &&
            entries.SequenceEqual(["original"]), "unconfirmed cleanup retires authority without claiming deletion");
        Discard(); // test harness cleanup only
        Check(!Edit(cleanupFailed, Stage, Publish, Discard) && !File.Exists(staged), "retired authority cannot retry");
        var success = New();
        Check(Edit(success, Stage, () =>
        {
            bool committed = Publish();
            success.Revoke(); // revocation after the irreversible replacement
            return committed;
        }, Discard) && success.IsRevoked && publishes == 1 && discards == 8 &&
            !File.Exists(staged) && entries.SequenceEqual(["original", "new"]) &&
            System.Text.Json.JsonSerializer.Deserialize<string[]>(File.ReadAllText(destination))!.SequenceEqual(entries),
            "successful replacement remains committed even when authority is revoked afterwards");
        Check(!Edit(success, Stage, Publish, Discard) && publishes == 1, "post-commit revocation prevents later writes");
        Console.WriteLine("PASS: staged CEF library publication and rollback with synthetic files");
    }
    finally { Directory.Delete(publicationLab, recursive: true); }
}

// Exercise the same gate used by the actual broker lock/revocation paths.
{
    var gate = new Veil.VolumeBroker.CefBrokerOperationGate();
    var generation = new object();
    object? currentGeneration = generation;
    int publishes = 0, observations = 0;
    bool Current() { observations++; return ReferenceEquals(generation, currentGeneration); }
    bool Publish() { publishes++; return true; }

    await gate.WaitAsync();
    try
    {
        var waiting = gate.TryPublishAsync(Current, Publish);
        Check(!waiting.IsCompleted && observations == 0 && publishes == 0,
            "publication cannot observe or replace while lock owns broker gate");
        currentGeneration = null; // revoke under broker serialization
        gate.Release();
        try
        {
            Check(!await waiting.WaitAsync(TimeSpan.FromSeconds(5)) && observations == 1 && publishes == 0,
                "lock first refuses queued publication");
        }
        finally { await gate.WaitAsync(); }
    }
    finally { gate.Release(); }

    currentGeneration = new object();
    Check(!await gate.TryPublishAsync(Current, Publish) && publishes == 0,
        "fresh unlock does not authorize old generation");
    currentGeneration = generation;
    using (var cancel = new CancellationTokenSource())
    {
        await gate.WaitAsync();
        try
        {
            var waiting = gate.TryPublishAsync(Current, Publish, cancel.Token);
            cancel.Cancel();
            Check(!await waiting.WaitAsync(TimeSpan.FromSeconds(5)) && publishes == 0,
                "cancelled waiter never enters publication");
            using var secondCancel = new CancellationTokenSource();
            var second = gate.TryPublishAsync(Current, Publish, secondCancel.Token);
            Check(!second.IsCompleted, "cancelled waiter did not release another operation's gate");
            secondCancel.Cancel();
            Check(!await second.WaitAsync(TimeSpan.FromSeconds(5)), "second cancelled waiter refused");
        }
        finally { gate.Release(); }
    }
    using (var cancel = new CancellationTokenSource())
    {
        Check(!await gate.TryPublishAsync(() => { cancel.Cancel(); return true; }, Publish, cancel.Token) &&
            publishes == 0, "cancel during observation prevents replacement");
    }
    bool threw = false;
    try { await gate.TryPublishAsync(Current, () => throw new IOException("synthetic replace failure")); }
    catch (IOException) { threw = true; }
    Check(threw && publishes == 0, "publication exception propagates");
    Check(!await gate.TryPublishAsync(Current, () => false), "publication refusal propagates");

    // Real overlap: publication has entered the serialized section before
    // the lock waiter. No delay-based scheduling assumptions.
    using (var entered = new ManualResetEventSlim())
    using (var finish = new ManualResetEventSlim())
    using (var cancel = new CancellationTokenSource())
    {
        var publishing = Task.Run(() => gate.TryPublishAsync(Current, () =>
        {
            entered.Set();
            if (!finish.Wait(TimeSpan.FromSeconds(5))) throw new TimeoutException("synthetic publisher stalled");
            return Publish();
        }, cancel.Token));
        Task? locking = null;
        try
        {
            Check(entered.Wait(TimeSpan.FromSeconds(5)), "publisher entered");
            locking = gate.WaitAsync();
            Check(!locking.IsCompleted, "lock waits for irreversible publication");
            cancel.Cancel(); // after entry into publisher: cannot undo its result
        }
        finally { finish.Set(); }
        try
        {
            Check(await publishing.WaitAsync(TimeSpan.FromSeconds(5)) && publishes == 1,
                "committed publication survives cancellation after entry");
        }
        finally
        {
            if (locking is not null)
            {
                await locking.WaitAsync(TimeSpan.FromSeconds(5));
                try { currentGeneration = null; }
                finally { gate.Release(); }
            }
        }
    }
    Check(!await gate.TryPublishAsync(Current, Publish) && publishes == 1,
        "lock after publication prevents further writes");
    Console.WriteLine("PASS: broker operation gate serializes prospective publication and lock");
}

// The namespace is strict and bounded, independent of enumeration order.
{
    string N(int n, bool staged = false) => Veil.VolumeBroker.CefLibraryGenerationCatalog.Name(n, staged);
    Veil.VolumeBroker.CefLibraryGenerationSnapshot Inspect(string[] names, int minimum = 0, bool allowEmpty = true) =>
        Veil.VolumeBroker.CefLibraryGenerationCatalog.Inspect(names, minimum, allowEmpty);
    void RejectCatalog(string[] names, int minimum = 0, bool allowEmpty = true)
    {
        bool refused = false;
        try { _ = Inspect(names, minimum, allowEmpty); }
        catch (InvalidDataException) { refused = true; }
        Check(refused, "invalid generation namespace accepted");
    }
    Check(Inspect([]) is { Committed: 0, Pending: null, Next: 1, RecoveryRequired: false },
        "explicit empty generation initialization");
    Check(Inspect([N(2), N(1)], 2, false) is { Committed: 2, Pending: null, Next: 3 },
        "unordered contiguous catalog");
    Check(Inspect([N(2, true), N(1)], 1, false) is
        { Committed: 1, Pending: 2, Next: null, RecoveryRequired: true }, "pending stage blocks new append");
    Check(Inspect([N(1, true)]) is { Committed: 0, Pending: 1, Next: null, RecoveryRequired: true },
        "first interrupted publication requires recovery");
    RejectCatalog([], 0, false);
    RejectCatalog([N(1)], 2);
    RejectCatalog([N(2)]);
    RejectCatalog([N(1), N(3)]);
    RejectCatalog([N(1), N(1)]);
    RejectCatalog([N(1), N(1, true)]);
    RejectCatalog([N(2, true)]);
    RejectCatalog([N(1, true), N(2, true)]);
    RejectCatalog([N(1), N(3, true)]);
    foreach (string malformed in new[] { "", "library-state.json", "library-1.json",
        N(1).ToUpperInvariant(), N(1) + ":alternate", "../" + N(1),
        "library-00000000000000000000.json", "library-9999999999999999999.json",
        "library-000000000000000000０1.json", N(1) + " ", "unrelated" })
        RejectCatalog([malformed]);
    int limit = Veil.VolumeBroker.CefLibraryGenerationCatalog.MaximumGenerations;
    string[] full = Enumerable.Range(1, limit).Select(n => N(n)).ToArray();
    Check(Inspect(full, limit, false) is { Next: null, Pending: null, RecoveryRequired: false },
        "generation limit does not wrap or prune");
    RejectCatalog([.. full, N(1, true)]);
    RejectCatalog([.. full, N(1, true), N(2, true)]);
    Console.WriteLine("PASS: bounded immutable generation namespace, rollback and pending-stage refusal");
}

// Authenticated chain is pure data: no real key, disk format or anchor service.
{
    var store = Guid.NewGuid();
    byte[] key = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();
    byte[] zero = new byte[32];
    var first = Veil.VolumeBroker.CefLibraryGenerationChain.Seal(store, key, 1, zero, "first"u8);
    var second = Veil.VolumeBroker.CefLibraryGenerationChain.Seal(store, key, 2, first.Tag, "second"u8);
    var anchor = new Veil.VolumeBroker.CefLibraryGenerationAnchor(2, second.Tag);
    var catalog = new Veil.VolumeBroker.CefLibraryGenerationSnapshot(2, null, 3, false);
    Veil.VolumeBroker.CefLibraryGenerationRecord? Read(int n) => n == 1 ? first : n == 2 ? second : null;
    Veil.VolumeBroker.CefLibraryChainObservation Verify(Veil.VolumeBroker.CefLibraryGenerationSnapshot c,
        Veil.VolumeBroker.CefLibraryGenerationAnchor a, Func<int, Veil.VolumeBroker.CefLibraryGenerationRecord?> read) =>
        Veil.VolumeBroker.CefLibraryGenerationChain.Inspect(store, key, c, a, read);
    void Reject(Action operation)
    {
        bool refused = false;
        try { operation(); }
        catch (InvalidDataException) { refused = true; }
        Check(refused, "invalid library content chain accepted");
    }
    Check(Verify(catalog, anchor, Read) is { AuthenticatedThrough: 2, AnchoredThrough: 2, RecoveryRequired: false },
        "fully anchored chain");
    Check(Verify(catalog, new(1, first.Tag), Read) is
        { AuthenticatedThrough: 2, AnchoredThrough: 1, RecoveryRequired: true }, "unanchored suffix requires recovery");
    Check(Verify(new(2, 3, null, true), anchor, Read) is { RecoveryRequired: true },
        "pending stage cannot be replayed");
    Check(Verify(new(0, null, 1, false), new(0, zero), _ => throw new InvalidOperationException()) is
        { AuthenticatedThrough: 0, RecoveryRequired: false }, "anchored genesis");
    Reject(() => Verify(new(1, null, 2, false), anchor, Read));
    Reject(() => Verify(catalog, anchor with { Tag = zero }, Read));
    Reject(() => Verify(catalog, new(0, first.Tag), Read));
    Reject(() => Verify(new(2, 3, 3, true), anchor, Read));
    Reject(() => Verify(catalog, anchor, n => n == 1 ? first : null));
    Reject(() => Verify(catalog, anchor, n => n == 1 ? second : first));
    Reject(() => Verify(catalog, anchor, n => n == 1 ? first with { Payload = "altered"u8.ToArray() } : second));
    Reject(() => Verify(catalog, anchor, n => n == 1 ? first : second with { PreviousTag = zero }));
    Reject(() => Verify(catalog, anchor, n => n == 1 ? first : second with { Tag = zero }));
    Reject(() => Verify(catalog, anchor, n => n == 1 ? first with { Payload = [] } : second));
    Reject(() => Verify(catalog, anchor, n => n == 1 ? first with
        { Payload = new byte[Veil.VolumeBroker.CefLibraryGenerationChain.MaximumPayloadBytes + 1] } : second));
    Reject(() => Veil.VolumeBroker.CefLibraryGenerationChain.Inspect(Guid.NewGuid(), key, catalog, anchor, Read));
    Reject(() => Veil.VolumeBroker.CefLibraryGenerationChain.Inspect(store, new byte[32], catalog, anchor, Read));
    var fork = Veil.VolumeBroker.CefLibraryGenerationChain.Seal(store, key, 2, first.Tag, "fork"u8);
    Reject(() => Verify(catalog, anchor, n => n == 1 ? first : fork));
    byte[] mutable = "detached"u8.ToArray();
    var sealedCopy = Veil.VolumeBroker.CefLibraryGenerationChain.Seal(store, key, 1, zero, mutable);
    mutable[0] ^= 1;
    Check(Encoding.UTF8.GetString(sealedCopy.Payload) == "detached", "seal retained mutable input");
    Console.WriteLine("PASS: authenticated immutable library chain, rollback anchor and recovery refusal");
}

// Bounded authenticated JSON envelope, synthetic bytes only.
{
    var store = Guid.Parse("11111111-2222-3333-4444-555555555555");
    byte[] key = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();
    byte[] zero = new byte[32];
    var first = Veil.VolumeBroker.CefLibraryGenerationEnvelope.Encode(store, key, 1, zero, "hello"u8);
    var decoded = Veil.VolumeBroker.CefLibraryGenerationEnvelope.Decode(store, key, 1, zero, first);
    Check(decoded.Generation == 1 && decoded.Payload.AsSpan().SequenceEqual("hello"u8) &&
        decoded.PreviousTag.AsSpan().SequenceEqual(zero), "authenticated envelope roundtrip");
    byte[] second = Veil.VolumeBroker.CefLibraryGenerationEnvelope.Encode(store, key, 2, decoded.Tag, "next"u8);
    Check(Veil.VolumeBroker.CefLibraryGenerationEnvelope.Decode(store, key, 2, decoded.Tag, second)
        .Payload.AsSpan().SequenceEqual("next"u8), "linked envelope roundtrip");
    byte[] repeat = Veil.VolumeBroker.CefLibraryGenerationEnvelope.Encode(store, key, 1, zero, "hello"u8);
    Check(first.AsSpan().SequenceEqual(repeat), "deterministic envelope");
    void Reject(Action action)
    {
        bool refused = false;
        try { action(); }
        catch (InvalidDataException) { refused = true; }
        Check(refused, "malformed or unauthenticated envelope accepted");
    }
    void DecodeBad(byte[] bytes) => Reject(() =>
        Veil.VolumeBroker.CefLibraryGenerationEnvelope.Decode(store, key, 1, zero, bytes));
    string json = Encoding.UTF8.GetString(first);
    foreach (string invalid in new[] {
        json.Replace("\"version\":1", "\"version\":2", StringComparison.Ordinal),
        json.Replace("\"version\":1", "\"version\":1,\"version\":1", StringComparison.Ordinal),
        json.Replace("\"generation\":1", "\"generation\":2", StringComparison.Ordinal),
        json.Replace("aGVsbG8=", "aGVsbG9=", StringComparison.Ordinal), // same decoded bytes, noncanonical padding bits
        json.Replace("aGVsbG8=", "aGVsbG8", StringComparison.Ordinal),
        json.Replace("aGVsbG8=", "YWx0ZXJlZA==", StringComparison.Ordinal),
        json.Replace("aGVsbG8=", "", StringComparison.Ordinal),
        json.Replace("\"payload\"", "\"unknown\"", StringComparison.Ordinal),
        json.Replace("\"payload\"", "\"pay\\u006coad\"", StringComparison.Ordinal),
        json[..^1] + ",\"extra\":0}", json + "{}", json[..^1] })
        DecodeBad(Encoding.UTF8.GetBytes(invalid));
    for (int length = 0; length < first.Length; length++)
        DecodeBad(first[..length]);
    DecodeBad(new byte[Veil.VolumeBroker.CefLibraryGenerationEnvelope.MaximumEncodedBytes + 1]);
    DecodeBad(second);
    Reject(() => Veil.VolumeBroker.CefLibraryGenerationEnvelope.Decode(Guid.NewGuid(), key, 1, zero, first));
    Reject(() => Veil.VolumeBroker.CefLibraryGenerationEnvelope.Decode(store, new byte[32], 1, zero, first));
    Reject(() => Veil.VolumeBroker.CefLibraryGenerationEnvelope.Decode(store, key, 2, zero, second));
    Reject(() => Veil.VolumeBroker.CefLibraryGenerationEnvelope.Encode(store, key, 1, zero,
        new byte[Veil.VolumeBroker.CefLibraryGenerationChain.MaximumPayloadBytes + 1]));
    Console.WriteLine("PASS: authenticated JSON library envelope, strict schema and truncation refusal");
}

// Key custody tests use synthetic high-entropy-sized input only.
{
    var store = Guid.NewGuid();
    byte[] root = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);
    byte[] genesis = new byte[32];
    bool current = true;
    void Refused(Action action)
    {
        bool refused = false;
        try { action(); }
        catch (UnauthorizedAccessException) { refused = true; }
        Check(refused, "revoked library key operation accepted");
    }
    try
    {
        Refused(() => Veil.VolumeBroker.CefLibraryKeyLease.Open(store, root, () => false));
        int openingChecks = 0;
        Refused(() => Veil.VolumeBroker.CefLibraryKeyLease.Open(store, root, () => ++openingChecks == 1));
        using var owner = Veil.VolumeBroker.CefLibraryKeyLease.Open(store, root, () => current);
        using var same = Veil.VolumeBroker.CefLibraryKeyLease.Open(store, root, () => current);
        using var other = Veil.VolumeBroker.CefLibraryKeyLease.Open(Guid.NewGuid(), root, () => true);
        byte[] envelope = owner.Encode(1, genesis, "key-custody"u8);
        Check(same.Decode(1, genesis, envelope).Payload.AsSpan().SequenceEqual("key-custody"u8),
            "same protected root and store derive same key");
        bool wrongStore = false;
        try { _ = other.Decode(1, genesis, envelope); }
        catch (InvalidDataException) { wrongStore = true; }
        Check(wrongStore, "other store accepted key envelope");
        // Compare direct HMAC using the root: the derived key must differ.
        bool rawRoot = false;
        try { _ = Veil.VolumeBroker.CefLibraryGenerationEnvelope.Decode(store, root, 1, genesis, envelope); }
        catch (InvalidDataException) { rawRoot = true; }
        Check(rawRoot, "library used root key directly");
        current = false;
        Refused(() => owner.Encode(2, genesis, "denied"u8));
        current = true;
        Check(owner.IsRevoked, "authority loss did not latch");
        Refused(() => owner.Decode(1, genesis, envelope));
        same.Dispose();
        Refused(() => same.Encode(1, genesis, "denied"u8));
        // Authority fails on the post-crypto check, not just before entry.
        int checks = 0;
        using var postEncode = Veil.VolumeBroker.CefLibraryKeyLease.Open(store, root, () => ++checks < 4);
        Refused(() => postEncode.Encode(1, genesis, "post-check"u8));
        Check(postEncode.IsRevoked, "post-encode loss did not revoke");
        checks = 0;
        using var postDecode = Veil.VolumeBroker.CefLibraryKeyLease.Open(store, root, () => ++checks < 4);
        Refused(() => postDecode.Decode(1, genesis, envelope));
        Check(postDecode.IsRevoked, "post-decode loss did not revoke");
        bool throwAuthority = false;
        using var broken = Veil.VolumeBroker.CefLibraryKeyLease.Open(store, root,
            () => throwAuthority ? throw new IOException("synthetic observation") : true);
        throwAuthority = true;
        bool observed = false;
        try { _ = broken.Encode(1, genesis, "denied"u8); }
        catch (IOException) { observed = true; }
        Check(observed && broken.IsRevoked, "authority exception did not retire key");
        throwAuthority = false;
        Refused(() => broken.Encode(1, genesis, "denied"u8));

        Veil.VolumeBroker.CefLibraryKeyLease? reentrant = null;
        bool reenter = false;
        using var guarded = Veil.VolumeBroker.CefLibraryKeyLease.Open(store, root, () =>
        {
            if (reenter) Refused(() => reentrant!.Encode(1, genesis, "reentry"u8));
            return true;
        });
        reentrant = guarded;
        reenter = true;
        Check(guarded.Encode(1, genesis, "outer"u8).Length > 0, "outer operation failed after refused reentry");
        guarded.Revoke();
        Refused(() => guarded.Decode(1, genesis, envelope));
        System.Security.Cryptography.CryptographicOperations.ZeroMemory(envelope);
    }
    finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(root); }
    Console.WriteLine("PASS: library key derivation, authority revocation and typed custody");
}

// Synthetic independent anchor record and readback classification.
{
    var store = Guid.NewGuid();
    byte[] root = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);
    byte[] blob = "synthetic-protected-root"u8.ToArray();
    bool current = true;
    void Reject(Action action)
    {
        bool refused = false;
        try { action(); }
        catch (Exception error) when (error is InvalidDataException or UnauthorizedAccessException) { refused = true; }
        Check(refused, "invalid anchor transition accepted");
    }
    try
    {
        var genesis = Veil.VolumeBroker.CefLibraryAnchorState.CreateGenesis(store, blob);
        genesis.RequireRoot(store, blob);
        Check(genesis.Generation == 0 && genesis.StoreId == store &&
            genesis.CopyAnchor().Tag.All(b => b == 0), "anchor genesis");
        Reject(() => genesis.RequireRoot(Guid.NewGuid(), blob));
        Reject(() => genesis.RequireRoot(store, "other-root"u8));
        byte[] copy = genesis.CopyRecord();
        var detached = Veil.VolumeBroker.CefLibraryAnchorState.Parse(copy);
        copy[0] ^= 1;
        Check(detached.Matches(genesis), "anchor retained mutable caller bytes");
        Reject(() => Veil.VolumeBroker.CefLibraryAnchorState.Parse(copy));
        Reject(() => Veil.VolumeBroker.CefLibraryAnchorState.Parse(genesis.CopyRecord()[..^1]));
        Reject(() => Veil.VolumeBroker.CefLibraryAnchorState.Parse([.. genesis.CopyRecord(), 0]));
        byte[] malformed = genesis.CopyRecord();
        malformed[60] = 1;
        Reject(() => Veil.VolumeBroker.CefLibraryAnchorState.Parse(malformed));
        using var lease = Veil.VolumeBroker.CefLibraryKeyLease.Open(store, root, () => current);
        byte[] first = lease.Encode(1, genesis.CopyAnchor().Tag, "first-anchor"u8);
        var next = lease.ProposeAnchor(genesis, first);
        Check(next.Generation == 1 && genesis.IsImmediateSuccessor(next), "authenticated anchor successor");
        next.RequireRoot(store, blob);
        byte[] second = lease.Encode(2, next.CopyAnchor().Tag, "second-anchor"u8);
        var later = lease.ProposeAnchor(next, second);
        Reject(() => lease.ProposeAnchor(genesis, second));
        Reject(() => lease.ProposeAnchor(next, first));
        Reject(() => lease.ProposeAnchor(Veil.VolumeBroker.CefLibraryAnchorState.CreateGenesis(Guid.NewGuid(), blob), first));
        var tampered = first.ToArray();
        tampered[tampered.Length / 2] ^= 1;
        Reject(() => lease.ProposeAnchor(genesis, tampered));
        var fork = lease.ProposeAnchor(genesis, lease.Encode(1, genesis.CopyAnchor().Tag, "fork"u8));
        var transition = Veil.VolumeBroker.CefLibraryAnchorOutcome.RecoveryRequired;
        Check(Veil.VolumeBroker.CefLibraryAnchorTransition.Observe(genesis, next, genesis) ==
            Veil.VolumeBroker.CefLibraryAnchorOutcome.Unchanged, "unchanged anchor readback");
        Check(Veil.VolumeBroker.CefLibraryAnchorTransition.Observe(genesis, next, next) ==
            Veil.VolumeBroker.CefLibraryAnchorOutcome.CandidateObserved, "candidate readback");
        foreach (var observed in new Veil.VolumeBroker.CefLibraryAnchorState?[] { null, fork, later })
            Check(Veil.VolumeBroker.CefLibraryAnchorTransition.Observe(genesis, next, observed) == transition,
                "ambiguous anchor readback requires recovery");
        Reject(() => Veil.VolumeBroker.CefLibraryAnchorTransition.Observe(genesis, later, later));
        var wrongRoot = Veil.VolumeBroker.CefLibraryAnchorState.CreateGenesis(store, "replacement"u8);
        var wrongRootNext = lease.ProposeAnchor(wrongRoot, first);
        Reject(() => Veil.VolumeBroker.CefLibraryAnchorTransition.Observe(genesis, wrongRootNext, wrongRootNext));
        current = false;
        Reject(() => lease.ProposeAnchor(next, second));
        current = true;
        Reject(() => lease.ProposeAnchor(next, second));
    }
    finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(root); }
    Console.WriteLine("PASS: library anchor root binding, authenticated successor and ambiguous readback refusal");
}

// Read-only cross-store recovery inspection with authenticated envelopes.
{
    var recoveryStore = Guid.NewGuid();
    byte[] recoveryRoot = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);
    byte[] recoveryBlob = "synthetic-recovery-root"u8.ToArray();
    bool recoveryCurrent = true;
    void RejectRecovery(Action action)
    {
        bool rejected = false;
        try { action(); }
        catch (Exception error) when (error is InvalidDataException or UnauthorizedAccessException) { rejected = true; }
        Check(rejected, "invalid recovery observation accepted");
    }
    try
    {
        using var recoveryLease = Veil.VolumeBroker.CefLibraryKeyLease.Open(recoveryStore, recoveryRoot, () => recoveryCurrent);
        var recoveryGenesis = Veil.VolumeBroker.CefLibraryAnchorState.CreateGenesis(recoveryStore, recoveryBlob);
        byte[] envelopeOne = recoveryLease.Encode(1, recoveryGenesis.CopyAnchor().Tag, "first"u8);
        var anchorOne = recoveryLease.ProposeAnchor(recoveryGenesis, envelopeOne);
        byte[] envelopeTwo = recoveryLease.Encode(2, anchorOne.CopyAnchor().Tag, "second"u8);
        var anchorTwo = recoveryLease.ProposeAnchor(anchorOne, envelopeTwo);
        string nameOne = Veil.VolumeBroker.CefLibraryGenerationCatalog.Name(1);
        string nameTwo = Veil.VolumeBroker.CefLibraryGenerationCatalog.Name(2);
        string stageTwo = Veil.VolumeBroker.CefLibraryGenerationCatalog.Name(2, staged: true);
        string stageThree = Veil.VolumeBroker.CefLibraryGenerationCatalog.Name(3, staged: true);
        byte[]? lastOwned = null;
        int reads = 0;
        byte[]? ReadRecovery(int generation)
        {
            reads++;
            return lastOwned = (generation == 1 ? envelopeOne : envelopeTwo).ToArray();
        }
        var empty = recoveryLease.InspectRecovery(recoveryGenesis, recoveryBlob, [], ReadRecovery);
        Check(!empty.RecoveryRequired && reads == 0, "explicit empty enrolled store observation");
        var clean = recoveryLease.InspectRecovery(anchorOne, recoveryBlob, [nameOne], ReadRecovery);
        Check(!clean.RecoveryRequired && clean.AuthenticatedThrough == 1 && clean.AnchoredThrough == 1 &&
            lastOwned is not null && lastOwned.All(b => b == 0), "anchored recovery or owned buffer clearing");
        reads = 0;
        var pendingRecovery = recoveryLease.InspectRecovery(anchorOne, recoveryBlob, [nameOne, stageTwo], ReadRecovery);
        Check(pendingRecovery.RecoveryRequired && pendingRecovery.PendingGeneration == 2 && reads == 1,
            "pending stage must require recovery without reading partial bytes");
        var suffix = recoveryLease.InspectRecovery(anchorOne, recoveryBlob, [nameOne, nameTwo], ReadRecovery);
        Check(suffix.RecoveryRequired && suffix.AuthenticatedThrough == 2 && suffix.AnchoredThrough == 1 &&
            suffix.PendingGeneration is null, "unanchored authenticated suffix must not become committed");
        var both = recoveryLease.InspectRecovery(anchorOne, recoveryBlob, [nameOne, nameTwo, stageThree], ReadRecovery);
        Check(both.RecoveryRequired && both.PendingGeneration == 3 && both.AnchoredThrough == 1,
            "combined interruption evidence lost");
        Check(!recoveryLease.InspectRecovery(anchorTwo, recoveryBlob, [nameOne, nameTwo], ReadRecovery).RecoveryRequired,
            "fully anchored generation chain refused");
        RejectRecovery(() => recoveryLease.InspectRecovery(anchorTwo, recoveryBlob, [nameOne], ReadRecovery));
        RejectRecovery(() => recoveryLease.InspectRecovery(anchorOne, "wrong-root"u8, [nameOne], ReadRecovery));
        RejectRecovery(() => recoveryLease.InspectRecovery(anchorOne, recoveryBlob, [nameOne], _ => null));
        var forkEnvelope = recoveryLease.Encode(1, recoveryGenesis.CopyAnchor().Tag, "fork"u8);
        RejectRecovery(() => recoveryLease.InspectRecovery(anchorOne, recoveryBlob, [nameOne], _ => forkEnvelope.ToArray()));
        byte[] corrupt = envelopeOne.ToArray();
        corrupt[0] ^= 1;
        RejectRecovery(() => recoveryLease.InspectRecovery(anchorOne, recoveryBlob, [nameOne], _ => corrupt));
        Check(corrupt.All(b => b == 0), "refused owned envelope not cleared");
        RejectRecovery(() => recoveryLease.InspectRecovery(anchorOne, recoveryBlob, [nameOne], generation =>
        {
            recoveryCurrent = false;
            return ReadRecovery(generation);
        }));
        Check(recoveryLease.IsRevoked && lastOwned is not null && lastOwned.All(b => b == 0),
            "recovery authority loss failed to retire key or clear buffer");
        recoveryCurrent = true;
        RejectRecovery(() => recoveryLease.InspectRecovery(anchorOne, recoveryBlob, [nameOne], ReadRecovery));
    }
    finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(recoveryRoot); }
    Console.WriteLine("PASS: authenticated read-only library recovery observation and authority refusal");
}

CefLibraryMigrationProjectionTests.Run();
CefLibraryMigrationStoreTests.Run();
CefLibraryMigrationPreviewTests.Run();
CefLibraryCommitTests.Run();
CefLibraryCommitTests.RunMigrationBaseline();
await CefMigrationBaselineWireTests.RunAsync();
CefLibraryRecoveryEvidenceTests.Run();
CefLibraryRecoveryClaimTests.Run();
CefLibraryRecoveryPackageTests.Run();
CefLibraryRecoveryFinalizationTests.Run();
CefLibraryRecoveryReviewExportTests.Run();
CefRecoveryMaintenanceAdmissionTests.Run();
CefRecoveryMaintenanceReplyTests.Run();
await CefRecoveryMaintenanceLifetimeTests.Run();
await CefLibraryCommitTests.RunSerializedAsync();
await CefMigrationMessageTests.RunAsync();
await CefMigrationAsyncPublisherTests.RunAsync();
CefMigrationApprovalPolicyTests.Run();
CefMigrationTransactionMatchTests.Run();
CefMigrationSignedRecoveryDecisionTests.Run();
CefMigrationRecoveryReviewSessionTests.Run();
CefMigrationRecoveryReviewSignerTests.Run();
CefMigrationRecoveryConsumptionTests.Run();
CefMigrationRecoveryReconciliationTests.Run();
CefMigrationRecoveryResumeSessionTests.Run();
CefMigrationRecoveryResumeSignerTests.Run();
CefMigrationApprovalIssuerTests.Run();
CefMigrationSignedReviewTests.Run();
CefLegacyMigrationProjectionTests.Run();
CefMigrationJointObservationTests.Run();
CefMigrationReviewExportTests.Run();
CefMigrationReviewPublicationTests.Run();
CefMigrationReviewOrchestrationTests.Run();
CefMigrationAdministratorAdmissionTests.Run();
CefMigrationAdministratorReceiptTests.Run();
CefMigrationPendingProposalTests.Run();
await CefMigrationReviewWireTests.RunAsync();
await CefMigrationReviewContextTests.RunAsync();
await CefMigrationReviewCompletionTests.RunAsync();
CefMigrationReviewSessionSlotTests.Run();
CefMigrationReviewerTextTests.Run();
await CefLibraryEnrollmentCoordinatorTests.RunAsync();

file sealed class SyntheticRetainedResource : IDisposable
{
    internal int Disposals { get; private set; }
    internal bool Throw { get; init; }
    public void Dispose()
    {
        Disposals++;
        if (Throw) throw new IOException("synthetic disposal failure");
    }
}

file sealed class SyntheticAdmissionClock : TimeProvider
{
    private long timestamp;
    public override long TimestampFrequency => TimeSpan.TicksPerSecond;
    public override long GetTimestamp() => timestamp;
    internal void Advance(TimeSpan duration) => timestamp += duration.Ticks;
}

file sealed class SyntheticLoginCapability : IEngineLoginForms
{
    public LoginFormScope LoginScope { get; set; }
    public Task<bool> ProbeLoginFormAsync(string origin, string page, Func<bool> stillAuthorized) =>
        throw new InvalidOperationException("Admission must not dispatch");
    public Task<SavedLogin?> ReadLoginFormAsync(string origin, string page, Func<bool> stillAuthorized) =>
        throw new InvalidOperationException("Admission must not read");
    public Task<bool> FillLoginFormAsync(SavedLogin login, string page, Func<bool> stillAuthorized) =>
        throw new InvalidOperationException("Admission must not fill");
}
